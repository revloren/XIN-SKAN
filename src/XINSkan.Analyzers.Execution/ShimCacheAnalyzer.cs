using System.Globalization;
using XINSkan.Analyzers.History;
using XINSkan.Core.Paths;
using XINSkan.Core.Permissions;
using XINSkan.Core.Pipeline;
using XINSkan.ExecutionFormats;
using XINSkan.Models;

namespace XINSkan.Analyzers.Execution;

/// <summary>
/// ShimCache (Application Compatibility Cache, HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache):
/// files Windows checked for compatibility shims — programs that were run, and on Windows 10/11 also programs only
/// shown in Explorer. The cache keeps the file's path and its own modification time, newest first, up to 1024 entries.
/// </summary>
public sealed class ShimCacheAnalyzer(HistoryOptions options, IRegistryView machine, IVolumeDirectory volumes) : IAnalyzer
{
    public const string ModuleId = "shimcache";
    public const string Key = @"SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache";
    private const string ParserName = "xinskan-shimcache";
    private const string ParserVersion = "1";

    private static readonly CultureInfo Ru = CultureInfo.GetCultureInfo("ru-RU");

    public string Id => ModuleId;

    public string DisplayName => "ShimCache";

    public AnalyzerRequirements Requirements { get; } = new() { OptionalCapabilities = [Capability.Administrator, Capability.OtherUserProfiles] };

    public async Task RunAsync(AnalyzerContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var source = @"HKLM\" + Key;
        var limitations = new List<Limitation>
        {
            new("SHIMCACHE.MEANING", "Запись ShimCache значит, что Windows проверяла файл на совместимость: файл существовал по этому пути. В Windows 10 и 11 это не доказывает запуск — запись появляется и при просмотре папки в Проводнике."),
            new("SHIMCACHE.TIME", "Время в записи — время изменения самого файла на момент проверки, а не время запуска. Порядок записей — от новых к старым."),
            new("SHIMCACHE.SHUTDOWN", "Windows записывает кэш в реестр только при выключении или перезагрузке: программы, проверенные после последней загрузки, в нём ещё не видны."),
            new("SHIMCACHE.SIZE", "Кэш хранит не больше 1024 записей; старые вытесняются новыми."),
        };

        var value = machine.Value(Key, "AppCompatCache") as byte[];
        if (value is null)
        {
            limitations.Add(new Limitation("SHIMCACHE.ABSENT", "Значения AppCompatCache нет в реестре или его нельзя прочитать."));
            await Coverage(context, source, CollectionStatus.Skipped, 0, limitations, cancellationToken).ConfigureAwait(false);
            return;
        }

        var cache = ShimCacheData.Parse(value);
        if (cache.Format == ShimCacheFormat.Unknown)
        {
            limitations.Add(new Limitation("SHIMCACHE.FORMAT", string.Join(" ", cache.Problems)));
            await Coverage(context, source, CollectionStatus.Failed, 0, limitations, cancellationToken).ConfigureAwait(false);
            return;
        }

        if (cache.Problems.Count > 0)
        {
            limitations.Add(new Limitation("SHIMCACHE.PARSE", $"Проблем разбора: {cache.Problems.Count}. Первая: {cache.Problems[0]}"));
        }

        var written = machine.LastWriteTime(Key) is { } lw ? NtfsTime(lw) : null;
        var system = options.WindowsFolder is { Length: >= 2 } w ? w[..2] : options.Volumes.Count > 0 ? options.Volumes[0] : "C:";
        var resolver = new VolumeResolver(volumes.Volumes());
        var scope = new HistoryScope(options.UsersRoot, options.CurrentProfile, context.Permissions.Has(Capability.OtherUserProfiles), options.TempFolders, options.ExtraRoots);
        long recorded = 0;
        foreach (var e in cache.Entries)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var path = Normalize(e.Path, system);
            var (resolvedPath, resolved, _) = resolver.Resolve(path);
            var fileName = ProgramRelevance.FileName(resolvedPath);
            var why = ProgramRelevance.Why(fileName, resolvedPath, resolved, resolved && resolver.IsRemovable(resolvedPath), scope);
            if (why is null)
            {
                continue;
            }

            await context.Writer.AddEvidenceAsync(Record(context, source, cache.Format, e, resolvedPath, resolved, fileName, why, written), cancellationToken).ConfigureAwait(false);
            recorded++;
        }

        var status = cache.Problems.Count > 0 ? CollectionStatus.Partial : CollectionStatus.Collected;
        await Coverage(context, source, status, cache.Entries.Count, limitations, cancellationToken).ConfigureAwait(false);
        context.Progress.Report(new ModuleProgress(Id, ModuleState.Running, $"Записей ShimCache {cache.Entries.Count.ToString("N0", Ru)}, записано {recorded.ToString("N0", Ru)}."));
    }

    /// <summary>"\??\C:\…" (Windows 7) and "SYSVOL\…" (Windows 8) become drive paths.</summary>
    internal static string Normalize(string path, string systemDrive)
    {
        var p = path.TrimEnd('\0');
        if (p.StartsWith(@"\??\", StringComparison.Ordinal))
        {
            p = p[4..];
        }

        if (p.StartsWith(@"UNC\", StringComparison.OrdinalIgnoreCase))
        {
            return @"\\" + p[4..];
        }

        return p.StartsWith(@"SYSVOL\", StringComparison.OrdinalIgnoreCase) ? systemDrive + p[6..] : p;
    }

    private static DateTimeOffset? NtfsTime(long filetime) =>
        filetime is > 0 and < 2650467743999999999 ? DateTimeOffset.FromFileTime(filetime).ToUniversalTime() : null;

    private Evidence Record(AnalyzerContext context, string source, ShimCacheFormat format, ShimCacheEntry e, string path, bool resolved, string fileName, string why, DateTimeOffset? written)
    {
        var modified = NtfsTime(e.LastModified);
        var executed = e.ExecutedFlag == true;
        var attrs = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["ShimCache.Why"] = why,
            ["ShimCache.Position"] = e.Position.ToString(CultureInfo.InvariantCulture),
            ["ShimCache.Format"] = format.ToString(),
            ["ShimCache.RecordedPath"] = e.Path,
        };
        if (e.InsertFlags is { } flags)
        {
            attrs["ShimCache.InsertFlags"] = "0x" + flags.ToString("X", CultureInfo.InvariantCulture);
        }

        if (written is { } w)
        {
            attrs["ShimCache.KeyWrittenUtc"] = w.UtcDateTime.ToString("O", CultureInfo.InvariantCulture);
        }

        return new Evidence
        {
            EvidenceId = context.NewEvidenceId(),
            InvestigationId = context.InvestigationId,
            ModuleId = Id,
            Source = new SourceRef(EvidenceSourceKind.ShimCache, source, ParserName, ParserVersion),
            Locator = $@"{source}\AppCompatCache[{e.Position}]",
            EventType = executed ? EvidenceEventType.ExecutedLikely : EvidenceEventType.Existed,
            Timestamp = modified is null ? null : new EvidenceTimestamp(modified.Value, "ShimCache.FileModified", TimestampPrecision.HundredNanoseconds),
            Target = new ObjectRef
            {
                RecordedPath = path,
                NormalizedPath = resolved ? PathNormalizer.Normalize(path) : null,
                FileName = fileName,
            },
            Confidence = Confidence.Informational,
            Rationale = executed
                ? "ShimCache ведёт Windows; флаг вставки 0x2 (Windows 7/8) ставится, когда программа запускалась через подсистему CSRSS. Время — изменение файла, а не запуск."
                : "ShimCache ведёт Windows: файл был по этому пути, когда Windows проверяла его на совместимость. Это не доказательство запуска; время — изменение самого файла.",
            CollectionStatus = CollectionStatus.Collected,
            Description = $"ShimCache: Windows проверяла {fileName} ({path}), позиция {e.Position} от новых к старым" +
                          (modified is null ? "." : $"; файл изменён {modified.Value.ToString("u", Ru)}.") + (executed ? " Есть флаг запуска." : string.Empty),
            Attributes = attrs,
            CollectedAtUtc = context.Time.GetUtcNow(),
        };
    }

    private async Task Coverage(AnalyzerContext context, string source, CollectionStatus status, long items, List<Limitation> limitations, CancellationToken ct) =>
        await context.Writer.AddCoverageAsync(new SourceCoverage
        {
            InvestigationId = context.InvestigationId,
            ModuleId = Id,
            Source = EvidenceSourceKind.ShimCache,
            Scope = source,
            Status = status,
            ItemsRead = items,
            Limitations = limitations,
        }, ct).ConfigureAwait(false);
}
