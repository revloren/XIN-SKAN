using System.Globalization;
using XINSkan.Analyzers.History;
using XINSkan.Core.Paths;
using XINSkan.Core.Permissions;
using XINSkan.Core.Pipeline;
using XINSkan.ExecutionFormats;
using XINSkan.Models;

namespace XINSkan.Analyzers.Execution;

/// <summary>
/// SRUM (System Resource Usage Monitor, SRUDB.dat): Windows samples every hour which applications used the
/// processor, the disk and the network, and keeps about a month of samples. A sample means the program ran in that
/// hour, even if it was deleted afterwards. Resource usage is read in every investigation; per-application network
/// traffic only with the owner's consent to network analysis (TZ section 12).
/// </summary>
public sealed class SrumAnalyzer(HistoryOptions options, IProtectedFileSource files, IVolumeDirectory volumes) : IAnalyzer
{
    public const string ModuleId = "srum";
    private const string ParserName = "xinskan-ese";
    private const string ParserVersion = "1";
    private const long MaxDatabase = 1024L * 1024 * 1024;

    private static readonly CultureInfo Ru = CultureInfo.GetCultureInfo("ru-RU");

    public string Id => ModuleId;

    public string DisplayName => "SRUM";

    public AnalyzerRequirements Requirements { get; } = new() { OptionalCapabilities = [Capability.Administrator, Capability.RawVolumeRead, Capability.OtherUserProfiles] };

    /// <summary>What SRUM recorded about one application of one user.</summary>
    internal sealed class AppSummary
    {
        public required int AppId { get; init; }

        public required int UserId { get; init; }

        public int Samples { get; set; }

        public int NetworkSamples { get; set; }

        public DateTimeOffset? First { get; set; }

        public DateTimeOffset? Last { get; set; }

        public long ForegroundCycles { get; set; }

        public long BackgroundCycles { get; set; }

        public long FaceTimeMs { get; set; }

        public long BytesRead { get; set; }

        public long BytesWritten { get; set; }

        public long BytesSent { get; set; }

        public long BytesReceived { get; set; }

        public HashSet<long> Interfaces { get; } = [];

        public void Seen(DateTimeOffset? t)
        {
            if (t is { } v)
            {
                First = First is null || v < First ? v : First;
                Last = Last is null || v > Last ? v : Last;
            }
        }
    }

    public async Task RunAsync(AnalyzerContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var windows = options.WindowsFolder ?? (options.Volumes.Count > 0 ? options.Volumes[0] : "C:") + @"\Windows";
        var path = ProgramRelevance.Join(windows, "System32", "sru", "SRUDB.dat");
        var network = context.Permissions.Has(Consent.NetworkMonitoring);
        var limitations = new List<Limitation>
        {
            new("SRUM.MEANING", "SRUM записывает раз в час, какие программы работали и сколько ресурсов использовали; время записи — конец часового интервала. Хранится около 30–60 дней; более старые записи Windows удаляет."),
            new("SRUM.FLUSH", "Windows сбрасывает данные SRUM в базу примерно раз в час и при выключении: работа за последний час может быть ещё не записана."),
        };
        if (!network)
        {
            limitations.Add(new Limitation("SRUM.NETWORK_NO_CONSENT", "Сетевой трафик программ из SRUM не читался: владелец не давал согласия на анализ сети."));
        }

        var file = files.Read(path, MaxDatabase);
        if (file is null)
        {
            limitations.Add(new Limitation("SRUM.ABSENT", "Базы SRUM нет (служба диагностической политики отключена или база удалена)."));
            await Coverage(context, path, CollectionStatus.Skipped, 0, null, null, limitations, cancellationToken).ConfigureAwait(false);
            return;
        }

        if (file.Data.Length == 0)
        {
            await context.Writer.AddErrorAsync(new ModuleError($"{path}: {string.Join(" ", file.Problems)}", "SrumUnreadable", path), cancellationToken).ConfigureAwait(false);
            limitations.Add(new Limitation("SRUM.UNREADABLE", "База SRUM не прочитана: " + string.Join(" ", file.Problems)));
            await Coverage(context, path, CollectionStatus.Failed, 0, null, null, limitations, cancellationToken).ConfigureAwait(false);
            return;
        }

        var srum = SrumDatabase.Parse(file.Data, includeNetwork: network);
        if (srum is null || !srum.Database.Tables.ContainsKey(SrumDatabase.IdMapTable))
        {
            limitations.Add(new Limitation("SRUM.DAMAGED", "Файл SRUDB.dat не разобран как база SRUM: " + string.Join(" ", srum?.Problems ?? ["нет подписи ESE"])));
            await Coverage(context, path, CollectionStatus.Failed, 0, null, null, limitations, cancellationToken).ConfigureAwait(false);
            return;
        }

        foreach (var p in file.Problems)
        {
            limitations.Add(new Limitation("SRUM.READ", p));
        }

        if (srum.Database.State != EseState.CleanShutdown)
        {
            limitations.Add(new Limitation("SRUM.DIRTY", "База открыта службой и не закрыта чисто: изменения, которые ещё лежат в журналах SRU*.log, не применяются (XIN SKAN не пишет журналы восстановления), поэтому последние записи могут отсутствовать или быть неполными."));
        }

        if (!srum.HasUsageTable)
        {
            limitations.Add(new Limitation("SRUM.NO_USAGE_TABLE", "В базе нет таблицы использования ресурсов приложениями: в этой редакции Windows SRUM её не ведёт."));
        }

        if (network && !srum.HasNetworkTable)
        {
            limitations.Add(new Limitation("SRUM.NO_NETWORK_TABLE", "В базе нет таблицы сетевого трафика приложений: в этой редакции Windows (например, Windows Server) SRUM её не ведёт."));
        }

        if (srum.Problems.Count > 0)
        {
            limitations.Add(new Limitation("SRUM.PARSE", $"Проблем разбора: {srum.Problems.Count}. Первая: {srum.Problems[0]}"));
        }

        var apps = Summaries(srum);
        var resolver = new VolumeResolver(volumes.Volumes());
        var scope = new HistoryScope(options.UsersRoot, options.CurrentProfile, context.Permissions.Has(Capability.OtherUserProfiles), options.TempFolders, options.ExtraRoots);
        DateTimeOffset? earliest = null, latest = null;
        foreach (var t in srum.Usage.Select(u => u.Time).Concat(srum.Network.Select(n => n.Time)))
        {
            if (t is { } v)
            {
                earliest = earliest is null || v < earliest ? v : earliest;
                latest = latest is null || v > latest ? v : latest;
            }
        }

        long recorded = 0;
        foreach (var a in apps.Values.OrderBy(a => a.AppId).ThenBy(a => a.UserId))
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (srum.Name(a.AppId) is not { } name)
            {
                continue;
            }

            var (resolvedPath, resolved, _) = resolver.Resolve(name);
            var fileName = ProgramRelevance.FileName(resolvedPath);
            var why = ProgramRelevance.Why(fileName, resolvedPath, resolved, resolved && resolver.IsRemovable(resolvedPath), scope);
            if (why is null)
            {
                continue;
            }

            var user = srum.Users.Contains(a.UserId) ? srum.Name(a.UserId) : null;
            await context.Writer.AddEvidenceAsync(Record(context, path, file.Method, a, name, resolvedPath, resolved, fileName, why, user), cancellationToken).ConfigureAwait(false);
            recorded++;
        }

        var status = limitations.Any(l => l.Code is "SRUM.READ" or "SRUM.PARSE") ? CollectionStatus.Partial : CollectionStatus.Collected;
        await Coverage(context, path, status, srum.Usage.Count + srum.Network.Count, earliest, latest, limitations, cancellationToken).ConfigureAwait(false);
        context.Progress.Report(new ModuleProgress(Id, ModuleState.Running,
            $"Записей SRUM {srum.Usage.Count.ToString("N0", Ru)}" + (network ? $" и сетевых {srum.Network.Count.ToString("N0", Ru)}" : string.Empty) +
            $", программ записано {recorded.ToString("N0", Ru)}."));
    }

    internal static Dictionary<(int, int), AppSummary> Summaries(SrumDatabase srum)
    {
        var apps = new Dictionary<(int, int), AppSummary>();
        AppSummary Of(int app, int user)
        {
            if (!apps.TryGetValue((app, user), out var s))
            {
                apps[(app, user)] = s = new AppSummary { AppId = app, UserId = user };
            }

            return s;
        }

        foreach (var u in srum.Usage)
        {
            var s = Of(u.AppId, u.UserId);
            s.Samples++;
            s.Seen(u.Time);
            s.ForegroundCycles += Math.Max(0, u.ForegroundCycles);
            s.BackgroundCycles += Math.Max(0, u.BackgroundCycles);
            s.FaceTimeMs += Math.Max(0, u.FaceTimeMs);
            s.BytesRead += Math.Max(0, u.BytesRead);
            s.BytesWritten += Math.Max(0, u.BytesWritten);
        }

        foreach (var n in srum.Network)
        {
            var s = Of(n.AppId, n.UserId);
            s.NetworkSamples++;
            s.Seen(n.Time);
            s.BytesSent += Math.Max(0, n.BytesSent);
            s.BytesReceived += Math.Max(0, n.BytesReceived);
            s.Interfaces.Add(n.InterfaceLuid);
        }

        return apps;
    }

    private Evidence Record(AnalyzerContext context, string path, string method, AppSummary a, string name, string resolvedPath, bool resolved, string fileName, string why, string? user)
    {
        var ran = a.ForegroundCycles + a.BackgroundCycles > 0 || a.BytesSent + a.BytesReceived > 0;
        var attrs = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["Srum.Why"] = why,
            ["Srum.AppId"] = a.AppId.ToString(CultureInfo.InvariantCulture),
            ["Srum.RecordedName"] = name,
            ["Srum.Samples"] = a.Samples.ToString(CultureInfo.InvariantCulture),
            ["Srum.ReadMethod"] = method,
        };
        if (user is not null)
        {
            attrs["Srum.User"] = user;
        }

        if (a.First is { } first)
        {
            attrs["Srum.FirstUtc"] = first.UtcDateTime.ToString("O", CultureInfo.InvariantCulture);
        }

        if (a.Samples > 0)
        {
            attrs["Srum.ForegroundCycles"] = a.ForegroundCycles.ToString(CultureInfo.InvariantCulture);
            attrs["Srum.BackgroundCycles"] = a.BackgroundCycles.ToString(CultureInfo.InvariantCulture);
            attrs["Srum.FaceTimeMs"] = a.FaceTimeMs.ToString(CultureInfo.InvariantCulture);
            attrs["Srum.BytesRead"] = a.BytesRead.ToString(CultureInfo.InvariantCulture);
            attrs["Srum.BytesWritten"] = a.BytesWritten.ToString(CultureInfo.InvariantCulture);
        }

        if (a.NetworkSamples > 0)
        {
            attrs["Srum.NetSamples"] = a.NetworkSamples.ToString(CultureInfo.InvariantCulture);
            attrs["Srum.NetSent"] = a.BytesSent.ToString(CultureInfo.InvariantCulture);
            attrs["Srum.NetReceived"] = a.BytesReceived.ToString(CultureInfo.InvariantCulture);
            attrs["Srum.NetInterfaces"] = a.Interfaces.Count.ToString(CultureInfo.InvariantCulture);
        }

        var period = a.First is { } f && a.Last is { } l
            ? f == l ? $" {l.ToString("u", Ru)}" : $" с {f.ToString("u", Ru)} по {l.ToString("u", Ru)}"
            : string.Empty;
        var traffic = a.NetworkSamples > 0 ? $"; по сети отправлено {Bytes(a.BytesSent)}, получено {Bytes(a.BytesReceived)}" : string.Empty;
        return new Evidence
        {
            EvidenceId = context.NewEvidenceId(),
            InvestigationId = context.InvestigationId,
            ModuleId = Id,
            Source = new SourceRef(EvidenceSourceKind.Srum, path, ParserName, ParserVersion),
            Locator = $"{path} AppId={a.AppId} UserId={a.UserId}",
            EventType = ran ? EvidenceEventType.Executed : EvidenceEventType.ExecutedLikely,
            Timestamp = a.Last is { } last ? new EvidenceTimestamp(last, "Srum.LastSample", TimestampPrecision.Seconds) : null,
            Target = new ObjectRef
            {
                RecordedPath = resolved ? resolvedPath : name,
                NormalizedPath = resolved ? PathNormalizer.Normalize(resolvedPath) : null,
                FileName = fileName,
            },
            Confidence = Confidence.Informational,
            Rationale = ran
                ? "SRUM ведёт сама Windows: процессорное время или сетевой трафик программы означают, что она работала в эти часы. Запуск не говорит, что это за программа и зачем её запускали."
                : "SRUM записал программу без процессорного времени и трафика: вероятно, она запускалась, но это слабее записи с использованием ресурсов.",
            CollectionStatus = CollectionStatus.Collected,
            Description = $"SRUM: программа {fileName} работала{period} (часовых записей {a.Samples + a.NetworkSamples}){traffic}" + (user is null ? "." : $"; пользователь {user}."),
            Attributes = attrs,
            CollectedAtUtc = context.Time.GetUtcNow(),
        };
    }

    private static string Bytes(long b) => b switch
    {
        >= 1L << 30 => (b / (double)(1L << 30)).ToString("0.#", Ru) + " ГБ",
        >= 1L << 20 => (b / (double)(1L << 20)).ToString("0.#", Ru) + " МБ",
        >= 1L << 10 => (b / (double)(1L << 10)).ToString("0.#", Ru) + " КБ",
        _ => b.ToString(Ru) + " Б",
    };

    private async Task Coverage(AnalyzerContext context, string path, CollectionStatus status, long items, DateTimeOffset? earliest, DateTimeOffset? latest, List<Limitation> limitations, CancellationToken ct) =>
        await context.Writer.AddCoverageAsync(new SourceCoverage
        {
            InvestigationId = context.InvestigationId,
            ModuleId = Id,
            Source = EvidenceSourceKind.Srum,
            Scope = path,
            Status = status,
            ItemsRead = items,
            EarliestUtc = earliest,
            LatestUtc = latest,
            Limitations = limitations,
        }, ct).ConfigureAwait(false);
}
