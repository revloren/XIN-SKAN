using System.Globalization;
using XINSkan.CloudFormats;
using XINSkan.Core.IO;
using XINSkan.Core.Permissions;
using XINSkan.Core.Pipeline;
using XINSkan.Models;

namespace XINSkan.Analyzers.Cloud;

/// <summary>
/// Cloud Trace, part 2 (TZ section 13): local metadata of Telegram Desktop and Google Drive for desktop, only with
/// the owner's consent to read cloud client metadata. Never signs in anywhere. Telegram's tdata folder (sessions,
/// keys, messages) is not opened: only whether it exists and the files in Telegram's default download folder.
/// Google Drive: names of archives and executables in the account's metadata database (DriveFS items table, as
/// read by the open-source DriveFS Sleuth), with their folder path in the Drive.
/// </summary>
public sealed class CloudClientsAnalyzer(CloudOptions options, IDirectoryLister lister, IFileSource files) : IAnalyzer
{
    public const string ModuleId = "cloud-clients";
    private const string ParserName = "xinskan-cloud";
    private const string ParserVersion = "1";

    internal const string TelegramData = @"AppData\Roaming\Telegram Desktop";
    internal const string TelegramDownloads = @"Downloads\Telegram Desktop";
    internal const string DriveFs = @"AppData\Local\Google\DriveFS";

    public string Id => ModuleId;

    public string DisplayName => "Облачные клиенты";

    public AnalyzerRequirements Requirements { get; } = new() { RequiredConsents = [Consent.CloudClientMetadata], OptionalCapabilities = [Capability.OtherUserProfiles] };

    public async Task RunAsync(AnalyzerContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var limitations = new List<Limitation>
        {
            new("CLOUD.NO_ACCOUNTS", "Вход в аккаунты не выполняется; читаются только локальные файлы клиентов."),
            new("TELEGRAM.TDATA", "Папка tdata Telegram Desktop не открывается (там ключи сессий и переписка). Поэтому неизвестна папка загрузок, если пользователь её сменил, — проверяется папка по умолчанию «Загрузки\\Telegram Desktop»."),
            new("TELEGRAM.MANUAL", "Файл в папке загрузок Telegram мог быть положен туда и вручную; время — создание файла в этой папке."),
            new("DRIVE.METADATA", "Google Drive: имена файлов аккаунта из локальной базы клиента; это не значит, что файл был на этом компьютере или запускался."),
        };

        var (profiles, skippedUsers) = CloudCommon.Profiles(options, lister, context.Permissions.Has(Capability.OtherUserProfiles));
        long recorded = 0, seen = 0;
        var failed = new List<string>();
        foreach (var profile in profiles)
        {
            cancellationToken.ThrowIfCancellationRequested();
            foreach (var e in Telegram(context, profile))
            {
                await context.Writer.AddEvidenceAsync(e, cancellationToken).ConfigureAwait(false);
                recorded++;
            }

            foreach (var account in CloudCommon.List(lister, CloudCommon.Combine(profile, DriveFs)).Where(e => e.IsDirectory && !e.IsReparsePoint))
            {
                var path = CloudCommon.Combine(account.FullPath, "metadata_sqlite_db");
                try
                {
                    var db = CloudCommon.Database(files, path, options.MaxDatabaseBytes);
                    if (db is null)
                    {
                        continue;
                    }

                    foreach (var (e, total) in Drive(context, account.Name, path, db))
                    {
                        seen = Math.Max(seen, total);
                        if (e is not null)
                        {
                            await context.Writer.AddEvidenceAsync(e, cancellationToken).ConfigureAwait(false);
                            recorded++;
                        }
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
                {
                    failed.Add($"Google Drive ({path}): {ex.Message}");
                    await context.Writer.AddErrorAsync(new ModuleError($"База Google Drive не прочитана: {ex.Message}", ex.GetType().Name, path), cancellationToken).ConfigureAwait(false);
                }
            }
        }

        if (skippedUsers > 0)
        {
            limitations.Add(new Limitation("CLOUD.OTHER_USERS", $"Профили других пользователей ({skippedUsers}) не прочитаны: нет разрешения на чужие профили."));
        }

        if (failed.Count > 0)
        {
            limitations.Add(new Limitation("CLOUD.UNREADABLE", "Не прочитаны: " + string.Join("; ", failed.Take(10))));
        }

        await context.Writer.AddCoverageAsync(new SourceCoverage
        {
            InvestigationId = context.InvestigationId,
            ModuleId = Id,
            Source = EvidenceSourceKind.CloudClient,
            Scope = "Telegram Desktop (наличие и папка загрузок по умолчанию), Google Drive для компьютеров (локальная база метаданных)",
            Status = failed.Count > 0 || skippedUsers > 0 ? CollectionStatus.Partial : CollectionStatus.Collected,
            ItemsRead = recorded + seen,
            Limitations = limitations,
        }, cancellationToken).ConfigureAwait(false);
        context.Progress.Report(new ModuleProgress(Id, ModuleState.Running, $"Облачные клиенты: записей {recorded}."));
    }

    private IEnumerable<Evidence> Telegram(AnalyzerContext context, string profile)
    {
        var data = CloudCommon.Combine(profile, TelegramData);
        var installed = lister.DirectoryExists(data);
        if (installed)
        {
            var tdata = CloudCommon.Combine(data, "tdata");
            var hasData = lister.DirectoryExists(tdata);
            yield return Make(context, data, data, "Telegram Desktop", EvidenceEventType.Observed, null, Confidence.Informational,
                "Папка данных Telegram Desktop в профиле: клиент установлен и запускался у этого пользователя. Содержимое tdata не читается.",
                $"Telegram Desktop: папка данных {data}" + (hasData ? " (с tdata)." : " (без tdata)."),
                new Dictionary<string, string>(StringComparer.Ordinal) { ["Cloud.Client"] = "Telegram Desktop", ["Telegram.TData"] = hasData ? "есть" : "нет" });
        }

        var downloads = CloudCommon.Combine(profile, TelegramDownloads);
        foreach (var f in CloudCommon.List(lister, downloads).Where(e => !e.IsDirectory && CloudCommon.IsRelevant(e.Name)).OrderBy(e => e.Name, StringComparer.Ordinal))
        {
            var created = new DateTimeOffset(DateTime.SpecifyKind(f.CreationTimeUtc, DateTimeKind.Utc));
            yield return Make(context, downloads, f.FullPath, f.Name, EvidenceEventType.Downloaded,
                new EvidenceTimestamp(created, "FileSystem.CreationTime", TimestampPrecision.HundredNanoseconds), Confidence.Informational,
                "Файл в папке, куда Telegram Desktop по умолчанию сохраняет полученные файлы. Скорее всего он сохранён из Telegram, но мог быть положен туда и вручную; время — создание файла (его можно изменить).",
                $"Telegram Desktop: {f.Name} в папке загрузок Telegram ({f.Length.ToString("N0", CultureInfo.GetCultureInfo("ru-RU"))} байт)" + (installed ? "." : "; самого клиента в профиле нет."),
                new Dictionary<string, string>(StringComparer.Ordinal)
                {
                    ["Cloud.Client"] = "Telegram Desktop",
                    ["Telegram.Folder"] = "default",
                    ["File.Size"] = f.Length.ToString(CultureInfo.InvariantCulture),
                });
        }
    }

    /// <summary>Relevant files of one Drive account; each yield also carries how many items were seen.</summary>
    private IEnumerable<(Evidence? Record, long Seen)> Drive(AnalyzerContext context, string account, string path, SqliteFile db)
    {
        if (!db.HasTable("items"))
        {
            yield break;
        }

        var items = new Dictionary<long, (string Title, bool Folder)>();
        var relevant = new List<SqliteRow>();
        foreach (var r in db.Rows("items"))
        {
            if (r["stable_id"].AsInt64 is not { } id || r["local_title"].Text is not { } title)
            {
                continue;
            }

            var folder = r["is_folder"].AsInt64 == 1;
            items[id] = (title, folder);
            if (!folder && CloudCommon.IsRelevant(title))
            {
                relevant.Add(r);
            }
        }

        var parents = new Dictionary<long, long>();
        foreach (var p in db.Rows("stable_parents"))
        {
            if (p["item_stable_id"].AsInt64 is { } child && p["parent_stable_id"].AsInt64 is { } parent)
            {
                parents.TryAdd(child, parent);
            }
        }

        foreach (var r in relevant)
        {
            var id = r["stable_id"].AsInt64!.Value;
            var title = items[id].Title;
            var drivePath = DrivePath(id, items, parents);
            var modified = Millis(r["modified_date"].AsInt64);
            var viewed = Millis(r["viewed_by_me_date"].AsInt64);
            var trashed = r["trashed"].AsInt64 == 1;
            var attrs = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["Cloud.Client"] = "Google Drive",
                ["Drive.Account"] = account,
                ["Drive.Path"] = drivePath,
                ["Drive.Trashed"] = trashed ? "да" : "нет",
            };
            Put(attrs, "Drive.Owner", r["is_owner"].AsInt64 switch { 1 => "да", 0 => "нет", _ => null });
            Put(attrs, "File.Size", r["file_size"].AsInt64?.ToString(CultureInfo.InvariantCulture));
            Put(attrs, "Drive.Mime", r["mime_type"].Text);
            Put(attrs, "Drive.Viewed", viewed?.ToString("O", CultureInfo.InvariantCulture));
            var limitations = db.Problems.Count == 0 ? new List<Limitation>() : [new Limitation("SQLITE.PARTIAL", "База прочитана не полностью: " + string.Join("; ", db.Problems.Take(3)))];
            yield return (Make(context, path, null, title, EvidenceEventType.Existed,
                modified is { } m ? new EvidenceTimestamp(m, "DriveFS.modified_date", TimestampPrecision.Milliseconds) : null, Confidence.Informational,
                "Файл есть в аккаунте Google Drive, подключённом на этом компьютере (локальная база клиента). Это не значит, что он скачивался на компьютер или запускался.",
                $"Google Drive ({account}): {drivePath}" + (trashed ? " — в корзине Drive" : string.Empty) + (viewed is null ? "." : $"; открывался владельцем аккаунта {viewed.Value.ToString("u", CultureInfo.InvariantCulture)}."),
                attrs, limitations, $"{path} → items #{r.RowId}"), items.Count);
        }
    }

    internal static string DrivePath(long id, IReadOnlyDictionary<long, (string Title, bool Folder)> items, IReadOnlyDictionary<long, long> parents)
    {
        var parts = new List<string>();
        var seen = new HashSet<long>();
        for (var cur = id; seen.Add(cur) && parts.Count < 64; )
        {
            parts.Add(items.TryGetValue(cur, out var it) ? it.Title : "?");
            if (!parents.TryGetValue(cur, out var parent))
            {
                break;
            }

            cur = parent;
        }

        parts.Reverse();
        return string.Join("\\", parts);
    }

    private static DateTimeOffset? Millis(long? ms) => ms is > 0 and < 32_503_680_000_000 ? DateTimeOffset.FromUnixTimeMilliseconds(ms.Value) : null;

    private Evidence Make(AnalyzerContext context, string artifact, string? target, string name, EvidenceEventType type, EvidenceTimestamp? time, Confidence confidence,
        string rationale, string description, Dictionary<string, string> attrs, List<Limitation>? limitations = null, string? locator = null) => new()
    {
        EvidenceId = context.NewEvidenceId(),
        InvestigationId = context.InvestigationId,
        ModuleId = Id,
        Source = new SourceRef(EvidenceSourceKind.CloudClient, artifact, ParserName, ParserVersion),
        Locator = locator ?? target ?? artifact,
        EventType = type,
        Timestamp = time,
        Target = new ObjectRef
        {
            RecordedPath = target,
            NormalizedPath = CloudCommon.Normalized(target),
            FileName = name,
        },
        Confidence = confidence,
        Rationale = rationale,
        CollectionStatus = limitations is { Count: > 0 } ? CollectionStatus.Partial : CollectionStatus.Collected,
        Description = description,
        Limitations = limitations ?? [],
        Attributes = attrs,
        CollectedAtUtc = context.Time.GetUtcNow(),
    };

    private static void Put(Dictionary<string, string> attrs, string key, string? value)
    {
        if (!string.IsNullOrEmpty(value))
        {
            attrs[key] = value;
        }
    }
}
