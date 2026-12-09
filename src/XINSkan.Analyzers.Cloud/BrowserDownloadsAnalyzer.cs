using System.Globalization;
using XINSkan.CloudFormats;
using XINSkan.Core.IO;
using XINSkan.Core.Permissions;
using XINSkan.Core.Pipeline;
using XINSkan.Models;

namespace XINSkan.Analyzers.Cloud;

/// <summary>
/// Cloud Trace, part 1 (TZ section 13): download histories of Chrome, Edge, Brave, Opera, Opera GX, Yandex, Vivaldi,
/// Chromium and Firefox, only with the owner's consent to read download history. Only download records are read;
/// visited pages, cookies, passwords, form data and sessions are not. Only archives, executables and scripts are
/// recorded; other downloads are counted. URLs are kept without their query string.
/// </summary>
public sealed class BrowserDownloadsAnalyzer(CloudOptions options, IDirectoryLister lister, IFileSource files) : IAnalyzer
{
    public const string ModuleId = "browser-downloads";
    private const string ParserName = "xinskan-sqlite";
    private const string ParserVersion = "1";

    /// <summary>Chromium-based browsers: the folder whose profile subfolders hold "History", relative to the user profile.</summary>
    internal static readonly (string Browser, string Root, bool ProfileIsRoot)[] Chromium =
    [
        ("Chrome", @"AppData\Local\Google\Chrome\User Data", false),
        ("Edge", @"AppData\Local\Microsoft\Edge\User Data", false),
        ("Brave", @"AppData\Local\BraveSoftware\Brave-Browser\User Data", false),
        ("Yandex", @"AppData\Local\Yandex\YandexBrowser\User Data", false),
        ("Vivaldi", @"AppData\Local\Vivaldi\User Data", false),
        ("Chromium", @"AppData\Local\Chromium\User Data", false),
        ("Opera", @"AppData\Roaming\Opera Software\Opera Stable", true),
        ("Opera GX", @"AppData\Roaming\Opera Software\Opera GX Stable", true),
    ];

    internal const string FirefoxProfiles = @"AppData\Roaming\Mozilla\Firefox\Profiles";

    public string Id => ModuleId;

    public string DisplayName => "Загрузки браузеров";

    public AnalyzerRequirements Requirements { get; } = new() { RequiredConsents = [Consent.BrowserDownloadHistory], OptionalCapabilities = [Capability.OtherUserProfiles] };

    public async Task RunAsync(AnalyzerContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var limitations = new List<Limitation>
        {
            new("BROWSER.ONLY_DOWNLOADS", "Прочитаны только записи о загрузках; посещённые страницы, cookies, пароли и формы не читаются."),
            new("BROWSER.RELEVANT_ONLY", "Записаны загрузки архивов, программ и скриптов (.jar, .zip, .exe, .dll …); остальные только посчитаны."),
            new("BROWSER.CLEARED", "Историю загрузок можно очистить в браузере или вести в режиме инкогнито; отсутствие записи не значит, что файл не скачивался."),
            new("BROWSER.QUERY_REMOVED", "Адреса сохранены без параметров после «?»: в подписанных ссылках там бывают ключи доступа."),
        };

        var (profiles, skippedUsers) = CloudCommon.Profiles(options, lister, context.Permissions.Has(Capability.OtherUserProfiles));
        long recorded = 0, other = 0, databases = 0;
        DateTimeOffset? earliest = null, latest = null;
        var failed = new List<string>();
        foreach (var profile in profiles)
        {
            foreach (var (browser, profileName, path, firefox) in Databases(profile))
            {
                cancellationToken.ThrowIfCancellationRequested();
                IReadOnlyList<DownloadEntry> downloads;
                IReadOnlyList<string> problems;
                try
                {
                    var db = CloudCommon.Database(files, path, options.MaxDatabaseBytes);
                    if (db is null)
                    {
                        continue;
                    }

                    downloads = firefox ? DownloadHistory.Firefox(db) : DownloadHistory.Chromium(db);
                    problems = db.Problems;
                    databases++;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
                {
                    failed.Add($"{browser} ({path}): {ex.Message}");
                    await context.Writer.AddErrorAsync(new ModuleError($"История загрузок {browser} не прочитана: {ex.Message}", ex.GetType().Name, path), cancellationToken).ConfigureAwait(false);
                    continue;
                }

                foreach (var d in downloads)
                {
                    var name = LastSegment(d.TargetPath);
                    if (!CloudCommon.IsRelevant(name))
                    {
                        other++;
                        continue;
                    }

                    var when = d.EndUtc ?? d.StartUtc;
                    if (when is { } w)
                    {
                        earliest = earliest is null || w < earliest ? w : earliest;
                        latest = latest is null || w > latest ? w : latest;
                    }

                    await context.Writer.AddEvidenceAsync(Record(context, browser, profileName, path, d, name, problems), cancellationToken).ConfigureAwait(false);
                    recorded++;
                }
            }
        }

        if (skippedUsers > 0)
        {
            limitations.Add(new Limitation("BROWSER.OTHER_USERS", $"Браузеры других пользователей ({skippedUsers}) не прочитаны: нет разрешения на чужие профили."));
        }

        if (failed.Count > 0)
        {
            limitations.Add(new Limitation("BROWSER.UNREADABLE", "Не прочитаны: " + string.Join("; ", failed.Take(10))));
        }

        await context.Writer.AddCoverageAsync(new SourceCoverage
        {
            InvestigationId = context.InvestigationId,
            ModuleId = Id,
            Source = EvidenceSourceKind.Browser,
            Scope = $"История загрузок: {string.Join(", ", Chromium.Select(c => c.Browser))}, Firefox; баз прочитано {databases}",
            Status = databases == 0 && failed.Count > 0 ? CollectionStatus.Failed : failed.Count > 0 || skippedUsers > 0 ? CollectionStatus.Partial : CollectionStatus.Collected,
            ItemsRead = recorded + other,
            EarliestUtc = earliest,
            LatestUtc = latest,
            Limitations = limitations,
        }, cancellationToken).ConfigureAwait(false);
        context.Progress.Report(new ModuleProgress(Id, ModuleState.Running, $"Баз истории {databases}: записано загрузок {recorded}, прочих {other}."));
    }

    /// <summary>History databases under one user profile: browser, profile folder name, path, whether Firefox.</summary>
    internal IEnumerable<(string Browser, string Profile, string Path, bool Firefox)> Databases(string userProfile)
    {
        foreach (var (browser, root, profileIsRoot) in Chromium)
        {
            var dir = CloudCommon.Combine(userProfile, root);
            if (profileIsRoot)
            {
                if (CloudCommon.List(lister, dir).Any(e => !e.IsDirectory && e.Name == "History"))
                {
                    yield return (browser, LastSegment(dir), CloudCommon.Combine(dir, "History"), false);
                }

                continue;
            }

            foreach (var p in CloudCommon.List(lister, dir).Where(e => e.IsDirectory && !e.IsReparsePoint).OrderBy(e => e.Name, StringComparer.OrdinalIgnoreCase))
            {
                if (CloudCommon.List(lister, p.FullPath).Any(e => !e.IsDirectory && e.Name == "History"))
                {
                    yield return (browser, p.Name, CloudCommon.Combine(p.FullPath, "History"), false);
                }
            }
        }

        var ff = CloudCommon.Combine(userProfile, FirefoxProfiles);
        foreach (var p in CloudCommon.List(lister, ff).Where(e => e.IsDirectory && !e.IsReparsePoint).OrderBy(e => e.Name, StringComparer.OrdinalIgnoreCase))
        {
            if (CloudCommon.List(lister, p.FullPath).Any(e => !e.IsDirectory && e.Name == "places.sqlite"))
            {
                yield return ("Firefox", p.Name, CloudCommon.Combine(p.FullPath, "places.sqlite"), true);
            }
        }
    }

    private Evidence Record(AnalyzerContext context, string browser, string profile, string database, DownloadEntry d, string name, IReadOnlyList<string> problems)
    {
        var (url, trimmed) = CloudCommon.Clean(d.Url);
        var (first, _) = CloudCommon.Clean(d.FirstUrl);
        var (tab, _) = CloudCommon.Clean(d.TabUrl);
        var (referrer, _) = CloudCommon.Clean(d.Referrer);
        var attrs = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["Browser"] = browser,
            ["Browser.Profile"] = profile,
            ["Download.State"] = d.State,
        };
        Put(attrs, "Download.Url", url);
        Put(attrs, "Download.Host", url is not null && Uri.TryCreate(url, UriKind.Absolute, out var u) ? u.Host : null);
        Put(attrs, "Download.FirstUrl", first);
        Put(attrs, "Download.TabUrl", tab);
        Put(attrs, "Download.Referrer", referrer);
        Put(attrs, "Download.QueryRemoved", trimmed ? "да" : null);
        Put(attrs, "Download.Danger", d.Danger);
        Put(attrs, "Download.Opened", d.Opened switch { true => "да", false => "нет", null => null });
        Put(attrs, "Download.LastOpened", d.LastOpenedUtc?.ToString("O", CultureInfo.InvariantCulture));
        Put(attrs, "Download.Start", d.StartUtc?.ToString("O", CultureInfo.InvariantCulture));
        Put(attrs, "Download.End", d.EndUtc?.ToString("O", CultureInfo.InvariantCulture));
        Put(attrs, "Download.Received", d.ReceivedBytes?.ToString(CultureInfo.InvariantCulture));
        Put(attrs, "Download.Total", d.TotalBytes?.ToString(CultureInfo.InvariantCulture));
        Put(attrs, "Download.Mime", d.MimeType);
        if (CloudCommon.InMinecraft(d.TargetPath))
        {
            attrs["MinecraftRoot"] = d.TargetPath;
        }

        var limitations = problems.Count == 0
            ? new List<Limitation>()
            : [new Limitation("SQLITE.PARTIAL", "База прочитана не полностью: " + string.Join("; ", problems.Take(3)))];
        var danger = d.Danger is not null;
        var time = d.EndUtc is { } end
            ? new EvidenceTimestamp(end, browser == "Firefox" ? "Firefox.endTime" : "Chromium.end_time", TimestampPrecision.Milliseconds)
            : d.StartUtc is { } start ? new EvidenceTimestamp(start, browser == "Firefox" ? "Firefox.dateAdded" : "Chromium.start_time", TimestampPrecision.Milliseconds) : null;
        return new Evidence
        {
            EvidenceId = context.NewEvidenceId(),
            InvestigationId = context.InvestigationId,
            ModuleId = Id,
            Source = new SourceRef(EvidenceSourceKind.Browser, database, ParserName, ParserVersion),
            Locator = $"{database} → {(browser == "Firefox" ? "moz_annos" : "downloads")} #{d.RowId}",
            EventType = EvidenceEventType.Downloaded,
            Timestamp = time,
            Target = new ObjectRef
            {
                RecordedPath = d.TargetPath,
                NormalizedPath = CloudCommon.Normalized(d.TargetPath),
                FileName = name,
            },
            Confidence = danger ? Confidence.Low : Confidence.Informational,
            Rationale = danger
                ? $"Браузер сам отметил загрузку как небезопасную ({d.Danger}). Это его классификация, а не вывод: так отмечают и редкие безобидные файлы."
                : "Запись истории загрузок браузера: файл с этим именем скачивался по указанному адресу. Сам файл мог быть потом переименован, перемещён или удалён; что в нём — запись не говорит.",
            CollectionStatus = limitations.Count == 0 ? CollectionStatus.Collected : CollectionStatus.Partial,
            Description = $"{browser} ({profile}): {name} — загрузка {d.State}" + (url is null ? string.Empty : $" с {url}")
                          + (d.Opened == true ? ", файл открывался из браузера" : string.Empty) + ".",
            Limitations = limitations,
            Attributes = attrs,
            CollectedAtUtc = context.Time.GetUtcNow(),
        };
    }

    internal static string LastSegment(string path)
    {
        var t = path.TrimEnd('\\', '/');
        var i = t.LastIndexOfAny(['\\', '/']);
        return i < 0 ? t : t[(i + 1)..];
    }

    private static void Put(Dictionary<string, string> attrs, string key, string? value)
    {
        if (!string.IsNullOrEmpty(value))
        {
            attrs[key] = value;
        }
    }
}
