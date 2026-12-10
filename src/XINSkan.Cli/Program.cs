using System.Diagnostics;
using System.Globalization;
using System.Reflection;
using System.Runtime.Versioning;
using System.Text;
using XINSkan.Analyzers.FileHunter;
using XINSkan.Core.Permissions;
using XINSkan.Core.Pipeline;
using XINSkan.Investigation;
using XINSkan.Models;
using XINSkan.Platform.Windows.IO;
using XINSkan.Security;
using XINSkan.Storage;

namespace XINSkan.Cli;

/// <summary>
/// xinskan investigate --output &lt;folder&gt; [--extra &lt;folder&gt;]... [--operator &lt;name&gt;] [--network-consent &lt;owner&gt; [--network-seconds N]]
/// xinskan verify &lt;investigation folder&gt;
/// xinskan report &lt;investigation folder&gt; [--output &lt;folder&gt;]
/// Exit codes: 0 done, 1 done with module errors or skipped modules, 2 failed or broken, 3 cancelled, 64 usage.
/// </summary>
internal static class Program
{
    private const int Ok = 0;
    private const int Partial = 1;
    private const int Failed = 2;
    private const int Cancelled = 3;
    private const int Usage = 64;

    private static readonly CultureInfo Ru = CultureInfo.GetCultureInfo("ru-RU");

    private static async Task<int> Main(string[] args)
    {
        Console.OutputEncoding = Encoding.UTF8;
        if (!OperatingSystem.IsWindows())
        {
            Console.Error.WriteLine("XIN SKAN работает только в Windows 10/11.");
            return Failed;
        }

        return args switch
        {
            ["investigate", .. var rest] => await InvestigateAsync(rest).ConfigureAwait(false),
            ["verify", var folder] => Verify(folder),
            ["report", var folder] => Report(folder, null),
            ["report", var folder, "--output", var into] => Report(folder, into),
            ["signatures"] => Signatures(null),
            ["signatures", var update] => Signatures(update),
            _ => PrintUsage(),
        };
    }

    private static int PrintUsage()
    {
        Console.Error.WriteLine("""
            Использование:
              xinskan investigate --output <папка> [--extra <папка>]... [--operator <имя>]
                                  [--network-consent <кто разрешил> [--network-seconds <секунд, 2–600>]]
                                  [--downloads-consent <кто разрешил>] [--cloud-consent <кто разрешил>]
                                  [--archive-consent <кто разрешил>]
                                  [--export <папка> ... --export-by <кто передал>]
                  Новая проверка. Результаты записываются в новую подпапку <папка>; исследуемые данные не изменяются.
                  Сетевые соединения наблюдаются только с согласия владельца компьютера (--network-consent):
                  какие программы с какими адресами соединены; содержимое не читается.
                  --downloads-consent: история загрузок браузеров (только загрузки, без посещённых страниц).
                  --cloud-consent: локальные данные Telegram Desktop и Google Drive (без входа в аккаунты и переписки).
                  --archive-consent: к отчётам будет приложен архив материалов проверки (materials.zip).
                  --export: папка с экспортом, который владелец передал добровольно (экспорт Telegram Desktop,
                  Google Takeout, папка файлов); можно несколько. --export-by: кто передал (обязательно).
              xinskan report <папка проверки> [--output <папка>]
                  Отчёты для администрации и для эксперта (HTML, PDF и JSON) в новой папке рядом с проверками
                  (или в <папка>), архив материалов — если владелец дал на него согласие при проверке.
                  Папка проверки не меняется; прежние отчёты не перезаписываются.
              xinskan verify <папка проверки>
                  Проверяет манифест, цепочку журнала аудита и базу сохранённой проверки.
              xinskan signatures [<папка обновления>]
                  Показывает базу сигнатур, которая будет использована, и проверяет подписанное обновление.
            """);
        return Usage;
    }

    [SupportedOSPlatform("windows")]
    private static async Task<int> InvestigateAsync(string[] args)
    {
        string? output = null;
        string? @operator = null;
        string? networkOwner = null;
        string? downloadsOwner = null;
        string? cloudOwner = null;
        string? archiveOwner = null;
        string? exportBy = null;
        var exports = new List<string>();
        var networkSeconds = 30;
        var extra = new List<string>();
        for (var i = 0; i < args.Length; i++)
        {
            var hasValue = i + 1 < args.Length;
            switch (args[i])
            {
                case "--output" when hasValue:
                    output = args[++i];
                    break;
                case "--extra" when hasValue:
                    extra.Add(args[++i]);
                    break;
                case "--operator" when hasValue:
                    @operator = args[++i];
                    break;
                case "--network-consent" when hasValue && !string.IsNullOrWhiteSpace(args[i + 1]):
                    networkOwner = args[++i].Trim();
                    break;
                case "--downloads-consent" when hasValue && !string.IsNullOrWhiteSpace(args[i + 1]):
                    downloadsOwner = args[++i].Trim();
                    break;
                case "--cloud-consent" when hasValue && !string.IsNullOrWhiteSpace(args[i + 1]):
                    cloudOwner = args[++i].Trim();
                    break;
                case "--export" when hasValue && !string.IsNullOrWhiteSpace(args[i + 1]):
                    exports.Add(args[++i]);
                    break;
                case "--export-by" when hasValue && !string.IsNullOrWhiteSpace(args[i + 1]):
                    exportBy = args[++i].Trim();
                    break;
                case "--archive-consent" when hasValue && !string.IsNullOrWhiteSpace(args[i + 1]):
                    archiveOwner = args[++i].Trim();
                    break;
                case "--network-seconds" when hasValue && int.TryParse(args[i + 1], NumberStyles.None, CultureInfo.InvariantCulture, out var seconds) && seconds is >= 2 and <= 600:
                    networkSeconds = seconds;
                    i++;
                    break;
                default:
                    Console.Error.WriteLine($"Непонятный аргумент: {args[i]}");
                    return PrintUsage();
            }
        }

        if (string.IsNullOrWhiteSpace(output))
        {
            Console.Error.WriteLine("Укажите папку для результатов: --output <папка>.");
            return PrintUsage();
        }

        if (exports.Count > 0 && exportBy is null)
        {
            Console.Error.WriteLine("Укажите, кто передал экспорт: --export-by <кто передал>. Без этого экспорт не читается.");
            return PrintUsage();
        }

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            Console.Error.WriteLine("Отмена… Уже собранные записи будут сохранены.");
            cts.Cancel();
        };

        var version = typeof(Program).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "unknown";
        var service = new InvestigationService(
            PlatformServices.ForWindows(),
            (sink, info) => InvestigationStore.Create(sink, info, TimeProvider.System),
            TimeProvider.System,
            version);

        var request = new InvestigationRequest
        {
            OutputRoot = output,
            FileHunter = FileHunterOptions.ForCurrentSystem(extra),
            Operator = @operator,
            Consents =
            [
                .. networkOwner is null ? [] : new[] { (Consent.NetworkMonitoring, networkOwner, $"Разрешено наблюдать сетевые соединения в течение {networkSeconds} с: программы, адреса и порты, без содержимого.") },
                .. downloadsOwner is null ? [] : new[] { (Consent.BrowserDownloadHistory, downloadsOwner, "Разрешено прочитать историю загрузок браузеров: только записи о загрузках, без посещённых страниц, cookies и паролей.") },
                .. cloudOwner is null ? [] : new[] { (Consent.CloudClientMetadata, cloudOwner, "Разрешено прочитать локальные данные Telegram Desktop и Google Drive: без входа в аккаунты, ключей сессий и переписки.") },
                .. archiveOwner is null ? [] : new[] { (Consent.EvidenceArchive, archiveOwner, "Разрешено приложить к отчётам архив материалов проверки: база записей, журнал аудита и манифест XIN SKAN.") },
                .. exportBy is null || exports.Count == 0 ? [] : new[] { (Consent.VoluntaryExport, exportBy, $"Владелец добровольно передал экспорт для проверки: {string.Join("; ", exports)}. Из экспорта Telegram читаются только вложения, без текста сообщений.") },
            ],
            Network = new XINSkan.Analyzers.Network.NetworkOptions { Samples = Math.Max(1, networkSeconds / 2), Interval = TimeSpan.FromSeconds(2) },
            ExportFolders = exports,
        };

        var location = OutputLocationPolicy.Assess(output, InvestigationService.InvestigatedVolumes(request.FileHunter));
        if (location.OnInvestigatedVolume)
        {
            Console.Error.WriteLine("Внимание: результаты будут записаны на исследуемый диск. Новые файлы могут занять место остатков удалённых файлов и появятся в журнале изменений. По возможности используйте внешний диск.");
        }

        var watch = Stopwatch.StartNew();
        var progress = new ConsoleProgress();
        InvestigationOutcome outcome;
        try
        {
            outcome = await service.RunAsync(request, progress, cts.Token).ConfigureAwait(false);
        }
        catch (InvestigationSinkException ex)
        {
            Console.Error.WriteLine($"Проверка остановлена: не удалось сохранить записи ({ex.InnerException?.Message ?? ex.Message}). Папка оставлена без манифеста и отмечена как незакрытая.");
            return Failed;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine($"Не удалось создать папку проверки: {ex.Message}");
            return Failed;
        }

        Console.WriteLine();
        Console.WriteLine($"Проверка {outcome.InvestigationId}");
        Console.WriteLine($"  Папка:        {outcome.Folder}");
        Console.WriteLine($"  Записей:      {outcome.EvidenceWritten.ToString("N0", Ru)}");
        Console.WriteLine($"  Длительность: {watch.Elapsed.TotalSeconds.ToString("F1", Ru)} с");
        Console.WriteLine($"  Манифест:     SHA-256 {outcome.ManifestSha256}");
        foreach (var m in outcome.Run.Modules)
        {
            Console.WriteLine($"  Модуль {m.ModuleId}: {m.State}; записей {m.EvidenceCount}, покрытие {m.CoverageCount}, ошибок {m.Errors.Count}{(m.Reason is null ? string.Empty : "; " + m.Reason)}");
        }

        Console.WriteLine($"  Корреляция:   объектов {outcome.Correlation.Objects.Count.ToString("N0", Ru)}, находок {outcome.Correlation.Findings.Count.ToString("N0", Ru)}");
        if (outcome.Correlation.Database is { } usedDb)
        {
            Console.WriteLine($"  База сигнатур: {usedDb.Version} ({usedDb.Origin}); {string.Join(" ", usedDb.Problems)}");
        }
        PrintFindings(outcome.Correlation.Findings);

        foreach (var c in outcome.Permissions.Capabilities.Where(c => !c.Available).OrderBy(c => c.Capability))
        {
            Console.WriteLine($"  Недоступно: {c.Capability} — {c.Reason}");
        }

        if (outcome.SelfCheck.Count > 0)
        {
            Console.Error.WriteLine("Самопроверка манифеста не прошла: " + string.Join("; ", outcome.SelfCheck.Select(p => $"{p.Path}: {p.Problem}")));
            return Failed;
        }

        if (outcome.Run.Cancelled)
        {
            return Cancelled;
        }

        return outcome.Run.Modules.All(m => m.State == ModuleState.Completed) ? Ok : Partial;
    }

    [SupportedOSPlatform("windows")]
    private static int Report(string folder, string? into)
    {
        var full = Path.GetFullPath(folder);
        var root = into ?? Path.GetDirectoryName(full.TrimEnd('\\', '/')) ?? full;
        try
        {
            var data = XINSkan.Storage.ReportSource.Load(full, ReadOnlyFile.OpenRead);
            if (!data.ManifestPresent)
            {
                Console.Error.WriteLine("Внимание: папка проверки не закрыта манифестом (проверка не завершилась). Это будет указано в отчётах.");
            }

            var version = typeof(Program).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "unknown";
            var options = new XINSkan.Reporting.ReportOptions
            {
                PdfFont = XINSkan.Reporting.ReportFonts.FindSystemFont(ReadOnlyFile.OpenRead),
                OpenInvestigationFile = ReadOnlyFile.OpenRead,
            };
            var outcome = XINSkan.Reporting.ReportWriter.Write(root, data, TimeProvider.System, version, options);
            Console.WriteLine($"Отчёты записаны в {outcome.Folder}:");
            foreach (var f in outcome.Files)
            {
                Console.WriteLine("  " + Path.GetFileName(f));
            }

            foreach (var note in outcome.Notes)
            {
                Console.WriteLine(note);
            }

            Console.WriteLine($"Манифест отчётов: SHA-256 {outcome.ManifestSha256}. Папка проверки не изменялась.");
            return data.ManifestPresent && data.Integrity.Count == 0 && data.Audit?.Intact == true ? Ok : Partial;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or Microsoft.Data.Sqlite.SqliteException or FormatException)
        {
            Console.Error.WriteLine($"Отчёт не составлен: {ex.Message}");
            return Failed;
        }
    }

    [SupportedOSPlatform("windows")]
    private static int Verify(string folder)
    {
        var broken = false;

        var manifest = IntegrityManifest.Verify(folder);
        Console.WriteLine(manifest.Count == 0 ? "Манифест: все файлы совпадают." : "Манифест: расхождения:");
        foreach (var p in manifest)
        {
            Console.WriteLine($"  {p.Path}: {p.Problem}");
            broken = true;
        }

        try
        {
            using var audit = ReadOnlyFile.OpenRead(Path.Combine(folder, InvestigationService.AuditFileName));
            var v = AuditLogger.Verify(audit);
            Console.WriteLine(v.Intact
                ? $"Журнал аудита: цепочка цела, записей {v.Entries.ToString("N0", Ru)}."
                : $"Журнал аудита: цепочка нарушена на записи {v.FirstBrokenSequence}: {v.Problem}");
            broken |= !v.Intact;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Console.WriteLine($"Журнал аудита не прочитан: {ex.Message}");
            broken = true;
        }

        try
        {
            using var reader = InvestigationReader.Open(Path.Combine(folder, InvestigationStore.DatabaseFileName));
            var info = reader.ReadInfo();
            Console.WriteLine($"База: проверка {info.InvestigationId} от {info.StartedUtc.ToLocalTime().ToString("g", Ru)}, записей {reader.CountEvidence().ToString("N0", Ru)}.");
            foreach (var m in reader.ReadModuleResults())
            {
                var took = m.FinishedUtc - m.StartedUtc;
                Console.WriteLine($"  Модуль {m.ModuleId}: {m.State}; записей {m.EvidenceCount}{(took is { } t ? $", {t.TotalSeconds.ToString("F1", Ru)} с" : string.Empty)}");
            }

            PrintSummary(reader.ReadEvidence().ToList());
            if (reader.ReadSignatureDatabase() is { } sigdb)
            {
                Console.WriteLine($"  База сигнатур: {sigdb.Version} ({sigdb.Origin}), записей {sigdb.Clients}, проверенных {sigdb.VerifiedClients}, хешей {sigdb.Hashes}.");
            }

            if (reader.ReadCorrelationRun() is { } run)
            {
                Console.WriteLine($"  Корреляция: прочитано записей {run.EvidenceRead.ToString("N0", Ru)}, объектов {run.Objects.ToString("N0", Ru)}, находок {run.Findings.ToString("N0", Ru)}.");
                PrintFindings(reader.ReadFindings());
                foreach (var l in run.Limitations)
                {
                    Console.WriteLine($"    ограничение {l.Code}: {l.Text}");
                }
            }
            else
            {
                Console.WriteLine("  Корреляция: в этой базе её нет (схема 1 или проверка прервана до неё).");
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or Microsoft.Data.Sqlite.SqliteException or FormatException)
        {
            Console.WriteLine($"База не прочитана: {ex.Message}");
            broken = true;
        }

        return broken ? Failed : Ok;
    }

    /// <summary>What the stored records consist of: a quick check that the selection is sensible on a real machine.</summary>
    private static void PrintSummary(List<Evidence> evidence)
    {
        void Group(string title, Func<Evidence, string> key, int top = 8)
        {
            var groups = evidence.GroupBy(key).OrderByDescending(g => g.Count()).Take(top);
            Console.WriteLine($"  {title}: " + string.Join(", ", groups.Select(g => $"{g.Key} {g.Count().ToString("N0", Ru)}")));
        }

        static string Attr(Evidence e, string name) => e.Attributes.TryGetValue(name, out var v) ? v : "—";

        Group("По модулям и событиям", e => $"{e.ModuleId}/{e.EventType}");
        Group("По причине отбора", e => Attr(e, "Selection"));
        Group("По содержимому", e => Attr(e, "Content"));
        Group("Подпись (только PE)", e => Attr(e, "Signature"));
        Group("Уверенность", e => e.Confidence.ToString());
        Group("Расхождение времени MFT", e => Attr(e, "Mft.TimeAnomaly"));
        Group("Ограничения", e => e.Limitations.Count == 0 ? "нет" : string.Join("+", e.Limitations.Select(l => l.Code).Where(c => c != "FS.SI_TIMES").DefaultIfEmpty("только FS.SI_TIMES")));
        foreach (var g in evidence.Where(e => e.EventType == EvidenceEventType.Deleted).GroupBy(e => e.ModuleId))
        {
            // Most recent first; records without a time (MFT) after them.
            foreach (var e in g.OrderByDescending(e => e.Timestamp?.ValueUtc ?? DateTimeOffset.MinValue).Take(15))
            {
                Console.WriteLine($"    удалено ({g.Key}): {e.Target.RecordedPath}");
            }
        }

        foreach (var g in evidence.Where(e => e.EventType is EvidenceEventType.Executed or EvidenceEventType.Loaded).GroupBy(e => e.ModuleId))
        {
            foreach (var e in g.OrderByDescending(e => e.Timestamp?.ValueUtc ?? DateTimeOffset.MinValue).Take(15))
            {
                var at = e.Timestamp is { } t ? t.ValueUtc.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) : "время неизвестно";
                Console.WriteLine($"    {(e.EventType == EvidenceEventType.Loaded ? "загружен" : "запуск")} ({g.Key}, {at}): {e.Target.RecordedPath}");
            }
        }

        Console.WriteLine("  Папки с наибольшим числом записей:");
        foreach (var g in evidence.GroupBy(e => Path.GetDirectoryName(e.Target.RecordedPath ?? string.Empty) ?? string.Empty, StringComparer.OrdinalIgnoreCase)
                     .OrderByDescending(g => g.Count()).Take(8))
        {
            Console.WriteLine($"    {g.Count(),6}  {g.Key}");
        }
    }

    [SupportedOSPlatform("windows")]
    private static int Signatures(string? update)
    {
        var folder = update ?? Path.Combine(AppContext.BaseDirectory, "signatures");
        var loaded = XINSkan.Signatures.DatabaseLoader.Load(folder, path =>
        {
            try
            {
                using var f = WindowsFileSource.Instance.Open(path);
                var b = new byte[f.Content.Length];
                return f.Content.ReadAtLeast(b, b.Length, throwOnEndOfStream: false) == b.Length ? b : null;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return null;
            }
        }, XINSkan.Signatures.TrustedKeys.Default);
        var db = loaded.Database;
        Console.WriteLine($"База сигнатур {db.Manifest.Version} ({(db.Origin == "embedded" ? "встроенная" : db.Origin)}), SHA-256 манифеста {db.ManifestSha256}");
        Console.WriteLine($"  Записей {db.Clients.Count}: проверено по источникам {db.Clients.Count(c => c.Status == "verified")}, из списка заказчика {db.Clients.Count(c => c.Status == "user-list")}, кандидатов {db.Clients.Count(c => c.Status == "candidate")}; хешей {db.Hashes.Count}; функций {db.Features.Count} (подтверждено исходным кодом {db.Features.Count(f => f.Status == "verified")}, сильных признаков {db.Features.Count(f => f.Strength == "strong")}); официальных клиентов Minecraft {db.MojangClients.Count}.");
        Console.WriteLine($"  Доверенных ключей для обновлений: {XINSkan.Signatures.TrustedKeys.Default.Count}.");
        foreach (var n in loaded.Notes.Concat(db.Problems))
        {
            Console.WriteLine("  " + n);
        }

        foreach (var c in db.Manifest.Changelog.TakeLast(3))
        {
            Console.WriteLine($"  {c.Version} ({c.Date}): {string.Join(" ", c.Changes)}");
        }

        return update is not null && db.Origin == "embedded" && loaded.Notes.Count > 0 ? Failed : Ok;
    }

    private static void PrintFindings(IReadOnlyList<Finding> findings)
    {
        foreach (var g in findings.GroupBy(f => (f.RuleId, f.Confidence)).OrderByDescending(g => (int)g.Key.Confidence))
        {
            Console.WriteLine($"    {g.Key.Confidence} {g.Key.RuleId}: {g.Count()}");
            foreach (var f in g.Take(5))
            {
                Console.WriteLine($"      {f.FirstUtc?.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) ?? "время неизвестно"} [{string.Join("+", f.IndependentFamilies)}] {f.Description}");
            }
        }
    }

    /// <summary>
    /// Prints module state changes and at most one progress line every two seconds; the last suppressed line is
    /// printed before the next state change, so a module's final message is never lost.
    /// </summary>
    private sealed class ConsoleProgress : IProgress<ModuleProgress>
    {
        private readonly Lock _gate = new();
        private long _lastTicks;
        private string? _pending;

        public void Report(ModuleProgress value)
        {
            lock (_gate)
            {
                var now = Stopwatch.GetTimestamp();
                var isProgressLine = value.State == ModuleState.Running && value.Message is not null;
                if (isProgressLine && Stopwatch.GetElapsedTime(_lastTicks, now) < TimeSpan.FromSeconds(2))
                {
                    _pending = $"[{value.ModuleId}] {value.Message}";
                    return;
                }

                if (!isProgressLine && _pending is not null)
                {
                    Console.WriteLine(_pending);
                }

                _pending = null;
                _lastTicks = now;
                Console.WriteLine(value.Message is null ? $"[{value.ModuleId}] {value.State}" : $"[{value.ModuleId}] {value.Message}");
            }
        }
    }
}
