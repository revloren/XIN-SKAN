using System.Globalization;
using XINSkan.Core.Pipeline;
using XINSkan.Models;

namespace XINSkan.Reporting;

/// <summary>Words the reports use, in one place so both formats say the same thing.</summary>
internal static class ReportText
{
    public static readonly CultureInfo Ru = CultureInfo.GetCultureInfo("ru-RU");

    public const string NoVerdict =
        "XIN SKAN не выносит решения о нарушении. Отчёт перечисляет найденные следы и то, насколько они надёжны; вывод делает человек, "
        + "который знает правила сервера и может выслушать игрока. Ни одна находка сама по себе не доказывает использование чита.";

    public static string Level(Confidence c) => c switch
    {
        Confidence.Informational => "Сведения",
        Confidence.Low => "Low — косвенный признак",
        Confidence.Medium => "Medium — подтверждено двумя независимыми источниками или прямым опознанием",
        Confidence.High => "High — опознанный клиент и следы его использования из трёх независимых источников",
        _ => "Неопределённо",
    };

    public static string Short(Confidence c) => c switch
    {
        Confidence.Informational => "Сведения",
        Confidence.Low => "Low",
        Confidence.Medium => "Medium",
        Confidence.High => "High",
        _ => "Неопределённо",
    };

    public static string Match(SignatureMatchKind k) => k switch
    {
        SignatureMatchKind.ExactHashMatch => "Exact Hash Match — точный хеш известного файла",
        SignatureMatchKind.VerifiedComponentMatch => "Verified Component Match — компонент, подтверждённый исходным кодом проекта",
        SignatureMatchKind.MultipleFeatureMatch => "Multiple Feature Match — несколько признаков функций чит-клиента",
        SignatureMatchKind.NameMatch => "Name Match — совпало только название",
        SignatureMatchKind.PossibleMatch => "Possible Match — возможное совпадение",
        _ => "Unknown",
    };

    public static string Module(string id) => id switch
    {
        "file-hunter" => "File Hunter — существующие файлы",
        "mft" => "MFT — записи файловой системы",
        "usn" => "USN Journal — журнал изменений",
        "recycle-bin" => "Корзина",
        "minecraft-logs" => "Логи Minecraft",
        "lnk" => "Ярлыки",
        "jumplists" => "Jump Lists",
        "shellbags" => "ShellBags",
        "prefetch" => "Prefetch",
        "bam" => "BAM",
        "amcache" => "Amcache",
        "srum" => "SRUM",
        "shimcache" => "ShimCache",
        "launchers" => "Launcher Detector",
        "voluntary-export" => "Добровольные экспорты",
        "eventlogs" => "Журналы событий",
        "userassist" => "UserAssist",
        "minecraft-integrity" => "Minecraft Integrity",
        "network" => "Network Monitor",
        "browser-downloads" => "Загрузки браузеров",
        "cloud-clients" => "Облачные клиенты",
        _ => id,
    };

    public static string State(ModuleState s) => s switch
    {
        ModuleState.Completed => "выполнен",
        ModuleState.CompletedWithErrors => "выполнен с ошибками доступа",
        ModuleState.Skipped => "пропущен",
        ModuleState.Failed => "сбой",
        ModuleState.Cancelled => "отменён",
        _ => s.ToString(),
    };

    public static string Status(CollectionStatus s) => s switch
    {
        CollectionStatus.Collected => "прочитан",
        CollectionStatus.Partial => "прочитан частично",
        CollectionStatus.Skipped => "не читался",
        CollectionStatus.Failed => "не прочитан",
        _ => s.ToString(),
    };

    public static string Consent(string consent) => consent switch
    {
        "NetworkMonitoring" => "наблюдение за сетевыми соединениями",
        "BrowserDownloadHistory" => "история загрузок браузеров",
        "CloudClientMetadata" => "данные облачных клиентов (Telegram Desktop, Google Drive)",
        "EvidenceArchive" => "архив собранных материалов",
        "VoluntaryExport" => "добровольно переданный экспорт",
        "OutboundRequests" => "исходящие запросы",
        _ => consent,
    };

    /// <summary>A UTC time with the investigated computer's local time next to it, when its zone is known.</summary>
    public static string When(DateTimeOffset? utc, TimeZoneInfo? zone)
    {
        if (utc is not { } t)
        {
            return "—";
        }

        var u = t.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) + " UTC";
        if (zone is null)
        {
            return u;
        }

        var local = TimeZoneInfo.ConvertTime(t, zone);
        return $"{local.DateTime.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture)} ({u})";
    }

    public static TimeZoneInfo? Zone(string? id)
    {
        if (string.IsNullOrWhiteSpace(id))
        {
            return null;
        }

        try
        {
            return TimeZoneInfo.FindSystemTimeZoneById(id);
        }
        catch (Exception ex) when (ex is TimeZoneNotFoundException or InvalidTimeZoneException)
        {
            return null;
        }
    }

    public static string N(long n) => n.ToString("N0", Ru);

    public static string Duration(TimeSpan? d) => d switch
    {
        null => "неизвестна",
        { TotalHours: >= 1 } t => $"{(int)t.TotalHours} ч {t.Minutes} мин",
        { TotalMinutes: >= 1 } t => $"{(int)t.TotalMinutes} мин {t.Seconds} с",
        { } t => $"{Math.Max(0, (int)t.TotalSeconds)} с",
    };

    public static string Event(EvidenceEventType e) => e switch
    {
        EvidenceEventType.Existed => "существует",
        EvidenceEventType.Created => "создан",
        EvidenceEventType.Modified => "изменён",
        EvidenceEventType.Renamed => "переименован",
        EvidenceEventType.Moved => "перемещён",
        EvidenceEventType.Deleted => "удалён",
        EvidenceEventType.Accessed => "открывался",
        EvidenceEventType.Executed => "запускался",
        EvidenceEventType.ExecutedLikely => "вероятно запускался",
        EvidenceEventType.Loaded => "загружался",
        EvidenceEventType.Downloaded => "скачан",
        EvidenceEventType.Observed => "наблюдение",
        _ => e.ToString(),
    };
}
