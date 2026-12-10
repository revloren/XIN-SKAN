using System.Reflection;
using XINSkan.Analyzers.FileHunter;
using XINSkan.Core.Permissions;
using XINSkan.Core.Pipeline;
using XINSkan.Investigation;
using XINSkan.Storage;

namespace XINSkan.App.Services;

/// <summary>Starts a real investigation on this computer with the same composition as the command line.</summary>
public static class InvestigationLauncher
{
    public static string ToolVersion =>
        typeof(InvestigationLauncher).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "unknown";

    /// <summary>The texts the owner agrees to, as recorded in the investigation and its audit log.</summary>
    public static string ConsentText(Consent consent) => consent switch
    {
        Consent.NetworkMonitoring => "Разрешено наблюдать сетевые соединения в течение 30 с: программы, адреса и порты, без содержимого.",
        Consent.BrowserDownloadHistory => "Разрешено прочитать историю загрузок браузеров: только записи о загрузках, без посещённых страниц, cookies и паролей.",
        Consent.CloudClientMetadata => "Разрешено прочитать локальные данные Telegram Desktop и Google Drive: без входа в аккаунты, ключей сессий и переписки.",
        Consent.EvidenceArchive => "Разрешено приложить к отчётам архив материалов проверки: база записей, журнал аудита и манифест XIN SKAN.",
        Consent.VoluntaryExport => "Владелец добровольно передал экспорт для проверки. Из экспорта Telegram читаются только вложения, без текста сообщений.",
        _ => consent.ToString(),
    };

    /// <param name="consents">What the owner allowed and who gave the consent; modules needing anything else are skipped.</param>
    /// <param name="exportFolders">Folders with exports the owner handed over; read only with Consent.VoluntaryExport.</param>
    public static Task<InvestigationOutcome> RunAsync(string outputRoot, string? operatorName, IReadOnlyList<(Consent Consent, string GrantedBy)> consents, IProgress<ModuleProgress> progress, CancellationToken cancellationToken, IReadOnlyList<string>? exportFolders = null)
    {
        var service = new InvestigationService(
            PlatformServices.ForWindows(),
            (sink, info) => InvestigationStore.Create(sink, info, TimeProvider.System),
            TimeProvider.System,
            ToolVersion);

        var request = new InvestigationRequest
        {
            OutputRoot = outputRoot,
            FileHunter = FileHunterOptions.ForCurrentSystem(),
            Operator = operatorName,
            Consents = [.. consents.Select(c => (c.Consent, c.GrantedBy.Trim(), ConsentText(c.Consent)))],
            ExportFolders = exportFolders ?? [],
        };

        // The scan runs on the thread pool; progress is posted back by the caller's Progress<T>.
        return Task.Run(() => service.RunAsync(request, progress, cancellationToken), CancellationToken.None);
    }
}
