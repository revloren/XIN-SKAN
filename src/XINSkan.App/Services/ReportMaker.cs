using XINSkan.Platform.Windows.IO;
using XINSkan.Reporting;
using XINSkan.Storage;

namespace XINSkan.App.Services;

/// <summary>Makes both reports for a saved investigation, the same way as "xinskan report".</summary>
public static class ReportMaker
{
    /// <summary>Reads the closed investigation folder (unchanged) and writes a new report folder under <paramref name="outputRoot"/>.</summary>
    public static Task<(ReportOutcome Outcome, ReportData Data)> MakeAsync(string investigationFolder, string outputRoot) =>
        Task.Run(() =>
        {
            var data = ReportSource.Load(investigationFolder, ReadOnlyFile.OpenRead);
            var options = new ReportOptions
            {
                PdfFont = ReportFonts.FindSystemFont(ReadOnlyFile.OpenRead),
                OpenInvestigationFile = ReadOnlyFile.OpenRead,
            };
            return (ReportWriter.Write(outputRoot, data, TimeProvider.System, InvestigationLauncher.ToolVersion, options), data);
        });
}
