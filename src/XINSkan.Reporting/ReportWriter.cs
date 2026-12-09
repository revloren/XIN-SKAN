using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using XINSkan.Models;
using XINSkan.Reporting.Pdf;
using XINSkan.Security;

namespace XINSkan.Reporting;

/// <summary>Where a report run was written, and what it could not make.</summary>
public sealed record ReportOutcome(string Folder, IReadOnlyList<string> Files, Sha256Hash ManifestSha256)
{
    /// <summary>Why a format was not made (no font for the PDF, no consent for the archive, ...).</summary>
    public IReadOnlyList<string> Notes { get; init; } = [];
}

/// <summary>What a report run may use beyond the investigation data.</summary>
public sealed record ReportOptions
{
    /// <summary>A TrueType font (file bytes) to embed in the PDF reports; without one no PDF is made.</summary>
    public byte[]? PdfFont { get; init; }

    /// <summary>
    /// Read-only opener for files of the investigation folder, used to pack them into materials.zip. The archive is
    /// made only when the investigation's audit log records the owner's consent (Consent.EvidenceArchive).
    /// </summary>
    public Func<string, Stream>? OpenInvestigationFile { get; init; }
}

/// <summary>
/// Writes both reports (administration and expert; HTML, PDF and JSON) into a new folder of their own next to the
/// investigations: the investigation folder is closed by its manifest and is never written to. A report folder is
/// never reused, so earlier reports are never overwritten; it gets its own manifest and its files are made
/// read-only, like an investigation's.
/// </summary>
public static class ReportWriter
{
    public const string ArchiveName = "materials.zip";

    public static readonly string[] FileNames = ["admin.html", "admin.pdf", "admin.json", "expert.html", "expert.pdf", "expert.json"];

    public static ReportOutcome Write(string outputRoot, ReportData data, TimeProvider time, string toolVersion, ReportOptions? options = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(outputRoot);
        ArgumentNullException.ThrowIfNull(data);
        ArgumentNullException.ThrowIfNull(time);
        options ??= new ReportOptions();
        var notes = new List<string>();

        TrueTypeFont? font = null;
        if (options.PdfFont is { } fontBytes)
        {
            try
            {
                font = TrueTypeFont.Parse(fontBytes);
            }
            catch (InvalidDataException ex)
            {
                notes.Add($"PDF не составлен: шрифт не подходит ({ex.Message}).");
            }
        }
        else
        {
            notes.Add("PDF не составлен: не найден шрифт TrueType для встраивания. HTML-отчёт можно напечатать в PDF из браузера.");
        }

        var now = time.GetUtcNow();
        var name = string.Create(CultureInfo.InvariantCulture, $"REPORT-{now.UtcDateTime:yyyyMMdd-HHmmss}-{data.Info.InvestigationId.Value}-{Ulid.NewUlid(now).Value[^6..]}");
        var sink = OutputSink.CreateInvestigationFolder(outputRoot, name);
        var sections = ReportSections.Build(data);
        var files = new List<string>();
        foreach (var kind in new[] { ReportKind.Administration, ReportKind.Expert })
        {
            var prefix = kind == ReportKind.Expert ? "expert" : "admin";
            using (var html = new StreamWriter(sink.CreateNew(prefix + ".html"), new UTF8Encoding(encoderShouldEmitUTF8Identifier: false)))
            {
                HtmlReport.Write(html, data, sections, kind, now, toolVersion);
            }

            files.Add(prefix + ".html");
            if (font is not null)
            {
                using var pdf = sink.CreateNew(prefix + ".pdf");
                PdfReport.Write(pdf, data, sections, kind, font, now, toolVersion);
                files.Add(prefix + ".pdf");
            }

            using (var json = sink.CreateNew(prefix + ".json"))
            {
                JsonReport.Write(json, data, sections, kind, now, toolVersion);
            }

            files.Add(prefix + ".json");
        }

        if (data.Consents.Any(c => c.Consent == "EvidenceArchive"))
        {
            if (options.OpenInvestigationFile is { } openRead)
            {
                using (var zip = sink.CreateNew(ArchiveName))
                {
                    notes.AddRange(Archive(zip, data, openRead, now));
                }

                files.Add(ArchiveName);
            }
            else
            {
                notes.Add("Архив материалов не составлен: нет доступа к файлам папки проверки.");
            }
        }
        else
        {
            notes.Add("Архив материалов не составлялся: владелец не давал согласия на архив (оно даётся при запуске проверки).");
        }

        var manifest = IntegrityManifest.Write(sink, time);
        foreach (var file in sink.CreatedFiles)
        {
            sink.Seal(file);
        }

        return new ReportOutcome(sink.Root, [.. files.Select(f => Path.Combine(sink.Root, f))], manifest) { Notes = notes };
    }

    /// <summary>
    /// Packs the investigation folder's files (as listed in its manifest, plus the manifest) into a ZIP and checks
    /// each against the manifest while reading it. Only files of the investigation folder are packed: XIN SKAN's own
    /// database, audit log and manifest, never files of the examined computer.
    /// </summary>
    internal static IReadOnlyList<string> Archive(Stream output, ReportData data, Func<string, Stream> openRead, DateTimeOffset now)
    {
        var notes = new List<string>();
        var listed = new List<(string Path, string? Sha256)>();
        try
        {
            using var m = openRead(Path.Combine(data.Folder, IntegrityManifest.DefaultName));
            using var doc = JsonDocument.Parse(m);
            foreach (var f in doc.RootElement.GetProperty("files").EnumerateArray())
            {
                listed.Add((f.GetProperty("path").GetString()!, f.GetProperty("sha256").GetString()));
            }

            listed.Add((IntegrityManifest.DefaultName, null));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or KeyNotFoundException or InvalidOperationException)
        {
            notes.Add($"Манифест папки проверки не прочитан ({ex.Message}); в архив положены только база и журнал аудита.");
            listed = [("evidence.db", null), ("audit.jsonl", null)];
        }

        using var zip = new ZipArchive(output, ZipArchiveMode.Create, leaveOpen: true, Encoding.UTF8);
        foreach (var (rel, expected) in listed)
        {
            if (rel.Contains("..", StringComparison.Ordinal) || Path.IsPathRooted(rel))
            {
                notes.Add($"Путь {rel} в манифесте пропущен: он выходит за папку проверки.");
                continue;
            }

            try
            {
                using var source = openRead(Path.Combine(data.Folder, rel.Replace('/', Path.DirectorySeparatorChar)));
                var entry = zip.CreateEntry(rel.Replace('\\', '/'), CompressionLevel.Optimal);
                entry.LastWriteTime = now;
                using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                using (var target = entry.Open())
                {
                    var buffer = new byte[81920];
                    int read;
                    while ((read = source.Read(buffer)) > 0)
                    {
                        hash.AppendData(buffer, 0, read);
                        target.Write(buffer, 0, read);
                    }
                }

                var actual = Convert.ToHexStringLower(hash.GetHashAndReset());
                if (expected is not null && !string.Equals(actual, expected, StringComparison.OrdinalIgnoreCase))
                {
                    notes.Add($"В архиве файл {rel} не совпадает с манифестом проверки (SHA-256 {actual}).");
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                notes.Add($"Файл {rel} не добавлен в архив: {ex.Message}");
            }
        }

        return notes;
    }
}
