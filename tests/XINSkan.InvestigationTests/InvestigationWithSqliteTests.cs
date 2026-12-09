using XINSkan.Analyzers.FileHunter;
using XINSkan.Core.IO;
using XINSkan.Core.Paths;
using XINSkan.Core.Pipeline;
using XINSkan.FileHunterTests.Support;
using XINSkan.Investigation;
using XINSkan.Models;
using XINSkan.Security;
using XINSkan.Storage;

namespace XINSkan.InvestigationTests;

/// <summary>The same run with the real SQLite store: what File Hunter found is what the database holds.</summary>
public sealed class InvestigationWithSqliteTests : IDisposable
{
    private readonly PlayerProfile _p = new();
    private readonly string _out = Path.Combine(Path.GetTempPath(), "xinskan-out-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        _p.Dispose();
        if (Directory.Exists(_out))
        {
            foreach (var f in Directory.EnumerateFiles(_out, "*", SearchOption.AllDirectories))
            {
                File.SetAttributes(f, FileAttributes.Normal);
            }

            Directory.Delete(_out, recursive: true);
        }
    }

    [Fact]
    public async Task Reports_are_made_from_a_closed_investigation_without_changing_it()
    {
        var platform = new PlatformServices(SystemDirectoryLister.Instance, new TestFileSource(), NoSignatureVerifier.Instance, new FixedProbe(), "read");
        var service = new InvestigationService(platform, (o, i) => InvestigationStore.Create(o, i, TimeProvider.System), TimeProvider.System, "test-1.0");
        var outcome = await service.RunAsync(
            new InvestigationRequest
            {
                OutputRoot = _out,
                FileHunter = new FileHunterOptions { UsersRoot = _p.Users, CurrentProfile = _p.Player, TempFolders = [_p.WindowsTemp] },
                Operator = "Модератор",
                Consents =
                [
                    (XINSkan.Core.Permissions.Consent.BrowserDownloadHistory, "Владелец ПК", "Разрешаю историю загрузок"),
                    (XINSkan.Core.Permissions.Consent.EvidenceArchive, "Владелец ПК", "Разрешаю архив материалов"),
                ],
            },
            null,
            CancellationToken.None);
        var before = Directory.GetFiles(outcome.Folder).ToDictionary(f => f, f => Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(f))));

        static Stream Open(string path) => new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        var data = ReportSource.Load(outcome.Folder, Open);
        Assert.Equal(outcome.InvestigationId, data.Info.InvestigationId);
        Assert.True(data.ManifestPresent);
        Assert.Empty(data.Integrity);
        Assert.True(data.Audit!.Intact);
        Assert.Equal(outcome.EvidenceWritten, data.EvidenceCount);
        Assert.Equal(outcome.EvidenceWritten, data.Evidence().LongCount());
        Assert.Equal(new[] { "BrowserDownloadHistory", "EvidenceArchive" }, data.Consents.Select(c => c.Consent).Order());
        Assert.All(data.Consents, c => Assert.Equal("Владелец ПК", c.GrantedBy));
        Assert.Equal(outcome.Correlation.Findings.Count, data.Findings.Count);
        Assert.All(data.Findings, f => Assert.Equal(f.Members.Count, data.Lookup(f.Members.Select(m => m.EvidenceId)).Count));

        // The machine's own fonts (Segoe UI or Arial on the Windows runner; DejaVu where present elsewhere).
        var font = XINSkan.Reporting.ReportFonts.FindSystemFont(Open)
                   ?? XINSkan.Reporting.ReportFonts.FindSystemFont(Open, "/usr/share/fonts/truetype/dejavu");
        var options = new XINSkan.Reporting.ReportOptions { PdfFont = font ?? (File.Exists("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf") ? File.ReadAllBytes("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf") : null), OpenInvestigationFile = Open };
        var report = XINSkan.Reporting.ReportWriter.Write(_out, data, TimeProvider.System, "test-1.0", options);
        Assert.Empty(IntegrityManifest.Verify(report.Folder));
        if (OperatingSystem.IsWindows())
        {
            Assert.NotNull(font); // a Windows system font with Cyrillic is found and embedded
        }

        if (options.PdfFont is not null)
        {
            foreach (var pdf in new[] { "admin.pdf", "expert.pdf" })
            {
                var bytes = File.ReadAllBytes(Path.Combine(report.Folder, pdf));
                Assert.Equal("%PDF-1.7", System.Text.Encoding.ASCII.GetString(bytes, 0, 8));
                Assert.True(bytes.Length > 10_000);
            }
        }

        using (var zip = System.IO.Compression.ZipFile.OpenRead(Path.Combine(report.Folder, XINSkan.Reporting.ReportWriter.ArchiveName)))
        {
            Assert.Equal(
                Directory.GetFiles(outcome.Folder).Select(Path.GetFileName).Order(StringComparer.Ordinal),
                zip.Entries.Select(e => e.FullName).Order(StringComparer.Ordinal));
        }

        Assert.DoesNotContain(report.Notes, n => n.Contains("не совпадает", StringComparison.Ordinal));
        using (var json = System.Text.Json.JsonDocument.Parse(File.ReadAllBytes(Path.Combine(report.Folder, "expert.json"))))
        {
            Assert.Equal(outcome.EvidenceWritten, json.RootElement.GetProperty("evidence").GetArrayLength());
            Assert.Equal(data.ManifestSha256, json.RootElement.GetProperty("integrity").GetProperty("manifestSha256").GetString());
        }

        // The investigation folder is exactly as it was, and still verifies.
        Assert.Equal(before, Directory.GetFiles(outcome.Folder).ToDictionary(f => f, f => Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(f)))));
        Assert.Empty(IntegrityManifest.Verify(outcome.Folder));
        Assert.Empty(Directory.GetDirectories(outcome.Folder)); // nothing was added to it
    }

    [Fact]
    public async Task Records_found_by_file_hunter_are_stored_and_the_folder_verifies()
    {
        var platform = new PlatformServices(SystemDirectoryLister.Instance, new TestFileSource(), NoSignatureVerifier.Instance, new FixedProbe(), "read");
        var service = new InvestigationService(platform, (o, i) => InvestigationStore.Create(o, i, TimeProvider.System), TimeProvider.System, "test-1.0");

        var outcome = await service.RunAsync(
            new InvestigationRequest
            {
                OutputRoot = _out,
                FileHunter = new FileHunterOptions { UsersRoot = _p.Users, CurrentProfile = _p.Player, TempFolders = [_p.WindowsTemp] },
                Operator = "Модератор",
            },
            null,
            CancellationToken.None);

        Assert.Empty(outcome.SelfCheck);
        Assert.True(File.Exists(Path.Combine(outcome.Folder, InvestigationStore.DatabaseFileName)));

        using var reader = InvestigationReader.Open(Path.Combine(outcome.Folder, InvestigationStore.DatabaseFileName));
        Assert.Equal(outcome.EvidenceWritten, reader.CountEvidence());
        Assert.Equal(outcome.InvestigationId, reader.ReadInfo().InvestigationId);
        Assert.Equal("Модератор", reader.ReadInfo().Operator);

        // Correlation ran over every stored record and its result is in the same database.
        var correlation = reader.ReadCorrelationRun();
        Assert.NotNull(correlation);
        Assert.Equal(outcome.EvidenceWritten, correlation.Value.EvidenceRead);
        Assert.Equal(outcome.Correlation.Objects.Count, reader.ReadObjects().Count);
        Assert.Equal(outcome.Correlation.Findings.Count, reader.ReadFindings().Count);
        var database = reader.ReadSignatureDatabase()!;
        Assert.Equal("embedded", database.Origin); // the test folder has no signed update
        Assert.True(database.Clients > 100);

        var stored = reader.ReadEvidence().ToList();
        var module = reader.ReadModuleResults().Single(m => m.ModuleId == FileHunterAnalyzer.ModuleId);
        Assert.Equal(FileHunterAnalyzer.ModuleId, module.ModuleId);
        Assert.Equal(ModuleState.Completed, module.State);
        Assert.Equal(outcome.EvidenceWritten, reader.ReadModuleResults().Sum(m => m.EvidenceCount));
        Assert.Equal(stored.Count(e => e.ModuleId == FileHunterAnalyzer.ModuleId), module.EvidenceCount);
        Assert.NotEmpty(reader.ReadCoverage());

        var mod = stored.Single(e => e.Target.NormalizedPath == PathNormalizer.Normalize(Path.Combine(_p.MinecraftDir, "mods", "test-client.jar")));
        Assert.Equal("testclient", mod.Attributes["Mod.Id"]);
        Assert.NotNull(mod.ObjectSha256);
        Assert.All(stored.Where(e => e.ModuleId == FileHunterAnalyzer.ModuleId), e => Assert.Equal(Confidence.Informational, e.Confidence));

        // Reading the closed investigation did not change it.
        Assert.Empty(IntegrityManifest.Verify(outcome.Folder));
    }
}
