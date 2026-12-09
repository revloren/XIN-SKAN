using System.IO;
using XINSkan.App.Services;
using XINSkan.App.ViewModels;
using XINSkan.Core.Permissions;
using XINSkan.Core.Pipeline;
using XINSkan.Models;
using XINSkan.Security;
using XINSkan.Storage;

namespace XINSkan.AppTests;

/// <summary>The interface shows only real data: these tests pin the data paths behind the screens.</summary>
public sealed class AppDataTests : IDisposable
{
    private static readonly DateTimeOffset T0 = new(2026, 11, 8, 12, 0, 0, TimeSpan.Zero);
    private readonly string _root = Path.Combine(Path.GetTempPath(), "xinskan-app-" + Guid.NewGuid().ToString("N"));

    public AppDataTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        Directory.Delete(_root, recursive: true);
    }

    [Fact]
    public void Skipped_and_failed_modules_and_their_errors_are_shown_to_the_user()
    {
        var modules = new[]
        {
            new ModuleResult { ModuleId = "file-hunter", State = ModuleState.Completed, EvidenceCount = 3 },
            new ModuleResult { ModuleId = "mft", State = ModuleState.Skipped, Reason = "Нет прав администратора." },
            new ModuleResult
            {
                ModuleId = "prefetch", State = ModuleState.CompletedWithErrors, EvidenceCount = 2,
                Errors = [.. Enumerable.Range(1, 7).Select(i => new ModuleError($"Нет доступа {i}", "UnauthorizedAccessException", $@"C:\Windows\Prefetch\X{i}.pf"))],
            },
            new ModuleResult
            {
                ModuleId = "amcache", State = ModuleState.Failed, Reason = "Модуль остановлен из-за непредвиденной ошибки: InvalidDataException.",
                Errors = [new ModuleError("damaged hive", "System.IO.InvalidDataException", "Void Read(System.String)")],
            },
        };

        var text = InvestigationViewModel.Issues(modules);
        Assert.DoesNotContain("File Hunter", text, StringComparison.Ordinal); // completed without errors: nothing to show
        Assert.Contains("MFT — пропущено: Нет прав администратора.", text, StringComparison.Ordinal);
        Assert.Contains(@"• Нет доступа 1 (C:\Windows\Prefetch\X1.pf)", text, StringComparison.Ordinal);
        Assert.Contains("• Нет доступа 5", text, StringComparison.Ordinal);
        Assert.DoesNotContain("Нет доступа 6", text, StringComparison.Ordinal);
        Assert.Contains("и ещё 2 — все в отчёте для эксперта", text, StringComparison.Ordinal);
        Assert.Contains("• damaged hive", text, StringComparison.Ordinal);
        Assert.DoesNotContain("Void Read", text, StringComparison.Ordinal); // a method signature is not a place for the user
        Assert.Empty(InvestigationViewModel.Issues([modules[0]]));
    }

    [Fact]
    public void Only_delivered_analyzers_are_marked_ready()
    {
        // Updated in the stage 4 commit together with File Hunter's tests and the investigation service.
        Assert.Equal(new[] { "File Hunter", "Отчёты" }, ModuleCatalog.Analyzers.Where(m => m.IsReady).Select(m => m.Name));
        Assert.True(ModuleCatalog.AnyAnalyzerReady);

        // Stage 5 runs but is partial until shadow copies are decided; this says so instead of "Ready".
        var history = ModuleCatalog.Analyzers.Single(m => m.Stage == 5);
        Assert.Equal(ModuleReadiness.Partial, history.Readiness);
        Assert.Equal("Частично", history.StatusText);
        Assert.Contains("теневые копии", history.Purpose, StringComparison.Ordinal);

        // Stage 6 runs Prefetch and BAM; what it does not read yet is named.
        var execution = ModuleCatalog.Analyzers.Single(m => m.Stage == 6);
        Assert.Equal(ModuleReadiness.Partial, execution.Readiness);
        Assert.Contains("Ещё нет", execution.Purpose, StringComparison.Ordinal);
        Assert.Equal(ModuleReadiness.Partial, ModuleCatalog.Analyzers.Single(m => m.Stage == 7).Readiness);
        Assert.Equal(ModuleReadiness.Partial, ModuleCatalog.Analyzers.Single(m => m.Stage == 8).Readiness);
        Assert.Equal(ModuleReadiness.Partial, ModuleCatalog.Analyzers.Single(m => m.Stage == 9).Readiness);
        Assert.Equal(ModuleReadiness.Partial, ModuleCatalog.Analyzers.Single(m => m.Stage == 10).Readiness);
        Assert.Equal(ModuleReadiness.Partial, ModuleCatalog.Analyzers.Single(m => m.Stage == 11).Readiness);
        Assert.Equal(ModuleReadiness.Ready, ModuleCatalog.Analyzers.Single(m => m.Stage == 12).Readiness); // all formats of TZ section 19
        Assert.DoesNotContain(ModuleCatalog.Analyzers, m => m.Readiness == ModuleReadiness.Planned);
        Assert.All(ModuleCatalog.Foundation, m => Assert.Equal(ModuleReadiness.Ready, m.Readiness));
    }

    [Fact]
    public void Every_capability_has_a_readable_name()
    {
        foreach (var c in Enum.GetValues<Capability>())
        {
            var row = CapabilityRow.From(new CapabilityState(c, false, "reason"));
            Assert.NotEqual(c.ToString(), row.Name);
        }
    }

    [Fact]
    public void Empty_or_missing_output_folder_shows_no_investigations()
    {
        Assert.Empty(InvestigationLibrary.Scan(Path.Combine(_root, "missing")));
        Assert.Empty(InvestigationLibrary.Scan(_root));
    }

    [Fact]
    public async Task Library_reads_a_real_investigation_and_verifies_its_manifest()
    {
        var clock = new FixedClock(T0);
        var sink = OutputSink.CreateInvestigationFolder(_root, "case-1");
        var id = Ulid.NewUlid(T0);
        var store = InvestigationStore.Create(sink, new InvestigationInfo { InvestigationId = id, StartedUtc = T0, ToolVersion = "test", Operator = "Модератор" }, clock);
        await store.AddEvidenceAsync(new Evidence
        {
            EvidenceId = Ulid.NewUlid(T0),
            InvestigationId = id,
            ModuleId = "file-hunter",
            Source = new SourceRef(EvidenceSourceKind.FileSystem, @"C:\Users\p\.minecraft\mods", "test", "1"),
            Locator = @"C:\Users\p\.minecraft\mods\x.jar",
            EventType = EvidenceEventType.Existed,
            Target = new ObjectRef { RecordedPath = @"C:\Users\p\.minecraft\mods\x.jar", FileName = "x.jar" },
            Confidence = Confidence.Informational,
            Rationale = "Exists.",
            CollectionStatus = CollectionStatus.Collected,
            Description = "File present.",
            CollectedAtUtc = T0,
        }, CancellationToken.None);
        await store.CheckpointAsync(new ModuleResult { ModuleId = "file-hunter", State = ModuleState.Completed, EvidenceCount = 1 }, CancellationToken.None);
        store.Dispose();

        var open = Assert.Single(InvestigationLibrary.Scan(_root));
        Assert.Equal(IntegrityState.NotClosed, open.Integrity);
        Assert.Equal(1, open.EvidenceCount);
        Assert.Equal("Модератор", open.Info!.Operator);

        IntegrityManifest.Write(sink, clock);
        Assert.Equal(IntegrityState.Verified, Assert.Single(InvestigationLibrary.Scan(_root)).Integrity);

        File.AppendAllText(Path.Combine(sink.Root, InvestigationStore.DatabaseFileName), "tamper");
        var broken = Assert.Single(InvestigationLibrary.Scan(_root));
        Assert.Equal(IntegrityState.Broken, broken.Integrity);
        Assert.NotEmpty(broken.IntegrityProblems);
    }

    [Fact]
    public void Unreadable_database_is_reported_not_hidden()
    {
        var folder = Directory.CreateDirectory(Path.Combine(_root, "corrupt")).FullName;
        File.WriteAllText(Path.Combine(folder, InvestigationStore.DatabaseFileName), "not a database");
        var s = Assert.Single(InvestigationLibrary.Scan(_root));
        Assert.Equal(IntegrityState.Unreadable, s.Integrity);
        Assert.NotNull(s.Error);
    }

    private sealed class FixedClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}
