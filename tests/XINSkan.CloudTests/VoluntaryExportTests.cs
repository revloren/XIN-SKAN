using System.Text;
using System.Text.Json;
using XINSkan.Analyzers.Cloud;
using XINSkan.Core.IO;
using XINSkan.Core.Permissions;
using XINSkan.Core.Pipeline;
using XINSkan.Correlation;
using XINSkan.FileHunterTests.Support;
using XINSkan.Models;
using XINSkan.Signatures;

namespace XINSkan.CloudTests;

/// <summary>A Telegram Desktop export (machine-readable JSON with files) and a Takeout-like folder, as the owner hands them over.</summary>
public sealed class VoluntaryExportTests : IDisposable
{
    private const string Secret = "секретная переписка";
    private readonly string _root = Path.Combine(Path.GetTempPath(), "xinskan-export-" + Guid.NewGuid().ToString("N"));

    public VoluntaryExportTests()
    {
        var telegram = Path.Combine(_root, "Telegram Desktop", "DataExport_2026-11-08");
        Write(Path.Combine(telegram, "files", "wurst.jar"), Jar.FabricMod("wurst", "Wurst Client", "7.40"));
        Write(Path.Combine(telegram, "files", "notes.txt"), Encoding.UTF8.GetBytes("x"));
        Write(Path.Combine(telegram, "result.json"), JsonSerializer.SerializeToUtf8Bytes(new
        {
            about = "Here is the data you requested.",
            chats = new
            {
                about = "This page lists all chats from this export.",
                list = new object[]
                {
                    new
                    {
                        name = "Вася Пупкин", type = "personal_chat", id = 4242,
                        messages = new object[]
                        {
                            new { id = 1, type = "message", date = "2026-11-07T18:00:00", date_unixtime = "1794074400", from = "Вася Пупкин", from_id = "user4242", text = Secret },
                            new { id = 2, type = "message", date = "2026-11-07T18:05:00", date_unixtime = "1794074700", from = "Вася Пупкин", from_id = "user4242", file = "files/wurst.jar", file_name = "wurst.jar", file_size = 1234, mime_type = "application/java-archive", text = Secret },
                            new { id = 3, type = "message", date_unixtime = "1794074800", file = "files/notes.txt", file_name = "notes.txt", text = "" },
                        },
                    },
                    new
                    {
                        name = "Cheats Hub", type = "public_channel", id = 777,
                        messages = new object[]
                        {
                            new { id = 10, type = "message", date_unixtime = "1794000000", file = "(File not included. Change data exporting settings to download.)", file_name = "injector.exe", mime_type = "application/x-msdownload", text = Secret },
                        },
                    },
                },
            },
        }));
        Write(Path.Combine(_root, "Takeout", "Drive", "tools", "tool.exe"), File.ReadAllBytes(typeof(object).Assembly.Location));
        Write(Path.Combine(_root, "Takeout", "Drive", "photo.jpg"), [1, 2, 3]);
    }

    public void Dispose()
    {
        if (Directory.Exists(_root))
        {
            Directory.Delete(_root, recursive: true);
        }
    }

    private static void Write(string path, byte[] data)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllBytes(path, data);
    }

    private async Task<(MemorySink Sink, ModuleState State)> Run(bool consent, params string[] folders)
    {
        var manager = new PermissionManager(new FixedProbe([]), TimeProvider.System);
        if (consent)
        {
            manager.Grant(Consent.VoluntaryExport, "Владелец ПК", "передал экспорт для теста");
        }

        var sink = new MemorySink();
        var analyzer = new VoluntaryExportAnalyzer(new ExportOptions { Folders = folders.Length == 0 ? [_root] : folders }, SystemDirectoryLister.Instance, new TestFileSource());
        var run = await new InvestigationRunner(sink, manager.Snapshot(), TimeProvider.System).RunAsync(Ulid.NewUlid(DateTimeOffset.UtcNow), [analyzer], CancellationToken.None);
        Assert.All(sink.Evidence, e => Assert.Empty(e.Validate()));
        return (sink, Assert.Single(run.Modules).State);
    }

    [Fact]
    public async Task Telegram_attachments_are_read_with_their_files_and_never_the_messages()
    {
        var (sink, state) = await Run(consent: true);
        Assert.Equal(ModuleState.Completed, state);

        var jar = sink.Evidence.Single(e => e.Target.FileName == "wurst.jar");
        Assert.Equal(EvidenceSourceKind.VoluntaryExport, jar.Source.Kind);
        Assert.Equal(EvidenceEventType.Observed, jar.EventType);
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(1794074700), jar.Timestamp!.ValueUtc);
        Assert.NotNull(jar.ObjectSha256);
        Assert.Equal("wurst", jar.Attributes["Mod.Id"]); // read like File Hunter reads JARs
        Assert.Equal("personal_chat", jar.Attributes["Export.ChatType"]);
        Assert.False(jar.Attributes.ContainsKey("Export.ChatName")); // personal chats stay unnamed
        Assert.Contains("личный чат", jar.Description, StringComparison.Ordinal);

        var injector = sink.Evidence.Single(e => e.Target.FileName == "injector.exe");
        Assert.Null(injector.ObjectSha256);
        Assert.Equal("false", injector.Attributes["Export.FileIncluded"]);
        Assert.Equal("Cheats Hub", injector.Attributes["Export.ChatName"]); // public channels are named
        Assert.Equal(CollectionStatus.Partial, injector.CollectionStatus);

        // Message text, senders and private names never reach a record.
        var everything = string.Join("\n", sink.Evidence.SelectMany(e => e.Attributes.Values.Append(e.Description).Append(e.Rationale)));
        Assert.DoesNotContain(Secret, everything, StringComparison.Ordinal);
        Assert.DoesNotContain("Вася", everything, StringComparison.Ordinal);
        Assert.DoesNotContain("user4242", everything, StringComparison.Ordinal);

        // Only archives, programs and scripts; the JAR is recorded once (from the chat, not again as a loose file).
        Assert.DoesNotContain(sink.Evidence, e => e.Target.FileName is "notes.txt" or "photo.jpg");
        Assert.Single(sink.Evidence, e => e.Target.FileName == "wurst.jar");
        var tool = sink.Evidence.Single(e => e.Target.FileName == "tool.exe");
        Assert.Equal(EvidenceEventType.Existed, tool.EventType);
        Assert.Equal("files", tool.Attributes["Export.Kind"]);
        Assert.Equal("Microsoft Corporation", tool.Attributes["Pe.CompanyName"]);
        Assert.True(tool.Attributes.ContainsKey("File.Sha1Amcache"));

        var c = Assert.Single(sink.Coverage);
        Assert.Equal(CollectionStatus.Collected, c.Status);
        Assert.Contains(c.Limitations, l => l.Code == "EXPORT.PRIVACY");
    }

    [Fact]
    public async Task The_database_recognises_a_client_received_in_a_chat()
    {
        var (sink, _) = await Run(consent: true);
        var facts = sink.Evidence.Select(EvidenceFacts.From).ToList();
        var matches = new Matcher(DatabaseLoader.Embedded()).Match(facts);
        var jar = sink.Evidence.Single(e => e.Target.FileName == "wurst.jar");
        var m = Assert.Single(matches, x => x.EvidenceId == jar.EvidenceId && x.Kind == SignatureMatchKind.VerifiedComponentMatch);
        Assert.Equal("wurst", m.ClientId);
    }

    [Fact]
    public async Task Without_the_owners_consent_nothing_is_read_and_a_missing_folder_is_stated()
    {
        var (none, state) = await Run(consent: false);
        Assert.Equal(ModuleState.Skipped, state);
        Assert.Empty(none.Evidence);

        var (missing, _) = await Run(true, Path.Combine(_root, "nope"));
        Assert.Empty(missing.Evidence);
        Assert.Contains(Assert.Single(missing.Coverage).Limitations, l => l.Code == "EXPORT.MISSING");
    }

    [Fact]
    public async Task A_damaged_telegram_export_is_stated_and_its_files_are_still_read()
    {
        File.WriteAllText(Path.Combine(_root, "Telegram Desktop", "DataExport_2026-11-08", "result.json"), "{ \"chats\": { \"list\": [ { broken");
        var (sink, _) = await Run(consent: true);
        Assert.Contains(Assert.Single(sink.Coverage).Limitations, l => l.Code == "EXPORT.TELEGRAM_DAMAGED");
        Assert.Equal(CollectionStatus.Partial, sink.Coverage[0].Status);
        var jar = sink.Evidence.Single(e => e.Target.FileName == "wurst.jar"); // as a loose file of the export
        Assert.Equal(EvidenceEventType.Existed, jar.EventType);
        Assert.NotNull(jar.ObjectSha256);
    }
}
