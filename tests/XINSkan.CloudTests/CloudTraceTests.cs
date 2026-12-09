using XINSkan.Analyzers.Cloud;
using XINSkan.Core.IO;
using XINSkan.Core.Permissions;
using XINSkan.Core.Pipeline;
using XINSkan.Correlation;
using XINSkan.FileHunterTests.Support;
using XINSkan.Models;

namespace XINSkan.CloudTests;

/// <summary>A profile with two browsers, Telegram Desktop and Google Drive, laid out as the clients lay them out.</summary>
public sealed class CloudTraceTests : IDisposable
{
    private readonly PlayerProfile _p = new();

    public CloudTraceTests()
    {
        Put(_p.Player, @"AppData\Local\Google\Chrome\User Data\Default\History", Samples.Bytes("chromium-History"));
        Directory.CreateDirectory(Combine(_p.Player, @"AppData\Local\Google\Chrome\User Data\Crashpad")); // no History: not a profile
        Put(_p.Player, @"AppData\Roaming\Mozilla\Firefox\Profiles\abcd1234.default-release\places.sqlite", Samples.Bytes("firefox-places.sqlite"));
        Put(_p.Player, @"AppData\Roaming\Telegram Desktop\tdata\key_datas", [1, 2, 3]);
        Put(_p.Player, @"Downloads\Telegram Desktop\autoclicker.exe", new byte[2048]);
        Put(_p.Player, @"Downloads\Telegram Desktop\photo_2026-11-08.jpg", new byte[100]);
        Put(_p.Player, @"AppData\Local\Google\DriveFS\104857600000\metadata_sqlite_db", Samples.Bytes("drivefs-metadata_sqlite_db"));
        Put(_p.Player, @"AppData\Local\Google\DriveFS\104857600000\metadata_sqlite_db-wal", Samples.Bytes("drivefs-metadata_sqlite_db-wal"));
        Put(_p.Users, @"other\AppData\Local\Microsoft\Edge\User Data\Default\History", Samples.Bytes("chromium-History"));
    }

    public void Dispose() => _p.Dispose();

    private static string Combine(string root, string relative) => Path.Combine([root, .. relative.Split('\\')]);

    private static void Put(string root, string relative, byte[] data)
    {
        var path = Combine(root, relative);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllBytes(path, data);
    }

    private CloudOptions Options => new() { UsersRoot = _p.Users, CurrentProfile = _p.Player };

    private static async Task<(MemorySink Sink, ModuleState State)> RunAsync(IAnalyzer analyzer, Consent[] consents, params Capability[] capabilities)
    {
        var sink = new MemorySink();
        var manager = new PermissionManager(new FixedProbe(capabilities), TimeProvider.System);
        foreach (var c in consents)
        {
            manager.Grant(c, "Владелец ПК", "согласие для теста");
        }

        var run = await new InvestigationRunner(sink, manager.Snapshot(), TimeProvider.System).RunAsync(Ulid.NewUlid(DateTimeOffset.UtcNow), [analyzer], CancellationToken.None);
        foreach (var e in sink.Evidence)
        {
            Assert.Empty(e.Validate());
        }

        return (sink, Assert.Single(run.Modules).State);
    }

    [Fact]
    public async Task Nothing_is_read_without_the_owners_consent()
    {
        var files = new TestFileSource();
        var (sink, state) = await RunAsync(new BrowserDownloadsAnalyzer(Options, SystemDirectoryLister.Instance, files), []);
        Assert.Equal(ModuleState.Skipped, state);
        (sink, state) = await RunAsync(new CloudClientsAnalyzer(Options, SystemDirectoryLister.Instance, files), [Consent.BrowserDownloadHistory]);
        Assert.Equal(ModuleState.Skipped, state); // a different consent does not count
        Assert.Empty(sink.Evidence);
        Assert.Equal(0, files.OpenCount);
    }

    [Fact]
    public async Task Browser_downloads_of_archives_and_programs_are_recorded_with_their_source()
    {
        var (sink, state) = await RunAsync(new BrowserDownloadsAnalyzer(Options, SystemDirectoryLister.Instance, new TestFileSource()), [Consent.BrowserDownloadHistory]);
        Assert.Equal(ModuleState.Completed, state);
        var ev = sink.Evidence;
        Assert.All(ev, e => Assert.Equal(EvidenceSourceKind.Browser, e.Source.Kind));
        Assert.All(ev, e => Assert.Equal(EvidenceEventType.Downloaded, e.EventType));

        var wurst = ev.Single(e => e.Target.FileName == "wurst-client-7.41.jar");
        Assert.Equal("Chrome", wurst.Attributes["Browser"]);
        Assert.Equal("Default", wurst.Attributes["Browser.Profile"]);
        Assert.Equal("https://cdn.wurst.example/files/Wurst-Client-v7.41.jar", wurst.Attributes["Download.Url"]);
        Assert.Equal("cdn.wurst.example", wurst.Attributes["Download.Host"]);
        Assert.Equal("https://forum.example/thread/42", wurst.Attributes["Download.TabUrl"]);
        Assert.Equal("да", wurst.Attributes["Download.Opened"]);
        Assert.Equal(new DateTimeOffset(2026, 11, 8, 18, 1, 5, TimeSpan.Zero), wurst.Timestamp!.ValueUtc);
        Assert.Equal(@"C:\Users\player\Downloads\wurst-client-7.41.jar", wurst.Target.RecordedPath);
        Assert.NotNull(wurst.Target.NormalizedPath); // links to the file's other records
        Assert.Equal(Confidence.Informational, wurst.Confidence);

        var injector = ev.Single(e => e.Target.FileName == "injector.exe");
        Assert.Equal(Confidence.Low, injector.Confidence); // the browser's own warning, overridden by the user
        Assert.Contains("классификация, а не вывод", injector.Rationale, StringComparison.Ordinal);

        var pack = ev.Single(e => e.Target.FileName == "pack.mrpack");
        Assert.Equal("https://mods.example/download", pack.Attributes["Download.Url"]); // the query is not kept
        Assert.Equal("да", pack.Attributes["Download.QueryRemoved"]);

        var lb = ev.Single(e => e.Target.FileName == "LiquidBounce b100.jar");
        Assert.Equal("Firefox", lb.Attributes["Browser"]);
        Assert.Equal("https://cdn.example/LiquidBounce-b100.jar", lb.Attributes["Download.Url"]);

        // Documents, texts and pictures are only counted; the other user's Edge is not read without permission.
        Assert.DoesNotContain(ev, e => e.Target.FileName!.EndsWith(".txt", StringComparison.Ordinal) || e.Target.FileName.EndsWith(".pdf", StringComparison.Ordinal));
        Assert.DoesNotContain(ev, e => e.Attributes["Browser"] == "Edge");
        Assert.Equal(5, ev.Count); // wurst, injector, big.zip, pack.mrpack from Chrome; LiquidBounce from Firefox
        var coverage = Assert.Single(sink.Coverage);
        Assert.Equal(CollectionStatus.Partial, coverage.Status);
        Assert.Contains(coverage.Limitations, l => l.Code == "BROWSER.OTHER_USERS");
        Assert.Contains(coverage.Limitations, l => l.Code == "BROWSER.ONLY_DOWNLOADS");

        (sink, _) = await RunAsync(new BrowserDownloadsAnalyzer(Options, SystemDirectoryLister.Instance, new TestFileSource()), [Consent.BrowserDownloadHistory], Capability.OtherUserProfiles);
        Assert.Contains(sink.Evidence, e => e.Attributes["Browser"] == "Edge");
    }

    [Fact]
    public async Task Telegram_and_google_drive_leave_their_own_traces()
    {
        var files = new TestFileSource();
        var (sink, state) = await RunAsync(new CloudClientsAnalyzer(Options, SystemDirectoryLister.Instance, files), [Consent.CloudClientMetadata]);
        Assert.Equal(ModuleState.Completed, state);
        var ev = sink.Evidence;
        Assert.All(ev, e => Assert.Equal(EvidenceSourceKind.CloudClient, e.Source.Kind));

        var telegram = ev.Single(e => e.Target.FileName == "Telegram Desktop");
        Assert.Equal("есть", telegram.Attributes["Telegram.TData"]);
        var clicker = ev.Single(e => e.Target.FileName == "autoclicker.exe");
        Assert.Equal(EvidenceEventType.Downloaded, clicker.EventType);
        Assert.Contains("мог быть положен туда и вручную", clicker.Rationale, StringComparison.Ordinal);
        Assert.DoesNotContain(ev, e => e.Target.FileName!.EndsWith(".jpg", StringComparison.Ordinal));

        // tdata is never opened: no file under it was read.
        Assert.DoesNotContain(files.Opened, p => p.Contains("tdata", StringComparison.OrdinalIgnoreCase));

        var meteor = ev.Single(e => e.Target.FileName == "Meteor Client 0.5.8.jar");
        Assert.Equal(@"My Drive\mods\Meteor Client 0.5.8.jar", meteor.Attributes["Drive.Path"]);
        Assert.Equal("104857600000", meteor.Attributes["Drive.Account"]);
        Assert.Equal("2345678", meteor.Attributes["File.Size"]);
        Assert.Equal(EvidenceEventType.Existed, meteor.EventType);
        Assert.Null(meteor.Target.RecordedPath); // a file in the account, not a path on this computer
        Assert.Contains("не значит, что он скачивался", meteor.Rationale, StringComparison.Ordinal);
        Assert.Equal("да", ev.Single(e => e.Target.FileName == "old-loader.exe").Attributes["Drive.Trashed"]);
        Assert.Equal(@"My Drive\mods\pack.mrpack", ev.Single(e => e.Target.FileName == "pack.mrpack").Attributes["Drive.Path"]); // only in the -wal
        Assert.DoesNotContain(ev, e => e.Target.FileName == "homework.docx");
    }

    [Fact]
    public async Task A_damaged_history_is_an_error_not_a_crash()
    {
        Put(_p.Player, @"AppData\Local\Microsoft\Edge\User Data\Default\History", new byte[3000]);
        var (sink, state) = await RunAsync(new BrowserDownloadsAnalyzer(Options, SystemDirectoryLister.Instance, new TestFileSource()), [Consent.BrowserDownloadHistory]);
        Assert.Equal(ModuleState.CompletedWithErrors, state);
        Assert.Contains(sink.Errors, e => e.Message.Contains("Edge", StringComparison.Ordinal));
        Assert.Contains(sink.Evidence, e => e.Attributes["Browser"] == "Chrome"); // the other browsers are still read
        Assert.Contains(Assert.Single(sink.Coverage).Limitations, l => l.Code == "BROWSER.UNREADABLE");
    }

    [Theory]
    [InlineData("https://cdn.discordapp.com/attachments/1/2/x.jar?ex=abc&is=def&hm=secret", "https://cdn.discordapp.com/attachments/1/2/x.jar", true)]
    [InlineData("https://user:pass@files.example/x.zip", "https://files.example/x.zip", true)]
    [InlineData("https://files.example/x.zip", "https://files.example/x.zip", false)]
    [InlineData("blob:https://mega.nz/abcd", "blob:", true)]
    [InlineData("data:application/octet-stream;base64,AAAA", "data:", true)]
    public void Urls_lose_query_strings_credentials_and_inline_content(string url, string clean, bool trimmed) =>
        Assert.Equal((clean, trimmed), CloudCommon.Clean(url));

    [Fact]
    public void Cloud_records_are_their_own_source_families()
    {
        EvidenceFacts F(EvidenceSourceKind k) => new(Ulid.NewUlid(DateTimeOffset.UtcNow), "m", k, EvidenceEventType.Downloaded, null, @"C:\x.jar", @"C:\X.JAR", "x.jar", null, null, null, null, Confidence.Informational, new Dictionary<string, string>());
        Assert.Equal("browser", CorrelationEngine.Family(F(EvidenceSourceKind.Browser)));
        Assert.Equal("cloud", CorrelationEngine.Family(F(EvidenceSourceKind.CloudClient)));
    }
}
