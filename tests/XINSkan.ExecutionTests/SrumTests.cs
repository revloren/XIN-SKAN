using System.Text;
using XINSkan.Analyzers.Execution;
using XINSkan.Analyzers.History;
using XINSkan.Core.Permissions;
using XINSkan.Core.Pipeline;
using XINSkan.ExecutionFormats;
using XINSkan.FileHunterTests.Support;
using XINSkan.Models;

namespace XINSkan.ExecutionTests;

public sealed class EseCompressionTests
{
    [Fact]
    public void Plain_lz77_decodes_the_examples_of_the_ms_xca_specification()
    {
        // [MS-XCA] 3.1: "abcdefghijklmnopqrstuvwxyz" stored as literals.
        var literals = Convert.FromHexString("3F000000" + Convert.ToHexString(Encoding.ASCII.GetBytes("abcdefghijklmnopqrstuvwxyz")));
        Assert.Equal("abcdefghijklmnopqrstuvwxyz", Encoding.ASCII.GetString(EseCompression.Lz77(literals, 26)!));

        // [MS-XCA] 3.1: "abc" repeated 100 times, one long match with extended lengths.
        var repeated = Convert.FromHexString("FFFFFF1F61626317000FFF2601");
        Assert.Equal(string.Concat(Enumerable.Repeat("abc", 100)), Encoding.ASCII.GetString(EseCompression.Lz77(repeated, 300)!));
    }

    [Fact]
    public void Damaged_lz77_input_is_refused_instead_of_read_out_of_bounds()
    {
        Assert.Null(EseCompression.Lz77([0xFF, 0xFF, 0xFF, 0xFF, 0x10, 0x00], 10)); // match before any output
        Assert.Null(EseCompression.Lz77([0x00, 0x00], 5)); // no indicator
        Assert.Null(EseCompression.Lz77([0x00, 0x00, 0x00, 0x00, 0x41], 5)); // literals run out
        Assert.Null(EseCompression.Decompress([0x18, 0xFF, 0xFF], 100)); // larger than allowed
    }

    [Fact]
    public void Seven_bit_values_are_unpacked_after_the_lead_byte()
    {
        // "Hi!" = 0x48 0x69 0x21 packed 7 bits each, least significant first: 0xC8 0x74 0x08 (lead byte 0x10).
        Assert.Equal("Hi!", Encoding.ASCII.GetString(EseCompression.SevenBit([0x10, 0xC8, 0x74, 0x08])));
    }

    [Fact]
    public void Security_identifiers_are_formatted_like_windows()
    {
        Assert.Equal("S-1-5-18", SrumDatabase.Sid(Convert.FromHexString("010100000000000512000000")));
        Assert.Equal("S-1-5-21-1-2-3-1001", SrumDatabase.Sid(Convert.FromHexString("010500000000000515000000010000000200000003000000E9030000")));
        Assert.Null(SrumDatabase.Sid([2, 1, 0, 0]));
        Assert.Null(SrumDatabase.Sid(Convert.FromHexString("0105000000000005150000")));
    }

    [Fact]
    public void Bytes_that_are_not_an_ese_database_are_not_opened()
    {
        Assert.Null(EseDatabase.Open(new byte[4096]));
        Assert.Null(SrumDatabase.Parse(Encoding.ASCII.GetBytes("not a database")));
    }
}

/// <summary>
/// Real ESE databases from plaso's test corpus (fetched by CI at a pinned commit with pinned hashes): a SRUM database
/// of Windows 10 1709 (4 KiB pages) and two Internet Explorer/Edge WebCache databases (32 KiB pages, one of them
/// not cleanly closed, with long values). Expected values are the ones plaso's own tests assert.
/// </summary>
public sealed class EseSampleTests(ITestOutputHelper output)
{
    private static byte[] Sample(string name) => File.ReadAllBytes(ExecSampleFactAttribute.File("Ese", name));

    [ExecSampleFact]
    public void The_srum_database_gives_the_rows_and_values_plaso_reports()
    {
        var srum = SrumDatabase.Parse(Sample("SRUDB.dat"))!;
        Assert.Empty(srum.Problems);
        Assert.Equal(4096, srum.Database.PageSize);
        Assert.Equal(EseState.CleanShutdown, srum.Database.State);
        Assert.Equal("10.0.16299", srum.Database.WindowsVersion);

        // plaso counts 18283 events: the rows of the three SRUM tables it reads.
        Assert.Equal(16183, srum.Usage.Count);
        Assert.Equal(1840, srum.Network.Count);
        Assert.Equal(260, srum.Database.Records(srum.Database.Tables["{DD6636C4-8929-4683-974E-22C046A43763}"]).Count());

        // plaso: network usage event 0.
        var n = srum.Network[0];
        Assert.Equal(3495, n.Id);
        Assert.Equal("DiagTrack", srum.Name(n.AppId));
        Assert.Equal("S-1-5-18", srum.Name(n.UserId));
        Assert.Equal(2076, n.BytesSent);
        Assert.Equal(1689399632855040, n.InterfaceLuid);
        Assert.Equal(new DateTimeOffset(2017, 11, 5, 11, 32, 0, TimeSpan.Zero), n.Time);

        // plaso: application usage record 22167.
        var u = srum.Usage.Single(x => x.Id == 22167);
        Assert.Equal("Memory Compression", srum.Name(u.AppId));
        Assert.Equal(new DateTimeOffset(2017, 11, 5, 11, 32, 0, TimeSpan.Zero), u.Time);

        // plaso: connectivity record 501, ConnectStartTime 2017-11-05T10:30:48.1679714 (FILETIME), sample 13:33.
        var connectivity = srum.Database.Tables["{DD6636C4-8929-4683-974E-22C046A43763}"];
        var c = srum.Database.Records(connectivity).Single(r => r.AsInteger("AutoIncId") == 501);
        Assert.Equal(new DateTimeOffset(2017, 11, 5, 10, 30, 48, TimeSpan.Zero).AddTicks(1679714), DateTimeOffset.FromFileTime(c.AsInteger("ConnectStartTime")!.Value).ToUniversalTime());
        Assert.Equal(new DateTimeOffset(2017, 11, 5, 13, 33, 0, TimeSpan.Zero), c.OleDate("TimeStamp"));

        var users = srum.Usage.Select(x => srum.Name(x.AppId)).Where(x => x is not null && x.Contains(@"\Users\test\Downloads\", StringComparison.Ordinal)).Distinct().ToList();
        output.WriteLine("downloads: " + string.Join(", ", users));
        Assert.Contains(@"\Device\HarddiskVolume2\Users\test\Downloads\setup-x86_64.exe", users);
    }

    [ExecSampleFact]
    public void Webcache_databases_with_32_kib_pages_and_long_values_read_like_plaso()
    {
        // plaso: PartitionsEx-WebCacheV01.dat (Windows 10 1903, not cleanly closed), event 211.
        var db = EseDatabase.Open(Sample("PartitionsEx-WebCacheV01.dat"))!;
        Assert.Equal(32768, db.PageSize);
        Assert.Equal(EseState.DirtyShutdown, db.State);
        var entry = db.Records(db.Tables["Container_14"]).Single(r => r.AsInteger("EntryId") == 63);
        Assert.Equal("https://www.bing.com/rs/3R/kD/ic/878ca0cd/b83d57c0.svg", entry.AsText("Url"));
        Assert.Equal("b83d57c0[1].svg", entry.AsText("Filename"));
        Assert.Equal(5, entry.AsInteger("AccessCount"));
        Assert.Equal(726, entry.AsInteger("FileSize"));
        Assert.Equal(new DateTimeOffset(2019, 3, 20, 17, 22, 14, TimeSpan.Zero), DateTimeOffset.FromFileTime(entry.AsInteger("ModifiedTime")!.Value).ToUniversalTime());
        var headers = Encoding.ASCII.GetString(entry.Raw("ResponseHeaders")!);
        Assert.Contains("x-msedge-ref: Ref A: 3CD5FCBC8EAD4E0A80FA41A62FBC8CCC Ref B: PRAEDGE0910 Ref C: 2019-12-16T20:55:28Z", headers, StringComparison.Ordinal);

        // plaso: WebCacheV01.dat (Windows 8.1), event 0 — the "Content" container.
        var old = EseDatabase.Open(Sample("WebCacheV01.dat"))!;
        var content = old.Records(old.Tables["Containers"]).Single(r => r.AsInteger("ContainerId") == 1);
        Assert.Equal("Content", content.AsText("Name"));
        Assert.Equal(@"C:\Users\test\AppData\Local\Microsoft\Windows\INetCache\IE\", content.AsText("Directory"));
        Assert.Equal(0, content.AsInteger("SetId"));
        Assert.Equal(new DateTimeOffset(2014, 5, 12, 7, 30, 25, TimeSpan.Zero).AddTicks(4861987), DateTimeOffset.FromFileTime(content.AsInteger("LastAccessTime")!.Value).ToUniversalTime());
    }

    [ExecSampleFact]
    public void Damaged_copies_of_real_databases_never_throw()
    {
        foreach (var (name, page) in new[] { ("SRUDB.dat", 4096), ("PartitionsEx-WebCacheV01.dat", 32768) })
        {
            var original = Sample(name);
            var random = new Random(12);
            for (var i = 0; i < 60; i++)
            {
                var copy = (byte[])original.Clone();
                if (i % 4 == 0)
                {
                    copy = copy[..random.Next(page * 6, copy.Length)]; // cut off
                }
                else
                {
                    for (var k = 0; k < 300; k++)
                    {
                        copy[random.Next(page * 2, copy.Length)] = (byte)random.Next(256);
                    }
                }

                // Every column of every record of every table, as a reader of any table would.
                var db = EseDatabase.Open(copy);
                Assert.NotNull(db);
                foreach (var t in db.Tables.Values)
                {
                    foreach (var r in db.Records(t, 100_000))
                    {
                        foreach (var c in t.Columns)
                        {
                            _ = r.Raw(c);
                        }
                    }
                }

                Assert.NotNull(SrumDatabase.Parse(copy));
            }
        }
    }
}

public sealed class SrumAnalyzerTests
{
    private const string Db = @"C:\Windows\System32\sru\SRUDB.dat";

    private static HistoryOptions Options => new() { Volumes = ["C:"], UsersRoot = @"C:\Users", CurrentProfile = @"C:\Users\test", WindowsFolder = @"C:\Windows" };

    private static async Task<MemorySink> Run(IProtectedFileSource files, bool networkConsent, ModuleState expected = ModuleState.Completed)
    {
        var manager = new PermissionManager(new FixedProbe([Capability.Administrator]), TimeProvider.System);
        if (networkConsent)
        {
            manager.Grant(Consent.NetworkMonitoring, "Владелец ПК", "тест");
        }

        var sink = new MemorySink();
        var analyzer = new SrumAnalyzer(Options, files, new TestVolumes(new KnownVolume("C:", @"\Device\HarddiskVolume2", null, false)));
        var run = await new InvestigationRunner(sink, manager.Snapshot(), TimeProvider.System).RunAsync(Ulid.NewUlid(DateTimeOffset.UtcNow), [analyzer], CancellationToken.None);
        Assert.Equal(expected, Assert.Single(run.Modules).State);
        return sink;
    }

    [ExecSampleFact]
    public async Task Programs_from_the_profile_that_ran_are_recorded_and_traffic_only_with_consent()
    {
        var files = new TestProtectedFiles().Add(Db, File.ReadAllBytes(ExecSampleFactAttribute.File("Ese", "SRUDB.dat")));
        var sink = await Run(files, networkConsent: false);

        var setup = sink.Evidence.Single(e => e.Target.RecordedPath == @"C:\Users\test\Downloads\setup-x86_64.exe");
        Assert.Equal(EvidenceSourceKind.Srum, setup.Source.Kind);
        Assert.Equal(EvidenceEventType.Executed, setup.EventType);
        Assert.Equal(Confidence.Informational, setup.Confidence);
        Assert.Equal(new DateTimeOffset(2018, 1, 2, 7, 48, 0, TimeSpan.Zero), setup.Timestamp!.ValueUtc);
        Assert.Equal("3", setup.Attributes["Srum.Samples"]);
        Assert.Equal(@"\Device\HarddiskVolume2\Users\test\Downloads\setup-x86_64.exe", setup.Attributes["Srum.RecordedName"]);
        Assert.False(setup.Attributes.ContainsKey("Srum.NetSent")); // no consent: no traffic
        Assert.All(sink.Evidence, e => Assert.False(e.Attributes.ContainsKey("Srum.NetSent")));

        // System programs and services ("DiagTrack", "Memory Compression") are not recorded.
        Assert.DoesNotContain(sink.Evidence, e => e.Target.FileName is "DiagTrack" or "Memory Compression" or "svchost.exe");
        Assert.All(sink.Evidence, e => Assert.StartsWith(@"C:\Users\", e.Target.RecordedPath, StringComparison.OrdinalIgnoreCase));

        var c = Assert.Single(sink.Coverage);
        Assert.Equal(CollectionStatus.Collected, c.Status);
        Assert.Equal(16183, c.ItemsRead);
        Assert.Contains(c.Limitations, l => l.Code == "SRUM.NETWORK_NO_CONSENT");
        Assert.Contains(c.Limitations, l => l.Code == "SRUM.MEANING");
        Assert.DoesNotContain(c.Limitations, l => l.Code is "SRUM.DIRTY" or "SRUM.NO_NETWORK_TABLE" or "SRUM.PARSE"); // closed cleanly, all tables present

        var consented = await Run(files, networkConsent: true);
        Assert.Equal(16183 + 1840, Assert.Single(consented.Coverage).ItemsRead);
        Assert.DoesNotContain(Assert.Single(consented.Coverage).Limitations, l => l.Code == "SRUM.NETWORK_NO_CONSENT");
        Assert.Contains(consented.Evidence, e => e.Attributes.ContainsKey("Srum.NetSent"));
    }

    [Fact]
    public async Task A_missing_unreadable_or_foreign_database_is_stated()
    {
        var absent = await Run(new TestProtectedFiles(), networkConsent: false);
        Assert.Equal(CollectionStatus.Skipped, Assert.Single(absent.Coverage).Status);
        Assert.Contains(absent.Coverage[0].Limitations, l => l.Code == "SRUM.ABSENT");

        var locked = new TestProtectedFiles();
        locked.Files[Db] = new ProtectedFile(Db, [], "none", ["Файл занят системой, а его запись MFT неизвестна."]);
        var unreadable = await Run(locked, networkConsent: false, ModuleState.CompletedWithErrors);
        Assert.Equal(CollectionStatus.Failed, Assert.Single(unreadable.Coverage).Status);
        Assert.Contains(unreadable.Coverage[0].Limitations, l => l.Code == "SRUM.UNREADABLE");

        var garbage = await Run(new TestProtectedFiles().Add(Db, Encoding.ASCII.GetBytes(new string('x', 10000))), networkConsent: false);
        Assert.Equal(CollectionStatus.Failed, Assert.Single(garbage.Coverage).Status);
        Assert.Contains(garbage.Coverage[0].Limitations, l => l.Code == "SRUM.DAMAGED");
        Assert.Empty(garbage.Evidence);
    }
}
