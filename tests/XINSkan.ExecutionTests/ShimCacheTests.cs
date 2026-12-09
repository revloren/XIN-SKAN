using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using XINSkan.Analyzers.Execution;
using XINSkan.Analyzers.History;
using XINSkan.ExecutionFormats;
using XINSkan.Models;

namespace XINSkan.ExecutionTests;

/// <summary>Builds AppCompatCache values in the layouts of Windows 7 (x64) and Windows 10.</summary>
internal static class ShimCacheBuilder
{
    public static byte[] Windows10(params (string Path, DateTime Modified)[] entries)
    {
        using var ms = new MemoryStream();
        var header = new byte[0x34];
        BinaryPrimitives.WriteUInt32LittleEndian(header, 0x34);
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(0x18), (uint)entries.Length);
        ms.Write(header);
        foreach (var (path, modified) in entries)
        {
            var p = Encoding.Unicode.GetBytes(path);
            var data = new byte[] { 1, 2, 3, 4 };
            var body = new byte[2 + p.Length + 8 + 4 + data.Length];
            BinaryPrimitives.WriteUInt16LittleEndian(body, (ushort)p.Length);
            p.CopyTo(body, 2);
            BinaryPrimitives.WriteInt64LittleEndian(body.AsSpan(2 + p.Length), modified.ToFileTimeUtc());
            BinaryPrimitives.WriteUInt32LittleEndian(body.AsSpan(2 + p.Length + 8), (uint)data.Length);
            data.CopyTo(body, 2 + p.Length + 12);
            ms.Write("10ts"u8);
            ms.Write(BitConverter.GetBytes(0x12345678u));
            ms.Write(BitConverter.GetBytes((uint)body.Length));
            ms.Write(body);
        }

        return ms.ToArray();
    }

    public static byte[] Windows7x64(params (string Path, DateTime Modified, uint Flags)[] entries)
    {
        var pathsStart = 128 + (entries.Length * 48);
        var paths = entries.Select(e => Encoding.Unicode.GetBytes(e.Path)).ToArray();
        var value = new byte[pathsStart + paths.Sum(p => p.Length)];
        BinaryPrimitives.WriteUInt32LittleEndian(value, 0xBADC0FEE);
        BinaryPrimitives.WriteUInt32LittleEndian(value.AsSpan(4), (uint)entries.Length);
        var at = pathsStart;
        for (var i = 0; i < entries.Length; i++)
        {
            var e = value.AsSpan(128 + (i * 48), 48);
            BinaryPrimitives.WriteUInt16LittleEndian(e, (ushort)paths[i].Length);
            BinaryPrimitives.WriteUInt16LittleEndian(e[2..], (ushort)paths[i].Length);
            BinaryPrimitives.WriteUInt64LittleEndian(e[8..], (ulong)at);
            BinaryPrimitives.WriteInt64LittleEndian(e[16..], entries[i].Modified.ToFileTimeUtc());
            BinaryPrimitives.WriteUInt32LittleEndian(e[24..], entries[i].Flags);
            paths[i].CopyTo(value, at);
            at += paths[i].Length;
        }

        return value;
    }
}

public sealed class ShimCacheFormatTests
{
    private static readonly DateTime T = new(2026, 11, 7, 18, 0, 0, DateTimeKind.Utc);

    [Fact]
    public void Windows_10_and_11_entries_are_read_in_cache_order()
    {
        var c = ShimCacheData.Parse(ShimCacheBuilder.Windows10((@"C:\Users\player\Downloads\injector.exe", T), (@"C:\Windows\notepad.exe", T.AddDays(-1))));
        Assert.Equal(ShimCacheFormat.Windows10, c.Format);
        Assert.Empty(c.Problems);
        Assert.Equal(new[] { @"C:\Users\player\Downloads\injector.exe", @"C:\Windows\notepad.exe" }, c.Entries.Select(e => e.Path));
        Assert.Equal(new[] { 0, 1 }, c.Entries.Select(e => e.Position));
        Assert.Equal(T.ToFileTimeUtc(), c.Entries[0].LastModified);
        Assert.Null(c.Entries[0].ExecutedFlag); // Windows 10 keeps no execution flag
        Assert.Equal(4, c.Entries[0].DataSize);
    }

    [Fact]
    public void Windows_7_x64_entries_point_at_their_paths_and_keep_the_execution_flag()
    {
        var c = ShimCacheData.Parse(ShimCacheBuilder.Windows7x64((@"\??\C:\Users\p\Desktop\a.exe", T, 0x2), (@"\??\C:\Windows\b.exe", T, 0x0)));
        Assert.Equal(ShimCacheFormat.Windows7x64, c.Format);
        Assert.Equal(@"\??\C:\Users\p\Desktop\a.exe", c.Entries[0].Path);
        Assert.True(c.Entries[0].ExecutedFlag == true);
        Assert.True(c.Entries[1].ExecutedFlag == false);
    }

    [Fact]
    public void Damaged_values_never_throw_and_say_what_is_wrong()
    {
        var good = ShimCacheBuilder.Windows10((@"C:\Users\player\a.exe", T), (@"C:\Users\player\b.exe", T));
        Assert.Contains("пустое", ShimCacheData.Parse([]).Problems[0], StringComparison.Ordinal);
        Assert.Contains("XP", ShimCacheData.Parse(BitConverter.GetBytes(0xDEADBEEFu)).Problems[0], StringComparison.Ordinal);
        Assert.Equal(ShimCacheFormat.Unknown, ShimCacheData.Parse([1, 2, 3, 4, 5, 6, 7, 8]).Format);
        var cut = ShimCacheData.Parse(good.AsSpan(..^10));
        Assert.Single(cut.Entries);
        Assert.NotEmpty(cut.Problems);
        Assert.Equal(ShimCacheFormat.Windows7x64, ShimCacheData.Parse(ShimCacheBuilder.Windows7x64((@"x", T, 0)).AsSpan(..150)).Format);

        var random = new Random(3);
        foreach (var source in new[] { good, ShimCacheBuilder.Windows7x64((@"\??\C:\a.exe", T, 2), (@"\??\C:\b.exe", T, 0)) })
        {
            for (var i = 0; i < 3000; i++)
            {
                var copy = (byte[])source.Clone();
                for (var k = 0; k < 4; k++)
                {
                    copy[random.Next(copy.Length)] = (byte)random.Next(256);
                }

                _ = ShimCacheData.Parse(copy.AsSpan(..random.Next(copy.Length + 1)));
            }
        }
    }

    [Theory]
    [InlineData(@"\??\C:\Windows\PSEXESVC.EXE", @"C:\Windows\PSEXESVC.EXE")]
    [InlineData(@"SYSVOL\Windows\System32\dllhost.exe", @"C:\Windows\System32\dllhost.exe")]
    [InlineData(@"\??\UNC\server\share\x.exe", @"\\server\share\x.exe")]
    [InlineData(@"D:\Games\a.exe", @"D:\Games\a.exe")]
    public void Recorded_paths_become_drive_paths(string recorded, string expected) => Assert.Equal(expected, ShimCacheAnalyzer.Normalize(recorded, "C:"));
}

/// <summary>
/// Expected values of plaso's AppCompatCache tests (fetched by CI at a pinned commit): the value bytes of Windows
/// 8.0, 8.1, 10 and 10 Creators Update are taken from plaso's test file itself, and the Windows 7 value from the
/// real SYSTEM hive of plaso's corpus.
/// </summary>
public sealed partial class ShimCacheSampleTests
{
    private static string File(string name) => ExecSampleFactAttribute.File("Plaso", name);

    private static DateTimeOffset Utc(string iso) => DateTimeOffset.Parse(iso, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal);

    /// <summary>The bytes of a <c>_TEST_DATA_…</c> constant of plaso's test (b"…" literals or a list of integers).</summary>
    internal static byte[] Vector(string source, string name)
    {
        var start = source.IndexOf($"    {name} = ", StringComparison.Ordinal);
        Assert.True(start >= 0, name);
        var end = source.IndexOf("\n    _TEST_DATA", start + name.Length, StringComparison.Ordinal);
        var def = source.IndexOf("\n    def ", start, StringComparison.Ordinal);
        var block = source[start..(end < 0 || (def >= 0 && def < end) ? def : end)];
        if (block.Contains("bytearray(", StringComparison.Ordinal))
        {
            return [.. HexNumber().Matches(block).Select(m => byte.Parse(m.Groups[1].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture))];
        }

        var bytes = new List<byte>();
        foreach (Match m in BytesLiteral().Matches(block))
        {
            var s = m.Groups[1].Value;
            for (var i = 0; i < s.Length; i++)
            {
                if (s[i] != '\\')
                {
                    bytes.Add((byte)s[i]);
                    continue;
                }

                var next = s[++i];
                switch (next)
                {
                    case 'x':
                        bytes.Add(byte.Parse(s.AsSpan(i + 1, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture));
                        i += 2;
                        break;
                    case 'n': bytes.Add(10); break;
                    case 'r': bytes.Add(13); break;
                    case 't': bytes.Add(9); break;
                    case '0': bytes.Add(0); break;
                    default: bytes.Add((byte)next); break; // \\ \" \'
                }
            }
        }

        return [.. bytes];
    }

    [GeneratedRegex(@"0x([0-9A-Fa-f]{2})\b")]
    private static partial Regex HexNumber();

    [GeneratedRegex("b\"((?:[^\"\\\\]|\\\\.)*)\"")]
    private static partial Regex BytesLiteral();

    [ExecSampleFact]
    public void The_values_of_plasos_tests_give_the_same_paths_and_times()
    {
        var source = System.IO.File.ReadAllText(File("appcompatcache.py"));
        foreach (var (name, format, path, time, flags) in new (string, ShimCacheFormat, string, string, uint?)[]
        {
            ("_TEST_DATA_8_0", ShimCacheFormat.Windows80, @"SYSVOL\Windows\System32\wbem\WmiPrvSE.exe", "2012-02-18T05:18:23.9350000", 67),
            // plaso reports 8323072 here: it reads the flags two bytes early, over the package name length of Windows 8.1.
            ("_TEST_DATA_8_1", ShimCacheFormat.Windows81, @"SYSVOL\Windows\System32\dllhost.exe", "2013-08-22T12:35:25.3750709", 0x7F),
            ("_TEST_DATA_10", ShimCacheFormat.Windows10, @"C:\Windows\system32\MpSigStub.exe", "2014-09-22T06:42:39.0000000", null),
            ("_TEST_DATA_10_CREATOR", ShimCacheFormat.Windows10, @"C:\Program Files (x86)\NVIDIA Corporation\3D Vision\nvstreg.exe", "2017-03-16T22:56:01.2487145", null),
        })
        {
            var c = ShimCacheData.Parse(Vector(source, name));
            Assert.Equal(format, c.Format);
            Assert.Empty(c.Problems);
            var e = Assert.Single(c.Entries); // plaso: one event
            Assert.Equal(path, e.Path);
            Assert.Equal(Utc(time), DateTimeOffset.FromFileTime(e.LastModified).ToUniversalTime());
            Assert.Equal(flags, e.InsertFlags);
        }

        Assert.Contains("XP", ShimCacheData.Parse(Vector(source, "_TEST_DATA_XP")).Problems[0], StringComparison.Ordinal);
    }

    [ExecSampleFact]
    public void The_windows_7_system_hive_of_plasos_corpus_has_330_entries()
    {
        var hive = RegistryHive.Open(System.IO.File.ReadAllBytes(File("SYSTEM")))!;
        var value = hive.Root!.Open(@"ControlSet001\Control\Session Manager\AppCompatCache")!.Value("AppCompatCache")!;
        var c = ShimCacheData.Parse(value.Data);
        Assert.Equal(ShimCacheFormat.Windows7x86, c.Format);
        Assert.Empty(c.Problems);
        Assert.Equal(330, c.Entries.Count);
        var e = c.Entries[9]; // plaso: entry index 10
        Assert.Equal(@"\??\C:\Windows\PSEXESVC.EXE", e.Path);
        Assert.Equal(Utc("2012-04-04T01:46:37.9329644"), DateTimeOffset.FromFileTime(e.LastModified).ToUniversalTime());
        Assert.Equal(7u, e.InsertFlags);
        Assert.True(e.ExecutedFlag == true);
    }
}

public sealed class ShimCacheAnalyzerTests
{
    private static readonly DateTime T = new(2026, 11, 7, 18, 0, 0, DateTimeKind.Utc);

    private static HistoryOptions Options => new() { Volumes = ["C:"], UsersRoot = @"C:\Users", CurrentProfile = @"C:\Users\player", WindowsFolder = @"C:\Windows" };

    [Fact]
    public async Task Programs_from_the_profile_and_launchers_are_recorded_as_existed_system_programs_are_not()
    {
        var registry = new TestRegistry().Set(ShimCacheAnalyzer.Key, "AppCompatCache", ShimCacheBuilder.Windows10(
            (@"C:\Users\player\Downloads\injector.exe", T),
            (@"C:\Windows\System32\notepad.exe", T),
            (@"C:\Program Files\Java\bin\javaw.exe", T.AddDays(-2)),
            (@"C:\Users\player\AppData\Local\Temp\x\tool.exe", T.AddDays(-3))));

        var sink = await PrefetchAnalyzerTests.RunAsync(new ShimCacheAnalyzer(Options, registry, new TestVolumes()));

        Assert.Equal(new[] { "injector.exe", "javaw.exe", "tool.exe" }, sink.Evidence.Select(e => e.Target.FileName).Order(StringComparer.Ordinal));
        var injector = sink.Evidence.Single(e => e.Target.FileName == "injector.exe");
        Assert.Equal(EvidenceSourceKind.ShimCache, injector.Source.Kind);
        Assert.Equal(EvidenceEventType.Existed, injector.EventType); // Windows 10: presence, not a run
        Assert.Equal(Confidence.Informational, injector.Confidence);
        Assert.Equal(new DateTimeOffset(T), injector.Timestamp!.ValueUtc);
        Assert.Equal("ShimCache.FileModified", injector.Timestamp.Field);
        Assert.Equal("0", injector.Attributes["ShimCache.Position"]);

        var c = Assert.Single(sink.Coverage);
        Assert.Equal(CollectionStatus.Collected, c.Status);
        Assert.Equal(4, c.ItemsRead);
        Assert.Contains(c.Limitations, l => l.Code == "SHIMCACHE.SHUTDOWN");
        Assert.Contains(c.Limitations, l => l.Code == "SHIMCACHE.TIME");
    }

    [Fact]
    public async Task The_windows_7_execution_flag_makes_a_likely_run()
    {
        var registry = new TestRegistry().Set(ShimCacheAnalyzer.Key, "AppCompatCache", ShimCacheBuilder.Windows7x64(
            (@"\??\C:\Users\player\Desktop\clicker.exe", T, 0x2),
            (@"\??\C:\Users\player\Desktop\viewer.exe", T, 0x0)));

        var sink = await PrefetchAnalyzerTests.RunAsync(new ShimCacheAnalyzer(Options, registry, new TestVolumes()));

        var clicker = sink.Evidence.Single(e => e.Target.FileName == "clicker.exe");
        Assert.Equal(@"C:\Users\player\Desktop\clicker.exe", clicker.Target.RecordedPath);
        Assert.Equal(EvidenceEventType.ExecutedLikely, clicker.EventType);
        Assert.Equal("0x2", clicker.Attributes["ShimCache.InsertFlags"]);
        Assert.Equal(EvidenceEventType.Existed, sink.Evidence.Single(e => e.Target.FileName == "viewer.exe").EventType);
    }

    [Fact]
    public async Task A_missing_or_unknown_value_is_stated()
    {
        var absent = await PrefetchAnalyzerTests.RunAsync(new ShimCacheAnalyzer(Options, new TestRegistry(), new TestVolumes()));
        Assert.Equal(CollectionStatus.Skipped, Assert.Single(absent.Coverage).Status);
        Assert.Contains(absent.Coverage[0].Limitations, l => l.Code == "SHIMCACHE.ABSENT");

        var unknown = await PrefetchAnalyzerTests.RunAsync(new ShimCacheAnalyzer(Options, new TestRegistry().Set(ShimCacheAnalyzer.Key, "AppCompatCache", new byte[] { 9, 9, 9, 9, 9 }), new TestVolumes()));
        Assert.Equal(CollectionStatus.Failed, Assert.Single(unknown.Coverage).Status);
        Assert.Contains(unknown.Coverage[0].Limitations, l => l.Code == "SHIMCACHE.FORMAT");
        Assert.Empty(unknown.Evidence);
    }
}
