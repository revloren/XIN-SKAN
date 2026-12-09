using System.Runtime.Versioning;
using XINSkan.Analyzers.Network;
using XINSkan.Core.IO;
using XINSkan.Core.Permissions;
using XINSkan.Core.Pipeline;
using XINSkan.Correlation;
using XINSkan.FileHunterTests.Support;
using XINSkan.Models;
using XINSkan.Platform.Windows.Network;

namespace XINSkan.NetworkTests;

/// <summary>A network seen through a series of snapshots, as the system tables would show it.</summary>
internal sealed class ScriptedNetwork(IReadOnlyList<IReadOnlyList<SocketEntry>> snapshots, IReadOnlyDictionary<int, ProcessEntry> processes) : INetworkSource
{
    private int _socketCalls;
    private int _interfaceCalls;

    public static readonly DateTimeOffset Boot = new(2026, 11, 10, 6, 0, 0, TimeSpan.Zero);

    public IReadOnlyList<InterfaceEntry> Interfaces()
    {
        var extra = _interfaceCalls++ * 1_000_000L;
        return
        [
            new("{wifi}", "Беспроводная сеть", "Intel Wi-Fi 6 AX201", "Wi-Fi", "Up", 866_000_000, ["192.168.1.20", "fe80::1"], 5_000_000_000 + extra, 20_000_000_000 + (2 * extra)),
            new("{lo}", "Loopback Pseudo-Interface 1", "Software Loopback Interface 1", "Loopback", "Up", null, ["127.0.0.1", "::1"], 0, 0),
        ];
    }

    public IReadOnlyList<SocketEntry> Sockets() => snapshots[Math.Min(_socketCalls++, snapshots.Count - 1)];

    public ProcessEntry? Process(int pid) => processes.GetValueOrDefault(pid);
}

internal sealed class PathSignatures : ISignatureVerifier
{
    public SignatureResult Verify(string path) => path.Contains(@"\Downloads\", StringComparison.OrdinalIgnoreCase)
        ? new SignatureResult(SignatureStatus.NotSigned, "Нет подписи.")
        : new SignatureResult(SignatureStatus.Valid, "Microsoft Corporation");
}

public sealed class NetworkMonitorTests
{
    private const string Java = @"C:\Program Files\Java\jre-21\bin\javaw.exe";
    private const string Loader = @"C:\Users\player\Downloads\injector.exe";
    private const string Browser = @"C:\Program Files\Google\Chrome\Application\chrome.exe";

    private static readonly Dictionary<int, ProcessEntry> Processes = new()
    {
        [4242] = new(4242, Java, ScriptedNetwork.Boot.AddHours(2)),
        [5150] = new(5150, Loader, ScriptedNetwork.Boot.AddHours(2).AddMinutes(-1)),
        [7000] = new(7000, Browser, ScriptedNetwork.Boot.AddMinutes(5)),
        [900] = new(900, null, null), // a service whose path needs administrator rights
    };

    private static SocketEntry Tcp(int pid, string remote, int port, string state = "Established", int local = 50000) =>
        new(NetworkProtocol.Tcp, "192.168.1.20", local, remote, port, state, pid);

    private static List<SocketEntry> Snapshot(int i)
    {
        var list = new List<SocketEntry>
        {
            Tcp(4242, "203.0.113.7", 25565),                                    // Minecraft server, every snapshot
            new(NetworkProtocol.Tcp, "0.0.0.0", 445, null, null, "Listen", 4),  // System listens
            new(NetworkProtocol.Udp, "0.0.0.0", 5353, null, null, "Bound", 900),
            new(NetworkProtocol.Tcp, "127.0.0.1", 50100, "127.0.0.1", 50101, "Established", 7000), // loopback
            Tcp(7000, "142.250.74.110", 443),
        };

        // The loader talks to many hosts on an unusual port, only in the later snapshots.
        if (i >= 1)
        {
            for (var h = 0; h < 40; h++)
            {
                list.Add(Tcp(5150, $"198.51.100.{h + 1}", 7777, local: 51000 + h));
            }
        }

        return list;
    }

    private static async Task<(MemorySink Sink, InvestigationRunResult Run)> RunAsync(INetworkSource source, NetworkOptions? options = null, bool consent = true)
    {
        var sink = new MemorySink();
        var manager = new PermissionManager(new FixedProbe(), TimeProvider.System);
        if (consent)
        {
            manager.Grant(Consent.NetworkMonitoring, "Владелец ПК", "Разрешаю наблюдать сетевые соединения на время проверки");
        }

        var analyzer = new NetworkMonitorAnalyzer(options ?? new NetworkOptions { Samples = 3, Interval = TimeSpan.Zero }, source, new PathSignatures());
        var run = await new InvestigationRunner(sink, manager.Snapshot(), TimeProvider.System).RunAsync(Ulid.NewUlid(DateTimeOffset.UtcNow), [analyzer], CancellationToken.None);
        foreach (var e in sink.Evidence)
        {
            Assert.Empty(e.Validate());
        }

        return (sink, run);
    }

    private static Evidence App(MemorySink sink, int pid) =>
        sink.Evidence.Single(e => e.Attributes.GetValueOrDefault("Net.Kind") == "application" && e.Attributes["Net.Pid"] == pid.ToString(System.Globalization.CultureInfo.InvariantCulture));

    [Fact]
    public async Task Without_the_owners_consent_nothing_is_read()
    {
        var source = new ScriptedNetwork([Snapshot(0)], Processes);
        var (sink, run) = await RunAsync(source, consent: false);
        Assert.Equal(ModuleState.Skipped, Assert.Single(run.Modules).State);
        Assert.Empty(sink.Evidence);
    }

    [Fact]
    public async Task Connections_are_tied_to_processes_and_interfaces_counted()
    {
        var source = new ScriptedNetwork([Snapshot(0), Snapshot(1), Snapshot(2)], Processes);
        var (sink, run) = await RunAsync(source);
        Assert.Equal(ModuleState.Completed, Assert.Single(run.Modules).State);
        var ev = sink.Evidence;
        Assert.All(ev, e => Assert.Equal(EvidenceSourceKind.Network, e.Source.Kind));

        // Interfaces: counters since boot and the difference over the observation.
        var wifi = ev.Single(e => e.Attributes.GetValueOrDefault("Net.Interface") == "Беспроводная сеть");
        Assert.Equal("Wi-Fi", wifi.Attributes["Net.InterfaceType"]);
        Assert.Equal("1000000", wifi.Attributes["Net.BytesSentDuring"]);
        Assert.Equal("2000000", wifi.Attributes["Net.BytesReceivedDuring"]);
        Assert.Equal("5001000000", wifi.Attributes["Net.BytesSentTotal"]);

        // Minecraft: the running game is a trace of execution, with its start time.
        var java = App(sink, 4242);
        Assert.Equal(EvidenceEventType.Executed, java.EventType);
        Assert.Equal(ScriptedNetwork.Boot.AddHours(2), java.Timestamp!.ValueUtc);
        Assert.Equal(Java, java.Target.RecordedPath);
        Assert.Equal("да", java.Attributes["Net.Minecraft"]);
        Assert.Equal("недоступно", java.Attributes["Net.BytesSent"]);
        Assert.Equal(Confidence.Informational, java.Confidence);

        var server = ev.Single(e => e.Attributes.GetValueOrDefault("Net.Kind") == "connection" && e.Attributes["Net.Remote"] == "203.0.113.7:25565");
        Assert.Equal("3 из 3", server.Attributes["Net.Seen"]);
        Assert.Contains("похоже на соединение Minecraft", server.Description, StringComparison.Ordinal);

        // The loader: several independent reasons together make a Low sign, never more.
        var loader = App(sink, 5150);
        Assert.Equal(Confidence.Low, loader.Confidence);
        Assert.Contains("нет цифровой подписи", loader.Attributes["Net.Suspicion"], StringComparison.Ordinal);
        Assert.Contains("запущена из папки загрузок", loader.Attributes["Net.Suspicion"], StringComparison.Ordinal);
        Assert.Contains("необычные удалённые порты: 7777", loader.Attributes["Net.Suspicion"], StringComparison.Ordinal);
        Assert.Contains("много соединений: 40", loader.Attributes["Net.Suspicion"], StringComparison.Ordinal);
        Assert.Contains("не вывод о вредоносности", loader.Rationale, StringComparison.Ordinal);
        Assert.Equal("2 из 3", ev.First(e => e.Attributes.GetValueOrDefault("Net.Kind") == "connection" && e.Attributes["Net.Pid"] == "5150").Attributes["Net.Seen"]);

        // An ordinary signed browser on port 443: no reasons; loopback is not a remote host.
        var browser = App(sink, 7000);
        Assert.Equal(Confidence.Informational, browser.Confidence);
        Assert.False(browser.Attributes.ContainsKey("Net.Suspicion"));
        Assert.Equal("1", browser.Attributes["Net.RemoteEndpoints"]);
        Assert.DoesNotContain(ev, e => e.Attributes.GetValueOrDefault("Net.Kind") == "connection" && e.Attributes["Net.Remote"].StartsWith("127.", StringComparison.Ordinal));

        // Listening sockets are part of the application record; a path that cannot be read is said so.
        Assert.Equal("TCP 445", App(sink, 4).Attributes["Net.Listening"]);
        var service = App(sink, 900);
        Assert.Equal(EvidenceEventType.Observed, service.EventType);
        Assert.Equal("UDP 5353", service.Attributes["Net.Listening"]);

        var coverage = Assert.Single(sink.Coverage);
        Assert.Equal(EvidenceSourceKind.Network, coverage.Source);
        Assert.Contains(coverage.Limitations, l => l.Code == "NET.NO_PER_PROCESS_BYTES");
        Assert.Contains(coverage.Limitations, l => l.Code == "NET.LIVE_ONLY");
        Assert.Contains(coverage.Limitations, l => l.Code == "NET.PROCESS_ACCESS");
    }

    [Fact]
    public async Task One_reason_alone_is_only_noted()
    {
        var fromDownloads = new Dictionary<int, ProcessEntry> { [1] = new(1, @"C:\Users\p\Downloads\tool.exe", ScriptedNetwork.Boot) };
        var (sink, _) = await RunAsync(new ScriptedNetwork([[Tcp(1, "93.184.216.34", 443)]], fromDownloads));
        Assert.Equal(Confidence.Low, App(sink, 1).Confidence); // unsigned + from Downloads: two reasons

        var portOnly = new Dictionary<int, ProcessEntry> { [1] = new(1, @"C:\Games\Server\server.exe", ScriptedNetwork.Boot) };
        (sink, _) = await RunAsync(new ScriptedNetwork([[Tcp(1, "93.184.216.34", 27015)]], portOnly));
        var app = App(sink, 1);
        Assert.Equal(Confidence.Informational, app.Confidence);
        Assert.Contains("Один признак — не повод для вывода", app.Rationale, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Too_many_connections_are_capped_and_said_so()
    {
        var (sink, _) = await RunAsync(new ScriptedNetwork([Snapshot(1)], Processes), new NetworkOptions { Samples = 1, Interval = TimeSpan.Zero, MaxConnectionRecords = 5 });
        Assert.Equal(5, sink.Evidence.Count(e => e.Attributes.GetValueOrDefault("Net.Kind") == "connection"));
        Assert.Contains(Assert.Single(sink.Coverage).Limitations, l => l.Code == "NET.CONNECTIONS_CAPPED");
        Assert.Equal("40", App(sink, 5150).Attributes["Net.RemoteEndpoints"]);
    }

    [Fact]
    public async Task Without_network_tables_the_module_says_so_and_records_nothing()
    {
        var (sink, run) = await RunAsync(NoNetworkSource.Instance);
        Assert.Empty(sink.Evidence);
        var coverage = Assert.Single(sink.Coverage);
        Assert.Equal(CollectionStatus.Failed, coverage.Status);
        Assert.Contains(coverage.Limitations, l => l.Code == "NET.UNAVAILABLE");
        Assert.NotEqual(ModuleState.Failed, Assert.Single(run.Modules).State);
    }

    [Fact]
    public void Network_records_are_their_own_source_family()
    {
        var f = new EvidenceFacts(Ulid.NewUlid(DateTimeOffset.UtcNow), "network", EvidenceSourceKind.Network, EvidenceEventType.Executed, DateTimeOffset.UtcNow, Loader,
            XINSkan.Core.Paths.PathNormalizer.Normalize(Loader), "injector.exe", null, null, null, null, Confidence.Low, new Dictionary<string, string>());
        Assert.Equal("network", CorrelationEngine.Family(f));
    }

    [Theory]
    [InlineData("Ethernet 3-WFP Native MAC Layer LightWeight Filter-0000", true)]
    [InlineData("vEthernet (nat)-QoS Packet Scheduler-0000", true)]
    [InlineData("Ethernet 3", false)]
    [InlineData("Беспроводная сеть", false)]
    public void Filter_driver_bindings_are_not_interfaces(string name, bool filter) => Assert.Equal(filter, InterfaceNames.IsFilterBinding(name));

    [Theory]
    [InlineData(@"C:\Users\p\Downloads\x.exe", "папки загрузок")]
    [InlineData(@"C:\Users\p\AppData\Local\Temp\7zS1\x.exe", "временной папки")]
    [InlineData(@"C:\Program Files\x\x.exe", null)]
    public void Drop_locations_are_recognised(string path, string? where) => Assert.Equal(where, NetworkMonitorAnalyzer.DropLocation(path));
}

/// <summary>Runs only on Windows.</summary>
public sealed class WindowsFactAttribute : FactAttribute
{
    public WindowsFactAttribute()
    {
        if (!OperatingSystem.IsWindows())
        {
            Skip = "Requires Windows.";
        }
    }
}

/// <summary>The real tables of the machine the tests run on (CI: a Windows runner).</summary>
public sealed class NetworkTablesTests(ITestOutputHelper output)
{
    [WindowsFact]
    [SupportedOSPlatform("windows")]
    public void The_real_tables_are_read_and_tied_to_processes()
    {
        var sockets = NetworkTables.Sockets();
        output.WriteLine($"sockets {sockets.Count}: TCP {sockets.Count(s => s.Tcp)}, listening {sockets.Count(s => s.State == "Listen")}, UDP {sockets.Count(s => !s.Tcp)}");
        Assert.Contains(sockets, s => s.Tcp && s.State == "Listen");
        Assert.Contains(sockets, s => !s.Tcp);
        Assert.All(sockets, s => Assert.InRange(s.LocalPort, 0, 65535));
        Assert.All(sockets.Where(s => s.State == "Established"), s => Assert.NotNull(s.RemoteAddress));
        Assert.Contains(sockets, s => s.Tcp && s.LocalAddress.Contains(':', StringComparison.Ordinal)); // IPv6 rows parsed

        var interfaces = NetworkTables.Interfaces();
        foreach (var i in interfaces)
        {
            output.WriteLine($"{i.Kind} {i.Name}: {i.Status}, sent {i.BytesSent}, received {i.BytesReceived}");
        }

        Assert.Contains(interfaces, i => i.Kind == "Loopback");
        Assert.DoesNotContain(interfaces, i => InterfaceNames.IsFilterBinding(i.Name)); // seen on the CI runner before the filter
        Assert.Contains(interfaces, i => i.Status == "Up" && i.BytesReceived > 0 && i.Kind != "Loopback");

        // Our own process: path and start time with query-limited rights.
        var (path, start) = NetworkTables.Process(Environment.ProcessId);
        output.WriteLine($"self {Environment.ProcessId}: {path} {start:O}");
        Assert.True(string.Equals(Environment.ProcessPath, path, StringComparison.OrdinalIgnoreCase), $"{path} vs {Environment.ProcessPath}");
        Assert.NotNull(start);
        Assert.True(start <= DateTimeOffset.UtcNow);

        // A process that owns a listening socket resolves too, or honestly does not (services without admin).
        var owner = sockets.First(s => s.State == "Listen" && s.Pid > 4).Pid;
        output.WriteLine($"listener {owner}: {NetworkTables.Process(owner).Path ?? "(нет доступа)"}");
        Assert.Equal((null, null), NetworkTables.Process(0));
    }
}
