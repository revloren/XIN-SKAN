using System.Globalization;
using XINSkan.Core.IO;
using XINSkan.Core.Paths;
using XINSkan.Core.Permissions;
using XINSkan.Core.Pipeline;
using XINSkan.Models;

namespace XINSkan.Analyzers.Network;

public sealed record NetworkOptions
{
    /// <summary>How many times the connection tables are read.</summary>
    public int Samples { get; init; } = 15;

    /// <summary>Pause between readings; Samples × Interval is how long connections are watched.</summary>
    public TimeSpan Interval { get; init; } = TimeSpan.FromSeconds(2);

    /// <summary>At most this many connection records are written; the rest are counted in the application records.</summary>
    public int MaxConnectionRecords { get; init; } = 500;

    /// <summary>A process talking to more distinct remote endpoints than this in the window is noted.</summary>
    public int ManyEndpoints { get; init; } = 30;
}

/// <summary>
/// Network Monitor (TZ section 12), only with the owner's recorded consent. Reads the system's own tables a number
/// of times while the investigation runs: which process holds which TCP/UDP socket, to which remote address and
/// port, how long a connection was seen, and the interfaces' byte counters. No packet is captured, no content is
/// read, no connection is opened, blocked or closed, nothing in the network configuration changes.
/// </summary>
public sealed class NetworkMonitorAnalyzer(NetworkOptions options, INetworkSource source, ISignatureVerifier signatures) : IAnalyzer
{
    public const string ModuleId = "network";
    private const string ParserName = "xinskan-network";
    private const string ParserVersion = "1";
    private static readonly CultureInfo Ru = CultureInfo.GetCultureInfo("ru-RU");

    /// <summary>Remote ports of ordinary traffic: web, DNS, time, Minecraft Java and Bedrock, push and voice services, mail.</summary>
    internal static readonly HashSet<int> CommonPorts = [80, 443, 53, 853, 123, 25565, 19132, 8080, 8443, 5222, 5228, 3478, 3479, 3480, 3481, 993, 995, 587, 465];

    public string Id => ModuleId;

    public string DisplayName => "Network Monitor";

    public AnalyzerRequirements Requirements { get; } = new() { RequiredConsents = [Consent.NetworkMonitoring], OptionalCapabilities = [Capability.Administrator] };

    private sealed class Connection
    {
        public required SocketEntry First { get; init; }

        public DateTimeOffset FirstSeen { get; init; }

        public DateTimeOffset LastSeen { get; set; }

        public int Seen { get; set; }

        public HashSet<string> States { get; } = new(StringComparer.Ordinal);
    }

    private sealed class Application
    {
        public required int Pid { get; init; }

        public ProcessEntry? Process { get; set; }

        public HashSet<(NetworkProtocol, int)> Listening { get; } = [];

        public HashSet<string> Remote { get; } = new(StringComparer.Ordinal);

        public HashSet<int> RemotePorts { get; } = [];

        public int LoopbackConnections { get; set; }

        public DateTimeOffset FirstSeen { get; set; } = DateTimeOffset.MaxValue;

        public DateTimeOffset LastSeen { get; set; } = DateTimeOffset.MinValue;
    }

    public async Task RunAsync(AnalyzerContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var limitations = new List<Limitation>
        {
            new("NET.LIVE_ONLY", "Видно только то, что происходило во время проверки: таблицы соединений Windows хранят текущее состояние. Прошлый трафик так не восстанавливается."),
            new("NET.NO_PER_PROCESS_BYTES", "Объём трафика по процессам Windows без трассировки не сообщает: для приложений указаны соединения, а байты — только по сетевым интерфейсам."),
            new("NET.NO_NAMES", "Имена удалённых узлов не определяются: запрос DNS был бы сетевой активностью, а кэш DNS Windows открывает только недокументированный интерфейс. Указаны адреса."),
            new("NET.HISTORY_IN_SRUM", "Прошлое использование сети по приложениям (около месяца, по часам: отправлено и получено) читает модуль SRUM — с этим же согласием."),
        };

        IReadOnlyList<InterfaceEntry> before;
        try
        {
            before = source.Interfaces();
        }
        catch (Exception ex) when (ex is PlatformNotSupportedException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            limitations.Add(new Limitation("NET.UNAVAILABLE", $"Сетевые таблицы не прочитаны: {ex.Message}"));
            await Coverage(context, CollectionStatus.Failed, 0, null, null, limitations, cancellationToken).ConfigureAwait(false);
            await context.Writer.AddErrorAsync(new ModuleError(ex.Message, ex.GetType().Name), cancellationToken).ConfigureAwait(false);
            return;
        }

        var start = context.Time.GetUtcNow();
        var connections = new Dictionary<(NetworkProtocol, string, int, string, int, int), Connection>();
        var apps = new Dictionary<int, Application>();
        var samples = 0;
        for (var i = 0; i < Math.Max(1, options.Samples); i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (i > 0 && options.Interval > TimeSpan.Zero)
            {
                await Task.Delay(options.Interval, context.Time, cancellationToken).ConfigureAwait(false);
            }

            IReadOnlyList<SocketEntry> sockets;
            try
            {
                sockets = source.Sockets();
            }
            catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
            {
                await context.Writer.AddErrorAsync(new ModuleError($"Таблица соединений не прочитана: {ex.Message}", ex.GetType().Name), cancellationToken).ConfigureAwait(false);
                continue;
            }

            samples++;
            var now = context.Time.GetUtcNow();
            foreach (var s in sockets)
            {
                if (!apps.TryGetValue(s.Pid, out var app))
                {
                    app = new Application { Pid = s.Pid };
                    apps[s.Pid] = app;
                }

                app.FirstSeen = app.FirstSeen < now ? app.FirstSeen : now;
                app.LastSeen = now;
                if (s.RemoteAddress is null || IsUnspecified(s.RemoteAddress) || s.State == "Listen")
                {
                    app.Listening.Add((s.Protocol, s.LocalPort));
                    continue;
                }

                if (IsLoopback(s.RemoteAddress))
                {
                    app.LoopbackConnections++;
                }
                else
                {
                    app.Remote.Add(Endpoint(s.RemoteAddress, s.RemotePort));
                    if (s.RemotePort is { } port)
                    {
                        app.RemotePorts.Add(port);
                    }
                }

                var key = (s.Protocol, s.LocalAddress, s.LocalPort, s.RemoteAddress, s.RemotePort ?? 0, s.Pid);
                if (!connections.TryGetValue(key, out var c))
                {
                    c = new Connection { First = s, FirstSeen = now };
                    connections[key] = c;
                }

                c.LastSeen = now;
                c.Seen++;
                c.States.Add(s.State);
            }

            context.Progress.Report(new ModuleProgress(Id, ModuleState.Running, $"Снимок {i + 1} из {options.Samples}: соединений {connections.Count.ToString("N0", Ru)}, программ {apps.Count.ToString("N0", Ru)}."));
        }

        var end = context.Time.GetUtcNow();
        IReadOnlyList<InterfaceEntry> after;
        try
        {
            after = source.Interfaces();
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            after = before;
            limitations.Add(new Limitation("NET.INTERFACES_END", $"Счётчики интерфейсов в конце наблюдения не прочитаны: {ex.Message}"));
        }

        foreach (var app in apps.Values)
        {
            app.Process = source.Process(app.Pid);
        }

        var written = 0L;
        foreach (var nic in after)
        {
            var was = before.FirstOrDefault(b => b.Id == nic.Id);
            await context.Writer.AddEvidenceAsync(InterfaceRecord(context, nic, was, start, end), cancellationToken).ConfigureAwait(false);
            written++;
        }

        var unreadable = 0;
        foreach (var app in apps.Values.OrderBy(a => a.Pid))
        {
            if (app.Process?.ImagePath is null && app.Pid > 4)
            {
                unreadable++;
            }

            await context.Writer.AddEvidenceAsync(ApplicationRecord(context, app, start, end), cancellationToken).ConfigureAwait(false);
            written++;
        }

        var connectionRecords = 0;
        var skipped = 0;
        foreach (var c in connections.Values.Where(c => !IsLoopback(c.First.RemoteAddress!)).OrderBy(c => c.FirstSeen).ThenBy(c => c.First.Pid))
        {
            if (connectionRecords >= options.MaxConnectionRecords)
            {
                skipped++;
                continue;
            }

            await context.Writer.AddEvidenceAsync(ConnectionRecord(context, c, apps[c.First.Pid], samples), cancellationToken).ConfigureAwait(false);
            connectionRecords++;
            written++;
        }

        if (skipped > 0)
        {
            limitations.Add(new Limitation("NET.CONNECTIONS_CAPPED", $"Соединений больше {options.MaxConnectionRecords}: отдельно записаны первые, ещё {skipped} учтены только в записях приложений."));
        }

        if (unreadable > 0)
        {
            limitations.Add(new Limitation("NET.PROCESS_ACCESS", $"Путь к программе не прочитан у {unreadable} процессов: для служб и чужих процессов нужны права администратора."));
        }

        await Coverage(context, samples == 0 ? CollectionStatus.Failed : CollectionStatus.Partial, written, start, end, limitations, cancellationToken).ConfigureAwait(false);
        context.Progress.Report(new ModuleProgress(Id, ModuleState.Running,
            $"Снимков {samples} за {(end - start).TotalSeconds:F0} с: программ {apps.Count}, соединений {connections.Count}, интерфейсов {after.Count}."));
    }

    private async Task Coverage(AnalyzerContext context, CollectionStatus status, long items, DateTimeOffset? start, DateTimeOffset? end, List<Limitation> limitations, CancellationToken ct) =>
        await context.Writer.AddCoverageAsync(new SourceCoverage
        {
            InvestigationId = context.InvestigationId,
            ModuleId = Id,
            Source = EvidenceSourceKind.Network,
            Scope = $"Таблицы TCP и UDP, сетевые интерфейсы; {Math.Max(1, options.Samples)} снимков с интервалом {options.Interval.TotalSeconds:F0} с",
            Status = status,
            ItemsRead = items,
            EarliestUtc = start,
            LatestUtc = end,
            Limitations = limitations,
        }, ct).ConfigureAwait(false);

    private Evidence InterfaceRecord(AnalyzerContext context, InterfaceEntry nic, InterfaceEntry? was, DateTimeOffset start, DateTimeOffset end)
    {
        var sent = was is null ? (long?)null : Math.Max(0, nic.BytesSent - was.BytesSent);
        var received = was is null ? (long?)null : Math.Max(0, nic.BytesReceived - was.BytesReceived);
        var attrs = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["Net.Kind"] = "interface",
            ["Net.Interface"] = nic.Name,
            ["Net.InterfaceType"] = nic.Kind,
            ["Net.Status"] = nic.Status,
            ["Net.BytesSentTotal"] = nic.BytesSent.ToString(CultureInfo.InvariantCulture),
            ["Net.BytesReceivedTotal"] = nic.BytesReceived.ToString(CultureInfo.InvariantCulture),
            ["Net.Traffic.Source"] = "счётчики интерфейса Windows (точные для интерфейса, без разбивки по программам)",
        };
        Put(attrs, "Net.Addresses", nic.Addresses.Count == 0 ? null : string.Join(", ", nic.Addresses));
        Put(attrs, "Net.Speed", nic.SpeedBitsPerSecond?.ToString(CultureInfo.InvariantCulture));
        Put(attrs, "Net.BytesSentDuring", sent?.ToString(CultureInfo.InvariantCulture));
        Put(attrs, "Net.BytesReceivedDuring", received?.ToString(CultureInfo.InvariantCulture));
        return Make(context, "interface:" + nic.Id, EvidenceEventType.Observed, null, null, nic.Name, Confidence.Informational,
            "Счётчики байтов ведёт сама Windows с момента включения интерфейса; разница за время проверки — трафик всех программ вместе.",
            $"Интерфейс {nic.Name} ({nic.Kind}, {nic.Description}): {nic.Status}; с включения отправлено {Bytes(nic.BytesSent)}, получено {Bytes(nic.BytesReceived)}"
            + (sent is null ? "." : $"; за {(end - start).TotalSeconds:F0} с проверки — {Bytes(sent.Value)} и {Bytes(received!.Value)}."),
            attrs);
    }

    private Evidence ApplicationRecord(AnalyzerContext context, Application app, DateTimeOffset start, DateTimeOffset end)
    {
        var path = app.Process?.ImagePath;
        var name = ProcessName(app.Pid, path);
        var reasons = Reasons(app, path, out var signature);
        var attrs = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["Net.Kind"] = "application",
            ["Net.Pid"] = app.Pid.ToString(CultureInfo.InvariantCulture),
            ["Net.RemoteEndpoints"] = app.Remote.Count.ToString(CultureInfo.InvariantCulture),
            ["Net.LoopbackConnections"] = app.LoopbackConnections.ToString(CultureInfo.InvariantCulture),
            ["Net.FirstSeen"] = app.FirstSeen.ToString("O", CultureInfo.InvariantCulture),
            ["Net.LastSeen"] = app.LastSeen.ToString("O", CultureInfo.InvariantCulture),
            ["Net.BytesSent"] = "недоступно",
            ["Net.BytesReceived"] = "недоступно",
            ["Net.Traffic.Source"] = "по программам Windows объём не сообщает без трассировки",
        };
        Put(attrs, "Net.Remote", app.Remote.Count == 0 ? null : string.Join(", ", app.Remote.Order(StringComparer.Ordinal).Take(20)) + (app.Remote.Count > 20 ? $" и ещё {app.Remote.Count - 20}" : string.Empty));
        Put(attrs, "Net.RemotePorts", app.RemotePorts.Count == 0 ? null : string.Join(", ", app.RemotePorts.Order()));
        Put(attrs, "Net.Listening", app.Listening.Count == 0 ? null : string.Join(", ", app.Listening.OrderBy(l => l.Item2).Select(l => $"{l.Item1.ToString().ToUpperInvariant()} {l.Item2}")));
        Put(attrs, "Net.Signature", signature);
        Put(attrs, "Net.Suspicion", reasons.Count == 0 ? null : string.Join("; ", reasons));
        Put(attrs, "Net.Minecraft", app.RemotePorts.Contains(25565) || IsJava(name) ? "да" : null);

        // Two independent reasons make a sign worth a look (Low); one is noted, never more (TZ 12.1).
        var confidence = reasons.Count >= 2 ? Confidence.Low : Confidence.Informational;
        var running = app.Process?.StartUtc is not null && path is not null;
        return Make(context, $"pid:{app.Pid}", running ? EvidenceEventType.Executed : EvidenceEventType.Observed,
            running ? new EvidenceTimestamp(app.Process!.StartUtc!.Value, "Process.CreationTime", TimestampPrecision.HundredNanoseconds) : null,
            path, name, confidence,
            (running ? "Процесс работал во время проверки (таблицы соединений Windows), время — момент его запуска. " : "Процесс владел сокетом во время проверки. ")
            + (reasons.Count == 0 ? "Признаков для внимания нет."
                : reasons.Count == 1 ? "Один признак — не повод для вывода: так выглядят и обычные программы."
                : "Несколько признаков вместе — повод посмотреть на программу; это не вывод о вредоносности или нарушении."),
            $"{name} (PID {app.Pid}{(path is null ? string.Empty : ", " + path)}): удалённых узлов {app.Remote.Count}"
            + (app.Listening.Count == 0 ? string.Empty : $", слушает портов: {app.Listening.Count}")
            + $" за {(end - start).TotalSeconds:F0} с наблюдения."
            + (reasons.Count == 0 ? string.Empty : " Причины: " + string.Join("; ", reasons) + "."),
            attrs);
    }

    private List<string> Reasons(Application app, string? path, out string? signature)
    {
        var reasons = new List<string>();
        signature = null;
        if (path is not null && app.Remote.Count > 0)
        {
            var result = signatures.Verify(path);
            signature = $"{result.Status}: {result.Detail}";
            if (result.Status is SignatureStatus.NotSigned or SignatureStatus.Tampered or SignatureStatus.Untrusted)
            {
                reasons.Add(result.Status == SignatureStatus.NotSigned ? "нет цифровой подписи" : "подпись недействительна или не доверена");
            }

            if (DropLocation(path) is { } where)
            {
                reasons.Add($"запущена из {where}");
            }
        }

        var unusual = app.RemotePorts.Where(p => !CommonPorts.Contains(p)).Order().ToList();
        if (unusual.Count > 0)
        {
            reasons.Add($"необычные удалённые порты: {string.Join(", ", unusual.Take(10))}");
        }

        if (app.Remote.Count > options.ManyEndpoints)
        {
            reasons.Add($"много соединений: {app.Remote.Count} разных узлов за время наблюдения");
        }

        return reasons;
    }

    private Evidence ConnectionRecord(AnalyzerContext context, Connection c, Application app, int samples)
    {
        var s = c.First;
        var path = app.Process?.ImagePath;
        var name = ProcessName(app.Pid, path);
        var remote = Endpoint(s.RemoteAddress!, s.RemotePort);
        var minecraft = s.RemotePort == 25565 || IsJava(name);
        var attrs = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["Net.Kind"] = "connection",
            ["Net.Protocol"] = s.Protocol.ToString().ToUpperInvariant(),
            ["Net.Local"] = Endpoint(s.LocalAddress, s.LocalPort),
            ["Net.Remote"] = remote,
            ["Net.RemoteAddress"] = s.RemoteAddress!,
            ["Net.RemotePort"] = (s.RemotePort ?? 0).ToString(CultureInfo.InvariantCulture),
            ["Net.State"] = string.Join(", ", c.States.Order(StringComparer.Ordinal)),
            ["Net.Pid"] = s.Pid.ToString(CultureInfo.InvariantCulture),
            ["Net.FirstSeen"] = c.FirstSeen.ToString("O", CultureInfo.InvariantCulture),
            ["Net.LastSeen"] = c.LastSeen.ToString("O", CultureInfo.InvariantCulture),
            ["Net.Seen"] = $"{c.Seen} из {samples}",
            ["Net.Duration"] = ((long)(c.LastSeen - c.FirstSeen).TotalSeconds).ToString(CultureInfo.InvariantCulture),
        };
        Put(attrs, "Net.Minecraft", minecraft ? "да" : null);
        return Make(context, $"pid:{s.Pid} {attrs["Net.Local"]} → {remote}", EvidenceEventType.Observed,
            new EvidenceTimestamp(c.FirstSeen, "Net.FirstSeen", TimestampPrecision.Seconds),
            path, name, Confidence.Informational,
            "Соединение из таблицы Windows в момент снимка. Видно, что оно было, с какого процесса и куда; содержимое не читается, объём по соединению Windows не сообщает.",
            $"{name} (PID {s.Pid}) → {remote}: {attrs["Net.State"]}, видно в {c.Seen} из {samples} снимков" + (minecraft ? "; похоже на соединение Minecraft." : "."),
            attrs);
    }

    private Evidence Make(AnalyzerContext context, string locator, EvidenceEventType type, EvidenceTimestamp? time, string? path, string name, Confidence confidence,
        string rationale, string description, Dictionary<string, string> attrs) => new()
    {
        EvidenceId = context.NewEvidenceId(),
        InvestigationId = context.InvestigationId,
        ModuleId = Id,
        Source = new SourceRef(EvidenceSourceKind.Network, "network-tables", ParserName, ParserVersion),
        Locator = locator,
        EventType = type,
        Timestamp = time,
        Target = new ObjectRef
        {
            RecordedPath = path,
            NormalizedPath = path is { Length: > 2 } && path[1] == ':' ? PathNormalizer.Normalize(path) : null,
            FileName = name,
        },
        Confidence = confidence,
        Rationale = rationale,
        CollectionStatus = CollectionStatus.Collected,
        Description = description,
        Attributes = attrs,
        CollectedAtUtc = context.Time.GetUtcNow(),
    };

    private static string ProcessName(int pid, string? path) =>
        path is null ? (pid <= 4 ? "System" : $"PID {pid}") : Path.GetFileName(path.Replace('\\', '/'));

    internal static string? DropLocation(string path)
    {
        var p = path.Replace('/', '\\');
        (string Segment, string Text)[] places =
        [
            (@"\Downloads\", "папки загрузок"), (@"\Desktop\", "рабочего стола"), (@"\AppData\Local\Temp\", "временной папки"),
            (@"\Windows\Temp\", "временной папки Windows"), (@"\$Recycle.Bin\", "Корзины"),
        ];
        foreach (var (segment, text) in places)
        {
            if (p.Contains(segment, StringComparison.OrdinalIgnoreCase))
            {
                return text;
            }
        }

        return null;
    }

    private static bool IsJava(string name) => name.Equals("javaw.exe", StringComparison.OrdinalIgnoreCase) || name.Equals("java.exe", StringComparison.OrdinalIgnoreCase);

    internal static bool IsLoopback(string address) => address.StartsWith("127.", StringComparison.Ordinal) || address is "::1";

    internal static bool IsUnspecified(string address) => address is "0.0.0.0" or "::" or "*";

    private static string Endpoint(string address, int? port) =>
        port is null ? address : address.Contains(':', StringComparison.Ordinal) ? $"[{address}]:{port}" : $"{address}:{port}";

    private static void Put(Dictionary<string, string> attrs, string key, string? value)
    {
        if (!string.IsNullOrEmpty(value))
        {
            attrs[key] = value;
        }
    }

    private static string Bytes(long b) => b switch
    {
        >= 1L << 30 => (b / (double)(1L << 30)).ToString("F1", Ru) + " ГБ",
        >= 1L << 20 => (b / (double)(1L << 20)).ToString("F1", Ru) + " МБ",
        >= 1L << 10 => (b / 1024.0).ToString("F1", Ru) + " КБ",
        _ => $"{b} Б",
    };
}
