using System.Runtime.Versioning;
using Microsoft.Win32;
using XINSkan.Analyzers.Execution;
using XINSkan.Platform.Windows.EventLog;
using XINSkan.Platform.Windows.IO;
using XINSkan.Platform.Windows.Registry;
using XINSkan.Security;

namespace XINSkan.Investigation;

/// <summary>A root of the live registry (HKEY_LOCAL_MACHINE or HKEY_CURRENT_USER), read only (RegistryReader opens every key without write access).</summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsRegistryView(RegistryHive hive) : IRegistryView
{
    public static readonly WindowsRegistryView Machine = new(RegistryHive.LocalMachine);

    public static readonly WindowsRegistryView CurrentUser = new(RegistryHive.CurrentUser);

    public IReadOnlyList<RegistryEntry>? Values(string key)
    {
        try
        {
            return RegistryReader.ReadValues(hive, key)?
                .Select(v => new RegistryEntry(v.Name, v.Value))
                .ToList();
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        {
            return null;
        }
    }

    public IReadOnlyList<string>? SubKeys(string key)
    {
        try
        {
            return RegistryReader.ReadSubKeyNames(hive, key);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        {
            return null;
        }
    }

    public long? LastWriteTime(string key)
    {
        try
        {
            return RegistryReader.ReadLastWriteTime(hive, key);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        {
            return null;
        }
    }
}

/// <summary>The volumes mounted now, with device paths and serials (query only).</summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsVolumeDirectory : IVolumeDirectory
{
    public static readonly WindowsVolumeDirectory Instance = new();

    public IReadOnlyList<KnownVolume> Volumes() =>
        VolumeNames.List().Select(v => new KnownVolume(v.Drive, v.DevicePath, v.Serial, v.Type == DriveType.Removable)).ToList();
}

/// <summary>Used where no volumes can be listed (tests, other platforms).</summary>
public sealed class NoVolumeDirectory : IVolumeDirectory
{
    public static readonly NoVolumeDirectory Instance = new();

    public IReadOnlyList<KnownVolume> Volumes() => [];
}

/// <summary>Writes every registry key the analyzers open to the audit log.</summary>
public sealed class AuditingRegistryView(IRegistryView inner, AuditLogger log, string root = "HKLM") : IRegistryView
{
    private readonly HashSet<string> _logged = new(StringComparer.OrdinalIgnoreCase);

    public IReadOnlyList<RegistryEntry>? Values(string key)
    {
        var result = inner.Values(key);
        Log(key, "KEY_QUERY_VALUE", result is not null);
        return result;
    }

    public IReadOnlyList<string>? SubKeys(string key)
    {
        var result = inner.SubKeys(key);
        Log(key, "KEY_ENUMERATE_SUB_KEYS", result is not null);
        return result;
    }

    public long? LastWriteTime(string key) => inner.LastWriteTime(key);

    private void Log(string key, string access, bool ok)
    {
        lock (_logged)
        {
            if (_logged.Add(access + "|" + key))
            {
                log.Record("read-registry", root + "\\" + key, access + " (read only)", ok ? "ok" : "not-found");
            }
        }
    }
}

/// <summary>The live event logs through the Windows Event Log API (query and render only).</summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsEventLogSource : IEventLogSource
{
    public static readonly WindowsEventLogSource Instance = new();

    private const int ChannelNotFound = 15007;
    private const int InvalidChannelPath = 15002;
    private const int AccessDenied = 5;

    public EventQueryResult Query(string channel, string xpath, int max)
    {
        try
        {
            var events = EventLogQuery.Query(channel, xpath, newestFirst: false, max: max + 1).ToList();
            var truncated = events.Count > max;
            return new EventQueryResult(truncated ? events[..max] : events, null, Truncated: truncated);
        }
        catch (System.ComponentModel.Win32Exception ex)
        {
            return ex.NativeErrorCode switch
            {
                ChannelNotFound or InvalidChannelPath => new EventQueryResult([], "журнала нет на этой системе", ChannelMissing: true),
                AccessDenied => new EventQueryResult([], "нет доступа (нужны права администратора)"),
                _ => new EventQueryResult([], $"{ex.Message} (код {ex.NativeErrorCode})"),
            };
        }
    }

    public DateTimeOffset? Oldest(string channel)
    {
        try
        {
            var first = EventLogQuery.Query(channel, "*", newestFirst: false, max: 1).FirstOrDefault();
            return first is null ? null : EventXml.Parse(first)?.TimeCreated;
        }
        catch (System.ComponentModel.Win32Exception)
        {
            return null;
        }
    }
}

/// <summary>Writes every event log query to the audit log.</summary>
public sealed class AuditingEventLogSource(IEventLogSource inner, AuditLogger log) : IEventLogSource
{
    public EventQueryResult Query(string channel, string xpath, int max)
    {
        var result = inner.Query(channel, xpath, max);
        log.Record("read-eventlog", channel + " " + xpath, "EvtQuery/EvtRender (read only)", result.Failure is null ? $"ok ({result.Events.Count})" : result.ChannelMissing ? "not-found" : "denied", result.Failure);
        return result;
    }

    public DateTimeOffset? Oldest(string channel) => inner.Oldest(channel);
}

/// <summary>The live network tables of the system XIN SKAN runs on (read-only queries, see NetworkTables).</summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsNetworkSource : XINSkan.Analyzers.Network.INetworkSource
{
    public static readonly WindowsNetworkSource Instance = new();

    public IReadOnlyList<XINSkan.Analyzers.Network.InterfaceEntry> Interfaces() =>
        XINSkan.Platform.Windows.Network.NetworkTables.Interfaces()
            .Select(i => new XINSkan.Analyzers.Network.InterfaceEntry(i.Id, i.Name, i.Description, i.Kind, i.Status, i.Speed, i.Addresses, i.BytesSent, i.BytesReceived))
            .ToList();

    public IReadOnlyList<XINSkan.Analyzers.Network.SocketEntry> Sockets() =>
        XINSkan.Platform.Windows.Network.NetworkTables.Sockets()
            .Select(s => new XINSkan.Analyzers.Network.SocketEntry(s.Tcp ? XINSkan.Analyzers.Network.NetworkProtocol.Tcp : XINSkan.Analyzers.Network.NetworkProtocol.Udp, s.LocalAddress, s.LocalPort, s.RemoteAddress, s.RemotePort, s.State, s.Pid))
            .ToList();

    public XINSkan.Analyzers.Network.ProcessEntry? Process(int pid)
    {
        var (path, start) = XINSkan.Platform.Windows.Network.NetworkTables.Process(pid);
        return new XINSkan.Analyzers.Network.ProcessEntry(pid, path, start);
    }
}

/// <summary>Writes the network-table queries to the audit log (what was read, never any content).</summary>
public sealed class AuditingNetworkSource(XINSkan.Analyzers.Network.INetworkSource inner, AuditLogger log) : XINSkan.Analyzers.Network.INetworkSource
{
    private int _socketReads;

    public IReadOnlyList<XINSkan.Analyzers.Network.InterfaceEntry> Interfaces()
    {
        var r = inner.Interfaces();
        log.Record("read-network", "interfaces", "GetAllNetworkInterfaces/GetIPStatistics (query only)", $"ok ({r.Count})", null);
        return r;
    }

    public IReadOnlyList<XINSkan.Analyzers.Network.SocketEntry> Sockets()
    {
        var r = inner.Sockets();
        if (_socketReads++ == 0)
        {
            log.Record("read-network", "tcp/udp tables", "GetExtendedTcpTable/GetExtendedUdpTable (query only)", $"ok ({r.Count})", "repeated for each snapshot; only the first read is logged");
        }

        return r;
    }

    public XINSkan.Analyzers.Network.ProcessEntry? Process(int pid) => inner.Process(pid);
}
