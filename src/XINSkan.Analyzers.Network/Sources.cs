namespace XINSkan.Analyzers.Network;

public enum NetworkProtocol
{
    Tcp,
    Udp,
}

/// <summary>One row of the system's TCP or UDP table (GetExtendedTcpTable/GetExtendedUdpTable): who owns which socket now.</summary>
/// <param name="State">TCP state ("Established", "Listen", …); "Bound" for UDP.</param>
public sealed record SocketEntry(NetworkProtocol Protocol, string LocalAddress, int LocalPort, string? RemoteAddress, int? RemotePort, string State, int Pid);

/// <summary>A network interface and its counters since it came up (the system keeps them; nothing is captured).</summary>
/// <param name="Kind">"Wi-Fi", "Ethernet", "Loopback", "Tunnel", … from the interface type.</param>
public sealed record InterfaceEntry(
    string Id,
    string Name,
    string Description,
    string Kind,
    string Status,
    long? SpeedBitsPerSecond,
    IReadOnlyList<string> Addresses,
    long BytesSent,
    long BytesReceived);

/// <summary>What the system says about a process; the path is null when it cannot be read without more rights.</summary>
public sealed record ProcessEntry(int Pid, string? ImagePath, DateTimeOffset? StartUtc);

/// <summary>
/// Read-only view of the live network state. Implementations only query tables the system keeps; they never open
/// sockets, capture packets, change routes, firewall rules or connections.
/// </summary>
public interface INetworkSource
{
    IReadOnlyList<InterfaceEntry> Interfaces();

    IReadOnlyList<SocketEntry> Sockets();

    ProcessEntry? Process(int pid);
}

/// <summary>Used where the platform has no network tables (tests, non-Windows): states that nothing was read.</summary>
public sealed class NoNetworkSource : INetworkSource
{
    public static readonly NoNetworkSource Instance = new();

    public IReadOnlyList<InterfaceEntry> Interfaces() => throw new PlatformNotSupportedException("Сетевые таблицы доступны только в Windows.");

    public IReadOnlyList<SocketEntry> Sockets() => throw new PlatformNotSupportedException("Сетевые таблицы доступны только в Windows.");

    public ProcessEntry? Process(int pid) => null;
}
