using System.Buffers.Binary;
using System.ComponentModel;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using XINSkan.Platform.Windows.Native;

namespace XINSkan.Platform.Windows.Network;

/// <summary>A row of the TCP or UDP owner table.</summary>
public sealed record SocketRow(bool Tcp, string LocalAddress, int LocalPort, string? RemoteAddress, int? RemotePort, string State, int Pid);

/// <summary>A network interface and the byte counters Windows keeps for it.</summary>
public sealed record InterfaceRow(string Id, string Name, string Description, string Kind, string Status, long? Speed, IReadOnlyList<string> Addresses, long BytesSent, long BytesReceived);

/// <summary>Interface names, independent of the platform (so they can be checked anywhere).</summary>
public static class InterfaceNames
{
    /// <summary>"Ethernet 3-WFP Native MAC Layer LightWeight Filter-0000", "…-QoS Packet Scheduler-0000": a filter driver bound to an adapter.</summary>
    public static bool IsFilterBinding(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        return name.Length > 5 && name[^5] == '-' && name[^4..].All(char.IsAsciiDigit)
               && (name.Contains("Filter", StringComparison.OrdinalIgnoreCase) || name.Contains("Scheduler", StringComparison.OrdinalIgnoreCase));
    }
}

/// <summary>
/// Reads the live network state through query-only interfaces: GetExtendedTcpTable/GetExtendedUdpTable (which
/// process owns which socket), the interface list and counters (System.Net.NetworkInformation), and a process's
/// image path and start time (OpenProcess with PROCESS_QUERY_LIMITED_INFORMATION only). Nothing here opens a
/// socket, sends a packet, captures traffic, or changes a connection, route or firewall rule.
/// </summary>
[SupportedOSPlatform("windows")]
public static class NetworkTables
{
    private const int AfInet = 2;
    private const int AfInet6 = 23;
    private const int TcpTableOwnerPidAll = 5;
    private const int UdpTableOwnerPid = 1;
    private const uint ErrorInsufficientBuffer = 122;

    private static readonly string[] TcpStates =
    [
        "Unknown", "Closed", "Listen", "SynSent", "SynReceived", "Established", "FinWait1", "FinWait2", "CloseWait", "Closing", "LastAck", "TimeWait", "DeleteTcb",
    ];

    public static IReadOnlyList<SocketRow> Sockets()
    {
        // Row layouts: MIB_TCPROW_OWNER_PID (24 bytes), MIB_TCP6ROW_OWNER_PID (56), MIB_UDPROW_OWNER_PID (12), MIB_UDP6ROW_OWNER_PID (28).
        var rows = new List<SocketRow>();
        rows.AddRange(Read(true, AfInet, 24, (b, o) => new SocketRow(true, V4(b, o + 4), Port(b, o + 8), V4(b, o + 12), Port(b, o + 16), State(b, o), Pid(b, o + 20))));
        rows.AddRange(Read(true, AfInet6, 56, (b, o) => new SocketRow(true, V6(b, o), Port(b, o + 20), V6(b, o + 24), Port(b, o + 44), State(b, o + 48), Pid(b, o + 52))));
        rows.AddRange(Read(false, AfInet, 12, (b, o) => new SocketRow(false, V4(b, o), Port(b, o + 4), null, null, "Bound", Pid(b, o + 8))));
        rows.AddRange(Read(false, AfInet6, 28, (b, o) => new SocketRow(false, V6(b, o), Port(b, o + 20), null, null, "Bound", Pid(b, o + 24))));
        return rows;
    }

    public static IReadOnlyList<InterfaceRow> Interfaces()
    {
        var list = new List<InterfaceRow>();
        foreach (var n in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (InterfaceNames.IsFilterBinding(n.Name))
            {
                continue; // a filter driver bound to an adapter: the same counters as the adapter itself
            }

            long sent = 0, received = 0;
            try
            {
                var stats = n.GetIPStatistics();
                sent = stats.BytesSent;
                received = stats.BytesReceived;
            }
            catch (NetworkInformationException)
            {
                // Counters are unavailable for some virtual adapters; the interface is still listed.
            }

            var addresses = n.GetIPProperties().UnicastAddresses.Select(a => a.Address.ToString()).ToList();
            list.Add(new InterfaceRow(n.Id, n.Name, n.Description, Kind(n.NetworkInterfaceType), n.OperationalStatus.ToString(), n.Speed > 0 ? n.Speed : null, addresses, sent, received));
        }

        return list;
    }

    /// <summary>Image path and start time of a process; nulls when the process is gone or the access is not granted.</summary>
    public static (string? Path, DateTimeOffset? StartUtc) Process(int pid)
    {
        if (pid <= 4)
        {
            return (null, null); // Idle and System have no image file.
        }

        using var handle = NativeMethods.OpenProcess(NativeMethods.ProcessQueryLimitedInformation, false, (uint)pid);
        if (handle.IsInvalid)
        {
            return (null, null);
        }

        string? path = null;
        var buffer = new char[32768];
        var size = buffer.Length;
        if (NativeMethods.QueryFullProcessImageNameW(handle, 0, buffer, ref size))
        {
            path = new string(buffer, 0, size);
        }

        DateTimeOffset? start = null;
        if (NativeMethods.GetProcessTimes(handle, out var creation, out _, out _, out _) && creation > 0)
        {
            start = new DateTimeOffset(DateTime.FromFileTimeUtc(creation), TimeSpan.Zero);
        }

        return (path, start);
    }

    private static List<SocketRow> Read(bool tcp, int family, int rowSize, Func<byte[], int, SocketRow> parse)
    {
        var size = 0;
        for (var attempt = 0; attempt < 5; attempt++)
        {
            var buffer = size == 0 ? IntPtr.Zero : Marshal.AllocHGlobal(size);
            try
            {
                var rc = tcp
                    ? NativeMethods.GetExtendedTcpTable(buffer, ref size, false, family, TcpTableOwnerPidAll, 0)
                    : NativeMethods.GetExtendedUdpTable(buffer, ref size, false, family, UdpTableOwnerPid, 0);
                if (rc == ErrorInsufficientBuffer)
                {
                    continue; // size now holds what is needed; the table may also have grown since
                }

                if (rc != 0)
                {
                    throw new Win32Exception((int)rc, $"{(tcp ? "GetExtendedTcpTable" : "GetExtendedUdpTable")} ({(family == AfInet ? "IPv4" : "IPv6")}) вернула {rc}.");
                }

                if (buffer == IntPtr.Zero)
                {
                    return [];
                }

                var bytes = new byte[size];
                Marshal.Copy(buffer, bytes, 0, size);
                var count = BinaryPrimitives.ReadInt32LittleEndian(bytes);
                var rows = new List<SocketRow>(Math.Max(0, count));
                for (var i = 0; i < count && 4 + ((i + 1) * rowSize) <= size; i++)
                {
                    rows.Add(parse(bytes, 4 + (i * rowSize)));
                }

                return rows;
            }
            finally
            {
                if (buffer != IntPtr.Zero)
                {
                    Marshal.FreeHGlobal(buffer);
                }
            }
        }

        throw new InvalidOperationException("Таблица соединений менялась быстрее, чем её удавалось прочитать.");
    }

    private static string V4(byte[] b, int o) => new IPAddress(b.AsSpan(o, 4)).ToString();

    private static string V6(byte[] b, int o) => new IPAddress(b.AsSpan(o, 16)).ToString();

    /// <summary>Ports are stored in network byte order in the low 16 bits of a DWORD.</summary>
    private static int Port(byte[] b, int o) => (b[o] << 8) | b[o + 1];

    private static int Pid(byte[] b, int o) => BinaryPrimitives.ReadInt32LittleEndian(b.AsSpan(o, 4));

    private static string State(byte[] b, int o)
    {
        var s = BinaryPrimitives.ReadInt32LittleEndian(b.AsSpan(o, 4));
        return s >= 0 && s < TcpStates.Length ? TcpStates[s] : s.ToString(System.Globalization.CultureInfo.InvariantCulture);
    }

    private static string Kind(NetworkInterfaceType t) => t switch
    {
        NetworkInterfaceType.Wireless80211 => "Wi-Fi",
        NetworkInterfaceType.Ethernet or NetworkInterfaceType.Ethernet3Megabit or NetworkInterfaceType.FastEthernetT or NetworkInterfaceType.FastEthernetFx or NetworkInterfaceType.GigabitEthernet => "Ethernet",
        NetworkInterfaceType.Loopback => "Loopback",
        NetworkInterfaceType.Tunnel => "Tunnel",
        NetworkInterfaceType.Ppp => "PPP",
        NetworkInterfaceType.Wwanpp or NetworkInterfaceType.Wwanpp2 => "Мобильная сеть",
        _ => t.ToString(),
    };
}
