using System.Buffers.Binary;
using System.Globalization;
using System.Text;

namespace XINSkan.ExecutionFormats;

/// <summary>One hourly sample of the "Application Resource Usage" table: an application ran in that interval.</summary>
public sealed record SrumUsage(long Id, DateTimeOffset? Time, int AppId, int UserId, long ForegroundCycles, long BackgroundCycles, long FaceTimeMs, long BytesRead, long BytesWritten);

/// <summary>One sample of the "Network Data Usage" table: bytes an application sent and received on an interface.</summary>
public sealed record SrumNetwork(long Id, DateTimeOffset? Time, int AppId, int UserId, long InterfaceLuid, long BytesSent, long BytesReceived);

/// <summary>
/// System Resource Usage Monitor (C:\Windows\System32\sru\SRUDB.dat), read through <see cref="EseDatabase"/>:
/// the identifier map (applications, services, users), application resource usage and network data usage.
/// Table and column names: SRUM as documented by plaso's SRUM parser and libesedb. Never throws; problems are listed.
/// </summary>
public sealed class SrumDatabase
{
    public const string IdMapTable = "SruDbIdMapTable";
    public const string ResourceUsageTable = "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}";
    public const string NetworkUsageTable = "{973F5D5C-1D90-4944-BE8E-24B94231A174}";
    public const int MaxRowsPerTable = 3_000_000;

    private SrumDatabase(EseDatabase database) => Database = database;

    public EseDatabase Database { get; }

    /// <summary>IdIndex → application path, service or package name (IdType 0–2), or user SID (IdType 3).</summary>
    public Dictionary<int, string> Names { get; } = [];

    /// <summary>IdIndex values that name users (IdType 3).</summary>
    public HashSet<int> Users { get; } = [];

    public List<SrumUsage> Usage { get; } = [];

    /// <summary>The database has the application resource usage table (absent on some editions).</summary>
    public bool HasUsageTable { get; private set; }

    /// <summary>The database has the network data usage table (Windows Server keeps none).</summary>
    public bool HasNetworkTable { get; private set; }

    public List<SrumNetwork> Network { get; } = [];

    public List<string> Problems { get; } = [];

    /// <summary>Null when the bytes are not an ESE database.</summary>
    /// <param name="includeNetwork">Read the network data usage table (only with the owner's consent to network analysis).</param>
    public static SrumDatabase? Parse(ReadOnlyMemory<byte> data, bool includeNetwork = true)
    {
        var db = EseDatabase.Open(data);
        if (db is null)
        {
            return null;
        }

        var srum = new SrumDatabase(db);
        if (!db.Tables.TryGetValue(IdMapTable, out var ids))
        {
            srum.Problems.Add("Это база ESE, но не SRUM: нет таблицы SruDbIdMapTable.");
            srum.Problems.AddRange(db.Problems);
            return srum;
        }

        foreach (var r in db.Records(ids, MaxRowsPerTable))
        {
            if (r.AsInteger("IdIndex") is not { } index || r.AsInteger("IdType") is not { } type || r.Raw("IdBlob") is not { Length: > 0 } blob)
            {
                continue;
            }

            var name = type == 3 ? Sid(blob) : Encoding.Unicode.GetString(blob, 0, blob.Length & ~1).TrimEnd('\0');
            if (name is { Length: > 0 })
            {
                srum.Names[(int)index] = name;
                if (type == 3)
                {
                    srum.Users.Add((int)index);
                }
            }
        }

        srum.HasUsageTable = db.Tables.ContainsKey(ResourceUsageTable);
        srum.HasNetworkTable = db.Tables.ContainsKey(NetworkUsageTable);
        if (db.Tables.TryGetValue(ResourceUsageTable, out var usage))
        {
            foreach (var r in db.Records(usage, MaxRowsPerTable))
            {
                if (r.AsInteger("AppId") is not { } app)
                {
                    continue;
                }

                srum.Usage.Add(new SrumUsage(r.AsInteger("AutoIncId") ?? 0, r.OleDate("TimeStamp"), (int)app, (int)(r.AsInteger("UserId") ?? 0),
                    r.AsInteger("ForegroundCycleTime") ?? 0, r.AsInteger("BackgroundCycleTime") ?? 0, r.AsInteger("FaceTime") ?? 0,
                    (r.AsInteger("ForegroundBytesRead") ?? 0) + (r.AsInteger("BackgroundBytesRead") ?? 0),
                    (r.AsInteger("ForegroundBytesWritten") ?? 0) + (r.AsInteger("BackgroundBytesWritten") ?? 0)));
            }
        }

        if (!includeNetwork)
        {
            // Not read at all without consent.
        }
        else if (db.Tables.TryGetValue(NetworkUsageTable, out var network))
        {
            foreach (var r in db.Records(network, MaxRowsPerTable))
            {
                if (r.AsInteger("AppId") is not { } app)
                {
                    continue;
                }

                srum.Network.Add(new SrumNetwork(r.AsInteger("AutoIncId") ?? 0, r.OleDate("TimeStamp"), (int)app, (int)(r.AsInteger("UserId") ?? 0),
                    r.AsInteger("InterfaceLuid") ?? 0, r.AsInteger("BytesSent") ?? 0, r.AsInteger("BytesRecvd") ?? 0));
            }
        }

        srum.Problems.AddRange(db.Problems);
        return srum;
    }

    public string? Name(int id) => Names.TryGetValue(id, out var n) ? n : null;

    /// <summary>A binary security identifier as S-1-…; null when malformed.</summary>
    public static string? Sid(ReadOnlySpan<byte> b)
    {
        if (b.Length < 8 || b[0] != 1)
        {
            return null;
        }

        int count = b[1];
        if (b.Length < 8 + (4 * count))
        {
            return null;
        }

        ulong authority = 0;
        for (var i = 2; i < 8; i++)
        {
            authority = (authority << 8) | b[i];
        }

        var sb = new StringBuilder();
        sb.Append(CultureInfo.InvariantCulture, $"S-1-{authority}");
        for (var i = 0; i < count; i++)
        {
            sb.Append(CultureInfo.InvariantCulture, $"-{BinaryPrimitives.ReadUInt32LittleEndian(b[(8 + (4 * i))..])}");
        }

        return sb.ToString();
    }
}
