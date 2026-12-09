using System.Buffers.Binary;
using System.Text;

namespace XINSkan.CloudFormats;

/// <summary>A value of a SQLite record: null, integer, real, text or blob.</summary>
public readonly record struct SqliteValue(object? Value)
{
    public bool IsNull => Value is null;

    public long? AsInt64 => Value switch
    {
        long l => l,
        double d when d == Math.Floor(d) && Math.Abs(d) < 9e15 => (long)d,
        string s when long.TryParse(s, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var l) => l,
        _ => null,
    };

    public string? Text => Value switch
    {
        string s => s,
        long l => l.ToString(System.Globalization.CultureInfo.InvariantCulture),
        byte[] b => Encoding.UTF8.GetString(b),
        _ => null,
    };

    public byte[]? Blob => Value as byte[];
}

/// <summary>A row of a table: its rowid and the values by column name (from the table's CREATE statement).</summary>
public sealed class SqliteRow(long rowId, IReadOnlyList<string> columns, SqliteValue[] values)
{
    public long RowId { get; } = rowId;

    public SqliteValue this[string column]
    {
        get
        {
            for (var i = 0; i < columns.Count; i++)
            {
                if (string.Equals(columns[i], column, StringComparison.OrdinalIgnoreCase))
                {
                    return i < values.Length ? values[i] : default;
                }
            }

            return default;
        }
    }

    public bool Has(string column) => columns.Any(c => string.Equals(c, column, StringComparison.OrdinalIgnoreCase));
}

/// <summary>
/// Reads tables of a SQLite 3 database file from bytes, never through SQLite itself, so a database that its program
/// keeps open (browser histories) is read through the same read-only, fully shared handle as every other source,
/// and nothing is written next to it. A write-ahead log (-wal) is applied in memory: the latest version of each
/// page from frames up to the last valid commit, with salts and checksums verified. Only the B-tree pages of the
/// tables asked for are visited. Bounds: page size 512–65536, at most <see cref="MaxRows"/> rows per table,
/// overflow chains and tree depth limited, so a damaged or hostile file cannot loop or exhaust memory.
/// </summary>
public sealed class SqliteFile
{
    public const int MaxRows = 1_000_000;
    private const int MaxDepth = 32;
    private static readonly byte[] Magic = "SQLite format 3\0"u8.ToArray();

    private readonly byte[] _db;
    private readonly Dictionary<uint, (byte[] Data, int Offset)> _wal = [];
    private readonly int _pageSize;
    private readonly int _usable;
    private readonly Encoding _text;
    private readonly uint _pageCount;
    private readonly List<string> _problems = [];
    private List<(string Type, string Name, uint Root, string? Sql)>? _schema;

    private SqliteFile(byte[] db, byte[]? wal)
    {
        _db = db;
        var ps = BinaryPrimitives.ReadUInt16BigEndian(db.AsSpan(16, 2));
        _pageSize = ps == 1 ? 65536 : ps;
        if (_pageSize < 512 || (_pageSize & (_pageSize - 1)) != 0)
        {
            throw new InvalidDataException($"Размер страницы {_pageSize} — не база SQLite.");
        }

        _usable = _pageSize - db[20];
        if (_usable < 480)
        {
            throw new InvalidDataException("Слишком большой зарезервированный участок страницы.");
        }

        _text = BinaryPrimitives.ReadUInt32BigEndian(db.AsSpan(56, 4)) switch
        {
            2 => Encoding.Unicode,
            3 => Encoding.BigEndianUnicode,
            _ => Encoding.UTF8,
        };
        _pageCount = (uint)(db.Length / _pageSize);
        if (wal is { Length: > 32 })
        {
            ApplyWal(wal);
        }
    }

    /// <summary>What could not be used: a damaged WAL tail, a page outside the file, a cut overflow chain.</summary>
    public IReadOnlyList<string> Problems => _problems;

    /// <summary>Committed frames taken from the write-ahead log.</summary>
    public int WalPages => _wal.Count;

    /// <summary>How many pages have been read so far (tests show that a row lookup reads only its path).</summary>
    internal int PagesRead { get; private set; }

    public static bool LooksLikeSqlite(ReadOnlySpan<byte> header) => header.Length >= 16 && header[..16].SequenceEqual(Magic);

    /// <exception cref="InvalidDataException">Not a SQLite 3 database.</exception>
    public static SqliteFile Open(byte[] database, byte[]? wal = null)
    {
        ArgumentNullException.ThrowIfNull(database);
        if (database.Length < 512 || !LooksLikeSqlite(database))
        {
            throw new InvalidDataException("Файл не является базой SQLite 3.");
        }

        return new SqliteFile(database, wal);
    }

    /// <summary>Tables and indexes from sqlite_schema (type, name, root page, CREATE statement).</summary>
    public IReadOnlyList<(string Type, string Name, uint Root, string? Sql)> Schema()
    {
        if (_schema is not null)
        {
            return _schema;
        }

        var list = new List<(string, string, uint, string?)>();
        foreach (var (_, v) in Scan(1))
        {
            if (v.Length >= 5 && v[0].Text is { } type && v[1].Text is { } name && v[3].AsInt64 is { } root and > 0 and <= uint.MaxValue)
            {
                list.Add((type, name, (uint)root, v[4].Text));
            }
        }

        _schema = list;
        return list;
    }

    public bool HasTable(string name) => Schema().Any(s => s.Type == "table" && string.Equals(s.Name, name, StringComparison.OrdinalIgnoreCase));

    /// <summary>The rows of one table, with column names from its CREATE statement; empty when the table is absent.</summary>
    public IEnumerable<SqliteRow> Rows(string table)
    {
        var entry = Schema().FirstOrDefault(s => s.Type == "table" && string.Equals(s.Name, table, StringComparison.OrdinalIgnoreCase));
        if (entry.Name is null)
        {
            yield break;
        }

        var (columns, rowIdAlias, real) = Declare(entry.Sql ?? string.Empty);
        foreach (var (rowId, values) in Scan(entry.Root))
        {
            yield return Finish(rowId, columns, rowIdAlias, real, values);
        }
    }

    /// <summary>
    /// One row by rowid, found by descending the table B-tree: only the pages on the path to it are read, so looking
    /// up the rows a download refers to does not read the rest of a table (such as a browser's visit history).
    /// </summary>
    public SqliteRow? Row(string table, long rowId)
    {
        var entry = Schema().FirstOrDefault(s => s.Type == "table" && string.Equals(s.Name, table, StringComparison.OrdinalIgnoreCase));
        if (entry.Name is null)
        {
            return null;
        }

        var (columns, rowIdAlias, real) = Declare(entry.Sql ?? string.Empty);
        var number = entry.Root;
        for (var depth = 0; depth <= MaxDepth; depth++)
        {
            var page = Page(number);
            if (page.IsEmpty)
            {
                return null;
            }

            var h = number == 1 ? 100 : 0;
            var type = page[h];
            var cells = Cells(page, h);
            if (type == 0x0D)
            {
                for (var i = 0; i < cells; i++)
                {
                    var ptr = BinaryPrimitives.ReadUInt16BigEndian(page.Slice(h + 8 + (2 * i), 2));
                    var pos = (int)ptr;
                    if (ptr >= page.Length)
                    {
                        continue;
                    }

                    Varint(page, ref pos);
                    if (Varint(page, ref pos) == rowId && LeafCell(number, ptr) is { } found)
                    {
                        return Finish(rowId, columns, rowIdAlias, real, found.Item2);
                    }
                }

                return null;
            }

            if (type != 0x05)
            {
                return null;
            }

            // Interior cell: left child holds rowids <= key; the right-most pointer holds the rest.
            var next = BinaryPrimitives.ReadUInt32BigEndian(page.Slice(h + 8, 4));
            for (var i = 0; i < cells; i++)
            {
                var ptr = BinaryPrimitives.ReadUInt16BigEndian(page.Slice(h + 12 + (2 * i), 2));
                if (ptr + 4 > page.Length)
                {
                    continue;
                }

                var pos = ptr + 4;
                if (rowId <= Varint(page, ref pos))
                {
                    next = BinaryPrimitives.ReadUInt32BigEndian(page.Slice(ptr, 4));
                    break;
                }
            }

            number = next;
        }

        return null;
    }

    /// <summary>Column names of a CREATE TABLE statement and the index of an INTEGER PRIMARY KEY column (the rowid alias).</summary>
    internal static (List<string> Columns, int RowIdAlias) Columns(string sql) => Declare(sql) is var d ? (d.Columns, d.RowIdAlias) : default;

    /// <summary>Columns, the rowid alias, and which columns have REAL affinity (SQLite stores whole REAL values as integers).</summary>
    internal static (List<string> Columns, int RowIdAlias, HashSet<int> Real) Declare(string sql)
    {
        var open = sql.IndexOf('(', StringComparison.Ordinal);
        var close = sql.LastIndexOf(')');
        var columns = new List<string>();
        var real = new HashSet<int>();
        var alias = -1;
        if (open < 0 || close <= open)
        {
            return (columns, alias, real);
        }

        foreach (var part in SplitTopLevel(sql[(open + 1)..close]))
        {
            var p = part.Trim();
            var head = p.Split((char[])[' ', '\t', '\r', '\n'], 2, StringSplitOptions.RemoveEmptyEntries);
            if (head.Length == 0)
            {
                continue;
            }

            var first = head[0].ToUpperInvariant();
            if (first is "PRIMARY" or "UNIQUE" or "CHECK" or "FOREIGN" or "CONSTRAINT")
            {
                continue; // table constraint, not a column
            }

            var name = head[0].Trim('"', '`', '[', ']', '\'');
            var rest = head.Length > 1 ? head[1].ToUpperInvariant() : string.Empty;
            if (rest.StartsWith("INTEGER", StringComparison.Ordinal) && rest.Contains("PRIMARY KEY", StringComparison.Ordinal) && !rest.Contains("DESC", StringComparison.Ordinal))
            {
                alias = columns.Count;
            }

            // Affinity rules of SQLite: INT → integer first; then REAL, FLOA or DOUB → real.
            var declared = rest.Split((char[])[' ', '('], 2)[0];
            if (!declared.Contains("INT", StringComparison.Ordinal) && (declared.Contains("REAL", StringComparison.Ordinal) || declared.Contains("FLOA", StringComparison.Ordinal) || declared.Contains("DOUB", StringComparison.Ordinal)))
            {
                real.Add(columns.Count);
            }

            columns.Add(name);
        }

        return (columns, alias, real);
    }

    private static SqliteRow Finish(long rowId, List<string> columns, int rowIdAlias, HashSet<int> real, SqliteValue[] values)
    {
        if (rowIdAlias >= 0 && rowIdAlias < values.Length && values[rowIdAlias].IsNull)
        {
            values[rowIdAlias] = new SqliteValue(rowId);
        }

        foreach (var i in real)
        {
            if (i < values.Length && values[i].Value is long l)
            {
                values[i] = new SqliteValue((double)l);
            }
        }

        return new SqliteRow(rowId, columns, values);
    }

    private static List<string> SplitTopLevel(string s)
    {
        var parts = new List<string>();
        var depth = 0;
        var start = 0;
        char? quote = null;
        for (var i = 0; i < s.Length; i++)
        {
            var c = s[i];
            if (quote is { } q)
            {
                if (c == q)
                {
                    quote = null;
                }

                continue;
            }

            switch (c)
            {
                case '\'' or '"' or '`':
                    quote = c;
                    break;
                case '[':
                    quote = ']';
                    break;
                case '(':
                    depth++;
                    break;
                case ')':
                    depth--;
                    break;
                case ',' when depth == 0:
                    parts.Add(s[start..i]);
                    start = i + 1;
                    break;
            }
        }

        parts.Add(s[start..]);
        return parts;
    }

    // ----- Pages -----

    private ReadOnlySpan<byte> Page(uint number)
    {
        PagesRead++;
        if (_wal.TryGetValue(number, out var w))
        {
            return w.Data.AsSpan(w.Offset, _pageSize);
        }

        if (number == 0 || number > _pageCount)
        {
            return [];
        }

        return _db.AsSpan((int)((number - 1) * (long)_pageSize), _pageSize);
    }

    /// <summary>All rows of a table B-tree in rowid order (depth-first, bounded).</summary>
    private IEnumerable<(long RowId, SqliteValue[] Values)> Scan(uint root)
    {
        var stack = new Stack<(uint Page, int Depth)>();
        stack.Push((root, 0));
        var visited = new HashSet<uint>();
        var rows = 0;
        while (stack.Count > 0)
        {
            var (number, depth) = stack.Pop();
            if (depth > MaxDepth || !visited.Add(number))
            {
                _problems.Add($"Страница {number}: повтор или слишком глубокое дерево — пропущена.");
                continue;
            }

            var page = Page(number);
            if (page.IsEmpty)
            {
                _problems.Add($"Страница {number} за пределами файла.");
                continue;
            }

            var h = number == 1 ? 100 : 0;
            var type = page[h];
            var cells = Cells(page, h);
            if (type == 0x05)
            {
                var children = new List<uint>(cells + 1);
                for (var i = 0; i < cells; i++)
                {
                    var ptr = BinaryPrimitives.ReadUInt16BigEndian(page.Slice(h + 12 + (2 * i), 2));
                    if (ptr + 4 <= page.Length)
                    {
                        children.Add(BinaryPrimitives.ReadUInt32BigEndian(page.Slice(ptr, 4)));
                    }
                }

                children.Add(BinaryPrimitives.ReadUInt32BigEndian(page.Slice(h + 8, 4)));
                for (var i = children.Count - 1; i >= 0; i--)
                {
                    stack.Push((children[i], depth + 1));
                }
            }
            else if (type == 0x0D)
            {
                var found = new List<(long, SqliteValue[])>(cells);
                for (var i = 0; i < cells; i++)
                {
                    var ptr = BinaryPrimitives.ReadUInt16BigEndian(page.Slice(h + 8 + (2 * i), 2));
                    if (LeafCell(number, ptr) is { } row)
                    {
                        found.Add(row);
                    }
                }

                foreach (var r in found)
                {
                    if (++rows > MaxRows)
                    {
                        _problems.Add($"Больше {MaxRows} строк в таблице: остальные не прочитаны.");
                        yield break;
                    }

                    yield return r;
                }
            }
            else
            {
                _problems.Add($"Страница {number}: тип 0x{type:X2} вместо страницы таблицы.");
            }
        }
    }

    /// <summary>The cell count, cut to what fits in the page (a damaged header cannot index past it).</summary>
    private static int Cells(ReadOnlySpan<byte> page, int h)
    {
        if (h + 12 > page.Length)
        {
            return 0;
        }

        var header = page[h] is 0x05 or 0x02 ? 12 : 8;
        var cells = BinaryPrimitives.ReadUInt16BigEndian(page.Slice(h + 3, 2));
        return Math.Min(cells, (page.Length - h - header) / 2);
    }

    private (long, SqliteValue[])? LeafCell(uint number, int ptr)
    {
        var page = Page(number);
        if (ptr <= 0 || ptr >= page.Length)
        {
            return null;
        }

        var pos = ptr;
        var payload = Varint(page, ref pos);
        var rowId = Varint(page, ref pos);
        if (payload < 0 || payload > 256L * 1024 * 1024)
        {
            _problems.Add($"Страница {number}: неправдоподобный размер записи {payload}.");
            return null;
        }

        var p = (int)payload;
        var x = _usable - 35;
        int local;
        if (p <= x)
        {
            local = p;
        }
        else
        {
            var m = ((_usable - 12) * 32 / 255) - 23;
            var k = m + ((p - m) % (_usable - 4));
            local = k <= x ? k : m;
        }

        if (pos + local > page.Length)
        {
            _problems.Add($"Страница {number}: запись выходит за страницу.");
            return null;
        }

        var bytes = new byte[p];
        page.Slice(pos, local).CopyTo(bytes);
        if (local < p)
        {
            if (pos + local + 4 > page.Length)
            {
                return null;
            }

            var next = BinaryPrimitives.ReadUInt32BigEndian(page.Slice(pos + local, 4));
            var filled = local;
            var hops = 0;
            while (filled < p && next != 0 && hops++ < 100_000)
            {
                var o = Page(next);
                if (o.IsEmpty)
                {
                    break;
                }

                var take = Math.Min(_usable - 4, p - filled);
                o.Slice(4, take).CopyTo(bytes.AsSpan(filled));
                filled += take;
                next = BinaryPrimitives.ReadUInt32BigEndian(o[..4]);
            }

            if (filled < p)
            {
                _problems.Add($"Страница {number}: цепочка продолжения записи оборвана.");
                return null;
            }
        }

        return (rowId, Record(bytes));
    }

    private SqliteValue[] Record(byte[] b)
    {
        var pos = 0;
        var headerSize = Varint(b, ref pos);
        if (headerSize <= 0 || headerSize > b.Length)
        {
            return [];
        }

        var types = new List<long>();
        while (pos < headerSize)
        {
            types.Add(Varint(b, ref pos));
        }

        var data = (int)headerSize;
        var values = new SqliteValue[types.Count];
        for (var i = 0; i < types.Count; i++)
        {
            var t = types[i];
            var len = t switch
            {
                0 or 8 or 9 => 0,
                1 => 1,
                2 => 2,
                3 => 3,
                4 => 4,
                5 => 6,
                6 or 7 => 8,
                >= 12 => (int)((t - (t % 2 == 0 ? 12 : 13)) / 2),
                _ => 0,
            };
            if (data + len > b.Length)
            {
                break;
            }

            var span = b.AsSpan(data, len);
            values[i] = new SqliteValue(t switch
            {
                0 => null,
                8 => 0L,
                9 => 1L,
                >= 1 and <= 6 => SignedBigEndian(span),
                7 => BitConverter.Int64BitsToDouble(BinaryPrimitives.ReadInt64BigEndian(span)),
                >= 12 when t % 2 == 0 => span.ToArray(),
                >= 13 => _text.GetString(span),
                _ => null,
            });
            data += len;
        }

        return values;
    }

    private static long SignedBigEndian(ReadOnlySpan<byte> s)
    {
        long v = (sbyte)s[0];
        for (var i = 1; i < s.Length; i++)
        {
            v = (v << 8) | s[i];
        }

        return v;
    }

    internal static long Varint(ReadOnlySpan<byte> b, ref int pos)
    {
        long v = 0;
        for (var i = 0; i < 9; i++)
        {
            if (pos >= b.Length)
            {
                return -1;
            }

            var c = b[pos++];
            if (i == 8)
            {
                return (v << 8) | c;
            }

            v = (v << 7) | (uint)(c & 0x7F);
            if ((c & 0x80) == 0)
            {
                return v;
            }
        }

        return v;
    }

    // ----- Write-ahead log -----

    private void ApplyWal(byte[] wal)
    {
        var magic = BinaryPrimitives.ReadUInt32BigEndian(wal);
        if (magic is not (0x377F0682 or 0x377F0683))
        {
            _problems.Add("Файл -wal без заголовка журнала: не использован.");
            return;
        }

        var bigEndianSums = magic == 0x377F0683;
        var pageSize = BinaryPrimitives.ReadInt32BigEndian(wal.AsSpan(8, 4));
        if (pageSize != _pageSize)
        {
            _problems.Add($"Размер страницы журнала -wal ({pageSize}) не совпадает с базой: журнал не использован.");
            return;
        }

        var salt1 = BinaryPrimitives.ReadUInt32BigEndian(wal.AsSpan(16, 4));
        var salt2 = BinaryPrimitives.ReadUInt32BigEndian(wal.AsSpan(20, 4));
        var (s0, s1) = Checksum(wal.AsSpan(0, 24), 0, 0, bigEndianSums);
        if (s0 != BinaryPrimitives.ReadUInt32BigEndian(wal.AsSpan(24, 4)) || s1 != BinaryPrimitives.ReadUInt32BigEndian(wal.AsSpan(28, 4)))
        {
            _problems.Add("Контрольная сумма заголовка -wal неверна: журнал не использован.");
            return;
        }

        var pending = new Dictionary<uint, int>();
        var frameSize = 24 + _pageSize;
        for (var off = 32; off + frameSize <= wal.Length; off += frameSize)
        {
            var f = wal.AsSpan(off, 24);
            if (BinaryPrimitives.ReadUInt32BigEndian(f[8..]) != salt1 || BinaryPrimitives.ReadUInt32BigEndian(f[12..]) != salt2)
            {
                break; // a frame from before the last checkpoint reset
            }

            (s0, s1) = Checksum(f[..8], s0, s1, bigEndianSums);
            (s0, s1) = Checksum(wal.AsSpan(off + 24, _pageSize), s0, s1, bigEndianSums);
            if (s0 != BinaryPrimitives.ReadUInt32BigEndian(f[16..]) || s1 != BinaryPrimitives.ReadUInt32BigEndian(f[20..]))
            {
                _problems.Add("Хвост журнала -wal с неверной контрольной суммой (незавершённая запись) не использован.");
                break;
            }

            pending[BinaryPrimitives.ReadUInt32BigEndian(f)] = off + 24;
            if (BinaryPrimitives.ReadUInt32BigEndian(f[4..]) != 0)
            {
                // A commit frame: everything so far is committed.
                foreach (var (page, at) in pending)
                {
                    _wal[page] = (wal, at);
                }

                pending.Clear();
            }
        }

        if (pending.Count > 0)
        {
            _problems.Add($"В журнале -wal {pending.Count} страниц незавершённой транзакции: не использованы.");
        }
    }

    private static (uint, uint) Checksum(ReadOnlySpan<byte> data, uint s0, uint s1, bool bigEndian)
    {
        for (var i = 0; i + 8 <= data.Length; i += 8)
        {
            var x0 = bigEndian ? BinaryPrimitives.ReadUInt32BigEndian(data[i..]) : BinaryPrimitives.ReadUInt32LittleEndian(data[i..]);
            var x1 = bigEndian ? BinaryPrimitives.ReadUInt32BigEndian(data[(i + 4)..]) : BinaryPrimitives.ReadUInt32LittleEndian(data[(i + 4)..]);
            unchecked
            {
                s0 += x0 + s1;
                s1 += x1 + s0;
            }
        }

        return (s0, s1);
    }
}
