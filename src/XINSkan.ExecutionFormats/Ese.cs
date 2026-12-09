using System.Buffers.Binary;
using System.Text;

namespace XINSkan.ExecutionFormats;

/// <summary>JET_COLTYP: the type of an ESE column.</summary>
public enum EseColumnType
{
    Nil = 0,
    Bit = 1,
    UnsignedByte = 2,
    Integer16 = 3,
    Integer32 = 4,
    Currency = 5,
    IeeeSingle = 6,
    IeeeDouble = 7,
    DateTime = 8,
    Binary = 9,
    Text = 10,
    LongBinary = 11,
    LongText = 12,
    Slv = 13,
    UnsignedLong = 14,
    LongLong = 15,
    Uuid = 16,
    UnsignedShort = 17,
}

/// <summary>A column of an ESE table as the catalog defines it.</summary>
public sealed record EseColumn(int Id, string Name, EseColumnType Type, int Size, int Codepage, uint Flags);

/// <summary>A table of an ESE database: its B+-tree, its long-value tree and its columns.</summary>
public sealed class EseTable
{
    internal EseTable(string name, uint objectId, uint rootPage)
    {
        Name = name;
        ObjectId = objectId;
        RootPage = rootPage;
    }

    public string Name { get; }

    public uint ObjectId { get; }

    public uint RootPage { get; }

    public uint? LongValueRoot { get; internal set; }

    public string? TemplateTable { get; internal set; }

    public List<EseColumn> Columns { get; } = [];

    public EseColumn? Column(string name) => Columns.FirstOrDefault(c => string.Equals(c.Name, name, StringComparison.Ordinal));
}

/// <summary>JET_dbstate from the database header.</summary>
public enum EseState
{
    Unknown = 0,
    JustCreated = 1,
    DirtyShutdown = 2,
    CleanShutdown = 3,
    BeingConverted = 4,
    ForceDetach = 5,
}

/// <summary>
/// A read-only reader of Extensible Storage Engine (ESE, "JET Blue") database files from bytes — the format of
/// SRUM, Windows Search and WebCache. Walks the catalog and table B+-trees directly; no esent.dll, no transaction
/// logs are replayed and nothing is written. Bounded: page visits, tree depth, records and value sizes are capped;
/// damage is reported in <see cref="Problems"/> and never throws past <see cref="Open"/>.
/// Format: libyal/libesedb documentation (EDB format) and the published ESE sources (rec.hxx).
/// </summary>
public sealed class EseDatabase
{
    public const int MaxTreeDepth = 24;
    public const int MaxPageVisitsPerTree = 2_000_000;
    public const int MaxLongValue = 16 * 1024 * 1024;
    public const int MaxProblems = 200;

    private const uint CatalogRootPage = 4;
    private const uint CatalogObjectId = 2;

    private static readonly EseColumn[] CatalogColumns =
    [
        new(1, "ObjidTable", EseColumnType.Integer32, 4, 0, 1),
        new(2, "Type", EseColumnType.Integer16, 2, 0, 1),
        new(3, "Id", EseColumnType.Integer32, 4, 0, 1),
        new(4, "ColtypOrPgnoFDP", EseColumnType.Integer32, 4, 0, 1),
        new(5, "SpaceUsage", EseColumnType.Integer32, 4, 0, 1),
        new(6, "Flags", EseColumnType.Integer32, 4, 0, 1),
        new(7, "PagesOrLocale", EseColumnType.Integer32, 4, 0, 1),
        new(8, "RootFlag", EseColumnType.Bit, 1, 0, 1),
        new(9, "RecordOffset", EseColumnType.Integer16, 2, 0, 1),
        new(10, "LCMapFlags", EseColumnType.Integer32, 4, 0, 1),
        new(11, "KeyMost", EseColumnType.UnsignedShort, 2, 0, 1),
        new(12, "LVChunkMax", EseColumnType.Integer32, 4, 0, 1),
        new(128, "Name", EseColumnType.Text, 0, 1252, 0),
        new(130, "TemplateTable", EseColumnType.Text, 0, 1252, 0),
    ];

    private readonly ReadOnlyMemory<byte> _data;
    private readonly Dictionary<uint, Dictionary<string, List<(uint Offset, byte[] Data)>>> _longValues = [];

    private EseDatabase(ReadOnlyMemory<byte> data) => _data = data;

    public int PageSize { get; private set; }

    public uint FormatVersion { get; private set; }

    public uint FormatRevision { get; private set; }

    public EseState State { get; private set; }

    /// <summary>Windows version that last updated the database (major.minor.build).</summary>
    public string? WindowsVersion { get; private set; }

    public long PageCount => (_data.Length / Math.Max(PageSize, 1)) - 1;

    public Dictionary<string, EseTable> Tables { get; } = new(StringComparer.Ordinal);

    public List<string> Problems { get; } = [];

    private bool LargePages => FormatRevision >= 0x11 && PageSize >= 16384;

    /// <summary>Opens a database; null when the bytes are not an ESE database. The catalog is read here.</summary>
    public static EseDatabase? Open(ReadOnlyMemory<byte> data)
    {
        var d = data.Span;
        if (d.Length < 668 || BinaryPrimitives.ReadUInt32LittleEndian(d[4..]) != 0x89ABCDEF)
        {
            return null;
        }

        var db = new EseDatabase(data)
        {
            FormatVersion = BinaryPrimitives.ReadUInt32LittleEndian(d[8..]),
            State = (EseState)BinaryPrimitives.ReadUInt32LittleEndian(d[52..]),
            FormatRevision = BinaryPrimitives.ReadUInt32LittleEndian(d[232..]),
            PageSize = (int)BinaryPrimitives.ReadUInt32LittleEndian(d[236..]),
        };
        var major = BinaryPrimitives.ReadUInt32LittleEndian(d[216..]);
        var minor = BinaryPrimitives.ReadUInt32LittleEndian(d[220..]);
        var build = BinaryPrimitives.ReadUInt32LittleEndian(d[224..]);
        if (major is > 0 and < 100)
        {
            db.WindowsVersion = $"{major}.{minor}.{build}";
        }

        if (db.PageSize is not (2048 or 4096 or 8192 or 16384 or 32768))
        {
            db.Problem($"Неподдерживаемый размер страницы {db.PageSize}.");
            return db;
        }

        if (d.Length < db.PageSize * 6L)
        {
            db.Problem("Файл короче первых страниц базы.");
            return db;
        }

        if (db.FormatVersion != 0x620)
        {
            db.Problem($"Неизвестная версия формата 0x{db.FormatVersion:X} (поддерживается 0x620).");
        }

        db.ReadCatalog();
        return db;
    }

    /// <summary>The records of a table, in key order; at most <paramref name="max"/>.</summary>
    public IEnumerable<EseRecord> Records(EseTable table, int max = int.MaxValue)
    {
        ArgumentNullException.ThrowIfNull(table);
        var columns = table.Columns.OrderBy(c => c.Id).ToArray();
        var count = 0;
        foreach (var (_, value) in Leaves(table.RootPage, table.ObjectId, table.Name))
        {
            if (count >= max)
            {
                Problem($"{table.Name}: записей больше предела {max}; остальные не прочитаны.");
                yield break;
            }

            count++;
            yield return new EseRecord(this, table, columns, value);
        }
    }

    internal void Problem(string text)
    {
        if (Problems.Count < MaxProblems)
        {
            Problems.Add(text);
        }
        else if (Problems.Count == MaxProblems)
        {
            Problems.Add("Дальнейшие проблемы разбора не перечисляются.");
        }
    }

    private void ReadCatalog()
    {
        var byObject = new Dictionary<uint, EseTable>();
        var pendingColumns = new List<(uint Table, EseColumn Column)>();
        var pendingLongValues = new List<(uint Table, uint Root)>();
        foreach (var (_, value) in Leaves(CatalogRootPage, CatalogObjectId, "MSysObjects"))
        {
            var r = new EseRecord(this, null, CatalogColumns, value);
            var objid = (uint?)r.AsInteger("ObjidTable");
            var type = r.AsInteger("Type");
            var id = (uint?)r.AsInteger("Id");
            var coltypOrPage = (uint?)r.AsInteger("ColtypOrPgnoFDP");
            var name = r.AsText("Name");
            if (objid is null || type is null || id is null || coltypOrPage is null || name is null)
            {
                continue;
            }

            switch (type)
            {
                case 1:
                    var t = new EseTable(name, objid.Value, coltypOrPage.Value) { TemplateTable = r.AsText("TemplateTable") };
                    byObject[objid.Value] = t;
                    Tables.TryAdd(name, t);
                    break;
                case 2:
                    pendingColumns.Add((objid.Value, new EseColumn((int)id.Value, name, (EseColumnType)coltypOrPage.Value,
                        (int)(r.AsInteger("SpaceUsage") ?? 0), (int)(r.AsInteger("PagesOrLocale") ?? 0), (uint)(r.AsInteger("Flags") ?? 0))));
                    break;
                case 4:
                    pendingLongValues.Add((objid.Value, coltypOrPage.Value));
                    break;
            }
        }

        foreach (var (table, column) in pendingColumns)
        {
            if (byObject.TryGetValue(table, out var t))
            {
                t.Columns.Add(column);
            }
        }

        foreach (var (table, root) in pendingLongValues)
        {
            if (byObject.TryGetValue(table, out var t))
            {
                t.LongValueRoot = root;
            }
        }

        foreach (var t in Tables.Values.Where(t => t.TemplateTable is { Length: > 0 }))
        {
            Problem($"{t.Name}: столбцы шаблонной таблицы {t.TemplateTable} не поддерживаются.");
        }

        if (Tables.Count == 0)
        {
            Problem("Каталог базы (MSysObjects) пуст или не прочитан.");
        }
    }

    /// <summary>Leaf entries of a B+-tree (full key, entry data), left to right.</summary>
    internal IEnumerable<(byte[] Key, ReadOnlyMemory<byte> Data)> Leaves(uint rootPage, uint objectId, string what)
    {
        var stack = new Stack<(uint Page, int Depth)>();
        stack.Push((rootPage, 0));
        var visited = new HashSet<uint>();
        while (stack.Count > 0)
        {
            var (number, depth) = stack.Pop();
            if (depth > MaxTreeDepth || !visited.Add(number) || visited.Count > MaxPageVisitsPerTree)
            {
                Problem($"{what}: дерево страниц зациклено или слишком глубоко (страница {number}).");
                continue;
            }

            var page = ReadPage(number);
            if (page is null)
            {
                Problem($"{what}: страница {number} за пределами файла или повреждена.");
                continue;
            }

            if (page.ObjectId != objectId)
            {
                Problem($"{what}: страница {number} принадлежит другому дереву ({page.ObjectId}, ожидалось {objectId}).");
                continue;
            }

            if ((page.Flags & 0x8) != 0)
            {
                continue; // empty page
            }

            var leaf = (page.Flags & 0x2) != 0;
            var children = new List<uint>();
            for (var i = 1; i < page.Values.Count; i++)
            {
                var (flags, value) = page.Values[i];
                if ((flags & 0x2) != 0)
                {
                    continue; // defunct
                }

                if (!SplitEntry(page, flags, value, out var key, out var rest))
                {
                    Problem($"{what}: запись {i} страницы {number} повреждена.");
                    continue;
                }

                if (leaf)
                {
                    yield return (key, rest);
                }
                else if (rest.Length >= 4)
                {
                    var child = BinaryPrimitives.ReadUInt32LittleEndian(rest.Span[^4..]);
                    if (child > 0 && child <= PageCount)
                    {
                        children.Add(child);
                    }
                }
            }

            for (var i = children.Count - 1; i >= 0; i--)
            {
                stack.Push((children[i], depth + 1));
            }
        }
    }

    private static bool SplitEntry(Page page, int flags, ReadOnlyMemory<byte> value, out byte[] key, out ReadOnlyMemory<byte> rest)
    {
        key = [];
        rest = default;
        var v = value.Span;
        var pos = 0;
        var common = 0;
        if ((flags & 0x4) != 0)
        {
            if (v.Length < 2)
            {
                return false;
            }

            common = BinaryPrimitives.ReadUInt16LittleEndian(v) & 0x1FFF;
            pos = 2;
        }

        if (v.Length < pos + 2)
        {
            return false;
        }

        int local = BinaryPrimitives.ReadUInt16LittleEndian(v[pos..]) & 0x1FFF;
        pos += 2;
        if (common > page.CommonKey.Length || v.Length < pos + local)
        {
            return false;
        }

        key = new byte[common + local];
        page.CommonKey.AsSpan(0, common).CopyTo(key);
        v.Slice(pos, local).CopyTo(key.AsSpan(common));
        rest = value[(pos + local)..];
        return true;
    }

    private sealed record Page(uint Number, uint ObjectId, uint Flags, byte[] CommonKey, List<(int Flags, ReadOnlyMemory<byte> Value)> Values);

    private Page? ReadPage(uint number)
    {
        var offset = (number + 1L) * PageSize;
        if (number == 0 || offset + PageSize > _data.Length)
        {
            return null;
        }

        var memory = _data.Slice((int)offset, PageSize);
        var p = memory.Span;
        var headerSize = LargePages ? 80 : 40;
        var objectId = BinaryPrimitives.ReadUInt32LittleEndian(p[24..]);
        int tags = BinaryPrimitives.ReadUInt16LittleEndian(p[34..]);
        if (FormatRevision >= 0x122)
        {
            tags &= 0x0FFF;
        }

        var flags = BinaryPrimitives.ReadUInt32LittleEndian(p[36..]);
        var valuesSize = PageSize - headerSize - (4 * tags);
        if (tags == 0 || valuesSize < 0)
        {
            return valuesSize < 0 ? null : new Page(number, objectId, flags, [], []);
        }

        var values = new List<(int, ReadOnlyMemory<byte>)>(tags);
        for (var i = 0; i < tags; i++)
        {
            var at = PageSize - (4 * (i + 1));
            int size = BinaryPrimitives.ReadUInt16LittleEndian(p[at..]);
            int start = BinaryPrimitives.ReadUInt16LittleEndian(p[(at + 2)..]);
            int tagFlags;
            if (LargePages)
            {
                size &= 0x7FFF;
                start &= 0x7FFF;
                tagFlags = 0;
            }
            else
            {
                tagFlags = start >> 13;
                size &= 0x1FFF;
                start &= 0x1FFF;
            }

            if (start + size > valuesSize)
            {
                values.Add((0x2, ReadOnlyMemory<byte>.Empty)); // out of bounds: treated as defunct
                continue;
            }

            var value = memory.Slice(headerSize + start, size);
            if (LargePages && size >= 2)
            {
                // Pages of 16 and 32 KiB keep the tag flags in the top 3 bits of the value's second byte.
                tagFlags = value.Span[1] >> 5;
                var copy = value.ToArray();
                copy[1] &= 0x1F;
                value = copy;
            }

            values.Add((tagFlags, value));
        }

        // Tag 0: the root page header in a root page, the common key prefix otherwise.
        var commonKey = (flags & 0x1) == 0 ? values[0].Item2.ToArray() : [];
        return new Page(number, objectId, flags, commonKey, values);
    }

    /// <summary>The bytes of a long value of a table (segments concatenated), or null when not found.</summary>
    internal byte[]? LongValue(EseTable table, ReadOnlySpan<byte> id)
    {
        if (table.LongValueRoot is not { } root || id.Length is not (4 or 8))
        {
            return null;
        }

        if (!_longValues.TryGetValue(table.ObjectId, out var all))
        {
            all = new Dictionary<string, List<(uint, byte[])>>(StringComparer.Ordinal);
            foreach (var (key, data) in Leaves(root, table.ObjectId, table.Name + " (длинные значения)"))
            {
                // Segment keys: the long value id (big-endian) followed by the segment offset (big-endian).
                if (key.Length is 8 or 12)
                {
                    var lid = Convert.ToHexString(key, 0, key.Length - 4);
                    var segment = BinaryPrimitives.ReadUInt32BigEndian(key.AsSpan(key.Length - 4));
                    if (!all.TryGetValue(lid, out var list))
                    {
                        all[lid] = list = [];
                    }

                    list.Add((segment, data.ToArray()));
                }
            }

            _longValues[table.ObjectId] = all;
        }

        var reversed = id.ToArray();
        Array.Reverse(reversed);
        if (!all.TryGetValue(Convert.ToHexString(reversed), out var segments))
        {
            return null;
        }

        using var ms = new MemoryStream();
        foreach (var (_, data) in segments.OrderBy(s => s.Offset))
        {
            var chunk = data;
            if (chunk.Length >= 3 && chunk[0] == 0x18)
            {
                chunk = EseCompression.Decompress(chunk, MaxLongValue) ?? chunk;
            }

            if (ms.Length + chunk.Length > MaxLongValue)
            {
                Problem($"{table.Name}: длинное значение больше предела {MaxLongValue} байт обрезано.");
                break;
            }

            ms.Write(chunk);
        }

        return ms.ToArray();
    }
}

/// <summary>One record of an ESE table; values are read on demand.</summary>
public sealed class EseRecord
{
    private readonly EseDatabase _db;
    private readonly EseTable? _table;
    private readonly EseColumn[] _columns;
    private readonly ReadOnlyMemory<byte> _data;
    private Dictionary<int, (int Start, int Length, int TagFlags)>? _tagged;

    internal EseRecord(EseDatabase db, EseTable? table, EseColumn[] columns, ReadOnlyMemory<byte> data)
    {
        _db = db;
        _table = table;
        _columns = columns;
        _data = data;
    }

    /// <summary>The raw value of a column (decompressed, long values resolved); null when NULL or absent.</summary>
    public byte[]? Raw(string column)
    {
        var c = Array.Find(_columns, x => string.Equals(x.Name, column, StringComparison.Ordinal));
        return c is null ? null : Raw(c);
    }

    public byte[]? Raw(EseColumn column)
    {
        ArgumentNullException.ThrowIfNull(column);
        var d = _data.Span;
        if (d.Length < 4)
        {
            return null;
        }

        int lastFixed = d[0];
        int lastVariable = d[1];
        int endOfFixed = BinaryPrimitives.ReadUInt16LittleEndian(d[2..]);
        if (endOfFixed < 4 || endOfFixed > d.Length)
        {
            return null;
        }

        if (column.Id < 1 || column.Id > 0xFFFF)
        {
            return null; // a damaged catalog entry
        }

        if (column.Id <= 127)
        {
            if (column.Id > lastFixed)
            {
                return null;
            }

            // Null bitmap: one bit per fixed column, at the end of the fixed data; 1 = NULL (ESE rec.hxx).
            var bitmap = endOfFixed - ((lastFixed + 7) / 8);
            var index = column.Id - 1;
            if (bitmap < 4 || (d[bitmap + (index / 8)] & (1 << (index % 8))) != 0)
            {
                return null;
            }

            var offset = 4;
            foreach (var c in _columns)
            {
                if (c.Id > 127 || c.Id > lastFixed)
                {
                    break;
                }

                var size = c.Size > 0 ? c.Size : FixedSize(c.Type);
                if (c.Id == column.Id)
                {
                    return size > 0 && offset + size <= bitmap ? d.Slice(offset, size).ToArray() : null;
                }

                offset += size;
            }

            return null;
        }

        var variableCount = lastVariable > 127 ? lastVariable - 127 : 0;
        var variableData = endOfFixed + (2 * variableCount);
        if (variableData > d.Length)
        {
            return null;
        }

        if (column.Id <= 255)
        {
            if (column.Id > lastVariable)
            {
                return null;
            }

            var i = column.Id - 128;
            int end = BinaryPrimitives.ReadUInt16LittleEndian(d[(endOfFixed + (2 * i))..]);
            if ((end & 0x8000) != 0)
            {
                return null;
            }

            var start = i == 0 ? 0 : BinaryPrimitives.ReadUInt16LittleEndian(d[(endOfFixed + (2 * (i - 1)))..]) & 0x7FFF;
            end &= 0x7FFF;
            return end >= start && variableData + end <= d.Length ? d.Slice(variableData + start, end - start).ToArray() : null;
        }

        // Tagged columns: after the variable data, an array of (column id, offset) and then the values.
        var variableEnd = variableCount == 0 ? 0 : BinaryPrimitives.ReadUInt16LittleEndian(d[(endOfFixed + (2 * (variableCount - 1)))..]) & 0x7FFF;
        _tagged ??= Tagged(variableData + variableEnd);
        if (!_tagged.TryGetValue(column.Id, out var t) || t.Length == 0)
        {
            return null;
        }

        var value = d.Slice(t.Start, t.Length);
        var tagFlags = t.TagFlags;
        if (tagFlags >= 0)
        {
            value = value[1..];
        }

        if ((tagFlags & 0x04) != 0 && _table is not null)
        {
            return _db.LongValue(_table, value);
        }

        if ((tagFlags & 0x08) != 0 && value.Length >= 2)
        {
            // Multi-value: the first value only (the columns XIN SKAN reads are single-valued).
            int first = BinaryPrimitives.ReadUInt16LittleEndian(value) & 0x7FFF;
            int second = value.Length >= 4 && first >= 4 ? BinaryPrimitives.ReadUInt16LittleEndian(value[2..]) & 0x7FFF : value.Length;
            if (first > value.Length)
            {
                return null;
            }

            value = first < second && second <= value.Length ? value[first..second] : value[first..];
        }

        if ((tagFlags & 0x02) != 0 && value.Length > 0)
        {
            return EseCompression.Decompress(value, EseDatabase.MaxLongValue) ?? value.ToArray();
        }

        return value.ToArray();
    }

    private Dictionary<int, (int, int, int)> Tagged(int start)
    {
        var map = new Dictionary<int, (int, int, int)>();
        var d = _data.Span;
        if (start + 4 > d.Length)
        {
            return map;
        }

        var large = _db.FormatRevision >= 0x11 && _db.PageSize >= 16384;
        var mask = large ? 0x7FFF : 0x3FFF;
        int firstOffset = BinaryPrimitives.ReadUInt16LittleEndian(d[(start + 2)..]) & mask;
        var count = firstOffset / 4;
        if (count == 0 || start + (4 * count) > d.Length)
        {
            return map;
        }

        var area = d.Length - start;
        for (var i = 0; i < count; i++)
        {
            int id = BinaryPrimitives.ReadUInt16LittleEndian(d[(start + (4 * i))..]);
            int raw = BinaryPrimitives.ReadUInt16LittleEndian(d[(start + (4 * i) + 2)..]);
            var offset = raw & mask;
            var next = i + 1 < count ? BinaryPrimitives.ReadUInt16LittleEndian(d[(start + (4 * (i + 1)) + 2)..]) & mask : area;
            if (offset > area || next > area || next < offset)
            {
                _db.Problem("Тегированные значения записи повреждены.");
                break;
            }

            var hasFlags = large || (raw & 0x4000) != 0;
            var length = next - offset;
            var flags = hasFlags && length > 0 ? d[start + offset] : -1;
            map.TryAdd(id, (start + offset, length, hasFlags && length > 0 ? flags : -1));
        }

        return map;
    }

    private static int FixedSize(EseColumnType t) => t switch
    {
        EseColumnType.Bit or EseColumnType.UnsignedByte => 1,
        EseColumnType.Integer16 or EseColumnType.UnsignedShort => 2,
        EseColumnType.Integer32 or EseColumnType.UnsignedLong or EseColumnType.IeeeSingle => 4,
        EseColumnType.Currency or EseColumnType.IeeeDouble or EseColumnType.DateTime or EseColumnType.LongLong => 8,
        EseColumnType.Uuid => 16,
        _ => 0,
    };

    /// <summary>An integer column of any width (signed types sign-extended); null when NULL or not an integer.</summary>
    public long? AsInteger(string column)
    {
        var c = Array.Find(_columns, x => string.Equals(x.Name, column, StringComparison.Ordinal));
        if (c is null || Raw(c) is not { } v)
        {
            return null;
        }

        return (c.Type, v.Length) switch
        {
            (EseColumnType.Bit or EseColumnType.UnsignedByte, >= 1) => v[0],
            (EseColumnType.Integer16, >= 2) => BinaryPrimitives.ReadInt16LittleEndian(v),
            (EseColumnType.UnsignedShort, >= 2) => BinaryPrimitives.ReadUInt16LittleEndian(v),
            (EseColumnType.Integer32, >= 4) => BinaryPrimitives.ReadInt32LittleEndian(v),
            (EseColumnType.UnsignedLong, >= 4) => BinaryPrimitives.ReadUInt32LittleEndian(v),
            (EseColumnType.Currency or EseColumnType.LongLong, >= 8) => BinaryPrimitives.ReadInt64LittleEndian(v),
            (EseColumnType.Binary or EseColumnType.LongBinary, 8) => BinaryPrimitives.ReadInt64LittleEndian(v),
            (EseColumnType.Binary or EseColumnType.LongBinary, 4) => BinaryPrimitives.ReadInt32LittleEndian(v),
            _ => null,
        };
    }

    /// <summary>A JET_coltypDateTime column: an OLE Automation date (days since 1899-12-30), as UTC.</summary>
    public DateTimeOffset? OleDate(string column)
    {
        if (Raw(column) is not { Length: 8 } v)
        {
            return null;
        }

        var days = BinaryPrimitives.ReadDoubleLittleEndian(v);
        // OLE dates between 1990 and 2100; anything else is not a usable time.
        if (double.IsNaN(days) || days < 32874 || days > 73051)
        {
            return null;
        }

        return new DateTimeOffset(DateTime.FromOADate(days), TimeSpan.Zero);
    }

    /// <summary>A text column (UTF-16 for codepage 1200, otherwise the given codepage as ASCII/Latin-1).</summary>
    public string? AsText(string column)
    {
        var c = Array.Find(_columns, x => string.Equals(x.Name, column, StringComparison.Ordinal));
        if (c is null || Raw(c) is not { } v)
        {
            return null;
        }

        var text = c.Codepage == 1200 && v.Length % 2 == 0 ? Encoding.Unicode.GetString(v) : Encoding.Latin1.GetString(v);
        return text.TrimEnd('\0');
    }
}

/// <summary>ESE column compression (Windows 7+): 7-bit packing for short values, LZXPRESS (plain LZ77) for long ones.</summary>
public static class EseCompression
{
    /// <summary>Decompresses a compressed column or long-value segment; null when damaged.</summary>
    public static byte[]? Decompress(ReadOnlySpan<byte> data, int maxOutput)
    {
        if (data.Length < 1)
        {
            return null;
        }

        if (data[0] == 0x18)
        {
            if (data.Length < 3)
            {
                return null;
            }

            int size = BinaryPrimitives.ReadUInt16LittleEndian(data[1..]);
            return size > maxOutput ? null : Lz77(data[3..], size);
        }

        return SevenBit(data);
    }

    /// <summary>7-bit packed values after a lead byte: each output byte is the next 7 bits of the stream.</summary>
    public static byte[] SevenBit(ReadOnlySpan<byte> data)
    {
        var output = new byte[(data.Length - 1) * 8 / 7];
        var o = 0;
        uint bits = 0;
        var count = 0;
        for (var i = 1; i < data.Length && o < output.Length; i++)
        {
            bits |= (uint)data[i] << count;
            count += 8;
            while (count >= 7 && o < output.Length)
            {
                output[o++] = (byte)(bits & 0x7F);
                bits >>= 7;
                count -= 7;
            }
        }

        return output;
    }

    /// <summary>Plain LZ77 of [MS-XCA] 2.4 ("LZXPRESS"); <paramref name="size"/> is the expected output size.</summary>
    public static byte[]? Lz77(ReadOnlySpan<byte> input, int size)
    {
        var output = new byte[size];
        var o = 0;
        var i = 0;
        var halfByte = -1;
        while (o < size)
        {
            if (i + 4 > input.Length)
            {
                return null;
            }

            var indicator = BinaryPrimitives.ReadUInt32LittleEndian(input[i..]);
            i += 4;
            for (var bit = 31; bit >= 0 && o < size; bit--)
            {
                if ((indicator & (1u << bit)) == 0)
                {
                    if (i >= input.Length)
                    {
                        return null;
                    }

                    output[o++] = input[i++];
                    continue;
                }

                if (i + 2 > input.Length)
                {
                    return null;
                }

                int match = BinaryPrimitives.ReadUInt16LittleEndian(input[i..]);
                i += 2;
                var length = match & 7;
                var distance = (match >> 3) + 1;
                if (length == 7)
                {
                    if (halfByte < 0)
                    {
                        if (i >= input.Length)
                        {
                            return null;
                        }

                        length += input[i] & 0x0F;
                        halfByte = i++;
                    }
                    else
                    {
                        length += input[halfByte] >> 4;
                        halfByte = -1;
                    }

                    if (length == 7 + 15)
                    {
                        if (i >= input.Length)
                        {
                            return null;
                        }

                        length += input[i++];
                        if (length == 7 + 15 + 255)
                        {
                            if (i + 2 > input.Length)
                            {
                                return null;
                            }

                            length = BinaryPrimitives.ReadUInt16LittleEndian(input[i..]);
                            i += 2;
                        }
                    }
                }

                length += 3;
                if (distance > o)
                {
                    return null;
                }

                for (var k = 0; k < length && o < size; k++, o++)
                {
                    output[o] = output[o - distance];
                }
            }
        }

        return output;
    }
}
