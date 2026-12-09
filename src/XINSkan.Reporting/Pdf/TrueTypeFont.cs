using System.Buffers.Binary;
using System.Text;

namespace XINSkan.Reporting.Pdf;

/// <summary>
/// The parts of a TrueType font a PDF needs to embed it (TrueType outlines only; OpenType/CFF and collections are
/// refused): glyph lookup from the cmap, advance widths, metrics, the PostScript name and the embedding permission.
/// </summary>
public sealed class TrueTypeFont
{
    private readonly byte[] _data;
    private readonly ushort[] _advances;
    private readonly Func<int, int> _glyphOf;

    private TrueTypeFont(byte[] data, ushort[] advances, Func<int, int> glyphOf)
    {
        _data = data;
        _advances = advances;
        _glyphOf = glyphOf;
    }

    public ReadOnlyMemory<byte> Data => _data;

    public int UnitsPerEm { get; private init; }

    public int GlyphCount { get; private init; }

    public short Ascender { get; private init; }

    public short Descender { get; private init; }

    public short CapHeight { get; private init; }

    public (short XMin, short YMin, short XMax, short YMax) BoundingBox { get; private init; }

    public string PostScriptName { get; private init; } = "XINSkanFont";

    /// <summary>Glyph index for a Unicode code point; 0 (the .notdef glyph) when the font has none.</summary>
    public int GlyphOf(int codePoint) => _glyphOf(codePoint);

    /// <summary>Advance width of a glyph in font units.</summary>
    public int Advance(int glyph) => _advances.Length == 0 ? 0 : _advances[Math.Min(Math.Max(glyph, 0), _advances.Length - 1)];

    /// <exception cref="InvalidDataException">Not a TrueType font, damaged, or its licence forbids embedding.</exception>
    public static TrueTypeFont Parse(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);
        try
        {
            return ParseCore(data);
        }
        catch (Exception ex) when (ex is ArgumentOutOfRangeException or IndexOutOfRangeException or OverflowException)
        {
            throw new InvalidDataException("The font file is damaged.", ex);
        }
    }

    private static TrueTypeFont ParseCore(byte[] data)
    {
        var d = data.AsSpan();
        if (d.Length < 12)
        {
            throw new InvalidDataException("The file is too short to be a font.");
        }

        var version = BinaryPrimitives.ReadUInt32BigEndian(d);
        if (version is not (0x00010000u or 0x74727565u /* 'true' */))
        {
            throw new InvalidDataException(version switch
            {
                0x4F54544Fu => "OpenType fonts with CFF outlines are not supported; a TrueType (.ttf) font is needed.",
                0x74746366u => "Font collections (.ttc) are not supported; a single TrueType (.ttf) font is needed.",
                _ => "Not a TrueType font.",
            });
        }

        var tables = new Dictionary<string, (int Offset, int Length)>(StringComparer.Ordinal);
        int count = BinaryPrimitives.ReadUInt16BigEndian(d[4..]);
        for (var i = 0; i < count; i++)
        {
            var r = d.Slice(12 + (16 * i), 16);
            var tag = Encoding.ASCII.GetString(r[..4]);
            var offset = checked((int)BinaryPrimitives.ReadUInt32BigEndian(r[8..]));
            var length = checked((int)BinaryPrimitives.ReadUInt32BigEndian(r[12..]));
            if (offset < 0 || length < 0 || (long)offset + length > d.Length)
            {
                throw new InvalidDataException($"Table {tag} lies outside the file.");
            }

            tables[tag] = (offset, length);
        }

        ReadOnlySpan<byte> Table(string tag) => tables.TryGetValue(tag, out var t)
            ? data.AsSpan(t.Offset, t.Length)
            : throw new InvalidDataException($"The font has no {tag} table.");

        foreach (var required in new[] { "head", "hhea", "maxp", "hmtx", "cmap", "glyf", "loca" })
        {
            _ = Table(required);
        }

        var head = Table("head");
        var hhea = Table("hhea");
        int unitsPerEm = BinaryPrimitives.ReadUInt16BigEndian(head[18..]);
        if (unitsPerEm is < 16 or > 16384)
        {
            throw new InvalidDataException("The font's units per em are invalid.");
        }

        int glyphs = BinaryPrimitives.ReadUInt16BigEndian(Table("maxp")[4..]);
        int metrics = BinaryPrimitives.ReadUInt16BigEndian(hhea[34..]);
        var hmtx = Table("hmtx");
        metrics = Math.Min(metrics, hmtx.Length / 4);
        var advances = new ushort[Math.Max(metrics, 1)];
        for (var i = 0; i < metrics; i++)
        {
            advances[i] = BinaryPrimitives.ReadUInt16BigEndian(hmtx[(4 * i)..]);
        }

        short ascender = BinaryPrimitives.ReadInt16BigEndian(hhea[4..]);
        short descender = BinaryPrimitives.ReadInt16BigEndian(hhea[6..]);
        var capHeight = (short)(ascender * 7 / 10);
        if (tables.ContainsKey("OS/2"))
        {
            var os2 = Table("OS/2");
            int fsType = BinaryPrimitives.ReadUInt16BigEndian(os2[8..]);
            if ((fsType & 0x000F) == 0x0002)
            {
                throw new InvalidDataException("The font's licence forbids embedding it (restricted licence embedding).");
            }

            if ((fsType & 0x0200) != 0)
            {
                throw new InvalidDataException("The font's licence allows embedding bitmaps only.");
            }

            if (BinaryPrimitives.ReadUInt16BigEndian(os2) >= 2 && os2.Length >= 90)
            {
                capHeight = BinaryPrimitives.ReadInt16BigEndian(os2[88..]);
            }
        }

        return new TrueTypeFont(data, advances, CharacterMap(data, tables["cmap"].Offset, tables["cmap"].Length, glyphs))
        {
            UnitsPerEm = unitsPerEm,
            GlyphCount = glyphs,
            Ascender = ascender,
            Descender = descender,
            CapHeight = capHeight,
            BoundingBox = (BinaryPrimitives.ReadInt16BigEndian(head[36..]), BinaryPrimitives.ReadInt16BigEndian(head[38..]),
                           BinaryPrimitives.ReadInt16BigEndian(head[40..]), BinaryPrimitives.ReadInt16BigEndian(head[42..])),
            PostScriptName = tables.TryGetValue("name", out var name) ? PostScript(data.AsSpan(name.Offset, name.Length)) ?? "XINSkanFont" : "XINSkanFont",
        };
    }

    private static Func<int, int> CharacterMap(byte[] data, int cmapOffset, int cmapLength, int glyphs)
    {
        var cmap = data.AsSpan(cmapOffset, cmapLength);
        int count = BinaryPrimitives.ReadUInt16BigEndian(cmap[2..]);
        int? format12 = null, format4 = null;
        for (var i = 0; i < count; i++)
        {
            var r = cmap.Slice(4 + (8 * i), 8);
            int platform = BinaryPrimitives.ReadUInt16BigEndian(r);
            int encoding = BinaryPrimitives.ReadUInt16BigEndian(r[2..]);
            var offset = checked((int)BinaryPrimitives.ReadUInt32BigEndian(r[4..]));
            if (offset >= cmapLength)
            {
                continue;
            }

            int format = BinaryPrimitives.ReadUInt16BigEndian(cmap[offset..]);
            var unicode = platform == 0 || (platform == 3 && encoding is 1 or 10);
            if (unicode && format == 12)
            {
                format12 ??= cmapOffset + offset;
            }
            else if (unicode && format == 4)
            {
                format4 ??= cmapOffset + offset;
            }
        }

        int Valid(int g) => g > 0 && g < glyphs ? g : 0;

        if (format12 is { } at12)
        {
            var groups = checked((int)BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(at12 + 12)));
            var start = new uint[groups];
            var end = new uint[groups];
            var first = new uint[groups];
            for (var i = 0; i < groups; i++)
            {
                var g = data.AsSpan(at12 + 16 + (12 * i), 12);
                start[i] = BinaryPrimitives.ReadUInt32BigEndian(g);
                end[i] = BinaryPrimitives.ReadUInt32BigEndian(g[4..]);
                first[i] = BinaryPrimitives.ReadUInt32BigEndian(g[8..]);
            }

            return cp =>
            {
                var c = (uint)cp;
                int lo = 0, hi = groups - 1;
                while (lo <= hi)
                {
                    var mid = (lo + hi) / 2;
                    if (c < start[mid])
                    {
                        hi = mid - 1;
                    }
                    else if (c > end[mid])
                    {
                        lo = mid + 1;
                    }
                    else
                    {
                        return Valid((int)(first[mid] + (c - start[mid])));
                    }
                }

                return 0;
            };
        }

        if (format4 is { } at4)
        {
            int segments = BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(at4 + 6)) / 2;
            var endAt = at4 + 14;
            var startAt = endAt + (2 * segments) + 2;
            var deltaAt = startAt + (2 * segments);
            var rangeAt = deltaAt + (2 * segments);
            ushort U16(int at) => BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(at, 2));
            return cp =>
            {
                if (cp is < 0 or > 0xFFFF)
                {
                    return 0;
                }

                for (var i = 0; i < segments; i++)
                {
                    if (cp > U16(endAt + (2 * i)))
                    {
                        continue;
                    }

                    int start = U16(startAt + (2 * i));
                    if (cp < start)
                    {
                        return 0;
                    }

                    int delta = U16(deltaAt + (2 * i));
                    int range = U16(rangeAt + (2 * i));
                    if (range == 0)
                    {
                        return Valid((cp + delta) & 0xFFFF);
                    }

                    var at = rangeAt + (2 * i) + range + (2 * (cp - start));
                    if (at + 2 > data.Length)
                    {
                        return 0;
                    }

                    int g = U16(at);
                    return g == 0 ? 0 : Valid((g + delta) & 0xFFFF);
                }

                return 0;
            };
        }

        throw new InvalidDataException("The font has no Unicode character map.");
    }

    private static string? PostScript(ReadOnlySpan<byte> name)
    {
        if (name.Length < 6)
        {
            return null;
        }

        int count = BinaryPrimitives.ReadUInt16BigEndian(name[2..]);
        int storage = BinaryPrimitives.ReadUInt16BigEndian(name[4..]);
        for (var i = 0; i < count && 6 + (12 * (i + 1)) <= name.Length; i++)
        {
            var r = name.Slice(6 + (12 * i), 12);
            int platform = BinaryPrimitives.ReadUInt16BigEndian(r);
            int id = BinaryPrimitives.ReadUInt16BigEndian(r[6..]);
            int length = BinaryPrimitives.ReadUInt16BigEndian(r[8..]);
            int offset = BinaryPrimitives.ReadUInt16BigEndian(r[10..]);
            if (id != 6 || storage + offset + length > name.Length)
            {
                continue;
            }

            var bytes = name.Slice(storage + offset, length);
            var text = platform is 0 or 3 ? Encoding.BigEndianUnicode.GetString(bytes) : Encoding.Latin1.GetString(bytes);
            var clean = new string([.. text.Where(c => c is (>= 'A' and <= 'Z') or (>= 'a' and <= 'z') or (>= '0' and <= '9') or '-')]);
            if (clean.Length > 0)
            {
                return clean.Length > 63 ? clean[..63] : clean;
            }
        }

        return null;
    }
}
