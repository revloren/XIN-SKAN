using System.Globalization;
using System.IO.Compression;
using System.Text;

namespace XINSkan.Reporting.Pdf;

/// <summary>A colour as three components 0–1.</summary>
public readonly record struct PdfColor(double R, double G, double B)
{
    public static readonly PdfColor Ink = new(0.114, 0.137, 0.188);
    public static readonly PdfColor Muted = new(0.357, 0.392, 0.459);
    public static readonly PdfColor Accent = new(0.91, 0.439, 0.102);
    public static readonly PdfColor Bad = new(0.702, 0.149, 0.118);
    public static readonly PdfColor Good = new(0.106, 0.431, 0.227);
    public static readonly PdfColor Line = new(0.851, 0.867, 0.898);
    public static readonly PdfColor Soft = new(0.961, 0.965, 0.976);
}

/// <summary>
/// A small PDF 1.7 writer for text reports: A4 pages, one embedded TrueType font (Type 0 / CIDFontType2, Identity-H,
/// with a ToUnicode map so the text can be searched and copied), headings, wrapped paragraphs and tables whose rows
/// wrap and whose header repeats on every page. Nothing but text, lines and filled rectangles; no scripts, links
/// or external resources.
/// </summary>
public sealed class PdfDocument
{
    public const double PageWidth = 595.28;
    public const double PageHeight = 841.89;
    public const double Margin = 48;
    private const double FooterSpace = 26;

    private readonly TrueTypeFont _font;
    private readonly List<StringBuilder> _pages = [];
    private readonly SortedDictionary<int, int> _used = []; // glyph → code point (for widths and ToUnicode)
    private StringBuilder _page = null!;
    private double _y;

    public PdfDocument(TrueTypeFont font, string title, string footer)
    {
        ArgumentNullException.ThrowIfNull(font);
        _font = font;
        Title = title ?? string.Empty;
        Footer = footer ?? string.Empty;
        NewPage();
    }

    public string Title { get; }

    public string Footer { get; }

    public int PageCount => _pages.Count;

    private static double ContentWidth => PageWidth - (2 * Margin);

    /// <summary>Width of a text in points at a size.</summary>
    public double Measure(string text, double size)
    {
        long units = 0;
        foreach (var r in text.EnumerateRunes())
        {
            units += _font.Advance(_font.GlyphOf(r.Value));
        }

        return units * size / _font.UnitsPerEm;
    }

    public void Heading(string text, double size = 13, PdfColor? color = null)
    {
        var lines = Wrap(text, size, ContentWidth);
        var height = (lines.Count * size * 1.3) + 14;
        Ensure(height + 30); // keep a heading with the start of what follows
        _y -= 8;
        foreach (var line in lines)
        {
            _y -= size * 1.3;
            Text(Margin, _y + (size * 0.25), size, color ?? PdfColor.Ink, line);
        }

        _y -= 3;
        Rule(Margin, _y, PageWidth - Margin, _y, PdfColor.Accent, 1.2);
        _y -= 6;
    }

    public void Paragraph(string text, double size = 9.5, PdfColor? color = null, double indent = 0)
    {
        foreach (var line in Wrap(text, size, ContentWidth - indent))
        {
            Ensure(size * 1.4);
            _y -= size * 1.4;
            Text(Margin + indent, _y + (size * 0.3), size, color ?? PdfColor.Ink, line);
        }

        _y -= size * 0.5;
    }

    /// <summary>A framed block with an accent bar (the analytical status, notices).</summary>
    public void Box(string title, string text, PdfColor accent)
    {
        const double pad = 8, titleSize = 11, size = 9.5;
        var titleLines = Wrap(title, titleSize, ContentWidth - (2 * pad) - 4);
        var lines = Wrap(text, size, ContentWidth - (2 * pad) - 4);
        var height = (titleLines.Count * titleSize * 1.4) + (lines.Count * size * 1.4) + (2 * pad);
        if (height > PageHeight - (2 * Margin) - FooterSpace)
        {
            Paragraph(title, titleSize, accent);
            Paragraph(text, size);
            return;
        }

        Ensure(height + 6);
        var top = _y - 2;
        Fill(Margin, top - height, ContentWidth, height, PdfColor.Soft);
        Fill(Margin, top - height, 3, height, accent);
        var y = top - pad;
        foreach (var l in titleLines)
        {
            y -= titleSize * 1.4;
            Text(Margin + pad + 4, y + (titleSize * 0.3), titleSize, accent, l);
        }

        foreach (var l in lines)
        {
            y -= size * 1.4;
            Text(Margin + pad + 4, y + (size * 0.3), size, PdfColor.Ink, l);
        }

        _y = top - height - 8;
    }

    /// <summary>A table; <paramref name="widths"/> are relative column widths.</summary>
    public void Table(IReadOnlyList<string> header, IReadOnlyList<double> widths, IEnumerable<IReadOnlyList<string>> rows, double size = 8)
    {
        ArgumentNullException.ThrowIfNull(header);
        ArgumentNullException.ThrowIfNull(widths);
        ArgumentNullException.ThrowIfNull(rows);
        var total = widths.Sum();
        var cols = widths.Select(w => w / total * ContentWidth).ToArray();
        const double pad = 3;
        var lineHeight = size * 1.3;

        List<string>[] Cells(IReadOnlyList<string> row) =>
            [.. cols.Select((w, i) => Wrap(i < row.Count ? row[i] ?? string.Empty : string.Empty, size, w - (2 * pad)))];

        double HeightOf(List<string>[] cells) => (cells.Max(c => Math.Max(c.Count, 1)) * lineHeight) + (2 * pad);

        var headerCells = Cells(header);
        var headerHeight = HeightOf(headerCells);

        void Row(List<string>[] cells, double height, bool isHeader)
        {
            var top = _y;
            if (isHeader)
            {
                Fill(Margin, top - height, ContentWidth, height, PdfColor.Soft);
            }

            var x = Margin;
            for (var i = 0; i < cols.Length; i++)
            {
                var y = top - pad;
                foreach (var line in cells[i])
                {
                    y -= lineHeight;
                    Text(x + pad, y + (size * 0.3), size, isHeader ? PdfColor.Muted : PdfColor.Ink, line);
                }

                x += cols[i];
            }

            _y = top - height;
            Rule(Margin, _y, PageWidth - Margin, _y, PdfColor.Line, 0.5);
        }

        Ensure(headerHeight + lineHeight + (2 * pad));
        Row(headerCells, headerHeight, isHeader: true);
        foreach (var row in rows)
        {
            var cells = Cells(row);
            var height = HeightOf(cells);
            var room = PageHeight - (2 * Margin) - FooterSpace - headerHeight;
            if (height > room)
            {
                // A row taller than a page: cut each cell to what fits, mark the cut.
                var keep = (int)((room - (2 * pad)) / lineHeight) - 1;
                cells = [.. cells.Select(c => c.Count > keep ? c.Take(keep).Append("…").ToList() : c)];
                height = HeightOf(cells);
            }

            if (_y - height < Margin + FooterSpace)
            {
                NewPage();
                Row(headerCells, headerHeight, isHeader: true);
            }

            Row(cells, height, isHeader: false);
        }

        _y -= 8;
    }

    public void Space(double points) => _y -= points;

    /// <summary>Writes the whole file. The output stream need not be seekable.</summary>
    public void Save(Stream output, DateTimeOffset createdUtc)
    {
        ArgumentNullException.ThrowIfNull(output);
        var w = new PdfOut(output);
        var pageCount = _pages.Count;
        const int catalog = 1, pages = 2, type0 = 3, cidFont = 4, descriptor = 5, fontFile = 6, toUnicode = 7, info = 8;
        var firstPage = 9; // each page: page object, then its content stream
        var offsets = new long[firstPage + (2 * pageCount)];

        w.Raw("%PDF-1.7\n%âãÏÓ\n");

        void Begin(int n)
        {
            offsets[n] = w.Position;
            w.Raw($"{n} 0 obj\n");
        }

        void Stream(int n, byte[] content, string extra)
        {
            var packed = Deflate(content);
            Begin(n);
            w.Raw($"<< /Length {packed.Length} /Filter /FlateDecode{extra} >>\nstream\n");
            w.Bytes(packed);
            w.Raw("\nendstream\nendobj\n");
        }

        Begin(catalog);
        w.Raw($"<< /Type /Catalog /Pages {pages} 0 R /Lang (ru-RU) >>\nendobj\n");
        Begin(pages);
        w.Raw($"<< /Type /Pages /Count {pageCount} /Kids [{string.Join(' ', Enumerable.Range(0, pageCount).Select(i => $"{firstPage + (2 * i)} 0 R"))}] >>\nendobj\n");

        // Footers need the page count, so they are added now; they also use glyphs, so before the font is written.
        for (var i = 0; i < pageCount; i++)
        {
            var label = $"{Footer} · стр. {i + 1} из {pageCount}";
            var page = _page;
            _page = _pages[i];
            Rule(Margin, Margin + 10, PageWidth - Margin, Margin + 10, PdfColor.Line, 0.5);
            Text(Margin, Margin - 2, 7.5, PdfColor.Muted, label);
            _page = page;
        }

        var scale = 1000.0 / _font.UnitsPerEm;
        var name = "XINSKN+" + _font.PostScriptName;
        Begin(type0);
        w.Raw($"<< /Type /Font /Subtype /Type0 /BaseFont /{name} /Encoding /Identity-H /DescendantFonts [{cidFont} 0 R] /ToUnicode {toUnicode} 0 R >>\nendobj\n");
        Begin(cidFont);
        var widths = new StringBuilder();
        foreach (var g in _used.Keys)
        {
            widths.Append(CultureInfo.InvariantCulture, $"{g} [{Math.Round(_font.Advance(g) * scale)}] ");
        }

        w.Raw($"<< /Type /Font /Subtype /CIDFontType2 /BaseFont /{name} /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> "
              + $"/FontDescriptor {descriptor} 0 R /CIDToGIDMap /Identity /DW {Math.Round(_font.Advance(0) * scale)} /W [{widths.ToString().TrimEnd()}] >>\nendobj\n");
        var b = _font.BoundingBox;
        Begin(descriptor);
        w.Raw(string.Create(CultureInfo.InvariantCulture,
            $"<< /Type /FontDescriptor /FontName /{name} /Flags 32 /FontBBox [{Math.Round(b.XMin * scale)} {Math.Round(b.YMin * scale)} {Math.Round(b.XMax * scale)} {Math.Round(b.YMax * scale)}] "
            + $"/ItalicAngle 0 /Ascent {Math.Round(_font.Ascender * scale)} /Descent {Math.Round(_font.Descender * scale)} /CapHeight {Math.Round(_font.CapHeight * scale)} /StemV 80 /FontFile2 {fontFile} 0 R >>\nendobj\n"));
        Stream(fontFile, _font.Data.ToArray(), $" /Length1 {_font.Data.Length}");
        Stream(toUnicode, Encoding.ASCII.GetBytes(UnicodeMap()), string.Empty);
        Begin(info);
        w.Raw($"<< /Title {TextString(Title)} /Producer {TextString("XIN SKAN")} /Creator {TextString("XIN SKAN")} /CreationDate (D:{createdUtc.UtcDateTime:yyyyMMddHHmmss}Z) >>\nendobj\n");

        for (var i = 0; i < pageCount; i++)
        {
            var pageObject = firstPage + (2 * i);
            Begin(pageObject);
            w.Raw(string.Create(CultureInfo.InvariantCulture,
                $"<< /Type /Page /Parent {pages} 0 R /MediaBox [0 0 {PageWidth} {PageHeight}] /Resources << /Font << /F1 {type0} 0 R >> >> /Contents {pageObject + 1} 0 R >>\nendobj\n"));
            Stream(pageObject + 1, Encoding.ASCII.GetBytes(_pages[i].ToString()), string.Empty);
        }

        var xref = w.Position;
        w.Raw($"xref\n0 {offsets.Length}\n0000000000 65535 f \n");
        for (var n = 1; n < offsets.Length; n++)
        {
            w.Raw(string.Create(CultureInfo.InvariantCulture, $"{offsets[n]:D10} 00000 n \n"));
        }

        w.Raw($"trailer\n<< /Size {offsets.Length} /Root {catalog} 0 R /Info {info} 0 R >>\nstartxref\n{xref}\n%%EOF\n");
        w.Flush();
    }

    private void NewPage()
    {
        _page = new StringBuilder();
        _pages.Add(_page);
        _y = PageHeight - Margin;
    }

    private void Ensure(double height)
    {
        if (_y - height < Margin + FooterSpace)
        {
            NewPage();
        }
    }

    private void Text(double x, double y, double size, PdfColor c, string text)
    {
        if (text.Length == 0)
        {
            return;
        }

        var hex = new StringBuilder(text.Length * 4);
        foreach (var r in text.EnumerateRunes())
        {
            var g = _font.GlyphOf(r.Value);
            if (g != 0)
            {
                _used.TryAdd(g, r.Value);
            }

            hex.Append(g.ToString("X4", CultureInfo.InvariantCulture));
        }

        _page.Append(CultureInfo.InvariantCulture, $"BT /F1 {N(size)} Tf {N(c.R)} {N(c.G)} {N(c.B)} rg {N(x)} {N(y)} Td <{hex}> Tj ET\n");
    }

    private void Rule(double x1, double y1, double x2, double y2, PdfColor c, double width) =>
        _page.Append(CultureInfo.InvariantCulture, $"{N(c.R)} {N(c.G)} {N(c.B)} RG {N(width)} w {N(x1)} {N(y1)} m {N(x2)} {N(y2)} l S\n");

    private void Fill(double x, double y, double width, double height, PdfColor c) =>
        _page.Append(CultureInfo.InvariantCulture, $"{N(c.R)} {N(c.G)} {N(c.B)} rg {N(x)} {N(y)} {N(width)} {N(height)} re f\n");

    /// <summary>Breaks a text into lines that fit a width: at spaces, inside over-long words if needed; keeps line breaks.</summary>
    public List<string> Wrap(string text, double size, double width)
    {
        var lines = new List<string>();
        foreach (var paragraph in (text ?? string.Empty).Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            var line = new StringBuilder();
            foreach (var word in paragraph.Split(' '))
            {
                var candidate = line.Length == 0 ? word : line + " " + word;
                if (Measure(candidate, size) <= width)
                {
                    line.Clear().Append(candidate);
                    continue;
                }

                if (line.Length > 0)
                {
                    lines.Add(line.ToString());
                    line.Clear();
                }

                // The word alone may still be too wide (paths, hashes): cut it.
                var rest = word;
                while (Measure(rest, size) > width && rest.Length > 1)
                {
                    int lo = 1, hi = rest.Length - 1; // the longest prefix that fits (at least one character)
                    while (lo < hi)
                    {
                        var mid = (lo + hi + 1) / 2;
                        if (Measure(rest[..mid], size) <= width)
                        {
                            lo = mid;
                        }
                        else
                        {
                            hi = mid - 1;
                        }
                    }

                    var take = lo;
                    var separator = rest.LastIndexOfAny(['\\', '/'], take - 1);
                    if (separator < take / 3)
                    {
                        separator = rest.LastIndexOfAny(['_', '-', '.'], take - 1);
                    }

                    if (separator >= take / 3 && separator + 1 < take)
                    {
                        take = separator + 1; // paths break after a folder separator rather than inside a name
                    }

                    if (char.IsHighSurrogate(rest[take - 1]) && take > 1)
                    {
                        take--;
                    }

                    lines.Add(rest[..take]);
                    rest = rest[take..];
                }

                line.Append(rest);
            }

            lines.Add(line.ToString());
        }

        return lines;
    }

    private string UnicodeMap()
    {
        var sb = new StringBuilder();
        sb.Append("/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n");
        sb.Append("/CMapName /Adobe-Identity-UCS def\n/CMapType 2 def\n1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n");
        foreach (var chunk in _used.Chunk(100))
        {
            sb.Append(CultureInfo.InvariantCulture, $"{chunk.Length} beginbfchar\n");
            foreach (var (glyph, cp) in chunk)
            {
                sb.Append(CultureInfo.InvariantCulture, $"<{glyph:X4}> <{Convert.ToHexString(Encoding.BigEndianUnicode.GetBytes(char.ConvertFromUtf32(cp)))}>\n");
            }

            sb.Append("endbfchar\n");
        }

        sb.Append("endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend\n");
        return sb.ToString();
    }

    private static string TextString(string s) => "<FEFF" + Convert.ToHexString(Encoding.BigEndianUnicode.GetBytes(s)) + ">";

    private static string N(double v) => Math.Round(v, 2).ToString("0.##", CultureInfo.InvariantCulture);

    private static byte[] Deflate(byte[] content)
    {
        using var ms = new MemoryStream();
        using (var z = new ZLibStream(ms, CompressionLevel.Optimal, leaveOpen: true))
        {
            z.Write(content);
        }

        return ms.ToArray();
    }

    /// <summary>Counts what has been written, so object offsets are known without seeking.</summary>
    private sealed class PdfOut(Stream inner)
    {
        public long Position { get; private set; }

        public void Raw(string s) => Bytes(Encoding.Latin1.GetBytes(s));

        public void Bytes(byte[] b)
        {
            inner.Write(b);
            Position += b.Length;
        }

        public void Flush() => inner.Flush();
    }
}
