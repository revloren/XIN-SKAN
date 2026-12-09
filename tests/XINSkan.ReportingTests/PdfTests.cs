using System.Globalization;
using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;
using XINSkan.Models;
using XINSkan.Reporting;
using XINSkan.Reporting.Pdf;

namespace XINSkan.ReportingTests;

/// <summary>A TrueType font of the machine the tests run on: Arial or Segoe UI on Windows, DejaVu Sans on Linux.</summary>
internal static class TestFont
{
    private static readonly string[] Candidates =
    [
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Fonts), "arial.ttf"),
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Fonts), "segoeui.ttf"),
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    ];

    public static string? FilePath { get; } = Candidates.FirstOrDefault(p => p.Length > 0 && File.Exists(p));

    public static byte[] Bytes() => File.ReadAllBytes(FilePath ?? throw new InvalidOperationException("No test font."));

    public static TrueTypeFont Font() => TrueTypeFont.Parse(Bytes());
}

/// <summary>Runs when the machine has one of the test fonts.</summary>
public sealed class FontFactAttribute : FactAttribute
{
    public FontFactAttribute()
    {
        if (TestFont.FilePath is null)
        {
            Skip = "No TrueType font with Cyrillic on this machine.";
        }
    }
}

/// <summary>
/// Reads a PDF the way a viewer would, as far as the tests need: checks the cross-reference table, inflates the
/// streams and turns the glyph strings of the pages back into text through the ToUnicode map.
/// </summary>
internal static partial class PdfText
{
    public static (string Text, int Pages, int Objects) Read(byte[] pdf)
    {
        var latin = Encoding.Latin1.GetString(pdf);
        Assert.StartsWith("%PDF-1.7", latin, StringComparison.Ordinal);
        Assert.EndsWith("%%EOF\n", latin, StringComparison.Ordinal);

        // startxref → xref table → every offset points at "n 0 obj".
        var startxref = long.Parse(StartXref().Match(latin).Groups[1].Value, CultureInfo.InvariantCulture);
        Assert.StartsWith("xref\n", latin[(int)startxref..], StringComparison.Ordinal);
        var header = XrefHeader().Match(latin, (int)startxref);
        var count = int.Parse(header.Groups[1].Value, CultureInfo.InvariantCulture);
        var at = header.Index + header.Length;
        for (var n = 0; n < count; n++)
        {
            var entry = latin.Substring(at + (20 * n), 20);
            if (n == 0)
            {
                Assert.Equal("0000000000 65535 f \n", entry);
                continue;
            }

            var offset = int.Parse(entry[..10], CultureInfo.InvariantCulture);
            Assert.StartsWith($"{n} 0 obj\n", latin[offset..], StringComparison.Ordinal);
        }

        // Streams, inflated.
        var streams = new List<string>();
        foreach (Match m in StreamRe().Matches(latin))
        {
            var length = int.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture);
            var start = m.Index + m.Length;
            using var z = new ZLibStream(new MemoryStream(pdf, start, length), CompressionMode.Decompress);
            using var ms = new MemoryStream();
            z.CopyTo(ms);
            Assert.Equal("\nendstream", latin.Substring(start + length, 10));
            streams.Add(Encoding.Latin1.GetString(ms.ToArray()));
        }

        var cmap = streams.Single(s => s.Contains("beginbfchar", StringComparison.Ordinal));
        var map = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (Match m in BfChar().Matches(cmap))
        {
            map[m.Groups[1].Value] = Encoding.BigEndianUnicode.GetString(Convert.FromHexString(m.Groups[2].Value));
        }

        var text = new StringBuilder();
        foreach (var page in streams.Where(s => s.Contains(" Tj ET", StringComparison.Ordinal)))
        {
            foreach (Match m in Tj().Matches(page))
            {
                var hex = m.Groups[1].Value;
                for (var i = 0; i + 4 <= hex.Length; i += 4)
                {
                    text.Append(map.TryGetValue(hex.Substring(i, 4), out var u) ? u : "\uFFFD");
                }

                text.Append('\n');
            }
        }

        var pages = int.Parse(PageCount().Match(latin).Groups[1].Value, CultureInfo.InvariantCulture);
        return (text.ToString(), pages, count);
    }

    [GeneratedRegex(@"startxref\n(\d+)\n%%EOF\n$")]
    private static partial Regex StartXref();

    [GeneratedRegex(@"xref\n0 (\d+)\n")]
    private static partial Regex XrefHeader();

    [GeneratedRegex(@"<< /Length (\d+) /Filter /FlateDecode[^>]*>>\nstream\n")]
    private static partial Regex StreamRe();

    [GeneratedRegex(@"<([0-9A-F]{4})> <([0-9A-F]+)>")]
    private static partial Regex BfChar();

    [GeneratedRegex(@"<([0-9A-F]*)> Tj")]
    private static partial Regex Tj();

    [GeneratedRegex(@"/Type /Pages /Count (\d+)")]
    private static partial Regex PageCount();
}

public sealed class TrueTypeFontTests
{
    [FontFact]
    public void A_real_font_gives_glyphs_and_widths_for_latin_and_cyrillic()
    {
        var f = TestFont.Font();
        Assert.InRange(f.UnitsPerEm, 16, 16384);
        Assert.True(f.GlyphCount > 200);
        foreach (var c in "AzЖщё0")
        {
            var g = f.GlyphOf(c);
            Assert.NotEqual(0, g);
            Assert.True(f.Advance(g) > 0);
        }

        Assert.NotEqual(f.GlyphOf('A'), f.GlyphOf('Ж'));
        Assert.Equal(0, f.GlyphOf(0x10FFFD)); // a private-use code point the font does not have
        Assert.Matches("^[A-Za-z0-9-]+$", f.PostScriptName);
        Assert.True(f.Ascender > 0 && f.Descender < 0);
    }

    [Fact]
    public void Collections_cff_fonts_and_garbage_are_refused()
    {
        Assert.Contains("CFF", Assert.Throws<InvalidDataException>(() => TrueTypeFont.Parse([0x4F, 0x54, 0x54, 0x4F, 0, 0, 0, 0, 0, 0, 0, 0])).Message, StringComparison.Ordinal);
        Assert.Contains(".ttc", Assert.Throws<InvalidDataException>(() => TrueTypeFont.Parse([0x74, 0x74, 0x63, 0x66, 0, 1, 0, 0, 0, 0, 0, 0])).Message, StringComparison.Ordinal);
        Assert.Throws<InvalidDataException>(() => TrueTypeFont.Parse([1, 2, 3]));
        Assert.Throws<InvalidDataException>(() => TrueTypeFont.Parse([0, 1, 0, 0, 0, 200, 0, 0, 0, 0, 0, 0, 1, 2]));
    }

    [FontFact]
    public void A_font_whose_licence_forbids_embedding_is_refused()
    {
        var bytes = TestFont.Bytes();
        var os2 = Table(bytes, "OS/2");
        bytes[os2 + 8] = 0;
        bytes[os2 + 9] = 0x02; // fsType: restricted licence embedding
        Assert.Contains("licence", Assert.Throws<InvalidDataException>(() => TrueTypeFont.Parse(bytes)).Message, StringComparison.Ordinal);
    }

    private static int Table(byte[] font, string tag)
    {
        int count = (font[4] << 8) | font[5];
        for (var i = 0; i < count; i++)
        {
            var r = 12 + (16 * i);
            if (Encoding.ASCII.GetString(font, r, 4) == tag)
            {
                return (font[r + 8] << 24) | (font[r + 9] << 16) | (font[r + 10] << 8) | font[r + 11];
            }
        }

        throw new InvalidOperationException(tag);
    }
}

public sealed class PdfDocumentTests
{
    [FontFact]
    public void The_file_is_well_formed_and_its_text_reads_back_through_the_unicode_map()
    {
        var pdf = new PdfDocument(TestFont.Font(), "Проверка", "низ страницы");
        pdf.Heading("Заголовок — Ёлка");
        pdf.Paragraph("Обычный текст with Latin, цифры 123 и знаки «»№.");
        using var ms = new MemoryStream();
        pdf.Save(ms, new DateTimeOffset(2026, 11, 8, 18, 0, 0, TimeSpan.Zero));
        var (text, pages, _) = PdfText.Read(ms.ToArray());
        Assert.Equal(1, pages);
        Assert.Contains("Заголовок — Ёлка", text, StringComparison.Ordinal);
        Assert.Contains("Обычный текст with Latin, цифры 123 и знаки «»№.", text, StringComparison.Ordinal);
        Assert.Contains("низ страницы · стр. 1 из 1", text, StringComparison.Ordinal);
        Assert.DoesNotContain("\uFFFD", text, StringComparison.Ordinal);
        var raw = Encoding.Latin1.GetString(ms.ToArray());
        Assert.Contains("/Subtype /CIDFontType2", raw, StringComparison.Ordinal);
        Assert.Contains("/FontFile2 6 0 R", raw, StringComparison.Ordinal);
        Assert.DoesNotContain("/JavaScript", raw, StringComparison.Ordinal);
        Assert.DoesNotContain("/URI", raw, StringComparison.Ordinal);
    }

    [FontFact]
    public void Long_text_wraps_inside_the_page_and_long_tables_continue_with_their_header()
    {
        var font = TestFont.Font();
        var pdf = new PdfDocument(font, "t", "f");
        var path = @"C:\Users\player\AppData\Roaming\.minecraft\versions\" + new string('x', 300) + ".jar";
        foreach (var line in pdf.Wrap(path + " и ещё немного текста", 9.5, 300))
        {
            Assert.True(pdf.Measure(line, 9.5) <= 300.01, line);
        }

        pdf.Table(["Колонка А", "Колонка Б"], [1, 3], Enumerable.Range(0, 400).Select(i => (IReadOnlyList<string>)[$"строка {i}", path]));
        using var ms = new MemoryStream();
        pdf.Save(ms, DateTimeOffset.UnixEpoch);
        var (text, pages, _) = PdfText.Read(ms.ToArray());
        Assert.True(pages > 10);
        Assert.Equal(pages, Regex.Matches(text, "Колонка А").Count); // the header on every page
        Assert.Contains("строка 399", text, StringComparison.Ordinal);
        Assert.Contains($"f · стр. {pages} из {pages}", text, StringComparison.Ordinal);
    }
}

public sealed class PdfReportTests
{
    [FontFact]
    public void Both_reports_carry_the_sections_of_the_html_report()
    {
        var d = Sample.Data();
        var s = ReportSections.Build(d);
        string Text(ReportKind kind)
        {
            using var ms = new MemoryStream();
            PdfReport.Write(ms, d, s, kind, TestFont.Font(), Sample.T0.AddHours(1), "1.0-test");
            return PdfText.Read(ms.ToArray()).Text;
        }

        var admin = Text(ReportKind.Administration);
        foreach (var expected in new[] { "Отчёт XIN SKAN для администрации", "Итоговый аналитический статус", "Есть подтверждённые следы известного клиента", "продолжительность 4 мин 30 с",
                     "Проверенные источники", "Обнаруженные совпадения", "Подозрительные приложения и загрузки", "injector.exe", "Основные свидетельства", "Хронология",
                     "Целостность результатов", "Ограничения", "Опознанный клиент Wurst" })
        {
            Assert.Contains(expected, admin, StringComparison.Ordinal);
        }

        Assert.DoesNotContain("Все записи", admin, StringComparison.Ordinal);
        Assert.DoesNotContain("\uFFFD", admin, StringComparison.Ordinal);

        var expert = Text(ReportKind.Expert);
        foreach (var expected in new[] { "Отчёт XIN SKAN для эксперта", "Техническое заключение", "Информация об ОС", "Файловая система", "Сопоставление сигнатур",
                     "Результаты корреляции", "Свидетельства запуска (2)", "Исторические события (1)", "Сетевые события (1)", "SHA-256 (1)",
                     "039058c6f2c0cb492c533b0a4d14ef77cc0f78abccced5287d84a1a2011cfb81", "Ошибки", "Все записи" })
        {
            Assert.Contains(expected, expert, StringComparison.Ordinal);
        }

        // Text from the investigation is drawn as text, never interpreted.
        Assert.Contains("<script>", expert, StringComparison.Ordinal);
    }
}
