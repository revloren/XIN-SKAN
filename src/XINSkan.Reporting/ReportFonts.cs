using XINSkan.Reporting.Pdf;

namespace XINSkan.Reporting;

/// <summary>
/// Finds a TrueType font with Cyrillic among the system's fonts to embed in the PDF reports. The font is only read
/// (through the caller's read-only opener); nothing is installed or downloaded.
/// </summary>
public static class ReportFonts
{
    /// <summary>Windows fonts with Cyrillic that allow embedding, in order of preference.</summary>
    public static readonly string[] Candidates = ["segoeui.ttf", "arial.ttf", "tahoma.ttf", "verdana.ttf", "calibri.ttf"];

    /// <returns>The first candidate that exists and parses as an embeddable TrueType font, or null.</returns>
    public static byte[]? FindSystemFont(Func<string, Stream> openRead, string? fontsFolder = null)
    {
        ArgumentNullException.ThrowIfNull(openRead);
        fontsFolder ??= Environment.GetFolderPath(Environment.SpecialFolder.Fonts);
        if (string.IsNullOrEmpty(fontsFolder))
        {
            return null;
        }

        foreach (var name in Candidates)
        {
            var path = Path.Combine(fontsFolder, name);
            try
            {
                using var s = openRead(path);
                using var ms = new MemoryStream();
                s.CopyTo(ms);
                var bytes = ms.ToArray();
                var font = TrueTypeFont.Parse(bytes);
                if (font.GlyphOf('Ж') != 0 && font.GlyphOf('ё') != 0)
                {
                    return bytes;
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
            {
                // Missing, unreadable or unsuitable: try the next one.
            }
        }

        return null;
    }
}
