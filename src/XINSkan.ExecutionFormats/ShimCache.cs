using System.Buffers.Binary;
using System.Text;

namespace XINSkan.ExecutionFormats;

/// <summary>The layout of an AppCompatCache value, by Windows version.</summary>
public enum ShimCacheFormat
{
    Unknown,
    Windows7x86,
    Windows7x64,
    Windows80,
    Windows81,
    Windows10,
}

/// <summary>
/// One entry of the Application Compatibility Cache. <see cref="Position"/> is the order in the cache (0 = most
/// recently inserted); <see cref="LastModified"/> is the file's own modification time ($STANDARD_INFORMATION) when
/// Windows looked at it — not a run time.
/// </summary>
public sealed record ShimCacheEntry(int Position, string Path, long LastModified, uint? InsertFlags, uint? ShimFlags, int DataSize)
{
    /// <summary>Windows 7/8: the CSRSS "executed" insert flag (0x2). Windows 10 and later keep no such flag.</summary>
    public bool? ExecutedFlag => InsertFlags is { } f ? (f & 0x2) != 0 : null;
}

/// <summary>
/// The AppCompatCache ("ShimCache") value of HKLM\SYSTEM\…\Session Manager\AppCompatCache, parsed from bytes with
/// bounds on every read: Windows 7 (x86, x64), 8.0, 8.1, 10 and 11. XP, 2003 and Vista layouts are reported as
/// unsupported. Never throws; problems are listed. Layouts: plaso's AppCompatCache plugin and the published
/// research (Mandiant "Leveraging the Application Compatibility Cache"); Windows 8.1 entries carry a package name.
/// </summary>
public sealed class ShimCacheData
{
    public const int MaxEntries = 10_000;

    private const uint SignatureWindows7 = 0xBADC0FEE;
    private const uint SignatureWindows8 = 0x80;

    public ShimCacheFormat Format { get; private set; }

    public List<ShimCacheEntry> Entries { get; } = [];

    public List<string> Problems { get; } = [];

    public static ShimCacheData Parse(ReadOnlySpan<byte> d)
    {
        var c = new ShimCacheData();
        if (d.Length < 4)
        {
            c.Problems.Add("Значение AppCompatCache пустое.");
            return c;
        }

        var signature = BinaryPrimitives.ReadUInt32LittleEndian(d);
        if (signature == SignatureWindows7)
        {
            c.Windows7(d);
        }
        else if (signature == SignatureWindows8 && d.Length >= 0x84 && d.Slice(0x80, 4) is var s8 && (s8.SequenceEqual("00ts"u8) || s8.SequenceEqual("10ts"u8)))
        {
            c.Format = s8.SequenceEqual("00ts"u8) ? ShimCacheFormat.Windows80 : ShimCacheFormat.Windows81;
            c.Tagged(d, 0x80);
        }
        else if (signature is >= 0x30 and <= 0x40 && d.Length >= signature + 4 && d.Slice((int)signature, 4).SequenceEqual("10ts"u8))
        {
            c.Format = ShimCacheFormat.Windows10;
            c.Tagged(d, (int)signature);
        }
        else if (signature is 0xDEADBEEF or 0xBADC0FFE)
        {
            c.Problems.Add("Формат Windows XP, Server 2003 или Vista не поддерживается.");
        }
        else if (signature is >= 0x30 and <= 0x40 && d.Length == signature)
        {
            // Header only: the cache is empty.
            c.Format = ShimCacheFormat.Windows10;
        }
        else
        {
            c.Problems.Add($"Неизвестный формат AppCompatCache (подпись 0x{signature:X8}).");
        }

        return c;
    }

    /// <summary>Windows 8, 8.1, 10, 11: a header, then entries "00ts"/"10ts" + unknown + size of the rest.</summary>
    private void Tagged(ReadOnlySpan<byte> d, int offset)
    {
        var position = 0;
        while (offset + 12 <= d.Length && Entries.Count < MaxEntries)
        {
            var tag = d.Slice(offset, 4);
            if (!tag.SequenceEqual("10ts"u8) && !tag.SequenceEqual("00ts"u8))
            {
                Problems.Add($"Запись {position}: нет подписи записи по смещению {offset}.");
                return;
            }

            var size = (int)Math.Min(BinaryPrimitives.ReadUInt32LittleEndian(d[(offset + 8)..]), int.MaxValue);
            var body = offset + 12;
            if (size < 2 || (long)body + size > d.Length)
            {
                Problems.Add($"Запись {position}: размер {size} выходит за значение.");
                return;
            }

            var e = d.Slice(body, size);
            var entry = Format switch
            {
                ShimCacheFormat.Windows10 => Body10(e, position),
                ShimCacheFormat.Windows81 => Body81(e, position),
                _ => Body80(e, position),
            };
            if (entry is null)
            {
                Problems.Add($"Запись {position} повреждена.");
            }
            else
            {
                Entries.Add(entry);
            }

            position++;
            offset = body + size;
        }

        if (Entries.Count >= MaxEntries)
        {
            Problems.Add($"Записей больше предела {MaxEntries}; остальные не прочитаны.");
        }
    }

    private static string? Path(ReadOnlySpan<byte> e, ref int pos)
    {
        if (pos + 2 > e.Length)
        {
            return null;
        }

        int length = BinaryPrimitives.ReadUInt16LittleEndian(e[pos..]);
        pos += 2;
        if ((long)pos + length > e.Length || length % 2 != 0)
        {
            return null;
        }

        var path = Encoding.Unicode.GetString(e.Slice(pos, length));
        pos += length;
        return path;
    }

    private static ShimCacheEntry? Body10(ReadOnlySpan<byte> e, int position)
    {
        var pos = 0;
        if (Path(e, ref pos) is not { } path || pos + 12 > e.Length)
        {
            return null;
        }

        var modified = BinaryPrimitives.ReadInt64LittleEndian(e[pos..]);
        var data = (int)Math.Min(BinaryPrimitives.ReadUInt32LittleEndian(e[(pos + 8)..]), int.MaxValue);
        return new ShimCacheEntry(position, path, modified, null, null, data);
    }

    private static ShimCacheEntry? Body80(ReadOnlySpan<byte> e, int position)
    {
        var pos = 0;
        if (Path(e, ref pos) is not { } path || pos + 20 > e.Length)
        {
            return null;
        }

        var insert = BinaryPrimitives.ReadUInt32LittleEndian(e[pos..]);
        var shim = BinaryPrimitives.ReadUInt32LittleEndian(e[(pos + 4)..]);
        var modified = BinaryPrimitives.ReadInt64LittleEndian(e[(pos + 8)..]);
        var data = (int)Math.Min(BinaryPrimitives.ReadUInt32LittleEndian(e[(pos + 16)..]), int.MaxValue);
        return new ShimCacheEntry(position, path, modified, insert, shim, data);
    }

    private static ShimCacheEntry? Body81(ReadOnlySpan<byte> e, int position)
    {
        var pos = 0;
        if (Path(e, ref pos) is not { } path || Path(e, ref pos) is null || pos + 20 > e.Length)
        {
            return null; // path, then the package name (empty for desktop programs)
        }

        var insert = BinaryPrimitives.ReadUInt32LittleEndian(e[pos..]);
        var shim = BinaryPrimitives.ReadUInt32LittleEndian(e[(pos + 4)..]);
        var modified = BinaryPrimitives.ReadInt64LittleEndian(e[(pos + 8)..]);
        var data = (int)Math.Min(BinaryPrimitives.ReadUInt32LittleEndian(e[(pos + 16)..]), int.MaxValue);
        return new ShimCacheEntry(position, path, modified, insert, shim, data);
    }

    /// <summary>Windows 7 / Server 2008 R2: a 128-byte header, then fixed-size entries pointing at their paths.</summary>
    private void Windows7(ReadOnlySpan<byte> d)
    {
        if (d.Length < 128)
        {
            Problems.Add("Заголовок AppCompatCache Windows 7 обрезан.");
            return;
        }

        var count = (int)Math.Min(BinaryPrimitives.ReadUInt32LittleEndian(d[4..]), MaxEntries);
        if (count == 0)
        {
            Format = ShimCacheFormat.Windows7x86;
            return;
        }

        // 64-bit entries: the 32-bit path offset is 0 (padding) and the 64-bit one is set.
        var x64 = d.Length >= 128 + 16 && BinaryPrimitives.ReadUInt32LittleEndian(d[(128 + 4)..]) == 0 && BinaryPrimitives.ReadUInt64LittleEndian(d[(128 + 8)..]) != 0;
        Format = x64 ? ShimCacheFormat.Windows7x64 : ShimCacheFormat.Windows7x86;
        var size = x64 ? 48 : 32;
        for (var i = 0; i < count; i++)
        {
            var at = 128 + (i * size);
            if (at + size > d.Length)
            {
                Problems.Add($"Запись {i} выходит за значение.");
                return;
            }

            var e = d.Slice(at, size);
            int length = BinaryPrimitives.ReadUInt16LittleEndian(e);
            var pathOffset = x64 ? BinaryPrimitives.ReadUInt64LittleEndian(e[8..]) : BinaryPrimitives.ReadUInt32LittleEndian(e[4..]);
            var rest = x64 ? 16 : 8;
            var modified = BinaryPrimitives.ReadInt64LittleEndian(e[rest..]);
            var insert = BinaryPrimitives.ReadUInt32LittleEndian(e[(rest + 8)..]);
            var shim = BinaryPrimitives.ReadUInt32LittleEndian(e[(rest + 12)..]);
            var data = x64 ? (int)Math.Min(BinaryPrimitives.ReadUInt64LittleEndian(e[(rest + 16)..]), int.MaxValue) : (int)Math.Min(BinaryPrimitives.ReadUInt32LittleEndian(e[(rest + 16)..]), int.MaxValue);
            if (length % 2 != 0 || pathOffset > (ulong)d.Length || pathOffset + (ulong)length > (ulong)d.Length)
            {
                Problems.Add($"Запись {i}: путь за пределами значения.");
                continue;
            }

            Entries.Add(new ShimCacheEntry(i, Encoding.Unicode.GetString(d.Slice((int)pathOffset, length)), modified, insert, shim, data));
        }
    }
}
