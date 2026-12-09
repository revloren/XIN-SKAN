using System.Runtime.CompilerServices;
using XINSkan.CloudFormats;

namespace XINSkan.CloudTests;

/// <summary>
/// The fixtures written by SQLite itself (tools/fixtures/make_cloud_samples.py): copied next to the test assembly, or
/// found next to this source file when run from the source tree (CI builds map source paths, so the copy comes first).
/// </summary>
internal static class Samples
{
    public static string Folder([CallerFilePath] string here = "")
    {
        var copied = Path.Combine(AppContext.BaseDirectory, "Samples");
        return File.Exists(Path.Combine(copied, "wal.sqlite")) ? copied : Path.Combine(Path.GetDirectoryName(here)!, "Samples");
    }

    public static byte[] Bytes(string name) => File.ReadAllBytes(Path.Combine(Folder(), name));
}

public sealed class SqliteFileTests
{
    [Fact]
    public void Tables_written_by_sqlite_are_read_row_by_row()
    {
        var db = SqliteFile.Open(Samples.Bytes("wal.sqlite"));
        var rows = db.Rows("t").ToList();
        Assert.Equal(Enumerable.Range(1, 100).Select(i => (long)i), rows.Select(r => r.RowId));
        var r3 = rows[2];
        Assert.Equal(3L, r3["id"].AsInt64); // INTEGER PRIMARY KEY is the rowid
        Assert.Equal("base-3", r3["name"].Text);
        Assert.Equal(3000L, r3["n"].AsInt64);
        Assert.Equal(0.75, r3["r"].Value);
        Assert.Equal(new byte[] { 3, 3, 3 }, r3["b"].Blob);
        Assert.Equal("base-7", rows[6]["name"].Text); // the update lives only in the log
        Assert.Empty(db.Problems);
    }

    [Fact]
    public void Committed_transactions_in_the_write_ahead_log_are_applied()
    {
        var db = SqliteFile.Open(Samples.Bytes("wal.sqlite"), Samples.Bytes("wal.sqlite-wal"));
        var rows = db.Rows("t").ToDictionary(r => r.RowId);
        Assert.Equal(150, rows.Count);
        Assert.Equal("changed-in-wal", rows[7]["name"].Text);
        Assert.Equal("wal-120", rows[120]["name"].Text);
        Assert.Equal(-120L, rows[120]["n"].AsInt64);
        Assert.Equal(-15.0, rows[120]["r"].Value);
        Assert.True(rows[120]["b"].IsNull);
        Assert.True(db.WalPages > 0);
        Assert.Empty(db.Problems);
    }

    [Fact]
    public void A_damaged_last_transaction_of_the_log_is_left_out_and_said_so()
    {
        var wal = Samples.Bytes("wal.sqlite-wal");
        wal[^10] ^= 0xFF; // inside the page of the last frame: the update of row 7
        var db = SqliteFile.Open(Samples.Bytes("wal.sqlite"), wal);
        var rows = db.Rows("t").ToDictionary(r => r.RowId);
        Assert.Equal(150, rows.Count); // the earlier commit is intact
        Assert.Equal("base-7", rows[7]["name"].Text);
        Assert.Contains(db.Problems, p => p.Contains("контрольной суммой", StringComparison.Ordinal));

        var badHeader = Samples.Bytes("wal.sqlite-wal");
        badHeader[17] ^= 0x01; // salt changed: the header checksum fails
        Assert.Equal(100, SqliteFile.Open(Samples.Bytes("wal.sqlite"), badHeader).Rows("t").Count());
    }

    [Fact]
    public void Utf16_databases_are_decoded()
    {
        var row = Assert.Single(SqliteFile.Open(Samples.Bytes("utf16.sqlite")).Rows("t"));
        Assert.Equal("Игрок — читы.jar", row["name"].Text);
    }

    [Fact]
    public void Multi_level_trees_and_overflow_pages_are_followed()
    {
        var db = SqliteFile.Open(Samples.Bytes("chromium-History"));
        Assert.Equal(405, db.Rows("downloads").Count());
        Assert.Equal(3000, db.Rows("urls").Count());
        var chain = db.Rows("downloads_url_chains").Single(r => r["id"].AsInt64 == 5);
        Assert.Equal(3000 + "https://mods.example/download?".Length, chain["url"].Text!.Length);
        Assert.Empty(db.Problems);
    }

    [Fact]
    public void A_row_lookup_reads_only_the_pages_on_its_path()
    {
        var db = SqliteFile.Open(Samples.Bytes("firefox-places.sqlite"));
        db.Schema();
        var before = db.PagesRead;
        Assert.Equal("https://private.example/visit/2500", db.Row("moz_places", 2500)!["url"].Text);
        var lookup = db.PagesRead - before;
        Assert.InRange(lookup, 1, 4);
        Assert.Null(db.Row("moz_places", 999_999));
        Assert.Null(db.Row("no_such_table", 1));

        before = db.PagesRead;
        Assert.Equal(4002, db.Rows("moz_places").Count());
        Assert.True(db.PagesRead - before > 50 * lookup, "a full scan reads the whole table");
    }

    [Theory]
    [InlineData("CREATE TABLE downloads_url_chains (id INTEGER NOT NULL,chain_index INTEGER NOT NULL,url LONGVARCHAR NOT NULL, PRIMARY KEY (id, chain_index))", new[] { "id", "chain_index", "url" }, -1)]
    [InlineData("CREATE TABLE \"t\" (\"id\" INTEGER PRIMARY KEY AUTOINCREMENT, [name] TEXT DEFAULT 'a,b', n NUMERIC(10,2))", new[] { "id", "name", "n" }, 0)]
    [InlineData("CREATE TABLE x (a TEXT, b INTEGER PRIMARY KEY DESC)", new[] { "a", "b" }, -1)]
    public void Column_names_come_from_the_create_statement(string sql, string[] columns, int alias)
    {
        var (c, a) = SqliteFile.Columns(sql);
        Assert.Equal(columns, c);
        Assert.Equal(alias, a);
    }

    [Fact]
    public void Not_a_database_is_rejected_and_damage_never_throws()
    {
        Assert.Throws<InvalidDataException>(() => SqliteFile.Open(new byte[4096]));
        Assert.Throws<InvalidDataException>(() => SqliteFile.Open("SQLite format 3\0"u8.ToArray()));

        var original = Samples.Bytes("chromium-History");
        var random = new Random(20261209);
        for (var round = 0; round < 300; round++)
        {
            var copy = (byte[])original.Clone();
            for (var k = 0; k < 40; k++)
            {
                copy[random.Next(100, copy.Length)] = (byte)random.Next(256);
            }

            try
            {
                var db = SqliteFile.Open(copy);
                _ = db.Rows("downloads").Count();
                _ = db.Rows("downloads_url_chains").Count();
                _ = db.Row("urls", random.Next(1, 3000));
                _ = DownloadHistory.Chromium(db);
            }
            catch (InvalidDataException)
            {
                // Rejected as a whole is fine; anything else is a defect.
            }
        }

        // Cut in the middle: pages beyond the end are reported, not read.
        var cut = SqliteFile.Open(original[..(original.Length / 3)]);
        _ = cut.Rows("urls").Count();
        Assert.Contains(cut.Problems, p => p.Contains("за пределами", StringComparison.Ordinal));
    }
}

public sealed class DownloadHistoryTests
{
    private static readonly DateTimeOffset T0 = new(2026, 11, 8, 18, 0, 0, TimeSpan.Zero);

    [Fact]
    public void Chromium_downloads_with_their_redirect_chain_and_states()
    {
        var list = DownloadHistory.Chromium(SqliteFile.Open(Samples.Bytes("chromium-History")));
        Assert.Equal(405, list.Count);

        var wurst = list.Single(d => d.RowId == 1);
        Assert.Equal(@"C:\Users\player\Downloads\wurst-client-7.41.jar", wurst.TargetPath);
        Assert.Equal("https://cdn.wurst.example/files/Wurst-Client-v7.41.jar", wurst.Url);
        Assert.Equal("https://wurst.example/go/latest", wurst.FirstUrl);
        Assert.Equal("https://forum.example/thread/42", wurst.TabUrl);
        Assert.Equal(T0.AddMinutes(1), wurst.StartUtc);
        Assert.Equal(T0.AddMinutes(1).AddSeconds(5), wurst.EndUtc);
        Assert.Equal(T0.AddMinutes(1).AddHours(1), wurst.LastOpenedUtc);
        Assert.Equal("завершена", wurst.State);
        Assert.True(wurst.Opened == true);
        Assert.Equal(1000L, wurst.ReceivedBytes);
        Assert.Equal("application/java-archive", wurst.MimeType);
        Assert.Null(wurst.Danger);

        Assert.Equal("пользователь подтвердил загрузку опасного файла", list.Single(d => d.RowId == 2).Danger);
        var cancelled = list.Single(d => d.RowId == 3);
        Assert.Equal("отменена", cancelled.State);
        Assert.Equal(5_000_000L, cancelled.ReceivedBytes);
        Assert.Equal(10_000_000L, cancelled.TotalBytes);
        Assert.True(cancelled.Opened == false);
        Assert.Null(cancelled.LastOpenedUtc);
        Assert.StartsWith("https://mods.example/download?xxx", list.Single(d => d.RowId == 5).Url, StringComparison.Ordinal);
    }

    [Fact]
    public void Firefox_downloads_come_from_annotations_and_their_own_page_entry()
    {
        var db = SqliteFile.Open(Samples.Bytes("firefox-places.sqlite"));
        var list = DownloadHistory.Firefox(db).OrderBy(d => d.StartUtc).ToList();
        Assert.Equal(2, list.Count);

        var lb = list[0];
        Assert.Equal(@"C:\Users\player\Downloads\LiquidBounce b100.jar", lb.TargetPath);
        Assert.Equal("https://cdn.example/LiquidBounce-b100.jar", lb.Url);
        Assert.Equal(T0, lb.StartUtc);
        Assert.Equal(T0.AddSeconds(5), lb.EndUtc);
        Assert.Equal(4_567_890L, lb.TotalBytes);
        Assert.Equal("завершена", lb.State);

        Assert.Equal(@"D:\notes.txt", list[1].TargetPath);
        Assert.Equal("отменена", list[1].State);

        // The visited pages are not read: the two download entries are found by rowid.
        Assert.True(db.PagesRead < 40, $"{db.PagesRead} pages read");
    }

    [Theory]
    [InlineData("file:///C:/Users/p/Downloads/a%20b.jar", @"C:\Users\p\Downloads\a b.jar")]
    [InlineData("file:///D:/%D0%98%D0%B3%D1%80%D1%8B/x.zip", @"D:\Игры\x.zip")]
    [InlineData("https://example.com/x.jar", null)]
    [InlineData("not a uri", null)]
    public void File_uris_become_windows_paths(string uri, string? path) => Assert.Equal(path, DownloadHistory.FilePath(uri));
}
