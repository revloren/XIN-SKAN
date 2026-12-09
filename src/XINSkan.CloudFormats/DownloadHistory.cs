using System.Globalization;
using System.Text.Json;

namespace XINSkan.CloudFormats;

/// <summary>One download as the browser recorded it.</summary>
public sealed record DownloadEntry
{
    public required string TargetPath { get; init; }

    /// <summary>Where the file came from: the last URL of the redirect chain (Chromium) or the download's page entry (Firefox).</summary>
    public string? Url { get; init; }

    /// <summary>The first URL of the chain when it differs (a link that redirected).</summary>
    public string? FirstUrl { get; init; }

    public string? Referrer { get; init; }

    /// <summary>The page the download was started from (Chromium tab_url).</summary>
    public string? TabUrl { get; init; }

    public DateTimeOffset? StartUtc { get; init; }

    public DateTimeOffset? EndUtc { get; init; }

    public DateTimeOffset? LastOpenedUtc { get; init; }

    public long? ReceivedBytes { get; init; }

    public long? TotalBytes { get; init; }

    /// <summary>"завершена", "отменена", "прервана", "идёт", or the raw number.</summary>
    public required string State { get; init; }

    /// <summary>The browser's own danger verdict, when it gave one (Chromium danger_type other than 0).</summary>
    public string? Danger { get; init; }

    public bool? Opened { get; init; }

    public string? MimeType { get; init; }

    /// <summary>Row in the source table, for the locator.</summary>
    public long RowId { get; init; }
}

/// <summary>
/// Download histories of Chromium browsers (Chrome, Edge, Brave, Opera, Yandex: table downloads and
/// downloads_url_chains of History) and Firefox (download annotations of places.sqlite). Only download records are
/// read; visited pages, cookies, logins and form data are not.
/// </summary>
public static class DownloadHistory
{
    private static readonly DateTimeOffset WebKitEpoch = new(1601, 1, 1, 0, 0, 0, TimeSpan.Zero);

    public static IReadOnlyList<DownloadEntry> Chromium(SqliteFile db)
    {
        ArgumentNullException.ThrowIfNull(db);
        if (!db.HasTable("downloads"))
        {
            return [];
        }

        var chains = new Dictionary<long, SortedList<long, string>>();
        foreach (var r in db.Rows("downloads_url_chains"))
        {
            if (r["id"].AsInt64 is { } id && r["url"].Text is { Length: > 0 } url)
            {
                if (!chains.TryGetValue(id, out var list))
                {
                    list = [];
                    chains[id] = list;
                }

                list[r["chain_index"].AsInt64 ?? list.Count] = url;
            }
        }

        var result = new List<DownloadEntry>();
        foreach (var r in db.Rows("downloads"))
        {
            var target = r["target_path"].Text is { Length: > 0 } t ? t : r["current_path"].Text;
            if (string.IsNullOrEmpty(target))
            {
                continue;
            }

            var id = r["id"].AsInt64 ?? r.RowId;
            chains.TryGetValue(id, out var chain);
            var last = chain?.Values[^1];
            var first = chain?.Values[0];
            var danger = r["danger_type"].AsInt64;
            result.Add(new DownloadEntry
            {
                RowId = id,
                TargetPath = target,
                Url = last,
                FirstUrl = first != last ? first : null,
                Referrer = Empty(r["referrer"].Text),
                TabUrl = Empty(r["tab_url"].Text),
                StartUtc = WebKit(r["start_time"].AsInt64),
                EndUtc = WebKit(r["end_time"].AsInt64),
                LastOpenedUtc = WebKit(r["last_access_time"].AsInt64),
                ReceivedBytes = r["received_bytes"].AsInt64,
                TotalBytes = r["total_bytes"].AsInt64 is > 0 and var total ? total : null,
                State = r["state"].AsInt64 switch
                {
                    0 => "идёт",
                    1 => "завершена",
                    2 => "отменена",
                    3 or 4 => "прервана",
                    var s => s?.ToString(CultureInfo.InvariantCulture) ?? "неизвестно",
                },
                Danger = danger switch
                {
                    null or 0 => null,
                    1 => "опасный тип файла",
                    2 => "опасный адрес",
                    3 => "опасное содержимое",
                    4 => "возможно опасное содержимое",
                    5 => "редкий файл",
                    6 => "пользователь подтвердил загрузку опасного файла",
                    7 => "опасный сайт",
                    8 => "потенциально нежелательная программа",
                    var d => $"код опасности {d}",
                },
                Opened = r["opened"].AsInt64 is { } o ? o != 0 : null,
                MimeType = Empty(r["mime_type"].Text),
            });
        }

        return result;
    }

    public static IReadOnlyList<DownloadEntry> Firefox(SqliteFile db)
    {
        ArgumentNullException.ThrowIfNull(db);
        if (!db.HasTable("moz_annos") || !db.HasTable("moz_anno_attributes"))
        {
            return [];
        }

        long? destination = null, meta = null;
        foreach (var a in db.Rows("moz_anno_attributes"))
        {
            switch (a["name"].Text)
            {
                case "downloads/destinationFileURI":
                    destination = a["id"].AsInt64 ?? a.RowId;
                    break;
                case "downloads/metaData":
                    meta = a["id"].AsInt64 ?? a.RowId;
                    break;
            }
        }

        if (destination is null)
        {
            return [];
        }

        var targets = new Dictionary<long, (string Path, DateTimeOffset? Added, long Row)>();
        var metas = new Dictionary<long, string>();
        foreach (var a in db.Rows("moz_annos"))
        {
            if (a["place_id"].AsInt64 is not { } place)
            {
                continue;
            }

            var attr = a["anno_attribute_id"].AsInt64;
            if (attr == destination && a["content"].Text is { } uri && FilePath(uri) is { } path)
            {
                targets[place] = (path, PrTime(a["dateAdded"].AsInt64), a.RowId);
            }
            else if (attr == meta && a["content"].Text is { } json)
            {
                metas[place] = json;
            }
        }

        var result = new List<DownloadEntry>();
        foreach (var (place, (path, added, row)) in targets)
        {
            // The download's own entry in moz_places, looked up by rowid: no other visited page is read.
            var url = db.Row("moz_places", place)?["url"].Text;
            long? size = null;
            DateTimeOffset? end = null;
            var state = "неизвестно";
            if (metas.TryGetValue(place, out var json))
            {
                (state, end, size) = Meta(json);
            }

            result.Add(new DownloadEntry
            {
                RowId = row,
                TargetPath = path,
                Url = url,
                StartUtc = added,
                EndUtc = end,
                TotalBytes = size,
                ReceivedBytes = state == "завершена" ? size : null,
                State = state,
            });
        }

        return result;
    }

    private static (string, DateTimeOffset?, long?) Meta(string json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 8 });
            var e = doc.RootElement;
            var state = e.TryGetProperty("state", out var s) && s.TryGetInt32(out var si) ? si switch
            {
                0 => "идёт",
                1 => "завершена",
                2 => "ошибка",
                3 => "отменена",
                4 => "приостановлена",
                var other => other.ToString(CultureInfo.InvariantCulture),
            } : "неизвестно";
            DateTimeOffset? end = e.TryGetProperty("endTime", out var t) && t.TryGetInt64(out var ms) && ms > 0 ? DateTimeOffset.FromUnixTimeMilliseconds(ms) : null;
            long? size = e.TryGetProperty("fileSize", out var f) && f.TryGetInt64(out var fs) ? fs : null;
            return (state, end, size);
        }
        catch (JsonException)
        {
            return ("неизвестно", null, null);
        }
    }

    /// <summary>"file:///C:/Users/p/Downloads/a%20b.jar" → C:\Users\p\Downloads\a b.jar.</summary>
    internal static string? FilePath(string uri)
    {
        if (!Uri.TryCreate(uri, UriKind.Absolute, out var u) || !u.IsFile)
        {
            return null;
        }

        var path = Uri.UnescapeDataString(u.AbsolutePath).Replace('/', '\\');
        if (path.Length >= 3 && path[0] == '\\' && path[2] == ':')
        {
            path = path[1..];
        }

        return u.IsUnc ? @"\\" + u.Host + path : path;
    }

    private static DateTimeOffset? WebKit(long? micros) =>
        micros is > 0 and < 40_000_000_000_000_000 ? WebKitEpoch.AddTicks(micros.Value * 10) : null;

    private static DateTimeOffset? PrTime(long? micros) =>
        micros is > 0 and < 4_000_000_000_000_000 ? DateTimeOffset.UnixEpoch.AddTicks(micros.Value * 10) : null;

    private static string? Empty(string? s) => string.IsNullOrWhiteSpace(s) ? null : s;
}
