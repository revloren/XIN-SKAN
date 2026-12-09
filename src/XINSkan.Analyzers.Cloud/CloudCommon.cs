using XINSkan.CloudFormats;
using XINSkan.Core.IO;
using XINSkan.Core.Paths;

namespace XINSkan.Analyzers.Cloud;

public sealed record CloudOptions
{
    public required string UsersRoot { get; init; }

    public required string CurrentProfile { get; init; }

    /// <summary>Databases larger than this are not read (stated in coverage).</summary>
    public long MaxDatabaseBytes { get; init; } = 512L * 1024 * 1024;
}

/// <summary>What the cloud modules share: which profiles they may read, which files matter, how a database is read.</summary>
internal static class CloudCommon
{
    private static readonly HashSet<string> RelevantExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".jar", ".zip", ".rar", ".7z", ".exe", ".dll", ".msi", ".mrpack", ".bat", ".cmd", ".ps1", ".scr",
    };

    private static readonly HashSet<string> NotPeople = new(StringComparer.OrdinalIgnoreCase)
    {
        "Public", "Default", "Default User", "All Users", "defaultuser0", "WDAGUtilityAccount",
    };

    /// <summary>Archives, executables and scripts: what a cheat arrives as. Other downloads are only counted.</summary>
    public static bool IsRelevant(string fileName) => RelevantExtensions.Contains(Path.GetExtension(fileName));

    /// <summary>The current profile, and the others only with permission; how many others were left out.</summary>
    public static (List<string> Profiles, int Skipped) Profiles(CloudOptions options, IDirectoryLister lister, bool otherUsers)
    {
        var current = options.CurrentProfile.TrimEnd('\\', '/');
        var list = new List<string> { current };
        var skipped = 0;
        IReadOnlyList<FsEntry> entries;
        try
        {
            entries = lister.List(options.UsersRoot);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return (list, 0);
        }

        foreach (var e in entries.Where(e => e.IsDirectory && !e.IsReparsePoint && !NotPeople.Contains(e.Name)))
        {
            if (string.Equals(e.FullPath.TrimEnd('\\', '/'), current, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (otherUsers)
            {
                list.Add(e.FullPath);
            }
            else
            {
                skipped++;
            }
        }

        return (list, skipped);
    }

    public static string Combine(string root, params string[] parts)
    {
        var sep = root.Contains('\\', StringComparison.Ordinal) || !root.Contains('/', StringComparison.Ordinal) ? '\\' : '/';
        var path = root.TrimEnd('\\', '/');
        foreach (var p in parts)
        {
            path += sep + p.Trim('\\', '/');
        }

        return OperatingSystem.IsWindows() ? path : path.Replace('\\', Path.DirectorySeparatorChar);
    }

    public static IReadOnlyList<FsEntry> List(IDirectoryLister lister, string dir)
    {
        try
        {
            return lister.DirectoryExists(dir) ? lister.List(dir) : [];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return [];
        }
    }

    /// <summary>Reads a file whole through the audited read-only source; null when absent; throws on other problems.</summary>
    public static byte[]? Read(IFileSource files, string path, long max)
    {
        try
        {
            using var f = files.Open(path);
            if (f.Content.Length > max)
            {
                throw new IOException($"{path}: {f.Content.Length} байт — больше предела {max}.");
            }

            var b = new byte[f.Content.Length];
            var n = f.Content.ReadAtLeast(b, b.Length, throwOnEndOfStream: false);
            return n == b.Length ? b : b[..n];
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return null;
        }
    }

    /// <summary>A database and its write-ahead log, read without SQLite and without writing anything next to them.</summary>
    public static SqliteFile? Database(IFileSource files, string path, long max)
    {
        var db = Read(files, path, max);
        return db is null ? null : SqliteFile.Open(db, Read(files, path + "-wal", max));
    }

    /// <summary>
    /// A URL without its query and fragment: signed download links carry access tokens there (TZ 13: no tokens),
    /// and the address of the file is what matters.
    /// </summary>
    public static (string? Url, bool Trimmed) Clean(string? url)
    {
        if (string.IsNullOrWhiteSpace(url))
        {
            return (null, false);
        }

        if (!Uri.TryCreate(url, UriKind.Absolute, out var u) || (u.Scheme != Uri.UriSchemeHttp && u.Scheme != Uri.UriSchemeHttps))
        {
            // data:, blob: and other schemes may hold content; only the scheme is kept.
            return (url.Split(':', 2)[0] + ":", true);
        }

        var clean = u.GetLeftPart(UriPartial.Path);
        if (!string.IsNullOrEmpty(u.UserInfo))
        {
            clean = clean.Replace(u.UserInfo + "@", string.Empty, StringComparison.Ordinal);
        }

        return (clean, clean.Length != url.Length);
    }

    public static string? Normalized(string? path) => path is { Length: > 2 } && path[1] == ':' ? PathNormalizer.Normalize(path) : null;

    public static bool InMinecraft(string path) =>
        path.Contains(@"\.minecraft\", StringComparison.OrdinalIgnoreCase) || path.Contains(@"\mods\", StringComparison.OrdinalIgnoreCase);
}
