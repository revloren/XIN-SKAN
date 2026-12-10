using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using XINSkan.Analyzers.FileHunter;
using XINSkan.Analyzers.FileHunter.Content;
using XINSkan.Core.IO;
using XINSkan.Core.Paths;
using XINSkan.Core.Permissions;
using XINSkan.Core.Pipeline;
using XINSkan.Models;

namespace XINSkan.Analyzers.Cloud;

public sealed record ExportOptions
{
    /// <summary>Folders with exports the owner provided (an unpacked Telegram export, Google Takeout, a folder of files).</summary>
    public IReadOnlyList<string> Folders { get; init; } = [];

    /// <summary>How the File Hunter reads archives: mod descriptors, packages, feature class names.</summary>
    public ArchiveLimits Archive { get; init; } = new();

    public long MaxHashBytes { get; init; } = 256L * 1024 * 1024;

    public long MaxTelegramJsonBytes { get; init; } = 256L * 1024 * 1024;

    public int MaxEntries { get; init; } = 50_000;
}

/// <summary>
/// Voluntarily provided exports (TZ section 13): folders the owner hands over — a Telegram Desktop export, Google
/// Takeout, or a folder of files. Archives, programs and scripts in them are hashed and read like File Hunter reads
/// them, so the signature database can recognise them. A Telegram export (result.json) also gives the attachments:
/// file name, size, type and date, and the chat type — never message text, and chat names only of public chats.
/// Nothing is logged in to, and an export is never taken for proof that a cheat was used.
/// </summary>
public sealed class VoluntaryExportAnalyzer(ExportOptions options, IDirectoryLister lister, IFileSource files) : IAnalyzer
{
    public const string ModuleId = "voluntary-export";
    private const string ParserName = "xinskan-export";
    private const string ParserVersion = "1";
    private const int MaxDepth = 12;

    private static readonly CultureInfo Ru = CultureInfo.GetCultureInfo("ru-RU");

    public string Id => ModuleId;

    public string DisplayName => "Добровольные экспорты";

    public AnalyzerRequirements Requirements { get; } = new() { RequiredConsents = [Consent.VoluntaryExport] };

    public async Task RunAsync(AnalyzerContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var limitations = new List<Limitation>
        {
            new("EXPORT.PROVIDED", "Экспорт предоставлен владельцем: он сам выбирал, что в нём будет. Отсутствие файла в экспорте ничего не доказывает, а наличие — не доказательство использования."),
            new("EXPORT.PRIVACY", "Из экспорта Telegram читаются только вложения (имя, размер, тип, дата) и тип чата; текст сообщений не сохраняется, имена чатов — только у публичных групп и каналов."),
        };
        long seen = 0, recorded = 0;
        var recordedPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var root in options.Folders)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!Exists(root))
            {
                limitations.Add(new Limitation("EXPORT.MISSING", $"Папка экспорта {root} не найдена."));
                continue;
            }

            foreach (var json in Telegram(root))
            {
                foreach (var e in TelegramAttachments(context, root, json, limitations))
                {
                    await context.Writer.AddEvidenceAsync(e, cancellationToken).ConfigureAwait(false);
                    recorded++;
                    if (e.Target.RecordedPath is { } p && e.ObjectSha256 is not null)
                    {
                        recordedPaths.Add(p);
                    }
                }
            }

            var stack = new Stack<(string Dir, int Depth)>();
            stack.Push((root, 0));
            while (stack.Count > 0 && seen < options.MaxEntries)
            {
                var (dir, depth) = stack.Pop();
                foreach (var entry in List(dir))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    if (++seen > options.MaxEntries)
                    {
                        limitations.Add(new Limitation("EXPORT.LIMIT", $"В экспорте больше {options.MaxEntries} файлов и папок; остальные не просмотрены."));
                        break;
                    }

                    if (entry.IsDirectory)
                    {
                        if (!entry.IsReparsePoint && depth < MaxDepth)
                        {
                            stack.Push((entry.FullPath, depth + 1));
                        }

                        continue;
                    }

                    if (!CloudCommon.IsRelevant(entry.Name) || recordedPaths.Contains(entry.FullPath))
                    {
                        continue;
                    }

                    await context.Writer.AddEvidenceAsync(FileRecord(context, root, entry, null, null), cancellationToken).ConfigureAwait(false);
                    recorded++;
                }
            }
        }

        await context.Writer.AddCoverageAsync(new SourceCoverage
        {
            InvestigationId = context.InvestigationId,
            ModuleId = Id,
            Source = EvidenceSourceKind.VoluntaryExport,
            Scope = string.Join("; ", options.Folders),
            Status = options.Folders.Count == 0 ? CollectionStatus.Skipped : limitations.Any(l => l.Code is "EXPORT.LIMIT" or "EXPORT.TELEGRAM_DAMAGED" or "EXPORT.TELEGRAM_SIZE") ? CollectionStatus.Partial : CollectionStatus.Collected,
            ItemsRead = seen,
            Limitations = options.Folders.Count == 0 ? [.. limitations, new Limitation("EXPORT.NONE", "Владелец не передал папок с экспортами.")] : limitations,
        }, cancellationToken).ConfigureAwait(false);
        context.Progress.Report(new ModuleProgress(Id, ModuleState.Running, $"Просмотрено в экспортах {seen.ToString("N0", Ru)}, записано {recorded.ToString("N0", Ru)}."));
    }

    private bool Exists(string dir)
    {
        try
        {
            return lister.DirectoryExists(dir);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private IReadOnlyList<FsEntry> List(string dir)
    {
        try
        {
            return lister.List(dir);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return [];
        }
    }

    /// <summary>
    /// result.json of Telegram Desktop exports up to three levels down (Telegram Desktop\DataExport_…\result.json,
    /// ChatExport_…\result.json), at most 500 folders looked at.
    /// </summary>
    private IEnumerable<string> Telegram(string root)
    {
        var queue = new Queue<(string Dir, int Depth)>();
        queue.Enqueue((root, 0));
        var visited = 0;
        while (queue.Count > 0 && visited++ < 500)
        {
            var (dir, depth) = queue.Dequeue();
            var entries = List(dir);
            var json = entries.FirstOrDefault(e => !e.IsDirectory && string.Equals(e.Name, "result.json", StringComparison.OrdinalIgnoreCase));
            if (json is not null)
            {
                yield return json.FullPath;
                continue; // the export's own folders (files, photos) hold no further exports
            }

            if (depth < 3)
            {
                foreach (var d in entries.Where(e => e.IsDirectory && !e.IsReparsePoint))
                {
                    queue.Enqueue((d.FullPath, depth + 1));
                }
            }
        }
    }

    private static readonly HashSet<string> PublicChats = new(StringComparer.Ordinal) { "public_supergroup", "public_channel" };

    private List<Evidence> TelegramAttachments(AnalyzerContext context, string root, string jsonPath, List<Limitation> limitations)
    {
        var list = new List<Evidence>();
        JsonDocument doc;
        try
        {
            using var f = files.Open(jsonPath);
            if (f.Content.Length > options.MaxTelegramJsonBytes)
            {
                limitations.Add(new Limitation("EXPORT.TELEGRAM_SIZE", $"{jsonPath} больше {options.MaxTelegramJsonBytes / (1024 * 1024)} МБ и не разобран; файлы экспорта просмотрены."));
                return list;
            }

            doc = JsonDocument.Parse(f.Content, new JsonDocumentOptions { MaxDepth = 64 });
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            limitations.Add(new Limitation("EXPORT.TELEGRAM_DAMAGED", $"{jsonPath} не разобран: {ex.Message}"));
            return list;
        }

        using (doc)
        {
            var folder = Path.GetDirectoryName(jsonPath) ?? root;
            var chats = new List<JsonElement>();
            if (doc.RootElement.ValueKind == JsonValueKind.Object && doc.RootElement.TryGetProperty("chats", out var c) && c.ValueKind == JsonValueKind.Object
                && c.TryGetProperty("list", out var l) && l.ValueKind == JsonValueKind.Array)
            {
                chats.AddRange(l.EnumerateArray());
            }
            else if (doc.RootElement.ValueKind == JsonValueKind.Object && doc.RootElement.TryGetProperty("messages", out _))
            {
                chats.Add(doc.RootElement); // the export of one chat
            }

            foreach (var chat in chats.Where(x => x.ValueKind == JsonValueKind.Object))
            {
                var type = Str(chat, "type") ?? "unknown";
                var chatName = PublicChats.Contains(type) ? Str(chat, "name") : null;
                var chatId = chat.TryGetProperty("id", out var id) ? id.ToString() : "?";
                if (!chat.TryGetProperty("messages", out var messages) || messages.ValueKind != JsonValueKind.Array)
                {
                    continue;
                }

                foreach (var m in messages.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.Object))
                {
                    var file = Str(m, "file");
                    var name = Str(m, "file_name") ?? (file is null || file.StartsWith('(') ? null : PathNormalizer.FileName(file.Replace('/', '\\')));
                    if (name is null || !CloudCommon.IsRelevant(name))
                    {
                        continue;
                    }

                    DateTimeOffset? when = long.TryParse(Str(m, "date_unixtime"), NumberStyles.Integer, CultureInfo.InvariantCulture, out var unix) && unix > 0
                        ? DateTimeOffset.FromUnixTimeSeconds(unix) : null;
                    var included = file is not null && !file.StartsWith('(') && !file.Contains("..", StringComparison.Ordinal);
                    var attrs = new Dictionary<string, string>(StringComparer.Ordinal)
                    {
                        ["Export.Kind"] = "telegram",
                        ["Export.ChatType"] = type,
                        ["Export.FileIncluded"] = included ? "true" : "false",
                    };
                    Put(attrs, "Export.ChatName", chatName);
                    Put(attrs, "Export.MimeType", Str(m, "mime_type"));
                    if (m.TryGetProperty("file_size", out var size) && size.ValueKind == JsonValueKind.Number)
                    {
                        attrs["Export.FileSize"] = size.ToString();
                    }

                    var messageId = m.TryGetProperty("id", out var mid) ? mid.ToString() : "?";
                    var locator = $"{jsonPath} chat {chatId} message {messageId}";
                    if (included)
                    {
                        var path = Path.Combine([folder, .. file!.Split('/', '\\')]);
                        var entry = List(Path.GetDirectoryName(path) ?? folder).FirstOrDefault(e => !e.IsDirectory && string.Equals(e.FullPath, path, StringComparison.OrdinalIgnoreCase));
                        if (entry is not null)
                        {
                            list.Add(FileRecord(context, root, entry, (when, locator, jsonPath), attrs));
                            continue;
                        }

                        attrs["Export.FileIncluded"] = "missing";
                    }

                    list.Add(new Evidence
                    {
                        EvidenceId = context.NewEvidenceId(),
                        InvestigationId = context.InvestigationId,
                        ModuleId = Id,
                        Source = new SourceRef(EvidenceSourceKind.VoluntaryExport, jsonPath, ParserName, ParserVersion),
                        Locator = locator,
                        EventType = EvidenceEventType.Observed,
                        Timestamp = when is { } t ? new EvidenceTimestamp(t, "Telegram.MessageDate", TimestampPrecision.Seconds) : null,
                        Target = new ObjectRef { FileName = name },
                        Confidence = Confidence.Informational,
                        Rationale = "Вложение из экспорта Telegram, который предоставил владелец. Сам файл в экспорт не попал, поэтому опознать его можно только по имени; имя — не доказательство.",
                        CollectionStatus = CollectionStatus.Partial,
                        Limitations = [new Limitation("EXPORT.FILE_NOT_INCLUDED", "Файла нет в экспорте (Telegram пропускает файлы при выбранных ограничениях выгрузки): ни хеша, ни содержимого.")],
                        Description = $"Экспорт Telegram: вложение {name} в чате ({ChatText(type)}{(chatName is null ? string.Empty : $" «{chatName}»")})" + (when is { } w ? $", {w.ToString("u", Ru)}" : string.Empty) + "; сам файл в экспорт не попал.",
                        Attributes = attrs,
                        CollectedAtUtc = context.Time.GetUtcNow(),
                    });
                }
            }
        }

        return list;
    }

    private Evidence FileRecord(AnalyzerContext context, string root, FsEntry entry, (DateTimeOffset? When, string Locator, string Json)? message, Dictionary<string, string>? baseAttrs)
    {
        var attrs = baseAttrs is null ? new Dictionary<string, string>(StringComparer.Ordinal) { ["Export.Kind"] = "files" } : new Dictionary<string, string>(baseAttrs, StringComparer.Ordinal);
        attrs["Export.Root"] = root;
        var limitations = new List<Limitation>();
        Sha256Hash? hash = null;
        var status = CollectionStatus.Collected;
        try
        {
            using var f = files.Open(entry.FullPath);
            var content = f.Content;
            if (content.Length <= options.MaxHashBytes)
            {
                hash = Sha256Hash.FromBytes(SHA256.HashData(content));
            }
            else
            {
                status = CollectionStatus.Partial;
                limitations.Add(new Limitation("HASH.SIZE_LIMIT", $"Файл больше {options.MaxHashBytes / (1024 * 1024)} МБ; хеш не вычислялся."));
            }

            var head = new byte[Math.Min(4096, content.Length)];
            content.Position = 0;
            var read = content.ReadAtLeast(head, head.Length, throwOnEndOfStream: false);
            var kind = ContentSniffer.Detect(head.AsSpan(0, read), content.Length);
            attrs["Content"] = kind.ToString();
            if (kind == ContentType.Zip)
            {
                content.Position = 0;
                var archive = ArchiveInspector.Inspect(content, options.Archive);
                FileHunterAnalyzer.AddArchiveAttributes(attrs, archive);
                if (archive.Problems.Count > 0)
                {
                    status = CollectionStatus.Partial;
                    limitations.Add(new Limitation("ARCHIVE.PARTIAL", "Архив прочитан не полностью: " + string.Join(" ", archive.Problems.Take(3))));
                }
            }
            else if (kind == ContentType.PortableExecutable)
            {
                content.Position = 0;
                FileHunterAnalyzer.AddPeAttributes(attrs, PeInspector.Inspect(content));
                if (FileHunterAnalyzer.AmcacheSha1(content) is { } sha1)
                {
                    attrs["File.Sha1Amcache"] = sha1;
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            status = CollectionStatus.Failed;
            limitations.Add(new Limitation("EXPORT.UNREADABLE", $"Файл не прочитан: {ex.Message}"));
        }

        var telegram = message is not null;
        var when = message?.When;
        return new Evidence
        {
            EvidenceId = context.NewEvidenceId(),
            InvestigationId = context.InvestigationId,
            ModuleId = Id,
            Source = new SourceRef(EvidenceSourceKind.VoluntaryExport, message?.Json ?? entry.FullPath, ParserName, ParserVersion),
            Locator = message?.Locator ?? entry.FullPath,
            EventType = telegram ? EvidenceEventType.Observed : EvidenceEventType.Existed,
            Timestamp = when is { } t ? new EvidenceTimestamp(t, "Telegram.MessageDate", TimestampPrecision.Seconds) : null,
            Target = new ObjectRef { RecordedPath = entry.FullPath, FileName = entry.Name, Size = entry.Length },
            ObjectSha256 = hash,
            Confidence = Confidence.Informational,
            Rationale = telegram
                ? "Вложение из экспорта Telegram, который предоставил владелец, вместе с самим файлом: по хешу и содержимому его может опознать база. Получить файл в чате — не значит его использовать."
                : "Файл из экспорта, который предоставил владелец: по хешу и содержимому его может опознать база. Наличие файла в экспорте — не доказательство использования.",
            CollectionStatus = status,
            Limitations = limitations,
            Description = telegram
                ? $"Экспорт Telegram: вложение {entry.Name} ({ChatText(attrs["Export.ChatType"])}{(attrs.TryGetValue("Export.ChatName", out var cn) ? $" «{cn}»" : string.Empty)})" + (when is { } w ? $", {w.ToString("u", Ru)}" : string.Empty) + (hash is null ? "." : $", SHA-256 {hash.Value.Hex}.")
                : $"Файл из экспорта владельца: {entry.FullPath}" + (hash is null ? "." : $", SHA-256 {hash.Value.Hex}."),
            Attributes = attrs,
            CollectedAtUtc = context.Time.GetUtcNow(),
        };
    }

    private static string ChatText(string type) => type switch
    {
        "personal_chat" => "личный чат",
        "bot_chat" => "чат с ботом",
        "saved_messages" => "Избранное",
        "private_group" or "private_supergroup" => "закрытая группа",
        "public_supergroup" => "публичная группа",
        "private_channel" => "закрытый канал",
        "public_channel" => "публичный канал",
        _ => "чат",
    };

    private static string? Str(JsonElement e, string name) =>
        e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String && v.GetString() is { Length: > 0 } s ? s : null;

    private static void Put(Dictionary<string, string> d, string key, string? value)
    {
        if (!string.IsNullOrWhiteSpace(value))
        {
            d[key] = value;
        }
    }
}
