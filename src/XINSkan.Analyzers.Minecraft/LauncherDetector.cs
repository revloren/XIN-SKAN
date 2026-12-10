using System.Globalization;
using System.Text.Json;
using XINSkan.Analyzers.Execution;
using XINSkan.Analyzers.FileHunter.Content;
using XINSkan.Analyzers.FileHunter.Scanning;
using XINSkan.Core.IO;
using XINSkan.Core.Paths;
using XINSkan.Core.Permissions;
using XINSkan.Core.Pipeline;
using XINSkan.Models;

namespace XINSkan.Analyzers.Minecraft;

/// <summary>Where a launcher keeps something, relative to a known folder.</summary>
public enum LauncherBase
{
    /// <summary>%USERPROFILE%.</summary>
    Profile,

    /// <summary>%APPDATA% (AppData\Roaming).</summary>
    Roaming,

    /// <summary>%LOCALAPPDATA% (AppData\Local).</summary>
    Local,

    /// <summary>%LOCALAPPDATA%\Programs — per-user installs of Electron and NSIS launchers.</summary>
    LocalPrograms,

    /// <summary>Program Files, Program Files (x86), XboxGames — machine-wide installs.</summary>
    Machine,
}

/// <summary>What kind of launcher this is. None of them is a violation by itself (TZ section 14).</summary>
public enum LauncherKind
{
    Official,
    ThirdParty,
    ClientLauncher,
    Unofficial,
}

/// <summary>One known launcher: its names, folders, executables and the names its installer registers.</summary>
public sealed record LauncherDefinition(
    string Name,
    LauncherKind Kind,
    IReadOnlyList<(LauncherBase Base, string Path)> DataFolders,
    IReadOnlyList<(LauncherBase Base, string Path)> Executables,
    IReadOnlyList<string> UninstallNames,
    string? InstanceFinderName = null);

public sealed record LauncherOptions
{
    public required string UsersRoot { get; init; }

    public required string CurrentProfile { get; init; }

    /// <summary>Program Files, Program Files (x86), XboxGames and similar roots of machine-wide installs.</summary>
    public IReadOnlyList<string> MachineRoots { get; init; } = [];
}

/// <summary>
/// Launcher Detector (TZ section 14): which Minecraft launchers and third-party launch tools are on the computer —
/// name, kind, data folders, executables with the version from their resources, what the installer registered
/// (version, install folder, publisher, date), the game profiles of the launchers whose settings are read, and the
/// last write to their logs. Run evidence for the executables (Prefetch, BAM, Amcache, SRUM, ShimCache) is linked
/// by the correlation through the same path. A launcher's name is never a sign of a violation: every record is
/// Informational.
/// </summary>
public sealed class LauncherDetector(LauncherOptions options, IDirectoryLister lister, IFileSource files, IRegistryView machine, IRegistryView currentUser) : IAnalyzer
{
    public const string ModuleId = "launchers";
    private const string ParserName = "xinskan-launchers";
    private const string ParserVersion = "1";
    private const int MaxLogEntries = 2000;
    private const int MaxProfileNames = 20;
    private const long MaxExecutableBytes = 512L * 1024 * 1024;

    private static readonly string[] MachineUninstallKeys =
    [
        @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    ];

    private static readonly string[] UserUninstallKeys = [@"Software\Microsoft\Windows\CurrentVersion\Uninstall"];

    private static readonly CultureInfo Ru = CultureInfo.GetCultureInfo("ru-RU");

    /// <summary>
    /// Known launchers. Folders and executables are where their installers and documentation put them; a launcher
    /// installed elsewhere is still found through its installer's registry entry or by File Hunter.
    /// </summary>
    public static readonly IReadOnlyList<LauncherDefinition> Catalog =
    [
        new("Официальный лаунчер Minecraft", LauncherKind.Official,
            [(LauncherBase.Roaming, ".minecraft"), (LauncherBase.Local, @"Packages\Microsoft.4297127D64EC6_8wekyb3d8bbwe")],
            [(LauncherBase.Machine, @"Minecraft Launcher\MinecraftLauncher.exe"), (LauncherBase.Machine, @"Minecraft Launcher\Content\Minecraft.exe")],
            ["Minecraft Launcher"], "Официальный лаунчер"),
        new("Prism Launcher", LauncherKind.ThirdParty, [(LauncherBase.Roaming, "PrismLauncher")], [(LauncherBase.LocalPrograms, @"PrismLauncher\prismlauncher.exe")], ["Prism Launcher"], "Prism Launcher"),
        new("PolyMC", LauncherKind.ThirdParty, [(LauncherBase.Roaming, "PolyMC")], [(LauncherBase.LocalPrograms, @"PolyMC\polymc.exe")], ["PolyMC"], "PolyMC"),
        new("MultiMC", LauncherKind.ThirdParty, [(LauncherBase.Roaming, "MultiMC")], [], ["MultiMC"], "MultiMC"),
        new("CurseForge", LauncherKind.ThirdParty, [(LauncherBase.Profile, @"curseforge\minecraft")], [(LauncherBase.LocalPrograms, @"CurseForge Windows\CurseForge.exe")], ["CurseForge"], "CurseForge"),
        new("ATLauncher", LauncherKind.ThirdParty, [(LauncherBase.Roaming, "ATLauncher")], [(LauncherBase.Roaming, @"ATLauncher\ATLauncher.exe")], ["ATLauncher"], "ATLauncher"),
        new("Modrinth App", LauncherKind.ThirdParty, [(LauncherBase.Roaming, "ModrinthApp"), (LauncherBase.Roaming, "com.modrinth.theseus")],
            [(LauncherBase.Machine, @"Modrinth App\Modrinth App.exe"), (LauncherBase.LocalPrograms, @"Modrinth App\Modrinth App.exe")], ["Modrinth App"], "Modrinth App"),
        new("GDLauncher", LauncherKind.ThirdParty, [(LauncherBase.Roaming, "gdlauncher_carbon"), (LauncherBase.Roaming, "gdlauncher_next")],
            [(LauncherBase.LocalPrograms, @"gdlauncher_carbon\GDLauncher.exe")], ["GDLauncher"]),
        new("FTB App", LauncherKind.ThirdParty, [(LauncherBase.Local, ".ftba")], [(LauncherBase.LocalPrograms, @"ftb-app\FTB App.exe")], ["FTB App"]),
        new("Technic Launcher", LauncherKind.ThirdParty, [(LauncherBase.Roaming, ".technic")], [], ["Technic Launcher"]),
        new("Lunar Client", LauncherKind.ClientLauncher, [(LauncherBase.Profile, ".lunarclient")], [(LauncherBase.LocalPrograms, @"launcher\Lunar Client.exe"), (LauncherBase.LocalPrograms, @"lunarclient\Lunar Client.exe")], ["Lunar Client"]),
        new("Badlion Client", LauncherKind.ClientLauncher, [(LauncherBase.Roaming, "Badlion Client")], [(LauncherBase.LocalPrograms, @"Badlion Client\Badlion Client.exe")], ["Badlion Client"]),
        new("Feather Client", LauncherKind.ClientLauncher, [(LauncherBase.Roaming, ".feather")], [(LauncherBase.LocalPrograms, @"feather-launcher\Feather Launcher.exe")], ["Feather Launcher", "Feather Client"]),
        new("LabyMod", LauncherKind.ClientLauncher, [(LauncherBase.Roaming, @".minecraft\labymod-neo"), (LauncherBase.Roaming, "LabyMod")], [(LauncherBase.LocalPrograms, @"labymodlauncher\LabyModLauncher.exe")], ["LabyMod"]),
        new("TLauncher", LauncherKind.Unofficial, [(LauncherBase.Roaming, ".tlauncher")], [(LauncherBase.Roaming, @".minecraft\TLauncher.exe")], ["TLauncher"]),
        new("SKLauncher", LauncherKind.Unofficial, [(LauncherBase.Roaming, @".minecraft\sklauncher")], [], ["SKlauncher", "SKLauncher"]),
    ];

    public string Id => ModuleId;

    public string DisplayName => "Launcher Detector";

    public AnalyzerRequirements Requirements { get; } = new() { OptionalCapabilities = [Capability.OtherUserProfiles] };

    /// <summary>What was found for one launcher across the computer.</summary>
    internal sealed class Found(LauncherDefinition definition)
    {
        public LauncherDefinition Definition { get; } = definition;

        public List<(string Folder, string? User)> Data { get; } = [];

        public List<string> Executables { get; } = [];

        public List<Installed> Installs { get; } = [];

        public List<string> ProfileNames { get; } = [];

        public int Profiles { get; set; }

        public DateTimeOffset? LastLog { get; set; }

        public string? LastLogFile { get; set; }

        public string? MetadataVersion { get; set; }

        public bool Any => Data.Count > 0 || Executables.Count > 0 || Installs.Count > 0;
    }

    /// <summary>An installer's registry entry (Uninstall key).</summary>
    internal sealed record Installed(string Hive, string Key, string DisplayName, string? Version, string? Location, string? Publisher, string? Date, string? Icon);

    public async Task RunAsync(AnalyzerContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var reader = new Reader(lister, files);
        var limitations = new List<Limitation>
        {
            new("LAUNCHER.NAME_ONLY", "Наличие лаунчера — не нарушение: каждый лаунчер записан как сведение. Следы запуска его программы связывает корреляция (Prefetch, BAM, Amcache, SRUM, ShimCache)."),
            new("LAUNCHER.PATHS", "Папки и программы лаунчеров ищутся там, где их размещают установщики; установленный в другое место лаунчер находится по записи установщика в реестре или File Hunter по имени файла."),
            new("LAUNCHER.SETTINGS", "Профили читаются у официального лаунчера, Prism, PolyMC, MultiMC, CurseForge, ATLauncher и Modrinth App; у остальных записаны папки, программа, версия и журналы, без разбора настроек. Учётные записи и токены не читаются никогда."),
        };

        var allowed = context.Permissions.Has(Capability.OtherUserProfiles);
        var profiles = new List<(string Profile, string? User)> { (options.CurrentProfile, null) };
        var skipped = 0;
        foreach (var e in reader.List(options.UsersRoot).Where(e => e.IsDirectory && !e.IsReparsePoint && !ScopeBuilder.IsSystemProfile(e.Name)))
        {
            if (string.Equals(e.FullPath.TrimEnd('\\', '/'), options.CurrentProfile.TrimEnd('\\', '/'), StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (allowed)
            {
                profiles.Add((e.FullPath, e.Name));
            }
            else
            {
                skipped++;
            }
        }

        if (skipped > 0)
        {
            limitations.Add(new Limitation("LAUNCHER.OTHER_USERS", $"Профили других пользователей ({skipped}) не проверены: нет разрешения на чужие профили."));
        }

        limitations.Add(new Limitation("LAUNCHER.HKCU", "Записи установщиков читаются из HKLM и из раздела текущего пользователя; установленное только другими пользователями видно по их папкам."));

        var installs = Installs();
        var found = new List<Found>();
        long folders = 0;
        foreach (var definition in Catalog)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var f = new Found(definition);
            foreach (var (profile, user) in profiles)
            {
                foreach (var (b, rel) in definition.DataFolders)
                {
                    var dir = Resolve(b, rel, profile);
                    folders++;
                    if (dir is null || !reader.Exists(dir) || f.Data.Any(d => string.Equals(d.Folder, dir, StringComparison.OrdinalIgnoreCase)))
                    {
                        continue;
                    }

                    // The official game folder is shared by many launchers: it marks the official launcher only with its own files.
                    if (definition.Kind == LauncherKind.Official && rel == ".minecraft" && !reader.List(dir).Any(x => x.Name.StartsWith("launcher_", StringComparison.OrdinalIgnoreCase)))
                    {
                        continue;
                    }

                    f.Data.Add((dir, user));
                    Profiles(reader, f, dir);
                    LastLog(reader, f, dir);
                }

                foreach (var (b, rel) in definition.Executables.Where(x => x.Base != LauncherBase.Machine))
                {
                    if (Resolve(b, rel, profile) is { } exe && FileExists(reader, exe) && !f.Executables.Contains(exe, StringComparer.OrdinalIgnoreCase))
                    {
                        f.Executables.Add(exe);
                    }
                }
            }

            foreach (var root in options.MachineRoots)
            {
                foreach (var (_, rel) in definition.Executables.Where(x => x.Base == LauncherBase.Machine))
                {
                    var exe = InstanceFinder.Combine(root, rel.Split('\\'));
                    if (FileExists(reader, exe) && !f.Executables.Contains(exe, StringComparer.OrdinalIgnoreCase))
                    {
                        f.Executables.Add(exe);
                    }
                }
            }

            foreach (var i in installs.Where(i => definition.UninstallNames.Any(n => i.DisplayName.StartsWith(n, StringComparison.OrdinalIgnoreCase))))
            {
                f.Installs.Add(i);
                if (i.Icon is { } icon && FileExists(reader, icon) && icon.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && !f.Executables.Contains(icon, StringComparer.OrdinalIgnoreCase))
                {
                    f.Executables.Add(icon);
                }
            }

            if (f.Any)
            {
                found.Add(f);
            }
        }

        foreach (var f in found)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var pe = new List<(string Path, PeFacts? Facts)>();
            foreach (var exe in f.Executables)
            {
                pe.Add((exe, Pe(reader, exe)));
            }

            await context.Writer.AddEvidenceAsync(Summary(context, f, pe), cancellationToken).ConfigureAwait(false);
            foreach (var (path, facts) in pe)
            {
                await context.Writer.AddEvidenceAsync(Executable(context, f, path, facts), cancellationToken).ConfigureAwait(false);
            }
        }

        await context.Writer.AddCoverageAsync(new SourceCoverage
        {
            InvestigationId = context.InvestigationId,
            ModuleId = Id,
            Source = EvidenceSourceKind.Launcher,
            Scope = $"{Catalog.Count} известных лаунчеров: папки в профилях ({profiles.Count}), {string.Join(", ", options.MachineRoots)}, записи установщиков",
            Status = CollectionStatus.Collected,
            ItemsRead = folders + installs.Count,
            Limitations = limitations,
        }, cancellationToken).ConfigureAwait(false);
        context.Progress.Report(new ModuleProgress(Id, ModuleState.Running, $"Лаунчеров найдено {found.Count.ToString(Ru)}: {string.Join(", ", found.Select(f => f.Definition.Name))}."));
    }

    internal static string? Resolve(LauncherBase b, string relative, string profile) => b switch
    {
        LauncherBase.Profile => InstanceFinder.Combine(profile, relative.Split('\\')),
        LauncherBase.Roaming => InstanceFinder.Combine(profile, ["AppData", "Roaming", .. relative.Split('\\')]),
        LauncherBase.Local => InstanceFinder.Combine(profile, ["AppData", "Local", .. relative.Split('\\')]),
        LauncherBase.LocalPrograms => InstanceFinder.Combine(profile, ["AppData", "Local", "Programs", .. relative.Split('\\')]),
        _ => null,
    };

    private static bool FileExists(Reader reader, string path)
    {
        var dir = Path.GetDirectoryName(path);
        var name = Path.GetFileName(path);
        return dir is not null && reader.List(dir).Any(e => !e.IsDirectory && string.Equals(e.Name, name, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>Installer entries of HKLM (both views) and of the current user.</summary>
    private List<Installed> Installs()
    {
        var list = new List<Installed>();
        foreach (var (hive, registry, keys) in new[] { ("HKLM", machine, MachineUninstallKeys), ("HKCU", currentUser, UserUninstallKeys) })
        {
            foreach (var root in keys)
            {
                var names = registry.SubKeys(root);
                if (names is null)
                {
                    continue;
                }

                foreach (var sub in names.Take(5000))
                {
                    var path = root + "\\" + sub;
                    var values = registry.Values(path);
                    string? V(string n) => values?.FirstOrDefault(v => string.Equals(v.Name, n, StringComparison.OrdinalIgnoreCase))?.Value as string is { Length: > 0 } s ? s.Trim() : null;
                    if (V("DisplayName") is not { } display)
                    {
                        continue;
                    }

                    var icon = V("DisplayIcon")?.Split(',')[0].Trim('"');
                    list.Add(new Installed(hive, path, display, V("DisplayVersion"), V("InstallLocation")?.Trim('"'), V("Publisher"), V("InstallDate"), icon));
                }
            }
        }

        return list;
    }

    private static void Profiles(Reader reader, Found f, string dir)
    {
        if (f.Definition.InstanceFinderName is not { } kind)
        {
            return;
        }

        if (kind == "Официальный лаунчер" && reader.Bytes(InstanceFinder.Combine(dir, "launcher_profiles.json")) is { } json)
        {
            try
            {
                using var doc = JsonDocument.Parse(json, new JsonDocumentOptions { AllowTrailingCommas = true, CommentHandling = JsonCommentHandling.Skip, MaxDepth = 32 });
                if (doc.RootElement.TryGetProperty("launcherVersion", out var lv) && lv.ValueKind == JsonValueKind.Object && lv.TryGetProperty("name", out var n) && n.ValueKind == JsonValueKind.String)
                {
                    f.MetadataVersion ??= n.GetString();
                }
            }
            catch (JsonException)
            {
                // launcher_profiles.json problems are reported by Minecraft Integrity.
            }
        }

        foreach (var inst in InstanceFinder.Read(reader, new LauncherHome(kind, dir)))
        {
            f.Profiles++;
            if (f.ProfileNames.Count < MaxProfileNames)
            {
                f.ProfileNames.Add(inst.Version is null ? inst.Name : $"{inst.Name} ({inst.Version}{(inst.Loader is null ? string.Empty : ", " + inst.Loader)})");
            }
        }
    }

    /// <summary>The newest file in the launcher's log folders (two levels at most) — when it last wrote a log.</summary>
    private static void LastLog(Reader reader, Found f, string dir)
    {
        var seen = 0;
        var queue = new Queue<(string Dir, int Depth)>();
        foreach (var name in new[] { "logs", "launcher_log.txt", "launcher_log.txt.gz", "launcher-logs" })
        {
            var p = InstanceFinder.Combine(dir, name);
            if (reader.Exists(p))
            {
                queue.Enqueue((p, 0));
            }
        }

        foreach (var e in reader.List(dir).Where(e => !e.IsDirectory && e.Name.StartsWith("launcher_log", StringComparison.OrdinalIgnoreCase)))
        {
            Newer(f, e);
        }

        while (queue.Count > 0 && seen < MaxLogEntries)
        {
            var (d, depth) = queue.Dequeue();
            foreach (var e in reader.List(d))
            {
                if (++seen > MaxLogEntries)
                {
                    break;
                }

                if (e.IsDirectory)
                {
                    if (depth < 2 && !e.IsReparsePoint)
                    {
                        queue.Enqueue((e.FullPath, depth + 1));
                    }
                }
                else
                {
                    Newer(f, e);
                }
            }
        }
    }

    private static void Newer(Found f, FsEntry e)
    {
        var t = new DateTimeOffset(DateTime.SpecifyKind(e.LastWriteTimeUtc, DateTimeKind.Utc));
        if (t.Year > 1990 && (f.LastLog is null || t > f.LastLog))
        {
            f.LastLog = t;
            f.LastLogFile = e.FullPath;
        }
    }

    private static PeFacts? Pe(Reader reader, string path)
    {
        using var file = reader.Open(path);
        if (file is null || file.Content.Length > MaxExecutableBytes)
        {
            return null;
        }

        return PeInspector.Inspect(file.Content);
    }

    private static string KindText(LauncherKind k) => k switch
    {
        LauncherKind.Official => "официальный лаунчер Mojang",
        LauncherKind.ThirdParty => "сторонний лаунчер",
        LauncherKind.ClientLauncher => "клиент со своим лаунчером",
        _ => "неофициальный лаунчер (позволяет играть без лицензии; само по себе не нарушение правил сервера)",
    };

    private Evidence Summary(AnalyzerContext context, Found f, List<(string Path, PeFacts? Facts)> pe)
    {
        var install = f.Installs.FirstOrDefault();
        var peVersion = pe.Select(p => p.Facts?.Version.GetValueOrDefault("ProductVersion") ?? p.Facts?.FixedFileVersion).FirstOrDefault(v => v is not null);
        var (version, versionSource) = install?.Version is { } iv ? (iv, "запись установщика")
            : peVersion is not null ? (peVersion, "ресурс версии программы")
            : f.MetadataVersion is { } mv ? (mv, "настройки лаунчера") : (null, null);
        var attrs = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["Launcher.Name"] = f.Definition.Name,
            ["Launcher.Kind"] = f.Definition.Kind.ToString(),
        };
        void Put(string k, string? v)
        {
            if (!string.IsNullOrWhiteSpace(v))
            {
                attrs[k] = v;
            }
        }

        Put("Launcher.Version", version);
        Put("Launcher.VersionSource", versionSource);
        Put("Launcher.DataFolders", string.Join("; ", f.Data.Select(d => d.User is null ? d.Folder : $"{d.Folder} ({d.User})")));
        Put("Launcher.Executables", string.Join("; ", f.Executables));
        Put("Launcher.InstallLocation", install?.Location);
        Put("Launcher.Publisher", install?.Publisher);
        Put("Launcher.InstallDate", install?.Date);
        Put("Launcher.InstallerKey", install is null ? null : $"{install.Hive}\\{install.Key}");
        Put("Launcher.LastLogFile", f.LastLogFile);
        if (f.Definition.InstanceFinderName is not null)
        {
            attrs["Launcher.Profiles"] = f.Profiles.ToString(CultureInfo.InvariantCulture);
            Put("Launcher.ProfileNames", string.Join("; ", f.ProfileNames));
        }

        var target = f.Executables.FirstOrDefault() ?? f.Data.FirstOrDefault().Folder ?? install?.Location ?? f.Definition.Name;
        var parts = new List<string> { KindText(f.Definition.Kind) };
        if (version is not null)
        {
            parts.Add($"версия {version} ({versionSource})");
        }

        if (f.Data.Count > 0)
        {
            parts.Add($"папки данных: {string.Join(", ", f.Data.Select(d => d.Folder))}");
        }

        if (f.Executables.Count > 0)
        {
            parts.Add($"программа: {string.Join(", ", f.Executables)}");
        }

        if (install is not null)
        {
            parts.Add($"установщик записал «{install.DisplayName}»{(install.Date is null ? string.Empty : $" {install.Date}")}");
        }

        if (f.Definition.InstanceFinderName is not null)
        {
            parts.Add($"игровых профилей: {f.Profiles}");
        }

        if (f.LastLog is { } last)
        {
            parts.Add($"последняя запись в журналах лаунчера: {last.ToString("u", Ru)}");
        }

        return new Evidence
        {
            EvidenceId = context.NewEvidenceId(),
            InvestigationId = context.InvestigationId,
            ModuleId = Id,
            Source = new SourceRef(EvidenceSourceKind.Launcher, f.Data.FirstOrDefault().Folder ?? install?.Key ?? target, ParserName, ParserVersion),
            Locator = $"launcher:{f.Definition.Name}",
            EventType = EvidenceEventType.Existed,
            Timestamp = f.LastLog is { } t ? new EvidenceTimestamp(t, "Launcher.LastLogWrite", TimestampPrecision.HundredNanoseconds) : null,
            Target = target.Contains('\\', StringComparison.Ordinal) || Path.IsPathRooted(target)
                ? new ObjectRef { RecordedPath = target, NormalizedPath = PathNormalizer.Normalize(target), FileName = Path.GetFileName(target) }
                : new ObjectRef { RecordedPath = target, FileName = target },
            Confidence = Confidence.Informational,
            Rationale = "Лаунчер найден по его папкам, программе или записи установщика. Название лаунчера само по себе не признак нарушения (ТЗ, раздел 14).",
            CollectionStatus = CollectionStatus.Collected,
            Description = $"Лаунчер {f.Definition.Name}: {string.Join("; ", parts)}.",
            Attributes = attrs,
            CollectedAtUtc = context.Time.GetUtcNow(),
        };
    }

    private Evidence Executable(AnalyzerContext context, Found f, string path, PeFacts? pe)
    {
        var attrs = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["Launcher.Name"] = f.Definition.Name,
            ["Launcher.Kind"] = f.Definition.Kind.ToString(),
        };
        foreach (var (key, value) in pe?.Version ?? new Dictionary<string, string>())
        {
            attrs["Pe." + key] = value;
        }

        if (pe?.FixedFileVersion is { } fv)
        {
            attrs["Pe.FileVersion"] = fv;
        }

        return new Evidence
        {
            EvidenceId = context.NewEvidenceId(),
            InvestigationId = context.InvestigationId,
            ModuleId = Id,
            Source = new SourceRef(EvidenceSourceKind.Launcher, path, ParserName, ParserVersion),
            Locator = path,
            EventType = EvidenceEventType.Existed,
            Target = new ObjectRef { RecordedPath = path, NormalizedPath = PathNormalizer.Normalize(path), FileName = Path.GetFileName(path) },
            Confidence = Confidence.Informational,
            Rationale = "Программа лаунчера на диске. Следы её запуска из других источников связывает корреляция.",
            CollectionStatus = CollectionStatus.Collected,
            Description = $"Программа лаунчера {f.Definition.Name}: {path}" +
                          ((pe?.Version.GetValueOrDefault("ProductVersion") ?? pe?.FixedFileVersion) is { } version ? $", версия {version}" : string.Empty) +
                          (pe?.Version.GetValueOrDefault("CompanyName") is { } company ? $", {company}" : string.Empty) + ".",
            Attributes = attrs,
            CollectedAtUtc = context.Time.GetUtcNow(),
        };
    }
}
