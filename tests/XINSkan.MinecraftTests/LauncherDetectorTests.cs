using System.Diagnostics;
using System.Text;
using XINSkan.Analyzers.Execution;
using XINSkan.Analyzers.Minecraft;
using XINSkan.Core.IO;
using XINSkan.Core.Permissions;
using XINSkan.Core.Pipeline;
using XINSkan.FileHunterTests.Support;
using XINSkan.Models;

namespace XINSkan.MinecraftTests;

/// <summary>A registry root as a dictionary of keys and values.</summary>
internal sealed class DictionaryRegistry : IRegistryView
{
    private readonly Dictionary<string, List<RegistryEntry>> _keys = new(StringComparer.OrdinalIgnoreCase);

    public DictionaryRegistry Set(string key, string name, object value)
    {
        if (!_keys.TryGetValue(key, out var list))
        {
            _keys[key] = list = [];
        }

        list.Add(new RegistryEntry(name, value));
        return this;
    }

    public IReadOnlyList<RegistryEntry>? Values(string key) => _keys.TryGetValue(key, out var v) ? v : null;

    public IReadOnlyList<string>? SubKeys(string key)
    {
        var prefix = key.TrimEnd('\\') + "\\";
        var subs = _keys.Keys.Where(k => k.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)).Select(k => k[prefix.Length..].Split('\\')[0]).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        return subs.Count == 0 ? null : subs;
    }

    public long? LastWriteTime(string key) => null;
}

public sealed class LauncherDetectorTests : IDisposable
{
    private const string UserUninstall = @"Software\Microsoft\Windows\CurrentVersion\Uninstall";
    private readonly PlayerProfile _p = new();
    private readonly string _machine;

    public LauncherDetectorTests()
    {
        _machine = Path.Combine(_p.Root, "Program Files");
        Directory.CreateDirectory(_machine);
    }

    public void Dispose() => _p.Dispose();

    private string Roaming => Path.Combine(_p.Player, "AppData", "Roaming");

    private string Programs => Path.Combine(_p.Player, "AppData", "Local", "Programs");

    private async Task<MemorySink> Run(IRegistryView? machine = null, IRegistryView? user = null, params Capability[] capabilities)
    {
        var detector = new LauncherDetector(
            new LauncherOptions { UsersRoot = _p.Users, CurrentProfile = _p.Player, MachineRoots = [_machine] },
            SystemDirectoryLister.Instance, new TestFileSource(), machine ?? new DictionaryRegistry(), user ?? new DictionaryRegistry());
        var sink = new MemorySink();
        var permissions = new PermissionManager(new FixedProbe(capabilities), TimeProvider.System).Snapshot();
        var run = await new InvestigationRunner(sink, permissions, TimeProvider.System).RunAsync(Ulid.NewUlid(DateTimeOffset.UtcNow), [detector], CancellationToken.None);
        Assert.Equal(ModuleState.Completed, Assert.Single(run.Modules).State);
        Assert.All(sink.Evidence, e =>
        {
            Assert.Empty(e.Validate());
            Assert.Equal(Confidence.Informational, e.Confidence); // a launcher is never a sign by itself (TZ 14)
            Assert.Equal(EvidenceSourceKind.Launcher, e.Source.Kind);
        });
        return sink;
    }

    private static Evidence Summary(MemorySink sink, string name) => sink.Evidence.Single(e => e.Locator == "launcher:" + name);

    [Fact]
    public async Task A_launcher_is_described_by_its_folders_program_installer_entry_profiles_and_logs()
    {
        var prism = Path.Combine(Roaming, "PrismLauncher");
        GameFolders.Write(Path.Combine(prism, "instances", "PvP Pack", "instance.cfg"), Encoding.UTF8.GetBytes("[General]\nname=PvP Pack\n"));
        GameFolders.Json(Path.Combine(prism, "instances", "PvP Pack", "mmc-pack.json"), new
        {
            components = new object[] { new { uid = "net.minecraft", version = "1.20.1" }, new { uid = "net.fabricmc.fabric-loader", version = "0.15.0" } },
            formatVersion = 1,
        });
        GameFolders.Write(Path.Combine(prism, "logs", "PrismLauncher-0.log"), [1]);
        File.SetLastWriteTimeUtc(Path.Combine(prism, "logs", "PrismLauncher-0.log"), new DateTime(2026, 11, 7, 20, 15, 0, DateTimeKind.Utc));

        // A real PE file with a version resource stands in for the launcher's program.
        var exe = Path.Combine(Programs, "PrismLauncher", "prismlauncher.exe");
        Directory.CreateDirectory(Path.GetDirectoryName(exe)!);
        File.Copy(typeof(LauncherDetector).Assembly.Location, exe);
        var user = new DictionaryRegistry()
            .Set(UserUninstall + @"\PrismLauncher", "DisplayName", "Prism Launcher")
            .Set(UserUninstall + @"\PrismLauncher", "DisplayVersion", "9.2")
            .Set(UserUninstall + @"\PrismLauncher", "Publisher", "Prism Launcher Contributors")
            .Set(UserUninstall + @"\PrismLauncher", "InstallLocation", Path.GetDirectoryName(exe)!)
            .Set(UserUninstall + @"\PrismLauncher", "InstallDate", "20261101")
            .Set(UserUninstall + @"\Other", "DisplayName", "Some Text Editor");

        var sink = await Run(user: user);

        var s = Summary(sink, "Prism Launcher");
        Assert.Equal(EvidenceEventType.Existed, s.EventType);
        Assert.Equal("9.2", s.Attributes["Launcher.Version"]);
        Assert.Equal("запись установщика", s.Attributes["Launcher.VersionSource"]);
        Assert.Equal("ThirdParty", s.Attributes["Launcher.Kind"]);
        Assert.Equal("1", s.Attributes["Launcher.Profiles"]);
        Assert.Equal("PvP Pack (1.20.1, Fabric)", s.Attributes["Launcher.ProfileNames"]);
        Assert.Equal("Prism Launcher Contributors", s.Attributes["Launcher.Publisher"]);
        Assert.Equal("20261101", s.Attributes["Launcher.InstallDate"]);
        Assert.Equal(prism, s.Attributes["Launcher.DataFolders"]);
        Assert.Equal(new DateTimeOffset(2026, 11, 7, 20, 15, 0, TimeSpan.Zero), s.Timestamp!.ValueUtc);
        Assert.Equal(exe, s.Target.RecordedPath); // links with Prefetch/BAM/Amcache of the program

        var program = sink.Evidence.Single(e => e.Locator == exe);
        Assert.Equal(FileVersionInfo.GetVersionInfo(exe).FileVersion, program.Attributes["Pe.FileVersion"]);
        Assert.NotNull(program.Target.NormalizedPath);

        Assert.DoesNotContain(sink.Evidence, e => e.Description.Contains("Some Text Editor", StringComparison.Ordinal));
        var c = Assert.Single(sink.Coverage);
        Assert.Equal(CollectionStatus.Collected, c.Status);
        Assert.Contains(c.Limitations, l => l.Code == "LAUNCHER.NAME_ONLY");
    }

    [Fact]
    public async Task Client_launchers_unofficial_launchers_and_machine_installs_are_found_without_reading_their_settings()
    {
        var lunarLog = Path.Combine(_p.Player, ".lunarclient", "logs", "launcher", "main.log");
        GameFolders.Write(lunarLog, [1]);
        File.SetLastWriteTimeUtc(lunarLog, new DateTime(2026, 11, 6, 12, 0, 0, DateTimeKind.Utc));
        GameFolders.Write(Path.Combine(_p.Player, ".lunarclient", "settings", "game", "accounts.json"), Encoding.UTF8.GetBytes("{\"secret\":\"token\"}"));
        GameFolders.Write(Path.Combine(Roaming, ".tlauncher", "tlauncher-2.0.properties"), Encoding.UTF8.GetBytes("x=y"));
        GameFolders.Write(Path.Combine(_machine, "Minecraft Launcher", "MinecraftLauncher.exe"), Encoding.ASCII.GetBytes("MZ not really"));
        var machine = new DictionaryRegistry().Set(@"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\{B8C1}", "DisplayName", "Badlion Client 4.5.2").Set(@"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\{B8C1}", "DisplayVersion", "4.5.2");

        var sink = await Run(machine);

        var lunar = Summary(sink, "Lunar Client");
        Assert.Equal("ClientLauncher", lunar.Attributes["Launcher.Kind"]);
        Assert.Equal(new DateTimeOffset(2026, 11, 6, 12, 0, 0, TimeSpan.Zero), lunar.Timestamp!.ValueUtc);
        Assert.False(lunar.Attributes.ContainsKey("Launcher.Profiles")); // settings are not parsed
        Assert.DoesNotContain(sink.Evidence, e => e.Description.Contains("token", StringComparison.Ordinal) || e.Attributes.Values.Any(v => v.Contains("token", StringComparison.Ordinal)));

        var tl = Summary(sink, "TLauncher");
        Assert.Equal("Unofficial", tl.Attributes["Launcher.Kind"]);
        Assert.Contains("само по себе не нарушение", tl.Description, StringComparison.Ordinal);

        var badlion = Summary(sink, "Badlion Client"); // only the installer entry
        Assert.Equal("4.5.2", badlion.Attributes["Launcher.Version"]);
        Assert.StartsWith(@"HKLM\SOFTWARE\WOW6432Node", badlion.Attributes["Launcher.InstallerKey"], StringComparison.Ordinal);

        var official = Summary(sink, "Официальный лаунчер Minecraft"); // Program Files install, a damaged program
        Assert.Contains(Path.Combine(_machine, "Minecraft Launcher", "MinecraftLauncher.exe"), official.Attributes["Launcher.Executables"], StringComparison.Ordinal);
        Assert.Equal("Official", official.Attributes["Launcher.Kind"]);
    }

    [Fact]
    public async Task The_shared_game_folder_alone_is_not_the_official_launcher_and_its_version_comes_from_its_settings()
    {
        var mc = Path.Combine(Roaming, ".minecraft");
        GameFolders.Write(Path.Combine(mc, "options.txt"), Encoding.UTF8.GetBytes("fov:0.5"));
        Assert.Empty((await Run()).Evidence); // a game folder written by any launcher

        GameFolders.Json(Path.Combine(mc, "launcher_profiles.json"), new
        {
            profiles = new Dictionary<string, object> { ["a"] = new { name = "PvP", type = "custom", lastVersionId = "1.8.9" } },
            launcherVersion = new { format = 21, name = "2.2.1441", profilesFormat = 2 },
        });
        var s = Summary(await Run(), "Официальный лаунчер Minecraft");
        Assert.Equal("2.2.1441", s.Attributes["Launcher.Version"]);
        Assert.Equal("настройки лаунчера", s.Attributes["Launcher.VersionSource"]);
        Assert.Equal("1", s.Attributes["Launcher.Profiles"]);
    }

    [Fact]
    public async Task Other_profiles_need_permission()
    {
        GameFolders.Write(Path.Combine(_p.Users, "other", ".lunarclient", "logs", "a.log"), [1]);
        var without = await Run();
        Assert.Empty(without.Evidence);
        Assert.Contains(without.Coverage[0].Limitations, l => l.Code == "LAUNCHER.OTHER_USERS");

        var with = await Run(capabilities: Capability.OtherUserProfiles);
        Assert.Contains("other", Summary(with, "Lunar Client").Attributes["Launcher.DataFolders"], StringComparison.Ordinal);
    }

    [Fact]
    public void The_catalog_has_unique_names_and_relative_paths()
    {
        Assert.Equal(LauncherDetector.Catalog.Count, LauncherDetector.Catalog.Select(c => c.Name).Distinct().Count());
        Assert.All(LauncherDetector.Catalog.SelectMany(c => c.DataFolders.Concat(c.Executables)), x => Assert.False(Path.IsPathRooted(x.Path), x.Path));
        Assert.All(LauncherDetector.Catalog, c => Assert.NotEmpty(c.UninstallNames));
    }
}
