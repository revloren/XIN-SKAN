using System.Collections.ObjectModel;
using System.IO;
using System.Windows.Input;
using XINSkan.App.Infrastructure;
using XINSkan.App.Services;
using XINSkan.Models;
using XINSkan.Signatures;
using XINSkan.Storage;

namespace XINSkan.App.ViewModels;

/// <summary>One line of a section page: what, where, details, and the level or figure on the right.</summary>
public sealed record SectionRow(string Primary, string Secondary, string Detail, string Right, string Tooltip);

/// <summary>A page with sections (Overview, Applications, …) over rows built from real data only.</summary>
public abstract class SectionPageViewModel : ObservableObject
{
    private string _section;
    private string? _message;
    private string _summary = string.Empty;

    protected SectionPageViewModel(IReadOnlyList<string> sections)
    {
        Sections = sections;
        _section = sections[0];
    }

    public abstract string Title { get; }

    /// <summary>Pages about one saved investigation show a picker; pages about XIN SKAN itself do not.</summary>
    public virtual bool HasPicker => false;

    public ObservableCollection<InvestigationSummary> Investigations { get; } = [];

    public virtual InvestigationSummary? Selected { get; set; }

    public virtual string Note => string.Empty;

    public IReadOnlyList<string> Sections { get; }

    public ObservableCollection<SectionRow> Rows { get; } = [];

    public string Section
    {
        get => _section;
        set
        {
            if (Set(ref _section, value))
            {
                Show();
            }
        }
    }

    public string? Message
    {
        get => _message;
        protected set => Set(ref _message, value);
    }

    public string Summary
    {
        get => _summary;
        protected set => Set(ref _summary, value);
    }

    protected abstract IEnumerable<SectionRow> RowsOf(string section);

    protected abstract string? EmptyText(string section);

    protected void Show()
    {
        Rows.Clear();
        foreach (var r in RowsOf(Section))
        {
            Rows.Add(r);
        }

        Message = Rows.Count == 0 ? EmptyText(Section) : null;
    }

    protected static string Level(Confidence c) => c switch
    {
        Confidence.Informational => "Сведения",
        Confidence.Low => "Low",
        Confidence.Medium => "Medium",
        Confidence.High => "High",
        _ => "Неопределённо",
    };
}

/// <summary>NETWORK (TZ 12.2): what the Network Monitor saw in a saved investigation.</summary>
public sealed class NetworkViewModel : SectionPageViewModel
{
    private const string Overview = "Обзор";
    private const string Applications = "Приложения";
    private const string Connections = "Соединения";
    private const string Suspicious = "Подозрительные";
    private const string History = "История";

    private readonly AppEnvironment _env;
    private List<Evidence> _records = [];
    private SourceCoverage? _coverage;
    private InvestigationSummary? _selected;

    public NetworkViewModel(AppEnvironment env)
        : base([Overview, Applications, Connections, Suspicious, History])
    {
        _env = env;
        RefreshCommand = new AsyncCommand(RefreshAsync);
        env.Changed += (_, _) => RefreshCommand.Execute(null);
        RefreshCommand.Execute(null);
    }

    public override string Title => "Сеть";

    public override bool HasPicker => true;

    public override string Note => "Network Monitor работает только с согласия владельца компьютера, которое отмечается при запуске проверки. Видно, какие программы с какими адресами и портами соединялись во время проверки; содержимое, пароли и cookies не читаются, соединения не блокируются.";

    public ICommand RefreshCommand { get; }

    public override InvestigationSummary? Selected
    {
        get => _selected;
        set
        {
            if (Set(ref _selected, value))
            {
                _ = LoadAsync(value);
            }
        }
    }

    private async Task RefreshAsync()
    {
        var found = await Task.Run(() => InvestigationLibrary.Scan(_env.OutputRoot));
        Investigations.Clear();
        foreach (var i in found)
        {
            Investigations.Add(i);
        }

        Selected = Investigations.FirstOrDefault();
        if (Selected is null)
        {
            _records = [];
            _coverage = null;
            Summary = string.Empty;
            Show();
        }
    }

    private async Task LoadAsync(InvestigationSummary? summary)
    {
        if (summary is null)
        {
            return;
        }

        try
        {
            (_records, _coverage) = await Task.Run(() =>
            {
                using var reader = InvestigationReader.Open(summary.DatabasePath);
                var records = reader.ReadEvidence().Where(e => e.Source.Kind == EvidenceSourceKind.Network).ToList();
                return (records, reader.ReadCoverage().FirstOrDefault(c => c.Source == EvidenceSourceKind.Network));
            });
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or Microsoft.Data.Sqlite.SqliteException)
        {
            _records = [];
            _coverage = null;
            Summary = "Не удалось прочитать базу проверки: " + ex.Message;
            Show();
            return;
        }

        var module = summary.Modules.FirstOrDefault(m => m.ModuleId == "network");
        Summary = module switch
        {
            null => "В этой проверке Network Monitor не запускался.",
            { State: Core.Pipeline.ModuleState.Skipped } => "Network Monitor пропущен: " + (module.Reason ?? "нет согласия владельца."),
            _ => $"Приложений {Count("application")}, соединений {Count("connection")}, интерфейсов {Count("interface")}; {_coverage?.Scope}.",
        };
        Show();
    }

    private int Count(string kind) => _records.Count(e => Kind(e) == kind);

    private static string? Kind(Evidence e) => e.Attributes.GetValueOrDefault("Net.Kind");

    private static string A(Evidence e, string key) => e.Attributes.GetValueOrDefault(key) ?? "—";

    protected override string? EmptyText(string section) =>
        _selected is null ? $"В папке «{_env.OutputRoot}» пока нет проверок."
        : _records.Count == 0 ? "В этой проверке нет сетевых записей: Network Monitor не запускался или не получил согласия."
        : section == Suspicious ? "Приложений с признаками для внимания нет."
        : "Нет записей.";

    protected override IEnumerable<SectionRow> RowsOf(string section) => section switch
    {
        Overview => _records.Where(e => Kind(e) == "interface").Select(e => new SectionRow(
            $"{e.Target.FileName} · {A(e, "Net.InterfaceType")}", $"{A(e, "Net.Status")}; адреса: {A(e, "Net.Addresses")}",
            $"С включения: отправлено {A(e, "Net.BytesSentTotal")} Б, получено {A(e, "Net.BytesReceivedTotal")} Б; за проверку: {A(e, "Net.BytesSentDuring")} Б и {A(e, "Net.BytesReceivedDuring")} Б.",
            "Интерфейс", e.Rationale)),
        Applications => Apps(_records),
        Connections => _records.Where(e => Kind(e) == "connection").Select(e => new SectionRow(
            $"{e.Target.FileName} · PID {A(e, "Net.Pid")} → {A(e, "Net.Remote")}", $"{A(e, "Net.Protocol")} {A(e, "Net.State")}; с {A(e, "Net.Local")}",
            $"Видно в {A(e, "Net.Seen")} снимков, {A(e, "Net.Duration")} с" + (e.Attributes.ContainsKey("Net.Minecraft") ? "; Minecraft" : string.Empty),
            Level(e.Confidence), e.Rationale)),
        Suspicious => Apps(_records.Where(e => e.Attributes.ContainsKey("Net.Suspicion"))),
        _ => (_coverage?.Limitations ?? []).Select(l => new SectionRow(l.Code, string.Empty, l.Text, "Ограничение", l.Text)),
    };

    private static IEnumerable<SectionRow> Apps(IEnumerable<Evidence> records) =>
        records.Where(e => Kind(e) == "application")
            .OrderByDescending(e => e.Confidence).ThenByDescending(e => int.TryParse(A(e, "Net.RemoteEndpoints"), out var n) ? n : 0)
            .Select(e => new SectionRow(
                $"{e.Target.FileName} · PID {A(e, "Net.Pid")}",
                e.Target.RecordedPath ?? "путь не получен",
                $"Подпись: {A(e, "Net.Signature")}. Узлов {A(e, "Net.RemoteEndpoints")}, порты {A(e, "Net.RemotePorts")}; отправлено/получено: {A(e, "Net.BytesSent")}. Последняя активность {A(e, "Net.LastSeen")}."
                + (e.Attributes.TryGetValue("Net.Suspicion", out var why) ? " Причины: " + why + "." : string.Empty),
                Level(e.Confidence), e.Rationale));
}

/// <summary>The client database built into this copy of XIN SKAN: clients, features, hashes, change log.</summary>
public sealed class DatabaseViewModel : SectionPageViewModel
{
    private const string Clients = "Клиенты";
    private const string Verified = "Проверенные";
    private const string Features = "Функции";
    private const string Hashes = "Хеши";
    private const string Changes = "Изменения";

    private readonly SignatureDatabase? _db;

    public DatabaseViewModel()
        : base([Verified, Clients, Features, Hashes, Changes])
    {
        try
        {
            _db = DatabaseLoader.Embedded();
            Summary = $"Версия {_db.Manifest.Version}: записей {_db.Clients.Count} (проверено по исходному коду {_db.Clients.Count(c => c.Status == "verified")}), "
                      + $"функций {_db.Features.Count}, хешей файлов {_db.Hashes.Count}, официальных клиентов Minecraft {_db.MojangClients.Count}.";
        }
        catch (InvalidDataException ex)
        {
            Summary = "Встроенная база не прошла проверку целостности: " + ex.Message;
        }

        Show();
    }

    public override string Title => "База клиентов";

    public override string Note => "Встроенная база этой копии XIN SKAN. Записи из списка заказчика без проверенных признаков дают только совпадение по имени (не выше Low); опознание — по точному хешу или компоненту из исходного кода проекта. Совпадение по названию само по себе не доказательство.";

    protected override string? EmptyText(string section) => _db is null ? "База недоступна." : "Нет записей.";

    protected override IEnumerable<SectionRow> RowsOf(string section)
    {
        if (_db is null)
        {
            return [];
        }

        return section switch
        {
            Verified or Clients => _db.Clients.Where(c => section == Clients || c.Status == "verified").Select(c => new SectionRow(
                c.Name,
                $"{KindText(c.Kind)}; {StatusText(c.Status)}" + (c.Ambiguous ? "; неоднозначное название" : string.Empty),
                Identifiers(c.Identifiers) ?? (c.Variants.Count > 1 ? "Написания: " + string.Join(", ", c.Variants) : "Только название из списка."),
                c.Status == "verified" ? "Проверено" : c.Status == "candidate" ? "Кандидат" : "Список",
                string.Join("\n", c.Sources.Select(s => $"{s.Title} {s.Url} {s.Checked}")))),
            Features => _db.Features.Select(f => new SectionRow(
                f.Name,
                $"{f.Category}; {(f.Strength == "strong" ? "сильный признак" : "слабый признак")}; {(f.List == "10" ? "список заказчика" : "добавлена по исходному коду")}",
                f.Projects.Count == 0 ? "В проверенных проектах не найдена." : "Есть в: " + string.Join(", ", f.Projects.Select(p => p.Client).Distinct()),
                f.Status == "verified" ? "Проверено" : "Список",
                f.Note ?? string.Join("\n", f.Projects.Select(p => $"{p.Client}: {p.Path}")))),
            Hashes => _db.Hashes.Select(h => new SectionRow(h.FileName, $"{h.ClientId} {h.Version}", h.Sha256, h.Source.Checked, h.Source.Url ?? h.Source.Title)),
            _ => _db.Manifest.Changelog.Select(c => new SectionRow(c.Version, c.Date, string.Join(" ", c.Changes), string.Empty, string.Join("\n", c.Changes))),
        };
    }

    private static string? Identifiers(Identifiers i)
    {
        var parts = new List<string>();
        if (i.ModIds.Count > 0)
        {
            parts.Add("моды " + string.Join(", ", i.ModIds));
        }

        if (i.Packages.Count > 0)
        {
            parts.Add("пакеты " + string.Join(", ", i.Packages));
        }

        if (i.DataPaths.Count > 0)
        {
            parts.Add("файлы данных " + string.Join(", ", i.DataPaths));
        }

        if (i.Libraries.Count > 0)
        {
            parts.Add("библиотеки " + string.Join(", ", i.Libraries));
        }

        return parts.Count == 0 ? null : string.Join("; ", parts);
    }

    private static string KindText(string kind) => kind switch
    {
        "client" => "клиент",
        "utility" => "утилита",
        "dll" => "внедряемая библиотека",
        "launcher" => "лаунчер",
        "loader" => "загрузчик",
        "tool" => "инструмент",
        "feature" => "функция",
        _ => "общий термин",
    };

    private static string StatusText(string status) => status switch
    {
        "verified" => "проверено по исходному коду",
        "candidate" => "кандидат заказчика",
        _ => "из списка заказчика",
    };
}
