using XINSkan.Models;

namespace XINSkan.Reporting;

/// <summary>The final analytical status of TZ section 19: what the findings add up to, never a verdict.</summary>
public sealed record AnalyticalStatus(string Code, string Title, string Text);

/// <summary>Records of one category for the report, at most <see cref="ReportSections.MaxRowsPerSection"/> each, with the true total.</summary>
public sealed record RecordSection(string Title, string Note, IReadOnlyList<Evidence> Rows, long Total);

/// <summary>
/// What the report shows besides the stored findings, gathered in one pass over the records: suspicious
/// applications, execution evidence, historical events, network events, file hashes, the timeline of the records
/// behind findings, the run's duration and the analytical status. Nothing is re-judged: everything comes from the
/// records' own levels and attributes.
/// </summary>
public sealed class ReportSections
{
    public const int MaxRowsPerSection = 2000;
    public const int MaxTimeline = 300;

    private static readonly HashSet<EvidenceSourceKind> History =
    [
        EvidenceSourceKind.Mft, EvidenceSourceKind.UsnJournal, EvidenceSourceKind.RecycleBin, EvidenceSourceKind.Lnk,
        EvidenceSourceKind.JumpList, EvidenceSourceKind.ShellBags, EvidenceSourceKind.MinecraftLog,
    ];

    private ReportSections()
    {
    }

    public required AnalyticalStatus Status { get; init; }

    public TimeSpan? Duration { get; init; }

    public DateTimeOffset? FinishedUtc { get; init; }

    public required RecordSection Suspicious { get; init; }

    public required RecordSection Execution { get; init; }

    public required RecordSection HistoryEvents { get; init; }

    public required RecordSection Network { get; init; }

    public required RecordSection Hashed { get; init; }

    /// <summary>The records behind findings of Low and above, in time order.</summary>
    public required IReadOnlyList<(Evidence Record, Finding Finding)> Timeline { get; init; }

    /// <summary>Records per source, for the technical conclusion.</summary>
    public required IReadOnlyDictionary<EvidenceSourceKind, long> BySource { get; init; }

    public static ReportSections Build(ReportData d)
    {
        ArgumentNullException.ThrowIfNull(d);
        var suspicious = new Bucket();
        var execution = new Bucket();
        var history = new Bucket();
        var network = new Bucket();
        var hashed = new Bucket();
        var bySource = new Dictionary<EvidenceSourceKind, long>();
        foreach (var e in d.Evidence())
        {
            bySource[e.Source.Kind] = bySource.GetValueOrDefault(e.Source.Kind) + 1;
            if (e.Attributes.ContainsKey("Net.Suspicion") || (e.Source.Kind == EvidenceSourceKind.Browser && e.Attributes.ContainsKey("Download.Danger")))
            {
                suspicious.Add(e);
            }

            if (e.EventType is EvidenceEventType.Executed or EvidenceEventType.ExecutedLikely or EvidenceEventType.Loaded)
            {
                execution.Add(e);
            }

            if (History.Contains(e.Source.Kind))
            {
                history.Add(e);
            }

            if (e.Source.Kind == EvidenceSourceKind.Network)
            {
                network.Add(e);
            }

            if (e.ObjectSha256 is not null)
            {
                hashed.Add(e);
            }
        }

        var finished = d.Modules.Where(m => m.FinishedUtc is not null).Select(m => m.FinishedUtc!.Value).DefaultIfEmpty().Max();
        var findings = d.Findings.Where(f => f.Confidence is Confidence.Low or Confidence.Medium or Confidence.High).ToList();
        var records = d.Lookup(findings.SelectMany(f => f.Members.Where(m => m.Role == "basis").Select(m => m.EvidenceId)));
        var timeline = findings
            .SelectMany(f => f.Members.Where(m => m.Role == "basis" && records.ContainsKey(m.EvidenceId)).Select(m => (Record: records[m.EvidenceId], Finding: f)))
            .Where(x => x.Record.Timestamp is not null)
            .DistinctBy(x => x.Record.EvidenceId)
            .OrderBy(x => x.Record.Timestamp!.ValueUtc)
            .Take(MaxTimeline)
            .ToList();

        return new ReportSections
        {
            Status = StatusOf(d),
            FinishedUtc = finished == default ? null : finished,
            Duration = finished == default ? null : finished - d.Info.StartedUtc,
            Suspicious = suspicious.Section("Подозрительные приложения и загрузки",
                "Программы, у которых Network Monitor нашёл несколько признаков для внимания, и загрузки, которые браузер сам отметил как опасные. Это повод посмотреть, а не вывод."),
            Execution = execution.Section("Свидетельства запуска", "Prefetch, BAM, Amcache, SRUM, ShimCache, UserAssist, журналы событий, работающие процессы: что запускалось или загружалось."),
            HistoryEvents = history.Section("Исторические события", "MFT, журнал изменений, Корзина, ярлыки, Jump Lists, ShellBags, логи Minecraft: что было с файлами раньше."),
            Network = network.Section("Сетевые события", "Соединения, приложения и интерфейсы, увиденные Network Monitor во время проверки (только с согласия владельца)."),
            Hashed = hashed.Section("Файлы с SHA-256", "Записи с хешем содержимого файла: по нему файл можно сверить с любым другим экземпляром."),
            Timeline = timeline,
            BySource = bySource,
        };
    }

    /// <summary>The status follows the strongest finding and how complete the run was; it is a summary, not a decision.</summary>
    public static AnalyticalStatus StatusOf(ReportData d)
    {
        ArgumentNullException.ThrowIfNull(d);
        var integrity = !d.ManifestPresent ? string.Empty
            : d.Integrity.Count > 0 || d.Audit is { Intact: false } ? " Внимание: целостность папки проверки нарушена — результаты могли быть изменены после проверки." : string.Empty;
        var skipped = d.Modules.Count(m => m.State is Core.Pipeline.ModuleState.Skipped or Core.Pipeline.ModuleState.Failed or Core.Pipeline.ModuleState.Cancelled);
        var gaps = skipped > 0 ? $" Модулей не выполнено полностью: {skipped} — их источники не просмотрены." : string.Empty;
        if (!d.ManifestPresent || !d.CorrelationRan)
        {
            return new AnalyticalStatus("incomplete", "Проверка не завершена",
                "Проверка прервана или не закрыта: часть источников и корреляция могли не выполниться. По такой проверке нельзя судить об отсутствии следов." + gaps + integrity);
        }

        var high = d.Findings.Count(f => f.Confidence == Confidence.High);
        var medium = d.Findings.Count(f => f.Confidence == Confidence.Medium);
        var low = d.Findings.Count(f => f.Confidence == Confidence.Low);
        if (high > 0)
        {
            return new AnalyticalStatus("high", "Есть подтверждённые следы известного клиента",
                $"Находок High: {high}. Файл опознан по точному хешу или компоненту из исходного кода проекта, и следы его использования есть в трёх независимых источниках. "
                + "Это самый сильный вывод XIN SKAN, но решение о нарушении принимает человек: в одиночной игре и на некоторых серверах такие клиенты разрешены." + gaps + integrity);
        }

        if (medium > 0)
        {
            return new AnalyticalStatus("medium", "Есть признаки, подтверждённые независимыми источниками",
                $"Находок Medium: {medium}, Low: {low}. Признаки подтверждены двумя независимыми источниками или прямым опознанием файла; нужен разбор человеком с учётом безобидных объяснений, указанных у каждой находки." + gaps + integrity);
        }

        if (low > 0)
        {
            return new AnalyticalStatus("low", "Только косвенные признаки",
                $"Находок Low: {low}. Каждый признак в одиночку имеет обычные объяснения; подтверждения независимыми источниками нет." + gaps + integrity);
        }

        return new AnalyticalStatus("none", "В проверенных источниках признаков не найдено",
            "Ни одно правило не сработало. Это не доказывает отсутствие читов: следы могли быть очищены, а часть источников недоступна (см. ограничения)." + gaps + integrity);
    }

    private sealed class Bucket
    {
        private readonly List<Evidence> _rows = [];
        private long _total;

        public void Add(Evidence e)
        {
            if (++_total <= MaxRowsPerSection)
            {
                _rows.Add(e);
            }
        }

        public RecordSection Section(string title, string note) => new(title, note, _rows, _total);
    }
}
