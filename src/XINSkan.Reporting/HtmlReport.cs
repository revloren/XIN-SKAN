using System.Net;
using System.Text;
using XINSkan.Models;

namespace XINSkan.Reporting;

/// <summary>
/// The readable report (TZ section 19): one self-contained HTML page (no scripts, no external files), laid out for
/// the screen and for printing. Every text from the investigation is HTML-encoded.
/// </summary>
public static class HtmlReport
{
    /// <summary>The expert page lists at most this many records in "all records"; all of them are in expert.json.</summary>
    public const int MaxRecordRows = 5000;

    /// <summary>The expert page lists at most this many correlated objects; all of them are in expert.json.</summary>
    public const int MaxObjectRows = 2000;

    private static readonly string[] FileSystemModules = ["file-hunter", "mft", "usn", "recycle-bin"];

    private const string Style = """
        :root { --accent:#e8701a; --ink:#1d2330; --muted:#5b6475; --line:#d9dde5; --soft:#f5f6f9; --high:#b3261e; --medium:#c45a00; --low:#7a6400; --info:#3b5b8a; }
        * { box-sizing:border-box; }
        body { margin:0; font:15px/1.5 "Segoe UI", system-ui, sans-serif; color:var(--ink); background:#fff; }
        main { max-width:1100px; margin:0 auto; padding:32px 28px 64px; }
        h1 { font-size:28px; margin:0 0 4px; } h1 span { color:var(--accent); }
        h2 { font-size:20px; margin:36px 0 12px; padding-bottom:6px; border-bottom:2px solid var(--accent); }
        h3 { font-size:16px; margin:0 0 6px; }
        .meta { color:var(--muted); margin:0 0 20px; }
        .notice { border-left:4px solid var(--accent); background:#fff6ee; padding:12px 16px; margin:16px 0; }
        .status { border:2px solid var(--accent); border-radius:12px; padding:14px 18px; margin:16px 0; }
        .status h3 { font-size:18px; }
        .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(170px,1fr)); gap:12px; }
        .tile { border:1px solid var(--line); border-radius:10px; padding:12px 14px; background:var(--soft); }
        .tile b { display:block; font-size:24px; }
        .card { border:1px solid var(--line); border-radius:10px; padding:14px 16px; margin:12px 0; break-inside:avoid; }
        .card p { margin:6px 0; }
        .card ul { margin:6px 0 0; padding-left:20px; font-size:13px; }
        .why { color:var(--muted); }
        .badge { display:inline-block; font-size:12px; font-weight:600; padding:2px 8px; border-radius:999px; color:#fff; margin-right:6px; vertical-align:middle; }
        .High { background:var(--high); } .Medium { background:var(--medium); } .Low { background:var(--low); } .Informational, .Inconclusive { background:var(--info); }
        table { width:100%; border-collapse:collapse; margin:8px 0; font-size:13px; }
        th, td { text-align:left; vertical-align:top; padding:6px 8px; border-bottom:1px solid var(--line); overflow-wrap:anywhere; }
        th { background:var(--soft); font-weight:600; }
        .ok { color:#1b6e3a; font-weight:600; } .bad { color:var(--high); font-weight:600; }
        .small { font-size:13px; color:var(--muted); }
        .mono { font-family:Consolas, "Cascadia Mono", monospace; font-size:12px; }
        @media print { main { padding:0; } h2 { break-after:avoid; } .card, tr { break-inside:avoid; } a { color:inherit; } }
        """;

    public static void Write(TextWriter output, ReportData d, ReportKind kind, DateTimeOffset generatedUtc, string toolVersion) =>
        Write(output, d, ReportSections.Build(d), kind, generatedUtc, toolVersion);

    public static void Write(TextWriter output, ReportData d, ReportSections s, ReportKind kind, DateTimeOffset generatedUtc, string toolVersion)
    {
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(d);
        ArgumentNullException.ThrowIfNull(s);
        var zone = ReportText.Zone(d.Info.TimeZoneId);
        string T(DateTimeOffset? t) => ReportText.When(t, zone);
        var expert = kind == ReportKind.Expert;
        var title = expert ? "Отчёт XIN SKAN для эксперта" : "Отчёт XIN SKAN для администрации";
        var findings = JsonReport.Ordered(d.Findings).ToList();

        output.Write($"<!DOCTYPE html>\n<html lang=\"ru\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>{E(title)} — {E(d.Info.InvestigationId.Value)}</title><style>{Style}</style></head><body><main>\n");
        output.Write($"<h1><span>XIN SKAN</span> · {E(expert ? "отчёт для эксперта" : "отчёт для администрации")}</h1>\n");
        output.Write($"<p class=\"meta\">Проверка {E(d.Info.InvestigationId.Value)} · начата {E(T(d.Info.StartedUtc))} · продолжительность {E(ReportText.Duration(s.Duration))} · компьютер {E(d.Info.MachineName ?? "—")}"
                     + $"<br>Проводил: {E(d.Info.Operator ?? "не указано")} · XIN SKAN {E(d.Info.ToolVersion)} · отчёт составлен {E(T(generatedUtc))} версией {E(toolVersion)}</p>\n");
        output.Write($"<div class=\"notice\">{E(ReportText.NoVerdict)}</div>\n");

        // ----- Status and summary -----
        output.Write($"<h2>{(expert ? "Техническое заключение" : "Итоговый аналитический статус")}</h2>\n<div class=\"status\"><h3>{E(s.Status.Title)}</h3><p>{E(s.Status.Text)}</p></div>\n");
        output.Write("<div class=\"grid\">");
        foreach (var level in new[] { Confidence.High, Confidence.Medium, Confidence.Low, Confidence.Informational })
        {
            output.Write($"<div class=\"tile\"><b>{findings.Count(f => f.Confidence == level)}</b>{E(ReportText.Short(level))}</div>");
        }

        output.Write($"<div class=\"tile\"><b>{E(ReportText.N(d.EvidenceCount))}</b>записей собрано</div></div>\n");
        if (expert)
        {
            output.Write("<p class=\"small\">Записей по источникам: " + E(string.Join(", ", s.BySource.OrderByDescending(x => x.Value).Select(x => $"{x.Key} {ReportText.N(x.Value)}"))) + ".</p>\n");
        }

        var identified = findings.Where(f => f.VerifiedIdentification).GroupBy(f => f.ClientId ?? f.Title).ToList();
        output.Write(identified.Count > 0
            ? "<p><b>Опознано по проверенным признакам:</b> " + string.Join(", ", identified.Select(g => E(g.First().Title))) + ".</p>\n"
            : "<p>Ни один файл не опознан по точному хешу или компоненту из проверенной базы. Совпадения по названиям, если есть, — ниже, как косвенные признаки.</p>\n");

        if (expert)
        {
            output.Write("<h2>Информация об ОС</h2>\n<table>");
            output.Write($"<tr><th>Компьютер</th><td>{E(d.Info.MachineName ?? "—")}</td></tr><tr><th>Операционная система</th><td>{E(d.Info.OsDescription ?? "—")}</td></tr>");
            output.Write($"<tr><th>Часовой пояс</th><td>{E(d.Info.TimeZoneId ?? "—")}</td></tr><tr><th>Начало и конец проверки</th><td>{E(T(d.Info.StartedUtc))} — {E(T(s.FinishedUtc))}</td></tr>");
            output.Write($"<tr><th>Папка проверки</th><td class=\"mono\">{E(d.Folder)}</td></tr></table>\n");
        }

        // ----- Checked sources -----
        output.Write("<h2>Проверенные источники</h2>\n<table><tr><th>Модуль</th><th>Результат</th><th>Записей</th><th>Причина или ошибки</th></tr>");
        foreach (var m in d.Modules)
        {
            var errors = d.Errors.Count(e => e.ModuleId == m.ModuleId);
            var cls = m.State is Core.Pipeline.ModuleState.Failed ? " class=\"bad\"" : string.Empty;
            output.Write($"<tr><td>{E(ReportText.Module(m.ModuleId))}</td><td{cls}>{E(ReportText.State(m.State))}</td><td>{E(ReportText.N(m.EvidenceCount))}</td>"
                         + $"<td>{E(m.Reason ?? string.Empty)}{(errors > 0 ? E($" Ошибок доступа: {errors}.") : string.Empty)}</td></tr>");
        }

        output.Write("</table>\n");
        output.Write(d.Consents.Count == 0
            ? "<p>Согласий владельца не давалось: сеть, история загрузок и облачные клиенты не проверялись.</p>\n"
            : "<p><b>Согласия владельца:</b> " + string.Join("; ", d.Consents.Select(c => E($"{ReportText.Consent(c.Consent)} — {c.GrantedBy}, {T(c.GrantedUtc)}"))) + ".</p>\n");

        if (expert)
        {
            output.Write("<h2>Файловая система</h2>\n<table><tr><th>Источник</th><th>Что охвачено</th><th>Состояние</th><th>Прочитано</th><th>Ограничения</th></tr>");
            foreach (var c in d.Coverage.Where(c => FileSystemModules.Contains(c.ModuleId)))
            {
                output.Write($"<tr><td>{E(ReportText.Module(c.ModuleId))}</td><td>{E(c.Scope)}</td><td>{E(ReportText.Status(c.Status))}</td><td>{E(c.ItemsRead is { } n ? ReportText.N(n) : "—")}</td>"
                             + $"<td>{E(string.Join(" ", c.Limitations.Select(l => l.Text)))}</td></tr>");
            }

            output.Write("</table>\n");
        }

        // ----- Matches -----
        var matched = findings.Where(f => f.MatchKind is not null && (expert || f.Confidence != Confidence.Informational)).ToList();
        output.Write($"<h2>{(expert ? "Сопоставление сигнатур" : "Обнаруженные совпадения")}</h2>\n");
        if (matched.Count == 0)
        {
            output.Write("<p>Совпадений с базой клиентов нет.</p>\n");
        }
        else
        {
            output.Write("<table><tr><th>Уровень</th><th>Совпадение</th><th>Вид</th><th>Что найдено</th></tr>");
            foreach (var f in matched)
            {
                output.Write($"<tr><td><span class=\"badge {f.Confidence}\">{E(ReportText.Short(f.Confidence))}</span></td><td>{E(f.Title)}</td><td>{E(ReportText.Match(f.MatchKind!.Value))}</td><td>{E(f.Description)}</td></tr>");
            }

            output.Write("</table>\n");
        }

        if (expert && d.Database is { } sdb)
        {
            output.Write($"<p class=\"small\">База клиентов {E(sdb.Version)} ({E(sdb.Origin == "embedded" ? "встроенная" : sdb.Origin)}), SHA-256 манифеста {E(sdb.ManifestSha256)}; записей {sdb.Clients}, проверенных {sdb.VerifiedClients}, хешей {sdb.Hashes}.</p>\n");
            if (sdb.Problems.Count > 0)
            {
                output.Write("<ul class=\"small\">" + string.Concat(sdb.Problems.Select(p => $"<li>{E(p)}</li>")) + "</ul>\n");
            }
        }

        // ----- Suspicious applications -----
        output.Write($"<h2>{E(s.Suspicious.Title)}</h2>\n<p class=\"small\">{E(s.Suspicious.Note)}</p>\n");
        Records(output, s.Suspicious, T, sha: false, maxRows: expert ? ReportSections.MaxRowsPerSection : 50);

        // ----- Findings -----
        output.Write($"<h2>{(expert ? "Результаты корреляции" : "Основные свидетельства")}</h2>\n");
        if (expert)
        {
            output.Write($"<p class=\"small\">Связано объектов: {E(ReportText.N(d.Objects.Count))}; находок по правилам: "
                         + E(string.Join(", ", d.Findings.GroupBy(f => f.RuleId).OrderByDescending(g => g.Count()).Select(g => $"{g.Key} {g.Count()}"))) + ".</p>\n");
        }

        var strong = findings.Where(f => f.Confidence is Confidence.High or Confidence.Medium).ToList();
        output.Write("<h3>High и Medium</h3>\n");
        if (strong.Count == 0)
        {
            output.Write("<p>Нет.</p>\n");
        }

        foreach (var f in strong)
        {
            Card(output, f, d, expert, T);
        }

        var low = findings.Where(f => f.Confidence == Confidence.Low).ToList();
        output.Write("<h3>Косвенные признаки (Low)</h3>\n");
        if (low.Count == 0)
        {
            output.Write("<p>Нет.</p>\n");
        }
        else if (expert)
        {
            foreach (var f in low)
            {
                Card(output, f, d, expert, T);
            }
        }
        else
        {
            output.Write("<table><tr><th>Признак</th><th>Что найдено</th><th>Когда</th></tr>");
            foreach (var f in low)
            {
                output.Write($"<tr><td>{E(f.Title)}</td><td>{E(f.Description)}<div class=\"small\">{E(f.Rationale)}</div></td><td>{E(T(f.FirstUtc))}</td></tr>");
            }

            output.Write("</table>\n");
        }

        var info = findings.Where(f => f.Confidence is Confidence.Informational or Confidence.Inconclusive).ToList();
        if (info.Count > 0)
        {
            if (expert)
            {
                output.Write("<h3>Сведения</h3>\n");
                foreach (var f in info)
                {
                    Card(output, f, d, expert, T);
                }
            }
            else
            {
                output.Write($"<p class=\"small\">Ещё {info.Count} справочных находок (например, совпадение с названием лаунчера) — в отчёте для эксперта.</p>\n");
            }
        }

        // ----- Timeline -----
        output.Write("<h2>Хронология</h2>\n<p class=\"small\">Записи, на которых основаны находки уровня Low и выше, по времени.</p>\n");
        if (s.Timeline.Count == 0)
        {
            output.Write("<p>Нет записей со временем.</p>\n");
        }
        else
        {
            output.Write("<table><tr><th>Время</th><th>Событие</th><th>Объект</th><th>Находка</th></tr>");
            foreach (var (e, f) in s.Timeline)
            {
                output.Write($"<tr><td>{E(T(e.Timestamp?.ValueUtc))}</td><td>{E(ReportText.Event(e.EventType))}<div class=\"small\">{E(e.Source.Kind.ToString())}</div></td>"
                             + $"<td>{E(e.Target.RecordedPath ?? e.Target.FileName ?? "—")}</td><td><span class=\"badge {f.Confidence}\">{E(ReportText.Short(f.Confidence))}</span>{E(f.Title)}</td></tr>");
            }

            output.Write("</table>\n");
        }

        if (expert)
        {
            foreach (var section in new[] { s.Execution, s.HistoryEvents, s.Network })
            {
                output.Write($"<h2>{E(section.Title)} ({E(ReportText.N(section.Total))})</h2>\n<p class=\"small\">{E(section.Note)}</p>\n");
                Records(output, section, T, sha: false, maxRows: ReportSections.MaxRowsPerSection);
            }

            output.Write($"<h2>SHA-256 ({E(ReportText.N(s.Hashed.Total))})</h2>\n<p class=\"small\">{E(s.Hashed.Note)}</p>\n");
            Records(output, s.Hashed, T, sha: true, maxRows: ReportSections.MaxRowsPerSection);
        }

        // ----- Integrity -----
        output.Write("<h2>Целостность результатов</h2>\n<ul>");
        output.Write(!d.ManifestPresent
            ? "<li class=\"bad\">Папка проверки не закрыта манифестом: проверка не завершилась.</li>"
            : d.Integrity.Count == 0
                ? $"<li class=\"ok\">Все файлы папки проверки совпадают с манифестом (SHA-256 манифеста {E(d.ManifestSha256 ?? "—")}).</li>"
                : $"<li class=\"bad\">Файлы папки проверки не совпадают с манифестом: {E(string.Join("; ", d.Integrity.Select(p => $"{p.Path}: {p.Problem}")))}.</li>");
        if (d.Audit is { } a)
        {
            output.Write(a.Intact
                ? $"<li class=\"ok\">Журнал аудита: цепочка хешей цела, записей {E(ReportText.N(a.Entries))}.</li>"
                : $"<li class=\"bad\">Журнал аудита нарушен на записи {a.FirstBrokenSequence}: {E(a.Problem ?? string.Empty)}.</li>");
        }

        if (d.Database is { } db)
        {
            output.Write($"<li>База клиентов {E(db.Version)} ({E(db.Origin == "embedded" ? "встроенная" : db.Origin)}): записей {db.Clients}, проверенных по исходному коду {db.VerifiedClients}, хешей {db.Hashes}.</li>");
        }

        output.Write("<li>Исследуемые данные только читались (Read-Only by Design); запись велась только в папку проверки.</li></ul>\n");

        // ----- Errors and limitations -----
        if (expert)
        {
            output.Write("<h2>Ошибки</h2>\n");
            if (d.Errors.Count == 0)
            {
                output.Write("<p>Нет.</p>\n");
            }
            else
            {
                output.Write("<table><tr><th>Модуль</th><th>Ошибка</th><th>Где</th></tr>");
                foreach (var (module, e) in d.Errors.Take(1000))
                {
                    output.Write($"<tr><td>{E(ReportText.Module(module))}</td><td>{E(e.Message)}</td><td class=\"mono\">{E(e.Location ?? string.Empty)}</td></tr>");
                }

                output.Write("</table>\n");
            }
        }

        output.Write("<h2>Ограничения</h2>\n<p class=\"small\">Что не удалось увидеть и почему. Отсутствие следа в источнике с ограничением ничего не доказывает.</p>\n");
        var limits = d.Coverage.Where(c => expert || c.Status != CollectionStatus.Collected)
            .SelectMany(c => c.Limitations.Select(l => (c.ModuleId, l)))
            .Concat(d.CorrelationLimitations.Select(l => ("correlation", l)))
            .DistinctBy(x => (x.Item1, x.l.Code))
            .ToList();
        if (limits.Count == 0)
        {
            output.Write("<p>Нет.</p>\n");
        }
        else
        {
            output.Write("<table><tr><th>Модуль</th><th>Код</th><th>Ограничение</th></tr>");
            foreach (var (module, l) in limits)
            {
                output.Write($"<tr><td>{E(module == "correlation" ? "Корреляция" : ReportText.Module(module))}</td><td>{E(l.Code)}</td><td>{E(l.Text)}</td></tr>");
            }

            output.Write("</table>\n");
        }

        if (expert)
        {
            Expert(output, d, T);
        }

        output.Write($"<h2>Об отчёте</h2>\n<p class=\"small\">Составлен по закрытой папке проверки {E(d.Folder)} без её изменения. Уровни: {E(string.Join("; ", new[] { Confidence.Low, Confidence.Medium, Confidence.High }.Select(ReportText.Level)))}. "
                     + "Правила находок и их безобидные объяснения — в документации XIN SKAN (docs/CORRELATION.md). "
                     + $"Полные данные в машиночитаемом виде — в файле {(expert ? "expert.json" : "admin.json")} рядом с этим отчётом.</p>\n");
        output.Write("</main></body></html>\n");
    }

    private static void Records(TextWriter o, RecordSection section, Func<DateTimeOffset?, string> t, bool sha, int maxRows)
    {
        if (section.Total == 0)
        {
            o.Write("<p>Нет.</p>\n");
            return;
        }

        o.Write(sha
            ? "<table><tr><th>Объект</th><th>SHA-256</th><th>Источник</th><th>Время</th></tr>"
            : "<table><tr><th>Время</th><th>Источник</th><th>Событие</th><th>Объект</th><th>Уровень</th><th>Описание</th></tr>");
        foreach (var e in section.Rows.Take(maxRows))
        {
            o.Write(sha
                ? $"<tr><td>{E(e.Target.RecordedPath ?? e.Target.FileName ?? "—")}</td><td class=\"mono\">{E(e.ObjectSha256?.Hex ?? string.Empty)}</td><td>{E(e.Source.Kind.ToString())}</td><td>{E(t(e.Timestamp?.ValueUtc))}</td></tr>"
                : $"<tr><td>{E(t(e.Timestamp?.ValueUtc))}</td><td>{E(e.Source.Kind.ToString())}</td><td>{E(ReportText.Event(e.EventType))}</td><td>{E(e.Target.RecordedPath ?? e.Target.FileName ?? "—")}</td>"
                  + $"<td>{E(ReportText.Short(e.Confidence))}</td><td>{E(e.Description)}</td></tr>");
        }

        o.Write("</table>\n");
        var shown = Math.Min(maxRows, section.Rows.Count);
        if (section.Total > shown)
        {
            o.Write($"<p class=\"small\">Показаны {shown} из {E(ReportText.N(section.Total))}; все — в expert.json.</p>\n");
        }
    }

    private static void Card(TextWriter o, Finding f, ReportData d, bool expert, Func<DateTimeOffset?, string> t)
    {
        o.Write($"<div class=\"card\"><h3><span class=\"badge {f.Confidence}\">{E(ReportText.Short(f.Confidence))}</span>{E(f.Title)}</h3>");
        o.Write($"<p>{E(f.Description)}</p><p class=\"why\"><b>Почему такой уровень:</b> {E(f.Rationale)}</p>");
        var when = f.FirstUtc == f.LastUtc ? t(f.FirstUtc) : $"{t(f.FirstUtc)} — {t(f.LastUtc)}";
        o.Write($"<p class=\"small\">Независимые источники: {E(string.Join(", ", f.IndependentFamilies))} · время: {E(when)}");
        if (f.MatchKind is { } k)
        {
            o.Write($" · {E(ReportText.Match(k))}");
        }

        o.Write($" · правило {E(f.RuleId)}</p>");
        foreach (var l in f.Limitations)
        {
            o.Write($"<p class=\"small\">Ограничение: {E(l.Text)}</p>");
        }

        var records = d.Lookup(f.Members.Select(m => m.EvidenceId));
        if (!expert)
        {
            // The main evidence: the records the finding stands on, in a few lines.
            var basis = f.Members.Where(m => m.Role == "basis" && records.ContainsKey(m.EvidenceId)).Select(m => records[m.EvidenceId]).Take(6).ToList();
            if (basis.Count > 0)
            {
                o.Write("<ul>" + string.Concat(basis.Select(e => $"<li>{E(e.Source.Kind.ToString())}: {E(ReportText.Event(e.EventType))}, {E(t(e.Timestamp?.ValueUtc))} — {E(e.Target.RecordedPath ?? e.Target.FileName ?? "—")}</li>")) + "</ul>");
            }

            o.Write("</div>\n");
            return;
        }

        o.Write("<table><tr><th>Роль</th><th>Источник</th><th>Событие и время</th><th>Объект</th><th>Запись</th></tr>");
        foreach (var m in f.Members)
        {
            if (!records.TryGetValue(m.EvidenceId, out var e))
            {
                o.Write($"<tr><td>{E(Role(m.Role))}</td><td colspan=\"4\">{E(m.EvidenceId.Value)} — запись не найдена</td></tr>");
                continue;
            }

            o.Write($"<tr><td>{E(Role(m.Role))}</td><td>{E(e.Source.Kind.ToString())}<div class=\"small\">{E(e.Locator)}</div></td><td>{E(ReportText.Event(e.EventType))}<div class=\"small\">{E(t(e.Timestamp?.ValueUtc))}</div></td>"
                    + $"<td>{E(e.Target.RecordedPath ?? e.Target.FileName ?? "—")}{(e.ObjectSha256 is { } h ? $"<div class=\"mono\">{E(h.Hex)}</div>" : string.Empty)}</td><td>{E(e.Description)}<div class=\"small\">{E(e.EvidenceId.Value)}</div></td></tr>");
        }

        o.Write("</table></div>\n");
    }

    private static void Expert(TextWriter o, ReportData d, Func<DateTimeOffset?, string> t)
    {
        o.Write("<h2>Источники сбора</h2>\n<table><tr><th>Модуль и источник</th><th>Что охвачено</th><th>Состояние</th><th>Прочитано</th><th>Период</th></tr>");
        foreach (var c in d.Coverage)
        {
            o.Write($"<tr><td>{E(ReportText.Module(c.ModuleId))}<div class=\"small\">{E(c.Source.ToString())}</div></td><td>{E(c.Scope)}</td><td>{E(ReportText.Status(c.Status))}</td>"
                    + $"<td>{E(c.ItemsRead is { } n ? ReportText.N(n) : "—")}</td><td>{E(t(c.EarliestUtc))} — {E(t(c.LatestUtc))}</td></tr>");
        }

        o.Write("</table>\n");

        o.Write($"<h2>Связанные объекты ({E(ReportText.N(d.Objects.Count))})</h2>\n<p class=\"small\">Файлы, описанные несколькими записями (одна ссылка MFT или путь).</p>\n");
        o.Write("<table><tr><th>Объект</th><th>Семейства источников</th><th>Записей</th><th>Первое и последнее время</th></tr>");
        foreach (var obj in d.Objects.OrderByDescending(x => x.SourceFamilies.Count).Take(MaxObjectRows))
        {
            o.Write($"<tr><td>{E(obj.DisplayPath ?? obj.FileName ?? "—")}{(obj.OtherPaths.Count > 0 ? $"<div class=\"small\">также: {E(string.Join("; ", obj.OtherPaths))}</div>" : string.Empty)}{(obj.Sha256 is { } h ? $"<div class=\"mono\">{E(h.Hex)}</div>" : string.Empty)}</td>"
                    + $"<td>{E(string.Join(", ", obj.SourceFamilies))}</td><td>{obj.Members.Count}</td><td>{E(t(obj.FirstUtc))} — {E(t(obj.LastUtc))}</td></tr>");
        }

        o.Write("</table>\n");
        if (d.Objects.Count > MaxObjectRows)
        {
            o.Write($"<p class=\"small\">Показаны {MaxObjectRows} объектов с наибольшим числом источников; все — в expert.json.</p>\n");
        }

        o.Write($"<h2>Все записи ({E(ReportText.N(d.EvidenceCount))})</h2>\n");
        o.Write("<table><tr><th>Время</th><th>Источник</th><th>Событие</th><th>Объект</th><th>Уровень</th><th>Описание</th></tr>");
        var shown = 0;
        foreach (var e in d.Evidence())
        {
            if (shown++ >= MaxRecordRows)
            {
                break;
            }

            o.Write($"<tr><td>{E(t(e.Timestamp?.ValueUtc))}</td><td>{E(e.Source.Kind.ToString())}</td><td>{E(ReportText.Event(e.EventType))}</td><td>{E(e.Target.RecordedPath ?? e.Target.FileName ?? "—")}</td>"
                    + $"<td>{E(ReportText.Short(e.Confidence))}</td><td>{E(e.Description)}</td></tr>");
        }

        o.Write("</table>\n");
        if (d.EvidenceCount > MaxRecordRows)
        {
            o.Write($"<p class=\"small\">Показаны первые {MaxRecordRows} записей; все {E(ReportText.N(d.EvidenceCount))} — в expert.json.</p>\n");
        }
    }

    private static string Role(string role) => role == "basis" ? "основание" : "контекст";

    private static string E(string s) => WebUtility.HtmlEncode(s);

    /// <summary>The page as a string (tests, previews).</summary>
    public static string Render(ReportData d, ReportKind kind, DateTimeOffset generatedUtc, string toolVersion)
    {
        var sb = new StringBuilder();
        using var w = new StringWriter(sb, System.Globalization.CultureInfo.InvariantCulture);
        Write(w, d, kind, generatedUtc, toolVersion);
        return sb.ToString();
    }
}
