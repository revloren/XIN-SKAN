using XINSkan.Models;
using XINSkan.Reporting.Pdf;

namespace XINSkan.Reporting;

/// <summary>
/// The printable report (TZ section 19, PDF): the same sections as the HTML page, laid out on A4 pages with the
/// font the caller supplies embedded, so Cyrillic text shows and can be searched and copied on any computer.
/// Long lists are shorter than in HTML; everything is in the JSON report.
/// </summary>
public static class PdfReport
{
    /// <summary>The expert PDF lists at most this many rows per record section and in "all records".</summary>
    public const int MaxRows = 1000;

    public static void Write(Stream output, ReportData d, ReportSections s, ReportKind kind, TrueTypeFont font, DateTimeOffset generatedUtc, string toolVersion)
    {
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(d);
        ArgumentNullException.ThrowIfNull(s);
        ArgumentNullException.ThrowIfNull(font);
        var zone = ReportText.Zone(d.Info.TimeZoneId);
        string T(DateTimeOffset? t) => ReportText.When(t, zone);
        var expert = kind == ReportKind.Expert;
        var findings = JsonReport.Ordered(d.Findings).ToList();
        var title = expert ? "Отчёт XIN SKAN для эксперта" : "Отчёт XIN SKAN для администрации";
        var pdf = new PdfDocument(font, $"{title} — {d.Info.InvestigationId.Value}", $"XIN SKAN · {(expert ? "эксперт" : "администрация")} · {d.Info.InvestigationId.Value}");

        pdf.Heading(title, 18, PdfColor.Accent);
        pdf.Paragraph($"Проверка {d.Info.InvestigationId.Value} · начата {T(d.Info.StartedUtc)} · продолжительность {ReportText.Duration(s.Duration)} · компьютер {d.Info.MachineName ?? "—"}", 9, PdfColor.Muted);
        pdf.Paragraph($"Проводил: {d.Info.Operator ?? "не указано"} · XIN SKAN {d.Info.ToolVersion} · отчёт составлен {T(generatedUtc)} версией {toolVersion}", 9, PdfColor.Muted);
        pdf.Box("Важно", ReportText.NoVerdict, PdfColor.Accent);

        pdf.Heading(expert ? "Техническое заключение" : "Итоговый аналитический статус");
        pdf.Box(s.Status.Title, s.Status.Text, s.Status.Code is "high" or "incomplete" ? PdfColor.Bad : PdfColor.Accent);
        var counts = string.Join(" · ", new[] { Confidence.High, Confidence.Medium, Confidence.Low, Confidence.Informational }
            .Select(l => $"{ReportText.Short(l)}: {findings.Count(f => f.Confidence == l)}"));
        pdf.Paragraph($"Находки — {counts}. Записей собрано: {ReportText.N(d.EvidenceCount)}.");
        var identified = findings.Where(f => f.VerifiedIdentification).GroupBy(f => f.ClientId ?? f.Title).Select(g => g.First().Title).ToList();
        pdf.Paragraph(identified.Count > 0
            ? "Опознано по проверенным признакам: " + string.Join(", ", identified) + "."
            : "Ни один файл не опознан по точному хешу или компоненту из проверенной базы.");

        if (expert)
        {
            pdf.Heading("Информация об ОС");
            pdf.Table(["Поле", "Значение"], [1, 3],
            [
                ["Компьютер", d.Info.MachineName ?? "—"],
                ["Операционная система", d.Info.OsDescription ?? "—"],
                ["Часовой пояс", d.Info.TimeZoneId ?? "—"],
                ["Начало и конец проверки", $"{T(d.Info.StartedUtc)} — {T(s.FinishedUtc)}"],
                ["Папка проверки", d.Folder],
                ["Записей по источникам", string.Join(", ", s.BySource.OrderByDescending(x => x.Value).Select(x => $"{x.Key} {ReportText.N(x.Value)}"))],
            ]);
        }

        pdf.Heading("Проверенные источники");
        pdf.Table(["Модуль", "Результат", "Записей", "Причина или ошибки"], [2, 1.6, 0.8, 3.2],
            d.Modules.Select(m =>
            {
                var errors = d.Errors.Count(e => e.ModuleId == m.ModuleId);
                return (IReadOnlyList<string>)[ReportText.Module(m.ModuleId), ReportText.State(m.State), ReportText.N(m.EvidenceCount), (m.Reason ?? string.Empty) + (errors > 0 ? $" Ошибок доступа: {errors}." : string.Empty)];
            }));
        pdf.Paragraph(d.Consents.Count == 0
            ? "Согласий владельца не давалось: сеть, история загрузок и облачные клиенты не проверялись."
            : "Согласия владельца: " + string.Join("; ", d.Consents.Select(c => $"{ReportText.Consent(c.Consent)} — {c.GrantedBy}, {T(c.GrantedUtc)}")) + ".", 9);

        if (expert)
        {
            pdf.Heading("Файловая система");
            pdf.Table(["Источник", "Что охвачено", "Состояние", "Прочитано", "Ограничения"], [1.3, 2, 1.1, 0.9, 2.7],
                d.Coverage.Where(c => c.ModuleId is "file-hunter" or "mft" or "usn" or "recycle-bin")
                    .Select(c => (IReadOnlyList<string>)[ReportText.Module(c.ModuleId), c.Scope, ReportText.Status(c.Status), c.ItemsRead is { } n ? ReportText.N(n) : "—", string.Join(" ", c.Limitations.Select(l => l.Text))]));
        }

        var matched = findings.Where(f => f.MatchKind is not null && (expert || f.Confidence != Confidence.Informational)).ToList();
        pdf.Heading(expert ? "Сопоставление сигнатур" : "Обнаруженные совпадения");
        if (matched.Count == 0)
        {
            pdf.Paragraph("Совпадений с базой клиентов нет.");
        }
        else
        {
            pdf.Table(["Уровень", "Совпадение", "Вид", "Что найдено"], [0.9, 2, 1.6, 3.5],
                matched.Select(f => (IReadOnlyList<string>)[ReportText.Short(f.Confidence), f.Title, ReportText.Match(f.MatchKind!.Value), f.Description]));
        }

        if (expert && d.Database is { } sdb)
        {
            pdf.Paragraph($"База клиентов {sdb.Version} ({(sdb.Origin == "embedded" ? "встроенная" : sdb.Origin)}), SHA-256 манифеста {sdb.ManifestSha256}; записей {sdb.Clients}, проверенных {sdb.VerifiedClients}, хешей {sdb.Hashes}."
                          + (sdb.Problems.Count > 0 ? " Замечания: " + string.Join("; ", sdb.Problems) : string.Empty), 8, PdfColor.Muted);
        }

        pdf.Heading(s.Suspicious.Title);
        pdf.Paragraph(s.Suspicious.Note, 8.5, PdfColor.Muted);
        Records(pdf, s.Suspicious, T, sha: false, expert ? MaxRows : 50);

        pdf.Heading(expert ? "Результаты корреляции" : "Основные свидетельства");
        if (expert)
        {
            pdf.Paragraph($"Связано объектов: {ReportText.N(d.Objects.Count)}; находок по правилам: "
                          + string.Join(", ", d.Findings.GroupBy(f => f.RuleId).OrderByDescending(g => g.Count()).Select(g => $"{g.Key} {g.Count()}")) + ".", 8.5, PdfColor.Muted);
        }

        var shown = findings.Where(f => f.Confidence is Confidence.High or Confidence.Medium || (expert && f.Confidence != Confidence.Inconclusive) || f.Confidence == Confidence.Low).ToList();
        if (shown.Count == 0)
        {
            pdf.Paragraph("Нет находок уровня Low и выше.");
        }

        foreach (var f in shown)
        {
            Finding(pdf, f, d, expert, T);
        }

        if (!expert && findings.Count(f => f.Confidence is Confidence.Informational or Confidence.Inconclusive) is var info and > 0)
        {
            pdf.Paragraph($"Ещё {info} справочных находок — в отчёте для эксперта.", 8.5, PdfColor.Muted);
        }

        pdf.Heading("Хронология");
        if (s.Timeline.Count == 0)
        {
            pdf.Paragraph("Нет записей со временем.");
        }
        else
        {
            pdf.Table(["Время", "Событие", "Объект", "Находка"], [1.4, 1.3, 3, 2],
                s.Timeline.Select(x => (IReadOnlyList<string>)[T(x.Record.Timestamp?.ValueUtc), $"{ReportText.Event(x.Record.EventType)} ({x.Record.Source.Kind})", x.Record.Target.RecordedPath ?? x.Record.Target.FileName ?? "—", $"{ReportText.Short(x.Finding.Confidence)}: {x.Finding.Title}"]));
        }

        if (expert)
        {
            foreach (var section in new[] { s.Execution, s.HistoryEvents, s.Network })
            {
                pdf.Heading($"{section.Title} ({ReportText.N(section.Total)})");
                pdf.Paragraph(section.Note, 8.5, PdfColor.Muted);
                Records(pdf, section, T, sha: false, MaxRows);
            }

            pdf.Heading($"SHA-256 ({ReportText.N(s.Hashed.Total)})");
            pdf.Paragraph(s.Hashed.Note, 8.5, PdfColor.Muted);
            Records(pdf, s.Hashed, T, sha: true, MaxRows);
        }

        pdf.Heading("Целостность результатов");
        if (!d.ManifestPresent)
        {
            pdf.Paragraph("Папка проверки не закрыта манифестом: проверка не завершилась.", color: PdfColor.Bad);
        }
        else if (d.Integrity.Count == 0)
        {
            pdf.Paragraph($"Все файлы папки проверки совпадают с манифестом (SHA-256 манифеста {d.ManifestSha256 ?? "—"}).", color: PdfColor.Good);
        }
        else
        {
            pdf.Paragraph("Файлы папки проверки не совпадают с манифестом: " + string.Join("; ", d.Integrity.Select(p => $"{p.Path}: {p.Problem}")) + ".", color: PdfColor.Bad);
        }

        if (d.Audit is { } a)
        {
            pdf.Paragraph(a.Intact ? $"Журнал аудита: цепочка хешей цела, записей {ReportText.N(a.Entries)}." : $"Журнал аудита нарушен на записи {a.FirstBrokenSequence}: {a.Problem}.", color: a.Intact ? PdfColor.Good : PdfColor.Bad);
        }

        pdf.Paragraph("Исследуемые данные только читались (Read-Only by Design); запись велась только в папку проверки.");

        if (expert)
        {
            pdf.Heading("Ошибки");
            if (d.Errors.Count == 0)
            {
                pdf.Paragraph("Нет.");
            }
            else
            {
                pdf.Table(["Модуль", "Ошибка", "Где"], [1.3, 3, 3], d.Errors.Take(MaxRows).Select(x => (IReadOnlyList<string>)[ReportText.Module(x.ModuleId), x.Error.Message, x.Error.Location ?? string.Empty]));
            }
        }

        pdf.Heading("Ограничения");
        pdf.Paragraph("Что не удалось увидеть и почему. Отсутствие следа в источнике с ограничением ничего не доказывает.", 8.5, PdfColor.Muted);
        var limits = d.Coverage.Where(c => expert || c.Status != CollectionStatus.Collected)
            .SelectMany(c => c.Limitations.Select(l => (Module: ReportText.Module(c.ModuleId), l)))
            .Concat(d.CorrelationLimitations.Select(l => (Module: "Корреляция", l)))
            .DistinctBy(x => (x.Module, x.l.Code))
            .ToList();
        if (limits.Count == 0)
        {
            pdf.Paragraph("Нет.");
        }
        else
        {
            pdf.Table(["Модуль", "Код", "Ограничение"], [1.3, 1.5, 4.5], limits.Select(x => (IReadOnlyList<string>)[x.Module, x.l.Code, x.l.Text]));
        }

        if (expert)
        {
            pdf.Heading($"Все записи ({ReportText.N(d.EvidenceCount)})");
            pdf.Table(["Время", "Источник", "Событие", "Объект", "Описание"], [1.3, 1.1, 1, 2.6, 2.5],
                d.Evidence().Take(MaxRows).Select(e => (IReadOnlyList<string>)[T(e.Timestamp?.ValueUtc), e.Source.Kind.ToString(), ReportText.Event(e.EventType), e.Target.RecordedPath ?? e.Target.FileName ?? "—", e.Description]));
            if (d.EvidenceCount > MaxRows)
            {
                pdf.Paragraph($"Показаны первые {MaxRows} записей; все — в expert.json.", 8.5, PdfColor.Muted);
            }
        }

        pdf.Heading("Об отчёте");
        pdf.Paragraph($"Составлен по закрытой папке проверки {d.Folder} без её изменения. Уровни: {string.Join("; ", new[] { Confidence.Low, Confidence.Medium, Confidence.High }.Select(ReportText.Level))}. "
                      + $"Полные данные — в файле {(expert ? "expert.json" : "admin.json")} рядом с этим отчётом.", 8.5, PdfColor.Muted);
        pdf.Save(output, generatedUtc);
    }

    private static void Records(PdfDocument pdf, RecordSection section, Func<DateTimeOffset?, string> t, bool sha, int maxRows)
    {
        if (section.Total == 0)
        {
            pdf.Paragraph("Нет.");
            return;
        }

        var rows = section.Rows.Take(maxRows);
        if (sha)
        {
            pdf.Table(["Объект", "SHA-256", "Источник"], [2.4, 4.4, 0.8], rows.Select(e => (IReadOnlyList<string>)[e.Target.RecordedPath ?? e.Target.FileName ?? "—", e.ObjectSha256?.Hex ?? string.Empty, e.Source.Kind.ToString()]), 6.5);
        }
        else
        {
            pdf.Table(["Время", "Источник", "Событие", "Объект", "Ур.", "Описание"], [1.3, 1.1, 1, 2.4, 0.6, 2.4],
                rows.Select(e => (IReadOnlyList<string>)[t(e.Timestamp?.ValueUtc), e.Source.Kind.ToString(), ReportText.Event(e.EventType), e.Target.RecordedPath ?? e.Target.FileName ?? "—", ReportText.Short(e.Confidence), e.Description]));
        }

        var shown = Math.Min(maxRows, section.Rows.Count);
        if (section.Total > shown)
        {
            pdf.Paragraph($"Показаны {shown} из {ReportText.N(section.Total)}; все — в expert.json.", 8.5, PdfColor.Muted);
        }
    }

    private static void Finding(PdfDocument pdf, Finding f, ReportData d, bool expert, Func<DateTimeOffset?, string> t)
    {
        var color = f.Confidence switch { Confidence.High => PdfColor.Bad, Confidence.Medium => PdfColor.Accent, _ => PdfColor.Muted };
        var when = f.FirstUtc == f.LastUtc ? t(f.FirstUtc) : $"{t(f.FirstUtc)} — {t(f.LastUtc)}";
        pdf.Box($"{ReportText.Short(f.Confidence)} · {f.Title}",
            $"{f.Description}\nПочему такой уровень: {f.Rationale}\nНезависимые источники: {string.Join(", ", f.IndependentFamilies)} · время: {when}"
            + (f.MatchKind is { } k ? $" · {ReportText.Match(k)}" : string.Empty) + $" · правило {f.RuleId}"
            + string.Concat(f.Limitations.Select(l => $"\nОграничение: {l.Text}")), color);
        var records = d.Lookup(f.Members.Select(m => m.EvidenceId));
        var members = f.Members.Where(m => records.ContainsKey(m.EvidenceId) && (expert || m.Role == "basis")).Take(expert ? 50 : 6).ToList();
        if (members.Count > 0)
        {
            pdf.Table(["Роль", "Источник", "Событие и время", "Объект"], [0.9, 1.4, 1.8, 4],
                members.Select(m =>
                {
                    var e = records[m.EvidenceId];
                    return (IReadOnlyList<string>)[m.Role == "basis" ? "основание" : "контекст", e.Source.Kind.ToString(), $"{ReportText.Event(e.EventType)}, {t(e.Timestamp?.ValueUtc)}",
                        (e.Target.RecordedPath ?? e.Target.FileName ?? "—") + (expert && e.ObjectSha256 is { } h ? $"\nSHA-256 {h.Hex}" : string.Empty)];
                }), 7.5);
        }
    }
}
