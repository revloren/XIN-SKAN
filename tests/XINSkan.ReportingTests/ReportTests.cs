using System.Text;
using System.Text.Json;
using XINSkan.Core.Pipeline;
using XINSkan.Models;
using XINSkan.Reporting;
using XINSkan.Security;

namespace XINSkan.ReportingTests;

/// <summary>An investigation with one finding of every level, a hostile file name and many records.</summary>
internal static class Sample
{
    public static readonly DateTimeOffset T0 = new(2026, 11, 8, 18, 0, 0, TimeSpan.Zero);
    public static readonly Ulid Inv = Ulid.NewUlid(T0);

    public static Evidence Record(int i, string? path = null, string description = "запись") => new()
    {
        EvidenceId = Ulid.NewUlid(T0.AddMilliseconds(i)),
        InvestigationId = Inv,
        ModuleId = "file-hunter",
        Source = new SourceRef(EvidenceSourceKind.FileSystem, @"C:\Users\p", "xinskan-files", "1"),
        Locator = $"entry {i}",
        EventType = EvidenceEventType.Existed,
        Timestamp = new EvidenceTimestamp(T0.AddMinutes(i), "FileSystem.LastWrite", TimestampPrecision.HundredNanoseconds),
        Target = new ObjectRef { RecordedPath = path ?? $@"C:\Users\p\file-{i}.jar", FileName = Path.GetFileName(path ?? $"file-{i}.jar") },
        Confidence = Confidence.Informational,
        Rationale = "существует",
        CollectionStatus = CollectionStatus.Collected,
        Description = description,
        Attributes = new Dictionary<string, string> { ["Mod.Id"] = "wurst" },
        CollectedAtUtc = T0,
    };

    public static Finding Finding(string rule, Confidence c, string title, params Evidence[] basis) => new()
    {
        FindingId = Ulid.NewUlid(T0.AddSeconds(basis.Length + (int)c)),
        InvestigationId = Inv,
        RuleId = rule,
        Confidence = c,
        Title = title,
        Description = "описание " + title,
        Rationale = "обоснование " + title,
        FirstUtc = T0,
        LastUtc = T0.AddHours(1),
        IndependentFamilies = c == Confidence.High ? ["files", "prefetch", "usn"] : ["files"],
        VerifiedIdentification = c == Confidence.High,
        ClientId = c == Confidence.High ? "wurst" : null,
        MatchKind = c == Confidence.High ? SignatureMatchKind.VerifiedComponentMatch : null,
        Members = [.. basis.Select(b => new FindingMember(b.EvidenceId, "basis"))],
    };

    public static ReportData Data(int records = 30, bool closed = true)
    {
        var hostile = Record(1, @"C:\Users\p\<script>alert(1)</script>.jar", "<img src=x onerror=alert(2)>");
        var all = Enumerable.Range(2, records - 1).Select(i => Record(i)).Prepend(hostile).ToList();
        all[7] = all[7] with
        {
            Source = new SourceRef(EvidenceSourceKind.Network, "network-tables", "xinskan-network", "1"),
            EventType = EvidenceEventType.Executed,
            Target = new ObjectRef { RecordedPath = @"C:\Users\p\Downloads\injector.exe", FileName = "injector.exe" },
            Confidence = Confidence.Low,
            Attributes = new Dictionary<string, string> { ["Net.Kind"] = "application", ["Net.Suspicion"] = "нет цифровой подписи; необычные удалённые порты: 7777" },
        };
        all[8] = all[8] with
        {
            Source = new SourceRef(EvidenceSourceKind.Prefetch, @"C:\Windows\Prefetch\JAVAW.EXE-1.pf", "xinskan-prefetch", "1"),
            EventType = EvidenceEventType.Loaded,
            ObjectSha256 = Sha256Hash.FromBytes(System.Security.Cryptography.SHA256.HashData([1, 2, 3])),
        };
        all[9] = all[9] with { Source = new SourceRef(EvidenceSourceKind.UsnJournal, @"\\.\C:\$Extend\$UsnJrnl:$J", "xinskan-usn", "1"), EventType = EvidenceEventType.Deleted };
        var byId = all.ToDictionary(e => e.EvidenceId);
        return new ReportData
        {
            Info = new InvestigationInfo { InvestigationId = Inv, StartedUtc = T0, ToolVersion = "1.0-test", Operator = "Модератор", MachineName = "PC-PLAYER", OsDescription = "Windows 11", TimeZoneId = "UTC" },
            Folder = @"D:\XINSKAN\XINSKAN-20261108-180000-" + Inv.Value,
            ManifestPresent = closed,
            ManifestSha256 = closed ? new string('a', 64) : null,
            Audit = new AuditVerification(true, 321, null, null),
            Consents = [new ConsentEntry("NetworkMonitoring", "Владелец ПК", T0)],
            Modules =
            [
                new ModuleResult { ModuleId = "file-hunter", State = ModuleState.Completed, EvidenceCount = records, StartedUtc = T0, FinishedUtc = T0.AddMinutes(3) },
                new ModuleResult { ModuleId = "mft", State = ModuleState.Skipped, Reason = "Нет прав администратора." },
                new ModuleResult { ModuleId = "prefetch", State = ModuleState.CompletedWithErrors, EvidenceCount = 3, FinishedUtc = T0.AddMinutes(4).AddSeconds(30) },
            ],
            Errors = [("prefetch", new ModuleError("Файл занят", "IOException", @"C:\Windows\Prefetch\X.pf"))],
            Coverage =
            [
                new SourceCoverage { InvestigationId = Inv, ModuleId = "file-hunter", Source = EvidenceSourceKind.FileSystem, Scope = "профили", Status = CollectionStatus.Collected, ItemsRead = records, Limitations = [new Limitation("FH.TIMES", "Времена файлов можно изменить.")] },
                new SourceCoverage { InvestigationId = Inv, ModuleId = "mft", Source = EvidenceSourceKind.Mft, Scope = "C:", Status = CollectionStatus.Skipped, Limitations = [new Limitation("MFT.NO_ADMIN", "Без прав администратора MFT не читается.")] },
            ],
            Findings =
            [
                Finding("SIGNATURE_MATCH", Confidence.Low, "Name Match: Vape", all[3]),
                Finding("KNOWN_CLIENT_ACTIVITY", Confidence.High, "Опознанный клиент Wurst: следы использования", all[0], all[1], all[2]),
                Finding("SIGNATURE_MATCH", Confidence.Informational, "Name Match: FLauncher", all[4]),
                Finding("TIMESTOMP_CONFIRMED", Confidence.Medium, "Время файла установлено программно", all[5], all[6]),
            ],
            Objects = [new CorrelatedObject { ObjectId = Ulid.NewUlid(T0), InvestigationId = Inv, DisplayPath = @"C:\Users\p\file-2.jar", SourceFamilies = ["files", "usn"], Members = [new ObjectMember(all[1].EvidenceId, LinkKind.Path)] }],
            CorrelationRan = true,
            Database = new SignatureDatabaseInfo("2026.11.10.4", "embedded", new string('b', 64), null, 107, 9, 57, []),
            EvidenceCount = all.Count,
            Evidence = () => all,
            Lookup = ids => ids.Where(byId.ContainsKey).Distinct().ToDictionary(id => id, id => byId[id]),
        };
    }
}

public sealed class HtmlReportTests
{
    private static string Render(ReportKind kind, ReportData? d = null) => HtmlReport.Render(d ?? Sample.Data(), kind, Sample.T0.AddDays(1), "1.0-test");

    [Fact]
    public void The_administration_report_says_what_was_found_how_sure_and_that_it_is_no_verdict()
    {
        var html = Render(ReportKind.Administration);
        Assert.StartsWith("<!DOCTYPE html>", html, StringComparison.Ordinal);
        Assert.Contains("отчёт для администрации", html, StringComparison.Ordinal);
        Assert.Contains("не выносит решения о нарушении", html, StringComparison.Ordinal);
        Assert.Contains("Опознано по проверенным признакам:</b> Опознанный клиент Wurst", html, StringComparison.Ordinal);

        // TZ section 19: duration, checked sources, matches, suspicious applications, main evidence, timeline, status.
        Assert.Contains("продолжительность 4 мин 30 с", html, StringComparison.Ordinal);
        Assert.Contains("Итоговый аналитический статус", html, StringComparison.Ordinal);
        Assert.Contains("Есть подтверждённые следы известного клиента", html, StringComparison.Ordinal);
        Assert.Contains("Проверенные источники", html, StringComparison.Ordinal);
        Assert.Contains("<h2>Обнаруженные совпадения</h2>", html, StringComparison.Ordinal);
        Assert.Contains("Verified Component Match", html, StringComparison.Ordinal);
        Assert.Contains("Подозрительные приложения и загрузки", html, StringComparison.Ordinal);
        Assert.Contains("injector.exe", html, StringComparison.Ordinal);
        Assert.Contains("<h2>Основные свидетельства</h2>", html, StringComparison.Ordinal);
        Assert.Contains("<li>FileSystem: существует", html, StringComparison.Ordinal); // basis records of a strong finding
        Assert.Contains("<h2>Хронология</h2>", html, StringComparison.Ordinal);

        // Strongest first: High before Medium, Low in the table, Informational only counted.
        var high = html.IndexOf("Опознанный клиент Wurst: следы", StringComparison.Ordinal);
        var medium = html.IndexOf("Время файла установлено программно", StringComparison.Ordinal);
        var low = html.IndexOf("Name Match: Vape", StringComparison.Ordinal);
        Assert.True(high > 0 && high < medium && medium < low);
        Assert.DoesNotContain("Name Match: FLauncher", html, StringComparison.Ordinal);
        Assert.Contains("Ещё 1 справочных находок", html, StringComparison.Ordinal);
        Assert.Contains("обоснование Время файла установлено программно", html, StringComparison.Ordinal);

        // What was checked, consents, integrity, limits of what was not fully read.
        Assert.Contains("MFT — записи файловой системы</td><td>пропущен", html, StringComparison.Ordinal);
        Assert.Contains("Нет прав администратора.", html, StringComparison.Ordinal);
        Assert.Contains("Ошибок доступа: 1.", html, StringComparison.Ordinal);
        Assert.Contains("наблюдение за сетевыми соединениями — Владелец ПК", html, StringComparison.Ordinal);
        Assert.Contains("совпадают с манифестом", html, StringComparison.Ordinal);
        Assert.Contains("цепочка хешей цела, записей 321", html, StringComparison.Ordinal);
        Assert.Contains("База клиентов 2026.11.10.4 (встроенная)", html, StringComparison.Ordinal);
        Assert.Contains("MFT.NO_ADMIN", html, StringComparison.Ordinal);
        Assert.DoesNotContain("FH.TIMES", html, StringComparison.Ordinal); // a fully read source: in the expert report
        Assert.DoesNotContain("Все записи", html, StringComparison.Ordinal);
    }

    [Fact]
    public void The_expert_report_adds_the_records_behind_each_finding_sources_objects_and_records()
    {
        var html = Render(ReportKind.Expert);
        Assert.Contains("отчёт для эксперта", html, StringComparison.Ordinal);
        Assert.Contains("<th>Роль</th>", html, StringComparison.Ordinal);
        Assert.Contains("основание", html, StringComparison.Ordinal);
        Assert.Contains("Name Match: FLauncher", html, StringComparison.Ordinal); // informational findings too
        Assert.Contains("FH.TIMES", html, StringComparison.Ordinal);
        Assert.Contains("<h2>Источники сбора</h2>", html, StringComparison.Ordinal);
        Assert.Contains("<h2>Ошибки</h2>", html, StringComparison.Ordinal);

        // TZ section 19, expert: OS, file system, every category of records, SHA-256, signatures, correlation, conclusion.
        Assert.Contains("<h2>Информация об ОС</h2>", html, StringComparison.Ordinal);
        Assert.Contains("<h2>Файловая система</h2>", html, StringComparison.Ordinal);
        Assert.Contains("<h2>Свидетельства запуска (2)</h2>", html, StringComparison.Ordinal);
        Assert.Contains("<h2>Исторические события (1)</h2>", html, StringComparison.Ordinal);
        Assert.Contains("<h2>Сетевые события (1)</h2>", html, StringComparison.Ordinal);
        Assert.Contains("<h2>SHA-256 (1)</h2>", html, StringComparison.Ordinal);
        Assert.Contains("039058c6f2c0cb492c533b0a4d14ef77cc0f78abccced5287d84a1a2011cfb81", html, StringComparison.Ordinal);
        Assert.Contains("<h2>Сопоставление сигнатур</h2>", html, StringComparison.Ordinal);
        Assert.Contains("<h2>Результаты корреляции</h2>", html, StringComparison.Ordinal);
        Assert.Contains("<h2>Техническое заключение</h2>", html, StringComparison.Ordinal);
        Assert.Contains("Файл занят", html, StringComparison.Ordinal);
        Assert.Contains("Связанные объекты (1)", html, StringComparison.Ordinal);
        Assert.Contains("Все записи (30)", html, StringComparison.Ordinal);
        Assert.Contains("Verified Component Match", html, StringComparison.Ordinal);
    }

    [Fact]
    public void Text_from_the_investigated_computer_is_never_markup()
    {
        foreach (var kind in new[] { ReportKind.Administration, ReportKind.Expert })
        {
            var html = Render(kind);
            Assert.DoesNotContain("<script>", html, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("<img", html, StringComparison.OrdinalIgnoreCase);
        }

        Assert.Contains("&lt;script&gt;alert(1)&lt;/script&gt;.jar", Render(ReportKind.Expert), StringComparison.Ordinal);
    }

    [Fact]
    public void Large_investigations_are_cut_in_the_page_and_said_so()
    {
        var html = Render(ReportKind.Expert, Sample.Data(HtmlReport.MaxRecordRows + 25));
        Assert.Contains($"Показаны первые {HtmlReport.MaxRecordRows} записей", html, StringComparison.Ordinal);
        Assert.DoesNotContain($"file-{HtmlReport.MaxRecordRows + 20}.jar", html, StringComparison.Ordinal);
    }

    [Fact]
    public void An_unclosed_folder_and_a_run_without_correlation_are_reported_as_such()
    {
        var html = Render(ReportKind.Administration, Sample.Data(closed: false) with { CorrelationRan = false, Findings = [] });
        Assert.Contains("не закрыта манифестом", html, StringComparison.Ordinal);
        Assert.Contains("Проверка не завершена", html, StringComparison.Ordinal);
        Assert.Contains("Ни один файл не опознан", html, StringComparison.Ordinal);
    }
}

public sealed class StatusTests
{
    [Fact]
    public void The_status_follows_the_strongest_finding_and_how_complete_the_run_was()
    {
        var d = Sample.Data();
        Assert.Equal("high", ReportSections.StatusOf(d).Code);
        Assert.Equal("medium", ReportSections.StatusOf(d with { Findings = [.. d.Findings.Where(f => f.Confidence != Confidence.High)] }).Code);
        Assert.Equal("low", ReportSections.StatusOf(d with { Findings = [.. d.Findings.Where(f => f.Confidence is Confidence.Low or Confidence.Informational)] }).Code);
        var none = ReportSections.StatusOf(d with { Findings = [] });
        Assert.Equal("none", none.Code);
        Assert.Contains("не доказывает отсутствие читов", none.Text, StringComparison.Ordinal);
        Assert.Contains("Модулей не выполнено полностью: 1", none.Text, StringComparison.Ordinal);
        Assert.Equal("incomplete", ReportSections.StatusOf(d with { CorrelationRan = false }).Code);
        Assert.Contains("целостность папки проверки нарушена", ReportSections.StatusOf(d with { Audit = new AuditVerification(false, 5, 3, "x") }).Text, StringComparison.Ordinal);
        Assert.Contains("решение о нарушении принимает человек", ReportSections.StatusOf(d).Text, StringComparison.Ordinal);
    }

    [Fact]
    public void The_timeline_is_the_records_behind_findings_in_time_order()
    {
        var s = ReportSections.Build(Sample.Data());
        Assert.Equal(TimeSpan.FromSeconds(270), s.Duration);
        Assert.NotEmpty(s.Timeline);
        Assert.Equal(s.Timeline.OrderBy(x => x.Record.Timestamp!.ValueUtc).Select(x => x.Record.EvidenceId), s.Timeline.Select(x => x.Record.EvidenceId));
        Assert.DoesNotContain(s.Timeline, x => x.Finding.Confidence == Confidence.Informational);
        Assert.Equal(1, s.Suspicious.Total);
        Assert.Equal(2, s.Execution.Total);
    }
}

public sealed class JsonReportTests
{
    private static JsonDocument Write(ReportKind kind)
    {
        using var ms = new MemoryStream();
        JsonReport.Write(ms, Sample.Data(), kind, Sample.T0.AddDays(1), "1.0-test");
        return JsonDocument.Parse(ms.ToArray());
    }

    [Fact]
    public void Both_kinds_are_complete_machine_readable_reports()
    {
        using var admin = Write(ReportKind.Administration);
        var a = admin.RootElement;
        Assert.Equal("xinskan-report", a.GetProperty("format").GetString());
        Assert.Equal("administration", a.GetProperty("kind").GetString());
        Assert.Equal(Sample.Inv.Value, a.GetProperty("investigation").GetProperty("id").GetString());
        Assert.True(a.GetProperty("integrity").GetProperty("manifestVerified").GetBoolean());
        Assert.Equal(new[] { "High", "Medium", "Low", "Informational" }, a.GetProperty("findings").EnumerateArray().Select(f => f.GetProperty("confidence").GetString()));
        Assert.Equal(3, a.GetProperty("findings")[0].GetProperty("members").GetArrayLength());
        Assert.Equal("Skipped", a.GetProperty("modules")[1].GetProperty("state").GetString());
        Assert.Equal("Файл занят", a.GetProperty("modules")[2].GetProperty("errors")[0].GetProperty("message").GetString());
        Assert.Equal("NetworkMonitoring", a.GetProperty("consents")[0].GetProperty("consent").GetString());
        Assert.Equal("MFT.NO_ADMIN", a.GetProperty("coverage")[1].GetProperty("limitations")[0].GetProperty("code").GetString());
        Assert.False(a.TryGetProperty("evidence", out _)); // records only in the expert report
        Assert.Equal("high", a.GetProperty("status").GetProperty("code").GetString());
        Assert.Equal(270, a.GetProperty("investigation").GetProperty("durationSeconds").GetDouble());
        Assert.NotEqual(0, a.GetProperty("timeline").GetArrayLength());
        Assert.Contains("7777", a.GetProperty("suspicious")[0].GetProperty("reasons").GetString(), StringComparison.Ordinal);
        Assert.Equal(1, a.GetProperty("sections").GetProperty("network").GetInt64());

        using var expert = Write(ReportKind.Expert);
        var x = expert.RootElement;
        Assert.Equal(30, x.GetProperty("evidence").GetArrayLength());
        Assert.Equal(1, x.GetProperty("objects").GetArrayLength());
        var first = x.GetProperty("evidence")[0];
        Assert.Equal(@"C:\Users\p\<script>alert(1)</script>.jar", first.GetProperty("path").GetString()); // data stays data
        Assert.Equal("wurst", first.GetProperty("attributes").GetProperty("Mod.Id").GetString());
    }
}

public sealed class ReportWriterTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "xinskan-reports-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_root))
        {
            foreach (var f in Directory.EnumerateFiles(_root, "*", SearchOption.AllDirectories))
            {
                File.SetAttributes(f, FileAttributes.Normal);
            }

            Directory.Delete(_root, recursive: true);
        }
    }

    [FontFact]
    public void Each_run_writes_a_new_closed_folder_and_never_overwrites_an_earlier_one()
    {
        var options = new ReportOptions { PdfFont = TestFont.Bytes() };
        var first = ReportWriter.Write(_root, Sample.Data(), TimeProvider.System, "1.0-test", options);
        var second = ReportWriter.Write(_root, Sample.Data(), TimeProvider.System, "1.0-test", options);
        Assert.NotEqual(first.Folder, second.Folder);
        foreach (var o in new[] { first, second })
        {
            Assert.Equal(ReportWriter.FileNames.Order(), Directory.GetFiles(o.Folder).Select(Path.GetFileName).Where(n => n != IntegrityManifest.DefaultName).Order());
            Assert.Empty(IntegrityManifest.Verify(o.Folder));
            Assert.All(o.Files, f => Assert.True(File.GetAttributes(f).HasFlag(FileAttributes.ReadOnly)));
            Assert.StartsWith("REPORT-", Path.GetFileName(o.Folder), StringComparison.Ordinal);
            Assert.Contains(Sample.Inv.Value, Path.GetFileName(o.Folder), StringComparison.Ordinal);
        }

        var html = File.ReadAllText(Path.Combine(first.Folder, "admin.html"), Encoding.UTF8);
        Assert.Contains("отчёт для администрации", html, StringComparison.Ordinal);
        using var json = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(first.Folder, "expert.json")));
        Assert.Equal("expert", json.RootElement.GetProperty("kind").GetString());
    }

    [Fact]
    public void Without_a_font_there_is_no_pdf_and_the_report_says_why()
    {
        var o = ReportWriter.Write(_root, Sample.Data(), TimeProvider.System, "1.0-test");
        Assert.Equal(new[] { "admin.html", "admin.json", "expert.html", "expert.json" }, Directory.GetFiles(o.Folder).Select(Path.GetFileName).Where(n => n != IntegrityManifest.DefaultName).Order());
        Assert.Contains(o.Notes, n => n.StartsWith("PDF не составлен", StringComparison.Ordinal));
        Assert.Contains(o.Notes, n => n.StartsWith("Архив материалов не составлялся", StringComparison.Ordinal));
    }

    [Fact]
    public void A_font_that_may_not_be_embedded_is_refused_with_a_note()
    {
        var o = ReportWriter.Write(_root, Sample.Data(), TimeProvider.System, "1.0-test", new ReportOptions { PdfFont = [0x4F, 0x54, 0x54, 0x4F, 0, 0, 0, 0, 0, 0, 0, 0] });
        Assert.DoesNotContain(o.Files, f => f.EndsWith(".pdf", StringComparison.Ordinal));
        Assert.Contains(o.Notes, n => n.Contains("CFF", StringComparison.Ordinal));
    }

    [Fact]
    public void Materials_are_archived_only_with_the_owners_consent_and_checked_against_the_manifest()
    {
        // A closed investigation folder: database, audit log and a manifest listing both.
        var inv = Path.Combine(_root, "INV");
        Directory.CreateDirectory(inv);
        var db = Encoding.UTF8.GetBytes("database bytes");
        var audit = Encoding.UTF8.GetBytes("{\"seq\":1}\n");
        File.WriteAllBytes(Path.Combine(inv, "evidence.db"), db);
        File.WriteAllBytes(Path.Combine(inv, "audit.jsonl"), audit);
        string H(byte[] b) => Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(b));
        File.WriteAllText(Path.Combine(inv, IntegrityManifest.DefaultName),
            $$"""{"createdUtc":"2026-11-08T18:00:00Z","files":[{"path":"evidence.db","size":{{db.Length}},"sha256":"{{H(db)}}"},{"path":"audit.jsonl","size":{{audit.Length}},"sha256":"{{H(audit)}}"}]}""");
        var before = Directory.GetFiles(inv).ToDictionary(f => f, File.ReadAllBytes);
        var opened = new List<string>();
        Stream Open(string path)
        {
            opened.Add(path);
            return new MemoryStream(File.ReadAllBytes(path), writable: false);
        }

        var options = new ReportOptions { OpenInvestigationFile = Open };
        var withoutConsent = ReportWriter.Write(_root, Sample.Data() with { Folder = inv }, TimeProvider.System, "1.0-test", options);
        Assert.False(File.Exists(Path.Combine(withoutConsent.Folder, ReportWriter.ArchiveName)));
        Assert.Empty(opened);

        var consented = Sample.Data() with { Folder = inv, Consents = [.. Sample.Data().Consents, new ConsentEntry("EvidenceArchive", "Владелец ПК", Sample.T0)] };
        var o = ReportWriter.Write(_root, consented, TimeProvider.System, "1.0-test", options);
        var zipPath = Path.Combine(o.Folder, ReportWriter.ArchiveName);
        Assert.Contains(zipPath, o.Files);
        Assert.Empty(IntegrityManifest.Verify(o.Folder)); // the archive is covered by the report manifest
        using (var zip = System.IO.Compression.ZipFile.OpenRead(zipPath))
        {
            Assert.Equal(new[] { "audit.jsonl", "evidence.db", IntegrityManifest.DefaultName }, zip.Entries.Select(e => e.FullName).Order());
            using var r = new StreamReader(zip.GetEntry("evidence.db")!.Open());
            Assert.Equal("database bytes", r.ReadToEnd());
        }

        Assert.DoesNotContain(o.Notes, n => n.Contains("не совпадает", StringComparison.Ordinal));
        Assert.All(opened, p => Assert.StartsWith(inv, p, StringComparison.Ordinal)); // only the investigation folder is read
        Assert.Equal(before.Keys.Order(), Directory.GetFiles(inv).Order());
        Assert.All(before, kv => Assert.Equal(kv.Value, File.ReadAllBytes(kv.Key))); // and it is not changed

        // A file that no longer matches the manifest is still packed, and the report says so.
        File.WriteAllBytes(Path.Combine(inv, "evidence.db"), Encoding.UTF8.GetBytes("changed"));
        var tampered = ReportWriter.Write(_root, consented, TimeProvider.System, "1.0-test", options);
        Assert.Contains(tampered.Notes, n => n.Contains("evidence.db не совпадает с манифестом", StringComparison.Ordinal));
    }
}
