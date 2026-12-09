using System.Globalization;
using System.Text.Encodings.Web;
using System.Text.Json;
using XINSkan.Models;

namespace XINSkan.Reporting;

/// <summary>
/// The machine-readable report. Both kinds carry the investigation, integrity, modules, consents, coverage with its
/// limitations, findings and the signature database; the expert kind adds every correlated object and every record.
/// Written with a streaming writer, so a large investigation does not need to fit in memory.
/// </summary>
public static class JsonReport
{
    public const string Format = "xinskan-report";
    public const int FormatVersion = 1;

    public static void Write(Stream output, ReportData d, ReportKind kind, DateTimeOffset generatedUtc, string toolVersion) =>
        Write(output, d, ReportSections.Build(d), kind, generatedUtc, toolVersion);

    public static void Write(Stream output, ReportData d, ReportSections sections, ReportKind kind, DateTimeOffset generatedUtc, string toolVersion)
    {
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(d);
        ArgumentNullException.ThrowIfNull(sections);
        using var w = new Utf8JsonWriter(output, new JsonWriterOptions { Indented = true, Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping });
        w.WriteStartObject();
        w.WriteString("format", Format);
        w.WriteNumber("formatVersion", FormatVersion);
        w.WriteString("kind", kind == ReportKind.Expert ? "expert" : "administration");
        w.WriteString("generatedUtc", generatedUtc.UtcDateTime.ToString("O", CultureInfo.InvariantCulture));
        w.WriteString("tool", toolVersion);
        w.WriteString("notice", ReportText.NoVerdict);
        w.WriteStartObject("status");
        w.WriteString("code", sections.Status.Code);
        w.WriteString("title", sections.Status.Title);
        w.WriteString("text", sections.Status.Text);
        w.WriteEndObject();

        w.WriteStartObject("investigation");
        w.WriteString("id", d.Info.InvestigationId.Value);
        w.WriteString("startedUtc", d.Info.StartedUtc.UtcDateTime.ToString("O", CultureInfo.InvariantCulture));
        Str(w, "toolVersion", d.Info.ToolVersion);
        Str(w, "operator", d.Info.Operator);
        Str(w, "machine", d.Info.MachineName);
        Str(w, "os", d.Info.OsDescription);
        Str(w, "timeZone", d.Info.TimeZoneId);
        w.WriteString("folder", d.Folder);
        w.WriteNumber("records", d.EvidenceCount);
        Time(w, "finishedUtc", sections.FinishedUtc);
        if (sections.Duration is { } duration)
        {
            w.WriteNumber("durationSeconds", Math.Round(duration.TotalSeconds, 1));
        }

        w.WriteEndObject();

        w.WriteStartObject("integrity");
        w.WriteBoolean("manifestPresent", d.ManifestPresent);
        Str(w, "manifestSha256", d.ManifestSha256);
        w.WriteBoolean("manifestVerified", d.ManifestPresent && d.Integrity.Count == 0);
        w.WriteStartArray("problems");
        foreach (var p in d.Integrity)
        {
            w.WriteStartObject();
            w.WriteString("path", p.Path);
            w.WriteString("problem", p.Problem);
            w.WriteEndObject();
        }

        w.WriteEndArray();
        if (d.Audit is { } a)
        {
            w.WriteStartObject("auditLog");
            w.WriteBoolean("intact", a.Intact);
            w.WriteNumber("entries", a.Entries);
            if (a.FirstBrokenSequence is { } b)
            {
                w.WriteNumber("firstBrokenEntry", b);
            }

            Str(w, "problem", a.Problem);
            w.WriteEndObject();
        }

        w.WriteEndObject();

        w.WriteStartArray("consents");
        foreach (var c in d.Consents)
        {
            w.WriteStartObject();
            w.WriteString("consent", c.Consent);
            w.WriteString("grantedBy", c.GrantedBy);
            w.WriteString("grantedUtc", c.GrantedUtc.UtcDateTime.ToString("O", CultureInfo.InvariantCulture));
            w.WriteEndObject();
        }

        w.WriteEndArray();

        w.WriteStartArray("modules");
        foreach (var m in d.Modules)
        {
            w.WriteStartObject();
            w.WriteString("id", m.ModuleId);
            w.WriteString("state", m.State.ToString());
            w.WriteNumber("records", m.EvidenceCount);
            Str(w, "reason", m.Reason);
            Time(w, "startedUtc", m.StartedUtc);
            Time(w, "finishedUtc", m.FinishedUtc);
            w.WriteStartArray("errors");
            foreach (var (_, e) in d.Errors.Where(e => e.ModuleId == m.ModuleId))
            {
                w.WriteStartObject();
                w.WriteString("message", e.Message);
                Str(w, "type", e.ExceptionType);
                Str(w, "location", e.Location);
                w.WriteEndObject();
            }

            w.WriteEndArray();
            w.WriteEndObject();
        }

        w.WriteEndArray();

        w.WriteStartArray("coverage");
        foreach (var c in d.Coverage)
        {
            w.WriteStartObject();
            w.WriteString("module", c.ModuleId);
            w.WriteString("source", c.Source.ToString());
            w.WriteString("scope", c.Scope);
            w.WriteString("status", c.Status.ToString());
            if (c.ItemsRead is { } items)
            {
                w.WriteNumber("itemsRead", items);
            }

            Time(w, "earliestUtc", c.EarliestUtc);
            Time(w, "latestUtc", c.LatestUtc);
            Limitations(w, c.Limitations);
            w.WriteEndObject();
        }

        w.WriteEndArray();

        w.WriteStartObject("correlation");
        w.WriteBoolean("ran", d.CorrelationRan);
        Limitations(w, d.CorrelationLimitations);
        w.WriteEndObject();

        if (d.Database is { } db)
        {
            w.WriteStartObject("signatureDatabase");
            w.WriteString("version", db.Version);
            w.WriteString("origin", db.Origin);
            w.WriteString("manifestSha256", db.ManifestSha256);
            Str(w, "keyId", db.KeyId);
            w.WriteNumber("clients", db.Clients);
            w.WriteNumber("verifiedClients", db.VerifiedClients);
            w.WriteNumber("hashes", db.Hashes);
            w.WriteStartArray("problems");
            foreach (var p in db.Problems)
            {
                w.WriteStringValue(p);
            }

            w.WriteEndArray();
            w.WriteEndObject();
        }

        w.WriteStartArray("findings");
        foreach (var f in Ordered(d.Findings))
        {
            w.WriteStartObject();
            w.WriteString("id", f.FindingId.Value);
            w.WriteString("rule", f.RuleId);
            w.WriteString("confidence", f.Confidence.ToString());
            w.WriteString("title", f.Title);
            w.WriteString("description", f.Description);
            w.WriteString("rationale", f.Rationale);
            Time(w, "firstUtc", f.FirstUtc);
            Time(w, "lastUtc", f.LastUtc);
            if (f.ObjectId is { } o)
            {
                w.WriteString("object", o.Value);
            }

            w.WriteBoolean("verifiedIdentification", f.VerifiedIdentification);
            if (f.MatchKind is { } k)
            {
                w.WriteString("matchKind", k.ToString());
            }

            Str(w, "clientId", f.ClientId);
            w.WriteStartArray("independentFamilies");
            foreach (var fam in f.IndependentFamilies)
            {
                w.WriteStringValue(fam);
            }

            w.WriteEndArray();
            w.WriteStartArray("members");
            foreach (var m in f.Members)
            {
                w.WriteStartObject();
                w.WriteString("evidence", m.EvidenceId.Value);
                w.WriteString("role", m.Role);
                w.WriteEndObject();
            }

            w.WriteEndArray();
            Limitations(w, f.Limitations);
            w.WriteEndObject();
        }

        w.WriteEndArray();

        w.WriteStartArray("timeline");
        foreach (var (e, f) in sections.Timeline)
        {
            w.WriteStartObject();
            w.WriteString("timeUtc", e.Timestamp!.ValueUtc.UtcDateTime.ToString("O", CultureInfo.InvariantCulture));
            w.WriteString("evidence", e.EvidenceId.Value);
            w.WriteString("event", e.EventType.ToString());
            w.WriteString("source", e.Source.Kind.ToString());
            Str(w, "path", e.Target.RecordedPath ?? e.Target.FileName);
            w.WriteString("finding", f.FindingId.Value);
            w.WriteString("confidence", f.Confidence.ToString());
            w.WriteEndObject();
        }

        w.WriteEndArray();

        w.WriteStartArray("suspicious");
        foreach (var e in sections.Suspicious.Rows)
        {
            w.WriteStartObject();
            w.WriteString("evidence", e.EvidenceId.Value);
            Str(w, "path", e.Target.RecordedPath ?? e.Target.FileName);
            w.WriteString("confidence", e.Confidence.ToString());
            Str(w, "reasons", e.Attributes.GetValueOrDefault("Net.Suspicion") ?? e.Attributes.GetValueOrDefault("Download.Danger"));
            w.WriteEndObject();
        }

        w.WriteEndArray();

        w.WriteStartObject("sections");
        foreach (var (name, section) in new[] { ("suspicious", sections.Suspicious), ("execution", sections.Execution), ("history", sections.HistoryEvents), ("network", sections.Network), ("sha256", sections.Hashed) })
        {
            w.WriteNumber(name, section.Total);
        }

        w.WriteEndObject();

        if (kind == ReportKind.Expert)
        {
            w.WriteStartObject("recordsBySource");
            foreach (var (k, v) in sections.BySource.OrderBy(x => x.Key.ToString(), StringComparer.Ordinal))
            {
                w.WriteNumber(k.ToString(), v);
            }

            w.WriteEndObject();

            w.WriteStartArray("objects");
            foreach (var o in d.Objects)
            {
                w.WriteStartObject();
                w.WriteString("id", o.ObjectId.Value);
                Str(w, "path", o.DisplayPath);
                Str(w, "fileName", o.FileName);
                Str(w, "volume", o.Volume);
                if (o.MftEntry is { } e)
                {
                    w.WriteNumber("mftEntry", e);
                }

                if (o.MftSequence is { } s)
                {
                    w.WriteNumber("mftSequence", s);
                }

                Str(w, "sha256", o.Sha256?.Hex);
                Time(w, "firstUtc", o.FirstUtc);
                Time(w, "lastUtc", o.LastUtc);
                w.WriteStartArray("sourceFamilies");
                foreach (var fam in o.SourceFamilies)
                {
                    w.WriteStringValue(fam);
                }

                w.WriteEndArray();
                w.WriteStartArray("members");
                foreach (var m in o.Members)
                {
                    w.WriteStringValue(m.EvidenceId.Value);
                }

                w.WriteEndArray();
                w.WriteEndObject();
            }

            w.WriteEndArray();

            w.WriteStartArray("evidence");
            var n = 0;
            foreach (var e in d.Evidence())
            {
                WriteEvidence(w, e);
                if (++n % 2000 == 0)
                {
                    w.Flush();
                }
            }

            w.WriteEndArray();
        }

        w.WriteEndObject();
        w.Flush();
    }

    internal static void WriteEvidence(Utf8JsonWriter w, Evidence e)
    {
        w.WriteStartObject();
        w.WriteString("id", e.EvidenceId.Value);
        w.WriteString("module", e.ModuleId);
        w.WriteString("source", e.Source.Kind.ToString());
        w.WriteString("artifact", e.Source.ArtifactPath);
        w.WriteString("parser", $"{e.Source.Parser} {e.Source.ParserVersion}");
        w.WriteString("locator", e.Locator);
        w.WriteString("event", e.EventType.ToString());
        if (e.Timestamp is { } t)
        {
            w.WriteString("timeUtc", t.ValueUtc.UtcDateTime.ToString("O", CultureInfo.InvariantCulture));
            w.WriteString("timeField", t.Field);
            w.WriteString("timePrecision", t.Precision.ToString());
        }

        Str(w, "path", e.Target.RecordedPath);
        Str(w, "fileName", e.Target.FileName);
        if (e.Target.Size is { } size)
        {
            w.WriteNumber("size", size);
        }

        if (e.Target.MftEntry is { } mft)
        {
            w.WriteNumber("mftEntry", mft);
        }

        Str(w, "sha256", e.ObjectSha256?.Hex);
        Str(w, "userSid", e.UserSid);
        w.WriteString("confidence", e.Confidence.ToString());
        w.WriteString("collection", e.CollectionStatus.ToString());
        w.WriteString("description", e.Description);
        w.WriteString("rationale", e.Rationale);
        Limitations(w, e.Limitations);
        w.WriteStartObject("attributes");
        foreach (var (k, v) in e.Attributes.OrderBy(a => a.Key, StringComparer.Ordinal))
        {
            w.WriteString(k, v);
        }

        w.WriteEndObject();
        w.WriteEndObject();
    }

    /// <summary>Strongest first, then by time: the order both formats show findings in.</summary>
    internal static IEnumerable<Finding> Ordered(IEnumerable<Finding> findings) =>
        findings.OrderByDescending(f => f.Confidence == Confidence.Inconclusive ? -1 : (int)f.Confidence)
            .ThenBy(f => f.FirstUtc ?? DateTimeOffset.MaxValue)
            .ThenBy(f => f.RuleId, StringComparer.Ordinal);

    private static void Limitations(Utf8JsonWriter w, IReadOnlyList<Limitation> list)
    {
        w.WriteStartArray("limitations");
        foreach (var l in list)
        {
            w.WriteStartObject();
            w.WriteString("code", l.Code);
            w.WriteString("text", l.Text);
            w.WriteEndObject();
        }

        w.WriteEndArray();
    }

    private static void Str(Utf8JsonWriter w, string name, string? value)
    {
        if (value is not null)
        {
            w.WriteString(name, value);
        }
    }

    private static void Time(Utf8JsonWriter w, string name, DateTimeOffset? t)
    {
        if (t is { } v)
        {
            w.WriteString(name, v.UtcDateTime.ToString("O", CultureInfo.InvariantCulture));
        }
    }
}
