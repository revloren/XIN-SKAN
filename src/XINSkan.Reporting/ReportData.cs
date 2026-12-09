using XINSkan.Core.Pipeline;
using XINSkan.Models;
using XINSkan.Security;

namespace XINSkan.Reporting;

/// <summary>Who reads the report.</summary>
public enum ReportKind
{
    /// <summary>For the server administration: what was checked, what was found and how sure it is, in plain words.</summary>
    Administration,

    /// <summary>For an expert: everything the administration report has, plus every record behind each finding, every source and its limits.</summary>
    Expert,
}

/// <summary>A consent given by the owner, as the audit log recorded it.</summary>
public sealed record ConsentEntry(string Consent, string GrantedBy, DateTimeOffset GrantedUtc);

/// <summary>
/// Everything a report is made from, read from a closed investigation folder (InvestigationReader, the audit log and
/// the manifest). Nothing here is computed for the report: it only shows what the investigation stored.
/// </summary>
public sealed record ReportData
{
    public required InvestigationInfo Info { get; init; }

    /// <summary>The investigation folder the report is about.</summary>
    public required string Folder { get; init; }

    /// <summary>SHA-256 of the investigation's manifest file: binds the report to exactly that folder content.</summary>
    public string? ManifestSha256 { get; init; }

    /// <summary>Manifest check when the report was made; empty — every file matches.</summary>
    public IReadOnlyList<IntegrityProblem> Integrity { get; init; } = [];

    public bool ManifestPresent { get; init; } = true;

    public AuditVerification? Audit { get; init; }

    public IReadOnlyList<ConsentEntry> Consents { get; init; } = [];

    public IReadOnlyList<ModuleResult> Modules { get; init; } = [];

    public IReadOnlyList<(string ModuleId, ModuleError Error)> Errors { get; init; } = [];

    public IReadOnlyList<SourceCoverage> Coverage { get; init; } = [];

    public IReadOnlyList<Finding> Findings { get; init; } = [];

    public IReadOnlyList<CorrelatedObject> Objects { get; init; } = [];

    public IReadOnlyList<Limitation> CorrelationLimitations { get; init; } = [];

    /// <summary>Whether correlation ran (a finished investigation has a correlation run even with no findings).</summary>
    public bool CorrelationRan { get; init; }

    public SignatureDatabaseInfo? Database { get; init; }

    public long EvidenceCount { get; init; }

    /// <summary>All records in ID order; called once per report file, so a large investigation is streamed, not held.</summary>
    public required Func<IEnumerable<Evidence>> Evidence { get; init; }

    /// <summary>Records by ID, for the members of findings (the expert report lists them).</summary>
    public required Func<IEnumerable<Ulid>, IReadOnlyDictionary<Ulid, Evidence>> Lookup { get; init; }
}
