using System.Security.Cryptography;
using XINSkan.Models;
using XINSkan.Reporting;
using XINSkan.Security;

namespace XINSkan.Storage;

/// <summary>
/// Reads everything a report needs from a closed investigation folder, read-only: the database (opened read-only),
/// the audit log and the manifest (through the caller's read-only opener). The folder is not changed.
/// </summary>
public static class ReportSource
{
    public const string AuditFileName = "audit.jsonl";

    /// <param name="openRead">Opens a file of the folder for reading (the platform's read-only, fully shared opener).</param>
    public static ReportData Load(string folder, Func<string, Stream> openRead)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(folder);
        ArgumentNullException.ThrowIfNull(openRead);
        var dbPath = Path.Combine(folder, InvestigationStore.DatabaseFileName);
        using var reader = InvestigationReader.Open(dbPath);
        var findings = reader.ReadFindings();
        var run = reader.ReadCorrelationRun();

        // The records findings point at, read in one pass (a finding lists a bounded number of them).
        var wanted = findings.SelectMany(f => f.Members.Select(m => m.EvidenceId)).ToHashSet();
        var members = new Dictionary<Ulid, Evidence>();
        if (wanted.Count > 0)
        {
            foreach (var e in reader.ReadEvidence())
            {
                if (wanted.Contains(e.EvidenceId))
                {
                    members[e.EvidenceId] = e;
                }
            }
        }

        var manifestPath = Path.Combine(folder, IntegrityManifest.DefaultName);
        string? manifestHash = null;
        var manifestPresent = true;
        try
        {
            using var m = openRead(manifestPath);
            manifestHash = Convert.ToHexStringLower(SHA256.HashData(m));
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            manifestPresent = false;
        }

        AuditVerification? audit = null;
        var consents = new List<ConsentEntry>();
        try
        {
            using (var log = openRead(Path.Combine(folder, AuditFileName)))
            {
                audit = AuditLogger.Verify(log);
            }

            using var again = openRead(Path.Combine(folder, AuditFileName));
            foreach (var e in AuditLogger.Read(again).Where(e => e.Action == "consent"))
            {
                var by = e.Detail is { } detail && detail.IndexOf(':', StringComparison.Ordinal) is > 0 and var colon ? detail[..colon] : e.Detail ?? "не указано";
                consents.Add(new ConsentEntry(e.Target, by, e.Utc));
            }
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            audit = new AuditVerification(false, 0, null, "Журнала аудита нет в папке проверки.");
        }

        return new ReportData
        {
            Info = reader.ReadInfo(),
            Folder = folder,
            ManifestPresent = manifestPresent,
            ManifestSha256 = manifestHash,
            Integrity = manifestPresent ? IntegrityManifest.Verify(folder) : [],
            Audit = audit,
            Consents = consents,
            Modules = reader.ReadModuleResults(),
            Errors = reader.ReadErrors(),
            Coverage = reader.ReadCoverage(),
            Findings = findings,
            Objects = reader.ReadObjects(),
            CorrelationRan = run is not null,
            CorrelationLimitations = run?.Limitations ?? [],
            Database = reader.ReadSignatureDatabase(),
            EvidenceCount = reader.CountEvidence(),
            Evidence = () => All(dbPath),
            Lookup = ids => ids.Where(members.ContainsKey).Distinct().ToDictionary(id => id, id => members[id]),
        };
    }

    private static IEnumerable<Evidence> All(string dbPath)
    {
        using var reader = InvestigationReader.Open(dbPath);
        foreach (var e in reader.ReadEvidence())
        {
            yield return e;
        }
    }
}
