using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

/// <summary>Read-only reconciliation for the ordinary local coexistence binding.
/// An absent binding is NOT proof that the deployment is new or empty.
/// Even an exact closed binding still requires a signed cut verification and
/// an exclusive durable claim transition before any writer is admitted.</summary>
internal static class V8StandardLocalBindingGate
{
    private const string Domain = "CistaNAS/v8/standard-local-binding/v1";
    internal enum Observation { UnboundRequiresFreshProof, ClosedRequiresCutVerification }

    internal static string LocationDigest(V8StandardLocalStorageLayout layout, LocalStorageProvider legacy,
        LocalStorageProvider v8, AppDbContext db)
    {
        if (!db.Database.IsSqlite() || db.Database.CurrentTransaction is not null
            || db.ChangeTracker.HasChanges())
            throw new InvalidOperationException("A standalone SQLite inspection context is required.");
        static string PathIdentity(string path)
        {
            string full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
            return OperatingSystem.IsWindows() ? full.ToUpperInvariant() : full;
        }
        static string StorageIdentity(string root) => JsonSerializer.Serialize(new[] { "local", PathIdentity(root) });
        V8NormalReadAdmission.RequireDirectory(layout.LegacyRoot);
        V8NormalReadAdmission.RequireDirectory(layout.V8Root);
        V8NormalReadAdmission.RequireDirectory(Path.GetDirectoryName(layout.DatabasePath)
            ?? throw new InvalidDataException("The SQLite database requires an existing parent."));
        V8NormalReadAdmission.RejectLink(layout.DatabasePath);
        if (!File.Exists(layout.DatabasePath))
            throw new InvalidDataException("The exact existing SQLite database is required for inspection.");
        if (V8NormalReadAdmission.Within(layout.LegacyRoot, layout.V8Root)
            || V8NormalReadAdmission.Within(layout.V8Root, layout.LegacyRoot)
            || legacy.RecoveryIdentity != StorageIdentity(layout.LegacyRoot)
            || v8.RecoveryIdentity != StorageIdentity(layout.V8Root)
            || PathIdentity(db.Database.GetDbConnection().DataSource) != PathIdentity(layout.DatabasePath))
            throw new InvalidDataException("Configured SQLite and both ordered storage locations must match the standard layout.");
        return Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(new[]
        {
            Domain, PathIdentity(layout.DatabasePath), legacy.RecoveryIdentity, v8.RecoveryIdentity,
        })));
    }

    // Private marker domain is deliberately distinct from existing prepared
    // writer encodings. Reusing the legacy-protected marker key and existing
    // admission table means older ordinary startup still refuses this pair.
    internal static byte[] Encode(V8LocalWriterAdmissionRecord row)
    {
        if (row.Key != V8LocalWriterAdmissionRecord.PrimaryKey || row.DeploymentId == Guid.Empty
            || row.Revision == Guid.Empty || row.WriterId == Guid.Empty
            || !Digest(row.StorageIdentitySha256) || !Digest(row.VerifiedOwnerSetSha256)
            || !Digest(row.VerifiedCutSha256))
            throw new InvalidDataException("Malformed standard local binding.");
        return JsonSerializer.SerializeToUtf8Bytes(new
        {
            profile = Domain, deploymentId = row.DeploymentId, location = row.StorageIdentitySha256,
            owners = row.VerifiedOwnerSetSha256, cut = row.VerifiedCutSha256,
            writer = row.WriterId, revision = row.Revision,
        });
    }

    internal static async Task<Observation> InspectAsync(V8StandardLocalStorageLayout layout, LocalStorageProvider legacy,
        LocalStorageProvider v8, AppDbContext db, CancellationToken ct = default)
    {
        string identity = LocationDigest(layout, legacy, v8, db);
        // No provider creation or migration here. An unavailable/corrupt input
        // must propagate as a refusal; it cannot be interpreted as absent.
        byte[]? oldMarker = await V8WriterStorageAdmission.ReadAsync(legacy, ct);
        byte[]? newMarker = await V8WriterStorageAdmission.ReadAsync(v8, ct);
        var rows = await db.Set<V8LocalWriterAdmissionRecord>().AsNoTracking().Take(2).ToArrayAsync(ct);
        if (rows.Length == 0 && oldMarker is null && newMarker is null)
            return Observation.UnboundRequiresFreshProof;
        if (rows.Length != 1 || oldMarker is null || newMarker is null)
            throw new InvalidDataException("Incomplete standard local binding requires stopped recovery.");
        var row = rows[0];
        byte[] exact = Encode(row);
        if (row.StorageIdentitySha256 != identity || !oldMarker.AsSpan().SequenceEqual(exact)
            || !newMarker.AsSpan().SequenceEqual(exact))
            throw new InvalidDataException("The database and both standard local storage markers do not match.");
        if (row.WriterId is not null)
            throw new InvalidDataException("Active standard local binding must not be automatically reopened.");
        return Observation.ClosedRequiresCutVerification;
    }

    private static bool Digest(string value) => value is { Length: 64 }
        && value.All(c => c is >= '0' and <= '9' or >= 'A' and <= 'F');
}
