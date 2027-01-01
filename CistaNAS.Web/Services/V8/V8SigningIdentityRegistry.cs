using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

internal enum V8EnrollmentResult { Created, AlreadyRegistered, Conflict, Invalid }

/// <summary>First-write-only registry for public signing identities; this never grants storage access.</summary>
internal sealed class V8SigningIdentityRegistry(AppDbContext db, V8StandardLocalControlPlane? standard = null)
{
    internal async Task<V8IdentityEnrollment?> ReadOwnAsync(Guid deploymentId, string userId, CancellationToken ct)
    {
        var row = await FindAsync(deploymentId, userId, ct);
        if (row is null) return null;
        var enrollment = new V8IdentityEnrollment(
            new V8ContactIdentityCard(row.DeploymentId, row.UserId, row.SigningPublicKey, row.Fingerprint),
            row.DerivationVersion, row.Salt, row.EnrollmentSignature);
        if (!V8IdentityEnrollmentProof.Verify(enrollment, deploymentId, userId))
            throw new InvalidOperationException("The stored V8 enrollment could not be verified.");
        return enrollment;
    }

    internal async Task<V8EnrollmentResult> RegisterOwnAsync(
        Guid deploymentId, string userId, V8IdentityEnrollment? request, CancellationToken ct)
    {
        if (request is null || request.Card is null
            || request.Salt?.Length != 32 || request.Card.SigningPublicKey?.Length != 1952
            || request.Signature?.Length != 3309)
            return V8EnrollmentResult.Invalid;

        // Validate and persist an owned snapshot of the same public bytes.
        request = request with
        {
            Card = request.Card with { SigningPublicKey = (byte[])request.Card.SigningPublicKey.Clone() },
            Salt = (byte[])request.Salt.Clone(),
            Signature = (byte[])request.Signature.Clone(),
        };
        if (!V8IdentityEnrollmentProof.Verify(request, deploymentId, userId))
            return V8EnrollmentResult.Invalid;

        var row = new V8SigningIdentityRecord
        {
            DeploymentId = deploymentId,
            UserId = userId,
            DerivationVersion = request.DerivationVersion,
            Salt = request.Salt,
            SigningPublicKey = request.Card.SigningPublicKey,
            Fingerprint = V8SlotSignatures.GetFingerprint(request.Card.SigningPublicKey),
            EnrollmentSignature = request.Signature,
        };
        await using var tx = standard is null ? null : await db.Database.BeginTransactionAsync(ct);
        if (standard is not null && !await standard.LockAsync(db, deploymentId, ct)) return V8EnrollmentResult.Invalid;
        var existing = await ReadOwnAsync(deploymentId, userId, ct);
        if (existing is not null) return Match(existing, row);
        if (standard is not null && await db.V8SigningIdentities.CountAsync(ct) >= V8StoppedControlPlaneVerifier.MaxIdentities)
            return V8EnrollmentResult.Invalid;

        db.V8SigningIdentities.Add(row);
        try
        {
            await db.SaveChangesAsync(ct);
            if (tx is not null) await tx.CommitAsync(ct);
            return V8EnrollmentResult.Created;
        }
        catch (DbUpdateException)
        {
            // The primary key serializes independent processes racing to register.
            // A different DB failure is not a successful or conflicting enrollment.
            db.Entry(row).State = EntityState.Detached;
            var winner = await ReadOwnAsync(deploymentId, userId, ct);
            if (winner is null) throw;
            return Match(winner, row);
        }
    }

    private Task<V8SigningIdentityRecord?> FindAsync(Guid deploymentId, string userId, CancellationToken ct) =>
        db.V8SigningIdentities.AsNoTracking().SingleOrDefaultAsync(
            id => id.DeploymentId == deploymentId && id.UserId == userId, ct);

    private static V8EnrollmentResult Match(V8IdentityEnrollment current, V8SigningIdentityRecord proposed) =>
        current.DerivationVersion == proposed.DerivationVersion
        && current.Card.SigningPublicKey.AsSpan().SequenceEqual(proposed.SigningPublicKey)
        && current.Salt.AsSpan().SequenceEqual(proposed.Salt)
            ? V8EnrollmentResult.AlreadyRegistered
            : V8EnrollmentResult.Conflict;
}
