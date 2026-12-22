using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

/// <summary>Only for explicitly signed dormant service calls. Caller holds the canonical
/// volume write fence before verifying enrollment or publishing durable mutations.</summary>
internal static class V8AtomicOwnerProof
{
    internal static bool IsBound(V8AdmissionPlan plan, string owner)
        => plan.OwnerProof is { Signature.Length: 3309, EncryptedMetadataSha256.Length: 32 } proof
            && plan.Scope is not null && plan.ExpectedGeneration is >= 0 and < long.MaxValue
            && proof.Scope == new V8PinnedReadScope(plan.Scope, plan.ExpectedGeneration + 1)
            && string.Equals(proof.OwnerId, owner, StringComparison.Ordinal)
            && plan.EncryptedMetadata is { Length: >= 1 and <= V8ConferredFileVerification.MaxEncryptedMetadataBytes };

    internal static V8ConferredFileProof Copy(V8ConferredFileProof proof) => proof with
    {
        Signature = proof.Signature.ToArray(),
        EncryptedMetadataSha256 = proof.EncryptedMetadataSha256.ToArray(),
    };

    internal static async Task<bool> VerifyAsync(AppDbContext db, V8AdmissionPlan plan, string owner,
        CancellationToken ct)
    {
        if (!IsBound(plan, owner) || plan.OwnerProof is not { } proof) return false;
        var row = await db.V8SigningIdentities.AsNoTracking().SingleOrDefaultAsync(
            x => x.DeploymentId == plan.Scope.DeploymentId && x.UserId == owner, ct);
        if (row is null) return false;
        var card = new V8ContactIdentityCard(row.DeploymentId, row.UserId, row.SigningPublicKey, row.Fingerprint);
        var enrollment = new V8IdentityEnrollment(card, row.DerivationVersion, row.Salt, row.EnrollmentSignature);
        return V8IdentityEnrollmentProof.Verify(enrollment, plan.Scope.DeploymentId, owner)
            && V8ConferredFileVerification.VerifyMetadata(proof.Scope, new(owner, row.Fingerprint),
                card, proof, plan.EncryptedMetadata) is not null;
    }
}
