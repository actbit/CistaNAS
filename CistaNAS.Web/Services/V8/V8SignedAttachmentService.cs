using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Web.Services.V8;

/// <summary>The public signed statement, including its opaque encrypted key envelope. No private keys or trust pins.</summary>
internal sealed record V8SignedOwnerAttachment(V8SlotAttachment Attachment, byte[] Signature);

/// <summary>Internal only. The caller supplies the deployment and stable owner ID from trusted server context.</summary>
internal sealed class V8SignedAttachmentService(V8SigningIdentityRegistry identities, V8VolumeSlotRegistry slots)
{
    internal async Task<V8AttachResult> AttachAsync(Guid deploymentId, string authenticatedOwnerId,
        Guid volumeId, Guid slotId, V8SignedOwnerAttachment? request, CancellationToken ct = default)
    {
        if (deploymentId == Guid.Empty || volumeId == Guid.Empty || slotId == Guid.Empty
            || string.IsNullOrWhiteSpace(authenticatedOwnerId)
            || request?.Attachment is not { } supplied
            || !string.Equals(supplied.OwnerId, authenticatedOwnerId, StringComparison.Ordinal)
            || supplied.DeploymentId != deploymentId || supplied.VolumeId != volumeId || supplied.SlotId != slotId
            || string.IsNullOrWhiteSpace(supplied.RecipientId) || supplied.RecipientId.Length > 256)
            return V8AttachResult.Denied;

        if (supplied.KeyEpoch < 1 || supplied.PolicyGeneration < 1 || supplied.SlotPolicySha256?.Length != 32
            || supplied.EncryptedKeyEnvelope?.Length != V8SlotGroupKeyEnvelope.EnvelopeSize
            || request.Signature is not { Length: 3309 })
            return V8AttachResult.Conflict;

        var attachment = supplied with
        {
            SlotPolicySha256 = (byte[])supplied.SlotPolicySha256.Clone(),
            EncryptedKeyEnvelope = (byte[])supplied.EncryptedKeyEnvelope.Clone(),
        };
        // Check the exact snapshot that will be verified and persisted (public framing only).
        if (!V8SlotGroupKeyEnvelope.HasSupportedShape(attachment.EncryptedKeyEnvelope))
            return V8AttachResult.Conflict;

        var signature = (byte[])request.Signature.Clone();
        var registration = await slots.ReadOwnAsync(attachment.RecipientId, deploymentId, slotId, ct);
        if (registration is null) return V8AttachResult.Denied;

        var owner = (await identities.ReadOwnAsync(deploymentId, authenticatedOwnerId, ct))?.Card;
        var recipient = (await identities.ReadOwnAsync(deploymentId, registration.Policy.RecipientId, ct))?.Card;
        if (owner is null || recipient is null) return V8AttachResult.Denied;

        var policy = registration.Policy;
        var recipientPin = new V8SlotSignerPin(recipient.UserId, recipient.Fingerprint);
        if (!V8SlotSignatures.VerifyAttachment(policy, registration.PolicySignature, recipientPin,
            recipient.SigningPublicKey, attachment, signature, owner.SigningPublicKey,
            registration.SlotEncryptionPublicKey, deploymentId, slotId, volumeId, attachment.KeyEpoch, policy.Generation)
            || registration.UserSet.Count != policy.Owners.Count
            || registration.UserSet.Select(e => e.UserId).Distinct(StringComparer.Ordinal).Count() != registration.UserSet.Count
            || registration.UserSet.Any(e => !V8SlotSignatures.VerifyUserSetEntry(policy, e, recipientPin, recipient.SigningPublicKey)))
            return V8AttachResult.Denied;

        // Serialize the verified public DTO ourselves. Exact signed retries (including signature bytes)
        // serialize identically. Re-signing the same statement is not an idempotent retry.
        var signedEnvelope = JsonSerializer.SerializeToUtf8Bytes(new V8SignedOwnerAttachment(attachment, signature));
        // KeyEpoch is not trusted authority: Commit independently compares it to the canonical
        // volume epoch under lock, together with ownership, policy generation and quota.
        return await slots.CommitVerifiedAttachmentAsync(deploymentId, authenticatedOwnerId, volumeId, slotId,
            Convert.ToHexString(policy.SlotPublicKeySha256), owner.Fingerprint, policy.Generation, attachment.KeyEpoch,
            signedEnvelope, ct);
    }
}
