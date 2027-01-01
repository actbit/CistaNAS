using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Web.Services.V8;

/// <summary>The public signed statement, including its opaque encrypted key envelope. No private keys or trust pins.</summary>
internal sealed record V8SignedOwnerAttachment(V8SlotAttachment Attachment, byte[] Signature);
internal sealed record V8OwnerSlotTarget(V8ReceiverSlotRegistration Slot, byte[] RecipientSigningPublicKey);
internal sealed record V8ReceivedSlotEnvelope(V8SignedOwnerAttachment Signed, byte[] OwnerSigningPublicKey);

/// <summary>Internal only. The caller supplies the deployment and stable owner ID from trusted server context.</summary>
internal sealed class V8SignedAttachmentService(V8SigningIdentityRegistry identities, V8VolumeSlotRegistry slots)
{
    internal async Task<V8OwnerSlotTarget?> ReadTargetAsync(Guid deploymentId, string authenticatedOwnerId,
        string recipientId, Guid slotId, CancellationToken ct)
    {
        if (deploymentId == Guid.Empty || slotId == Guid.Empty || string.IsNullOrWhiteSpace(authenticatedOwnerId)
            || string.IsNullOrWhiteSpace(recipientId) || recipientId.Length > 256)
            return null;
        var registration = await slots.ReadOwnAsync(recipientId, deploymentId, slotId, ct);
        if (registration is null) return null;
        var owner = (await identities.ReadOwnAsync(deploymentId, authenticatedOwnerId, ct))?.Card;
        var recipient = (await identities.ReadOwnAsync(deploymentId, recipientId, ct))?.Card;
        if (owner is null || recipient is null) return null;
        var policy = registration.Policy;
        var pin = new V8SlotSignerPin(recipient.UserId, recipient.Fingerprint);
        if (!policy.Owners.Any(p => string.Equals(p.UserId, owner.UserId, StringComparison.Ordinal)
                && string.Equals(p.Fingerprint, owner.Fingerprint, StringComparison.OrdinalIgnoreCase))
            || !V8SlotSignatures.VerifyPolicy(policy, registration.PolicySignature, pin, recipient.SigningPublicKey,
                deploymentId, slotId, policy.Generation)
            || !V8SlotSignatures.MatchesSlotEncryptionKey(policy, registration.SlotEncryptionPublicKey)
            || registration.UserSet.Count != policy.Owners.Count
            || registration.UserSet.Select(e => e.UserId).Distinct(StringComparer.Ordinal).Count() != registration.UserSet.Count
            || registration.UserSet.Any(e => !V8SlotSignatures.VerifyUserSetEntry(policy, e, pin, recipient.SigningPublicKey)))
            return null;
        return new(registration, recipient.SigningPublicKey);
    }

    internal async Task<V8ReceivedSlotEnvelope?> ReadReceivedAsync(Guid deploymentId, string authenticatedRecipientId,
        Guid slotId, Guid volumeId, int expectedEpoch, CancellationToken ct)
    {
        byte[]? bytes = await slots.ReadEnvelopeAsync(deploymentId, authenticatedRecipientId, slotId, volumeId, expectedEpoch, ct);
        if (bytes is not { Length: >= 1 and <= 65536 }) return null;
        V8SignedOwnerAttachment? signed;
        try { signed = JsonSerializer.Deserialize<V8SignedOwnerAttachment>(bytes); }
        catch (JsonException) { return null; }
        if (signed?.Attachment is not { } attachment || signed.Signature?.Length != V8SlotSignatures.SignatureLength
            || attachment.DeploymentId != deploymentId || attachment.SlotId != slotId || attachment.VolumeId != volumeId
            || attachment.KeyEpoch != expectedEpoch
            || string.IsNullOrWhiteSpace(attachment.OwnerId) || attachment.OwnerId.Length > 256
            || !string.Equals(attachment.RecipientId, authenticatedRecipientId, StringComparison.Ordinal)
            || !V8SlotGroupKeyEnvelope.HasSupportedShape(attachment.EncryptedKeyEnvelope))
            return null;
        var owner = (await identities.ReadOwnAsync(deploymentId, attachment.OwnerId, ct))?.Card;
        return owner is null ? null : new(signed, owner.SigningPublicKey);
    }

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

        // Current registration is required for every new attachment. Only an
        // exact existing historical delivery may be acknowledged read-only.
        // The registry re-verifies that existing signed envelope and bound
        // policy in the same snapshot; this path cannot publish anything.
        if (attachment.PolicyGeneration < registration.Policy.Generation)
            return await slots.ReplayHistoricalAttachmentAsync(deploymentId, authenticatedOwnerId,
                attachment.RecipientId, slotId, volumeId, attachment.KeyEpoch, attachment.PolicyGeneration,
                JsonSerializer.SerializeToUtf8Bytes(new V8SignedOwnerAttachment(attachment, signature)), ct);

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
