using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Client.Api;

public enum V8OwnerDeliveryResult { Shared, AlreadyShared, Unavailable, Conflict, LimitReached }

public sealed partial class CistaNasV8SigningIdentityClient
{
    public sealed class V8VerifiedShareTarget
    {
        internal V8VerifiedShareTarget(V8OwnerVolumesSession owner, V8ReceiverSlotRegistration slot,
            V8SlotSignerPin recipientPin, byte[] recipientSigningKey)
            => (Owner, Slot, RecipientPin, RecipientSigningKey) = (owner, slot, recipientPin, recipientSigningKey);
        internal V8OwnerVolumesSession Owner { get; }
        internal V8ReceiverSlotRegistration Slot { get; }
        internal V8SlotSignerPin RecipientPin { get; }
        internal byte[] RecipientSigningKey { get; }
        public Guid SlotId => Slot.Policy.SlotId;
        public string RecipientId => RecipientPin.UserId;
    }

    /// <summary>Only public, signed ciphertext. Keep the exact draft across an ambiguous response.</summary>
    public sealed class V8OwnerDeliveryDraft
    {
        private readonly byte[] _body;
        internal V8OwnerDeliveryDraft(V8OwnerVolumesSession owner, Guid volumeId, Guid slotId, byte[] body)
            => (Owner, VolumeId, SlotId, _body) = (owner, volumeId, slotId, body.ToArray());
        internal V8OwnerVolumesSession Owner { get; }
        public Guid VolumeId { get; }
        public Guid SlotId { get; }
        internal HttpContent CreateContent() => new ByteArrayContent(_body.ToArray())
        {
            Headers = { ContentType = new MediaTypeHeaderValue("application/json") { CharSet = "utf-8" } },
        };
    }

    /// <summary>Checks the remote slot against the independently confirmed recipient's stable ID and
    /// full signing fingerprint, rather than trusting a key supplied by the server.</summary>
    public async Task<V8VerifiedShareTarget?> ReadShareTargetAsync(V8OwnerVolumesSession scope, Guid slotId,
        V8SlotSignerPin trustedRecipient, CancellationToken ct = default)
    {
        RequireOwnerVolumesSession(scope);
        ArgumentNullException.ThrowIfNull(trustedRecipient);
        if (slotId == Guid.Empty || !ValidReceiverPin(trustedRecipient.UserId, trustedRecipient.Fingerprint))
            throw new ArgumentException("The expected receiver slot and independent recipient pin are required.");
        using var deadline = ReceiverDeadline(ct);
        using var request = CreateRequest(HttpMethod.Get,
            $"/api/v8/share-targets/{slotId:D}?recipientId={Uri.EscapeDataString(trustedRecipient.UserId)}");
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead,
            deadline.Token).ConfigureAwait(false);
        if (ReceiverUnavailable(response)) return null;
        if (response.StatusCode != HttpStatusCode.OK) throw UnexpectedReceiverStatus(response.StatusCode);
        var payload = await ReadReceiverJsonAsync<ShareTargetWire>(response, ReceiverSlotBodyLimit, deadline.Token).ConfigureAwait(false);
        var slot = CaptureReceiverSlot(payload.Slot);
        var policy = slot.Policy;
        if (payload.RecipientSigningPublicKey?.Length != ReceivedOwnerSigningPublicKeyLength
            || !policy.Owners.Any(o => string.Equals(o.UserId, scope.Pin.UserId, StringComparison.Ordinal)
                && string.Equals(o.Fingerprint, scope.Pin.Fingerprint, StringComparison.OrdinalIgnoreCase))
            || !V8SlotSignatures.VerifyPolicy(policy, slot.PolicySignature, trustedRecipient, payload.RecipientSigningPublicKey,
                scope.DeploymentId, slotId, minimumPolicyGeneration: 1)
            || !V8SlotSignatures.MatchesSlotEncryptionKey(policy, slot.SlotEncryptionPublicKey)
            || slot.UserSet.Select(e => e.UserId).Distinct(StringComparer.Ordinal).Count() != slot.UserSet.Count
            || slot.UserSet.Any(e => !V8SlotSignatures.VerifyUserSetEntry(policy, e, trustedRecipient, payload.RecipientSigningPublicKey)))
            throw new InvalidDataException("The V8 share target is not authorized by the expected recipient.");
        return new(scope, slot, trustedRecipient, payload.RecipientSigningPublicKey);
    }

    /// <summary>Wraps and signs entirely in memory. A UI should do this off its main thread.
    /// The caller clears its passphrase buffer and owns its local GroupKey.</summary>
    public V8OwnerDeliveryDraft PrepareOwnerDelivery(V8OwnerVolumesSession scope, Guid volumeId, V8VerifiedShareTarget target,
        ReadOnlySpan<byte> groupKey, ReadOnlySpan<byte> communicationPassphraseUtf8)
    {
        GetExpectedOwnerScope(scope, volumeId);
        ArgumentNullException.ThrowIfNull(target);
        if (!ReferenceEquals(scope, target.Owner))
            throw new ArgumentException("The verified share target belongs to another login.", nameof(target));
        var slot = target.Slot;
        var expected = new V8SlotGroupKeyScope(scope.DeploymentId, slot.Policy.SlotId, volumeId, scope.OwnerId,
            V8OwnerPasswordBootstrap.InitialKeyEpoch, slot.Policy.Generation, V8SlotSignatures.GetPolicyDigest(slot.Policy));
        var attachment = V8SlotGroupKeyEnvelope.WrapForOwner(groupKey, expected, slot.Policy, slot.PolicySignature,
            target.RecipientPin, target.RecipientSigningKey, slot.SlotEncryptionPublicKey);
        byte[] signature = V8CommunicationIdentity.SignAttachment(communicationPassphraseUtf8, scope.SigningSalt,
            scope.SigningDerivationVersion, scope.DeploymentId, scope.Pin, attachment);
        byte[] body = JsonSerializer.SerializeToUtf8Bytes(new SignedKeyWire(attachment, signature), ReceiverSlotJson);
        if (body.Length > 64 * 1024) throw new InvalidDataException("The signed V8 key envelope exceeds its body limit.");
        return new(scope, volumeId, target.SlotId, body);
    }

    // Browser uses its fixed raw Argon provider, then the same scope-bound signer.
    // The group key is supplied by the authenticated local owner wrap opener.
    internal V8OwnerDeliveryDraft PrepareOwnerDeliveryWithSigner(V8OwnerVolumesSession scope, Guid volumeId,
        V8VerifiedShareTarget target, ReadOnlySpan<byte> groupKey, V8CommunicationIdentity.ScopedSigner signer)
    {
        GetExpectedOwnerScope(scope, volumeId);
        if (!CanWriteExistingVolumeControlPlane) throw new NotSupportedException("V8 sharing is not advertised.");
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(signer);
        if (!ReferenceEquals(scope, target.Owner) || !signer.IsBoundTo(scope.DeploymentId, scope.Pin))
            throw new ArgumentException("The verified share target or signer belongs to another login.");
        var slot = target.Slot;
        var expected = new V8SlotGroupKeyScope(scope.DeploymentId, slot.Policy.SlotId, volumeId, scope.OwnerId,
            V8OwnerPasswordBootstrap.InitialKeyEpoch, slot.Policy.Generation, V8SlotSignatures.GetPolicyDigest(slot.Policy));
        var attachment = V8SlotGroupKeyEnvelope.WrapForOwner(groupKey, expected, slot.Policy, slot.PolicySignature,
            target.RecipientPin, target.RecipientSigningKey, slot.SlotEncryptionPublicKey);
        var signature = signer.SignAttachment(scope.DeploymentId, scope.Pin, attachment);
        byte[] body = JsonSerializer.SerializeToUtf8Bytes(new SignedKeyWire(attachment, signature), ReceiverSlotJson);
        if (body.Length > 64 * 1024) throw new InvalidDataException("The signed V8 key envelope exceeds its body limit.");
        return new(scope, volumeId, target.SlotId, body);
    }

    /// <summary>Prepares an owner share from the password envelope read for the chosen volume
    /// and a separately verified recipient target. Only the sealed draft leaves this operation.
    /// Invoke off the UI thread; the caller owns and clears both passphrase buffers and must
    /// supply the active screen/login lifetime. Send the draft only as a separate explicit action.
    /// </summary>
    public V8OwnerDeliveryDraft PreparePasswordOwnerDelivery(V8OwnerVolumesSession scope, Guid volumeId,
        V8OwnOwnerVolume ownerVolume, V8VerifiedShareTarget target, ReadOnlySpan<byte> volumePassphraseUtf8,
        ReadOnlySpan<byte> communicationPassphraseUtf8, CancellationToken lifetime)
    {
        ArgumentNullException.ThrowIfNull(ownerVolume);
        ArgumentNullException.ThrowIfNull(target);
        var expected = GetExpectedOwnerScope(scope, volumeId);
        if (ownerVolume.Scope != expected || !ReferenceEquals(scope, target.Owner))
            throw new ArgumentException("The selected V8 volume or recipient belongs to another scope.");
        if (!lifetime.CanBeCanceled)
            throw new ArgumentException("A cancellable V8 sharing operation is required.", nameof(lifetime));
        lifetime.ThrowIfCancellationRequested();

        using var key = V8OwnerPasswordBootstrap.Open(expected, ownerVolume.PasswordWrap, volumePassphraseUtf8);
        lifetime.ThrowIfCancellationRequested();
        var draft = PrepareOwnerDelivery(scope, volumeId, target, key.Borrow(), communicationPassphraseUtf8);
        lifetime.ThrowIfCancellationRequested();
        return draft;
    }

    public async Task<V8OwnerDeliveryResult> SendOwnerDeliveryAsync(V8OwnerVolumesSession scope, V8OwnerDeliveryDraft draft,
        CancellationToken ct = default)
    {
        RequireOwnerVolumesSession(scope);
        ArgumentNullException.ThrowIfNull(draft);
        if (!ReferenceEquals(scope, draft.Owner))
            throw new ArgumentException("The prepared share belongs to another login.", nameof(draft));
        using var deadline = ReceiverDeadline(ct);
        using var request = CreateRequest(HttpMethod.Put, $"{OwnerVolumesPath}{draft.VolumeId:D}/recipients/{draft.SlotId:D}");
        request.Content = draft.CreateContent();
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead,
            deadline.Token).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.Created) return V8OwnerDeliveryResult.Shared;
        if (response.StatusCode == HttpStatusCode.NoContent) return V8OwnerDeliveryResult.AlreadyShared;
        if (response.StatusCode == HttpStatusCode.NotFound) return V8OwnerDeliveryResult.Unavailable;
        if (response.StatusCode == HttpStatusCode.Conflict)
        {
            var conflict = await ReadReceiverJsonAsync<SlotConflict>(response, 4096, deadline.Token).ConfigureAwait(false);
            if (conflict.Code == "v8_slot_limit_reached") return V8OwnerDeliveryResult.LimitReached;
            if (conflict.Code == "v8_attachment_conflict") return V8OwnerDeliveryResult.Conflict;
        }
        throw UnexpectedReceiverStatus(response.StatusCode);
    }

    private sealed record ShareTargetWire(V8ReceiverSlotRegistration Slot, byte[] RecipientSigningPublicKey);
}
