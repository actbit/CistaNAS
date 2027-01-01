using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Client.Api;

public sealed partial class CistaNasV8SigningIdentityClient
{
    private const int ReceivedOwnerSigningPublicKeyLength = 1952; // V8 v1 ML-DSA-65
    /// <summary>Verified public metadata and a wrapped key tied to one receiver login.
    /// Reading it does not unlock a slot or retain a passphrase.</summary>
    public sealed class V8ReceivedKey
    {
        internal V8ReceivedKey(V8ReceiverSlotsSession login, V8SlotGroupKeyScope expected,
            V8ReceiverSlotRegistration slot, V8SlotAttachment attachment, byte[] signature, byte[] ownerSigningKey)
            => (Login, Expected, Slot, Attachment, Signature, OwnerSigningKey) =
                (login, expected, slot, attachment, signature, ownerSigningKey);
        internal V8ReceiverSlotsSession Login { get; }
        internal V8SlotGroupKeyScope Expected { get; }
        internal V8ReceiverSlotRegistration Slot { get; }
        internal V8SlotAttachment Attachment { get; }
        internal byte[] Signature { get; }
        internal byte[] OwnerSigningKey { get; }
        public Guid VolumeId => Expected.VolumeId;
        public int KeyEpoch => Expected.KeyEpoch;
    }

    /// <summary>Fetches a scoped attachment under the active HTTPS login, with no redirects or
    /// fallback. The expected volume/epoch and owner pin must not be taken from this response.</summary>
    public async Task<V8ReceivedKey?> ReadReceivedKeyAsync(V8ReceiverSlotsSession scope, V8SlotGroupKeyScope expected,
        V8ReceiverSlotRegistration currentReceiverSlot, V8SlotSignerPin trustedOwner, CancellationToken ct = default)
    {
        RequireReceiverScope(scope);
        ArgumentNullException.ThrowIfNull(expected);
        ArgumentNullException.ThrowIfNull(trustedOwner);
        if (expected.DeploymentId != scope.DeploymentId || expected.SlotId == Guid.Empty || expected.VolumeId == Guid.Empty
            || expected.KeyEpoch < 1 || expected.PolicyGeneration < 1 || expected.PolicySha256?.Length != 32
            || !ValidReceiverPin(trustedOwner.UserId, trustedOwner.Fingerprint)
            || !string.Equals(trustedOwner.UserId, expected.OwnerId, StringComparison.Ordinal))
            throw new ArgumentException("Expected V8 receiver, volume and owner scope are required.", nameof(expected));
        expected = expected with { PolicySha256 = expected.PolicySha256.ToArray() };
        var slot = CaptureReceiverSlot(currentReceiverSlot);
        RequireVerifiedSlot(slot, scope, expected.SlotId);
        if (slot.Policy.Generation != expected.PolicyGeneration || !slot.Policy.Owners.Any(o => string.Equals(o.UserId, trustedOwner.UserId, StringComparison.Ordinal)
                && string.Equals(o.Fingerprint, trustedOwner.Fingerprint, StringComparison.OrdinalIgnoreCase))
            || !CryptographicOperations.FixedTimeEquals(V8SlotSignatures.GetPolicyDigest(slot.Policy), expected.PolicySha256))
            throw new InvalidDataException("The signed V8 receiver slot does not authorize the expected owner.");

        using var deadline = ReceiverDeadline(ct);
        string epoch = expected.KeyEpoch.ToString(CultureInfo.InvariantCulture);
        using var request = CreateRequest(HttpMethod.Get,
            $"{ReceiverSlotsPath}/{expected.SlotId:D}/volumes/{expected.VolumeId:D}/key-envelope?epoch={epoch}");
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead,
            deadline.Token).ConfigureAwait(false);
        if (ReceiverUnavailable(response)) return null;
        if (response.StatusCode != HttpStatusCode.OK) throw UnexpectedReceiverStatus(response.StatusCode);
        var received = await ReadReceiverJsonAsync<ReceivedKeyWire>(response, 64 * 1024, deadline.Token).ConfigureAwait(false);
        if (received.Signed?.Attachment is not { } a || received.Signed.Signature?.Length != ReceiverSlotSignatureLength
            || received.OwnerSigningPublicKey?.Length != ReceivedOwnerSigningPublicKeyLength
            || !string.Equals(V8SlotSignatures.GetFingerprint(received.OwnerSigningPublicKey), trustedOwner.Fingerprint,
                StringComparison.OrdinalIgnoreCase)
            || !string.Equals(a.OwnerId, expected.OwnerId, StringComparison.Ordinal)
            || !V8SlotGroupKeyEnvelope.HasSupportedShape(a.EncryptedKeyEnvelope)
            || !V8SlotSignatures.VerifyAttachment(slot.Policy, slot.PolicySignature, scope.TrustedPin, scope.SigningPublicKey,
                a, received.Signed.Signature, received.OwnerSigningPublicKey, slot.SlotEncryptionPublicKey,
                expected.DeploymentId, expected.SlotId, expected.VolumeId, expected.KeyEpoch, expected.PolicyGeneration))
            throw new InvalidDataException("The received V8 attachment did not authenticate in the expected scope.");
        return new(scope, expected, slot, a, received.Signed.Signature, received.OwnerSigningPublicKey);
    }

    /// <summary>Unlocks a verified received key locally. The caller clears both their passphrase
    /// buffer and the returned key; neither is stored or sent in a request.</summary>
    public byte[] OpenReceivedKey(V8ReceiverSlotsSession scope, V8ReceivedKey received, ReadOnlySpan<byte> slotPassphraseUtf8)
    {
        RequireReceiverScope(scope);
        ArgumentNullException.ThrowIfNull(received);
        if (!ReferenceEquals(scope, received.Login))
            throw new ArgumentException("The received V8 key belongs to another bound login.", nameof(received));
        var slot = received.Slot;
        return V8SlotGroupKeyEnvelope.OpenForRecipient(slotPassphraseUtf8, received.Expected, slot.Policy,
            slot.PolicySignature, scope.TrustedPin, scope.SigningPublicKey, slot.SlotEncryptionPublicKey,
            received.Attachment, received.Signature, received.OwnerSigningKey);
    }

    internal byte[] OpenReceivedKeyFromArgonBase(V8ReceiverSlotsSession scope, V8ReceivedKey received, byte[] baseKey)
    {
        RequireReceiverScope(scope);
        ArgumentNullException.ThrowIfNull(received);
        if (!ReferenceEquals(scope, received.Login))
            throw new ArgumentException("The received V8 key belongs to another bound login.", nameof(received));
        var slot = received.Slot;
        return V8SlotGroupKeyEnvelope.OpenForRecipientFromArgonBase(baseKey, received.Expected, slot.Policy,
            slot.PolicySignature, scope.TrustedPin, scope.SigningPublicKey, slot.SlotEncryptionPublicKey,
            received.Attachment, received.Signature, received.OwnerSigningKey);
    }

    private sealed record ReceivedKeyWire(SignedKeyWire Signed, byte[] OwnerSigningPublicKey);
    private sealed record SignedKeyWire(V8SlotAttachment Attachment, byte[] Signature);
}
