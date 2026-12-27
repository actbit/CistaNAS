using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V7;

namespace CistaNAS.Shared.Crypto.V8;

/// <summary>Trusted current state; obtain from the caller's verified slot and current volume authority,
/// not by copying fields from an untrusted attachment.</summary>
public sealed record V8SlotGroupKeyScope(Guid DeploymentId, Guid SlotId, Guid VolumeId, string OwnerId,
    int KeyEpoch, int PolicyGeneration, byte[] PolicySha256);

/// <summary>GroupKey delivery to an offline V8 recipient. Separate from V8 file DEK and V7 transport envelopes.</summary>
public static class V8SlotGroupKeyEnvelope
{
    private static ReadOnlySpan<byte> Header => "C8S\x01"u8;
    private const int HeaderSize = 4;
    private const int SntrupPublicSize = 1158;
    private const int FrodoPublicSize = 21520;
    private const int SntrupCiphertextSize = 1039;
    private const int FrodoCiphertextSize = 21632;
    private const int SaltSize = 32;
    private const int NonceSize = 12;
    private const int KeySize = 32;
    private const int TagSize = 16;
    private const int HashSize = 32;
    private const int SaltOffset = HeaderSize + SntrupCiphertextSize + FrodoCiphertextSize;
    private const int NonceOffset = SaltOffset + SaltSize;
    private const int CiphertextOffset = NonceOffset + NonceSize;

    public const int SlotPublicKeySize = 22696;
    public const int EnvelopeSize = CiphertextOffset + KeySize + TagSize;

    /// <summary>Public wire framing only: neither a signature check nor ciphertext authentication.</summary>
    public static bool HasSupportedShape(ReadOnlySpan<byte> envelope)
        => envelope.Length == EnvelopeSize && envelope.StartsWith(Header);

    /// <summary>Verifies the independently pinned recipient policy before wrapping. Only the recipient's
    /// public keys are required; the recipient need not be online. The owner must separately sign the
    /// returned attachment with their communication identity before publishing it.</summary>
    public static V8SlotAttachment WrapForOwner(ReadOnlySpan<byte> groupKey, V8SlotGroupKeyScope scope,
        V8SlotPolicy policy, byte[] policySignature, V8SlotSignerPin trustedRecipient,
        byte[] recipientSigningPublicKey, byte[] slotEncryptionPublicKey)
    {
        if (groupKey.Length != KeySize)
            throw new ArgumentException("A V8 GroupKey must be 32 bytes.", nameof(groupKey));

        var evidence = SnapshotEvidence(scope, policy, policySignature, trustedRecipient,
            recipientSigningPublicKey, slotEncryptionPublicKey);
        scope = evidence.Scope;
        policy = evidence.Policy;
        if (!V8SlotSignatures.VerifyPolicy(policy, evidence.PolicySignature, trustedRecipient,
            evidence.RecipientSigningPublicKey, scope.DeploymentId, scope.SlotId, scope.PolicyGeneration))
            throw new CryptographicException("Unverified V8 recipient policy.");

        var key = ReadSlotPublicKey(evidence.SlotEncryptionPublicKey);
        var encapsulation = V7HybridKemProvider.Encapsulate(key, policy.RecipientId, KemContext(scope), scope.KeyEpoch);
        byte[]? groupKeyCopy = null;
        byte[]? wrappingKey = null;
        try
        {
            var aad = BuildAad(evidence, encapsulation.Ciphertext);
            var salt = RandomNumberGenerator.GetBytes(SaltSize);
            var nonce = RandomNumberGenerator.GetBytes(NonceSize);
            wrappingKey = DeriveWrappingKey(encapsulation.SharedSecret, salt, aad);
            groupKeyCopy = groupKey.ToArray();
            var (_, ciphertext, tag) = ChaCha20Poly1305.Encrypt(groupKeyCopy, wrappingKey, nonce, aad);
            byte[] envelope = [.. Header, .. encapsulation.Ciphertext.Sntrup761, .. encapsulation.Ciphertext.FrodoKem1344Shake,
                .. salt, .. nonce, .. ciphertext, .. tag];
            return new V8SlotAttachment(scope.DeploymentId, scope.SlotId, policy.RecipientId, scope.OwnerId,
                scope.VolumeId, scope.PolicyGeneration, scope.PolicySha256, scope.KeyEpoch, envelope);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(encapsulation.SharedSecret);
            if (groupKeyCopy is not null) CryptographicOperations.ZeroMemory(groupKeyCopy);
            if (wrappingKey is not null) CryptographicOperations.ZeroMemory(wrappingKey);
        }
    }

    /// <summary>Verifies both signatures, expected policy and volume scope before any private-key
    /// derivation. The caller must clear both the original UTF-8 passphrase and the returned GroupKey.</summary>
    public static byte[] OpenForRecipient(ReadOnlySpan<byte> slotPassphraseUtf8, V8SlotGroupKeyScope scope,
        V8SlotPolicy policy, byte[] policySignature, V8SlotSignerPin trustedRecipient, byte[] recipientSigningPublicKey,
        byte[] slotEncryptionPublicKey, V8SlotAttachment attachment, byte[] attachmentSignature, byte[] ownerSigningPublicKey)
        => OpenRecipientCore(slotPassphraseUtf8, null, scope, policy, policySignature, trustedRecipient,
            recipientSigningPublicKey, slotEncryptionPublicKey, attachment, attachmentSignature, ownerSigningPublicKey);

    // Browser interop uses the same fixed Argon2id base and never supplies a
    // server-provided key. The exact signed evidence and derived public KEM
    // key are still verified by the same core before decapsulation.
    internal static byte[] OpenForRecipientFromArgonBase(byte[] baseKey, V8SlotGroupKeyScope scope,
        V8SlotPolicy policy, byte[] policySignature, V8SlotSignerPin trustedRecipient, byte[] recipientSigningPublicKey,
        byte[] slotEncryptionPublicKey, V8SlotAttachment attachment, byte[] attachmentSignature, byte[] ownerSigningPublicKey)
    {
        if (baseKey is not { Length: KeySize }) throw new CryptographicException("Invalid V8 slot derivation base.");
        return OpenRecipientCore(ReadOnlySpan<byte>.Empty, baseKey, scope, policy, policySignature, trustedRecipient,
            recipientSigningPublicKey, slotEncryptionPublicKey, attachment, attachmentSignature, ownerSigningPublicKey);
    }

    private static byte[] OpenRecipientCore(ReadOnlySpan<byte> slotPassphraseUtf8, byte[]? browserArgonBase,
        V8SlotGroupKeyScope scope, V8SlotPolicy policy, byte[] policySignature, V8SlotSignerPin trustedRecipient,
        byte[] recipientSigningPublicKey, byte[] slotEncryptionPublicKey, V8SlotAttachment attachment,
        byte[] attachmentSignature, byte[] ownerSigningPublicKey)
    {
        ArgumentNullException.ThrowIfNull(attachment);
        if (!HasSupportedShape(attachment.EncryptedKeyEnvelope)
            || attachment.SlotPolicySha256?.Length != HashSize || attachmentSignature?.Length != V8SlotSignatures.SignatureLength
            || ownerSigningPublicKey?.Length != V8SlotSignatures.PublicKeyLength)
            throw new CryptographicException("Invalid V8 GroupKey attachment.");

        var evidence = SnapshotEvidence(scope, policy, policySignature, trustedRecipient,
            recipientSigningPublicKey, slotEncryptionPublicKey);
        scope = evidence.Scope;
        policy = evidence.Policy;
        attachment = attachment with
        {
            SlotPolicySha256 = attachment.SlotPolicySha256.ToArray(),
            EncryptedKeyEnvelope = attachment.EncryptedKeyEnvelope.ToArray(),
        };
        var envelope = attachment.EncryptedKeyEnvelope.AsSpan();
        if (!HasSupportedShape(envelope)
            || !string.Equals(attachment.OwnerId, scope.OwnerId, StringComparison.Ordinal)
            || !V8SlotSignatures.VerifyAttachment(policy, evidence.PolicySignature, trustedRecipient,
                evidence.RecipientSigningPublicKey, attachment, attachmentSignature.ToArray(), ownerSigningPublicKey.ToArray(),
                evidence.SlotEncryptionPublicKey, scope.DeploymentId, scope.SlotId, scope.VolumeId, scope.KeyEpoch, scope.PolicyGeneration))
            throw new CryptographicException("Unverified V8 GroupKey attachment.");

        _ = ReadSlotPublicKey(evidence.SlotEncryptionPublicKey);
        var pair = browserArgonBase is null
            ? V8SlotIdentity.DeriveKeyPair(slotPassphraseUtf8, policy.DerivationSalt,
                policy.DerivationVersion, policy.SlotId, policy.RecipientId)
            : V8SlotIdentity.DeriveKeyPairFromArgonBase(browserArgonBase, policy.DerivationSalt,
                policy.DerivationVersion, policy.SlotId, policy.RecipientId);
        byte[]? shared = null;
        byte[]? wrappingKey = null;
        try
        {
            if (!CryptographicOperations.FixedTimeEquals(V7HybridKemProvider.SerializePublicKey(pair.PublicKey),
                evidence.SlotEncryptionPublicKey))
                throw new CryptographicException("The V8 slot passphrase does not match the signed slot key.");

            var kem = new V7HybridKemCiphertext(envelope.Slice(HeaderSize, SntrupCiphertextSize).ToArray(),
                envelope.Slice(HeaderSize + SntrupCiphertextSize, FrodoCiphertextSize).ToArray());
            var aad = BuildAad(evidence, kem);
            shared = V7HybridKemProvider.Decapsulate(pair.PrivateKey, pair.PublicKey, kem,
                policy.RecipientId, KemContext(scope), scope.KeyEpoch);
            wrappingKey = DeriveWrappingKey(shared, envelope.Slice(SaltOffset, SaltSize), aad);
            return ChaCha20Poly1305.DecryptStrict(envelope.Slice(CiphertextOffset, KeySize).ToArray(),
                envelope[^TagSize..].ToArray(), envelope.Slice(NonceOffset, NonceSize).ToArray(), wrappingKey, aad);
        }
        finally
        {
            V8SlotIdentity.ClearPrivateKey(pair.PrivateKey);
            if (shared is not null) CryptographicOperations.ZeroMemory(shared);
            if (wrappingKey is not null) CryptographicOperations.ZeroMemory(wrappingKey);
        }
    }

    private sealed record Evidence(V8SlotGroupKeyScope Scope, V8SlotPolicy Policy, byte[] PolicySignature,
        byte[] RecipientSigningPublicKey, byte[] SlotEncryptionPublicKey);

    private static Evidence SnapshotEvidence(V8SlotGroupKeyScope scope, V8SlotPolicy policy, byte[] policySignature,
        V8SlotSignerPin trustedRecipient, byte[] recipientSigningPublicKey, byte[] slotEncryptionPublicKey)
    {
        if (scope is null || scope.DeploymentId == Guid.Empty || scope.SlotId == Guid.Empty || scope.VolumeId == Guid.Empty
            || scope.KeyEpoch < 1 || scope.PolicyGeneration < 1 || scope.PolicySha256?.Length != HashSize
            || !V8ContactIdentity.IsUserId(scope.OwnerId))
            throw new ArgumentException("Invalid V8 GroupKey scope.", nameof(scope));
        if (policy is null || policy.SlotPublicKeySha256?.Length != HashSize || policy.DerivationSalt?.Length != V8SlotIdentity.SaltSize
            || policy.Owners is null || policy.Owners.Count is < 1 or > 64
            || trustedRecipient is null || !IsValidPin(trustedRecipient)
            || policySignature?.Length != V8SlotSignatures.SignatureLength
            || recipientSigningPublicKey?.Length != V8SlotSignatures.PublicKeyLength
            || slotEncryptionPublicKey?.Length != SlotPublicKeySize)
            throw new CryptographicException("Invalid V8 slot evidence.");

        scope = scope with { PolicySha256 = scope.PolicySha256.ToArray() };
        byte[] publicSlotKey = slotEncryptionPublicKey.ToArray();
        var owners = policy.Owners.ToArray();
        policy = policy with
        {
            Owners = owners,
            DerivationSalt = policy.DerivationSalt.ToArray(),
            SlotPublicKeySha256 = policy.SlotPublicKeySha256.ToArray(),
        };
        if (policy.DeploymentId != scope.DeploymentId || policy.SlotId != scope.SlotId || policy.Generation != scope.PolicyGeneration
            || !string.Equals(policy.RecipientId, trustedRecipient.UserId, StringComparison.Ordinal)
            || !V8ContactIdentity.IsUserId(policy.RecipientId)
            || owners.Any(owner => !IsValidPin(owner))
            || !owners.Any(owner => string.Equals(owner.UserId, scope.OwnerId, StringComparison.Ordinal))
            || !V8SlotSignatures.MatchesSlotEncryptionKey(policy, publicSlotKey))
            throw new CryptographicException("V8 slot does not match the expected authority.");

        byte[] digest;
        try { digest = V8SlotSignatures.GetPolicyDigest(policy); }
        catch (ArgumentException)
        {
            throw new CryptographicException("Invalid V8 slot policy.");
        }
        if (!CryptographicOperations.FixedTimeEquals(digest, scope.PolicySha256))
            throw new CryptographicException("V8 slot policy is not the expected current policy.");

        return new Evidence(scope, policy, policySignature.ToArray(), recipientSigningPublicKey.ToArray(), publicSlotKey);
    }

    private static bool IsValidPin(V8SlotSignerPin? pin)
        => pin is not null && V8ContactIdentity.IsUserId(pin.UserId)
            && pin.Fingerprint is { Length: 64 } && pin.Fingerprint.All(Uri.IsHexDigit);

    private static V7HybridKemPublicKey ReadSlotPublicKey(byte[] encoded)
    {
        try
        {
            var key = V7HybridKemProvider.DeserializePublicKey(encoded);
            if (key.Sntrup761.Length == SntrupPublicSize && key.FrodoKem1344Shake.Length == FrodoPublicSize)
                return key;
        }
        catch (InvalidDataException) { /* Report malformed public input without provider detail. */ }
        throw new CryptographicException("Invalid V8 slot encryption public key.");
    }

    private static byte[] DeriveWrappingKey(ReadOnlySpan<byte> shared, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> aad)
    {
        // Hash the complete authenticated context for a bounded HKDF info field on all backends.
        // The complete (unhashed) context is also passed to strict AEAD authentication.
        byte[] key = new byte[KeySize];
        try
        {
            HKDF.DeriveKey(HashAlgorithmName.SHA256, shared, key, salt, SHA256.HashData(aad));
            return key;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(key);
            throw;
        }
    }

    private static string KemContext(V8SlotGroupKeyScope scope)
        => $"CistaNAS/v8/slot-group-key/{scope.DeploymentId:N}/{scope.SlotId:N}/{scope.VolumeId:N}";

    private static byte[] BuildAad(Evidence evidence, V7HybridKemCiphertext kem)
    {
        var scope = evidence.Scope;
        return V7BinaryEncoding.EncodeDomain("CistaNAS/v8/slot-group-key-wrap/chacha20-poly1305/envelope-1",
            V7ContextField.String("deployment", scope.DeploymentId.ToString("N")),
            V7ContextField.String("slot", scope.SlotId.ToString("N")),
            V7ContextField.String("recipient", evidence.Policy.RecipientId),
            V7ContextField.String("owner", scope.OwnerId),
            V7ContextField.String("volume", scope.VolumeId.ToString("N")),
            V7ContextField.Int32("keyEpoch", scope.KeyEpoch),
            V7ContextField.Int32("policyGeneration", scope.PolicyGeneration),
            V7ContextField.Bytes("policySha256", scope.PolicySha256),
            V7ContextField.Bytes("slotPublicKey", evidence.SlotEncryptionPublicKey),
            V7ContextField.Bytes("sntrup761", kem.Sntrup761),
            V7ContextField.Bytes("frodokem1344shake", kem.FrodoKem1344Shake));
    }
}
