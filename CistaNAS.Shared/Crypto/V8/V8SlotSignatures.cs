using System.Security.Cryptography;
using System.Text;
using CistaNAS.Shared.Crypto.V7;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace CistaNAS.Shared.Crypto.V8;

public sealed record V8SlotSignerPin(string UserId, string Fingerprint);
public sealed record V8SignedUserSetEntry(string UserId, string Fingerprint, byte[] Signature);
public sealed record V8SlotPolicy(Guid DeploymentId, Guid SlotId, string RecipientId,
    byte[] SlotPublicKeySha256, byte[] DerivationSalt, int DerivationVersion, int MaxVolumes, int Generation, IReadOnlyList<V8SlotSignerPin> Owners);
public sealed record V8SlotAttachment(Guid DeploymentId, Guid SlotId, string RecipientId,
    string OwnerId, Guid VolumeId, int PolicyGeneration, byte[] SlotPolicySha256, int KeyEpoch, byte[] EncryptedKeyEnvelope);

/// <summary>Detached signatures for V8 policy and attachment statements. Trust pins must come
/// from independently authenticated contacts, not from the statement or its server response.</summary>
public static class V8SlotSignatures
{
    public const string Algorithm = "ML-DSA-65";
    internal const int PublicKeyLength = 1952;
    internal const int SignatureLength = 3309;
    private const int HashLength = 32;
    private static readonly UTF8Encoding Utf8 = new(false, true);

    /// <summary>Stable for this algorithm and public key, across all invitations and volumes.</summary>
    public static string GetFingerprint(ReadOnlySpan<byte> publicKey)
    {
        if (publicKey.Length != PublicKeyLength)
            throw new ArgumentException("Invalid V8 signing public key length.", nameof(publicKey));
        return Convert.ToHexString(SHA256.HashData(V7BinaryEncoding.EncodeDomain(
            "CistaNAS/v8/signing-public-key", V7ContextField.String("algorithm", Algorithm),
            V7ContextField.Bytes("key", publicKey.ToArray()))));
    }

    public static byte[] GetPolicyDigest(V8SlotPolicy policy) => SHA256.HashData(PolicyMessage(policy));

    public static bool MatchesSlotEncryptionKey(V8SlotPolicy verifiedPolicy, ReadOnlySpan<byte> presentedKey)
        => verifiedPolicy.SlotPublicKeySha256.Length == HashLength
            && CryptographicOperations.FixedTimeEquals(verifiedPolicy.SlotPublicKeySha256, SHA256.HashData(presentedKey));

    public static V8SignedUserSetEntry SignUserSetEntry(V8SlotPolicy policy, V8SlotSignerPin member,
        MLDsaPrivateKeyParameters recipientKey)
        => new(member.UserId, member.Fingerprint, Sign(UserSetEntryMessage(policy, member), recipientKey));

    /// <summary>Verifies one entry against the pinned recipient. VerifyPolicy is still required
    /// to check authorization of the complete roster, including removal of an entry.</summary>
    public static bool VerifyUserSetEntry(V8SlotPolicy policy, V8SignedUserSetEntry entry,
        V8SlotSignerPin trustedRecipient, byte[] recipientPublicKey)
    {
        if (!string.Equals(policy.RecipientId, trustedRecipient.UserId, StringComparison.Ordinal)
            || !MatchesPin(recipientPublicKey, trustedRecipient.Fingerprint))
            return false;
        try
        {
            return Verify(UserSetEntryMessage(policy, new(entry.UserId, entry.Fingerprint)),
                entry.Signature, recipientPublicKey);
        }
        catch (ArgumentException) { return false; }
    }

    public static byte[] SignPolicy(V8SlotPolicy policy, MLDsaPrivateKeyParameters key)
        => Sign(PolicyMessage(policy), key);

    public static byte[] SignAttachment(V8SlotAttachment attachment, MLDsaPrivateKeyParameters key)
        => Sign(AttachmentMessage(attachment), key);

    public static bool VerifyPolicy(V8SlotPolicy policy, byte[] signature, V8SlotSignerPin trustedRecipient,
        byte[] recipientPublicKey, Guid expectedDeploymentId, Guid expectedSlotId, int minimumPolicyGeneration)
    {
        if (minimumPolicyGeneration < 1 || policy.Generation < minimumPolicyGeneration
            || policy.DeploymentId != expectedDeploymentId || policy.SlotId != expectedSlotId
            || !string.Equals(policy.RecipientId, trustedRecipient.UserId, StringComparison.Ordinal)
            || !MatchesPin(recipientPublicKey, trustedRecipient.Fingerprint))
            return false;
        try { return Verify(PolicyMessage(policy), signature, recipientPublicKey); }
        catch (ArgumentException) { return false; }
    }

    public static bool VerifyAttachment(V8SlotPolicy policy, byte[] policySignature, V8SlotSignerPin trustedRecipient,
        byte[] recipientPublicKey, V8SlotAttachment attachment, byte[] attachmentSignature, byte[] ownerPublicKey,
        byte[] presentedSlotEncryptionKey, Guid expectedDeploymentId, Guid expectedSlotId, Guid expectedVolumeId, int expectedKeyEpoch,
        int minimumPolicyGeneration)
    {
        if (attachment.DeploymentId != expectedDeploymentId || attachment.SlotId != expectedSlotId
            || attachment.VolumeId != expectedVolumeId || attachment.PolicyGeneration != policy.Generation
            || attachment.KeyEpoch != expectedKeyEpoch
            || !MatchesSlotEncryptionKey(policy, presentedSlotEncryptionKey)
            || !string.Equals(attachment.RecipientId, policy.RecipientId, StringComparison.Ordinal)
            || !VerifyPolicy(policy, policySignature, trustedRecipient, recipientPublicKey,
                expectedDeploymentId, expectedSlotId, minimumPolicyGeneration))
            return false;

        if (!CryptographicOperations.FixedTimeEquals(GetPolicyDigest(policy), attachment.SlotPolicySha256)) return false;
        var pin = policy.Owners.SingleOrDefault(p => string.Equals(p.UserId, attachment.OwnerId, StringComparison.Ordinal));
        if (pin is null || !MatchesPin(ownerPublicKey, pin.Fingerprint)) return false;
        try { return Verify(AttachmentMessage(attachment), attachmentSignature, ownerPublicKey); }
        catch (ArgumentException) { return false; }
    }

    private static bool MatchesPin(byte[] publicKey, string expected)
        => publicKey.Length == PublicKeyLength && IsFingerprint(expected)
            && CryptographicOperations.FixedTimeEquals(Convert.FromHexString(GetFingerprint(publicKey)),
                Convert.FromHexString(expected));

    private static bool IsFingerprint(string fingerprint)
        => fingerprint.Length == 2 * HashLength && fingerprint.All(Uri.IsHexDigit);

    internal static byte[] Sign(byte[] message, MLDsaPrivateKeyParameters key)
    {
        var signer = new MLDsaSigner(MLDsaParameters.ml_dsa_65, deterministic: false);
        signer.Init(true, key);
        signer.BlockUpdate(message, 0, message.Length);
        return signer.GenerateSignature();
    }

    internal static bool Verify(byte[] message, byte[] signature, byte[] publicKey)
    {
        if (signature.Length != SignatureLength) return false;
        var signer = new MLDsaSigner(MLDsaParameters.ml_dsa_65, deterministic: false);
        signer.Init(false, MLDsaPublicKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_65, publicKey));
        signer.BlockUpdate(message, 0, message.Length);
        return signer.VerifySignature(signature);
    }

    internal static byte[] PolicyMessage(V8SlotPolicy policy)
    {
        if (policy.MaxVolumes is < 1 or > 1024 || policy.Generation < 1
            || policy.SlotPublicKeySha256.Length != HashLength || policy.Owners.Count > 64
            || policy.DerivationSalt.Length != V8SlotIdentity.SaltSize || policy.DerivationVersion != V8SlotIdentity.DerivationVersion)
            throw new ArgumentException("Invalid V8 slot policy.", nameof(policy));
        var owners = policy.Owners.OrderBy(o => o.UserId, StringComparer.Ordinal).ToArray();
        if (owners.Select(o => o.UserId).Distinct(StringComparer.Ordinal).Count() != owners.Length)
            throw new ArgumentException("Duplicate V8 slot owner.", nameof(policy));

        List<V7ContextField> fields =
        [
            Id("deployment", policy.DeploymentId),
            Id("slot", policy.SlotId),
            UserId("recipient", policy.RecipientId),
            V7ContextField.Bytes("slotKeyHash", policy.SlotPublicKeySha256),
            V7ContextField.Bytes("derivationSalt", policy.DerivationSalt),
            V7ContextField.Int32("derivationVersion", policy.DerivationVersion),
            V7ContextField.Int32("maxVolumes", policy.MaxVolumes),
            V7ContextField.Int32("generation", policy.Generation),
            V7ContextField.Int32("ownerCount", owners.Length),
        ];
        foreach (var owner in owners)
        {
            if (!IsFingerprint(owner.Fingerprint))
                throw new ArgumentException("Invalid V8 slot owner fingerprint.", nameof(policy));
            fields.Add(UserId("owner", owner.UserId));
            fields.Add(V7ContextField.Bytes("ownerSigningKey", Convert.FromHexString(owner.Fingerprint)));
        }

        return V7BinaryEncoding.EncodeDomain("CistaNAS/v8/signed-slot-policy/ml-dsa-65/1", fields.ToArray());
    }

    internal static byte[] UserSetEntryMessage(V8SlotPolicy policy, V8SlotSignerPin member)
    {
        if (!IsFingerprint(member.Fingerprint) || !policy.Owners.Any(owner =>
            string.Equals(owner.UserId, member.UserId, StringComparison.Ordinal)
            && string.Equals(owner.Fingerprint, member.Fingerprint, StringComparison.OrdinalIgnoreCase)))
            throw new ArgumentException("The user-set entry is not in this V8 slot policy.", nameof(member));
        return V7BinaryEncoding.EncodeDomain("CistaNAS/v8/signed-user-set-entry/ml-dsa-65/1",
            Id("deployment", policy.DeploymentId),
            Id("slot", policy.SlotId),
            UserId("recipient", policy.RecipientId),
            V7ContextField.Int32("policyGeneration", policy.Generation),
            V7ContextField.Bytes("policyHash", GetPolicyDigest(policy)),
            UserId("userId", member.UserId),
            V7ContextField.Bytes("userSigningFingerprint", Convert.FromHexString(member.Fingerprint)));
    }

    internal static byte[] AttachmentMessage(V8SlotAttachment attachment)
    {
        if (attachment.PolicyGeneration < 1 || attachment.KeyEpoch < 1
            || attachment.SlotPolicySha256.Length != HashLength
            || attachment.EncryptedKeyEnvelope.Length is < 1 or > 65536)
            throw new ArgumentException("Invalid V8 volume attachment.", nameof(attachment));
        return V7BinaryEncoding.EncodeDomain("CistaNAS/v8/signed-slot-attachment/ml-dsa-65/1",
            Id("deployment", attachment.DeploymentId),
            Id("slot", attachment.SlotId),
            UserId("recipient", attachment.RecipientId),
            UserId("owner", attachment.OwnerId),
            Id("volume", attachment.VolumeId),
            V7ContextField.Int32("policyGeneration", attachment.PolicyGeneration),
            V7ContextField.Bytes("policyHash", attachment.SlotPolicySha256),
            V7ContextField.Int32("keyEpoch", attachment.KeyEpoch),
            V7ContextField.Bytes("encryptedEnvelope", attachment.EncryptedKeyEnvelope));
    }

    private static V7ContextField Id(string name, Guid value)
        => value == Guid.Empty ? throw new ArgumentException("Missing V8 identifier.", name)
            : V7ContextField.String(name, value.ToString("N"));

    private static V7ContextField UserId(string name, string value)
    {
        ArgumentException.ThrowIfNullOrEmpty(value);
        if (Utf8.GetByteCount(value) > 256) throw new ArgumentException("Invalid V8 account ID.", name);
        return V7ContextField.Bytes(name, Utf8.GetBytes(value));
    }
}
