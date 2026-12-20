using System.Security.Cryptography;
using System.Text;
using CistaNAS.Shared.Crypto.V7;
using Org.BouncyCastle.Crypto.Parameters;

namespace CistaNAS.Shared.Crypto.V8;

public sealed record V8SignedSlotPolicy(byte[] Signature, IReadOnlyList<V8SignedUserSetEntry> UserSet);

/// <summary>
/// Client-side communication identity for V8. Persist only the public key, origin, salt and
/// derivation version. One identity is reused across an account's slots and attachments.
/// Signing requires the locally enrolled fingerprint and independently known deployment ID.
/// </summary>
/// <remarks>
/// Inputs must use the same exact UTF-8 bytes on every device (no hidden normalization).
/// Use a strong, unique communication passphrase: the public key allows offline verification
/// of guesses. Changing the passphrase is an identity rotation, not a credential reset.
/// </remarks>
public static partial class V8CommunicationIdentity
{
    public const int DerivationVersion = 1;
    public const int SaltSize = 32;
    private const int SeedSize = 32;
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    public static byte[] CreateSalt() => RandomNumberGenerator.GetBytes(SaltSize);

    /// <summary>Derive the public half for local enrollment. This does not enroll or trust a contact.</summary>
    public static byte[] DerivePublicKey(ReadOnlySpan<byte> passphraseUtf8, ReadOnlySpan<byte> salt,
        int version, Guid deploymentId, string userId)
        => DerivePrivateKey(passphraseUtf8, salt, version, deploymentId, userId).GetPublicKeyEncoded();

    /// <summary>Sign a complete policy and its user-set entries with one passphrase operation.</summary>
    public static V8SignedSlotPolicy SignPolicy(ReadOnlySpan<byte> passphraseUtf8, ReadOnlySpan<byte> salt,
        int version, Guid deploymentId, V8SlotSignerPin enrolledIdentity, V8SlotPolicy policy)
    {
        if (policy.DeploymentId != deploymentId
            || !string.Equals(policy.RecipientId, enrolledIdentity.UserId, StringComparison.Ordinal))
            throw new ArgumentException("The V8 policy does not belong to the enrolled identity.", nameof(policy));

        var owners = policy.Owners.ToArray();
        policy = policy with { Owners = owners };
        var key = DerivePrivateKey(passphraseUtf8, salt, version, deploymentId, enrolledIdentity.UserId);
        RequireEnrolledKey(key, enrolledIdentity);
        var signature = V8SlotSignatures.SignPolicy(policy, key);
        var entries = owners.Select(owner => V8SlotSignatures.SignUserSetEntry(policy, owner, key)).ToArray();
        return new V8SignedSlotPolicy(signature, entries);
    }

    /// <summary>Sign a specific owner attachment. The caller must first verify the recipient's
    /// policy and slot encryption key against a trusted pin; this method does not authorize it.</summary>
    public static byte[] SignAttachment(ReadOnlySpan<byte> passphraseUtf8, ReadOnlySpan<byte> salt,
        int version, Guid deploymentId, V8SlotSignerPin enrolledIdentity, V8SlotAttachment attachment)
    {
        if (attachment.DeploymentId != deploymentId
            || !string.Equals(attachment.OwnerId, enrolledIdentity.UserId, StringComparison.Ordinal))
            throw new ArgumentException("The V8 attachment does not belong to the enrolled identity.", nameof(attachment));

        var key = DerivePrivateKey(passphraseUtf8, salt, version, deploymentId, enrolledIdentity.UserId);
        RequireEnrolledKey(key, enrolledIdentity);
        return V8SlotSignatures.SignAttachment(attachment, key);
    }

    private static void RequireEnrolledKey(MLDsaPrivateKeyParameters key, V8SlotSignerPin enrolledIdentity)
    {
        if (!string.Equals(V8SlotSignatures.GetFingerprint(key.GetPublicKeyEncoded()),
            enrolledIdentity.Fingerprint, StringComparison.OrdinalIgnoreCase))
            throw new CryptographicException("The communication passphrase or metadata does not match the enrolled identity.");
    }

    private static MLDsaPrivateKeyParameters DerivePrivateKey(ReadOnlySpan<byte> passphraseUtf8,
        ReadOnlySpan<byte> salt, int version, Guid deploymentId, string userId)
    {
        if (version != DerivationVersion)
            throw new CryptographicException("Unsupported V8 communication identity derivation version.");
        if (salt.Length != SaltSize)
            throw new ArgumentException("Invalid V8 communication identity salt.", nameof(salt));
        if (deploymentId == Guid.Empty)
            throw new ArgumentException("A deployment ID is required.", nameof(deploymentId));
        ArgumentException.ThrowIfNullOrEmpty(userId);
        if (StrictUtf8.GetByteCount(userId) > 256)
            throw new ArgumentException("Invalid V8 communication identity user ID.", nameof(userId));
        if (passphraseUtf8.Length is < 1 or > 1024)
            throw new ArgumentException("Invalid V8 communication passphrase length.", nameof(passphraseUtf8));
        try { StrictUtf8.GetCharCount(passphraseUtf8); }
        catch (DecoderFallbackException)
        {
            // Do not expose offending password bytes in the exception text or inner exception.
            throw new ArgumentException("The V8 communication passphrase is not valid UTF-8.", nameof(passphraseUtf8));
        }

        byte[] context = V7BinaryEncoding.EncodeDomain("CistaNAS/v8/communication-identity",
            V7ContextField.Int32("version", version),
            V7ContextField.String("algorithm", V8SlotSignatures.Algorithm),
            V7ContextField.String("deploymentId", deploymentId.ToString("N")),
            V7ContextField.String("userId", userId));
        byte[] saltBytes = salt.ToArray();
        byte[] passwordBytes = passphraseUtf8.ToArray();
        byte[]? baseKey = null;
        byte[]? seed = null;
        try
        {
            // Fixed v1 parameters; never take KDF costs from network metadata.
            baseKey = Argon2idKdf.Derive(passwordBytes, saltBytes, timeCost: 4,
                memoryKiB: 65536, parallelism: 4, length: SeedSize);
            seed = HKDF.DeriveKey(HashAlgorithmName.SHA512, baseKey, SeedSize, saltBytes, context);
            // The library retains expanded key material in managed memory and does not expose
            // erasure. Do not expose, serialize or cache that key object beyond the operation.
            return MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_65, seed);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
            if (baseKey is not null) CryptographicOperations.ZeroMemory(baseKey);
            if (seed is not null) CryptographicOperations.ZeroMemory(seed);
        }
    }
}
