using System.Security.Cryptography;
using System.Text;
using CistaNAS.Shared.Crypto.V7;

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
        {
        using var key = DerivePrivateKey(passphraseUtf8, salt, version, deploymentId, userId);
        return key.GetPublicKeyEncoded();
    }

    /// <summary>Sign a complete policy and its user-set entries with one passphrase operation.</summary>
    public static V8SignedSlotPolicy SignPolicy(ReadOnlySpan<byte> passphraseUtf8, ReadOnlySpan<byte> salt,
        int version, Guid deploymentId, V8SlotSignerPin enrolledIdentity, V8SlotPolicy policy)
    {
        if (policy.DeploymentId != deploymentId
            || !string.Equals(policy.RecipientId, enrolledIdentity.UserId, StringComparison.Ordinal))
            throw new ArgumentException("The V8 policy does not belong to the enrolled identity.", nameof(policy));

        var owners = policy.Owners.ToArray();
        policy = policy with { Owners = owners };
        using var key = DerivePrivateKey(passphraseUtf8, salt, version, deploymentId, enrolledIdentity.UserId);
        RequireEnrolledKey(key, enrolledIdentity);
        var signature = key.Sign(V8SlotSignatures.PolicyMessage(policy));
        var entries = owners.Select(owner => new V8SignedUserSetEntry(owner.UserId, owner.Fingerprint, key.Sign(V8SlotSignatures.UserSetEntryMessage(policy, owner)))).ToArray();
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

        using var key = DerivePrivateKey(passphraseUtf8, salt, version, deploymentId, enrolledIdentity.UserId);
        RequireEnrolledKey(key, enrolledIdentity);
        return key.Sign(V8SlotSignatures.AttachmentMessage(attachment));
    }

    /// <summary>Signs an exact initial public owner wrap; no server secret or volume key is retained.</summary>
    public static V8SignedOwnerVolumeBootstrap SignOwnerVolumeCreation(ReadOnlySpan<byte> communicationPassphrase,
        ReadOnlySpan<byte> salt, int version, V8OwnerBootstrapScope scope, V8SlotSignerPin enrolledIdentity,
        V8OwnerPasswordWrap wrap)
    {
        if (scope.OwnerId != enrolledIdentity.UserId) throw new ArgumentException("The initial volume does not belong to this signer.");
        var snapshot = V8OwnerVolumeCreationVerification.SnapshotWrap(wrap);
        byte[] digest = V8OwnerVolumeCreationVerification.WrapDigest(snapshot);
        byte[] message = V8OwnerVolumeCreationVerification.SigningMessage(scope, enrolledIdentity.Fingerprint, digest);
        using var key = DerivePrivateKey(communicationPassphrase, salt, version, scope.DeploymentId, scope.OwnerId);
        RequireEnrolledKey(key, enrolledIdentity);
        return new(snapshot, new(scope, enrolledIdentity.Fingerprint.ToUpperInvariant(), digest, key.Sign(message)));
    }

    private static void RequireEnrolledKey(V8CommunicationSigningKey key, V8SlotSignerPin enrolledIdentity)
    {
        if (!string.Equals(V8SlotSignatures.GetFingerprint(key.GetPublicKeyEncoded()),
            enrolledIdentity.Fingerprint, StringComparison.OrdinalIgnoreCase))
            throw new CryptographicException("The communication passphrase or metadata does not match the enrolled identity.");
    }

    // The browser fixed Argon2id provider supplies only its ephemeral base.
    // Keep the exact contextual HKDF and enrolled key proof shared with
    // native signing. No expanded private key object is cached.
    internal static ScopedSigner CreateScopedSignerFromArgonBase(byte[] baseKey, byte[] salt, int version,
        Guid deploymentId, V8SlotSignerPin pin)
    {
        ArgumentNullException.ThrowIfNull(pin);
        byte[] seed = DeriveSeedFromArgonBase(baseKey, salt, version, deploymentId, pin.UserId);
        try
        {
            using var key = V8CommunicationSigningKey.FromSeed(seed);
            RequireEnrolledKey(key, pin);
            return new ScopedSigner(deploymentId, pin, seed);
        }
        catch { CryptographicOperations.ZeroMemory(seed); throw; }
    }

    private static byte[] DeriveSeedFromArgonBase(byte[] baseKey, byte[] salt, int version,
        Guid deploymentId, string userId)
    {
        if (baseKey is not { Length: SeedSize } || salt is not { Length: SaltSize }
            || version != DerivationVersion || deploymentId == Guid.Empty)
            throw new CryptographicException("Invalid V8 communication derivation scope.");
        ArgumentException.ThrowIfNullOrEmpty(userId);
        if (StrictUtf8.GetByteCount(userId) > 256)
            throw new ArgumentException("Invalid V8 communication identity user ID.", nameof(userId));
        byte[] context = V7BinaryEncoding.EncodeDomain("CistaNAS/v8/communication-identity",
            V7ContextField.Int32("version", version),
            V7ContextField.String("algorithm", V8SlotSignatures.Algorithm),
            V7ContextField.String("deploymentId", deploymentId.ToString("N")),
            V7ContextField.String("userId", userId));
        return HKDF.DeriveKey(HashAlgorithmName.SHA512, baseKey, SeedSize, salt, context);
    }

    internal sealed class ScopedSigner : IDisposable
    {
        private readonly object _gate = new();
        private readonly Guid _deployment;
        private readonly V8SlotSignerPin _pin;
        private byte[]? _seed;
        internal ScopedSigner(Guid deployment, V8SlotSignerPin pin, byte[] seed)
            => (_deployment, _pin, _seed) = (deployment, pin, seed);

        internal bool IsBoundTo(Guid deployment, V8SlotSignerPin pin)
        {
            lock (_gate) return _seed is not null && deployment == _deployment
                && string.Equals(pin.UserId, _pin.UserId, StringComparison.Ordinal)
                && string.Equals(pin.Fingerprint, _pin.Fingerprint, StringComparison.OrdinalIgnoreCase);
        }

        internal byte[] SignStatement(Guid deployment, V8SlotSignerPin pin, byte[] message)
        {
            lock (_gate)
            {
                if (!IsBoundTo(deployment, pin)) throw new CryptographicException("The V8 signing scope changed.");
                using var key = V8CommunicationSigningKey.FromSeed(_seed!);
                RequireEnrolledKey(key, _pin);
                return key.Sign(message);
            }
        }

        internal byte[] SignAttachment(Guid deployment, V8SlotSignerPin pin, V8SlotAttachment attachment)
        {
            lock (_gate)
            {
                if (!IsBoundTo(deployment, pin) || attachment.DeploymentId != deployment || attachment.OwnerId != pin.UserId)
                    throw new CryptographicException("The V8 attachment signing scope changed.");
                using var key = V8CommunicationSigningKey.FromSeed(_seed!);
                RequireEnrolledKey(key, _pin);
                return key.Sign(V8SlotSignatures.AttachmentMessage(attachment));
            }
        }

        internal V8SignedSlotPolicy SignPolicy(Guid deployment, V8SlotSignerPin pin, V8SlotPolicy policy)
        {
            lock (_gate)
            {
                if (!IsBoundTo(deployment, pin) || policy.DeploymentId != deployment || policy.RecipientId != pin.UserId)
                    throw new CryptographicException("The V8 policy signing scope changed.");
                policy = policy with { Owners = policy.Owners.ToArray() };
                using var key = V8CommunicationSigningKey.FromSeed(_seed!);
                RequireEnrolledKey(key, _pin);
                return new(key.Sign(V8SlotSignatures.PolicyMessage(policy)),
                    policy.Owners.Select(owner => new V8SignedUserSetEntry(owner.UserId, owner.Fingerprint, key.Sign(V8SlotSignatures.UserSetEntryMessage(policy, owner)))).ToArray());
            }
        }

        internal V8ConferredFileProof SignFileProof(Guid deployment, V8SlotSignerPin pin,
            V8PinnedReadScope scope, ReadOnlySpan<byte> encryptedMetadata)
        {
            if (!V8ConferredFileVerification.ValidScope(scope) || scope.File.DeploymentId != deployment
                || encryptedMetadata.Length is < 1 or > V8ConferredFileVerification.MaxEncryptedMetadataBytes)
                throw new ArgumentException("The statement must match an exact file in the enrolled deployment.", nameof(scope));
            byte[] digest = SHA256.HashData(encryptedMetadata);
            var statement = V8ConferredFileVerification.SigningMessage(scope, pin.UserId, digest);
            return new(scope, pin.UserId, digest, SignStatement(deployment, pin, statement));
        }

        public void Dispose()
        {
            lock (_gate)
            {
                if (_seed is { } seed) CryptographicOperations.ZeroMemory(seed);
                _seed = null;
            }
        }
    }

    private static V8CommunicationSigningKey DerivePrivateKey(ReadOnlySpan<byte> passphraseUtf8,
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

        byte[] saltBytes = salt.ToArray();
        byte[] passwordBytes = passphraseUtf8.ToArray();
        byte[]? baseKey = null;
        byte[]? seed = null;
        try
        {
            // Fixed v1 parameters; never take KDF costs from network metadata.
            baseKey = Argon2idKdf.Derive(passwordBytes, saltBytes, timeCost: 4,
                memoryKiB: 65536, parallelism: 4, length: SeedSize);
            seed = DeriveSeedFromArgonBase(baseKey, saltBytes, version, deploymentId, userId);
            // The operation owns and disposes its platform key. On unsupported platforms
            // the managed fallback cannot explicitly erase its expanded key.
            return V8CommunicationSigningKey.FromSeed(seed);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
            if (baseKey is not null) CryptographicOperations.ZeroMemory(baseKey);
            if (seed is not null) CryptographicOperations.ZeroMemory(seed);
        }
    }
}
