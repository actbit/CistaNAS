using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;

namespace CistaNAS.Shared.Crypto.V8;

/// <summary>Expected authority for an initial V8 volume. Pass independently known values, not
/// identities copied from an untrusted response. This initial helper does not support key rotation.</summary>
public sealed record V8OwnerBootstrapScope(Guid DeploymentId, Guid VolumeId, string OwnerId, int ProtocolVersion, int KeyEpoch);

// These are the existing V7-shaped public password-wrap fields, not a V7 volume or a file DEK.
public sealed record V8OwnerPasswordWrap(string WrapType, V8OwnerPasswordKdf Kdf, V8WrappedOwnerGroupKey WrappedMasterKey);
public sealed record V8OwnerPasswordKdf(string Algorithm, int Iterations, int MemoryKiB, int TimeCost, int Parallelism, byte[] Salt);
public sealed record V8WrappedOwnerGroupKey(string Algorithm, byte[] Nonce, byte[] Ciphertext, byte[] Tag);

/// <summary>Owns a clearable GroupKey buffer. Borrow only while this instance is live, on the
/// caller's operation thread; do not retain the span or dispose concurrently with use.</summary>
public sealed class V8OwnerGroupKey : IDisposable
{
    private byte[]? _key;
    internal V8OwnerGroupKey(byte[] key) => _key = key;

    public ReadOnlySpan<byte> Borrow()
        => _key ?? throw new ObjectDisposedException(nameof(V8OwnerGroupKey));

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _key, null) is { } key)
            CryptographicOperations.ZeroMemory(key);
    }
}

/// <summary>Local bootstrap result. Send only <see cref="PasswordWrap"/> to the server.</summary>
public sealed class V8OwnerBootstrapMaterial : IDisposable
{
    internal V8OwnerBootstrapMaterial(V8OwnerPasswordWrap passwordWrap, byte[] groupKey)
        => (PasswordWrap, GroupKey) = (passwordWrap, new V8OwnerGroupKey(groupKey));

    public V8OwnerPasswordWrap PasswordWrap { get; }
    [JsonIgnore]
    public V8OwnerGroupKey GroupKey { get; }

    public void Dispose() => GroupKey.Dispose();
}

/// <summary>Owner-only initial V8 GroupKey wrapping. Reuses the existing owner password KDF
/// and AES-GCM wrapper with a V8 scoped salt identity; does not accept V7, slot or DEK envelopes.</summary>
public static class V8OwnerPasswordBootstrap
{
    public const int ProtocolVersion = 8;
    public const int InitialKeyEpoch = 1;
    public const string WrapType = "password";
    public const string WrappingAlgorithm = "aes-256-gcm";
    // These are the existing initial V7 owner costs, frozen for this V8 bootstrap profile.
    private static readonly KdfSpec Profile = new(KdfSpec.Argon2id, 600_000, 65_536, 4, 4);
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    /// <summary>Creates a new random GroupKey and its public wrap. The caller clears their UTF-8
    /// passphrase buffer and disposes the returned material; neither the phrase nor KEK is retained.</summary>
    public static V8OwnerBootstrapMaterial Create(V8OwnerBootstrapScope scope, ReadOnlySpan<byte> passphraseUtf8)
    {
        string binding = GetBinding(scope);
        byte[] salt = KeyDerivation.NewSalt();
        byte[] kek = DeriveKek(binding, passphraseUtf8, salt);
        byte[]? groupKey = null;
        try
        {
            groupKey = E2eeCrypto.GenerateMasterKey();
            var (nonce, ciphertext, tag) = E2eeCrypto.WrapMasterKey(groupKey, kek, WrappingAlgorithm);
            var passwordWrap = new V8OwnerPasswordWrap(WrapType,
                new V8OwnerPasswordKdf(Profile.Algorithm, Profile.Iterations, Profile.MemoryKiB,
                    Profile.TimeCost, Profile.Parallelism, salt),
                new V8WrappedOwnerGroupKey(WrappingAlgorithm, nonce, ciphertext, tag));
            return new V8OwnerBootstrapMaterial(passwordWrap, groupKey);
        }
        catch
        {
            if (groupKey is not null) CryptographicOperations.ZeroMemory(groupKey);
            throw;
        }
        finally { CryptographicOperations.ZeroMemory(kek); }
    }

    /// <summary>Opens only a matching initial V8 owner wrap. A wrong passphrase or different
    /// deployment, volume, or stable owner ID cannot authenticate the ciphertext. The caller
    /// clears their own passphrase buffer and disposes the returned GroupKey.</summary>
    public static V8OwnerGroupKey Open(V8OwnerBootstrapScope scope, V8OwnerPasswordWrap? passwordWrap,
        ReadOnlySpan<byte> passphraseUtf8)
    {
        string binding = GetBinding(scope);
        if (!HasSupportedWrap(passwordWrap))
            throw new CryptographicException("Invalid or unsupported V8 owner password wrap.");

        var kdf = passwordWrap!.Kdf;
        var wrapped = passwordWrap.WrappedMasterKey;
        byte[] salt = kdf.Salt.ToArray();
        byte[] nonce = wrapped.Nonce.ToArray();
        byte[] ciphertext = wrapped.Ciphertext.ToArray();
        byte[] tag = wrapped.Tag.ToArray();
        byte[] kek = DeriveKek(binding, passphraseUtf8, salt);
        byte[]? groupKey = null;
        try
        {
            groupKey = E2eeCrypto.UnwrapMasterKey(nonce, ciphertext, tag, kek, WrappingAlgorithm);
            return new V8OwnerGroupKey(groupKey);
        }
        catch
        {
            if (groupKey is not null) CryptographicOperations.ZeroMemory(groupKey);
            throw;
        }
        finally { CryptographicOperations.ZeroMemory(kek); }
    }

    /// <summary>Checks only public format and cost bounds. A client must still authenticate with Open.</summary>
    public static bool HasSupportedWrap(V8OwnerPasswordWrap? passwordWrap) =>
        passwordWrap is
            {
                WrapType: WrapType,
                Kdf: { Salt.Length: KeyDerivation.SaltSize } kdf,
                WrappedMasterKey:
                {
                    Algorithm: WrappingAlgorithm,
                    Nonce.Length: E2eeCrypto.GcmNonceSize,
                    Ciphertext.Length: E2eeCrypto.MasterKeySize,
                    Tag.Length: E2eeCrypto.GcmTagSize,
                },
            } && kdf.Algorithm == Profile.Algorithm && kdf.Iterations == Profile.Iterations
              && kdf.MemoryKiB == Profile.MemoryKiB && kdf.TimeCost == Profile.TimeCost
              && kdf.Parallelism == Profile.Parallelism;

    internal static string GetBinding(V8OwnerBootstrapScope scope)
    {
        ArgumentNullException.ThrowIfNull(scope);
        if (scope.ProtocolVersion != ProtocolVersion || scope.KeyEpoch != InitialKeyEpoch
            || scope.DeploymentId == Guid.Empty || scope.VolumeId == Guid.Empty || !V8ContactIdentity.IsUserId(scope.OwnerId))
            throw new ArgumentException("Expected an initial V8 deployment, volume, and stable owner.", nameof(scope));

        // GUIDs are fixed-width, and the exact unnormalized stable owner ID is the final field.
        // The existing KDF hashes these UTF-8 identity bytes into its salt; no envelope field changes.
        return $"CistaNAS/v8/owner-password/v1/{scope.DeploymentId:N}/{scope.VolumeId:N}/epoch-1/{scope.OwnerId}";
    }

    private static byte[] DeriveKek(string binding, ReadOnlySpan<byte> passphraseUtf8, byte[] salt)
    {
        if (passphraseUtf8.Length is < 1 or > 1024)
            throw new ArgumentException("Invalid V8 owner passphrase length.", nameof(passphraseUtf8));
        try { StrictUtf8.GetCharCount(passphraseUtf8); }
        catch (DecoderFallbackException)
        {
            throw new ArgumentException("The V8 owner passphrase is not valid UTF-8.", nameof(passphraseUtf8));
        }
        byte[] passwordBytes = passphraseUtf8.ToArray();
        try { return KeyDerivation.DeriveArgon2KekUtf8(binding, passwordBytes, salt, Profile); }
        finally { CryptographicOperations.ZeroMemory(passwordBytes); }
    }
}
