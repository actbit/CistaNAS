using System.Security.Cryptography;
using System.Text;
using CistaNAS.Shared.Crypto.V7;

namespace CistaNAS.Shared.Crypto.V8;

/// <summary>Versioned recipient key derivation for a single V8 volume slot.</summary>
public static class V8SlotIdentity
{
    public const int DerivationVersion = 1;
    public const int SaltSize = 32;
    private const int SeedSize = 32;
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    public static byte[] CreateSalt() => RandomNumberGenerator.GetBytes(SaltSize);

    /// <summary>Returns only the public half. The private key and derivation buffers are ephemeral.</summary>
    public static byte[] DerivePublicKey(string passphrase, byte[] salt, int version,
        Guid volumeId, Guid slotId, string recipientId)
    {
        var pair = DeriveKeyPair(passphrase, salt, version, volumeId, slotId, recipientId);
        try { return V7HybridKemProvider.SerializePublicKey(pair.PublicKey); }
        finally { ClearPrivateKey(pair.PrivateKey); }
    }

    /// <remarks>The caller must clear the private half in a finally block.</remarks>
    internal static V7HybridKemKeyPair DeriveKeyPair(string passphrase, byte[] salt, int version,
        Guid volumeId, Guid slotId, string recipientId)
    {
        if (version != DerivationVersion)
            throw new CryptographicException("Unsupported V8 volume slot derivation version.");
        ArgumentNullException.ThrowIfNull(salt);
        if (salt.Length != SaltSize) throw new ArgumentException("Invalid V8 slot salt.", nameof(salt));
        if (volumeId == Guid.Empty) throw new ArgumentException("A volume ID is required.", nameof(volumeId));
        if (slotId == Guid.Empty) throw new ArgumentException("A slot ID is required.", nameof(slotId));
        ArgumentException.ThrowIfNullOrEmpty(recipientId);
        ArgumentException.ThrowIfNullOrEmpty(passphrase);
        if (StrictUtf8.GetByteCount(recipientId) > 256)
            throw new ArgumentException("Invalid V8 slot recipient ID.", nameof(recipientId));
        if (StrictUtf8.GetByteCount(passphrase) > 1024)
            throw new ArgumentException("V8 slot passphrase is too long.", nameof(passphrase));

        byte[] context = V7BinaryEncoding.EncodeDomain("CistaNAS/v8/slot-identity",
            V7ContextField.Int32("version", version),
            V7ContextField.String("volumeId", volumeId.ToString("N")),
            V7ContextField.String("slotId", slotId.ToString("N")),
            V7ContextField.String("recipientId", recipientId));
        byte[] passwordBytes = StrictUtf8.GetBytes(passphrase);
        byte[]? baseKey = null;
        byte[]? seed = null;
        try
        {
            // Fixed per version, never taken from untrusted metadata. Do not retune v1 in place.
            baseKey = Argon2idKdf.Derive(passwordBytes, salt, timeCost: 4,
                memoryKiB: 65536, parallelism: 4, length: SeedSize);
            seed = HKDF.DeriveKey(HashAlgorithmName.SHA512, baseKey, SeedSize, salt, context);
            return V7IdentityKey.Generate(seed);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
            if (baseKey is not null) CryptographicOperations.ZeroMemory(baseKey);
            if (seed is not null) CryptographicOperations.ZeroMemory(seed);
        }
    }

    internal static void ClearPrivateKey(V7HybridKemPrivateKey key)
    {
        CryptographicOperations.ZeroMemory(key.Sntrup761);
        CryptographicOperations.ZeroMemory(key.FrodoKem1344Shake);
    }
}

