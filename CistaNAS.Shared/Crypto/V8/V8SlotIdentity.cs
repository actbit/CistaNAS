using System.Security.Cryptography;
using System.Text;
using CistaNAS.Shared.Crypto.V7;

namespace CistaNAS.Shared.Crypto.V8;

/// <summary>Versioned recipient key derivation for a recipient-defined V8 slot.</summary>
public static class V8SlotIdentity
{
    public const int DerivationVersion = 1;
    public const int SaltSize = 32;
    private const int SeedSize = 32;
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    public static byte[] CreateSalt() => RandomNumberGenerator.GetBytes(SaltSize);

    /// <summary>Returns only the public half. The private key and derivation buffers are ephemeral.</summary>
    public static byte[] DerivePublicKey(string passphrase, byte[] salt, int version,
        Guid slotId, string recipientId)
    {
        var pair = DeriveKeyPair(passphrase, salt, version, slotId, recipientId);
        try { return V7HybridKemProvider.SerializePublicKey(pair.PublicKey); }
        finally { ClearPrivateKey(pair.PrivateKey); }
    }

    /// <summary>Derives the public key without making a managed string copy of a UTF-8 passphrase.
    /// The caller is responsible for clearing the original passphrase buffer.</summary>
    public static byte[] DerivePublicKey(ReadOnlySpan<byte> passphraseUtf8, byte[] salt, int version,
        Guid slotId, string recipientId)
    {
        var pair = DeriveKeyPair(passphraseUtf8, salt, version, slotId, recipientId);
        try { return V7HybridKemProvider.SerializePublicKey(pair.PublicKey); }
        finally { ClearPrivateKey(pair.PrivateKey); }
    }

    /// <remarks>The caller must clear the private half in a finally block.</remarks>
    internal static V7HybridKemKeyPair DeriveKeyPair(string passphrase, byte[] salt, int version,
        Guid slotId, string recipientId)
    {
        ArgumentException.ThrowIfNullOrEmpty(passphrase);
        if (StrictUtf8.GetByteCount(passphrase) > 1024)
            throw new ArgumentException("V8 slot passphrase is too long.", nameof(passphrase));
        byte[] passwordBytes = StrictUtf8.GetBytes(passphrase);
        try { return DeriveKeyPairCore(passwordBytes, salt, version, slotId, recipientId); }
        finally { CryptographicOperations.ZeroMemory(passwordBytes); }
    }

    /// <remarks>The caller must clear the private half and their own passphrase buffer.</remarks>
    internal static V7HybridKemKeyPair DeriveKeyPair(ReadOnlySpan<byte> passphraseUtf8, byte[] salt, int version,
        Guid slotId, string recipientId)
    {
        if (passphraseUtf8.Length is < 1 or > 1024)
            throw new ArgumentException("Invalid V8 slot passphrase length.", nameof(passphraseUtf8));
        try { StrictUtf8.GetCharCount(passphraseUtf8); }
        catch (DecoderFallbackException)
        {
            throw new ArgumentException("The V8 slot passphrase is not valid UTF-8.", nameof(passphraseUtf8));
        }
        byte[] passwordBytes = passphraseUtf8.ToArray();
        try { return DeriveKeyPairCore(passwordBytes, salt, version, slotId, recipientId); }
        finally { CryptographicOperations.ZeroMemory(passwordBytes); }
    }

    private static V7HybridKemKeyPair DeriveKeyPairCore(byte[] passwordBytes, byte[] salt, int version,
        Guid slotId, string recipientId)
    {
        if (version != DerivationVersion)
            throw new CryptographicException("Unsupported V8 volume slot derivation version.");
        ArgumentNullException.ThrowIfNull(salt);
        if (salt.Length != SaltSize) throw new ArgumentException("Invalid V8 slot salt.", nameof(salt));
        if (slotId == Guid.Empty) throw new ArgumentException("A slot ID is required.", nameof(slotId));
        ArgumentException.ThrowIfNullOrEmpty(recipientId);
        if (StrictUtf8.GetByteCount(recipientId) > 256)
            throw new ArgumentException("Invalid V8 slot recipient ID.", nameof(recipientId));

        byte[] context = V7BinaryEncoding.EncodeDomain("CistaNAS/v8/slot-identity",
            V7ContextField.Int32("version", version),
            V7ContextField.String("slotId", slotId.ToString("N")),
            V7ContextField.String("recipientId", recipientId));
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

