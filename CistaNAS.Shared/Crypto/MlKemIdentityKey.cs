using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;

namespace CistaNAS.Shared.Crypto;

/// <summary>
/// Deterministic ML-KEM-768 identity derived from the E2EE key password.
/// Only the public encapsulation key is registered on the server. The private
/// seed is recreated in memory when needed and is never persisted.
/// </summary>
public static class MlKemIdentityKey
{
    public const string Algorithm = "ml-kem-768";
    public const int CurrentDerivationVersion = 1;
    public const int IdentitySaltSize = 32;
    public const int PrivateSeedSize = 64;
    public const int PublicKeySize = 1184;
    public const int CiphertextSize = 1088;
    public const int SharedSecretSize = 32;
    public const string KdfDomainContext = "CistaNAS-ML-KEM-768-Identity-v1";

    private static MLKemParameters Parameters => MLKemParameters.ml_kem_768;

    public static byte[] GenerateIdentitySalt() => RandomNumberGenerator.GetBytes(IdentitySaltSize);

    public static byte[] DeriveSeed(string username, ReadOnlySpan<char> password,
        byte[] identitySalt, KdfSpec spec)
    {
        ArgumentException.ThrowIfNullOrEmpty(username);
        ArgumentNullException.ThrowIfNull(identitySalt);
        if (identitySalt.Length is < 8 or > 1024)
            throw new ArgumentOutOfRangeException(nameof(identitySalt), "identity salt は 8〜1024 バイトである必要があります。");

        string normalized = EcdhIdentityKey.NormalizeUsername(username);
        byte[] ikm = KeyDerivation.DeriveKek(normalized, password.ToString(), identitySalt, spec, 32);
        try
        {
            return DeriveSeedFromKek(normalized, identitySalt, ikm);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ikm);
        }
    }

    /// <summary>
    /// Derives the identity seed from an already-derived 32-byte KEK.
    /// Browser clients use this after running the existing JS KDF implementation,
    /// avoiding a second, slower managed Argon2id implementation in WASM.
    /// </summary>
    public static byte[] DeriveSeedFromKek(string username, byte[] identitySalt, byte[] kek)
    {
        ArgumentException.ThrowIfNullOrEmpty(username);
        ArgumentNullException.ThrowIfNull(identitySalt);
        ArgumentNullException.ThrowIfNull(kek);
        if (identitySalt.Length is < 8 or > 1024)
            throw new ArgumentOutOfRangeException(nameof(identitySalt), "identity salt は 8〜1024 バイトである必要があります。");
        if (kek.Length != 32)
            throw new CryptographicException($"ML-KEM identity KEK の長さが不正です ({kek.Length}B)。");

        string normalized = EcdhIdentityKey.NormalizeUsername(username);
        byte[] info = Encoding.UTF8.GetBytes(KdfDomainContext + normalized);
        try
        {
            return E2eeCrypto.HkdfSha256(kek, identitySalt, info, PrivateSeedSize);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(info);
        }
    }

    /// <summary>Returns the raw ML-KEM encapsulation key and the private seed.</summary>
    public static (byte[] PublicKey, byte[] PrivateSeed) DeriveKeyPair(
        string username, string password, byte[] identitySalt, KdfSpec spec)
    {
        byte[] seed = DeriveSeed(username, password.AsSpan(), identitySalt, spec);
        try
        {
            var privateKey = MLKemPrivateKeyParameters.FromSeed(Parameters, seed);
            return (privateKey.GetPublicKeyEncoded(), seed.ToArray());
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    /// <summary>Returns the identity key pair from a pre-derived 32-byte KEK.</summary>
    public static (byte[] PublicKey, byte[] PrivateSeed) DeriveKeyPairFromKek(
        string username, byte[] identitySalt, byte[] kek)
    {
        byte[] seed = DeriveSeedFromKek(username, identitySalt, kek);
        try
        {
            var privateKey = MLKemPrivateKeyParameters.FromSeed(Parameters, seed);
            return (privateKey.GetPublicKeyEncoded(), seed.ToArray());
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    public static (byte[] Ciphertext, byte[] SharedSecret) Encapsulate(byte[] recipientPublicKey)
    {
        ValidatePublicKey(recipientPublicKey);
        var publicKey = MLKemPublicKeyParameters.FromEncoding(Parameters, recipientPublicKey);
        var encapsulator = new MLKemEncapsulator(Parameters);
        encapsulator.Init(publicKey);
        byte[] ciphertext = new byte[encapsulator.EncapsulationLength];
        byte[] sharedSecret = new byte[encapsulator.SecretLength];
        encapsulator.Encapsulate(ciphertext, sharedSecret);
        return (ciphertext, sharedSecret);
    }

    public static byte[] Decapsulate(byte[] ciphertext, byte[] privateSeed)
    {
        ArgumentNullException.ThrowIfNull(ciphertext);
        ArgumentNullException.ThrowIfNull(privateSeed);
        if (ciphertext.Length != CiphertextSize)
            throw new CryptographicException($"ML-KEM ciphertext の長さが不正です ({ciphertext.Length}B)。");
        if (privateSeed.Length != PrivateSeedSize)
            throw new CryptographicException($"ML-KEM private seed の長さが不正です ({privateSeed.Length}B)。");

        var privateKey = MLKemPrivateKeyParameters.FromSeed(Parameters, privateSeed);
        var decapsulator = new MLKemDecapsulator(Parameters);
        decapsulator.Init(privateKey);
        byte[] sharedSecret = new byte[decapsulator.SecretLength];
        decapsulator.Decapsulate(ciphertext, sharedSecret);
        return sharedSecret;
    }

    public static void ValidatePublicKey(byte[] publicKey)
    {
        ArgumentNullException.ThrowIfNull(publicKey);
        if (publicKey.Length != PublicKeySize)
            throw new CryptographicException($"ML-KEM-768 公開鍵の長さが不正です ({publicKey.Length}B)。");
    }

    public static string DetectAlgorithm(byte[] publicKey)
        => publicKey.Length switch
        {
            65 => "ecdh-p256",
            PublicKeySize => Algorithm,
            V7IdentityKey.PublicKeySize => V7IdentityKey.Algorithm,
            _ => throw new CryptographicException("サポートされていない公開鍵形式です。"),
        };
}
