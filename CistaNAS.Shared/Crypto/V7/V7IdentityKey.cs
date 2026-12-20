using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V7;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Prng;
using Org.BouncyCastle.Security;

namespace CistaNAS.Shared.Crypto;

public static class V7IdentityKey
{
    public const string Algorithm = "v7-sntrup761+frodokem-1344-shake";
    public static void RequireRecipient(string? algorithm, byte[] publicKey)
    {
        if (algorithm != Algorithm || publicKey.Length != PublicKeySize)
            throw new CryptographicException("V7 グループ共有には受信者の V7 公開鍵が必要です。");
    }

    public static bool IsKem(string? algorithm) => algorithm is Algorithm or MlKemIdentityKey.Algorithm;

    public static string WrapAlgorithm(int length) => length switch
    {
        CiphertextSize => Algorithm,
        MlKemIdentityKey.CiphertextSize => MlKemIdentityKey.Algorithm,
        _ => throw new CryptographicException("Invalid KEM ciphertext length.")
    };

    public const int PublicKeySize = 1158 + 21520;
    public const int CiphertextSize = 1039 + 21632;

    public static (byte[] PublicKey, byte[] PrivateSeed) DeriveKeyPair(
        string username, string password, byte[] identitySalt, KdfSpec spec)
    {
        byte[] kek = KeyDerivation.DeriveKek(EcdhIdentityKey.NormalizeUsername(username),
            password, identitySalt, spec, 32);
        try { return DeriveKeyPairFromKek(username, identitySalt, kek); }
        finally { CryptographicOperations.ZeroMemory(kek); }
    }

    public static (byte[] PublicKey, byte[] PrivateSeed) DeriveKeyPairFromKek(
        string username, byte[] identitySalt, byte[] kek)
    {
        if (kek.Length != 32 || identitySalt.Length is < 8 or > 1024)
            throw new CryptographicException("Invalid identity input.");
        byte[] seed = HKDF.DeriveKey(HashAlgorithmName.SHA512, kek, 32, identitySalt,
            V7BinaryEncoding.EncodeDomain("CistaNAS/v7/identity",
                V7ContextField.String("username", EcdhIdentityKey.NormalizeUsername(username))));
        try
        {
            var pair = Generate(seed);
            try { return ([.. pair.PublicKey.Sntrup761, .. pair.PublicKey.FrodoKem1344Shake], seed); }
            finally { Clear(pair); }
        }
        catch
        {
            CryptographicOperations.ZeroMemory(seed);
            throw;
        }
    }

    // Deterministic only for password-derived identity keys. Encapsulation and
    // ephemeral transport key generation always use the system RNG.
    internal static V7HybridKemKeyPair Generate(byte[] seed)
    {
        V7Constants.ValidateKey(seed);
        var generator = new DigestRandomGenerator(new Sha512Digest());
        generator.AddSeedMaterial(seed);
        return V7HybridKemProvider.GenerateKeyPair(new SecureRandom(generator));
    }

    private static void Clear(V7HybridKemKeyPair pair)
    {
        CryptographicOperations.ZeroMemory(pair.PrivateKey.Sntrup761);
        CryptographicOperations.ZeroMemory(pair.PrivateKey.FrodoKem1344Shake);
    }

    public static (byte[] KemCiphertext, byte[] Nonce, byte[] Ciphertext, byte[] Tag) Wrap(
        byte[] key, byte[] publicKey, string volumeId = "", int keyEpoch = 0, string username = "")
    {
        V7Constants.ValidateKey(key);
        if (publicKey.Length != PublicKeySize) throw new CryptographicException("Invalid V7 public key.");
        byte[] aad = Context(volumeId, keyEpoch, username);
        var result = V7HybridKemProvider.Encapsulate(new(publicKey[..1158], publicKey[1158..]),
            username, "identity/" + volumeId, keyEpoch);
        try
        {
            byte[] nonce = RandomNumberGenerator.GetBytes(V7Constants.NonceSize);
            byte[] packet = new byte[V7Constants.KeySize + V7Constants.TagSize];
            V7Aead.Process(true, result.SharedSecret, nonce, key, aad, packet);
            return ([.. result.Ciphertext.Sntrup761, .. result.Ciphertext.FrodoKem1344Shake],
                nonce, packet[..V7Constants.KeySize], packet[V7Constants.KeySize..]);
        }
        finally { CryptographicOperations.ZeroMemory(result.SharedSecret); }
    }

    public static byte[] Unwrap(byte[] nonce, byte[] ciphertext, byte[] tag, byte[] kemCiphertext,
        byte[] privateSeed, string volumeId = "", int keyEpoch = 0, string username = "")
    {
        V7Constants.ValidateKey(ciphertext);
        V7Constants.ValidateNonce(nonce);
        V7Constants.ValidateTag(tag);
        if (kemCiphertext.Length != CiphertextSize) throw new CryptographicException("Invalid V7 encapsulation.");
        byte[] aad = Context(volumeId, keyEpoch, username);
        var pair = Generate(privateSeed);
        try
        {
            byte[] shared = V7HybridKemProvider.Decapsulate(pair.PrivateKey, pair.PublicKey,
                new(kemCiphertext[..1039], kemCiphertext[1039..]), username, "identity/" + volumeId, keyEpoch);
            try
            {
                byte[] key = new byte[V7Constants.KeySize];
                V7Aead.Process(false, shared, nonce, [.. ciphertext, .. tag], aad, key);
                return key;
            }
            finally { CryptographicOperations.ZeroMemory(shared); }
        }
        finally { Clear(pair); }
    }

    private static byte[] Context(string volumeId, int epoch, string username)
    {
        if (epoch == 0 && volumeId == "" && username == "")
            return "CistaNAS/v7/master-key"u8.ToArray();
        if (epoch < 1) throw new CryptographicException("Invalid GroupKey epoch.");
        V7Constants.ValidateIdentifier(volumeId, nameof(volumeId));
        V7Constants.ValidateIdentifier(username, nameof(username));
        return V7BinaryEncoding.EncodeDomain("CistaNAS/v7/group-key",
            V7ContextField.String("volume", volumeId), V7ContextField.Int32("epoch", epoch),
            V7ContextField.String("recipient", username));
    }
}
