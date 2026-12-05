using System.Security.Cryptography;

namespace CistaNAS.Shared.Crypto.V3;

/// <summary>
/// CistaNAS v3 暗号形式の固定値。既存の v1/v2 形式とは互換しない。
/// </summary>
public static class V3Constants
{
    public const int CryptoFormatVersion = 3;
    public const int DerivationVersion = 1;
    public const int Argon2Version = 0x13;

    public const int KeySize = 32;
    public const int NonceSize = 12;
    public const int TagSize = 16;
    public const int PasswordSaltSize = 32;
    public const int StandardChunkSize = 1 << 20;

    public const string PasswordKdfAlgorithm = "argon2id";
    public const string KeyDerivationAlgorithm = "hkdf-sha512";
    public const string ClientCipherSuiteId = "chacha20-poly1305";
    public const string ServerCipherSuiteId = "camellia-256-ccm";
    public const string KeyWrapCipherSuiteId = "chacha20-poly1305";
    public const string PrivateCipherSuiteId = "v3-chacha20-poly1305+camellia-256-ccm";
    public const string HybridKemSuiteId = "sntrup761+frodokem-1344-shake";

    // Random 96-bit nonce の衝突確率を保守的に抑えるドラフト上限。
    // 外部レビュー前に引き上げない。
    public const long MaxEncryptionsPerKey = 1L << 24;
    public const long MaxPlaintextBytesPerKey = 1L << 44;

    // CCM nonce = 12 bytes の q=3 によるメッセージ長上限。
    public const int MaxCcmMessageLength = (1 << 24) - 1;

    public static readonly HashAlgorithmName HkdfHash = HashAlgorithmName.SHA512;

    public static void ValidateKey(ReadOnlySpan<byte> key, string name = "key")
    {
        if (key.Length != KeySize)
            throw new ArgumentException($"{name} は {KeySize} バイトである必要があります。", name);
    }

    public static void ValidateNonce(ReadOnlySpan<byte> nonce)
    {
        if (nonce.Length != NonceSize)
            throw new ArgumentException($"nonce は {NonceSize} バイトである必要があります。", nameof(nonce));
    }

    public static void ValidateTag(ReadOnlySpan<byte> tag)
    {
        if (tag.Length != TagSize)
            throw new ArgumentException($"認証タグは {TagSize} バイトである必要があります。", nameof(tag));
    }
}
