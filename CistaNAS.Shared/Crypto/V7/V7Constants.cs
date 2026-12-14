using System.Security.Cryptography;

namespace CistaNAS.Shared.Crypto.V7;

/// <summary>
/// CistaNAS v7 の通信ラッパーに使う固定値。
/// v7 の永続データは内側の E2EE チャンクであり、Camellia はワイヤ上だけに存在する。
/// </summary>
public static class V7Constants
{
    public const int CryptoFormatVersion = 7;
    public const int KeySize = 32;
    public const int NonceSize = 12;
    public const int TagSize = 16;

    public const string TransportCipherSuiteId = "camellia-256-ccm-hkdf-sha256-v1";
    public const string KeyExchangeSuiteId = "sntrup761+frodokem-1344-shake-hkdf-sha512-camellia-ccm-v7";
    public const string ProtocolId = "v7-group-camellia-transport";

    // E2EE チャンク本体の既存上限（64 MiB）にワイヤ形式の余白を加えた上限。
    public const int MaxTransportMessageLength = (64 * 1024 * 1024) + (2 * 1024 * 1024);
    public const int MaxTransportEnvelopeOverhead = 4096;
    public const int MaxEnvelopeLength = MaxTransportMessageLength + MaxTransportEnvelopeOverhead;
    public const int MaxMessagesPerEpoch = 1 << 16;
    public const long MaxBytesPerEpoch = 1L << 36;
    public static readonly TimeSpan MaxKeyAge = TimeSpan.FromDays(1);
    public const int MaxGroupNameLength = 64;
    public const int MaxIdentifierLength = 256;

    public static void ValidateKey(ReadOnlySpan<byte> key, string name = "key")
    {
        if (key.Length != KeySize)
            throw new ArgumentException($"{name} は {KeySize} バイトである必要があります。", name);
    }

    // CCM encodes the message length in 15 - nonce.Length bytes (RFC 3610 §2.1).
    // Keep the existing wire format for every previously encodable payload.
    public static int NonceSizeFor(int payloadLength) => payloadLength < (1 << 24) ? NonceSize : 11;

    public static void ValidateNonce(ReadOnlySpan<byte> nonce, int payloadLength = 0)
    {
        if (nonce.Length != NonceSizeFor(payloadLength))
            throw new ArgumentException($"nonce は {NonceSizeFor(payloadLength)} バイトである必要があります。", nameof(nonce));
    }

    public static void ValidateTag(ReadOnlySpan<byte> tag)
    {
        if (tag.Length != TagSize)
            throw new ArgumentException($"認証タグは {TagSize} バイトである必要があります。", nameof(tag));
    }

    public static void ValidateIdentifier(string value, string name, int maxLength = MaxIdentifierLength)
    {
        ArgumentException.ThrowIfNullOrEmpty(value, name);
        if (value.Length > maxLength || value.Any(char.IsControl))
            throw new ArgumentException($"{name} が長すぎるか制御文字を含んでいます。", name);
    }
}
