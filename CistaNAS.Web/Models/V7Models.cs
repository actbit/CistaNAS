using CistaNAS.Shared.Crypto.V7;

namespace CistaNAS.Web.Models;

/// <summary>v7 のグループ通信鍵交換要求。公開鍵とチャンク暗号方式を送る。</summary>
public sealed record V7TransportKeyRequest(byte[] PublicKey, bool UsesChaCha20Chunks = false);

/// <summary>v7 のグループ通信鍵。生の通信鍵は返さず、ハイブリッドKEMで包んで返す。</summary>
public sealed record V7TransportKeyResponse(
    int CryptoFormatVersion,
    string GroupName,
    int KeyEpoch,
    string CipherSuiteId,
    string KeyExchangeSuiteId,
    byte[] Sntrup761Ciphertext,
    byte[] FrodoKem1344ShakeCiphertext,
    byte[] Nonce,
    byte[] Ciphertext,
    byte[] Tag);
