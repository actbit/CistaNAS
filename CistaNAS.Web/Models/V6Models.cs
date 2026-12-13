using CistaNAS.Shared.Crypto.V6;

namespace CistaNAS.Web.Models;

/// <summary>v6 のグループ通信鍵交換要求。公開鍵とチャンク暗号方式を送る。</summary>
public sealed record V6TransportKeyRequest(byte[] PublicKey, bool UsesChaCha20Chunks = false);

/// <summary>v6 のグループ通信鍵。生の通信鍵は返さず、ハイブリッドKEMで包んで返す。</summary>
public sealed record V6TransportKeyResponse(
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
