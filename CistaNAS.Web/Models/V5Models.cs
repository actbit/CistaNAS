using CistaNAS.Shared.Crypto.V5;

namespace CistaNAS.Web.Models;

/// <summary>v5 のグループ通信鍵。Key は TLS 上で現在のグループメンバーにだけ返す。</summary>
public sealed record V5TransportKeyResponse(
    int CryptoFormatVersion,
    string GroupName,
    int KeyEpoch,
    byte[] Key,
    string CipherSuiteId = V5Constants.TransportCipherSuiteId);
