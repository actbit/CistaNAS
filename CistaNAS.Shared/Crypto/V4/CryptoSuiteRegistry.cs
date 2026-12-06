namespace CistaNAS.Shared.Crypto.V4;

/// <summary>
/// v4 の方式レジストリ。Camellia-CCM と複合 KEM は実装を持つが、
/// 検証済みフラグを明示しない限り本番用途を有効化しない。
/// </summary>
public sealed class CryptoSuiteRegistry
{
    public bool CamelliaCcmValidated { get; }
    public bool HybridKemValidated { get; }

    public CryptoSuiteRegistry(bool camelliaCcmValidated = false, bool hybridKemValidated = false)
    {
        CamelliaCcmValidated = camelliaCcmValidated;
        HybridKemValidated = hybridKemValidated;
    }

    public bool IsPrivateSuiteEnabled => CamelliaCcmValidated;
    public bool IsSharedSuiteEnabled => CamelliaCcmValidated && HybridKemValidated;

    public void RequirePrivateSuite()
    {
        if (!IsPrivateSuiteEnabled)
            throw new CryptoSuiteDisabledException(
                "v4 の Camellia-256-CCM は安全性・性能・相互運用性の検証完了まで無効です。");
    }

    public void RequireSharedSuite()
    {
        if (!IsSharedSuiteEnabled)
            throw new CryptoSuiteDisabledException(
                "v4 Shared モードは Camellia-CCM と複合 KEM の検証完了まで無効です。");
    }

    public void ValidateFormat(string cryptoFormatVersion, string cipherSuiteId)
    {
        if (!string.Equals(cryptoFormatVersion, V4Constants.CryptoFormatVersion.ToString(), StringComparison.Ordinal)
            || !string.Equals(cipherSuiteId, V4Constants.PrivateCipherSuiteId, StringComparison.Ordinal))
        {
            throw new InvalidDataException("非対応の v4 暗号形式または cipher suite です。");
        }
    }
}

public sealed class CryptoSuiteDisabledException(string message) : InvalidOperationException(message);
