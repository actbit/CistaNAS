using System.Security.Cryptography;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto;

namespace CistaNAS.Client.Services;

/// <summary>ML-KEM-768 identity unlock helper. The private seed only lives in RAM.</summary>
public static class MlKemIdentityUnlock
{
    public static (byte[] PublicKey, byte[] PrivateSeed) DeriveVerified(
        string username, string password, EcdhIdentitySetupInfo setup)
    {
        if (!string.Equals(setup.Algorithm, MlKemIdentityKey.Algorithm, StringComparison.OrdinalIgnoreCase))
            throw new NotSupportedException($"サーバーの identity 方式 '{setup.Algorithm ?? "unknown"}' は ML-KEM-768 ではありません。");
        if (setup.DerivationVersion != MlKemIdentityKey.CurrentDerivationVersion)
            throw new NotSupportedException($"サーバーの ML-KEM identity 導出バージョン (v{setup.DerivationVersion}) は未対応です。クライアントを更新してください。");

        var (publicKey, privateSeed) = MlKemIdentityKey.DeriveKeyPair(
            username, password, setup.IdentitySalt, EcdhIdentityUnlock.ToKdfSpec(setup.Kdf));
        try
        {
            if (setup.PublicKey is not null
                && !string.Equals(setup.PublicKey, Convert.ToBase64String(publicKey), StringComparison.Ordinal))
            {
                throw new InvalidOperationException(
                    "E2EE 共有パスワードが正しくありません。ML-KEM identity セットアップ時のパスワードを入力してください。");
            }
            return (publicKey, privateSeed);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(privateSeed);
            throw;
        }
    }
}
