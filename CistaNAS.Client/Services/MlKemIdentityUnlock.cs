using System.Security.Cryptography;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto;

namespace CistaNAS.Client.Services;

/// <summary>耐量子 KEM identity unlock helper. The private seed only lives in RAM.</summary>
public static class MlKemIdentityUnlock
{
    public static (byte[] PublicKey, byte[] PrivateSeed) DeriveVerified(
        string username, string password, EcdhIdentitySetupInfo setup)
    {
        if (!CistaNAS.Shared.Crypto.V7IdentityKey.IsKem(setup.Algorithm))
            throw new NotSupportedException($"サーバーの identity 方式 '{setup.Algorithm ?? "unknown"}' は 耐量子 KEM ではありません。");
        if (setup.DerivationVersion != MlKemIdentityKey.CurrentDerivationVersion)
            throw new NotSupportedException($"サーバーの KEM identity 導出バージョン (v{setup.DerivationVersion}) は未対応です。クライアントを更新してください。");

        var (publicKey, privateSeed) = setup.Algorithm == V7IdentityKey.Algorithm
            ? V7IdentityKey.DeriveKeyPair(username, password, setup.IdentitySalt, EcdhIdentityUnlock.ToKdfSpec(setup.Kdf))
            : MlKemIdentityKey.DeriveKeyPair(username, password, setup.IdentitySalt, EcdhIdentityUnlock.ToKdfSpec(setup.Kdf));
        try
        {
            if (setup.PublicKey is not null
                && !string.Equals(setup.PublicKey, Convert.ToBase64String(publicKey), StringComparison.Ordinal))
            {
                throw new InvalidOperationException(
                    "E2EE 共有パスワードが正しくありません。KEM identity セットアップ時のパスワードを入力してください。");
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
