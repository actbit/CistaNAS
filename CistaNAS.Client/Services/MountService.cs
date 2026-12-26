using System.Security.Cryptography;
using CistaNAS.Client.Api;
using CistaNAS.Client.Security;
using CistaNAS.FileSystem;
using CistaNAS.Shared.Crypto;

namespace CistaNAS.Client.Services;

// Observation belongs to one exact native writer instance, never a reused
// mount key. Closed true means data/teardown outcome requires attention.
internal sealed record V8DriveObservation(Task<bool> Closed, Task CloseFailure);

public sealed partial class MountService
{
    internal static async Task<E2eeFileSystem> OpenE2eeFileSystemAsync(string volumeName,
        CistaNasApiClient api, string username, string password, string e2eePassword)
    {
        // Verify access and negotiate the protocol, without invoking the OS driver.
        await api.MountAsync(volumeName);

        // 共有 v2: GroupKey wraps を取得してアンラップ（KeyEpoch ≥ 1 が v2 ボリューム）
        var gki = await api.GetGroupKeyInfoAsync(volumeName);
        string? unlockedV7VolumeId = api.IsGroupTransportVolume(volumeName) && !string.IsNullOrWhiteSpace(gki?.VolumeId)
            ? gki.VolumeId : null;
        if (gki is not null && gki.KeyEpoch >= 1)
        {
            E2eeV2VolumeState? v2 = await UnwrapGroupKeysV2Async(api, gki, username, e2eePassword);
            try
            {
                // オーナー + password wrap の場合のみ masterKey も復元（残置 v1 ファイルの読み取り用）
                var wkInfo = await api.GetWrappedKeyAsync(volumeName, username);
                bool passwordWrap = wkInfo.WrapType is null
                    || string.Equals(wkInfo.WrapType, "password", StringComparison.OrdinalIgnoreCase);
                if (passwordWrap)
                {
                    byte[] masterKey = UnwrapPasswordWrappedKey(wkInfo, username, password);
                    try
                    {
                        return CreateE2eeFileSystem(api, masterKey, volumeName, wkInfo.ChunkSize, v2, unlockedV7VolumeId);
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(masterKey);
                    }
                }

                return CreateE2eeFileSystem(api, masterKey: null, volumeName, wkInfo.ChunkSize, v2, unlockedV7VolumeId);
            }
            finally
            {
                v2?.Dispose();
            }
        }

        // v1 パス（従来方式）
        var wkV1 = await api.GetWrappedKeyAsync(volumeName, username);
        byte[] masterKeyV1;
        if (CistaNAS.Shared.Crypto.V7IdentityKey.IsKem(wkV1.WrapType))
        {
            byte[] privateSeed = await DeriveMlKemPrivateSeedAsync(api, username, e2eePassword);
            try
            {
                if (wkV1.KemCiphertext is null)
                    throw new InvalidOperationException("ML-KEM ラップキーに ciphertext が含まれていません。");
                masterKeyV1 = E2eeCrypto.MlKemUnwrap(
                    wkV1.WrappedNonce, wkV1.WrappedCiphertext, wkV1.WrappedTag,
                    wkV1.KemCiphertext, privateSeed);
            }
            finally { CryptographicOperations.ZeroMemory(privateSeed); }
        }
        else if (string.Equals(wkV1.WrapType, "ecdh", StringComparison.OrdinalIgnoreCase))
        {
            // ECDH ラップキー: E2EE 共有パスワードから決定論的に導出した ECDH 秘密鍵で
            // ECIES アンラップする（秘密鍵は RAM 上のみ。使用後すぐ破棄）。
            byte[] privateKey = await DeriveEcdhPrivateKeyAsync(api, username, e2eePassword);
            if (wkV1.EphemeralPublicKey is null)
                throw new InvalidOperationException("ECDH ラップキーに一時公開鍵が含まれていません。");
            try
            {
                using var privBuf = new SecureBuffer(privateKey);
                masterKeyV1 = E2eeCrypto.EcdhUnwrap(
                    wkV1.WrappedNonce, wkV1.WrappedCiphertext, wkV1.WrappedTag,
                    wkV1.EphemeralPublicKey, privBuf.Buffer);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(privateKey);
            }
        }
        else
        {
            masterKeyV1 = UnwrapPasswordWrappedKey(wkV1, username, password);
        }

        try
        {
            return CreateE2eeFileSystem(api, masterKeyV1, volumeName, wkV1.ChunkSize, v2: null, unlockedV7VolumeId);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(masterKeyV1);
        }
    }

    /// <summary>共有 v2: 自分宛ての全 epoch GroupKey wraps を ECDH identity 秘密鍵でアンラップする。
    /// 秘密鍵は E2EE 共有パスワードから決定論的に導出し、アンラップ後に破棄する（永続化なし）。</summary>
    private static async Task<E2eeV2VolumeState> UnwrapGroupKeysV2Async(
        CistaNasApiClient api, E2eeGroupKeyInfo gki, string username, string e2eePassword)
    {
        var setup = await EcdhIdentityUnlock.GetSetupAsync(api)
            ?? throw new InvalidOperationException("このアカウントでは共有機能が無効です。");
        bool isMlKem = CistaNAS.Shared.Crypto.V7IdentityKey.IsKem(setup.Algorithm);
        byte[] privateKey = isMlKem
            ? Array.Empty<byte>()
            : EcdhIdentityUnlock.DeriveVerified(username, e2eePassword, setup).PrivateKeySec1;
        byte[] privateSeed = isMlKem
            ? MlKemIdentityUnlock.DeriveVerified(username, e2eePassword, setup).PrivateSeed
            : Array.Empty<byte>();
        try
        {
            var groupKeys = new Dictionary<int, byte[]>();
            foreach (var wrap in gki.MyGroupKeys)
            {
                try
                {
                    if (CistaNAS.Shared.Crypto.V7IdentityKey.IsKem(wrap.WrapType))
                    {
                        if (wrap.KemCiphertext is null) continue;
                        groupKeys[wrap.Epoch] = E2eeV2.MlKemUnwrapGroupKey(wrap.Nonce, wrap.Ciphertext, wrap.Tag,
                            wrap.KemCiphertext, privateSeed, gki.VolumeId, wrap.Epoch, username);
                    }
                    else
                    {
                        if (wrap.EphemeralPublicKey is null) continue;
                        groupKeys[wrap.Epoch] = E2eeV2.EcdhUnwrapGroupKey(wrap.Nonce, wrap.Ciphertext, wrap.Tag,
                            wrap.EphemeralPublicKey, privateKey, gki.VolumeId, wrap.Epoch, username);
                    }
                }
                catch (System.Security.Cryptography.CryptographicException)
                {
                    // 個別 epoch のアンラップ失敗は無視（他の epoch で読めるファイルがある）
                }
            }
            if (groupKeys.Count == 0)
                throw new InvalidOperationException(
                    "共有 v2 の GroupKey を復号できませんでした（この共有から削除された可能性があります）。");
            return new E2eeV2VolumeState(gki.VolumeId, groupKeys);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privateKey);
            CryptographicOperations.ZeroMemory(privateSeed);
        }
    }

    /// <summary>
    /// E2EE 共有パスワードから決定論的に ECDH identity 秘密鍵（SEC1）を導出する。
    /// 導出結果はサーバー登録済み公開鍵と照合され、不一致（パスワード誤り）時は例外で中止する。
    /// 戻り値は秘密情報のため、呼び出し側は使用後に zeroize すること。
    /// </summary>
    private static async Task<byte[]> DeriveEcdhPrivateKeyAsync(CistaNasApiClient api, string username, string e2eePassword)
    {
        if (string.IsNullOrEmpty(e2eePassword))
            throw new InvalidOperationException("E2EE 共有パスワードを入力してください（設定タブで入力できます）。");
        var setup = await EcdhIdentityUnlock.GetSetupAsync(api)
            ?? throw new InvalidOperationException(
                "このアカウントでは共有機能が無効です。E2EE 共有のセットアップはできません。");
        var (_, privateKey) = EcdhIdentityUnlock.DeriveVerified(username, e2eePassword, setup);
        return privateKey;
    }

    private static async Task<byte[]> DeriveMlKemPrivateSeedAsync(CistaNasApiClient api, string username, string e2eePassword)
    {
        if (string.IsNullOrEmpty(e2eePassword))
            throw new InvalidOperationException("E2EE 共有パスワードを入力してください。");
        var setup = await EcdhIdentityUnlock.GetSetupAsync(api)
            ?? throw new InvalidOperationException("このアカウントでは共有機能が無効です。");
        return MlKemIdentityUnlock.DeriveVerified(username, e2eePassword, setup).PrivateSeed;
    }

    /// <summary>password ラップキーをヘッダの KDF スペック（Argon2id 合成 / レガシー PBKDF2）でアンラップする。</summary>
    private static byte[] UnwrapPasswordWrappedKey(WrappedKeyInfo wk, string username, string password)
    {
        byte[] kek = E2eeCrypto.DeriveKek(username, password, wk.KdfSalt, new KdfSpec(
            wk.KdfAlgorithm, wk.KdfIterations, wk.KdfMemoryKiB, wk.KdfParallelism, wk.KdfTimeCost));
        try
        {
            using var kekBuf = new SecureBuffer(kek);
            return E2eeCrypto.UnwrapMasterKey(
                wk.WrappedNonce, wk.WrappedCiphertext, wk.WrappedTag, kekBuf.Buffer);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
        }
    }

    private static E2eeFileSystem CreateE2eeFileSystem(CistaNasApiClient api, byte[]? masterKey,
        string volumeName, int chunkSize, E2eeV2VolumeState? v2, string? unlockedV7VolumeId)
    {
        if (chunkSize <= 0) chunkSize = 1048576;
        Dictionary<int, byte[]>? exported = null;
        try
        {
            E2eeKeyRing keyRing;
            if (v2 is null)
            {
                if (masterKey is null) throw new InvalidOperationException("E2EE master key is unavailable.");
                keyRing = new E2eeKeyRing(masterKey) { UseChaCha20 = api.UsesChaCha20(volumeName) };
            }
            else
            {
                exported = v2.ExportGroupKeys().ToDictionary(pair => pair.Key, pair => pair.Value);
                keyRing = new E2eeKeyRing(masterKey, v2.VolumeIdString, exported) { UseChaCha20 = api.UsesChaCha20(volumeName) };
            }
            var options = unlockedV7VolumeId is null ? null
                : new E2eeFileSystemOptions { UnlockedV7VolumeId = unlockedV7VolumeId };
            return new E2eeFileSystem(api, volumeName, chunkSize, keyRing, options);
        }
        finally
        {
            if (exported is not null)
                foreach (byte[] key in exported.Values) CryptographicOperations.ZeroMemory(key);
        }
    }

}
