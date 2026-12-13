using System.Collections.Concurrent;
using System.Security.Cryptography;
using CistaNAS.Client.Api;
using CistaNAS.Client.Security;
using CistaNAS.FileSystem;
using CistaNAS.Shared.Crypto;
using DokanNet;

namespace CistaNAS.Client.Services;

public sealed class MountService
{
    private readonly ConcurrentDictionary<string, MountedVolume> _mounted = new(StringComparer.Ordinal);

    /// <summary>
    /// E2EE ボリュームをマウントする。サーバー側マウント + クライアント側で鍵復号。
    /// 共有 v2 ボリューム（KeyEpoch ≥ 1）では全 epoch の GroupKey を ECDH identity 秘密鍵で
    /// アンラップして v2 状態として登録する。秘密鍵は E2EE 共有パスワードから
    /// 決定論的に導出し（永続化ストレージには存在しない）、アンラップ後に破棄する。
    /// オーナー（password wrap）のみ残置 v1 ファイルの読み取り用に masterKey も復元する
    /// （v2 メンバーの wrapped-key は GroupKey wrap と同型のため masterKey としては扱わない）。
    /// </summary>
    public async Task MountE2eeAsync(string volumeName, string driveLetter, CistaNasApiClient api,
        string username, string password, string e2eePassword)
    {
        if (_mounted.ContainsKey(volumeName))
            throw new InvalidOperationException($"ボリューム '{volumeName}' は既にマウントされています。");

        // E2EE ボリュームのサーバー側マウント（アクセス権チェック）
        await api.MountAsync(volumeName);

        // 共有 v2: GroupKey wraps を取得してアンラップ（KeyEpoch ≥ 1 が v2 ボリューム）
        var gki = await api.GetGroupKeyInfoAsync(volumeName);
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
                        var fs = CreateE2eeFileSystem(api, masterKey, volumeName, wkInfo.ChunkSize, v2);
                        await MountDokanAsync(volumeName, driveLetter, fs);
                        return;
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(masterKey);
                    }
                }

                var fsMember = CreateE2eeFileSystem(api, masterKey: null, volumeName,
                    chunkSize: wkInfo.ChunkSize > 0 ? wkInfo.ChunkSize : 1048576, v2);
                await MountDokanAsync(volumeName, driveLetter, fsMember);
                return;
            }
            finally
            {
                v2?.Dispose();
            }
        }

        // v1 パス（従来方式）
        var wkV1 = await api.GetWrappedKeyAsync(volumeName, username);
        byte[] masterKeyV1;
        if (string.Equals(wkV1.WrapType, MlKemIdentityKey.Algorithm, StringComparison.OrdinalIgnoreCase))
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
            var fsV1 = CreateE2eeFileSystem(api, masterKeyV1, volumeName, wkV1.ChunkSize, v2: null);
            await MountDokanAsync(volumeName, driveLetter, fsV1);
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
        bool isMlKem = string.Equals(setup.Algorithm, MlKemIdentityKey.Algorithm, StringComparison.OrdinalIgnoreCase);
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
                    if (string.Equals(wrap.WrapType, MlKemIdentityKey.Algorithm, StringComparison.OrdinalIgnoreCase))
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

    /// <summary>
    /// サーバー暗号化ボリュームをマウントする。サーバー側で復号されるためクライアント側鍵不要。
    /// </summary>
    public async Task MountServerAsync(string volumeName, string driveLetter, CistaNasApiClient api,
        string username, string password)
    {
        if (_mounted.ContainsKey(volumeName))
            throw new InvalidOperationException($"ボリューム '{volumeName}' は既にマウントされています。");

        // サーバー側マウント
        await CistaNasApiClientVolumes.MountVolumeAsync(api, volumeName, password);

        var fs = new CistaNasFileSystem(api, volumeName);
        await MountDokanAsync(volumeName, driveLetter, fs);
    }

    /// <summary>
    /// 平文（暗号化なし）ボリュームをマウントする。
    /// </summary>
    public async Task MountPlainAsync(string volumeName, string driveLetter, CistaNasApiClient api)
    {
        if (_mounted.ContainsKey(volumeName))
            throw new InvalidOperationException($"ボリューム '{volumeName}' は既にマウントされています。");

        // サーバー側マウント（パスワードなし）
        await CistaNasApiClientVolumes.MountVolumeAsync(api, volumeName, "");

        var fs = new CistaNasFileSystem(api, volumeName);
        await MountDokanAsync(volumeName, driveLetter, fs);
    }

    private static CistaNasE2eeDokanFileSystem CreateE2eeFileSystem(CistaNasApiClient api, byte[]? masterKey,
        string volumeName, int chunkSize, E2eeV2VolumeState? v2)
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
            return new CistaNasE2eeDokanFileSystem(new E2eeFileSystem(api, volumeName, chunkSize, keyRing));
        }
        finally
        {
            if (exported is not null)
                foreach (byte[] key in exported.Values) CryptographicOperations.ZeroMemory(key);
        }
    }

    private async Task MountDokanAsync<T>(string volumeName, string driveLetter, T fs)
        where T : class, IDokanOperations, IDisposable
    {
        var cts = new CancellationTokenSource();
        var task = Task.Run(() =>
        {
            bool registered = false;
            try
            {
                var dokan = new DokanNet.Dokan(logger: null!);
                var builder = new DokanInstanceBuilder(dokan)
                    .ConfigureOptions(options =>
                    {
                        options.MountPoint = driveLetter;
                        options.Options = DokanOptions.FixedDrive | DokanOptions.MountManager;
                        options.TimeOut = TimeSpan.FromMilliseconds(10000);
                        options.Version = DokanInstanceBuilder.DOKAN_VERSION;
                    });

                using var instance = builder.Build(fs);
                _mounted[volumeName] = new MountedVolume(driveLetter, instance, cts, fs);
                registered = true;
                instance.WaitForFileSystemClosed(uint.MaxValue);
            }
            finally
            {
                bool removed = _mounted.TryRemove(volumeName, out _);
                if (removed || !registered)
                    fs.Dispose();
            }
        }, cts.Token);

        await Task.Delay(1000);

        if (!_mounted.ContainsKey(volumeName))
            throw new InvalidOperationException("マウントに失敗しました。");
    }

    public async Task UnmountAsync(string volumeName)
    {
        if (!_mounted.TryRemove(volumeName, out var mv))
            throw new InvalidOperationException($"ボリューム '{volumeName}' はマウントされていません。");

        new DokanNet.Dokan(logger: null!).RemoveMountPoint(mv.DriveLetter);
        mv.Cts.Cancel();
        mv.Fs.Dispose(); // マスターキー（VirtualUnlock 含む）・ファイルキー・平文チャンクをゼロクリア

        await Task.CompletedTask;
    }

    public bool IsMounted(string volumeName) => _mounted.ContainsKey(volumeName);

    public string? GetMountPoint(string volumeName)
        => _mounted.TryGetValue(volumeName, out var mv) ? mv.DriveLetter : null;

    private sealed class MountedVolume(string driveLetter, DokanInstance instance, CancellationTokenSource cts, IDisposable fs)
    {
        public string DriveLetter { get; } = driveLetter;
        public DokanInstance Instance { get; } = instance;
        public CancellationTokenSource Cts { get; } = cts;
        public IDisposable Fs { get; } = fs;
    }
}
