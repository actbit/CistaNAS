using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V4;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Models;
using CistaNAS.Web.Services;
using CistaNAS.Web.Storage;
using Microsoft.Extensions.Options;

namespace CistaNAS.Web.Crypto.V4;

/// <summary>v4 API の業務処理。旧 VolumeService/E2eeFileService とは別形式で動作する。</summary>
public sealed class V4CryptoService
{
    private readonly AccountService _accounts;
    private readonly AuthService _auth;
    private readonly V4KeyStore _keyStore;
    private readonly V4ServerUnlockService _unlock;
    private readonly CryptoSuiteRegistry _suites;
    private readonly IOptionsMonitor<CistaNasOptions> _options;
    private readonly IChunkStore _chunkStore;

    public V4CryptoService(
        AccountService accounts,
        AuthService auth,
        V4KeyStore keyStore,
        V4ServerUnlockService unlock,
        CryptoSuiteRegistry suites,
        IOptionsMonitor<CistaNasOptions> options,
        IChunkStore chunkStore)
    {
        _accounts = accounts;
        _auth = auth;
        _keyStore = keyStore;
        _unlock = unlock;
        _suites = suites;
        _options = options;
        _chunkStore = chunkStore;
    }

    public async Task<V4CryptoParametersResponse> GetParametersAsync(string username, CancellationToken ct = default)
    {
        EnsurePrivateEnabled();
        ApplicationUser? user = await _accounts.FindAsync(username);
        if (user is null) return CreateDummyParameters(username);
        using V4UserCryptoState? state = await _keyStore.LoadUserAsync(user.Id, ct);
        return state is null ? CreateDummyParameters(username) : ToParameters(state.Record);
    }

    public async Task<V4BootstrapResponse?> GetBootstrapAsync(string username, CancellationToken ct = default)
    {
        EnsurePrivateEnabled();
        ApplicationUser? user = await _accounts.FindAsync(username);
        return user is null
            ? null
            : new V4BootstrapResponse(
                V4Constants.CryptoFormatVersion,
                _options.CurrentValue.V4.InstanceId,
                user.Id,
                V4Constants.PasswordKdfAlgorithm,
                V4Constants.Argon2Version,
                65536, 4, 4, V4Constants.KeySize, V4Constants.DerivationVersion);
    }

    public async Task<V4CryptoParametersResponse> InitializeAsync(
        string username, V4InitializeCryptoRequest request, CancellationToken ct = default)
    {
        EnsurePrivateEnabled();
        ApplicationUser user = await _accounts.FindAsync(username)
            ?? throw new InvalidOperationException("ユーザーが見つかりません。");
        V4Constants.ValidateKey(request.AuthenticationKey, nameof(request.AuthenticationKey));
        var kdf = new V4PasswordKdfSpec(
            V4Constants.PasswordKdfAlgorithm,
            V4Constants.Argon2Version,
            request.MemoryCostKiB,
            request.TimeCost,
            request.Parallelism,
            request.OutputLength,
            request.DerivationVersion,
            request.PasswordSalt);
        kdf.Validate();

        byte[] authenticationKey = request.AuthenticationKey.ToArray();
        try
        {
            string verifier = V4AuthenticationVerifier.Hash(authenticationKey,
                request.MemoryCostKiB, request.TimeCost, request.Parallelism);
            using V4UserCryptoState state = await _keyStore.InitializeUserAsync(
                _options.CurrentValue.V4.InstanceId, user.Id, kdf, verifier, ct);
            return ToParameters(state.Record);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(authenticationKey);
            CryptographicOperations.ZeroMemory(request.AuthenticationKey);
        }
    }

    public async Task<LoginResponse?> AuthenticateAsync(
        string username, byte[] authenticationKey, CancellationToken ct = default)
    {
        EnsurePrivateEnabled();
        ApplicationUser? user = await _accounts.FindAsync(username);
        if (user is null || await _accounts.IsLockedOutAsync(user))
        {
            RunDummyAuthentication(authenticationKey);
            CryptographicOperations.ZeroMemory(authenticationKey);
            return null;
        }

        using V4UserCryptoState? state = await _keyStore.LoadUserAsync(user.Id, ct);
        if (state is null)
        {
            RunDummyAuthentication(authenticationKey);
            CryptographicOperations.ZeroMemory(authenticationKey);
            return null;
        }
        bool valid = state is not null && V4AuthenticationVerifier.Verify(authenticationKey, state.Record.AuthenticationVerifier);
        CryptographicOperations.ZeroMemory(authenticationKey);
        if (!valid)
        {
            await _accounts.AccessFailedAsync(user);
            return null;
        }

        if (!await _accounts.ResetAccessFailedCountAsync(user))
            return null;
        return await _auth.IssueTokenAsync(user);
    }

    public async Task<V4VolumeCryptoRecord> CreateVolumeAsync(
        string ownerUserId, V4CreateVolumeRequest request, CancellationToken ct = default)
    {
        EnsurePrivateEnabled(request.SharedMode);
        ValidateGuidId(request.VolumeId, nameof(request.VolumeId));
        V4Constants.ValidateKey(request.ServerUnlockKey, nameof(request.ServerUnlockKey));
        ValidateVolumeKeyEnvelope(request.WrappedE2eeVolumeKey, 1);
        // ユーザー単位の鍵更新と同じ順序（user -> volume）でロックを取得する。
        // これにより、ボリューム作成とパスワード変更の間で新規ボリュームが取りこぼされない。
        using IDisposable userMutationLock = await _keyStore.AcquireUserLockAsync(ownerUserId, ct);
        using IDisposable mutationLock = await _keyStore.AcquireVolumeLockAsync(request.VolumeId, ct);

        using V4UserCryptoState? owner = await _keyStore.LoadUserAsync(ownerUserId, ct);
        if (owner is null)
            throw new InvalidOperationException("v4 ユーザー暗号レコードを先に初期化してください。");
        if (!string.Equals(owner.Record.InstanceId, _options.CurrentValue.V4.InstanceId, StringComparison.Ordinal))
            throw new InvalidDataException("v4 InstanceId が現在のサーバーと一致しません。");
        if (await _keyStore.LoadVolumeAsync(request.VolumeId, ct) is not null)
            throw new InvalidOperationException("v4 ボリューム ID は既に使用されています。");

        byte[] serverVolumeKey = ServerKeyEnvelope.GenerateServerVolumeKey();
        try
        {
            V4KeyEnvelope wrappedServer = ServerKeyEnvelope.WrapServerVolumeKey(
                serverVolumeKey, request.ServerUnlockKey, owner.ServerUserSecret,
                owner.Record.InstanceId, ownerUserId, request.VolumeId, 1);
            var volume = new V4VolumeCryptoRecord
            {
                InstanceId = owner.Record.InstanceId,
                VolumeId = request.VolumeId,
                OwnerUserId = ownerUserId,
                SharedMode = request.SharedMode,
                UserWrappedE2eeKeys = new(StringComparer.Ordinal)
                {
                    [ownerUserId] = request.WrappedE2eeVolumeKey,
                },
                UserWrappedServerKeys = new(StringComparer.Ordinal)
                {
                    [ownerUserId] = wrappedServer,
                },
            };
            await _keyStore.SaveVolumeAsync(volume, ct);
            return volume;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(serverVolumeKey);
            CryptographicOperations.ZeroMemory(request.ServerUnlockKey);
        }
    }

    public async Task<V4VolumeInfoResponse?> GetVolumeAsync(
        string userId, string volumeId, CancellationToken ct = default)
    {
        EnsurePrivateEnabled();
        ValidateGuidId(volumeId, nameof(volumeId));
        V4VolumeCryptoRecord? volume = await _keyStore.LoadVolumeAsync(volumeId, ct);
        if (volume is null) return null;
        EnsureVolumeEnabled(volume);
        volume.UserWrappedE2eeKeys.TryGetValue(userId, out V4KeyEnvelope? wrapped);
        volume.UserWrappedHybridE2eeKeys.TryGetValue(userId, out V4HybridE2eeVolumeKeyEnvelope? hybridWrapped);
        if (wrapped is null && hybridWrapped is null)
            throw new UnauthorizedAccessException("v4 ボリュームへのアクセス権がありません。");
        return new V4VolumeInfoResponse(
            volume.CryptoFormatVersion, volume.InstanceId, volume.VolumeId,
            volume.E2eeKeyEpoch, volume.ServerKeyEpoch, volume.ChunkSize,
            volume.SharedMode, wrapped, hybridWrapped);
    }

    public async Task<V4CryptoParametersResponse> ChangePasswordAsync(
        string userId, V4ChangePasswordRequest request, CancellationToken ct = default)
    {
        EnsurePrivateEnabled();
        V4Constants.ValidateKey(request.OldServerUnlockKey, nameof(request.OldServerUnlockKey));
        V4Constants.ValidateKey(request.NewAuthenticationKey, nameof(request.NewAuthenticationKey));
        V4Constants.ValidateKey(request.NewServerUnlockKey, nameof(request.NewServerUnlockKey));
        var kdf = new V4PasswordKdfSpec(
            V4Constants.PasswordKdfAlgorithm, V4Constants.Argon2Version,
            request.MemoryCostKiB, request.TimeCost, request.Parallelism,
            request.OutputLength, request.DerivationVersion, request.NewPasswordSalt);
        kdf.Validate();

        try
        {
            using IDisposable mutationLock = await _keyStore.AcquireUserLockAsync(userId, ct);
            using V4UserCryptoState? state = await _keyStore.LoadUserAsync(userId, ct);
            if (state is null) throw new InvalidOperationException("v4 ユーザー暗号レコードが見つかりません。");
            IReadOnlyList<string> volumeIds = (await _keyStore.ListVolumesAsync(ct))
                .Where(v => v.UserWrappedServerKeys.ContainsKey(userId))
                .Select(v => v.VolumeId)
                .OrderBy(id => id, StringComparer.Ordinal)
                .ToArray();
            List<IDisposable> volumeLocks = await AcquireVolumeLocksAsync(volumeIds, ct);
            try
            {
                // ロック取得後に再読込する。Add/Revoke/Create は同じ順序でロックを
                // 取得するため、この時点の全ラップ集合を一貫して更新できる。
                IReadOnlyList<V4VolumeCryptoRecord> volumes = (await _keyStore.ListVolumesAsync(ct))
                    .Where(v => v.UserWrappedServerKeys.ContainsKey(userId))
                    .OrderBy(v => v.VolumeId, StringComparer.Ordinal)
                    .ToArray();
                foreach (V4VolumeCryptoRecord volume in volumes)
                    EnsureVolumeEnabled(volume);
                if (volumes.Any(v => !HasE2eeWrap(v, userId)))
                    throw new InvalidDataException("v4 ボリュームのE2EE鍵ラップが不足しています。");
                IReadOnlyList<V4VolumeCryptoRecord> normalWrappedVolumes = volumes
                    .Where(v => v.UserWrappedE2eeKeys.ContainsKey(userId)).ToArray();
                var requestedWraps = request.NewWrappedE2eeKeys
                    ?? new Dictionary<string, V4KeyEnvelope>(StringComparer.Ordinal);
                if (requestedWraps.Count != normalWrappedVolumes.Count
                    || normalWrappedVolumes.Any(v => !requestedWraps.ContainsKey(v.VolumeId)))
                    throw new InvalidDataException("パスワード変更時のE2EE鍵ラップ集合が一致しません。");

                foreach (V4VolumeCryptoRecord volume in volumes)
                {
                    if (volume.UserWrappedE2eeKeys.ContainsKey(userId))
                        ValidateVolumeKeyEnvelope(requestedWraps[volume.VolumeId], volume.E2eeKeyEpoch);
                    if (!string.Equals(volume.InstanceId, state.Record.InstanceId, StringComparison.Ordinal))
                        throw new InvalidDataException("v4 InstanceId が一致しません。");
                }

                if (state.Record.EncryptedIdentityPrivateKeys.Count > 0
                    && request.EncryptedIdentityPrivateKeys is null)
                    throw new InvalidDataException("ClientUnlockKey変更時はIdentity Keyの再ラップが必要です。");
                var requestedIdentityKeys = request.EncryptedIdentityPrivateKeys
                    ?? new List<V4EncryptedIdentityPrivateKeyRecord>();
                var existingIdentityIds = state.Record.EncryptedIdentityPrivateKeys
                    .Select(item => item.KeyId).ToHashSet(StringComparer.Ordinal);
                var requestedIdentityIds = requestedIdentityKeys
                    .Where(item => item is not null)
                    .Select(item => item.KeyId).ToHashSet(StringComparer.Ordinal);
                if (existingIdentityIds.Count != requestedIdentityKeys.Count
                    || !existingIdentityIds.SetEquals(requestedIdentityIds))
                    throw new InvalidDataException("パスワード変更時のIdentity Key集合が一致しません。");
                foreach (V4EncryptedIdentityPrivateKeyRecord identityKey in requestedIdentityKeys)
                {
                    ValidateIdentityEnvelope(identityKey.Envelope);
                    V4IdentityPublicKeyRecord? publicKey = state.Record.IdentityPublicKeys
                        .SingleOrDefault(key => string.Equals(key.KeyId, identityKey.KeyId, StringComparison.Ordinal));
                    if (publicKey is null || publicKey.KeyGeneration != identityKey.Envelope.KeyGeneration)
                        throw new InvalidDataException("Identity Keyの世代または公開鍵が一致しません。");
                }

                var updatedVolumes = new List<(V4VolumeCryptoRecord Old, V4VolumeCryptoRecord Updated)>();
                string verifier = V4AuthenticationVerifier.Hash(request.NewAuthenticationKey,
                    request.MemoryCostKiB, request.TimeCost, request.Parallelism);
                foreach (V4VolumeCryptoRecord volume in volumes)
                {
                    byte[] serverVolumeKey = ServerKeyEnvelope.UnwrapServerVolumeKey(
                        volume.UserWrappedServerKeys[userId], request.OldServerUnlockKey,
                        state.ServerUserSecret, volume.InstanceId, userId,
                        volume.VolumeId, volume.ServerKeyEpoch);
                    try
                    {
                        V4VolumeCryptoRecord updated = CloneVolume(volume);
                        if (volume.UserWrappedE2eeKeys.ContainsKey(userId))
                            updated.UserWrappedE2eeKeys[userId] = requestedWraps[volume.VolumeId];
                        updated.UserWrappedServerKeys[userId] = ServerKeyEnvelope.WrapServerVolumeKey(
                            serverVolumeKey, request.NewServerUnlockKey, state.ServerUserSecret,
                            volume.InstanceId, userId, volume.VolumeId, volume.ServerKeyEpoch);
                        updatedVolumes.Add((volume, updated));
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(serverVolumeKey);
                    }
                }

                var updatedUser = CloneUser(state.Record, kdf, verifier,
                    request.EncryptedIdentityPrivateKeys?.Select(CloneEncryptedIdentityKey).ToList());
                var saved = new List<(V4VolumeCryptoRecord Old, V4VolumeCryptoRecord Updated)>();
                try
                {
                    foreach (var pair in updatedVolumes)
                    {
                        await _keyStore.SaveVolumeAsync(pair.Updated, ct);
                        saved.Add(pair);
                    }
                    await _keyStore.SaveUserAsync(updatedUser, state.ServerUserSecret, ct);
                    _unlock.LockAllForUser(userId);
                    return ToParameters(updatedUser);
                }
                catch
                {
                    foreach (var pair in saved)
                    {
                        try { await _keyStore.SaveVolumeAsync(pair.Old, ct); }
                        catch { /* 復旧失敗は監視対象とし、元の例外を優先する。 */ }
                    }
                    throw;
                }
            }
            finally
            {
                DisposeLocks(volumeLocks);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(request.NewAuthenticationKey);
            CryptographicOperations.ZeroMemory(request.OldServerUnlockKey);
            CryptographicOperations.ZeroMemory(request.NewServerUnlockKey);
            CryptographicOperations.ZeroMemory(request.NewPasswordSalt);
        }
    }

    public async Task<IReadOnlyList<V4IdentityPublicKeyRecord>> GetIdentityPublicKeysAsync(
        string userId, CancellationToken ct = default)
    {
        EnsureSharedEnabled();
        using V4UserCryptoState? state = await _keyStore.LoadUserAsync(userId, ct);
        return state?.Record.IdentityPublicKeys.Select(CloneIdentityPublicKey).ToArray()
            ?? throw new InvalidOperationException("v4 ユーザー暗号レコードが見つかりません。");
    }

    public async Task<IReadOnlyList<V4EncryptedIdentityPrivateKeyRecord>> GetEncryptedIdentityPrivateKeysAsync(
        string userId, CancellationToken ct = default)
    {
        EnsureSharedEnabled();
        using V4UserCryptoState? state = await _keyStore.LoadUserAsync(userId, ct);
        if (state is null) throw new InvalidOperationException("v4 ユーザー暗号レコードが見つかりません。");
        return state.Record.EncryptedIdentityPrivateKeys.Select(CloneEncryptedIdentityKey).ToArray();
    }

    public async Task RegisterIdentityAsync(
        string userId, V4RegisterIdentityRequest request, CancellationToken ct = default)
    {
        EnsureSharedEnabled();
        if (request.PublicKeys is null || request.EncryptedPrivateKeys is null
            || request.PublicKeys.Count == 0
            || request.PublicKeys.Count != request.EncryptedPrivateKeys.Count)
            throw new InvalidDataException("v4 Identity Key の集合が不正です。");
        using IDisposable mutationLock = await _keyStore.AcquireUserLockAsync(userId, ct);
        using V4UserCryptoState? state = await _keyStore.LoadUserAsync(userId, ct);
        if (state is null) throw new InvalidOperationException("v4 ユーザー暗号レコードが見つかりません。");
        var incomingPublicKeys = new Dictionary<string, V4IdentityPublicKeyRecord>(StringComparer.Ordinal);
        var incomingPrivateKeys = new Dictionary<string, V4EncryptedIdentityPrivateKeyRecord>(StringComparer.Ordinal);
        foreach (V4IdentityPublicKeyRecord publicKey in request.PublicKeys)
        {
            ValidateIdentityPublicKey(publicKey);
            if (!incomingPublicKeys.TryAdd(publicKey.KeyId, CloneIdentityPublicKey(publicKey)))
                throw new InvalidDataException("v4 Identity Key ID が重複しています。");
        }
        foreach (V4EncryptedIdentityPrivateKeyRecord privateKey in request.EncryptedPrivateKeys)
        {
            if (privateKey is null || privateKey.Envelope is null
                || string.IsNullOrWhiteSpace(privateKey.KeyId)
                || !incomingPublicKeys.ContainsKey(privateKey.KeyId))
                throw new InvalidDataException("v4 Identity Key の秘密鍵ラップが公開鍵と一致しません。");
            ValidateIdentityEnvelope(privateKey.Envelope);
            if (incomingPublicKeys[privateKey.KeyId].KeyGeneration != privateKey.Envelope.KeyGeneration)
                throw new InvalidDataException("v4 Identity Key の世代が公開鍵と一致しません。");
            if (!incomingPrivateKeys.TryAdd(privateKey.KeyId, CloneEncryptedIdentityKey(privateKey)))
                throw new InvalidDataException("v4 Identity Key の秘密鍵ラップが重複しています。");
        }

        var existingPublicKeys = state.Record.IdentityPublicKeys
            .ToDictionary(key => key.KeyId, CloneIdentityPublicKey, StringComparer.Ordinal);
        var existingPrivateKeys = state.Record.EncryptedIdentityPrivateKeys
            .ToDictionary(key => key.KeyId, CloneEncryptedIdentityKey, StringComparer.Ordinal);
        foreach (var pair in incomingPublicKeys)
        {
            if (existingPublicKeys.TryGetValue(pair.Key, out V4IdentityPublicKeyRecord? existing)
                && !IdentityPublicKeyMaterialEquals(existing, pair.Value))
                throw new InvalidDataException(
                    "既存のIdentity Keyを同じKey IDで置き換えることはできません。新しいKey IDを使用してください。");
            existingPublicKeys.TryAdd(pair.Key, pair.Value);
        }
        foreach (var pair in incomingPrivateKeys)
            existingPrivateKeys[pair.Key] = pair.Value;

        // 登録APIは1台分の鍵だけを送るクライアントもあるため、既存鍵を保持して追加・更新する。
        // 削除は意図せず共有ボリュームを壊さないよう、このAPIでは行わない。
        state.Record.IdentityPublicKeys = existingPublicKeys.Values.ToList();
        state.Record.EncryptedIdentityPrivateKeys = existingPrivateKeys.Values.ToList();
        await _keyStore.SaveUserAsync(state.Record, state.ServerUserSecret, ct);
    }

    public async Task RotateServerUserSecretAsync(
        string userId, V4RotateServerSecretRequest request, CancellationToken ct = default)
    {
        EnsurePrivateEnabled();
        V4Constants.ValidateKey(request.ServerUnlockKey, nameof(request.ServerUnlockKey));
        try
        {
            using IDisposable mutationLock = await _keyStore.AcquireUserLockAsync(userId, ct);
            using V4UserCryptoState? state = await _keyStore.LoadUserAsync(userId, ct);
            if (state is null) throw new InvalidOperationException("v4 ユーザー暗号レコードが見つかりません。");
            IReadOnlyList<string> volumeIds = (await _keyStore.ListVolumesAsync(ct))
                .Where(volume => volume.UserWrappedServerKeys.ContainsKey(userId))
                .Select(volume => volume.VolumeId)
                .OrderBy(id => id, StringComparer.Ordinal)
                .ToArray();
            List<IDisposable> volumeLocks = await AcquireVolumeLocksAsync(volumeIds, ct);
            try
            {
                IReadOnlyList<V4VolumeCryptoRecord> volumes = (await _keyStore.ListVolumesAsync(ct))
                    .Where(volume => volume.UserWrappedServerKeys.ContainsKey(userId))
                    .OrderBy(volume => volume.VolumeId, StringComparer.Ordinal)
                    .ToArray();
                foreach (V4VolumeCryptoRecord volume in volumes)
                    EnsureVolumeEnabled(volume);
                byte[] newSecret = ServerKeyEnvelope.GenerateServerUserSecret();
                var updatedVolumes = new List<(V4VolumeCryptoRecord Old, V4VolumeCryptoRecord Updated)>();
                try
                {
                    foreach (V4VolumeCryptoRecord volume in volumes)
                    {
                        byte[] serverVolumeKey = ServerKeyEnvelope.UnwrapServerVolumeKey(
                            volume.UserWrappedServerKeys[userId], request.ServerUnlockKey,
                            state.ServerUserSecret, volume.InstanceId, userId,
                            volume.VolumeId, volume.ServerKeyEpoch);
                        try
                        {
                            V4VolumeCryptoRecord updated = CloneVolume(volume);
                            updated.UserWrappedServerKeys[userId] = ServerKeyEnvelope.WrapServerVolumeKey(
                                serverVolumeKey, request.ServerUnlockKey, newSecret,
                                volume.InstanceId, userId, volume.VolumeId, volume.ServerKeyEpoch);
                            updatedVolumes.Add((volume, updated));
                        }
                        finally
                        {
                            CryptographicOperations.ZeroMemory(serverVolumeKey);
                        }
                    }

                    var saved = new List<(V4VolumeCryptoRecord Old, V4VolumeCryptoRecord Updated)>();
                    try
                    {
                        foreach (var pair in updatedVolumes)
                        {
                            await _keyStore.SaveVolumeAsync(pair.Updated, ct);
                            saved.Add(pair);
                        }
                        await _keyStore.SaveUserAsync(state.Record, newSecret, ct);
                        _unlock.LockAllForUser(userId);
                    }
                    catch
                    {
                        foreach (var pair in saved)
                        {
                            try { await _keyStore.SaveVolumeAsync(pair.Old, ct); }
                            catch { /* 復旧失敗は監視対象とし、元の例外を優先する。 */ }
                        }
                        try { await _keyStore.SaveUserAsync(state.Record, state.ServerUserSecret, ct); }
                        catch { /* 同上。 */ }
                        throw;
                    }
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(newSecret);
                }
            }
            finally
            {
                DisposeLocks(volumeLocks);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(request.ServerUnlockKey);
        }
    }

    public async Task<V4UnlockSessionInfo> UnlockAsync(
        string userId, string volumeId, V4UnlockRequest request, CancellationToken ct = default)
    {
        EnsurePrivateEnabled();
        V4VolumeCryptoRecord volume = await _keyStore.LoadVolumeAsync(volumeId, ct)
            ?? throw new InvalidOperationException("v4 ボリュームが見つかりません。");
        EnsureVolumeEnabled(volume);
        return await _unlock.UnlockAsync(request.SessionId, userId, volumeId, request.ServerUnlockKey, ct);
    }

    public bool Lock(string userId, string sessionId) => _unlock.Lock(sessionId, userId);

    public async Task<V4FileCryptoRecord> CreateFileAsync(
        string userId, string volumeId, string sessionId,
        V4CreateFileRequest request, CancellationToken ct = default)
    {
        EnsurePrivateEnabled();
        ValidateGuidId(request.FileId, nameof(request.FileId));
        if (string.IsNullOrEmpty(request.FileName) || request.FileName.Length > 1024 || request.FileName.Contains('\0'))
            throw new ArgumentException("ファイル名が不正です。", nameof(request.FileName));
        ValidateEnvelope(request.WrappedClientFileDEK, V4Constants.KeyWrapCipherSuiteId);
        using IDisposable mutationLock = await _keyStore.AcquireVolumeLockAsync(volumeId, ct);

        V4VolumeCryptoRecord volume = await _keyStore.LoadVolumeAsync(volumeId, ct)
            ?? throw new InvalidOperationException("v4 ボリュームが見つかりません。");
        EnsureVolumeEnabled(volume);
        if (!HasE2eeWrap(volume, userId)
            || !volume.UserWrappedServerKeys.ContainsKey(userId))
            throw new UnauthorizedAccessException("v4 ボリュームへのアクセス権がありません。");
        if (!_unlock.IsUnlocked(sessionId, userId, volumeId))
            throw new UnauthorizedAccessException("サーバー鍵の解錠が必要です。");
        if (request.WrappedClientFileDEK.KeyEpoch != volume.E2eeKeyEpoch)
            throw new InvalidDataException("ClientFileDEK の世代が現行 E2EE 世代と一致しません。");
        if (request.ClientFileKeyGeneration != request.ServerFileKeyGeneration)
            throw new InvalidDataException("v4 の FileKeyGeneration は二重暗号化層で共通です。");
        if (await _keyStore.LoadFileAsync(volumeId, request.FileId, ct) is not null)
            throw new InvalidOperationException("ファイル ID は既に使用されています。");

        var file = new V4FileCryptoRecord
        {
            InstanceId = volume.InstanceId,
            VolumeId = volumeId,
            FileId = request.FileId,
            FileName = request.FileName,
            ClientFileKeyGeneration = request.ClientFileKeyGeneration,
            ServerFileKeyGeneration = request.ServerFileKeyGeneration,
            WrappedClientFileDEK = request.WrappedClientFileDEK,
            ChunkCount = ExpectedChunkCount(request.FileLength),
            FileLength = request.FileLength,
        };
        await _keyStore.SaveFileAsync(file, ct);
        return file;
    }

    public async Task<V4FileInfoResponse?> GetFileAsync(
        string userId, string volumeId, string fileId, string sessionId,
        CancellationToken ct = default)
    {
        EnsurePrivateEnabled();
        ValidateGuidId(volumeId, nameof(volumeId));
        ValidateGuidId(fileId, nameof(fileId));
        V4VolumeCryptoRecord volume = await _keyStore.LoadVolumeAsync(volumeId, ct)
            ?? throw new InvalidOperationException("v4 ボリュームが見つかりません。");
        EnsureVolumeEnabled(volume);
        V4FileCryptoRecord? file = await _keyStore.LoadFileAsync(volumeId, fileId, ct);
        if (file is null) return null;
        if (!HasE2eeWrap(volume, userId)
            || !volume.UserWrappedServerKeys.ContainsKey(userId)
            || !_unlock.IsUnlocked(sessionId, userId, volumeId))
            throw new UnauthorizedAccessException("v4 データアクセスにはサーバー鍵の解錠が必要です。");
        return ToFileInfo(file);
    }

    public async Task<IReadOnlyList<V4FileInfoResponse>> ListFilesAsync(
        string userId, string volumeId, string sessionId, CancellationToken ct = default)
    {
        EnsurePrivateEnabled();
        ValidateGuidId(volumeId, nameof(volumeId));
        V4VolumeCryptoRecord volume = await _keyStore.LoadVolumeAsync(volumeId, ct)
            ?? throw new InvalidOperationException("v4 ボリュームが見つかりません。");
        EnsureVolumeEnabled(volume);
        if (!HasE2eeWrap(volume, userId)
            || !volume.UserWrappedServerKeys.ContainsKey(userId)
            || !_unlock.IsUnlocked(sessionId, userId, volumeId))
            throw new UnauthorizedAccessException("v4 データアクセスにはサーバー鍵の解錠が必要です。");

        return (await _keyStore.ListFilesAsync(volumeId, ct))
            .Select(file => ToFileInfo(file))
            .ToArray();
    }

    public async Task DeleteFileAsync(
        string userId, string volumeId, string fileId, string sessionId,
        CancellationToken ct = default)
    {
        EnsurePrivateEnabled();
        ValidateGuidId(volumeId, nameof(volumeId));
        ValidateGuidId(fileId, nameof(fileId));
        using IDisposable mutationLock = await _keyStore.AcquireVolumeLockAsync(volumeId, ct);
        V4VolumeCryptoRecord volume = await _keyStore.LoadVolumeAsync(volumeId, ct)
            ?? throw new InvalidOperationException("v4 ボリュームが見つかりません。");
        EnsureVolumeEnabled(volume);
        V4FileCryptoRecord file = await _keyStore.LoadFileAsync(volumeId, fileId, ct)
            ?? throw new InvalidOperationException("v4 ファイルが見つかりません。");
        if (!HasE2eeWrap(volume, userId)
            || !volume.UserWrappedServerKeys.ContainsKey(userId)
            || !_unlock.IsUnlocked(sessionId, userId, volumeId))
            throw new UnauthorizedAccessException("v4 データアクセスにはサーバー鍵の解錠が必要です。");

        // マニフェストを先に消す。物理削除が一部失敗しても、残ったオブジェクトは
        // v4 GC が未参照オブジェクトとして安全に回収できる。
        await _keyStore.DeleteFileAsync(volumeId, fileId, ct);
        List<Exception> failures = [];
        foreach (string objectId in file.ChunkManifest.Values
            .Select(entry => entry.StorageObjectId)
            .Distinct(StringComparer.Ordinal))
        {
            try { await _chunkStore.DeleteChunksAsync(StorageVolumeName(volumeId), objectId, ct); }
            catch (OperationCanceledException) { throw; }
            catch (Exception ex) { failures.Add(ex); }
        }
        if (failures.Count > 0)
            throw new IOException("v4 ファイルのチャンクを完全に削除できませんでした。", new AggregateException(failures));
    }

    public async Task UploadInnerChunkAsync(
        string userId, string volumeId, string fileId, string sessionId, int chunkIndex,
        Stream innerEnvelope, long contentLength, CancellationToken ct = default)
    {
        EnsurePrivateEnabled();
        if (chunkIndex < 0) throw new ArgumentOutOfRangeException(nameof(chunkIndex));
        if (contentLength < 0 || contentLength > V4Constants.MaxCcmMessageLength)
            throw new ArgumentOutOfRangeException(nameof(contentLength));
        byte[] innerBytes = await ReadBoundedAsync(innerEnvelope, contentLength, ct);
        try
        {
            V4InnerChunkEnvelope inner = OuterChunkCrypto.ParseInner(innerBytes);
            try
            {
                using IDisposable mutationLock = await _keyStore.AcquireVolumeLockAsync(volumeId, ct);
                V4VolumeCryptoRecord volume = await _keyStore.LoadVolumeAsync(volumeId, ct)
                    ?? throw new InvalidOperationException("v4 ボリュームが見つかりません。");
                EnsureVolumeEnabled(volume);
                V4FileCryptoRecord file = await _keyStore.LoadFileAsync(volumeId, fileId, ct)
                    ?? throw new InvalidOperationException("v4 ファイルが見つかりません。");
                EnsureFileAccess(volume, file, userId, sessionId, chunkIndex, inner.Context);

                byte[] serverDek = await _unlock.DeriveServerFileDekAsync(
                    sessionId, userId, volumeId, fileId, file.ServerFileKeyGeneration, ct);
                try
                {
                    byte[] outer = OuterChunkCrypto.EncryptOuter(inner.Context, serverDek, innerBytes);
                    try
                    {
                        string storageObjectId = NewChunkStorageObjectId(fileId);
                        await using (var stream = new MemoryStream(outer, writable: false))
                        {
                            await _chunkStore.WriteChunkAsync(
                                StorageVolumeName(volumeId), storageObjectId, 0, stream, ct);
                        }

                        string outerHash = Convert.ToHexString(SHA256.HashData(outer));
                        byte[]? persisted = await _chunkStore.ReadChunkAsync(
                            StorageVolumeName(volumeId), storageObjectId, 0, ct);
                        try
                        {
                            if (persisted is null
                                || !CryptographicOperations.FixedTimeEquals(
                                    SHA256.HashData(persisted), Convert.FromHexString(outerHash)))
                                throw new IOException("v4 チャンクの保存後検証に失敗しました。");
                        }
                        finally
                        {
                            if (persisted is not null)
                                CryptographicOperations.ZeroMemory(persisted);
                        }

                        file.ChunkManifest[chunkIndex] = new V4ChunkManifestEntry
                        {
                            StorageObjectId = storageObjectId,
                            StorageChunkIndex = 0,
                            Revision = inner.Context.Revision,
                            PayloadLength = inner.Context.PayloadLength,
                            OuterCiphertextSha256 = outerHash,
                        };
                        await _keyStore.SaveFileAsync(file, ct);
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(outer);
                    }
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(serverDek);
                }
            }
            finally
            {
                OuterChunkCrypto.Clear(inner);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(innerBytes);
        }
    }

    public async Task<byte[]> DownloadInnerChunkAsync(
        string userId, string volumeId, string fileId, string sessionId, int chunkIndex,
        CancellationToken ct = default)
    {
        EnsurePrivateEnabled();
        if (chunkIndex < 0) throw new ArgumentOutOfRangeException(nameof(chunkIndex));
        V4VolumeCryptoRecord volume = await _keyStore.LoadVolumeAsync(volumeId, ct)
            ?? throw new InvalidOperationException("v4 ボリュームが見つかりません。");
        EnsureVolumeEnabled(volume);
        V4FileCryptoRecord file = await _keyStore.LoadFileAsync(volumeId, fileId, ct)
            ?? throw new InvalidOperationException("v4 ファイルが見つかりません。");
        if (!volume.UserWrappedServerKeys.ContainsKey(userId)
            || !_unlock.IsUnlocked(sessionId, userId, volumeId))
            throw new UnauthorizedAccessException("v4 サーバー鍵の解錠が必要です。");
        if (!file.ChunkManifest.TryGetValue(chunkIndex, out V4ChunkManifestEntry? manifest))
            throw new FileNotFoundException("v4 チャンクはまだコミットされていません。");
        byte[]? outerBytes = await _chunkStore.ReadChunkAsync(
            StorageVolumeName(volumeId), manifest.StorageObjectId, manifest.StorageChunkIndex, ct);
        if (outerBytes is null) throw new FileNotFoundException("v4 チャンクが見つかりません。");
        V4OuterChunkEnvelope? outer = null;
        try
        {
            byte[] actualHash = SHA256.HashData(outerBytes);
            byte[] expectedHash = Convert.FromHexString(manifest.OuterCiphertextSha256);
            try
            {
                if (!CryptographicOperations.FixedTimeEquals(actualHash, expectedHash))
                    throw new InvalidDataException("v4 チャンクの保存ハッシュが一致しません。");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(actualHash);
                CryptographicOperations.ZeroMemory(expectedHash);
            }

            outer = OuterChunkCrypto.ParseOuter(outerBytes);
            EnsureFileContext(file, volume, fileId, chunkIndex, outer.Context);
            if (outer.Context.Revision != manifest.Revision
                || outer.Context.PayloadLength != manifest.PayloadLength)
                throw new InvalidDataException("v4 チャンクのコミット済み世代情報が一致しません。");
            byte[] serverDek = await _unlock.DeriveServerFileDekAsync(
                sessionId, userId, volumeId, fileId, file.ServerFileKeyGeneration, ct);
            try
            {
                V4InnerChunkEnvelope inner = OuterChunkCrypto.DecryptServer(outerBytes, serverDek, outer.Context);
                try
                {
                    return OuterChunkCrypto.SerializeInner(inner);
                }
                finally
                {
                    OuterChunkCrypto.Clear(inner);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(serverDek);
            }
        }
        finally
        {
            if (outer is not null)
                OuterChunkCrypto.Clear(outer);
            CryptographicOperations.ZeroMemory(outerBytes);
        }
    }

    public Task<byte[]> DeriveServerFileDekAsync(
        string userId, string volumeId, string sessionId, string fileId,
        int serverFileKeyGeneration, CancellationToken ct = default)
        => DeriveServerFileDekCheckedAsync(userId, volumeId, sessionId, fileId,
            serverFileKeyGeneration, ct);

    public async Task<V4VolumeCryptoRecord> AddMemberAsync(
        string requesterUserId, string volumeId, V4AddMemberRequest request,
        CancellationToken ct = default)
    {
        EnsureSharedEnabled();
        ApplicationUser? targetAccount = await _accounts.FindByIdAsync(request.TargetUserId);
        if (targetAccount is null) throw new InvalidOperationException("対象ユーザーが見つかりません。");
        List<IDisposable> userLocks = await AcquireUserLocksAsync(
            [requesterUserId, request.TargetUserId], ct);
        try
        {
            using IDisposable mutationLock = await _keyStore.AcquireVolumeLockAsync(volumeId, ct);
            V4VolumeCryptoRecord current = await _keyStore.LoadVolumeAsync(volumeId, ct)
                ?? throw new InvalidOperationException("v4 ボリュームが見つかりません。");
            if (!current.SharedMode || !current.UserWrappedServerKeys.ContainsKey(requesterUserId))
                throw new UnauthorizedAccessException("共有ボリュームの認可済みユーザーだけが追加できます。");
            if (current.UserWrappedServerKeys.ContainsKey(request.TargetUserId))
                throw new InvalidOperationException("対象ユーザーは既に共有メンバーです。");

            if (request.WrappedHybridE2eeVolumeKey is null)
                throw new CryptoSuiteDisabledException("Shared モードの鍵配送には複合KEMラップが必要です。");
            ValidateHybridVolumeKeyEnvelope(request.WrappedHybridE2eeVolumeKey,
                request.TargetUserId, volumeId, current.E2eeKeyEpoch, targetAccount.Id);
            using V4UserCryptoState? targetCrypto = await _keyStore.LoadUserAsync(request.TargetUserId, ct);
            if (targetCrypto is null
                || !targetCrypto.Record.IdentityPublicKeys.Any(key =>
                    string.Equals(key.KeyId, request.WrappedHybridE2eeVolumeKey.IdentityKeyId, StringComparison.Ordinal)))
                throw new InvalidDataException("対象ユーザーのIdentity Public Keyが登録されていません。");

            V4KeyEnvelope serverWrap = await _unlock.WrapServerVolumeKeyForUserAsync(
                request.SessionId, requesterUserId, volumeId, request.TargetUserId,
                request.TargetServerUnlockKey, ct);
            var updated = CloneVolume(current);
            updated.UserWrappedHybridE2eeKeys[request.TargetUserId] = request.WrappedHybridE2eeVolumeKey;
            updated.UserWrappedServerKeys[request.TargetUserId] = serverWrap;
            await _keyStore.SaveVolumeAsync(updated, ct);
            return updated;
        }
        finally
        {
            DisposeLocks(userLocks);
        }
    }

    public async Task<V4VolumeCryptoRecord> RevokeMemberAsync(
        string requesterUserId, string volumeId, V4RevokeMemberRequest request,
        CancellationToken ct = default)
    {
        EnsureSharedEnabled();
        V4VolumeCryptoRecord initial = await _keyStore.LoadVolumeAsync(volumeId, ct)
            ?? throw new InvalidOperationException("v4 ボリュームが見つかりません。");
        var lockedUserIds = initial.UserWrappedServerKeys.Keys
            .Concat([requesterUserId, request.TargetUserId])
            .ToHashSet(StringComparer.Ordinal);
        List<IDisposable> userLocks = await AcquireUserLocksAsync(lockedUserIds, ct);
        try
        {
            using IDisposable mutationLock = await _keyStore.AcquireVolumeLockAsync(volumeId, ct);
            V4VolumeCryptoRecord current = await _keyStore.LoadVolumeAsync(volumeId, ct)
                ?? throw new InvalidOperationException("v4 ボリュームが見つかりません。");
            if (current.UserWrappedServerKeys.Keys.Any(id => !lockedUserIds.Contains(id)))
                throw new InvalidOperationException("共有メンバーが変更されました。もう一度実行してください。");
            if (!current.SharedMode || !current.UserWrappedServerKeys.ContainsKey(requesterUserId))
                throw new UnauthorizedAccessException("共有ボリュームの認可済みユーザーだけが解除できます。");
            if (!_unlock.IsUnlocked(request.SessionId, requesterUserId, volumeId))
                throw new UnauthorizedAccessException("共有解除にはサーバー鍵の解錠が必要です。");
            if (string.Equals(current.OwnerUserId, request.TargetUserId, StringComparison.Ordinal))
                throw new InvalidOperationException("オーナーは共有解除できません。");
            if (!current.UserWrappedServerKeys.ContainsKey(request.TargetUserId))
                throw new InvalidOperationException("対象ユーザーは共有メンバーではありません。");
            if (await _keyStore.HasFilesAsync(volumeId, ct))
                throw new InvalidOperationException(
                    "既存ファイルを安全に再暗号化できないため共有解除を拒否しました。全チャンクを新鍵で再暗号化してから再試行してください。");

            int newE2eeEpoch = checked(current.E2eeKeyEpoch + 1);
            int newServerEpoch = checked(current.ServerKeyEpoch + 1);
            var remaining = current.UserWrappedServerKeys.Keys
                .Where(id => !string.Equals(id, request.TargetUserId, StringComparison.Ordinal))
                .ToHashSet(StringComparer.Ordinal);
            var newNormalWraps = request.UserWrappedE2eeKeys
                ?? new Dictionary<string, V4KeyEnvelope>(StringComparer.Ordinal);
            var newHybridWraps = request.UserWrappedHybridE2eeKeys
                ?? new Dictionary<string, V4HybridE2eeVolumeKeyEnvelope>(StringComparer.Ordinal);
            if (!remaining.SetEquals(newNormalWraps.Keys.Concat(newHybridWraps.Keys))
                || newNormalWraps.Keys.Intersect(newHybridWraps.Keys, StringComparer.Ordinal).Any()
                || !remaining.SetEquals(request.RemainingServerUnlockKeys.Keys))
                throw new InvalidDataException("共有解除時の残存ユーザー鍵集合が一致しません。");
            foreach (string userId in remaining)
            {
                if (newNormalWraps.TryGetValue(userId, out V4KeyEnvelope? normal))
                    ValidateEnvelopeKeyEpoch(normal, newE2eeEpoch);
                else
                    ValidateHybridVolumeKeyEnvelope(newHybridWraps[userId], userId, volumeId, newE2eeEpoch, userId);
            }

            byte[] newServerVolumeKey = ServerKeyEnvelope.GenerateServerVolumeKey();
            var updated = CloneVolume(current);
            updated.E2eeKeyEpoch = newE2eeEpoch;
            updated.ServerKeyEpoch = newServerEpoch;
            updated.UserWrappedE2eeKeys = new(newNormalWraps, StringComparer.Ordinal);
            updated.UserWrappedHybridE2eeKeys = new(newHybridWraps, StringComparer.Ordinal);
            updated.UserWrappedServerKeys = new(StringComparer.Ordinal);
            try
            {
                foreach (string userId in remaining)
                {
                    using V4UserCryptoState? state = await _keyStore.LoadUserAsync(userId, ct);
                    if (state is null) throw new InvalidOperationException($"ユーザー '{userId}' の v4 レコードがありません。");
                    byte[] unlockKey = request.RemainingServerUnlockKeys[userId];
                    V4Constants.ValidateKey(unlockKey, nameof(request.RemainingServerUnlockKeys));
                    updated.UserWrappedServerKeys[userId] = ServerKeyEnvelope.WrapServerVolumeKey(
                        newServerVolumeKey, unlockKey, state.ServerUserSecret,
                        current.InstanceId, userId, volumeId, newServerEpoch);
                    CryptographicOperations.ZeroMemory(unlockKey);
                }
                await _keyStore.SaveVolumeAsync(updated, ct);
                _unlock.LockAllForVolume(volumeId);
                return updated;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(newServerVolumeKey);
                foreach (byte[] unlockKey in request.RemainingServerUnlockKeys.Values)
                    CryptographicOperations.ZeroMemory(unlockKey);
            }
        }
        finally
        {
            DisposeLocks(userLocks);
        }
    }

    private async Task<List<IDisposable>> AcquireUserLocksAsync(
        IEnumerable<string> userIds, CancellationToken ct)
    {
        var locks = new List<IDisposable>();
        try
        {
            foreach (string userId in userIds
                .Distinct(StringComparer.Ordinal)
                .OrderBy(id => id, StringComparer.Ordinal))
            {
                if (string.IsNullOrWhiteSpace(userId))
                    throw new ArgumentException("ユーザーIDが空です。", nameof(userIds));
                locks.Add(await _keyStore.AcquireUserLockAsync(userId, ct));
            }
            return locks;
        }
        catch
        {
            DisposeLocks(locks);
            throw;
        }
    }

    private async Task<List<IDisposable>> AcquireVolumeLocksAsync(
        IEnumerable<string> volumeIds, CancellationToken ct)
    {
        var locks = new List<IDisposable>();
        try
        {
            foreach (string volumeId in volumeIds
                .Distinct(StringComparer.Ordinal)
                .OrderBy(id => id, StringComparer.Ordinal))
            {
                if (string.IsNullOrWhiteSpace(volumeId))
                    throw new ArgumentException("ボリュームIDが空です。", nameof(volumeIds));
                locks.Add(await _keyStore.AcquireVolumeLockAsync(volumeId, ct));
            }
            return locks;
        }
        catch
        {
            DisposeLocks(locks);
            throw;
        }
    }

    private static void DisposeLocks(List<IDisposable> locks)
    {
        for (int index = locks.Count - 1; index >= 0; index--)
            locks[index].Dispose();
    }

    private void EnsurePrivateEnabled(bool shared = false)
    {
        if (!_options.CurrentValue.V4.Enabled)
            throw new CryptoSuiteDisabledException("CistaNAS v4 は設定で無効化されています。");
        if (shared) _suites.RequireSharedSuite(); else _suites.RequirePrivateSuite();
    }

    private void EnsureSharedEnabled() => EnsurePrivateEnabled(shared: true);

    private void EnsureVolumeEnabled(V4VolumeCryptoRecord volume)
        => EnsurePrivateEnabled(volume.SharedMode);

    private async Task<byte[]> DeriveServerFileDekCheckedAsync(
        string userId, string volumeId, string sessionId, string fileId,
        int serverFileKeyGeneration, CancellationToken ct)
    {
        V4VolumeCryptoRecord volume = await _keyStore.LoadVolumeAsync(volumeId, ct)
            ?? throw new InvalidOperationException("v4 ボリュームが見つかりません。");
        EnsureVolumeEnabled(volume);
        return await _unlock.DeriveServerFileDekAsync(sessionId, userId, volumeId,
            fileId, serverFileKeyGeneration, ct);
    }

    private static void ValidateGuidId(string value, string name)
    {
        if (!Guid.TryParseExact(value, "N", out _))
            throw new ArgumentException("識別子は GUID の N 形式である必要があります。", name);
    }

    private static void ValidateVolumeKeyEnvelope(V4KeyEnvelope envelope, int epoch)
    {
        ValidateEnvelope(envelope, V4Constants.KeyWrapCipherSuiteId);
        ValidateEnvelopeKeyEpoch(envelope, epoch);
    }

    private static void ValidateEnvelopeKeyEpoch(V4KeyEnvelope envelope, int epoch)
    {
        if (envelope.KeyEpoch != epoch)
            throw new InvalidDataException("鍵ラップの世代が一致しません。");
    }

    private static void ValidateEnvelope(V4KeyEnvelope envelope, string algorithm)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        if (!string.Equals(envelope.Algorithm, algorithm, StringComparison.Ordinal)
            || envelope.Nonce.Length != V4Constants.NonceSize
            || envelope.Tag.Length != V4Constants.TagSize
            || envelope.Ciphertext.Length != V4Constants.KeySize)
            throw new InvalidDataException("v4 鍵ラップの形式が不正です。");
    }

    private static void ValidateIdentityEnvelope(V4KeyEnvelope envelope)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        if (!string.Equals(envelope.Algorithm, V4Constants.KeyWrapCipherSuiteId, StringComparison.Ordinal)
            || envelope.Nonce.Length != V4Constants.NonceSize
            || envelope.Tag.Length != V4Constants.TagSize
            || envelope.Ciphertext.Length is < 1 or > 1_000_000
            || envelope.KeyGeneration < 1)
            throw new InvalidDataException("v4 Identity Key の秘密鍵ラップ形式が不正です。");
    }

    private static V4CryptoParametersResponse ToParameters(V4UserCryptoRecord record)
        => new(record.CryptoFormatVersion, record.InstanceId, record.UserId,
            record.PasswordSalt.ToArray(), record.KdfAlgorithm, record.KdfVersion,
            record.MemoryCostKiB, record.TimeCost, record.Parallelism,
            record.OutputLength, record.DerivationVersion);

    private static V4FileInfoResponse ToFileInfo(V4FileCryptoRecord file)
        => new(file.CryptoFormatVersion, file.InstanceId, file.VolumeId, file.FileId,
            file.FileName, file.FileLength, file.ClientFileKeyGeneration,
            file.ServerFileKeyGeneration, file.WrappedClientFileDEK,
            file.ChunkCount, file.ChunkManifest.Count,
            file.ChunkManifest.Count == file.ChunkCount);

    private V4CryptoParametersResponse CreateDummyParameters(string username)
    {
        string instanceId = _options.CurrentValue.V4.InstanceId;
        byte[] digest = SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(
            $"CistaNAS/v4/dummy-parameters/{instanceId}/{username}"));
        string dummyUserId = new Guid(digest.AsSpan(0, 16)).ToString();
        return new(
            V4Constants.CryptoFormatVersion,
            instanceId,
            dummyUserId,
            digest,
            V4Constants.PasswordKdfAlgorithm,
            V4Constants.Argon2Version,
            65536, 4, 4, V4Constants.KeySize, V4Constants.DerivationVersion);
    }

    private static void RunDummyAuthentication(ReadOnlySpan<byte> authenticationKey)
    {
        if (authenticationKey.Length != V4Constants.KeySize) return;
        _ = V4AuthenticationVerifier.Hash(authenticationKey, 65536, 4, 4);
    }

    private static V4VolumeCryptoRecord CloneVolume(V4VolumeCryptoRecord source)
        => new()
        {
            CryptoFormatVersion = source.CryptoFormatVersion,
            InstanceId = source.InstanceId,
            VolumeId = source.VolumeId,
            OwnerUserId = source.OwnerUserId,
            CipherSuiteId = source.CipherSuiteId,
            E2eeKeyEpoch = source.E2eeKeyEpoch,
            ServerKeyEpoch = source.ServerKeyEpoch,
            ChunkSize = source.ChunkSize,
            SharedMode = source.SharedMode,
            UserWrappedE2eeKeys = new(source.UserWrappedE2eeKeys, StringComparer.Ordinal),
            UserWrappedHybridE2eeKeys = new(source.UserWrappedHybridE2eeKeys, StringComparer.Ordinal),
            UserWrappedServerKeys = new(source.UserWrappedServerKeys, StringComparer.Ordinal),
        };

    private static bool HasE2eeWrap(V4VolumeCryptoRecord volume, string userId)
        => volume.UserWrappedE2eeKeys.ContainsKey(userId)
            || volume.UserWrappedHybridE2eeKeys.ContainsKey(userId);

    private static void ValidateHybridVolumeKeyEnvelope(
        V4HybridE2eeVolumeKeyEnvelope envelope, string recipientUserId,
        string volumeId, int keyEpoch, string expectedTargetUserId)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        if (!string.Equals(envelope.Algorithm, V4Constants.HybridKemSuiteId + "+chacha20-poly1305", StringComparison.Ordinal)
            || !string.Equals(envelope.RecipientUserId, recipientUserId, StringComparison.Ordinal)
            || !string.Equals(envelope.RecipientUserId, expectedTargetUserId, StringComparison.Ordinal)
            || !string.Equals(envelope.VolumeId, volumeId, StringComparison.Ordinal)
            || envelope.KeyEpoch != keyEpoch
            || string.IsNullOrWhiteSpace(envelope.IdentityKeyId)
            || envelope.Sntrup761Ciphertext.Length == 0
            || envelope.FrodoKem1344ShakeCiphertext.Length == 0)
            throw new InvalidDataException("v4 Shared の複合KEMラップ形式が不正です。");
        ValidateEnvelope(envelope.WrappedE2eeVolumeKey,
            V4Constants.HybridKemSuiteId + "+chacha20-poly1305");
        ValidateEnvelopeKeyEpoch(envelope.WrappedE2eeVolumeKey, keyEpoch);
    }

    private static void ValidateIdentityPublicKey(V4IdentityPublicKeyRecord publicKey)
    {
        ArgumentNullException.ThrowIfNull(publicKey);
        if (string.IsNullOrWhiteSpace(publicKey.KeyId)
            || !string.Equals(publicKey.Algorithm, V4Constants.HybridKemSuiteId, StringComparison.Ordinal)
            || publicKey.KeyGeneration < 1
            || publicKey.PublicKey.Length == 0)
            throw new InvalidDataException("v4 Identity Public Key の形式が不正です。");
        try
        {
            _ = HybridKemProvider.DeserializePublicKey(publicKey.PublicKey);
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidDataException)
        {
            throw new InvalidDataException("v4 Identity Public Key を解釈できません。", ex);
        }
        string fingerprint = Convert.ToHexString(SHA256.HashData(publicKey.PublicKey));
        if (!string.Equals(fingerprint, publicKey.FingerprintSha256, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("v4 Identity Public Key のフィンガープリントが一致しません。");
    }

    private static V4IdentityPublicKeyRecord CloneIdentityPublicKey(V4IdentityPublicKeyRecord source)
        => new()
        {
            KeyId = source.KeyId,
            Algorithm = source.Algorithm,
            PublicKey = source.PublicKey.ToArray(),
            FingerprintSha256 = source.FingerprintSha256,
            KeyGeneration = source.KeyGeneration,
            IsTofuConfirmed = source.IsTofuConfirmed,
        };

    private static bool IdentityPublicKeyMaterialEquals(
        V4IdentityPublicKeyRecord left, V4IdentityPublicKeyRecord right)
        => string.Equals(left.Algorithm, right.Algorithm, StringComparison.Ordinal)
            && left.KeyGeneration == right.KeyGeneration
            && left.PublicKey.AsSpan().SequenceEqual(right.PublicKey)
            && string.Equals(left.FingerprintSha256, right.FingerprintSha256,
                StringComparison.OrdinalIgnoreCase);

    private static V4EncryptedIdentityPrivateKeyRecord CloneEncryptedIdentityKey(
        V4EncryptedIdentityPrivateKeyRecord source)
        => new()
        {
            KeyId = source.KeyId,
            Envelope = new V4KeyEnvelope
            {
                Algorithm = source.Envelope.Algorithm,
                Nonce = source.Envelope.Nonce.ToArray(),
                Ciphertext = source.Envelope.Ciphertext.ToArray(),
                Tag = source.Envelope.Tag.ToArray(),
                KeyEpoch = source.Envelope.KeyEpoch,
                KeyGeneration = source.Envelope.KeyGeneration,
            },
        };

    private static V4UserCryptoRecord CloneUser(
        V4UserCryptoRecord source, V4PasswordKdfSpec kdf, string verifier,
        List<V4EncryptedIdentityPrivateKeyRecord>? identityKeys)
        => new()
        {
            CryptoFormatVersion = source.CryptoFormatVersion,
            InstanceId = source.InstanceId,
            UserId = source.UserId,
            PasswordSalt = kdf.PasswordSalt.ToArray(),
            KdfAlgorithm = kdf.Algorithm,
            KdfVersion = kdf.Version,
            MemoryCostKiB = kdf.MemoryCostKiB,
            TimeCost = kdf.TimeCost,
            Parallelism = kdf.Parallelism,
            OutputLength = kdf.OutputLength,
            DerivationVersion = kdf.DerivationVersion,
            AuthenticationVerifier = verifier,
            ServerUserSecretReference = source.ServerUserSecretReference,
            IdentityPublicKeys = source.IdentityPublicKeys.ToList(),
            EncryptedIdentityPrivateKeys = identityKeys ?? source.EncryptedIdentityPrivateKeys.ToList(),
        };

    private async Task<byte[]> ReadBoundedAsync(Stream input, long contentLength, CancellationToken ct)
    {
        if (contentLength > int.MaxValue) throw new InvalidDataException("v4 チャンクが大きすぎます。");
        byte[] data = new byte[(int)contentLength];
        int offset = 0;
        while (offset < data.Length)
        {
            int read = await input.ReadAsync(data.AsMemory(offset), ct);
            if (read == 0) throw new InvalidDataException("リクエスト本文が Content-Length より短いです。");
            offset += read;
        }
        byte[] extra = new byte[1];
        if (await input.ReadAsync(extra.AsMemory(), ct) != 0)
            throw new InvalidDataException("v4 チャンクに余分なデータがあります。");
        return data;
    }

    private void EnsureFileAccess(
        V4VolumeCryptoRecord volume, V4FileCryptoRecord file, string userId,
        string sessionId, int chunkIndex, V4ChunkContext context)
    {
        if (!volume.UserWrappedServerKeys.ContainsKey(userId)
            || !_unlock.IsUnlocked(sessionId, userId, volume.VolumeId))
            throw new UnauthorizedAccessException("v4 サーバー鍵の解錠が必要です。");
        EnsureFileContext(file, volume, file.FileId, chunkIndex, context);
    }

    private static void EnsureFileContext(
        V4FileCryptoRecord file, V4VolumeCryptoRecord volume, string fileId,
        int chunkIndex, V4ChunkContext context)
    {
        if (!string.Equals(context.InstanceId, volume.InstanceId, StringComparison.Ordinal)
            || !string.Equals(context.VolumeId, volume.VolumeId, StringComparison.Ordinal)
            || !string.Equals(context.FileId, fileId, StringComparison.Ordinal)
            || !string.Equals(context.FileName, file.FileName, StringComparison.Ordinal)
            || context.FileLength != file.FileLength
            || context.ChunkIndex != chunkIndex
            || context.E2eeKeyEpoch != volume.E2eeKeyEpoch
            || context.ServerKeyEpoch != volume.ServerKeyEpoch
            || context.FileKeyGeneration != file.ServerFileKeyGeneration)
            throw new InvalidDataException("v4 チャンクの認証コンテキストがファイルメタデータと一致しません。");
    }

    private static string StorageVolumeName(string volumeId)
        => "v4-" + Convert.ToHexString(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(volumeId)));

    private static string NewChunkStorageObjectId(string fileId)
        => $"{fileId}/v4/{Guid.NewGuid():N}";

    private static int ExpectedChunkCount(long fileLength)
    {
        if (fileLength < 0) throw new ArgumentOutOfRangeException(nameof(fileLength));
        long count = fileLength == 0
            ? 0
            : checked(((fileLength - 1) / V4Constants.StandardChunkSize) + 1);
        if (count > int.MaxValue)
            throw new ArgumentOutOfRangeException(nameof(fileLength), "v4 チャンク数が上限を超えています。");
        return (int)count;
    }
}
