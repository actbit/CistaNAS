using CistaNAS.Web.Models;
using CistaNAS.Shared.Crypto;
using CistaNAS.Web.Storage;
using CistaNAS.Web.Volume;
using Microsoft.Extensions.DependencyInjection;

namespace CistaNAS.Web.Services;

public sealed partial class VolumeService
{
    internal static void ValidateGroupWrap(VolumeHeader header, VolumeHeader.UserWrappedKey? wrap)
    {
        if (!header.RequiresV7GroupTransport) return;
        if (wrap is not { WrapType: V7IdentityKey.Algorithm, EphemeralPublicKey: null,
                KemCiphertext.Length: V7IdentityKey.CiphertextSize,
                WrappedMasterKey: { Algorithm: "camellia-256-ccm", Nonce.Length: 12, Ciphertext.Length: 32, Tag.Length: 16 } })
            throw new VolumeException("V7 では sntrup761 + FrodoKEM-1344-SHAKE で鍵をラップしてください。");
    }

    // Compare under the same mount gate as the header write. Older V7 requests
    // without an epoch are only safe before the first GroupKey is installed.
    private static void CheckGrantEpoch(VolumeHeader header, int? expected)
    {
        if ((header.RequiresV7GroupTransport || expected.HasValue) && header.KeyEpoch != (expected ?? 0))
            throw new E2eeCatalogConflictException("共有鍵が更新されました。鍵を再取得して共有をやり直してください。");
    }

    private const int MinE2eeChunkSize = 4096;
    private const int MaxE2eeChunkSize = 67_108_864;

    private static void ValidateE2eeChunkSize(int chunkSize)
    {
        if (chunkSize is < MinE2eeChunkSize or > MaxE2eeChunkSize)
            throw new VolumeException(
                $"E2EE チャンクサイズは {MinE2eeChunkSize:N0}〜{MaxE2eeChunkSize:N0} バイトで指定してください。");
    }

    /// <summary>E2EE ボリュームを作成（クライアントから wrappedMasterKey を受け取る）。</summary>
    public Task<VolumeInfo> CreateE2eeAsync(string name, string username, VolumeHeader.UserWrappedKey wrappedKey, int chunkSize = 1048576)
    {
        ValidateName(name);
        ArgumentException.ThrowIfNullOrEmpty(username);
        ValidateE2eeChunkSize(chunkSize);

        return UnderMountGateAsync(async () =>
        {
            if (await _metaStore.ExistsAsync(name))
                throw new VolumeException($"ボリューム '{name}' は既に存在します。");

            var header = VolumeHeader.CreateE2ee(name, username, wrappedKey, chunkSize);
            header.CatalogInitialized = true;

            Directory.CreateDirectory(VolumeDir(name));
            await _metaStore.SaveAsync(name, header);
            await CatalogStorage.InitializeEmptyAsync(_metaStore.Storage, name, e2ee: true);

            // E2EE は opaque chunk storage のみをサポートする。
            MountInternalChunked(name, header, masterKey: null);

            return ToInfo(name, header, true);
        });
    }

    /// <summary>E2EE ボリュームをマウント（アクセス権チェックのみ、鍵アンラップなし）。</summary>
    public Task<VolumeInfo> MountE2eeAsync(string name, string username)
        => MountE2eeCoreAsync(name, username, allowGroupTransport: false);

    /// <summary>
    /// v5 transport の内部経路からグループ E2EE ボリュームをマウントする。
    /// HTTP の旧 E2EE API からは呼び出せないよう、internal に限定する。
    /// </summary>
    internal Task<VolumeInfo> MountGroupE2eeForV5Async(string name, string username)
        => MountE2eeCoreAsync(name, username, allowGroupTransport: true);

    internal Task<VolumeInfo> MountGroupE2eeForV7Async(string name, string username)
        => MountE2eeCoreAsync(name, username, allowGroupTransport: true);

    private Task<VolumeInfo> MountE2eeCoreAsync(string name, string username, bool allowGroupTransport)
    {
        ValidateStorageName(name);
        return UnderMountGateAsync(async () =>
        {
            var header = await LoadHeaderOrThrowAsync(name);
            if (!header.IsE2ee)
                throw new VolumeException($"ボリューム '{name}' は E2EE ボリュームではありません。");
            if ((header.RequiresGroupTransport
                    || (header.IsE2ee
                        && name.StartsWith(VolumeHeader.GroupPrefix, StringComparison.Ordinal)))
                && !allowGroupTransport)
                throw new VolumeException(
                    $"グループ E2EE ボリューム '{name}' は v7 グループ transport 経由でのみ利用できます。");
            if (!string.Equals(header.StorageMode, "chunk", StringComparison.Ordinal))
                throw new VolumeException(
                    $"E2EE ボリューム '{name}' は旧ストレージ形式です。新しいチャンク形式で再作成してください。");
            if (!header.HasUserAccess(username))
                throw new VolumeException($"ユーザー '{username}' はこのボリュームにアクセス権がありません。");

            // Creation or another client may have mounted the opaque storage already.
            // Only report that after validating the route and current caller's access.
            if (_mounted.ContainsKey(name))
                return ToInfo(name, header, true);

            if (_dbCatalog is not null)
                await _dbCatalog.ValidateMountAsync(name, header);

            MountInternalChunked(name, header, masterKey: null);

            // クラッシュ復旧: 未コミットジャーナルがあればカタログを修復してクリア
            if (_dbCatalog?.Targets(name) != true) await RecoverMountedVolumeAsync(name);

            return ToInfo(name, header, true);
        });
    }

    /// <summary>指定ユーザーの E2EE wrapped key を DTO で返す。ユーザーのエントリが無い場合は null。</summary>
    public async Task<WrappedKeyResponse?> GetWrappedKeyAsync(string volumeName, string username, CancellationToken ct = default)
    {
        var header = await LoadHeaderOrThrowAsync(volumeName);
        if (!header.UserKeys.TryGetValue(username, out var key))
            return null;

        return new WrappedKeyResponse(
            key.WrapType,
            new KdfResponse(
                key.Kdf.Algorithm,
                key.Kdf.Iterations,
                key.Kdf.MemoryKiB,
                key.Kdf.Parallelism,
                key.Kdf.TimeCost,
                Convert.ToBase64String(key.Kdf.Salt)),
            new WrappedMasterKeyResponse(
                key.WrappedMasterKey.Algorithm,
                Convert.ToBase64String(key.WrappedMasterKey.Nonce),
                Convert.ToBase64String(key.WrappedMasterKey.Ciphertext),
                Convert.ToBase64String(key.WrappedMasterKey.Tag)),
            key.EphemeralPublicKey is not null ? Convert.ToBase64String(key.EphemeralPublicKey) : null,
            key.KemCiphertext is not null ? Convert.ToBase64String(key.KemCiphertext) : null,
            header.ChunkSize);
    }

    /// <summary>
    /// E2EE ボリュームに wrapped key を追加（クライアント側で再ラップ済み）。
    /// crypto format v2 ボリューム（KeyEpoch ≥ 1）では、この wrap は現行 epoch の GroupKey
    /// wrap として登録される（追加メンバーは現行 epoch 以降のデータのみ読める）。
    /// </summary>
    public Task AddE2eeWrappedKeyAsync(string volumeName, string granterUsername, string targetUsername, VolumeHeader.UserWrappedKey wrappedKey,
        int? expectedKeyEpoch = null)
    {
        return UnderMountGateAsync(async () =>
        {
            var header = await LoadHeaderOrThrowAsync(volumeName);
            if (!header.IsE2ee)
                throw new VolumeException($"ボリューム '{volumeName}' は E2EE ボリュームではありません。");
            if (header.OwnerUser != granterUsername)
                throw new VolumeException("オーナーのみがアクセス権を付与できます。");
            CheckGrantEpoch(header, expectedKeyEpoch);
            ValidateGroupWrap(header, wrappedKey);
            if (!header.HasUserAccess(targetUsername))
                header.AddWrappedKey(targetUsername, wrappedKey);
            if (header.KeyEpoch >= 1)
                header.AddGroupKeyWrap(header.KeyEpoch, targetUsername, wrappedKey);
            await _metaStore.SaveAsync(volumeName, header);
            RefreshMountedHeader(volumeName, header);
        });
    }

    // ---- グループ E2EE ボリューム ----

    /// <summary>グループ専用E2EEボリュームを作成（group__ プレフィックス付き）。</summary>
    public Task<VolumeInfo> CreateGroupE2eeAsync(string groupName, string ownerUsername,
        VolumeHeader.UserWrappedKey ownerWrappedKey, int chunkSize = 1048576,
        string transportProtocol = VolumeHeader.V7GroupTransportProtocol)
    {
        GroupService.ValidateGroupName(groupName);
        ArgumentException.ThrowIfNullOrEmpty(ownerUsername);
        ValidateE2eeChunkSize(chunkSize);

        return UnderMountGateAsync(async () =>
        {
            var group = await FindGroupAsync(groupName)
                ?? throw new VolumeException($"グループ '{groupName}' が見つかりません。");

            // グループボリュームの作成はグループオーナーのみ（メンバーによる勝手な作成を防ぐ）。
            if (group.OwnerUser != ownerUsername)
                throw new VolumeException("グループオーナーのみがグループボリュームを作成できます。");

            string volName = $"{VolumeHeader.GroupPrefix}{groupName}";
            if (await _metaStore.ExistsAsync(volName))
                throw new VolumeException($"グループボリューム '{volName}' は既に存在します。");

            var header = VolumeHeader.CreateE2ee(volName, ownerUsername, ownerWrappedKey, chunkSize);
            if (!string.Equals(transportProtocol, VolumeHeader.V5GroupTransportProtocol, StringComparison.Ordinal)
                && !string.Equals(transportProtocol, VolumeHeader.V7GroupTransportProtocol, StringComparison.Ordinal))
                throw new ArgumentException("未知のグループ transport protocol です。", nameof(transportProtocol));
            header.TransportProtocol = transportProtocol;
            header.UsesChaCha20Chunks = header.RequiresV7GroupTransport;
            header.CatalogInitialized = true;

            Directory.CreateDirectory(VolumeDir(volName));
            await _metaStore.SaveAsync(volName, header);
            await CatalogStorage.InitializeEmptyAsync(_metaStore.Storage, volName, e2ee: true);

            MountInternalChunked(volName, header, masterKey: null);

            return ToInfo(volName, header, true);
        });
    }

    /// <summary>グループのE2EEボリューム一覧を取得（グループオーナー用）。</summary>
    public async Task<IReadOnlyList<VolumeInfo>> GetGroupE2eeVolumesAsync(string groupName)
    {
        var result = new List<VolumeInfo>();
        string prefix = $"{VolumeHeader.GroupPrefix}{groupName}";
        var volumeNames = await _metaStore.ListVolumeNamesAsync();

        foreach (var name in volumeNames)
        {
            if (name != prefix) continue;
            var header = await LoadHeaderIfExistsAsync(name);
            if (header is null || !header.IsE2ee) continue;
            result.Add(ToInfo(name, header, _mounted.ContainsKey(name)));
        }
        return result;
    }

    /// <summary>グループメンバーの公開鍵一覧を取得（ML-KEM / 旧 ECDH 共有用）。</summary>
    public async Task<IReadOnlyList<(string Username, string? PublicKey)>> GetGroupMembersWithPublicKeysAsync(
        string volumeName, string requesterUsername)
    {
        var header = await LoadHeaderOrThrowAsync(volumeName);
        if (header.OwnerUser != requesterUsername)
            throw new VolumeException("オーナーのみがメンバー情報を取得できます。");
        if (!header.IsE2ee)
            throw new VolumeException("E2EE ボリュームではありません。");

        // group__ プレフィックスからグループ名を抽出
        string groupName = volumeName.StartsWith(VolumeHeader.GroupPrefix, StringComparison.Ordinal)
            ? volumeName[7..] : "";
        if (string.IsNullOrEmpty(groupName))
            throw new VolumeException("グループボリュームではありません。");

        var group = await FindGroupAsync(groupName)
            ?? throw new VolumeException($"グループ '{groupName}' が見つかりません。");

        var members = await GetGroupMembersWithPublicKeysAsync(group.Members
            .Where(m => !header.HasUserAccess(m.Username))
            .Select(m => m.Username)
            .ToList());
        return members;
    }

    /// <summary>
    /// E2EEボリュームに ML-KEM / ECDH ラップ済み鍵を一括追加。v2 ボリュームでは現行 epoch の GroupKey wrap として登録。
    /// SharingEnabled=false のユーザー宛ての wrap は生成せず skip し、skip された username 一覧を返す
    /// （呼び出し元へ「Shared with N users. M skipped」の形で通知するため。silent skip はしない）。
    /// </summary>
    public async Task<IReadOnlyList<string>> AddE2eeWrappedKeysBatchAsync(string volumeName, string requesterUsername,
        Dictionary<string, VolumeHeader.UserWrappedKey> wrappedKeys, int? expectedKeyEpoch = null)
    {
        var skipped = new List<string>();
        await UnderMountGateAsync(async () =>
        {
            var header = await LoadHeaderOrThrowAsync(volumeName);
            if (header.OwnerUser != requesterUsername)
                throw new VolumeException("オーナーのみが鍵を追加できます。");
            CheckGrantEpoch(header, expectedKeyEpoch);
            if (wrappedKeys.Count > 1024)
                throw new VolumeException("一度に追加できる鍵の数が多すぎます。");

            await using var scope = _scopeFactory.CreateAsyncScope();
            var sharingPolicy = scope.ServiceProvider.GetRequiredService<ISharingPolicy>();

            foreach (var (username, wrappedKey) in wrappedKeys)
            {
                if (string.IsNullOrWhiteSpace(username) || username.Length > 128)
                    throw new VolumeException("ユーザー名が不正です。");
                // 共有無効ユーザー（ユーザー単位 or global 無効）宛ての新規付与は禁止
                // （revoke は別経路で常に可能）
                if (!await sharingPolicy.IsAllowedAsync(SharingAction.Receive, username))
                {
                    skipped.Add(username);
                    continue;
                }
                ValidateGroupWrap(header, wrappedKey);
                if (!header.HasUserAccess(username))
                    header.AddWrappedKey(username, wrappedKey);
                if (header.KeyEpoch >= 1)
                    header.AddGroupKeyWrap(header.KeyEpoch, username, wrappedKey);
            }
            await _metaStore.SaveAsync(volumeName, header);
            RefreshMountedHeader(volumeName, header);
        });
        return skipped;
    }

    // ---- 共有 v2: GroupKey epoch ----

    /// <summary>
    /// crypto format v2: GroupKey をローテーションする（revoke によるメンバー縮小時）。
    /// クライアント（オーナー）が新 GroupKey K_n+1 を remaining members の公開鍵で ML-KEM / ECDH ラップして送る。
    /// サーバーは epoch の連続性（n+1 のみ許可）と、削除対象ユーザーへの wrap が含まれないことを検証し、
    /// epoch 登録 + 剥奪ユーザーの全 wraps / UserKeys 削除を原子的に適用する。
    /// 旧 epoch の wraps は remaining members が旧ファイルを読むために保持する。
    /// SharingEnabled=false の remaining member は新規共有の対象になれないが、既存メンバーとしては
    /// アクセス継続のため wrap を登録する（skip すると新 epoch ファイルが読めなくなるため）。
    /// 戻り値は互換のための空リスト（以前は skip 一覧だった）。
    /// </summary>
    public async Task<IReadOnlyList<string>> RotateGroupKeyAsync(string volumeName, string requesterUsername, E2eeRotateGroupKeyRequest request)
    {
        ArgumentException.ThrowIfNullOrEmpty(requesterUsername);

        var skipped = new List<string>();
        await UnderMountGateAsync(async () =>
        {
            var header = await LoadHeaderOrThrowAsync(volumeName);
            if (!header.IsE2ee)
                throw new VolumeException($"ボリューム '{volumeName}' は E2EE ボリュームではありません。");
            if (header.OwnerUser != requesterUsername)
                throw new VolumeException("オーナーのみが GroupKey をローテーションできます。");

            // epoch は厳密に +1（巻き戻し・スキップ防止）
            if (request.NewEpoch != header.KeyEpoch + 1)
                throw new VolumeException($"NewEpoch は {header.KeyEpoch + 1} である必要があります（現在: {header.KeyEpoch}）。");
            if (request.WrappedGroupKeys.Count == 0)
                throw new VolumeException("WrappedGroupKeys が空です（remaining members 宛ての wrap が必要です）。");
            if (request.WrappedGroupKeys.Count > 1024)
                throw new VolumeException("一度にローテーションできる鍵の数が多すぎます。");

            // 剥奪対象に新しい GroupKey をラップしてはならない（revoke の基本要件）
            if (request.RemovedUsername is not null
                && request.WrappedGroupKeys.ContainsKey(request.RemovedUsername))
                throw new VolumeException($"削除対象ユーザー '{request.RemovedUsername}' に新しい GroupKey をラップすることはできません。");

            // wrap 先は実在ユーザーかつ remaining members（剥奪対象以外）
            foreach (var username in request.WrappedGroupKeys.Keys)
            {
                if (username == request.RemovedUsername)
                    throw new VolumeException($"削除対象ユーザー '{username}' に新しい GroupKey をラップすることはできません。");
                if (!header.HasUserAccess(username))
                    throw new VolumeException($"ユーザー '{username}' はこのボリュームのメンバーではありません（先に add-wrapped-key で鍵を登録してください）。");
            }

            if (header.RequiresV7GroupTransport)
            {
                foreach (var wrap in request.WrappedGroupKeys.Values)
                    ValidateGroupWrap(header, wrap);
                if (header.UserKeys.Keys.Any(user => user != request.RemovedUsername
                    && !request.WrappedGroupKeys.ContainsKey(user)))
                    throw new VolumeException("V7 では残るメンバー全員の GroupKey ラップが必要です。");
            }

            // 剥奪対象はオーナー以外のメンバーであること
            if (request.RemovedUsername is not null)
            {
                if (request.RemovedUsername == header.OwnerUser)
                    throw new VolumeException("オーナーのアクセス権は剥奪できません。");
                if (!header.HasUserAccess(request.RemovedUsername))
                    throw new VolumeException($"ユーザー '{request.RemovedUsername}' はこのボリュームのメンバーではありません。");
            }

            header.EnsureVolumeId();

            // wrap 対象は検証済み remaining members（上記の HasUserAccess チェック）のみ。
            // SharingEnabled=false の remaining member 宛ても wrap を登録する: rotate は新規共有の
            // 付与ではなく revoke 時のアクセス継続操作であり、ここで wrap を skip すると当該メンバーだけ
            // 新 epoch のファイルが読めなくなる（SharingEnabled 切替による事実上の部分 revoke = データ欠損）。
            // 共有ポリシーの強制は新規付与経路（add-wrapped-key / batch / invitation / グループ）で行う。
            var acceptedWraps = new Dictionary<string, VolumeHeader.UserWrappedKey>(request.WrappedGroupKeys);
            header.AddGroupEpoch(request.NewEpoch, acceptedWraps);

            if (request.RemovedUsername is not null)
            {
                // 旧ファイルの DEK / GroupKey を剥奪ユーザーが保持している可能性があるため、
                // その FileId の将来更新を止める。既存ファイルの読み取りは引き続き可能。
                header.RevocationEpoch = Math.Max(header.RevocationEpoch, request.NewEpoch);
                header.RemoveUserEverywhere(request.RemovedUsername);
            }

            await _metaStore.SaveAsync(volumeName, header);
            RefreshMountedHeader(volumeName, header);
        });
        return skipped; // 常に空（互換のため API 形状を維持）
    }

    /// <summary>
    /// crypto format v2: 自分宛ての全 epoch の GroupKey wraps とボリューム鍵状態を返す。
    /// 共有 v2 ボリューム（KeyEpoch ≥ 1）でのみ意味を持つ。未移行ボリュームでは MyGroupKeys は空。
    /// </summary>
    public async Task<E2eeGroupKeyInfoResponse?> GetGroupKeyInfoAsync(string volumeName, string username, CancellationToken ct = default)
    {
        // VolumeId が未生成の旧ボリュームでは、ここで生成した VolumeId を必ず永続化する。
        // 未保存のまま返すと、クライアントがこの VolumeId を AAD に bind して作った GroupKey wrap と
        // rotate 時に永続化される VolumeId が不一致になり、メンバーが恒久的に unwrap できなくなる。
        return await UnderMountGateAsync(async () =>
        {
            var header = await LoadHeaderOrThrowAsync(volumeName);
            if (!header.IsE2ee)
                throw new VolumeException($"ボリューム '{volumeName}' は E2EE ボリュームではありません。");
            if (!header.HasUserAccess(username))
                throw new VolumeException($"ユーザー '{username}' はこのボリュームにアクセス権がありません。");

            bool hadVolumeId = !string.IsNullOrEmpty(header.VolumeId);
            string volumeId = header.EnsureVolumeId();

            var myKeys = new List<GroupKeyWrapResponse>();
            foreach (var entry in header.GroupKeyEpochs.OrderBy(e => e.Epoch))
            {
                if (!entry.Wraps.TryGetValue(username, out var wrap))
                    continue;
                myKeys.Add(new GroupKeyWrapResponse(
                    entry.Epoch,
                    wrap.WrapType,
                    wrap.WrappedMasterKey.Algorithm,
                    Convert.ToBase64String(wrap.WrappedMasterKey.Nonce),
                    Convert.ToBase64String(wrap.WrappedMasterKey.Ciphertext),
                    Convert.ToBase64String(wrap.WrappedMasterKey.Tag),
                    wrap.EphemeralPublicKey is not null ? Convert.ToBase64String(wrap.EphemeralPublicKey) : null,
                    wrap.KemCiphertext is not null ? Convert.ToBase64String(wrap.KemCiphertext) : null));
            }

            bool hasLegacyFiles = header.KeyEpoch >= 1 && await HasLegacyFilesAsync(volumeName, ct);

            // 今回新規生成した VolumeId だけヘッダを書き戻す（既存 v2 ボリュームでは読み取り専用）
            if (!hadVolumeId)
            {
                await _metaStore.SaveAsync(volumeName, header, ct);
                RefreshMountedHeader(volumeName, header);
            }
            return (E2eeGroupKeyInfoResponse?)new E2eeGroupKeyInfoResponse(volumeId, header.KeyEpoch, myKeys, hasLegacyFiles);
        });
    }

    /// <summary>crypto format v2: remaining members（現行メンバー）の公開鍵一覧。オーナーが rotation 用に取得する。</summary>
    public async Task<IReadOnlyList<E2eeMemberPublicKeyResponse>> GetMemberPublicKeysAsync(
        string volumeName, string requesterUsername, CancellationToken ct = default)    {
        var header = await LoadHeaderOrThrowAsync(volumeName);
        if (!header.IsE2ee)
            throw new VolumeException($"ボリューム '{volumeName}' は E2EE ボリュームではありません。");
        if (header.OwnerUser != requesterUsername)
            throw new VolumeException("オーナーのみがメンバーの公開鍵一覧を取得できます。");

        var results = new List<E2eeMemberPublicKeyResponse>();
        foreach (var username in header.UserKeys.Keys)
        {
            string? publicKey = await GetAccountPublicKeyAsync(username);
            string? algorithm = publicKey is null ? null : MlKemIdentityKey.DetectAlgorithm(Convert.FromBase64String(publicKey));
            results.Add(new E2eeMemberPublicKeyResponse(username, publicKey, algorithm));
        }
        return results;
    }

    /// <summary>crypto 用の volumeId（AAD bind 用 stable identifier）。v2 未移行ボリュームでは null。</summary>
    public async Task<string?> GetVolumeIdAsync(string volumeName)
    {
        var header = await LoadHeaderIfExistsAsync(volumeName);
        return header?.VolumeId;
    }

    /// <summary>ボリューム内に v1 形式（KeyEpoch == 0）のファイルが残っているか。</summary>
    private async Task<bool> HasLegacyFilesAsync(string volumeName, CancellationToken ct)
    {
        await using var scope = _scopeFactory.CreateAsyncScope();
        var fileService = scope.ServiceProvider.GetRequiredService<E2eeFileService>();
        return await fileService.HasLegacyFilesAsync(volumeName, ct);
    }

    private async Task<string?> GetAccountPublicKeyAsync(string username)
    {
        await using var scope = _scopeFactory.CreateAsyncScope();
        var accountService = scope.ServiceProvider.GetRequiredService<AccountService>();
        return await accountService.GetPublicKeyAsync(username);
    }

    private async Task<IReadOnlyList<(string Username, string? PublicKey)>> GetGroupMembersWithPublicKeysAsync(
        List<string> usernames)
    {
        var results = new List<(string Username, string? PublicKey)>(usernames.Count);
        await using var scope = _scopeFactory.CreateAsyncScope();
        var accountService = scope.ServiceProvider.GetRequiredService<AccountService>();
        foreach (var username in usernames)
        {
            var pubKey = await accountService.GetPublicKeyAsync(username);
            results.Add((username, pubKey));
        }
        return results;
    }
}
