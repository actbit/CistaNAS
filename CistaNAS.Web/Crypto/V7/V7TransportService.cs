using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V7;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Models;
using CistaNAS.Web.Services;
using CistaNAS.Web.Storage;
using CistaNAS.Web.Volume;
using Microsoft.Extensions.Options;

namespace CistaNAS.Web.Crypto.V7;

/// <summary>
/// v7 のグループ認可と通信ラッパーを担当する。
/// S3へ渡すのは、Camelliaを外した内側E2EEチャンクそのもの。
/// </summary>
public sealed class V7TransportService
{
    private readonly V7GroupTransportKeyStore _keys;
    private readonly GroupService _groups;
    private readonly VolumeService _volumes;
    private readonly E2eeFileService _files;
    private readonly E2eeWriteLeaseService _leases;
    private readonly ChunkGarbageCollector _gc;
    private readonly ISharingPolicy _sharingPolicy;
    private readonly CistaNasOptions _options;

    public V7TransportService(
        V7GroupTransportKeyStore keys,
        GroupService groups,
        VolumeService volumes,
        E2eeFileService files,
        E2eeWriteLeaseService leases,
        ChunkGarbageCollector gc,
        ISharingPolicy sharingPolicy,
        IOptions<CistaNasOptions> options)
    {
        _keys = keys;
        _groups = groups;
        _volumes = volumes;
        _files = files;
        _leases = leases;
        _gc = gc;
        _sharingPolicy = sharingPolicy;
        _options = options.Value;
    }

    public async Task<VolumeInfo> CreateGroupVolumeAsync(
        string groupName, string username, CreateGroupE2eeVolumeRequest request,
        CancellationToken ct = default)
    {
        EnsureEnabled();
        using var guard = await _keys.EnterAsync(groupName, ct);
        GroupService.ValidateGroupName(groupName);
        if (!string.Equals(groupName, request.GroupName, StringComparison.Ordinal))
            throw new ArgumentException("URLのグループ名と本文のグループ名が一致しません。", nameof(request));
        if (!await _groups.IsMemberAsync(groupName, username))
            throw new UnauthorizedAccessException("グループメンバーではありません。");
        if (!await _sharingPolicy.IsAllowedAsync(SharingAction.Send, username))
            throw new UnauthorizedAccessException("共有が無効なユーザーです。");

        ct.ThrowIfCancellationRequested();
        return await _volumes.CreateGroupE2eeAsync(
            groupName, username, request.OwnerWrappedKey, request.ChunkSize,
            VolumeHeader.V7GroupTransportProtocol);
    }

    public async Task<VolumeInfo> GetVolumeAsync(
        string groupName, string username, CancellationToken ct = default)
    {
        EnsureEnabled();
        using var guard = await _keys.EnterAsync(groupName, ct);
        string volumeName = await EnsureMemberVolumeKeyAsync(groupName, username, ct);
        return await _volumes.GetVolumeInfoAsync(volumeName)
            ?? throw new VolumeException($"グループボリューム '{volumeName}' が見つかりません。");
    }

    public async Task<IReadOnlyList<VolumeInfo>> ListVolumesAsync(
        string username, CancellationToken ct = default)
    {
        EnsureEnabled();
        var result = new List<VolumeInfo>();
        foreach (var group in await _groups.GetGroupsForUserAsync(username))
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                using var guard = await _keys.EnterAsync(group.GroupName, ct);
                string volumeName = await EnsureMemberVolumeKeyAsync(group.GroupName, username, ct);
                var info = await _volumes.GetVolumeInfoAsync(volumeName);
                if (info is not null) result.Add(info);
            }
            catch (VolumeException) { /* グループボリューム未作成／破損は一覧から除外 */ }
            catch (UnauthorizedAccessException) { /* 鍵未配布のメンバーは除外 */ }
            catch (InvalidOperationException) { /* v5 transport のボリュームは v7 一覧から除外 */ }
        }
        return result;
    }

    public async Task DeleteVolumeAsync(
        string groupName, string username, CancellationToken ct = default)
    {
        EnsureEnabled();
        using var guard = await _keys.EnterAsync(groupName, ct);
        string volumeName = await EnsureOwnerVolumeKeyAsync(groupName, username, ct);
        ct.ThrowIfCancellationRequested();
        await _volumes.DeleteVolumeAsync(volumeName, username, isAdmin: false);
    }

    public async Task LockVolumeAsync(
        string groupName, string username, CancellationToken ct = default)
    {
        EnsureEnabled();
        using var guard = await _keys.EnterAsync(groupName, ct);
        string volumeName = await EnsureOwnerVolumeKeyAsync(groupName, username, ct);
        ct.ThrowIfCancellationRequested();
        await _volumes.LockAsync(volumeName, username);
    }

    public async Task<V7TransportKeyResponse> GetTransportKeyAsync(
        string groupName, string username, V7TransportKeyRequest request,
        CancellationToken ct = default)
    {
        EnsureEnabled();
        using var guard = await _keys.EnterAsync(groupName, ct);
        _ = await EnsureMemberVolumeAsync(groupName, username, ct, request.UsesChaCha20Chunks);
        using V7GroupTransportKey key = await _keys.EnsureLockedAsync(groupName, ct);
        V7HybridKemPublicKey publicKey = V7HybridKemProvider.DeserializePublicKey(request.PublicKey);
        try
        {
            V7TransportKeyExchangeEnvelope exchange = V7TransportKeyExchange.Encapsulate(
                publicKey, groupName, key.Epoch, key.Key);
            return new V7TransportKeyResponse(
                V7Constants.CryptoFormatVersion, groupName, key.Epoch,
                V7Constants.TransportCipherSuiteId, V7Constants.KeyExchangeSuiteId,
                exchange.Sntrup761Ciphertext, exchange.FrodoKem1344ShakeCiphertext,
                exchange.Nonce, exchange.Ciphertext, exchange.Tag);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(request.PublicKey);
            CryptographicOperations.ZeroMemory(publicKey.Sntrup761);
            CryptographicOperations.ZeroMemory(publicKey.FrodoKem1344Shake);
        }
    }

    public async Task<VolumeInfo> MountAsync(
        string groupName, string username, CancellationToken ct = default)
    {
        EnsureEnabled();
        using var guard = await _keys.EnterAsync(groupName, ct);
        string volumeName = await EnsureMemberVolumeKeyAsync(groupName, username, ct);
        if (_volumes.IsMounted(volumeName))
            return await _volumes.GetVolumeInfoAsync(volumeName)
                ?? throw new VolumeException($"グループボリューム '{volumeName}' が見つかりません。");
        return await _volumes.MountGroupE2eeForV7Async(volumeName, username);
    }

    public async Task<WrappedKeyResponse> GetE2eeWrappedKeyAsync(
        string groupName, string username, CancellationToken ct = default)
    {
        EnsureEnabled();
        using var guard = await _keys.EnterAsync(groupName, ct);
        string volumeName = await EnsureMemberVolumeKeyAsync(groupName, username, ct);
        return await _volumes.GetWrappedKeyAsync(volumeName, username, ct)
            ?? throw new UnauthorizedAccessException("グループE2EE鍵がこのユーザーへ配布されていません。");
    }

    public async Task<E2eeGroupKeyInfoResponse> GetGroupKeyInfoAsync(
        string groupName, string username, CancellationToken ct = default)
    {
        EnsureEnabled();
        using var guard = await _keys.EnterAsync(groupName, ct);
        string volumeName = await EnsureMemberVolumeKeyAsync(groupName, username, ct);
        return await _volumes.GetGroupKeyInfoAsync(volumeName, username, ct)
            ?? throw new VolumeException("グループE2EE鍵の状態を取得できません。");
    }

    public async Task<IReadOnlyList<(string Username, string? PublicKey)>> GetGroupMembersWithPublicKeysAsync(
        string groupName, string username, CancellationToken ct = default)
    {
        EnsureEnabled();
        using var guard = await _keys.EnterAsync(groupName, ct);
        string volumeName = await EnsureOwnerVolumeKeyAsync(groupName, username, ct);
        return await _volumes.GetGroupMembersWithPublicKeysAsync(volumeName, username);
    }

    public async Task<IReadOnlyList<E2eeMemberPublicKeyResponse>> GetMemberPublicKeysAsync(
        string groupName, string username, CancellationToken ct = default)
    {
        EnsureEnabled();
        using var guard = await _keys.EnterAsync(groupName, ct);
        string volumeName = await EnsureOwnerVolumeKeyAsync(groupName, username, ct);
        return await _volumes.GetMemberPublicKeysAsync(volumeName, username, ct);
    }

    public async Task AddWrappedKeyAsync(
        string groupName, string username, E2eeAddWrappedKeyRequest request,
        CancellationToken ct = default)
    {
        EnsureEnabled();
        using var guard = await _keys.EnterAsync(groupName, ct);
        if (!await _sharingPolicy.IsAllowedAsync(SharingAction.Send, username))
            throw new UnauthorizedAccessException("共有が無効なユーザーです。");
        if (!await _sharingPolicy.IsAllowedAsync(SharingAction.Receive, request.Username))
            throw new UnauthorizedAccessException("対象ユーザーが共有を受け付けていません。");

        string volumeName = await EnsureOwnerVolumeKeyAsync(groupName, username, ct);
        await _volumes.AddE2eeWrappedKeyAsync(
            volumeName, username, request.Username, request.WrappedMasterKey, request.ExpectedKeyEpoch);
    }

    public async Task<IReadOnlyList<string>> AddWrappedKeysBatchAsync(
        string groupName, string username, AddE2eeWrappedKeysBatchRequest request,
        CancellationToken ct = default)
    {
        EnsureEnabled();
        using var guard = await _keys.EnterAsync(groupName, ct);
        if (!await _sharingPolicy.IsAllowedAsync(SharingAction.Send, username))
            throw new UnauthorizedAccessException("共有が無効なユーザーです。");

        string volumeName = await EnsureOwnerVolumeKeyAsync(groupName, username, ct);
        return await _volumes.AddE2eeWrappedKeysBatchAsync(
            volumeName, username, request.WrappedKeys, request.ExpectedKeyEpoch);
    }

    public async Task SetQuotaAsync(
        string groupName, string username, string targetUsername,
        E2eeSetQuotaRequest request, CancellationToken ct = default)
    {
        EnsureEnabled();
        using var guard = await _keys.EnterAsync(groupName, ct);
        string volumeName = await EnsureOwnerVolumeKeyAsync(groupName, username, ct);
        await _volumes.SetUserQuotaAsync(volumeName, username, targetUsername, request.MaxBytes);
    }

    public async Task<IReadOnlyList<string>> RotateGroupKeyAsync(
        string groupName, string username, E2eeRotateGroupKeyRequest request,
        CancellationToken ct = default)
    {
        EnsureEnabled();
        using var guard = await _keys.EnterAsync(groupName, ct);
        string volumeName = await EnsureOwnerVolumeKeyAsync(groupName, username, ct);
        ct.ThrowIfCancellationRequested();
        if (request.RemovedUsername is not null)
            await _keys.RotateLockedAsync(groupName, ct);
        return await _volumes.RotateGroupKeyAsync(volumeName, username, request);
    }

    public async Task RevokeAccessAsync(string groupName, string username, string target, CancellationToken ct)
    {
        EnsureEnabled();
        using var guard = await _keys.EnterAsync(groupName, ct);
        string volume = await EnsureOwnerVolumeKeyAsync(groupName, username, ct);
        await _keys.RotateLockedAsync(groupName, ct);
        await _volumes.RevokeAccessAsync(volume, username, target);
    }

    public async Task RewrapFileKeysAsync(
        string groupName, string username, E2eeRewrapFileKeysRequest request,
        CancellationToken ct = default)
    {
        EnsureEnabled();
        RequireRevision(request.ExpectedRevision);
        using var guard = await _keys.EnterAsync(groupName, ct);
        string volumeName = await EnsureMemberVolumeAsync(groupName, username, ct);
        await _files.RewrapFileKeysAsync(volumeName, request, username, ct);
    }

    public async Task<E2eeVolumeStats> GetStatsAsync(
        string groupName, string username, CancellationToken ct = default)
    {
        EnsureEnabled();
        using var guard = await _keys.EnterAsync(groupName, ct);
        string volumeName = await EnsureMemberVolumeAsync(groupName, username, ct);
        return await _files.GetStatsAsync(volumeName, username, ct);
    }

    public async Task<FileIntegrityReport> VerifyIntegrityAsync(
        string groupName, string username, CancellationToken ct = default)
    {
        EnsureEnabled();
        using var guard = await _keys.EnterAsync(groupName, ct);
        string volumeName = await EnsureOwnerVolumeAsync(groupName, username, ct);
        return await _files.VerifyIntegrityAsync(volumeName, ct: ct);
    }

    public async Task<FileIntegrityReport> RepairAsync(
        string groupName, string username, string fileId, long? expectedRevision, CancellationToken ct = default)
    {
        EnsureEnabled();
        RequireRevision(expectedRevision);
        using var guard = await _keys.EnterAsync(groupName, ct);
        string volumeName = await EnsureOwnerVolumeAsync(groupName, username, ct);
        return await _files.RepairAsync(volumeName, fileId, ct, expectedRevision);
    }

    public async Task<ChunkGcReport> CollectGarbageAsync(
        string groupName, string username, bool dryRun, CancellationToken ct = default)
    {
        EnsureEnabled();
        using var guard = await _keys.EnterAsync(groupName, ct);
        string volumeName = await EnsureOwnerVolumeKeyAsync(groupName, username, ct);
        return await _gc.CollectAsync(volumeName, dryRun, ct);
    }

    public async Task<E2eeFileEntry> CreateFileAsync(
        string groupName, string username, E2eeCreateFileRequest request, CancellationToken ct = default)
    {
        EnsureEnabled();
        if (!request.StagedUpload) throw new ArgumentException("v7 では stagedUpload が必要です。");
        using var guard = await _keys.EnterAsync(groupName, ct);
        string volumeName = await EnsureMemberVolumeAsync(groupName, username, ct);
        string fileId = string.IsNullOrWhiteSpace(request.FileId)
            ? Guid.NewGuid().ToString("N")
            : request.FileId;
        WriteLease? lease = null;
        try
        {
            lease = await _leases.AcquireAsync(volumeName, fileId, ct);
            E2eeFileEntry entry = await _files.CreateFileAsync(
                volumeName, request, username, ct, fileId);
            entry.WriteLeaseToken = lease.Token;
            return entry;
        }
        catch
        {
            if (lease is not null)
            {
                try { await _leases.ReleaseAsync(volumeName, fileId, lease.Token, CancellationToken.None); }
                catch { }
            }
            throw;
        }
    }

    public async Task<E2eeListFilesResponse> ListFilesAsync(
        string groupName, string username, CancellationToken ct = default)
    {
        EnsureEnabled();
        using var guard = await _keys.EnterAsync(groupName, ct);
        string volumeName = await EnsureMemberVolumeAsync(groupName, username, ct);
        return await _files.ListFilesAsync(volumeName, ct);
    }

    public async Task<E2eeListEntriesResponse> ListEntriesAsync(
        string groupName, string username, CancellationToken ct = default)
    {
        EnsureEnabled();
        using var guard = await _keys.EnterAsync(groupName, ct);
        string volumeName = await EnsureMemberVolumeAsync(groupName, username, ct);
        return await _files.ListEntriesAsync(volumeName, ct);
    }

    public async Task<E2eeDirectoryEntry> CreateDirectoryAsync(
        string groupName, string username, E2eeCreateDirectoryRequest request,
        CancellationToken ct = default)
    {
        EnsureEnabled();
        RequireRevision(request.ExpectedRevision);
        using var guard = await _keys.EnterAsync(groupName, ct);
        string volumeName = await EnsureMemberVolumeAsync(groupName, username, ct);
        return await _files.CreateDirectoryAsync(volumeName, request, username, ct);
    }

    public async Task DeleteDirectoryAsync(
        string groupName, string username, string directoryId, long? expectedRevision = null,
        CancellationToken ct = default)
    {
        EnsureEnabled();
        RequireRevision(expectedRevision);
        using var guard = await _keys.EnterAsync(groupName, ct);
        string volumeName = await EnsureMemberVolumeAsync(groupName, username, ct);
        await _files.DeleteDirectoryAsync(volumeName, directoryId, expectedRevision.GetValueOrDefault(), ct);
    }

    public async Task MoveEntryAsync(
        string groupName, string username, E2eeMoveEntryRequest request,
        CancellationToken ct = default)
    {
        EnsureEnabled();
        RequireRevision(request.ExpectedRevision);
        using var guard = await _keys.EnterAsync(groupName, ct);
        string volumeName = await EnsureMemberVolumeAsync(groupName, username, ct);
        await _files.MoveEntryAsync(volumeName, request, ct);
    }

    public async Task ReplaceFileAsync(string groupName, string username, string targetId,
        E2eeMoveEntryRequest request, CancellationToken ct = default)
    {
        EnsureEnabled();
        RequireRevision(request.ExpectedRevision);
        using var guard = await _keys.EnterAsync(groupName, ct);
        string volume = await EnsureMemberVolumeAsync(groupName, username, ct);
        await _files.ReplaceFileAsync(volume, request, targetId, _leases, ct);
    }

    public async Task AbortUploadAsync(string groupName, string username, string fileId,
        string? writeLeaseToken, CancellationToken ct = default)
    {
        EnsureEnabled();
        using var guard = await _keys.EnterAsync(groupName, ct);
        string volume = await EnsureMemberVolumeAsync(groupName, username, ct);
        await _leases.RunWithLeaseAsync(volume, fileId, writeLeaseToken,
            leaseCt => _files.AbortUploadAsync(volume, fileId, leaseCt), ct);
    }

    public async Task DeleteFileAsync(
        string groupName, string username, string fileId, string? writeLeaseToken,
        CancellationToken ct = default, long? expectedRevision = null)
    {
        EnsureEnabled();
        RequireRevision(expectedRevision);
        using var guard = await _keys.EnterAsync(groupName, ct);
        string volumeName = await EnsureMemberVolumeAsync(groupName, username, ct);
        await _leases.RunWithLeaseAsync(
            volumeName, fileId, writeLeaseToken,
            leaseCt => _files.DeleteFileAsync(volumeName, fileId, leaseCt, expectedRevision), ct);
    }

    public async Task<WriteLease> AcquireWriteLeaseAsync(
        string groupName, string username, string fileId, CancellationToken ct = default)
    {
        EnsureEnabled();
        using var guard = await _keys.EnterAsync(groupName, ct);
        string volumeName = await EnsureMemberVolumeKeyAsync(groupName, username, ct);
        return await _leases.AcquireAsync(volumeName, fileId, ct);
    }

    public async Task RenewWriteLeaseAsync(
        string groupName, string username, string fileId, string? leaseToken,
        CancellationToken ct = default)
    {
        EnsureEnabled();
        using var guard = await _keys.EnterAsync(groupName, ct);
        string volumeName = await EnsureMemberVolumeKeyAsync(groupName, username, ct);
        await _leases.ValidateAndRenewAsync(volumeName, fileId, leaseToken, ct);
    }

    public async Task ReleaseWriteLeaseAsync(
        string groupName, string username, string fileId, string? leaseToken,
        CancellationToken ct = default)
    {
        EnsureEnabled();
        using var guard = await _keys.EnterAsync(groupName, ct);
        string volumeName = await EnsureMemberVolumeKeyAsync(groupName, username, ct);
        await _leases.ReleaseAsync(volumeName, fileId, leaseToken, ct);
    }

    public async Task<(string? Hash, int Revision)> GetChunkHashAsync(
        string groupName, string username, string fileId, int chunkIndex,
        CancellationToken ct = default, string? leaseToken = null, long? expectedContentGeneration = null)
    {
        EnsureEnabled();
        using var guard = await _keys.EnterAsync(groupName, ct);
        string volumeName = await EnsureMemberVolumeAsync(groupName, username, ct);
        return await _files.GetChunkHashAsync(volumeName, fileId, chunkIndex, ct, leaseToken,
            string.IsNullOrEmpty(leaseToken), expectedContentGeneration);
    }

    internal bool UsesSaveReceipts(string groupName) => _files.UsesSaveReceipts(VolumeHeader.GroupPrefix + groupName);
    internal Guid? SaveAuthorityEpoch(string groupName) => _files.SaveAuthorityEpoch(VolumeHeader.GroupPrefix + groupName);

    public async Task<long> FinalizeFileAsync(
        string groupName, string username, string fileId,
        E2eeFinalizeFileRequest request, string? writeLeaseToken,
        CancellationToken ct = default)
    {
        EnsureEnabled();
        RequireRevision(request.ExpectedRevision);
        using var guard = await _keys.EnterAsync(groupName, ct);
        string volumeName = await EnsureMemberVolumeAsync(groupName, username, ct);
        if (request.OperationId.HasValue && !_files.UsesSaveReceipts(volumeName))
            throw new E2eeCatalogConflictException("E2EE save receipts are not available for this volume.");
        long generation = -1;
        await _leases.RunWithLeaseAsync(
            volumeName, fileId, writeLeaseToken,
            async leaseCt =>
            {
                generation = await _files.FinalizeFileAsync(volumeName, fileId, request, leaseCt, writeLeaseToken, username);
            }, ct);
        return generation;
    }

    public async Task UploadChunkAsync(
        string groupName, string username, string fileId, int chunkIndex,
        Stream transportEnvelope, long transportLength, bool replace, string? writeLeaseToken,
        CancellationToken ct = default, int? clientEpoch = null)
    {
        EnsureEnabled();
        // Preflight checks membership and the wrapped key but does not mount or
        // mutate anything. ReserveTransferAsync authorizes under the group guard,
        // and the final guard rechecks current membership, mount and key before PUT.
        string volumeName = await EnsureMemberVolumeKeyAsync(groupName, username, ct);
        byte[] wire = await ReadBoundedAsync(transportEnvelope, transportLength, ct);
        try
        {
            using var key = await ReserveTransferAsync(groupName, username, wire.Length, ct);
            int wireEpoch = V7TransportChunkCrypto.ReadUnverifiedEpoch(wire);
            if (clientEpoch.HasValue && clientEpoch != wireEpoch)
                throw new CryptographicException("通信鍵ヘッダーと本文が一致しません。");
            if (key.Epoch != wireEpoch) throw new V7EpochChangedException();
            byte[] inner = V7TransportChunkCrypto.Decrypt(wire, key.Key, out V7TransportChunkContext context);
            try
            {
                // Never retain the group lock during request reads or CCM verification.
                using var guard = await _keys.EnterAsync(groupName, ct);
                await EnsureMemberVolumeAsync(groupName, username, ct);
                using var current = await _keys.LoadAsync(groupName, ct);
                if (current is null || current.Epoch != key.Epoch || !CryptographicOperations.FixedTimeEquals(current.Key, key.Key))
                    throw new V7EpochChangedException();
                string volumeId = await GetVolumeIdAsync(volumeName);
                ValidateContext(context, groupName, volumeId, fileId, chunkIndex, key.Epoch);
                await _leases.RunWithLeaseAsync(
                    volumeName, fileId, writeLeaseToken,
                    async leaseCt =>
                    {
                        using var innerStream = new MemoryStream(inner, writable: false);
                        await _files.UploadChunkAsync(
                            volumeName, fileId, chunkIndex, innerStream, inner.Length, replace, leaseCt,
                            encryptionKeyEpoch: context.E2eeKeyEpoch, leaseToken: writeLeaseToken,
                            expectedRevision: context.Revision);
                    },
                    ct);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(inner);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(wire);
        }
    }

    public async Task<(byte[] Envelope, V7TransportChunkContext Context)> DownloadChunkAsync(
        string groupName, string username, string fileId, int chunkIndex, CancellationToken ct = default,
        int? clientEpoch = null, long? expectedContentGeneration = null)
    {
        EnsureEnabled();
        string volumeName, volumeId;
        using (await _keys.EnterAsync(groupName, ct))
        {
            volumeName = await EnsureMemberVolumeAsync(groupName, username, ct);
            volumeId = await GetVolumeIdAsync(volumeName);
        }

        // Release the file read gate before reacquiring the group guard.
        var downloaded = await _files.DownloadChunkAsync(volumeName, fileId, chunkIndex, ct,
            expectedContentGeneration);
        byte[]? inner = null;
        byte[]? envelope = null;
        try
        {
            await using (downloaded.Stream)
            {
                if (downloaded.Length is < 1 or > V7Constants.MaxTransportMessageLength)
                    throw new InvalidDataException("Invalid v7 chunk size.");
                inner = new byte[(int)downloaded.Length];
                await downloaded.Stream.ReadExactlyAsync(inner, ct);
            }
            using var key = await ReserveTransferAsync(groupName, username, inner.Length, ct, volumeId);
            if (clientEpoch.HasValue && clientEpoch != key.Epoch) throw new V7EpochChangedException();
            var context = new V7TransportChunkContext(
                groupName, volumeId, fileId, chunkIndex, downloaded.Revision,
                downloaded.KeyEpoch, key.Epoch, inner.Length);
            envelope = V7TransportChunkCrypto.Encrypt(context, key.Key, inner, V7Direction.Download);
            using var guard = await _keys.EnterAsync(groupName, ct);
            await EnsureMemberVolumeKeyAsync(groupName, username, ct);
            using var current = await _keys.LoadAsync(groupName, ct);
            if (current is null || current.Epoch != key.Epoch || volumeId != await GetVolumeIdAsync(volumeName)
                || !CryptographicOperations.FixedTimeEquals(current.Key, key.Key))
                throw new V7EpochChangedException();
            byte[] result = envelope;
            envelope = null;
            return (result, context);
        }
        finally
        {
            if (inner is not null) CryptographicOperations.ZeroMemory(inner);
            if (envelope is not null) CryptographicOperations.ZeroMemory(envelope);
        }
    }

    private async Task<V7GroupTransportKey> ReserveTransferAsync(string groupName, string username,
        int bytes, CancellationToken ct, string? expectedVolumeId = null)
    {
        using var guard = await _keys.EnterAsync(groupName, ct);
        string volume = await EnsureMemberVolumeKeyAsync(groupName, username, ct);
        if (expectedVolumeId is not null && expectedVolumeId != await GetVolumeIdAsync(volume))
            throw new InvalidOperationException("ボリュームが変更されました。");
        return await _keys.ReserveLockedAsync(groupName, bytes, ct);
    }

    private async Task<string> EnsureMemberVolumeAsync(
        string groupName, string username, CancellationToken ct, bool? expectedChaCha20 = null)
    {
        string volumeName = await EnsureMemberVolumeKeyAsync(groupName, username, ct, expectedChaCha20);
        if (!_volumes.IsMounted(volumeName))
            await _volumes.MountGroupE2eeForV7Async(volumeName, username);
        return volumeName;
    }

    private async Task<string> EnsureOwnerVolumeAsync(
        string groupName, string username, CancellationToken ct)
    {
        string volumeName = await EnsureOwnerVolumeKeyAsync(groupName, username, ct);
        if (!_volumes.IsMounted(volumeName))
            await _volumes.MountGroupE2eeForV7Async(volumeName, username);
        return volumeName;
    }

    private async Task<string> EnsureOwnerVolumeKeyAsync(
        string groupName, string username, CancellationToken ct)
    {
        string volumeName = await EnsureMemberVolumeKeyAsync(groupName, username, ct);
        var header = await _volumes.GetVolumeHeaderAsync(volumeName);
        if (!string.Equals(header.OwnerUser, username, StringComparison.Ordinal))
            throw new UnauthorizedAccessException("グループE2EEボリュームのオーナーだけが実行できます。");
        return volumeName;
    }

    private async Task<string> EnsureMemberVolumeKeyAsync(
        string groupName, string username, CancellationToken ct, bool? expectedChaCha20 = null)
    {
        GroupService.ValidateGroupName(groupName);
        if (!await _groups.IsMemberAsync(groupName, username))
            throw new UnauthorizedAccessException("グループメンバーではありません。");

        string volumeName = $"{VolumeHeader.GroupPrefix}{groupName}";
        var header = await _volumes.GetVolumeHeaderAsync(volumeName);
        if (!header.RequiresV7GroupTransport)
            throw new InvalidOperationException("このグループボリュームは v7 transport 専用ではありません。");
        if (expectedChaCha20.HasValue && expectedChaCha20.Value != header.UsesChaCha20Chunks)
            throw new InvalidOperationException("チャンク暗号方式が一致しません。対応クライアントで再マウントしてください。");

        WrappedKeyResponse? wrapped = await _volumes.GetWrappedKeyAsync(volumeName, username, ct);
        if (wrapped is null)
            throw new UnauthorizedAccessException("グループE2EE鍵がこのユーザーへ配布されていません。");
        return volumeName;
    }

    private static async Task<string> GetVolumeIdAsync(VolumeService volumes, string volumeName)
        => await volumes.GetVolumeIdAsync(volumeName)
            ?? throw new InvalidDataException("グループE2EEボリュームのVolumeIdがありません。");

    private Task<string> GetVolumeIdAsync(string volumeName) => GetVolumeIdAsync(_volumes, volumeName);

    private static void ValidateContext(
        V7TransportChunkContext context, string groupName, string volumeId,
        string fileId, int chunkIndex, int currentEpoch)
    {
        if (!string.Equals(context.GroupName, groupName, StringComparison.Ordinal)
            || !string.Equals(context.VolumeId, volumeId, StringComparison.Ordinal)
            || !string.Equals(context.FileId, fileId, StringComparison.Ordinal)
            || context.ChunkIndex != chunkIndex
            || context.GroupKeyEpoch != currentEpoch)
            throw new CryptographicException("v7 transport の認証コンテキストが要求と一致しません。");
    }

    private static void RequireRevision(long? revision)
    {
        if (revision is null or < 0)
            throw new ArgumentException("v7 では 0 以上の expectedRevision が必要です。");
    }

    private void EnsureEnabled()
    {
        if (!_options.V7.Enabled || !_options.V7.CamelliaCcmValidated)
            throw new V7CryptoSuiteDisabledException("CistaNAS v7 グループ通信暗号は設定で無効化されています。");
    }

    private static async Task<byte[]> ReadBoundedAsync(Stream source, long length, CancellationToken ct)
    {
        if (length is < 1 or > V7Constants.MaxTransportMessageLength + V7Constants.MaxTransportEnvelopeOverhead)
            throw new InvalidDataException("v7 transport の本文長が上限を超えています。");
        byte[] result = new byte[checked((int)length)];
        int offset = 0;
        while (offset < result.Length)
        {
            int read = await source.ReadAsync(result.AsMemory(offset), ct);
            if (read == 0) throw new InvalidDataException("v7 transport の本文が短すぎます。");
            offset += read;
        }
        return result;
    }
}
