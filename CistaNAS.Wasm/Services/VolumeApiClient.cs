using System.Net.Http.Json;
using CistaNAS.Wasm.Models;

namespace CistaNAS.Wasm.Services;

/// <summary>ボリューム API クライアント。</summary>
public sealed class VolumeApiClient
{
    private readonly HttpClient _http;

    public VolumeApiClient(HttpClient http) => _http = http;

    /// <summary>ユーザーがアクセス可能なボリューム一覧。</summary>
    public async Task<IReadOnlyList<VolumeInfo>> ListAsync(CancellationToken ct = default)
    {
        var list = await _http.GetFromJsonAsync<List<VolumeInfo>>("/api/v1/volumes", ct);
        var result = list ?? [];
        foreach (var volume in result)
            GroupTransportRegistry.Register(volume.Name, volume.RequiresV6GroupTransport, volume.UsesChaCha20Chunks);
        try
        {
            var groupVolumes = await _http.GetFromJsonAsync<List<VolumeInfo>>("/api/v5/group-volumes", ct);
            if (groupVolumes is not null)
            {
                foreach (var volume in groupVolumes)
                    GroupTransportRegistry.Register(volume.Name, isV6: false);
                result = result.Concat(groupVolumes)
                    .GroupBy(v => v.Name, StringComparer.Ordinal)
                    .Select(g => g.First())
                    .ToList();
            }
        }
        catch (HttpRequestException) { /* v5未有効のサーバーではv1一覧だけを使う */ }
        catch (System.Text.Json.JsonException) { /* 旧サーバーの非v5応答ではv1一覧だけを使う */ }
        try
        {
            var groupVolumes = await _http.GetFromJsonAsync<List<VolumeInfo>>("/api/v6/group-volumes", ct);
            if (groupVolumes is not null)
            {
                foreach (var volume in groupVolumes)
                    GroupTransportRegistry.Register(volume.Name, isV6: true, volume.UsesChaCha20Chunks);
                result = result.Concat(groupVolumes)
                    .GroupBy(v => v.Name, StringComparer.Ordinal)
                    .Select(g => g.First())
                    .ToList();
            }
        }
        catch (HttpRequestException) { /* v6未有効のサーバーでは既存一覧を使う */ }
        catch (System.Text.Json.JsonException) { /* 旧サーバーの非v6応答では既存一覧を使う */ }
        return result;
    }

    /// <summary>ボリューム作成。</summary>
    public async Task<VolumeInfo> CreateAsync(string name, string username, string? password, bool encrypted, CancellationToken ct = default)
    {
        using var response = await _http.PostAsJsonAsync("/api/v1/volumes",
            new CreateVolumeRequest(name, username, password, encrypted), ct);
        response.EnsureSuccessStatusCode();
        var result = (await response.Content.ReadFromJsonAsync<VolumeInfo>(ct))!;
        GroupTransportRegistry.Register(result.Name, result.RequiresV6GroupTransport, result.UsesChaCha20Chunks);
        return result;
    }

    /// <summary>E2EE ボリューム作成。</summary>
    public async Task<VolumeInfo> CreateE2eeAsync(string name, string username, UserWrappedKey wrappedKey, int chunkSize = 1048576)
    {
        var response = await _http.PostAsJsonAsync("/api/v1/e2ee/create-volume",
            new E2eeCreateVolumeRequest(name, username, wrappedKey, chunkSize));
        response.EnsureSuccessStatusCode();
        return (await response.Content.ReadFromJsonAsync<VolumeInfo>())!;
    }

    /// <summary>ボリュームマウント。</summary>
    public async Task<VolumeInfo> MountAsync(string name, string username, string? password, CancellationToken ct = default)
    {
        if (GroupTransportRegistry.IsGroupVolume(name))
            return await MountE2eeAsync(name, username, ct);

        using var response = await _http.PostAsJsonAsync($"/api/v1/volumes/{Uri.EscapeDataString(name)}/mount",
            new MountRequest(name, username, password), ct);
        response.EnsureSuccessStatusCode();
        var result = (await response.Content.ReadFromJsonAsync<VolumeInfo>(ct))!;
        GroupTransportRegistry.Register(result.Name, result.RequiresV6GroupTransport, result.UsesChaCha20Chunks);
        return result;
    }

    /// <summary>E2EE ボリュームマウント（アクセス権チェックのみ）。</summary>
    public async Task<VolumeInfo> MountE2eeAsync(string name, string username, CancellationToken ct = default)
    {
        using var response = await _http.PostAsJsonAsync(
            GroupRoute(name, "mount", "mount"),
            new { }, ct);
        response.EnsureSuccessStatusCode();
        var result = (await response.Content.ReadFromJsonAsync<VolumeInfo>(ct))!;
        GroupTransportRegistry.Register(result.Name, result.RequiresV6GroupTransport, result.UsesChaCha20Chunks);
        return result;
    }

    /// <summary>ボリュームロック。</summary>
    public async Task LockAsync(string name)
    {
        string path = GroupTransportRegistry.IsGroupVolume(name)
            ? GroupRoute(name, "volume/lock", "volume/lock")
            : $"/api/v1/volumes/{Uri.EscapeDataString(name)}/lock";
        var response = await _http.PostAsync(path, null);
        response.EnsureSuccessStatusCode();
    }

    /// <summary>ボリューム削除。</summary>
    public async Task DeleteAsync(string name)
    {
        string path = GroupTransportRegistry.IsGroupVolume(name)
            ? GroupRoute(name, "volume", "volume")
            : $"/api/v1/volumes/{Uri.EscapeDataString(name)}";
        var response = await _http.DeleteAsync(path);
        response.EnsureSuccessStatusCode();
    }

    /// <summary>アクセス権付与。</summary>
    public async Task GrantAccessAsync(string volumeName, string targetUsername, string targetPassword, string granterPassword)
    {
        var response = await _http.PostAsJsonAsync($"/api/v1/volumes/{Uri.EscapeDataString(volumeName)}/grant",
            new GrantAccessRequest(targetUsername, targetPassword, granterPassword));
        response.EnsureSuccessStatusCode();
    }

    /// <summary>アクセス権剥奪。</summary>
    public async Task RevokeAccessAsync(string volumeName, string targetUsername)
    {
        var path = GroupTransportRegistry.IsGroupVolume(volumeName)
            ? GroupRoute(volumeName, "revoke", "revoke")
            : $"/api/v1/volumes/{Uri.EscapeDataString(volumeName)}/revoke";
        using var response = await _http.PostAsJsonAsync(path,
            new RevokeAccessRequest(targetUsername));
        response.EnsureSuccessStatusCode();
    }

    /// <summary>グループアクセス付与。</summary>
    public async Task GrantGroupAccessAsync(string volumeName, string groupName)
    {
        var response = await _http.PostAsJsonAsync($"/api/v1/volumes/{Uri.EscapeDataString(volumeName)}/grant-group",
            new { GroupName = groupName });
        response.EnsureSuccessStatusCode();
    }

    /// <summary>グループアクセス剥奪。</summary>
    public async Task RevokeGroupAccessAsync(string volumeName, string groupName)
    {
        var response = await _http.PostAsJsonAsync($"/api/v1/volumes/{Uri.EscapeDataString(volumeName)}/revoke-group",
            new { GroupName = groupName });
        response.EnsureSuccessStatusCode();
    }

    /// <summary>E2EE ラップ鍵を取得。</summary>
    public async Task<WrappedKeyResponse?> GetWrappedKeyAsync(string volumeName, string username, CancellationToken ct = default)
    {
        using var response = await _http.GetAsync(
            GroupRoute(volumeName, "e2ee-key", $"wrapped-key/{Uri.EscapeDataString(username)}"), ct);
        if (response.StatusCode == System.Net.HttpStatusCode.NotFound) return null;
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<WrappedKeyResponse>(ct);
    }

    /// <summary>E2EE ラップ鍵を追加。</summary>
    public async Task AddE2eeWrappedKeyAsync(string volumeName, string targetUsername, UserWrappedKey wrappedKey)
    {
        var response = await _http.PostAsJsonAsync(
            GroupRoute(volumeName, "add-wrapped-key", "add-wrapped-key"),
            new E2eeAddWrappedKeyRequest(targetUsername, wrappedKey));
        response.EnsureSuccessStatusCode();
    }

    /// <summary>E2EE ラップ鍵を一括追加。</summary>
    public async Task AddE2eeWrappedKeysBatchAsync(string volumeName, Dictionary<string, UserWrappedKey> wrappedKeys)
    {
        var response = await _http.PostAsJsonAsync(
            GroupRoute(volumeName, "add-wrapped-keys-batch", "add-wrapped-keys-batch"),
            new AddE2eeWrappedKeysBatchRequest(wrappedKeys));
        response.EnsureSuccessStatusCode();
    }

    /// <summary>グループ E2EE ボリューム作成。</summary>
    public async Task<VolumeInfo> CreateGroupE2eeAsync(string groupName, UserWrappedKey ownerWrappedKey, int chunkSize = 1048576)
    {
        var response = await _http.PostAsJsonAsync($"/api/v5/groups/{Uri.EscapeDataString(groupName)}/volume",
            new CreateGroupE2eeVolumeRequest(groupName, ownerWrappedKey, chunkSize));
        response.EnsureSuccessStatusCode();
        var result = (await response.Content.ReadFromJsonAsync<VolumeInfo>())!;
        GroupTransportRegistry.Register(result.Name, isV6: false);
        return result;
    }

    /// <summary>sntrup761 + FrodoKEM-1344-SHAKE の v6 グループ E2EE ボリュームを作成する。</summary>
    public async Task<VolumeInfo> CreateV6GroupE2eeAsync(string groupName, UserWrappedKey ownerWrappedKey, int chunkSize = 1048576)
    {
        var response = await _http.PostAsJsonAsync($"/api/v6/groups/{Uri.EscapeDataString(groupName)}/volume",
            new CreateGroupE2eeVolumeRequest(groupName, ownerWrappedKey, chunkSize));
        response.EnsureSuccessStatusCode();
        var result = (await response.Content.ReadFromJsonAsync<VolumeInfo>())!;
        GroupTransportRegistry.Register(result.Name, isV6: true, result.UsesChaCha20Chunks);
        return result;
    }

    /// <summary>グループメンバーの公開鍵一覧を取得。</summary>
    public async Task<IReadOnlyList<(string Username, string? PublicKey)>> GetGroupMembersWithPublicKeysAsync(string volumeName)
    {
        var response = await _http.GetAsync(
            GroupRoute(volumeName, "group-members", "group-members"));
        response.EnsureSuccessStatusCode();
        var json = await response.Content.ReadFromJsonAsync<List<MemberPublicKey>>();
        return json?.Select(m => (m.Username, m.PublicKey)).ToList() ?? [];
    }

    // ---- 共有 E2EE v2: GroupKey epoch / per-file DEK ----

    /// <summary>v2: 自分宛ての全 epoch GroupKey wraps とボリューム鍵状態を取得。</summary>
    public async Task<E2eeGroupKeyInfoResponse?> GetGroupKeyInfoAsync(string volumeName, CancellationToken ct = default)
    {
        using var response = await _http.GetAsync(
            GroupRoute(volumeName, "group-key-info", "group-key-info"), ct);
        if (response.StatusCode == System.Net.HttpStatusCode.NotFound) return null;
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<E2eeGroupKeyInfoResponse>(ct);
    }

    /// <summary>v2: GroupKey をローテーションする（revoke 時、owner 限定）。</summary>
    public async Task RotateGroupKeyAsync(string volumeName, int newEpoch,
        Dictionary<string, UserWrappedKey> wrappedGroupKeys, string? removedUsername = null)
    {
        var response = await _http.PostAsJsonAsync(
            GroupRoute(volumeName, "rotate-group-key", "rotate-group-key"),
            new E2eeRotateGroupKeyRequest(newEpoch, wrappedGroupKeys, removedUsername));
        response.EnsureSuccessStatusCode();
    }

    /// <summary>v2: remaining members の公開鍵一覧を取得（rotation 用、owner 限定）。</summary>
    public async Task<IReadOnlyList<E2eeMemberPublicKeyResponse>> GetMemberPublicKeysAsync(string volumeName)
    {
        var response = await _http.GetAsync(
            GroupRoute(volumeName, "member-public-keys", "member-public-keys"));
        response.EnsureSuccessStatusCode();
        var list = await response.Content.ReadFromJsonAsync<List<E2eeMemberPublicKeyResponse>>();
        return list ?? [];
    }

    /// <summary>v2: ファイル鍵を現行 epoch の GroupKey に再ラップ（チャンク本体は不変）。</summary>
    public async Task RewrapFileKeysAsync(string volumeName, IReadOnlyList<E2eeRewrapFileKeyEntry> rewraps, long? expectedRevision = null)
    {
        if (GroupTransportRegistry.IsGroupVolume(volumeName)) ArgumentNullException.ThrowIfNull(expectedRevision);
        var response = await _http.PostAsJsonAsync(
            GroupRoute(volumeName, "rewrap-file-keys", "rewrap-file-keys"),
            new E2eeRewrapFileKeysRequest(rewraps, expectedRevision));
        response.EnsureSuccessStatusCode();
    }

    /// <summary>v2: 指定ユーザーの公開鍵を取得（pinning 検証用）。未登録なら null。</summary>
    public async Task<string?> GetUserPublicKeyAsync(string username)
    {
        var response = await _http.GetAsync($"/api/v1/e2ee/public-key/{Uri.EscapeDataString(username)}");
        if (response.StatusCode == System.Net.HttpStatusCode.NotFound) return null;
        response.EnsureSuccessStatusCode();
        var json = await response.Content.ReadFromJsonAsync<UserPublicKeyResponse>();
        return json?.PublicKey;
    }

    private sealed record MemberPublicKey(string Username, string? PublicKey);
    private sealed record UserPublicKeyResponse(string PublicKey);

    private static string GroupRoute(string volumeName, string groupOperation, string legacyOperation)
        => GroupTransportRegistry.GroupRoute(volumeName, groupOperation, legacyOperation);
}
