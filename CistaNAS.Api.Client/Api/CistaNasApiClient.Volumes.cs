using System.Net.Http.Json;
using System.Text.Json;

namespace CistaNAS.Client.Api;

/// <summary>ボリューム操作の拡張メソッド。</summary>
public static class CistaNasApiClientVolumes
{
    private static readonly JsonSerializerOptions JsonOpts = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };

    /// <summary>通常ボリュームを作成する。</summary>
    public static async Task<VolumeInfo> CreateVolumeAsync(this CistaNasApiClient client, string name, string username, string? password = null, bool encrypted = true, CancellationToken ct = default)
    {
        var http = client._http;
        var req = new { name, username, password, encrypted };
        using var res = await http.PostAsJsonAsync("/api/v1/volumes", req, JsonOpts, ct);
        res.EnsureSuccessStatusCode();
        var json = await res.Content.ReadFromJsonAsync<JsonElement>(ct);
        var result = ParseVolumeInfo(json);
        client.RegisterGroupTransport(result);
        return result;
    }

    /// <summary>ボリュームをマウントする。</summary>
    public static async Task<VolumeInfo> MountVolumeAsync(this CistaNasApiClient client, string name, string password, CancellationToken ct = default)
    {
        var http = client._http;
        var req = new { password };
        string path = client.IsGroupTransportVolume(name)
            ? CistaNasApiClientGroupRoutes.VolumeRoute(client, name, "mount")
            : $"/api/v1/volumes/{Uri.EscapeDataString(name)}/mount";
        using var res = client.IsGroupTransportVolume(name)
            ? await http.PostAsJsonAsync(path, new { }, JsonOpts, ct)
            : await http.PostAsJsonAsync(path, req, JsonOpts, ct);
        res.EnsureSuccessStatusCode();
        var json = await res.Content.ReadFromJsonAsync<JsonElement>(ct);
        var result = ParseVolumeInfo(json);
        client.RegisterGroupTransport(result);
        return result;
    }

    /// <summary>ボリュームをロック（アンマウント）する。</summary>
    public static async Task LockVolumeAsync(this CistaNasApiClient client, string name)
    {
        var http = client._http;
        string path = client.IsGroupTransportVolume(name)
            ? CistaNasApiClientGroupRoutes.VolumeRoute(client, name, "volume/lock")
            : $"/api/v1/volumes/{Uri.EscapeDataString(name)}/lock";
        var res = await http.PostAsync(path, null);
        res.EnsureSuccessStatusCode();
    }

    /// <summary>ボリューム一覧（詳細情報付き）を取得する。</summary>
    public static async Task<List<VolumeDetail>> ListVolumesDetailAsync(
        this CistaNasApiClient client, CancellationToken ct = default)
    {
        var http = client._http;
        using var res = await http.GetAsync("/api/v1/volumes", ct);
        res.EnsureSuccessStatusCode();
        var result = ParseVolumeDetails(
            await res.Content.ReadFromJsonAsync<JsonElement>(ct));

        try
        {
            using var groupResponse = await http.GetAsync("/api/v5/group-volumes", ct);
            if (groupResponse.IsSuccessStatusCode)
            {
                var groupVolumes = ParseVolumeDetails(
                    await groupResponse.Content.ReadFromJsonAsync<JsonElement>(ct));
                foreach (var volume in groupVolumes)
                {
                    client.RegisterGroupTransport(volume);
                    if (!result.Any(existing => string.Equals(existing.Name, volume.Name, StringComparison.Ordinal)))
                        result.Add(volume);
                }
            }
        }
        catch (HttpRequestException) { /* v5未対応サーバーではv1一覧を維持 */ }
        catch (JsonException) { /* 旧サーバーの非v5応答ではv1一覧を維持 */ }

        try
        {
            using var groupResponse = await http.GetAsync("/api/v6/group-volumes", ct);
            if (groupResponse.IsSuccessStatusCode)
            {
                var groupVolumes = ParseVolumeDetails(
                    await groupResponse.Content.ReadFromJsonAsync<JsonElement>(ct));
                foreach (var volume in groupVolumes)
                {
                    client.RegisterGroupTransport(volume);
                    if (!result.Any(existing => string.Equals(existing.Name, volume.Name, StringComparison.Ordinal)))
                        result.Add(volume);
                }
            }
        }
        catch (HttpRequestException) { /* v6未対応サーバーでは既存一覧を維持 */ }
        catch (JsonException) { /* 旧サーバーの非v6応答では既存一覧を維持 */ }
        return result;
    }

    private static List<VolumeDetail> ParseVolumeDetails(JsonElement json)
    {
        var result = new List<VolumeDetail>();
        if (json.ValueKind != JsonValueKind.Array) return result;

        foreach (var volume in json.EnumerateArray())
        {
            result.Add(new VolumeDetail
            {
                Name = volume.GetProperty("name").GetString()!,
                Encrypted = volume.TryGetProperty("encrypted", out var enc) && enc.GetBoolean(),
                EncryptionMode = volume.TryGetProperty("encryptionMode", out var mode)
                    ? mode.GetString() ?? "server" : "server",
                CipherAlgorithm = volume.TryGetProperty("cipherAlgorithm", out var cipher)
                    ? cipher.GetString() ?? "aes-256-xts" : "aes-256-xts",
                KeySize = volume.TryGetProperty("keySize", out var keySize) ? keySize.GetInt32() : 256,
                IsMounted = volume.TryGetProperty("isMounted", out var mnt) && mnt.GetBoolean(),
                OwnerUser = volume.TryGetProperty("ownerUser", out var owner) ? owner.GetString() ?? "" : "",
                CreatedAt = volume.TryGetProperty("createdAt", out var created)
                    ? created.GetDateTimeOffset() : DateTimeOffset.MinValue,
                AuthorizedUsers = ReadStringList(volume, "authorizedUsers"),
                AuthorizedGroups = ReadStringList(volume, "authorizedGroups"),
                IsHome = volume.TryGetProperty("isHome", out var home) && home.GetBoolean(),
                RequiresV5GroupTransport = volume.TryGetProperty("requiresV5GroupTransport", out var v5)
                    && v5.GetBoolean(),
                UsesChaCha20Chunks = volume.TryGetProperty("usesChaCha20Chunks", out var chaCha) && chaCha.GetBoolean(),
                RequiresV6GroupTransport = volume.TryGetProperty("requiresV6GroupTransport", out var v6)
                    && v6.GetBoolean(),
            });
        }
        return result;
    }

    private static List<string> ReadStringList(JsonElement value, string propertyName)
    {
        var result = new List<string>();
        if (!value.TryGetProperty(propertyName, out var items) || items.ValueKind != JsonValueKind.Array)
            return result;
        foreach (var item in items.EnumerateArray())
            if (item.ValueKind == JsonValueKind.String)
                result.Add(item.GetString() ?? "");
        return result;
    }

    /// <summary>ボリュームを削除する。</summary>
    public static async Task DeleteVolumeAsync(this CistaNasApiClient client, string name)
    {
        var http = client._http;
        string path = client.IsGroupTransportVolume(name)
            ? CistaNasApiClientGroupRoutes.VolumeRoute(client, name, "volume")
            : $"/api/v1/volumes/{Uri.EscapeDataString(name)}";
        var res = await http.DeleteAsync(path);
        res.EnsureSuccessStatusCode();
    }

    /// <summary>ボリュームにユーザーアクセス権を付与する。</summary>
    public static async Task GrantAccessAsync(this CistaNasApiClient client, string name, string granterPassword, string targetUsername, string targetPassword)
    {
        var http = client._http;
        var req = new
        {
            granterPassword,
            targetUsername,
            targetPassword
        };
        var res = await http.PostAsJsonAsync($"/api/v1/volumes/{Uri.EscapeDataString(name)}/grant", req, JsonOpts);
        res.EnsureSuccessStatusCode();
    }

    /// <summary>ボリュームからユーザーアクセス権を剥奪する。</summary>
    public static async Task RevokeAccessAsync(this CistaNasApiClient client, string name, string targetUsername)
    {
        var http = client._http;
        var req = new { targetUsername };
        string path = client.IsGroupTransportVolume(name)
            ? CistaNasApiClientGroupRoutes.VolumeRoute(client, name, "revoke")
            : $"/api/v1/volumes/{Uri.EscapeDataString(name)}/revoke";
        using var res = await http.PostAsJsonAsync(path, req, JsonOpts);
        res.EnsureSuccessStatusCode();
    }

    /// <summary>ボリュームにグループアクセス権を付与する。</summary>
    public static async Task GrantGroupAccessAsync(this CistaNasApiClient client, string name, string groupName)
    {
        var http = client._http;
        var req = new { groupName };
        var res = await http.PostAsJsonAsync($"/api/v1/volumes/{Uri.EscapeDataString(name)}/grant-group", req, JsonOpts);
        res.EnsureSuccessStatusCode();
    }

    /// <summary>ボリュームからグループアクセス権を剥奪する。</summary>
    public static async Task RevokeGroupAccessAsync(this CistaNasApiClient client, string name, string groupName)
    {
        var http = client._http;
        var req = new { groupName };
        var res = await http.PostAsJsonAsync($"/api/v1/volumes/{Uri.EscapeDataString(name)}/revoke-group", req, JsonOpts);
        res.EnsureSuccessStatusCode();
    }

    private static VolumeInfo ParseVolumeInfo(JsonElement json)
    {
        return new VolumeInfo
        {
            Name = json.GetProperty("name").GetString()!,
            Encrypted = json.TryGetProperty("encrypted", out var enc) && enc.GetBoolean(),
            EncryptionMode = json.TryGetProperty("encryptionMode", out var mode) ? mode.GetString() ?? "server" : "server",
            CipherAlgorithm = json.TryGetProperty("cipherAlgorithm", out var cipher) ? cipher.GetString() ?? "aes-256-xts" : "aes-256-xts",
            KeySize = json.TryGetProperty("keySize", out var keySize) ? keySize.GetInt32() : 256,
            IsMounted = json.TryGetProperty("isMounted", out var mnt) && mnt.GetBoolean(),
            OwnerUser = json.TryGetProperty("ownerUser", out var owner) ? owner.GetString() ?? "" : "",
            RequiresV5GroupTransport = json.TryGetProperty("requiresV5GroupTransport", out var v5)
                && v5.GetBoolean(),
            UsesChaCha20Chunks = json.TryGetProperty("usesChaCha20Chunks", out var chaCha) && chaCha.GetBoolean(),
            RequiresV6GroupTransport = json.TryGetProperty("requiresV6GroupTransport", out var v6)
                && v6.GetBoolean(),
        };
    }
}

/// <summary>ボリューム情報。</summary>
public class VolumeInfo
{
    public required string Name { get; set; }
    public bool Encrypted { get; set; }
    public string EncryptionMode { get; set; } = "server";
    public string CipherAlgorithm { get; set; } = "aes-256-xts";
    public int KeySize { get; set; } = 256;
    public bool IsMounted { get; set; }
    public string OwnerUser { get; set; } = "";
    public bool RequiresV5GroupTransport { get; set; }
    public bool RequiresV6GroupTransport { get; set; }
    public bool UsesChaCha20Chunks { get; set; }
}

/// <summary>ボリューム詳細情報（一覧表示用）。</summary>
public class VolumeDetail : VolumeInfo
{
    public DateTimeOffset CreatedAt { get; set; }
    public List<string> AuthorizedUsers { get; set; } = [];
    public List<string> AuthorizedGroups { get; set; } = [];
    public bool IsHome { get; set; }
}
