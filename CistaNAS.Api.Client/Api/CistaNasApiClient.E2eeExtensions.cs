using System.Net.Http.Json;
using System.Text.Json;

namespace CistaNAS.Client.Api;

/// <summary>E2EE 追加機能の拡張メソッド。</summary>
public static class CistaNasApiClientE2eeExtensions
{
    private static readonly JsonSerializerOptions JsonOpts = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };

    /// <summary>E2EE ボリュームにユーザーの ECDH ラップキーを追加する。</summary>
    public static async Task AddWrappedKeyAsync(this CistaNasApiClient client, string volumeName, string username,
        byte[] wrappedNonce, byte[] wrappedCt, byte[] wrappedTag, byte[] ephemeralPublicKey, int? expectedKeyEpoch = null)
    {
        var http = client._http;
        var req = new
        {
            username,
            expectedKeyEpoch,
            wrappedMasterKey = new
            {
                wrapType = "ecdh",
                kdf = new
                {
                    algorithm = "pbkdf2-sha256",
                    iterations = 0,
                    salt = Array.Empty<byte>()
                },
                ephemeralPublicKey,
                wrappedMasterKey = new
                {
                    algorithm = "aes-256-gcm",
                    nonce = wrappedNonce,
                    ciphertext = wrappedCt,
                    tag = wrappedTag
                }
            }
        };
        var res = await http.PostAsJsonAsync(
            CistaNasApiClientGroupRoutes.VolumeRoute(client, volumeName, "add-wrapped-key"), req, JsonOpts);
        res.EnsureSuccessStatusCode();
    }

    public static async Task AddMlKemWrappedKeyAsync(this CistaNasApiClient client, string volumeName, string username,
        byte[] wrappedNonce, byte[] wrappedCt, byte[] wrappedTag, byte[] kemCiphertext, int? expectedKeyEpoch = null)
    {
        var req = new
        {
            username,
            expectedKeyEpoch,
            wrappedMasterKey = new
            {
                wrapType = CistaNAS.Shared.Crypto.V7IdentityKey.WrapAlgorithm(kemCiphertext.Length),
                kdf = new { algorithm = "none", iterations = 0, salt = Array.Empty<byte>() },
                kemCiphertext,
                wrappedMasterKey = new { algorithm = kemCiphertext.Length == CistaNAS.Shared.Crypto.V7IdentityKey.CiphertextSize ? "camellia-256-ccm" : "aes-256-gcm", nonce = wrappedNonce, ciphertext = wrappedCt, tag = wrappedTag }
            }
        };
        var res = await client._http.PostAsJsonAsync(
            CistaNasApiClientGroupRoutes.VolumeRoute(client, volumeName, "add-wrapped-key"), req, JsonOpts);
        res.EnsureSuccessStatusCode();
    }

    /// <summary>グループメンバーの公開鍵一覧を取得する（ECDH 共有用）。</summary>
    public static async Task<List<GroupMemberInfo>> GetGroupMembersAsync(this CistaNasApiClient client, string volumeName)
    {
        var http = client._http;
        var res = await http.GetAsync(CistaNasApiClientGroupRoutes.VolumeRoute(client, volumeName, "group-members"));
        res.EnsureSuccessStatusCode();
        var json = await res.Content.ReadFromJsonAsync<JsonElement>();
        var result = new List<GroupMemberInfo>();
        foreach (var m in json.EnumerateArray())
        {
            result.Add(new GroupMemberInfo
            {
                Username = m.GetProperty("username").GetString()!,
                PublicKey = m.TryGetProperty("publicKey", out var pk) ? pk.GetString() : null,
                Algorithm = m.TryGetProperty("algorithm", out var alg) ? alg.GetString() : null,
            });
        }
        return result;
    }

    /// <summary>E2EE ボリュームに複数ユーザーの ECDH ラップキーを一括追加する。
    /// SharingEnabled=false の受取先はサーバー側で skip され、skip された username 一覧を返す。</summary>
    public static async Task<IReadOnlyList<string>> AddWrappedKeysBatchAsync(this CistaNasApiClient client, string volumeName,
        Dictionary<string, (byte[] nonce, byte[] ct, byte[] tag, byte[] ephemeralPublicKey)> wrappedKeys, int? expectedKeyEpoch = null)
    {
        var http = client._http;
        var keys = new Dictionary<string, object>();
        foreach (var (username, (nonce, ct, tag, ephemeralPublicKey)) in wrappedKeys)
        {
            keys[username] = new
            {
                wrapType = "ecdh",
                kdf = new
                {
                    algorithm = "pbkdf2-sha256",
                    iterations = 0,
                    salt = Array.Empty<byte>()
                },
                ephemeralPublicKey,
                wrappedMasterKey = new
                {
                    algorithm = "aes-256-gcm",
                    nonce = nonce,
                    ciphertext = ct,
                    tag = tag
                }
            };
        }
        var req = new { wrappedKeys = keys, expectedKeyEpoch };
        var res = await http.PostAsJsonAsync(
            CistaNasApiClientGroupRoutes.VolumeRoute(client, volumeName, "add-wrapped-keys-batch"), req, JsonOpts);
        res.EnsureSuccessStatusCode();
        var json = await res.Content.ReadFromJsonAsync<JsonElement>();
        var skipped = new List<string>();
        if (json.TryGetProperty("skippedUsers", out var su) && su.ValueKind == JsonValueKind.Array)
        {
            foreach (var u in su.EnumerateArray())
                skipped.Add(u.GetString()!);
        }
        return skipped;
    }

    /// <summary>ユーザーのクオータを設定する。</summary>
    public static async Task SetUserQuotaAsync(this CistaNasApiClient client, string volumeName, string username, long maxBytes)
    {
        var http = client._http;
        var req = new { maxBytes };
        var res = await http.PutAsJsonAsync(
            CistaNasApiClientGroupRoutes.VolumeRoute(client, volumeName, $"quota/{Uri.EscapeDataString(username)}"), req, JsonOpts);
        res.EnsureSuccessStatusCode();
    }

    /// <summary>ユーザーの公開鍵を取得する。</summary>
    public static async Task<string?> GetPublicKeyAsync(this CistaNasApiClient client, string username)
    {
        var http = client._http;
        var res = await http.GetAsync($"/api/v1/e2ee/public-key/{Uri.EscapeDataString(username)}");
        if (!res.IsSuccessStatusCode) return null;
        var json = await res.Content.ReadFromJsonAsync<JsonElement>();
        return json.TryGetProperty("publicKey", out var pk) ? pk.GetString() : null;
    }

    public static async Task<PublicKeyInfo?> GetPublicKeyInfoAsync(this CistaNasApiClient client, string username)
    {
        var http = client._http;
        var res = await http.GetAsync($"/api/v1/e2ee/public-key/{Uri.EscapeDataString(username)}");
        if (!res.IsSuccessStatusCode) return null;
        var json = await res.Content.ReadFromJsonAsync<JsonElement>();
        return json.TryGetProperty("publicKey", out var pk) && pk.ValueKind == JsonValueKind.String
            ? new PublicKeyInfo(pk.GetString()!, json.TryGetProperty("algorithm", out var a) ? a.GetString() : null)
            : null;
    }

    /// <summary>自分の公開鍵を設定する。既存鍵の更新（rotation）は rotate=true を必須とする
    /// （誤った E2EE パスワードからの導出結果で既存 identity を上書きしないため）。</summary>
    public static async Task SetMyPublicKeyAsync(this CistaNasApiClient client, byte[] publicKey, bool rotate = false)
    {
        var http = client._http;
        var req = new { publicKey = Convert.ToBase64String(publicKey) };
        string query = rotate ? "?rotate=true" : "";
        var res = await http.PutAsJsonAsync($"/api/v1/e2ee/my-public-key{query}", req, JsonOpts);
        res.EnsureSuccessStatusCode();
    }

    /// <summary>
    /// 決定論的 ECDH identity のセットアップ情報を取得する（identity salt は非秘密）。
    /// 秘密鍵はクライアント側で E2EE パスワードから導出し、サーバーへは送らない。
    /// 共有機能が無効なアカウントでは 403。
    /// </summary>
    public static async Task<EcdhIdentitySetupInfo?> GetIdentitySetupAsync(this CistaNasApiClient client)
    {
        var http = client._http;
        var res = await http.GetAsync("/api/v1/e2ee/identity-setup");
        if (!res.IsSuccessStatusCode) return null;
        var json = await res.Content.ReadFromJsonAsync<JsonElement>();
        var kdf = json.GetProperty("kdf");
        return new EcdhIdentitySetupInfo
        {
            IdentitySalt = Convert.FromBase64String(json.GetProperty("identitySalt").GetString()!),
            DerivationVersion = json.GetProperty("derivationVersion").GetInt32(),
            PublicKey = json.TryGetProperty("publicKey", out var pk) && pk.ValueKind == JsonValueKind.String
                ? pk.GetString() : null,
            Algorithm = json.TryGetProperty("algorithm", out var alg) ? alg.GetString() : null,
            Kdf = new KdfInfo(
                kdf.GetProperty("algorithm").GetString()!,
                kdf.GetProperty("iterations").GetInt32(),
                kdf.GetProperty("memoryKiB").GetInt32(),
                kdf.GetProperty("timeCost").GetInt32(),
                kdf.GetProperty("parallelism").GetInt32()),
        };
    }

    /// <summary>グループ専用 E2EE ボリュームを作成する（オーナー鍵は password ラップ。レガシー PBKDF2）。</summary>
    public static Task<VolumeInfo> CreateGroupVolumeAsync(this CistaNasApiClient client, string groupName,
        byte[] wrappedNonce, byte[] wrappedCt, byte[] wrappedTag, byte[] kdfSalt, int kdfIterations, int chunkSize = 1048576)
        => CreateGroupVolumeAsync(client, groupName, wrappedNonce, wrappedCt, wrappedTag, kdfSalt,
            KdfInfo.LegacyPbkdf2(kdfIterations), chunkSize);

    /// <summary>グループ専用 E2EE ボリュームを作成する（オーナー鍵は password ラップ。KDF スペック指定）。</summary>
    public static async Task<VolumeInfo> CreateGroupVolumeAsync(this CistaNasApiClient client, string groupName,
        byte[] wrappedNonce, byte[] wrappedCt, byte[] wrappedTag, byte[] kdfSalt, KdfInfo kdf, int chunkSize = 1048576)
    {
        var http = client._http;
        var req = new
        {
            groupName,
            ownerWrappedKey = new
            {
                wrapType = "password",
                kdf = new
                {
                    algorithm = kdf.Algorithm,
                    iterations = kdf.Iterations,
                    memoryKiB = kdf.MemoryKiB,
                    timeCost = kdf.TimeCost,
                    parallelism = kdf.Parallelism,
                    salt = kdfSalt
                },
                wrappedMasterKey = new
                {
                    algorithm = "aes-256-gcm",
                    nonce = wrappedNonce,
                    ciphertext = wrappedCt,
                    tag = wrappedTag
                }
            },
            chunkSize
        };
        var res = await http.PostAsJsonAsync(
            $"/api/v7/groups/{Uri.EscapeDataString(groupName)}/volume", req, JsonOpts);
        res.EnsureSuccessStatusCode();
        var json = await res.Content.ReadFromJsonAsync<JsonElement>();
        var result = new VolumeInfo
        {
            Name = json.GetProperty("name").GetString()!,
            Encrypted = json.TryGetProperty("encrypted", out var enc) && enc.GetBoolean(),
            EncryptionMode = json.TryGetProperty("encryptionMode", out var mode) ? mode.GetString() ?? "server" : "server",
            IsMounted = json.TryGetProperty("isMounted", out var mnt) && mnt.GetBoolean(),
            OwnerUser = json.TryGetProperty("ownerUser", out var owner) ? owner.GetString() ?? "" : "",
            RequiresV5GroupTransport = json.TryGetProperty("requiresV5GroupTransport", out var v5)
                && v5.GetBoolean(),
            UsesChaCha20Chunks = json.TryGetProperty("usesChaCha20Chunks", out var chaCha) && chaCha.GetBoolean(),
            RequiresV7GroupTransport = json.TryGetProperty("requiresV7GroupTransport", out var v7)
                && v7.GetBoolean(),
        };
        client.RegisterGroupTransport(result);
        return result;
    }

    /// <summary>ファイルとフォルダの暗号化カタログを取得する。</summary>
    public static async Task<E2eeListEntriesResponse> ListEntriesAsync(
        this CistaNasApiClient client, string volumeName, CancellationToken ct = default)
    {
        using var response = await client._http.GetAsync(
            CistaNasApiClientGroupRoutes.FileRoute(client, volumeName, "entries", "entries"), ct);
        response.EnsureSuccessStatusCode();
        client.ObserveSaveReceipts(volumeName, response);
        var result = await response.Content.ReadFromJsonAsync<E2eeListEntriesResponse>(JsonOpts, ct);
        return result ?? throw new InvalidDataException("E2EE カタログの応答が空です。");
    }

    /// <summary>暗号化された空フォルダを作成する。</summary>
    public static async Task<E2eeDirectoryEntry> CreateDirectoryAsync(
        this CistaNasApiClient client, string volumeName, E2eeCreateDirectoryRequest request,
        CancellationToken ct = default)
    {
        if (client.IsGroupTransportVolume(volumeName)) ArgumentNullException.ThrowIfNull(request.ExpectedRevision);
        using var response = await client._http.PostAsJsonAsync(
            CistaNasApiClientGroupRoutes.FileRoute(client, volumeName, "directories", "directories"),
            request, JsonOpts, ct);
        response.EnsureSuccessStatusCode();
        var result = await response.Content.ReadFromJsonAsync<E2eeDirectoryEntry>(JsonOpts, ct);
        return result ?? throw new InvalidDataException("フォルダ作成応答が空です。");
    }

    /// <summary>空フォルダを削除する。expectedRevision は任意の楽観的競合検出値。</summary>
    public static async Task DeleteDirectoryAsync(
        this CistaNasApiClient client, string volumeName, string directoryId,
        long? expectedRevision = null, CancellationToken ct = default)
    {
        if (client.IsGroupTransportVolume(volumeName)) ArgumentNullException.ThrowIfNull(expectedRevision);
        string query = expectedRevision > 0 || client.IsGroupTransportVolume(volumeName) ? $"?expectedRevision={expectedRevision}" : "";
        using var response = await client._http.DeleteAsync(
            CistaNasApiClientGroupRoutes.FileRoute(client,
                volumeName,
                $"directories/{Uri.EscapeDataString(directoryId)}{query}",
                $"directories/{Uri.EscapeDataString(directoryId)}{query}"), ct);
        response.EnsureSuccessStatusCode();
    }

    /// <summary>暗号化名と親フォルダを原子的に更新する。</summary>
    public static async Task MoveEntryAsync(
        this CistaNasApiClient client, string volumeName, E2eeMoveEntryRequest request,
        CancellationToken ct = default, string? replaceId = null)
    {
        if (client.IsGroupTransportVolume(volumeName)) ArgumentNullException.ThrowIfNull(request.ExpectedRevision);
        // A dedicated route makes older servers reject replacement safely.
        string operation = replaceId is null ? "move" : $"replace/{Uri.EscapeDataString(replaceId)}";
        using var response = await client._http.PostAsJsonAsync(
            CistaNasApiClientGroupRoutes.FileRoute(client, volumeName, operation, operation), request, JsonOpts, ct);
        response.EnsureSuccessStatusCode();
    }
}

/// <summary>グループメンバー情報。</summary>
public class GroupMemberInfo
{
    public required string Username { get; set; }
    public string? PublicKey { get; set; }
    public string? Algorithm { get; set; }
}

public sealed record PublicKeyInfo(string PublicKey, string? Algorithm);

/// <summary>決定論的 ECDH identity のセットアップ情報（サーバーから取得）。</summary>
public class EcdhIdentitySetupInfo
{
    /// <summary>identity salt（非秘密、サーバー管理）。</summary>
    public required byte[] IdentitySalt { get; set; }
    public int DerivationVersion { get; set; }
    /// <summary>既に登録済みの公開鍵（Base64 raw 65B）。未登録なら null。</summary>
    public string? PublicKey { get; set; }
    public string? Algorithm { get; set; }
    /// <summary>identity seed 導出に使う KDF スペック（サーバー設定由来）。</summary>
    public required KdfInfo Kdf { get; set; }
}

public static class CistaNasApiClientE2eeV2Extensions
{
    private static readonly JsonSerializerOptions JsonOpts = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };

    /// <summary>
    /// crypto format v2: 自分宛ての全 epoch GroupKey wraps とボリューム鍵状態を取得する。
    /// 共有 v2 未移行ボリュームでは KeyEpoch == 0 / MyGroupKeys 空。
    /// </summary>
    public static async Task<E2eeGroupKeyInfo?> GetGroupKeyInfoAsync(this CistaNasApiClient client, string volumeName, CancellationToken ct = default)
    {
        var http = client._http;
        using var res = await http.GetAsync(
            CistaNasApiClientGroupRoutes.VolumeRoute(client, volumeName, "group-key-info"), ct);
        if (res.StatusCode == System.Net.HttpStatusCode.NotFound) return null;
        res.EnsureSuccessStatusCode();
        var json = await res.Content.ReadFromJsonAsync<JsonElement>(ct);

        var myKeys = new List<GroupKeyWrapInfo>();
        if (json.TryGetProperty("myGroupKeys", out var keys) && keys.ValueKind == JsonValueKind.Array)
        {
            foreach (var k in keys.EnumerateArray())
            {
                myKeys.Add(new GroupKeyWrapInfo
                {
                    Epoch = k.GetProperty("epoch").GetInt32(),
                    WrapType = k.TryGetProperty("wrapType", out var wt) ? wt.GetString() ?? "ecdh" : "ecdh",
                    Nonce = Convert.FromBase64String(k.GetProperty("nonce").GetString()!),
                    Ciphertext = Convert.FromBase64String(k.GetProperty("ciphertext").GetString()!),
                    Tag = Convert.FromBase64String(k.GetProperty("tag").GetString()!),
                    EphemeralPublicKey = k.TryGetProperty("ephemeralPublicKey", out var eph) && eph.ValueKind == JsonValueKind.String
                        ? Convert.FromBase64String(eph.GetString()!) : null,
                    KemCiphertext = k.TryGetProperty("kemCiphertext", out var kem) && kem.ValueKind == JsonValueKind.String
                        ? Convert.FromBase64String(kem.GetString()!) : null,
                });
            }
        }

        return new E2eeGroupKeyInfo
        {
            VolumeId = json.GetProperty("volumeId").GetString()!,
            KeyEpoch = json.TryGetProperty("keyEpoch", out var ke) ? ke.GetInt32() : 0,
            MyGroupKeys = myKeys,
            HasLegacyFiles = json.TryGetProperty("hasLegacyFiles", out var hl) && hl.GetBoolean(),
        };
    }

    /// <summary>
    /// crypto format v2: GroupKey をローテーションする（revoke 時）。newGroupKeys は
    /// remaining members のユーザー名 → (nonce, ct, tag, ephemeralPublicKey)。
    /// SharingEnabled=false の remaining member 宛ての wrap はサーバー側で skip され、
    /// skip された username 一覧を返す。
    /// </summary>
    public static async Task<IReadOnlyList<string>> RotateGroupKeyAsync(this CistaNasApiClient client, string volumeName,
        int newEpoch, Dictionary<string, (byte[] nonce, byte[] ct, byte[] tag, byte[] ephemeralPublicKey)> newGroupKeys,
        string? removedUsername = null)
    {
        var http = client._http;
        var wrapped = new Dictionary<string, object>();
        foreach (var (username, (nonce, ct, tag, ephemeralPublicKey)) in newGroupKeys)
        {
            wrapped[username] = new
            {
                wrapType = "ecdh",
                kdf = new { algorithm = "pbkdf2-sha256", iterations = 0, salt = Array.Empty<byte>() },
                ephemeralPublicKey,
                wrappedMasterKey = new { algorithm = "aes-256-gcm", nonce, ciphertext = ct, tag }
            };
        }
        var req = new { newEpoch, wrappedGroupKeys = wrapped, removedUsername };
        var res = await http.PostAsJsonAsync(
            CistaNasApiClientGroupRoutes.VolumeRoute(client, volumeName, "rotate-group-key"), req, JsonOpts);
        res.EnsureSuccessStatusCode();
        var json = await res.Content.ReadFromJsonAsync<JsonElement>();
        var skipped = new List<string>();
        if (json.TryGetProperty("skippedUsers", out var su) && su.ValueKind == JsonValueKind.Array)
        {
            foreach (var u in su.EnumerateArray())
                skipped.Add(u.GetString()!);
        }
        return skipped;
    }

    public static async Task<IReadOnlyList<string>> RotateGroupKeyMlKemAsync(this CistaNasApiClient client, string volumeName,
        int newEpoch, Dictionary<string, (byte[] nonce, byte[] ct, byte[] tag, byte[] kemCiphertext)> newGroupKeys,
        string? removedUsername = null)
    {
        var wrapped = new Dictionary<string, object>();
        foreach (var (username, (nonce, ct, tag, kemCiphertext)) in newGroupKeys)
        {
            wrapped[username] = new
            {
                wrapType = CistaNAS.Shared.Crypto.V7IdentityKey.WrapAlgorithm(kemCiphertext.Length),
                kdf = new { algorithm = "none", iterations = 0, salt = Array.Empty<byte>() },
                kemCiphertext,
                wrappedMasterKey = new { algorithm = kemCiphertext.Length == CistaNAS.Shared.Crypto.V7IdentityKey.CiphertextSize ? "camellia-256-ccm" : "aes-256-gcm", nonce, ciphertext = ct, tag }
            };
        }
        var req = new { newEpoch, wrappedGroupKeys = wrapped, removedUsername };
        var res = await client._http.PostAsJsonAsync(
            CistaNasApiClientGroupRoutes.VolumeRoute(client, volumeName, "rotate-group-key"), req, JsonOpts);
        res.EnsureSuccessStatusCode();
        var json = await res.Content.ReadFromJsonAsync<JsonElement>();
        var skipped = new List<string>();
        if (json.TryGetProperty("skippedUsers", out var su) && su.ValueKind == JsonValueKind.Array)
            foreach (var u in su.EnumerateArray()) skipped.Add(u.GetString()!);
        return skipped;
    }

    public static async Task<IReadOnlyList<string>> RotateGroupKeyMixedAsync(this CistaNasApiClient client, string volumeName,
        int newEpoch, Dictionary<string, GroupKeyWrapPayload> newGroupKeys, string? removedUsername = null)
    {
        var wrapped = new Dictionary<string, object>();
        foreach (var (username, value) in newGroupKeys)
        {
            wrapped[username] = new
            {
                wrapType = value.WrapType,
                kdf = new { algorithm = "none", iterations = 0, salt = Array.Empty<byte>() },
                ephemeralPublicKey = value.EphemeralPublicKey,
                kemCiphertext = value.KemCiphertext,
                wrappedMasterKey = new { algorithm = value.KemCiphertext?.Length == CistaNAS.Shared.Crypto.V7IdentityKey.CiphertextSize ? "camellia-256-ccm" : "aes-256-gcm", nonce = value.Nonce, ciphertext = value.Ciphertext, tag = value.Tag }
            };
        }
        var req = new { newEpoch, wrappedGroupKeys = wrapped, removedUsername };
        var res = await client._http.PostAsJsonAsync(
            CistaNasApiClientGroupRoutes.VolumeRoute(client, volumeName, "rotate-group-key"), req, JsonOpts);
        res.EnsureSuccessStatusCode();
        var json = await res.Content.ReadFromJsonAsync<JsonElement>();
        var skipped = new List<string>();
        if (json.TryGetProperty("skippedUsers", out var su) && su.ValueKind == JsonValueKind.Array)
            foreach (var u in su.EnumerateArray()) skipped.Add(u.GetString()!);
        return skipped;
    }

    /// <summary>crypto format v2: remaining members の公開鍵一覧を取得する（owner 限定）。</summary>
    public static async Task<List<MemberPublicKeyInfo>> GetMemberPublicKeysAsync(this CistaNasApiClient client, string volumeName)
    {
        var http = client._http;
        var res = await http.GetAsync(
            CistaNasApiClientGroupRoutes.VolumeRoute(client, volumeName, "member-public-keys"));
        res.EnsureSuccessStatusCode();
        var json = await res.Content.ReadFromJsonAsync<JsonElement>();
        var result = new List<MemberPublicKeyInfo>();
        foreach (var m in json.EnumerateArray())
        {
            result.Add(new MemberPublicKeyInfo
            {
                Username = m.GetProperty("username").GetString()!,
                PublicKeyBase64 = m.TryGetProperty("publicKeyBase64", out var pk) ? pk.GetString() : null,
                Algorithm = m.TryGetProperty("algorithm", out var alg) ? alg.GetString() : null,
            });
        }
        return result;
    }

    /// <summary>crypto format v2: ファイル鍵を現行 epoch の GroupKey に再ラップする（チャンク本体は不変）。</summary>
    public static async Task RewrapFileKeysAsync(this CistaNasApiClient client, string volumeName,
        IReadOnlyList<(string fileId, int keyEpoch, WrappedAeadKey wrappedFileKey)> rewraps, long? expectedRevision = null)
    {
        if (client.IsGroupTransportVolume(volumeName)) ArgumentNullException.ThrowIfNull(expectedRevision);
        var http = client._http;
        var req = new
        {
            expectedRevision,
            rewraps = rewraps.Select(r => new
            {
                fileId = r.fileId,
                keyEpoch = r.keyEpoch,
                wrappedFileKey = new
                {
                    algorithm = r.wrappedFileKey.Algorithm,
                    nonce = r.wrappedFileKey.Nonce,
                    ciphertext = r.wrappedFileKey.Ciphertext,
                    tag = r.wrappedFileKey.Tag
                }
            }).ToList()
        };
        var res = await http.PostAsJsonAsync(
            CistaNasApiClientGroupRoutes.VolumeRoute(client, volumeName, "rewrap-file-keys"), req, JsonOpts);
        res.EnsureSuccessStatusCode();
    }
}

public sealed record GroupKeyWrapPayload(
    string WrapType, byte[] Nonce, byte[] Ciphertext, byte[] Tag,
    byte[]? EphemeralPublicKey = null, byte[]? KemCiphertext = null);

internal static class CistaNasApiClientGroupRoutes
{
    private const string GroupPrefix = "group__";
    internal static string GetVolumeName(string groupName) => GroupPrefix + groupName;

    public static bool IsGroupVolume(string volumeName)
        => volumeName.StartsWith(GroupPrefix, StringComparison.Ordinal)
            && volumeName.Length > GroupPrefix.Length;

    public static string GetGroupName(string volumeName)
        => IsGroupVolume(volumeName)
            ? volumeName[GroupPrefix.Length..]
            : throw new ArgumentException("グループボリューム名が必要です。", nameof(volumeName));

    public static string VolumeRoute(CistaNasApiClient client, string volumeName, string operation)
        => FileRoute(client, volumeName, operation, operation);

    public static string FileRoute(CistaNasApiClient client, string volumeName, string groupOperation, string legacyOperation)
    {
        if (!IsGroupVolume(volumeName))
            return $"/api/v1/e2ee/{Uri.EscapeDataString(volumeName)}/{legacyOperation}";
        return $"/api/v7/groups/{Uri.EscapeDataString(GetGroupName(volumeName))}/{groupOperation}";
    }

    public static string VolumeRoute(string volumeName, string operation)
        => FileRoute(volumeName, operation, operation);

    public static string FileRoute(string volumeName, string groupOperation, string legacyOperation)
        => IsGroupVolume(volumeName)
            ? $"/api/v7/groups/{Uri.EscapeDataString(GetGroupName(volumeName))}/{groupOperation}"
            : $"/api/v1/e2ee/{Uri.EscapeDataString(volumeName)}/{legacyOperation}";
}
