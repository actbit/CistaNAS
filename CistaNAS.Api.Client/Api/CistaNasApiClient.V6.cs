using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V6;

namespace CistaNAS.Client.Api;

/// <summary>
/// v6 グループ通信ラッパー API。
/// caller が渡す innerE2eeChunk は、そのままS3へ保存されるE2EE本文である。
/// </summary>
public static class CistaNasApiClientV6
{
    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web);

    public static async Task<V6ClientGroupTransportKey> GetV6GroupTransportKeyAsync(
        this CistaNasApiClient client, string groupName, CancellationToken ct = default)
    {
        V6HybridKemKeyPair keyPair = V6HybridKemProvider.GenerateKeyPair();
        byte[] publicKey = V6HybridKemProvider.SerializePublicKey(keyPair.PublicKey);
        try
        {
            using var response = await client._http.PostAsJsonAsync(
                $"/api/v6/groups/{Uri.EscapeDataString(groupName)}/transport-key",
                new { publicKey, usesChaCha20Chunks = client.UsesChaCha20($"group__{groupName}") }, JsonOpts, ct);
            response.EnsureSuccessStatusCode();
            V6TransportKeyResponse responseModel =
                await response.Content.ReadFromJsonAsync<V6TransportKeyResponse>(JsonOpts, ct)
                ?? throw new InvalidDataException("v6 グループ通信鍵応答が空です。");
            if (responseModel.CryptoFormatVersion != V6Constants.CryptoFormatVersion
                || !string.Equals(responseModel.GroupName, groupName, StringComparison.Ordinal)
                || !string.Equals(responseModel.CipherSuiteId, V6Constants.TransportCipherSuiteId, StringComparison.Ordinal)
                || !string.Equals(responseModel.KeyExchangeSuiteId, V6Constants.KeyExchangeSuiteId, StringComparison.Ordinal))
                throw new InvalidDataException("v6 グループ通信鍵の形式が不正です。");
            byte[] key = V6TransportKeyExchange.Decapsulate(
                keyPair.PrivateKey, keyPair.PublicKey,
                new V6TransportKeyExchangeEnvelope(
                    responseModel.Sntrup761Ciphertext,
                    responseModel.FrodoKem1344ShakeCiphertext,
                    responseModel.Nonce, responseModel.Ciphertext, responseModel.Tag),
                groupName, responseModel.KeyEpoch);
            return new V6ClientGroupTransportKey(groupName, responseModel.KeyEpoch, key);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(publicKey);
            CryptographicOperations.ZeroMemory(keyPair.PublicKey.Sntrup761);
            CryptographicOperations.ZeroMemory(keyPair.PublicKey.FrodoKem1344Shake);
            CryptographicOperations.ZeroMemory(keyPair.PrivateKey.Sntrup761);
            CryptographicOperations.ZeroMemory(keyPair.PrivateKey.FrodoKem1344Shake);
        }
    }

    /// <summary>ハイブリッドKEMのv6グループ専用E2EEボリュームを作成する。</summary>
    public static async Task<VolumeInfo> CreateV6GroupVolumeAsync(
        this CistaNasApiClient client, string groupName,
        byte[] wrappedNonce, byte[] wrappedCt, byte[] wrappedTag,
        byte[] kdfSalt, KdfInfo kdf, int chunkSize = 1048576,
        CancellationToken ct = default)
    {
        var request = new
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
                    salt = kdfSalt,
                },
                wrappedMasterKey = new
                {
                    algorithm = "aes-256-gcm",
                    nonce = wrappedNonce,
                    ciphertext = wrappedCt,
                    tag = wrappedTag,
                },
            },
            chunkSize,
        };
        using var response = await client._http.PostAsJsonAsync(
            $"/api/v6/groups/{Uri.EscapeDataString(groupName)}/volume", request, JsonOpts, ct);
        response.EnsureSuccessStatusCode();
        JsonElement json = await response.Content.ReadFromJsonAsync<JsonElement>(JsonOpts, ct);
        var result = new VolumeInfo
        {
            Name = json.GetProperty("name").GetString()!,
            Encrypted = json.TryGetProperty("encrypted", out var enc) && enc.GetBoolean(),
            EncryptionMode = json.TryGetProperty("encryptionMode", out var mode)
                ? mode.GetString() ?? "server" : "server",
            IsMounted = json.TryGetProperty("isMounted", out var mnt) && mnt.GetBoolean(),
            OwnerUser = json.TryGetProperty("ownerUser", out var owner) ? owner.GetString() ?? "" : "",
            RequiresV5GroupTransport = json.TryGetProperty("requiresV5GroupTransport", out var v5)
                && v5.GetBoolean(),
            UsesChaCha20Chunks = json.TryGetProperty("usesChaCha20Chunks", out var chaCha) && chaCha.GetBoolean(),
            RequiresV6GroupTransport = json.TryGetProperty("requiresV6GroupTransport", out var v6)
                && v6.GetBoolean(),
        };
        client.RegisterGroupTransport(result.Name, true, result.UsesChaCha20Chunks);
        return result;
    }

    /// <summary>v6 のグループ認可経路で、内側 E2EE のユーザー鍵を取得する。</summary>
    public static async Task<WrappedKeyInfo> GetV6GroupE2eeKeyAsync(
        this CistaNasApiClient client, string groupName, CancellationToken ct = default)
    {
        using var response = await client._http.GetAsync(
            $"/api/v6/groups/{Uri.EscapeDataString(groupName)}/e2ee-key", ct);
        response.EnsureSuccessStatusCode();
        JsonElement json = await response.Content.ReadFromJsonAsync<JsonElement>(JsonOpts, ct);
        return ParseWrappedKeyInfo(json);
    }

    public static async Task MountV6GroupAsync(
        this CistaNasApiClient client, string groupName, CancellationToken ct = default)
    {
        using var response = await client._http.PostAsync(
            $"/api/v6/groups/{Uri.EscapeDataString(groupName)}/mount", null, ct);
        response.EnsureSuccessStatusCode();
        await client.RegisterV6MountAsync($"group__{groupName}", response, ct);
    }

    public static async Task<(string FileId, string WriteLeaseToken)> CreateV6FileAsync(
        this CistaNasApiClient client, string groupName, string encryptedName,
        long encryptedLength, int chunkCount, int keyEpoch = 0,
        WrappedAeadKey? wrappedFileKey = null, string? fileId = null,
        CancellationToken ct = default, string? parentDirectoryId = null)
    {
        var request = new
        {
            encryptedName,
            encryptedLength,
            chunkCount,
            keyEpoch,
            wrappedFileKey = wrappedFileKey is null
                ? null
                : new
                {
                    algorithm = wrappedFileKey.Algorithm,
                    nonce = wrappedFileKey.Nonce,
                    ciphertext = wrappedFileKey.Ciphertext,
                    tag = wrappedFileKey.Tag,
                },
            fileId,
            stagedUpload = true,
            parentDirectoryId,
        };
        using var response = await client._http.PostAsJsonAsync(
            $"/api/v6/groups/{Uri.EscapeDataString(groupName)}/files", request, JsonOpts, ct);
        response.EnsureSuccessStatusCode();
        JsonElement json = await response.Content.ReadFromJsonAsync<JsonElement>(JsonOpts, ct);
        return (
            json.GetProperty("fileId").GetString()
                ?? throw new InvalidDataException("v6 fileId が空です。"),
            json.GetProperty("writeLeaseToken").GetString()
                ?? throw new InvalidDataException("v6 write lease token が空です。"));
    }

    public static async Task UploadV6ChunkAsync(
        this CistaNasApiClient client,
        V6ClientGroupTransportKey groupKey,
        string groupName, string volumeId, string fileId,
        int chunkIndex, int revision, int e2eeKeyEpoch,
        ReadOnlyMemory<byte> innerE2eeChunk, string writeLeaseToken,
        bool replace = false, CancellationToken ct = default)
    {
        await V6TransferProtocol.OnceWithRefreshAsync(groupKey, k => k.KeyEpoch,
            () => client.GetV6GroupTransportKeyAsync(groupName, ct), SendAsync,
            () => V6TransferProtocol.CheckUploadAsync(client._http, groupName, fileId, chunkIndex, writeLeaseToken, revision, innerE2eeChunk, ct));

        async Task<bool> SendAsync(V6ClientGroupTransportKey groupKey)
        {
            using var slot = await V6TransferBuffer.EnterAsync(
                checked(innerE2eeChunk.Length * 2 + V6Constants.MaxTransportEnvelopeOverhead), ct);
            var context = new V6TransportChunkContext(
                groupName, volumeId, fileId, chunkIndex, revision,
                e2eeKeyEpoch, groupKey.KeyEpoch, innerE2eeChunk.Length);
            byte[] envelope = V6TransportChunkCrypto.Encrypt(
                context, groupKey.Key, innerE2eeChunk.Span);
            try
            {
                using var request = new HttpRequestMessage(
                    HttpMethod.Put,
                    $"/api/v6/groups/{Uri.EscapeDataString(groupName)}/files/{Uri.EscapeDataString(fileId)}/chunks/{chunkIndex}{(replace ? "?replace=true" : "")}")
                {
                    Content = new ByteArrayContent(envelope),
                };
                request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
                request.Headers.Add("X-CistaNAS-Write-Lease", writeLeaseToken);
                V6TransferProtocol.SetEpoch(request, groupKey.KeyEpoch);
                using var response = await client._http.SendAsync(request, ct);
                await V6TransferProtocol.CheckResponseAsync(response, ct);
                return true;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(envelope);
            }
        }
    }

    public static async Task<V6DownloadedChunk> DownloadV6ChunkAsync(
        this CistaNasApiClient client,
        V6ClientGroupTransportKey groupKey,
        string groupName, string volumeId, string fileId, int chunkIndex,
        CancellationToken ct = default, int? maxBytes = null, long? contentGeneration = null)
    {
        return await V6TransferProtocol.OnceWithRefreshAsync(groupKey, k => k.KeyEpoch,
            () => client.GetV6GroupTransportKeyAsync(groupName, ct), SendAsync);

        async Task<V6DownloadedChunk> SendAsync(V6ClientGroupTransportKey groupKey)
        {
            int envelopeBudget = Math.Min(maxBytes ?? V6Constants.MaxEnvelopeLength,
                V6Constants.MaxEnvelopeLength);
            using var slot = await V6TransferBuffer.EnterAsync(checked(envelopeBudget * 2), ct);
            using var request = new HttpRequestMessage(HttpMethod.Get,
                $"/api/v6/groups/{Uri.EscapeDataString(groupName)}/files/{Uri.EscapeDataString(fileId)}/chunks/{chunkIndex}");
            V6TransferProtocol.SetEpoch(request, groupKey.KeyEpoch);
            if (contentGeneration.HasValue)
                V6TransferProtocol.SetContentGeneration(request, contentGeneration.Value);
            using var response = await client._http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
            await V6TransferProtocol.CheckResponseAsync(response, ct);
            byte[] envelope = await V6TransferBuffer.ReadAsync(response.Content, maxBytes, ct);
            try
            {
                byte[] inner = V6TransportChunkCrypto.Decrypt(
                    envelope, groupKey.Key, out V6TransportChunkContext context, V6Direction.Download);
                if (!string.Equals(context.GroupName, groupName, StringComparison.Ordinal)
                    || !string.Equals(context.VolumeId, volumeId, StringComparison.Ordinal)
                    || !string.Equals(context.FileId, fileId, StringComparison.Ordinal)
                    || context.ChunkIndex != chunkIndex
                    || context.GroupKeyEpoch != groupKey.KeyEpoch)
                {
                    CryptographicOperations.ZeroMemory(inner);
                    throw new InvalidDataException("v6 チャンクの認証コンテキストが要求と一致しません。");
                }
                return new V6DownloadedChunk(inner, context);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(envelope);
            }
        }
    }

    public static async Task FinalizeV6FileAsync(
        this CistaNasApiClient client, string groupName, string fileId,
        long actualEncryptedLength, string writeLeaseToken, long expectedRevision, int? chunkCount = null,
        CancellationToken ct = default)
    {
        var requestBody = new { actualEncryptedLength, chunkCount, expectedRevision };
        using var request = new HttpRequestMessage(
            HttpMethod.Patch,
            $"/api/v6/groups/{Uri.EscapeDataString(groupName)}/files/{Uri.EscapeDataString(fileId)}/finalize")
        {
            Content = JsonContent.Create(requestBody, options: JsonOpts),
        };
        request.Headers.Add("X-CistaNAS-Write-Lease", writeLeaseToken);
        using var response = await client._http.SendAsync(request, ct);
        response.EnsureSuccessStatusCode();
    }

    public static async Task DeleteV6FileAsync(
        this CistaNasApiClient client, string groupName, string fileId,
        string writeLeaseToken, long expectedRevision, CancellationToken ct = default)
    {
        using var request = new HttpRequestMessage(
            HttpMethod.Delete,
            $"/api/v6/groups/{Uri.EscapeDataString(groupName)}/files/{Uri.EscapeDataString(fileId)}?expectedRevision={expectedRevision}");
        request.Headers.Add("X-CistaNAS-Write-Lease", writeLeaseToken);
        using var response = await client._http.SendAsync(request, ct);
        response.EnsureSuccessStatusCode();
    }

    private static WrappedKeyInfo ParseWrappedKeyInfo(JsonElement json)
    {
        var kdf = json.GetProperty("kdf");
        var wk = json.GetProperty("wrappedMasterKey");

        return new WrappedKeyInfo
        {
            KdfAlgorithm = kdf.GetProperty("algorithm").GetString()!,
            KdfIterations = kdf.GetProperty("iterations").GetInt32(),
            KdfMemoryKiB = kdf.TryGetProperty("memoryKiB", out var mk) && mk.ValueKind == JsonValueKind.Number ? mk.GetInt32() : 0,
            KdfTimeCost = kdf.TryGetProperty("timeCost", out var tc) && tc.ValueKind == JsonValueKind.Number ? tc.GetInt32() : 0,
            KdfParallelism = kdf.TryGetProperty("parallelism", out var pl) && pl.ValueKind == JsonValueKind.Number ? pl.GetInt32() : 0,
            KdfSalt = Convert.FromBase64String(kdf.GetProperty("salt").GetString()!),
            WrapType = json.TryGetProperty("wrapType", out var wt) && wt.ValueKind == JsonValueKind.String
                ? wt.GetString() : "password",
            EphemeralPublicKey = json.TryGetProperty("ephemeralPublicKey", out var eph) && eph.ValueKind == JsonValueKind.String
                ? Convert.FromBase64String(eph.GetString()!) : null,
            KemCiphertext = json.TryGetProperty("kemCiphertext", out var kem) && kem.ValueKind == JsonValueKind.String
                ? Convert.FromBase64String(kem.GetString()!) : null,
            WrappedNonce = Convert.FromBase64String(wk.GetProperty("nonce").GetString()!),
            WrappedCiphertext = Convert.FromBase64String(wk.GetProperty("ciphertext").GetString()!),
            WrappedTag = Convert.FromBase64String(wk.GetProperty("tag").GetString()!),
            ChunkSize = json.TryGetProperty("chunkSize", out var cs) ? cs.GetInt32() : 1048576,
        };
    }

    private sealed record V6TransportKeyResponse(
        int CryptoFormatVersion,
        string GroupName,
        int KeyEpoch,
        string CipherSuiteId,
        string KeyExchangeSuiteId,
        byte[] Sntrup761Ciphertext,
        byte[] FrodoKem1344ShakeCiphertext,
        byte[] Nonce,
        byte[] Ciphertext,
        byte[] Tag);
}
public sealed class V6ClientGroupTransportKey : IDisposable
{
    public string GroupName { get; }
    public int KeyEpoch { get; }
    public byte[] Key { get; }

    public V6ClientGroupTransportKey(string groupName, int keyEpoch, byte[] key)
    {
        GroupName = groupName;
        KeyEpoch = keyEpoch;
        Key = key;
    }

    public void Dispose() => CryptographicOperations.ZeroMemory(Key);
}

public sealed class V6DownloadedChunk : IDisposable
{
    public byte[] InnerE2eeChunk { get; private set; }
    public V6TransportChunkContext Context { get; }

    public V6DownloadedChunk(byte[] innerE2eeChunk, V6TransportChunkContext context)
    {
        InnerE2eeChunk = innerE2eeChunk;
        Context = context;
    }

    internal byte[] TakeChunk()
    {
        var result = InnerE2eeChunk;
        InnerE2eeChunk = [];
        return result;
    }

    public void Dispose() => CryptographicOperations.ZeroMemory(InnerE2eeChunk);
}
