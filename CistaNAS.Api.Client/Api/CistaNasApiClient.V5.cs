using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V5;

namespace CistaNAS.Client.Api;

/// <summary>
/// v5 グループ通信ラッパー API。
/// caller が渡す innerE2eeChunk は、そのままS3へ保存されるE2EE本文である。
/// </summary>
public static class CistaNasApiClientV5
{
    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web);

    public static async Task<V5ClientGroupTransportKey> GetV5GroupTransportKeyAsync(
        this CistaNasApiClient client, string groupName, CancellationToken ct = default)
    {
        using var response = await client._http.GetAsync(
            $"/api/v5/groups/{Uri.EscapeDataString(groupName)}/transport-key", ct);
        response.EnsureSuccessStatusCode();
        V5TransportKeyResponse responseModel =
            await response.Content.ReadFromJsonAsync<V5TransportKeyResponse>(JsonOpts, ct)
            ?? throw new InvalidDataException("v5 グループ通信鍵応答が空です。");
        if (responseModel.CryptoFormatVersion != V5Constants.CryptoFormatVersion
            || !string.Equals(responseModel.GroupName, groupName, StringComparison.Ordinal)
            || !string.Equals(responseModel.CipherSuiteId, V5Constants.TransportCipherSuiteId, StringComparison.Ordinal))
            throw new InvalidDataException("v5 グループ通信鍵の形式が不正です。");
        V5Constants.ValidateKey(responseModel.Key, nameof(responseModel.Key));
        return new V5ClientGroupTransportKey(groupName, responseModel.KeyEpoch, responseModel.Key);
    }

    /// <summary>v5 のグループ認可経路で、内側 E2EE のユーザー鍵を取得する。</summary>
    public static async Task<WrappedKeyInfo> GetV5GroupE2eeKeyAsync(
        this CistaNasApiClient client, string groupName, CancellationToken ct = default)
    {
        using var response = await client._http.GetAsync(
            $"/api/v5/groups/{Uri.EscapeDataString(groupName)}/e2ee-key", ct);
        response.EnsureSuccessStatusCode();
        JsonElement json = await response.Content.ReadFromJsonAsync<JsonElement>(JsonOpts, ct);
        return ParseWrappedKeyInfo(json);
    }

    public static async Task MountV5GroupAsync(
        this CistaNasApiClient client, string groupName, CancellationToken ct = default)
    {
        using var response = await client._http.PostAsync(
            $"/api/v5/groups/{Uri.EscapeDataString(groupName)}/mount", null, ct);
        response.EnsureSuccessStatusCode();
    }

    public static async Task<(string FileId, string WriteLeaseToken)> CreateV5FileAsync(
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
            $"/api/v5/groups/{Uri.EscapeDataString(groupName)}/files", request, JsonOpts, ct);
        response.EnsureSuccessStatusCode();
        JsonElement json = await response.Content.ReadFromJsonAsync<JsonElement>(JsonOpts, ct);
        return (
            json.GetProperty("fileId").GetString()
                ?? throw new InvalidDataException("v5 fileId が空です。"),
            json.GetProperty("writeLeaseToken").GetString()
                ?? throw new InvalidDataException("v5 write lease token が空です。"));
    }

    public static async Task UploadV5ChunkAsync(
        this CistaNasApiClient client,
        V5ClientGroupTransportKey groupKey,
        string groupName, string volumeId, string fileId,
        int chunkIndex, int revision, int e2eeKeyEpoch,
        ReadOnlyMemory<byte> innerE2eeChunk, string writeLeaseToken,
        bool replace = false, CancellationToken ct = default)
    {
        await V5TransferProtocol.OnceWithRefreshAsync(groupKey, k => k.KeyEpoch,
            () => client.GetV5GroupTransportKeyAsync(groupName, ct), SendAsync,
            () => V5TransferProtocol.CheckUploadAsync(client._http, groupName, fileId, chunkIndex, writeLeaseToken, revision, innerE2eeChunk, ct));

        async Task<bool> SendAsync(V5ClientGroupTransportKey groupKey)
        {
            using var slot = await V5TransferBuffer.EnterAsync(
                checked(innerE2eeChunk.Length * 2 + V5Constants.MaxTransportEnvelopeOverhead), ct);
            var context = new V5TransportChunkContext(
                groupName, volumeId, fileId, chunkIndex, revision,
                e2eeKeyEpoch, groupKey.KeyEpoch, innerE2eeChunk.Length);
            byte[] envelope = V5TransportChunkCrypto.Encrypt(
                context, groupKey.Key, innerE2eeChunk.Span);
            try
            {
                using var request = new HttpRequestMessage(
                    HttpMethod.Put,
                    $"/api/v5/groups/{Uri.EscapeDataString(groupName)}/files/{Uri.EscapeDataString(fileId)}/chunks/{chunkIndex}{(replace ? "?replace=true" : "")}")
                {
                    Content = new ByteArrayContent(envelope),
                };
                request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
                request.Headers.Add("X-CistaNAS-Write-Lease", writeLeaseToken);
                V5TransferProtocol.SetEpoch(request, groupKey.KeyEpoch);
                using var response = await client._http.SendAsync(request, ct);
                await V5TransferProtocol.CheckResponseAsync(response, ct);
                return true;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(envelope);
            }
        }
    }

    public static async Task<V5DownloadedChunk> DownloadV5ChunkAsync(
        this CistaNasApiClient client,
        V5ClientGroupTransportKey groupKey,
        string groupName, string volumeId, string fileId, int chunkIndex,
        CancellationToken ct = default, int? maxBytes = null, long? contentGeneration = null)
    {
        return await V5TransferProtocol.OnceWithRefreshAsync(groupKey, k => k.KeyEpoch,
            () => client.GetV5GroupTransportKeyAsync(groupName, ct), SendAsync);

        async Task<V5DownloadedChunk> SendAsync(V5ClientGroupTransportKey groupKey)
        {
            int envelopeBudget = Math.Min(maxBytes ?? V5Constants.MaxEnvelopeLength,
                V5Constants.MaxEnvelopeLength);
            using var slot = await V5TransferBuffer.EnterAsync(checked(envelopeBudget * 2), ct);
            using var request = new HttpRequestMessage(HttpMethod.Get,
                $"/api/v5/groups/{Uri.EscapeDataString(groupName)}/files/{Uri.EscapeDataString(fileId)}/chunks/{chunkIndex}");
            V5TransferProtocol.SetEpoch(request, groupKey.KeyEpoch);
            if (contentGeneration.HasValue)
                V5TransferProtocol.SetContentGeneration(request, contentGeneration.Value);
            using var response = await client._http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
            await V5TransferProtocol.CheckResponseAsync(response, ct);
            byte[] envelope = await V5TransferBuffer.ReadAsync(response.Content, maxBytes, ct);
            try
            {
                byte[] inner = V5TransportChunkCrypto.Decrypt(
                    envelope, groupKey.Key, out V5TransportChunkContext context, V5Direction.Download);
                if (!string.Equals(context.GroupName, groupName, StringComparison.Ordinal)
                    || !string.Equals(context.VolumeId, volumeId, StringComparison.Ordinal)
                    || !string.Equals(context.FileId, fileId, StringComparison.Ordinal)
                    || context.ChunkIndex != chunkIndex
                    || context.GroupKeyEpoch != groupKey.KeyEpoch)
                {
                    CryptographicOperations.ZeroMemory(inner);
                    throw new InvalidDataException("v5 チャンクの認証コンテキストが要求と一致しません。");
                }
                return new V5DownloadedChunk(inner, context);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(envelope);
            }
        }
    }

    public static async Task FinalizeV5FileAsync(
        this CistaNasApiClient client, string groupName, string fileId,
        long actualEncryptedLength, string writeLeaseToken, long expectedRevision, int? chunkCount = null,
        CancellationToken ct = default)
    {
        var requestBody = new { actualEncryptedLength, chunkCount, expectedRevision };
        using var request = new HttpRequestMessage(
            HttpMethod.Patch,
            $"/api/v5/groups/{Uri.EscapeDataString(groupName)}/files/{Uri.EscapeDataString(fileId)}/finalize")
        {
            Content = JsonContent.Create(requestBody, options: JsonOpts),
        };
        request.Headers.Add("X-CistaNAS-Write-Lease", writeLeaseToken);
        using var response = await client._http.SendAsync(request, ct);
        response.EnsureSuccessStatusCode();
    }

    public static async Task DeleteV5FileAsync(
        this CistaNasApiClient client, string groupName, string fileId,
        string writeLeaseToken, long expectedRevision, CancellationToken ct = default)
    {
        using var request = new HttpRequestMessage(
            HttpMethod.Delete,
            $"/api/v5/groups/{Uri.EscapeDataString(groupName)}/files/{Uri.EscapeDataString(fileId)}?expectedRevision={expectedRevision}");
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

    private sealed record V5TransportKeyResponse(
        int CryptoFormatVersion,
        string GroupName,
        int KeyEpoch,
        byte[] Key,
        string CipherSuiteId);
}

public sealed class V5ClientGroupTransportKey : IDisposable
{
    public string GroupName { get; }
    public int KeyEpoch { get; }
    public byte[] Key { get; }

    public V5ClientGroupTransportKey(string groupName, int keyEpoch, byte[] key)
    {
        GroupName = groupName;
        KeyEpoch = keyEpoch;
        Key = key;
    }

    public void Dispose() => CryptographicOperations.ZeroMemory(Key);
}

public sealed class V5DownloadedChunk : IDisposable
{
    public byte[] InnerE2eeChunk { get; private set; }
    public V5TransportChunkContext Context { get; }

    public V5DownloadedChunk(byte[] innerE2eeChunk, V5TransportChunkContext context)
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
