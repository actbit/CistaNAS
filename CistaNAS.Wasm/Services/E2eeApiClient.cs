using Microsoft.AspNetCore.Components.WebAssembly.Http;
using System.Net.Http.Json;
using System.Security.Cryptography;
using CistaNAS.Shared.Crypto;
using CistaNAS.Shared.Crypto.V5;
using CistaNAS.Shared.Crypto.V6;
using CistaNAS.Wasm.Models;

namespace CistaNAS.Wasm.Services;

/// <summary>E2EE ファイル API クライアント。</summary>
public sealed class E2eeApiClient
{
    private readonly HttpClient _http;

    public E2eeApiClient(HttpClient http) => _http = http;

    /// <summary>E2EE ファイル作成（v1 形式: KeyEpoch == 0）。</summary>
    public Task<E2eeFileEntry> CreateFileAsync(string volumeName, string encryptedName, long encryptedLength, int chunkCount, CancellationToken ct = default)
        => CreateFileAsync(volumeName, encryptedName, encryptedLength, chunkCount, keyEpoch: 0, wrappedFileKey: null, fileId: null, ct: ct);

    /// <summary>E2EE ファイル作成（crypto format v2: KeyEpoch ≥ 1 の場合はラップ済み DEK が必須）。
    /// fileId にはクライアント生成 GUID "N" 形式を指定可能（WrappedFileKey の AAD bind 用）。</summary>
    public async Task<E2eeFileEntry> CreateFileAsync(
        string volumeName, string encryptedName, long encryptedLength, int chunkCount,
        int keyEpoch, WrappedAeadKeyParams? wrappedFileKey, string? fileId, CancellationToken ct = default)
    {
        using var response = await _http.PostAsJsonAsync(
            FileRoute(volumeName, "files", legacyOperation: "create-file"),
            new E2eeCreateFileRequest(encryptedName, encryptedLength, chunkCount, keyEpoch, wrappedFileKey, fileId, true), ct);
        response.EnsureSuccessStatusCode();
        var entry = (await response.Content.ReadFromJsonAsync<E2eeFileEntry>(ct))!;
        if (!entry.UploadPending)
        {
            if (entry.WriteLeaseToken is { } token)
            {
                try { await AbortUploadAsync(volumeName, entry.FileId, token); } catch { }
                try { await ReleaseWriteLeaseAsync(volumeName, entry.FileId, token); } catch { }
            }
            throw new InvalidOperationException("Server does not support private staged uploads.");
        }
        return entry;
    }

    public async Task<string> AcquireWriteLeaseAsync(string volumeName, string fileId, CancellationToken ct = default)
    {
        using var response = await _http.PostAsync(
            FileRoute(volumeName, $"files/{Uri.EscapeDataString(fileId)}/write-lease", legacyOperation: $"files/{Uri.EscapeDataString(fileId)}/write-lease"), null, ct);
        response.EnsureSuccessStatusCode();
        var lease = await response.Content.ReadFromJsonAsync<WriteLeaseResponse>(ct);
        return lease?.Token ?? throw new InvalidDataException("書き込みリースtokenがありません。");
    }

    public async Task ReleaseWriteLeaseAsync(string volumeName, string fileId, string token)
    {
        using var request = new HttpRequestMessage(HttpMethod.Delete,
            FileRoute(volumeName, $"files/{Uri.EscapeDataString(fileId)}/write-lease", legacyOperation: $"files/{Uri.EscapeDataString(fileId)}/write-lease"));
        request.Headers.Add("X-CistaNAS-Write-Lease", token);
        using var response = await _http.SendAsync(request);
        response.EnsureSuccessStatusCode();
    }

    /// <summary>チャンクアップロード。</summary>
    public async Task UploadChunkAsync(string volumeName, string fileId, int chunkIndex, byte[] data, string writeLeaseToken,
        CancellationToken ct = default, int keyEpoch = 0)
    {
        if (GroupTransportRegistry.IsGroupVolume(volumeName))
        {
            if (GroupTransportRegistry.IsV6(volumeName))
                await UploadV6ChunkAsync(volumeName, fileId, chunkIndex, data, writeLeaseToken, keyEpoch, ct);
            else
                await UploadV5ChunkAsync(volumeName, fileId, chunkIndex, data, writeLeaseToken, keyEpoch, ct);
            return;
        }

        using var content = new ByteArrayContent(data);
        using var request = new HttpRequestMessage(HttpMethod.Post,
            $"/api/v1/e2ee/{Uri.EscapeDataString(volumeName)}/upload-chunk/{Uri.EscapeDataString(fileId)}/{chunkIndex}")
        { Content = content };
        request.Headers.Add("X-CistaNAS-Write-Lease", writeLeaseToken);
        request.Headers.Add("X-Chunk-KeyEpoch", keyEpoch.ToString(System.Globalization.CultureInfo.InvariantCulture));
        using var response = await _http.SendAsync(request, ct);
        response.EnsureSuccessStatusCode();
    }

    /// <summary>チャンクダウンロード。AAD 検証に必要な X-Chunk-Revision と、v2 復号に必要な
    /// X-Chunk-KeyEpoch（チャンク暗号化時の keyEpoch、旧サーバーでは欠如 → 0）も返す。</summary>
    public async Task<(byte[] Data, int Revision, int KeyEpoch)> DownloadChunkAsync(
        string volumeName, string fileId, int chunkIndex, CancellationToken ct = default,
        long? contentGeneration = null)
    {
        if (GroupTransportRegistry.IsV6(volumeName))
            return await DownloadV6ChunkAsync(volumeName, fileId, chunkIndex, ct, contentGeneration);
        if (GroupTransportRegistry.IsV5(volumeName))
            return await DownloadV5ChunkAsync(volumeName, fileId, chunkIndex, ct, contentGeneration);

        using var request = new HttpRequestMessage(HttpMethod.Get,
            $"/api/v1/e2ee/{Uri.EscapeDataString(volumeName)}/download-chunk/{Uri.EscapeDataString(fileId)}/{chunkIndex}");
        if (contentGeneration.HasValue)
            E2eeTransferProtocol.SetContentGeneration(request, contentGeneration.Value);
        using var response = await _http.SendAsync(request, ct);
        await E2eeTransferProtocol.CheckResponseAsync(response, ct);
        byte[] data = await response.Content.ReadAsByteArrayAsync(ct);
        int revision = 0;
        if (response.Headers.TryGetValues("X-Chunk-Revision", out var vals))
        {
            var v = vals.FirstOrDefault();
            if (v is not null && int.TryParse(v, out int rev)) revision = rev;
        }
        int keyEpoch = 0;
        if (response.Headers.TryGetValues("X-Chunk-KeyEpoch", out var epochVals))
        {
            var v = epochVals.FirstOrDefault();
            if (v is not null && int.TryParse(v, out int epoch)) keyEpoch = epoch;
        }
        return (data, revision, keyEpoch);
    }

    /// <summary>チャンクハッシュ取得。</summary>
    public async Task<string?> GetChunkHashAsync(string volumeName, string fileId, int chunkIndex,
        long? contentGeneration = null, CancellationToken ct = default)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get,
            FileRoute(volumeName, $"files/{Uri.EscapeDataString(fileId)}/chunk-hash/{chunkIndex}",
                legacyOperation: $"chunk-hash/{Uri.EscapeDataString(fileId)}/{chunkIndex}"));
        bool v6 = GroupTransportRegistry.IsV6(volumeName);
        bool group = GroupTransportRegistry.IsGroupVolume(volumeName);
        if (contentGeneration is long generation)
        {
            if (v6) V6TransferProtocol.SetContentGeneration(request, generation);
            else if (group) V5TransferProtocol.SetContentGeneration(request, generation);
            else E2eeTransferProtocol.SetContentGeneration(request, generation);
        }
        using var response = await _http.SendAsync(request, ct);
        if (response.StatusCode == System.Net.HttpStatusCode.NotFound) return null;
        if (v6) await V6TransferProtocol.CheckResponseAsync(response, ct);
        else if (group) await V5TransferProtocol.CheckResponseAsync(response, ct);
        else await E2eeTransferProtocol.CheckResponseAsync(response, ct);
        var result = await response.Content.ReadFromJsonAsync<HashResponse>();
        return result?.Hash;
    }

    /// <summary>ファイルファイナライズ。</summary>
    public async Task FinalizeFileAsync(string volumeName, string fileId, long actualEncryptedLength, string writeLeaseToken, int? chunkCount = null, CancellationToken ct = default, long? expectedRevision = null)
    {
        if (expectedRevision is null && GroupTransportRegistry.IsGroupVolume(volumeName))
            throw new ArgumentException("操作対象を確認した時点の expectedRevision が必要です。", nameof(expectedRevision));
        using var request = new HttpRequestMessage(HttpMethod.Patch,
            FileRoute(volumeName, $"files/{Uri.EscapeDataString(fileId)}/finalize",
                legacyOperation: $"finalize-file/{Uri.EscapeDataString(fileId)}"))
        { Content = JsonContent.Create(new E2eeFinalizeFileRequest(actualEncryptedLength, chunkCount, expectedRevision)) };
        request.Headers.Add("X-CistaNAS-Write-Lease", writeLeaseToken);
        using var response = await _http.SendAsync(request, ct);
        response.EnsureSuccessStatusCode();
    }

    // Only for newly staged files: visibility in the listing proves the server committed it.
    public async Task FinalizeNewFileAsync(string volumeName, string fileId, long length, string lease, int chunkCount, CancellationToken ct = default, long? expectedRevision = null)
    {
        try { await FinalizeFileAsync(volumeName, fileId, length, lease, chunkCount, ct, expectedRevision); }
        catch (Exception ex) when (ex is HttpRequestException || ex is OperationCanceledException && !ct.IsCancellationRequested)
        {
            bool committed = false;
            try
            {
                committed = (await ListFilesAsync(volumeName, ct)).Files.Any(f => f.FileId == fileId
                    && f.EncryptedLength == length && f.ChunkCount == chunkCount);
            }
            catch { /* Preserve the original error when the outcome cannot be verified. */ }
            if (!committed) throw;
        }
    }

    /// <summary>ファイル一覧。</summary>
    public async Task<E2eeListFilesResponse> ListFilesAsync(string volumeName, CancellationToken ct = default)
    {
        var result = await _http.GetFromJsonAsync<E2eeListFilesResponse>(
            FileRoute(volumeName, "files", legacyOperation: "files"), ct);
        return result ?? new E2eeListFilesResponse([]);
    }

    /// <summary>ファイル削除。</summary>
    public async Task AbortUploadAsync(string volumeName, string fileId, string writeLeaseToken)
    {
        if (!GroupTransportRegistry.IsGroupVolume(volumeName))
        {
            await DeleteFileAsync(volumeName, fileId, writeLeaseToken);
            return;
        }
        string path = FileRoute(volumeName,
            $"files/{Uri.EscapeDataString(fileId)}/pending", "unused");
        using var request = new HttpRequestMessage(HttpMethod.Delete, path);
        request.Headers.Add("X-CistaNAS-Write-Lease", writeLeaseToken);
        using var response = await _http.SendAsync(request);
        response.EnsureSuccessStatusCode();
    }

    public async Task DeleteFileAsync(string volumeName, string fileId, string writeLeaseToken, CancellationToken ct = default, long? expectedRevision = null)
    {
        string path = FileRoute(volumeName, $"files/{Uri.EscapeDataString(fileId)}",
            legacyOperation: $"files/{Uri.EscapeDataString(fileId)}");
        if (GroupTransportRegistry.IsGroupVolume(volumeName))
        {
            ArgumentNullException.ThrowIfNull(expectedRevision);
            path += $"?expectedRevision={expectedRevision.Value}";
        }
        using var request = new HttpRequestMessage(HttpMethod.Delete, path);
        request.Headers.Add("X-CistaNAS-Write-Lease", writeLeaseToken);
        using var response = await _http.SendAsync(request, ct);
        response.EnsureSuccessStatusCode();
    }

    /// <summary>ボリューム使用量統計。</summary>
    public async Task<E2eeVolumeStats> GetStatsAsync(string volumeName)
    {
        var result = await _http.GetFromJsonAsync<E2eeVolumeStats>(
            FileRoute(volumeName, "stats", legacyOperation: "stats"));
        return result!;
    }

    /// <summary>ユーザークオータ設定。</summary>
    public async Task SetQuotaAsync(string volumeName, string username, long maxBytes)
    {
        var response = await _http.PutAsync(
            FileRoute(volumeName, $"quota/{Uri.EscapeDataString(username)}",
                legacyOperation: $"quota/{Uri.EscapeDataString(username)}"),
            JsonContent.Create(new E2eeSetQuotaRequest(maxBytes)));
        response.EnsureSuccessStatusCode();
    }

    private async Task UploadV5ChunkAsync(
        string volumeName, string fileId, int chunkIndex, byte[] innerChunk,
        string writeLeaseToken, int e2eeKeyEpoch, CancellationToken ct)
    {
        using V5ClientTransport initial = await GetV5TransportAsync(volumeName, ct);
        await V5TransferProtocol.OnceWithRefreshAsync(initial, k => k.KeyEpoch,
            () => GetV5TransportAsync(volumeName, ct), SendAsync,
            () => V5TransferProtocol.CheckUploadAsync(_http, initial.GroupName, fileId, chunkIndex, writeLeaseToken, 0, innerChunk, ct));

        async Task<bool> SendAsync(V5ClientTransport transport)
        {
            if (transport.VolumeId != initial.VolumeId)
                throw new InvalidDataException("転送中にボリュームが変更されました。");
            using var slot = await V5TransferBuffer.EnterAsync(
                checked(innerChunk.Length * 2 + V5Constants.MaxTransportEnvelopeOverhead), ct);
            byte[] envelope = V5TransportChunkCrypto.Encrypt(
                new V5TransportChunkContext(
                    transport.GroupName, transport.VolumeId, fileId, chunkIndex, Revision: 0,
                    e2eeKeyEpoch, transport.KeyEpoch, innerChunk.Length),
                transport.Key, innerChunk);
            try
            {
                using var content = new ByteArrayContent(envelope);
                using var request = new HttpRequestMessage(
                    HttpMethod.Put,
                    FileRoute(volumeName, $"files/{Uri.EscapeDataString(fileId)}/chunks/{chunkIndex}",
                        legacyOperation: $"upload-chunk/{Uri.EscapeDataString(fileId)}/{chunkIndex}"))
                {
                    Content = content,
                };
                request.Headers.Add("X-CistaNAS-Write-Lease", writeLeaseToken);
                V5TransferProtocol.SetEpoch(request, transport.KeyEpoch);
                using var response = await _http.SendAsync(request, ct);
                await V5TransferProtocol.CheckResponseAsync(response, ct);
                return true;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(envelope);
            }
        }
    }

    private async Task<(byte[] Data, int Revision, int KeyEpoch)> DownloadV5ChunkAsync(
        string volumeName, string fileId, int chunkIndex, CancellationToken ct, long? contentGeneration)
    {
        using V5ClientTransport initial = await GetV5TransportAsync(volumeName, ct);
        return await V5TransferProtocol.OnceWithRefreshAsync(initial, k => k.KeyEpoch,
            () => GetV5TransportAsync(volumeName, ct), SendAsync);

        async Task<(byte[] Data, int Revision, int KeyEpoch)> SendAsync(V5ClientTransport transport)
        {
            if (transport.VolumeId != initial.VolumeId)
                throw new InvalidDataException("転送中にボリュームが変更されました。");
            using var slot = await V5TransferBuffer.EnterAsync(
                checked(V5Constants.MaxEnvelopeLength * 2), ct);
            using var request = new HttpRequestMessage(HttpMethod.Get,
                FileRoute(volumeName, $"files/{Uri.EscapeDataString(fileId)}/chunks/{chunkIndex}",
                    legacyOperation: $"download-chunk/{Uri.EscapeDataString(fileId)}/{chunkIndex}"));
            V5TransferProtocol.SetEpoch(request, transport.KeyEpoch);
            if (contentGeneration.HasValue)
                V5TransferProtocol.SetContentGeneration(request, contentGeneration.Value);
            request.SetBrowserResponseStreamingEnabled(true);
            using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
            await V5TransferProtocol.CheckResponseAsync(response, ct);
            byte[] envelope = await V5TransferBuffer.ReadAsync(response.Content, null, ct);
            try
            {
                byte[] inner = V5TransportChunkCrypto.Decrypt(envelope, transport.Key, out var context, V5Direction.Download);
                if (!string.Equals(context.GroupName, transport.GroupName, StringComparison.Ordinal)
                    || !string.Equals(context.VolumeId, transport.VolumeId, StringComparison.Ordinal)
                    || !string.Equals(context.FileId, fileId, StringComparison.Ordinal)
                    || context.ChunkIndex != chunkIndex
                    || context.GroupKeyEpoch != transport.KeyEpoch)
                {
                    CryptographicOperations.ZeroMemory(inner);
                    throw new InvalidDataException("v5 transport の認証コンテキストが要求と一致しません。");
                }
                return (inner, context.Revision, context.E2eeKeyEpoch);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(envelope);
            }
        }
    }

    private async Task UploadV6ChunkAsync(
        string volumeName, string fileId, int chunkIndex, byte[] innerChunk,
        string writeLeaseToken, int e2eeKeyEpoch, CancellationToken ct)
    {
        using V6ClientTransport initial = await GetV6TransportAsync(volumeName, ct);
        await V6TransferProtocol.OnceWithRefreshAsync(initial, k => k.KeyEpoch,
            () => GetV6TransportAsync(volumeName, ct), SendAsync,
            () => V6TransferProtocol.CheckUploadAsync(_http, initial.GroupName, fileId, chunkIndex,
                writeLeaseToken, 0, innerChunk, ct));

        async Task<bool> SendAsync(V6ClientTransport transport)
        {
            if (transport.VolumeId != initial.VolumeId)
                throw new InvalidDataException("転送中にボリュームが変更されました。");
            using var slot = await V6TransferBuffer.EnterAsync(
                checked(innerChunk.Length * 2 + V6Constants.MaxTransportEnvelopeOverhead), ct);
            byte[] envelope = V6TransportChunkCrypto.Encrypt(
                new V6TransportChunkContext(
                    transport.GroupName, transport.VolumeId, fileId, chunkIndex, Revision: 0,
                    e2eeKeyEpoch, transport.KeyEpoch, innerChunk.Length),
                transport.Key, innerChunk);
            try
            {
                using var content = new ByteArrayContent(envelope);
                using var request = new HttpRequestMessage(
                    HttpMethod.Put,
                    FileRoute(volumeName, $"files/{Uri.EscapeDataString(fileId)}/chunks/{chunkIndex}",
                        legacyOperation: $"upload-chunk/{Uri.EscapeDataString(fileId)}/{chunkIndex}"))
                {
                    Content = content,
                };
                request.Headers.Add("X-CistaNAS-Write-Lease", writeLeaseToken);
                V6TransferProtocol.SetEpoch(request, transport.KeyEpoch);
                using var response = await _http.SendAsync(request, ct);
                await V6TransferProtocol.CheckResponseAsync(response, ct);
                return true;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(envelope);
            }
        }
    }

    private async Task<(byte[] Data, int Revision, int KeyEpoch)> DownloadV6ChunkAsync(
        string volumeName, string fileId, int chunkIndex, CancellationToken ct, long? contentGeneration)
    {
        using V6ClientTransport initial = await GetV6TransportAsync(volumeName, ct);
        return await V6TransferProtocol.OnceWithRefreshAsync(initial, k => k.KeyEpoch,
            () => GetV6TransportAsync(volumeName, ct), SendAsync);

        async Task<(byte[] Data, int Revision, int KeyEpoch)> SendAsync(V6ClientTransport transport)
        {
            if (transport.VolumeId != initial.VolumeId)
                throw new InvalidDataException("転送中にボリュームが変更されました。");
            using var slot = await V6TransferBuffer.EnterAsync(
                checked(V6Constants.MaxEnvelopeLength * 2), ct);
            using var request = new HttpRequestMessage(HttpMethod.Get,
                FileRoute(volumeName, $"files/{Uri.EscapeDataString(fileId)}/chunks/{chunkIndex}",
                    legacyOperation: $"download-chunk/{Uri.EscapeDataString(fileId)}/{chunkIndex}"));
            V6TransferProtocol.SetEpoch(request, transport.KeyEpoch);
            if (contentGeneration.HasValue)
                V6TransferProtocol.SetContentGeneration(request, contentGeneration.Value);
            request.SetBrowserResponseStreamingEnabled(true);
            using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
            await V6TransferProtocol.CheckResponseAsync(response, ct);
            byte[] envelope = await V6TransferBuffer.ReadAsync(response.Content, null, ct);
            try
            {
                byte[] inner = V6TransportChunkCrypto.Decrypt(envelope, transport.Key, out var context, V6Direction.Download);
                if (!string.Equals(context.GroupName, transport.GroupName, StringComparison.Ordinal)
                    || !string.Equals(context.VolumeId, transport.VolumeId, StringComparison.Ordinal)
                    || !string.Equals(context.FileId, fileId, StringComparison.Ordinal)
                    || context.ChunkIndex != chunkIndex
                    || context.GroupKeyEpoch != transport.KeyEpoch)
                {
                    CryptographicOperations.ZeroMemory(inner);
                    throw new InvalidDataException("v6 transport の認証コンテキストが要求と一致しません。");
                }
                return (inner, context.Revision, context.E2eeKeyEpoch);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(envelope);
            }
        }
    }

    private async Task<V6ClientTransport> GetV6TransportAsync(string volumeName, CancellationToken ct)
    {
        string groupName = GroupTransportRegistry.GetGroupName(volumeName);
        V6HybridKemKeyPair keyPair = V6HybridKemProvider.GenerateKeyPair();
        byte[] publicKey = V6HybridKemProvider.SerializePublicKey(keyPair.PublicKey);
        byte[]? key = null;
        try
        {
            using var keyResponse = await _http.PostAsJsonAsync(
                $"/api/v6/groups/{Uri.EscapeDataString(groupName)}/transport-key",
                new { publicKey, usesChaCha20Chunks = GroupTransportRegistry.UsesChaCha20(volumeName) }, ct);
            keyResponse.EnsureSuccessStatusCode();
            var keyModel = await keyResponse.Content.ReadFromJsonAsync<V6TransportKeyResponse>(ct)
                ?? throw new InvalidDataException("v6 グループ通信鍵応答が空です。");
            if (keyModel.CryptoFormatVersion != V6Constants.CryptoFormatVersion
                || !string.Equals(keyModel.GroupName, groupName, StringComparison.Ordinal)
                || !string.Equals(keyModel.CipherSuiteId, V6Constants.TransportCipherSuiteId, StringComparison.Ordinal)
                || !string.Equals(keyModel.KeyExchangeSuiteId, V6Constants.KeyExchangeSuiteId, StringComparison.Ordinal))
                throw new InvalidDataException("v6 グループ通信鍵の形式が不正です。");
            key = V6TransportKeyExchange.Decapsulate(
                keyPair.PrivateKey, keyPair.PublicKey,
                new V6TransportKeyExchangeEnvelope(
                    keyModel.Sntrup761Ciphertext, keyModel.FrodoKem1344ShakeCiphertext,
                    keyModel.Nonce, keyModel.Ciphertext, keyModel.Tag),
                groupName, keyModel.KeyEpoch);

            using var volumeResponse = await _http.GetAsync(
                $"/api/v6/groups/{Uri.EscapeDataString(groupName)}/group-key-info", ct);
            volumeResponse.EnsureSuccessStatusCode();
            var volumeModel = await volumeResponse.Content.ReadFromJsonAsync<V6GroupKeyInfoResponse>(ct)
                ?? throw new InvalidDataException("v6 グループE2EE鍵状態が空です。");
            if (string.IsNullOrWhiteSpace(volumeModel.VolumeId))
            {
                CryptographicOperations.ZeroMemory(key);
                throw new InvalidDataException("v6 グループE2EEボリュームのVolumeIdが空です。");
            }
            return new V6ClientTransport(groupName, volumeModel.VolumeId, keyModel.KeyEpoch, key);
        }
        catch
        {
            if (key is not null) CryptographicOperations.ZeroMemory(key);
            throw;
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

    private async Task<V5ClientTransport> GetV5TransportAsync(
        string volumeName, CancellationToken ct)
    {
        string groupName = GetV5GroupName(volumeName);
        using var keyResponse = await _http.GetAsync(
            $"/api/v5/groups/{Uri.EscapeDataString(groupName)}/transport-key", ct);
        keyResponse.EnsureSuccessStatusCode();
        var keyModel = (await keyResponse.Content.ReadFromJsonAsync<V5TransportKeyResponse>(ct))
            ?? throw new InvalidDataException("v5 グループ通信鍵応答が空です。");
        if (keyModel.CryptoFormatVersion != V5Constants.CryptoFormatVersion
            || !string.Equals(keyModel.GroupName, groupName, StringComparison.Ordinal)
            || !string.Equals(keyModel.CipherSuiteId, V5Constants.TransportCipherSuiteId, StringComparison.Ordinal))
            throw new InvalidDataException("v5 グループ通信鍵の形式が不正です。");
        V5Constants.ValidateKey(keyModel.Key, nameof(keyModel.Key));

        using var volumeResponse = await _http.GetAsync(
            $"/api/v5/groups/{Uri.EscapeDataString(groupName)}/group-key-info", ct);
        volumeResponse.EnsureSuccessStatusCode();
        var volumeModel = (await volumeResponse.Content.ReadFromJsonAsync<V5GroupKeyInfoResponse>(ct))
            ?? throw new InvalidDataException("v5 グループE2EE鍵状態が空です。");
        if (string.IsNullOrWhiteSpace(volumeModel.VolumeId))
            throw new InvalidDataException("v5 グループE2EEボリュームのVolumeIdが空です。");

        return new V5ClientTransport(groupName, volumeModel.VolumeId, keyModel.KeyEpoch, keyModel.Key);
    }

    private static string FileRoute(string volumeName, string groupOperation, string legacyOperation)
        => GroupTransportRegistry.GroupRoute(volumeName, groupOperation, legacyOperation);

    internal async Task<E2eeListEntriesResponse> ListEntriesAsync(string volumeName, CancellationToken ct)
        => await _http.GetFromJsonAsync<E2eeListEntriesResponse>(FileRoute(volumeName, "entries", "entries"), ct)
            ?? throw new InvalidDataException("E2EE カタログの応答が空です。");

    internal static bool IsGroupVolume(string volumeName)
        => GroupTransportRegistry.IsGroupVolume(volumeName);

    internal static bool IsV5GroupVolume(string volumeName)
        => GroupTransportRegistry.IsV5(volumeName);

    private static string GetV5GroupName(string volumeName)
        => GroupTransportRegistry.GetGroupName(volumeName);

    /// <summary>招待を作成する。</summary>
    public async Task<string> CreateInvitationAsync(string targetUsername)
    {
        var response = await _http.PostAsJsonAsync("/api/v1/e2ee/invitations",
            new CreateInvitationRequest(targetUsername));
        response.EnsureSuccessStatusCode();
        var result = await response.Content.ReadFromJsonAsync<InvitationIdResponse>();
        return result?.InvitationId ?? "";
    }

    /// <summary>
    /// 決定論的 ECDH identity のセットアップ情報を取得する（identity salt は非秘密）。
    /// 秘密鍵はクライアント側で E2EE パスワードから導出し、サーバーへは送らない。
    /// 共有機能が無効なアカウントでは 403 → null。
    /// </summary>
    public async Task<E2eeIdentitySetupInfo?> GetIdentitySetupAsync(CancellationToken ct = default)
    {
        using var response = await _http.GetAsync("/api/v1/e2ee/identity-setup", ct);
        if (!response.IsSuccessStatusCode) return null;
        return await response.Content.ReadFromJsonAsync<E2eeIdentitySetupInfo>(ct);
    }

    /// <summary>自分の公開鍵を登録する。既存鍵の更新（rotation）は rotate=true を必須とする
    /// （誤った E2EE パスワードからの導出結果で既存 identity を上書きしないため）。</summary>
    public async Task SetMyPublicKeyAsync(string publicKey, bool rotate = false)
    {
        var response = await _http.PutAsJsonAsync(
            $"/api/v1/e2ee/my-public-key{(rotate ? "?rotate=true" : "")}",
            new { PublicKey = publicKey });
        response.EnsureSuccessStatusCode();
    }

    public sealed record E2eeIdentitySetupInfo(
        byte[] IdentitySalt, int DerivationVersion, string? PublicKey, string? Algorithm, E2eeKdfOptions Kdf);

    private sealed record HashResponse(string? Hash);
    private sealed record InvitationIdResponse(string InvitationId);
    private sealed record WriteLeaseResponse(string Token, DateTimeOffset ExpiresAt);
    private sealed record V5TransportKeyResponse(
        int CryptoFormatVersion, string GroupName, int KeyEpoch, byte[] Key, string CipherSuiteId);
    private sealed record V5GroupKeyInfoResponse(string VolumeId);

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
    private sealed record V6GroupKeyInfoResponse(string VolumeId);

    private sealed class V5ClientTransport(
        string groupName, string volumeId, int keyEpoch, byte[] key) : IDisposable
    {
        public string GroupName { get; } = groupName;
        public string VolumeId { get; } = volumeId;
        public int KeyEpoch { get; } = keyEpoch;
        public byte[] Key { get; } = key;

        public void Dispose() => CryptographicOperations.ZeroMemory(Key);
    }

    private sealed class V6ClientTransport(
        string groupName, string volumeId, int keyEpoch, byte[] key) : IDisposable
    {
        public string GroupName { get; } = groupName;
        public string VolumeId { get; } = volumeId;
        public int KeyEpoch { get; } = keyEpoch;
        public byte[] Key { get; } = key;

        public void Dispose() => CryptographicOperations.ZeroMemory(Key);
    }
}
