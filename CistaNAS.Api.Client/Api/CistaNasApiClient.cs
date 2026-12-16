using System.Collections.Concurrent;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using CistaNAS.Shared.Crypto;
using CistaNAS.Shared.Crypto.V7;

namespace CistaNAS.Client.Api;

/// <summary>
/// CistaNAS サーバーの /api/v1/e2ee エンドポイントにアクセスする HTTP クライアント。
/// </summary>
public sealed class CistaNasApiClient
{
    public static bool IsGroupVolume(string volumeName) => CistaNasApiClientGroupRoutes.IsGroupVolume(volumeName);
    internal readonly HttpClient _http;
    internal HttpClient E2eeWriteTransport { get; }
    private readonly ConcurrentDictionary<string, bool> _groupTransportVersions = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, Guid> _saveReceiptVolumes = new(StringComparer.Ordinal);

    public bool SupportsSaveReceipts(string volumeName) => _saveReceiptVolumes.ContainsKey(volumeName);
    public Guid? GetSaveAuthorityEpoch(string volumeName)
        => _saveReceiptVolumes.TryGetValue(volumeName, out var epoch) && epoch != Guid.Empty ? epoch : null;

    internal void ObserveSaveReceipts(string volumeName, HttpResponseMessage response)
    {
        if (response.Headers.TryGetValues(E2eeTransferProtocol.SaveReceiptVersionHeader, out var versions)
            && versions.FirstOrDefault() == "1")
        {
            Guid epoch = Guid.Empty;
            if (response.Headers.TryGetValues(E2eeTransferProtocol.SaveAuthorityEpochHeader, out var epochs)
                && (!Guid.TryParseExact(epochs.FirstOrDefault(), "N", out epoch) || epoch == Guid.Empty))
                throw new InvalidDataException("Invalid E2EE save authority epoch.");
            _saveReceiptVolumes[volumeName] = epoch;
        }
        else _saveReceiptVolumes.TryRemove(volumeName, out _);
    }

    private static readonly JsonSerializerOptions JsonOpts = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };

    public CistaNasApiClient(HttpClient http) : this(http, null) { }

    public CistaNasApiClient(HttpClient http, HttpClient? e2eeWriteTransport)
    {
        if (e2eeWriteTransport is not null
            && (http.BaseAddress is null || !Equals(http.BaseAddress, e2eeWriteTransport.BaseAddress)))
            throw new ArgumentException("The E2EE write transport must have the same base address.", nameof(e2eeWriteTransport));

        _http = http;
        E2eeWriteTransport = e2eeWriteTransport ?? http;
        if (!ReferenceEquals(_http, E2eeWriteTransport))
            E2eeWriteTransport.DefaultRequestHeaders.Authorization = _http.DefaultRequestHeaders.Authorization;
    }

    /// <summary>一覧・作成・マウント応答からグループ通信方式を記憶する。</summary>
    internal void RegisterGroupTransport(string volumeName, bool isV7, bool chaCha = false)
    {
        if (CistaNasApiClientGroupRoutes.IsGroupVolume(volumeName))
            _groupTransportVersions[volumeName] = isV7 && chaCha;
    }

    internal void RegisterGroupTransport(VolumeInfo volume)
        => RegisterGroupTransport(volume.Name, volume.RequiresV7GroupTransport, volume.UsesChaCha20Chunks);

    internal void RegisterGroupTransport(VolumeListItem volume)
        => RegisterGroupTransport(volume.Name, volume.RequiresV7GroupTransport, volume.UsesChaCha20Chunks);

    public bool IsGroupTransportVolume(string volumeName)
        => CistaNasApiClientGroupRoutes.IsGroupVolume(volumeName);

    public bool IsV7GroupVolume(string volumeName)
        => IsGroupTransportVolume(volumeName);

    public bool UsesChaCha20(string volumeName)
        => IsGroupVolume(volumeName) && (!_groupTransportVersions.TryGetValue(volumeName, out bool chaCha) || chaCha);

    public void SetToken(string token)
    {
        var authorization = new AuthenticationHeaderValue("Bearer", token);
        _http.DefaultRequestHeaders.Authorization = authorization;
        if (!ReferenceEquals(_http, E2eeWriteTransport))
            E2eeWriteTransport.DefaultRequestHeaders.Authorization = authorization;
    }

    /// <summary>Authorization ヘッダーを除去する。</summary>
    public void ClearToken()
    {
        _http.DefaultRequestHeaders.Authorization = null;
        if (!ReferenceEquals(_http, E2eeWriteTransport))
            E2eeWriteTransport.DefaultRequestHeaders.Authorization = null;
    }

    // ---- 認証 ----

    public async Task<string> LoginAsync(string username, string password, CancellationToken ct = default)
    {
        using var res = await _http.PostAsJsonAsync("/api/v1/auth/login", new { username, password }, JsonOpts, ct);
        res.EnsureSuccessStatusCode();
        var json = await res.Content.ReadFromJsonAsync<JsonElement>(ct);
        return json.GetProperty("accessToken").GetString()!;
    }

    // ---- E2EE ボリューム ----

    public Task CreateVolumeAsync(string volumeName, string username,
        byte[] wrappedNonce, byte[] wrappedCt, byte[] wrappedTag,
        byte[] kdfSalt, int kdfIterations, int chunkSize = 1048576, CancellationToken ct = default)
        => CreateVolumeAsync(volumeName, username, wrappedNonce, wrappedCt, wrappedTag,
            kdfSalt, KdfInfo.LegacyPbkdf2(kdfIterations), chunkSize, ct);

    /// <summary>E2EE ボリュームを作成する（KDF スペック指定。新規は <see cref="KdfInfo.DefaultArgon2id"/> を使用）。</summary>
    public async Task CreateVolumeAsync(string volumeName, string username,
        byte[] wrappedNonce, byte[] wrappedCt, byte[] wrappedTag,
        byte[] kdfSalt, KdfInfo kdf, int chunkSize = 1048576, CancellationToken ct = default)
    {
        var req = new
        {
            volumeName,
            username,
            wrappedMasterKey = new
            {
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
        using var res = await _http.PostAsJsonAsync("/api/v1/e2ee/create-volume", req, JsonOpts, ct);
        res.EnsureSuccessStatusCode();
    }

    public async Task MountAsync(string volumeName, CancellationToken ct = default)
    {
        string path = IsGroupTransportVolume(volumeName)
            ? CistaNasApiClientGroupRoutes.VolumeRoute(this, volumeName, "mount")
            : $"/api/v1/e2ee/{Uri.EscapeDataString(volumeName)}/mount";
        using var res = await _http.PostAsJsonAsync(path, new { }, ct);
        res.EnsureSuccessStatusCode();
        if (IsV7GroupVolume(volumeName))
            await RegisterV7MountAsync(volumeName, res, ct);
    }

    internal async Task RegisterV7MountAsync(string volumeName, HttpResponseMessage response, CancellationToken ct)
    {
        var info = await response.Content.ReadFromJsonAsync<JsonElement>(ct);
        RegisterGroupTransport(volumeName, true,
            info.TryGetProperty("usesChaCha20Chunks", out var flag) && flag.GetBoolean());
    }

    public async Task<WrappedKeyInfo> GetWrappedKeyAsync(string volumeName, string username, CancellationToken ct = default)
    {
        string path = IsGroupTransportVolume(volumeName)
            ? CistaNasApiClientGroupRoutes.VolumeRoute(this, volumeName, "e2ee-key")
            : $"/api/v1/e2ee/{Uri.EscapeDataString(volumeName)}/wrapped-key/{Uri.EscapeDataString(username)}";
        using var res = await _http.GetAsync(path, ct);
        res.EnsureSuccessStatusCode();
        var json = await res.Content.ReadFromJsonAsync<JsonElement>(ct);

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

    public async Task<(string FileId, string WriteLeaseToken)> CreateFileAsync(
        string volumeName, string encryptedName, long encryptedLength, int chunkCount)
        => await CreateFileAsync(volumeName, encryptedName, encryptedLength, chunkCount,
            keyEpoch: 0, wrappedFileKey: null);

    /// <summary>E2EE ファイルを作成する（crypto format v2: KeyEpoch ≥ 1 の場合はラップ済み DEK が必須）。</summary>
    public async Task<(string FileId, string WriteLeaseToken)> CreateFileAsync(
        string volumeName, string encryptedName, long encryptedLength, int chunkCount,
        int keyEpoch, WrappedAeadKey? wrappedFileKey, string? fileId = null,
        string? parentDirectoryId = null)
    {
        if (IsGroupTransportVolume(volumeName))
        {
            return await this.CreateV7FileAsync(
                    CistaNasApiClientGroupRoutes.GetGroupName(volumeName), encryptedName,
                    encryptedLength, chunkCount, keyEpoch, wrappedFileKey, fileId,
                    parentDirectoryId: parentDirectoryId);
        }

        var req = new
        {
            encryptedName,
            encryptedLength,
            chunkCount,
            keyEpoch,
            wrappedFileKey = wrappedFileKey is null
                ? null
                : new { algorithm = wrappedFileKey.Algorithm, nonce = wrappedFileKey.Nonce, ciphertext = wrappedFileKey.Ciphertext, tag = wrappedFileKey.Tag },
            fileId,
            stagedUpload = true,
            parentDirectoryId
        };
        var res = await _http.PostAsJsonAsync($"/api/v1/e2ee/{volumeName}/create-file", req, JsonOpts);
        res.EnsureSuccessStatusCode();
        ObserveSaveReceipts(volumeName, res);
        var json = await res.Content.ReadFromJsonAsync<JsonElement>();
        string createdId = json.GetProperty("fileId").GetString()!;
        string token = json.GetProperty("writeLeaseToken").GetString()!;
        if (!json.TryGetProperty("uploadPending", out var pending) || pending.ValueKind != JsonValueKind.True)
        {
            try { await DeleteFileAsync(volumeName, createdId, token); } catch { }
            try { await ReleaseWriteLeaseAsync(volumeName, createdId, token); } catch { }
            throw new InvalidOperationException("Server does not support private staged uploads.");
        }
        return (createdId, token);
    }

    public async Task<string> AcquireWriteLeaseAsync(string volumeName, string fileId)
    {
        string path = CistaNasApiClientGroupRoutes.FileRoute(this,
            volumeName,
            $"files/{Uri.EscapeDataString(fileId)}/write-lease",
            $"files/{Uri.EscapeDataString(fileId)}/write-lease");
        var res = await _http.PostAsync(path, null);
        res.EnsureSuccessStatusCode();
        var json = await res.Content.ReadFromJsonAsync<JsonElement>();
        return json.GetProperty("token").GetString()!;
    }

    public async Task RenewWriteLeaseAsync(string volumeName, string fileId, string token)
    {
        string path = CistaNasApiClientGroupRoutes.FileRoute(this,
            volumeName,
            $"files/{Uri.EscapeDataString(fileId)}/write-lease/renew",
            $"files/{Uri.EscapeDataString(fileId)}/write-lease/renew");
        using var request = new HttpRequestMessage(HttpMethod.Post,
            path);
        request.Headers.Add("X-CistaNAS-Write-Lease", token);
        var res = await _http.SendAsync(request);
        res.EnsureSuccessStatusCode();
    }

    public async Task ReleaseWriteLeaseAsync(string volumeName, string fileId, string token)
    {
        string path = CistaNasApiClientGroupRoutes.FileRoute(this,
            volumeName,
            $"files/{Uri.EscapeDataString(fileId)}/write-lease",
            $"files/{Uri.EscapeDataString(fileId)}/write-lease");
        using var request = new HttpRequestMessage(HttpMethod.Delete,
            path);
        request.Headers.Add("X-CistaNAS-Write-Lease", token);
        var res = await _http.SendAsync(request);
        res.EnsureSuccessStatusCode();
    }

    public Task UploadChunkAsync(string volumeName, string fileId, int chunkIndex, byte[] data, string writeLeaseToken,
        bool replace = false, int keyEpoch = 0, int revision = 0)
        => UploadChunkForUnlockedVolumeAsync(volumeName, null, fileId, chunkIndex, data, writeLeaseToken, replace, keyEpoch, revision);

    /// <summary>Use the identity of the current unlock, while still exchanging a fresh transport key
    /// and requiring the server to validate its context, epoch, revision and write lease.</summary>
    public async Task UploadChunkForUnlockedVolumeAsync(string volumeName, string? unlockedVolumeId, string fileId,
        int chunkIndex, byte[] data, string writeLeaseToken, bool replace = false, int keyEpoch = 0, int revision = 0)
    {
        if (IsGroupTransportVolume(volumeName))
        {
            string volumeId = (await ResolveChunkVolumeIdentityAsync(volumeName, unlockedVolumeId).ConfigureAwait(false))!;
            string groupName = CistaNasApiClientGroupRoutes.GetGroupName(volumeName);
            using var groupKey = await this.GetV7GroupTransportKeyAsync(groupName);
            await this.UploadV7ChunkAsync(groupKey, groupName, volumeId, fileId, chunkIndex,
                revision, keyEpoch, data, writeLeaseToken, replace);
            return;
        }

        var content = new ByteArrayContent(data);
        content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        var query = replace ? "?replace=true" : "";
        using var request = new HttpRequestMessage(HttpMethod.Post,
            $"/api/v1/e2ee/{volumeName}/upload-chunk/{fileId}/{chunkIndex}{query}") { Content = content };
        request.Headers.Add("X-CistaNAS-Write-Lease", writeLeaseToken);
        request.Headers.Add("X-Chunk-KeyEpoch", keyEpoch.ToString(System.Globalization.CultureInfo.InvariantCulture));
        var res = await E2eeWriteTransport.SendAsync(request);
        res.EnsureSuccessStatusCode();
    }

    /// <summary>
    /// チャンクをダウンロードする。Revision は差分上書き番号、KeyEpoch は crypto format v2 の
    /// このチャンクの暗号化時 keyEpoch（v1 では 0、旧サーバーではヘッダ欠如で 0）。
    /// v2 チャンクの nonce / AAD は (chunkIndex, revision, keyEpoch) を bind するため復号に必須。
    /// </summary>
    public Task<(byte[] Data, int Revision, int KeyEpoch)> DownloadChunkAsync(string volumeName, string fileId, int chunkIndex, CancellationToken ct = default, int? maxBytes = null, long? contentGeneration = null)
        => DownloadChunkForUnlockedVolumeAsync(volumeName, null, fileId, chunkIndex, ct, maxBytes, contentGeneration);

    /// <summary>Resolve and pin V7 volume identity for one file operation, never across sessions.</summary>
    public async Task<string?> ResolveChunkVolumeIdentityAsync(
        string volumeName, string? unlockedVolumeId, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        if (!IsGroupTransportVolume(volumeName)) return null;
        return unlockedVolumeId ?? (await this.GetGroupKeyInfoAsync(volumeName, ct).ConfigureAwait(false))?.VolumeId
            ?? throw new InvalidOperationException("グループE2EE鍵の状態を取得できません。");
    }

    /// <summary>
    /// Read a chunk using the volume identity authenticated during the current unlock.
    /// V7 verifies that identity in every authenticated transport envelope. Transport keys
    /// are still freshly exchanged, and the requested content generation is still enforced.
    /// A null identity retains the authenticated lookup for callers without unlock state.
    /// </summary>
    public async Task<(byte[] Data, int Revision, int KeyEpoch)> DownloadChunkForUnlockedVolumeAsync(
        string volumeName, string? unlockedVolumeId, string fileId, int chunkIndex,
        CancellationToken ct = default, int? maxBytes = null, long? contentGeneration = null)
    {
        if (IsGroupTransportVolume(volumeName))
        {
            string volumeId = (await ResolveChunkVolumeIdentityAsync(volumeName, unlockedVolumeId, ct).ConfigureAwait(false))!;
            string groupName = CistaNasApiClientGroupRoutes.GetGroupName(volumeName);
            using var groupKey = await this.GetV7GroupTransportKeyAsync(groupName, ct);
            int? envelopeMaxBytes = maxBytes is int innerLimit
                ? checked(innerLimit + V7Constants.MaxTransportEnvelopeOverhead)
                : null;
            using var downloaded = await this.DownloadV7ChunkAsync(
                groupKey, groupName, volumeId, fileId, chunkIndex, ct,
                envelopeMaxBytes, contentGeneration);
            if (maxBytes is int maximum && downloaded.InnerE2eeChunk.Length > maximum)
                throw new InvalidDataException("チャンク長が上限を超えています。");
            return (downloaded.TakeChunk(), downloaded.Context.Revision, downloaded.Context.E2eeKeyEpoch);
        }

        using var request = new HttpRequestMessage(HttpMethod.Get,
            $"/api/v1/e2ee/{Uri.EscapeDataString(volumeName)}/download-chunk/{Uri.EscapeDataString(fileId)}/{chunkIndex}");
        if (contentGeneration.HasValue)
            E2eeTransferProtocol.SetContentGeneration(request, contentGeneration.Value);
        using var res = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct)
            .ConfigureAwait(false);
        await E2eeTransferProtocol.CheckResponseAsync(res, ct).ConfigureAwait(false);
        byte[] data = maxBytes is int limit
            ? await BoundedResponseReader.ReadAsync(res.Content, limit, ct).ConfigureAwait(false)
            : await res.Content.ReadAsByteArrayAsync(ct).ConfigureAwait(false);
        int revision = 0;
        if (res.Headers.TryGetValues("X-Chunk-Revision", out var vals))
        {
            var v = vals.FirstOrDefault();
            if (v is not null && int.TryParse(v, out int rev)) revision = rev;
        }
        int keyEpoch = 0;
        if (res.Headers.TryGetValues("X-Chunk-KeyEpoch", out var epochVals))
        {
            var v = epochVals.FirstOrDefault();
            if (v is not null && int.TryParse(v, out int epoch)) keyEpoch = epoch;
        }
        return (data, revision, keyEpoch);
    }

    /// <summary>チャンクの事前計算ハッシュと revision を取得する（軽量エンドポイント）。ハッシュなしの場合は (null, 0)。</summary>
    public async Task<(string? Hash, int Revision)> GetChunkHashAsync(string volumeName, string fileId, int chunkIndex, string? writeLease = null, long? contentGeneration = null, CancellationToken ct = default)
    {
        string path = CistaNasApiClientGroupRoutes.FileRoute(this,
            volumeName,
            $"files/{Uri.EscapeDataString(fileId)}/chunk-hash/{chunkIndex}",
            $"chunk-hash/{Uri.EscapeDataString(fileId)}/{chunkIndex}");
        using var request = new HttpRequestMessage(HttpMethod.Get, path);
        if (writeLease is not null) request.Headers.Add("X-CistaNAS-Write-Lease", writeLease);
        if (contentGeneration.HasValue)
        {
            if (IsV7GroupVolume(volumeName))
                V7TransferProtocol.SetContentGeneration(request, contentGeneration.Value);
            else
                E2eeTransferProtocol.SetContentGeneration(request, contentGeneration.Value);
        }
        using var res = await _http.SendAsync(request, ct).ConfigureAwait(false);
        if (res.StatusCode == System.Net.HttpStatusCode.NotFound)
            return (null, 0);
        if (IsV7GroupVolume(volumeName))
            await V7TransferProtocol.CheckResponseAsync(res, ct).ConfigureAwait(false);
        else
            await E2eeTransferProtocol.CheckResponseAsync(res, ct).ConfigureAwait(false);
        var json = await res.Content.ReadFromJsonAsync<JsonElement>(cancellationToken: ct).ConfigureAwait(false);
        string? hash = json.TryGetProperty("hash", out var h) ? h.GetString() : null;
        int revision = json.TryGetProperty("revision", out var r) ? r.GetInt32() : 0;
        return (hash, revision);
    }

    public async Task<long?> FinalizeFileAsync(string volumeName, string fileId, long actualLength, string writeLeaseToken, int? chunkCount = null, long? expectedRevision = null,
        Guid? operationId = null, long? expectedContentGeneration = null, Guid? expectedAuthorityEpoch = null)
    {
        if (expectedRevision is null && IsGroupTransportVolume(volumeName))
            throw new ArgumentException("操作対象を確認した時点の expectedRevision が必要です。", nameof(expectedRevision));
        var req = new { actualEncryptedLength = actualLength, chunkCount, expectedRevision, operationId, expectedContentGeneration, expectedAuthorityEpoch };
        string path = CistaNasApiClientGroupRoutes.FileRoute(this,
            volumeName,
            $"files/{Uri.EscapeDataString(fileId)}/finalize",
            $"finalize-file/{Uri.EscapeDataString(fileId)}");
        using var request = new HttpRequestMessage(HttpMethod.Patch,
            path) { Content = JsonContent.Create(req, options: JsonOpts) };
        request.Headers.Add("X-CistaNAS-Write-Lease", writeLeaseToken);
        using var res = await E2eeWriteTransport.SendAsync(request);
        await E2eeTransferProtocol.CheckResponseAsync(res, CancellationToken.None);
        if (operationId is Guid sent &&
            (!res.Headers.TryGetValues(E2eeTransferProtocol.CommittedSaveIdHeader, out var receipt)
             || !string.Equals(receipt.FirstOrDefault(), sent.ToString("N"), StringComparison.Ordinal)))
            throw new IOException("The server did not confirm the expected E2EE save ID.");
        return res.Headers.TryGetValues(E2eeTransferProtocol.ContentGenerationHeader, out var values)
            && long.TryParse(values.SingleOrDefault(), out long generation) && generation >= 0
            ? generation : null;
    }

    // Only for newly staged files: visibility in the listing proves the server committed it.
    public async Task<long?> FinalizeNewFileAsync(string volumeName, string fileId, long actualLength, string writeLeaseToken, int chunkCount, long? expectedRevision = null,
        Guid? operationId = null, Guid? expectedAuthorityEpoch = null)
    {
        if (operationId is null && (expectedAuthorityEpoch.HasValue || SupportsSaveReceipts(volumeName))) operationId = Guid.NewGuid();
        Guid? saveEpoch = operationId.HasValue ? expectedAuthorityEpoch ?? GetSaveAuthorityEpoch(volumeName) : null;
        Task<long?> SendAsync() => FinalizeFileAsync(volumeName, fileId, actualLength, writeLeaseToken,
            chunkCount, expectedRevision, operationId, operationId.HasValue ? 0 : null, saveEpoch);
        try
        {
            try { return await SendAsync(); }
            catch (Exception ex) when (operationId.HasValue &&
                (ex is OperationCanceledException ||
                 ex is HttpRequestException http && (http.StatusCode is null || (int)http.StatusCode.Value >= 500)))
            {
                // No payload is resent. A new file stays invisible until the same
                // logical finalization is acknowledged or confirmed by listing.
                return await SendAsync();
            }
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException)
        {
            E2eeFileEntry? committed = null;
            try
            {
                committed = (await ListFilesAsync(volumeName)).FirstOrDefault(f => f.FileId == fileId
                    && f.EncryptedLength == actualLength && f.ChunkCount == chunkCount);
            }
            catch { /* Preserve the original error when the outcome cannot be verified. */ }
            if (committed is null) throw;
            return committed.ContentGeneration;
        }
    }

    public async Task AbortUploadAsync(string volumeName, string fileId, string writeLeaseToken)
    {
        if (!IsGroupTransportVolume(volumeName))
        {
            await DeleteFileAsync(volumeName, fileId, writeLeaseToken);
            return;
        }
        string path = CistaNasApiClientGroupRoutes.FileRoute(this, volumeName,
            $"files/{Uri.EscapeDataString(fileId)}/pending", "unused");
        using var request = new HttpRequestMessage(HttpMethod.Delete, path);
        request.Headers.Add("X-CistaNAS-Write-Lease", writeLeaseToken);
        using var response = await _http.SendAsync(request);
        response.EnsureSuccessStatusCode();
    }

    public async Task DeleteFileAsync(string volumeName, string fileId, string writeLeaseToken, long? expectedRevision = null)
    {
        string path = CistaNasApiClientGroupRoutes.FileRoute(this,
            volumeName,
            $"files/{Uri.EscapeDataString(fileId)}",
            $"files/{Uri.EscapeDataString(fileId)}");
        if (expectedRevision is null && IsGroupTransportVolume(volumeName))
            throw new ArgumentException("操作対象を確認した時点の expectedRevision が必要です。", nameof(expectedRevision));
        if (expectedRevision.HasValue) path += $"?expectedRevision={expectedRevision.Value}";
        using var request = new HttpRequestMessage(HttpMethod.Delete, path);
        request.Headers.Add("X-CistaNAS-Write-Lease", writeLeaseToken);
        var res = await _http.SendAsync(request);
        res.EnsureSuccessStatusCode();
    }

    public async Task<List<E2eeFileEntry>> ListFilesAsync(string volumeName, CancellationToken ct = default)
    {
        string path = IsGroupTransportVolume(volumeName)
            ? CistaNasApiClientGroupRoutes.FileRoute(this, volumeName, "files", "files")
            : $"/api/v1/e2ee/{Uri.EscapeDataString(volumeName)}/files";
        using var res = await _http.GetAsync(path, ct);
        res.EnsureSuccessStatusCode();
        ObserveSaveReceipts(volumeName, res);
        var json = await res.Content.ReadFromJsonAsync<JsonElement>(ct);
        var files = json.GetProperty("files");
        var result = new List<E2eeFileEntry>();
        foreach (var f in files.EnumerateArray())
        {
            result.Add(new E2eeFileEntry
            {
                FileId = f.GetProperty("fileId").GetString()!,
                EncryptedName = f.GetProperty("encryptedName").GetString()!,
                ParentDirectoryId = f.TryGetProperty("parentDirectoryId", out var parent)
                    && parent.ValueKind == JsonValueKind.String ? parent.GetString() : null,
                EncryptedLength = f.GetProperty("encryptedLength").GetInt64(),
                ChunkCount = f.GetProperty("chunkCount").GetInt32(),
                KeyEpoch = f.TryGetProperty("keyEpoch", out var ke) && ke.ValueKind == JsonValueKind.Number ? ke.GetInt32() : 0,
                ContentGeneration = f.TryGetProperty("contentGeneration", out var cg)
                    && cg.ValueKind == JsonValueKind.Number ? cg.GetInt64() : 0,
                WrappedFileKey = E2eeJsonParsers.ParseWrappedAeadKey(f, "wrappedFileKey"),
                CreatedAt = f.GetProperty("createdAt").GetDateTimeOffset(),
                ModifiedAt = f.GetProperty("modifiedAt").GetDateTimeOffset(),
            });
        }
        return result;
    }

    public async Task<List<VolumeListItem>> ListVolumesAsync(CancellationToken ct = default)
    {
        using var res = await _http.GetAsync("/api/v1/volumes", ct);
        res.EnsureSuccessStatusCode();
        var json = await res.Content.ReadFromJsonAsync<JsonElement>(ct);
        var result = new List<VolumeListItem>();
        if (json.ValueKind == JsonValueKind.Array)
        {
            foreach (var v in json.EnumerateArray())
            {
                var item = ParseVolumeListItem(v);
                result.Add(item);
            }
        }
        await AppendV7GroupVolumesAsync(result, ct);
        return result;
    }

    public async Task<VolumeStats> GetVolumeStatsAsync(string volumeName)
    {
        string path = IsGroupTransportVolume(volumeName)
            ? CistaNasApiClientGroupRoutes.VolumeRoute(this, volumeName, "stats")
            : $"/api/v1/e2ee/{Uri.EscapeDataString(volumeName)}/stats";
        var res = await _http.GetAsync(path);
        res.EnsureSuccessStatusCode();
        var json = await res.Content.ReadFromJsonAsync<JsonElement>();
        return new VolumeStats
        {
            TotalUsedBytes = json.GetProperty("totalUsedBytes").GetInt64(),
            UserUsedBytes = json.GetProperty("userUsedBytes").GetInt64(),
            UserQuotaBytes = json.GetProperty("userQuotaBytes").GetInt64(),
            TotalFiles = json.GetProperty("totalFiles").GetInt32(),
            UserFiles = json.GetProperty("userFiles").GetInt32(),
        };
    }

    private async Task AppendV7GroupVolumesAsync(List<VolumeListItem> result, CancellationToken ct)
    {
        try
        {
            using var response = await _http.GetAsync("/api/v7/group-volumes", ct);
            if (!response.IsSuccessStatusCode) return;
            var json = await response.Content.ReadFromJsonAsync<JsonElement>(ct);
            if (json.ValueKind != JsonValueKind.Array) return;

            foreach (var volume in json.EnumerateArray())
            {
                var item = ParseVolumeListItem(volume);
                RegisterGroupTransport(item);
                if (!result.Any(existing => string.Equals(existing.Name, item.Name, StringComparison.Ordinal)))
                    result.Add(item);
            }
        }
        catch (HttpRequestException) { /* v7未対応サーバーでは既存一覧を維持 */ }
        catch (JsonException) { /* 旧サーバーの非v7応答では既存一覧を維持 */ }
    }

    private static VolumeListItem ParseVolumeListItem(JsonElement volume)
        => new()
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
            RequiresV5GroupTransport = volume.TryGetProperty("requiresV5GroupTransport", out var v5)
                && v5.GetBoolean(),
            UsesChaCha20Chunks = volume.TryGetProperty("usesChaCha20Chunks", out var chaCha) && chaCha.GetBoolean(),
            RequiresV7GroupTransport = volume.TryGetProperty("requiresV7GroupTransport", out var v7)
                && v7.GetBoolean(),
        };
}

public class E2eeFileEntry
{
    // Handles update scalar metadata only. Hash lists and key wraps remain read-only.
    internal E2eeFileEntry CopyForHandle() => (E2eeFileEntry)MemberwiseClone();

    public required string FileId { get; set; }
    public required string EncryptedName { get; set; }
    public string? ParentDirectoryId { get; set; }
    public long EncryptedLength { get; set; }
    public int ChunkCount { get; set; }
    public List<string> ChunkHashes { get; set; } = [];
    /// <summary>crypto format v2: このファイルの鍵 epoch。0 = v1 形式（masterKey 派生 fileKey）。</summary>
    public int KeyEpoch { get; set; }
    /// <summary>ファイル内容の確定世代。v5 の読み取りスナップショットに使う。</summary>
    public long ContentGeneration { get; set; }
    /// <summary>crypto format v2: per-file DEK を GroupKey[KeyEpoch] でラップしたもの。KeyEpoch == 0 では null。</summary>
    public WrappedAeadKey? WrappedFileKey { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset ModifiedAt { get; set; }
}

/// <summary>暗号化されたE2EEフォルダのカタログエントリ。</summary>
public class E2eeDirectoryEntry
{
    public required string DirectoryId { get; set; }
    public required string EncryptedName { get; set; }
    public string? ParentDirectoryId { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset ModifiedAt { get; set; }
}

/// <summary>ファイルとフォルダを含む暗号化カタログの応答。</summary>
public class E2eeListEntriesResponse
{
    public List<E2eeFileEntry> Files { get; set; } = [];
    public List<E2eeDirectoryEntry> Directories { get; set; } = [];
    public long Revision { get; set; }
}

public sealed record E2eeCreateDirectoryRequest(
    string EncryptedName,
    string? DirectoryId = null,
    string? ParentDirectoryId = null,
    long? ExpectedRevision = null);

public sealed record E2eeMoveEntryRequest(
    string EntryType,
    string EntryId,
    string EncryptedName,
    string? ParentDirectoryId = null,
    long? ExpectedRevision = null);

/// <summary>crypto format v2: AEAD ラップされた鍵（algorithm / nonce / ciphertext / tag、base64）。</summary>
public class WrappedAeadKey
{
    public required string Algorithm { get; set; }
    public required byte[] Nonce { get; set; }
    public required byte[] Ciphertext { get; set; }
    public required byte[] Tag { get; set; }
}

/// <summary>crypto format v2: 自分宛てにラップされた GroupKey（epoch 単位）。</summary>
public class GroupKeyWrapInfo
{
    public int Epoch { get; set; }
    public string WrapType { get; set; } = "ecdh";
    public required byte[] Nonce { get; set; }
    public required byte[] Ciphertext { get; set; }
    public required byte[] Tag { get; set; }
    public byte[]? EphemeralPublicKey { get; set; }
    public byte[]? KemCiphertext { get; set; }
}

/// <summary>crypto format v2: ボリュームの GroupKey 状態（group-key-info 応答）。</summary>
public class E2eeGroupKeyInfo
{
    public required string VolumeId { get; set; }
    public int KeyEpoch { get; set; }
    public List<GroupKeyWrapInfo> MyGroupKeys { get; set; } = [];
    public bool HasLegacyFiles { get; set; }
}

/// <summary>crypto format v2: remaining members の公開鍵（member-public-keys 応答）。</summary>
public class MemberPublicKeyInfo
{
    public required string Username { get; set; }
    public string? PublicKeyBase64 { get; set; }
    public string? Algorithm { get; set; }
}

internal static partial class E2eeJsonParsers
{
    /// <summary>camelCase プロパティ下の {algorithm, nonce, ciphertext, tag} を WrappedAeadKey としてパース。無ければ null。</summary>
    public static WrappedAeadKey? ParseWrappedAeadKey(JsonElement parent, string propertyName)
    {
        if (!parent.TryGetProperty(propertyName, out var w) || w.ValueKind != JsonValueKind.Object)
            return null;
        if (!w.TryGetProperty("nonce", out var n) || n.ValueKind != JsonValueKind.String)
            return null;
        return new WrappedAeadKey
        {
            Algorithm = w.TryGetProperty("algorithm", out var a) ? a.GetString() ?? "aes-256-gcm" : "aes-256-gcm",
            Nonce = Convert.FromBase64String(n.GetString()!),
            Ciphertext = Convert.FromBase64String(w.GetProperty("ciphertext").GetString()!),
            Tag = Convert.FromBase64String(w.GetProperty("tag").GetString()!),
        };
    }
}

/// <summary>
/// パスワードベース KDF のパラメータ（サーバー VolumeHeader.KdfParams と同型）。
/// Algorithm == "argon2id" は合成 KDF: KEK = PBKDF2-SHA256(Argon2id(pw, salt, t, m, p), salt, Iterations, 32)。
/// Algorithm == "argon2id-raw" は Argon2id 単独（PBKDF2 後段なし。Iterations 不使用）。
/// </summary>
public sealed record KdfInfo(string Algorithm, int Iterations, int MemoryKiB, int TimeCost, int Parallelism)
{
    public const string Argon2id = "argon2id";
    public const string Argon2idRaw = "argon2id-raw";
    public const string Pbkdf2Sha256 = "pbkdf2-sha256";

    /// <summary>新規作成時の既定: Argon2id(m=64MiB, t=4, p=4) + PBKDF2(600k) 合成。</summary>
    public static KdfInfo DefaultArgon2id { get; } = new(Argon2id, 600_000, 65536, 4, 4);

    /// <summary>Argon2id 単独の既定スペック（m=64MiB, t=4, p=4。PBKDF2 後段なし）。</summary>
    public static KdfInfo DefaultArgon2idRaw { get; } = new(Argon2idRaw, 0, 65536, 4, 4);

    /// <summary>レガシー PBKDF2 単段スペック（既存データの検証用）。</summary>
    public static KdfInfo LegacyPbkdf2(int iterations) => new(Pbkdf2Sha256, iterations, 0, 0, 0);
}

public class VolumeListItem
{
    public required string Name { get; set; }
    public bool Encrypted { get; set; }
    public string EncryptionMode { get; set; } = "server";
    public string CipherAlgorithm { get; set; } = "aes-256-xts";
    public int KeySize { get; set; } = 256;
    public bool IsMounted { get; set; }
    public string OwnerUser { get; set; } = "";
    public bool RequiresV5GroupTransport { get; set; }
    public bool RequiresV7GroupTransport { get; set; }
    public bool UsesChaCha20Chunks { get; set; }
}

public class VolumeStats
{
    public long TotalUsedBytes { get; set; }
    public long UserUsedBytes { get; set; }
    public long UserQuotaBytes { get; set; }
    public int TotalFiles { get; set; }
    public int UserFiles { get; set; }
}

public class WrappedKeyInfo
{
    public required string KdfAlgorithm { get; set; }
    public required int KdfIterations { get; set; }
    /// <summary>argon2id 前段のメモリ量 (KiB)。レガシー pbkdf2-sha256 では 0。</summary>
    public int KdfMemoryKiB { get; set; }
    /// <summary>argon2id 前段のパス数 (t)。レガシー pbkdf2-sha256 では 0。</summary>
    public int KdfTimeCost { get; set; }
    /// <summary>argon2id 前段の並列度。レガシー pbkdf2-sha256 では 0。</summary>
    public int KdfParallelism { get; set; }
    public required byte[] KdfSalt { get; set; }
    /// <summary>"password", "ecdh", or "ml-kem-768"。未指定時は password。</summary>
    public string? WrapType { get; set; }
    /// <summary>ECDH ラップキーの一時公開鍵（raw 65B）。password ラップ時は null。</summary>
    public byte[]? EphemeralPublicKey { get; set; }
    /// <summary>ML-KEM encapsulation ciphertext. password/ECDH wraps are null.</summary>
    public byte[]? KemCiphertext { get; set; }
    public required byte[] WrappedNonce { get; set; }
    public required byte[] WrappedCiphertext { get; set; }
    public required byte[] WrappedTag { get; set; }
    public int ChunkSize { get; set; } = 1048576;
}
