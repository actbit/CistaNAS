using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto;
using CistaNAS.Shared.Crypto.V3;

namespace CistaNAS.Client.Api;

/// <summary>v3 の password-only 導出・解錠 API。Password は HTTP に渡さない。</summary>
[Obsolete("CistaNAS v3 は非推奨です。既存データの互換読み書きにのみ使用し、新規利用には v5/v6 または v1 を使用してください。", false)]
public static class CistaNasApiClientV3
{
    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web);

    public static async Task<V3ClientLoginResult> LoginV3Async(
        this CistaNasApiClient client, string username, string password, CancellationToken ct = default)
    {
        using var parameterResponse = await client._http.GetAsync(
            $"/api/v1/v3/crypto/parameters/{Uri.EscapeDataString(username)}", ct);
        parameterResponse.EnsureSuccessStatusCode();
        var parameters = await parameterResponse.Content.ReadFromJsonAsync<V3CryptoParametersResponse>(JsonOpts, ct)
            ?? throw new InvalidDataException("v3 KDF パラメータが空です。");
        var spec = new V3PasswordKdfSpec(parameters.KdfAlgorithm, parameters.KdfVersion,
            parameters.MemoryCostKiB, parameters.TimeCost, parameters.Parallelism,
            parameters.OutputLength, parameters.DerivationVersion, parameters.PasswordSalt);
        using var derived = DomainSeparatedKdf.DerivePasswordKeys(password, spec,
            parameters.InstanceId, parameters.UserId);
        byte[] authKey = derived.AuthenticationKey.ToArray();
        using var loginResponse = await client._http.PostAsJsonAsync(
            "/api/v1/v3/auth/login", new V3AuthenticationApiRequest(username, authKey), JsonOpts, ct);
        CryptographicOperations.ZeroMemory(authKey);
        loginResponse.EnsureSuccessStatusCode();
        var login = await loginResponse.Content.ReadFromJsonAsync<V3LoginResponse>(JsonOpts, ct)
            ?? throw new InvalidDataException("v3 ログイン応答が空です。");
        client.SetToken(login.AccessToken);
        return new V3ClientLoginResult(parameters, derived.ClientUnlockKey.ToArray(), derived.ServerUnlockKey.ToArray());
    }

    public static async Task<V3ClientLoginResult> InitializeV3CryptoAsync(
        this CistaNasApiClient client, string username, string password, int memoryCostKiB = 65536,
        int timeCost = 4, int parallelism = 4, CancellationToken ct = default)
    {
        using var bootstrapResponse = await client._http.GetAsync("/api/v1/v3/crypto/bootstrap", ct);
        bootstrapResponse.EnsureSuccessStatusCode();
        var bootstrap = await bootstrapResponse.Content.ReadFromJsonAsync<V3BootstrapResponse>(JsonOpts, ct)
            ?? throw new InvalidDataException("v3 bootstrap 応答が空です。");
        var spec = new V3PasswordKdfSpec(bootstrap.KdfAlgorithm, bootstrap.KdfVersion,
            memoryCostKiB, timeCost, parallelism, bootstrap.OutputLength,
            bootstrap.DerivationVersion, RandomNumberGenerator.GetBytes(V3Constants.PasswordSaltSize));
        using var derived = DomainSeparatedKdf.DerivePasswordKeys(password, spec,
            bootstrap.InstanceId, bootstrap.UserId);
        byte[] authKey = derived.AuthenticationKey.ToArray();
        try
        {
            using var initializeResponse = await client._http.PostAsJsonAsync(
                "/api/v1/v3/crypto/initialize",
                new V3InitializeApiRequest(authKey, spec.PasswordSalt, spec.MemoryCostKiB,
                    spec.TimeCost, spec.Parallelism, spec.OutputLength, spec.DerivationVersion),
                JsonOpts, ct);
            initializeResponse.EnsureSuccessStatusCode();
            var parameters = await initializeResponse.Content.ReadFromJsonAsync<V3CryptoParametersResponse>(JsonOpts, ct)
                ?? throw new InvalidDataException("v3 初期化応答が空です。");
            return new V3ClientLoginResult(parameters,
                derived.ClientUnlockKey.ToArray(), derived.ServerUnlockKey.ToArray());
        }
        finally
        {
            CryptographicOperations.ZeroMemory(authKey);
        }
    }

    public static async Task<V3ClientVolumeState> CreateV3VolumeAsync(
        this CistaNasApiClient client, V3ClientLoginResult login,
        string volumeId, bool sharedMode = false, CancellationToken ct = default)
    {
        ValidateGuidId(volumeId, nameof(volumeId));
        byte[] e2eeVolumeKey = ClientKeyEnvelope.GenerateE2eeVolumeKey();
        V3KeyEnvelope wrappedE2ee = ClientKeyEnvelope.WrapE2eeVolumeKey(
            login.ClientUnlockKey, e2eeVolumeKey, login.Parameters.InstanceId,
            login.Parameters.UserId, volumeId, 1);
        byte[] serverUnlockKey = login.ServerUnlockKey.ToArray();
        try
        {
            var request = new V3CreateVolumeApiRequest(volumeId, wrappedE2ee, serverUnlockKey, sharedMode);
            using var response = await client._http.PostAsJsonAsync("/api/v1/v3/volumes", request, JsonOpts, ct);
            response.EnsureSuccessStatusCode();
            return new V3ClientVolumeState(login.Parameters.InstanceId, login.Parameters.UserId,
                volumeId, 1, 1, e2eeVolumeKey, login.ServerUnlockKey.ToArray());
        }
        catch
        {
            CryptographicOperations.ZeroMemory(e2eeVolumeKey);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(serverUnlockKey);
        }
    }

    public static async Task<V3UnlockSessionInfo> UnlockV3VolumeAsync(
        this CistaNasApiClient client, V3ClientVolumeState volume,
        string sessionId, CancellationToken ct = default)
    {
        byte[] serverUnlockKey = volume.ServerUnlockKey.ToArray();
        try
        {
            using var response = await client._http.PostAsJsonAsync(
                $"/api/v1/v3/volumes/{Uri.EscapeDataString(volume.VolumeId)}/unlock",
                new V3UnlockApiRequest(sessionId, serverUnlockKey), JsonOpts, ct);
            response.EnsureSuccessStatusCode();
            var result = await response.Content.ReadFromJsonAsync<V3UnlockSessionInfo>(JsonOpts, ct)
                ?? throw new InvalidDataException("v3 解錠応答が空です。");
            volume.UpdateServerKeyEpoch(result.ServerKeyEpoch);
            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(serverUnlockKey);
        }
    }

    public static async Task<V3ClientVolumeState> OpenV3VolumeAsync(
        this CistaNasApiClient client, V3ClientLoginResult login, string volumeId,
        CancellationToken ct = default)
    {
        ValidateGuidId(volumeId, nameof(volumeId));
        using var response = await client._http.GetAsync(
            $"/api/v1/v3/volumes/{Uri.EscapeDataString(volumeId)}", ct);
        response.EnsureSuccessStatusCode();
        var info = await response.Content.ReadFromJsonAsync<V3VolumeInfoResponse>(JsonOpts, ct)
            ?? throw new InvalidDataException("v3 ボリューム情報が空です。");
        if (info.WrappedE2eeVolumeKey is null)
            throw new InvalidOperationException("Shared v3 ボリュームにはIdentity Keyを使用する OpenV3SharedVolumeAsync を使用してください。");
        byte[] e2eeVolumeKey = ClientKeyEnvelope.UnwrapE2eeVolumeKey(
            info.WrappedE2eeVolumeKey, login.ClientUnlockKey, info.InstanceId,
            login.Parameters.UserId, info.VolumeId, info.E2eeKeyEpoch);
        try
        {
            return new V3ClientVolumeState(info.InstanceId, login.Parameters.UserId,
                info.VolumeId, info.E2eeKeyEpoch, info.ServerKeyEpoch,
                e2eeVolumeKey, login.ServerUnlockKey.ToArray());
        }
        catch
        {
            CryptographicOperations.ZeroMemory(e2eeVolumeKey);
            throw;
        }
    }

    public static async Task<V3ClientVolumeState> OpenV3SharedVolumeAsync(
        this CistaNasApiClient client, V3ClientLoginResult login, string volumeId,
        string identityKeyId, V3HybridKemPrivateKey identityPrivateKey,
        V3HybridKemPublicKey identityPublicKey, CancellationToken ct = default)
    {
        ValidateGuidId(volumeId, nameof(volumeId));
        using var response = await client._http.GetAsync(
            $"/api/v1/v3/volumes/{Uri.EscapeDataString(volumeId)}", ct);
        response.EnsureSuccessStatusCode();
        var info = await response.Content.ReadFromJsonAsync<V3VolumeInfoResponse>(JsonOpts, ct)
            ?? throw new InvalidDataException("v3 ボリューム情報が空です。");
        if (info.WrappedHybridE2eeVolumeKey is null)
            throw new InvalidDataException("v3 Shared のIdentity Keyラップが見つかりません。");
        byte[] e2eeVolumeKey = V3IdentityKeyService.UnwrapVolumeKey(
            identityPrivateKey, identityPublicKey, info.WrappedHybridE2eeVolumeKey,
            identityKeyId, info.InstanceId, login.Parameters.UserId,
            info.VolumeId, info.E2eeKeyEpoch);
        try
        {
            return new V3ClientVolumeState(info.InstanceId, login.Parameters.UserId,
                info.VolumeId, info.E2eeKeyEpoch, info.ServerKeyEpoch,
                e2eeVolumeKey, login.ServerUnlockKey.ToArray(), usesHybridE2eeWrap: true);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(e2eeVolumeKey);
            throw;
        }
    }

    public static async Task<V3ClientLoginResult> ChangeV3PasswordAsync(
        this CistaNasApiClient client, V3ClientLoginResult currentLogin,
        IReadOnlyCollection<V3ClientVolumeState> volumes, string newPassword,
        int memoryCostKiB = 65536, int timeCost = 4, int parallelism = 4,
        CancellationToken ct = default,
        IReadOnlyCollection<V3ClientIdentityMaterial>? identityKeys = null)
    {
        ArgumentNullException.ThrowIfNull(currentLogin);
        ArgumentNullException.ThrowIfNull(volumes);
        ArgumentException.ThrowIfNullOrEmpty(newPassword);
        var spec = new V3PasswordKdfSpec(
            V3Constants.PasswordKdfAlgorithm, V3Constants.Argon2Version,
            memoryCostKiB, timeCost, parallelism, V3Constants.KeySize,
            V3Constants.DerivationVersion, RandomNumberGenerator.GetBytes(V3Constants.PasswordSaltSize));
        using var derived = DomainSeparatedKdf.DerivePasswordKeys(newPassword, spec,
            currentLogin.Parameters.InstanceId, currentLogin.Parameters.UserId);
        var wrappedKeys = new Dictionary<string, V3KeyEnvelope>(StringComparer.Ordinal);
        foreach (V3ClientVolumeState volume in volumes)
        {
            if (!string.Equals(volume.UserId, currentLogin.Parameters.UserId, StringComparison.Ordinal)
                || !string.Equals(volume.InstanceId, currentLogin.Parameters.InstanceId, StringComparison.Ordinal))
                throw new InvalidDataException("v3 パスワード変更対象のボリューム識別子が一致しません。");
            if (volume.UsesHybridE2eeWrap) continue;
            wrappedKeys.Add(volume.VolumeId, ClientKeyEnvelope.WrapE2eeVolumeKey(
                derived.ClientUnlockKey, volume.E2eeVolumeKey, volume.InstanceId,
                volume.UserId, volume.VolumeId, volume.E2eeKeyEpoch));
        }

        List<V3EncryptedIdentityPrivateKeyRecord>? rewrappedIdentityKeys = identityKeys?
            .Select(identity => V3IdentityKeyService.ProtectPrivateKey(
                identity.PublicRecord.KeyId, identity.KeyPair.PrivateKey,
                derived.ClientUnlockKey, currentLogin.Parameters.InstanceId,
                currentLogin.Parameters.UserId, identity.PublicRecord.KeyGeneration))
            .ToList();

        byte[] newAuthenticationKey = derived.AuthenticationKey.ToArray();
        byte[] oldServerUnlockKey = currentLogin.ServerUnlockKey.ToArray();
        byte[] newServerUnlockKey = derived.ServerUnlockKey.ToArray();
        try
        {
            var request = new V3ChangePasswordApiRequest(
                oldServerUnlockKey, newAuthenticationKey, newServerUnlockKey,
                spec.PasswordSalt, spec.MemoryCostKiB, spec.TimeCost, spec.Parallelism,
                spec.OutputLength, spec.DerivationVersion, wrappedKeys, null);
            request = request with { EncryptedIdentityPrivateKeys = rewrappedIdentityKeys };
            using var response = await client._http.PostAsJsonAsync(
                "/api/v1/v3/crypto/change-password", request, JsonOpts, ct);
            response.EnsureSuccessStatusCode();
            var parameters = await response.Content.ReadFromJsonAsync<V3CryptoParametersResponse>(JsonOpts, ct)
                ?? throw new InvalidDataException("v3 パスワード変更応答が空です。");
            return new V3ClientLoginResult(parameters,
                derived.ClientUnlockKey.ToArray(), derived.ServerUnlockKey.ToArray());
        }
        finally
        {
            CryptographicOperations.ZeroMemory(newAuthenticationKey);
            CryptographicOperations.ZeroMemory(oldServerUnlockKey);
            CryptographicOperations.ZeroMemory(newServerUnlockKey);
            CryptographicOperations.ZeroMemory(spec.PasswordSalt);
        }
    }

    public static V3ClientIdentityMaterial CreateV3IdentityKey(
        this V3ClientLoginResult login, string keyId, int keyGeneration = 1)
    {
        ArgumentNullException.ThrowIfNull(login);
        var pair = HybridKemProvider.GenerateKeyPair();
        var publicRecord = V3IdentityKeyService.BuildPublicRecord(keyId, pair.PublicKey, keyGeneration);
        var privateRecord = V3IdentityKeyService.ProtectPrivateKey(
            keyId, pair.PrivateKey, login.ClientUnlockKey,
            login.Parameters.InstanceId, login.Parameters.UserId, keyGeneration);
        return new V3ClientIdentityMaterial(pair, publicRecord, privateRecord);
    }

    public static async Task RegisterV3IdentityAsync(
        this CistaNasApiClient client, V3ClientIdentityMaterial identity,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(identity);
        var request = new V3RegisterIdentityApiRequest(
            [identity.PublicRecord], [identity.EncryptedPrivateRecord]);
        using var response = await client._http.PostAsJsonAsync(
            "/api/v1/v3/crypto/identity", request, JsonOpts, ct);
        response.EnsureSuccessStatusCode();
    }

    public static async Task<IReadOnlyList<V3IdentityPublicKeyRecord>> GetV3IdentityPublicKeysAsync(
        this CistaNasApiClient client, string userId, CancellationToken ct = default)
    {
        using var response = await client._http.GetAsync(
            $"/api/v1/v3/crypto/identity/{Uri.EscapeDataString(userId)}", ct);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<List<V3IdentityPublicKeyRecord>>(JsonOpts, ct)
            ?? throw new InvalidDataException("v3 Identity Public Key 応答が空です。");
    }

    public static async Task<V3HybridKemPrivateKey> RestoreV3IdentityPrivateKeyAsync(
        this CistaNasApiClient client, V3ClientLoginResult login, string keyId,
        CancellationToken ct = default)
    {
        using var response = await client._http.GetAsync(
            "/api/v1/v3/crypto/identity/private", ct);
        response.EnsureSuccessStatusCode();
        var records = await response.Content.ReadFromJsonAsync<List<V3EncryptedIdentityPrivateKeyRecord>>(JsonOpts, ct)
            ?? throw new InvalidDataException("v3 Identity Private Key 応答が空です。");
        var record = records.SingleOrDefault(item => string.Equals(item.KeyId, keyId, StringComparison.Ordinal))
            ?? throw new InvalidOperationException("指定されたv3 Identity Keyが見つかりません。");
        return V3IdentityKeyService.UnprotectPrivateKey(record, login.ClientUnlockKey,
            login.Parameters.InstanceId, login.Parameters.UserId, record.Envelope.KeyGeneration);
    }

    public static async Task AddV3MemberAsync(
        this CistaNasApiClient client, V3ClientVolumeState volume, string sessionId,
        string targetUserId, V3IdentityPublicKeyRecord targetPublicKey,
        byte[] targetServerUnlockKey, CancellationToken ct = default,
        TrustedPublicKeyPin? trustedPin = null)
    {
        ArgumentNullException.ThrowIfNull(targetPublicKey);
        PinCheckStatus pinStatus = CheckV3IdentityPublicKeyTrust(targetUserId, targetPublicKey, trustedPin);
        if (pinStatus == PinCheckStatus.FirstUse)
            throw new InvalidOperationException(
                "対象ユーザーのIdentity Public Keyは未確認です。外部確認後にTOFU pinを保存して再試行してください。");
        byte[] unlockKey = targetServerUnlockKey.ToArray();
        try
        {
            V3HybridKemPublicKey publicKey = HybridKemProvider.DeserializePublicKey(targetPublicKey.PublicKey);
            V3HybridE2eeVolumeKeyEnvelope wrapped = V3IdentityKeyService.WrapVolumeKey(
                publicKey, targetPublicKey.KeyId, volume.InstanceId, targetUserId,
                volume.VolumeId, volume.E2eeKeyEpoch, volume.E2eeVolumeKey);
            var request = new V3AddMemberApiRequest(
                targetUserId, sessionId, null, wrapped, unlockKey);
            using var response = await client._http.PostAsJsonAsync(
                $"/api/v1/v3/volumes/{Uri.EscapeDataString(volume.VolumeId)}/members",
                request, JsonOpts, ct);
            response.EnsureSuccessStatusCode();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(unlockKey);
        }
    }

    /// <summary>
    /// 既存の TOFU pinning 実装で v3 Identity Public Key を検証する。
    /// Mismatch は例外にして共有処理を開始させない。
    /// </summary>
    public static PinCheckStatus CheckV3IdentityPublicKeyTrust(
        string targetUserId, V3IdentityPublicKeyRecord publicKey, TrustedPublicKeyPin? trustedPin)
    {
        ArgumentException.ThrowIfNullOrEmpty(targetUserId);
        ArgumentNullException.ThrowIfNull(publicKey);
        if (publicKey.PublicKey.Length == 0)
            throw new InvalidDataException("v3 Identity Public Key が空です。");
        if (trustedPin is not null
            && !string.Equals(trustedPin.Username, targetUserId, StringComparison.Ordinal))
            throw new InvalidDataException("v3 TOFU pin の対象ユーザーが一致しません。");
        string fingerprint = Convert.ToHexString(SHA256.HashData(publicKey.PublicKey));
        if (!string.Equals(fingerprint, publicKey.FingerprintSha256, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("v3 Identity Public Key のfingerprintが不正です。");
        PinCheckStatus status = PublicKeyPinning.Check(trustedPin, publicKey.PublicKey);
        if (status == PinCheckStatus.Mismatch)
            throw new CryptographicException("v3 Identity Public Key のTOFU fingerprintが一致しません。");
        return status;
    }

    public static async Task RotateV3ServerUserSecretAsync(
        this CistaNasApiClient client, V3ClientLoginResult login,
        CancellationToken ct = default)
    {
        byte[] unlockKey = login.ServerUnlockKey.ToArray();
        try
        {
            using var response = await client._http.PostAsJsonAsync(
                "/api/v1/v3/crypto/rotate-server-secret",
                new V3RotateServerSecretApiRequest(unlockKey), JsonOpts, ct);
            response.EnsureSuccessStatusCode();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(unlockKey);
        }
    }

    public static async Task<V3ClientFileState> CreateV3FileAsync(
        this CistaNasApiClient client, V3ClientVolumeState volume,
        string sessionId, string fileId, string fileName, long fileLength,
        int fileKeyGeneration = 1, CancellationToken ct = default)
    {
        ValidateGuidId(fileId, nameof(fileId));
        byte[] clientFileDek = ClientKeyEnvelope.GenerateClientFileDek();
        V3KeyEnvelope wrapped = ClientKeyEnvelope.WrapClientFileDek(
            volume.E2eeVolumeKey, clientFileDek, volume.InstanceId, volume.UserId,
            volume.VolumeId, fileId, volume.E2eeKeyEpoch, fileKeyGeneration);
        try
        {
            var request = new V3CreateFileApiRequest(fileId, fileName, fileLength,
                wrapped, fileKeyGeneration, fileKeyGeneration);
            using var httpRequest = new HttpRequestMessage(HttpMethod.Post,
                $"/api/v1/v3/volumes/{Uri.EscapeDataString(volume.VolumeId)}/files")
            {
                Content = JsonContent.Create(request, options: JsonOpts),
            };
            httpRequest.Headers.Add("X-CistaNAS-V3-Session", sessionId);
            using var response = await client._http.SendAsync(httpRequest, ct);
            response.EnsureSuccessStatusCode();
            return new V3ClientFileState(volume, fileId, fileName, fileLength,
                fileKeyGeneration, clientFileDek);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(clientFileDek);
            throw;
        }
    }

    public static async Task<V3ClientFileState> OpenV3FileAsync(
        this CistaNasApiClient client, V3ClientVolumeState volume, string sessionId,
        string fileId, CancellationToken ct = default)
    {
        ValidateGuidId(fileId, nameof(fileId));
        using var request = new HttpRequestMessage(HttpMethod.Get,
            $"/api/v1/v3/volumes/{Uri.EscapeDataString(volume.VolumeId)}/files/{Uri.EscapeDataString(fileId)}");
        request.Headers.Add("X-CistaNAS-V3-Session", sessionId);
        using var response = await client._http.SendAsync(request, ct);
        response.EnsureSuccessStatusCode();
        var info = await response.Content.ReadFromJsonAsync<V3FileInfoResponse>(JsonOpts, ct)
            ?? throw new InvalidDataException("v3 ファイル情報が空です。");
        if (info.ClientFileKeyGeneration != info.ServerFileKeyGeneration)
            throw new InvalidDataException("v3 ファイル鍵世代が一致しません。");
        byte[] clientFileDek = ClientKeyEnvelope.UnwrapClientFileDek(
            info.WrappedClientFileDEK, volume.E2eeVolumeKey, volume.InstanceId,
            volume.UserId, volume.VolumeId, info.FileId, volume.E2eeKeyEpoch,
            info.ClientFileKeyGeneration);
        try
        {
            return new V3ClientFileState(volume, info.FileId, info.FileName,
                info.FileLength, info.ClientFileKeyGeneration, clientFileDek);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(clientFileDek);
            throw;
        }
    }

    public static async Task<IReadOnlyList<V3FileInfoResponse>> ListV3FilesAsync(
        this CistaNasApiClient client, V3ClientVolumeState volume, string sessionId,
        CancellationToken ct = default)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get,
            $"/api/v1/v3/volumes/{Uri.EscapeDataString(volume.VolumeId)}/files");
        request.Headers.Add("X-CistaNAS-V3-Session", sessionId);
        using var response = await client._http.SendAsync(request, ct);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<List<V3FileInfoResponse>>(JsonOpts, ct)
            ?? throw new InvalidDataException("v3 ファイル一覧応答が空です。");
    }

    public static async Task DeleteV3FileAsync(
        this CistaNasApiClient client, V3ClientFileState file, string sessionId,
        CancellationToken ct = default)
    {
        using var request = new HttpRequestMessage(HttpMethod.Delete,
            $"/api/v1/v3/volumes/{Uri.EscapeDataString(file.Volume.VolumeId)}/files/{Uri.EscapeDataString(file.FileId)}");
        request.Headers.Add("X-CistaNAS-V3-Session", sessionId);
        using var response = await client._http.SendAsync(request, ct);
        response.EnsureSuccessStatusCode();
    }

    public static byte[] EncryptV3InnerChunk(
        this V3ClientFileState file, int chunkIndex, int revision, ReadOnlySpan<byte> plaintext)
    {
        var context = new V3ChunkContext(file.Volume.InstanceId, file.Volume.VolumeId,
            file.FileId, file.FileName, file.FileLength, chunkIndex, revision,
            file.Volume.E2eeKeyEpoch, file.Volume.ServerKeyEpoch,
            file.FileKeyGeneration, plaintext.Length);
        return OuterChunkCrypto.EncryptInner(context, file.ClientFileDek, plaintext);
    }

    public static async Task UploadV3ChunkAsync(
        this CistaNasApiClient client, V3ClientFileState file, string sessionId,
        int chunkIndex, int revision, ReadOnlyMemory<byte> plaintext,
        CancellationToken ct = default)
    {
        byte[] inner = file.EncryptV3InnerChunk(chunkIndex, revision, plaintext.Span);
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Put,
                $"/api/v1/v3/volumes/{Uri.EscapeDataString(file.Volume.VolumeId)}/files/{Uri.EscapeDataString(file.FileId)}/chunks/{chunkIndex}")
            {
                Content = new ByteArrayContent(inner),
            };
            request.Headers.Add("X-CistaNAS-V3-Session", sessionId);
            using var response = await client._http.SendAsync(request, ct);
            response.EnsureSuccessStatusCode();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(inner);
        }
    }

    public static async Task<byte[]> DownloadV3ChunkAsync(
        this CistaNasApiClient client, V3ClientFileState file, string sessionId,
        int chunkIndex, CancellationToken ct = default)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get,
            $"/api/v1/v3/volumes/{Uri.EscapeDataString(file.Volume.VolumeId)}/files/{Uri.EscapeDataString(file.FileId)}/chunks/{chunkIndex}");
        request.Headers.Add("X-CistaNAS-V3-Session", sessionId);
        using var response = await client._http.SendAsync(request, ct);
        response.EnsureSuccessStatusCode();
        byte[] innerBytes = await response.Content.ReadAsByteArrayAsync(ct);
        try
        {
            var inner = OuterChunkCrypto.ParseInner(innerBytes);
            // Verify the response against the requested file/chunk context below.
            try
            {
                if (!response.Headers.TryGetValues("X-CistaNAS-V3-Revision", out var revisionValues)
                    || !int.TryParse(revisionValues.FirstOrDefault(), out int revision)
                    || revision < 0)
                    throw new InvalidDataException("v3 チャンクの認証世代ヘッダーがありません。");
                V3ChunkContext expectedContext = new(
                    file.Volume.InstanceId, file.Volume.VolumeId, file.FileId,
                    file.FileName, file.FileLength, chunkIndex, revision,
                    file.Volume.E2eeKeyEpoch, file.Volume.ServerKeyEpoch,
                    file.FileKeyGeneration, ExpectedPayloadLength(file.FileLength, chunkIndex));
                if (!inner.Context.Equals(expectedContext))
                    throw new InvalidDataException("v3 チャンクの認証コンテキストが要求と一致しません。");
                return OuterChunkCrypto.DecryptClient(inner, file.ClientFileDek, inner.Context);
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

    public static void DisposeV3Volume(this V3ClientVolumeState volume) => volume.Dispose();

    private static void ValidateGuidId(string value, string name)
    {
        if (!Guid.TryParseExact(value, "N", out _))
            throw new ArgumentException("識別子は GUID の N 形式である必要があります。", name);
    }

    private static int ExpectedPayloadLength(long fileLength, int chunkIndex)
    {
        if (chunkIndex < 0) throw new ArgumentOutOfRangeException(nameof(chunkIndex));
        if (fileLength == 0 || (long)chunkIndex * V3Constants.StandardChunkSize >= fileLength)
            throw new ArgumentOutOfRangeException(nameof(chunkIndex), "v3 チャンク番号がファイル範囲外です。");
        long remaining = fileLength - (long)chunkIndex * V3Constants.StandardChunkSize;
        return (int)Math.Min(V3Constants.StandardChunkSize, remaining);
    }
}

public sealed class V3ClientLoginResult : IDisposable
{
    public V3CryptoParametersResponse Parameters { get; }
    public byte[] ClientUnlockKey { get; }
    public byte[] ServerUnlockKey { get; }

    public V3ClientLoginResult(V3CryptoParametersResponse parameters, byte[] clientUnlockKey, byte[] serverUnlockKey)
    {
        Parameters = parameters;
        ClientUnlockKey = clientUnlockKey;
        ServerUnlockKey = serverUnlockKey;
    }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(ClientUnlockKey);
        CryptographicOperations.ZeroMemory(ServerUnlockKey);
    }
}

public sealed record V3LoginResponse(string AccessToken, string TokenType, DateTimeOffset ExpiresAt);

public sealed record V3AuthenticationApiRequest(string Username, byte[] AuthenticationKey);

public sealed record V3CryptoParametersResponse(
    int CryptoFormatVersion, string InstanceId, string UserId, byte[] PasswordSalt,
    string KdfAlgorithm, int KdfVersion, int MemoryCostKiB, int TimeCost,
    int Parallelism, int OutputLength, int DerivationVersion);

public sealed record V3BootstrapResponse(
    int CryptoFormatVersion, string InstanceId, string UserId, string KdfAlgorithm,
    int KdfVersion, int MemoryCostKiB, int TimeCost, int Parallelism,
    int OutputLength, int DerivationVersion);

public sealed record V3InitializeApiRequest(
    byte[] AuthenticationKey, byte[] PasswordSalt, int MemoryCostKiB,
    int TimeCost, int Parallelism, int OutputLength, int DerivationVersion);

public sealed record V3ChangePasswordApiRequest(
    byte[] OldServerUnlockKey, byte[] NewAuthenticationKey, byte[] NewServerUnlockKey,
    byte[] NewPasswordSalt, int MemoryCostKiB, int TimeCost, int Parallelism,
    int OutputLength, int DerivationVersion,
    Dictionary<string, V3KeyEnvelope> NewWrappedE2eeKeys,
    List<V3EncryptedIdentityPrivateKeyRecord>? EncryptedIdentityPrivateKeys);

public sealed record V3RegisterIdentityApiRequest(
    List<V3IdentityPublicKeyRecord> PublicKeys,
    List<V3EncryptedIdentityPrivateKeyRecord> EncryptedPrivateKeys);

public sealed record V3AddMemberApiRequest(
    string TargetUserId, string SessionId, V3KeyEnvelope? WrappedE2eeVolumeKey,
    V3HybridE2eeVolumeKeyEnvelope? WrappedHybridE2eeVolumeKey,
    byte[] TargetServerUnlockKey);

public sealed record V3RotateServerSecretApiRequest(byte[] ServerUnlockKey);

public sealed record V3CreateVolumeApiRequest(
    string VolumeId, V3KeyEnvelope WrappedE2eeVolumeKey, byte[] ServerUnlockKey, bool SharedMode);

public sealed record V3VolumeInfoResponse(
    int CryptoFormatVersion, string InstanceId, string VolumeId,
    int E2eeKeyEpoch, int ServerKeyEpoch, int ChunkSize, bool SharedMode,
    V3KeyEnvelope? WrappedE2eeVolumeKey,
    V3HybridE2eeVolumeKeyEnvelope? WrappedHybridE2eeVolumeKey);

public sealed record V3UnlockApiRequest(string SessionId, byte[] ServerUnlockKey);

public sealed record V3CreateFileApiRequest(
    string FileId, string FileName, long FileLength, V3KeyEnvelope WrappedClientFileDEK,
    int ClientFileKeyGeneration, int ServerFileKeyGeneration);

public sealed record V3FileInfoResponse(
    int CryptoFormatVersion, string InstanceId, string VolumeId, string FileId,
    string FileName, long FileLength, int ClientFileKeyGeneration,
    int ServerFileKeyGeneration, V3KeyEnvelope WrappedClientFileDEK,
    int ChunkCount, int CommittedChunkCount, bool IsComplete);

public sealed record V3UnlockSessionInfo(
    string SessionId, string UserId, string VolumeId, int ServerKeyEpoch, DateTimeOffset ExpiresAt);

public sealed class V3ClientVolumeState : IDisposable
{
    public string InstanceId { get; }
    public string UserId { get; }
    public string VolumeId { get; }
    public int E2eeKeyEpoch { get; }
    public int ServerKeyEpoch { get; private set; }
    public bool UsesHybridE2eeWrap { get; }
    public byte[] E2eeVolumeKey { get; }
    public byte[] ServerUnlockKey { get; }

    public V3ClientVolumeState(string instanceId, string userId, string volumeId,
        int e2eeKeyEpoch, int serverKeyEpoch, byte[] e2eeVolumeKey, byte[] serverUnlockKey,
        bool usesHybridE2eeWrap = false)
    {
        InstanceId = instanceId;
        UserId = userId;
        VolumeId = volumeId;
        E2eeKeyEpoch = e2eeKeyEpoch;
        ServerKeyEpoch = serverKeyEpoch;
        UsesHybridE2eeWrap = usesHybridE2eeWrap;
        E2eeVolumeKey = e2eeVolumeKey;
        ServerUnlockKey = serverUnlockKey;
    }

    internal void UpdateServerKeyEpoch(int serverKeyEpoch)
    {
        if (serverKeyEpoch < 1) throw new ArgumentOutOfRangeException(nameof(serverKeyEpoch));
        ServerKeyEpoch = serverKeyEpoch;
    }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(E2eeVolumeKey);
        CryptographicOperations.ZeroMemory(ServerUnlockKey);
    }
}

public sealed class V3ClientFileState : IDisposable
{
    public V3ClientVolumeState Volume { get; }
    public string FileId { get; }
    public string FileName { get; }
    public long FileLength { get; }
    public int FileKeyGeneration { get; }
    public byte[] ClientFileDek { get; }

    public V3ClientFileState(V3ClientVolumeState volume, string fileId, string fileName,
        long fileLength, int fileKeyGeneration, byte[] clientFileDek)
    {
        Volume = volume;
        FileId = fileId;
        FileName = fileName;
        FileLength = fileLength;
        FileKeyGeneration = fileKeyGeneration;
        ClientFileDek = clientFileDek;
    }

    public void Dispose() => CryptographicOperations.ZeroMemory(ClientFileDek);
}

public sealed class V3ClientIdentityMaterial : IDisposable
{
    public V3HybridKemKeyPair KeyPair { get; }
    public V3IdentityPublicKeyRecord PublicRecord { get; }
    public V3EncryptedIdentityPrivateKeyRecord EncryptedPrivateRecord { get; }

    public V3ClientIdentityMaterial(
        V3HybridKemKeyPair keyPair, V3IdentityPublicKeyRecord publicRecord,
        V3EncryptedIdentityPrivateKeyRecord encryptedPrivateRecord)
    {
        KeyPair = keyPair;
        PublicRecord = publicRecord;
        EncryptedPrivateRecord = encryptedPrivateRecord;
    }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(KeyPair.PrivateKey.Sntrup761);
        CryptographicOperations.ZeroMemory(KeyPair.PrivateKey.FrodoKem1344Shake);
    }
}
