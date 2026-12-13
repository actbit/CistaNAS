using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto;
using CistaNAS.Shared.Crypto.V4;

namespace CistaNAS.Client.Api;

/// <summary>v4 の password-only 導出・解錠 API。Password は HTTP に渡さない。</summary>
[Obsolete("CistaNAS v4 は非推奨です。既存データの互換読み書きにのみ使用し、新規利用には v5/v6 または v1 を使用してください。", false)]
public static class CistaNasApiClientV4
{
    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web);

    public static async Task<V4ClientLoginResult> LoginV4Async(
        this CistaNasApiClient client, string username, string password, CancellationToken ct = default)
    {
        using var parameterResponse = await client._http.GetAsync(
            $"/api/v1/v4/crypto/parameters/{Uri.EscapeDataString(username)}", ct);
        parameterResponse.EnsureSuccessStatusCode();
        var parameters = await parameterResponse.Content.ReadFromJsonAsync<V4CryptoParametersResponse>(JsonOpts, ct)
            ?? throw new InvalidDataException("v4 KDF パラメータが空です。");
        if (parameters.CryptoFormatVersion != V4Constants.CryptoFormatVersion)
            throw new InvalidDataException("サーバーが想定外のv4暗号形式を返しました。");
        var spec = new V4PasswordKdfSpec(parameters.KdfAlgorithm, parameters.KdfVersion,
            parameters.MemoryCostKiB, parameters.TimeCost, parameters.Parallelism,
            parameters.OutputLength, parameters.DerivationVersion, parameters.PasswordSalt);
        using var derived = DomainSeparatedKdf.DerivePasswordKeys(password, spec,
            parameters.InstanceId, parameters.UserId);
        byte[] authKey = derived.AuthenticationKey.ToArray();
        using var loginResponse = await client._http.PostAsJsonAsync(
            "/api/v1/v4/auth/login", new V4AuthenticationApiRequest(username, authKey), JsonOpts, ct);
        CryptographicOperations.ZeroMemory(authKey);
        loginResponse.EnsureSuccessStatusCode();
        var login = await loginResponse.Content.ReadFromJsonAsync<V4LoginResponse>(JsonOpts, ct)
            ?? throw new InvalidDataException("v4 ログイン応答が空です。");
        client.SetToken(login.AccessToken);
        return new V4ClientLoginResult(parameters, derived.ClientUnlockKey.ToArray(), derived.ServerUnlockKey.ToArray());
    }

    public static async Task<V4ClientLoginResult> InitializeV4CryptoAsync(
        this CistaNasApiClient client, string username, string password, int memoryCostKiB = 65536,
        int timeCost = 4, int parallelism = 4, CancellationToken ct = default)
    {
        using var bootstrapResponse = await client._http.GetAsync("/api/v1/v4/crypto/bootstrap", ct);
        bootstrapResponse.EnsureSuccessStatusCode();
        var bootstrap = await bootstrapResponse.Content.ReadFromJsonAsync<V4BootstrapResponse>(JsonOpts, ct)
            ?? throw new InvalidDataException("v4 bootstrap 応答が空です。");
        if (bootstrap.CryptoFormatVersion != V4Constants.CryptoFormatVersion)
            throw new InvalidDataException("サーバーが想定外のv4暗号形式を返しました。");
        var spec = new V4PasswordKdfSpec(bootstrap.KdfAlgorithm, bootstrap.KdfVersion,
            memoryCostKiB, timeCost, parallelism, bootstrap.OutputLength,
            bootstrap.DerivationVersion, RandomNumberGenerator.GetBytes(V4Constants.PasswordSaltSize));
        using var derived = DomainSeparatedKdf.DerivePasswordKeys(password, spec,
            bootstrap.InstanceId, bootstrap.UserId);
        byte[] authKey = derived.AuthenticationKey.ToArray();
        try
        {
            using var initializeResponse = await client._http.PostAsJsonAsync(
                "/api/v1/v4/crypto/initialize",
                new V4InitializeApiRequest(authKey, spec.PasswordSalt, spec.MemoryCostKiB,
                    spec.TimeCost, spec.Parallelism, spec.OutputLength, spec.DerivationVersion),
                JsonOpts, ct);
            initializeResponse.EnsureSuccessStatusCode();
            var parameters = await initializeResponse.Content.ReadFromJsonAsync<V4CryptoParametersResponse>(JsonOpts, ct)
                ?? throw new InvalidDataException("v4 初期化応答が空です。");
            return new V4ClientLoginResult(parameters,
                derived.ClientUnlockKey.ToArray(), derived.ServerUnlockKey.ToArray());
        }
        finally
        {
            CryptographicOperations.ZeroMemory(authKey);
        }
    }

    public static async Task<V4ClientVolumeState> CreateV4VolumeAsync(
        this CistaNasApiClient client, V4ClientLoginResult login,
        string volumeId, bool sharedMode = false, CancellationToken ct = default)
    {
        ValidateGuidId(volumeId, nameof(volumeId));
        byte[] e2eeVolumeKey = ClientKeyEnvelope.GenerateE2eeVolumeKey();
        V4KeyEnvelope wrappedE2ee = ClientKeyEnvelope.WrapE2eeVolumeKey(
            login.ClientUnlockKey, e2eeVolumeKey, login.Parameters.InstanceId,
            login.Parameters.UserId, volumeId, 1);
        byte[] serverUnlockKey = login.ServerUnlockKey.ToArray();
        try
        {
            var request = new V4CreateVolumeApiRequest(volumeId, wrappedE2ee, serverUnlockKey, sharedMode);
            using var response = await client._http.PostAsJsonAsync("/api/v1/v4/volumes", request, JsonOpts, ct);
            response.EnsureSuccessStatusCode();
            return new V4ClientVolumeState(login.Parameters.InstanceId, login.Parameters.UserId,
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

    public static async Task<V4UnlockSessionInfo> UnlockV4VolumeAsync(
        this CistaNasApiClient client, V4ClientVolumeState volume,
        string sessionId, CancellationToken ct = default)
    {
        byte[] serverUnlockKey = volume.ServerUnlockKey.ToArray();
        try
        {
            using var response = await client._http.PostAsJsonAsync(
                $"/api/v1/v4/volumes/{Uri.EscapeDataString(volume.VolumeId)}/unlock",
                new V4UnlockApiRequest(sessionId, serverUnlockKey), JsonOpts, ct);
            response.EnsureSuccessStatusCode();
            var result = await response.Content.ReadFromJsonAsync<V4UnlockSessionInfo>(JsonOpts, ct)
                ?? throw new InvalidDataException("v4 解錠応答が空です。");
            volume.UpdateServerKeyEpoch(result.ServerKeyEpoch);
            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(serverUnlockKey);
        }
    }

    public static async Task<V4ClientVolumeState> OpenV4VolumeAsync(
        this CistaNasApiClient client, V4ClientLoginResult login, string volumeId,
        CancellationToken ct = default)
    {
        ValidateGuidId(volumeId, nameof(volumeId));
        using var response = await client._http.GetAsync(
            $"/api/v1/v4/volumes/{Uri.EscapeDataString(volumeId)}", ct);
        response.EnsureSuccessStatusCode();
        var info = await response.Content.ReadFromJsonAsync<V4VolumeInfoResponse>(JsonOpts, ct)
            ?? throw new InvalidDataException("v4 ボリューム情報が空です。");
        if (info.WrappedE2eeVolumeKey is null)
            throw new InvalidOperationException("Shared v4 ボリュームにはIdentity Keyを使用する OpenV4SharedVolumeAsync を使用してください。");
        byte[] e2eeVolumeKey = ClientKeyEnvelope.UnwrapE2eeVolumeKey(
            info.WrappedE2eeVolumeKey, login.ClientUnlockKey, info.InstanceId,
            login.Parameters.UserId, info.VolumeId, info.E2eeKeyEpoch);
        try
        {
            return new V4ClientVolumeState(info.InstanceId, login.Parameters.UserId,
                info.VolumeId, info.E2eeKeyEpoch, info.ServerKeyEpoch,
                e2eeVolumeKey, login.ServerUnlockKey.ToArray());
        }
        catch
        {
            CryptographicOperations.ZeroMemory(e2eeVolumeKey);
            throw;
        }
    }

    public static async Task<V4ClientVolumeState> OpenV4SharedVolumeAsync(
        this CistaNasApiClient client, V4ClientLoginResult login, string volumeId,
        string identityKeyId, V4HybridKemPrivateKey identityPrivateKey,
        V4HybridKemPublicKey identityPublicKey, CancellationToken ct = default)
    {
        ValidateGuidId(volumeId, nameof(volumeId));
        using var response = await client._http.GetAsync(
            $"/api/v1/v4/volumes/{Uri.EscapeDataString(volumeId)}", ct);
        response.EnsureSuccessStatusCode();
        var info = await response.Content.ReadFromJsonAsync<V4VolumeInfoResponse>(JsonOpts, ct)
            ?? throw new InvalidDataException("v4 ボリューム情報が空です。");
        if (info.WrappedHybridE2eeVolumeKey is null)
            throw new InvalidDataException("v4 Shared のIdentity Keyラップが見つかりません。");
        byte[] e2eeVolumeKey = V4IdentityKeyService.UnwrapVolumeKey(
            identityPrivateKey, identityPublicKey, info.WrappedHybridE2eeVolumeKey,
            identityKeyId, info.InstanceId, login.Parameters.UserId,
            info.VolumeId, info.E2eeKeyEpoch);
        try
        {
            return new V4ClientVolumeState(info.InstanceId, login.Parameters.UserId,
                info.VolumeId, info.E2eeKeyEpoch, info.ServerKeyEpoch,
                e2eeVolumeKey, login.ServerUnlockKey.ToArray(), usesHybridE2eeWrap: true);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(e2eeVolumeKey);
            throw;
        }
    }

    public static async Task<V4ClientLoginResult> ChangeV4PasswordAsync(
        this CistaNasApiClient client, V4ClientLoginResult currentLogin,
        IReadOnlyCollection<V4ClientVolumeState> volumes, string newPassword,
        int memoryCostKiB = 65536, int timeCost = 4, int parallelism = 4,
        CancellationToken ct = default,
        IReadOnlyCollection<V4ClientIdentityMaterial>? identityKeys = null)
    {
        ArgumentNullException.ThrowIfNull(currentLogin);
        ArgumentNullException.ThrowIfNull(volumes);
        ArgumentException.ThrowIfNullOrEmpty(newPassword);
        var spec = new V4PasswordKdfSpec(
            V4Constants.PasswordKdfAlgorithm, V4Constants.Argon2Version,
            memoryCostKiB, timeCost, parallelism, V4Constants.KeySize,
            V4Constants.DerivationVersion, RandomNumberGenerator.GetBytes(V4Constants.PasswordSaltSize));
        using var derived = DomainSeparatedKdf.DerivePasswordKeys(newPassword, spec,
            currentLogin.Parameters.InstanceId, currentLogin.Parameters.UserId);
        var wrappedKeys = new Dictionary<string, V4KeyEnvelope>(StringComparer.Ordinal);
        foreach (V4ClientVolumeState volume in volumes)
        {
            if (!string.Equals(volume.UserId, currentLogin.Parameters.UserId, StringComparison.Ordinal)
                || !string.Equals(volume.InstanceId, currentLogin.Parameters.InstanceId, StringComparison.Ordinal))
                throw new InvalidDataException("v4 パスワード変更対象のボリューム識別子が一致しません。");
            if (volume.UsesHybridE2eeWrap) continue;
            wrappedKeys.Add(volume.VolumeId, ClientKeyEnvelope.WrapE2eeVolumeKey(
                derived.ClientUnlockKey, volume.E2eeVolumeKey, volume.InstanceId,
                volume.UserId, volume.VolumeId, volume.E2eeKeyEpoch));
        }

        List<V4EncryptedIdentityPrivateKeyRecord>? rewrappedIdentityKeys = identityKeys?
            .Select(identity => V4IdentityKeyService.ProtectPrivateKey(
                identity.PublicRecord.KeyId, identity.KeyPair.PrivateKey,
                derived.ClientUnlockKey, currentLogin.Parameters.InstanceId,
                currentLogin.Parameters.UserId, identity.PublicRecord.KeyGeneration))
            .ToList();

        byte[] newAuthenticationKey = derived.AuthenticationKey.ToArray();
        byte[] oldServerUnlockKey = currentLogin.ServerUnlockKey.ToArray();
        byte[] newServerUnlockKey = derived.ServerUnlockKey.ToArray();
        try
        {
            var request = new V4ChangePasswordApiRequest(
                oldServerUnlockKey, newAuthenticationKey, newServerUnlockKey,
                spec.PasswordSalt, spec.MemoryCostKiB, spec.TimeCost, spec.Parallelism,
                spec.OutputLength, spec.DerivationVersion, wrappedKeys, null);
            request = request with { EncryptedIdentityPrivateKeys = rewrappedIdentityKeys };
            using var response = await client._http.PostAsJsonAsync(
                "/api/v1/v4/crypto/change-password", request, JsonOpts, ct);
            response.EnsureSuccessStatusCode();
            var parameters = await response.Content.ReadFromJsonAsync<V4CryptoParametersResponse>(JsonOpts, ct)
                ?? throw new InvalidDataException("v4 パスワード変更応答が空です。");
            return new V4ClientLoginResult(parameters,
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

    public static V4ClientIdentityMaterial CreateV4IdentityKey(
        this V4ClientLoginResult login, string keyId, int keyGeneration = 1)
    {
        ArgumentNullException.ThrowIfNull(login);
        var pair = HybridKemProvider.GenerateKeyPair();
        var publicRecord = V4IdentityKeyService.BuildPublicRecord(keyId, pair.PublicKey, keyGeneration);
        var privateRecord = V4IdentityKeyService.ProtectPrivateKey(
            keyId, pair.PrivateKey, login.ClientUnlockKey,
            login.Parameters.InstanceId, login.Parameters.UserId, keyGeneration);
        return new V4ClientIdentityMaterial(pair, publicRecord, privateRecord);
    }

    public static async Task RegisterV4IdentityAsync(
        this CistaNasApiClient client, V4ClientIdentityMaterial identity,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(identity);
        var request = new V4RegisterIdentityApiRequest(
            [identity.PublicRecord], [identity.EncryptedPrivateRecord]);
        using var response = await client._http.PostAsJsonAsync(
            "/api/v1/v4/crypto/identity", request, JsonOpts, ct);
        response.EnsureSuccessStatusCode();
    }

    public static async Task<IReadOnlyList<V4IdentityPublicKeyRecord>> GetV4IdentityPublicKeysAsync(
        this CistaNasApiClient client, string userId, CancellationToken ct = default)
    {
        using var response = await client._http.GetAsync(
            $"/api/v1/v4/crypto/identity/{Uri.EscapeDataString(userId)}", ct);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<List<V4IdentityPublicKeyRecord>>(JsonOpts, ct)
            ?? throw new InvalidDataException("v4 Identity Public Key 応答が空です。");
    }

    public static async Task<V4HybridKemPrivateKey> RestoreV4IdentityPrivateKeyAsync(
        this CistaNasApiClient client, V4ClientLoginResult login, string keyId,
        CancellationToken ct = default)
    {
        using var response = await client._http.GetAsync(
            "/api/v1/v4/crypto/identity/private", ct);
        response.EnsureSuccessStatusCode();
        var records = await response.Content.ReadFromJsonAsync<List<V4EncryptedIdentityPrivateKeyRecord>>(JsonOpts, ct)
            ?? throw new InvalidDataException("v4 Identity Private Key 応答が空です。");
        var record = records.SingleOrDefault(item => string.Equals(item.KeyId, keyId, StringComparison.Ordinal))
            ?? throw new InvalidOperationException("指定されたv4 Identity Keyが見つかりません。");
        return V4IdentityKeyService.UnprotectPrivateKey(record, login.ClientUnlockKey,
            login.Parameters.InstanceId, login.Parameters.UserId, record.Envelope.KeyGeneration);
    }

    public static async Task AddV4MemberAsync(
        this CistaNasApiClient client, V4ClientVolumeState volume, string sessionId,
        string targetUserId, V4IdentityPublicKeyRecord targetPublicKey,
        byte[] targetServerUnlockKey, CancellationToken ct = default,
        TrustedPublicKeyPin? trustedPin = null)
    {
        ArgumentNullException.ThrowIfNull(targetPublicKey);
        PinCheckStatus pinStatus = CheckV4IdentityPublicKeyTrust(targetUserId, targetPublicKey, trustedPin);
        if (pinStatus == PinCheckStatus.FirstUse)
            throw new InvalidOperationException(
                "対象ユーザーのIdentity Public Keyは未確認です。外部確認後にTOFU pinを保存して再試行してください。");
        byte[] unlockKey = targetServerUnlockKey.ToArray();
        try
        {
            V4HybridKemPublicKey publicKey = HybridKemProvider.DeserializePublicKey(targetPublicKey.PublicKey);
            V4HybridE2eeVolumeKeyEnvelope wrapped = V4IdentityKeyService.WrapVolumeKey(
                publicKey, targetPublicKey.KeyId, volume.InstanceId, targetUserId,
                volume.VolumeId, volume.E2eeKeyEpoch, volume.E2eeVolumeKey);
            var request = new V4AddMemberApiRequest(
                targetUserId, sessionId, null, wrapped, unlockKey);
            using var response = await client._http.PostAsJsonAsync(
                $"/api/v1/v4/volumes/{Uri.EscapeDataString(volume.VolumeId)}/members",
                request, JsonOpts, ct);
            response.EnsureSuccessStatusCode();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(unlockKey);
        }
    }

    /// <summary>
    /// 既存の TOFU pinning 実装で v4 Identity Public Key を検証する。
    /// Mismatch は例外にして共有処理を開始させない。
    /// </summary>
    public static PinCheckStatus CheckV4IdentityPublicKeyTrust(
        string targetUserId, V4IdentityPublicKeyRecord publicKey, TrustedPublicKeyPin? trustedPin)
    {
        ArgumentException.ThrowIfNullOrEmpty(targetUserId);
        ArgumentNullException.ThrowIfNull(publicKey);
        if (publicKey.PublicKey.Length == 0)
            throw new InvalidDataException("v4 Identity Public Key が空です。");
        if (trustedPin is not null
            && !string.Equals(trustedPin.Username, targetUserId, StringComparison.Ordinal))
            throw new InvalidDataException("v4 TOFU pin の対象ユーザーが一致しません。");
        string fingerprint = Convert.ToHexString(SHA256.HashData(publicKey.PublicKey));
        if (!string.Equals(fingerprint, publicKey.FingerprintSha256, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("v4 Identity Public Key のfingerprintが不正です。");
        PinCheckStatus status = PublicKeyPinning.Check(trustedPin, publicKey.PublicKey);
        if (status == PinCheckStatus.Mismatch)
            throw new CryptographicException("v4 Identity Public Key のTOFU fingerprintが一致しません。");
        return status;
    }

    public static async Task RotateV4ServerUserSecretAsync(
        this CistaNasApiClient client, V4ClientLoginResult login,
        CancellationToken ct = default)
    {
        byte[] unlockKey = login.ServerUnlockKey.ToArray();
        try
        {
            using var response = await client._http.PostAsJsonAsync(
                "/api/v1/v4/crypto/rotate-server-secret",
                new V4RotateServerSecretApiRequest(unlockKey), JsonOpts, ct);
            response.EnsureSuccessStatusCode();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(unlockKey);
        }
    }

    public static async Task<V4ClientFileState> CreateV4FileAsync(
        this CistaNasApiClient client, V4ClientVolumeState volume,
        string sessionId, string fileId, string fileName, long fileLength,
        int fileKeyGeneration = 1, CancellationToken ct = default)
    {
        ValidateGuidId(fileId, nameof(fileId));
        byte[] clientFileDek = ClientKeyEnvelope.GenerateClientFileDek();
        V4KeyEnvelope wrapped = ClientKeyEnvelope.WrapClientFileDek(
            volume.E2eeVolumeKey, clientFileDek, volume.InstanceId, volume.UserId,
            volume.VolumeId, fileId, volume.E2eeKeyEpoch, fileKeyGeneration);
        try
        {
            var request = new V4CreateFileApiRequest(fileId, fileName, fileLength,
                wrapped, fileKeyGeneration, fileKeyGeneration);
            using var httpRequest = new HttpRequestMessage(HttpMethod.Post,
                $"/api/v1/v4/volumes/{Uri.EscapeDataString(volume.VolumeId)}/files")
            {
                Content = JsonContent.Create(request, options: JsonOpts),
            };
            httpRequest.Headers.Add("X-CistaNAS-V4-Session", sessionId);
            using var response = await client._http.SendAsync(httpRequest, ct);
            response.EnsureSuccessStatusCode();
            return new V4ClientFileState(volume, fileId, fileName, fileLength,
                fileKeyGeneration, clientFileDek);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(clientFileDek);
            throw;
        }
    }

    public static async Task<V4ClientFileState> OpenV4FileAsync(
        this CistaNasApiClient client, V4ClientVolumeState volume, string sessionId,
        string fileId, CancellationToken ct = default)
    {
        ValidateGuidId(fileId, nameof(fileId));
        using var request = new HttpRequestMessage(HttpMethod.Get,
            $"/api/v1/v4/volumes/{Uri.EscapeDataString(volume.VolumeId)}/files/{Uri.EscapeDataString(fileId)}");
        request.Headers.Add("X-CistaNAS-V4-Session", sessionId);
        using var response = await client._http.SendAsync(request, ct);
        response.EnsureSuccessStatusCode();
        var info = await response.Content.ReadFromJsonAsync<V4FileInfoResponse>(JsonOpts, ct)
            ?? throw new InvalidDataException("v4 ファイル情報が空です。");
        if (info.ClientFileKeyGeneration != info.ServerFileKeyGeneration)
            throw new InvalidDataException("v4 ファイル鍵世代が一致しません。");
        byte[] clientFileDek = ClientKeyEnvelope.UnwrapClientFileDek(
            info.WrappedClientFileDEK, volume.E2eeVolumeKey, volume.InstanceId,
            volume.UserId, volume.VolumeId, info.FileId, volume.E2eeKeyEpoch,
            info.ClientFileKeyGeneration);
        try
        {
            return new V4ClientFileState(volume, info.FileId, info.FileName,
                info.FileLength, info.ClientFileKeyGeneration, clientFileDek);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(clientFileDek);
            throw;
        }
    }

    public static async Task<IReadOnlyList<V4FileInfoResponse>> ListV4FilesAsync(
        this CistaNasApiClient client, V4ClientVolumeState volume, string sessionId,
        CancellationToken ct = default)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get,
            $"/api/v1/v4/volumes/{Uri.EscapeDataString(volume.VolumeId)}/files");
        request.Headers.Add("X-CistaNAS-V4-Session", sessionId);
        using var response = await client._http.SendAsync(request, ct);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<List<V4FileInfoResponse>>(JsonOpts, ct)
            ?? throw new InvalidDataException("v4 ファイル一覧応答が空です。");
    }

    public static async Task DeleteV4FileAsync(
        this CistaNasApiClient client, V4ClientFileState file, string sessionId,
        CancellationToken ct = default)
    {
        using var request = new HttpRequestMessage(HttpMethod.Delete,
            $"/api/v1/v4/volumes/{Uri.EscapeDataString(file.Volume.VolumeId)}/files/{Uri.EscapeDataString(file.FileId)}");
        request.Headers.Add("X-CistaNAS-V4-Session", sessionId);
        using var response = await client._http.SendAsync(request, ct);
        response.EnsureSuccessStatusCode();
    }

    public static byte[] EncryptV4InnerChunk(
        this V4ClientFileState file, int chunkIndex, int revision, ReadOnlySpan<byte> plaintext)
    {
        var context = new V4ChunkContext(file.Volume.InstanceId, file.Volume.VolumeId,
            file.FileId, file.FileName, file.FileLength, chunkIndex, revision,
            file.Volume.E2eeKeyEpoch, file.Volume.ServerKeyEpoch,
            file.FileKeyGeneration, plaintext.Length);
        return OuterChunkCrypto.EncryptInner(context, file.ClientFileDek, plaintext);
    }

    public static async Task UploadV4ChunkAsync(
        this CistaNasApiClient client, V4ClientFileState file, string sessionId,
        int chunkIndex, int revision, ReadOnlyMemory<byte> plaintext,
        CancellationToken ct = default)
    {
        byte[] inner = file.EncryptV4InnerChunk(chunkIndex, revision, plaintext.Span);
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Put,
                $"/api/v1/v4/volumes/{Uri.EscapeDataString(file.Volume.VolumeId)}/files/{Uri.EscapeDataString(file.FileId)}/chunks/{chunkIndex}")
            {
                Content = new ByteArrayContent(inner),
            };
            request.Headers.Add("X-CistaNAS-V4-Session", sessionId);
            using var response = await client._http.SendAsync(request, ct);
            response.EnsureSuccessStatusCode();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(inner);
        }
    }

    public static async Task<byte[]> DownloadV4ChunkAsync(
        this CistaNasApiClient client, V4ClientFileState file, string sessionId,
        int chunkIndex, CancellationToken ct = default)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get,
            $"/api/v1/v4/volumes/{Uri.EscapeDataString(file.Volume.VolumeId)}/files/{Uri.EscapeDataString(file.FileId)}/chunks/{chunkIndex}");
        request.Headers.Add("X-CistaNAS-V4-Session", sessionId);
        using var response = await client._http.SendAsync(request, ct);
        response.EnsureSuccessStatusCode();
        byte[] innerBytes = await response.Content.ReadAsByteArrayAsync(ct);
        try
        {
            var inner = OuterChunkCrypto.ParseInner(innerBytes);
            // Verify the response against the requested file/chunk context below.
            try
            {
                if (!response.Headers.TryGetValues("X-CistaNAS-V4-Revision", out var revisionValues)
                    || !int.TryParse(revisionValues.FirstOrDefault(), out int revision)
                    || revision < 0)
                    throw new InvalidDataException("v4 チャンクの認証世代ヘッダーがありません。");
                V4ChunkContext expectedContext = new(
                    file.Volume.InstanceId, file.Volume.VolumeId, file.FileId,
                    file.FileName, file.FileLength, chunkIndex, revision,
                    file.Volume.E2eeKeyEpoch, file.Volume.ServerKeyEpoch,
                    file.FileKeyGeneration, ExpectedPayloadLength(file.FileLength, chunkIndex));
                if (!inner.Context.Equals(expectedContext))
                    throw new InvalidDataException("v4 チャンクの認証コンテキストが要求と一致しません。");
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

    public static void DisposeV4Volume(this V4ClientVolumeState volume) => volume.Dispose();

    private static void ValidateGuidId(string value, string name)
    {
        if (!Guid.TryParseExact(value, "N", out _))
            throw new ArgumentException("識別子は GUID の N 形式である必要があります。", name);
    }

    private static int ExpectedPayloadLength(long fileLength, int chunkIndex)
    {
        if (chunkIndex < 0) throw new ArgumentOutOfRangeException(nameof(chunkIndex));
        if (fileLength == 0 || (long)chunkIndex * V4Constants.StandardChunkSize >= fileLength)
            throw new ArgumentOutOfRangeException(nameof(chunkIndex), "v4 チャンク番号がファイル範囲外です。");
        long remaining = fileLength - (long)chunkIndex * V4Constants.StandardChunkSize;
        return (int)Math.Min(V4Constants.StandardChunkSize, remaining);
    }
}

public sealed class V4ClientLoginResult : IDisposable
{
    public V4CryptoParametersResponse Parameters { get; }
    public byte[] ClientUnlockKey { get; }
    public byte[] ServerUnlockKey { get; }

    public V4ClientLoginResult(V4CryptoParametersResponse parameters, byte[] clientUnlockKey, byte[] serverUnlockKey)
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

public sealed record V4LoginResponse(string AccessToken, string TokenType, DateTimeOffset ExpiresAt);

public sealed record V4AuthenticationApiRequest(string Username, byte[] AuthenticationKey);

public sealed record V4CryptoParametersResponse(
    int CryptoFormatVersion, string InstanceId, string UserId, byte[] PasswordSalt,
    string KdfAlgorithm, int KdfVersion, int MemoryCostKiB, int TimeCost,
    int Parallelism, int OutputLength, int DerivationVersion);

public sealed record V4BootstrapResponse(
    int CryptoFormatVersion, string InstanceId, string UserId, string KdfAlgorithm,
    int KdfVersion, int MemoryCostKiB, int TimeCost, int Parallelism,
    int OutputLength, int DerivationVersion);

public sealed record V4InitializeApiRequest(
    byte[] AuthenticationKey, byte[] PasswordSalt, int MemoryCostKiB,
    int TimeCost, int Parallelism, int OutputLength, int DerivationVersion);

public sealed record V4ChangePasswordApiRequest(
    byte[] OldServerUnlockKey, byte[] NewAuthenticationKey, byte[] NewServerUnlockKey,
    byte[] NewPasswordSalt, int MemoryCostKiB, int TimeCost, int Parallelism,
    int OutputLength, int DerivationVersion,
    Dictionary<string, V4KeyEnvelope> NewWrappedE2eeKeys,
    List<V4EncryptedIdentityPrivateKeyRecord>? EncryptedIdentityPrivateKeys);

public sealed record V4RegisterIdentityApiRequest(
    List<V4IdentityPublicKeyRecord> PublicKeys,
    List<V4EncryptedIdentityPrivateKeyRecord> EncryptedPrivateKeys);

public sealed record V4AddMemberApiRequest(
    string TargetUserId, string SessionId, V4KeyEnvelope? WrappedE2eeVolumeKey,
    V4HybridE2eeVolumeKeyEnvelope? WrappedHybridE2eeVolumeKey,
    byte[] TargetServerUnlockKey);

public sealed record V4RotateServerSecretApiRequest(byte[] ServerUnlockKey);

public sealed record V4CreateVolumeApiRequest(
    string VolumeId, V4KeyEnvelope WrappedE2eeVolumeKey, byte[] ServerUnlockKey, bool SharedMode);

public sealed record V4VolumeInfoResponse(
    int CryptoFormatVersion, string InstanceId, string VolumeId,
    int E2eeKeyEpoch, int ServerKeyEpoch, int ChunkSize, bool SharedMode,
    V4KeyEnvelope? WrappedE2eeVolumeKey,
    V4HybridE2eeVolumeKeyEnvelope? WrappedHybridE2eeVolumeKey);

public sealed record V4UnlockApiRequest(string SessionId, byte[] ServerUnlockKey);

public sealed record V4CreateFileApiRequest(
    string FileId, string FileName, long FileLength, V4KeyEnvelope WrappedClientFileDEK,
    int ClientFileKeyGeneration, int ServerFileKeyGeneration);

public sealed record V4FileInfoResponse(
    int CryptoFormatVersion, string InstanceId, string VolumeId, string FileId,
    string FileName, long FileLength, int ClientFileKeyGeneration,
    int ServerFileKeyGeneration, V4KeyEnvelope WrappedClientFileDEK,
    int ChunkCount, int CommittedChunkCount, bool IsComplete);

public sealed record V4UnlockSessionInfo(
    string SessionId, string UserId, string VolumeId, int ServerKeyEpoch, DateTimeOffset ExpiresAt);

public sealed class V4ClientVolumeState : IDisposable
{
    public string InstanceId { get; }
    public string UserId { get; }
    public string VolumeId { get; }
    public int E2eeKeyEpoch { get; }
    public int ServerKeyEpoch { get; private set; }
    public bool UsesHybridE2eeWrap { get; }
    public byte[] E2eeVolumeKey { get; }
    public byte[] ServerUnlockKey { get; }

    public V4ClientVolumeState(string instanceId, string userId, string volumeId,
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

public sealed class V4ClientFileState : IDisposable
{
    public V4ClientVolumeState Volume { get; }
    public string FileId { get; }
    public string FileName { get; }
    public long FileLength { get; }
    public int FileKeyGeneration { get; }
    public byte[] ClientFileDek { get; }

    public V4ClientFileState(V4ClientVolumeState volume, string fileId, string fileName,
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

public sealed class V4ClientIdentityMaterial : IDisposable
{
    public V4HybridKemKeyPair KeyPair { get; }
    public V4IdentityPublicKeyRecord PublicRecord { get; }
    public V4EncryptedIdentityPrivateKeyRecord EncryptedPrivateRecord { get; }

    public V4ClientIdentityMaterial(
        V4HybridKemKeyPair keyPair, V4IdentityPublicKeyRecord publicRecord,
        V4EncryptedIdentityPrivateKeyRecord encryptedPrivateRecord)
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
