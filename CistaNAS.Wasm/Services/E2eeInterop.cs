using System.Text.Json;
using System.Security.Cryptography;
using CistaNAS.Shared.Crypto;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Client.Api;
using System.Text;
using Microsoft.JSInterop;
using Microsoft.AspNetCore.Components;

namespace CistaNAS.Wasm.Services;

/// <summary>
/// パスワードベース KDF のパラメータ（JS の normalizeKdf にそのまま渡す）。
/// Algorithm == "argon2id" は合成 KDF を意味する:
/// KEK = PBKDF2-SHA256( Argon2id(password, salt, TimeCost, MemoryKiB, Parallelism), salt, Iterations, 32 )
/// Algorithm == "argon2id-raw" は Argon2id 単独（PBKDF2 後段なし。Iterations 不使用）。
/// （Shared の KdfSpec・サーバー VolumeHeader.KdfParams と同じ wire format）
/// </summary>
public sealed record E2eeKdfOptions(string Algorithm, int Iterations, int MemoryKiB, int TimeCost, int Parallelism)
{
    public const string Argon2id = "argon2id";
    public const string Argon2idRaw = "argon2id-raw";
    public const string Pbkdf2Sha256 = "pbkdf2-sha256";

    /// <summary>サーバー設定に基づく新規作成用スペック（Argon2id + PBKDF2 合成）。</summary>
    public static E2eeKdfOptions NewArgon2id(int iterations, int memoryKiB, int timeCost, int parallelism) =>
        new(Argon2id, iterations, memoryKiB, timeCost, parallelism);

    /// <summary>サーバー設定に基づく新規作成用スペック（Argon2id 単独。PBKDF2 後段なし）。</summary>
    public static E2eeKdfOptions NewArgon2idRaw(int memoryKiB, int timeCost, int parallelism) =>
        new(Argon2idRaw, 0, memoryKiB, timeCost, parallelism);

    /// <summary>レガシー PBKDF2 単段（既存データの検証用）。</summary>
    public static E2eeKdfOptions LegacyPbkdf2(int iterations) => new(Pbkdf2Sha256, iterations, 0, 0, 0);
}

/// <summary>
/// Blazor から JavaScript の E2EE モジュールを呼び出すインタープロ。
/// JS 側で CryptoKey を Map にキャッシュし、文字列ハンドルで参照する。
/// </summary>
public sealed class E2eeInterop(IJSRuntime js) : IAsyncDisposable
{
    private IJSObjectReference? _module;
    private IJSObjectReference? _pinModule;
    private IJSObjectReference? _v8ImageModule;

    private async ValueTask<IJSObjectReference> GetModule()
    {
        _module ??= await js.InvokeAsync<IJSObjectReference>("import", "./js/e2ee.js");
        return _module;
    }

    // V8 owner unlock is scoped by the very same stable binding and strict
    // wire profile as native clients. Browser WebCrypto opens the AES-GCM
    // envelope; the disposable managed GroupKey can be consumed by V8's
    // shared signature/ChaCha verification. No handle or persistent cache.
    internal async Task<V8OwnerGroupKey> OpenV8OwnerGroupKeyAsync(V8OwnerBootstrapScope scope,
        V8OwnerPasswordWrap wrap, ReadOnlyMemory<byte> passphraseUtf8, CancellationToken ct)
    {
        string binding = V8OwnerPasswordBootstrap.GetBinding(scope);
        if (!V8OwnerPasswordBootstrap.HasSupportedWrap(wrap) || passphraseUtf8.Length is < 1 or > 1024)
            throw new CryptographicException("Invalid V8 owner password wrap or passphrase.");
        byte[] password = passphraseUtf8.ToArray();
        byte[]? key = null;
        try
        {
            _ = new UTF8Encoding(false, true).GetCharCount(password);
            ct.ThrowIfCancellationRequested();
            var mod = await GetModule();
            ct.ThrowIfCancellationRequested();
            key = await mod.InvokeAsync<byte[]>("openV8OwnerGroupKey", ct, binding,
                Convert.ToBase64String(wrap.Kdf.Salt), Convert.ToBase64String(wrap.WrappedMasterKey.Nonce),
                Convert.ToBase64String(wrap.WrappedMasterKey.Ciphertext), Convert.ToBase64String(wrap.WrappedMasterKey.Tag), password);
            ct.ThrowIfCancellationRequested();
            if (key is not { Length: 32 }) throw new CryptographicException("Invalid V8 GroupKey length.");
            var owned = new V8OwnerGroupKey(key);
            key = null;
            return owned;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(password);
            if (key is not null) CryptographicOperations.ZeroMemory(key);
        }
    }

    internal async Task<V8OwnerPasswordWrap> CreateV8OwnerPasswordWrapAsync(V8OwnerBootstrapScope scope,
        ReadOnlyMemory<byte> passphraseUtf8, CancellationToken ct)
    {
        string binding = V8OwnerPasswordBootstrap.GetBinding(scope);
        if (passphraseUtf8.Length is < 1 or > 1024) throw new CryptographicException("Invalid V8 owner passphrase.");
        byte[] password = passphraseUtf8.ToArray();
        try
        {
            _ = new UTF8Encoding(false, true).GetCharCount(password);
            ct.ThrowIfCancellationRequested();
            var mod = await GetModule();
            var envelope = await mod.InvokeAsync<JsonElement>("createV8OwnerPasswordWrap", ct, binding, password);
            ct.ThrowIfCancellationRequested();
            byte[] Read(string name) => Convert.FromBase64String(envelope.GetProperty(name).GetString() ?? throw new InvalidDataException());
            var wrap = new V8OwnerPasswordWrap("password", new("argon2id", 600000, 65536, 4, 4, Read("salt")),
                new("aes-256-gcm", Read("nonce"), Read("ciphertext"), Read("tag")));
            if (!V8OwnerPasswordBootstrap.HasSupportedWrap(wrap)) throw new CryptographicException("Invalid V8 owner wrap geometry.");
            return wrap;
        }
        finally { CryptographicOperations.ZeroMemory(password); }
    }

    internal async Task<byte[]> OpenV8ReceivedGroupKeyAsync(CistaNasV8SigningIdentityClient client,
        V8ReceiverSlotsSession login, CistaNasV8SigningIdentityClient.V8ReceivedKey received,
        ReadOnlyMemory<byte> slotPassphraseUtf8, CancellationToken ct)
    {
        if (!ReferenceEquals(received.Login, login) || slotPassphraseUtf8.Length is < 1 or > 1024)
            throw new CryptographicException("Invalid V8 recipient slot passphrase or login.");
        var policy = received.Slot.Policy; // attachment verified by the shared client
        if (policy.DerivationVersion != V8SlotIdentity.DerivationVersion || policy.DerivationSalt.Length != V8SlotIdentity.SaltSize)
            throw new CryptographicException("Unsupported V8 slot derivation.");
        byte[] password = slotPassphraseUtf8.ToArray();
        byte[]? baseKey = null;
        byte[]? group = null;
        try
        {
            _ = new UTF8Encoding(false, true).GetCharCount(password);
            ct.ThrowIfCancellationRequested();
            var mod = await GetModule();
            ct.ThrowIfCancellationRequested();
            baseKey = await mod.InvokeAsync<byte[]>("deriveV8SlotArgonBase", ct, password,
                Convert.ToBase64String(policy.DerivationSalt), policy.DerivationVersion);
            ct.ThrowIfCancellationRequested();
            group = client.OpenReceivedKeyFromArgonBase(login, received, baseKey);
            ct.ThrowIfCancellationRequested();
            byte[] result = group;
            group = null;
            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(password);
            if (baseKey is not null) CryptographicOperations.ZeroMemory(baseKey);
            if (group is not null) CryptographicOperations.ZeroMemory(group);
        }
    }

    internal Task<V8PreparedReceiverSlot> PrepareV8ReceiverSlotAsync(V8ReceiverSlotWorkspace workspace,
        IReadOnlyList<V8VerifiedSlotOwner> owners, int maxVolumes, ReadOnlyMemory<byte> slotPassphrase,
        ReadOnlyMemory<byte> communicationPassphrase, CancellationToken ct)
        => workspace.PrepareCreateWithArgonAsync(owners, maxVolumes, slotPassphrase, communicationPassphrase,
            async (password, salt, version, token) =>
            {
                token.ThrowIfCancellationRequested();
                var mod = await GetModule();
                token.ThrowIfCancellationRequested();
                return await mod.InvokeAsync<byte[]>("deriveV8SlotArgonBase", token, password,
                    Convert.ToBase64String(salt), version);
            }, ct);

    internal Task<V8PreparedReceiverSlotUpdate> PrepareV8ReceiverSlotUpdateAsync(V8ReceiverSlotWorkspace workspace,
        Guid slotId, int expectedGeneration, ReadOnlyMemory<byte> digest, IReadOnlyList<V8VerifiedSlotOwner> owners,
        int maxVolumes, ReadOnlyMemory<byte> communicationPassphrase, CancellationToken ct)
        => workspace.PrepareReviewedUnusedUpdateWithArgonAsync(slotId, expectedGeneration, digest, owners,
            maxVolumes, communicationPassphrase, async (password, salt, version, token) =>
            {
                token.ThrowIfCancellationRequested();
                var mod = await GetModule();
                token.ThrowIfCancellationRequested();
                return await mod.InvokeAsync<byte[]>("deriveV8SlotArgonBase", token, password,
                    Convert.ToBase64String(salt), version);
            }, ct);

    internal async Task<V8IdentityEnrollment> PrepareV8EnrollmentAsync(CistaNasV8SigningIdentityClient client,
        V8OwnSigningIdentity state, ReadOnlyMemory<byte> communicationPassphraseUtf8, CancellationToken ct, bool firstSetup = false)
    {
        if (communicationPassphraseUtf8.Length is < 1 or > 1024 || state.Enrollment is not null
            || !(firstSetup ? client.IsStandardLocalFirstSetupSession : client.CanWriteExistingVolumeControlPlane))
            throw new CryptographicException("Invalid V8 enrollment scope or passphrase.");
        byte[] password = communicationPassphraseUtf8.ToArray();
        byte[] salt = V8CommunicationIdentity.CreateSalt();
        byte[]? baseKey = null;
        try
        {
            _ = new UTF8Encoding(false, true).GetCharCount(password);
            ct.ThrowIfCancellationRequested();
            var mod = await GetModule();
            baseKey = await mod.InvokeAsync<byte[]>("deriveV8CommunicationArgonBase", ct, password,
                Convert.ToBase64String(salt), V8CommunicationIdentity.DerivationVersion);
            ct.ThrowIfCancellationRequested();
            return firstSetup ? client.PrepareStandardFirstSetupEnrollmentFromArgonBase(state, baseKey, salt)
                : client.PrepareEnrollmentFromArgonBase(state, baseKey, salt);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(password);
            if (baseKey is not null) CryptographicOperations.ZeroMemory(baseKey);
        }
    }

    internal async Task<V8CommunicationIdentity.ScopedSigner> CreateV8OwnerSignerAsync(
        V8OwnerVolumesSession login, ReadOnlyMemory<byte> communicationPassphraseUtf8, CancellationToken ct)
        => await CreateV8ScopedSignerAsync(login.DeploymentId, login.Pin, login.SigningSalt,
            login.SigningDerivationVersion, communicationPassphraseUtf8, ct);

    internal async Task<V8CommunicationIdentity.ScopedSigner> CreateV8ScopedSignerAsync(Guid deploymentId,
        V8SlotSignerPin pin, byte[] signingSalt, int derivationVersion,
        ReadOnlyMemory<byte> communicationPassphraseUtf8, CancellationToken ct)
    {
        if (communicationPassphraseUtf8.Length is < 1 or > 1024
            || derivationVersion != V8CommunicationIdentity.DerivationVersion)
            throw new CryptographicException("Invalid V8 communication identity passphrase or derivation.");
        byte[] password = communicationPassphraseUtf8.ToArray();
        byte[]? baseKey = null;
        V8CommunicationIdentity.ScopedSigner? signer = null;
        try
        {
            _ = new UTF8Encoding(false, true).GetCharCount(password);
            ct.ThrowIfCancellationRequested();
            var mod = await GetModule();
            ct.ThrowIfCancellationRequested();
            baseKey = await mod.InvokeAsync<byte[]>("deriveV8CommunicationArgonBase", ct, password,
                Convert.ToBase64String(signingSalt), derivationVersion);
            ct.ThrowIfCancellationRequested();
            signer = V8CommunicationIdentity.CreateScopedSignerFromArgonBase(baseKey, signingSalt,
                derivationVersion, deploymentId, pin);
            ct.ThrowIfCancellationRequested();
            var owned = signer;
            signer = null;
            return owned;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(password);
            if (baseKey is not null) CryptographicOperations.ZeroMemory(baseKey);
            signer?.Dispose();
        }
    }

    internal async Task<bool> DrawV8StillImageAsync(ElementReference canvas, byte[] bytes, V8BrowserImageGeometry geometry)
    {
        _v8ImageModule ??= await js.InvokeAsync<IJSObjectReference>("import", "./js/v8ImagePreview.js");
        // Do not end the await early on auth cancellation: the caller keeps the
        // decode reservation until the JS decoder has actually closed.
        return await _v8ImageModule.InvokeAsync<bool>("drawV8StillImage", canvas, bytes,
            geometry.MediaType, geometry.Width, geometry.Height, V8BrowserImageGeometry.MaxSide);
    }

    internal async Task ClearV8StillImageAsync(ElementReference canvas)
    {
        if (_v8ImageModule is not { } module) return;
        try { await module.InvokeVoidAsync("clearV8StillImage", canvas); }
        catch (Exception ex) when (ex is JSException or OperationCanceledException or InvalidOperationException)
        { /* detached canvas is no longer visible */ }
    }

    // ---- 鍵管理 ----

    /// <summary>レガシー PBKDF2 で KEK を導出する（既存呼び出し互換）。</summary>
    public Task<string> DeriveKek(string password, string saltBase64, int iterations, string? username = null)
        => DeriveKek(password, saltBase64, E2eeKdfOptions.LegacyPbkdf2(iterations), username);

    /// <summary>KDF スペックに応じて KEK を導出し、JS 側にキャッシュしてハンドルを返す。</summary>
    /// <param name="username">クロスプラットフォーム互換のため SHA256(username) をソルトに混入（KeyDerivation.DeriveKek と統一）。</param>
    public async Task<string> DeriveKek(string password, string saltBase64, E2eeKdfOptions kdf, string? username = null)
    {
        var mod = await GetModule();
        return await mod.InvokeAsync<string>("deriveKek", password, saltBase64, kdf, username as object);
    }

    /// <summary>マスターキーを JS 側で生成してハンドルを返す。</summary>
    public async Task<string> GenerateMasterKey()
    {
        var mod = await GetModule();
        return await mod.InvokeAsync<string>("generateMasterKey");
    }

    /// <summary>マスターキーを KEK でラップして { nonce, ciphertext, tag } を返す。</summary>
    public async Task<(string Nonce, string Ciphertext, string Tag)> WrapMasterKey(string masterKeyHandle, string kekHandle)
    {
        var mod = await GetModule();
        var result = await mod.InvokeAsync<JsonElement>("wrapMasterKey", masterKeyHandle, kekHandle);
        return (result.GetProperty("nonce").GetString()!,
                result.GetProperty("ciphertext").GetString()!,
                result.GetProperty("tag").GetString()!);
    }

    /// <summary>ラップ済みマスターキーをアンラップしてハンドルを返す。</summary>
    public async Task<string> UnwrapMasterKey(string nonce, string ciphertext, string tag, string kekHandle)
    {
        var mod = await GetModule();
        return await mod.InvokeAsync<string>("unwrapMasterKey", nonce, ciphertext, tag, kekHandle);
    }

    /// <summary>鍵を JS 側から削除。</summary>
    public async Task ClearKey(string handle)
    {
        var mod = await GetModule();
        await mod.InvokeVoidAsync("clearKey", handle);
    }

    /// <summary>全鍵を JS 側から削除。</summary>
    public async Task ClearAllKeys()
    {
        var mod = await GetModule();
        await mod.InvokeVoidAsync("clearAllKeys");
    }

    // ---- ファイル名暗号化 ----

    public async Task<string> EncryptFilename(string plainName, string masterKeyHandle)
    {
        var mod = await GetModule();
        return await mod.InvokeAsync<string>("encryptFilename", plainName, masterKeyHandle);
    }

    public async Task<string> DecryptFilename(string encBase64, string masterKeyHandle)
    {
        var mod = await GetModule();
        return await mod.InvokeAsync<string>("decryptFilename", encBase64, masterKeyHandle);
    }

    // ---- チャンク操作 ----

    public async Task<string> EncryptChunk(byte[] plainBytes, string masterKeyHandle, int chunkIndex, string fileSaltBase64, bool isFirstChunk, int revision = 0, bool useChaCha20 = false)
    {
        if (useChaCha20)
        {
            byte[] salt = Convert.FromBase64String(fileSaltBase64);
            byte[] key = await (await GetModule()).InvokeAsync<byte[]>("deriveChaChaFileKey", masterKeyHandle, fileSaltBase64);
            try
            {
                return Convert.ToBase64String(E2eeCrypto.EncryptChunk(plainBytes, key, chunkIndex, salt, isFirstChunk, revision, "chacha20-poly1305"));
            }
            finally { CryptographicOperations.ZeroMemory(key); }
        }
        var mod = await GetModule();
        string plainBase64 = Convert.ToBase64String(plainBytes);
        return await mod.InvokeAsync<string>("encryptChunk", plainBase64, masterKeyHandle, chunkIndex, fileSaltBase64, isFirstChunk, revision);
    }

    public async Task<byte[]> DecryptChunk(string encBase64, string masterKeyHandle, int chunkIndex, string fileSaltBase64, int revision = 0, bool useChaCha20 = false)
    {
        if (useChaCha20)
        {
            byte[] salt = Convert.FromBase64String(fileSaltBase64);
            byte[] key = await (await GetModule()).InvokeAsync<byte[]>("deriveChaChaFileKey", masterKeyHandle, fileSaltBase64);
            try
            {
                return E2eeCrypto.DecryptChunk(Convert.FromBase64String(encBase64), key, chunkIndex, salt, revision, "chacha20-poly1305");
            }
            finally { CryptographicOperations.ZeroMemory(key); }
        }
        var mod = await GetModule();
        string plainBase64 = await mod.InvokeAsync<string>("decryptChunk", encBase64, masterKeyHandle, chunkIndex, fileSaltBase64, revision);
        return Convert.FromBase64String(plainBase64);
    }

    // ---- ヘルパー ----

    public async Task<string> GenerateFileSalt()
    {
        var mod = await GetModule();
        return await mod.InvokeAsync<string>("generateFileSalt");
    }

    public async ValueTask DisposeAsync()
    {
        if (_module is not null)
        {
            await _module.DisposeAsync();
            _module = null;
        }
        if (_pinModule is not null)
        {
            await _pinModule.DisposeAsync();
            _pinModule = null;
        }
        if (_v8ImageModule is not null)
        {
            await _v8ImageModule.DisposeAsync();
            _v8ImageModule = null;
        }
    }

    // ---- 決定論的 ECDH identity 導出 ----

    /// <summary>
    /// E2EE パスワードから決定論的に ECDH identity 鍵ペアを導出する（C# EcdhIdentityKey と同一仕様）。
    /// 秘密鍵は non-extractable WebCrypto CryptoKey として JS 側メモリにのみ保持され、
    /// localStorage 等の永続化ストレージには一切書き込まない。
    /// </summary>
    public async Task<(string PublicKeyHandle, string PrivateKeyHandle, string PublicKeyBase64)> DeriveIdentityKeyPair(
        string username, string password, string identitySaltBase64, E2eeKdfOptions kdf)
    {
        var mod = await GetModule();
        var result = await mod.InvokeAsync<JsonElement>(
            "deriveIdentityKeyPair", username, password, identitySaltBase64, kdf);
        return (result.GetProperty("publicKeyHandle").GetString()!,
                result.GetProperty("privateKeyHandle").GetString()!,
                result.GetProperty("publicKeyBase64").GetString()!);
    }

    public async Task<string> ExportPublicKey(string publicKeyHandle)
    {
        var mod = await GetModule();
        return await mod.InvokeAsync<string>("exportPublicKey", publicKeyHandle);
    }

    // ---- 耐量子 KEM identity / wrapping ----

    public async Task<(string PublicKeyBase64, string PrivateSeedBase64)> DeriveMlKemIdentityKeyPair(
        string username, string password, string identitySaltBase64, E2eeKdfOptions kdf, string? algorithm)
    {
        // Reuse the browser's existing hash-wasm KDF path. Running the managed
        // Argon2id implementation inside WASM can exceed the UI test timeout.
        var mod = await GetModule();
        string kekBase64 = await mod.InvokeAsync<string>(
            "deriveRawKek", password, identitySaltBase64, kdf, username);
        byte[] kek = Convert.FromBase64String(kekBase64);
        try
        {
            var (publicKey, privateSeed) = algorithm == V7IdentityKey.Algorithm
                ? V7IdentityKey.DeriveKeyPairFromKek(username, Convert.FromBase64String(identitySaltBase64), kek)
                : MlKemIdentityKey.DeriveKeyPairFromKek(username, Convert.FromBase64String(identitySaltBase64), kek);
            try
            {
                return (Convert.ToBase64String(publicKey), Convert.ToBase64String(privateSeed));
            }
            finally { CryptographicOperations.ZeroMemory(privateSeed); }
        }
        finally { CryptographicOperations.ZeroMemory(kek); }
    }

    public async Task<string> MlKemUnwrap(string nonceBase64, string ciphertextBase64, string tagBase64,
        string kemCiphertextBase64, string privateSeedBase64)
    {
        byte[] nonce = Convert.FromBase64String(nonceBase64);
        byte[] ciphertext = Convert.FromBase64String(ciphertextBase64);
        byte[] tag = Convert.FromBase64String(tagBase64);
        byte[] kemCiphertext = Convert.FromBase64String(kemCiphertextBase64);
        byte[] privateSeed = Convert.FromBase64String(privateSeedBase64);
        try
        {
            byte[] masterKey = E2eeCrypto.MlKemUnwrap(nonce, ciphertext, tag, kemCiphertext, privateSeed);
            try { return await (await GetModule()).InvokeAsync<string>("importMasterKey", masterKey); }
            finally { CryptographicOperations.ZeroMemory(masterKey); }
        }
        finally { CryptographicOperations.ZeroMemory(privateSeed); }
    }

    public Task<(string KemCiphertext, string Nonce, string Ciphertext, string Tag)> MlKemWrap(
        string masterKeyHandle, string recipientPublicKeyBase64)
        => MlKemWrapFromRawAsync(masterKeyHandle, recipientPublicKeyBase64);

    private async Task<(string KemCiphertext, string Nonce, string Ciphertext, string Tag)> MlKemWrapFromRawAsync(
        string masterKeyHandle, string recipientPublicKeyBase64)
    {
        var mod = await GetModule();
        string rawBase64 = await mod.InvokeAsync<string>("exportRawKey", masterKeyHandle);
        byte[] masterKey = Convert.FromBase64String(rawBase64);
        try
        {
            var result = E2eeCrypto.MlKemWrap(masterKey, Convert.FromBase64String(recipientPublicKeyBase64));
            return (Convert.ToBase64String(result.KemCiphertext), Convert.ToBase64String(result.Nonce),
                Convert.ToBase64String(result.Ciphertext), Convert.ToBase64String(result.Tag));
        }
        finally { CryptographicOperations.ZeroMemory(masterKey); }
    }

    // ---- ECIES wrap/unwrap ----

    public async Task<(string EphemeralPublicKey, string Nonce, string Ciphertext, string Tag)>
        EcdhWrap(string masterKeyHandle, string recipientPublicKeyBase64)
    {
        var mod = await GetModule();
        var result = await mod.InvokeAsync<JsonElement>("ecdhWrap", masterKeyHandle, recipientPublicKeyBase64);
        return (
            result.GetProperty("ephemeralPublicKey").GetString()!,
            result.GetProperty("nonce").GetString()!,
            result.GetProperty("ciphertext").GetString()!,
            result.GetProperty("tag").GetString()!
        );
    }

    public async Task<string> EcdhUnwrap(
        string nonceBase64, string ciphertextBase64, string tagBase64,
        string ephemeralPublicKeyBase64, string privateKeyHandle)
    {
        var mod = await GetModule();
        return await mod.InvokeAsync<string>(
            "ecdhUnwrap", nonceBase64, ciphertextBase64, tagBase64,
            ephemeralPublicKeyBase64, privateKeyHandle);
    }

    // ---- Invitation key exchange ----

    public async Task<string> DeriveInvitationKey(string secretBase64)
    {
        var mod = await GetModule();
        return await mod.InvokeAsync<string>("deriveInvitationKey", secretBase64);
    }

    public async Task<(string Nonce, string Ciphertext)> EncryptForInvitation(
        string dataBase64, string invitationKeyHandle)
    {
        var mod = await GetModule();
        var result = await mod.InvokeAsync<JsonElement>(
            "encryptForInvitation", dataBase64, invitationKeyHandle);
        return (result.GetProperty("nonce").GetString()!,
                result.GetProperty("ciphertext").GetString()!);
    }

    public async Task<string> DecryptFromInvitation(
        string ciphertextBase64, string nonceBase64, string invitationKeyHandle)
    {
        var mod = await GetModule();
        return await mod.InvokeAsync<string>(
            "decryptFromInvitation", ciphertextBase64, nonceBase64, invitationKeyHandle);
    }

    // ---- crypto format v2: GroupKey / per-file DEK / AAD bind ----

    /// <summary>v2: GroupKey (32B) を CSPRNG 生成して base64 で返す。</summary>
    public async Task<string> GenerateGroupKeyV2()
    {
        var mod = await GetModule();
        return await mod.InvokeAsync<string>("generateGroupKeyV2");
    }

    /// <summary>v2: per-file DEK (32B) を CSPRNG 生成して base64 で返す。</summary>
    public async Task<string> GenerateFileKeyV2()
    {
        var mod = await GetModule();
        return await mod.InvokeAsync<string>("generateFileKeyV2");
    }

    /// <summary>
    /// v2: raw 鍵 (base64, 32B) を AES-GCM CryptoKey として JS 側に登録してハンドルを返す。
    /// 共有 v2 では GroupKey でファイル名も暗号化する（<see cref="EncryptFilename"/>/<see cref="DecryptFilename"/> に渡す）。
    /// </summary>
    public async Task<string> ImportKeyHandleFromB64(string keyBase64)
    {
        var mod = await GetModule();
        return await mod.InvokeAsync<string>("importKeyHandleFromB64", keyBase64);
    }

    /// <summary>v2: 公開鍵 (raw 65B, base64) の SHA-256 fingerprint（大文字 hex）を計算する。</summary>
    public async Task<string> ComputeFingerprint(string publicKeyBase64)
    {
        var mod = await GetModule();
        return await mod.InvokeAsync<string>("computeFingerprint", publicKeyBase64);
    }

    /// <summary>v2: GroupKey を recipient 公開鍵で ECIES-V2 ラップ（AAD に volumeId/keyEpoch/username を bind）。</summary>
    public async Task<(string EphemeralPublicKey, string Nonce, string Ciphertext, string Tag)> EcdhWrapGroupKey(
        string groupKeyBase64, string recipientPublicKeyBase64, string volumeId, int keyEpoch, string username)
    {
        var mod = await GetModule();
        var result = await mod.InvokeAsync<JsonElement>(
            "ecdhWrapGroupKey", groupKeyBase64, recipientPublicKeyBase64, volumeId, keyEpoch, username);
        return (
            result.GetProperty("ephemeralPublicKey").GetString()!,
            result.GetProperty("nonce").GetString()!,
            result.GetProperty("ciphertext").GetString()!,
            result.GetProperty("tag").GetString()!
        );
    }

    public Task<(string KemCiphertext, string Nonce, string Ciphertext, string Tag)> MlKemWrapGroupKey(
        string groupKeyBase64, string recipientPublicKeyBase64, string volumeId, int keyEpoch, string username)
    {
        var result = E2eeV2.MlKemWrapGroupKey(
            Convert.FromBase64String(groupKeyBase64), Convert.FromBase64String(recipientPublicKeyBase64),
            volumeId, keyEpoch, username);
        return Task.FromResult((Convert.ToBase64String(result.KemCiphertext), Convert.ToBase64String(result.Nonce),
            Convert.ToBase64String(result.Ciphertext), Convert.ToBase64String(result.Tag)));
    }

    public Task<string> MlKemUnwrapGroupKey(string nonceBase64, string ciphertextBase64, string tagBase64,
        string kemCiphertextBase64, string privateSeedBase64, string volumeId, int keyEpoch, string username)
    {
        byte[] privateSeed = Convert.FromBase64String(privateSeedBase64);
        try
        {
            byte[] groupKey = E2eeV2.MlKemUnwrapGroupKey(
                Convert.FromBase64String(nonceBase64), Convert.FromBase64String(ciphertextBase64),
                Convert.FromBase64String(tagBase64), Convert.FromBase64String(kemCiphertextBase64),
                privateSeed, volumeId, keyEpoch, username);
            try { return Task.FromResult(Convert.ToBase64String(groupKey)); }
            finally { CryptographicOperations.ZeroMemory(groupKey); }
        }
        finally { CryptographicOperations.ZeroMemory(privateSeed); }
    }

    /// <summary>v2: 自分の秘密鍵で ECIES-V2 アンラップして GroupKey (base64) を返す。</summary>
    public async Task<string> EcdhUnwrapGroupKey(
        string nonceBase64, string ciphertextBase64, string tagBase64,
        string ephemeralPublicKeyBase64, string privateKeyHandle, string volumeId, int keyEpoch, string username)
    {
        var mod = await GetModule();
        return await mod.InvokeAsync<string>(
            "ecdhUnwrapGroupKey", nonceBase64, ciphertextBase64, tagBase64,
            ephemeralPublicKeyBase64, privateKeyHandle, volumeId, keyEpoch, username);
    }

    /// <summary>v2: per-file DEK を GroupKey で AEAD ラップ（AAD に volumeId/fileId/keyEpoch を bind）。</summary>
    public async Task<(string Nonce, string Ciphertext, string Tag)> WrapFileKey(
        string fileKeyBase64, string groupKeyBase64, string volumeId, string fileId, int keyEpoch)
    {
        var mod = await GetModule();
        var result = await mod.InvokeAsync<JsonElement>(
            "wrapFileKey", fileKeyBase64, groupKeyBase64, volumeId, fileId, keyEpoch);
        return (
            result.GetProperty("nonce").GetString()!,
            result.GetProperty("ciphertext").GetString()!,
            result.GetProperty("tag").GetString()!
        );
    }

    /// <summary>v2: GroupKey で per-file DEK をアンラップして fileKey (base64) を返す。</summary>
    public async Task<string> UnwrapFileKey(
        string nonceBase64, string ciphertextBase64, string tagBase64,
        string groupKeyBase64, string volumeId, string fileId, int keyEpoch)
    {
        var mod = await GetModule();
        return await mod.InvokeAsync<string>(
            "unwrapFileKey", nonceBase64, ciphertextBase64, tagBase64,
            groupKeyBase64, volumeId, fileId, keyEpoch);
    }

    /// <summary>v2: per-file DEK でチャンクを暗号化（AAD に volumeId/fileId/chunkIndex/revision/keyEpoch を bind）。</summary>
    public async Task<string> EncryptChunkV2(
        byte[] plainBytes, string fileKeyBase64, int chunkIndex, int revision, int keyEpoch,
        string volumeId, string fileId, string fileSaltBase64, bool isFirstChunk, bool useChaCha20 = false)
    {
        if (useChaCha20)
        {
            byte[] salt = Convert.FromBase64String(fileSaltBase64);
            byte[] key = Convert.FromBase64String(fileKeyBase64);
            try
            {
                return Convert.ToBase64String(E2eeV2.EncryptChunk(plainBytes, key, new E2eeChunkContext(volumeId, fileId, chunkIndex, revision, keyEpoch),
                    isFirstChunk, salt, useChaCha20: true));
            }
            finally { CryptographicOperations.ZeroMemory(key); }
        }
        var mod = await GetModule();
        string plainBase64 = Convert.ToBase64String(plainBytes);
        return await mod.InvokeAsync<string>(
            "encryptChunkV2", plainBase64, fileKeyBase64, chunkIndex, revision, keyEpoch,
            volumeId, fileId, fileSaltBase64, isFirstChunk);
    }

    /// <summary>v2: per-file DEK でチャンクを復号。</summary>
    public async Task<byte[]> DecryptChunkV2(
        string encBase64, string fileKeyBase64, int chunkIndex, int revision, int keyEpoch,
        string volumeId, string fileId, string fileSaltBase64, bool useChaCha20 = false)
    {
        if (useChaCha20)
        {
            byte[] salt = Convert.FromBase64String(fileSaltBase64);
            byte[] key = Convert.FromBase64String(fileKeyBase64);
            try
            {
                return E2eeV2.DecryptChunk(Convert.FromBase64String(encBase64), key, new E2eeChunkContext(volumeId, fileId, chunkIndex, revision, keyEpoch),
                    salt, useChaCha20: true);
            }
            finally { CryptographicOperations.ZeroMemory(key); }
        }
        var mod = await GetModule();
        string plainBase64 = await mod.InvokeAsync<string>(
            "decryptChunkV2", encBase64, fileKeyBase64, chunkIndex, revision, keyEpoch,
            volumeId, fileId, fileSaltBase64);
        return Convert.FromBase64String(plainBase64);
    }

    // ---- 公開鍵 pin（TOFU trust anchor。IndexedDB に origin ローカル保存、サーバー送信なし）----

    /// <summary>pinStore.js モジュール（e2ee.js とは別）を遅延ロードする。</summary>
    private async ValueTask<IJSObjectReference> GetPinModule()
    {
        _pinModule ??= await js.InvokeAsync<IJSObjectReference>("import", "./js/pinStore.js");
        return _pinModule;
    }

    /// <summary>username の pin レコードを取得。未登録なら null。</summary>
    public async Task<PinRecord?> GetPinAsync(string username)
    {
        var mod = await GetPinModule();
        var result = await mod.InvokeAsync<JsonElement?>("getPin", username);
        if (result is null || result.Value.ValueKind != JsonValueKind.Object)
            return null;
        var r = result.Value;
        return new PinRecord(
            r.GetProperty("username").GetString()!,
            r.GetProperty("fingerprintSha256").GetString()!,
            r.TryGetProperty("createdAt", out var c) ? c.GetString() : null,
            r.TryGetProperty("updatedAt", out var u) ? u.GetString() : null);
    }

    /// <summary>pin を保存（既存レコードの createdAt は維持し updatedAt を更新）。</summary>
    public async Task PutPinAsync(string username, string fingerprintSha256)
    {
        var mod = await GetPinModule();
        await mod.InvokeVoidAsync("putPin", username, fingerprintSha256);
    }

    /// <summary>pin を削除（pin 更新フローの「現在の pin を破棄」用）。</summary>
    public async Task DeletePinAsync(string username)
    {
        var mod = await GetPinModule();
        await mod.InvokeVoidAsync("deletePin", username);
    }
}

/// <summary>IndexedDB に保存される公開鍵 pin レコード（pinStore.js と同じ形）。</summary>
public sealed record PinRecord(string Username, string FingerprintSha256, string? CreatedAt, string? UpdatedAt);
