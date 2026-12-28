using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Services.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;
using Xunit;

namespace CistaNAS.StorageTests;

/// <summary>Real HTTPS client protocol, only against uniquely named disposable PG/Seaweed fixtures.</summary>
internal sealed class V8MixedStockProtocolQualification : IDisposable
{
    private readonly string _program, _root, _connection, _prefix, _legacyBucket, _v8Bucket, _owner, _login;
    private readonly Guid _deployment;
    private readonly string _runtime, _pfx, _pfxPassword, _certSha, _jwt;
#if CISTANAS_PG_BROWSER_QA
    private readonly string _spki;
#endif
    private readonly Uri _origin;
    private string? _seedJwt;
    private byte[]? _recipientSeed;
    private const string Recipient = "qa-snapshot-recipient", RecipientLogin = "synthetic-PG-recipient9!",
        RecipientCommunication = "synthetic-old-v7-recipient-communication";
    private readonly string _legacyPassword = "synthetic-old-v7-volume-pass";
    private readonly byte[] _legacyMaster = E2eeCrypto.GenerateMasterKey();
    private readonly byte[] _first = Enumerable.Range(0, 1048576 + 37).Select(i => (byte)(i * 13 + 11)).ToArray();
    private byte[]? _firstUpdated;
    private readonly byte[] _second = Enumerable.Range(0, 65537).Select(i => (byte)(i * 23 + 9)).ToArray();
    private const string GroupName = "qa-old-v7-mixed", VolumeName = "group__" + GroupName;
    private string? _firstId, _secondId;
    internal Guid NewVolume { get; } = Guid.NewGuid();
    internal Guid? BrowserVolume { get; private set; }
    internal byte[] NewV8Bytes { get; } = Enumerable.Range(0, 1048576 + 41).Select(i => (byte)(i * 29 + 3)).ToArray();
    internal const string NewV8Name = "mixed-signed-v8.bin";

    internal V8MixedStockProtocolQualification(string program, string root, AppDbContext db,
        Guid deployment, string prefix, string legacyBucket, string v8Bucket, string owner, string login)
    {
        _program = program; _root = root; _deployment = deployment; _prefix = prefix;
        _legacyBucket = legacyBucket; _v8Bucket = v8Bucket; _owner = owner; _login = login;
        _connection = db.Database.GetConnectionString()!;
        Assert.StartsWith("qa-mixed-v7-", legacyBucket); Assert.StartsWith("qa-mixed-v8-", v8Bucket);
        Assert.True(Path.IsPathFullyQualified(program) && File.Exists(program));
        Assert.Equal("127.0.0.1", new Npgsql.NpgsqlConnectionStringBuilder(_connection).Host);
        Assert.StartsWith("backup_mixed", new Npgsql.NpgsqlConnectionStringBuilder(_connection).Database);
        // The exact pre-upgrade URL, trust, storage and JWT issuer remain the
        // same when the original V7 server is restarted in mixed mode.
        _runtime = Directory.CreateDirectory(Path.Combine(root, "mixed-existing-https")).FullName;
        _pfx = Path.Combine(_runtime, "fixture.pfx");
        _pfxPassword = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        _jwt = Convert.ToBase64String(RandomNumberGenerator.GetBytes(48));
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=127.0.0.1", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder(); san.AddIpAddress(System.Net.IPAddress.Loopback);
        req.CertificateExtensions.Add(san.Build());
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
        File.WriteAllBytes(_pfx, cert.Export(X509ContentType.Pfx, _pfxPassword));
        _certSha = cert.GetCertHashString(HashAlgorithmName.SHA256);
#if CISTANAS_PG_BROWSER_QA
        _spki = Convert.ToBase64String(SHA256.HashData(rsa.ExportSubjectPublicKeyInfo()));
#endif
        using var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        listener.Start();
        _origin = new Uri($"https://127.0.0.1:{((System.Net.IPEndPoint)listener.LocalEndpoint).Port}");
    }

    internal Task SeedExistingV7Async() => RunAsync(false, [], async (api, token, origin, trust, ct) =>
    {
        await api.CreateGroupAsync(GroupName);
        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] kek = E2eeCrypto.DeriveKek(_owner, _legacyPassword, salt, 600000);
        (byte[] Nonce, byte[] Ciphertext, byte[] Tag) wrap;
        try { wrap = E2eeCrypto.WrapMasterKey(_legacyMaster, kek); }
        finally { CryptographicOperations.ZeroMemory(kek); }
        var volume = await api.CreateV7GroupVolumeAsync(GroupName, wrap.Nonce, wrap.Ciphertext, wrap.Tag,
            salt, KdfInfo.LegacyPbkdf2(600000), ct: ct);
        Assert.Equal(VolumeName, volume.Name);
        Assert.True(volume.RequiresV7GroupTransport && volume.UsesChaCha20Chunks);
        await api.MountV7GroupAsync(GroupName, ct);
        _firstId = await WriteLegacyAsync(api, "old-before-v8.bin", _first, ct);
        await VerifyLegacyAsync(api, _firstId, "old-before-v8.bin", _first, ct);
        _seedJwt = token;
        using (var receiverHttp = new HttpClient(trust()) { BaseAddress = origin })
        {
            var receiver = new CistaNasApiClient(receiverHttp);
            receiver.SetToken(await receiver.LoginAsync(Recipient, RecipientLogin, ct));
            var setup = Assert.IsType<EcdhIdentitySetupInfo>(await receiver.GetIdentitySetupAsync());
            Assert.Equal(V7IdentityKey.Algorithm, setup.Algorithm);
            var identity = V7IdentityKey.DeriveKeyPair(Recipient, RecipientCommunication, setup.IdentitySalt,
                new KdfSpec(setup.Kdf.Algorithm, setup.Kdf.Iterations, setup.Kdf.MemoryKiB, setup.Kdf.Parallelism, setup.Kdf.TimeCost));
            _recipientSeed = identity.PrivateSeed;
            Assert.Null(setup.PublicKey);
            await receiver.SetMyPublicKeyAsync(identity.PublicKey);
            await api.AddGroupMemberAsync(GroupName, Recipient);
            byte[] publicKey = Convert.FromBase64String((await api.GetPublicKeyAsync(Recipient))!);
            Assert.Equal(identity.PublicKey, publicKey);
            var share = E2eeCrypto.MlKemWrap(_legacyMaster, publicKey);
            await api.AddMlKemWrappedKeyAsync(VolumeName, Recipient, share.Nonce, share.Ciphertext, share.Tag, share.KemCiphertext);
        }
        await VerifyRecipientAsync(origin, trust, _first, ct);
        Console.WriteLine("V8_MIXED_EXISTING_V7_ORDINARY_HTTPS_SEEDED");
    });

    internal Task VerifyMixedAsync(IReadOnlyList<V8QuiescedLocalPair.VolumeCut> cuts,
        V8SlotSignerPin pin, V8IdentityEnrollment enrollment, byte[] volumePassword, byte[] phrase)
        => RunAsync(true, cuts, async (api, token, origin, trust, ct) =>
    {
        api.SetToken(_seedJwt!);
        Assert.Contains(await api.ListVolumesAsync(ct), v => v.Name == VolumeName);
        api.SetToken(token);
        Assert.Contains(await api.ListVolumesAsync(ct), v => v.Name == VolumeName);
        await api.MountV7GroupAsync(GroupName, ct);
        var wrapped = await api.GetV7GroupE2eeKeyAsync(GroupName, ct);
        byte[] kek = E2eeCrypto.DeriveKek(_owner, _legacyPassword, wrapped.KdfSalt, wrapped.KdfIterations);
        byte[] oldKey;
        try { oldKey = E2eeCrypto.UnwrapMasterKey(wrapped.WrappedNonce, wrapped.WrappedCiphertext, wrapped.WrappedTag, kek); }
        finally { CryptographicOperations.ZeroMemory(kek); }
        try { Assert.Equal(_legacyMaster, oldKey); }
        finally { CryptographicOperations.ZeroMemory(oldKey); }
        await VerifyLegacyAsync(api, _firstId!, "old-before-v8.bin", _first, ct);
        using var v8 = new CistaNasV8SigningIdentityClient(origin, token, trust());
        var identity = Assert.IsType<V8OwnSigningIdentity>(await v8.GetOwnAsync(ct));
        Assert.True(v8.IsVerifiedMixedV8WriterSession && !v8.IsExclusiveV8VolumeHome
            && v8.CanCreateSignedOwnerVolume && v8.RequiresSignedOwnerVolumeProof);
        var session = v8.BindOwnerVolumes(identity, _deployment, pin);
        var draft = v8.PrepareSignedOwnerVolume(session, NewVolume, volumePassword, phrase);
        Assert.Equal(V8OwnerVolumeCreation.Created, await v8.CreateSignedOwnerVolumeAsync(session, draft, ct));
        var created = await v8.ConfirmCreatedSignedOwnerVolumeAsync(session, draft, ct);
        using var unlocked = V8OwnerPasswordBootstrap.Open(created.Scope, created.PasswordWrap, volumePassword);
        byte[] key = unlocked.Borrow().ToArray();
        try
        {
            using var firstSave = await v8.PrepareNormalOwnerStreamAsync(session, created, enrollment.Card,
                NewV8Name, NewV8Bytes.Length, null, null, 0, volumePassword, phrase, ct, ct);
            using var input = new MemoryStream(NewV8Bytes, writable: false);
            var saved = await firstSave.SaveAsync(input, ct);
            Assert.Equal(1, saved.ContentGeneration);
            // Interleave an ordinary V7 write on the exact same JWT, host and shared Identity.
            _secondId = await WriteLegacyAsync(api, "old-after-v8.bin", _second, ct);
            _firstUpdated = _first.ToArray();
            _firstUpdated[12345] ^= 0x77;
            await ReplaceLegacyFirstChunkAsync(api, _firstId!, _firstUpdated, ct);
            await VerifyLegacyAsync(api, _firstId!, "old-before-v8.bin", _firstUpdated, ct);
            await VerifyLegacyAsync(api, _secondId, "old-after-v8.bin", _second, ct);
            var listing = Assert.IsType<V8VerifiedNamespace>(await v8.ListVerifiedOwnerNamespaceAsync(session,
                enrollment.Card, NewVolume, 1, key, ct, 1, ct));
            var entry = Assert.Single(listing.Entries, x => x.RelativePath == NewV8Name);
            using var reader = await v8.OpenVerifiedOwnerPinnedFileAsync(session, saved, entry.VerifiedMetadata!, key, ct, ct);
            byte[] read = new byte[NewV8Bytes.Length];
            int offset = 0;
            while (offset < read.Length)
            {
                int count = await reader.ReadAsync(offset, read.AsMemory(offset), ct);
                Assert.InRange(count, 1, read.Length - offset); offset += count;
            }
            Assert.Equal(NewV8Bytes, read);
        }
        finally { CryptographicOperations.ZeroMemory(key); }
        // Both protocols remain readable after issuing a separate ordinary login.
        string secondToken = await api.LoginAsync(_owner, _login, ct);
        api.SetToken(secondToken);
        using var secondV8 = new CistaNasV8SigningIdentityClient(origin, secondToken, trust());
        var secondIdentity = Assert.IsType<V8OwnSigningIdentity>(await secondV8.GetOwnAsync(ct));
        var secondSession = secondV8.BindOwnerVolumes(secondIdentity, _deployment, pin);
        var secondVolume = Assert.IsType<V8OwnOwnerVolume>(await secondV8.ReadOwnOwnerVolumeAsync(secondSession, NewVolume, ct));
        Assert.Equal(V8OwnerVolumeCreationVerification.WrapDigest(created.PasswordWrap),
            V8OwnerVolumeCreationVerification.WrapDigest(secondVolume.PasswordWrap));
        Assert.Contains(await api.ListVolumesAsync(ct), v => v.Name == VolumeName);
        await api.MountV7GroupAsync(GroupName, ct);
        await VerifyLegacyAsync(api, _firstId!, "old-before-v8.bin", _firstUpdated!, ct);
        await VerifyLegacyAsync(api, _secondId!, "old-after-v8.bin", _second, ct);
        await VerifyRecipientAsync(origin, trust, _firstUpdated!, ct);
        Console.WriteLine("V8_MIXED_SAME_ORIGIN_OLD_JWT V7_RECIPIENT_RETAINED");
        Console.WriteLine("V8_MIXED_SAME_HTTPS_JWT V7_EXISTING_AND_NEW_V8_SIGNED_READ_WRITE RELOGIN");
#if CISTANAS_PG_BROWSER_QA
        BrowserVolume = await V8MixedStockBrowserQualification.RunAsync(origin, _spki, _deployment,
            enrollment.Card, _login, volumePassword, phrase, VolumeName, ct);
#endif
    });

    private async Task VerifyRecipientAsync(Uri origin, Func<HttpClientHandler> trust, byte[] expected, CancellationToken ct)
    {
        using var http = new HttpClient(trust()) { BaseAddress = origin };
        var receiver = new CistaNasApiClient(http);
        receiver.SetToken(await receiver.LoginAsync(Recipient, RecipientLogin, ct));
        Assert.Contains(await receiver.ListVolumesAsync(ct), v => v.Name == VolumeName);
        await receiver.MountV7GroupAsync(GroupName, ct);
        var wrapped = await receiver.GetV7GroupE2eeKeyAsync(GroupName, ct);
        byte[] receiverKey = E2eeCrypto.MlKemUnwrap(wrapped.WrappedNonce, wrapped.WrappedCiphertext, wrapped.WrappedTag,
            Assert.IsType<byte[]>(wrapped.KemCiphertext), _recipientSeed!);
        try { Assert.Equal(_legacyMaster, receiverKey); }
        finally { CryptographicOperations.ZeroMemory(receiverKey); }
        await VerifyLegacyAsync(receiver, _firstId!, "old-before-v8.bin", expected, ct);
    }

    private async Task<string> WriteLegacyAsync(CistaNasApiClient api, string name, byte[] data, CancellationToken ct)
    {
        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] key = E2eeCrypto.DeriveFileKey(_legacyMaster, salt);
        const int chunkSize = 1048576;
        var chunks = new List<byte[]>();
        try
        {
            for (int offset = 0; offset < data.Length; offset += chunkSize)
                chunks.Add(E2eeCrypto.EncryptChunk(data.AsSpan(offset, Math.Min(chunkSize, data.Length - offset)).ToArray(),
                    key, chunks.Count, salt, chunks.Count == 0, algorithm: E2eeCrypto.ChunkAlgorithm(true)));
        }
        finally { CryptographicOperations.ZeroMemory(key); }
        var (id, lease) = await api.CreateFileAsync(VolumeName, E2eeCrypto.EncryptFilename(name, _legacyMaster),
            chunks.Sum(x => (long)x.Length), chunks.Count);
        try
        {
            foreach (var (chunk, index) in chunks.Select((b, i) => (b, i)))
                await api.UploadChunkAsync(VolumeName, id, index, chunk, lease);
            var stage = await api.ListEntriesAsync(VolumeName, ct);
            await api.FinalizeFileAsync(VolumeName, id, chunks.Sum(x => (long)x.Length), lease, chunks.Count, stage.Revision);
            return id;
        }
        finally { await api.ReleaseWriteLeaseAsync(VolumeName, id, lease); }
    }

    private async Task ReplaceLegacyFirstChunkAsync(CistaNasApiClient api, string id, byte[] replacement, CancellationToken ct)
    {
        var before = Assert.Single((await api.ListEntriesAsync(VolumeName, ct)).Files, x => x.FileId == id);
        var old = await api.DownloadChunkAsync(VolumeName, id, 0, ct, contentGeneration: before.ContentGeneration);
        byte[] salt = old.Data.AsSpan(0, 16).ToArray(), key = E2eeCrypto.DeriveFileKey(_legacyMaster, salt);
        byte[] changed;
        try { changed = E2eeCrypto.EncryptChunk(replacement.AsSpan(0, 1048576).ToArray(), key, 0, salt, true,
            checked(old.Revision + 1), E2eeCrypto.ChunkAlgorithm(true)); }
        finally { CryptographicOperations.ZeroMemory(key); }
        Assert.Equal(old.Data.Length, changed.Length);
        string lease = await api.AcquireWriteLeaseAsync(VolumeName, id);
        try
        {
            await api.UploadChunkAsync(VolumeName, id, 0, changed, lease, replace: true, revision: old.Revision + 1);
            var stage = await api.ListEntriesAsync(VolumeName, ct);
            await api.FinalizeFileAsync(VolumeName, id, before.EncryptedLength, lease, before.ChunkCount, stage.Revision,
                expectedContentGeneration: before.ContentGeneration);
            var after = Assert.Single((await api.ListEntriesAsync(VolumeName, ct)).Files, x => x.FileId == id);
            Assert.True(after.ContentGeneration > before.ContentGeneration);
        }
        finally { await api.ReleaseWriteLeaseAsync(VolumeName, id, lease); }
    }

    private async Task VerifyLegacyAsync(CistaNasApiClient api, string id, string name, byte[] expected, CancellationToken ct)
    {
        var entry = Assert.Single((await api.ListEntriesAsync(VolumeName, ct)).Files, x => x.FileId == id);
        Assert.Equal(name, E2eeCrypto.DecryptFilename(entry.EncryptedName, _legacyMaster));
        await using var output = new MemoryStream();
        byte[]? salt = null, key = null;
        try
        {
            for (int i = 0; i < entry.ChunkCount; i++)
            {
                var chunk = await api.DownloadChunkAsync(VolumeName, id, i, ct, contentGeneration: entry.ContentGeneration);
                if (i == 0) { salt = chunk.Data.AsSpan(0, 16).ToArray(); key = E2eeCrypto.DeriveFileKey(_legacyMaster, salt); }
                byte[] plain = E2eeCrypto.DecryptChunk(chunk.Data, key!, i, salt!, chunk.Revision, E2eeCrypto.ChunkAlgorithm(true));
                await output.WriteAsync(plain, ct); CryptographicOperations.ZeroMemory(plain);
            }
            Assert.Equal(expected, output.ToArray());
        }
        finally { if (key is not null) CryptographicOperations.ZeroMemory(key); }
    }

    internal async Task VerifyRetainedLegacyAsync(IStorageProvider copy, AppDbContext restored)
    {
        Assert.True(await restored.Groups.AsNoTracking().AnyAsync(g => g.GroupName == GroupName && g.OwnerUser == _owner
            && g.Members.Any(m => m.Username == Recipient)));
        var header = Assert.IsType<CistaNAS.Web.Volume.VolumeHeader>(await new VolumeMetadataStore(copy).LoadAsync(VolumeName));
        Assert.True(header.RequiresV7GroupTransport);
        var wrap = header.UserKeys[Recipient];
        byte[] recipientKey = E2eeCrypto.MlKemUnwrap(wrap.WrappedMasterKey.Nonce, wrap.WrappedMasterKey.Ciphertext,
            wrap.WrappedMasterKey.Tag, Assert.IsType<byte[]>(wrap.KemCiphertext), _recipientSeed!);
        try { Assert.Equal(_legacyMaster, recipientKey); }
        finally { CryptographicOperations.ZeroMemory(recipientKey); }
        byte[] data = Assert.IsType<byte[]>(await copy.ReadAsync(VolumeName + "/catalog-e2ee.json"));
        var catalog = Assert.IsType<CistaNAS.Web.Models.E2eeCatalog>(JsonSerializer.Deserialize<CistaNAS.Web.Models.E2eeCatalog>(data,
            new JsonSerializerOptions { PropertyNameCaseInsensitive = true }));
        foreach (var (id, expected, name) in new[] { (_firstId!, _firstUpdated!, "old-before-v8.bin"), (_secondId!, _second, "old-after-v8.bin") })
        {
            var entry = catalog.Files[id]; Assert.False(entry.UploadPending);
            Assert.Equal(name, E2eeCrypto.DecryptFilename(entry.EncryptedName, _legacyMaster));
            using var output = new MemoryStream();
            byte[]? salt = null, key = null;
            try
            {
                for (int i = 0; i < entry.ChunkCount; i++)
                {
                    string objectId = entry.ChunkObjectIds.Count > i && !string.IsNullOrEmpty(entry.ChunkObjectIds[i]) ? entry.ChunkObjectIds[i] : id;
                    byte[] chunk = Assert.IsType<byte[]>(await new S3ChunkStore(copy).ReadChunkAsync(VolumeName, objectId, i));
                    if (i == 0) { salt = chunk.AsSpan(0, 16).ToArray(); key = E2eeCrypto.DeriveFileKey(_legacyMaster, salt); }
                    byte[] plain = E2eeCrypto.DecryptChunk(chunk, key!, i, salt!, entry.ChunkRevisions.Count > i ? entry.ChunkRevisions[i] : 0,
                        E2eeCrypto.ChunkAlgorithm(true));
                    output.Write(plain); CryptographicOperations.ZeroMemory(plain);
                }
                Assert.Equal(expected, output.ToArray());
            }
            finally { if (key is not null) CryptographicOperations.ZeroMemory(key); }
        }
        Console.WriteLine("V8_MIXED_RETAINED_V7_FULL_SHA=" + Convert.ToHexString(SHA256.HashData(_firstUpdated!.Concat(_second).ToArray())));
    }

    private async Task RunAsync(bool mixed, IReadOnlyList<V8QuiescedLocalPair.VolumeCut> cuts,
        Func<CistaNasApiClient,string,Uri,Func<HttpClientHandler>,CancellationToken,Task> exercise)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(4));
        var ct = timeout.Token;
        string runtime = _runtime, pfx = _pfx, pfxPassword = _pfxPassword, sha = _certSha;
        var origin = _origin;
        int port = origin.Port;
        var spec = new ProcessStartInfo("dotnet") { UseShellExecute = false, RedirectStandardOutput = true,
            RedirectStandardError = true, WorkingDirectory = Path.GetDirectoryName(_program)! };
        if (OperatingSystem.IsWindows()) spec.CreateNewProcessGroup = true;
        spec.ArgumentList.Add(_program);
        var env = spec.Environment;
        env["ASPNETCORE_URLS"] = origin.GetLeftPart(UriPartial.Authority);
        env["AllowedHosts"] = "127.0.0.1";
        env["CistaNas__Network__SchemeMode"] = "https-redirect";
        env["CistaNas__DataRoot"] = runtime;
        env["CistaNas__Database__Provider"] = "postgresql";
        env["CistaNas__Database__ConnectionString"] = _connection;
        env["CistaNas__Database__CanonicalServerPasswordWrapsEnabled"] = "false";
        env["CistaNas__Storage__Provider"] = "s3";
        env["CistaNas__Storage__BucketOrContainer"] = _legacyBucket;
        env["CistaNas__Storage__RegionOrConnectionString"] = "us-east-1";
        env["CistaNas__Storage__EndpointOverride"] = Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_SEAWEED")!;
        env["CistaNas__Storage__PathPrefix"] = _prefix;
        env["CistaNas__Storage__EnableImmutableCreate"] = "true";
        env["AWS_ACCESS_KEY_ID"] = Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_SEAWEED_ACCESS")!;
        env["AWS_SECRET_ACCESS_KEY"] = Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_SEAWEED_SECRET")!;
        env.Remove("AWS_SESSION_TOKEN");
        env["CistaNas__Volume__ChunkStorage"] = "auto";
        env["CistaNas__Backup__Enabled"] = "false";
        env["CistaNas__Jwt__SigningKey"] = _jwt;
        env["CistaNas__V7__Enabled"] = "true";
        if (!mixed)
        {
            env["ASPNETCORE_Kestrel__Certificates__Default__Path"] = pfx;
            env["ASPNETCORE_Kestrel__Certificates__Default__Password"] = pfxPassword;
        }
        else
        {
#if CISTANAS_PG_BROWSER_QA
            env["ASPNETCORE_ENVIRONMENT"] = "Production";
            string browserRoot = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(_program)!, "..", "..", "..", "wwwroot"));
            Assert.True(File.Exists(Path.Combine(browserRoot, "index.html")));
            env["ASPNETCORE_WEBROOT"] = browserRoot;
#endif
            env["CistaNas__V8__DeploymentId"] = _deployment.ToString("D");
            const string mode = "CistaNas__V8__NormalPostgreSqlWriteServing__";
            foreach (string option in new[] {"Enabled","PreviousWritersStopped","CompatibleS3OptIn","ExistingVolumeControlPlaneEnabled",
                "DynamicSignedVolumeCreationEnabled","RequireSignedVolumeCreationProofs","PasswordVaultControlPlaneEnabled","MixedLegacy__Enabled"})
                env[mode + option] = "true";
            env[mode + "ListenAddress"] = "127.0.0.1";
            env[mode + "ListenPort"] = port.ToString(System.Globalization.CultureInfo.InvariantCulture);
            env[mode + "CertificatePath"] = pfx; env[mode + "CertificatePassword"] = pfxPassword;
            env[mode + "VerificationMaxCiphertextBytes"] = "68719476736";
            env[mode + "VerificationTimeoutSeconds"] = "120";
            env[mode + "MixedLegacy__V8BucketOrContainer"] = _v8Bucket;
            env[mode + "MixedLegacy__V8PathPrefix"] = _prefix;
            env[mode + "MixedLegacy__VerificationMaxBytes"] = "67108864";
            env[mode + "MixedLegacy__VerificationTimeoutSeconds"] = "120";
            string settings = Path.Combine(runtime, "cista-settings.json");
            if (File.Exists(settings))
                env[mode + "MixedLegacy__LegacySettingsSha256"] = Convert.ToHexString(SHA256.HashData(await File.ReadAllBytesAsync(settings, ct)));
            for (int i = 0; i < cuts.Count; i++)
            {
                var cut = cuts[i]; string p = mode + "Volumes__" + i + "__";
                env[p + "VolumeId"] = cut.Expected.VolumeId.ToString("D");
                env[p + "Epoch"] = cut.Expected.KeyEpoch.ToString(System.Globalization.CultureInfo.InvariantCulture);
                env[p + "OwnerId"] = cut.IndependentlyPinnedOwner.UserId;
                env[p + "OwnerFingerprint"] = cut.IndependentlyPinnedOwner.Fingerprint;
            }
        }
        using var host = new Process { StartInfo = spec, EnableRaisingEvents = true };
        var lines = new System.Collections.Concurrent.ConcurrentQueue<string>();
        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        void Observe(string? line)
        {
            if (line is null) return;
            lines.Enqueue(line);
            if (line.Contains("Now listening on: " + origin.GetLeftPart(UriPartial.Authority), StringComparison.Ordinal)) ready.TrySetResult();
        }
        host.OutputDataReceived += (_, e) => Observe(e.Data); host.ErrorDataReceived += (_, e) => Observe(e.Data);
        host.Exited += (_, _) => ready.TrySetException(new IOException("Mixed stock fixture exited before listening."));
        Assert.True(host.Start()); host.BeginOutputReadLine(); host.BeginErrorReadLine();
        try
        {
            await ready.Task.WaitAsync(ct);
            HttpClientHandler Trust() => new() { AllowAutoRedirect = false,
                ServerCertificateCustomValidationCallback = (_, c, _, _) => c is not null && c.GetCertHashString(HashAlgorithmName.SHA256) == sha };
            using var http = new HttpClient(Trust()) { BaseAddress = origin };
            var api = new CistaNasApiClient(http);
            string token = await api.LoginAsync(_owner, _login, ct);
            api.SetToken(token);
            await exercise(api, token, origin, Trust, ct);
            await V8SignedNamespaceRestoreTests.StopStockPgProcessAsync(host, ct);
            if (mixed) Assert.Contains(lines, x => x.Contains("V8_MIXED_HTTP_AND_LEGACY_WRITERS_DRAINED_ACTIVE_RETAINED", StringComparison.Ordinal));
        }
        finally
        {
            if (!host.HasExited) { host.Kill(entireProcessTree: true); await host.WaitForExitAsync(); }
        }
    }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(_legacyMaster);
        if (_recipientSeed is not null) CryptographicOperations.ZeroMemory(_recipientSeed);
    }
}
