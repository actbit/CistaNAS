using System.Diagnostics;
using System.Net.Http.Json;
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
#if CISTANAS_PG_NATIVE_QA
    private readonly byte[] _nativeCert;
#endif
#if CISTANAS_PG_NATIVE_QA || CISTANAS_PG_BROWSER_QA
    private readonly byte[] _nativeRoot;
#endif
    private readonly Uri _origin;
    private string? _seedJwt;
    private string? _ordinaryServerRecipientToken;
    private byte[]? _ordinaryServerOracle;
    private const string OrdinaryServerVolume = "qa-mixed-ordinary-server", OrdinaryServerFile = "preserved.bin",
        OrdinaryServerPassword = "synthetic-PG-server-volume9!";
    internal static bool OrdinaryServerAccessRequested => DefaultRiskRequested
        || Environment.GetEnvironmentVariable("CISTANAS_QA_PG_ORDINARY_SERVER_ACCESS") == "1";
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
    private readonly Dictionary<string, (byte[] Expected, string Name)> _legacyNativeFiles = [];
    internal Guid NewVolume { get; } = Guid.NewGuid();
    internal Guid? BrowserVolume { get; private set; }
    internal Guid? AndroidVolume { get; private set; }
    internal Guid? WindowsVolume { get; private set; }
    internal Guid? LinuxVolume { get; private set; }
    internal Guid? DenseLinuxVolume { get; private set; }
    internal Guid? RecoveryVolume { get; private set; }
    internal static bool CrossVolumeRequested => Environment.GetEnvironmentVariable("CISTANAS_QA_PG_RISK_CROSS_VOLUME") == "1";
    private readonly Guid[] crossVolumeIds = [Guid.NewGuid(), Guid.NewGuid()];
    private readonly V8PinnedReadScope?[] crossVolumeG1 = new V8PinnedReadScope?[2];
    private readonly V8PinnedReadScope?[] crossVolumeG2 = new V8PinnedReadScope?[2];
    internal int CrossVolumeCount => CrossVolumeRequested ? crossVolumeIds.Length : 0;
    private const string CrossVolumeName = "same-name-separate-volume.bin";
    internal static byte[] CrossVolumeOracle(int index, int generation)
    {
        byte[] bytes = Enumerable.Range(0, 2 * 1048576 + 1)
            .Select(i => unchecked((byte)(i * 37 + (i >> 11) * 19 + index * 43 + 7))).ToArray();
        if (generation == 2) bytes[index == 0 ? 12345 : 1048576 + 77] ^= 0xff;
        return bytes;
    }
    internal Guid? ChangedCapVolume { get; private set; }
    internal static bool ChangedCapRequested => Environment.GetEnvironmentVariable("CISTANAS_QA_PG_RISK_CHANGED_CAP") == "1";
    private readonly Dictionary<int, (V8PinnedReadScope G1, V8PinnedReadScope G2, V8PinnedReadScope G3, Guid G2Save)> _changedCap = [];

    internal static bool AuthRiskRequested => Environment.GetEnvironmentVariable("CISTANAS_QA_PG_RISK_AUTHORIZATION") == "1";
    internal static bool MalformedRiskRequested => Environment.GetEnvironmentVariable("CISTANAS_QA_PG_RISK_MALFORMED") == "1";
    private V8FileDekContext? _malformedTarget;
    private string? _malformedDbSha;
    private Guid _malformedG1Save;
    internal static bool InterruptionRiskRequested => Environment.GetEnvironmentVariable("CISTANAS_QA_PG_RISK_INTERRUPTION") == "1";
    internal static bool ConcurrentReadRiskRequested => Environment.GetEnvironmentVariable("CISTANAS_QA_PG_RISK_CONCURRENT_READ") == "1";
    internal static bool OrdinalRiskRequested => Environment.GetEnvironmentVariable("CISTANAS_QA_PG_RISK_ORDINALS") == "1";
    internal static bool DbDiskFullRequested => Environment.GetEnvironmentVariable("CISTANAS_QA_PG_RISK_DB_DISK_FULL") == "1";
    internal static bool DbReadOnlyRequested => Environment.GetEnvironmentVariable("CISTANAS_QA_PG_RISK_DB_READ_ONLY") == "1";
    internal static bool S3KeyCollisionRequested => Environment.GetEnvironmentVariable("CISTANAS_QA_PG_RISK_S3_KEY_COLLISION") == "1";
    internal static bool S3DelayRequested => Environment.GetEnvironmentVariable("CISTANAS_QA_PG_RISK_S3_DELAY") == "1";
    internal static bool StockS3FaultRequested => Environment.GetEnvironmentVariable("CISTANAS_QA_PG_RISK_STOCK_S3") == "1";
    internal static bool S3CapacityRequested => Environment.GetEnvironmentVariable("CISTANAS_QA_PG_RISK_S3_CAPACITY") == "1";
    internal static bool S3InitialCapacityRequested => S3CapacityRequested
        && Environment.GetEnvironmentVariable("CISTANAS_QA_PG_RISK_S3_CAPACITY_INITIAL") == "1";
    internal static bool ReplayRiskRequested => DbDiskFullRequested || S3DelayRequested || S3KeyCollisionRequested || S3CapacityRequested || DbReadOnlyRequested || StockS3FaultRequested || OrdinalRiskRequested || ConcurrentReadRiskRequested || InterruptionRiskRequested || Environment.GetEnvironmentVariable("CISTANAS_QA_PG_RISK_REPLAY") == "1";
    private Guid _replayG2Save;
    internal static bool DbDisconnectRequested => Environment.GetEnvironmentVariable("CISTANAS_QA_PG_RISK_DB_DISCONNECT") == "1";
    internal static bool DbPostCommitRequested => Environment.GetEnvironmentVariable("CISTANAS_QA_PG_RISK_DB_POSTCOMMIT") == "1";
    internal static bool CommitCrashRequested => DbPostCommitRequested || DbDisconnectRequested || Environment.GetEnvironmentVariable("CISTANAS_QA_PG_RISK_COMMIT_CRASH") == "1";
    internal static bool TokenExpiryRequested => Environment.GetEnvironmentVariable("CISTANAS_QA_PG_RISK_TOKEN_EXPIRY") == "1";
    internal static bool NamedInitialRecoveryRequested => Environment.GetEnvironmentVariable("CISTANAS_QA_PG_NAMED_INITIAL_RECOVERY") == "1";
    internal const string RecoveryFileName = "abandoned-before-body.bin";
    internal static byte[] RecoveryBytes => Enumerable.Range(0, 4133).Select(i => (byte)(i * 31 + 17)).ToArray();
    internal byte[] NewV8Bytes { get; } = Enumerable.Range(0, 1048576 + 41).Select(i => (byte)(i * 29 + 3)).ToArray();
    internal const string NewV8Name = "mixed-signed-v8.bin";
    internal static bool ExpandedRootBoundaryRequested => Environment.GetEnvironmentVariable("CISTANAS_QA_PG_RISK_ROOT_128") == "1";
    internal static bool RootBoundaryRequested => ExpandedRootBoundaryRequested || Environment.GetEnvironmentVariable("CISTANAS_QA_PG_RISK_ROOT_BOUNDARY") == "1";
    internal static bool CapacityRaceRequested => Environment.GetEnvironmentVariable("CISTANAS_QA_PG_RISK_CAPACITY_RACE") == "1";
    private int? capacityRaceWinnerSeed;
    internal static int PracticalRoots
    {
        get
        {
#if CISTANAS_PG_BROWSER_QA || CISTANAS_PG_NATIVE_QA
            if (V8StockPgNativeGuiQualification.FourGibBoundaryRequested) return 4;
            // Eight size boundary files plus the existing sparse file in one
            // isolated native volume. No product setting or ordinary coverage changes.
            if (V8StockPgNativeGuiQualification.NativeFolderCreateRequested) return 3;
            if (V8StockPgNativeGuiQualification.NativeDeleteSaveRequested) return 4;
            if (V8StockPgNativeGuiQualification.NativeMoveSaveRequested) return 3;
            if (V8StockPgNativeGuiQualification.NativeOpenMoveRequested) return 3;
            if (V8StockPgNativeGuiQualification.NativeNoopOverflowRequested) return 3;
            if (V8StockPgNativeGuiQualification.NativeHandlesRequested) return 5;
            if (V8StockPgNativeGuiQualification.NativeTruncateRequested) return 6;
            if (V8StockPgNativeGuiQualification.NativeBoundaryRequested || V8StockPgNativeGuiQualification.NativeRandomRequested) return 9;
#endif
            if (RootBoundaryRequested) return ExpandedRootBoundaryRequested ? V8SequentialWriteLimits.MaxSupportedStreamedInitialRoots : 64;
            if (CapacityRaceRequested) return 3;
            return 8;
        }
    }
    internal static long PracticalMaxLength
    {
        get
        {
#if CISTANAS_PG_BROWSER_QA
            if (V8StockPgNativeGuiQualification.DenseLinuxRequested) return V8StockPgNativeGuiQualification.DenseLength;
#endif
            if (RootBoundaryRequested) return 18L * 1024 * 1024;
            return 32L * 1024 * 1024;
        }
    }
    private const int LargeLength = 17 * 1024 * 1024 + 37;
    private const string LargeName = "mixed-ordinary-large.bin";
    private string? practicalSha;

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
        X509Certificate2? nativeLeaf = null;
#if CISTANAS_PG_NATIVE_QA || CISTANAS_PG_BROWSER_QA
        byte[]? nativeRoot = null;
        bool useNativeCa = V8StockPgNativeGuiQualification.MixedLinuxRequested;
#if CISTANAS_PG_NATIVE_QA
        useNativeCa |= V8StockPgNativeAndroidQualification.MixedSparseRequested || V8StockPgNativeGuiQualification.MixedWindowsRequested;
#endif
        if (useNativeCa)
        {
            // The dedicated native fixture trusts only this ephemeral CA
            // and exact loopback leaf, never modifying device or OS trust.
            using var caRsa = RSA.Create(2048);
            var caRequest = new CertificateRequest("CN=CistaNAS mixed native fixture CA", caRsa,
                HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            caRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
            // Dedicated >2GiB qualification may run beyond the usual one-hour
            // ephemeral certificate. Only this isolated loopback test changes lifetime.
            TimeSpan leafLife = V8StockPgNativeGuiQualification.FourGibBoundaryRequested ? TimeSpan.FromHours(6)
                : V8StockPgNativeGuiQualification.TwoGibBoundaryRequested ? TimeSpan.FromHours(4) : TimeSpan.FromHours(1);
            using var ca = caRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-10), DateTimeOffset.UtcNow.Add(leafLife).AddHours(1));
            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
            using var issued = req.Create(ca, DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.Add(leafLife), RandomNumberGenerator.GetBytes(16));
            nativeLeaf = issued.CopyWithPrivateKey(rsa);
            nativeRoot = ca.RawData;
        }
#endif
        using var cert = nativeLeaf ?? req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
#if CISTANAS_PG_NATIVE_QA
        _nativeCert = cert.RawData;
#endif
#if CISTANAS_PG_NATIVE_QA || CISTANAS_PG_BROWSER_QA
        _nativeRoot = nativeRoot ?? cert.RawData;
#endif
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
        V8SlotSignerPin pin, V8IdentityEnrollment enrollment, byte[] volumePassword, byte[] phrase,
        Func<V8FileDekContext, Guid, CancellationToken, Task>? activeBackupCheck = null)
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
        using var observed = new MixedWriterObserver(trust());
        using var v8 = new CistaNasV8SigningIdentityClient(origin, token, observed);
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
            if (MalformedRiskRequested)
                await VerifyMalformedHttpAsync(origin, trust, token, saved, firstSave.Operation, ct);
            if (AuthRiskRequested)
                await VerifyAuthHttpAsync(origin, trust, token, saved, firstSave.Operation, ct);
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
            await VerifyPracticalCapacityAsync(v8, session, created, enrollment, key, phrase, observed, ct, api, origin, trust, pin, activeBackupCheck);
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
        if (BoundaryQualificationRequested)
            await VerifyBoundaryQualificationAsync(api, origin, trust, pin, enrollment, volumePassword, phrase, ct);
        if (CrossVolumeRequested)
            await VerifyCrossVolumeAsync(api, origin, trust, pin, enrollment, volumePassword, phrase, ct);
        if (ChangedCapRequested)
            await VerifyChangedCapAsync(secondV8, secondSession, enrollment, volumePassword, phrase, ct);
        if (NamedInitialRecoveryRequested)
        {
            Assert.True(Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true"
                && Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted");
            Guid recoveryVolume = Guid.NewGuid();
            var recoveryDraft = secondV8.PrepareSignedOwnerVolume(secondSession, recoveryVolume, volumePassword, phrase);
            Assert.Equal(V8OwnerVolumeCreation.Created, await secondV8.CreateSignedOwnerVolumeAsync(secondSession, recoveryDraft, ct));
            var recoveryCreated = await secondV8.ConfirmCreatedSignedOwnerVolumeAsync(secondSession, recoveryDraft, ct);
            Assert.Equal(recoveryVolume, recoveryCreated.Scope.VolumeId);
            RecoveryVolume = recoveryVolume;
        }
#if CISTANAS_PG_BROWSER_QA
        if (CrossVolumeRequested && Environment.GetEnvironmentVariable("CISTANAS_QA_PG_RISK_CROSS_VOLUME_NATIVE") == "1")
        {
            // The extra native qualification deliberately creates separate
            // login sessions on the same loopback IP. Let the stock 60s
            // auth limiter window expire before the ordinary browser
            // login/logout/re-login checks; do not raise or bypass its limit.
            await Task.Delay(TimeSpan.FromSeconds(61), ct);
            Console.WriteLine("V8_RISK_CROSS_VOLUME NATIVE_LOGINS_DRAINED_BEFORE_BROWSER");
        }
        BrowserVolume = await V8MixedStockBrowserQualification.RunAsync(origin, _spki, _deployment,
            enrollment.Card, _login, volumePassword, phrase, VolumeName, ct);
        if (V8StockPgNativeGuiQualification.MixedLinuxRequested)
        {
            Assert.True(Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true"
                && Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted");
            Guid linuxVolume = Guid.NewGuid();
            var linuxDraft = secondV8.PrepareSignedOwnerVolume(secondSession, linuxVolume, volumePassword, phrase);
            Assert.Equal(V8OwnerVolumeCreation.Created, await secondV8.CreateSignedOwnerVolumeAsync(secondSession, linuxDraft, ct));
            var linuxCreated = await secondV8.ConfirmCreatedSignedOwnerVolumeAsync(secondSession, linuxDraft, ct);
            Assert.Equal(linuxVolume, linuxCreated.Scope.VolumeId);
            LinuxVolume = linuxVolume;
            using var rootCert = X509CertificateLoader.LoadCertificate(_nativeRoot);
            string caPath = Path.Combine(_runtime, "fixture-native-mixed-linux-ca.pem");
            File.WriteAllText(caPath, rootCert.ExportCertificatePem());
            string project = Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_PROJECT")
                ?? throw new InvalidOperationException("Missing isolated Linux GUI fixture project.");
            await V8StockPgNativeGuiQualification.RunAsync(project, origin, caPath,
                _deployment, linuxVolume, pin, _login, phrase, volumePassword, ct, mixedLinux: true, legacyPassword: _legacyPassword);
            if (V8StockPgNativeGuiQualification.DenseLinuxRequested)
            {
                Assert.False(BoundaryQualificationRequested);
                Guid denseVolume = Guid.NewGuid();
                var denseDraft = secondV8.PrepareSignedOwnerVolume(secondSession, denseVolume, volumePassword, phrase);
                Assert.Equal(V8OwnerVolumeCreation.Created, await secondV8.CreateSignedOwnerVolumeAsync(secondSession, denseDraft, ct));
                var denseCreated = await secondV8.ConfirmCreatedSignedOwnerVolumeAsync(secondSession, denseDraft, ct);
                Assert.Equal(denseVolume, denseCreated.Scope.VolumeId);
                DenseLinuxVolume = denseVolume;
                await V8StockPgNativeGuiQualification.RunAsync(project, origin, caPath,
                    _deployment, denseVolume, pin, _login, phrase, volumePassword, ct, mixedLinux: true, dense: true);
            }
        }
#endif
#if CISTANAS_PG_NATIVE_QA
        if (V8StockPgNativeAndroidQualification.MixedSparseRequested)
        {
            // A distinct empty signed volume avoids exhausting the practical
            // eight-root capacity used by the ordinary mixed protocol proof.
            Guid androidVolume = Guid.NewGuid();
            var androidDraft = secondV8.PrepareSignedOwnerVolume(secondSession, androidVolume, volumePassword, phrase);
            Assert.Equal(V8OwnerVolumeCreation.Created, await secondV8.CreateSignedOwnerVolumeAsync(secondSession, androidDraft, ct));
            var androidCreated = await secondV8.ConfirmCreatedSignedOwnerVolumeAsync(secondSession, androidDraft, ct);
            Assert.Equal(androidVolume, androidCreated.Scope.VolumeId);
            AndroidVolume = androidVolume;
            await V8StockPgNativeAndroidQualification.RunAsync(origin, _nativeCert, _nativeRoot,
                _deployment, androidVolume, pin, _login, phrase, volumePassword, ct, mixed: true);
        }
        if (V8StockPgNativeGuiQualification.MixedWindowsRequested)
        {
            Assert.True(!V8StockPgNativeAndroidQualification.MixedSparseRequested);
            Assert.True(Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true"
                && Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted");
            Guid windowsVolume = Guid.NewGuid();
            var windowsDraft = secondV8.PrepareSignedOwnerVolume(secondSession, windowsVolume, volumePassword, phrase);
            Assert.Equal(V8OwnerVolumeCreation.Created, await secondV8.CreateSignedOwnerVolumeAsync(secondSession, windowsDraft, ct));
            var windowsCreated = await secondV8.ConfirmCreatedSignedOwnerVolumeAsync(secondSession, windowsDraft, ct);
            Assert.Equal(windowsVolume, windowsCreated.Scope.VolumeId);
            WindowsVolume = windowsVolume;
            using var rootCert = X509CertificateLoader.LoadCertificate(_nativeRoot);
            string caPath = Path.Combine(_runtime, "fixture-native-mixed-ca.pem");
            File.WriteAllText(caPath, rootCert.ExportCertificatePem());
            string project = Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_PROJECT")
                ?? throw new InvalidOperationException("Missing isolated Windows GUI fixture project.");
            await V8StockPgNativeGuiQualification.RunAsync(project, origin, caPath,
                _deployment, windowsVolume, pin, _login, phrase, volumePassword, ct, mixedWindows: true, legacyPassword: _legacyPassword);
        }
#endif
#if CISTANAS_PG_BROWSER_QA || CISTANAS_PG_NATIVE_QA
        if (V8StockPgNativeGuiQualification.LegacyNativeRequested)
        {
            using var legacyHttp = new HttpClient(trust()) { BaseAddress = origin };
            var legacy = new CistaNasApiClient(legacyHttp);
            legacy.SetToken(await legacy.LoginAsync(_owner, _login, ct));
            await legacy.MountV7GroupAsync(GroupName, ct);
            var listing = await legacy.ListEntriesAsync(VolumeName, ct);
            for (int i = 0; i < V8StockPgNativeGuiQualification.NativeBoundaryLengths.Length; i++)
            {
                string name = V8StockPgNativeGuiQualification.LegacyNativeName(i);
                var item = Assert.Single(listing.Files, e => E2eeCrypto.DecryptFilename(e.EncryptedName, _legacyMaster) == name);
                byte[] expected = V8StockPgNativeGuiQualification.NativeBoundaryOracle(i);
                Assert.True(_legacyNativeFiles.TryAdd(item.FileId, (expected, name)));
                Assert.Equal(E2eeCrypto.ComputeChunkCount(expected.Length, 1048576), item.ChunkCount);
                Assert.Equal(E2eeCrypto.ComputeEncryptedLength(expected.Length, 1048576), item.EncryptedLength);
                await VerifyLegacyAsync(legacy, item.FileId, name, expected, ct);
                Console.WriteLine($"V7_RISK_NATIVE_SIZE_HTTPS ID=R-{i + 1:D3} BYTES={expected.Length} SHA={Convert.ToHexString(SHA256.HashData(expected))}");
            }
        }
        if (V8StockPgNativeGuiQualification.NativeRandomRequested)
        {
            Guid id = LinuxVolume ?? WindowsVolume ?? throw new InvalidDataException("Native random volume absent.");
            if (V8StockPgNativeGuiQualification.NativeConcurrentRequested ||
                V8StockPgNativeGuiQualification.NativeMoveSaveRequested ||
                V8StockPgNativeGuiQualification.NativeDeleteSaveRequested)
            {
                // The real peer mounts above used multiple new sessions from
                // the same loopback IP. Respect the stock 60s login limiter
                // before the independent fresh login; never resend credentials
                // automatically after a rate-limit response.
                await Task.Delay(TimeSpan.FromSeconds(61), ct);
                Console.WriteLine("V8_RISK_NATIVE_MUTATION_LOGINS_DRAINED_BEFORE_FRESH_VERIFICATION");
            }
            string freshToken = await api.LoginAsync(_owner, _login, ct);
            using var fresh = new CistaNasV8SigningIdentityClient(origin, freshToken, trust());
            var freshIdentity = Assert.IsType<V8OwnSigningIdentity>(await fresh.GetOwnAsync(ct));
            var freshSession = fresh.BindOwnerVolumes(freshIdentity, _deployment, pin);
            var freshVolume = Assert.IsType<V8OwnOwnerVolume>(await fresh.ReadOwnOwnerVolumeAsync(freshSession, id, ct));
            using var freshUnlock = V8OwnerPasswordBootstrap.Open(freshVolume.Scope, freshVolume.PasswordWrap, volumePassword);
            byte[] group = freshUnlock.Borrow().ToArray();
            try
            {
                var listing = Assert.IsType<V8VerifiedNamespace>(await fresh.ListVerifiedOwnerNamespaceAsync(
                    freshSession, enrollment.Card, id, 1, group, ct, 0, ct));
                Assert.Equal(V8StockPgNativeGuiQualification.NativeRandomIds.Length + 1 +
                    (V8StockPgNativeGuiQualification.NativeFolderCreateRequested ? 1 : 0), listing.Entries.Count);
                if (V8StockPgNativeGuiQualification.NativeFolderCreateRequested)
                {
                    Assert.Contains(listing.Entries, e => e.RelativePath == "risk-parent-076-moved" && e.FileScope is null);
                    Assert.DoesNotContain(listing.Entries, e => e.RelativePath == "risk-parent-076" || e.RelativePath.EndsWith("/stale-child.bin", StringComparison.Ordinal));
                }
                if (V8StockPgNativeGuiQualification.NativeOpenMoveRequested)
                    Assert.DoesNotContain(listing.Entries, e => e.RelativePath == "risk-random-041.bin");
                if (V8StockPgNativeGuiQualification.NativeMoveSaveRequested)
                    Assert.DoesNotContain(listing.Entries, e => e.RelativePath == "risk-random-074.bin");
                foreach (int risk in V8StockPgNativeGuiQualification.NativeRandomIds)
                {
                    byte[] oracle = V8StockPgNativeGuiQualification.NativeRandomOracle(risk, 3);
                    var entry = Assert.Single(listing.Entries, e => e.RelativePath == V8StockPgNativeGuiQualification.NativeRandomName(risk));
                    var scope = Assert.IsType<V8PinnedReadScope>(entry.FileScope);
                    Assert.Equal(risk is 26 or 38 or 40 ? 2 : 3, scope.ContentGeneration);
                    using var reader = await fresh.OpenVerifiedOwnerPinnedFileAsync(freshSession, scope, entry.VerifiedMetadata!, group, ct, ct);
                    Assert.Equal(oracle.LongLength, reader.Length);
                    byte[] read = new byte[oracle.Length];
                    for (int at = 0; at < read.Length;)
                    {
                        int count = await reader.ReadAsync(at, read.AsMemory(at), ct);
                        Assert.InRange(count, 1, read.Length - at); at += count;
                    }
                    Assert.Equal(oracle, read);
                    Console.WriteLine($"V8_RISK_RANDOM_HTTPS ID=R-{risk:D3} GENERATION={scope.ContentGeneration} BYTES={read.Length} SHA={Convert.ToHexString(SHA256.HashData(read))}");
                }
            }
            finally { CryptographicOperations.ZeroMemory(group); }
        }
        if (V8StockPgNativeGuiQualification.NativeBoundaryRequested)
        {
            // Verify the same files with a separate ordinary HTTPS login,
            // independent of either OS's read-buffer behavior.
            Guid id = LinuxVolume ?? WindowsVolume ?? throw new InvalidDataException("Native boundary volume absent.");
            string freshToken = await api.LoginAsync(_owner, _login, ct);
            using var fresh = new CistaNasV8SigningIdentityClient(origin, freshToken, trust());
            var freshIdentity = Assert.IsType<V8OwnSigningIdentity>(await fresh.GetOwnAsync(ct));
            var freshSession = fresh.BindOwnerVolumes(freshIdentity, _deployment, pin);
            var freshVolume = Assert.IsType<V8OwnOwnerVolume>(await fresh.ReadOwnOwnerVolumeAsync(freshSession, id, ct));
            using var freshUnlock = V8OwnerPasswordBootstrap.Open(freshVolume.Scope, freshVolume.PasswordWrap, volumePassword);
            byte[] group = freshUnlock.Borrow().ToArray();
            try
            {
                var listing = Assert.IsType<V8VerifiedNamespace>(await fresh.ListVerifiedOwnerNamespaceAsync(
                    freshSession, enrollment.Card, id, 1, group, ct, 0, ct));
                Assert.Equal(9, listing.Entries.Count);
                for (int i = 0; i < V8StockPgNativeGuiQualification.NativeBoundaryLengths.Length; i++)
                {
                    byte[] oracle = V8StockPgNativeGuiQualification.NativeBoundaryOracle(i);
                    var entry = Assert.Single(listing.Entries, e => e.RelativePath == V8StockPgNativeGuiQualification.NativeBoundaryName(i));
                    var scope = Assert.IsType<V8PinnedReadScope>(entry.FileScope);
                    Assert.Equal(1, scope.ContentGeneration);
                    using var reader = await fresh.OpenVerifiedOwnerPinnedFileAsync(freshSession, scope, entry.VerifiedMetadata!, group, ct, ct);
                    Assert.Equal(oracle.LongLength, reader.Length);
                    byte[] read = new byte[oracle.Length];
                    for (int at = 0; at < read.Length;)
                    {
                        int count = await reader.ReadAsync(at, read.AsMemory(at), ct);
                        Assert.InRange(count, 1, read.Length - at); at += count;
                    }
                    Assert.Equal(oracle, read);
                    byte[] eof = [0x5a, 0x5b];
                    Assert.Equal(0, await reader.ReadAsync(reader.Length, eof, ct));
                    Assert.Equal(new byte[] { 0x5a, 0x5b }, eof);
                    Assert.Equal(0, await reader.ReadAsync(reader.Length + 1L, eof, ct));
                    Assert.Equal(new byte[] { 0x5a, 0x5b }, eof);
                    if (reader.Length > 0)
                    {
                        Assert.Equal(1, await reader.ReadAsync(reader.Length - 1L, eof, ct));
                        Assert.Equal(oracle[^1], eof[0]);
                        Assert.Equal((byte)0x5b, eof[1]);
                    }
                    Console.WriteLine($"V8_RISK_NATIVE_SIZE_HTTPS ID=R-{i + 1:D3} BYTES={read.Length} SHA={Convert.ToHexString(SHA256.HashData(read))} EOF");
                }
            }
            finally { CryptographicOperations.ZeroMemory(group); }
        }
#endif
        if (OrdinaryServerAccessRequested)
        {
            // The full mixed-storage CI job always enables DefaultRiskRequested.
            // The ordinary storage is the admitted legacy bucket; all inputs
            // belong to this disposable fixture, not an existing deployment.
            Assert.True(origin.IsLoopback);
            var connection = new Npgsql.NpgsqlConnectionStringBuilder(_connection);
            Assert.Equal("127.0.0.1", connection.Host);
            Assert.StartsWith("backup_mixed", connection.Database);
            Assert.StartsWith("qa-mixed-v7-", _legacyBucket);
            Assert.NotEqual(_legacyBucket, _v8Bucket);
            api.SetToken(secondToken);
            var volume = await api.CreateVolumeAsync(OrdinaryServerVolume,_owner,OrdinaryServerPassword,encrypted:true,ct:ct);
            Assert.Equal(_owner,volume.OwnerUser); Assert.True(volume.Encrypted);
            Assert.Equal("server",volume.EncryptionMode); Assert.Equal("chacha20",volume.CipherAlgorithm);
            _ordinaryServerOracle=Enumerable.Range(0,4097).Select(i=>(byte)(i*11+5)).ToArray();
            await api.UploadFileAsync(OrdinaryServerVolume,OrdinaryServerFile,_ordinaryServerOracle);
            Assert.Equal(_ordinaryServerOracle,await api.DownloadFileAsync(OrdinaryServerVolume,OrdinaryServerFile));
            // The independently authenticated V7 group recipient is not a member
            // of the separate ordinary volume. Both old API operations must refuse.
            using(var unauthorizedHttp=new HttpClient(trust()){BaseAddress=origin})
            {
                var unauthorized=new CistaNasApiClient(unauthorizedHttp);
                unauthorized.SetToken(Assert.IsType<string>(_ordinaryServerRecipientToken));
                Assert.DoesNotContain(await unauthorized.ListVolumesAsync(ct),v=>v.Name==OrdinaryServerVolume);
                var readDenied=await Assert.ThrowsAsync<HttpRequestException>(()=>unauthorized.DownloadFileAsync(OrdinaryServerVolume,OrdinaryServerFile));
                Assert.Equal(System.Net.HttpStatusCode.Forbidden,readDenied.StatusCode);
                var writeDenied=await Assert.ThrowsAsync<HttpRequestException>(()=>unauthorized.UploadFileAsync(OrdinaryServerVolume,"denied-synthetic.bin",new byte[]{1,2,3}));
                Assert.Equal(System.Net.HttpStatusCode.Forbidden,writeDenied.StatusCode);
            }
            var files=await CistaNasApiClientFiles.ListFilesAsync(api,OrdinaryServerVolume,ct);
            Assert.Equal(OrdinaryServerFile,Assert.Single(files).Name);
            Assert.Equal(_ordinaryServerOracle,await api.DownloadFileAsync(OrdinaryServerVolume,OrdinaryServerFile));
            Console.WriteLine($"V8_PG_MIXED_ORDINARY_OWNER_AUTHORIZED_RECIPIENT_DENIED_403 FULL_SHA={Convert.ToHexString(SHA256.HashData(_ordinaryServerOracle))}");
        }
    });

    internal async Task<(Guid FileId, Guid SaveId)> InterruptNamedInitialAsync(
        IReadOnlyList<V8QuiescedLocalPair.VolumeCut> cuts, V8SlotSignerPin pin, V8ContactIdentityCard card,
        byte[] volumePassword, byte[] phrase)
    {
        Guid volumeId = RecoveryVolume ?? throw new InvalidOperationException("Recovery fixture volume unavailable.");
        (Guid FileId, Guid SaveId) result = default;
        await RunAsync(true, cuts, async (_, token, origin, trust, ct) =>
        {
            using var observed = new MixedWriterObserver(trust());
            using var client = new CistaNasV8SigningIdentityClient(origin, token, observed);
            var identity = Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync(ct));
            var session = client.BindOwnerVolumes(identity, _deployment, pin);
            var volume = Assert.IsType<V8OwnOwnerVolume>(await client.ReadOwnOwnerVolumeAsync(session, volumeId, ct));
            var before = Assert.IsType<V8OwnerWriterInitialCapacity>(await client.ReadNormalWriterInitialCapacityAsync(session, volumeId, ct));
            Assert.Equal(PracticalRoots, before.AvailableInitialRoots);
            using var draft = await client.PrepareNormalOwnerStreamAsync(session, volume, card, RecoveryFileName, 1,
                null, null, 0, volumePassword, phrase, ct, ct);
            int writes = observed.Writes;
            using var body = new FailBeforeBody();
            await Assert.ThrowsAsync<IOException>(() => draft.SaveAsync(body, ct));
            Assert.Equal(1, body.ReadAttempts);
            Assert.Equal(writes + 1, observed.Writes); // exact begin, no stage or final
            Assert.Equal(0, observed.Stages);
            Assert.False(draft.CanConfirmFinal);
            result = (draft.Target.File.FileId, draft.Operation);
            var pending = Assert.IsType<V8OwnerWriterInitialCapacity>(await client.ReadNormalWriterInitialCapacityAsync(session, volumeId, ct));
            Assert.Equal(0, pending.AvailableInitialRoots);
            using var unlocked = V8OwnerPasswordBootstrap.Open(volume.Scope, volume.PasswordWrap, volumePassword);
            byte[] key = unlocked.Borrow().ToArray();
            try
            {
                var names = Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(
                    session, card, volumeId, volume.Scope.KeyEpoch, key, ct, 0, ct));
                Assert.Empty(names.Entries);
                Assert.Equal(0, names.CatalogRevision);
            }
            finally { CryptographicOperations.ZeroMemory(key); }
            Console.WriteLine("V8_MIXED_NAMED_INITIAL_HTTP_BEGIN_THEN_SOURCE_FAILURE NO_BODY NO_PUBLICATION CAPACITY_FENCED");
        });
        Assert.NotEqual(Guid.Empty, result.FileId); Assert.NotEqual(Guid.Empty, result.SaveId);
        return result;
    }

    internal async Task<V8PinnedReadScope> VerifyNamedInitialRecoveredAsync(
        IReadOnlyList<V8QuiescedLocalPair.VolumeCut> cuts, V8SlotSignerPin pin, V8ContactIdentityCard card,
        byte[] volumePassword, byte[] phrase, V8SequentialReservation terminal)
    {
        Guid volumeId = RecoveryVolume ?? throw new InvalidOperationException("Recovery fixture volume unavailable.");
        V8PinnedReadScope? result = null;
        await RunAsync(true, cuts, async (api, token, origin, trust, ct) =>
        {
            using var client = new CistaNasV8SigningIdentityClient(origin, token, trust());
            var identity = Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync(ct));
            var session = client.BindOwnerVolumes(identity, _deployment, pin);
            var volume = Assert.IsType<V8OwnOwnerVolume>(await client.ReadOwnOwnerVolumeAsync(session, volumeId, ct));
            var before = Assert.IsType<V8OwnerWriterInitialCapacity>(await client.ReadNormalWriterInitialCapacityAsync(session, volumeId, ct));
            Assert.Equal(PracticalRoots - 1, before.AvailableInitialRoots); // terminal root remains charged
            using (var replay = new HttpClient(trust()) { BaseAddress = origin })
            {
                replay.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);
                using var request = new HttpRequestMessage(HttpMethod.Post,
                    V8SequentialReplacementHttp.NormalResolvedInitialPath(terminal.Target.File) + "/begin");
                request.Content = new ByteArrayContent(JsonSerializer.SerializeToUtf8Bytes(terminal, new JsonSerializerOptions(JsonSerializerDefaults.Web)));
                request.Content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/json");
                using var refusal = await replay.SendAsync(request, ct);
                Assert.Equal(System.Net.HttpStatusCode.Conflict, refusal.StatusCode);
            }
            byte[] expected = RecoveryBytes;
            using var draft = await client.PrepareNormalOwnerStreamAsync(session, volume, card, RecoveryFileName, expected.Length,
                null, null, 0, volumePassword, phrase, ct, ct);
            Assert.NotEqual(terminal.Target.File.FileId, draft.Target.File.FileId);
            Assert.NotEqual(terminal.SaveId, draft.Operation);
            using var body = new MemoryStream(expected, writable: false);
            result = await draft.SaveAsync(body, ct);
            Assert.Equal(1, result.ContentGeneration);
            var after = Assert.IsType<V8OwnerWriterInitialCapacity>(await client.ReadNormalWriterInitialCapacityAsync(session, volumeId, ct));
            Assert.Equal(PracticalRoots - 2, after.AvailableInitialRoots); // no release on restart/new save
            using var unlocked = V8OwnerPasswordBootstrap.Open(volume.Scope, volume.PasswordWrap, volumePassword);
            byte[] key = unlocked.Borrow().ToArray();
            try
            {
                var names = Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(
                    session, card, volumeId, volume.Scope.KeyEpoch, key, ct, 1, ct));
                var entry = Assert.Single(names.Entries);
                Assert.Equal(RecoveryFileName, entry.RelativePath);
                Assert.Equal(result, entry.FileScope);
                using var reader = await client.OpenVerifiedOwnerPinnedFileAsync(session, result, entry.VerifiedMetadata!, key, ct, ct);
                byte[] read = new byte[expected.Length];
                int offset = 0;
                while (offset < read.Length)
                {
                    int count = await reader.ReadAsync(offset, read.AsMemory(offset), ct);
                    Assert.InRange(count, 1, read.Length - offset); offset += count;
                }
                Assert.Equal(expected, read);
            }
            finally { CryptographicOperations.ZeroMemory(key); }
            Assert.Contains(await api.ListVolumesAsync(ct), v => v.Name == VolumeName);
            await api.MountV7GroupAsync(GroupName, ct);
            await VerifyLegacyAsync(api, _firstId!, "old-before-v8.bin", _firstUpdated!, ct);
            await VerifyLegacyAsync(api, _secondId!, "old-after-v8.bin", _second, ct);
            await VerifyRecipientAsync(origin, trust, _firstUpdated!, ct);
            Console.WriteLine("V8_MIXED_NAMED_INITIAL_HTTP_RESTART SAME_NAME_NEW_FILE OLD_RETRY_REFUSED RETAINED_CHARGE V7_SHA_PRESERVED");
        });
        return result ?? throw new InvalidDataException("Missing exact recovered G1 scope.");
    }

    private sealed class FailBeforeBody() : MemoryStream(new byte[] { 1 }, writable: false)
    {
        internal int ReadAttempts;
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            ReadAttempts++;
            return ValueTask.FromException<int>(new IOException("Synthetic source interruption before body."));
        }
    }

    internal static bool DefaultRiskRequested => Environment.GetEnvironmentVariable("CISTANAS_QA_PG_RISK_DEFAULT") == "1";
    private Guid? _defaultRiskVolume;
    internal int DefaultRiskVolumeCount => _defaultRiskVolume.HasValue ? 1 : 0;
    private const int DefaultRiskLimit = 16 * 1024 * 1024;
    private static readonly BoundaryCase[] DefaultRisks =
    [
        new("R-009", DefaultRiskLimit - 1, 109), new("R-010", DefaultRiskLimit, 110),
        new("R-158-a", 4096, 158), new("R-158-b", 4097, 159)
    ];
    private readonly Dictionary<string, string> _legacyRiskIds = [];
    private static string LegacyRiskName(BoundaryCase item) => "v7-" + item.Name;
    private static byte[] LegacyRiskBytes(BoundaryCase item)
    {
        byte[] bytes = new byte[item.Length];
        PatternSource.Fill(bytes, 0, item.Seed, 1);
        return bytes;
    }

    internal Task VerifyDefaultRiskAsync(IReadOnlyList<V8QuiescedLocalPair.VolumeCut> cuts,
        V8SlotSignerPin pin, V8IdentityEnrollment enrollment, byte[] volumePassword, byte[] phrase)
        => RunAsync(true, cuts, async (api, token, origin, trust, ct) =>
        {
            Assert.Equal("true", Environment.GetEnvironmentVariable("GITHUB_ACTIONS"));
            Assert.Equal("github-hosted", Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT"));
            // Actual canonical V7 chunk protocol on the same server, including
            // one authenticated empty chunk. The old seeded V7 file is retained.
            await api.MountV7GroupAsync(GroupName, ct);
            foreach (var item in SmallBoundaries)
            {
                byte[] expected = LegacyRiskBytes(item);
                string id = await WriteLegacyAsync(api, LegacyRiskName(item), expected, ct);
                Assert.True(_legacyRiskIds.TryAdd(item.Id, id));
            }
            string legacyLogin = await api.LoginAsync(_owner, _login, ct);
            api.SetToken(legacyLogin);
            await api.MountV7GroupAsync(GroupName, ct);
            foreach (var item in SmallBoundaries)
            {
                byte[] expected = LegacyRiskBytes(item);
                string id = _legacyRiskIds[item.Id];
                var entry = Assert.Single((await api.ListEntriesAsync(VolumeName, ct)).Files, x => x.FileId == id);
                Assert.Equal(E2eeCrypto.ComputeChunkCount(expected.Length, 1048576), entry.ChunkCount);
                Assert.Equal(E2eeCrypto.ComputeEncryptedLength(expected.Length, 1048576), entry.EncryptedLength);
                await VerifyLegacyAsync(api, id, LegacyRiskName(item), expected, ct);
                Console.WriteLine($"V7_RISK_BOUNDARY_LIVE ID={item.Id} BYTES={item.Length} SHA={Convert.ToHexString(SHA256.HashData(expected))} CHUNKS={entry.ChunkCount} RELOGIN");
            }
            await VerifyLegacyAsync(api, _firstId!, "old-before-v8.bin", _first, ct);
            await VerifyRecipientAsync(origin, trust, _first, ct);

            using var observed = new MixedWriterObserver(trust());
            using var client = new CistaNasV8SigningIdentityClient(origin, legacyLogin, observed);
            var identity = Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync(ct));
            var session = client.BindOwnerVolumes(identity, _deployment, pin);
            Guid volumeId = Guid.NewGuid();
            var creation = client.PrepareSignedOwnerVolume(session, volumeId, volumePassword, phrase);
            Assert.Equal(V8OwnerVolumeCreation.Created, await client.CreateSignedOwnerVolumeAsync(session, creation, ct));
            var volume = Assert.IsType<V8OwnOwnerVolume>(await client.ConfirmCreatedSignedOwnerVolumeAsync(session, creation, ct));
            _defaultRiskVolume = volumeId;
            using var unlock = V8OwnerPasswordBootstrap.Open(volume.Scope, volume.PasswordWrap, volumePassword);
            byte[] key = unlock.Borrow().ToArray();
            byte[] basis = Argon2idKdf.Derive(phrase, enrollment.Salt, timeCost: 4, memoryKiB: 65536, parallelism: 4, length: 32);
            try
            {
                var first = Assert.IsType<V8OwnerWriterInitialCapacity>(await client.ReadNormalWriterInitialCapacityAsync(session, volumeId, ct));
                Assert.Equal(4, first.InitialRootLimit); Assert.Equal(4, first.AvailableInitialRoots);
                Assert.Equal(DefaultRiskLimit, first.MaxNewPlainLength);
                async Task DenyAsync(string riskId, long length, V8InitialCapacityFailure failure)
                {
                    var before = Assert.IsType<V8OwnerWriterInitialCapacity>(await client.ReadNormalWriterInitialCapacityAsync(session, volumeId, ct));
                    var cut = Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(session, enrollment.Card, volumeId, 1, key, ct, 0, ct));
                    int writes = observed.Writes, stages = observed.Stages;
                    using var signer = V8CommunicationIdentity.CreateScopedSignerFromArgonBase(basis, enrollment.Salt, 1, _deployment, pin);
                    var rejected = await Assert.ThrowsAsync<V8InitialCapacityException>(() => client.PrepareNormalOwnerStreamWithCryptoAsync(
                        session, volume, enrollment.Card, riskId.ToLowerInvariant() + "-denied.bin", length,
                        null, null, 0, key, signer, ct, ct));
                    Assert.Equal(failure, rejected.Failure);
                    Assert.Equal(before.AvailableInitialRoots, rejected.AvailableRoots); Assert.Equal(4, rejected.RootLimit);
                    Assert.Equal(DefaultRiskLimit, rejected.MaxBytes); Assert.Equal(length, rejected.RequestedBytes);
                    Assert.Equal(writes, observed.Writes); Assert.Equal(stages, observed.Stages);
                    var after = Assert.IsType<V8OwnerWriterInitialCapacity>(await client.ReadNormalWriterInitialCapacityAsync(session, volumeId, ct));
                    Assert.Equal(before.AvailableInitialRoots, after.AvailableInitialRoots);
                    var same = Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(session, enrollment.Card, volumeId, 1, key, ct, 0, ct));
                    Assert.Equal(cut.CatalogRevision, same.CatalogRevision);
                    Assert.Equal(cut.Entries.OrderBy(e => e.RelativePath).Select(e => e.FileScope),
                        same.Entries.OrderBy(e => e.RelativePath).Select(e => e.FileScope));
                    Console.WriteLine($"V8_RISK_DEFAULT_REFUSED ID={riskId} BYTES={length} ROOTS={before.AvailableInitialRoots}/4 NO_BODY_NO_WRITE_NO_RESERVATION");
                }
                int savedCount = 0;
                foreach (var item in DefaultRisks)
                {
                    using var signer = V8CommunicationIdentity.CreateScopedSignerFromArgonBase(basis, enrollment.Salt, 1, _deployment, pin);
                    using var draft = await client.PrepareNormalOwnerStreamWithCryptoAsync(session, volume, enrollment.Card,
                        item.Name, item.Length, null, null, 0, key, signer, ct, ct);
                    using var body = new PatternSource(item.Length, item.Seed, 1);
                    int before = observed.Stages;
                    var saved = await draft.SaveAsync(body, ct);
                    Assert.Equal(1, saved.ContentGeneration); Assert.Equal(item.Length, body.BytesRead);
                    int stages = observed.Stages - before;
                    Assert.Equal(Math.Max(1, (item.Length + 1048575) / 1048576), stages);
                    Assert.True(_boundaryResults.TryAdd(item.Id, (saved.File.FileId, BoundaryOracleSha(item), stages)));
                    savedCount++;
                    var capacity = Assert.IsType<V8OwnerWriterInitialCapacity>(await client.ReadNormalWriterInitialCapacityAsync(session, volumeId, ct));
                    Assert.Equal(4 - savedCount, capacity.AvailableInitialRoots);
                    Assert.Equal(DefaultRiskLimit, capacity.MaxNewPlainLength);
                    if (savedCount == 2)
                        await DenyAsync("R-011", DefaultRiskLimit + 1L, V8InitialCapacityFailure.FileTooLarge);
                }
                await DenyAsync("R-159", 1, V8InitialCapacityFailure.NoReservationSlots);
                Console.WriteLine("V8_RISK_DEFAULT_LIVE ID=R-158 ROOTS=4/4 CHARGED_REMAINING_ZERO");
            }
            finally { CryptographicOperations.ZeroMemory(key); CryptographicOperations.ZeroMemory(basis); }

            string readToken = await api.LoginAsync(_owner, _login, ct);
            using var readClient = new CistaNasV8SigningIdentityClient(origin, readToken, trust());
            var readIdentity = Assert.IsType<V8OwnSigningIdentity>(await readClient.GetOwnAsync(ct));
            var readSession = readClient.BindOwnerVolumes(readIdentity, _deployment, pin);
            var reopened = Assert.IsType<V8OwnOwnerVolume>(await readClient.ReadOwnOwnerVolumeAsync(readSession, volumeId, ct));
            using var reopenedKey = V8OwnerPasswordBootstrap.Open(reopened.Scope, reopened.PasswordWrap, volumePassword);
            byte[] group = reopenedKey.Borrow().ToArray();
            try
            {
                var names = Assert.IsType<V8VerifiedNamespace>(await readClient.ListVerifiedOwnerNamespaceAsync(readSession,
                    enrollment.Card, volumeId, 1, group, ct, 0, ct));
                Assert.Equal(4, names.Entries.Count);
                foreach (var item in DefaultRisks)
                {
                    var entry = Assert.Single(names.Entries, x => x.RelativePath == item.Name);
                    var scope = Assert.IsType<V8PinnedReadScope>(entry.FileScope);
                    Assert.Equal(_boundaryResults[item.Id].FileId, scope.File.FileId);
                    using var reader = await readClient.OpenVerifiedOwnerPinnedFileAsync(readSession, scope, entry.VerifiedMetadata!, group, ct, ct,
                        allowAuthenticatedRamCache: true);
                    string sha = await ReadBoundaryAsync(reader, item, ct);
                    Assert.Equal(_boundaryResults[item.Id].Sha, sha);
                    Console.WriteLine($"V8_RISK_DEFAULT_LIVE ID={item.Id} BYTES={item.Length} SHA={sha} STAGES={_boundaryResults[item.Id].Stages} RELOGIN");
                }
            }
            finally { CryptographicOperations.ZeroMemory(group); }
        }, defaultInitialProfile: true);

    internal async Task VerifyRetainedDefaultRiskAsync(AppDbContext restored, IStorageProvider objects, IStorageProvider legacyObjects,
        V8SlotSignerPin pin, V8ContactIdentityCard card, byte[] volumePassword, CancellationToken ct)
    {
        Guid volumeId = Assert.IsType<Guid>(_defaultRiskVolume);
        var proof = Assert.IsType<V8SignedOwnerVolumeBootstrap>(await new V8VolumeBootstrap(restored).ReadVerifiedCreationAsync(_deployment, volumeId, pin, ct));
        using var unlock = V8OwnerPasswordBootstrap.Open(proof.Proof.Scope, proof.PasswordWrap, volumePassword);
        byte[] key = unlock.Borrow().ToArray();
        try
        {
            var snapshot = Assert.IsType<V8NamespaceSnapshot>(await new V8NamespaceReadService(restored, objects)
                .ListAsync(_deployment, volumeId, 1, _owner, null, ct));
            var names = V8NamespaceProjection.Open(snapshot, _deployment, volumeId, 1, pin, card, key);
            Assert.Equal(4, names.Entries.Count);
            Assert.Equal(4, await restored.Set<V8SequentialAdmissionRecord>().CountAsync(r => r.DeploymentId == _deployment && r.VolumeId == volumeId, ct));
            Assert.DoesNotContain(names.Entries, e => e.RelativePath is "r-011-denied.bin" or "r-159-denied.bin");
            foreach (var item in DefaultRisks)
            {
                var entry = Assert.Single(names.Entries, x => x.RelativePath == item.Name);
                var scope = Assert.IsType<V8PinnedReadScope>(entry.FileScope);
                Assert.Equal(_boundaryResults[item.Id].FileId, scope.File.FileId);
                Assert.Equal(1, scope.ContentGeneration);
                var descriptor = Assert.IsType<V8SequentialCommitIntent>(await new V8SequentialCommittedReadService(restored)
                    .DescribeNamedOwnForAccountAsync(scope, _owner, ct));
                Assert.Equal(_boundaryResults[item.Id].Stages, descriptor.Objects.Count);
                var layout = V8ReadManifestCommitment.OpenVerifiedLayout(scope, entry.VerifiedMetadata!, descriptor.Dek, key,
                    descriptor.Objects.Select(c => new V8PinnedChunkMetadata(c.Ordinal, 0, c.CiphertextSha256)).ToArray());
                using var reader = V8PinnedFileReader.Open(scope, layout, key, async (request, dst, token) =>
                {
                    byte[] bytes = Assert.IsType<byte[]>(await objects.ReadAsync(V8SequentialStagingService.ObjectKey(descriptor.Reservation, request.Ordinal), token));
                    bytes.AsSpan().CopyTo(dst.Span); return new(request, bytes.Length);
                }, ct, allowAuthenticatedRamCache: true);
                string sha = await ReadBoundaryAsync(reader, item, ct);
                Assert.Equal(_boundaryResults[item.Id].Sha, sha);
                Console.WriteLine($"V8_RISK_DEFAULT_RESTORED ID={item.Id} BYTES={item.Length} SHA={sha} OBJECTS={descriptor.Objects.Count}");
            }
            Console.WriteLine("V8_RISK_DEFAULT_RESTORED ID=R-011, R-159 ABSENT OLD_SHA_EQUAL ID=R-158 FOUR_CHARGES");
        }
        finally { CryptographicOperations.ZeroMemory(key); }

        Assert.True(await restored.Groups.AsNoTracking().AnyAsync(g => g.GroupName == GroupName && g.OwnerUser == _owner
            && g.Members.Any(m => m.Username == Recipient), ct));
        var header = Assert.IsType<CistaNAS.Web.Volume.VolumeHeader>(await new VolumeMetadataStore(legacyObjects).LoadAsync(VolumeName));
        Assert.True(header.RequiresV7GroupTransport);
        var recipientWrap = header.UserKeys[Recipient].WrappedMasterKey;
        byte[] recipientKey = E2eeCrypto.MlKemUnwrap(recipientWrap.Nonce, recipientWrap.Ciphertext, recipientWrap.Tag,
            Assert.IsType<byte[]>(header.UserKeys[Recipient].KemCiphertext), _recipientSeed!);
        try
        {
            Assert.Equal(_legacyMaster, recipientKey);
            byte[] data = Assert.IsType<byte[]>(await legacyObjects.ReadAsync(VolumeName + "/catalog-e2ee.json", ct));
            var catalog = Assert.IsType<CistaNAS.Web.Models.E2eeCatalog>(JsonSerializer.Deserialize<CistaNAS.Web.Models.E2eeCatalog>(data,
                new JsonSerializerOptions { PropertyNameCaseInsensitive = true }));
            foreach (var item in SmallBoundaries)
            {
                var id = _legacyRiskIds[item.Id];
                var entry = catalog.Files[id]; Assert.False(entry.UploadPending);
                Assert.Equal(LegacyRiskName(item), E2eeCrypto.DecryptFilename(entry.EncryptedName, recipientKey));
                Assert.Equal(E2eeCrypto.ComputeChunkCount(item.Length, 1048576), entry.ChunkCount);
                Assert.Equal(E2eeCrypto.ComputeEncryptedLength(item.Length, 1048576), entry.EncryptedLength);
                using var clear = new MemoryStream();
                byte[]? salt = null, fileKey = null;
                try
                {
                    for (int i = 0; i < entry.ChunkCount; i++)
                    {
                        string objectId = entry.ChunkObjectIds.Count > i && !string.IsNullOrEmpty(entry.ChunkObjectIds[i]) ? entry.ChunkObjectIds[i] : id;
                        byte[] chunk = Assert.IsType<byte[]>(await new S3ChunkStore(legacyObjects).ReadChunkAsync(VolumeName, objectId, i));
                        if (i == 0) { salt = chunk.AsSpan(0, 16).ToArray(); fileKey = E2eeCrypto.DeriveFileKey(recipientKey, salt); }
                        byte[] plain = E2eeCrypto.DecryptChunk(chunk, fileKey!, i, salt!, entry.ChunkRevisions.Count > i ? entry.ChunkRevisions[i] : 0,
                            E2eeCrypto.ChunkAlgorithm(true));
                        clear.Write(plain); CryptographicOperations.ZeroMemory(plain);
                    }
                    var expected = LegacyRiskBytes(item);
                    Assert.Equal(expected, clear.ToArray());
                    Console.WriteLine($"V7_RISK_BOUNDARY_RESTORED ID={item.Id} BYTES={item.Length} SHA={Convert.ToHexString(SHA256.HashData(expected))} CHUNKS={entry.ChunkCount} RECIPIENT_KEY");
                }
                finally { if (fileKey is not null) CryptographicOperations.ZeroMemory(fileKey); }
            }
        }
        finally { CryptographicOperations.ZeroMemory(recipientKey); }
    }

    // Opt-in, synthetic, ordinary HTTPS risk-ledger boundary qualification.
    internal static bool BoundaryQualificationRequested => Environment.GetEnvironmentVariable("CISTANAS_QA_PG_RISK_BOUNDARIES") == "1";
    private Guid? _boundarySmallVolume, _boundaryLargeVolume;
    internal int BoundaryVolumeCount => (_boundarySmallVolume.HasValue ? 1 : 0) + (_boundaryLargeVolume.HasValue ? 1 : 0);
    private sealed record BoundaryCase(string Id, int Length, int Seed)
    {
        internal string Name => Id.ToLowerInvariant() + ".bin";
    }
    private static readonly BoundaryCase[] SmallBoundaries =
    [
        new("R-001", 0, 101), new("R-002", 1, 102),
        new("R-003", 1048575, 103), new("R-004", 1048576, 104), new("R-005", 1048577, 105),
        new("R-006", 2097151, 106), new("R-007", 2097152, 107), new("R-008", 2097153, 108)
    ];
    private static readonly BoundaryCase[] LargeBoundaries =
    [
        new("R-012", 33554431, 112), new("R-013", 33554432, 113)
    ];
    private readonly Dictionary<string, (Guid FileId, string Sha, int Stages)> _boundaryResults = [];

    private async Task VerifyBoundaryQualificationAsync(CistaNasApiClient api, Uri origin, Func<HttpClientHandler> trust,
        V8SlotSignerPin pin, V8IdentityEnrollment enrollment, byte[] volumePassword, byte[] phrase, CancellationToken ct)
    {
        Assert.Equal("true", Environment.GetEnvironmentVariable("GITHUB_ACTIONS"));
        Assert.Equal("github-hosted", Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT"));
        byte[] basis = Argon2idKdf.Derive(phrase, enrollment.Salt, timeCost: 4, memoryKiB: 65536, parallelism: 4, length: 32);
        try
        {
            string token = await api.LoginAsync(_owner, _login, ct);
            api.SetToken(token);
            using var observed = new MixedWriterObserver(trust());
            using var client = new CistaNasV8SigningIdentityClient(origin, token, observed);
            var identity = Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync(ct));
            var session = client.BindOwnerVolumes(identity, _deployment, pin);
            _boundarySmallVolume = await SaveVolumeAsync(SmallBoundaries, rejectOversized: false);
            _boundaryLargeVolume = await SaveVolumeAsync(LargeBoundaries, rejectOversized: true);

            async Task<Guid> SaveVolumeAsync(BoundaryCase[] cases, bool rejectOversized)
            {
                Guid volumeId = Guid.NewGuid();
                var creation = client.PrepareSignedOwnerVolume(session, volumeId, volumePassword, phrase);
                Assert.Equal(V8OwnerVolumeCreation.Created, await client.CreateSignedOwnerVolumeAsync(session, creation, ct));
                var volume = Assert.IsType<V8OwnOwnerVolume>(await client.ConfirmCreatedSignedOwnerVolumeAsync(session, creation, ct));
                using var unlock = V8OwnerPasswordBootstrap.Open(volume.Scope, volume.PasswordWrap, volumePassword);
                byte[] key = unlock.Borrow().ToArray();
                try
                {
                    var capacity = Assert.IsType<V8OwnerWriterInitialCapacity>(await client.ReadNormalWriterInitialCapacityAsync(session, volumeId, ct));
                    Assert.Equal(PracticalRoots, capacity.AvailableInitialRoots);
                    Assert.Equal(PracticalMaxLength, capacity.MaxNewPlainLength);
                    // Exercise the actual authenticated HTTPS admission endpoint as well as
                    // the ordinary client's preflight. A malformed reservation must not
                    // consume a root or publish a name even with a valid signed identity.
                    if (rejectOversized)
                    {
                        using var raw = new HttpClient(trust()) { BaseAddress = origin };
                        raw.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);
                        var before = Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(session,
                            enrollment.Card, volumeId, 1, key, ct, 0, ct));
                        int priorWrites = observed.Writes, priorStages = observed.Stages;
                        foreach (var item in new (string Id, long Length)[]
                        {
                            ("R-017", -1), ("R-018", long.MaxValue),
                            ("R-015", (1L << 31) - 1), ("R-015", 1L << 31), ("R-015", (1L << 31) + 1),
                            ("R-016", (1L << 32) - 1), ("R-016", 1L << 32), ("R-016", (1L << 32) + 1)
                        })
                        {
                            using var signer = V8CommunicationIdentity.CreateScopedSignerFromArgonBase(basis, enrollment.Salt, 1, _deployment, session.Pin);
                            string leaf = "invalid-length-" + Guid.NewGuid().ToString("N") + ".bin";
                            if (item.Length < 0 || item.Length > V8SequentialReplacementHttp.MaxSupportedPlainLength)
                                await Assert.ThrowsAsync<ArgumentException>(() => client.PrepareNormalOwnerStreamWithCryptoAsync(
                                    session, volume, enrollment.Card, leaf, item.Length, null, null, 0, key, signer, ct, ct));
                            else
                            {
                                var rejected = await Assert.ThrowsAsync<V8InitialCapacityException>(() => client.PrepareNormalOwnerStreamWithCryptoAsync(
                                    session, volume, enrollment.Card, leaf, item.Length, null, null, 0, key, signer, ct, ct));
                                Assert.Equal(V8InitialCapacityFailure.FileTooLarge, rejected.Failure);
                                Assert.Equal(item.Length, rejected.RequestedBytes);
                                Assert.Equal(PracticalMaxLength, rejected.MaxBytes);
                            }
                            Assert.Equal(priorWrites, observed.Writes);
                            Assert.Equal(priorStages, observed.Stages);
                            var file = new V8FileDekContext(_deployment, volumeId, Guid.NewGuid(), 1);
                            Guid operation = Guid.NewGuid();
                            var mutation = new V8NamespaceMutation(_deployment, volumeId, Guid.NewGuid(), null,
                                file.FileId, 1, 1, 1, operation);
                            var name = V8NamespaceRecords.SealWithSigner(leaf, key, mutation, session.Pin, signer);
                            var request = new V8SequentialReservation(new(file, 1), operation, item.Length,
                                V8SequentialSavePreparation.PlainChunkLimit, name);
                            using var reqBody = new ByteArrayContent(JsonSerializer.SerializeToUtf8Bytes(request,
                                new JsonSerializerOptions(JsonSerializerDefaults.Web)));
                            reqBody.Headers.ContentType = new("application/json");
                            using var reply = await raw.PostAsync(V8SequentialReplacementHttp.NormalResolvedInitialPath(file) + "/begin", reqBody, ct);
                            Assert.Equal(System.Net.HttpStatusCode.Conflict, reply.StatusCode);
                            var post = Assert.IsType<V8OwnerWriterInitialCapacity>(await client.ReadNormalWriterInitialCapacityAsync(session, volumeId, ct));
                            Assert.Equal(capacity.AvailableInitialRoots, post.AvailableInitialRoots);
                            Assert.Equal(capacity.MaxNewPlainLength, post.MaxNewPlainLength);
                            var after = Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(session,
                                enrollment.Card, volumeId, 1, key, ct, 0, ct));
                            Assert.Equal(before.CatalogRevision, after.CatalogRevision);
                            Assert.Empty(after.Entries);
                            Console.WriteLine($"V8_RISK_INVALID_LENGTH ID={item.Id} BYTES={item.Length} CLIENT_REFUSED HTTP=409 CAPACITY_UNCHANGED NAMESPACE_UNCHANGED");
                        }
                    }
                    foreach (var item in cases)
                    {
                        using var signer = V8CommunicationIdentity.CreateScopedSignerFromArgonBase(basis, enrollment.Salt, 1, _deployment, session.Pin);
                        using var draft = await client.PrepareNormalOwnerStreamWithCryptoAsync(session, volume,
                            enrollment.Card, item.Name, item.Length, null, null, 0, key, signer, ct, ct);
                        using var body = new PatternSource(item.Length, item.Seed, 1);
                        int stagesBefore = observed.Stages;
                        var saved = await draft.SaveAsync(body, ct);
                        Assert.Equal(1, saved.ContentGeneration);
                        Assert.Equal(item.Length, body.BytesRead);
                        Assert.InRange(body.MaxRead, 0, 1024 * 1024);
                        int stages = observed.Stages - stagesBefore;
                        Assert.Equal(Math.Max(1, (item.Length + 1048575) / 1048576), stages);
                        Assert.NotEqual(Guid.Empty, saved.File.FileId);
                        Assert.True(_boundaryResults.TryAdd(item.Id, (saved.File.FileId, BoundaryOracleSha(item), stages)));
                    }
                    if (rejectOversized)
                    {
                        int writesBefore = observed.Writes, stagesBefore = observed.Stages;
                        var pre = Assert.IsType<V8OwnerWriterInitialCapacity>(await client.ReadNormalWriterInitialCapacityAsync(session, volumeId, ct));
                        var beforeNames = Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(session,
                            enrollment.Card, volumeId, 1, key, ct, 0, ct));
                        using var signer = V8CommunicationIdentity.CreateScopedSignerFromArgonBase(basis, enrollment.Salt, 1, _deployment, session.Pin);
                        var denied = await Assert.ThrowsAsync<V8InitialCapacityException>(() => client.PrepareNormalOwnerStreamWithCryptoAsync(
                            session, volume, enrollment.Card, "r-014-over-limit.bin", PracticalMaxLength + 1, null, null, 0, key, signer, ct, ct));
                        Assert.Equal(V8InitialCapacityFailure.FileTooLarge, denied.Failure);
                        Assert.Equal(PracticalMaxLength, denied.MaxBytes);
                        Assert.Equal(PracticalMaxLength + 1, denied.RequestedBytes);
                        Assert.Equal(writesBefore, observed.Writes); Assert.Equal(stagesBefore, observed.Stages);
                        var post = Assert.IsType<V8OwnerWriterInitialCapacity>(await client.ReadNormalWriterInitialCapacityAsync(session, volumeId, ct));
                        Assert.Equal(pre.AvailableInitialRoots, post.AvailableInitialRoots);
                        var afterNames = Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(session,
                            enrollment.Card, volumeId, 1, key, ct, 0, ct));
                        Assert.Equal(beforeNames.CatalogRevision, afterNames.CatalogRevision);
                        Assert.Equal(beforeNames.Entries.OrderBy(x => x.RelativePath).Select(x => x.FileScope).ToArray(), afterNames.Entries.OrderBy(x => x.RelativePath).Select(x => x.FileScope).ToArray());
                        Assert.DoesNotContain(afterNames.Entries, x => x.RelativePath == "r-014-over-limit.bin");
                        Console.WriteLine("V8_RISK_BOUNDARY_LIVE ID=R-014 BYTES=33554433 REFUSED_BEFORE_BODY_NO_WRITE_NO_RESERVATION");
                    }
                    return volumeId;
                }
                finally { CryptographicOperations.ZeroMemory(key); }
            }

            // Read every saved byte through the ordinary HTTPS pinned reader
            // using a fresh login, not the preparation/save-side comparison.
            string readToken = await api.LoginAsync(_owner, _login, ct);
            api.SetToken(readToken);
            using var readClient = new CistaNasV8SigningIdentityClient(origin, readToken, trust());
            var readIdentity = Assert.IsType<V8OwnSigningIdentity>(await readClient.GetOwnAsync(ct));
            var readSession = readClient.BindOwnerVolumes(readIdentity, _deployment, pin);
            foreach (var (volumeId, cases) in new[] { (_boundarySmallVolume.Value, SmallBoundaries), (_boundaryLargeVolume.Value, LargeBoundaries) })
            {
                var volume = Assert.IsType<V8OwnOwnerVolume>(await readClient.ReadOwnOwnerVolumeAsync(readSession, volumeId, ct));
                using var unlock = V8OwnerPasswordBootstrap.Open(volume.Scope, volume.PasswordWrap, volumePassword);
                byte[] key = unlock.Borrow().ToArray();
                try
                {
                    var names = Assert.IsType<V8VerifiedNamespace>(await readClient.ListVerifiedOwnerNamespaceAsync(
                        readSession, enrollment.Card, volumeId, 1, key, ct, 0, ct));
                    Assert.Equal(cases.Length, names.Entries.Count);
                    foreach (var item in cases)
                    {
                        var entry = Assert.Single(names.Entries, x => x.RelativePath == item.Name);
                        var scope = Assert.IsType<V8PinnedReadScope>(entry.FileScope);
                        Assert.Equal(scope.File.FileId, _boundaryResults[item.Id].FileId);
                        Assert.Equal(1, scope.ContentGeneration);
                        using var reader = await readClient.OpenVerifiedOwnerPinnedFileAsync(readSession, scope, entry.VerifiedMetadata!, key, ct, ct, allowAuthenticatedRamCache: true);
                        var sha = await ReadBoundaryAsync(reader, item, ct);
                        Assert.Equal(_boundaryResults[item.Id].Sha, sha);
                        Console.WriteLine($"V8_RISK_BOUNDARY_LIVE ID={item.Id} BYTES={item.Length} SHA={sha} STAGES={_boundaryResults[item.Id].Stages} RELOGIN");
                    }
                }
                finally { CryptographicOperations.ZeroMemory(key); }
            }
            // Existing old V7 data remains readable after the boundary batch.
            await api.MountV7GroupAsync(GroupName, ct);
            await VerifyLegacyAsync(api, _firstId!, "old-before-v8.bin", _firstUpdated!, ct);
            await VerifyLegacyAsync(api, _secondId!, "old-after-v8.bin", _second, ct);
            await VerifyRecipientAsync(origin, trust, _firstUpdated!, ct);
        }
        finally { CryptographicOperations.ZeroMemory(basis); }
    }

    private async Task VerifyCrossVolumeAsync(CistaNasApiClient api, Uri origin, Func<HttpClientHandler> trust,
        V8SlotSignerPin pin, V8IdentityEnrollment enrollment, byte[] password, byte[] phrase, CancellationToken ct)
    {
        Assert.True(origin.IsLoopback && origin.Scheme == "https"
            && Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true"
            && Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted");
        string tokenA = await api.LoginAsync(_owner, _login, ct), tokenB = await api.LoginAsync(_owner, _login, ct);
        using var a = new CistaNasV8SigningIdentityClient(origin, tokenA, trust());
        using var b = new CistaNasV8SigningIdentityClient(origin, tokenB, trust());
        CistaNasV8SigningIdentityClient[] devices = [a, b];
        V8OwnerVolumesSession[] sessions = [a.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await a.GetOwnAsync(ct)), _deployment, pin),
            b.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await b.GetOwnAsync(ct)), _deployment, pin)];
        var volumes = new V8OwnOwnerVolume[2];
        byte[][] keys = [[], []];
        try
        {
            for (int index = 0; index < 2; index++)
            {
                var creation = devices[index].PrepareSignedOwnerVolume(sessions[index], crossVolumeIds[index], password, phrase);
                Assert.Equal(V8OwnerVolumeCreation.Created, await devices[index].CreateSignedOwnerVolumeAsync(sessions[index], creation, ct));
                volumes[index] = await devices[index].ConfirmCreatedSignedOwnerVolumeAsync(sessions[index], creation, ct);
                Assert.Equal(crossVolumeIds[index], volumes[index].Scope.VolumeId);
                using var unlock = V8OwnerPasswordBootstrap.Open(volumes[index].Scope, volumes[index].PasswordWrap, password);
                keys[index] = unlock.Borrow().ToArray();
            }
            Assert.False(CryptographicOperations.FixedTimeEquals(keys[0], keys[1]));
            for (int generation = 1; generation <= 2; generation++)
            {
                int currentGeneration = generation;
                bool native = Environment.GetEnvironmentVariable("CISTANAS_QA_PG_RISK_CROSS_VOLUME_NATIVE") == "1";
                V8PinnedReadScope[] parallel;
                if (native)
                {
#if CISTANAS_PG_BROWSER_QA || CISTANAS_PG_NATIVE_QA
                    using var rootCert = X509CertificateLoader.LoadCertificate(_nativeRoot);
                    string caPath = Path.Combine(_runtime, "fixture-cross-volume-ca.pem");
                    File.WriteAllText(caPath, rootCert.ExportCertificatePem());
                    string project = Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_PROJECT")
                        ?? throw new InvalidOperationException("Missing isolated cross volume native fixture project.");
                    await V8StockPgNativeGuiQualification.RunAsync(project, origin, caPath, _deployment, crossVolumeIds[0],
                        pin, _login, phrase, password, ct, crossPeer: crossVolumeIds[1], crossGeneration: currentGeneration);
                    parallel = new V8PinnedReadScope[2];
                    for (int index = 0; index < 2; index++)
                    {
                        var names = Assert.IsType<V8VerifiedNamespace>(await devices[index].ListVerifiedOwnerNamespaceAsync(sessions[index],
                            enrollment.Card, crossVolumeIds[index], 1, keys[index], ct, currentGeneration, ct));
                        parallel[index] = Assert.IsType<V8PinnedReadScope>(Assert.Single(names.Entries).FileScope);
                    }
#else
                    throw new InvalidOperationException("Requires native qualification build.");
#endif
                }
                else
                {
                    using var preparedA = await devices[0].PrepareNormalOwnerStreamAsync(sessions[0], volumes[0], enrollment.Card,
                        CrossVolumeName, CrossVolumeOracle(0, currentGeneration).LongLength, generation == 2 ? CrossVolumeName : null,
                        generation == 2 ? crossVolumeG1[0] : null, generation == 2 ? 1 : 0, password, phrase, ct, ct);
                    using var preparedB = await devices[1].PrepareNormalOwnerStreamAsync(sessions[1], volumes[1], enrollment.Card,
                        CrossVolumeName, CrossVolumeOracle(1, currentGeneration).LongLength, generation == 2 ? CrossVolumeName : null,
                        generation == 2 ? crossVolumeG1[1] : null, generation == 2 ? 1 : 0, password, phrase, ct, ct);
                    using var inputA = new MemoryStream(CrossVolumeOracle(0, currentGeneration), writable: false);
                    using var inputB = new MemoryStream(CrossVolumeOracle(1, currentGeneration), writable: false);
                    parallel = await Task.WhenAll(preparedA.SaveAsync(inputA, ct), preparedB.SaveAsync(inputB, ct));
                }
                Assert.NotEqual(parallel[0].File.FileId, parallel[1].File.FileId);
                for (int index = 0; index < 2; index++)
                {
                    Assert.Equal(crossVolumeIds[index], parallel[index].File.VolumeId);
                    Assert.Equal(currentGeneration, parallel[index].ContentGeneration);
                    if (currentGeneration == 1) crossVolumeG1[index] = parallel[index];
                    else { Assert.Equal(crossVolumeG1[index]!.File, parallel[index].File); crossVolumeG2[index] = parallel[index]; }
                    var names = Assert.IsType<V8VerifiedNamespace>(await devices[index].ListVerifiedOwnerNamespaceAsync(sessions[index],
                        enrollment.Card, crossVolumeIds[index], 1, keys[index], ct, currentGeneration, ct));
                    var liveEntry = Assert.Single(names.Entries);
                    Assert.Equal(CrossVolumeName, liveEntry.RelativePath);
                    Assert.Equal(parallel[index], liveEntry.FileScope);
                    using var reader = await devices[index].OpenVerifiedOwnerPinnedFileAsync(sessions[index], parallel[index],
                        liveEntry.VerifiedMetadata!, keys[index], ct, ct);
                    await VerifyCrossVolumeBytes(reader, index, currentGeneration, native ? "NATIVE_PARALLEL" : "HTTPS_PARALLEL", ct);
                }
            }
            // A fresh ordinary login on the same account sees both independent
            // identities and their exact current content, not a cached alias.
            using var reauth = new CistaNasV8SigningIdentityClient(origin, await api.LoginAsync(_owner, _login, ct), trust());
            var session = reauth.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await reauth.GetOwnAsync(ct)), _deployment, pin);
            for (int index = 0; index < 2; index++)
            {
                var volume = Assert.IsType<V8OwnOwnerVolume>(await reauth.ReadOwnOwnerVolumeAsync(session, crossVolumeIds[index], ct));
                using var unlock = V8OwnerPasswordBootstrap.Open(volume.Scope, volume.PasswordWrap, password);
                byte[] freshKey = unlock.Borrow().ToArray();
                try
                {
                    Assert.Equal(keys[index], freshKey);
                    var names = Assert.IsType<V8VerifiedNamespace>(await reauth.ListVerifiedOwnerNamespaceAsync(session, enrollment.Card,
                        crossVolumeIds[index], 1, freshKey, ct, 2, ct));
                    var entry = Assert.Single(names.Entries);
                    Assert.Equal(crossVolumeG2[index], entry.FileScope);
                    using var reader = await reauth.OpenVerifiedOwnerPinnedFileAsync(session, entry.FileScope!, entry.VerifiedMetadata!, freshKey, ct, ct);
                    await VerifyCrossVolumeBytes(reader, index, 2, "HTTPS_RELOGIN", ct);
                }
                finally { CryptographicOperations.ZeroMemory(freshKey); }
            }
            Console.WriteLine("V8_RISK_CROSS_VOLUME ID=R-080 SAME_OWNER_TWO_LOGINS SAME_NAME DISTINCT_VOLUME_FILE_AND_GROUP_KEYS PARALLEL_G1_G2 RELOGIN");
        }
        finally { foreach (var key in keys) CryptographicOperations.ZeroMemory(key); }
    }

    internal async Task VerifyRetainedCrossVolumeAsync(AppDbContext restored, IStorageProvider objects,
        V8SlotSignerPin pin, V8ContactIdentityCard card, byte[] password, CancellationToken ct)
    {
        Assert.True(CrossVolumeRequested);
        for (int index = 0; index < 2; index++)
        {
            Guid volumeId = crossVolumeIds[index];
            var boot = Assert.IsType<V8SignedOwnerVolumeBootstrap>(await new V8VolumeBootstrap(restored)
                .ReadVerifiedCreationAsync(_deployment, volumeId, pin, ct));
            using var unlock = V8OwnerPasswordBootstrap.Open(boot.Proof.Scope, boot.PasswordWrap, password);
            byte[] key = unlock.Borrow().ToArray();
            try
            {
                var snapshot = Assert.IsType<V8NamespaceSnapshot>(await new V8NamespaceReadService(restored, objects)
                    .ListAsync(_deployment, volumeId, 1, _owner, null, ct));
                var names = V8NamespaceProjection.Open(snapshot, _deployment, volumeId, 1, pin, card, key);
                var entry = Assert.Single(names.Entries);
                Assert.Equal(CrossVolumeName, entry.RelativePath);
                var current = Assert.IsType<V8PinnedReadScope>(entry.FileScope);
                Assert.Equal(crossVolumeG2[index], current);
                var descriptor = await restored.Set<V8FileDescriptorRecord>().AsNoTracking().SingleAsync(r =>
                    r.DeploymentId == _deployment && r.VolumeId == volumeId && r.FileId == current.File.FileId, ct);
                Assert.True(V8InitialNameLineage.TryRead(descriptor, out var initial));
                var prior = Assert.IsType<V8SequentialCommitIntent>(await V8RetainedInitialStreamProof.ReadAsync(restored, current.File,
                    initial!, pin, card, ct));
                Assert.Equal(crossVolumeG1[index], prior.Reservation.Target);
                var next = Assert.IsType<V8SequentialCommitIntent>(await new V8SequentialCommittedReadService(restored)
                    .DescribeNamedOwnForAccountAsync(current, _owner, ct));
                foreach (var proof in new[] { prior, next })
                {
                    var layout = V8ReadManifestCommitment.OpenVerifiedLayout(proof.Reservation.Target, proof.EncryptedMetadata, proof.Dek, key,
                        proof.Objects.Select(c => new V8PinnedChunkMetadata(c.Ordinal, 0, c.CiphertextSha256)).ToArray());
                    using var reader = V8PinnedFileReader.Open(proof.Reservation.Target, layout, key, async (request, destination, token) =>
                    {
                        byte[] bytes = Assert.IsType<byte[]>(await objects.ReadAsync(
                            V8SequentialStagingService.ObjectKey(proof.Reservation, request.Ordinal), token));
                        bytes.AsSpan().CopyTo(destination.Span); return new(request, bytes.Length);
                    }, ct, allowAuthenticatedRamCache: true);
                    await VerifyCrossVolumeBytes(reader, index, checked((int)proof.Reservation.Target.ContentGeneration), "INDEPENDENT", ct);
                }
                var receipts = await restored.Set<V8SaveOperationReceipt>().AsNoTracking().Where(r =>
                    r.DeploymentId == _deployment && r.VolumeId == volumeId && r.FileId == current.File.FileId)
                    .OrderBy(r => r.CompletedGeneration).Select(r => r.CompletedGeneration).ToArrayAsync(ct);
                Assert.Equal(new long?[] { 1, 2 }, receipts);
            }
            finally { CryptographicOperations.ZeroMemory(key); }
        }
        Console.WriteLine("V8_RISK_CROSS_VOLUME ID=R-080 DISTINCT_IDS BOTH_VOLUMES_INDEPENDENT_G1_G2 EXACT_RECEIPTS");
    }

    private static async Task VerifyCrossVolumeBytes(V8PinnedFileReader reader, int index, int generation, string route, CancellationToken ct)
    {
        byte[] expected = CrossVolumeOracle(index, generation);
        Assert.Equal(expected.LongLength, reader.Length);
        byte[] actual = new byte[expected.Length];
        for (int at = 0; at < actual.Length;)
        {
            int got = await reader.ReadAsync(at, actual.AsMemory(at), ct);
            Assert.InRange(got, 1, actual.Length - at); at += got;
        }
        Assert.Equal(expected, actual);
        Console.WriteLine($"V8_RISK_CROSS_VOLUME ID=R-080 ROUTE={route} VOLUME_INDEX={index} GENERATION={generation} SHA={Convert.ToHexString(SHA256.HashData(actual))}");
    }

    internal async Task VerifyRetainedBoundariesAsync(AppDbContext restored, IStorageProvider objects,
        V8SlotSignerPin pin, V8ContactIdentityCard card, byte[] volumePassword, CancellationToken ct)
    {
        Assert.Equal(2, BoundaryVolumeCount);
        foreach (var (volumeId, cases) in new[] { (_boundarySmallVolume!.Value, SmallBoundaries), (_boundaryLargeVolume!.Value, LargeBoundaries) })
        {
            var proof = Assert.IsType<V8SignedOwnerVolumeBootstrap>(await new V8VolumeBootstrap(restored)
                .ReadVerifiedCreationAsync(_deployment, volumeId, pin, ct));
            using var unlock = V8OwnerPasswordBootstrap.Open(proof.Proof.Scope, proof.PasswordWrap, volumePassword);
            byte[] key = unlock.Borrow().ToArray();
            try
            {
                var snapshot = Assert.IsType<V8NamespaceSnapshot>(await new V8NamespaceReadService(restored, objects)
                    .ListAsync(_deployment, volumeId, 1, _owner, null, ct));
                var names = V8NamespaceProjection.Open(snapshot, _deployment, volumeId, 1, pin, card, key);
                Assert.Equal(cases.Length, names.Entries.Count);
                foreach (var item in cases)
                {
                    var entry = Assert.Single(names.Entries, x => x.RelativePath == item.Name);
                    var scope = Assert.IsType<V8PinnedReadScope>(entry.FileScope);
                    Assert.Equal(_boundaryResults[item.Id].FileId, scope.File.FileId);
                    Assert.Equal(1, scope.ContentGeneration);
                    var descriptor = Assert.IsType<V8SequentialCommitIntent>(await new V8SequentialCommittedReadService(restored)
                        .DescribeNamedOwnForAccountAsync(scope, _owner, ct));
                    Assert.Equal(_boundaryResults[item.Id].Stages, descriptor.Objects.Count);
                    var layout = V8ReadManifestCommitment.OpenVerifiedLayout(scope, entry.VerifiedMetadata!, descriptor.Dek, key,
                        descriptor.Objects.Select(c => new V8PinnedChunkMetadata(c.Ordinal, 0, c.CiphertextSha256)).ToArray());
                    using var reader = V8PinnedFileReader.Open(scope, layout, key, async (request, dst, token) =>
                    {
                        byte[] bytes = Assert.IsType<byte[]>(await objects.ReadAsync(
                            V8SequentialStagingService.ObjectKey(descriptor.Reservation, request.Ordinal), token));
                        bytes.AsSpan().CopyTo(dst.Span); return new(request, bytes.Length);
                    }, ct, allowAuthenticatedRamCache: true);
                    string sha = await ReadBoundaryAsync(reader, item, ct);
                    Assert.Equal(_boundaryResults[item.Id].Sha, sha);
                    Console.WriteLine($"V8_RISK_BOUNDARY_RESTORED ID={item.Id} BYTES={item.Length} SHA={sha} OBJECTS={descriptor.Objects.Count}");
                }
                if (volumeId == _boundaryLargeVolume.Value)
                    Assert.DoesNotContain(names.Entries, x => x.RelativePath == "r-014-over-limit.bin");
            }
            finally { CryptographicOperations.ZeroMemory(key); }
        }
        Console.WriteLine("V8_RISK_BOUNDARY_RESTORED ID=R-014 NO_PUBLICATION_EXISTING_SHA_UNCHANGED");
    }

    // Exercise only the disposable real stock HTTPS server after a known
    // successful G1. Each rejected call must preserve the exact catalog,
    // immutable receipts and ordinal declarations before the next attempt.
    private async Task VerifyAuthHttpAsync(Uri origin, Func<HttpClientHandler> trust, string ownerToken,
        V8PinnedReadScope current, Guid committedSave, CancellationToken ct)
    {
        Assert.True(AuthRiskRequested && origin.IsLoopback && origin.Scheme == "https"
            && Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true"
            && Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted");
        _malformedTarget = current.File; _malformedG1Save = committedSave;
        await using var db = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>().UseNpgsql(_connection).Options);
        _malformedDbSha = await CaptureMalformedDbAsync(db, current.File, ct);
        using var http = new HttpClient(trust()) { BaseAddress = origin };
        const string outside = "qa-snapshot-new-recipient", outsidePassword = "synthetic PG new receiver9!";
        // Exact three distinct existing synthetic identities (owner, existing
        // V8 recipient, and account with no share), not unknown-user lookup only.
        foreach (string name in new[] { _owner, Recipient, outside })
        {
            using var response = await http.PostAsJsonAsync("/api/v1/auth/login", new { username = name, password = "synthetic-wrong-credential!" }, ct);
            Assert.Equal(System.Net.HttpStatusCode.Unauthorized, response.StatusCode);
            Assert.Empty(await response.Content.ReadAsByteArrayAsync(ct));
        }
        Console.WriteLine("V8_RISK_AUTH ID=R-169 THREE_EXISTING_ACCOUNTS HTTP401 NO_TOKEN");
        foreach (var (name, password) in new[] { ("", _login), (_owner, ""), ("", "") })
        {
            using var response = await http.PostAsJsonAsync("/api/v1/auth/login", new { username = name, password }, ct);
            Assert.Contains((int)response.StatusCode, new[] { 400, 401 });
            string body = await response.Content.ReadAsStringAsync(ct);
            Assert.DoesNotContain("accessToken", body, StringComparison.OrdinalIgnoreCase);
        }
        Console.WriteLine("V8_RISK_AUTH ID=R-170 EMPTY_NAME_PASSWORD_BOTH NO_TOKEN NO_CRASH");
        var api = new CistaNasApiClient(http);
        string recipientToken = await api.LoginAsync(Recipient, RecipientLogin, ct);
        string outsiderToken = await api.LoginAsync(outside, outsidePassword, ct);
        _ = await api.LoginAsync(_owner, _login, ct); // clears the one expected failure counter
        string unchanged = await V8PostgreSqlLogicalCut.ComputeAsync(db, ct);

        string ownerPath = $"/api/v8/owner/volumes/{current.File.VolumeId:D}/files/{current.File.FileId:D}";
        string q = $"?epoch={current.File.KeyEpoch}&generation=1";
        async Task<HttpResponseMessage> Request(HttpMethod method, string path, string bearer, HttpContent? content = null)
        {
            using var request = new HttpRequestMessage(method, path) { Content = content };
            request.Headers.Authorization = new("Bearer", bearer);
            return await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
        }
        using (var positive = await Request(HttpMethod.Get, ownerPath + q, ownerToken))
            Assert.Equal(System.Net.HttpStatusCode.OK, positive.StatusCode);
        foreach (string bearer in new[] { recipientToken, outsiderToken })
        {
            foreach (string path in new[] { ownerPath + q, ownerPath + "/chunks/0" + q,
                $"/api/v8/owner/volumes/{current.File.VolumeId:D}/files/{Guid.NewGuid():D}" + q })
            {
                using var refused = await Request(HttpMethod.Get, path, bearer);
                Assert.Equal(System.Net.HttpStatusCode.NotFound, refused.StatusCode);
                Assert.Empty(await refused.Content.ReadAsByteArrayAsync(ct));
            }
            var reservedSave = Guid.NewGuid();
            var reservation = new V8SequentialReservation(new(current.File, 2), reservedSave, NewV8Bytes.Length, 1048576);
            using var denied = await Request(HttpMethod.Post, V8SequentialReplacementHttp.NormalResolvedContinuationPath(current.File) + "/begin", bearer,
                JsonContent.Create(reservation));
            Assert.Equal(System.Net.HttpStatusCode.NotFound, denied.StatusCode);
            Assert.Empty(await denied.Content.ReadAsByteArrayAsync(ct));
            Assert.False(await db.Set<V8SequentialAdmissionRecord>().AnyAsync(r => r.SaveId == reservedSave, ct));
        }
        Console.WriteLine("V8_RISK_AUTH ID=R-174 R-175 OWNER_POSITIVE NONOWNER_READ_CHUNK_SAVE_404 NO_ADMISSION");
        var shared = await (from slot in db.V8VolumeSlots.AsNoTracking()
            join grant in db.Set<V8SlotVolume>().AsNoTracking() on slot.SlotId equals grant.SlotId
            join file in db.Set<V8FileDescriptorRecord>().AsNoTracking() on grant.VolumeId equals file.VolumeId
            where slot.DeploymentId == _deployment && slot.RecipientId == Recipient && !grant.IsRevoked
                && file.DeploymentId == _deployment && file.KeyEpoch == grant.Epoch && file.Generation > 0
            orderby file.Generation descending
            select new { slot.SlotId, file.VolumeId, file.FileId, file.KeyEpoch, file.Generation }).FirstAsync(ct);
        string sharedPath = $"/volumes/{shared.VolumeId:D}/files/{shared.FileId:D}";
        string sharedQuery = $"?epoch={shared.KeyEpoch}&generation={shared.Generation}";
        string recipientPath = $"/api/v8/receiver-slots/{shared.SlotId:D}" + sharedPath;
        using (var allowed = await Request(HttpMethod.Get, recipientPath + sharedQuery, recipientToken))
            Assert.Equal(System.Net.HttpStatusCode.OK, allowed.StatusCode);
        using (var denied = await Request(HttpMethod.Get, recipientPath + sharedQuery, outsiderToken))
        {
            Assert.Equal(System.Net.HttpStatusCode.NotFound, denied.StatusCode);
            Assert.Empty(await denied.Content.ReadAsByteArrayAsync(ct));
        }
        using (var proofResponse = await Request(HttpMethod.Get, recipientPath + "/owner-proof" + sharedQuery, recipientToken))
        {
            Assert.Equal(System.Net.HttpStatusCode.OK, proofResponse.StatusCode);
            using var signed = JsonDocument.Parse(await proofResponse.Content.ReadAsByteArrayAsync(ct));
            string proof = signed.RootElement.GetProperty("proof").GetRawText();
            foreach (var (bearer, name) in new[] { (recipientToken, Recipient), (outsiderToken, outside) })
            {
                // An authentic owner's proof replayed by another principal is
                // invalid before catalog lookup (owner ID mismatch).
                using var denied = await Request(HttpMethod.Put, "/api/v8/owner" + sharedPath + "/owner-proof" + sharedQuery,
                    bearer, new StringContent(proof, System.Text.Encoding.UTF8, "application/json"));
                Assert.Equal(System.Net.HttpStatusCode.BadRequest, denied.StatusCode);
                Assert.Empty(await denied.Content.ReadAsByteArrayAsync(ct));
                // Match the authenticated principal's ID in the unsigned JSON
                // while retaining the original owner's signature. The catalog
                // authorization must independently deny the non-owner.
                string accountId = await db.Users.AsNoTracking().Where(u => u.UserName == name).Select(u => u.Id).SingleAsync(ct);
                var changed = System.Text.Json.Nodes.JsonNode.Parse(proof)!.AsObject();
                Assert.NotEqual(accountId, changed["ownerId"]!.GetValue<string>());
                changed["ownerId"] = accountId;
                using var unauthorized = await Request(HttpMethod.Put, "/api/v8/owner" + sharedPath + "/owner-proof" + sharedQuery,
                    bearer, new StringContent(changed.ToJsonString(), System.Text.Encoding.UTF8, "application/json"));
                Assert.Equal(System.Net.HttpStatusCode.NotFound, unauthorized.StatusCode);
                Assert.Empty(await unauthorized.Content.ReadAsByteArrayAsync(ct));
            }
        }
        Console.WriteLine("V8_RISK_AUTH ID=R-176 GRANTED_RECEIVER_READ_200 OWNER_PROOF_REPLAY_400 NONOWNER_CLAIM_404 OUTSIDER_404");
        Assert.Equal(unchanged, await V8PostgreSqlLogicalCut.ComputeAsync(db, ct));
        Assert.Equal(_malformedDbSha, await CaptureMalformedDbAsync(db, current.File, ct));
        // Exercise the real IP sliding-window limiter without changing its
        // settings or repeatedly locking any user. Earlier invalid credentials
        // count toward the same default ten-per-minute budget. Extra valid
        // attempts fill any remaining slots if the window crossed a segment.
        int retrySeconds = 0;
        for (int attempt = 0; attempt < 11; attempt++)
        {
            using var response = await http.PostAsJsonAsync("/api/v1/auth/login", new { username = _owner, password = _login }, ct);
            if (response.StatusCode == System.Net.HttpStatusCode.TooManyRequests)
            {
                var wait = Assert.IsType<TimeSpan>(response.Headers.RetryAfter?.Delta);
                retrySeconds = checked((int)Math.Ceiling(wait.TotalSeconds));
                Assert.InRange(retrySeconds, 1, 60);
                Assert.DoesNotContain("accessToken", await response.Content.ReadAsStringAsync(ct), StringComparison.OrdinalIgnoreCase);
                break;
            }
            Assert.Equal(System.Net.HttpStatusCode.OK, response.StatusCode);
        }
        Assert.True(retrySeconds > 0, "The real auth gate did not reject after exhausting its default window.");
        using (var again = await http.PostAsJsonAsync("/api/v1/auth/login", new { username = _owner, password = _login }, ct))
        {
            Assert.Equal(System.Net.HttpStatusCode.TooManyRequests, again.StatusCode);
            Assert.NotNull(again.Headers.RetryAfter);
            Assert.DoesNotContain("accessToken", await again.Content.ReadAsStringAsync(ct), StringComparison.OrdinalIgnoreCase);
        }
        await Task.Delay(TimeSpan.FromSeconds(65), ct);
        string recoveredToken = await api.LoginAsync(_owner, _login, ct);
        using (var positive = await Request(HttpMethod.Get, ownerPath + q, recoveredToken))
            Assert.Equal(System.Net.HttpStatusCode.OK, positive.StatusCode);
        Assert.Equal(unchanged, await V8PostgreSqlLogicalCut.ComputeAsync(db, ct));
        Assert.Equal(_malformedDbSha, await CaptureMalformedDbAsync(db, current.File, ct));
        Console.WriteLine($"V8_RISK_AUTH ID=R-188 HTTP429 REPEATED_RETRY_AFTER={retrySeconds} RECOVERED_LOGIN OWNER_READ_200 EXACT_DB_UNCHANGED");
        Console.WriteLine("V8_RISK_AUTH EXACT_DB_UNCHANGED NO_ADMISSIONS");
        // Leave the ordinary rate gate untouched and the later profile its
        // original full budget.
        await Task.Delay(TimeSpan.FromSeconds(65), ct);
    }

    private async Task VerifyMalformedHttpAsync(Uri origin, Func<HttpClientHandler> trust, string token,
        V8PinnedReadScope current, Guid committedSave, CancellationToken ct)
    {
        Assert.Equal("true", Environment.GetEnvironmentVariable("GITHUB_ACTIONS"));
        Assert.Equal("github-hosted", Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT"));
        Assert.True(origin.IsLoopback && origin.Scheme == "https");
        Assert.Equal(1L, current.ContentGeneration);
        _malformedTarget = current.File; _malformedG1Save = committedSave;
        await using var db = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>().UseNpgsql(_connection).Options);
        _malformedDbSha = await CaptureMalformedDbAsync(db, current.File, ct);
        using var http = new HttpClient(trust()) { BaseAddress = origin };
        string continuation = V8SequentialReplacementHttp.NormalResolvedContinuationPath(current.File);
        string initial = V8SequentialReplacementHttp.NormalResolvedInitialPath(current.File);
        var reservation = new V8SequentialReservation(new(current.File, 2), Guid.NewGuid(), NewV8Bytes.Length, 1048576);
        string json = JsonSerializer.Serialize(reservation);
        Assert.True(System.Text.Encoding.UTF8.GetByteCount(json) < 4096);
        using var malformed = new StringContent("{", System.Text.Encoding.UTF8, "application/json");
        await Reject("R-306", continuation + "/begin", malformed, 409);
        // Valid JSON plus whitespace: precisely one byte above the declared
        // continuation begin limit. This tests the size gate, not JSON syntax.
        using var huge = new StringContent(json.PadRight(4097), System.Text.Encoding.UTF8, "application/json");
        Assert.Equal(4097L, huge.Headers.ContentLength);
        await Reject("R-307", continuation + "/begin", huge, 400);
        // Expect: 100-continue lets the real server reject a large declared
        // request at headers. No huge buffer exists in this test client.
        using var large = new UnreadableLargeRiskContent(16 * 1024 * 1024);
        using (var request = new HttpRequestMessage(HttpMethod.Post, continuation + "/begin") { Content = large })
        {
            request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);
            request.Headers.ExpectContinue = true;
            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
            Assert.Contains((int)response.StatusCode, new[] { 400, 413 });
            Assert.Equal(0, large.ReadAttempts);
            Assert.Equal(_malformedDbSha, await CaptureMalformedDbAsync(db, current.File, ct));
            Console.WriteLine($"V8_RISK_MALFORMED_LARGE_BODY HTTP={(int)response.StatusCode} DECLARED=16777216 SOURCE_READS=0");
        }
        foreach (var (id, ordinal) in new[] { ("R-308", -1), ("R-309", V8SequentialSavePreparation.MaxSupportedObjects) })
        {
            byte[] body = new byte[44];
            using var content = new ByteArrayContent(body);
            await Reject(id, initial + $"/stage/{committedSave:D}/{ordinal}", content, 400,
                cipherHash: Convert.ToHexString(SHA256.HashData(body)));
        }
        using var emptySave = new StringContent(JsonSerializer.Serialize(reservation with { SaveId = Guid.Empty }), System.Text.Encoding.UTF8, "application/json");
        await Reject("R-317", continuation + "/begin", emptySave, 409);
        var emptyVolume = current.File with { VolumeId = Guid.Empty };
        using var wrongVolume = new StringContent(JsonSerializer.Serialize(reservation with { Target = new(emptyVolume, 2) }), System.Text.Encoding.UTF8, "application/json");
        await Reject("R-318", V8SequentialReplacementHttp.NormalResolvedContinuationPath(emptyVolume) + "/begin", wrongVolume, 404);
        var invalidEpoch = current.File with { KeyEpoch = 0 };
        using var wrongEpoch = new StringContent(JsonSerializer.Serialize(reservation with { Target = new(invalidEpoch, 2) }), System.Text.Encoding.UTF8, "application/json");
        await Reject("R-316-zero", V8SequentialReplacementHttp.NormalResolvedContinuationPath(invalidEpoch) + "/begin", wrongEpoch, 404);
        string[] jwt = token.Split('.');
        Assert.Equal(3, jwt.Length);
        jwt[2] = (jwt[2][0] == 'A' ? "B" : "A") + jwt[2][1..];
        using var tampered = new StringContent(json, System.Text.Encoding.UTF8, "application/json");
        await Reject("R-172", continuation + "/begin", tampered, 401, bearer: string.Join('.', jwt));

        async Task Reject(string id, string path, HttpContent content, int expected, string? cipherHash = null, string? bearer = null)
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, path) { Content = content };
            request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", bearer ?? token);
            if (cipherHash is not null) request.Headers.Add("X-Sequential-Cipher-Sha256", cipherHash);
            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
            Assert.Equal(expected, (int)response.StatusCode);
            if (expected == 404) Assert.Empty(await response.Content.ReadAsByteArrayAsync(ct));
            Assert.Equal(_malformedDbSha, await CaptureMalformedDbAsync(db, current.File, ct));
            Console.WriteLine($"V8_RISK_MALFORMED ID={id} HTTP={expected} EXACT_DB_UNCHANGED");
        }
    }

    private sealed class UnreadableLargeRiskContent : HttpContent
    {
        private readonly long length;
        internal int ReadAttempts;
        internal UnreadableLargeRiskContent(long length)
        {
            this.length = length;
            Headers.ContentType = new("application/json");
        }
        protected override bool TryComputeLength(out long value) { value = length; return true; }
        protected override Task SerializeToStreamAsync(Stream stream, System.Net.TransportContext? context)
        {
            Interlocked.Increment(ref ReadAttempts);
            throw new IOException("The oversized request must be rejected before source read.");
        }
    }

    private static async Task<string> CaptureMalformedDbAsync(AppDbContext db, V8FileDekContext f, CancellationToken ct)
    {
        var descriptors = await db.Set<V8FileDescriptorRecord>().AsNoTracking().Where(r =>
            r.DeploymentId == f.DeploymentId && r.VolumeId == f.VolumeId && r.FileId == f.FileId).ToArrayAsync(ct);
        Assert.Equal(1, Assert.Single(descriptors).Generation);
        var nodes = await db.Set<V8NamespaceNodeRecord>().AsNoTracking().Where(r =>
            r.DeploymentId == f.DeploymentId && r.VolumeId == f.VolumeId && r.FileId == f.FileId).OrderBy(r => r.NodeId).ToArrayAsync(ct);
        Assert.Single(nodes);
        var admissions = await db.Set<V8SequentialAdmissionRecord>().AsNoTracking().Where(r =>
            r.DeploymentId == f.DeploymentId && r.VolumeId == f.VolumeId && r.FileId == f.FileId).OrderBy(r => r.SaveId).ToArrayAsync(ct);
        Assert.Single(admissions);
        var ordinals = await db.Set<V8SequentialOrdinalRecord>().AsNoTracking().Where(r =>
            r.DeploymentId == f.DeploymentId && r.VolumeId == f.VolumeId && r.FileId == f.FileId).OrderBy(r => r.SaveId).ThenBy(r => r.Ordinal).ToArrayAsync(ct);
        Assert.Equal(2, ordinals.Length);
        var receipts = await db.Set<V8SaveOperationReceipt>().AsNoTracking().Where(r =>
            r.DeploymentId == f.DeploymentId && r.VolumeId == f.VolumeId && r.FileId == f.FileId).OrderBy(r => r.SaveId).ToArrayAsync(ct);
        Assert.Equal(1, Assert.Single(receipts).CompletedGeneration);
        Assert.False(await db.Set<V8DeltaAdmissionRecord>().AsNoTracking().AnyAsync(r =>
            r.DeploymentId == f.DeploymentId && r.VolumeId == f.VolumeId && r.FileId == f.FileId, ct));
        Assert.False(await db.V8VolumeAuthorities.AsNoTracking().AnyAsync(r => r.DeploymentId == f.DeploymentId && r.VolumeId == Guid.Empty, ct));
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(new { descriptors, nodes, admissions, ordinals, receipts });
        return Convert.ToHexString(SHA256.HashData(bytes));
    }

    internal async Task VerifyRetainedMalformedHttpAsync(AppDbContext independent, IStorageProvider live, IStorageProvider restored, CancellationToken ct)
    {
        var f = _malformedTarget ?? throw new InvalidOperationException("Malformed risk baseline missing.");
        Assert.Equal(_malformedDbSha, await CaptureMalformedDbAsync(independent, f, ct));
        var committed = new V8SequentialReservation(new(f, 1), _malformedG1Save, NewV8Bytes.Length, 1048576);
        string filePrefix = FormattableString.Invariant($"/{f.DeploymentId:N}/{f.VolumeId:N}/{f.FileId:N}/");
        string[] expected = Enumerable.Range(0, 2).Select(i => V8SequentialStagingService.ObjectKey(committed, i)).Order(StringComparer.Ordinal).ToArray();
        foreach (var storage in new[] { live, restored })
        {
            var keys = await storage.ListAsync(null, ct);
            Assert.Equal(expected, keys.Where(k => k.Contains(filePrefix, StringComparison.Ordinal)).Order(StringComparer.Ordinal).ToArray());
            Assert.Empty(keys.Where(k => k.Contains($"/{f.DeploymentId:N}/{Guid.Empty:N}/", StringComparison.Ordinal)));
        }
        Console.WriteLine("V8_RISK_MALFORMED_RESTORED_DB_AND_LIVE_OBJECT_KEYS_EXACT");
    }

    // Only run after the final independent paired backup has been verified.
    // Deliberately leaves two non-ready G2 admissions in the disposable live
    // fixture; never promotes, deletes, credits or claims these are restorable.
    internal async Task<(Guid FileId, Guid SaveId, Guid VolumeId, long Length)[]> VerifyMismatchedSourcesAsync(
        IReadOnlyList<V8QuiescedLocalPair.VolumeCut> cuts, V8SlotSignerPin pin, V8ContactIdentityCard card,
        byte[] volumePassword, byte[] phrase)
    {
        Assert.True(BoundaryQualificationRequested && NamedInitialRecoveryRequested);
        var failed = new List<(Guid FileId, Guid SaveId, Guid VolumeId, long Length)>();
        await RunAsync(true, cuts, async (api, token, origin, trust, ct) =>
        {
            // Separate volume scopes so a deliberately unfinished admission cannot
            // block the second negative test or disguise a source-length failure.
            foreach (var item in new[]
            {
                (Id: "R-019", Volume: _boundarySmallVolume!.Value, Prior: SmallBoundaries[3], Declared: 1048577, Actual: 1048576, Short: true),
                (Id: "R-020", Volume: _boundaryLargeVolume!.Value, Prior: LargeBoundaries[0], Declared: 1048576, Actual: 1048577, Short: false)
            })
            {
                using var observed = new MixedWriterObserver(trust());
                using var client = new CistaNasV8SigningIdentityClient(origin, token, observed);
                var identity = Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync(ct));
                var session = client.BindOwnerVolumes(identity, _deployment, pin);
                var volume = Assert.IsType<V8OwnOwnerVolume>(await client.ReadOwnOwnerVolumeAsync(session, item.Volume, ct));
                using var unlock = V8OwnerPasswordBootstrap.Open(volume.Scope, volume.PasswordWrap, volumePassword);
                byte[] key = unlock.Borrow().ToArray();
                try
                {
                    var before = Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(
                        session, card, item.Volume, 1, key, ct, 0, ct));
                    var prior = Assert.Single(before.Entries, e => e.RelativePath == item.Prior.Name);
                    var scope = Assert.IsType<V8PinnedReadScope>(prior.FileScope);
                    Assert.Equal(1, scope.ContentGeneration);
                    using var draft = await client.PrepareNormalOwnerStreamAsync(session, volume, card,
                        item.Prior.Name, item.Declared, item.Prior.Name, scope, before.CatalogRevision,
                        volumePassword, phrase, ct, ct);
                    Assert.Equal(2, draft.Target.ContentGeneration);
                    Assert.Equal(scope.File, draft.Target.File);
                    int writes = observed.Writes, stages = observed.Stages;
                    using var body = new PatternSource(item.Actual, 213, 1);
                    if (item.Short) await Assert.ThrowsAsync<EndOfStreamException>(() => draft.SaveAsync(body, ct));
                    else await Assert.ThrowsAsync<InvalidDataException>(() => draft.SaveAsync(body, ct));
                    Assert.Equal(item.Actual, body.BytesRead);
                    Assert.Equal(stages + 1, observed.Stages);
                    Assert.Equal(writes + 2, observed.Writes); // one begin and one complete staged chunk; no final
                    Assert.False(draft.CanConfirmFinal);
                    using var correct = new PatternSource(item.Declared, 214, 1);
                    await Assert.ThrowsAsync<InvalidOperationException>(() => draft.SaveAsync(correct, ct));
                    Assert.Equal(0, correct.BytesRead);
                    Assert.Equal(writes + 2, observed.Writes);

                    // A fresh ordinary login and read proves the old file, not
                    // the failed draft or the original local buffer, is visible.
                    string freshToken = await api.LoginAsync(_owner, _login, ct);
                    using var fresh = new CistaNasV8SigningIdentityClient(origin, freshToken, trust());
                    var freshIdentity = Assert.IsType<V8OwnSigningIdentity>(await fresh.GetOwnAsync(ct));
                    var freshSession = fresh.BindOwnerVolumes(freshIdentity, _deployment, pin);
                    var after = Assert.IsType<V8VerifiedNamespace>(await fresh.ListVerifiedOwnerNamespaceAsync(
                        freshSession, card, item.Volume, 1, key, ct, before.CatalogRevision, ct));
                    Assert.Equal(before.CatalogRevision, after.CatalogRevision);
                    Assert.Equal(before.Entries.OrderBy(e => e.RelativePath).Select(e => e.FileScope).ToArray(),
                        after.Entries.OrderBy(e => e.RelativePath).Select(e => e.FileScope).ToArray());
                    var entry = Assert.Single(after.Entries, e => e.RelativePath == item.Prior.Name);
                    Assert.Equal(scope, entry.FileScope);
                    using var reader = await fresh.OpenVerifiedOwnerPinnedFileAsync(freshSession, scope, entry.VerifiedMetadata!, key, ct, ct);
                    string sha = await ReadBoundaryAsync(reader, item.Prior, ct);
                    Assert.Equal(_boundaryResults[item.Prior.Id].Sha, sha);
                    failed.Add((scope.File.FileId, draft.Operation, item.Volume, item.Declared));
                    Console.WriteLine($"V8_RISK_SOURCE_MISMATCH ID={item.Id} DECLARED={item.Declared} ACTUAL={item.Actual} ONE_STAGE NO_FINAL REPLAY_REFUSED OLD_G1_SHA={sha}");
                }
                finally { CryptographicOperations.ZeroMemory(key); }
            }
        });
        Assert.Equal(2, failed.Count);
        return failed.ToArray();
    }

    // A deferred receipt-only constraint trigger is a test DB barrier, not a
    // product fault hook. The app is killed while PostgreSQL is actually at
    // COMMIT; either complete transaction outcome is valid after disconnect.
    internal byte[] CrashReplacementBytes => NewV8Bytes.Select(b => (byte)(b ^ 0xA5)).ToArray();
    internal async Task<(V8PinnedReadScope Original, Guid SaveId, long Published)> VerifyCommitCrashAsync(
        IReadOnlyList<V8QuiescedLocalPair.VolumeCut> cuts, V8SlotSignerPin pin, V8ContactIdentityCard card,
        byte[] volumePassword, byte[] phrase)
    {
        Assert.True(CommitCrashRequested && Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true"
            && Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted");
        var connection = new Npgsql.NpgsqlConnectionStringBuilder(_connection);
        Assert.Equal("127.0.0.1", connection.Host);
        Assert.StartsWith("backup_mixed", connection.Database);
        Process? stockHost = null;
        V8PinnedReadScope? original = null;
        Guid saveId = Guid.Empty;
        long published = 0;
        await RunAsync(true, cuts, async (api, token, origin, trust, ct) =>
        {
            using var client = new CistaNasV8SigningIdentityClient(origin, token, trust());
            var identity = Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync(ct));
            var session = client.BindOwnerVolumes(identity, _deployment, pin);
            var volume = Assert.IsType<V8OwnOwnerVolume>(await client.ReadOwnOwnerVolumeAsync(session, NewVolume, ct));
            using var unlock = V8OwnerPasswordBootstrap.Open(volume.Scope, volume.PasswordWrap, volumePassword);
            byte[] group = unlock.Borrow().ToArray();
            try
            {
                var before = Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(
                    session, card, NewVolume, 1, group, ct, 0, ct));
                var entry = Assert.Single(before.Entries, e => e.RelativePath == NewV8Name);
                original = Assert.IsType<V8PinnedReadScope>(entry.FileScope);
                Assert.Equal(1, original.ContentGeneration);
                using var draft = await client.PrepareNormalOwnerStreamAsync(session, volume, card,
                    NewV8Name, NewV8Bytes.Length, NewV8Name, original, before.CatalogRevision,
                    volumePassword, phrase, ct, ct);
                saveId = draft.Operation;
                Assert.Equal(2, draft.Target.ContentGeneration);
                Assert.Equal(original.File, draft.Target.File);
                int gate = RandomNumberGenerator.GetInt32(1, int.MaxValue);
                await using var blocker = new Npgsql.NpgsqlConnection(_connection);
                await blocker.OpenAsync(ct);
                async Task ExecuteAsync(string sql)
                {
                    await using var cmd = new Npgsql.NpgsqlCommand(sql, blocker);
                    await cmd.ExecuteNonQueryAsync(ct);
                }
                await ExecuteAsync($"SELECT pg_advisory_lock({gate}::bigint)");
                bool triggerInstalled = false, released = false;
                string? relayControl = null, relayTrace = null;
                try
                {
                    await ExecuteAsync($"""
                        CREATE FUNCTION qa_r091_commit_gate() RETURNS trigger LANGUAGE plpgsql AS $$
                        BEGIN PERFORM pg_advisory_xact_lock({gate}::bigint); RETURN NEW; END $$;
                        CREATE CONSTRAINT TRIGGER qa_r091_commit_gate
                        AFTER INSERT OR UPDATE ON "V8SaveOperationReceipts"
                        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
                        WHEN (NEW."SaveId" = '{saveId:D}'::uuid AND NEW."CompletedGeneration" = 2)
                        EXECUTE FUNCTION qa_r091_commit_gate();
                        """);
                    triggerInstalled = true;
                    using var source = new MemoryStream(CrashReplacementBytes, writable: false);
                    Task<V8PinnedReadScope> saving = draft.SaveAsync(source, ct);
                    int? pid = null;
                    using var wait = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    wait.CancelAfter(TimeSpan.FromSeconds(75));
                    while (pid is null)
                    {
                        Assert.False(saving.IsCompleted, "Save completed before the deferred commit barrier.");
                        await using var inspect = new Npgsql.NpgsqlCommand($"""
                            SELECT l.pid FROM pg_locks l JOIN pg_stat_activity a ON a.pid=l.pid
                            WHERE l.locktype='advisory' AND l.objid={gate}::oid AND NOT l.granted
                                AND a.wait_event_type='Lock' AND a.wait_event='advisory'
                                AND a.query ILIKE '%COMMIT%'
                            """, blocker);
                        if (await inspect.ExecuteScalarAsync(wait.Token) is int waitingPid) pid = waitingPid;
                        else await Task.Delay(100, wait.Token);
                    }
                    Assert.True(draft.CanConfirmFinal);
                    Assert.Equal(source.Length, source.Position);
                    await using (var db = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>().UseNpgsql(_connection).Options))
                    {
                        var old = await db.Set<V8FileDescriptorRecord>().AsNoTracking().SingleAsync(r =>
                            r.DeploymentId == _deployment && r.VolumeId == NewVolume && r.FileId == original.File.FileId, ct);
                        Assert.Equal(1, old.Generation);
                        Assert.False(await db.Set<V8SaveOperationReceipt>().AnyAsync(r => r.SaveId == saveId && r.CompletedGeneration != null, ct));
                        Assert.Equal(2, await db.Set<V8SequentialOrdinalRecord>().CountAsync(r => r.SaveId == saveId, ct));
                    }
                    Console.WriteLine($"V8_RISK_COMMIT_CRASH_BARRIER SAVE={saveId:N} SOURCE={source.Position} STAGED=2 DB_G1 UNCOMMITTED");
                    var host = Assert.IsType<Process>(stockHost);
                    Assert.False(host.HasExited);
                    if (DbDisconnectRequested)
                    {
                        // The only backend selected is the isolated candidate's
                        // own exact advisory-gated COMMIT, never the DB server or
                        // any other backend. Terminate it while the gate is held.
                        await using var terminate = new Npgsql.NpgsqlCommand(
                            "SELECT pg_terminate_backend(@pid) WHERE EXISTS (SELECT 1 FROM pg_stat_activity WHERE pid=@pid AND datname=current_database())", blocker);
                        terminate.Parameters.AddWithValue("pid", pid!.Value);
                        Assert.True(await terminate.ExecuteScalarAsync(ct) is true);
                        using var rolledBack = CancellationTokenSource.CreateLinkedTokenSource(ct);
                        rolledBack.CancelAfter(TimeSpan.FromSeconds(30));
                        while (true)
                        {
                            await using var inspect = new Npgsql.NpgsqlCommand(
                                "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=@pid)", blocker);
                            inspect.Parameters.AddWithValue("pid", pid.Value);
                            if (await inspect.ExecuteScalarAsync(rolledBack.Token) is false) break;
                            await Task.Delay(50, rolledBack.Token);
                        }
                        // The gate is still held; the terminated transaction
                        // cannot race the unlock and publish its G2.
                        await using (var rolled = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>().UseNpgsql(_connection).Options))
                        {
                            Assert.Equal(1L, (await rolled.Set<V8FileDescriptorRecord>().AsNoTracking().SingleAsync(r =>
                                r.DeploymentId == _deployment && r.VolumeId == NewVolume && r.FileId == original.File.FileId, ct)).Generation);
                            Assert.False(await rolled.Set<V8SaveOperationReceipt>().AnyAsync(r => r.SaveId == saveId && r.CompletedGeneration != null, ct));
                        }
                        Assert.False(host.HasExited);
                    }
                    else if (DbPostCommitRequested)
                    {
                        var runner = Path.GetFullPath(Environment.GetEnvironmentVariable("RUNNER_TEMP")!) + Path.DirectorySeparatorChar;
                        relayControl = Path.GetFullPath(Environment.GetEnvironmentVariable("CISTANAS_QA_PG_POSTCOMMIT_CONTROL")!);
                        relayTrace = Path.GetFullPath(Environment.GetEnvironmentVariable("CISTANAS_QA_PG_POSTCOMMIT_TRACE")!);
                        Assert.StartsWith(runner, relayControl); Assert.StartsWith(runner, relayTrace);
                        Assert.False(File.Exists(relayControl)); Assert.False(File.Exists(relayTrace));
                        // The deferred receipt-only trigger identifies this exact
                        // backend while its COMMIT is still waiting. Arm before unlock.
                        await File.WriteAllTextAsync(relayControl + ".next", JsonSerializer.Serialize(new { pid = pid!.Value }), ct);
                        File.Move(relayControl + ".next", relayControl, overwrite: false);
                    }
                    else
                    {
                        host.Kill(entireProcessTree: true);
                        await host.WaitForExitAsync(ct);
                        Assert.NotEqual(0, host.ExitCode);
                    }
                    await ExecuteAsync($"SELECT pg_advisory_unlock({gate}::bigint)");
                    released = true;
                    // Do not terminate the PG backend or force rollback. Observe
                    // whether the already-issued COMMIT completed or rolled back.
                    var failure = await Record.ExceptionAsync(async () => await saving.WaitAsync(ct));
                    Assert.NotNull(failure);
                    using var settle = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    settle.CancelAfter(TimeSpan.FromSeconds(45));
                    while (true)
                    {
                        await using var inspect = new Npgsql.NpgsqlCommand($"SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid={pid.Value})", blocker);
                        if (await inspect.ExecuteScalarAsync(settle.Token) is false) break;
                        await Task.Delay(100, settle.Token);
                    }
                    await using var finalDb = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>().UseNpgsql(_connection).Options);
                    var current = await finalDb.Set<V8FileDescriptorRecord>().AsNoTracking().SingleAsync(r =>
                        r.DeploymentId == _deployment && r.VolumeId == NewVolume && r.FileId == original.File.FileId, ct);
                    published = current.Generation;
                    Assert.InRange(published, 1, 2);
                    if (DbPostCommitRequested)
                    {
                        Assert.False(host.HasExited);
                        Assert.True(File.Exists(relayTrace));
                        string trace = Assert.Single(await File.ReadAllLinesAsync(relayTrace!, ct));
                        using (var hit = JsonDocument.Parse(trace))
                        {
                            Assert.Equal(pid.Value, hit.RootElement.GetProperty("pid").GetInt32());
                            Assert.Equal("COMMIT_COMPLETE_DROPPED", hit.RootElement.GetProperty("event").GetString());
                        }
                        Assert.Equal(2L, published);
                        Assert.Equal(2L, (await finalDb.Set<V8SaveOperationReceipt>().AsNoTracking().SingleAsync(r => r.SaveId == saveId, ct)).CompletedGeneration);
                        Assert.Equal(2, await finalDb.Set<V8SequentialOrdinalRecord>().CountAsync(r => r.SaveId == saveId, ct));
                        Assert.True(draft.CanConfirmFinal);
                        Console.WriteLine($"V8_RISK_PG_POSTCOMMIT ID=R-113 REAL_COMMIT_COMPLETE_DROPPED G2_CURRENT ONE_RECEIPT STAGED=2 SERVER_ALIVE SAVE={saveId:N}");
                        File.Delete(relayControl!); relayControl = null;
                        await ExecuteAsync("""
                            DROP TRIGGER qa_r091_commit_gate ON "V8SaveOperationReceipts";
                            DROP FUNCTION qa_r091_commit_gate();
                            """);
                        triggerInstalled = false;
                        var retry = await draft.SaveAsync(null, ct);
                        Assert.Equal(draft.Target, retry);
                        Assert.Equal(retry, await draft.SaveAsync(null, ct));
                        await using var retriedDb = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>().UseNpgsql(_connection).Options);
                        Assert.Equal(2L, (await retriedDb.Set<V8FileDescriptorRecord>().AsNoTracking().SingleAsync(r =>
                            r.DeploymentId == _deployment && r.VolumeId == NewVolume && r.FileId == original.File.FileId, ct)).Generation);
                        Assert.Equal(2L, (await retriedDb.Set<V8SaveOperationReceipt>().AsNoTracking().SingleAsync(r => r.SaveId == saveId, ct)).CompletedGeneration);
                        Assert.Equal(2, await retriedDb.Set<V8SequentialOrdinalRecord>().CountAsync(r => r.SaveId == saveId, ct));
                        Console.WriteLine($"V8_RISK_PG_POSTCOMMIT EXACT_FINAL_RETRY SAVE={saveId:N} G2 ONE_RECEIPT STAGED=2 NO_NEW_SOURCE");
                        return;
                    }
                    if (DbDisconnectRequested)
                    {
                        Assert.Equal(1, published);
                        Assert.False(await finalDb.Set<V8SaveOperationReceipt>().AnyAsync(r => r.SaveId == saveId && r.CompletedGeneration != null, ct));
                        Assert.Equal(2, await finalDb.Set<V8SequentialOrdinalRecord>().CountAsync(r => r.SaveId == saveId, ct));
                        Assert.True(draft.CanConfirmFinal);
                        Assert.False(host.HasExited);
                        var unchanged = Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(
                            session, card, NewVolume, 1, group, ct, 0, ct));
                        var retained = Assert.Single(unchanged.Entries, e => e.RelativePath == NewV8Name);
                        Assert.Equal(original, retained.FileScope);
                        using (var reader = await client.OpenVerifiedOwnerPinnedFileAsync(session, original, retained.VerifiedMetadata!, group, ct, ct,
                            allowAuthenticatedRamCache: true))
                        {
                            byte[] actual = new byte[NewV8Bytes.Length];
                            for (int offset = 0; offset < actual.Length;)
                            {
                                int n = await reader.ReadAsync(offset, actual.AsMemory(offset), ct);
                                Assert.InRange(n, 1, actual.Length - offset); offset += n;
                            }
                            Assert.Equal(NewV8Bytes, actual);
                            Console.WriteLine($"V8_RISK_DB_DISCONNECT ID=R-112 ACTUAL_COMMIT_BACKEND_TERMINATED G1={Convert.ToHexString(SHA256.HashData(actual))} NO_RECEIPT STAGED=2 SERVER_ALIVE");
                        }
                        await ExecuteAsync("""
                            DROP TRIGGER qa_r091_commit_gate ON "V8SaveOperationReceipts";
                            DROP FUNCTION qa_r091_commit_gate();
                            """);
                        triggerInstalled = false;
                        // The previous plaintext source was consumed. Reuse only
                        // the exact captured final intent and operation ID.
                        var retry = await draft.SaveAsync(null, ct);
                        Assert.Equal(draft.Target, retry);
                        var same = await draft.SaveAsync(null, ct);
                        Assert.Equal(retry, same);
                        await using var retriedDb = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>().UseNpgsql(_connection).Options);
                        var retried = await retriedDb.Set<V8FileDescriptorRecord>().AsNoTracking().SingleAsync(r =>
                            r.DeploymentId == _deployment && r.VolumeId == NewVolume && r.FileId == original.File.FileId, ct);
                        Assert.Equal(2L, retried.Generation);
                        Assert.Equal(2L, (await retriedDb.Set<V8SaveOperationReceipt>().AsNoTracking().SingleAsync(r => r.SaveId == saveId, ct)).CompletedGeneration);
                        Assert.Equal(2, await retriedDb.Set<V8SequentialOrdinalRecord>().CountAsync(r => r.SaveId == saveId, ct));
                        published = retry.ContentGeneration;
                        Console.WriteLine($"V8_RISK_DB_DISCONNECT ID=R-112 EXACT_FINAL_RETRY SAVE={saveId:N} G2 ONE_RECEIPT STAGED=2 NO_NEW_SOURCE");
                        return;
                    }
                    var receipts = await finalDb.Set<V8SaveOperationReceipt>().AsNoTracking().Where(r => r.SaveId == saveId).ToArrayAsync(ct);
                    if (published == 1) Assert.DoesNotContain(receipts, r => r.CompletedGeneration != null);
                    else Assert.Equal(2, Assert.Single(receipts).CompletedGeneration);
                    Assert.Equal(2, await finalDb.Set<V8SequentialOrdinalRecord>().CountAsync(r => r.SaveId == saveId, ct));
                    Console.WriteLine($"V8_RISK_COMMIT_CRASH_ATOMIC G{published} EXACT_RECEIPT_STATE STAGED=2 REAL_PROCESS_EXIT");
                }
                finally
                {
                    if (relayControl is not null) File.Delete(relayControl);
                    if (!released) await ExecuteAsync($"SELECT pg_advisory_unlock({gate}::bigint)");
                    if (triggerInstalled) await ExecuteAsync("""
                        DROP TRIGGER qa_r091_commit_gate ON "V8SaveOperationReceipts";
                        DROP FUNCTION qa_r091_commit_gate();
                        """);
                }
            }
            finally { CryptographicOperations.ZeroMemory(group); }
        }, expectedCrash: !DbDisconnectRequested && !DbPostCommitRequested, hostStarted: host => stockHost = host);
        Assert.NotEqual(Guid.Empty, saveId);
        return (Assert.IsType<V8PinnedReadScope>(original), saveId, published);
    }

    // Use a normal login against a disposable stock server with an explicit
    // one-minute JWT. No new expiry policy, stored credentials or fake clock.
    internal Task VerifyTokenExpiryAsync(IReadOnlyList<V8QuiescedLocalPair.VolumeCut> cuts,
        V8SlotSignerPin pin, V8ContactIdentityCard card, byte[] volumePassword, byte[] phrase)
        => RunAsync(true, cuts, async (api, token, origin, trust, ct) =>
        {
            Assert.True(TokenExpiryRequested);
            var tokenParts = token.Split('.');
            Assert.Equal(3, tokenParts.Length);
            string payload = tokenParts[1].Replace('-', '+').Replace('_', '/');
            payload = payload.PadRight((payload.Length + 3) / 4 * 4, '=');
            using var jwtPayload = JsonDocument.Parse(Convert.FromBase64String(payload));
            var expires = DateTimeOffset.FromUnixTimeSeconds(jwtPayload.RootElement.GetProperty("exp").GetInt64());
            Assert.InRange((expires - DateTimeOffset.UtcNow).TotalSeconds, 30, 60);
            using var observed = new MixedWriterObserver(trust());
            using var client = new CistaNasV8SigningIdentityClient(origin, token, observed);
            var identity = Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync(ct));
            var session = client.BindOwnerVolumes(identity, _deployment, pin);
            var volume = Assert.IsType<V8OwnOwnerVolume>(await client.ReadOwnOwnerVolumeAsync(session, NewVolume, ct));
            using var unlock = V8OwnerPasswordBootstrap.Open(volume.Scope, volume.PasswordWrap, volumePassword);
            byte[] group = unlock.Borrow().ToArray();
            try
            {
                var before = Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(
                    session, card, NewVolume, 1, group, ct, 0, ct));
                var prior = Assert.Single(before.Entries, e => e.RelativePath == NewV8Name);
                var scope = Assert.IsType<V8PinnedReadScope>(prior.FileScope);
                Assert.Equal(1, scope.ContentGeneration);
                var capacity = Assert.IsType<V8OwnerWriterInitialCapacity>(
                    await client.ReadNormalWriterInitialCapacityAsync(session, NewVolume, ct));
                // Prepare while authorized but do not submit a reservation or
                // source. Check rejected stale-token save after expiry.
                using var draft = await client.PrepareNormalOwnerStreamAsync(session, volume, card,
                    NewV8Name, NewV8Bytes.Length, NewV8Name, scope, before.CatalogRevision,
                    volumePassword, phrase, ct, ct);
                Assert.Equal(2, draft.Target.ContentGeneration);
                Assert.Equal(scope.File, draft.Target.File);
                int writes = observed.Writes, stages = observed.Stages, denied = observed.UnauthorizedResponses;
                async Task WaitUntil(DateTimeOffset when)
                {
                    var remaining = when - DateTimeOffset.UtcNow;
                    Assert.True(remaining > TimeSpan.Zero, "Fixture missed the requested JWT time boundary.");
                    await Task.Delay(remaining, ct);
                }
                await WaitUntil(expires.AddSeconds(-5));
                Assert.True(DateTimeOffset.UtcNow < expires);
                Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync(ct));
                await WaitUntil(expires.AddSeconds(5));
                Assert.InRange((DateTimeOffset.UtcNow - expires).TotalSeconds, 0, 25);
                Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync(ct));
                await WaitUntil(expires.AddSeconds(35));
                Assert.True(DateTimeOffset.UtcNow > expires.AddSeconds(30));
                var expired = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetOwnAsync(ct));
                Assert.Equal(System.Net.HttpStatusCode.Unauthorized, expired.StatusCode);
                using var body = new PatternSource(NewV8Bytes.Length, 171, 1);
                int beforeSaveDenied = observed.UnauthorizedResponses;
                var failed = await Record.ExceptionAsync(() => draft.SaveAsync(body, ct));
                Assert.True(failed is HttpRequestException or InvalidDataException, "Stale save was not rejected by the authenticated transport.");
                Assert.True(observed.UnauthorizedResponses > beforeSaveDenied);
                Assert.True(observed.UnauthorizedResponses > denied);
                Assert.Equal(0, body.BytesRead);
                Assert.Equal(writes, observed.Writes);
                Assert.Equal(stages, observed.Stages);
                Assert.False(draft.CanConfirmFinal);

                // A fresh ordinary login must see the same authenticated old
                // generation and byte content, not a partially published draft.
                string freshToken = await api.LoginAsync(_owner, _login, ct);
                using var fresh = new CistaNasV8SigningIdentityClient(origin, freshToken, trust());
                var freshIdentity = Assert.IsType<V8OwnSigningIdentity>(await fresh.GetOwnAsync(ct));
                var freshSession = fresh.BindOwnerVolumes(freshIdentity, _deployment, pin);
                var after = Assert.IsType<V8VerifiedNamespace>(await fresh.ListVerifiedOwnerNamespaceAsync(
                    freshSession, card, NewVolume, 1, group, ct, before.CatalogRevision, ct));
                Assert.Equal(before.CatalogRevision, after.CatalogRevision);
                Assert.Equal(before.Entries.OrderBy(e => e.RelativePath).Select(e => e.FileScope),
                    after.Entries.OrderBy(e => e.RelativePath).Select(e => e.FileScope));
                var freshCapacity = Assert.IsType<V8OwnerWriterInitialCapacity>(
                    await fresh.ReadNormalWriterInitialCapacityAsync(freshSession, NewVolume, ct));
                Assert.Equal(capacity, freshCapacity);
                var entry = Assert.Single(after.Entries, e => e.RelativePath == NewV8Name);
                using var reader = await fresh.OpenVerifiedOwnerPinnedFileAsync(freshSession, scope, entry.VerifiedMetadata!, group, ct, ct);
                Assert.Equal(NewV8Bytes.LongLength, reader.Length);
                byte[] read = new byte[NewV8Bytes.Length];
                for (int offset = 0; offset < read.Length;)
                {
                    int count = await reader.ReadAsync(offset, read.AsMemory(offset), ct);
                    Assert.InRange(count, 1, read.Length - offset); offset += count;
                }
                Assert.Equal(NewV8Bytes, read);
                Console.WriteLine($"V8_RISK_TOKEN_EXPIRY BEFORE=200 WITHIN_SKEW=200 AFTER=401 STALE_SAVE_401 SOURCE_0 NO_STAGE NO_FINAL OLD_G1_SHA={Convert.ToHexString(SHA256.HashData(read))}");
            }
            finally { CryptographicOperations.ZeroMemory(group); }
        }, tokenMinutes: 1);

    private static string BoundaryOracleSha(BoundaryCase item)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] bytes = new byte[65536];
        for (int offset = 0; offset < item.Length;)
        {
            int count = Math.Min(bytes.Length, item.Length - offset);
            PatternSource.Fill(bytes.AsSpan(0, count), offset, item.Seed, 1);
            hash.AppendData(bytes, 0, count); offset += count;
        }
        return Convert.ToHexString(hash.GetHashAndReset());
    }

    private static async Task<string> ReadBoundaryAsync(V8PinnedFileReader reader, BoundaryCase item, CancellationToken ct)
    {
        Assert.Equal(item.Length, reader.Length);
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] received = new byte[65536], expected = new byte[65536];
        try
        {
            for (int offset = 0; offset < item.Length;)
            {
                int requested = Math.Min(received.Length, item.Length - offset);
                int count = await reader.ReadAsync(offset, received.AsMemory(0, requested), ct);
                Assert.InRange(count, 1, requested);
                PatternSource.Fill(expected.AsSpan(0, count), offset, item.Seed, 1);
                Assert.True(received.AsSpan(0, count).SequenceEqual(expected.AsSpan(0, count)));
                hash.AppendData(received, 0, count); offset += count;
            }
            Assert.Equal(0, await reader.ReadAsync(item.Length, received.AsMemory(0, 1), ct));
            // Verify the authenticated zero-length chunk instead of merely hashing no bytes.
            if (item.Length == 0) Assert.True(await reader.MatchesVerifiedChunkAsync(0, ReadOnlyMemory<byte>.Empty, ct));
            return Convert.ToHexString(hash.GetHashAndReset());
        }
        finally
        {
            CryptographicOperations.ZeroMemory(received); CryptographicOperations.ZeroMemory(expected);
        }
    }

    // An explicitly admitted mixed production profile, not a change to
    // legacy or strict writer defaults. Exercise more roots than the old
    // default and a forward-only G3 replacement whose file has more ordinals
    // than the changed-chunk budget.
    private async Task VerifyPracticalCapacityAsync(CistaNasV8SigningIdentityClient client,
        V8OwnerVolumesSession session, V8OwnOwnerVolume volume, V8IdentityEnrollment enrollment,
        byte[] key, byte[] phrase, MixedWriterObserver observed, CancellationToken ct,
        CistaNasApiClient api, Uri origin, Func<HttpClientHandler> trust, V8SlotSignerPin pin,
        Func<V8FileDekContext, Guid, CancellationToken, Task>? activeBackupCheck)
    {
        var capacity = Assert.IsType<V8OwnerWriterInitialCapacity>(
            await client.ReadNormalWriterInitialCapacityAsync(session, NewVolume, ct));
        Assert.Equal(PracticalRoots, capacity.InitialRootLimit);
        Assert.Equal(PracticalRoots - 1, capacity.AvailableInitialRoots);
        Assert.Equal(PracticalMaxLength, capacity.MaxNewPlainLength);
        byte[] basis = Argon2idKdf.Derive(phrase, enrollment.Salt, timeCost: 4,
            memoryKiB: 65536, parallelism: 4, length: 32);
        try
        {
            using (var tooLarge = V8CommunicationIdentity.CreateScopedSignerFromArgonBase(basis,
                enrollment.Salt, 1, _deployment, session.Pin))
            {
                int before = observed.Writes;
                var rejected = await Assert.ThrowsAsync<V8InitialCapacityException>(() => client.PrepareNormalOwnerStreamWithCryptoAsync(
                    session, volume, enrollment.Card, "oversized.bin", PracticalMaxLength + 1, null, null, 0,
                    key, tooLarge, ct, ct));
                Assert.Equal(V8InitialCapacityFailure.FileTooLarge, rejected.Failure);
                Assert.Equal(PracticalRoots - 1, rejected.AvailableRoots);
                Assert.Equal(PracticalRoots, rejected.RootLimit);
                Assert.Equal(PracticalMaxLength, rejected.MaxBytes);
                Assert.Equal(PracticalMaxLength + 1, rejected.RequestedBytes);
                Assert.Equal(before, observed.Writes);
            }
            V8PinnedReadScope? last = null;
            await using var faultInventory = (DbDiskFullRequested || S3DelayRequested || S3KeyCollisionRequested || S3CapacityRequested || StockS3FaultRequested || OrdinalRiskRequested) ? OpenFaultInventory() : null;
            S3StorageProvider OpenFaultInventory()
            {
                Assert.True(origin.IsLoopback && Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true"
                    && Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted");
                var endpoint = new Uri(Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_SEAWEED")!);
                Assert.True(endpoint.IsLoopback && endpoint.Scheme == "http" && endpoint.Port > 1024);
                Assert.StartsWith("qa-mixed-v8-", _v8Bucket);
                var sdk = new Amazon.S3.AmazonS3Client(Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_SEAWEED_ACCESS")!,
                    Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_SEAWEED_SECRET")!, new Amazon.S3.AmazonS3Config
                    {
                        RegionEndpoint = Amazon.RegionEndpoint.USEast1,
                        ServiceURL = endpoint.AbsoluteUri, ForcePathStyle = true,
                    });
                return S3KeyCollisionRequested
                    ? new S3StorageProvider(_v8Bucket, "us-east-1", endpoint.AbsoluteUri, _prefix, sdk,
                        new CistaNAS.Web.Configuration.S3ConditionalRequestOptions(), enableImmutableCreate: true, isolatedImmutableFixture: true)
                    : new S3StorageProvider(_v8Bucket, "us-east-1", endpoint.AbsoluteUri, _prefix, sdk);
            }
            using var peerWire = ConcurrentReadRiskRequested ? new MixedWriterObserver(trust()) : null;
            string? peerToken = peerWire is not null ? await api.LoginAsync(_owner, _login, ct) : null;
            using var readPeer = peerWire is not null
                ? new CistaNasV8SigningIdentityClient(origin, peerToken!, peerWire) : null;
            using var peerLifetime = CancellationTokenSource.CreateLinkedTokenSource(ct);
            V8PinnedFileReader? heldG1 = null, heldG2 = null;
            bool g1LeaseConfirmed = false;
            try
            {
                for (int generation = 1; generation <= 3; generation++)
                {
                    using var signer = V8CommunicationIdentity.CreateScopedSignerFromArgonBase(basis,
                        enrollment.Salt, 1, _deployment, session.Pin);
                    using var draft = await client.PrepareNormalOwnerStreamWithCryptoAsync(session, volume,
                        enrollment.Card, LargeName, LargeLength, last is null ? null : LargeName, last, 0,
                        key, signer, ct, ct);
                    // Separate authenticated reader, opened on G1 before writer B commits G2.
                    CistaNasV8SigningIdentityClient.NormalOwnerStreamDraft? peerDraft = null;
                    if (readPeer is not null && generation == 2)
                    {
                        var peerIdentity = Assert.IsType<V8OwnSigningIdentity>(await readPeer.GetOwnAsync(ct));
                        var peerSession = readPeer.BindOwnerVolumes(peerIdentity, _deployment, pin);
                        var old = Assert.IsType<V8VerifiedNamespace>(await readPeer.ListVerifiedOwnerNamespaceAsync(
                            peerSession, enrollment.Card, NewVolume, 1, key, peerLifetime.Token, 0, ct));
                        var oldEntry = Assert.Single(old.Entries, e => e.RelativePath == LargeName);
                        Assert.Equal(last, oldEntry.FileScope);
                        heldG1 = await readPeer.OpenVerifiedOwnerPinnedFileAsync(peerSession, last!, oldEntry.VerifiedMetadata!, key, peerLifetime.Token, ct);
                        // Separately authenticate and prepare a different G2 operation against the exact same G1.
                        var peerSigner = V8CommunicationIdentity.CreateScopedSignerFromArgonBase(basis, enrollment.Salt, 1, _deployment, peerSession.Pin);
                        try
                        {
                            peerDraft = await readPeer.PrepareNormalOwnerStreamWithCryptoAsync(peerSession, volume, enrollment.Card,
                                LargeName, LargeLength, LargeName, last, 0, key, peerSigner, peerLifetime.Token, ct);
                        }
                        catch { peerSigner.Dispose(); throw; }
                        Assert.NotEqual(draft.Operation, peerDraft.Operation);
                        Assert.Equal(draft.Target, peerDraft.Target);
                    }
                    using var retainedPeerDraft = peerDraft;
                    var retainedPeerHandle = generation == 2 ? heldG1 : null;
                    if (retainedPeerHandle is not null)
                    {
                        byte[] head = new byte[65536], oracle = new byte[65536];
                        PatternSource.Fill(oracle, 0, 73, 1);
                        Assert.Equal(head.Length, await retainedPeerHandle.ReadAsync(0, head, ct));
                        Assert.Equal(oracle, head);
                        Console.WriteLine("V8_RISK_CONCURRENT_READ_G1_BEFORE_G2_COMMIT");
                    }
                    using var body = new PatternSource(LargeLength, 73, generation);
                    int stages = observed.Stages;
                    if (S3InitialCapacityRequested && generation == 1)
                    {
                        observed.ArmInitialCapacityRisk(draft.Target.File, draft.Operation, _connection);
                        observed.OrdinalInventory = faultInventory;
                        observed.FaultInventory = faultInventory;
                    }
                    if (ReplayRiskRequested && generation == 2)
                    {
                        Assert.Equal("true", Environment.GetEnvironmentVariable("GITHUB_ACTIONS"));
                        Assert.Equal("github-hosted", Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT"));
                        _replayG2Save = draft.Operation;
                        observed.ArmReplayRisk(draft.Target.File, draft.Operation, _connection);
                        observed.OrdinalInventory = faultInventory;
                        if (StockS3FaultRequested || S3CapacityRequested || S3DelayRequested)
                        {
                            observed.FaultInventory = faultInventory;
                            observed.FaultPathPrefix = "/" + _v8Bucket + "/" + _prefix.TrimEnd('/') + "/";
                        }
                        if (DbReadOnlyRequested)
                            observed.CaptureReadOnlyObjects = CaptureReadOnlyObjectsAsync;
                        if (retainedPeerDraft is not null)
                        {
                            observed.AfterFirstStage = async () =>
                            {
                                // A has actually staged its first ciphertext ordinal while G1 remains current.
                                // B now attempts a distinct G2 save before A can finalize.
                                using var competingBody = new PatternSource(LargeLength, 99, 2);
                                var error = await Record.ExceptionAsync(() => retainedPeerDraft.SaveAsync(competingBody, ct));
                                Assert.True(error is HttpRequestException or InvalidDataException, "Competing save must be rejected.");
                                Assert.Equal(0, competingBody.BytesRead);
                                Assert.Equal(0, peerWire!.Stages);
                                Assert.False(retainedPeerDraft.CanConfirmFinal);
                                await using var db = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>().UseNpgsql(_connection).Options);
                                Guid loser = retainedPeerDraft.Operation;
                                Assert.False(await db.Set<V8SequentialAdmissionRecord>().AnyAsync(r => r.SaveId == loser, ct));
                                Assert.False(await db.Set<V8SequentialOrdinalRecord>().AnyAsync(r => r.SaveId == loser, ct));
                                Assert.False(await db.Set<V8SaveOperationReceipt>().AnyAsync(r => r.SaveId == loser, ct));
                                Console.WriteLine($"V8_RISK_CONCURRENT_SAVE_G2_LOSER_REJECTED HTTP={peerWire.LastBeginStatus} SOURCE_0 STAGE_0 NO_ADMISSION_NO_RECEIPT");
                            };
                        }
                    }
                    if (activeBackupCheck is not null && generation == 2)
                    {
                        Assert.False(ReplayRiskRequested || S3InitialCapacityRequested);
                        var file = draft.Target.File;
                        var save = draft.Operation;
                        observed.OrdinaryStageCheck = (file, save, stop => activeBackupCheck(file, save, stop));
                    }
                    if (InterruptionRiskRequested && generation == 2)
                    {
                        // First final attempt never reaches server; its one automatic
                        // retry commits but response is lost. Only the exact captured
                        // final may now be replayed, without reading another source.
                        await Assert.ThrowsAsync<V8SequentialUnknownResultException>(() => draft.SaveAsync(body, ct));
                        Assert.True(draft.CanConfirmFinal);
                        Assert.Equal(LargeLength, body.BytesRead);
                        last = await draft.SaveAsync(null, ct);
                        Console.WriteLine("V8_RISK_INTERRUPTION_EXPLICIT_FINAL_REPLAY_NO_SOURCE");
                    }
                    else last = await draft.SaveAsync(body, ct);
                    if (activeBackupCheck is not null && generation == 2)
                        Assert.Null(observed.OrdinaryStageCheck);
                    if (S3InitialCapacityRequested && generation == 1)
                        await observed.FinishInitialCapacityRiskAsync(ct);
                    if (ReplayRiskRequested && generation == 2) observed.FinishReplayRisk();
                    if (retainedPeerHandle is not null)
                    {
                        byte[] next = Enumerable.Repeat((byte)0xA6, 65536).ToArray();
                        byte[] sentinel = next.ToArray(), oldOracle = new byte[next.Length];
                        const int readOffset = 1048576;
                        PatternSource.Fill(oldOracle, readOffset, 73, 1);
                        // An exact old-generation read must never silently return new bytes.
                        bool oldStillReadable = false;
                        try
                        {
                            Assert.Equal(next.Length, await retainedPeerHandle.ReadAsync(readOffset, next, ct));
                            Assert.Equal(oldOracle, next);
                            oldStillReadable = true;
                            g1LeaseConfirmed = true;
                        }
                        catch (HttpRequestException error) when (error.StatusCode is System.Net.HttpStatusCode.NotFound or System.Net.HttpStatusCode.Conflict)
                        {
                            Assert.Equal(sentinel, next);
                            Console.WriteLine($"V8_RISK_CONCURRENT_READ_G1_INVALIDATED HTTP={(int)error.StatusCode!} DESTINATION_UNCHANGED");
                        }
                        if (oldStillReadable)
                        {
                            // Negative controls: a prior-generation request is not
                            // legal merely because it knows the generation or another
                            // login's token. No old descriptor is reopened.
                            string lease = Assert.IsType<string>(peerWire!.LastReadLease);
                            Assert.True(Guid.TryParseExact(lease, "N", out _));
                            string path = $"/api/v8/owner/volumes/{NewVolume:D}/files/{last.File.FileId:D}";
                            string query = $"?epoch={last.File.KeyEpoch}&generation=1";
                            using var raw = new HttpClient(trust()) { BaseAddress = origin };
                            raw.DefaultRequestHeaders.Authorization = new("Bearer", peerToken);
                            using (var noLease = await raw.GetAsync(path + "/chunks/1" + query, ct))
                                Assert.Equal(System.Net.HttpStatusCode.NotFound, noLease.StatusCode);
                            using (var noDescriptor = await raw.GetAsync(path + query, ct))
                                Assert.Equal(System.Net.HttpStatusCode.NotFound, noDescriptor.StatusCode);
                            using var otherLogin = new HttpClient(trust()) { BaseAddress = origin };
                            otherLogin.DefaultRequestHeaders.Authorization = new("Bearer", await api.LoginAsync(_owner, _login, ct));
                            using var copied = new HttpRequestMessage(HttpMethod.Get, path + "/chunks/1" + query);
                            copied.Headers.Add("X-Cista-V8-Read-Lease", lease);
                            using var unauthorized = await otherLogin.SendAsync(copied, ct);
                            Assert.Equal(System.Net.HttpStatusCode.NotFound, unauthorized.StatusCode);
                            using var wrongAccount = new HttpClient(trust()) { BaseAddress = origin };
                            wrongAccount.DefaultRequestHeaders.Authorization = new("Bearer", await api.LoginAsync(Recipient, RecipientLogin, ct));
                            async Task DeniedAsync(HttpClient wire, string requestPath, string readLease)
                            {
                                using var request = new HttpRequestMessage(HttpMethod.Get, requestPath);
                                request.Headers.Add("X-Cista-V8-Read-Lease", readLease);
                                using var response = await wire.SendAsync(request, ct);
                                Assert.Equal(System.Net.HttpStatusCode.NotFound, response.StatusCode);
                            }
                            await DeniedAsync(wrongAccount, path + "/chunks/1" + query, lease);
                            await DeniedAsync(raw, path + "/chunks/1" + query, Guid.NewGuid().ToString("N"));
                            await DeniedAsync(raw, path + "/chunks/1" + $"?epoch={last.File.KeyEpoch + 1}&generation=1", lease);
                            await DeniedAsync(raw, $"/api/v8/owner/volumes/{NewVolume:D}/files/{Guid.NewGuid():D}/chunks/1" + query, lease);
                            await DeniedAsync(raw, path + "/chunks/1" + $"?epoch={last.File.KeyEpoch}&generation=3", lease);
                            // A recipient account must not convert an owner token into historical access.
                            Console.WriteLine("V8_RISK_CONCURRENT_READ_LEASE_WRONG_ACCOUNT_TOKEN_EPOCH_FILE_GENERATION_DENIED");
                            Console.WriteLine("V8_RISK_CONCURRENT_READ_LEASE_NO_REOPEN_NO_TOKEN_OTHER_LOGIN_DENIED");
                            using var oldHash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                            await VerifyPatternAsync(retainedPeerHandle, LargeLength, 73, 1, oldHash, ct);
                            Console.WriteLine($"V8_RISK_CONCURRENT_READ_G1_PINNED_FULL_SHA={Convert.ToHexString(oldHash.GetHashAndReset())}");
                        }
                        var peerIdentity = Assert.IsType<V8OwnSigningIdentity>(await readPeer!.GetOwnAsync(ct));
                        var peerSession = readPeer.BindOwnerVolumes(peerIdentity, _deployment, pin);
                        var latest = Assert.IsType<V8VerifiedNamespace>(await readPeer.ListVerifiedOwnerNamespaceAsync(
                            peerSession, enrollment.Card, NewVolume, 1, key, peerLifetime.Token, 0, ct));
                        var latestEntry = Assert.Single(latest.Entries, e => e.RelativePath == LargeName);
                        Assert.Equal(last, latestEntry.FileScope);
                        heldG2 = await readPeer.OpenVerifiedOwnerPinnedFileAsync(peerSession, last, latestEntry.VerifiedMetadata!, key, peerLifetime.Token, ct);
                        using var latestHash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                        await VerifyPatternAsync(heldG2, LargeLength, 73, 2, latestHash, ct);
                        Console.WriteLine($"V8_RISK_CONCURRENT_READ_G2_REOPEN_FULL_SHA={Convert.ToHexString(latestHash.GetHashAndReset())}");
                    }
                    Assert.Equal(generation, last.ContentGeneration);
                    Assert.Equal(LargeLength, body.BytesRead);
                    Assert.InRange(body.MaxRead, 1, 1024 * 1024);
                    if (generation == 3)
                        Assert.Equal(1, observed.Stages - stages);
                    var current = Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(
                        session, enrollment.Card, NewVolume, 1, key, ct, 0, ct));
                    var exact = Assert.Single(current.Entries, x => x.RelativePath == LargeName);
                    Assert.Equal(last, exact.FileScope);
                    using var reader = await client.OpenVerifiedOwnerPinnedFileAsync(session, last,
                        exact.VerifiedMetadata!, key, ct, ct);
                    if (S3DelayRequested && generation == 1)
                    {
                        var reservation = new V8SequentialReservation(last, draft.Operation, LargeLength, 1048576);
                        string path = "/" + _v8Bucket + "/" + _prefix.TrimEnd('/') + "/" + V8SequentialStagingService.ObjectKey(reservation, 0);
                        byte[] destination = Enumerable.Repeat((byte)0xA6, 65536).ToArray(), sentinel = destination.ToArray();
                        await RequireDelayedDeadlineAsync("GET", path, async stop =>
                        {
                            _ = await reader.ReadAsync(0, destination, stop);
                        }, ct);
                        Assert.Equal(sentinel, destination);
                        Console.WriteLine("V8_RISK_S3_DELAY ID=R-111 ACTUAL_GET_DELAY CLIENT_DEADLINE DESTINATION_UNCHANGED");
                    }
                    using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                    await VerifyPatternAsync(reader, LargeLength, 73, generation, hash, ct);
                    Console.WriteLine($"V8_MIXED_LARGE_FORWARD G{generation} BYTES={LargeLength} MAX_READ={body.MaxRead} SHA={Convert.ToHexString(hash.GetHashAndReset())}");
                }
                if (g1LeaseConfirmed)
                {
                    Assert.Equal(3, last!.ContentGeneration);
                    using var oldestHash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                    using var middleHash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                    await VerifyPatternAsync(Assert.IsType<V8PinnedFileReader>(heldG1), LargeLength, 73, 1, oldestHash, ct);
                    await VerifyPatternAsync(Assert.IsType<V8PinnedFileReader>(heldG2), LargeLength, 73, 2, middleHash, ct);
                    Console.WriteLine($"V8_RISK_CONCURRENT_READ_AFTER_G3 G1={Convert.ToHexString(oldestHash.GetHashAndReset())} G2={Convert.ToHexString(middleHash.GetHashAndReset())}");
                }
            }
            finally { heldG2?.Dispose(); heldG1?.Dispose(); }
            // Five changed full pages exceed the four MiB retained comparison
            // budget. The rejected forward source must not reserve/stage any
            // write and its previous generation stays visible.
            int writes = observed.Writes;
            using (var signer = V8CommunicationIdentity.CreateScopedSignerFromArgonBase(basis,
                enrollment.Salt, 1, _deployment, session.Pin))
            using (var draft = await client.PrepareNormalOwnerStreamWithCryptoAsync(session, volume,
                enrollment.Card, LargeName, LargeLength, LargeName, last, 0, key, signer, ct, ct))
            using (var body = new PatternSource(LargeLength, 73, 4))
                await Assert.ThrowsAsync<V8SparseForwardChangeBudgetException>(() => draft.SaveAsync(body, ct));
            Assert.Equal(writes, observed.Writes);
            // Prepare while there is room, but do not reserve or read a body.
            // Another sequence consumes all remaining roots before confirmation.
            using var waitingSigner = V8CommunicationIdentity.CreateScopedSignerFromArgonBase(basis,
                enrollment.Salt, 1, _deployment, session.Pin);
            using var waitingDraft = await client.PrepareNormalOwnerStreamWithCryptoAsync(session, volume,
                enrollment.Card, "prepared-before-capacity-filled.bin", 1, null, null, 0, key, waitingSigner, ct, ct);
            Assert.Equal(writes, observed.Writes);
            Dictionary<string, V8PinnedReadScope>? beforeLastRoot = null;
            if (RootBoundaryRequested)
            {
                Assert.True(origin.IsLoopback && Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true"
                    && Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted");
                Assert.Equal(ExpandedRootBoundaryRequested ? 128 : 64, PracticalRoots);
            }
            if (CapacityRaceRequested)
            {
                Assert.True(origin.IsLoopback && Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true"
                    && Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted");
                Assert.Equal(3, PracticalRoots);
                var oneLeft = Assert.IsType<V8OwnerWriterInitialCapacity>(
                    await client.ReadNormalWriterInitialCapacityAsync(session, NewVolume, ct));
                Assert.Equal(1, oneLeft.AvailableInitialRoots);
                using var raceWire = new MixedWriterObserver(trust());
                using var peer = new CistaNasV8SigningIdentityClient(origin, await api.LoginAsync(_owner, _login, ct), raceWire);
                var peerSession = peer.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await peer.GetOwnAsync(ct)), _deployment, pin);
                var (name, length, seed, generation) = SmallFile(0);
                using var signerA = V8CommunicationIdentity.CreateScopedSignerFromArgonBase(basis, enrollment.Salt, 1, _deployment, session.Pin);
                using var signerB = V8CommunicationIdentity.CreateScopedSignerFromArgonBase(basis, enrollment.Salt, 1, _deployment, peerSession.Pin);
                using var a = await client.PrepareNormalOwnerStreamWithCryptoAsync(session, volume, enrollment.Card,
                    name, length, null, null, 0, key, signerA, ct, ct);
                using var b = await peer.PrepareNormalOwnerStreamWithCryptoAsync(peerSession, volume, enrollment.Card,
                    name, length, null, null, 0, key, signerB, ct, ct);
                Assert.NotEqual(a.Target.File.FileId, b.Target.File.FileId);
                Assert.NotEqual(a.Operation, b.Operation);
                // Both actual normal begin requests pass their independent
                // client preflight before either reaches the server.
                int atGate = 0;
                var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                async Task BothBegin(CancellationToken stop)
                {
                    if (Interlocked.Increment(ref atGate) == 2) gate.TrySetResult();
                    await gate.Task.WaitAsync(TimeSpan.FromSeconds(20), stop);
                }
                observed.BeforeBegin = BothBegin;
                raceWire.BeforeBegin = BothBegin;
                using var bodyA = new PatternSource(length, seed, generation);
                using var bodyB = new PatternSource(length, seed + 89, generation);
                V8PinnedReadScope? resultA = null, resultB = null;
                int stagesA = observed.Stages, stagesB = raceWire.Stages;
                async Task<Exception?> SaveA() => await Record.ExceptionAsync(async () => { resultA = await a.SaveAsync(bodyA, ct); });
                async Task<Exception?> SaveB() => await Record.ExceptionAsync(async () => { resultB = await b.SaveAsync(bodyB, ct); });
                var errors = await Task.WhenAll(SaveA(), SaveB());
                Assert.Equal(2, atGate);
                Assert.True((resultA is not null) != (resultB is not null));
                bool aWon = resultA is not null;
                var winner = aWon ? a : b;
                var loser = aWon ? b : a;
                Assert.Null(errors[aWon ? 0 : 1]);
                Assert.True(errors[aWon ? 1 : 0] is HttpRequestException or InvalidDataException or V8InitialCapacityException);
                Assert.Equal(winner.Target, aWon ? resultA : resultB);
                Assert.Equal(length, aWon ? bodyA.BytesRead : bodyB.BytesRead);
                Assert.Equal(0, aWon ? bodyB.BytesRead : bodyA.BytesRead);
                Assert.Equal(0, aWon ? raceWire.Stages - stagesB : observed.Stages - stagesA);
                Assert.False(loser.CanConfirmFinal);
                await using (var db = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>().UseNpgsql(_connection).Options))
                {
                    Assert.False(await db.Set<V8SequentialAdmissionRecord>().AnyAsync(r => r.SaveId == loser.Operation, ct));
                    Assert.False(await db.Set<V8SequentialOrdinalRecord>().AnyAsync(r => r.SaveId == loser.Operation, ct));
                    Assert.False(await db.Set<V8SaveOperationReceipt>().AnyAsync(r => r.SaveId == loser.Operation, ct));
                    Assert.Equal(1L, (await db.Set<V8SaveOperationReceipt>().AsNoTracking().SingleAsync(r => r.SaveId == winner.Operation, ct)).CompletedGeneration);
                }
                capacityRaceWinnerSeed = aWon ? seed : seed + 89;
                Console.WriteLine($"V8_RISK_CAPACITY_RACE ID=R-073 R-082 TWO_REAL_BEGIN SAME_NAME_DISTINCT_IDS ONE_WINNER LOSER_HTTP={(aWon ? raceWire.LastBeginStatus : observed.LastBeginStatus)} SOURCE_0 STAGE_0 NO_ADMISSION_NO_RECEIPT");
            }
            else for (int n = 0; n < PracticalRoots - 2; n++)
            {
                if (RootBoundaryRequested && n == PracticalRoots - 3)
                {
                    var oneLeft = Assert.IsType<V8OwnerWriterInitialCapacity>(
                        await client.ReadNormalWriterInitialCapacityAsync(session, NewVolume, ct));
                    Assert.Equal(1, oneLeft.AvailableInitialRoots);
                    var pre = Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(
                        session, enrollment.Card, NewVolume, 1, key, ct, 0, ct));
                    Assert.Equal(PracticalRoots - 1, pre.Entries.Count);
                    beforeLastRoot = pre.Entries.ToDictionary(e => e.RelativePath,
                        e => Assert.IsType<V8PinnedReadScope>(e.FileScope), StringComparer.Ordinal);
                    Assert.Equal(PracticalRoots - 1, beforeLastRoot.Values.Select(e => e.File.FileId).Distinct().Count());
                    Console.WriteLine($"V8_RISK_ROOT_BOUNDARY COUNT={PracticalRoots - 1} UNIQUE_IDS REMAINING=1");
                }
                var (name, length, seed, generation) = SmallFile(n);
                using var signer = V8CommunicationIdentity.CreateScopedSignerFromArgonBase(basis,
                    enrollment.Salt, 1, _deployment, session.Pin);
                using var draft = await client.PrepareNormalOwnerStreamWithCryptoAsync(session, volume,
                    enrollment.Card, name, length, null, null, 0, key, signer, ct, ct);
                using var body = new PatternSource(length, seed, generation);
                Assert.Equal(1, (await draft.SaveAsync(body, ct)).ContentGeneration);
                Assert.Equal(length, body.BytesRead);
            }
            var full = Assert.IsType<V8OwnerWriterInitialCapacity>(
                await client.ReadNormalWriterInitialCapacityAsync(session, NewVolume, ct));
            Assert.Equal(0, full.AvailableInitialRoots);
            writes = observed.Writes;
            using (var body = new PatternSource(1, 17, 1))
            {
                var rejectedAtConfirm = await Assert.ThrowsAsync<V8InitialCapacityException>(() => waitingDraft.SaveAsync(body, ct));
                Assert.Equal(V8InitialCapacityFailure.NoReservationSlots, rejectedAtConfirm.Failure);
                Assert.Equal(0L, body.BytesRead);
                Assert.False(waitingDraft.CanConfirmFinal);
                Assert.Equal(writes, observed.Writes);
            }
            Console.WriteLine("V8_MIXED_NEW_FILE_CAPACITY_CHANGED_BEFORE_CONFIRM NO_BODY NO_WRITE");
            using (var signer = V8CommunicationIdentity.CreateScopedSignerFromArgonBase(basis,
                enrollment.Salt, 1, _deployment, session.Pin))
            {
                var rejected = await Assert.ThrowsAsync<V8InitialCapacityException>(() => client.PrepareNormalOwnerStreamWithCryptoAsync(
                    session, volume, enrollment.Card, "extra-root.bin", 1, null, null, 0, key, signer, ct, ct));
                Assert.Equal(V8InitialCapacityFailure.NoReservationSlots, rejected.Failure);
                Assert.Equal(0, rejected.AvailableRoots);
                Assert.Equal(PracticalRoots, rejected.RootLimit);
                Assert.Equal(PracticalMaxLength, rejected.MaxBytes);
            }
            Assert.Equal(writes, observed.Writes);
            var listing = Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(
                session, enrollment.Card, NewVolume, 1, key, ct, 0, ct));
            Assert.Equal(PracticalRoots, listing.Entries.Count);
            if (RootBoundaryRequested)
            {
                Assert.NotNull(beforeLastRoot);
                Assert.Equal(PracticalRoots, listing.Entries.Select(e => e.FileScope!.File.FileId).Distinct().Count());
                foreach (var (name, priorScope) in beforeLastRoot!)
                    Assert.Equal(priorScope, Assert.Single(listing.Entries, e => e.RelativePath == name).FileScope);
                Console.WriteLine($"V8_RISK_ROOT_BOUNDARY COUNT={PracticalRoots} EXACT_PREVIOUS_IDS AND_COUNT{PracticalRoots+1}_REJECTED SOURCE_0 NO_WRITE");
                if (ExpandedRootBoundaryRequested)
                {
                    await using var db = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>().UseNpgsql(_connection).Options);
                    var rows = await db.Set<V8SequentialAdmissionRecord>().AsNoTracking()
                        .Where(r => r.DeploymentId == _deployment && r.VolumeId == NewVolume).ToArrayAsync(ct);
                    Assert.Equal(129, rows.Length);
                    Assert.Equal(128, rows.Select(r => r.FileId).Distinct().Count());
                    Assert.Equal(1, rows.Count(r => r.ExpectedGeneration == 1));
                    Console.WriteLine("V8_RISK_ROOT_EXPANDED RETAINED_ADMISSIONS=129 ROOTS=128 COMPLETE_LINEAGES");
                }
            }
            using var aggregate = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            foreach (var (name, length, seed, generation) in PracticalFiles())
            {
                var exact = Assert.Single(listing.Entries, x => x.RelativePath == name);
                Assert.Equal(generation, exact.FileScope!.ContentGeneration);
                using var reader = await client.OpenVerifiedOwnerPinnedFileAsync(session, exact.FileScope,
                    exact.VerifiedMetadata!, key, ct, ct);
                await VerifyPatternAsync(reader, length, seed, generation, aggregate, ct);
            }
            practicalSha = Convert.ToHexString(aggregate.GetHashAndReset());
            if (RootBoundaryRequested)
                Console.WriteLine($"V8_RISK_ROOT_BOUNDARY LIVE_ALL_{PracticalRoots}_INCLUDING_INITIAL_G1 FULL_REMAINING_{PracticalRoots-1}_SHA={practicalSha}");
            Console.WriteLine($"V8_MIXED_PRACTICAL_ROOTS COUNT={PracticalRoots} SPARSE_G3_ONE_STAGE OVERFLOW_NO_WRITE FULL_SHA={practicalSha}");
        }
        finally { CryptographicOperations.ZeroMemory(basis); }
    }

    internal async Task VerifyRetainedPracticalAsync(AppDbContext restored, IStorageProvider objects,
        V8VerifiedNamespace projection, string owner, byte[] groupKey, CancellationToken ct)
    {
        Assert.Equal(PracticalRoots, projection.Entries.Count);
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        foreach (var (name, length, seed, generation) in PracticalFiles())
        {
            var entry = Assert.Single(projection.Entries, x => x.RelativePath == name);
            var scope = Assert.IsType<V8PinnedReadScope>(entry.FileScope);
            Assert.Equal(generation, scope.ContentGeneration);
            if (generation == 3)
            {
                var delta = Assert.IsType<V8DeltaCommitted>(await V8DeltaCommittedStore
                    .DescribeNamedOwnForAccountAsync(restored, scope, owner, ct));
                Assert.Single(delta.Intent.Chunks.Where(c => c.Changed));
                var layout = V8ReadManifestCommitment.OpenVerifiedLayout(scope, entry.VerifiedMetadata!,
                    delta.Intent.Dek, groupKey, delta.Objects.Select(c =>
                        new V8PinnedChunkMetadata(c.Ordinal, c.Revision, c.Sha256)).ToArray());
                using var reader = V8PinnedFileReader.Open(scope, layout, groupKey, async (request, target, token) =>
                {
                    byte[] bytes = Assert.IsType<byte[]>(await objects.ReadAsync(delta.Objects[request.Ordinal].Key, token));
                    bytes.AsSpan().CopyTo(target.Span); return new(request, bytes.Length);
                }, ct);
                await VerifyPatternAsync(reader, length, seed, generation, hash, ct);
            }
            else
            {
                var descriptor = Assert.IsType<V8SequentialCommitIntent>(await new V8SequentialCommittedReadService(restored)
                    .DescribeNamedOwnForAccountAsync(scope, owner, ct));
                var layout = V8ReadManifestCommitment.OpenVerifiedLayout(scope, entry.VerifiedMetadata!,
                    descriptor.Dek, groupKey, descriptor.Objects.Select(c =>
                        new V8PinnedChunkMetadata(c.Ordinal, 0, c.CiphertextSha256)).ToArray());
                using var reader = V8PinnedFileReader.Open(scope, layout, groupKey, async (request, target, token) =>
                {
                    byte[] bytes = Assert.IsType<byte[]>(await objects.ReadAsync(
                        V8SequentialStagingService.ObjectKey(descriptor.Reservation, request.Ordinal), token));
                    bytes.AsSpan().CopyTo(target.Span); return new(request, bytes.Length);
                }, ct);
                await VerifyPatternAsync(reader, length, seed, generation, hash, ct);
            }
        }
        string restoredSha = Convert.ToHexString(hash.GetHashAndReset());
        Assert.Equal(practicalSha, restoredSha);
        if (RootBoundaryRequested)
        {
            Assert.Equal(PracticalRoots, projection.Entries.Select(e => e.FileScope!.File.FileId).Distinct().Count());
            Console.WriteLine($"V8_RISK_ROOT_BOUNDARY INDEPENDENT_RESTORE_COUNT={PracticalRoots} FULL_REMAINING_{PracticalRoots-1}_SHA={restoredSha}");
        }
        if (CapacityRaceRequested) Console.WriteLine($"V8_RISK_CAPACITY_RACE INDEPENDENT_RESTORE_COUNT={PracticalRoots} FULL_SHA={restoredSha}");
        Console.WriteLine($"V8_MIXED_PRACTICAL_RETAINED COUNT={PracticalRoots} SPARSE_G3_ONE_CHANGED FULL_SHA={restoredSha}");
    }

    internal async Task VerifyRetainedReplayRiskAsync(AppDbContext independent, IStorageProvider currentObjects,
        IStorageProvider historyObjects, IReadOnlySet<string> historyKeys, IStorageProvider live,
        V8VerifiedNamespace projection, string owner, V8SlotSignerPin pin, V8ContactIdentityCard card,
        byte[] group, CancellationToken ct)
    {
        var entry = Assert.Single(projection.Entries, x => x.RelativePath == LargeName);
        var scope = Assert.IsType<V8PinnedReadScope>(entry.FileScope);
        Assert.Equal(3, scope.ContentGeneration);
        var f = scope.File;
        var canonical = await independent.Set<V8FileDescriptorRecord>().AsNoTracking()
            .SingleAsync(r => r.DeploymentId == f.DeploymentId && r.VolumeId == f.VolumeId && r.FileId == f.FileId, ct);
        Assert.True(V8InitialNameLineage.TryRead(canonical, out var initial));
        var g1 = Assert.IsType<V8SequentialCommitIntent>(await V8RetainedInitialStreamProof.ReadAsync(independent, f, initial!, pin, card, ct));
        var delta = Assert.IsType<V8DeltaCommitted>(await V8DeltaCommittedStore.DescribeNamedOwnForAccountAsync(independent, scope, owner, ct));
        var anchor = Assert.Single(await independent.Set<V8DeltaAdmissionRecord>().AsNoTracking()
            .Where(r => r.DeploymentId == f.DeploymentId && r.VolumeId == f.VolumeId && r.FileId == f.FileId && r.Committed).ToArrayAsync(ct));
        Assert.Equal(_replayG2Save, anchor.BaselineSaveId);
        var prior = Assert.Single(await independent.Set<V8SequentialAdmissionRecord>().AsNoTracking()
            .Where(r => r.DeploymentId == f.DeploymentId && r.VolumeId == f.VolumeId && r.FileId == f.FileId && r.SaveId == _replayG2Save).ToArrayAsync(ct));
        Assert.Equal(1L, prior.ExpectedGeneration);
        var rows = await independent.Set<V8SequentialOrdinalRecord>().AsNoTracking()
            .Where(r => r.DeploymentId == f.DeploymentId && r.VolumeId == f.VolumeId && r.FileId == f.FileId && r.SaveId == _replayG2Save)
            .OrderBy(r => r.Ordinal).ToArrayAsync(ct);
        Assert.Equal(E2eeCrypto.ComputeChunkCount(LargeLength, 1048576), rows.Length);
        var receipt = Assert.Single(await independent.Set<V8SaveOperationReceipt>().AsNoTracking()
            .Where(r => r.DeploymentId == f.DeploymentId && r.VolumeId == f.VolumeId && r.FileId == f.FileId && r.SaveId == _replayG2Save).ToArrayAsync(ct));
        Assert.Equal(2L, receipt.CompletedGeneration);
        var g2 = new V8SequentialReservation(new(f, 2), prior.SaveId, prior.ExpectedPlaintextLength, 1048576);
        await VerifySequential(g1.Reservation, g1.EncryptedMetadata, g1.Dek, g1.Objects, 1);
        await VerifySequential(g2, anchor.BaselineEncryptedMetadata, delta.Intent.Dek,
            rows.Select(r => new V8SequentialObject(r.Ordinal, r.CiphertextLength, Convert.ToHexString(r.CiphertextSha256))).ToArray(), 2);
        var expected = rows.Select(r => V8SequentialStagingService.ObjectKey(g2, r.Ordinal)).Order(StringComparer.Ordinal).ToArray();
        string path = FormattableString.Invariant($"v8/sequential-objects/{f.DeploymentId:N}/{f.VolumeId:N}/{f.FileId:N}/{f.KeyEpoch}/{_replayG2Save:N}/");
        Assert.Equal(expected, (await live.ListAsync(null, ct)).Where(k => k.StartsWith(path, StringComparison.Ordinal)).Order(StringComparer.Ordinal).ToArray());
        Console.WriteLine($"V8_RISK_REPLAY_RESTORED EXACT_G2_RECEIPT=1 EXACT_G2_OBJECTS={expected.Length} RETAINED_G1_G2_AND_CURRENT_G3");

        async Task VerifySequential(V8SequentialReservation reservation, byte[] metadata, V8FileDekRecord dek,
            IReadOnlyList<V8SequentialObject> objects, int generation)
        {
            var layout = V8ReadManifestCommitment.OpenVerifiedLayout(reservation.Target, metadata, dek, group,
                objects.Select(c => new V8PinnedChunkMetadata(c.Ordinal, 0, c.CiphertextSha256)).ToArray());
            using var reader = V8PinnedFileReader.Open(reservation.Target, layout, group, async (request, destination, token) =>
            {
                string key = V8SequentialStagingService.ObjectKey(reservation, request.Ordinal);
                var storage = historyKeys.Contains(key) ? historyObjects : currentObjects;
                byte[] body = Assert.IsType<byte[]>(await storage.ReadAsync(key, token));
                body.AsSpan().CopyTo(destination.Span); return new(request, body.Length);
            }, ct);
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            await VerifyPatternAsync(reader, LargeLength, 73, generation, hash, ct);
            Console.WriteLine($"V8_RISK_REPLAY_RESTORED_G{generation} BYTES={LargeLength} SHA={Convert.ToHexString(hash.GetHashAndReset())}");
        }
    }

    private (string Name, int Length, int Seed, int Generation) SmallFile(int n)
        => ($"mixed-practical-{n:D2}.bin", 4096 + n, n == 0 && capacityRaceWinnerSeed is int seed ? seed : 103 + n, 1);

    private IEnumerable<(string Name, int Length, int Seed, int Generation)> PracticalFiles()
    {
        yield return (LargeName, LargeLength, 73, 3);
        for (int n = 0; n < PracticalRoots - 2; n++) yield return SmallFile(n);
    }

    private static async Task VerifyPatternAsync(V8PinnedFileReader reader, int length, int seed,
        int generation, IncrementalHash hash, CancellationToken ct)
    {
        Assert.Equal(length, reader.Length);
        for (int offset = 0, ordinal = 0; offset < length; ordinal++)
        {
            int size = Math.Min(1024 * 1024, length - offset);
            byte[] expected = new byte[size];
            try
            {
                PatternSource.Fill(expected, offset, seed, generation);
                // The actual authenticated ciphertext must decrypt to every
                // expected byte; the verified equality makes this full hash
                // identical to hashing the returned plaintext itself.
                Assert.True(await reader.MatchesVerifiedChunkAsync(ordinal, expected, ct));
                hash.AppendData(expected);
            }
            finally { CryptographicOperations.ZeroMemory(expected); }
            offset += size;
        }
    }

    private sealed class PatternSource(int length, int seed, int generation) : Stream
    {
        private int offset;
        internal int BytesRead => offset;
        internal int MaxRead { get; private set; }
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => length;
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        internal static void Fill(Span<byte> bytes, int start, int seed, int generation)
        {
            for (int i = 0; i < bytes.Length; i++)
            {
                int position = start + i;
                int value = position * 17 + (position >> 10) + (position >> 20) * 31 + seed;
                if (generation >= 2 && position == 12345) value ^= 0x55;
                if (generation >= 3 && position == 16 * 1024 * 1024 + 7) value ^= 0x77;
                if (generation == 4 && (position >> 20) < 5 && (position & 0xfffff) == 17) value ^= 0xa1;
                bytes[i] = unchecked((byte)value);
            }
        }
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
        {
            ct.ThrowIfCancellationRequested();
            MaxRead = Math.Max(MaxRead, buffer.Length);
            int count = Math.Min(buffer.Length, length - offset);
            Fill(buffer.Span[..count], offset, seed, generation);
            offset += count;
            return ValueTask.FromResult(count);
        }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException("Forward async provider only.");
        public override void Flush() => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private static string ChangedCapName(int count) => $"changed-cap-{count}.bin";
    private static byte[] ChangedCapOracle(int count, int generation)
    {
        byte[] bytes = new byte[LargeLength];
        PatternSource.Fill(bytes, 0, 140 + count, Math.Min(generation, 2));
        if (generation == 3)
            for (int ordinal = 0; ordinal < count; ordinal++) bytes[ordinal * 1048576 + 17] ^= 0xa6;
        return bytes;
    }
    private async Task VerifyChangedCapAsync(CistaNasV8SigningIdentityClient client, V8OwnerVolumesSession session,
        V8IdentityEnrollment enrollment, byte[] password, byte[] phrase, CancellationToken ct)
    {
        Assert.True(Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true"
            && Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted");
        var id = Guid.NewGuid();
        var draftVolume = client.PrepareSignedOwnerVolume(session, id, password, phrase);
        Assert.Equal(V8OwnerVolumeCreation.Created, await client.CreateSignedOwnerVolumeAsync(session, draftVolume, ct));
        var volume = await client.ConfirmCreatedSignedOwnerVolumeAsync(session, draftVolume, ct);
        ChangedCapVolume = id;
        using var unlocked = V8OwnerPasswordBootstrap.Open(volume.Scope, volume.PasswordWrap, password);
        byte[] group = unlocked.Borrow().ToArray();
        try
        {
            foreach (int count in new[] { 15, 16 })
            {
                string name = ChangedCapName(count);
                byte[] g1bytes = ChangedCapOracle(count, 1), g2bytes = ChangedCapOracle(count, 2), g3bytes = ChangedCapOracle(count, 3);
                using var g1Draft = await client.PrepareNormalOwnerStreamAsync(session, volume, enrollment.Card, name, LargeLength,
                    null, null, 0, password, phrase, ct, ct);
                using var g1Input = new MemoryStream(g1bytes, writable: false);
                var g1 = await g1Draft.SaveAsync(g1Input, ct);
                using var g2Draft = await client.PrepareNormalOwnerStreamAsync(session, volume, enrollment.Card, name, LargeLength,
                    name, g1, 0, password, phrase, ct, ct);
                using var g2Input = new MemoryStream(g2bytes, writable: false);
                var g2 = await g2Draft.SaveAsync(g2Input, ct);
                Assert.Equal(g1.File, g2.File); Assert.Equal(2, g2.ContentGeneration);
                var names = Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(session,
                    enrollment.Card, id, 1, group, ct, 0, ct));
                var entry = Assert.Single(names.Entries, e => e.RelativePath == name);
                Assert.Equal(g2, entry.FileScope);
                var cap = Assert.IsType<V8PrivateDifferentialWriteCapability>(await client.ReadPrivateDifferentialWriteCapabilityAsync(
                    session, id, ct, g2.File, resolvedScope: true));
                Assert.Equal(16, cap.MaxChangedChunks);
                Assert.Equal(new V8PinnedReadScope(g2.File, 3), cap.Target);
                if (count == 16)
                {
                    await using var db = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>().UseNpgsql(_connection).Options);
                    string dbBefore = await V8PostgreSqlLogicalCut.ComputeAsync(db, ct);
                    string objectsBefore = await CaptureReadOnlyObjectsAsync(ct);
                    int bodyReads = 0;
                    var rejectedOperation = Guid.NewGuid();
                    await Assert.ThrowsAsync<InvalidDataException>(() => client.ReplacePrivateDifferentialOwnerFileAsync(session,
                        entry, cap.Target, rejectedOperation, LargeLength, Enumerable.Range(0, 17).ToArray(),
                        (ordinal, length, stop) => { bodyReads++; return ValueTask.FromResult(new byte[length]); },
                        group, phrase, ct, ct, fileScoped: true, resolvedScope: true));
                    Assert.Equal(0, bodyReads);
                    Assert.Equal(dbBefore, await V8PostgreSqlLogicalCut.ComputeAsync(db, ct));
                    Assert.Equal(objectsBefore, await CaptureReadOnlyObjectsAsync(ct));
                    Assert.False(await db.Set<V8DeltaAdmissionRecord>().AnyAsync(r => r.SaveId == rejectedOperation, ct));
                    var still = Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(session,
                        enrollment.Card, id, 1, group, ct, 0, ct));
                    var stillEntry = Assert.Single(still.Entries, e => e.RelativePath == name);
                    Assert.Equal(g2, stillEntry.FileScope);
                    using var priorReader = await client.OpenVerifiedOwnerPinnedFileAsync(session, g2, stillEntry.VerifiedMetadata!, group, ct, ct);
                    await VerifyChangedCapBytes(priorReader, count, 2, "REFUSED_17_G2", ct);
                    Console.WriteLine($"V8_RISK_CHANGED_CAP ID=R-153 REQUESTED=17 CAP=16 SOURCE_0 NO_ADMISSION G2_CURRENT DB_SHA={dbBefore} OBJECTS_SHA={objectsBefore}");
                }
                int supplied = 0;
                var g3 = await client.ReplacePrivateDifferentialOwnerFileAsync(session, entry, cap.Target, Guid.NewGuid(), LargeLength,
                    Enumerable.Range(0, count).ToArray(), (ordinal, length, stop) =>
                    {
                        stop.ThrowIfCancellationRequested();
                        Assert.InRange(ordinal, 0, count - 1); supplied++;
                        return ValueTask.FromResult(g3bytes.AsSpan(ordinal * 1048576, length).ToArray());
                    }, group, phrase, ct, ct, fileScoped: true, resolvedScope: true);
                Assert.Equal(count, supplied); Assert.Equal(cap.Target, g3);
                _changedCap.Add(count, (g1, g2, g3, g2Draft.Operation));
                var current = Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(session,
                    enrollment.Card, id, 1, group, ct, 0, ct));
                var item = Assert.Single(current.Entries, e => e.RelativePath == name);
                Assert.Equal(g3, item.FileScope);
                using var reader = await client.OpenVerifiedOwnerPinnedFileAsync(session, g3, item.VerifiedMetadata!, group, ct, ct);
                await VerifyChangedCapBytes(reader, count, 3, "LIVE", ct);
                Console.WriteLine($"V8_RISK_CHANGED_CAP ID=R-{count+136:D3} CAP=16 ACTUAL_CHANGED={count} G3_CONFIRMED");
            }
        }
        finally { CryptographicOperations.ZeroMemory(group); }
    }

    internal async Task VerifyRetainedChangedCapAsync(AppDbContext db, IStorageProvider current, IStorageProvider history,
        IReadOnlySet<string> historyKeys, V8SlotSignerPin pin, V8ContactIdentityCard card, byte[] password, CancellationToken ct)
    {
        Guid id = ChangedCapVolume!.Value;
        var proof = Assert.IsType<V8SignedOwnerVolumeBootstrap>(await new V8VolumeBootstrap(db).ReadVerifiedCreationAsync(_deployment, id, pin, ct));
        using var unlocked = V8OwnerPasswordBootstrap.Open(proof.Proof.Scope, proof.PasswordWrap, password);
        byte[] group = unlocked.Borrow().ToArray();
        try
        {
            var snapshot = Assert.IsType<V8NamespaceSnapshot>(await new V8NamespaceReadService(db, current).ListAsync(_deployment, id, 1, _owner, null, ct));
            var projected = V8NamespaceProjection.Open(snapshot, _deployment, id, 1, pin, card, group);
            Assert.Equal(2, projected.Entries.Count());
            foreach (var (count, scopes) in _changedCap)
            {
                var entry = Assert.Single(projected.Entries, e => e.RelativePath == ChangedCapName(count));
                Assert.Equal(scopes.G3, entry.FileScope);
                var f = scopes.G3.File;
                var canonical = await db.Set<V8FileDescriptorRecord>().AsNoTracking().SingleAsync(r =>
                    r.DeploymentId == f.DeploymentId && r.VolumeId == f.VolumeId && r.FileId == f.FileId, ct);
                Assert.True(V8InitialNameLineage.TryRead(canonical, out var initial));
                var g1 = Assert.IsType<V8SequentialCommitIntent>(await V8RetainedInitialStreamProof.ReadAsync(db, f, initial!, pin, card, ct));
                Assert.Equal(scopes.G1, g1.Reservation.Target);
                var delta = Assert.IsType<V8DeltaCommitted>(await V8DeltaCommittedStore.DescribeNamedOwnForAccountAsync(db, scopes.G3, _owner, ct));
                Assert.Equal(Enumerable.Range(0, count).ToArray(), delta.Intent.Chunks.Where(x => x.Changed).Select(x => x.Ordinal).ToArray());
                var anchor = Assert.Single(await db.Set<V8DeltaAdmissionRecord>().AsNoTracking().Where(r =>
                    r.DeploymentId == f.DeploymentId && r.VolumeId == f.VolumeId && r.FileId == f.FileId && r.Committed).ToArrayAsync(ct));
                Assert.Equal(scopes.G2Save, anchor.BaselineSaveId);
                var prior = Assert.Single(await db.Set<V8SequentialAdmissionRecord>().AsNoTracking().Where(r =>
                    r.DeploymentId == f.DeploymentId && r.VolumeId == f.VolumeId && r.FileId == f.FileId && r.SaveId == scopes.G2Save).ToArrayAsync(ct));
                Assert.Equal(1L, prior.ExpectedGeneration);
                var rows = await db.Set<V8SequentialOrdinalRecord>().AsNoTracking().Where(r =>
                    r.DeploymentId == f.DeploymentId && r.VolumeId == f.VolumeId && r.FileId == f.FileId && r.SaveId == scopes.G2Save).OrderBy(r => r.Ordinal).ToArrayAsync(ct);
                var g2 = new V8SequentialReservation(scopes.G2, prior.SaveId, prior.ExpectedPlaintextLength, 1048576);
                await VerifySequential(g1.Reservation, g1.EncryptedMetadata, g1.Dek, g1.Objects, 1);
                await VerifySequential(g2, anchor.BaselineEncryptedMetadata, delta.Intent.Dek,
                    rows.Select(r => new V8SequentialObject(r.Ordinal, r.CiphertextLength, Convert.ToHexString(r.CiphertextSha256))).ToArray(), 2);
                var layout = V8ReadManifestCommitment.OpenVerifiedLayout(scopes.G3, entry.VerifiedMetadata!, delta.Intent.Dek, group,
                    delta.Objects.Select(c => new V8PinnedChunkMetadata(c.Ordinal, c.Revision, c.Sha256)).ToArray());
                using var latest = V8PinnedFileReader.Open(scopes.G3, layout, group, async (request, destination, stop) =>
                {
                    byte[] body = Assert.IsType<byte[]>(await current.ReadAsync(delta.Objects[request.Ordinal].Key, stop));
                    body.AsSpan().CopyTo(destination.Span); return new(request, body.Length);
                }, ct);
                await VerifyChangedCapBytes(latest, count, 3, "INDEPENDENT", ct);
                var receipts = await db.Set<V8SaveOperationReceipt>().AsNoTracking().Where(r =>
                    r.DeploymentId == f.DeploymentId && r.VolumeId == f.VolumeId && r.FileId == f.FileId).OrderBy(r => r.CompletedGeneration)
                    .Select(r => r.CompletedGeneration).ToArrayAsync(ct);
                Assert.Equal(new long?[] { 1, 2, 3 }, receipts);
                Console.WriteLine($"V8_RISK_CHANGED_CAP ID=R-{count+136:D3} EXACT_CHANGED_ORDINALS={count} EXACT_G1_G2_G3_RECEIPTS");
                async Task VerifySequential(V8SequentialReservation reservation, byte[] metadata, V8FileDekRecord dek, IReadOnlyList<V8SequentialObject> objects, int generation)
                {
                    var manifest = V8ReadManifestCommitment.OpenVerifiedLayout(reservation.Target, metadata, dek, group,
                        objects.Select(c => new V8PinnedChunkMetadata(c.Ordinal, 0, c.CiphertextSha256)).ToArray());
                    using var reader = V8PinnedFileReader.Open(reservation.Target, manifest, group, async (request, destination, stop) =>
                    {
                        string key = V8SequentialStagingService.ObjectKey(reservation, request.Ordinal);
                        byte[] body = Assert.IsType<byte[]>(await (historyKeys.Contains(key) ? history : current).ReadAsync(key, stop));
                        body.AsSpan().CopyTo(destination.Span); return new(request, body.Length);
                    }, ct);
                    await VerifyChangedCapBytes(reader, count, generation, "INDEPENDENT", ct);
                }
            }
        }
        finally { CryptographicOperations.ZeroMemory(group); }
    }
    private static async Task VerifyChangedCapBytes(V8PinnedFileReader reader, int count, int generation, string route, CancellationToken ct)
    {
        byte[] expected = ChangedCapOracle(count, generation), observed = new byte[expected.Length];
        Assert.Equal(expected.LongLength, reader.Length);
        for (int at = 0; at < observed.Length;)
        {
            int n = await reader.ReadAsync(at, observed.AsMemory(at), ct); Assert.InRange(n, 1, observed.Length-at); at += n;
        }
        Assert.Equal(expected, observed);
        Console.WriteLine($"V8_RISK_CHANGED_CAP COUNT={count} ROUTE={route} GENERATION={generation} FULL_SHA={Convert.ToHexString(SHA256.HashData(observed))}");
    }

    private async Task<string> CaptureReadOnlyObjectsAsync(CancellationToken ct)
    {
        var endpoint = new Uri(Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_SEAWEED")!);
        Assert.Equal("http", endpoint.Scheme); Assert.Equal("127.0.0.1", endpoint.Host);
        Assert.StartsWith("qa-mixed-v8-", _v8Bucket);
        string access = Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_SEAWEED_ACCESS")!;
        string secret = Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_SEAWEED_SECRET")!;
        Assert.StartsWith("fixture-", access); Assert.StartsWith("fixture-", secret);
        using var sdk = new Amazon.S3.AmazonS3Client(access, secret, new Amazon.S3.AmazonS3Config
        { RegionEndpoint = Amazon.RegionEndpoint.USEast1, ServiceURL = endpoint.AbsoluteUri, ForcePathStyle = true });
        await using var objects = new S3StorageProvider(_v8Bucket, "us-east-1", endpoint.AbsoluteUri, _prefix,
            sdk, new CistaNAS.Web.Configuration.S3ConditionalRequestOptions(), enableImmutableCreate: true);
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        foreach (string key in (await objects.ListAsync(null, ct)).Order(StringComparer.Ordinal))
        {
            hash.AppendData(System.Text.Encoding.UTF8.GetBytes(key));
            hash.AppendData(SHA256.HashData(Assert.IsType<byte[]>(await objects.ReadAsync(key, ct))));
        }
        return Convert.ToHexString(hash.GetHashAndReset());
    }

    private static async Task RequireDelayedDeadlineAsync(string method, string path, Func<CancellationToken, Task> action, CancellationToken ct)
    {
        Assert.True(Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true"
            && Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted");
        Assert.Contains(method, new[] { "GET", "PUT" });
        string runner = Path.GetFullPath(Environment.GetEnvironmentVariable("RUNNER_TEMP")!) + Path.DirectorySeparatorChar;
        string control = Path.GetFullPath(Environment.GetEnvironmentVariable("CISTANAS_QA_PG_S3_FAULT_CONTROL")!);
        string trace = Path.GetFullPath(Environment.GetEnvironmentVariable("CISTANAS_QA_PG_S3_FAULT_TRACE")!);
        Assert.StartsWith(runner, control); Assert.StartsWith(runner, trace);
        string pathSha = Convert.ToHexString(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(path)));
        Assert.False(File.Exists(control));
        int traceBefore = File.Exists(trace) ? (await File.ReadAllLinesAsync(trace, ct)).Length : 0;
        await File.WriteAllTextAsync(control + ".next", JsonSerializer.Serialize(new { path, method, delay=8 }), ct);
        File.Move(control + ".next", control, overwrite: true);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        async Task WaitFor(string marker)
        {
            using var bound = CancellationTokenSource.CreateLinkedTokenSource(ct);
            bound.CancelAfter(TimeSpan.FromSeconds(25));
            while (true)
            {
                if (File.Exists(trace))
                {
                    foreach (string line in (await File.ReadAllLinesAsync(trace, bound.Token)).Skip(traceBefore))
                    {
                        try
                        {
                            using var record = JsonDocument.Parse(line);
                            var root = record.RootElement;
                            if (root.GetProperty("event").GetString() != marker) continue;
                            Assert.Equal(pathSha, root.GetProperty("pathSha").GetString());
                            Assert.Equal(method, root.GetProperty("method").GetString());
                            Assert.InRange(root.GetProperty("status").GetInt32(), 200, 299);
                            return;
                        }
                        catch (JsonException) { } // file append may still be in progress
                    }
                }
                await Task.Delay(50, bound.Token);
            }
        }
        try
        {
            Task pending = action(deadline.Token);
            await WaitFor("upstream_complete");
            Assert.False(pending.IsCompleted); // genuine object response is held by the relay
            deadline.CancelAfter(TimeSpan.FromMilliseconds(300));
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending);
            Assert.True(deadline.IsCancellationRequested && !ct.IsCancellationRequested);
            await WaitFor("delay_elapsed");
            Console.WriteLine($"V8_RISK_S3_DELAY ID=R-111 METHOD={method} UPSTREAM_SUCCESS BOUNDED_DELAY=8 CLIENT_DEADLINE");
        }
        finally { deadline.Cancel(); File.Delete(control); }
    }

    private sealed class MixedWriterObserver(HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        internal int Writes, Stages, UnauthorizedResponses, LastBeginStatus;
        internal Func<CancellationToken, Task>? BeforeBegin;
        internal Func<Task>? AfterFirstStage;
        internal (V8FileDekContext File, Guid Save, Func<CancellationToken, Task> Verify)? OrdinaryStageCheck;
        internal string? LastReadLease;
        private V8FileDekContext? replayFile;
        private Guid replaySave;
        private string? replayConnection;
        private byte[]? stageReceipt, finalReceipt, finalWire, stageSha;
        internal IStorageProvider? OrdinalInventory;
        internal IStorageProvider? FaultInventory;
        internal string? FaultPathPrefix;
        private byte[]? heldOrdinalBytes;
        private HttpRequestMessage? heldOrdinal;
        private V8SequentialObject? heldObject;
        private bool sawOutOfOrder, rejectedMissing;
        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                heldOrdinal?.Dispose();
                if (heldOrdinalBytes is not null) CryptographicOperations.ZeroMemory(heldOrdinalBytes);
            }
            base.Dispose(disposing);
        }
        private int stageAttempts, finalAttempts, beginAttempts, lastStageAttempts;
        internal Func<CancellationToken, Task<string>>? CaptureReadOnlyObjects;
        private static readonly int LastOrdinal = E2eeCrypto.ComputeChunkCount(LargeLength, 1048576) - 1;
        internal void ArmReplayRisk(V8FileDekContext file, Guid save, string connection)
        {
            Assert.Null(replayFile);
            replayFile = file; replaySave = save; replayConnection = connection;
        }
        private bool initialCapacityArmed, initialCapacityObserved;
        internal void ArmInitialCapacityRisk(V8FileDekContext file, Guid save, string connection)
        {
            ArmReplayRisk(file, save, connection);
            initialCapacityArmed = true;
            initialCapacityObserved = false;
        }
        internal async Task FinishInitialCapacityRiskAsync(CancellationToken ct)
        {
            Assert.True(initialCapacityObserved && !initialCapacityArmed);
            var file = Assert.IsType<V8FileDekContext>(replayFile);
            await using var db = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>().UseNpgsql(replayConnection!).Options);
            var descriptor = await db.Set<V8FileDescriptorRecord>().AsNoTracking().SingleAsync(r =>
                r.DeploymentId == file.DeploymentId && r.VolumeId == file.VolumeId && r.FileId == file.FileId, ct);
            Assert.Equal(1, descriptor.Generation);
            Assert.Single(await db.Set<V8NamespaceNodeRecord>().AsNoTracking().Where(r =>
                r.DeploymentId == file.DeploymentId && r.VolumeId == file.VolumeId && r.FileId == file.FileId).ToArrayAsync(ct));
            var receipt = Assert.Single(await db.Set<V8SaveOperationReceipt>().AsNoTracking().Where(r =>
                r.DeploymentId == file.DeploymentId && r.VolumeId == file.VolumeId && r.FileId == file.FileId
                && r.SaveId == replaySave).ToArrayAsync(ct));
            Assert.Equal(1L, receipt.CompletedGeneration);
            replayFile = null; replayConnection = null;
            Console.WriteLine("V8_RISK_S3_CAPACITY_INITIAL EXACT_CIPHERTEXT_RETRY G1_ONE_DESCRIPTOR_ONE_NAME_ONE_RECEIPT");
        }

        internal void FinishReplayRisk()
        {
            Assert.Equal(2, stageAttempts); Assert.Equal(InterruptionRiskRequested ? 3 : 2, finalAttempts);
            if (InterruptionRiskRequested) { Assert.Equal(2, beginAttempts); Assert.Equal(2, lastStageAttempts); }
            Assert.NotNull(stageReceipt); Assert.NotNull(finalReceipt);
            if (OrdinalRiskRequested)
            {
                Assert.True(sawOutOfOrder && rejectedMissing);
                Assert.Null(heldOrdinal);
                Assert.Null(heldOrdinalBytes);
            }
            replayFile = null; replayConnection = null;
            Console.WriteLine("V8_RISK_REPLAY_NATIVE_CLIENT SAME_OPERATION_STAGE_AND_FINAL_RETRIES");
        }
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (request.Method == HttpMethod.Post
                && request.RequestUri!.AbsolutePath.StartsWith("/api/v8/owner/resolved-", StringComparison.Ordinal))
            {
                Writes++;
                if (request.RequestUri.AbsolutePath.Contains("/stage/", StringComparison.Ordinal)) Stages++;
            }
            if (BeforeBegin is { } gate && request.Method == HttpMethod.Post
                && request.RequestUri!.AbsolutePath.EndsWith("/begin", StringComparison.Ordinal))
            {
                BeforeBegin = null;
                await gate(ct);
            }
            if (initialCapacityArmed && replayFile is { } initialFile && request.Method == HttpMethod.Post
                && request.RequestUri is { IsLoopback: true, Scheme: "https" } initialUri
                && initialUri.AbsolutePath.StartsWith(V8SequentialReplacementHttp.NormalResolvedInitialPath(initialFile), StringComparison.Ordinal)
                && initialUri.AbsolutePath.EndsWith($"/stage/{replaySave:N}/0", StringComparison.Ordinal))
            {
                byte[] bytes = await request.Content!.ReadAsByteArrayAsync(ct);
                try
                {
                    var digest = SHA256.HashData(bytes);
                    await RejectActualS3CapacityAsync(request, initialFile, bytes, digest, ct, initial: true);
                    // The original request and ciphertext are retried after actual
                    // provider capacity is restored; no new encryption or operation.
                    var accepted = await base.SendAsync(request, ct);
                    await ObserveS3CapacityRetryAsync(accepted.StatusCode, initial: true);
                    Assert.Equal(System.Net.HttpStatusCode.OK, accepted.StatusCode);
                    initialCapacityArmed = false;
                    initialCapacityObserved = true;
                    return accepted;
                }
                finally { CryptographicOperations.ZeroMemory(bytes); }
            }
            if (replayFile is { } f && request.Method == HttpMethod.Post && request.RequestUri is { } uri
                && uri.IsLoopback && uri.Scheme == "https" && uri.AbsolutePath.StartsWith(V8SequentialReplacementHttp.NormalResolvedContinuationPath(f), StringComparison.Ordinal))
            {
                if (InterruptionRiskRequested && uri.AbsolutePath.EndsWith("/begin", StringComparison.Ordinal) && ++beginAttempts == 1)
                {
                    await AssertGenerationAsync(f, 1, ct);
                    await using var db = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>().UseNpgsql(replayConnection!).Options);
                    Assert.False(await db.Set<V8SequentialAdmissionRecord>().AsNoTracking().AnyAsync(r =>
                        r.DeploymentId == f.DeploymentId && r.VolumeId == f.VolumeId && r.FileId == f.FileId && r.SaveId == replaySave, ct));
                    Console.WriteLine("V8_RISK_INTERRUPTION ID=R-085 BEGIN_NOT_SENT NO_ADMISSION G1_CURRENT");
                    throw new HttpRequestException(HttpRequestError.ResponseEnded, "Synthetic disconnect before begin request");
                }
                if (uri.AbsolutePath.EndsWith($"/stage/{replaySave:N}/0", StringComparison.Ordinal))
                    return await ReplayStageAsync(request, f, ct);
                if (OrdinalRiskRequested && uri.AbsolutePath.EndsWith($"/stage/{replaySave:N}/1", StringComparison.Ordinal))
                {
                    // Deliberate lying transport for this isolated fault test:
                    // retain ONLY one encrypted ordinal, do not send it yet.
                    // The actual server must never trust this local fake receipt.
                    Assert.Null(heldOrdinal);
                    heldOrdinalBytes = await request.Content!.ReadAsByteArrayAsync(ct);
                    string sha = Convert.ToHexString(SHA256.HashData(heldOrdinalBytes));
                    Assert.Equal(sha, request.Headers.GetValues("X-Sequential-Cipher-Sha256").Single());
                    heldObject = new(1, heldOrdinalBytes.Length, sha);
                    heldOrdinal = Copy(request, heldOrdinalBytes);
                    await AssertGenerationAsync(f, 1, ct);
                    await AssertStagedCountAsync(f, 1, ct);
                    return new HttpResponseMessage(System.Net.HttpStatusCode.OK)
                    {
                        Content = System.Net.Http.Json.JsonContent.Create(new V8SequentialStageReceipt(replaySave, heldObject)),
                    };
                }
                if (OrdinalRiskRequested && uri.AbsolutePath.EndsWith($"/stage/{replaySave:N}/2", StringComparison.Ordinal))
                {
                    Assert.NotNull(heldOrdinal);
                    var accepted = await base.SendAsync(request, ct);
                    Assert.Equal(System.Net.HttpStatusCode.OK, accepted.StatusCode);
                    await AssertExactOrdinalsAsync(f, new[] { 0, 2 }, ct);
                    await AssertGenerationAsync(f, 1, ct);
                    sawOutOfOrder = true;
                    Console.WriteLine("V8_RISK_ORDINAL ID=R-095 REAL_STAGE_0_2 ACCEPTED MISSING_1 G1_CURRENT");
                    return accepted;
                }
                if (InterruptionRiskRequested && uri.AbsolutePath.EndsWith($"/stage/{replaySave:N}/{LastOrdinal}", StringComparison.Ordinal) && ++lastStageAttempts == 1)
                {
                    await AssertGenerationAsync(f, 1, ct);
                    await AssertStagedCountAsync(f, LastOrdinal, ct);
                    Console.WriteLine("V8_RISK_INTERRUPTION ID=R-088 BEFORE_LAST_STAGE G1_CURRENT LAST_ORDINAL_ABSENT");
                    throw new HttpRequestException(HttpRequestError.ResponseEnded, "Synthetic disconnect before last stage");
                }
                if (uri.AbsolutePath.EndsWith("/final-compact", StringComparison.Ordinal))
                    return await ReplayFinalAsync(request, f, ct);
            }
            var response = await base.SendAsync(request, ct);
            if (OrdinaryStageCheck is { } backup && request.Method == HttpMethod.Post
                && request.RequestUri is { IsLoopback: true, Scheme: "https" } staged
                && staged.AbsolutePath.StartsWith(V8SequentialReplacementHttp.NormalResolvedContinuationPath(backup.File), StringComparison.Ordinal)
                && staged.AbsolutePath.EndsWith($"/stage/{backup.Save:N}/0", StringComparison.Ordinal))
            {
                // Hold the *real* successful first ordinal acknowledgement;
                // no further stage or final can be sent until the check returns.
                try
                {
                    Assert.Equal(System.Net.HttpStatusCode.OK, response.StatusCode);
                    OrdinaryStageCheck = null;
                    await backup.Verify(ct);
                }
                catch { response.Dispose(); throw; }
            }
            if (response.Headers.TryGetValues("X-Cista-V8-Read-Lease", out var leases))
                LastReadLease = leases.Single();
            if (request.Method == HttpMethod.Post && request.RequestUri!.AbsolutePath.EndsWith("/begin", StringComparison.Ordinal)) LastBeginStatus = (int)response.StatusCode;
            if (response.StatusCode == System.Net.HttpStatusCode.Unauthorized) UnauthorizedResponses++;
            return response;
        }

        // Real PG relation extension failure: only a dedicated container
        // tmpfs tablespace is exhausted. No WAL/root/user disk is filled,
        // no synthetic SQLSTATE or injected product exception is used.
        private async Task RejectActualPgDiskFullAsync(HttpRequestMessage request, V8FileDekContext file,
            byte[] bytes, CancellationToken ct)
        {
            Assert.True(OperatingSystem.IsLinux() && Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true"
                && Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted");
            var conn = new Npgsql.NpgsqlConnectionStringBuilder(replayConnection!);
            Assert.Equal("127.0.0.1", conn.Host); Assert.StartsWith("backup_mixed", conn.Database);
            Assert.False(conn.Pooling);
            string container = Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_PG_CONTAINER")!;
            Assert.Matches("^[a-f0-9]{64}$", container);
            async Task<(int Code, string Out, string Error)> Docker(CancellationToken stop, params string[] args)
            {
                var start = new ProcessStartInfo("docker") { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
                foreach (string arg in args) start.ArgumentList.Add(arg);
                using var process = Process.Start(start) ?? throw new IOException("Isolated Docker fixture process did not start.");
                var stdout = process.StandardOutput.ReadToEndAsync(stop);
                var stderr = process.StandardError.ReadToEndAsync(stop);
                await process.WaitForExitAsync(stop);
                return (process.ExitCode, await stdout, await stderr);
            }
            async Task<(int Code, string Out, string Error)> Shell(CancellationToken stop, string command)
                => await Docker(stop, "exec", "-u", "postgres", container, "sh", "-c", command);
            var fs = await Shell(ct, "stat -f -c %T /qa-pg-full && test ! -e /qa-pg-full/filler && test ! -e /qa-pg-full/space && mkdir /qa-pg-full/space");
            Assert.Equal(0, fs.Code); Assert.Equal("tmpfs", fs.Out.Trim());
            var before = await CaptureOrdinalCutAsync(ct);
            await AssertStagedCountAsync(file, LastOrdinal + 1, ct);
            await using var controller = new Npgsql.NpgsqlConnection(replayConnection);
            await controller.OpenAsync(ct);
            async Task Exec(string sql, CancellationToken stop)
            {
                await using var command = new Npgsql.NpgsqlCommand(sql, controller);
                await command.ExecuteNonQueryAsync(stop);
            }
            async Task<long> Number(string sql, CancellationToken stop)
            {
                await using var command = new Npgsql.NpgsqlCommand(sql, controller);
                return Convert.ToInt64(await command.ExecuteScalarAsync(stop));
            }
            const string table = "public.\"V8SequentialAdmissions\"";
            const string relation = "'public.\"V8SequentialAdmissions\"'::regclass";
            bool space = false, pad = false, moved = false, tuned = false;
            int status = 0;
            var since = DateTimeOffset.UtcNow.AddSeconds(-1).ToString("O", System.Globalization.CultureInfo.InvariantCulture);
            try
            {
                Assert.Equal(8192L, await Number("SELECT current_setting('block_size')::bigint", ct));
                await Exec("CREATE TABLESPACE qa_v8_disk_full LOCATION '/qa-pg-full/space'", ct); space = true;
                await Exec($"ALTER TABLE {table} SET (autovacuum_enabled=false, fillfactor=100)", ct); tuned = true;
                // QA-only fixed-size inline pad forces the exact G2 ready
                // UPDATE to extend its heap; restore the original schema
                // before comparing the canonical logical cut.
                await Exec($"ALTER TABLE {table} ADD COLUMN qa_disk_pad bytea", ct); pad = true;
                await Exec($"ALTER TABLE {table} ALTER COLUMN qa_disk_pad SET STORAGE PLAIN", ct);
                await Exec($"UPDATE {table} SET qa_disk_pad=decode(repeat('a5',5000),'hex')", ct);
                await Exec($"VACUUM FULL {table}", ct);
                await Exec($"ALTER TABLE {table} SET TABLESPACE qa_v8_disk_full", ct); moved = true;
                long count = await Number($"SELECT count(*) FROM {table}", ct);
                Assert.True(count > 0);
                Assert.True(await Number($"SELECT min(pg_column_size(t)) FROM {table} t", ct) > 4096);
                Assert.Equal(count * 8192, await Number($"SELECT pg_relation_size({relation})", ct));
                var fill = await Shell(ct, "dd if=/dev/zero of=/qa-pg-full/filler bs=4096 count=4096 2>&1");
                Assert.NotEqual(0, fill.Code);
                Assert.Contains("No space left on device", fill.Out, StringComparison.Ordinal);
                var available = await Shell(ct, "df -Pk /qa-pg-full | tail -1 | awk '{print $4}'");
                Assert.Equal(0, available.Code); Assert.Equal("0", available.Out.Trim());
                using var exact = Copy(request, bytes);
                using var denied = await base.SendAsync(exact, ct);
                status = (int)denied.StatusCode;
                Assert.False(denied.IsSuccessStatusCode);
                await AssertGenerationAsync(file, 1, ct);
                await AssertStagedCountAsync(file, LastOrdinal + 1, ct);
                await using (var verify = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>().UseNpgsql(replayConnection!).Options))
                {
                    Assert.False(await verify.Set<V8SaveOperationReceipt>().AnyAsync(r => r.SaveId == replaySave, ct));
                    var row = await verify.Set<V8SequentialAdmissionRecord>().AsNoTracking().SingleAsync(r => r.SaveId == replaySave, ct);
                    Assert.Null(row.ReadyCommitSha256);
                }
                var logs = await Docker(ct, "logs", "--since", since, container);
                Assert.Equal(0, logs.Code);
                string log = logs.Out + logs.Error;
                Assert.Contains("53100", log, StringComparison.Ordinal);
                Assert.Contains("No space left on device", log, StringComparison.Ordinal);
                Assert.Contains("V8SequentialAdmissions", log, StringComparison.Ordinal);
            }
            finally
            {
                using var cleanup = new CancellationTokenSource(TimeSpan.FromMinutes(1));
                var remove = await Shell(cleanup.Token, "rm -f /qa-pg-full/filler");
                Assert.Equal(0, remove.Code);
                if (moved) await Exec($"ALTER TABLE {table} SET TABLESPACE pg_default", cleanup.Token);
                if (pad) await Exec($"ALTER TABLE {table} DROP COLUMN qa_disk_pad", cleanup.Token);
                if (tuned) { await Exec($"ALTER TABLE {table} RESET (autovacuum_enabled, fillfactor)", cleanup.Token); await Exec($"VACUUM FULL {table}", cleanup.Token); }
                if (space) await Exec("DROP TABLESPACE qa_v8_disk_full", cleanup.Token);
            }
            Assert.Equal(before, await CaptureOrdinalCutAsync(ct));
            Console.WriteLine($"V8_RISK_PG_DISK_FULL ID=R-115 ACTUAL_PG_53100 TABLESPACE_ENOSPC HTTP={status} G1_CURRENT NO_READY_NO_RECEIPT DB_SHA={before.Db} OBJECTS_SHA={before.Objects}");
        }

        private async Task<(string Db, string Objects)> CaptureOrdinalCutAsync(CancellationToken ct)
        {
            await using var db = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>().UseNpgsql(replayConnection!).Options);
            string dbSha = await V8PostgreSqlLogicalCut.ComputeAsync(db, ct);
            var provider = Assert.IsAssignableFrom<IStorageProvider>(OrdinalInventory);
            var keys = (await provider.ListAsync(null, ct)).Order(StringComparer.Ordinal).ToArray();
            Assert.InRange(keys.Length, 1, 256);
            long total = 0;
            var manifest = new List<(string Key, long Bytes, string Sha)>(keys.Length);
            foreach (string key in keys)
            {
                byte[] bytes = Assert.IsType<byte[]>(await provider.ReadAsync(key, ct));
                try
                {
                    total = checked(total + bytes.LongLength);
                    Assert.InRange(total, 1, 128L * 1024 * 1024);
                    manifest.Add((key, bytes.LongLength, Convert.ToHexString(SHA256.HashData(bytes))));
                }
                finally { CryptographicOperations.ZeroMemory(bytes); }
            }
            // ValueTuple default serialization ignores fields, explicitly project properties.
            string objectsSha = Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(
                manifest.Select(x => new { x.Key, x.Bytes, x.Sha }).ToArray())));
            return (dbSha, objectsSha);
        }

        private async Task RejectActualS3CapacityAsync(HttpRequestMessage request, V8FileDekContext file,
            byte[] bytes, byte[] digest, CancellationToken ct, bool initial = false)
        {
            Assert.True(OperatingSystem.IsLinux() && Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true"
                && Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted");
            string runner = Path.GetFullPath(Environment.GetEnvironmentVariable("RUNNER_TEMP")!) + Path.DirectorySeparatorChar;
            string mount = Path.GetFullPath(Environment.GetEnvironmentVariable("CISTANAS_QA_PG_S3_CAPACITY_MOUNT")!);
            Assert.StartsWith(runner, mount);
            Assert.StartsWith("cista-s3-capacity.", Path.GetFileName(mount));
            Assert.True(Directory.Exists(Path.Combine(mount, "data")));
            async Task<string> Command(string executable, params string[] args)
            {
                var spec = new ProcessStartInfo(executable)
                { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
                foreach (var arg in args) spec.ArgumentList.Add(arg);
                using var proc = Process.Start(spec) ?? throw new IOException("Could not start isolated storage probe.");
                var stdout = proc.StandardOutput.ReadToEndAsync(); var stderr = proc.StandardError.ReadToEndAsync();
                using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(30));
                await proc.WaitForExitAsync(limit.Token);
                Assert.True(proc.ExitCode == 0, (await stderr).Trim());
                return (await stdout).Trim();
            }
            // Refuse to allocate anything unless this is the exact private tmpfs mount.
            Assert.Equal("tmpfs", await Command("stat", "-f", "-c", "%T", mount));
            Assert.Equal(mount, await Command("findmnt", "-n", "-o", "TARGET", "--target", mount));
            var provider = Assert.IsAssignableFrom<IStorageProvider>(FaultInventory);
            var reservation = new V8SequentialReservation(new(file, initial ? 1 : 2), replaySave, LargeLength, 1048576);
            string key = V8SequentialStagingService.ObjectKey(reservation, 0);
            Assert.False(await provider.ExistsAsync(key, ct));
            async Task<string> DigestExceptExactOrdinal()
            {
                // This comparison is test-only. The single expected added
                // ordinal is independently checked; every other V8 row must
                // be identical even across the first failed PUT.
                await using var shape = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>().UseNpgsql(replayConnection!).Options);
                string[] tables = shape.Model.GetEntityTypes().Select(t => t.GetTableName())
                    .Where(t => t is not null && t.StartsWith("V8", StringComparison.Ordinal))
                    .Select(t => t!).Distinct().Order(StringComparer.Ordinal).ToArray();
                Assert.Contains("V8SequentialOrdinals", tables);
                await using var connection = new Npgsql.NpgsqlConnection(replayConnection!);
                await connection.OpenAsync(ct);
                await using var tx = await connection.BeginTransactionAsync(System.Data.IsolationLevel.RepeatableRead, ct);
                using var quote = new Npgsql.NpgsqlCommandBuilder();
                using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                long total = 0;
                void Add(string value)
                {
                    byte[] data = System.Text.Encoding.UTF8.GetBytes(value);
                    total = checked(total + data.Length);
                    Assert.InRange(total, 1, 64L * 1024 * 1024);
                    try { hash.AppendData(BitConverter.GetBytes(data.Length)); hash.AppendData(data); }
                    finally { CryptographicOperations.ZeroMemory(data); }
                }
                foreach (string table in tables)
                {
                    Add(table);
                    string filter = table == "V8SequentialOrdinals"
                        ? " WHERE NOT (\"DeploymentId\"=@deployment AND \"VolumeId\"=@volume AND \"FileId\"=@file AND \"SaveId\"=@save AND \"Ordinal\"=0)" : "";
                    await using var cmd = new Npgsql.NpgsqlCommand($"SELECT row_to_json(t)::text FROM public.{quote.QuoteIdentifier(table)} t{filter} ORDER BY row_to_json(t)::text COLLATE \"C\"", connection, tx);
                    if (filter.Length > 0)
                    {
                        cmd.Parameters.AddWithValue("deployment", file.DeploymentId);
                        cmd.Parameters.AddWithValue("volume", file.VolumeId);
                        cmd.Parameters.AddWithValue("file", file.FileId);
                        cmd.Parameters.AddWithValue("save", replaySave);
                    }
                    await using var rows = await cmd.ExecuteReaderAsync(ct);
                    while (await rows.ReadAsync(ct)) Add(rows.GetString(0));
                }
                await tx.CommitAsync(ct);
                return Convert.ToHexString(hash.GetHashAndReset());
            }
            var before = await CaptureOrdinalCutAsync(ct);
            string withoutOrdinal = await DigestExceptExactOrdinal();
            await AssertStagedCountAsync(file, 0, ct);

            async Task<int> FailActualPut()
            {
                string[] space = (await Command("stat", "-f", "-c", "%a:%S", mount)).Split(':');
                Assert.Equal(2, space.Length);
                long remaining = checked(long.Parse(space[0], System.Globalization.CultureInfo.InvariantCulture)
                    * long.Parse(space[1], System.Globalization.CultureInfo.InvariantCulture));
                Assert.InRange(remaining, 2L * 1024 * 1024, 768L * 1024 * 1024);
                string filler = Path.Combine(mount, "qa-isolated-fill"), probe = Path.Combine(mount, "qa-isolated-probe");
                Assert.False(File.Exists(filler)); Assert.False(File.Exists(probe));
                int status = 0;
                try
                {
                    // The filler is outside SeaweedFS's bind-mounted data directory.
                    // It consumes only the bounded tmpfs, never the host filesystem.
                    await Command("fallocate", "-l", (remaining - 4096).ToString(System.Globalization.CultureInfo.InvariantCulture), filler);
                    var full = await Assert.ThrowsAnyAsync<IOException>(() => File.WriteAllBytesAsync(probe, new byte[1024 * 1024], ct));
                    Assert.True(full.Message.Contains("space", StringComparison.OrdinalIgnoreCase) || (full.HResult & 0xffff) is 28 or 112);
                    File.Delete(probe);
                    try
                    {
                        using var faulted = Copy(request, bytes);
                        using var denied = await base.SendAsync(faulted, ct);
                        Assert.False(denied.IsSuccessStatusCode);
                        status = (int)denied.StatusCode;
                    }
                    catch (HttpRequestException) when (!ct.IsCancellationRequested) { }
                }
                finally
                {
                    // Only these two synthetic files were created; do not remove
                    // the provider data or any partially staged provider object.
                    if (File.Exists(probe)) File.Delete(probe);
                    if (File.Exists(filler)) File.Delete(filler);
                }
                return status;
            }

            async Task AssertOldAndBound()
            {
                Assert.False(await provider.ExistsAsync(key, ct));
                if (!initial) await AssertGenerationAsync(file, 1, ct);
                await AssertStagedCountAsync(file, 1, ct);
                await AssertOrdinalAsync(file, digest, ct);
                await using var db = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>().UseNpgsql(replayConnection!).Options);
                var row = await db.Set<V8SequentialAdmissionRecord>().AsNoTracking().SingleAsync(r => r.SaveId == replaySave, ct);
                Assert.Null(row.ReadyCommitSha256);
                Assert.False(await db.Set<V8SaveOperationReceipt>().AnyAsync(r => r.SaveId == replaySave, ct));
                if (initial)
                {
                    Assert.Equal(0, row.ExpectedGeneration);
                    Assert.NotNull(row.InitialAuthenticatedName);
                    Assert.False(await db.Set<V8FileDescriptorRecord>().AsNoTracking().AnyAsync(r =>
                        r.DeploymentId == file.DeploymentId && r.VolumeId == file.VolumeId && r.FileId == file.FileId, ct));
                    Assert.False(await db.Set<V8NamespaceNodeRecord>().AsNoTracking().AnyAsync(r =>
                        r.DeploymentId == file.DeploymentId && r.VolumeId == file.VolumeId && r.FileId == file.FileId, ct));
                    using var read = new HttpRequestMessage(HttpMethod.Get, new Uri(request.RequestUri!,
                        $"/api/v8/owner/volumes/{file.VolumeId:D}/files/{file.FileId:D}?epoch={file.KeyEpoch}&generation=1"));
                    read.Headers.Authorization = request.Headers.Authorization;
                    using var denied = await base.SendAsync(read, ct);
                    Assert.Equal(System.Net.HttpStatusCode.NotFound, denied.StatusCode);
                }
            }

            int firstStatus = await FailActualPut();
            await AssertOldAndBound();
            var bound = await CaptureOrdinalCutAsync(ct);
            // Admission precedes immutable IO: the first real attempt must bind
            // exactly ordinal zero even though no object was written.
            Assert.NotEqual(before.Db, bound.Db);
            Assert.Equal(before.Objects, bound.Objects);
            Assert.Equal(withoutOrdinal, await DigestExceptExactOrdinal());
            int repeatedStatus = await FailActualPut();
            await AssertOldAndBound();
            Assert.Equal(bound, await CaptureOrdinalCutAsync(ct));
            if (initial)
                Console.WriteLine($"V8_RISK_S3_CAPACITY_INITIAL ID=R-106 ACTUAL_PROVIDER_FILESYSTEM_ENOSPC HTTP={firstStatus}/{repeatedStatus} NO_DESCRIPTOR_NO_NAME_HTTP404 ONE_BOUND_ORDINAL NO_READY_NO_RECEIPT DB_SHA={bound.Db} OBJECTS_SHA={bound.Objects}");
            else
                Console.WriteLine($"V8_RISK_S3_CAPACITY ID=R-106 ACTUAL_PROVIDER_FILESYSTEM_ENOSPC HTTP={firstStatus}/{repeatedStatus} OLD_G1 ONE_BOUND_ORDINAL NO_READY_NO_RECEIPT DB_SHA={bound.Db} OBJECTS_SHA={bound.Objects}");
        }

        private static async Task ObserveS3CapacityRetryAsync(System.Net.HttpStatusCode status, bool initial)
        {
            // Diagnostic only; no readiness wait, new request, retry or access
            // to credentials/container environment. Preserve the original status
            // assertion even if the hosted fixture's diagnostics are unavailable.
            Console.WriteLine($"V8_RISK_S3_CAPACITY_RETRY INITIAL={initial} HTTP={(int)status}");
            if (status == System.Net.HttpStatusCode.OK || !OperatingSystem.IsLinux()
                || Environment.GetEnvironmentVariable("GITHUB_ACTIONS") != "true"
                || Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") != "github-hosted")
                return;
            try
            {
                string runner = Path.GetFullPath(Environment.GetEnvironmentVariable("RUNNER_TEMP")!) + Path.DirectorySeparatorChar;
                string mount = Path.GetFullPath(Environment.GetEnvironmentVariable("CISTANAS_QA_PG_S3_CAPACITY_MOUNT")!);
                if (!mount.StartsWith(runner, StringComparison.Ordinal)
                    || !Path.GetFileName(mount).StartsWith("cista-s3-capacity.", StringComparison.Ordinal))
                    return;
                async Task<(string Output, string Error)> Read(string command, params string[] args)
                {
                    var spec = new ProcessStartInfo(command)
                    { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
                    foreach (var arg in args) spec.ArgumentList.Add(arg);
                    using var proc = Process.Start(spec) ?? throw new IOException("Could not start capacity diagnostic.");
                    var stdout = proc.StandardOutput.ReadToEndAsync();
                    var stderr = proc.StandardError.ReadToEndAsync();
                    using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                    try { await proc.WaitForExitAsync(limit.Token); }
                    catch (OperationCanceledException)
                    {
                        if (!proc.HasExited) proc.Kill();
                        throw;
                    }
                    if (proc.ExitCode != 0) throw new IOException("Capacity diagnostic command failed.");
                    return (await stdout, await stderr);
                }
                if ((await Read("stat", "-f", "-c", "%T", mount)).Output.Trim() != "tmpfs"
                    || (await Read("findmnt", "-n", "-o", "TARGET", "--target", mount)).Output.Trim() != mount)
                    return;
                var space = (await Read("stat", "-f", "-c", "%a:%S", mount)).Output.Trim();
                if (space.Split(':') is [var blocks, var blockSize]
                    && long.TryParse(blocks, out long available) && long.TryParse(blockSize, out long bytes)
                    && available >= 0 && bytes > 0)
                    Console.WriteLine($"V8_RISK_S3_CAPACITY_RETRY_FREE_BYTES={checked(available * bytes)}");
                const string image = "chrislusf/seaweedfs:4.58@sha256:f26673b1a6c7545d8b68f70513ebe07b71d2c5d1173357039e5b679bcb5ea168";
                string[] ids = (await Read("docker", "ps", "--filter", "ancestor=" + image, "--format", "{{.ID}}"))
                    .Output.Split('\n', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
                if (ids.Length != 1 || ids[0].Length != 12 || !ids[0].All(Uri.IsHexDigit))
                    return;
                const string mountFormat = "{{range .Mounts}}{{if eq .Destination \"/data\"}}{{.Source}}{{end}}{{end}}";
                if ((await Read("docker", "inspect", "--format", mountFormat, ids[0])).Output.Trim() != Path.Combine(mount, "data"))
                    return;
                var log = await Read("docker", "logs", "--timestamps", "--since", "2m", "--tail", "200", ids[0]);
                // Report only a bounded count and latest timestamp, never raw
                // upstream log text, which may contain secrets.
                var diskSpaceMessages = (log.Output + "\n" + log.Error).Split('\n').Where(line =>
                    line.Contains("dir /data ", StringComparison.Ordinal)
                    && line.Contains("free", StringComparison.OrdinalIgnoreCase)).ToArray();
                DateTimeOffset? latest = null;
                foreach (string line in diskSpaceMessages)
                {
                    string timestamp = line.Split(' ', 2)[0];
                    if (DateTimeOffset.TryParse(timestamp, System.Globalization.CultureInfo.InvariantCulture,
                            System.Globalization.DateTimeStyles.AssumeUniversal, out var observed)
                        && (latest is null || observed > latest.Value))
                        latest = observed;
                }
                Console.WriteLine($"V8_RISK_S3_CAPACITY_RETRY_PROVIDER_DISK_MESSAGES={diskSpaceMessages.Length} LATEST_UTC={latest?.ToUniversalTime():O}");
            }
            catch (Exception error)
            {
                Console.WriteLine($"V8_RISK_S3_CAPACITY_RETRY_DIAGNOSTIC_UNAVAILABLE={error.GetType().Name}");
            }
        }

        private async Task RejectActualS3WritesAsync(HttpRequestMessage request, V8FileDekContext file,
            byte[] bytes, byte[] digest, CancellationToken ct)
        {
            Assert.True(Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true"
                && Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted");
            string runner = Path.GetFullPath(Environment.GetEnvironmentVariable("RUNNER_TEMP")!) + Path.DirectorySeparatorChar;
            string control = Path.GetFullPath(Environment.GetEnvironmentVariable("CISTANAS_QA_PG_S3_FAULT_CONTROL")!);
            string trace = Path.GetFullPath(Environment.GetEnvironmentVariable("CISTANAS_QA_PG_S3_FAULT_TRACE")!);
            Assert.StartsWith(runner, control); Assert.StartsWith(runner, trace);
            var provider = Assert.IsAssignableFrom<IStorageProvider>(FaultInventory);
            var reservation = new V8SequentialReservation(new(file, 2), replaySave, LargeLength, 1048576);
            string key = V8SequentialStagingService.ObjectKey(reservation, 0);
            string path = Assert.IsType<string>(FaultPathPrefix) + key;
            string pathSha = Convert.ToHexString(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(path)));
            async Task<string> PhysicalCut()
            {
                string[] keys = (await provider.ListAsync(null, ct)).Order(StringComparer.Ordinal).ToArray();
                Assert.InRange(keys.Length, 1, 256);
                long total = 0;
                var manifest = new List<(string Key, long Bytes, string Sha)>();
                foreach (string item in keys)
                {
                    byte[] data = Assert.IsType<byte[]>(await provider.ReadAsync(item, ct));
                    try
                    {
                        total = checked(total + data.LongLength);
                        Assert.InRange(total, 0, 128L * 1024 * 1024);
                        manifest.Add((item, data.LongLength, Convert.ToHexString(SHA256.HashData(data))));
                    }
                    finally { CryptographicOperations.ZeroMemory(data); }
                }
                return Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(
                    manifest.Select(x => new { x.Key, x.Bytes, x.Sha }).ToArray())));
            }
            Assert.False(await provider.ExistsAsync(key, ct));
            string before = await PhysicalCut();
            foreach (var (status, risk) in new[] { (403, "R-104"), (503, "R-105") })
            {
                Assert.False(File.Exists(control));
                int traceBefore = File.Exists(trace) ? (await File.ReadAllLinesAsync(trace, ct)).Length : 0;
                await File.WriteAllTextAsync(control + ".next", JsonSerializer.Serialize(new { path, status }), ct);
                File.Move(control + ".next", control, overwrite: true);
                int clientStatus = 0;
                try
                {
                    // Real ordinary HTTPS request to stock server; its real SDK
                    // reaches the isolated relay and receives the actual error.
                    using var fault = Copy(request, bytes);
                    using var response = await base.SendAsync(fault, ct);
                    Assert.False(response.IsSuccessStatusCode);
                    clientStatus = (int)response.StatusCode;
                }
                catch (HttpRequestException) when (!ct.IsCancellationRequested)
                {
                    // A stock connection can end instead of returning a 5xx.
                    // The independent relay and durable checks below are mandatory.
                }
                finally { File.Delete(control); }
                Assert.True(File.Exists(trace));
                string[] hits = (await File.ReadAllLinesAsync(trace, ct)).Skip(traceBefore).ToArray();
                Assert.NotEmpty(hits);
                foreach (string hit in hits)
                {
                    using var line = JsonDocument.Parse(hit);
                    Assert.Equal(status, line.RootElement.GetProperty("status").GetInt32());
                    Assert.Equal(pathSha, line.RootElement.GetProperty("pathSha").GetString());
                }
                await AssertGenerationAsync(file, 1, ct);
                await AssertStagedCountAsync(file, 1, ct);
                await AssertOrdinalAsync(file, digest, ct);
                await using (var db = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>().UseNpgsql(replayConnection!).Options))
                {
                    var row = await db.Set<V8SequentialAdmissionRecord>().AsNoTracking().SingleAsync(x => x.SaveId == replaySave, ct);
                    Assert.Null(row.ReadyCommitSha256);
                    Assert.False(await db.Set<V8SaveOperationReceipt>().AnyAsync(x => x.SaveId == replaySave, ct));
                }
                Assert.False(await provider.ExistsAsync(key, ct));
                Assert.Equal(before, await PhysicalCut());
                Console.WriteLine($"V8_RISK_STOCK_S3 ID={risk} S3_HTTP={status} SDK_ATTEMPTS={hits.Length} CLIENT_STATUS={clientStatus} OLD_G1 NO_READY_NO_RECEIPT OBJECTS_EXACT_SHA={before}");
            }
            Console.WriteLine("V8_RISK_STOCK_S3 EXACT_CIPHERTEXT_RETRY_SAME_HTTPS_OPERATION");
        }

        private async Task VerifyActualS3KeyCollisionAsync(V8FileDekContext file, byte[] body, byte[] digest, CancellationToken ct)
        {
            Assert.True(Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true"
                && Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted");
            var provider = Assert.IsType<S3StorageProvider>(OrdinalInventory);
            Assert.True(provider.SupportsImmutableCreate);
            var reservation = new V8SequentialReservation(new(file, 2), replaySave, LargeLength, 1048576);
            string key = V8SequentialStagingService.ObjectKey(reservation, 0);
            var original = Assert.IsType<byte[]>(await provider.ReadAsync(key, ct));
            Assert.Equal(body, original);
            var before = await CaptureOrdinalCutAsync(ct);
            byte[] differentA = original.ToArray(), differentB = original.ToArray();
            differentA[0] ^= 0x01; differentB[^1] ^= 0x80;
            async Task<int> TryCollision(byte[] different)
            {
                using var stream = new MemoryStream(different, writable: false);
                try
                {
                    Assert.False(await provider.TryCreateImmutableAsync(key, stream, ct));
                    return 412;
                }
                catch (Amazon.S3.AmazonS3Exception error) when (error.StatusCode == System.Net.HttpStatusCode.Conflict)
                { return 409; }
            }
            try
            {
                // Actual immutable PUTs to the exact already staged ciphertext
                // key, not synthetic digest mismatches at the application.
                var status = await Task.WhenAll(TryCollision(differentA), TryCollision(differentB));
                Assert.All(status, code => Assert.Contains(code, new[] { 409, 412 }));
                Assert.Equal(original, await provider.ReadAsync(key, ct));
                Assert.Equal(digest, SHA256.HashData(original));
                Assert.Equal(before, await CaptureOrdinalCutAsync(ct));
                await AssertGenerationAsync(file, 1, ct);
                await AssertOrdinalAsync(file, digest, ct);
                await using var db = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>().UseNpgsql(replayConnection!).Options);
                var row = await db.Set<V8SequentialAdmissionRecord>().AsNoTracking().SingleAsync(r => r.SaveId == replaySave, ct);
                Assert.Null(row.ReadyCommitSha256);
                Assert.False(await db.Set<V8SaveOperationReceipt>().AnyAsync(r => r.SaveId == replaySave, ct));
                Console.WriteLine($"V8_RISK_S3_KEY_COLLISION ID=R-110 REAL_CONDITIONAL_PUTS={status[0]},{status[1]} G1_CURRENT NO_READY_NO_RECEIPT CIPHER_SHA={Convert.ToHexString(digest)} DB_SHA={before.Db} OBJECTS_SHA={before.Objects}");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(original);
                CryptographicOperations.ZeroMemory(differentA);
                CryptographicOperations.ZeroMemory(differentB);
            }
        }

        private async Task<HttpResponseMessage> ReplayStageAsync(HttpRequestMessage request, V8FileDekContext file, CancellationToken ct)
        {
            byte[] bytes = await request.Content!.ReadAsByteArrayAsync(ct);
            try
            {
                byte[] digest = SHA256.HashData(bytes);
                if (++stageAttempts == 1)
                {
                    stageSha = digest;
                    if (InterruptionRiskRequested)
                    {
                        // Real TLS upload with the original declared ciphertext
                        // length, but abort after half its bytes were written.
                        using var interrupted = Copy(request, bytes);
                        interrupted.Content!.Dispose();
                        using var shortBody = new InterruptedCipherContent(bytes);
                        interrupted.Content = shortBody;
                        bool failed = false;
                        try
                        {
                            using var denied = await base.SendAsync(interrupted, ct);
                            Assert.False(denied.IsSuccessStatusCode);
                            failed = true;
                        }
                        catch (HttpRequestException) when (!ct.IsCancellationRequested) { failed = true; }
                        catch (IOException) when (!ct.IsCancellationRequested) { failed = true; }
                        Assert.True(failed);
                        Assert.Equal(bytes.Length / 2, shortBody.WrittenBytes);
                        await AssertGenerationAsync(file, 1, ct);
                        await AssertStagedCountAsync(file, 0, ct);
                        Console.WriteLine($"V8_RISK_INTERRUPTION ID=R-087 DECLARED={bytes.Length} WRITTEN={shortBody.WrittenBytes} NO_ORDINAL G1_CURRENT");
                    }
                    if (S3DelayRequested)
                    {
                        var reservation = new V8SequentialReservation(new(file, 2), replaySave, LargeLength, 1048576);
                        string objectKey = V8SequentialStagingService.ObjectKey(reservation, 0);
                        var provider = Assert.IsAssignableFrom<IStorageProvider>(OrdinalInventory);
                        Assert.False(await provider.ExistsAsync(objectKey, ct));
                        string path = Assert.IsType<string>(FaultPathPrefix) + objectKey;
                        await RequireDelayedDeadlineAsync("PUT", path, async stop =>
                        {
                            using var delayed = Copy(request, bytes);
                            using var response = await base.SendAsync(delayed, stop);
                        }, ct);
                        // Real store accepted the exact body, but the client
                        // never got its acknowledgement. No final receipt.
                        Assert.Equal(bytes, await provider.ReadAsync(objectKey, ct));
                        await AssertGenerationAsync(file, 1, ct);
                        await AssertOrdinalAsync(file, digest, ct);
                        await using var verify = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>().UseNpgsql(replayConnection!).Options);
                        Assert.False(await verify.Set<V8SaveOperationReceipt>().AnyAsync(r => r.SaveId == replaySave, ct));
                        Assert.Null((await verify.Set<V8SequentialAdmissionRecord>().AsNoTracking().SingleAsync(r => r.SaveId == replaySave, ct)).ReadyCommitSha256);
                        Console.WriteLine($"V8_RISK_S3_DELAY ID=R-111 ACTUAL_PUT_DELAY CLIENT_DEADLINE EXACT_STORED_CIPHER_SHA={Convert.ToHexString(digest)} G1_CURRENT NO_READY_NO_RECEIPT");
                    }
                    if (StockS3FaultRequested)
                        await RejectActualS3WritesAsync(request, file, bytes, digest, ct);
                    if (S3CapacityRequested)
                        await RejectActualS3CapacityAsync(request, file, bytes, digest, ct);
                    using var acknowledged = await base.SendAsync(request, ct);
                    if (S3CapacityRequested)
                        await ObserveS3CapacityRetryAsync(acknowledged.StatusCode, initial: false);
                    Assert.Equal(System.Net.HttpStatusCode.OK, acknowledged.StatusCode);
                    stageReceipt = await acknowledged.Content.ReadAsByteArrayAsync(ct);
                    await AssertGenerationAsync(file, 1, ct);
                    if (S3KeyCollisionRequested)
                        await VerifyActualS3KeyCollisionAsync(file, bytes, digest, ct);
                    if (AfterFirstStage is { } concurrent)
                    {
                        AfterFirstStage = null;
                        await concurrent();
                        await AssertGenerationAsync(file, 1, ct);
                    }
                    byte[] changed = bytes.ToArray(); changed[changed.Length / 2] ^= 1;
                    try
                    {
                        // Correct digest but different body at the bound ordinal.
                        var beforeDenied = OrdinalRiskRequested ? await CaptureOrdinalCutAsync(ct) : default;
                        using var different = Copy(request, changed, sha: Convert.ToHexString(SHA256.HashData(changed)));
                        using var conflict = await base.SendAsync(different, ct);
                        Assert.Equal(System.Net.HttpStatusCode.Conflict, conflict.StatusCode);
                        Console.WriteLine("V8_RISK_REPLAY ID=R-093 HTTP=409 DIFFERENT_IMMUTABLE_ORDINAL_REJECTED");
                        if (OrdinalRiskRequested)
                        {
                            Assert.Equal(beforeDenied, await CaptureOrdinalCutAsync(ct));
                            Console.WriteLine($"V8_RISK_ORDINAL ID=R-310 DB_AND_OBJECTS_EXACT DB_SHA={beforeDenied.Db} OBJECT_SHA={beforeDenied.Objects}");
                        }
                        // Body and original digest disagree.
                        using var wrongHash = Copy(request, changed, sha: Convert.ToHexString(digest));
                        using var mismatch = await base.SendAsync(wrongHash, ct);
                        Assert.Equal(System.Net.HttpStatusCode.Conflict, mismatch.StatusCode);
                        Console.WriteLine("V8_RISK_REPLAY ID=R-312 HTTP=409 WRONG_CIPHER_SHA_REJECTED");
                        // Exact body sent to an unreserved save ID cannot stage.
                        var wrongId = new Uri(request.RequestUri!.AbsoluteUri.Replace(replaySave.ToString("N"), Guid.NewGuid().ToString("N"), StringComparison.Ordinal));
                        Assert.NotEqual(request.RequestUri, wrongId);
                        using var wrongSave = Copy(request, bytes, wrongId, Convert.ToHexString(digest));
                        using var missing = await base.SendAsync(wrongSave, ct);
                        Assert.Equal(System.Net.HttpStatusCode.NotFound, missing.StatusCode);
                        Console.WriteLine("V8_RISK_REPLAY ID=R-094 HTTP=404 WRONG_SAVE_ID_REJECTED");
                    }
                    finally { CryptographicOperations.ZeroMemory(changed); }
                    await AssertGenerationAsync(file, 1, ct);
                    await AssertOrdinalAsync(file, digest, ct);
                    // Transport lost the acknowledgement after the real server wrote.
                    throw new HttpRequestException(HttpRequestError.ResponseEnded, "Synthetic lost stage acknowledgement");
                }
                Assert.Equal(2, stageAttempts); Assert.Equal(stageSha, digest);
                var response = await base.SendAsync(request, ct);
                Assert.Equal(System.Net.HttpStatusCode.OK, response.StatusCode);
                Assert.Equal(stageReceipt, await response.Content.ReadAsByteArrayAsync(ct));
                await AssertGenerationAsync(file, 1, ct);
                await AssertOrdinalAsync(file, digest, ct);
                Console.WriteLine("V8_RISK_REPLAY ID=R-092 SAME_CIPHER_SAME_RECEIPT ONE_ORDINAL");
                return response;
            }
            finally { CryptographicOperations.ZeroMemory(bytes); }
        }

        private async Task<HttpResponseMessage> ReplayFinalAsync(HttpRequestMessage request, V8FileDekContext file, CancellationToken ct)
        {
            byte[] bytes = await request.Content!.ReadAsByteArrayAsync(ct);
            var options = new JsonSerializerOptions(JsonSerializerDefaults.Web);
            var intent = Assert.IsType<V8SequentialCompactFinal>(JsonSerializer.Deserialize<V8SequentialCompactFinal>(bytes, options));
            Assert.Equal(replaySave, intent.Reservation.SaveId);
            Assert.Equal(2, intent.Reservation.Target.ContentGeneration);
            byte[] changed = intent.IntentSha256.ToArray(); changed[0] ^= 1;
            byte[] bad = JsonSerializer.SerializeToUtf8Bytes(intent with { IntentSha256 = changed }, options);
            int attempt = ++finalAttempts;
            if (InterruptionRiskRequested && attempt == 1)
            {
                finalWire = SHA256.HashData(bytes);
                await AssertGenerationAsync(file, 1, ct);
                await AssertStagedCountAsync(file, LastOrdinal + 1, ct);
                Console.WriteLine("V8_RISK_INTERRUPTION ID=R-089 LAST_STAGE_ACKNOWLEDGED FINAL_NOT_SENT G1_CURRENT");
                throw new HttpRequestException(HttpRequestError.ResponseEnded, "Synthetic disconnect before final request");
            }
            if (attempt == (InterruptionRiskRequested ? 2 : 1))
            {
                if (InterruptionRiskRequested) Assert.Equal(finalWire, SHA256.HashData(bytes));
                finalWire = SHA256.HashData(bytes);
                if (OrdinalRiskRequested)
                {
                    Assert.True(sawOutOfOrder);
                    await AssertExactOrdinalsAsync(file, Enumerable.Range(0, LastOrdinal + 1).Where(i => i != 1).ToArray(), ct);
                    var beforeIncomplete = await CaptureOrdinalCutAsync(ct);
                    using (var incomplete = Copy(request, bytes))
                    using (var denied = await base.SendAsync(incomplete, ct))
                        Assert.Equal(System.Net.HttpStatusCode.Conflict, denied.StatusCode);
                    await AssertGenerationAsync(file, 1, ct);
                    await AssertExactOrdinalsAsync(file, Enumerable.Range(0, LastOrdinal + 1).Where(i => i != 1).ToArray(), ct);
                    await using (var db = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>().UseNpgsql(replayConnection!).Options))
                    {
                        Assert.False(await db.Set<V8SaveOperationReceipt>().AnyAsync(r => r.SaveId == replaySave, ct));
                        var admission = await db.Set<V8SequentialAdmissionRecord>().AsNoTracking().SingleAsync(r => r.SaveId == replaySave, ct);
                        Assert.Null(admission.ReadyCommitSha256);
                    }
                    Assert.Equal(beforeIncomplete, await CaptureOrdinalCutAsync(ct));
                    Console.WriteLine($"V8_RISK_ORDINAL ID=R-311 DB_AND_OBJECTS_EXACT DB_SHA={beforeIncomplete.Db} OBJECT_SHA={beforeIncomplete.Objects}");
                    rejectedMissing = true;
                    Console.WriteLine("V8_RISK_ORDINAL ID=R-311 GENUINE_FINAL_HTTP409 MISSING_1 G1_CURRENT NO_READY_NO_RECEIPT");
                    using (var released = await base.SendAsync(heldOrdinal!, ct))
                    {
                        Assert.Equal(System.Net.HttpStatusCode.OK, released.StatusCode);
                        var receipt = JsonSerializer.Deserialize<V8SequentialStageReceipt>(await released.Content.ReadAsByteArrayAsync(ct), options);
                        Assert.Equal(new V8SequentialStageReceipt(replaySave, heldObject!), receipt);
                    }
                    heldOrdinal!.Dispose(); heldOrdinal = null;
                    CryptographicOperations.ZeroMemory(heldOrdinalBytes!); heldOrdinalBytes = null;
                    await AssertStagedCountAsync(file, LastOrdinal + 1, ct);
                    await AssertGenerationAsync(file, 1, ct);
                    Console.WriteLine("V8_RISK_ORDINAL ID=R-095 EXACT_MISSING_1_LATE_ACK ALL_ORDINALS G1_CURRENT");
                }
                using (var mismatch = Copy(request, bad))
                using (var denied = await base.SendAsync(mismatch, ct))
                    Assert.Equal(System.Net.HttpStatusCode.Conflict, denied.StatusCode);
                await AssertGenerationAsync(file, 1, ct);
                if (DbDiskFullRequested)
                    await RejectActualPgDiskFullAsync(request, file, bytes, ct);
                if (DbReadOnlyRequested)
                {
                    Assert.True(Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true"
                        && Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted");
                    var conn = new Npgsql.NpgsqlConnectionStringBuilder(replayConnection!);
                    Assert.Equal("127.0.0.1", conn.Host); Assert.StartsWith("backup_mixed", conn.Database);
                    Assert.False(conn.Pooling);
                    var capture = Assert.IsType<Func<CancellationToken, Task<string>>>(CaptureReadOnlyObjects);
                    string before = await capture(ct);
                    await AssertStagedCountAsync(file, LastOrdinal + 1, ct);
                    await using var controller = new Npgsql.NpgsqlConnection(replayConnection);
                    await controller.OpenAsync(ct);
                    async Task Execute(string sql, CancellationToken stop)
                    {
                        await using var cmd = new Npgsql.NpgsqlCommand(sql, controller);
                        await cmd.ExecuteNonQueryAsync(stop);
                    }
                    using var quote = new Npgsql.NpgsqlCommandBuilder();
                    string database = quote.QuoteIdentifier(conn.Database!);
                    await using (var check = new Npgsql.NpgsqlCommand("SHOW default_transaction_read_only", controller))
                        Assert.Equal("off", await check.ExecuteScalarAsync(ct));
                    bool set = false;
                    int status = 0;
                    try
                    {
                        await Execute($"ALTER DATABASE {database} SET default_transaction_read_only TO on", ct);
                        set = true;
                        await using (var probe = new Npgsql.NpgsqlConnection(replayConnection))
                        {
                            await probe.OpenAsync(ct);
                            await using var check = new Npgsql.NpgsqlCommand("SHOW transaction_read_only", probe);
                            Assert.Equal("on", await check.ExecuteScalarAsync(ct));
                        }
                        using var faulted = Copy(request, bytes);
                        using var denied = await base.SendAsync(faulted, ct);
                        Assert.False(denied.IsSuccessStatusCode);
                        status = (int)denied.StatusCode;
                        await AssertGenerationAsync(file, 1, ct);
                        await AssertStagedCountAsync(file, LastOrdinal + 1, ct);
                    }
                    finally
                    {
                        // Only the unique isolated disposable DB was changed.
                        // The established control connection remains writable.
                        if (set) await Execute($"ALTER DATABASE {database} RESET default_transaction_read_only", CancellationToken.None);
                    }
                    Assert.Equal(before, await capture(ct));
                    Console.WriteLine($"V8_RISK_PG_READ_ONLY ID=R-114 ACTUAL_DB_READ_ONLY HTTP={status} G1_CURRENT NO_RECEIPT STAGED={LastOrdinal + 1} OBJECTS_SHA={before}");
                }
                using var acknowledged = await base.SendAsync(request, ct);
                Assert.Equal(System.Net.HttpStatusCode.OK, acknowledged.StatusCode);
                finalReceipt = await acknowledged.Content.ReadAsByteArrayAsync(ct);
                if (DbReadOnlyRequested) Console.WriteLine("V8_RISK_PG_READ_ONLY EXACT_FINAL_RETRY HTTP200");
                if (DbDiskFullRequested) Console.WriteLine("V8_RISK_PG_DISK_FULL EXACT_FINAL_RETRY HTTP200");
                await AssertGenerationAsync(file, 2, ct);
                // Exact real commit has happened; only caller's acknowledgement is lost.
                throw new HttpRequestException(HttpRequestError.ResponseEnded, "Synthetic lost commit acknowledgement");
            }
            Assert.Equal(InterruptionRiskRequested ? 3 : 2, finalAttempts); Assert.Equal(finalWire, SHA256.HashData(bytes));
            var response = await base.SendAsync(request, ct);
            Assert.Equal(System.Net.HttpStatusCode.OK, response.StatusCode);
            Assert.Equal(finalReceipt, await response.Content.ReadAsByteArrayAsync(ct));
            using (var mismatch = Copy(request, bad))
            using (var denied = await base.SendAsync(mismatch, ct))
                Assert.Equal(System.Net.HttpStatusCode.Conflict, denied.StatusCode);
            await AssertGenerationAsync(file, 2, ct);
            Console.WriteLine("V8_RISK_REPLAY ID=R-090 RESPONSE_LOST_G2_ONCE SAME_EXACT_RECEIPT");
            Console.WriteLine("V8_RISK_REPLAY ID=R-096 DUPLICATE_FINAL_SAME_RECEIPT");
            Console.WriteLine("V8_RISK_REPLAY ID=R-097 MISMATCH_BEFORE_AND_AFTER_HTTP409 EXACT_RECEIPT_RETAINED");
            return response;
        }

        private static HttpRequestMessage Copy(HttpRequestMessage original, byte[] bytes, Uri? uri = null, string? sha = null)
        {
            var copy = new HttpRequestMessage(original.Method, uri ?? original.RequestUri)
            { Version = original.Version, VersionPolicy = original.VersionPolicy, Content = new ByteArrayContent(bytes) };
            foreach (var header in original.Headers) copy.Headers.TryAddWithoutValidation(header.Key, header.Value);
            foreach (var header in original.Content!.Headers)
                if (!header.Key.Equals("Content-Length", StringComparison.OrdinalIgnoreCase))
                    copy.Content.Headers.TryAddWithoutValidation(header.Key, header.Value);
            if (sha is not null)
            {
                copy.Headers.Remove("X-Sequential-Cipher-Sha256");
                copy.Headers.Add("X-Sequential-Cipher-Sha256", sha);
            }
            return copy;
        }
        private async Task AssertGenerationAsync(V8FileDekContext f, long expected, CancellationToken ct)
        {
            await using var db = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>().UseNpgsql(replayConnection!).Options);
            var row = await db.Set<V8FileDescriptorRecord>().AsNoTracking()
                .SingleAsync(r => r.DeploymentId == f.DeploymentId && r.VolumeId == f.VolumeId && r.FileId == f.FileId, ct);
            Assert.Equal(expected, row.Generation);
            var receipts = await db.Set<V8SaveOperationReceipt>().AsNoTracking()
                .Where(r => r.DeploymentId == f.DeploymentId && r.VolumeId == f.VolumeId && r.FileId == f.FileId && r.SaveId == replaySave).ToArrayAsync(ct);
            if (expected == 1) Assert.Empty(receipts);
            else Assert.Equal(2L, Assert.Single(receipts).CompletedGeneration);
        }
        private sealed class InterruptedCipherContent : HttpContent
        {
            private readonly byte[] bytes;
            internal int WrittenBytes;
            internal InterruptedCipherContent(byte[] bytes)
            {
                this.bytes = bytes;
                Headers.ContentType = new("application/octet-stream");
            }
            protected override bool TryComputeLength(out long length) { length = bytes.Length; return true; }
            protected override Task SerializeToStreamAsync(Stream stream, System.Net.TransportContext? context)
                => WriteHalfAsync(stream, CancellationToken.None);
            protected override Task SerializeToStreamAsync(Stream stream, System.Net.TransportContext? context, CancellationToken cancellationToken)
                => WriteHalfAsync(stream, cancellationToken);
            private async Task WriteHalfAsync(Stream stream, CancellationToken token)
            {
                int count = bytes.Length / 2;
                await stream.WriteAsync(bytes.AsMemory(0, count), token);
                await stream.FlushAsync(token);
                WrittenBytes = count;
                throw new IOException("Synthetic interruption halfway through encrypted request.");
            }
        }
        private Task AssertStagedCountAsync(V8FileDekContext f, int count, CancellationToken ct)
            => AssertExactOrdinalsAsync(f, Enumerable.Range(0, count).ToArray(), ct);
        private async Task AssertExactOrdinalsAsync(V8FileDekContext f, int[] expected, CancellationToken ct)
        {
            await using var db = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>().UseNpgsql(replayConnection!).Options);
            var rows = await db.Set<V8SequentialOrdinalRecord>().AsNoTracking().Where(r =>
                r.DeploymentId == f.DeploymentId && r.VolumeId == f.VolumeId && r.FileId == f.FileId && r.SaveId == replaySave)
                .OrderBy(r => r.Ordinal).Select(r => r.Ordinal).ToArrayAsync(ct);
            Assert.Equal(expected, rows);
        }

        private async Task AssertOrdinalAsync(V8FileDekContext f, byte[] digest, CancellationToken ct)
        {
            await using var db = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>().UseNpgsql(replayConnection!).Options);
            var ordinal = Assert.Single(await db.Set<V8SequentialOrdinalRecord>().AsNoTracking()
                .Where(r => r.DeploymentId == f.DeploymentId && r.VolumeId == f.VolumeId && r.FileId == f.FileId && r.SaveId == replaySave && r.Ordinal == 0).ToArrayAsync(ct));
            Assert.Equal(digest, ordinal.CiphertextSha256);
        }
    }

    private async Task VerifyRecipientAsync(Uri origin, Func<HttpClientHandler> trust, byte[] expected, CancellationToken ct)
    {
        using var http = new HttpClient(trust()) { BaseAddress = origin };
        var receiver = new CistaNasApiClient(http);
        _ordinaryServerRecipientToken=await receiver.LoginAsync(Recipient, RecipientLogin, ct);
        receiver.SetToken(_ordinaryServerRecipientToken);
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
            int count = E2eeCrypto.ComputeChunkCount(data.Length, chunkSize);
            for (int ordinal = 0; ordinal < count; ordinal++)
            {
                int offset = ordinal * chunkSize;
                chunks.Add(E2eeCrypto.EncryptChunk(data.AsSpan(offset, Math.Min(chunkSize, data.Length - offset)).ToArray(),
                    key, ordinal, salt, ordinal == 0, algorithm: E2eeCrypto.ChunkAlgorithm(true)));
            }
            Assert.Equal(E2eeCrypto.ComputeEncryptedLength(data.Length, chunkSize), chunks.Sum(x => (long)x.Length));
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
        foreach (var (id, expected, name) in new[] { (_firstId!, _firstUpdated!, "old-before-v8.bin"), (_secondId!, _second, "old-after-v8.bin") }.Concat(_legacyNativeFiles.Select(x => (x.Key, x.Value.Expected, x.Value.Name))))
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
                if (_legacyNativeFiles.ContainsKey(id))
                    Console.WriteLine($"V7_RISK_NATIVE_SIZE_RESTORED ID=R-{name.Substring(15, 3)} BYTES={expected.Length} SHA={Convert.ToHexString(SHA256.HashData(expected))}");
            }
            finally { if (key is not null) CryptographicOperations.ZeroMemory(key); }
        }
        Console.WriteLine("V8_MIXED_RETAINED_V7_FULL_SHA=" + Convert.ToHexString(SHA256.HashData(_firstUpdated!.Concat(_second).ToArray())));
        if(_ordinaryServerOracle is not null)
        {
            var ordinary=Assert.IsType<CistaNAS.Web.Volume.VolumeHeader>(await new VolumeMetadataStore(copy).LoadAsync(OrdinaryServerVolume));
            Assert.True(ordinary.Encrypted); Assert.False(ordinary.IsE2ee); Assert.Equal("chunk",ordinary.StorageMode);
            byte[] master=Assert.IsType<byte[]>(ordinary.UnwrapMasterKey(_owner,OrdinaryServerPassword));
            try
            {
                byte[] catalogBytes=Assert.IsType<byte[]>(await copy.ReadAsync(OrdinaryServerVolume+"/catalog.json"));
                using var document=JsonDocument.Parse(catalogBytes);
                var files=Assert.IsType<Dictionary<string,CistaNAS.Web.Models.FileMetadata>>(JsonSerializer.Deserialize<Dictionary<string,CistaNAS.Web.Models.FileMetadata>>(document.RootElement.GetProperty("Files").GetRawText(),new JsonSerializerOptions{PropertyNameCaseInsensitive=true}));
                var metadata=Assert.Single(files);
                Assert.Equal(OrdinaryServerFile,metadata.Key); Assert.NotNull(metadata.Value.KeySalt);
                Assert.Equal((long)_ordinaryServerOracle.Length,metadata.Value.Length);
                using var reader=new CistaNAS.Web.Services.ChunkedReadStream(new S3ChunkStore(copy),OrdinaryServerVolume,
                    metadata.Value.ChunkObjectId??OrdinaryServerFile,master,ordinary.EffectiveCipherAlgorithm,ordinary.EffectiveSectorSize,ordinary.EffectiveServerChunkSize,
                    metadata.Value.ChunkSizes,Convert.FromBase64String(metadata.Value.KeySalt));
                using var plaintext=new MemoryStream(); await reader.CopyToAsync(plaintext);
                Assert.Equal(_ordinaryServerOracle,plaintext.ToArray());
                Console.WriteLine("V8_PG_MIXED_ORDINARY_SERVER_INDEPENDENT_RESTORE_SHA="+Convert.ToHexString(SHA256.HashData(plaintext.ToArray())));
            }
            finally{CryptographicOperations.ZeroMemory(master);}
        }
    }

    // Native disposable old-schema cutover test, not a new product path.
    internal Task VerifyAfterSlotHistoryUpgradeAsync(IReadOnlyList<V8QuiescedLocalPair.VolumeCut> cuts, Guid volumeId,
        string priorSmallSha, Action<V8PinnedReadScope, string> result, bool write)
        => RunAsync(true, cuts, async (api, token, origin, trust, ct) =>
    {
        await api.MountV7GroupAsync(GroupName, ct);
        var wrapped = await api.GetV7GroupE2eeKeyAsync(GroupName, ct);
        byte[] kek = E2eeCrypto.DeriveKek(_owner, _legacyPassword, wrapped.KdfSalt, wrapped.KdfIterations);
        byte[] oldKey;
        try { oldKey = E2eeCrypto.UnwrapMasterKey(wrapped.WrappedNonce, wrapped.WrappedCiphertext, wrapped.WrappedTag, kek); }
        finally { CryptographicOperations.ZeroMemory(kek); }
        try { oldKey.CopyTo(_legacyMaster,0); } finally { CryptographicOperations.ZeroMemory(oldKey); }
        _firstUpdated = _first.ToArray(); _firstUpdated[12345] ^= 0x77;
        var legacyFiles = (await api.ListEntriesAsync(VolumeName,ct)).Files;
        _firstId = Assert.Single(legacyFiles, f => E2eeCrypto.DecryptFilename(f.EncryptedName,_legacyMaster)=="old-before-v8.bin").FileId;
        _secondId = Assert.Single(legacyFiles, f => E2eeCrypto.DecryptFilename(f.EncryptedName,_legacyMaster)=="old-after-v8.bin").FileId;
        await VerifyLegacyAsync(api,_firstId,"old-before-v8.bin",_firstUpdated,ct);
        await VerifyLegacyAsync(api,_secondId,"old-after-v8.bin",_second,ct);
        Console.WriteLine("V8_PG_SCHEMA_UPGRADE_ORDINARY_V7_SHA="+Convert.ToHexString(SHA256.HashData(_firstUpdated.Concat(_second).ToArray())));
        var pin = Assert.Single(cuts,c=>c.Expected.VolumeId==volumeId).IndependentlyPinnedOwner;
        using var client = new CistaNasV8SigningIdentityClient(origin,token,trust());
        var own = Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync(ct));
        Assert.Equal(pin.Fingerprint,own.Enrollment!.Card.Fingerprint);
        Assert.True(client.IsVerifiedMixedV8WriterSession && client.IsVerifiedNormalWriterSession);
        var session=client.BindOwnerVolumes(own,_deployment,pin);
        var volume=Assert.IsType<V8OwnOwnerVolume>(await client.ReadOwnOwnerVolumeAsync(session,volumeId,ct));
        byte[] password="synthetic PG volume password"u8.ToArray(), phrase="synthetic fixture signed snapshot backup"u8.ToArray();
        using var unlocked=V8OwnerPasswordBootstrap.Open(volume.Scope,volume.PasswordWrap,password);
        byte[] group=unlocked.Borrow().ToArray();
        try
        {
            var listing=Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(session,own.Enrollment.Card,volumeId,1,group,ct));
            var small=Assert.Single(listing.Entries,e=>e.RelativePath==NewV8Name);
            using(var reader=await client.OpenVerifiedOwnerPinnedFileAsync(session,small.FileScope!,small.VerifiedMetadata!,group,ct))
            {
                using var sha=IncrementalHash.CreateHash(HashAlgorithmName.SHA256); byte[] buffer=new byte[65536];
                for(long offset=0;offset<reader.Length;) { int n=await reader.ReadAsync(offset,buffer,ct); Assert.True(n>0);sha.AppendData(buffer,0,n);offset+=n; }
                Assert.Equal(priorSmallSha,Convert.ToHexString(sha.GetHashAndReset()));
            }
            var entry=Assert.Single(listing.Entries,e=>e.RelativePath==LargeName);
            var prior=Assert.IsType<V8PinnedReadScope>(entry.FileScope);
            Assert.Equal(write?3:4,prior.ContentGeneration);
            using(var reader=await client.OpenVerifiedOwnerPinnedFileAsync(session,prior,entry.VerifiedMetadata!,group,ct))
            using(var hash=IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
            {
                if(write) await VerifyPatternAsync(reader,LargeLength,73,3,hash,ct);
                else {byte[] expected=new byte[LargeLength]; PatternSource.Fill(expected,0,73,3); expected[17]^=0xa1; Assert.Equal(Convert.ToHexString(SHA256.HashData(expected)),await FullHash(reader,ct));}
                Console.WriteLine("V8_PG_SCHEMA_UPGRADE_ORDINARY_PRIOR_SHA="+Convert.ToHexString(hash.GetHashAndReset()));
            }
            if(write)
            {
                using var draft=await client.PrepareNormalOwnerStreamAsync(session,volume,own.Enrollment.Card,LargeName,LargeLength,LargeName,prior,listing.CatalogRevision,password,phrase,ct,ct);
                byte[] expected=new byte[LargeLength]; PatternSource.Fill(expected,0,73,3); expected[17]^=0xa1;
                using var data=new MemoryStream(expected,writable:false);
                var next=await draft.SaveAsync(data,ct); Assert.Equal(4,next.ContentGeneration); Assert.Equal(prior.File,next.File);
                listing=Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(session,own.Enrollment.Card,volumeId,1,group,ct));
                var updated=Assert.Single(listing.Entries,e=>e.RelativePath==LargeName); Assert.Equal(next,updated.FileScope);
                using var reader=await client.OpenVerifiedOwnerPinnedFileAsync(session,next,updated.VerifiedMetadata!,group,ct);
                string sha=await FullHash(reader,ct); Assert.Equal(Convert.ToHexString(SHA256.HashData(expected)),sha); result(next,sha);
                Console.WriteLine("V8_PG_SCHEMA_UPGRADE_ORDINARY_NEW_G4_SHA="+sha);
            }
        }
        finally {CryptographicOperations.ZeroMemory(group); CryptographicOperations.ZeroMemory(password);CryptographicOperations.ZeroMemory(phrase);}
    });

    private static async Task<string> FullHash(V8PinnedFileReader reader,CancellationToken ct)
    {
        using var digest=IncrementalHash.CreateHash(HashAlgorithmName.SHA256); byte[] buffer=new byte[65536];
        for(long offset=0;offset<reader.Length;) {int n=await reader.ReadAsync(offset,buffer,ct); Assert.True(n>0); digest.AppendData(buffer,0,n); offset+=n;}
        return Convert.ToHexString(digest.GetHashAndReset());
    }

    internal Task VerifyRestoredClaimRefusesBeforeListenAsync(IReadOnlyList<V8QuiescedLocalPair.VolumeCut> cuts)
        => RunAsync(true, cuts, (_, _, _, _, _) => throw new InvalidOperationException("Restored claim unexpectedly served."),
            expectedStartupRefusal: "The matching closed PostgreSQL V8 writer admission was refused.");

    internal async Task VerifyRestoredClaimRefusesUnpreparedModesBeforeListenAsync()
    {
        // Same independently restored DB and distinct S3 pair, with no copied
        // provider markers. Disabling the writer flag must not turn that copied
        // durable claim into a normal legacy server; the local read-only mode
        // must not be usable as a PostgreSQL recovery shortcut either.
        await RunAsync(false, [], (_, _, _, _, _) => throw new InvalidOperationException("Copied claim unexpectedly served ordinary startup."),
            expectedStartupRefusal: "A durable V8 PostgreSQL writer claim requires explicit verified admission; ordinary startup refused.",
            restoredReadOnlyProbe: false);
        await RunAsync(false, [], (_, _, _, _, _) => throw new InvalidOperationException("Copied claim unexpectedly served local read profile."),
            expectedStartupRefusal: "Normal V8 reading requires an explicit isolated SQLite/immutable local HTTPS pair.",
            restoredReadOnlyProbe: true);
    }

    private async Task RunAsync(bool mixed, IReadOnlyList<V8QuiescedLocalPair.VolumeCut> cuts,
        Func<CistaNasApiClient,string,Uri,Func<HttpClientHandler>,CancellationToken,Task> exercise, bool defaultInitialProfile = false, int? tokenMinutes = null, bool expectedCrash = false, Action<Process>? hostStarted = null, string? expectedStartupRefusal = null,
        bool? restoredReadOnlyProbe = null)
    {
#if CISTANAS_PG_NATIVE_QA
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(
            mixed && AuthRiskRequested ? 8 : mixed && V8StockPgNativeGuiQualification.NativeRandomRequested ? 25 : mixed && (V8StockPgNativeGuiQualification.NativeBoundaryRequested || V8StockPgNativeGuiQualification.LegacyNativeRequested) ? 18 : mixed && (V8StockPgNativeAndroidQualification.MixedSparseRequested || V8StockPgNativeGuiQualification.MixedWindowsRequested) ? 12 : 4));
#elif CISTANAS_PG_BROWSER_QA
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(
            mixed && AuthRiskRequested ? 8 : mixed && ExpandedRootBoundaryRequested ? 35 : mixed && (RootBoundaryRequested || StockS3FaultRequested || S3CapacityRequested) ? 20 : mixed && V8StockPgNativeGuiQualification.NativeRandomRequested ? 25 : mixed && V8StockPgNativeGuiQualification.FourGibBoundaryRequested ? 200 : mixed && V8StockPgNativeGuiQualification.TwoGibBoundaryRequested ? 120 : mixed && V8StockPgNativeGuiQualification.GigabyteLinuxRequested ? 60 : mixed && V8StockPgNativeGuiQualification.DenseLinuxRequested ? 18 : mixed && V8StockPgNativeGuiQualification.LegacyNativeRequested ? 18 : mixed && V8StockPgNativeGuiQualification.MixedLinuxRequested ? 10 : 4));
#else
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(AuthRiskRequested || (mixed && Environment.GetEnvironmentVariable("CISTANAS_QA_PG_R129_ACTIVE_CAPTURE") == "1") ? 8 : BoundaryQualificationRequested || DefaultRiskRequested ? 6 : 4));
#endif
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
        if (DbPostCommitRequested)
        {
            Assert.True(Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true"
                && Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted");
            var relay = new Npgsql.NpgsqlConnectionStringBuilder(_connection);
            Assert.Equal("127.0.0.1", relay.Host); Assert.StartsWith("backup_mixed", relay.Database); Assert.False(relay.Pooling);
            Assert.True(int.TryParse(Environment.GetEnvironmentVariable("CISTANAS_QA_PG_POSTCOMMIT_PORT"), out int relayPort)
                && relayPort is > 1024 and < 65536 && relayPort != relay.Port);
            relay.Port = relayPort; relay.SslMode = Npgsql.SslMode.Disable;
            env["CistaNas__Database__ConnectionString"] = relay.ConnectionString;
        }
        else env["CistaNas__Database__ConnectionString"] = _connection;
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
        if (tokenMinutes is not null)
        {
            Assert.Equal(1, tokenMinutes.Value);
            Assert.True(TokenExpiryRequested && mixed && Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true"
                && Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted");
            env["CistaNas__Jwt__AccessTokenMinutes"] = "1";
            Console.WriteLine("V8_RISK_TOKEN_ISOLATED_JWT_MINUTES=1");
        }
#if CISTANAS_PG_BROWSER_QA
        // The ordinary default 30-minute JWT expired after G1 of the actual
        // 2GiB+1 fixture. Qualify size independently from expiry. No product
        // default or validation changes: the dedicated disposable server alone
        // uses its supported explicit duration and still requires normal login.
        if (V8StockPgNativeGuiQualification.TwoGibBoundaryRequested || V8StockPgNativeGuiQualification.FourGibBoundaryRequested)
        {
            Assert.Null(tokenMinutes);
            Assert.True(Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true"
                && Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted");
            string minutes = V8StockPgNativeGuiQualification.FourGibBoundaryRequested ? "360" : "180";
            env["CistaNas__Jwt__AccessTokenMinutes"] = minutes;
            Console.WriteLine($"V8_RISK_GIB_ISOLATED_JWT_MINUTES={minutes}");
        }
#endif
        env["CistaNas__V7__Enabled"] = "true";
        if (restoredReadOnlyProbe.HasValue)
        {
            Assert.False(mixed);
            Assert.NotNull(expectedStartupRefusal);
            foreach (string setting in new[] { "NormalPostgreSqlWriteServing__Enabled",
                "NormalHttpsWriteServing__Enabled", "NormalLocalWriteServing__Enabled",
                "FirstOwnerCommissionServing__Enabled", "StandardLocal__FirstSetup__Enabled",
                "EnrollmentEnabled", "ReceiverSlotManagementEnabled", "PasswordVaultEnabled" })
                env["CistaNas__V8__" + setting] = "false";
            env["CistaNas__V8__NormalReadServing__Enabled"] = restoredReadOnlyProbe.Value ? "true" : "false";
        }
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
            if (defaultInitialProfile)
            {
                env.Remove(mode + "MaxRetainedInitialRoots");
                env.Remove(mode + "MaxInitialFileBytes");
                env.Remove(mode + "MaxInitialOverlayCandidates");
            }
            else
            {
                env[mode + "MaxRetainedInitialRoots"] = PracticalRoots.ToString(System.Globalization.CultureInfo.InvariantCulture);
                env[mode + "MaxInitialFileBytes"] = PracticalMaxLength.ToString(System.Globalization.CultureInfo.InvariantCulture);
#if CISTANAS_PG_BROWSER_QA
                if (V8StockPgNativeGuiQualification.DenseLinuxRequested)
                    env[mode + "MaxInitialOverlayCandidates"] = V8StockPgNativeGuiQualification.DenseCandidateLimit.ToString(System.Globalization.CultureInfo.InvariantCulture);
#endif
            }
            env[mode + "VerificationMaxCiphertextBytes"] = RootBoundaryRequested ? "137438953472" : "68719476736";
            env[mode + "VerificationTimeoutSeconds"] = "120";
#if CISTANAS_PG_BROWSER_QA
            if (V8StockPgNativeGuiQualification.GigabyteLinuxRequested)
            {
                // The strict profile must cover its maximum future eight signed volumes,
                // not only the single GiB file in this disposable qualification.
                env[mode + "VerificationMaxCiphertextBytes"] = (V8StockPgNativeGuiQualification.TwoGibBoundaryRequested || V8StockPgNativeGuiQualification.FourGibBoundaryRequested) ? "1099511627776" : "549755813888";
                env[mode + "VerificationTimeoutSeconds"] = V8StockPgNativeGuiQualification.FourGibBoundaryRequested ? "7200" : V8StockPgNativeGuiQualification.TwoGibBoundaryRequested ? "3600" : "1800";
            }
#endif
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
        // Diagnostic only: enable ASP.NET request-duration events in this
        // disposable stock host. Never emit raw paths, query strings, headers
        // or request bodies. The test records only bounded route categories.
        bool httpProfile = mixed && Environment.GetEnvironmentVariable("CISTANAS_QA_PG_DENSE_HTTP_PROFILE") == "1";
        Guid? priorDenseVolume = DenseLinuxVolume;
        var requestMetrics = new System.Collections.Concurrent.ConcurrentQueue<(Guid Volume, string Route, int Status, double Ms)>();
        if (httpProfile)
        {
            Assert.True(origin.IsLoopback && Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true"
                && Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted");
            env["Logging__LogLevel__Microsoft.AspNetCore.Hosting.Diagnostics"] = "Information";
            env["Logging__Console__FormatterName"] = "simple";
            env["Logging__Console__FormatterOptions__SingleLine"] = "true";
        }

        using var host = new Process { StartInfo = spec, EnableRaisingEvents = true };
        var lines = new System.Collections.Concurrent.ConcurrentQueue<string>();
        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        void Observe(string? line)
        {
            if (line is null) return;
            if (httpProfile && line.Contains("Request finished HTTP/", StringComparison.Ordinal))
            {
                // ASP.NET's standard request-finished event includes a URL.
                // Parse and immediately discard it; do not store/log raw URLs.
                var m = System.Text.RegularExpressions.Regex.Match(line,
                    @"Request finished HTTP/[^ ]+ (?<method>[A-Z]+) (?<url>https?://[^ ]+) - (?<status>[0-9]{3}) .*? (?<ms>[0-9]+(?:\.[0-9]+)?)ms\s*$");
                if (m.Success && Uri.TryCreate(m.Groups["url"].Value, UriKind.Absolute, out var uri)
                    && uri.IsLoopback && int.TryParse(m.Groups["status"].Value, out int status)
                    && double.TryParse(m.Groups["ms"].Value, System.Globalization.NumberStyles.Float,
                        System.Globalization.CultureInfo.InvariantCulture, out double milliseconds)
                    && double.IsFinite(milliseconds) && milliseconds >= 0)
                {
                    string[] parts = uri.AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries);
                    int v = Array.IndexOf(parts, "volumes");
                    if (v >= 0 && v + 1 < parts.Length && Guid.TryParse(parts[v + 1], out Guid volume))
                    {
                        string route = "";
                        if (parts.Contains("resolved-sequential-continuation-v1"))
                            route = parts.Contains("stage") ? "G2_STAGE" : parts.Contains("final-compact") || parts.Contains("final") ? "G2_FINAL"
                                : parts.Contains("begin") ? "G2_BEGIN" : "G2_CONTROL";
                        else if (parts.Contains("resolved-sequential-initial-v1"))
                            route = parts.Contains("stage") ? "G1_STAGE" : parts.Contains("final-compact") || parts.Contains("final") ? "G1_FINAL" : "G1_CONTROL";
                        else if (parts.Contains("resolved-differential-v1"))
                            route = parts.Contains("stage") ? "G3_STAGE" : parts.Contains("final-compact") || parts.Contains("final") ? "G3_FINAL" : "G3_CONTROL";
                        else if (parts.Contains("chunks"))
                            route = uri.Query.Contains("generation=1", StringComparison.Ordinal) ? "G1_READ_CHUNK" : "OTHER_READ_CHUNK";
                        else if (parts.Contains("files") && m.Groups["method"].Value == "GET") route = "FILE_CONTROL";
                        if (route.Length > 0 && requestMetrics.Count < 50000) requestMetrics.Enqueue((volume, route, status, milliseconds));
                    }
                }
                return;
            }
            if (httpProfile && line.Contains("Request starting HTTP/", StringComparison.Ordinal)) return;
            lines.Enqueue(line);
            if (line.Contains("Now listening on: " + origin.GetLeftPart(UriPartial.Authority), StringComparison.Ordinal)) ready.TrySetResult();
        }
        host.OutputDataReceived += (_, e) => Observe(e.Data); host.ErrorDataReceived += (_, e) => Observe(e.Data);
        host.Exited += (_, _) => ready.TrySetException(new IOException("Mixed stock fixture exited before listening."));
        Assert.True(host.Start()); host.BeginOutputReadLine(); host.BeginErrorReadLine();
        hostStarted?.Invoke(host);
        try
        {
            if (expectedStartupRefusal is not null)
            {
                var exited = host.WaitForExitAsync(ct);
                await Task.WhenAny(exited, ready.Task).WaitAsync(ct);
                Assert.False(ready.Task.IsCompletedSuccessfully);
                await exited;
                host.WaitForExit(); // Drain asynchronous output before checking refusal.
                _ = ready.Task.Exception;
                Assert.NotEqual(0, host.ExitCode);
                Assert.DoesNotContain(lines, line => line.Contains("Now listening on:", StringComparison.Ordinal));
                Assert.Contains(lines, line => line.Contains(expectedStartupRefusal, StringComparison.Ordinal));
                return;
            }
            await ready.Task.WaitAsync(ct);
            HttpClientHandler Trust() => new() { AllowAutoRedirect = false,
                ServerCertificateCustomValidationCallback = (_, c, _, _) => c is not null && c.GetCertHashString(HashAlgorithmName.SHA256) == sha };
            using var http = new HttpClient(Trust()) { BaseAddress = origin };
            var api = new CistaNasApiClient(http);
            string token = await api.LoginAsync(_owner, _login, ct);
            api.SetToken(token);
            await exercise(api, token, origin, Trust, ct);
            if (expectedCrash)
            {
                Assert.True(host.HasExited);
                Assert.DoesNotContain(lines, x => x.Contains("V8_MIXED_HTTP_AND_LEGACY_WRITERS_DRAINED_ACTIVE_RETAINED", StringComparison.Ordinal));
            }
            else
            {
                await V8SignedNamespaceRestoreTests.StopStockPgProcessAsync(host, ct);
                if (mixed) Assert.Contains(lines, x => x.Contains("V8_MIXED_HTTP_AND_LEGACY_WRITERS_DRAINED_ACTIVE_RETAINED", StringComparison.Ordinal));
                if (httpProfile && DenseLinuxVolume is Guid denseVolume && priorDenseVolume != denseVolume)
                {
                    host.WaitForExit(); // drain async output before summarizing the same real process
                    var entries = requestMetrics.Where(a => a.Volume == denseVolume).ToArray();
                    int begin = Array.FindIndex(entries, a => a.Route == "G2_BEGIN");
                    int final = Array.FindLastIndex(entries, a => a.Route == "G2_FINAL");
                    Assert.True(begin >= 0 && final > begin, "The actual G2 HTTP timing span was not observed.");
                    var span = entries[begin..(final + 1)];
                    int expectedPages = Environment.GetEnvironmentVariable("CISTANAS_QA_PG_LINUX_FOUR_GIB_BOUNDARY") == "1" ? 4097 : 96;
                    Assert.True(span.Count(a => a.Route == "G2_STAGE" && a.Status == 200) >= expectedPages, "Missing successful G2 stage request timings.");
                    Assert.Contains(span, a => a.Route == "G2_FINAL" && a.Status == 200);
                    int baselineGets = span.Count(a => a.Route == "G1_READ_CHUNK" && a.Status == 200);
                    Assert.Equal(expectedPages - 1, baselineGets); // one dirty page authenticated before begin
                    Console.WriteLine($"V8_RISK_DENSE_HTTP_PROFILE PAGE_ALIGNED_BASELINE_FETCH_COUNT={baselineGets}");
                    foreach (var category in span.GroupBy(a => (a.Route, a.Status)).OrderBy(a => a.Key.Route))
                    {
                        double[] ms = category.Select(a => a.Ms).Order().ToArray();
                        Console.WriteLine(FormattableString.Invariant($"V8_RISK_DENSE_HTTP_PROFILE ROUTE={category.Key.Route} STATUS={category.Key.Status} COUNT={ms.Length} TOTAL_MS={ms.Sum():F1} MEDIAN_MS={ms[ms.Length / 2]:F1} MAX_MS={ms[^1]:F1}"));
                    }
                }
            }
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
