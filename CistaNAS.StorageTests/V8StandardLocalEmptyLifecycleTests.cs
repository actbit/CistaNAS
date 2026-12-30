using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using CistaNAS.Web.Storage;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Xunit;

namespace CistaNAS.StorageTests;

public sealed class V8StandardLocalEmptyLifecycleTests
{
    [Fact]
    public async Task EmptyFreshClaimIsDurableAndCleanRestartPreservesDeployment()
    {
        using var fixture = new Fixture();
        await using var db = fixture.Open();
        await db.Database.MigrateAsync();
        var active = await V8StandardLocalEmptyLifecycle.CreateFreshAsync(fixture.Layout, fixture.Legacy, fixture.Objects, db, true);
        Assert.NotEqual(Guid.Empty, active.Active.DeploymentId);
        Assert.NotNull(active.Active.WriterId);
        await fixture.AssertMarkersAsync(db, active.Active);
        await using var other = fixture.Open();
        await Assert.ThrowsAsync<InvalidDataException>(() => V8StandardLocalEmptyLifecycle.AcquireEmptyClosedAsync(
            fixture.Layout, fixture.Legacy, fixture.Objects, other, true));
        await Assert.ThrowsAsync<InvalidDataException>(() => V8StandardLocalEmptyLifecycle.CreateFreshAsync(
            fixture.Layout, fixture.Legacy, fixture.Objects, other, true));
        Assert.Throws<InvalidOperationException>(() => V8LocalWriterAdmission.RefuseOrdinaryDatabaseClaim(fixture.Options));
        // V7 can continue to use its separate store after admission. Empty
        // V8 shutdown never mutates those bytes.
        byte[] v7 = [1, 3, 5, 7];
        using (var stream = new MemoryStream(v7)) await fixture.Legacy.WriteAtomicAsync("v7/fixture", stream);
        var pending = active.Drain.TryEnter()!;
        var closing = V8StandardLocalEmptyLifecycle.CloseEmptyAsync(active, fixture.Layout, fixture.Legacy, fixture.Objects, db);
        Assert.False(closing.IsCompleted);
        pending.Dispose();
        await closing;
        Assert.False(active.Drain.IsAccepting);
        Assert.Equal(v7, await fixture.Legacy.ReadAsync("v7/fixture"));
        var closed = await other.Set<V8LocalWriterAdmissionRecord>().AsNoTracking().SingleAsync();
        Assert.Null(closed.WriterId);
        await fixture.AssertMarkersAsync(other, closed);
        var resumed = await V8StandardLocalEmptyLifecycle.AcquireEmptyClosedAsync(
            fixture.Layout, fixture.Legacy, fixture.Objects, other, true);
        Assert.Equal(active.Active.DeploymentId, resumed.Active.DeploymentId);
        Assert.NotEqual(active.Active.WriterId, resumed.Active.WriterId);
        await fixture.AssertMarkersAsync(other, resumed.Active);
        await V8StandardLocalEmptyLifecycle.CloseEmptyAsync(resumed, fixture.Layout, fixture.Legacy, fixture.Objects, other);
        Assert.Equal(v7, await fixture.Legacy.ReadAsync("v7/fixture"));
    }

    [Theory]
    [InlineData("unconfirmed")]
    [InlineData("legacy-data")]
    [InlineData("orphan-object")]
    [InlineData("authority")]
    [InlineData("foreign-marker")]
    [InlineData("unknown-table")]
    public async Task FreshInitializationRefusesExistingOrUnconfirmedState(string scenario)
    {
        using var fixture = new Fixture();
        await using var db = fixture.Open();
        await db.Database.MigrateAsync();
        byte[] sentinel = [8, 2, 4, 6];
        if (scenario is "legacy-data" or "orphan-object")
        {
            using var input = new MemoryStream(sentinel);
            await (scenario == "legacy-data" ? fixture.Legacy : fixture.Objects).WriteAtomicAsync("retained", input);
        }
        if (scenario == "authority")
        {
            db.V8VolumeAuthorities.Add(new() { DeploymentId = Guid.NewGuid(), VolumeId = Guid.NewGuid(), OwnerId = "fixture", KeyEpoch = 1 });
            await db.SaveChangesAsync();
        }
        if (scenario == "unknown-table")
            await db.Database.ExecuteSqlRawAsync("CREATE TABLE V8UnknownAuthority (Id INTEGER PRIMARY KEY)");
        if (scenario == "foreign-marker")
            Assert.True(await V8WriterStorageAdmission.CompareExchangeAsync(fixture.Objects, null, sentinel, default));
        if (scenario == "unconfirmed")
            await Assert.ThrowsAsync<InvalidOperationException>(() => V8StandardLocalEmptyLifecycle.CreateFreshAsync(
                fixture.Layout, fixture.Legacy, fixture.Objects, db, false));
        else
            await Assert.ThrowsAsync<InvalidDataException>(() => V8StandardLocalEmptyLifecycle.CreateFreshAsync(
                fixture.Layout, fixture.Legacy, fixture.Objects, db, true));
        Assert.Empty(await db.Set<V8LocalWriterAdmissionRecord>().AsNoTracking().ToArrayAsync());
        Assert.Null(await V8WriterStorageAdmission.ReadAsync(fixture.Legacy, default));
        Assert.Equal(scenario == "foreign-marker" ? sentinel : null, await V8WriterStorageAdmission.ReadAsync(fixture.Objects, default));
        if (scenario is "legacy-data" or "orphan-object")
            Assert.Equal(sentinel, await (scenario == "legacy-data" ? fixture.Legacy : fixture.Objects).ReadAsync("retained"));
        Assert.Equal(scenario == "authority" ? 1 : 0, await db.V8VolumeAuthorities.CountAsync());
    }

    [Fact]
    public async Task CloseWithUnexpectedV8ObjectsKeepsTheActiveClaim()
    {
        using var fixture = new Fixture();
        await using var db = fixture.Open();
        await db.Database.MigrateAsync();
        var claim = await V8StandardLocalEmptyLifecycle.CreateFreshAsync(fixture.Layout, fixture.Legacy, fixture.Objects, db, true);
        byte[] retained = [1, 2, 7, 8];
        using (var data = new MemoryStream(retained)) await fixture.Objects.WriteAtomicAsync("retained", data);
        await Assert.ThrowsAsync<InvalidDataException>(() => V8StandardLocalEmptyLifecycle.CloseEmptyAsync(
            claim, fixture.Layout, fixture.Legacy, fixture.Objects, db));
        Assert.False(claim.Drain.IsAccepting);
        await fixture.AssertMarkersAsync(db, claim.Active);
        Assert.Equal(retained, await fixture.Objects.ReadAsync("retained"));
        await Assert.ThrowsAsync<InvalidDataException>(() => V8StandardLocalEmptyLifecycle.AcquireEmptyClosedAsync(
            fixture.Layout, fixture.Legacy, fixture.Objects, db, true));
    }

    [Fact]
    public async Task FirstSignedVolumeRequiresLiveExactBindingAndIndependentOwnerPin()
    {
        using var fixture = new Fixture();
        await using var db = fixture.Open();
        await db.Database.MigrateAsync();
        var claim = await V8StandardLocalEmptyLifecycle.CreateFreshAsync(fixture.Layout, fixture.Legacy, fixture.Objects, db, true);
        var context = new V8StandardLocalEmptyLifecycle.FirstOwnerContext(claim, fixture.Layout, fixture.Legacy, fixture.Objects);
        Guid deployment = claim.Active.DeploymentId, volume = Guid.NewGuid();
        const string owner = "qa-standard-first-owner";
        db.Users.Add(new ApplicationUser { Id = owner, UserName = owner, NormalizedUserName = owner.ToUpperInvariant() });
        await db.SaveChangesAsync();
        byte[] phrase = "synthetic first owner communication password"u8.ToArray();
        byte[] password = "synthetic volume unlock password"u8.ToArray();
        try
        {
            var enrollment = V8CommunicationIdentity.CreateEnrollment(phrase, V8CommunicationIdentity.CreateSalt(), 1, deployment, owner);
            var pin = new V8SlotSignerPin(owner, enrollment.Card.Fingerprint);
            Assert.Equal(V8EnrollmentResult.Created, await new V8SigningIdentityRegistry(db).RegisterOwnAsync(deployment, owner, enrollment, default));
            var scope = new V8OwnerBootstrapScope(deployment, volume, owner, 8, 1);
            using var material = V8OwnerPasswordBootstrap.Create(scope, password);
            var signed = V8CommunicationIdentity.SignOwnerVolumeCreation(phrase, enrollment.Salt, 1, scope, pin, material.PasswordWrap);
            var bootstrap = new V8VolumeBootstrap(db);
            var foreign = new V8SlotSignerPin(owner, new string('A', 64));
            Assert.Equal(V8BootstrapResult.Invalid, await bootstrap.CreateFirstSignedUnderStandardLocalClaimAsync(context, owner, volume, foreign, signed));
            Assert.Equal(V8BootstrapResult.Invalid, await bootstrap.CreateFirstSignedUnderStandardLocalClaimAsync(context, "other-owner", volume, pin, signed));
            byte[] invalid = signed.Proof.Signature.ToArray(); invalid[0] ^= 1;
            Assert.Equal(V8BootstrapResult.Invalid, await bootstrap.CreateFirstSignedUnderStandardLocalClaimAsync(context, owner, volume, pin,
                signed with { Proof = signed.Proof with { Signature = invalid } }));
            Assert.Empty(await db.V8VolumeAuthorities.AsNoTracking().ToArrayAsync());
            Assert.Empty(await db.Set<V8OwnerVolumeCreationProofRecord>().AsNoTracking().ToArrayAsync());
            Assert.Equal(V8BootstrapResult.Created, await bootstrap.CreateFirstSignedUnderStandardLocalClaimAsync(context, owner, volume, pin, signed));
            await using var independent = fixture.Open();
            var reader = new V8VolumeBootstrap(independent);
            var verified = Assert.IsType<V8SignedOwnerVolumeBootstrap>(await reader.ReadVerifiedCreationAsync(deployment, volume, pin, default));
            using var unlocked = V8OwnerPasswordBootstrap.Open(scope, verified.PasswordWrap, password);
            Assert.True(material.GroupKey.Borrow().SequenceEqual(unlocked.Borrow()));
            Assert.Equal(V8BootstrapResult.AlreadyCreated, await reader.CreateFirstSignedUnderStandardLocalClaimAsync(context, owner, volume, pin, signed));
            var other = scope with { VolumeId = Guid.NewGuid() };
            using var second = V8OwnerPasswordBootstrap.Create(other, password);
            var secondSigned = V8CommunicationIdentity.SignOwnerVolumeCreation(phrase, enrollment.Salt, 1, other, pin, second.PasswordWrap);
            Assert.Equal(V8BootstrapResult.Conflict, await reader.CreateFirstSignedUnderStandardLocalClaimAsync(context, owner, other.VolumeId, pin, secondSigned));
            await fixture.AssertMarkersAsync(independent, claim.Active);
            var retained = (await independent.Set<V8OwnerVolumeCreationProofRecord>().AsNoTracking().SingleAsync()).Proof;
            byte[] exact = V8StandardLocalBindingGate.Encode(claim.Active);
            Assert.True(await V8WriterStorageAdmission.CompareExchangeAsync(fixture.Objects, exact, new byte[] { 42 }, default));
            Assert.Equal(V8BootstrapResult.Conflict, await reader.CreateFirstSignedUnderStandardLocalClaimAsync(context, owner, volume, pin, signed));
            Assert.Equal(retained, (await independent.Set<V8OwnerVolumeCreationProofRecord>().AsNoTracking().SingleAsync()).Proof);
            Assert.Equal(volume, (await independent.V8VolumeAuthorities.AsNoTracking().SingleAsync()).VolumeId);
            Assert.Equal(new byte[] { 42 }, await V8WriterStorageAdmission.ReadAsync(fixture.Objects, default));
            // No automatic recovery or empty close after authority publication.
            await Assert.ThrowsAsync<InvalidDataException>(() => V8StandardLocalEmptyLifecycle.CloseEmptyAsync(
                claim, fixture.Layout, fixture.Legacy, fixture.Objects, independent));
            Assert.False(claim.Drain.IsAccepting);
            Assert.Equal(V8BootstrapResult.Conflict, await reader.CreateFirstSignedUnderStandardLocalClaimAsync(context, owner, volume, pin, signed));
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(phrase);
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(password);
        }
    }

    [Fact]
    public async Task NonemptyClaimClosesOnlyWithIndependentRestoredSignedPairAndReopensExactCut()
    {
        using var fixture = new Fixture();
        await using var db = fixture.Open();
        await db.Database.MigrateAsync();
        var claim = await V8StandardLocalEmptyLifecycle.CreateFreshAsync(fixture.Layout, fixture.Legacy, fixture.Objects, db, true);
        var context = new V8StandardLocalEmptyLifecycle.FirstOwnerContext(claim, fixture.Layout, fixture.Legacy, fixture.Objects);
        Guid deployment = claim.Active.DeploymentId, volume = Guid.NewGuid();
        const string owner = "qa-standard-nonempty-owner";
        db.Users.Add(new ApplicationUser { Id = owner, UserName = owner, NormalizedUserName = owner.ToUpperInvariant() });
        await db.SaveChangesAsync();
        byte[] phrase = "synthetic nonempty owner communication"u8.ToArray();
        byte[] password = "synthetic nonempty volume password"u8.ToArray();
        byte[]? group = null;
        byte[] dek = RandomNumberGenerator.GetBytes(32);
        try
        {
            var enrollment = V8CommunicationIdentity.CreateEnrollment(phrase, V8CommunicationIdentity.CreateSalt(), 1, deployment, owner);
            var pin = new V8SlotSignerPin(owner, enrollment.Card.Fingerprint);
            Assert.Equal(V8EnrollmentResult.Created, await new V8SigningIdentityRegistry(db).RegisterOwnAsync(deployment, owner, enrollment, default));
            var scope = new V8OwnerBootstrapScope(deployment, volume, owner, 8, 1);
            using var material = V8OwnerPasswordBootstrap.Create(scope, password);
            group = material.GroupKey.Borrow().ToArray();
            var signed = V8CommunicationIdentity.SignOwnerVolumeCreation(phrase, enrollment.Salt, 1, scope, pin, material.PasswordWrap);
            Assert.Equal(V8BootstrapResult.Created, await new V8VolumeBootstrap(db).CreateFirstSignedUnderStandardLocalClaimAsync(context, owner, volume, pin, signed));
            byte[] plain = Enumerable.Range(0, 4133).Select(i => (byte)(i * 31 + 7)).ToArray();
            byte[] salt = RandomNumberGenerator.GetBytes(E2eeCrypto.SaltSize);
            var file = new V8FileDekContext(deployment, volume, Guid.NewGuid(), 1);
            Guid save = Guid.NewGuid();
            var readScope = new V8PinnedReadScope(file, 1);
            byte[] cipher = E2eeCrypto.EncryptChunk(plain, dek, 0, salt, true, algorithm: "chacha20-poly1305");
            byte[] cipherSha = SHA256.HashData(cipher);
            var readLayout = V8ReadManifestCommitment.Create(readScope, plain.Length, 8192, Convert.ToHexString(salt),
                [new V8PinnedChunkMetadata(0, 0, Convert.ToHexString(cipherSha))]);
            byte[] metadata = E2eeCrypto.EncryptChunk(JsonSerializer.SerializeToUtf8Bytes(readLayout), dek,
                int.MaxValue, [], false, algorithm: "chacha20-poly1305");
            var proof = V8CommunicationIdentity.SignFileProof(phrase, enrollment.Salt, 1, deployment, pin, readScope, metadata);
            var named = V8NamespaceRecords.Seal("standard.bin", group, new(deployment, volume, Guid.NewGuid(), null, file.FileId, 1, 1, 1, save),
                pin, phrase, enrollment.Salt, 1);
            var plan = new V8AdmissionPlan(file, save, 0, [cipher.Length], metadata, V8FileDekRecords.Wrap(dek, group, file), proof, named);
            var staging = new V8AdmittedObjectStaging(new(db), new(db), fixture.Objects);
            using (var lease = claim.Drain.TryEnter())
            {
                Assert.NotNull(lease);
                Assert.Equal(V8AdmissionResult.Bound, await staging.BeginAsync(plan, owner));
                Assert.Equal(V8AdmissionResult.Bound, await staging.StageOrdinalAsync(new(file, save, 0, cipher.Length, cipherSha), owner, cipher));
                Assert.Equal(V8DescriptorWriteResult.Written, (await staging.PublishAsync(plan, owner, new(save, [new(0, cipher.Length, cipherSha)]))).Status);
            }
            byte[] legacy = [1, 3, 7, 9];
            using (var stream = new MemoryStream(legacy)) await fixture.Legacy.WriteAtomicAsync("v7/fixture", stream);
            var cut = new V8QuiescedLocalPair.VolumeCut(new(deployment, volume, 1, 1), pin);
            string pair = fixture.PairPath("independent-pair");
            await V8StandardLocalVerifiedLifecycle.CloseAsync(claim, fixture.Layout, fixture.Legacy, fixture.Objects,
                db, [cut], pair, V8PairVerificationBudget.Default);
            Assert.False(claim.Drain.IsAccepting);
            var closed = await db.Set<V8LocalWriterAdmissionRecord>().AsNoTracking().SingleAsync();
            Assert.Null(closed.WriterId);
            await fixture.AssertMarkersAsync(db, closed);
            // Mixed cut: the prior legacy object must also be recoverable
            // from the same independent backup, not merely remain live.
            var copyLegacy = new LocalStorageProvider(Path.Combine(pair, V8StandardLocalLegacySnapshot.ObjectsDirectory), true);
            var legacyCopy = Assert.IsType<byte[]>(await copyLegacy.ReadAsync("v7/fixture"));
            Assert.Equal(legacy, legacyCopy);
            Console.WriteLine($"V8_STANDARD_LOCAL_INDEPENDENT_LEGACY_SHA {Convert.ToHexString(SHA256.HashData(legacyCopy))}");
            // Independently restored actual encrypted object and DB wrap.
            await using (var restored = V8LocalWriterAdmission.Open(pair, readOnly: true))
            {
                var restoredProof = Assert.IsType<V8SignedOwnerVolumeBootstrap>(await new V8VolumeBootstrap(restored)
                    .ReadVerifiedCreationAsync(deployment, volume, pin, default));
                using var unlocked = V8OwnerPasswordBootstrap.Open(scope, restoredProof.PasswordWrap, password);
                byte[] restoredGroup = unlocked.Borrow().ToArray();
                try
                {
                    var copy = new LocalStorageProvider(Path.Combine(pair, V8QuiescedLocalPair.ObjectsDirectory), true);
                    var read = Assert.IsType<V8StagedEncryptedFile>(await new V8EncryptedObjectStaging(new(restored), copy).ReadOwnAsync(file, owner, 1));
                    byte[] restoredDek = V8FileDekRecords.Unwrap(read.Descriptor.Dek, restoredGroup, file);
                    try
                    {
                        byte[] actual = E2eeCrypto.DecryptChunk(Assert.Single(read.Chunks), restoredDek, 0, salt, algorithm: "chacha20-poly1305");
                        Assert.Equal(SHA256.HashData(plain), SHA256.HashData(actual));
                        Console.WriteLine($"V8_STANDARD_LOCAL_INDEPENDENT_G1_SHA {Convert.ToHexString(SHA256.HashData(actual))}");
                        Assert.Equal(save, (await restored.Set<V8SaveOperationReceipt>().AsNoTracking().SingleAsync()).SaveId);
                    }
                    finally { CryptographicOperations.ZeroMemory(restoredDek); }
                }
                finally { CryptographicOperations.ZeroMemory(restoredGroup); }
            }
            await using var restarted = fixture.Open();
            // Exercise the exact binding selection used by ordinary Program,
            // without a special prepared writer mode or another listener.
            fixture.Options.Jwt.SigningKey = "synthetic standard local startup key over 32 bytes";
            var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
                { ["AllowedHosts"] = "localhost" }).Build();
            await Assert.ThrowsAsync<InvalidDataException>(() => V8StandardLocalServing.TryPrepareBoundAsync(configuration, fixture.Options));
            fixture.Options.V8.StandardLocal.VolumePins.Add(new V8StandardLocalOwnerPin
                { VolumeId = volume, OwnerId = owner, OwnerFingerprint = new string('A', 64) });
            await Assert.ThrowsAsync<InvalidDataException>(() => V8StandardLocalServing.TryPrepareBoundAsync(configuration, fixture.Options));
            await fixture.AssertMarkersAsync(restarted, closed);
            fixture.Options.V8.StandardLocal.VolumePins[0].OwnerFingerprint = pin.Fingerprint;
            // This particular fixture intentionally used an inline predecessor.
            // Until its historical metadata is independently restorable, the
            // ordinary host must not advertise continuation writes over it.
            Assert.Contains("retained streamed-initial history", (await Assert.ThrowsAsync<InvalidDataException>(() =>
                V8StandardLocalServing.TryPrepareBoundAsync(configuration, fixture.Options))).Message);
            await fixture.AssertMarkersAsync(restarted, closed);
            string originalLegacy = Path.Combine(fixture.Layout.LegacyRoot, "v7", "fixture");
            // Simulated offline corruption of this isolated fixture's legacy
            // object must refuse the closed cut, without rewriting anything.
            byte[] changedLegacy = [1, 3, 7, 8];
            File.WriteAllBytes(originalLegacy, changedLegacy);
            await Assert.ThrowsAsync<InvalidDataException>(() => V8StandardLocalVerifiedLifecycle.AcquireClosedAsync(
                fixture.Layout, fixture.Legacy, fixture.Objects, restarted, [cut], true, V8PairVerificationBudget.Default));
            await fixture.AssertMarkersAsync(restarted, closed);
            Assert.Equal(changedLegacy, await fixture.Legacy.ReadAsync("v7/fixture"));
            Assert.Equal(legacy, await copyLegacy.ReadAsync("v7/fixture"));
            File.WriteAllBytes(originalLegacy, legacyCopy);
            Assert.Equal(1, await restarted.Users.Where(u => u.Id == owner)
                .ExecuteUpdateAsync(s => s.SetProperty(u => u.Email, "synthetic@example.invalid")));
            await Assert.ThrowsAsync<InvalidDataException>(() => V8StandardLocalVerifiedLifecycle.AcquireClosedAsync(
                fixture.Layout, fixture.Legacy, fixture.Objects, restarted, [cut], true, V8PairVerificationBudget.Default));
            Assert.Equal("synthetic@example.invalid", await restarted.Users.AsNoTracking().Where(u => u.Id == owner).Select(u => u.Email).SingleAsync());
            await fixture.AssertMarkersAsync(restarted, closed);
            Assert.Equal(1, await restarted.Users.Where(u => u.Id == owner)
                .ExecuteUpdateAsync(s => s.SetProperty(u => u.Email, (string?)null)));
            var resumed = await V8StandardLocalVerifiedLifecycle.AcquireClosedAsync(fixture.Layout, fixture.Legacy, fixture.Objects,
                restarted, [cut], true, V8PairVerificationBudget.Default);
            Assert.Equal(deployment, resumed.Active.DeploymentId);
            Assert.NotEqual(claim.Active.WriterId, resumed.Active.WriterId);
            await fixture.AssertMarkersAsync(restarted, resumed.Active);
            Assert.Equal(legacy, await fixture.Legacy.ReadAsync("v7/fixture"));
            // Extra unexplained physical object means the real source is not
            // an exact restorable pair; the active claim must remain durable.
            byte[] rogue = [4, 2, 1];
            using (var stream = new MemoryStream(rogue)) await fixture.Objects.WriteAtomicAsync("unclassified", stream);
            await Assert.ThrowsAsync<InvalidDataException>(() => V8StandardLocalVerifiedLifecycle.CloseAsync(resumed,
                fixture.Layout, fixture.Legacy, fixture.Objects, restarted, [cut], fixture.PairPath("unverifiable-pair"), V8PairVerificationBudget.Default));
            await fixture.AssertMarkersAsync(restarted, resumed.Active);
            Assert.Equal(rogue, await fixture.Objects.ReadAsync("unclassified"));
            Assert.Equal(cipher, await fixture.Objects.ReadAsync(V8StagedObjectManifest.ObjectKey(file, save, 0)));
            Assert.Equal(legacy, await fixture.Legacy.ReadAsync("v7/fixture"));
            Assert.False(resumed.Drain.IsAccepting);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(phrase); CryptographicOperations.ZeroMemory(password);
            CryptographicOperations.ZeroMemory(dek); if (group is not null) CryptographicOperations.ZeroMemory(group);
        }
    }

    [Fact]
    public async Task OrdinarySelectionReopensAnEmptySignedVolumeWithoutPreparedWriterFlags()
    {
        using var fixture = new Fixture();
        await using var db = fixture.Open();
        await db.Database.MigrateAsync();
        var claim = await V8StandardLocalEmptyLifecycle.CreateFreshAsync(fixture.Layout, fixture.Legacy, fixture.Objects, db, true);
        Guid deployment = claim.Active.DeploymentId, volume = Guid.NewGuid();
        const string owner = "qa-standard-selection-owner";
        db.Users.Add(new ApplicationUser { Id = owner, UserName = owner, NormalizedUserName = owner.ToUpperInvariant() });
        await db.SaveChangesAsync();
        byte[] phrase = "synthetic standard selection communication"u8.ToArray();
        byte[] password = "synthetic standard selection volume"u8.ToArray();
        try
        {
            var enrollment = V8CommunicationIdentity.CreateEnrollment(phrase, V8CommunicationIdentity.CreateSalt(), 1, deployment, owner);
            var pin = new V8SlotSignerPin(owner, enrollment.Card.Fingerprint);
            Assert.Equal(V8EnrollmentResult.Created, await new V8SigningIdentityRegistry(db).RegisterOwnAsync(deployment, owner, enrollment, default));
            var scope = new V8OwnerBootstrapScope(deployment, volume, owner, 8, 1);
            using var material = V8OwnerPasswordBootstrap.Create(scope, password);
            var signed = V8CommunicationIdentity.SignOwnerVolumeCreation(phrase, enrollment.Salt, 1, scope, pin, material.PasswordWrap);
            var context = new V8StandardLocalEmptyLifecycle.FirstOwnerContext(claim, fixture.Layout, fixture.Legacy, fixture.Objects);
            Assert.Equal(V8BootstrapResult.Created, await new V8VolumeBootstrap(db)
                .CreateFirstSignedUnderStandardLocalClaimAsync(context, owner, volume, pin, signed));
            var cut = new V8QuiescedLocalPair.VolumeCut(new(deployment, volume, 1, 0), pin);
            await V8StandardLocalVerifiedLifecycle.CloseAsync(claim, fixture.Layout, fixture.Legacy, fixture.Objects,
                db, [cut], fixture.PairPath("initial-closed"), V8PairVerificationBudget.Default);
            var closed = await db.Set<V8LocalWriterAdmissionRecord>().AsNoTracking().SingleAsync();
            fixture.Options.Jwt.SigningKey = "synthetic standard local ordinary signing key over 32 bytes";
            var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
                { ["AllowedHosts"] = "localhost" }).Build();
            fixture.Options.V8.StandardLocal.VolumePins.Add(new V8StandardLocalOwnerPin
                { VolumeId = volume, OwnerId = owner, OwnerFingerprint = new string('A', 64) });
            await Assert.ThrowsAsync<InvalidDataException>(() => V8StandardLocalServing.TryPrepareBoundAsync(configuration, fixture.Options));
            await fixture.AssertMarkersAsync(db, closed);
            fixture.Options.V8.StandardLocal.VolumePins[0].OwnerFingerprint = pin.Fingerprint;
            var runtime = Assert.IsType<V8StandardLocalServing>(await V8StandardLocalServing.TryPrepareBoundAsync(configuration, fixture.Options));
            Assert.True(runtime.HostAllowed("localhost")); Assert.False(runtime.HostAllowed("unrelated.example"));
            Assert.Equal(pin, runtime.FindPinnedOwner(owner)); Assert.Null(runtime.FindPinnedOwner("other"));
            Assert.Equal(fixture.Legacy.RecoveryIdentity, runtime.Legacy.RecoveryIdentity);
            Assert.Equal(fixture.Objects.RecoveryIdentity, runtime.Storage.RecoveryIdentity);
            Assert.Equal(deployment, runtime.DeploymentId);
            Assert.False(fixture.Options.V8.NormalHttpsWriteServing.Enabled);
            Assert.False(fixture.Options.V8.NormalLocalWriteServing.Enabled);
            await fixture.AssertMarkersAsync(db, runtime.Claim.Active);
            await Assert.ThrowsAsync<InvalidDataException>(() => V8StandardLocalServing.TryPrepareBoundAsync(configuration, fixture.Options));
            await V8StandardLocalVerifiedLifecycle.CloseAsync(runtime.Claim, fixture.Layout, fixture.Legacy, fixture.Objects, db,
                [cut], fixture.PairPath("next-closed"), V8PairVerificationBudget.Default);
        }
        finally { CryptographicOperations.ZeroMemory(phrase); CryptographicOperations.ZeroMemory(password); }
    }

    private sealed class Fixture : IDisposable
    {
        private readonly DirectoryInfo _root = Directory.CreateTempSubdirectory("qa-v8-standard-empty-");
        internal CistaNasOptions Options { get; }
        internal V8StandardLocalStorageLayout Layout { get; }
        internal LocalStorageProvider Legacy { get; }
        internal LocalStorageProvider Objects { get; }
        internal Fixture()
        {
            Options = new() { DataRoot = Path.Combine(_root.FullName, "legacy") };
            Layout = V8StandardLocalStorageLayout.Resolve(Options);
            Legacy = new(Layout.LegacyRoot, true);
            Objects = new(Layout.V8Root, true);
        }

        internal string PairPath(string name) => Path.Combine(_root.FullName, name);
        internal AppDbContext Open() => new(new DbContextOptionsBuilder<AppDbContext>().UseSqlite(
            new SqliteConnectionStringBuilder { DataSource = Layout.DatabasePath, Pooling = false }.ToString(),
            b => b.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite")).Options);

        internal async Task AssertMarkersAsync(AppDbContext db, V8LocalWriterAdmissionRecord expected)
        {
            byte[] exact = V8StandardLocalBindingGate.Encode(expected);
            var row = await db.Set<V8LocalWriterAdmissionRecord>().AsNoTracking().SingleAsync();
            Assert.Equal(exact, V8StandardLocalBindingGate.Encode(row));
            Assert.Equal(exact, await V8WriterStorageAdmission.ReadAsync(Legacy, default));
            Assert.Equal(exact, await V8WriterStorageAdmission.ReadAsync(Objects, default));
        }

        public void Dispose() => _root.Delete(recursive: true);
    }
}
