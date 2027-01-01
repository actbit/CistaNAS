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
    public async Task IncompleteNewSetupIntentRefusesOrdinaryFallbackAndExistingLegacyIsUntouched()
    {
        var root = Directory.CreateTempSubdirectory("qa-v8-new-setup-intent-");
        try
        {
            var options = new CistaNasOptions { DataRoot = Path.Combine(root.FullName, "fresh") };
            var layout = V8StandardLocalStorageLayout.Resolve(options);
            var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
                { ["AllowedHosts"] = "localhost" }).Build();
            V8StandardLocalSetupIntent.CreateNew(layout);
            Assert.True(V8StandardLocalSetupIntent.Exists(layout.LegacyRoot));
            V8StandardLocalSetupIntent.RequireExact(layout);
            Assert.False(File.Exists(layout.DatabasePath));
            Assert.False(Directory.Exists(layout.LegacyRoot));
            Assert.False(Directory.Exists(layout.V8Root));
            Assert.Throws<InvalidOperationException>(() => V8LocalWriterAdmission.RefuseOrdinaryRootMarkers(options));
            await Assert.ThrowsAsync<InvalidDataException>(() => V8StandardLocalServing.TryPrepareBoundAsync(config, options));
            Assert.Throws<InvalidDataException>(() => V8StandardLocalSetupIntent.CreateNew(layout));
            V8StandardLocalSetupIntent.RequireExact(layout);
            Assert.False(File.Exists(layout.DatabasePath));

            var existingOptions = new CistaNasOptions { DataRoot = Path.Combine(root.FullName, "existing-v7") };
            var existing = V8StandardLocalStorageLayout.Resolve(existingOptions);
            Directory.CreateDirectory(existing.LegacyRoot);
            byte[] old = [1, 9, 2, 5];
            string oldPath = Path.Combine(existing.LegacyRoot, "protected-old-data");
            await File.WriteAllBytesAsync(oldPath, old);
            Assert.Throws<InvalidDataException>(() => V8StandardLocalSetupIntent.CreateNew(existing));
            Assert.Equal(old, await File.ReadAllBytesAsync(oldPath));
            Assert.False(V8StandardLocalSetupIntent.Exists(existing.LegacyRoot));
            Assert.False(Directory.Exists(existing.V8Root));
            Console.WriteLine("V8_STANDARD_FIRST_SETUP_INTENT_INCOMPLETE_ORDINARY_REFUSED_EXISTING_LEGACY_UNCHANGED");
        }
        finally { root.Delete(recursive: true); }
    }

    [Fact]
    public async Task FirstEnrollmentAndSignedVolumeAreAtomicAndCloseAsIndependentPair()
    {
        using var fixture = new Fixture();
        await using var db = fixture.Open();
        await db.Database.MigrateAsync();
        var claim = await V8StandardLocalEmptyLifecycle.CreateFreshAsync(fixture.Layout, fixture.Legacy, fixture.Objects, db, true);
        Guid deployment = claim.Active.DeploymentId, volume = Guid.NewGuid();
        const string owner = "qa-standard-atomic-first-owner";
        db.Users.Add(new ApplicationUser { Id = owner, UserName = owner, NormalizedUserName = owner.ToUpperInvariant() });
        await db.SaveChangesAsync();
        // Account setup can stop before any V8 key material is persisted.
        await V8StandardLocalEmptyLifecycle.CloseEmptyAsync(claim, fixture.Layout, fixture.Legacy, fixture.Objects, db);
        claim = await V8StandardLocalEmptyLifecycle.AcquireEmptyClosedAsync(fixture.Layout, fixture.Legacy, fixture.Objects, db, true);
        var context = new V8StandardLocalEmptyLifecycle.FirstOwnerContext(claim, fixture.Layout, fixture.Legacy, fixture.Objects);
        byte[] phrase = "synthetic atomic first owner communication"u8.ToArray();
        byte[] password = "synthetic atomic first volume unlock"u8.ToArray();
        try
        {
            var enrollment = V8CommunicationIdentity.CreateEnrollment(phrase, V8CommunicationIdentity.CreateSalt(), 1, deployment, owner);
            var pin = new V8SlotSignerPin(owner, enrollment.Card.Fingerprint);
            var scope = new V8OwnerBootstrapScope(deployment, volume, owner, 8, 1);
            using var material = V8OwnerPasswordBootstrap.Create(scope, password);
            var signed = V8CommunicationIdentity.SignOwnerVolumeCreation(phrase, enrollment.Salt, 1, scope, pin, material.PasswordWrap);
            var bootstrap = new V8VolumeBootstrap(db);
            async Task AssertStillEmpty()
            {
                await using var observer = fixture.Open();
                Assert.Empty(await observer.V8SigningIdentities.AsNoTracking().ToArrayAsync());
                Assert.Empty(await observer.V8VolumeAuthorities.AsNoTracking().ToArrayAsync());
                Assert.Empty(await observer.Set<V8OwnerVolumeCreationProofRecord>().AsNoTracking().ToArrayAsync());
                await fixture.AssertMarkersAsync(observer, claim.Active);
                Assert.True(await observer.Users.AsNoTracking().AnyAsync(u => u.Id == owner));
            }
            Assert.Equal(V8BootstrapResult.Invalid, await bootstrap.CreateFirstSignedWithEnrollmentUnderStandardLocalClaimAsync(
                context, owner, volume, new(owner, new string('A', 64)), enrollment, signed));
            byte[] badSignature = signed.Proof.Signature.ToArray(); badSignature[0] ^= 1;
            Assert.Equal(V8BootstrapResult.Invalid, await bootstrap.CreateFirstSignedWithEnrollmentUnderStandardLocalClaimAsync(
                context, owner, volume, pin, enrollment, signed with { Proof = signed.Proof with { Signature = badSignature } }));
            await AssertStillEmpty();
            byte[] exactMarker = V8StandardLocalBindingGate.Encode(claim.Active);
            byte[] wrongMarker = [6, 7, 8];
            Assert.True(await V8WriterStorageAdmission.CompareExchangeAsync(fixture.Objects, exactMarker, wrongMarker, default));
            Assert.Equal(V8BootstrapResult.Conflict, await bootstrap.CreateFirstSignedWithEnrollmentUnderStandardLocalClaimAsync(
                context, owner, volume, pin, enrollment, signed));
            Assert.Equal(wrongMarker, await V8WriterStorageAdmission.ReadAsync(fixture.Objects, default));
            Assert.True(await V8WriterStorageAdmission.CompareExchangeAsync(fixture.Objects, wrongMarker, exactMarker, default));
            await AssertStillEmpty();

            // Fail the last insert in a synthetic, isolated SQLite fixture.
            // If first enrollment and authority are not in that same transaction
            // either would survive the proof-insert rollback.
            await db.Database.ExecuteSqlRawAsync("""
                CREATE TRIGGER qa_fail_last_proof BEFORE INSERT ON "V8OwnerVolumeCreationProofs"
                BEGIN SELECT RAISE(ABORT, 'synthetic last insert refusal'); END;
                """);
            await Assert.ThrowsAsync<Microsoft.Data.Sqlite.SqliteException>(() => bootstrap.CreateFirstSignedWithEnrollmentUnderStandardLocalClaimAsync(
                context, owner, volume, pin, enrollment, signed));
            await AssertStillEmpty();
            Console.WriteLine("V8_STANDARD_FIRST_ENROLLMENT_ATOMIC_LAST_INSERT_FAILURE_ALL_THREE_ABSENT_ACTIVE_CLAIM_RETAINED");
            await db.Database.ExecuteSqlRawAsync("DROP TRIGGER qa_fail_last_proof");
            await V8StandardLocalEmptyLifecycle.CloseEmptyAsync(claim, fixture.Layout, fixture.Legacy, fixture.Objects, db);
            claim = await V8StandardLocalEmptyLifecycle.AcquireEmptyClosedAsync(fixture.Layout, fixture.Legacy, fixture.Objects, db, true);
            Assert.Equal(deployment, claim.Active.DeploymentId);
            context = new V8StandardLocalEmptyLifecycle.FirstOwnerContext(claim, fixture.Layout, fixture.Legacy, fixture.Objects);
            await AssertStillEmpty();

            Assert.Equal(V8BootstrapResult.Created, await bootstrap.CreateFirstSignedWithEnrollmentUnderStandardLocalClaimAsync(
                context, owner, volume, pin, enrollment, signed));
            await using var observer2 = fixture.Open();
            Assert.Single(await observer2.V8SigningIdentities.AsNoTracking().ToArrayAsync());
            Assert.Single(await observer2.V8VolumeAuthorities.AsNoTracking().ToArrayAsync());
            Assert.Single(await observer2.Set<V8OwnerVolumeCreationProofRecord>().AsNoTracking().ToArrayAsync());
            var reader = new V8VolumeBootstrap(observer2);
            Assert.Equal(V8BootstrapResult.AlreadyCreated, await reader.CreateFirstSignedWithEnrollmentUnderStandardLocalClaimAsync(
                context, owner, volume, pin, enrollment, signed));
            var nextScope = scope with { VolumeId = Guid.NewGuid() };
            using var nextMaterial = V8OwnerPasswordBootstrap.Create(nextScope, password);
            var nextSigned = V8CommunicationIdentity.SignOwnerVolumeCreation(phrase, enrollment.Salt, 1, nextScope, pin, nextMaterial.PasswordWrap);
            Assert.Equal(V8BootstrapResult.Conflict, await reader.CreateFirstSignedWithEnrollmentUnderStandardLocalClaimAsync(
                context, owner, nextScope.VolumeId, pin, enrollment, nextSigned));
            Assert.Single(await observer2.V8VolumeAuthorities.AsNoTracking().ToArrayAsync());

            var cut = new V8QuiescedLocalPair.VolumeCut(new(deployment, volume, 1, 0), pin);
            string pair = fixture.PairPath("first-atomic-closed");
            await V8StandardLocalVerifiedLifecycle.CloseAsync(claim, fixture.Layout, fixture.Legacy, fixture.Objects, observer2,
                [cut], pair, V8PairVerificationBudget.Default);
            await using (var restored = V8LocalWriterAdmission.Open(pair, readOnly: true))
            {
                var stored = Assert.IsType<V8SignedOwnerVolumeBootstrap>(await new V8VolumeBootstrap(restored).ReadVerifiedCreationAsync(
                    deployment, volume, pin, default));
                var savedEnrollment = Assert.IsType<V8IdentityEnrollment>(await new V8SigningIdentityRegistry(restored).ReadOwnAsync(deployment, owner, default));
                Assert.Equal(enrollment.Card.SigningPublicKey, savedEnrollment.Card.SigningPublicKey);
                Assert.Equal(enrollment.Signature, savedEnrollment.Signature);
                using var unlocked = V8OwnerPasswordBootstrap.Open(scope, stored.PasswordWrap, password);
                Assert.True(material.GroupKey.Borrow().SequenceEqual(unlocked.Borrow()));
            }
            fixture.Options.Jwt.SigningKey = "synthetic ordinary first enrollment signing key over 32 bytes";
            fixture.Options.V8.StandardLocal.VolumePins.Add(new V8StandardLocalOwnerPin
                { VolumeId = volume, OwnerId = owner, OwnerFingerprint = pin.Fingerprint });
            var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
                { ["AllowedHosts"] = "localhost" }).Build();
            var runtime = Assert.IsType<V8StandardLocalServing>(await V8StandardLocalServing.TryPrepareBoundAsync(config, fixture.Options));
            Assert.Equal(deployment, runtime.DeploymentId);
            Assert.Equal(pin, runtime.FindPinnedOwner(owner));
            await V8StandardLocalVerifiedLifecycle.CloseAsync(runtime.Claim, fixture.Layout, fixture.Legacy, fixture.Objects,
                observer2, [cut], fixture.PairPath("first-atomic-reclosed"), V8PairVerificationBudget.Default);
            Console.WriteLine("V8_STANDARD_FIRST_ENROLLMENT_ATOMIC_EXACT_REPLAY_SECOND_REFUSED_INDEPENDENT_PAIR_ORDINARY_REOPEN");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(phrase);
            CryptographicOperations.ZeroMemory(password);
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
            fixture.Options.V8.StandardLocal.VerificationMaxCiphertextBytes = V8PairVerificationBudget.Default.MaxCiphertextBytes;
            // A too-small explicit verifier budget must not activate even the
            // existing writer: it could acknowledge data it cannot close.
            await Assert.ThrowsAsync<InvalidDataException>(() => V8StandardLocalServing.TryPrepareBoundAsync(configuration, fixture.Options));
            await fixture.AssertMarkersAsync(db, closed);
            long oneVolume = V8NormalWriterAdmissionLimits.Default.RequiredFutureCiphertextHeadroom(1);
            fixture.Options.V8.StandardLocal.VerificationMaxCiphertextBytes =
                checked(oneVolume + Math.Min(oneVolume / 4, 64L * 1024 * 1024));
            var runtime = Assert.IsType<V8StandardLocalServing>(await V8StandardLocalServing.TryPrepareBoundAsync(configuration, fixture.Options));
            Assert.False(runtime.DynamicSignedVolumeCreation); // sufficient existing-volume headroom, but not another
            Assert.Equal(V8StandardLocalServing.OwnerMode, runtime.OwnerModeForAccount(owner));
            Assert.True(runtime.HostAllowed("localhost")); Assert.False(runtime.HostAllowed("unrelated.example"));
            Assert.Equal(pin, runtime.FindPinnedOwner(owner)); Assert.Null(runtime.FindPinnedOwner("other"));
            Assert.Equal(fixture.Legacy.RecoveryIdentity, runtime.Legacy.RecoveryIdentity);
            Assert.Equal(fixture.Objects.RecoveryIdentity, runtime.Storage.RecoveryIdentity);
            Assert.Equal(deployment, runtime.DeploymentId);
            Assert.False(fixture.Options.V8.NormalHttpsWriteServing.Enabled);
            Assert.False(fixture.Options.V8.NormalLocalWriteServing.Enabled);
            await fixture.AssertMarkersAsync(db, runtime.Claim.Active);
            var controls = new V8StandardLocalControlPlane(runtime.Claim.Active, fixture.Legacy, fixture.Objects);
            Assert.False(await controls.LockAsync(db, deployment, default)); // no transaction
            await using (var transaction = await db.Database.BeginTransactionAsync())
            {
                Assert.False(await controls.LockAsync(db, Guid.NewGuid(), default));
                Assert.True(await controls.LockAsync(db, deployment, default));
                await transaction.RollbackAsync();
            }
            await fixture.AssertMarkersAsync(db, runtime.Claim.Active);
            await Assert.ThrowsAsync<InvalidDataException>(() => V8StandardLocalServing.TryPrepareBoundAsync(configuration, fixture.Options));
            await V8StandardLocalVerifiedLifecycle.CloseAsync(runtime.Claim, fixture.Layout, fixture.Legacy, fixture.Objects, db,
                [cut], fixture.PairPath("next-closed"), V8PairVerificationBudget.Default);
        }
        finally { CryptographicOperations.ZeroMemory(phrase); CryptographicOperations.ZeroMemory(password); }
    }

    [Fact]
    public async Task OrdinarySignedExtensionRejectsChangedBindingPriorSetAndClosedProof()
    {
        using var fixture = new Fixture();
        await using var db = fixture.Open();
        await db.Database.MigrateAsync();
        var firstClaim = await V8StandardLocalEmptyLifecycle.CreateFreshAsync(fixture.Layout, fixture.Legacy, fixture.Objects, db, true);
        Guid deployment = firstClaim.Active.DeploymentId, firstId = Guid.NewGuid(), secondId = Guid.NewGuid();
        const string owner = "qa-standard-extension-guard-owner";
        db.Users.Add(new ApplicationUser { Id = owner, UserName = owner, NormalizedUserName = owner.ToUpperInvariant() });
        await db.SaveChangesAsync();
        byte[] phrase = "synthetic extension guard communication"u8.ToArray();
        byte[] password = "synthetic extension guard volume password"u8.ToArray();
        try
        {
            var enrollment = V8CommunicationIdentity.CreateEnrollment(phrase, V8CommunicationIdentity.CreateSalt(), 1, deployment, owner);
            var pin = new V8SlotSignerPin(owner, enrollment.Card.Fingerprint);
            Assert.Equal(V8EnrollmentResult.Created, await new V8SigningIdentityRegistry(db).RegisterOwnAsync(deployment, owner, enrollment, default));

            V8SignedOwnerVolumeBootstrap Sign(Guid id)
            {
                var scope = new V8OwnerBootstrapScope(deployment, id, owner, 8, 1);
                using var m = V8OwnerPasswordBootstrap.Create(scope, password);
                return V8CommunicationIdentity.SignOwnerVolumeCreation(phrase, enrollment.Salt, 1, scope, pin, m.PasswordWrap);
            }
            var first = Sign(firstId);
            var second = Sign(secondId);
            var firstContext = new V8StandardLocalEmptyLifecycle.FirstOwnerContext(firstClaim, fixture.Layout, fixture.Legacy, fixture.Objects);
            Assert.Equal(V8BootstrapResult.Created, await new V8VolumeBootstrap(db)
                .CreateFirstSignedUnderStandardLocalClaimAsync(firstContext, owner, firstId, pin, first));
            var firstCut = new V8QuiescedLocalPair.VolumeCut(new(deployment, firstId, 1, 0), pin);
            await V8StandardLocalVerifiedLifecycle.CloseAsync(firstClaim, fixture.Layout, fixture.Legacy, fixture.Objects,
                db, [firstCut], fixture.PairPath("extension-initial"), V8PairVerificationBudget.Default);

            fixture.Options.Jwt.SigningKey = "synthetic standard local extension guard signing key";
            fixture.Options.V8.StandardLocal.VolumePins.Add(new V8StandardLocalOwnerPin
                { VolumeId = firstId, OwnerId = owner, OwnerFingerprint = pin.Fingerprint });
            long perVolume = V8NormalWriterAdmissionLimits.Default.RequiredFutureCiphertextHeadroom(1);
            long bytes = checked(perVolume * 2 + Math.Min(perVolume / 4, 64L * 1024 * 1024));
            fixture.Options.V8.StandardLocal.VerificationMaxCiphertextBytes = bytes;
            var budget = new V8PairVerificationBudget(bytes, TimeSpan.FromMinutes(1));
            var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
                { ["AllowedHosts"] = "localhost" }).Build();
            var runtime = Assert.IsType<V8StandardLocalServing>(await V8StandardLocalServing.TryPrepareBoundAsync(config, fixture.Options));
            Assert.True(runtime.DynamicSignedVolumeCreation);
            await using var activeDb = fixture.Open();
            var writer = new V8VolumeBootstrap(activeDb);

            // A wrong independent prior set cannot authorize an extension.
            var falsePrior = new V8QuiescedLocalPair.VolumeCut(new(deployment, Guid.NewGuid(), 1, 0), pin);
            var falseContext = new V8StandardLocalVerifiedLifecycle.ActiveOwnerContext(runtime.Claim,
                fixture.Layout, fixture.Legacy, fixture.Objects, [falsePrior], 2);
            Assert.Equal(V8BootstrapResult.Conflict, await writer.CreateSignedUnderStandardLocalActiveClaimAsync(
                falseContext, owner, secondId, pin, second));
            Assert.Single(await activeDb.V8VolumeAuthorities.AsNoTracking().ToArrayAsync());

            // A deliberately changed marker in this disposable fixture must
            // refuse publication while preserving existing signed authority.
            byte[] exact = V8StandardLocalBindingGate.Encode(runtime.Claim.Active);
            byte[] alteredMarker = [42];
            Assert.True(await V8WriterStorageAdmission.CompareExchangeAsync(fixture.Objects, exact, alteredMarker, default));
            Assert.Equal(V8BootstrapResult.Conflict, await runtime.CreateSignedVolumeAsync(writer, owner, secondId, second, default));
            Assert.Equal(alteredMarker, await V8WriterStorageAdmission.ReadAsync(fixture.Objects, default));
            Assert.Single(await activeDb.V8VolumeAuthorities.AsNoTracking().ToArrayAsync());
            Assert.Single(await activeDb.Set<V8OwnerVolumeCreationProofRecord>().AsNoTracking().ToArrayAsync());
            Assert.True(await V8WriterStorageAdmission.CompareExchangeAsync(fixture.Objects, alteredMarker, exact, default));
            await fixture.AssertMarkersAsync(activeDb, runtime.Claim.Active);

            Assert.Equal(V8BootstrapResult.Created, await runtime.CreateSignedVolumeAsync(writer, owner, secondId, second, default));
            Assert.Equal(V8BootstrapResult.AlreadyCreated, await runtime.CreateSignedVolumeAsync(writer, owner, secondId, second, default));
            var cuts = await V8StandardLocalVerifiedLifecycle.ReadPinnedCutsAsync(activeDb, deployment, [firstCut], default);
            Assert.Equal(2, cuts.Length);
            await Assert.ThrowsAsync<InvalidDataException>(() => V8StandardLocalVerifiedLifecycle.CloseAsync(
                runtime.Claim, fixture.Layout, fixture.Legacy, fixture.Objects, activeDb, cuts,
                fixture.PairPath("wrong-prior"), budget, priorBoundCuts: [falsePrior]));
            Assert.False(runtime.Drain.IsAccepting);
            await fixture.AssertMarkersAsync(activeDb, runtime.Claim.Active);
            Assert.Equal(V8BootstrapResult.Conflict, await runtime.CreateSignedVolumeAsync(writer, owner, secondId, second, default));

            string pair = fixture.PairPath("extension-closed");
            await V8StandardLocalVerifiedLifecycle.CloseAsync(runtime.Claim, fixture.Layout, fixture.Legacy, fixture.Objects,
                activeDb, cuts, pair, budget, priorBoundCuts: [firstCut]);
            var closed = await V8StandardLocalEmptyLifecycle.Rows(activeDb).SingleAsync();
            Assert.Null(closed.WriterId);
            await fixture.AssertMarkersAsync(activeDb, closed);
            await using (var copy = V8LocalWriterAdmission.Open(pair, readOnly: true))
            {
                var proof = await new V8VolumeBootstrap(copy).ReadVerifiedCreationAsync(deployment, secondId, pin, default);
                Assert.NotNull(proof);
                Assert.Equal(second.Proof.WrapSha256, proof!.Proof.WrapSha256);
            }

            // A validly signed but unexpected offline authority is still not
            // part of the exact closed cut. Simulate that isolated DB change
            // and prove startup refuses rather than silently adopting it.
            Guid unexpected = Guid.NewGuid();
            Assert.Equal(V8BootstrapResult.Created, await new V8VolumeBootstrap(activeDb).CreateSignedAsync(
                deployment, owner, unexpected, pin, Sign(unexpected)));
            var unexpectedRefusal = await Assert.ThrowsAsync<InvalidDataException>(() =>
                V8StandardLocalServing.TryPrepareBoundAsync(config, fixture.Options));
            Assert.Contains("exact closed signed authority cut", unexpectedRefusal.Message);
            await fixture.AssertMarkersAsync(activeDb, closed);
            Assert.True(await activeDb.V8VolumeAuthorities.AsNoTracking().AnyAsync(v => v.VolumeId == unexpected));
            // Remove only the empty synthetic rows inserted in this fixture;
            // the independently retained old two volumes are untouched.
            Assert.Equal(1, await activeDb.Set<V8OwnerVolumeCreationProofRecord>().Where(p =>
                p.DeploymentId == deployment && p.VolumeId == unexpected).ExecuteDeleteAsync());
            Assert.Equal(1, await activeDb.V8VolumeAuthorities.Where(v =>
                v.DeploymentId == deployment && v.VolumeId == unexpected).ExecuteDeleteAsync());

            // Tampering with a closed extension proof must not cause a fallback
            // or a rewritten claim. Restore only the original synthetic bytes.
            byte[] proofBytes = (await activeDb.Set<V8OwnerVolumeCreationProofRecord>().AsNoTracking()
                .SingleAsync(p => p.DeploymentId == deployment && p.VolumeId == secondId)).Proof;
            byte[] damaged = proofBytes.ToArray(); damaged[0] ^= 1;
            Assert.Equal(1, await activeDb.Set<V8OwnerVolumeCreationProofRecord>().Where(p =>
                p.DeploymentId == deployment && p.VolumeId == secondId).ExecuteUpdateAsync(u => u.SetProperty(p => p.Proof, damaged)));
            await Assert.ThrowsAsync<InvalidDataException>(() => V8StandardLocalServing.TryPrepareBoundAsync(config, fixture.Options));
            await fixture.AssertMarkersAsync(activeDb, closed);
            Assert.Equal(damaged, (await activeDb.Set<V8OwnerVolumeCreationProofRecord>().AsNoTracking()
                .SingleAsync(p => p.DeploymentId == deployment && p.VolumeId == secondId)).Proof);
            Assert.Equal(1, await activeDb.Set<V8OwnerVolumeCreationProofRecord>().Where(p =>
                p.DeploymentId == deployment && p.VolumeId == secondId).ExecuteUpdateAsync(u => u.SetProperty(p => p.Proof, proofBytes)));
            var resumed = Assert.IsType<V8StandardLocalServing>(await V8StandardLocalServing.TryPrepareBoundAsync(config, fixture.Options));
            Assert.False(resumed.DynamicSignedVolumeCreation);
            await fixture.AssertMarkersAsync(activeDb, resumed.Claim.Active);
            await V8StandardLocalVerifiedLifecycle.CloseAsync(resumed.Claim, fixture.Layout, fixture.Legacy, fixture.Objects,
                activeDb, cuts, fixture.PairPath("extension-reopened-closed"), budget, priorBoundCuts: cuts);
            Console.WriteLine("V8_STANDARD_LOCAL_SIGNED_EXTENSION_GUARDS_MARKER_PRIOR_PROOF_REFUSED_EXACT_CLOSED_PAIR_REOPENED");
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
