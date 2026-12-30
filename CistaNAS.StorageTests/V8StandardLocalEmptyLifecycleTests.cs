using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using CistaNAS.Web.Storage;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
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
