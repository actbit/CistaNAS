using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Volume;
using Microsoft.AspNetCore.Identity;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace CistaNAS.StorageTests;

public sealed class ServerVolumePasswordWrapAuthorityTests
{
    [Fact]
    public void NewServerVolumesHaveDistinctStableIdsBeforeAnyCanonicalImport()
    {
        var kdf = KdfSpec.LegacyPbkdf2(1000);
        var first = VolumeHeader.Create("fixture-one", "fixture", "Fixture-only9!", 4096, kdf);
        var second = VolumeHeader.Create("fixture-two", "fixture", "Fixture-only9!", 4096, kdf);
        try
        {
            Assert.True(Guid.TryParse(first.Header.VolumeId, out var firstId));
            Assert.True(Guid.TryParse(second.Header.VolumeId, out var secondId));
            Assert.NotEqual(Guid.Empty, firstId);
            Assert.NotEqual(Guid.Empty, secondId);
            Assert.NotEqual(firstId, secondId);
            Assert.Equal(firstId, Guid.Parse(first.Header.EnsureVolumeId()));
        }
        finally
        {
            if (first.MasterKey is not null) CryptographicOperations.ZeroMemory(first.MasterKey);
            if (second.MasterKey is not null) CryptographicOperations.ZeroMemory(second.MasterKey);
        }
    }

    [Fact]
    public async Task MarkedVolumeUsesOnlyExactCanonicalAccountAndNeverFallsBackAfterRemoval()
    {
        await using var dbConnection = new SqliteConnection("Data Source=:memory:");
        await dbConnection.OpenAsync();
        var services = new ServiceCollection().AddLogging();
        services.AddDbContext<AppDbContext>(db => db.UseSqlite(dbConnection));
        services.AddIdentityCore<ApplicationUser>().AddEntityFrameworkStores<AppDbContext>();
        await using var root = services.BuildServiceProvider();
        var scopes = root.GetRequiredService<IServiceScopeFactory>();
        var authority = new ServerVolumePasswordWrapAuthority(scopes);
        var importer = new ServerVolumePasswordWrapImportWriter(scopes);
        var volume = Guid.NewGuid();

        await using var setup = root.CreateAsyncScope();
        var ctx = setup.ServiceProvider.GetRequiredService<AppDbContext>();
        await ctx.Database.EnsureCreatedAsync();
        await ServerVolumePasswordWrapLifecycle.RequireOrdinaryStartupEmptyAsync(ctx, default);
        var accounts = setup.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
        const string user = "canonical-fixture", pass = "Fixture-only9!";
        var account = new ApplicationUser { UserName = user };
        Assert.True((await accounts.CreateAsync(account, pass)).Succeeded);
        Assert.Equal(ServerVolumePasswordWrapAuthority.Source.Legacy, (await authority.ReadAsync(volume, account.Id, default)).Authority);

        var masterKey = RandomNumberGenerator.GetBytes(32);
        try
        {
            var header = new VolumeHeader { EncryptionMode = "server", Encrypted = true,
                StorageMode = "chunk", OwnerUser = user, VolumeId = volume.ToString("N"), Name = "canonical-fixture-volume" };
            header.AddUserWrap(user, pass, masterKey, KdfSpec.LegacyPbkdf2(1000));
            Assert.Null(await authority.ReadCanonicalVolumeAsync(header, default));
            await importer.ImportAsync([new ServerVolumePasswordWrapRecord
            {
                VolumeId = volume, AccountId = account.Id, Version = Guid.NewGuid(),
                EncodedWrap = JsonSerializer.SerializeToUtf8Bytes(header.UserKeys[user]),
            }], default);

            // A crash across cutover or an older database is not a legacy fallback.
            await Assert.ThrowsAsync<InvalidDataException>(() => authority.ReadCanonicalVolumeAsync(header, default));
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                ServerVolumePasswordWrapLifecycle.RequireOrdinaryStartupEmptyAsync(ctx, default));
            var lifecycle = new ServerVolumePasswordWrapLifecycle(scopes);
            Guid prepared = await lifecycle.BindPreparedAsync(header, default);
            header.ServerPasswordWrapAuthority = VolumeHeader.CanonicalServerPasswordWraps;
            await Assert.ThrowsAsync<InvalidDataException>(() => authority.ReadCanonicalVolumeAsync(header, default));
            header.UserKeys.Clear();
            await Assert.ThrowsAsync<InvalidDataException>(() => authority.ReadCanonicalVolumeAsync(header, default));
            await Assert.ThrowsAsync<InvalidDataException>(() => lifecycle.ActivatePreparedAsync(header, Guid.NewGuid(), default));
            await lifecycle.ActivatePreparedAsync(header, prepared, default);
            var canonical = Assert.IsAssignableFrom<IReadOnlyDictionary<string, VolumeHeader.UserWrappedKey>>(
                await authority.ReadCanonicalVolumeAsync(header, default));
            Assert.Single(canonical);
            Assert.Empty(header.UserKeys); // do not project DB wraps back to disk
            header.UserKeys.Add(user, canonical[user]);
            byte[]? projected = header.UnwrapMasterKey(user, pass);
            try { Assert.Equal(masterKey, projected); }
            finally { if (projected is not null) CryptographicOperations.ZeroMemory(projected); }
            header.UserKeys.Clear();

            var other = await authority.ReadAsync(volume, "different-id", default);
            Assert.Equal(ServerVolumePasswordWrapAuthority.Source.CanonicalMissing, other.Authority);
            Assert.Null(other.Wrap);
            var active = await authority.ReadAsync(volume, account.Id, default);
            Assert.Equal(ServerVolumePasswordWrapAuthority.Source.CanonicalPresent, active.Authority);
            var wrap = Assert.IsType<ServerVolumePasswordWrapRecord>(active.Wrap);
            byte[]? restored = ServerVolumePasswordWrapPreparation.ReadCurrent(wrap.EncodedWrap, user).UnwrapMasterKey(user, pass);
            try { Assert.Equal(masterKey, restored); }
            finally { if (restored is not null) CryptographicOperations.ZeroMemory(restored); }

            await ctx.Set<ServerVolumePasswordWrapRecord>().Where(row => row.VolumeId == volume).ExecuteDeleteAsync();
            var retired = await authority.ReadAsync(volume, account.Id, default);
            Assert.Equal(ServerVolumePasswordWrapAuthority.Source.CanonicalMissing, retired.Authority);
            Assert.Null(retired.Wrap);
            await Assert.ThrowsAsync<InvalidDataException>(() => authority.ReadCanonicalVolumeAsync(header, default));
            await ctx.Set<ServerVolumePasswordWrapImportMarker>().Where(row => row.VolumeId == volume).ExecuteDeleteAsync();
            await Assert.ThrowsAsync<InvalidDataException>(() => authority.ReadCanonicalVolumeAsync(header, default));
        }
        finally { CryptographicOperations.ZeroMemory(masterKey); }
    }
}
