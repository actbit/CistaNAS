using System.Security.Cryptography;
using CistaNAS.Shared.Crypto;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Volume;
using Microsoft.AspNetCore.Identity;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace CistaNAS.StorageTests;

public sealed class ServerVolumePasswordWrapImportPlanTests
{
    [Theory]
    [InlineData("valid")]
    [InlineData("pending")]
    [InlineData("duplicate")]
    [InlineData("unknown-account")]
    [InlineData("legacy-file")]
    [InlineData("legacy-xts")]
    public async Task PlansOnlyExclusivelyRecoverableServerWrapsAndNeverWrites(string fixture)
    {
        await using var connection = new SqliteConnection("Data Source=:memory:");
        await connection.OpenAsync();
        var services = new ServiceCollection().AddLogging();
        services.AddDbContext<AppDbContext>(options => options.UseSqlite(connection));
        services.AddIdentityCore<ApplicationUser>().AddEntityFrameworkStores<AppDbContext>();
        await using var container = services.BuildServiceProvider();
        await using var scope = container.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        var accounts = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
        await db.Database.EnsureCreatedAsync();
        const string owner = "fixture-owner";
        const string password = "Fixture-only-pass9!";
        var account = new ApplicationUser { UserName = owner };
        Assert.True((await accounts.CreateAsync(account, password)).Succeeded);
        byte[] expected = RandomNumberGenerator.GetBytes(32);
        try
        {
            var id = Guid.NewGuid();
            var server = new VolumeHeader
            {
                Encrypted = true, EncryptionMode = "server", StorageMode = "chunk", VolumeId = id.ToString("N"),
                OwnerUser = fixture == "unknown-account" ? "missing-fixture" : owner,
            };
            if (fixture == "legacy-file") server.StorageMode = "local";
            if (fixture == "legacy-xts") server.CipherAlgorithm = "";
            var kdf = KdfSpec.LegacyPbkdf2(1000);
            server.AddUserWrap(server.OwnerUser, password, expected, kdf);
            if (fixture == "pending") server.BeginRewrapUser(owner, password, "Fixture-other9!", kdf);
            var e2ee = new VolumeHeader { Encrypted = true, EncryptionMode = "e2ee", StorageMode = "chunk" };
            VolumeHeader[] snapshot = fixture == "duplicate" ? [server, server] : [server, e2ee];
            if (fixture == "valid")
            {
                var row = Assert.Single(await ServerVolumePasswordWrapImportPlan.PlanAsync(accounts, snapshot, default));
                Assert.Equal(id, row.VolumeId);
                Assert.Equal(account.Id, row.AccountId);
                Assert.NotEqual(Guid.Empty, row.Version);
                var restored = ServerVolumePasswordWrapPreparation.ReadCurrent(row.EncodedWrap, owner);
                byte[]? key = restored.UnwrapMasterKey(owner, password);
                try { Assert.Equal(expected, key); }
                finally { if (key is not null) CryptographicOperations.ZeroMemory(key); }
            }
            else
            {
                await Assert.ThrowsAsync<InvalidDataException>(() =>
                    ServerVolumePasswordWrapImportPlan.PlanAsync(accounts, snapshot, default));
            }
            Assert.Empty(await db.Set<ServerVolumePasswordWrapRecord>().ToListAsync());
        }
        finally { CryptographicOperations.ZeroMemory(expected); }
    }
}
