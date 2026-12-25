using CistaNAS.Web.Identity;
using Microsoft.AspNetCore.Identity;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace CistaNAS.StorageTests;

public sealed class ServerVolumePasswordWrapImportWriterTests
{
    [Fact]
    public async Task TombstonePreventsResurrectingOldWrapAndNoPartialRowsOnFailure()
    {
        await using var connection = new SqliteConnection("Data Source=:memory:");
        await connection.OpenAsync();
        var services = new ServiceCollection().AddLogging();
        services.AddDbContext<AppDbContext>(o => o.UseSqlite(connection));
        services.AddIdentityCore<ApplicationUser>().AddEntityFrameworkStores<AppDbContext>();
        await using var container = services.BuildServiceProvider();
        var writer = new ServerVolumePasswordWrapImportWriter(container.GetRequiredService<IServiceScopeFactory>());
        await using var scope = container.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        await db.Database.EnsureCreatedAsync();
        var accounts = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
        var user = new ApplicationUser { UserName = "marker-fixture" };
        Assert.True((await accounts.CreateAsync(user, "Marker-fixture9!")).Succeeded);
        var volume = Guid.NewGuid();
        var later = Guid.NewGuid();
        ServerVolumePasswordWrapRecord Row(Guid id, string account) => new()
        {
            VolumeId = id, AccountId = account, Version = Guid.NewGuid(), EncodedWrap = [1, 2, 3],
        };
        await Assert.ThrowsAsync<DbUpdateException>(() => writer.ImportAsync(
            [Row(volume, user.Id), Row(later, "missing-account")], default));
        Assert.Empty(await db.Set<ServerVolumePasswordWrapImportMarker>().AsNoTracking().ToListAsync());
        Assert.Empty(await db.Set<ServerVolumePasswordWrapRecord>().AsNoTracking().ToListAsync());

        await writer.ImportAsync([Row(volume, user.Id)], default);
        Assert.Equal(volume, (await db.Set<ServerVolumePasswordWrapImportMarker>().SingleAsync()).VolumeId);
        await db.Set<ServerVolumePasswordWrapRecord>().ExecuteDeleteAsync();
        await Assert.ThrowsAsync<InvalidDataException>(() => writer.ImportAsync(
            [Row(volume, user.Id), Row(later, user.Id)], default));
        Assert.Empty(await db.Set<ServerVolumePasswordWrapRecord>().AsNoTracking().ToListAsync());
        Assert.Equal(volume, (await db.Set<ServerVolumePasswordWrapImportMarker>().SingleAsync()).VolumeId);
    }
}
