using CistaNAS.Web.Data;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace CistaNAS.Tests;

public class DatabaseDataProtectionTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DatabaseKeyRingSurvivesRestartAndImportsFileKeys(bool importLegacyKeys)
    {
        var root = Directory.CreateTempSubdirectory("cistanas-data-protection-");
        var legacy = Directory.CreateDirectory(Path.Combine(root.FullName, "legacy"));
        string path = Path.Combine(root.FullName, "test.db");
        try
        {
            string? legacyPayload = null;
            if (importLegacyKeys)
            {
                legacyPayload = DataProtectionProvider.Create(legacy, builder => builder.SetApplicationName("CistaNAS"))
                    .CreateProtector("test-v7-record").Protect("existing record");
            }

            string newPayload;
            int count;
            await using (var first = BuildProvider(path))
            {
                await using var scope = first.CreateAsyncScope();
                var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
                await DatabaseInitializer.InitializeAsync(db, NullLogger.Instance);

                if (importLegacyKeys)
                {
                    var repository = first.GetRequiredService<DatabaseDataProtectionRepository>();
                    repository.ImportLegacyKeys(legacy.FullName);
                    int before = await db.DataProtectionKeys.CountAsync();
                    Assert.True(before > 0);
                    repository.ImportLegacyKeys(legacy.FullName);
                    Assert.Equal(before, await db.DataProtectionKeys.CountAsync());
                }

                var protector = first.GetRequiredService<IDataProtectionProvider>().CreateProtector("test-v7-record");
                newPayload = protector.Protect("new record");
                count = await db.DataProtectionKeys.CountAsync();
                Assert.True(count > 0);
            }

            // An independent service provider simulates a fresh app process.
            // It is not given the former directory, so it must use the DB.
            legacy.Delete(recursive: true);
            await using (var second = BuildProvider(path))
            {
                var protector = second.GetRequiredService<IDataProtectionProvider>().CreateProtector("test-v7-record");
                Assert.Equal("new record", protector.Unprotect(newPayload));
                if (legacyPayload is not null)
                    Assert.Equal("existing record", protector.Unprotect(legacyPayload));
                await using var scope = second.CreateAsyncScope();
                Assert.Equal(count, await scope.ServiceProvider.GetRequiredService<AppDbContext>()
                    .DataProtectionKeys.CountAsync());
            }
        }
        finally { root.Delete(recursive: true); }
    }

    private static ServiceProvider BuildProvider(string databasePath)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddDbContext<AppDbContext>(options => options.UseSqlite(
            $"Data Source={databasePath};Pooling=False",
            sqlite => sqlite.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite")));
        services.AddDataProtection().SetApplicationName("CistaNAS");
        services.AddSingleton<DatabaseDataProtectionRepository>();
        services.AddOptions<KeyManagementOptions>().Configure<DatabaseDataProtectionRepository>(
            (options, repository) => options.XmlRepository = repository);
        return services.BuildServiceProvider();
    }
}
