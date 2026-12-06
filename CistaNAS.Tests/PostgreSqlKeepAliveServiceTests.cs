using CistaNAS.Web.Configuration;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace CistaNAS.Tests;

public sealed class PostgreSqlKeepAliveServiceTests
{
    [Fact]
    public async Task RunOnceAsync_ExecutesKeepAliveQuery()
    {
        string dbPath = Path.Combine(Path.GetTempPath(), $"cista-keepalive-{Guid.NewGuid():N}.db");
        try
        {
            var services = new ServiceCollection();
            services.AddDbContext<AppDbContext>(options =>
                options.UseSqlite($"Data Source={dbPath};Pooling=False"));
            await using (var provider = services.BuildServiceProvider())
            {
                var service = new PostgreSqlKeepAliveService(
                    provider.GetRequiredService<IServiceScopeFactory>(),
                    Options.Create(new CistaNasOptions
                    {
                        Database = new DatabaseOptions { Provider = "postgresql", KeepAliveIntervalSeconds = 1 },
                    }),
                    NullLogger<PostgreSqlKeepAliveService>.Instance);

                await service.RunOnceAsync();
            }
        }
        finally
        {
            if (File.Exists(dbPath)) File.Delete(dbPath);
        }
    }

    [Fact]
    public void Service_IsRegisteredOnlyForPostgreSqlProvider()
    {
        var postgres = BuildProvider(new CistaNasOptions
        {
            Database = new DatabaseOptions { Provider = "postgresql" },
        });
        using (postgres)
            Assert.NotNull(postgres.GetService<PostgreSqlKeepAliveService>());

        var sqlite = BuildProvider(new CistaNasOptions());
        using (sqlite)
            Assert.Null(sqlite.GetService<PostgreSqlKeepAliveService>());
    }

    private static ServiceProvider BuildProvider(CistaNasOptions options)
    {
        var services = new ServiceCollection();
        services.AddSingleton<IOptions<CistaNasOptions>>(Options.Create(options));
        services.AddLogging();
        services.AddCistaNasServices(options);
        return services.BuildServiceProvider();
    }
}
