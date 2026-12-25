using CistaNAS.Web.Configuration;
using CistaNAS.Web.Crypto.V5;
using CistaNAS.Web.Crypto.V7;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services;
using CistaNAS.Web.Storage;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace CistaNAS.Tests;

/// <summary>
/// テスト用の DI コンテナ構築ヘルパー。
/// SQLite InMemory + Identity + EF Core を使用。
/// </summary>
public static class TestHelper
{
    public static (IServiceProvider sp, string dataRoot) BuildTestServices(
        VolumeOptions? volOpts = null, StorageOptions? storageOpts = null,
        Func<string, IStorageProvider>? storageFactory = null,
        string? existingDataRoot = null, TimeProvider? clock = null, bool canonicalWrapReadQualification = false, string? postgresConnection = null, bool applySqliteMigrations = false)
    {
        var dataRoot = existingDataRoot
            ?? Path.Combine(Path.GetTempPath(), "cista-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dataRoot);
        var opt = new CistaNasOptions
        {
            DataRoot = dataRoot,
            Storage = storageOpts ?? new StorageOptions(),
            Volume = volOpts ?? new VolumeOptions { SectorSize = 512, KdfIterations = 10_000, KdfMemoryKiB = 8192, KdfTimeCost = 1, KdfParallelism = 1 },
            Auth = new AuthOptions { Pbkdf2Iterations = 10_000, Argon2MemoryKiB = 8192, Argon2TimeCost = 1, Argon2Parallelism = 1 },
        };
        var io = Options.Create(opt);
        var services = new ServiceCollection();

        // DB: SQLite ファイル（テストごとにユニークパス）
        var dbPath = Path.Combine(dataRoot, "test.db");
        var connStr = $"Data Source={dbPath};Mode=ReadWriteCreate;Cache=Shared;Pooling=False";
        services.AddDbContext<AppDbContext>(o =>
        {
            if (postgresConnection is null)
            {
                if (applySqliteMigrations) o.UseSqlite(connStr, m => m.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite"));
                else o.UseSqlite(connStr);
            }
            else o.UseNpgsql(postgresConnection, m => m.MigrationsAssembly("CistaNAS.Web.Migrations.PostgreSql"));
        });

        // Identity
        services.AddIdentity<ApplicationUser, ApplicationRole>(o =>
        {
            o.Password.RequiredLength = 4;
            o.Password.RequireNonAlphanumeric = false;
            o.Password.RequireUppercase = false;
            o.Password.RequireLowercase = false;
            o.Password.RequireDigit = false;
            o.Lockout.AllowedForNewUsers = false;
            o.Lockout.MaxFailedAccessAttempts = 99;
            o.User.RequireUniqueEmail = false;
        })
        .AddEntityFrameworkStores<AppDbContext>()
        .AddDefaultTokenProviders();

        services.AddScoped<IPasswordHasher<ApplicationUser>, Argon2PasswordHasher>();

        // Storage
        services.AddSingleton<IStorageProvider>(sp =>
        {
            var o = sp.GetRequiredService<IOptions<CistaNasOptions>>().Value;
            return storageFactory?.Invoke(o.DataRoot) ?? new LocalStorageProvider(o.DataRoot);
        });
        services.AddSingleton<IChunkStore>(sp =>
        {
            var storage = sp.GetRequiredService<IStorageProvider>();
            return new S3ChunkStore(storage);
        });
        services.AddSingleton(io);
        services.AddDataProtection();
        if (clock is not null) services.AddSingleton(clock);
        services.AddSingleton<V5GroupTransportKeyStore>();
        services.AddSingleton<V7GroupTransportKeyStore>();

        // Services
        services.AddScoped<AccountService>();
        services.AddScoped<AuthService>();
        services.AddScoped<GroupService>();
        services.AddScoped<ISharingPolicy, SharingPolicy>();
        services.AddSingleton<InvitationService>();
        services.AddSingleton(new JwtSigningKey(new byte[32]));
        services.AddSingleton<VolumeMetadataStore>();
        if (canonicalWrapReadQualification)
            services.AddSingleton<VolumeService>(sp => new VolumeService(io,
                sp.GetRequiredService<IServiceScopeFactory>(), sp.GetRequiredService<VolumeMetadataStore>(),
                sp.GetRequiredService<IChunkStore>(), sp.GetRequiredService<ILogger<VolumeService>>(),
                null, canonicalWrapReadQualification: true));
        else services.AddSingleton<VolumeService>();
        services.AddScoped<JournalService>();
        services.AddScoped<FileService>();
        services.AddScoped<E2eeFileService>();
        services.AddScoped<ChunkGarbageCollector>();
        services.AddSingleton<E2eeWriteLeaseService>();
        services.AddScoped<V5TransportService>();
        services.AddScoped<V7TransportService>();
        services.AddMemoryCache();
        services.AddSingleton<JwtSecurityStampCache>();
        services.AddLogging();

        var sp = services.BuildServiceProvider();

        // DB 初期化
        using (var scope = sp.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
            if (postgresConnection is null && !applySqliteMigrations) db.Database.EnsureCreated();
            else db.Database.Migrate();
        }

        return (sp, dataRoot);
    }
}
