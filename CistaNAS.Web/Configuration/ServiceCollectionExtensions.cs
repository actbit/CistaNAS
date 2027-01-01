using CistaNAS.Web.Components.Auth;
using CistaNAS.Shared.Crypto.V3;
using CistaNAS.Shared.Crypto.V4;
using CistaNAS.Web.Crypto.V3;
using CistaNAS.Web.Crypto.V4;
using CistaNAS.Web.Crypto.V5;
using CistaNAS.Web.Crypto.V7;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services;
using CistaNAS.Web.Storage;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Hosting;

namespace CistaNAS.Web.Configuration;

/// <summary>
/// CistaNAS の Service 層 DI 登録。
/// 規約: ビジネスロジックは Service に集約。状態を持たない Service は Scoped、
/// マウント状態を保持する VolumeService のみ Singleton。
/// </summary>
public static class ServiceCollectionExtensions
{
    public static IServiceCollection AddCistaNasServices(this IServiceCollection services, CistaNasOptions cista,
        IStorageProvider? admittedLegacyStorage = null)
    {
        services.AddDataProtection()
            .SetApplicationName("CistaNAS");
        services.AddSingleton<DatabaseDataProtectionRepository>();
        services.AddOptions<KeyManagementOptions>().Configure<DatabaseDataProtectionRepository>(
            (options, repository) => options.XmlRepository = repository);

        services.AddSingleton(new CistaNAS.Shared.Crypto.V3.CryptoSuiteRegistry(
            cista.V3.CamelliaCcmValidated,
            cista.V3.HybridKemValidated));
        services.AddSingleton<V3KeyStore>();
        services.AddSingleton<V3ServerUnlockService>();
        services.AddScoped<V3CryptoService>();

        services.AddSingleton(new CistaNAS.Shared.Crypto.V4.CryptoSuiteRegistry(
            cista.V4.CamelliaCcmValidated,
            cista.V4.HybridKemValidated));
        services.AddSingleton<V4KeyStore>();
        services.AddSingleton<V4ServerUnlockService>();
        services.AddScoped<V4CryptoService>();

        services.AddSingleton<V5GroupTransportKeyStore>();
        services.AddSingleton<V7GroupTransportKeyStore>();
        services.AddSingleton<V7TransferAdmission>();
        services.AddScoped<V7TransportService>();

        if (cista.V8.EnrollmentEnabled)
        {
            if (cista.V8.DeploymentId == Guid.Empty)
                throw new InvalidOperationException("Set CistaNas:V8:DeploymentId before enabling V8 signing enrollment.");
            services.AddScoped<CistaNAS.Web.Services.V8.V8SigningIdentityRegistry>();
        }

        if (cista.V8.ReceiverSlotManagementEnabled)
        {
            if (!cista.V8.EnrollmentEnabled)
                throw new InvalidOperationException("Enable V8 signing enrollment before enabling receiver slot management.");
            services.AddScoped<CistaNAS.Web.Services.V8.V8VolumeSlotRegistry>();
        }

        if (cista.V8.PasswordVaultEnabled)
        {
            if (cista.V8.DeploymentId == Guid.Empty)
                throw new InvalidOperationException("Set CistaNas:V8:DeploymentId before enabling the password vault API.");
            if (cista.Database.Provider?.Trim().ToLowerInvariant() is not ("sqlite" or "postgresql"))
                throw new InvalidOperationException("The password vault requires SQLite for a single server or shared PostgreSQL.");
            services.AddScoped<CistaNAS.Web.Services.V8.V8PasswordVaultStore>();
        }

        // AccountService からも利用されるため、Program.cs 経由でないテスト/ホストでも
        // SecurityStamp キャッシュを必ず解決できるよう、サービス登録の責務をここに集約する。
        services.AddMemoryCache();
        services.AddSingleton<JwtSecurityStampCache>();

        // ストレージプロバイダ（直接インスタンス化。DI ラムダ外で生成するため ServiceProvider 構築不要）
        var storage = admittedLegacyStorage ?? CreateStorageProvider(cista);
        services.AddSingleton<IStorageProvider>(storage);

        // チャンクストレージ（常に登録。ローカルモードでもテストや将来の拡張で使用可能）
        services.AddSingleton<IChunkStore>(new S3ChunkStore(storage));

        // DB プロバイダ + ASP.NET Core Identity + EF Core
        RegisterDatabaseAndIdentity(services, cista, storage);

        // 認証
        services.AddScoped<AccountService>();
        services.AddScoped<AuthService>();
        // 共有ポリシーの集約ポイント（share / invite / grant / ECDH セットアップの server-side enforcement）
        services.AddScoped<ISharingPolicy, SharingPolicy>();

        // グループ
        services.AddScoped<GroupService>();
        // BackgroundService は Singleton 登録でホストが自動起動
        services.AddSingleton<InvitationService>();
        services.AddHostedService<InvitationService>(sp => sp.GetRequiredService<InvitationService>());

        // ボリューム
        services.AddSingleton<VolumeMetadataStore>();
        services.AddSingleton<VolumeService>();

        // ファイル・ジャーナル
        services.AddScoped<JournalService>();
        services.AddScoped<FileService>();
        var catalogCache = cista.E2eeCatalogCache;
        string cacheMode = catalogCache.Mode.Trim().ToLowerInvariant();
        if (cacheMode is not ("none" or "memory" or "redis"))
            throw new InvalidOperationException("CistaNas:E2eeCatalogCache:Mode must be none, memory, or redis.");
        if (cacheMode == "redis" && string.IsNullOrWhiteSpace(catalogCache.RedisConnectionString))
            throw new InvalidOperationException("Redis catalog cache mode requires a connection string.");
        if (cacheMode != "none")
        {
            services.AddSingleton<IE2eeCatalogSnapshotCache>(sp =>
            {
                var ttl = TimeSpan.FromMilliseconds(Math.Clamp(catalogCache.TtlMilliseconds, 1, 5000));
                return cacheMode == "redis"
                    ? new RedisE2eeCatalogSnapshotCache(catalogCache.RedisConnectionString!, catalogCache.RedisKeyPrefix,
                        ttl, Math.Clamp(catalogCache.MaxEntryBytes, 1024, 16 * 1024 * 1024),
                        sp.GetRequiredService<ILogger<RedisE2eeCatalogSnapshotCache>>())
                    : new MemoryE2eeCatalogSnapshotCache(Math.Clamp(catalogCache.MaxEntries, 1, 10000),
                        Math.Clamp(catalogCache.MaxBytes, 1024, 256 * 1024 * 1024), ttl, TimeProvider.System);
            });
            services.AddSingleton(sp => new E2eeCatalogSnapshots(
                sp.GetRequiredService<IE2eeCatalogSnapshotCache>(),
                TimeSpan.FromMilliseconds(Math.Clamp(catalogCache.TtlMilliseconds, 1, 5000)),
                Math.Clamp(catalogCache.MaxEntries, 1, 10000), TimeProvider.System,
                sp.GetRequiredService<ILogger<E2eeCatalogSnapshots>>(),
                Math.Clamp(catalogCache.MaxEntryBytes, 1024, 16 * 1024 * 1024)));
        }
        services.AddSingleton<E2eeCatalogDbRouter>();
        services.AddScoped<E2eeFileService>();
        services.AddScoped<ChunkGarbageCollector>();
        services.AddSingleton<VolumeIntegrityAuditService>();
        services.AddHostedService(sp => sp.GetRequiredService<VolumeIntegrityAuditService>());
        services.AddSingleton<AutoBackupService>();
        services.AddHostedService(sp => sp.GetRequiredService<AutoBackupService>());
        services.AddSingleton<ChunkGarbageCollectionService>();
        services.AddHostedService(sp => sp.GetRequiredService<ChunkGarbageCollectionService>());
        services.AddSingleton<E2eeWriteLeaseService>();

        // Blazor 認証状態
        services.AddScoped<AuthenticationStateService>();

        // メディアストリーミング（BackgroundService）
        services.AddSingleton<StreamingTokenService>();
        services.AddHostedService<StreamingTokenService>(sp => sp.GetRequiredService<StreamingTokenService>());

        // 暗号化設定の永続化（appsettings.json 直書きを廃止し DB ファイルへ）(H-6)
        services.AddSingleton<EncryptionSettingsService>();

        // 管理画面からの更新要求。root権限のsystemdサービスへ要求ファイルで委譲する。
        services.AddSingleton<ApplicationUpdateService>();

        return services;
    }

    internal static IServiceCollection AddDedicatedV8OwnerReads(this IServiceCollection services,
        CistaNasOptions options, IStorageProvider storage, bool requireExistingSqlite = false)
    {
        services.AddMemoryCache();
        services.AddSingleton<JwtSecurityStampCache>();
        services.AddSingleton(storage);
        RegisterDatabaseAndIdentity(services, options, storage, requireExistingSqlite);
        services.AddScoped<AccountService>();
        services.AddScoped<AuthService>();
        services.AddScoped<CistaNAS.Web.Services.V8.V8SigningIdentityRegistry>();
        services.AddScoped<CistaNAS.Web.Services.V8.V8VolumeBootstrap>();
        return services;
    }

    internal static IServiceCollection AddVerifiedV8NormalReadServices(this IServiceCollection services,
        CistaNasOptions options, IStorageProvider storage)
    {
        services.AddDedicatedV8OwnerReads(options, storage);
        services.AddScoped<CistaNAS.Web.Services.V8.V8VolumeSlotRegistry>();
        services.AddScoped<CistaNAS.Web.Services.V8.V8SignedAttachmentService>();
        return services;
    }

    internal static IServiceCollection AddMixedV8ControlServices(this IServiceCollection services)
    {
        // Identity, auth, and the unkeyed storage provider are already the
        // admitted legacy services. All V8 object routes receive the separate
        // qualified provider explicitly; never register it unkeyed here.
        services.AddScoped<CistaNAS.Web.Services.V8.V8SigningIdentityRegistry>();
        services.AddScoped<CistaNAS.Web.Services.V8.V8VolumeBootstrap>();
        services.AddScoped<CistaNAS.Web.Services.V8.V8VolumeSlotRegistry>();
        services.AddScoped<CistaNAS.Web.Services.V8.V8SignedAttachmentService>();
        return services;
    }

    // プロバイダ別マイグレーションセット (1 つの DbContext に対して複数プロバイダの
    // マイグレーションは同一アセンブリに置けないため、プロバイダごとに別アセンブリ)
    private const string SqliteMigrationsAssembly = "CistaNAS.Web.Migrations.Sqlite";
    private const string PostgreSqlMigrationsAssembly = "CistaNAS.Web.Migrations.PostgreSql";

    private static void RegisterDatabaseAndIdentity(
        IServiceCollection services, CistaNasOptions cista, IStorageProvider storage, bool requireExistingSqlite = false)
    {
        var db = cista.Database;
        string provider = db.Provider.ToLowerInvariant();

        switch (provider)
        {
            case "postgresql":
                services.AddDbContext<AppDbContext>(o =>
                    o.UseNpgsql(db.ConnectionString,
                        b => b.MigrationsAssembly(PostgreSqlMigrationsAssembly)));
                // CockroachDB などの PostgreSQL 互換サービスがアイドル状態で
                // リソースを停止・削除する構成でも、定期的な SELECT 1 で接続先を維持する。
                services.AddSingleton<PostgreSqlKeepAliveService>();
                services.AddHostedService(sp => sp.GetRequiredService<PostgreSqlKeepAliveService>());
                break;

            case "s3":
            case "azureblob":
            case "gcs":
            {
                if (string.IsNullOrWhiteSpace(cista.Storage.VolumeDataPath))
                {
                    throw new InvalidOperationException(
                        "クラウドSQLiteを使用する場合は CistaNas:Storage:VolumeDataPath に永続ボリュームを指定してください。"
                        + "未指定の一時ディレクトリでは再起動時に最新のDB/WALが失われます。");
                }
                services.AddSingleton(sp => new CloudSqliteSync(storage, cista.Storage, db,
                    sp.GetRequiredService<ILogger<CloudSqliteSync>>()));
                services.AddSingleton<IHostedService>(sp => sp.GetRequiredService<CloudSqliteSync>());
                services.AddDbContext<AppDbContext>((sp, o) =>
                {
                    var sync = sp.GetRequiredService<CloudSqliteSync>();
                    o.UseSqlite($"Data Source={sync.LocalDbPath};Mode=ReadWriteCreate;Cache=Shared",
                        b => b.MigrationsAssembly(SqliteMigrationsAssembly));
                    o.AddInterceptors(new CloudSqliteSaveChangesInterceptor(sync), new CloudSqliteTransactionInterceptor(sync));
                });
                break;
            }

            default: // sqlite
            {
                var localPath = db.ConnectionString
                    ?? Path.Combine(cista.DataRoot, "cista.db");
                services.AddDbContext<AppDbContext>(o =>
                o.UseSqlite(requireExistingSqlite
                    ? new Microsoft.Data.Sqlite.SqliteConnectionStringBuilder { DataSource = localPath,
                        Mode = Microsoft.Data.Sqlite.SqliteOpenMode.ReadWrite, Pooling = false }.ToString()
                    : $"Data Source={localPath};Mode=ReadWriteCreate;Cache=Shared",
                    b => b.MigrationsAssembly(SqliteMigrationsAssembly)));
                break;
            }
        }

        services.AddIdentityCore<ApplicationUser>(o =>
        {
            o.Password.RequiredLength = 12;
            o.Password.RequireNonAlphanumeric = false;
            o.Password.RequireUppercase = false;
            o.Password.RequireLowercase = true;
            o.Password.RequireDigit = true;
            o.Lockout.AllowedForNewUsers = true;
            o.Lockout.MaxFailedAccessAttempts = 5;
            o.Lockout.DefaultLockoutTimeSpan = TimeSpan.FromMinutes(15);
            o.User.RequireUniqueEmail = false;
        })
        .AddRoles<ApplicationRole>()
        .AddEntityFrameworkStores<AppDbContext>()
        .AddDefaultTokenProviders();

        // Identity V3 PBKDF2 の反復回数を CistaNasOptions と一致させる
        // （既存 V3 ハッシュの検証はハッシュ文字列埋め込み値を使うため影響なし。
        //   新規ハッシュは Argon2PasswordHasher が Argon2id で生成する）
        services.Configure<PasswordHasherOptions>(o => o.IterationCount = cista.Auth.Pbkdf2Iterations);

        // 新規は Argon2id。旧 pbkdf2-sha256 / Identity V3 は検証時に SuccessRehashNeeded を返し
        // 次回ログインで Argon2id へ透過再ハッシュされる
        services.AddScoped<IPasswordHasher<ApplicationUser>, Argon2PasswordHasher>();
    }

    private static IStorageProvider CreateStorageProvider(CistaNasOptions cista)
    {
        var storage = cista.Storage;
        return storage.Provider.ToLowerInvariant() switch
        {
            "local" => new LocalStorageProvider(cista.DataRoot, storage.EnableImmutableCreate),
            "s3" => CreateS3Provider(storage),
            "azureblob" => CreateAzureBlobProvider(storage),
            "gcs" => CreateGcsProvider(storage),
            _ => throw new InvalidOperationException(
                $"Unknown storage provider: {storage.Provider}. Supported: local, s3, azureblob, gcs")
        };
    }

    private static IStorageProvider CreateS3Provider(StorageOptions s)
    {
        var asmName = typeof(LocalStorageProvider).Assembly.FullName;
        var type = Type.GetType($"CistaNAS.Web.Storage.S3StorageProvider, {asmName}", throwOnError: false, ignoreCase: false);
        if (type is null)
            throw new InvalidOperationException(
                "S3 provider requires AWSSDK.S3 NuGet package. Install: dotnet add package AWSSDK.S3");
        return (IStorageProvider)Activator.CreateInstance(type, s.BucketOrContainer, s.RegionOrConnectionString,
            s.EndpointOverride, s.PathPrefix, s.S3ConditionalRequests, s.EnableImmutableCreate)!;
    }

    private static IStorageProvider CreateAzureBlobProvider(StorageOptions s)
    {
        var asmName = typeof(LocalStorageProvider).Assembly.FullName;
        var type = Type.GetType($"CistaNAS.Web.Storage.AzureBlobStorageProvider, {asmName}", throwOnError: false, ignoreCase: false);
        if (type is null)
            throw new InvalidOperationException(
                "Azure Blob provider requires Azure.Storage.Blobs NuGet package. Install: dotnet add package Azure.Storage.Blobs");
        return (IStorageProvider)Activator.CreateInstance(type, s.RegionOrConnectionString, s.BucketOrContainer, s.PathPrefix)!;
    }

    private static IStorageProvider CreateGcsProvider(StorageOptions s)
    {
        var asmName = typeof(LocalStorageProvider).Assembly.FullName;
        var type = Type.GetType($"CistaNAS.Web.Storage.GcsStorageProvider, {asmName}", throwOnError: false, ignoreCase: false);
        if (type is null)
            throw new InvalidOperationException(
                "GCS provider requires Google.Cloud.Storage.V1 NuGet package. Install: dotnet add package Google.Cloud.Storage.V1");
        return (IStorageProvider)Activator.CreateInstance(type, s.BucketOrContainer, s.PathPrefix)!;
    }
}
