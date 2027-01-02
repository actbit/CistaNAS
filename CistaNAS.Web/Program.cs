using CistaNAS.Web.Services.V8;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Threading.RateLimiting;
using CistaNAS.Web.Api;
using CistaNAS.Web.Authorization;
using CistaNAS.Web.Components;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Data;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services;
using CistaNAS.Web.Storage;
using CistaNAS.Web.WebDav;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.IdentityModel.Tokens;

if (args.Contains(V8FirstOwnerCommissionCommand.Name, StringComparer.Ordinal))
{
    Environment.ExitCode = await V8FirstOwnerCommissionCommand.RunAsync(args);
    return;
}

if (args.Contains(V8MixedStoppedPairCaptureCommand.Name, StringComparer.Ordinal))
{
    Environment.ExitCode = await V8MixedStoppedPairCaptureCommand.RunAsync(args);
    return;
}

if (args.Any(V8PostgreSqlWriterOperatorCommand.IsCommand))
{
    Environment.ExitCode = await V8PostgreSqlWriterOperatorCommand.RunAsync(args);
    return;
}

if (args.Any(V8LocalWriterOperatorCommand.IsCommand))
{
    Environment.ExitCode = await V8LocalWriterOperatorCommand.RunAsync(args);
    return;
}

if (args.Contains(V8StoppedBackupPairCommand.Name, StringComparer.Ordinal))
{
    Environment.ExitCode = await V8StoppedBackupPairCommand.RunAsync(args);
    return;
}

if (args.Contains(V8StoppedIndexedStatusCommand.Name, StringComparer.Ordinal))
{
    Environment.ExitCode = await V8StoppedIndexedStatusCommand.RunAsync(args);
    return;
}

var builder = WebApplication.CreateBuilder(args);

// Validate bound HTTP request DTOs independently from application options.
builder.Services.AddValidation();

// HTTP/TLS の責務は設定で切り替える。Cloudflare 等が TLS を終端する場合は
// CistaNas:Network:SchemeMode=proxy、閉域HTTPのみなら http を指定する。
string schemeMode = (builder.Configuration["CistaNas:Network:SchemeMode"] ?? "https-redirect")
    .Trim().ToLowerInvariant();
if (schemeMode is not ("https-redirect" or "http" or "proxy"))
    throw new InvalidOperationException(
        "CistaNas:Network:SchemeMode は https-redirect / http / proxy のいずれかで指定してください。");

// ---- Kestrel リクエストサイズ制限 ----
builder.WebHost.ConfigureKestrel(kestrel =>
{
    kestrel.Limits.MaxRequestBodySize = 10L * 1024 * 1024 * 1024; // 10 GiB（NAS 用途）
    kestrel.Limits.RequestHeadersTimeout = TimeSpan.FromSeconds(30);
    kestrel.Limits.KeepAliveTimeout = TimeSpan.FromMinutes(2);
});

// Aspire 共通設定（テレメトリ・ヘルスチェック・サービスディスカバリ）
builder.AddServiceDefaults();

// ---- 設定 ----
builder.Services.AddOptions<CistaNasOptions>()
    .Bind(builder.Configuration.GetSection(CistaNasOptions.SectionName))
    .ValidateDataAnnotations()
    .ValidateOnStart();
var cista = builder.Configuration.GetSection(CistaNasOptions.SectionName)
    .Get<CistaNasOptions>() ?? new CistaNasOptions();


// Refuse invalid or overlapping stopped candidate configurations before
// creating storage providers, initializing any DB, or preparing another profile.
bool canonicalCandidate = builder.Configuration[ServerVolumeCanonicalOperatorCommand.CommandKey] is not null;
bool canonicalServing = cista.Database.CanonicalServerPasswordWrapsEnabled;
bool canonicalAdmitted = false;
ServerVolumeCanonicalRuntimeAdmission? canonicalAdmission = null;
ServerVolumeCanonicalDatabaseAdmission.Claim? canonicalClaim = null;
IStorageProvider? canonicalStorage = null;
var canonicalRequests = canonicalServing ? new V8SequentialWriterDrain() : null;
if (canonicalCandidate)
    ServerVolumeCanonicalOperatorCommand.ValidateConfiguration(builder.Configuration, cista);
if (canonicalServing)
{
    if (canonicalCandidate || builder.Configuration.GetSection("PrivateV8OwnerPair").Exists()
        || builder.Configuration.AsEnumerable().Any(x => x.Key.StartsWith("e2ee-catalog-", StringComparison.OrdinalIgnoreCase) && x.Value is not null)
        || builder.Configuration.GetValue<bool>("v7-restore-keys"))
        throw new InvalidOperationException("Canonical normal serving cannot be combined with an offline command or private profile.");
    ServerVolumeCanonicalOperatorCommand.ValidateServingConfiguration(cista);
}

// Legacy opt-in profiles must acquire their independently prepared claim.
// Ordinary StandardLocal acquisition below separately verifies its exact binding.
var firstLocalSetup = await V8StandardLocalFirstSetupServing.TryPrepareAsync(builder.Configuration, cista);
await using var firstCommission = firstLocalSetup is null ? await V8FirstOwnerCommissionServing.TryPrepareAsync(builder.Configuration, cista) : null;
await using var normalWriter = firstLocalSetup is null && firstCommission is null ? await V8NormalWriteServing.TryPrepareAsync(builder.Configuration, cista) : null;
// A standard local bound deployment is recognized through ordinary startup,
// not the prepared writer flags or a special listener. It must first acquire
// the exact closed signed claim and its two matching storage markers.
var standardWriter = firstLocalSetup is null && firstCommission is null && normalWriter is null && !cista.V8.NormalReadServing.Enabled
    && !canonicalCandidate && !canonicalServing && !builder.Configuration.GetSection("PrivateV8OwnerPair").Exists()
    ? await V8StandardLocalServing.TryPrepareBoundAsync(builder.Configuration, cista) : null;
if (standardWriter is null && cista.V8.StandardLocal.VolumePins.Count != 0)
    throw new InvalidOperationException("Standard local owner pins cannot be used by another profile or an unbound deployment.");
// Explicit verified read serving may consume a detached backup copy with a
// historical writer DB record, never the actual marked writer root. All other
// ordinary profiles still refuse either durable marker or DB record.
if (firstLocalSetup is null && firstCommission is null && normalWriter is null && standardWriter is null && !cista.V8.NormalReadServing.Enabled) V8LocalWriterAdmission.RefuseOrdinaryRootMarkers(cista);
await using var normalRead = firstLocalSetup is null && firstCommission is null && normalWriter is null && standardWriter is null ? await V8NormalReadAdmission.TryPrepareAsync(builder.Configuration, cista) : null;
await using var pairedOwner = firstLocalSetup is null && firstCommission is null && normalWriter is null && standardWriter is null && normalRead is null
    ? await V8DedicatedOwnerPair.TryPrepareAsync(builder.Configuration, cista) : null;
if (firstLocalSetup is not null)
    builder.WebHost.ConfigureKestrel(k => k.Listen(IPAddress.Loopback, firstLocalSetup.Port,
        listen => listen.UseHttps(firstLocalSetup.CertificatePath, firstLocalSetup.CertificatePassword)));
if (firstCommission is not null)
    builder.WebHost.ConfigureKestrel(k => k.Listen(firstCommission.Address, firstCommission.Port,
        listen => listen.UseHttps(firstCommission.CertificatePath, firstCommission.CertificatePassword)));
if (normalWriter is not null)
    builder.WebHost.ConfigureKestrel(k => k.Listen(normalWriter.Address, normalWriter.Port,
        listen => listen.UseHttps(normalWriter.CertificatePath, normalWriter.CertificatePassword)));
if (pairedOwner is not null)
{
    builder.WebHost.ConfigureKestrel(k => k.Listen(IPAddress.Loopback, pairedOwner.Port,
        listen => listen.UseHttps(pairedOwner.CertificatePath)));
}

// ---- JWT 認証 / 認可 ----
if (string.IsNullOrWhiteSpace(cista.Jwt.SigningKey))
{
    if (!builder.Environment.IsDevelopment())
        throw new InvalidOperationException("本番環境では CistaNas:Jwt:SigningKey の設定が必須です。");
    // 開発環境のみランダム生成を許可
}

var signingKeyBytes = !string.IsNullOrWhiteSpace(cista.Jwt.SigningKey)
    ? Encoding.UTF8.GetBytes(cista.Jwt.SigningKey)
    : RandomNumberGenerator.GetBytes(48);

if (signingKeyBytes.Length < 32)
    throw new InvalidOperationException("JWT 署名鍵は 32 バイト以上である必要があります。");

builder.Services.AddSingleton(new JwtSigningKey(signingKeyBytes));

builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = cista.Jwt.Issuer,
            ValidateAudience = true,
            ValidAudience = cista.Jwt.Audience,
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = new SymmetricSecurityKey(signingKeyBytes),
            ValidateLifetime = true,
            ValidAlgorithms = [SecurityAlgorithms.HmacSha256],
            ClockSkew = TimeSpan.FromSeconds(30),
        };

        // 認証失効: トークンの "secst" クレームと DB の SecurityStamp を突き合わせる。
        // パスワード変更・ロール変更・ユーザー削除で stamp が更新 / ユーザーが不在になるため、
        // 既発行 JWT が即座に拒否される（それ以前に発行された secst 無しのトークンも拒否）。
        //
        // 既定では毎回 DB を検証する。単一プロセスのローカル SQLite のみキャッシュを
        // 明示的に有効化できる。共有 DB では、別プロセスの失効通知を受けられないため無効。
        options.Events = new JwtBearerEvents
        {
            OnTokenValidated = async ctx =>
            {
                string? username = ctx.Principal?.Identity?.Name;
                if (string.IsNullOrEmpty(username))
                {
                    ctx.Fail("トークンにユーザー識別子がありません。");
                    return;
                }

                string? stamp = ctx.Principal!.FindFirst("secst")?.Value;
                if (string.IsNullOrEmpty(stamp))
                {
                    ctx.Fail("トークンに資格情報バージョンがありません。");
                    return;
                }

                // HttpContext.RequestServices は既にリクエストスコープのため、
                // 追加の DI スコープ生成は不要（ネストしたスコープは毎リクエストの
                // 無駄なアロケーションになっていた）。
                var userManager = ctx.HttpContext.RequestServices
                    .GetRequiredService<UserManager<ApplicationUser>>();
                var stampCache = ctx.HttpContext.RequestServices.GetRequiredService<JwtSecurityStampCache>();
                int cacheSeconds = JwtSecurityStampCache.GetEffectiveLifetimeSeconds(cista);

                if (cacheSeconds > 0
                    && stampCache.Matches(username, stamp))
                {
                    return; // TTL 内かつ stamp 不変 → DB 検証を省略
                }

                var user = await userManager.FindByNameAsync(username);
                if (user is null)
                {
                    ctx.Fail("ユーザーが存在しません。");
                    return;
                }

                if (!string.Equals(stamp, user.SecurityStamp, StringComparison.Ordinal))
                {
                    ctx.Fail("資格情報が失効しています（再ログインが必要です）。");
                    return;
                }

                if (cacheSeconds > 0)
                    stampCache.Set(username, user.SecurityStamp!, TimeSpan.FromSeconds(cacheSeconds));
            },
        };
    })
    .AddScheme<Microsoft.AspNetCore.Authentication.AuthenticationSchemeOptions, BasicAuthHandler>(
        "BasicAuth", null);

builder.Services.AddAuthorization(options =>
{
    // WebDAV: JWT と Basic Auth の両方を受け付けるポリシー
    options.AddPolicy("AnyAuth", policy =>
        policy.RequireAuthenticatedUser()
              .AddAuthenticationSchemes(JwtBearerDefaults.AuthenticationScheme, "BasicAuth"));

    // ボリュームアクセス権 — ルートパラメータ "volumeName"（files / e2ee グループ）
    options.AddPolicy(CistaAuthorities.VolumeAccess, policy =>
        policy.RequireAuthenticatedUser()
              .AddAuthenticationSchemes(JwtBearerDefaults.AuthenticationScheme)
              .AddRequirements(new CistaAuthorizationRequirement(CistaAuthorities.VolumeAccess, "volumeName")));

    // ボリュームアクセス権 — ルートパラメータ "name"（volumes グループ）
    options.AddPolicy("VolumeAccessByName", policy =>
        policy.RequireAuthenticatedUser()
              .AddAuthenticationSchemes(JwtBearerDefaults.AuthenticationScheme)
              .AddRequirements(new CistaAuthorizationRequirement(CistaAuthorities.VolumeAccess, "name")));

    // ボリュームオーナー — ルートパラメータ "name"（E2EE の "volumeName" は ExtractVolumeName フォールバックで対応）
    options.AddPolicy(CistaAuthorities.VolumeOwner, policy =>
        policy.RequireAuthenticatedUser()
              .AddAuthenticationSchemes(JwtBearerDefaults.AuthenticationScheme)
              .AddRequirements(new CistaAuthorizationRequirement(CistaAuthorities.VolumeOwner, "name")));

    // ボリュームオーナーまたは admin — ルートパラメータ "name"
    options.AddPolicy(CistaAuthorities.VolumeOwnerOrAdmin, policy =>
        policy.RequireAuthenticatedUser()
              .AddAuthenticationSchemes(JwtBearerDefaults.AuthenticationScheme)
              .AddRequirements(new CistaAuthorizationRequirement(CistaAuthorities.VolumeOwnerOrAdmin, "name")));

    // admin ロール必須
    options.AddPolicy(CistaAuthorities.AdminOnly, policy =>
        policy.RequireAuthenticatedUser()
              .AddAuthenticationSchemes(JwtBearerDefaults.AuthenticationScheme)
              .AddRequirements(new CistaAuthorizationRequirement(CistaAuthorities.AdminOnly)));
});

// 認可ハンドラ — VolumeService（Singleton）に依存するため Singleton 登録
// 検証済み PG 混在起動でも旧方式の VolumeService と認可ポリシーを使用する。
// V8 専用起動には旧方式の認可ハンドラを登録しない。
if (firstLocalSetup is null && firstCommission is null && pairedOwner is null && normalRead is null
    && (normalWriter is null || normalWriter.MixedLegacyCoexistence))
    builder.Services.AddSingleton<IAuthorizationHandler, CistaAuthorizationHandler>();
builder.Services.AddCascadingAuthenticationState();

// ---- レート制限 ----
var authRateWindow = TimeSpan.FromMinutes(1);
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    options.OnRejected = (context, _) =>
    {
        if (Environment.GetEnvironmentVariable("CISTANAS_QA_V8_FUSE_DIAGNOSTICS") == "1")
        {
            // Route templates only, never the actual URL, query, identity or body.
            var template = (context.HttpContext.GetEndpoint() as Microsoft.AspNetCore.Routing.RouteEndpoint)?.RoutePattern.RawText;
            Console.Error.WriteLine($"V8_QA_RATE_LIMIT_REJECTED ROUTE={template ?? "unknown"}");
        }
        if (context.Lease.TryGetMetadata(MetadataName.RetryAfter, out var retryAfter)
            && retryAfter > TimeSpan.Zero)
        {
            context.HttpContext.Response.Headers.RetryAfter =
                ((long)Math.Ceiling(retryAfter.TotalSeconds))
                .ToString(System.Globalization.CultureInfo.InvariantCulture);
        }
        // Sliding-window rejection leases do not always expose RetryAfter.
        // Tell authentication clients the conservative maximum wait for this
        // policy, without changing the limit or promising another client's slot.
        else if (string.Equals(context.HttpContext.GetEndpoint()?.Metadata
                     .GetMetadata<Microsoft.AspNetCore.RateLimiting.EnableRateLimitingAttribute>()?.PolicyName,
                     "auth", StringComparison.Ordinal))
        {
            context.HttpContext.Response.Headers.RetryAfter =
                ((long)Math.Ceiling(authRateWindow.TotalSeconds))
                .ToString(System.Globalization.CultureInfo.InvariantCulture);
        }
        return ValueTask.CompletedTask;
    };

    // 認証エンドポイント: 1 IP あたり AuthRateLimitPerMinute req/min（既定 10）
    options.AddPolicy("auth", httpContext =>
        RateLimitPartition.GetSlidingWindowLimiter(
            partitionKey: httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown",
            factory: _ => new SlidingWindowRateLimiterOptions
            {
                PermitLimit = cista.Auth.AuthRateLimitPerMinute,
                Window = authRateWindow,
                SegmentsPerWindow = 2,
                QueueProcessingOrder = QueueProcessingOrder.OldestFirst,
                QueueLimit = 0,
            }));
    // 一般 API: 1 IP あたり ApiRateLimitPerMinute req/min（既定 100）
    options.AddPolicy("api", httpContext =>
        RateLimitPartition.GetSlidingWindowLimiter(
            partitionKey: httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown",
            factory: _ => new SlidingWindowRateLimiterOptions
            {
                PermitLimit = cista.Auth.ApiRateLimitPerMinute,
                Window = TimeSpan.FromMinutes(1),
                SegmentsPerWindow = 4,
                QueueProcessingOrder = QueueProcessingOrder.OldestFirst,
                QueueLimit = 0,
            }));
    // Short ranged reads and authenticated chunk transfers must not exhaust
    // the small rate budget reserved for ordinary API calls.
    options.AddPolicy("file-read", ctx => RateLimitPartition.GetTokenBucketLimiter(
        ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown",
        _ => new TokenBucketRateLimiterOptions
        {
            TokenLimit = 256,
            TokensPerPeriod = 64,
            ReplenishmentPeriod = TimeSpan.FromMilliseconds(250),
            AutoReplenishment = true,
            QueueLimit = 128,
            QueueProcessingOrder = QueueProcessingOrder.OldestFirst,
        }));
    // Isolated normal V8 writer uses a separate bounded transfer budget.
    // Authentication runs first on that profile; anonymous traffic partitions by IP.
    options.AddPolicy("v8-transfer", ctx => RateLimitPartition.GetTokenBucketLimiter(
        ctx.User.Identity?.IsAuthenticated == true && !string.IsNullOrEmpty(ctx.User.Identity.Name)
            ? "user:" + ctx.User.Identity.Name : "ip:" + (ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown"),
        _ => new TokenBucketRateLimiterOptions
        {
            TokenLimit = 128, TokensPerPeriod = 32, ReplenishmentPeriod = TimeSpan.FromMilliseconds(250),
            AutoReplenishment = true, QueueLimit = 32, QueueProcessingOrder = QueueProcessingOrder.OldestFirst,
        }));
    // A normal V8 mount revalidates authenticated descriptors and namespaces
    // on open/reopen. Keep that bounded traffic out of the unrelated general
    // IP API window without sharing a permit bucket with encrypted bodies or
    // mutation routes. Authentication runs first in the explicit normal profile.
    options.AddPolicy("v8-metadata-read", ctx => RateLimitPartition.GetTokenBucketLimiter(
        ctx.User.Identity?.IsAuthenticated == true && !string.IsNullOrEmpty(ctx.User.Identity.Name)
            ? "user:" + ctx.User.Identity.Name : "ip:" + (ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown"),
        _ => new TokenBucketRateLimiterOptions
        {
            TokenLimit = 64, TokensPerPeriod = 8, ReplenishmentPeriod = TimeSpan.FromMilliseconds(250),
            AutoReplenishment = true, QueueLimit = 16, QueueProcessingOrder = QueueProcessingOrder.OldestFirst,
        }));
    // Native V7 path lookups and catalog revalidation are bounded separately
    // from management and body transfers. A normal remount must not exhaust
    // the shared management window just by opening several existing files.
    options.AddPolicy("v7-metadata-read", ctx => RateLimitPartition.GetTokenBucketLimiter(
        ctx.User.Identity?.IsAuthenticated == true && !string.IsNullOrEmpty(ctx.User.Identity.Name)
            ? "user:" + ctx.User.Identity.Name : "ip:" + (ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown"),
        _ => new TokenBucketRateLimiterOptions
        {
            TokenLimit = 64, TokensPerPeriod = 8, ReplenishmentPeriod = TimeSpan.FromMilliseconds(250),
            AutoReplenishment = true, QueueLimit = 16, QueueProcessingOrder = QueueProcessingOrder.OldestFirst,
        }));
    options.AddPolicy("v7-transfer", ctx => RateLimitPartition.GetTokenBucketLimiter(
        ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown",
        _ => new TokenBucketRateLimiterOptions
        {
            TokenLimit = 128,
            TokensPerPeriod = 32,
            ReplenishmentPeriod = TimeSpan.FromMilliseconds(250),
            AutoReplenishment = true,
            QueueLimit = 128,
            QueueProcessingOrder = QueueProcessingOrder.OldestFirst,
        }));
    // WebDAV: 1 IP あたり 600req/min。WebDAV は PROPFIND / GET / PUT 等を 1 操作で
    // 大量に発行するため、認証エンドポイント並みの厳しい制限では通常のブラウズでも
    // 429 になる（回帰: 全メソッドに "auth" ポリシー 10req/min を適用していた）。
    int webDavPerMinute = Math.Max(60, cista.Auth.WebDavRequestsPerMinute);
    options.AddPolicy("webdav", httpContext =>
        RateLimitPartition.GetSlidingWindowLimiter(
            partitionKey: httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown",
            factory: _ => new SlidingWindowRateLimiterOptions
            {
                PermitLimit = webDavPerMinute,
                Window = TimeSpan.FromMinutes(1),
                SegmentsPerWindow = 4,
                QueueProcessingOrder = QueueProcessingOrder.OldestFirst,
                QueueLimit = 0,
            }));
});

// ---- リバースプロキシ（nginx / Caddy / Traefik）背後での正しいクライアント IP 取得 ----
// 既定の ForwardedHeaders は None。明示的に X-Forwarded-For / X-Forwarded-Proto を有効化し、
// 信頼するプロキシ（既定はループバックのみ。CistaNas:TrustedProxies で追加）を限定する。
// これが無いと RemoteIpAddress が常にプロキシの IP になり、レート制限が全利用者で
// 共有されてしまう。
builder.Services.Configure<ForwardedHeadersOptions>(forwarded =>
{
    forwarded.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
    foreach (string proxy in cista.TrustedProxies)
    {
        if (!proxy.Contains('/'))
        {
            if (System.Net.IPAddress.TryParse(proxy, out var ip))
                forwarded.KnownProxies.Add(ip);
            continue;
        }

        if (System.Net.IPNetwork.TryParse(proxy, out var network))
            forwarded.KnownIPNetworks.Add(network);
    }
});

// ---- Service 層 DI 登録 ----
if (normalWriter is not null)
{
    if (normalWriter is { MixedLegacyCoexistence: true, LegacyStorage: { } admittedLegacy })
        builder.Services.AddCistaNasServices(cista, admittedLegacy).AddMixedV8ControlServices();
    else builder.Services.AddVerifiedV8NormalReadServices(cista, normalWriter.Storage);
    if (normalWriter.VaultClaim is not null) builder.Services.AddScoped<V8PasswordVaultStore>();
}
else if (firstLocalSetup is not null)
    builder.Services.AddDedicatedV8OwnerReads(cista, firstLocalSetup.Storage, requireExistingSqlite: true);
else if (firstCommission is not null)
    builder.Services.AddDedicatedV8OwnerReads(cista, firstCommission.Storage);
else if (normalRead is not null)
    builder.Services.AddVerifiedV8NormalReadServices(cista, normalRead.Storage);
else if (pairedOwner is null)
{
    if (standardWriter is null) builder.Services.AddCistaNasServices(cista);
    else
    {
        builder.Services.AddCistaNasServices(cista, standardWriter.Legacy).AddMixedV8ControlServices();
        builder.Services.AddSingleton(new V8StandardLocalControlPlane(standardWriter.Claim.Active, standardWriter.Legacy, standardWriter.Storage));
        builder.Services.AddScoped<V8PasswordVaultStore>();
    }
    builder.Services.AddSingleton(standardWriter?.Drain ?? new V8SequentialWriterDrain());
    if (canonicalServing)
    {
        // Only stock Program can select the canonical constructor, and no
        // volume service is available until both durable claims are admitted.
        builder.Services.Replace(ServiceDescriptor.Singleton<VolumeService>(sp =>
        {
            if (!canonicalAdmitted) throw new InvalidOperationException("Canonical writer admission has not completed.");
            return new VolumeService(sp.GetRequiredService<IOptions<CistaNasOptions>>(),
                sp.GetRequiredService<IServiceScopeFactory>(), sp.GetRequiredService<VolumeMetadataStore>(),
                sp.GetRequiredService<IChunkStore>(), sp.GetRequiredService<ILogger<VolumeService>>(),
                sp.GetService<E2eeCatalogDbRouter>(), canonicalWrapReadQualification: true);
        }));
    }
}
else builder.Services.AddDedicatedV8OwnerReads(cista, pairedOwner.Storage);

// JWT SecurityStamp 検証結果のキャッシュ（OnTokenValidated / AccountService 参照）
builder.Services.AddMemoryCache();

// ---- WebDAV ----
builder.Services.AddScoped<WebDavHandler>();

// ---- レスポンス圧縮（WASM アセットの brotli/gzip 転送用） ----
// SRI（blazor.boot.json の integrity）は非圧縮アセットのハッシュで検証されるため、
// 動的圧縮でも展開後に整合する。静的 .br/.gz 配信ではなく動的圧縮を採用（Web.csproj 参照）。
builder.Services.AddResponseCompression(options =>
{
    options.EnableForHttps = true;
    options.MimeTypes = new[]
    {
        "text/css",
        "text/javascript",
        "application/javascript",
        "application/wasm",
        "application/json",
        "image/svg+xml",
    };
});

// ---- CORS（外部クライアント向け） ----
builder.Services.AddCors(options =>
{
    var allowedOrigins = cista.CorsAllowedOrigins;
    if (allowedOrigins.Count > 0)
    {
        options.AddDefaultPolicy(policy =>
        {
            policy.WithOrigins(allowedOrigins.ToArray())
                  .AllowAnyHeader()
                  .AllowAnyMethod();
        });
    }
});

var app = builder.Build();
if (firstLocalSetup is not null)
{
    // Only the restricted loopback account/setup surface, never file, mount,
    // share, legacy mutation, open registration or a second volume.
    app.Lifetime.ApplicationStopping.Register(firstLocalSetup.Drain.StopAccepting);
    app.Use(async (ctx, next) =>
    {
        if (!ctx.Request.IsHttps || !firstLocalSetup.HostAllowed(ctx.Request.Host.Host)
            || !IPAddress.IsLoopback(ctx.Connection.RemoteIpAddress ?? IPAddress.None))
        { ctx.Response.StatusCode = StatusCodes.Status404NotFound; return; }
        using var lease = firstLocalSetup.Drain.TryEnter();
        if (lease is null || !await firstLocalSetup.ConfirmActiveAsync(ctx.RequestAborted))
        { ctx.Response.StatusCode = StatusCodes.Status503ServiceUnavailable; return; }
        await next(ctx);
    });
    app.UseCistaBrowserSecurityHeaders();
    app.UseWhen(ctx => V8NormalBrowserHosting.IsAssetRequest(ctx.Request), assets =>
        assets.UseStaticFiles(new StaticFileOptions { ServeUnknownFileTypes = true, DefaultContentType = "application/octet-stream" }));
    app.UseRouting();
    app.UseAuthentication();
    app.UseRateLimiter();
    app.UseAuthorization();
    app.MapV8StandardLocalFirstSetupPages();
    app.MapV8StandardLocalFirstSetup(firstLocalSetup);
    await app.RunAsync();
    using var setupStop = new CancellationTokenSource(TimeSpan.FromMinutes(2));
    await firstLocalSetup.CloseAfterHostStoppedAsync(setupStop.Token);
    return;
}
if (firstCommission is not null)
{
    app.Use(async (ctx, next) =>
    {
        if (!ctx.Request.IsHttps || !firstCommission.HostAllowed(ctx.Request.Host.Host))
        { ctx.Response.StatusCode = StatusCodes.Status404NotFound; return; }
        await next(ctx);
    });
    app.UseCistaBrowserSecurityHeaders();
    app.UseWhen(ctx => V8NormalBrowserHosting.IsAssetRequest(ctx.Request), assets =>
        assets.UseStaticFiles(new StaticFileOptions { ServeUnknownFileTypes = true, DefaultContentType = "application/octet-stream" }));
    app.MapV8NormalBrowserPages(commissioningOnly: true);
    app.UseRouting();
    app.UseCors();
    app.UseAuthentication();
    app.UseRateLimiter();
    app.UseAuthorization();
    var firstApi = app.MapGroup("/api/v1");
    ApiEndpoints.MapLogin(firstApi);
    firstApi.MapGet("/auth/has-users", async (AccountService accounts, HttpContext ctx) =>
    {
        ctx.Response.Headers.CacheControl = "no-store";
        return Results.Ok(new { hasUsers = await accounts.HasAnyUsersAsync() });
    }).AllowAnonymous().RequireRateLimiting("auth");
    firstApi.MapGet("/volumes", async (UserManager<ApplicationUser> accounts, HttpContext ctx) =>
    {
        ctx.Response.Headers.CacheControl = "no-store";
        if (await V8SigningIdentityEndpoints.ResolveCurrentAccountAsync(accounts, ctx) is null) return Results.Unauthorized();
        return Results.Ok(Array.Empty<object>());
    }).RequireAuthorization(new AuthorizeAttribute { AuthenticationSchemes = JwtBearerDefaults.AuthenticationScheme }).RequireRateLimiting("api");
    app.MapV8SigningIdentity(firstCommission.DeploymentId, readOnly: true, useMetadataReadRateLimit: true, firstOwnerCommission: true);
    app.MapV8OwnerVolumes(firstCommission.DeploymentId, readOnly: true, writerDrain: firstCommission.Drain,
        useMetadataReadRateLimit: true, firstCommission: firstCommission);
    // No file, mount, legacy mutation, receiver slot, vault or normal writer routes.
    await app.RunAsync();
    using var firstStop = new CancellationTokenSource(TimeSpan.FromMinutes(2));
    await firstCommission.CloseAfterHostStoppedAsync(firstStop.Token);
    return;
}

if (normalRead is not null || normalWriter is not null)
{
    bool existingControls = normalWriter?.ExistingVolumeControlPlane == true;
    bool mixedLegacy = normalWriter?.MixedLegacyCoexistence == true;
    if (mixedLegacy)
    {
        await V8MixedLegacyRuntime.PrepareAsync(app.Services, cista, CancellationToken.None);
        // Both legacy and V8 requests, including auth/streaming, must drain
        // together before the exact active triple is retained for offline close.
        var mixedDrain = normalWriter!.Drain;
        app.Lifetime.ApplicationStopping.Register(mixedDrain.StopAccepting);
        app.Use(async (context, next) =>
        {
            using var lease = mixedDrain.TryEnter();
            if (lease is null) { context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable; return; }
            await next(context);
        });
    }
    if (normalWriter is not null)
        app.Use(async (ctx, next) =>
        {
            if (!ctx.Request.IsHttps || !normalWriter.HostAllowed(ctx.Request.Host.Host)
                || !normalWriter.IsNormalHttps && !IPAddress.IsLoopback(ctx.Connection.RemoteIpAddress ?? IPAddress.None))
            { ctx.Response.StatusCode = StatusCodes.Status404NotFound; return; }
            await next(ctx);
        });
    else app.UseForwardedHeaders();
    if (!app.Environment.IsDevelopment() && schemeMode == "https-redirect") app.UseHttpsRedirection();
    // Expose only the compiled browser assets and explicitly supported page
    // routes. No catch-all SPA fallback may turn an absent V8 API into HTML.
    if (normalRead is not null || normalWriter is { IsNormalHttps: true })
    {
        app.UseCistaBrowserSecurityHeaders();
        app.UseWhen(ctx => V8NormalBrowserHosting.IsAssetRequest(ctx.Request), assets =>
            assets.UseStaticFiles(new StaticFileOptions
            {
                ServeUnknownFileTypes = true,
                DefaultContentType = "application/octet-stream",
            }));
        app.MapV8NormalBrowserPages(existingControls, mixedLegacy: mixedLegacy);
    }
    app.UseRouting();
    app.UseCors();
    app.UseAuthentication();
    app.UseRateLimiter();
    if (mixedLegacy) V8MixedLegacyRuntime.UseLegacyGuards(app);
    app.UseAuthorization();
    var normalApi = app.MapGroup("/api/v1");
    if (mixedLegacy)
    {
        // One account/login, existing legacy route implementations and storage.
        // V8 uses a separate explicit provider below, never legacy's unkeyed DI.
        app.MapCistaNasApi(normalApi);
        app.MapGroup("/api").MapV7Api();
        app.MapV8MixedBrowserFallback();
    }
    else
    {
        ApiEndpoints.MapLogin(normalApi);
        // Exclusive verified V8 intentionally retains the empty legacy list.
        normalApi.MapGet("/auth/has-users", async (AccountService accounts, HttpContext ctx) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            return ctx.Request.IsHttps ? Results.Ok(new { hasUsers = await accounts.HasAnyUsersAsync() }) : Results.BadRequest();
        }).AllowAnonymous().RequireRateLimiting("auth");
        normalApi.MapGet("/volumes", async (UserManager<ApplicationUser> accounts, HttpContext ctx) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            if (!ctx.Request.IsHttps) return Results.BadRequest();
            if (await V8SigningIdentityEndpoints.ResolveCurrentAccountAsync(accounts, ctx) is null) return Results.Unauthorized();
            return Results.Ok(Array.Empty<object>());
        }).RequireAuthorization(new AuthorizeAttribute { AuthenticationSchemes = JwtBearerDefaults.AuthenticationScheme })
          .RequireRateLimiting("api");
    }
    app.MapVerifiedV8Serving(normalRead, normalWriter);
    if (mixedLegacy)
    {
        try
        {
            await app.StartAsync();
            await app.WaitForShutdownAsync();
            using var stop = new CancellationTokenSource(TimeSpan.FromMinutes(15));
            await V8MixedLegacyRuntime.StopAsync(app, normalWriter!, stop.Token);
        }
        finally { await app.DisposeAsync(); }
    }
    else
    {
        await app.RunAsync();
        if (normalWriter is not null)
        {
            using var stop = new CancellationTokenSource(TimeSpan.FromMinutes(15));
            await normalWriter.CloseAfterHostStoppedAsync(stop.Token);
        }
    }
    return;
}
if (pairedOwner is not null)
{
    app.UseRouting();
    app.UseRateLimiter();
    app.UseAuthentication();
    app.UseAuthorization();
    ApiEndpoints.MapLogin(app.MapGroup("/api/v1"));
    app.MapV8SigningIdentity(pairedOwner.DeploymentId, readOnly: true);
    app.MapV8OwnerVolumes(pairedOwner.DeploymentId, readOnly: true);
    app.MapV8NamespaceReads(pairedOwner.DeploymentId, pairedOwner.Storage, ownerOnly: true);
    app.MapV8PinnedFileReads(pairedOwner.DeploymentId, pairedOwner.Storage, ownerOnlyReadOnly: true);
    await app.RunAsync();
    return;
}
// A storage-side canonical marker must reject ordinary/legacy startup
// even if the configured DB is a stale or different empty authority.
if (!canonicalCandidate && !canonicalServing)
    await ServerVolumeCanonicalRuntimeAdmission.RequireOrdinaryStorageEmptyAsync(
        app.Services.GetRequiredService<IStorageProvider>(), CancellationToken.None);
// Only a successful standard-local admission can use its exact marked root.
// Other ordinary/canonical profiles still refuse that root and database.
if (standardWriter is null)
{
    await V8OrdinaryWriterAdmissionGuard.RequireUnmarkedStorageAsync(
        app.Services.GetRequiredService<IStorageProvider>(), CancellationToken.None);
    // Storage-side guard takes precedence over any database initialization.
    V8LocalWriterAdmission.RefuseOrdinaryDatabaseClaim(cista);
}
var catalogRouter = app.Services.GetRequiredService<E2eeCatalogDbRouter>();

if (string.IsNullOrWhiteSpace(cista.Jwt.SigningKey))
{
    var logger = app.Services.GetRequiredService<ILoggerFactory>().CreateLogger("Startup");
    logger.LogWarning("JWT 署名鍵が未設定です。ランダム鍵を生成しました。再起動で全トークンが失効します。");
}

// ---- DB 初期化 + データ移行 ----
using (var initScope = app.Services.CreateAsyncScope())
{
    var dbOpts = initScope.ServiceProvider.GetRequiredService<IOptions<CistaNasOptions>>().Value;
    var db = initScope.ServiceProvider.GetRequiredService<AppDbContext>();
    // Any PG-side V8 claim also refuses an incorrectly paired unmarked store.
    await V8OrdinaryWriterAdmissionGuard.RefusePostgreSqlClaimAsync(db, CancellationToken.None);

    // The explicit stopped command must not implicitly migrate either pair.
    // The independently prepared DB copies must already have the current schema.
    if (canonicalCandidate)
    {
        if (initScope.ServiceProvider.GetService<CloudSqliteSync>() is not null)
            throw new InvalidOperationException("Canonical stopped import requires local SQLite or PostgreSQL.");
        await ServerVolumeCanonicalOperatorCommand.RunAsync(builder.Configuration, db,
            initScope.ServiceProvider.GetRequiredService<IStorageProvider>(),
            app.Services.GetRequiredService<IServiceScopeFactory>(), CancellationToken.None);
        return;
    }

    // オブジェクトストレージ上の SQLite: 起動時にダウンロード（マイグレーションの前）
    var cloudSync = initScope.ServiceProvider.GetService<CloudSqliteSync>();
    if (cloudSync is not null && builder.Configuration["e2ee-catalog-shadow-import"] is not null)
        throw new InvalidOperationException("E2EE shadow import requires a disposable local SQLite or PostgreSQL database.");
    if (cloudSync is not null)
    {
        await cloudSync.DownloadAsync();
    }

    // SQLite の場合、DB ファイルの親ディレクトリが存在することを確認
    if (db.Database.ProviderName == "Microsoft.EntityFrameworkCore.Sqlite")
    {
        var dbPath = dbOpts.Database.ConnectionString
            ?? Path.Combine(dbOpts.DataRoot, "cista.db");
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(dbPath)) ?? dbOpts.DataRoot);
    }

    if (canonicalServing)
    {
        if (cloudSync is not null || (await db.Database.GetPendingMigrationsAsync()).Any())
            throw new InvalidOperationException("Canonical serving requires a separately prepared current-schema database.");
        canonicalStorage = initScope.ServiceProvider.GetRequiredService<IStorageProvider>();
        if (dbOpts.Storage.Provider.Equals("s3", StringComparison.OrdinalIgnoreCase))
        {
            initScope.ServiceProvider.GetRequiredService<EncryptionSettingsService>().LoadFromDiskIfExists();
            if (dbOpts.Volume.ChunkStorage != "auto")
                throw new InvalidOperationException("Persisted settings require incompatible storage for canonical S3 serving.");
        }
        var binding = await ServerVolumeCanonicalRuntimeAdmission.ReadReadyBindingAsync(db, canonicalStorage, CancellationToken.None,
            dbOpts.Storage.CanonicalAdmissionCompatibleEndpointOptIn);
        if (canonicalStorage is S3StorageProvider { SupportsCanonicalAdmission: true, SupportsImmutableCreate: false })
            app.Logger.LogInformation("CANONICAL_WRAP_COMPATIBLE_ADMISSION_PROBE_QUALIFIED V8_IMMUTABLE_DISABLED");
        var preflightJournal = initScope.ServiceProvider.GetRequiredService<JournalService>();
        foreach (string volume in await initScope.ServiceProvider.GetRequiredService<VolumeMetadataStore>().ListVolumeNamesAsync())
            if (await preflightJournal.HasPendingAsync(volume))
                throw new InvalidOperationException("Canonical serving requires a stopped pair with no pending volume journal.");
        canonicalAdmission = new ServerVolumeCanonicalRuntimeAdmission(app.Services.GetRequiredService<IServiceScopeFactory>());
        canonicalClaim = await canonicalAdmission.TryAcquireAsync(binding, canonicalStorage, CancellationToken.None)
            ?? throw new InvalidOperationException("Canonical writer admission is refused.");
        canonicalAdmitted = true;
        app.Logger.LogInformation("CANONICAL_WRAP_RUNTIME_ADMITTED");
    }
    else if (standardWriter is not null)
    {
        // Current exact schema was verified before admission. No migrations,
        // initialization or connection changes while the V8 pair is claimed.
        if (!db.Database.IsSqlite() || !Path.GetFullPath(db.Database.GetDbConnection().DataSource).Equals(
                standardWriter.DatabasePath, OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal)
            || !(await db.Database.GetAppliedMigrationsAsync()).SequenceEqual(db.Database.GetMigrations()))
            throw new InvalidOperationException("Ordinary standard V8 database differs from the admitted pair.");
        await ServerVolumePasswordWrapLifecycle.RequireOrdinaryStartupEmptyAsync(db, CancellationToken.None);
    }
    else
    {
        // Ordinary legacy initialization is unchanged; no canonical history
        // is allowed to fall back to volume.json password authority.
        var dbLogger = initScope.ServiceProvider.GetRequiredService<ILoggerFactory>().CreateLogger("DatabaseInitializer");
        await DatabaseInitializer.InitializeAsync(db, dbLogger);
        await ServerVolumePasswordWrapLifecycle.RequireOrdinaryStartupEmptyAsync(db, CancellationToken.None);
    }
    await catalogRouter.ValidateServingConfigurationAsync(CancellationToken.None);

    if (builder.Configuration["e2ee-catalog-record-rehearsal-cutover"] is { } cutoverVolume)
    {
        var rehearsal = app.Services.GetRequiredService<E2eeCatalogDbRouter>();
        if (!rehearsal.IsRehearsalTarget(cutoverVolume)
            || !Guid.TryParseExact(cista.Database.E2eeRehearsalVolumeId, "N", out var immutableId)
            || !Guid.TryParseExact(builder.Configuration["e2ee-catalog-cutover-epoch"], "N", out var cutoverEpoch)
            || cutoverEpoch == Guid.Empty)
            throw new InvalidOperationException("Recording a cutover requires the isolated rehearsal volume and an explicit cutover epoch.");
        if (!long.TryParse(builder.Configuration["e2ee-catalog-cutover-baseline-revision"], out long baselineRevision)
            || builder.Configuration["e2ee-catalog-cutover-baseline-sha256"] is not string baselineSha)
            throw new InvalidOperationException("The verified legacy baseline revision and SHA-256 must be pinned.");
        var cutoverStorage = initScope.ServiceProvider.GetRequiredService<IStorageProvider>();
        var cutoverChunks = initScope.ServiceProvider.GetRequiredService<IChunkStore>();
        var verified = await E2eeCatalogDbRestoreVerifier.VerifyAsync(db, cutoverStorage, cutoverChunks,
            cutoverVolume, immutableId, cutoverStorage.RecoveryIdentity);
        if (verified.CatalogRevision != baselineRevision)
            throw new InvalidOperationException("The DB baseline revision differs from the cutover plan.");
        var witness = await E2eeCatalogDbCutover.RecordPreparedAsync(db, cutoverStorage, cutoverVolume,
            immutableId, cutoverEpoch, baselineRevision, baselineSha);
        app.Logger.LogInformation("E2EE rehearsal authority recorded at revision {Revision}, epoch {Epoch}.",
            witness.BaselineRevision, witness.Epoch);
        return;
    }

    if (builder.Configuration["e2ee-catalog-rehearse-recovery-epoch"] is { } recoveringVolume)
    {
        var rehearsal = app.Services.GetRequiredService<E2eeCatalogDbRouter>();
        if (!rehearsal.IsRehearsalTarget(recoveringVolume)
            || !Guid.TryParseExact(cista.Database.E2eeRehearsalVolumeId, "N", out var immutableId)
            || !Guid.TryParseExact(builder.Configuration["e2ee-catalog-recovery-previous-epoch"], "N", out var previousEpoch)
            || !Guid.TryParseExact(builder.Configuration["e2ee-catalog-recovery-new-epoch"], "N", out var nextEpoch)
            || !long.TryParse(builder.Configuration["e2ee-catalog-recovery-revision"], out long restoredRevision))
            throw new InvalidOperationException("Rehearsal recovery requires the isolated volume and exact recovery epoch plan.");
        var recoveryStorage = initScope.ServiceProvider.GetRequiredService<IStorageProvider>();
        var recoveryChunks = initScope.ServiceProvider.GetRequiredService<IChunkStore>();
        string sourceIdentity = builder.Configuration["e2ee-catalog-restore-source-identity"] ?? recoveryStorage.RecoveryIdentity;
        var verified = await E2eeCatalogDbRestoreVerifier.VerifyAsync(db, recoveryStorage, recoveryChunks,
            recoveringVolume, immutableId, sourceIdentity);
        if (verified.CatalogRevision != restoredRevision)
            throw new InvalidOperationException("The verified restore revision differs from the recovery plan.");
        var witness = string.Equals(sourceIdentity, recoveryStorage.RecoveryIdentity, StringComparison.Ordinal)
            ? await E2eeCatalogDbCutover.RotateRecoveryEpochAsync(db, recoveryStorage, recoveringVolume,
                immutableId, previousEpoch, nextEpoch, restoredRevision)
            : await E2eeCatalogDbCutover.BindRestoredCopyAsync(db, recoveryStorage, recoveringVolume,
                immutableId, sourceIdentity, previousEpoch, nextEpoch, restoredRevision);
        app.Logger.LogInformation("E2EE rehearsal recovery epoch recorded at revision {Revision}, epoch {Epoch}.",
            witness.BaselineRevision, witness.Epoch);
        return;
    }

    if (builder.Configuration["e2ee-catalog-verify-db-restore"] is { } restoredVolume)
    {
        var rehearsal = app.Services.GetRequiredService<E2eeCatalogDbRouter>();
        if (!rehearsal.IsRehearsalTarget(restoredVolume)
            || !Guid.TryParseExact(cista.Database.E2eeRehearsalVolumeId, "N", out var expectedVolumeId))
            throw new InvalidOperationException("DB restore verification requires the explicitly configured isolated rehearsal volume.");
        string sourceIdentity = builder.Configuration["e2ee-catalog-restore-source-identity"]
            ?? throw new InvalidOperationException("The backup source storage identity is required.");
        var restoreStorage = initScope.ServiceProvider.GetRequiredService<IStorageProvider>();
        var restoreChunks = initScope.ServiceProvider.GetRequiredService<IChunkStore>();
        var result = await E2eeCatalogDbRestoreVerifier.VerifyAsync(db, restoreStorage, restoreChunks,
            restoredVolume, expectedVolumeId, sourceIdentity);
        app.Logger.LogInformation("E2EE database restore verified at catalog revision {Revision}: {Files} files, {Chunks} ciphertext chunks.",
            result.CatalogRevision, result.Files, result.Chunks);
        return;
    }

    // Explicit maintenance command: never selects the shadow database for serving files.
    if (builder.Configuration["e2ee-catalog-shadow-import"] is { } shadowVolume)
    {
        var importStorage = initScope.ServiceProvider.GetRequiredService<IStorageProvider>();
        var verifyChunks = builder.Configuration.GetValue<bool>("e2ee-catalog-shadow-verify-objects")
            ? initScope.ServiceProvider.GetRequiredService<IChunkStore>() : null;
        var result = await E2eeCatalogShadowImport.RunAsync(db, importStorage, shadowVolume, verifyChunks);
        app.Logger.LogInformation("E2EE catalog shadow import: {Entries} entries, {Chunks} chunks, already present: {AlreadyImported}. JSON remains authoritative.",
            result.Entries, result.Chunks, result.AlreadyImported);
        return;
    }

    // The restore command also uses Data Protection. Wait until the DB and
    // legacy key import are ready before resolving the V7 key store.
    app.Services.GetRequiredService<DatabaseDataProtectionRepository>()
        .ImportLegacyKeys(dbOpts.Database.LegacyDataProtectionKeysPath);

    // An explicit external restore ID prevents an old completion marker from authorizing a restored snapshot.
    if (builder.Configuration.GetValue<bool>("v7-restore-keys"))
    {
        if (!Guid.TryParse(cista.V7.RestoreId, out var id) || id == Guid.Empty)
            throw new InvalidOperationException("CistaNas:V7:RestoreId に新しい復元 GUID を指定してください。");
        await app.Services.GetRequiredService<CistaNAS.Web.Crypto.V7.V7GroupTransportKeyStore>()
            .RotateRestoredKeysAsync(id, app.Logger);
        return;
    }
    if (cista.V7.Enabled)
        await app.Services.GetRequiredService<CistaNAS.Web.Crypto.V7.V7GroupTransportKeyStore>()
            .RequireRestoreCompleteAsync(cista.V7.RestoreId);

    // users.json / groups.json → DB 移行
    var storage = initScope.ServiceProvider.GetRequiredService<IStorageProvider>();
    var logger = initScope.ServiceProvider.GetRequiredService<ILoggerFactory>().CreateLogger("DataMigration");
    if (!canonicalServing)
        await DataMigrationService.MigrateIfNeededAsync(storage, db, logger);

    // 暗号化設定（VolumeOptions / AuthOptions）を DataRoot/cista-settings.json から読み込み
    // 旧: Pages/Settings.razor が appsettings.json を直接書き換えていた
    // 新: 専用ファイルで永続化、起動時に自動ロード (H-6)
    var settingsSvc = initScope.ServiceProvider.GetRequiredService<EncryptionSettingsService>();
    settingsSvc.LoadFromDiskIfExists();
    if (canonicalServing && dbOpts.Storage.Provider.Equals("s3", StringComparison.OrdinalIgnoreCase)
        && dbOpts.Volume.ChunkStorage != "auto")
        throw new InvalidOperationException("Persisted settings require incompatible storage for canonical S3 serving.");

    // ジャーナル復旧: 前回クラッシュで未コミットになったエントリを警告ログ出力
    var journalService = initScope.ServiceProvider.GetRequiredService<JournalService>();
    var journalLogger = initScope.ServiceProvider.GetRequiredService<ILoggerFactory>().CreateLogger("JournalRecovery");
    try
    {
        var metaStore = initScope.ServiceProvider.GetRequiredService<VolumeMetadataStore>();
        var volumeNames = await metaStore.ListVolumeNamesAsync();
        foreach (var volName in volumeNames)
        {
            if (await journalService.HasPendingAsync(volName))
            {
                if (canonicalServing)
                    throw new InvalidOperationException("Canonical serving requires a stopped pair with no pending volume journal.");
                var pending = await journalService.RecoverAsync(volName);
                journalLogger.LogWarning(
                    "ボリューム '{Volume}' に未コミットジャーナル {Count} 件を検出。前回クラッシュの可能性があります。",
                    volName, pending.Count);
                // 実際の修復（カタログ修復＋ジャーナルクリア）は、ボリュームの
                // MountAsync / MountE2eeAsync 時に RecoverMountedVolumeAsync 経由で行われる。
                // ここではクラッシュの痕跡を警告ログに出力するのみ。
            }
        }
    }
    catch (Amazon.S3.Model.NoSuchBucketException ex)
    {
        // Startup already lists the configured bucket above. A missing bucket
        // is a configuration failure, not a recoverable journal error.
        throw new InvalidOperationException(
            "The configured S3 bucket does not exist. Create it or correct CistaNas:Storage:BucketOrContainer before starting CistaNAS.",
            ex);
    }
    catch (Exception ex)
    {
        if (canonicalServing)
            throw new InvalidOperationException("Canonical serving journal readiness failed; preserve the admitted pair for stopped recovery.", ex);
        journalLogger.LogError(ex, "ジャーナル復旧に失敗しました。");
    }
}

// Every ordinary HTTP request (including auth, files, WebDAV, and
// streaming) holds an in-process lease until its handler returns.
var ordinaryRequests = canonicalRequests ?? standardWriter?.Drain;
if (ordinaryRequests is not null)
{
    app.Lifetime.ApplicationStopping.Register(ordinaryRequests.StopAccepting);
    app.Use(async (context, next) =>
    {
        using var lease = ordinaryRequests.TryEnter();
        if (lease is null) { context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable; return; }
        await next();
    });
}

// ---- CloudSqliteSync のシャットダウン処理は IHostedService.StopAsync で実行 ----
// （旧実装の .Wait() はデッドロックリスクがあったため IHostedService に移行）

if (app.Environment.IsDevelopment())
{
    // 開発時のみ DetailedErrors（PROPFIND の 207 等のデバッグ用）
}
else
{
    // An API error must not be re-executed against the browser error page with the
    // original HTTP method. A failing POST can otherwise appear to be a 405.
    app.UseWhen(context => context.Request.Path.StartsWithSegments("/api"), api =>
        api.UseExceptionHandler(new ExceptionHandlerOptions
        {
            CreateScopeForErrors = true,
            ExceptionHandler = context =>
                Results.Problem(statusCode: StatusCodes.Status500InternalServerError).ExecuteAsync(context)
        }));
    app.UseWhen(context => !context.Request.Path.StartsWithSegments("/api"), browser =>
        browser.UseExceptionHandler("/Error", createScopeForErrors: true));
    if (schemeMode != "http")
        app.UseHsts();
}

// リバースプロキシ（nginx / Caddy / Traefik）背後で正しい IP とスキームを取得
// X-Forwarded-For / X-Forwarded-Proto ヘッダーを信用する
app.UseForwardedHeaders();
if (standardWriter is not null)
{
    // Standard-local V8 requires the ordinary real TLS connection, not an
    // asserted forwarded scheme or unrelated host. Keep V7 routes separate.
    app.Use(async (ctx, next) =>
    {
        if (ctx.Request.Path.StartsWithSegments("/api/v8")
            && (!ctx.Request.IsHttps || ctx.Features.Get<Microsoft.AspNetCore.Http.Features.ITlsConnectionFeature>() is null
                || !standardWriter.HostAllowed(ctx.Request.Host.Host)))
        { ctx.Response.StatusCode = StatusCodes.Status404NotFound; return; }
        await next(ctx);
    });
}

// レスポンス圧縮（WASM アセットの brotli/gzip 配信）
app.UseResponseCompression();

// https-redirect: アプリ自身がHTTP→HTTPSへリダイレクト。
// proxy: Cloudflare等の前段が外部HTTPSを強制し、アプリはorigin HTTPを受け付ける。
// http: 閉域/開発用途としてHTTPを許可。
if (!app.Environment.IsDevelopment() && schemeMode == "https-redirect")
    app.UseHttpsRedirection();

// ---- セキュリティヘッダー ----
app.UseCistaBrowserSecurityHeaders();

app.UseCors();
app.UseRateLimiter();
app.UseAuthentication();
app.Use(async (context, next) =>
{
    if (context.Request.Path.StartsWithSegments("/api/v1/v3")
        || context.Request.Path.StartsWithSegments("/api/v1/v4")
        || context.Request.Path.StartsWithSegments("/api/v5")
        || context.Request.Path.StartsWithSegments("/api/v6"))
    {
        context.Response.StatusCode = StatusCodes.Status410Gone;
        await context.Response.WriteAsJsonAsync(new { code = "v7_client_required" });
        return;
    }
    // The reserved prefix is public. Never look up a volume or disclose its existence here.
    if (context.User.Identity?.IsAuthenticated == true
        && (context.Request.Path.StartsWithSegments("/api/v1/e2ee")
            || context.Request.Path.StartsWithSegments("/api/v1/files")
            || context.Request.Path.StartsWithSegments("/api/v1/volumes")
            || context.Request.Path.StartsWithSegments("/api/v1/stream"))
        && context.Request.RouteValues["volumeName"] is string name
        && name.StartsWith(CistaNAS.Web.Volume.VolumeHeader.GroupPrefix, StringComparison.Ordinal))
    {
        context.Response.StatusCode = StatusCodes.Status410Gone;
        await context.Response.WriteAsJsonAsync(new { error = "グループボリュームには v7 対応クライアントが必要です。", code = "v7_client_required" });
        return;
    }
    await next();
});
if (standardWriter is not null) V8MixedLegacyRuntime.UseLegacyGuards(app);
app.UseAuthorization();

app.UseStaticFiles(new StaticFileOptions
{
    ServeUnknownFileTypes = true,
    DefaultContentType = "application/octet-stream",
});

// ---- WASM SPA フォールバック ----
// API・WebDAVリクエスト以外を index.html にフォールバック
app.MapFallbackToFile("index.html");

// ---- /api/v1 : REST API ----
var api = app.MapGroup("/api/v1");
app.MapCistaNasApi(api);

// ---- /api/v7 : グループ通信API（v1とは独立した暗号形式） ----

app.MapGroup("/api").MapV7Api();

// An already-admitted standard local writer uses the ordinary host and
// maps verified signed owner/file and existing-volume control operations.
// An unbound legacy host below still exposes only explicitly enabled
// standalone controls; it never acquires a writer claim from route flags.
var v8WriterDrain = app.Services.GetRequiredService<V8SequentialWriterDrain>();
if (standardWriter is not null)
{
    app.MapStandardLocalV8Serving(standardWriter);
    app.MapFallback("/api/v8/{**path}", ctx => { ctx.Response.StatusCode = StatusCodes.Status404NotFound; return Task.CompletedTask; });
}
else
{
    if (cista.V8.EnrollmentEnabled)
        app.MapV8SigningIdentity(cista.V8.DeploymentId, writerDrain: v8WriterDrain);
    if (cista.V8.ReceiverSlotManagementEnabled)
        app.MapV8ReceiverSlots(cista.V8.DeploymentId, v8WriterDrain);
    app.MapConfiguredV8PasswordVault(cista.V8, v8WriterDrain);
}

// ---- /dav : WebDAV ----
var dav = app.MapGroup("/dav/{volumeName}")
    .RequireAuthorization("AnyAuth")
    .RequireRateLimiting("webdav");

dav.MapMethods("", ["OPTIONS"], (WebDavHandler h, HttpContext ctx) => h.OptionsAsync(ctx));
dav.MapMethods("{*path}", ["PROPFIND"],
    (string volumeName, string path, HttpContext ctx, WebDavHandler h) =>
        h.PropFindAsync(volumeName, path, ctx.Request.Headers["Depth"].FirstOrDefault(), ctx));
dav.MapGet("{*path}", async (string volumeName, string path, HttpContext ctx, WebDavHandler h) =>
    await h.Get(volumeName, path, ctx));
dav.MapMethods("{*path}", ["PUT"],
    (string volumeName, string path, HttpContext ctx, WebDavHandler h) =>
        h.Put(volumeName, path, ctx.Request));
dav.MapDelete("{*path}", (string volumeName, string path, HttpContext ctx, WebDavHandler h) =>
    h.Delete(volumeName, path, ctx));
dav.MapMethods("{*path}", ["MKCOL"],
    async (string volumeName, string path, HttpContext ctx, WebDavHandler h) =>
        await h.MkCol(volumeName, path, ctx));

app.MapDefaultEndpoints();

if (standardWriter is not null)
{
    try
    {
        await app.StartAsync();
        await app.WaitForShutdownAsync();
        using var stop = new CancellationTokenSource(TimeSpan.FromMinutes(15));
        await standardWriter.StopAfterHostAsync(app, stop.Token);
    }
    finally { await app.DisposeAsync(); }
}
else if (!canonicalServing)
{
    app.Run();
}
else
{
    // An incomplete startup/stop (including a forced host timeout or a
    // lost acknowledgement) must never auto-clear either durable claim.
    try
    {
        await app.StartAsync();
        await app.WaitForShutdownAsync();
        using var drainDeadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var ct = drainDeadline.Token;
        await canonicalRequests!.StopAndDrainAsync(ct);
        await v8WriterDrain.StopAndDrainAsync(ct);
        foreach (var background in app.Services.GetServices<IHostedService>().OfType<BackgroundService>())
        {
            if (background.ExecuteTask is not { } task) continue;
            if (!task.IsCompleted)
            {
                try { await task.WaitAsync(ct); }
                catch (OperationCanceledException) when (task.IsCanceled && !ct.IsCancellationRequested) { }
            }
            if (!task.IsCompleted || task.IsFaulted)
                throw new InvalidOperationException("A canonical hosted writer has not stopped cleanly.");
        }
        await app.Services.GetRequiredService<VolumeService>().DisposeAsync().AsTask().WaitAsync(ct);
        if (!await canonicalAdmission!.ReleaseAsync(canonicalClaim!, canonicalStorage!, writersDrained: true, ct))
            throw new InvalidOperationException("Canonical stopped writer release is incomplete; preserve the pair for recovery.");
        app.Logger.LogInformation("CANONICAL_WRAP_RUNTIME_DRAIN_RELEASE");
    }
    finally
    {
        await app.DisposeAsync();
    }
}
