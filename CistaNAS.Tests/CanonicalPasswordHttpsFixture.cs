using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using CistaNAS.Web.Api;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Models;
using CistaNAS.Web.Services;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using Xunit;

namespace CistaNAS.Tests;

/// <summary>Real Kestrel TLS using the ordinary login and change-password
/// route handlers. Only the generated fixture provider uses canonical qualification.
/// No system trust changes and no production configuration activation.</summary>
internal static class CanonicalPasswordHttpsFixture
{
    internal static async Task ExerciseAsync(IServiceProvider product, string user,
        string oldPassword, string newPassword, Func<Task> removeLegacyBlocker)
    {
        using var caKey = RSA.Create(2048);
        var caRequest = new CertificateRequest("CN=CistaNAS isolated canonical QA CA", caKey,
            HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        caRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        using var ca = caRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(2));
        using var leafKey = RSA.Create(2048);
        var leafRequest = new CertificateRequest("CN=127.0.0.1", leafKey,
            HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddIpAddress(IPAddress.Loopback);
        leafRequest.CertificateExtensions.Add(san.Build());
        leafRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        leafRequest.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
        var eku = new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") };
        leafRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(eku, false));
        using var unsignedLeaf = leafRequest.Create(ca, DateTimeOffset.UtcNow.AddMinutes(-2),
            DateTimeOffset.UtcNow.AddHours(1), RandomNumberGenerator.GetBytes(16));
        using var generatedLeaf = unsignedLeaf.CopyWithPrivateKey(leafKey);
        // Windows Schannel performs the TLS handshake outside this process
        // and cannot use a purely in-memory RSA private key. Import only the
        // disposable test identity with a temporary user key handle; never
        // install the CA or change OS trust. Dispose removes the temporary key.
        string pfxPassword = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
        byte[] pfx = generatedLeaf.Export(X509ContentType.Pfx, pfxPassword);
        X509Certificate2 loaded;
        try
        {
            loaded = X509CertificateLoader.LoadPkcs12(pfx, pfxPassword,
                OperatingSystem.IsWindows() ? X509KeyStorageFlags.UserKeySet : X509KeyStorageFlags.EphemeralKeySet);
        }
        finally { CryptographicOperations.ZeroMemory(pfx); }
        using var leaf = loaded;

        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.Logging.AddSimpleConsole();
        builder.Logging.AddFilter("Microsoft.AspNetCore.Http.RequestDelegateFactory", LogLevel.Debug);
        builder.Logging.AddFilter("Microsoft.AspNetCore.Server.Kestrel.Https", LogLevel.Debug);
        builder.Configuration["AllowedHosts"] = "127.0.0.1";
        builder.WebHost.ConfigureKestrel(k => k.Listen(IPAddress.Loopback, 0, o => o.UseHttps(leaf)));
        builder.Services.AddScoped(_ => new Bridge(product.CreateAsyncScope()));
        builder.Services.AddScoped(sp => sp.GetRequiredService<Bridge>().Services.GetRequiredService<AuthService>());
        var jwt = product.GetRequiredService<IOptions<CistaNasOptions>>().Value.Jwt;
        byte[] signingKey = product.GetRequiredService<JwtSigningKey>().Value;
        builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer(options =>
        {
            options.TokenValidationParameters = new TokenValidationParameters
            {
                ValidateIssuer = true, ValidIssuer = jwt.Issuer,
                ValidateAudience = true, ValidAudience = jwt.Audience,
                ValidateIssuerSigningKey = true, IssuerSigningKey = new SymmetricSecurityKey(signingKey),
                ValidateLifetime = true, ValidAlgorithms = [SecurityAlgorithms.HmacSha256],
                ClockSkew = TimeSpan.FromSeconds(30)
            };
            // Match the stock no-cache security-stamp check, against the same
            // actual Identity DB scope as this HTTP request.
            options.Events = new JwtBearerEvents
            {
                OnTokenValidated = async ctx =>
                {
                    string? username = ctx.Principal?.Identity?.Name;
                    string? stamp = ctx.Principal?.FindFirst("secst")?.Value;
                    if (string.IsNullOrEmpty(username) || string.IsNullOrEmpty(stamp))
                    { ctx.Fail("Missing credential identity"); return; }
                    var accounts = ctx.HttpContext.RequestServices.GetRequiredService<Bridge>().Services
                        .GetRequiredService<UserManager<ApplicationUser>>();
                    var account = await accounts.FindByNameAsync(username);
                    if (account is null || !string.Equals(account.SecurityStamp, stamp, StringComparison.Ordinal))
                        ctx.Fail("Credential generation changed");
                }
            };
        });
        builder.Services.AddAuthorization();
        builder.Services.AddRateLimiter(options => options.AddFixedWindowLimiter("auth", limiter =>
        {
            limiter.PermitLimit = 20; limiter.Window = TimeSpan.FromMinutes(1); limiter.QueueLimit = 0;
        }));

        await using var app = builder.Build();
        app.UseRateLimiter();
        app.UseAuthentication();
        app.UseAuthorization();
        var api = app.MapGroup("/api/v1");
        ApiEndpoints.MapLogin(api);
        ApiEndpoints.MapChangePassword(api);
        using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        await app.StartAsync(deadline.Token);
        try
        {
            var origin = new Uri(app.Urls.Single());
            Assert.Equal("https", origin.Scheme);
            Assert.Equal("127.0.0.1", origin.Host);
            var policy = new X509ChainPolicy
            {
                TrustMode = X509ChainTrustMode.CustomRootTrust,
                RevocationMode = X509RevocationMode.NoCheck,
                VerificationFlags = X509VerificationFlags.NoFlag
            };
            policy.CustomTrustStore.Add(ca);
            using var handler = new SocketsHttpHandler { UseProxy = false };
            handler.SslOptions.CertificateChainPolicy = policy;
            using var client = new HttpClient(handler) { BaseAddress = origin };

            string token = await LoginAsync(oldPassword, HttpStatusCode.OK) ?? throw new IOException("No old login token");
            Assert.Equal(HttpStatusCode.BadRequest, await ChangeAsync(token, oldPassword, newPassword));
            Assert.NotNull(await LoginAsync(oldPassword, HttpStatusCode.OK));
            Assert.Null(await LoginAsync(newPassword, HttpStatusCode.Unauthorized));
            await removeLegacyBlocker();
            Assert.Equal(HttpStatusCode.OK, await ChangeAsync(token, oldPassword, newPassword));
            // An invalid old token cannot reach the password-changing service.
            Assert.Equal(HttpStatusCode.Unauthorized, await ChangeAsync(token, "invalid-fixture", newPassword));
            Assert.Null(await LoginAsync(oldPassword, HttpStatusCode.Unauthorized));
            Assert.NotNull(await LoginAsync(newPassword, HttpStatusCode.OK));
            Console.WriteLine("CANONICAL_WRAP_REAL_HTTPS_ACCOUNT LEGACY_MIX=400 COMMIT=200 OLD_JWT=401 OLD_LOGIN=401 NEW_LOGIN=200");

            // This account has no remaining server password wraps after
            // revocation. Its account-only password change must remain usable.
            const string guest = "canonical-guest", guestOld = "fixture-guest9!", guestNew = "fixture-guest-new9!";
            string guestToken = await LoginAsync(guestOld, HttpStatusCode.OK, guest)
                ?? throw new IOException("No guest login token");
            Assert.Equal(HttpStatusCode.OK, await ChangeAsync(guestToken, guestOld, guestNew));
            Assert.Equal(HttpStatusCode.Unauthorized, await ChangeAsync(guestToken, guestNew, guestOld));
            Assert.Null(await LoginAsync(guestOld, HttpStatusCode.Unauthorized, guest));
            Assert.NotNull(await LoginAsync(guestNew, HttpStatusCode.OK, guest));
            Console.WriteLine("CANONICAL_WRAP_HTTPS_ZERO_MEMBERSHIP COMMIT=200 OLD_JWT=401 OLD_LOGIN=401 NEW_LOGIN=200");

            async Task<string?> LoginAsync(string password, HttpStatusCode expected, string? username = null)
            {
                using var body = new StringContent(JsonSerializer.Serialize(new { username = username ?? user, password }),
                    Encoding.UTF8, "application/json");
                using var response = await client.PostAsync("/api/v1/auth/login", body, deadline.Token);
                if (response.StatusCode != expected)
                {
                    string diagnostic = await response.Content.ReadAsStringAsync(deadline.Token);
                    // Only generated fixture requests are sent to this listener.
                    Console.WriteLine($"CANONICAL_FIXTURE_LOGIN_STATUS {(int)response.StatusCode} TYPE={response.Content.Headers.ContentType} BODY={diagnostic[..Math.Min(500, diagnostic.Length)]}");
                }
                Assert.Equal(expected, response.StatusCode);
                if (expected != HttpStatusCode.OK) return null;
                return (await response.Content.ReadFromJsonAsync<LoginResponse>(cancellationToken: deadline.Token))?.AccessToken;
            }
            async Task<HttpStatusCode> ChangeAsync(string token, string old, string next)
            {
                using var request = new HttpRequestMessage(HttpMethod.Post, "/api/v1/auth/change-password")
                {
                    Content = new StringContent(JsonSerializer.Serialize(new { oldPassword = old, newPassword = next }),
                        Encoding.UTF8, "application/json")
                };
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
                using var response = await client.SendAsync(request, deadline.Token);
                return response.StatusCode;
            }
        }
        finally { await app.StopAsync(); }
    }

    private sealed class Bridge(AsyncServiceScope scope) : IAsyncDisposable
    {
        internal IServiceProvider Services => scope.ServiceProvider;
        public ValueTask DisposeAsync() => scope.DisposeAsync();
    }
}
