using CistaNAS.Web.Configuration;
using CistaNAS.Web.Services;
using CistaNAS.Web.Models;
using Microsoft.AspNetCore.Http;
using Microsoft.Data.Sqlite;
using Org.BouncyCastle.Crypto.Parameters;
using System.Globalization;
using System.Text.Json;
using CistaNAS.Shared.Crypto;
using CistaNAS.Web.Storage;
using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.Security;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading.RateLimiting;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Api;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;

namespace CistaNAS.Tests;

public sealed partial class V8OwnerVolumeEndpointTests
{
#if !CISTANAS_ANDROID_RECIPIENT_HOST
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task RealHttpsConfiguredVaultSyncAndLocalUnlockAcrossLogins(bool featureEnabled) =>
        VerifyConfiguredVaultAsync(featureEnabled, nativeDesktop: false);

    [V8VaultNativeDesktopFact]
    public Task NativeWindowsVaultSynchronizesWithMobileCoreOverHttps() =>
        VerifyConfiguredVaultAsync(featureEnabled: true, nativeDesktop: true);

    [V8VaultNativeDesktopFact]
    public Task NativeWindowsReceiverQrAndVaultAcrossLogins() =>
        VerifyConfiguredVaultAsync(featureEnabled: true, nativeDesktop: false, nativeReceiverControls: true);

    private async Task VerifyConfiguredVaultAsync(bool featureEnabled, bool nativeDesktop, bool nativeReceiverControls = false)
    {
        using var cert = CreateLocalCertificate();
        var root = Directory.CreateTempSubdirectory("cista-v8-vault-consent-");
        string path = Path.Combine(root.FullName, "catalog.sqlite");
        Guid deployment = Guid.NewGuid();
        byte[] tokenBytes = RandomNumberGenerator.GetBytes(32);
        const string issuer = "vault-consent-fixture";
        const string audience = "vault-consent-fixture-client";
        const string password = "Synthetic-vault-Password-8!";
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { Args = [] });
        builder.Configuration["AllowedHosts"] = "127.0.0.1";
        builder.WebHost.ConfigureKestrel(o => o.Listen(IPAddress.Loopback, 0, l => l.UseHttps(cert)));
        var options = new CistaNasOptions
        {
            DataRoot = root.FullName,
            Database = new DatabaseOptions { Provider = "sqlite", ConnectionString = path },
        };
        Assert.False(options.V8.PasswordVaultEnabled);
        options.V8.PasswordVaultEnabled = featureEnabled;
        // The enabled fixture exercises the same combination of optional services as the
        // product slot wizard. Use product DI rather than wiring just the routes.
        options.V8.EnrollmentEnabled = featureEnabled;
        options.V8.ReceiverSlotManagementEnabled = featureEnabled;
        options.V8.DeploymentId = deployment;
        options.Jwt.Issuer = issuer;
        options.Jwt.Audience = audience;
        options.Jwt.AccessTokenMinutes = 5;
        builder.Services.AddSingleton(Microsoft.Extensions.Options.Options.Create(options));
        builder.Services.AddSingleton(new JwtSigningKey(tokenBytes));
        builder.Services.AddCistaNasServices(options);
        builder.Services.ConfigureDbContext<AppDbContext>(o => o.UseSqlite(
            new SqliteConnectionStringBuilder { DataSource = path, Pooling = false }.ToString(),
            sqlite => sqlite.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite")));
        builder.Services.AddDataProtection().UseEphemeralDataProtectionProvider();
        builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer(o =>
        {
            o.TokenValidationParameters = new TokenValidationParameters
            {
                ValidIssuer = issuer, ValidAudience = audience, IssuerSigningKey = new SymmetricSecurityKey(tokenBytes),
                ValidateIssuer = true, ValidateAudience = true, ValidateIssuerSigningKey = true,
                ValidateLifetime = true, NameClaimType = ClaimTypes.Name,
            };
        });
        builder.Services.AddAuthorization();
        builder.Services.AddRateLimiter(o =>
        {
            o.AddPolicy("api", _ => RateLimitPartition.GetNoLimiter("fixture"));
            o.AddPolicy("auth", _ => RateLimitPartition.GetNoLimiter("fixture-auth"));
        });
        await using var app = builder.Build();
        app.UseRouting();
        app.UseAuthentication();
        app.UseAuthorization();
        app.UseRateLimiter();
        app.MapCistaNasApi(app.MapGroup("/api/v1"));
        app.MapConfiguredV8PasswordVault(options.V8);
        if (featureEnabled)
        {
            app.MapV8SigningIdentity(deployment);
            app.MapV8ReceiverSlots(deployment);
        }
        try
        {
            string ownerId, otherId;
            await using (var setup = app.Services.CreateAsyncScope())
            {
                await setup.ServiceProvider.GetRequiredService<AppDbContext>().Database.MigrateAsync();
                var users = setup.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
                var owner = new ApplicationUser { UserName = "vault-owner-fixture" };
                var other = new ApplicationUser { UserName = "vault-other-fixture" };
                Assert.True((await users.CreateAsync(owner, password)).Succeeded);
                Assert.True((await users.CreateAsync(other, password)).Succeeded);
                (ownerId, otherId) = (owner.Id, other.Id);
            }
            await app.StartAsync();
            var origin = new Uri(Assert.Single(app.Services.GetRequiredService<IServer>().Features
                .Get<IServerAddressesFeature>()!.Addresses));
            HttpClientHandler TrustedHandler() => new()
            {
                AllowAutoRedirect = false, UseCookies = false, UseProxy = false,
                ServerCertificateCustomValidationCallback = (_, peer, _, errors) =>
                    peer is not null && (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) == SslPolicyErrors.None
                    && CryptographicOperations.FixedTimeEquals(
                        peer.GetCertHash(HashAlgorithmName.SHA256), cert.GetCertHash(HashAlgorithmName.SHA256)),
            };
            HttpClient Open(string? bearer = null)
            {
                var client = new HttpClient(TrustedHandler()) { BaseAddress = origin, Timeout = TimeSpan.FromSeconds(20) };
                if (bearer is not null) client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
                return client;
            }
            using var anonymous = Open();
            async Task<string> Login(string username)
            {
                using var response = await anonymous.PostAsJsonAsync("/api/v1/auth/login", new LoginRequest(username, password));
                response.EnsureSuccessStatusCode();
                return Assert.IsType<LoginResponse>(await response.Content.ReadFromJsonAsync<LoginResponse>()).AccessToken;
            }
            const string route = V8PasswordVaultConsentEndpoints.Path;
            async Task<V8PasswordVaultConsentEndpoints.ConsentResponse> Read(HttpClient client)
            {
                using var response = await client.GetAsync(route);
                Assert.Equal(HttpStatusCode.OK, response.StatusCode);
                Assert.True(response.Headers.CacheControl?.NoStore);
                return Assert.IsType<V8PasswordVaultConsentEndpoints.ConsentResponse>(
                    await response.Content.ReadFromJsonAsync<V8PasswordVaultConsentEndpoints.ConsentResponse>());
            }
            async Task<HttpStatusCode> Write(HttpClient client, long revision, bool enabled)
            {
                using var response = await client.PutAsJsonAsync(route, new { expectedRevision = revision, enabled });
                Assert.True(response.Headers.CacheControl?.NoStore);
                return response.StatusCode;
            }
            if (nativeDesktop)
            {
                string desktopToken = await Login("vault-owner-fixture");
                string mobileToken = await Login("vault-owner-fixture");
                string desktopRelogin = await Login("vault-owner-fixture");
                Assert.Equal(3, new[] { desktopToken, mobileToken, desktopRelogin }.Distinct().Count());
                await NativeV8VaultFixtureApp.RunAsync(origin, deployment, ownerId,
                    desktopToken, mobileToken, desktopRelogin, TrustedHandler);
                using var checkedDesktop = Open(desktopRelogin);
                Assert.Equal(new V8PasswordVaultConsentEndpoints.ConsentResponse(deployment, ownerId, 2, false),
                    await Read(checkedDesktop));
                using var independent = Open(await Login("vault-other-fixture"));
                Assert.Equal(new V8PasswordVaultConsentEndpoints.ConsentResponse(deployment, otherId, 0, false), await Read(independent));
                return;
            }
            if (!featureEnabled)
            {
                using var disabledClient = Open(await Login("vault-owner-fixture"));
                using var consent = await disabledClient.GetAsync(route);
                using var envelope = await disabledClient.GetAsync(V8PasswordVaultEnvelopeEndpoints.Path + "?consentRevision=1");
                using var putConsent = await disabledClient.PutAsJsonAsync(route, new { expectedRevision = 0, enabled = true });
                Assert.Equal(HttpStatusCode.NotFound, consent.StatusCode);
                Assert.Equal(HttpStatusCode.NotFound, envelope.StatusCode);
                Assert.Equal(HttpStatusCode.NotFound, putConsent.StatusCode);
                return;
            }

            using var unauthenticated = await anonymous.GetAsync(route);
            Assert.Equal(HttpStatusCode.Unauthorized, unauthenticated.StatusCode);
            string firstToken = await Login("vault-owner-fixture"), secondToken = await Login("vault-owner-fixture");
            Assert.NotEqual(firstToken, secondToken);
            using var first = Open(firstToken);
            using var second = Open(secondToken);
            using var otherClient = Open(await Login("vault-other-fixture"));
            using var firstWire = new CistaNasV8SigningIdentityClient(origin, firstToken, TrustedHandler());
            using var secondWire = new CistaNasV8SigningIdentityClient(origin, secondToken, TrustedHandler());
            var initial = Assert.IsType<V8VaultConsentSnapshot>(await firstWire.GetVaultConsentAsync(deployment, ownerId));
            Assert.False(initial.Enabled);
            Assert.Equal(0, initial.Revision);
            await Assert.ThrowsAsync<ArgumentException>(() => secondWire.PutVaultConsentAsync(initial, true));
            await Assert.ThrowsAsync<InvalidDataException>(() => firstWire.GetVaultConsentAsync(deployment, otherId));
            Assert.Equal(new V8PasswordVaultConsentEndpoints.ConsentResponse(deployment, ownerId, 0, false), await Read(first));
            Assert.Equal(new V8PasswordVaultConsentEndpoints.ConsentResponse(deployment, otherId, 0, false), await Read(otherClient));
            using var foreignBody = await first.PutAsJsonAsync(route, new { expectedRevision = 0, enabled = true, userId = otherId });
            Assert.Equal(HttpStatusCode.BadRequest, foreignBody.StatusCode);
            using var missing = await first.PutAsJsonAsync(route, new { expectedRevision = 0 });
            Assert.Equal(HttpStatusCode.BadRequest, missing.StatusCode);
            var result = await Task.WhenAll(Write(first, 0, true), Write(second, 0, true));
            Assert.Equal(1, result.Count(x => x == HttpStatusCode.NoContent));
            Assert.Equal(1, result.Count(x => x == HttpStatusCode.Conflict));
            Assert.Equal(new V8PasswordVaultConsentEndpoints.ConsentResponse(deployment, ownerId, 1, true), await Read(second));
            var current = Assert.IsType<V8VaultConsentSnapshot>(await secondWire.GetVaultConsentAsync(deployment, ownerId));
            Assert.True(current.Enabled);
            Assert.Equal(1, current.Revision);
            var firstEnabled = Assert.IsType<V8VaultConsentSnapshot>(await firstWire.GetVaultConsentAsync(deployment, ownerId));
            Assert.Null(await secondWire.GetVaultEnvelopeAsync(current));
            await Assert.ThrowsAsync<ArgumentException>(() => secondWire.GetVaultEnvelopeAsync(firstEnabled));
            await Assert.ThrowsAsync<ArgumentException>(() => firstWire.GetVaultEnvelopeAsync(initial));
            var fixtureCiphertext = RandomNumberGenerator.GetBytes(32 * 1024); // opaque wire fixture, not a vault format
            using (var foreignScope = new HttpRequestMessage(HttpMethod.Put,
                V8PasswordVaultEnvelopeEndpoints.Path + "?consentRevision=1&expectedRevision=0"))
            {
                foreignScope.Headers.Add("X-CistaNAS-Vault-Deployment", deployment.ToString("D"));
                foreignScope.Headers.Add("X-CistaNAS-Vault-Account",
                    Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(otherId)));
                foreignScope.Content = new ByteArrayContent(fixtureCiphertext);
                foreignScope.Content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
                using var rejected = await first.SendAsync(foreignScope);
                Assert.Equal(HttpStatusCode.Conflict, rejected.StatusCode);
            }
            Assert.Null(await secondWire.GetVaultEnvelopeAsync(current));
            Assert.Equal(V8VaultEnvelopeWrite.Written, await firstWire.PutVaultEnvelopeAsync(firstEnabled, 0, fixtureCiphertext));
            var snapshot = Assert.IsType<V8VaultEnvelope>(await secondWire.GetVaultEnvelopeAsync(current));
            Assert.Equal(1, snapshot.Revision);
            Assert.Equal(fixtureCiphertext, snapshot.Bytes);
            Assert.Equal(V8VaultEnvelopeWrite.Conflict,
                await secondWire.PutVaultEnvelopeAsync(current, 0, RandomNumberGenerator.GetBytes(64)));
            using (var noForeignData = await otherClient.GetAsync(V8PasswordVaultEnvelopeEndpoints.Path + "?consentRevision=1"))
                Assert.Equal(HttpStatusCode.NotFound, noForeignData.StatusCode);
            Assert.Equal(V8VaultConsentWrite.Written, await secondWire.PutVaultConsentAsync(current, false));
            Assert.Null(await firstWire.GetVaultEnvelopeAsync(firstEnabled));
            Assert.Equal(V8VaultEnvelopeWrite.Conflict,
                await firstWire.PutVaultEnvelopeAsync(firstEnabled, 1, RandomNumberGenerator.GetBytes(64)));
            Assert.Equal(V8VaultConsentWrite.Conflict, await secondWire.PutVaultConsentAsync(current, true));
            Assert.Equal(HttpStatusCode.Conflict, await Write(second, 1, true));
            Assert.Equal(new V8PasswordVaultConsentEndpoints.ConsentResponse(deployment, ownerId, 2, false), await Read(second));
            Assert.Equal(new V8PasswordVaultConsentEndpoints.ConsentResponse(deployment, otherId, 0, false), await Read(otherClient));
            var disabled = Assert.IsType<V8VaultConsentSnapshot>(await secondWire.GetVaultConsentAsync(deployment, ownerId));
            Assert.Equal(V8VaultConsentWrite.Written, await secondWire.PutVaultConsentAsync(disabled, true));
            var renewed = Assert.IsType<V8VaultConsentSnapshot>(await secondWire.GetVaultConsentAsync(deployment, ownerId));
            Assert.Equal(3, renewed.Revision);
            Assert.Null(await firstWire.GetVaultEnvelopeAsync(firstEnabled));
            Assert.Equal(V8VaultEnvelopeWrite.Conflict,
                await firstWire.PutVaultEnvelopeAsync(firstEnabled, 1, RandomNumberGenerator.GetBytes(64)));
            var retained = Assert.IsType<V8VaultEnvelope>(await secondWire.GetVaultEnvelopeAsync(renewed));
            Assert.Equal(1, retained.Revision);
            Assert.Equal(fixtureCiphertext, retained.Bytes);
            // Exercise actual client-side sealing and unlocking; the earlier 32 KiB test is wire-only.
            byte[] vaultPassphrase = "Fixture-Vault-Only-Password!"u8.ToArray();
            byte[] slotSecret = "Fixture-Slot-Password-123"u8.ToArray();
            byte[] wrongPassphrase = "Not-the-Fixed-Vault-Password!"u8.ToArray();
            Guid slotId = Guid.NewGuid();
            try
            {
                Assert.Equal(V8VaultEnvelopeWrite.Written, await secondWire.SaveLocalVaultAsync(renewed, 1, vaultPassphrase,
                    [new(V8VaultSecretKind.Slot, slotId, slotSecret)]));
                var firstRenewed = Assert.IsType<V8VaultConsentSnapshot>(await firstWire.GetVaultConsentAsync(deployment, ownerId));
                var sealedVault = Assert.IsType<V8VaultEnvelope>(await firstWire.GetVaultEnvelopeAsync(firstRenewed));
                Assert.Equal(2, sealedVault.Revision);
                Assert.True(sealedVault.Bytes.AsSpan().IndexOf(slotSecret) < 0);
                Assert.True(sealedVault.Bytes.AsSpan().IndexOf(vaultPassphrase) < 0);
                await Assert.ThrowsAsync<CryptographicException>(() => firstWire.UnlockLocalVaultAsync(firstRenewed, wrongPassphrase));
                using var unlocked = Assert.IsType<V8UnlockedPasswordVault>(
                    await firstWire.UnlockLocalVaultAsync(firstRenewed, vaultPassphrase));
                Assert.Equal(2, unlocked.Revision);
                byte[] decoded = Assert.IsType<byte[]>(unlocked.CopySecret(V8VaultSecretKind.Slot, slotId));
                try { Assert.Equal(slotSecret, decoded); }
                finally { CryptographicOperations.ZeroMemory(decoded); }
                Assert.Null(unlocked.CopySecret(V8VaultSecretKind.Communication, Guid.Empty));
                unlocked.Dispose();
                Assert.Throws<ObjectDisposedException>(() => unlocked.CopySecret(V8VaultSecretKind.Slot, slotId));
                const string manualPass = "Fixture-Vault-Only-Password!";
                const string communication = "Fixture-Communication-Secret!";
                Assert.Equal(V8VaultEnvelopeWrite.Written,
                    await V8VaultManualActions.SaveAsync(secondWire, renewed, manualPass, manualPass,
                        0, "", communication, false, CancellationToken.None));
                Assert.Equal(V8VaultEnvelopeWrite.Conflict,
                    await V8VaultManualActions.SaveAsync(firstWire, firstRenewed, manualPass, manualPass,
                        0, "", "Not-written", false, CancellationToken.None));
                await Assert.ThrowsAsync<CryptographicException>(() =>
                    V8VaultManualActions.SaveAsync(firstWire, firstRenewed, "Wrong-vault-password!", "Wrong-vault-password!",
                        0, "", "Not-written", true, CancellationToken.None));
                Assert.Equal(V8VaultEnvelopeWrite.Written,
                    await V8VaultManualActions.SaveAsync(secondWire, renewed, manualPass, manualPass,
                        0, "", "Fixture-Updated-Communication-Secret!", true, CancellationToken.None));
                var entries = Assert.IsAssignableFrom<IReadOnlyList<V8VaultEntryReference>>(
                    await V8VaultManualActions.InspectAsync(firstWire, firstRenewed, manualPass, CancellationToken.None));
                Assert.Equal(2, entries.Count);
                Assert.Contains(new V8VaultEntryReference(V8VaultSecretKind.Communication, Guid.Empty), entries);
                Assert.Contains(new V8VaultEntryReference(V8VaultSecretKind.Slot, slotId), entries);
                using var merged = Assert.IsType<V8UnlockedPasswordVault>(
                    await firstWire.UnlockLocalVaultAsync(firstRenewed, vaultPassphrase));
                Assert.Equal(4, merged.Revision);
                byte[] kept = Assert.IsType<byte[]>(merged.CopySecret(V8VaultSecretKind.Slot, slotId));
                byte[] updated = Assert.IsType<byte[]>(merged.CopySecret(V8VaultSecretKind.Communication, Guid.Empty));
                try
                {
                    Assert.True(CryptographicOperations.FixedTimeEquals(slotSecret, kept));
                    Assert.True(CryptographicOperations.FixedTimeEquals("Fixture-Updated-Communication-Secret!"u8, updated));
                    var unenrolled = Assert.IsType<V8OwnSigningIdentity>(await firstWire.GetOwnAsync());
                    var enrollment = firstWire.PrepareEnrollment(unenrolled, updated);
                    Assert.Equal(V8SigningIdentityRegistration.Created, await firstWire.PutOwnAsync(unenrolled, enrollment));

                    using var otherWire = new CistaNasV8SigningIdentityClient(origin, await Login("vault-other-fixture"), TrustedHandler());
                    var otherState = Assert.IsType<V8OwnSigningIdentity>(await otherWire.GetOwnAsync());
                    var otherEnrollment = otherWire.PrepareEnrollment(otherState, "independent fixture owner's identity phrase"u8);
                    Assert.Equal(V8SigningIdentityRegistration.Created, await otherWire.PutOwnAsync(otherState, otherEnrollment));
                    var allowed = V8VerifiedSlotOwner.Confirm(otherEnrollment.Card,
                        deployment, otherId, otherEnrollment.Card.Fingerprint);

                    using var lifetime = new CancellationTokenSource();
                    var receiver = Assert.IsType<V8OwnSigningIdentity>(await secondWire.GetOwnAsync());
                    using var workspace = new V8ReceiverSlotWorkspace(secondWire, receiver, deployment,
                        new V8SlotSignerPin(ownerId, enrollment.Card.Fingerprint), lifetime.Token);
                    Assert.Empty((await workspace.ListAsync())!.Slots);
                    Guid createdSlot;
                    if (nativeReceiverControls)
                    {
                        await NativeV8ReceiverControlsFixtureApp.RunAsync(
                            new CistaNAS.Client.ViewModels.DesktopV8ReceiverSession(secondWire, receiver, lifetime.Token),
                            otherEnrollment.Card, System.Text.Encoding.UTF8.GetString(slotSecret), manualPass);
                        createdSlot = Assert.Single((await workspace.ListAsync())!.Slots).SlotId;
                    }
                    else
                    {
                        var draft = await workspace.PrepareCreateWithVaultAsync([allowed], 1, slotSecret, vaultPassphrase);
                        Assert.Empty((await workspace.ListAsync())!.Slots); // Preparing the signed draft has no side effects.
                        Assert.Equal(V8ReceiverSlotCreation.Created, await workspace.SubmitAsync(draft));
                        createdSlot = draft.SlotId;
                    }
                    var readback = Assert.IsType<V8ReceiverSlotRegistration>(await workspace.ReadAsync(createdSlot));
                    Assert.Equal(ownerId, readback.Policy.RecipientId);
                    Assert.Equal(otherId, Assert.Single(readback.Policy.Owners).UserId);
                    Assert.Equal(1, readback.Policy.MaxVolumes);
                    Assert.Equal(createdSlot, Assert.Single((await workspace.ListAsync())!.Slots).SlotId);
                    if (nativeReceiverControls)
                        Console.WriteLine("V8_NATIVE_RECEIVER_QR_HTTPS_SIGNED_SLOT_READBACK");
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(kept);
                    CryptographicOperations.ZeroMemory(updated);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(vaultPassphrase);
                CryptographicOperations.ZeroMemory(slotSecret);
                CryptographicOperations.ZeroMemory(wrongPassphrase);
            }
            Assert.Equal(V8VaultConsentWrite.Written, await secondWire.PutVaultConsentAsync(renewed, false));
            await using (var change = app.Services.CreateAsyncScope())
            {
                var users = change.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
                var owner = Assert.IsType<ApplicationUser>(await users.FindByIdAsync(ownerId));
                Assert.True((await users.UpdateSecurityStampAsync(owner)).Succeeded);
            }
            using var stale = await second.PutAsJsonAsync(route, new { expectedRevision = 4, enabled = true });
            Assert.Equal(HttpStatusCode.Unauthorized, stale.StatusCode);
            using var newLogin = Open(await Login("vault-owner-fixture"));
            Assert.Equal(new V8PasswordVaultConsentEndpoints.ConsentResponse(deployment, ownerId, 4, false), await Read(newLogin));
        }
        finally
        {
            await app.StopAsync();
            root.Delete(true);
            CryptographicOperations.ZeroMemory(tokenBytes);
        }
    }

#endif

    [Fact]
    public async Task RealHttpsOwnerSharesToOfflineRecipientWhoReturnsAndOpensTheSameGroupKey()
    {
        Guid deployment = Guid.NewGuid(), volume = Guid.NewGuid();
        var root = Directory.CreateTempSubdirectory("cista-v8-pinned-http-");
        string path = Path.Combine(root.FullName, "catalog.sqlite");
        var storage = new LocalStorageProvider(Path.Combine(root.FullName, "objects"), enableImmutableCreate: true);
        using var cert = CreateLocalCertificate();
        var tokenBytes = RandomNumberGenerator.GetBytes(32);
        var tokenKey = new SymmetricSecurityKey(tokenBytes);
        const string issuer = "v8-tests";
        const string audience = "v8-owner-bootstrap";
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { Args = [] });
        // The referenced product config allows localhost only; this fixture binds an IPv4 literal.
        builder.Configuration["AllowedHosts"] = "127.0.0.1";
        builder.WebHost.ConfigureKestrel(o => o.Listen(IPAddress.Loopback, 0, l => l.UseHttps(cert)));
        var productOptions = new CistaNasOptions
        {
            DataRoot = root.FullName,
            Database = new DatabaseOptions { Provider = "sqlite", ConnectionString = path },
        };
        productOptions.V8.PasswordVaultEnabled = true;
        productOptions.V8.DeploymentId = deployment;
        productOptions.Jwt.Issuer = issuer;
        productOptions.Jwt.Audience = audience;
        productOptions.Jwt.AccessTokenMinutes = 5;
        builder.Services.AddSingleton(Microsoft.Extensions.Options.Options.Create(productOptions));
        builder.Services.AddSingleton(new JwtSigningKey(tokenBytes));
        builder.Services.AddCistaNasServices(productOptions);
        // The production provider pools connections. Do not retain a Windows file handle
        // after this fixture shuts down and deletes its private SQLite database.
        builder.Services.ConfigureDbContext<AppDbContext>(o => o.UseSqlite(
            new SqliteConnectionStringBuilder { DataSource = path, Pooling = false }.ToString(),
            sqlite => sqlite.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite")));
        builder.Services.AddDataProtection().UseEphemeralDataProtectionProvider();
        builder.Services.AddScoped<V8VolumeBootstrap>();
        builder.Services.AddScoped<V8SigningIdentityRegistry>();
        builder.Services.AddScoped<V8VolumeSlotRegistry>();
        builder.Services.AddScoped<V8SignedAttachmentService>();
        builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer(o =>
        {
            o.MapInboundClaims = true;
            o.TokenValidationParameters = new TokenValidationParameters
            {
                ValidIssuer = issuer, ValidAudience = audience, IssuerSigningKey = tokenKey,
                ValidateIssuer = true, ValidateAudience = true, ValidateIssuerSigningKey = true,
                ValidateLifetime = true, NameClaimType = ClaimTypes.Name,
            };
        });
        builder.Services.AddAuthorization();
        builder.Services.AddRateLimiter(o =>
        {
            o.AddPolicy("api", _ => RateLimitPartition.GetNoLimiter("fixture"));
            o.AddPolicy("auth", _ => RateLimitPartition.GetNoLimiter("fixture-auth"));
        });
        await using var app = builder.Build();
        app.UseRouting();
        app.UseAuthentication();
        app.UseAuthorization();
        app.UseRateLimiter();
        app.MapCistaNasApi(app.MapGroup("/api/v1"));
        app.MapV8OwnerVolumes(deployment); // This candidate route is not mapped by the product.
        app.MapV8SigningIdentity(deployment);
        app.MapV8ReceiverSlots(deployment);
        app.MapV8SlotDelivery(deployment); // Test fixture only.
        app.MapV8PinnedFileReads(deployment, storage); // Never mapped by the product.
        app.MapV8AdmittedFileWrites(deployment, storage); // Legacy fixture cases remain unchanged.
        app.MapV8SignedAdmittedFileWrites(deployment, storage); // Explicitly test-only.
        app.MapV8NamedAdmittedFileWrites(deployment, storage);
        app.MapV8NamespaceReads(deployment, storage);
        app.MapConfiguredV8PasswordVault(productOptions.V8);
        using var loginLifetime = new CancellationTokenSource();
        var serverKey = MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_65, RandomNumberGenerator.GetBytes(32));
        var serverCard = V8ContactIdentity.CreateCard(deployment, "fixture-server", serverKey.GetPublicKey().GetEncoded());
        V8SignedSessionEnvelopeBoundary? pending = null;
        V8SessionEnvelopeScope? expectedScope = null;
        V8FileDekContext? requestedFile = null;
        Guid requestedSlot = default;
        app.MapGet("/fixture/signed-current", async (HttpContext ctx, UserManager<ApplicationUser> accounts, AppDbContext db, V8VolumeSlotRegistry slots) =>
        {
            var account = await V8SigningIdentityEndpoints.ResolveCurrentAccountAsync(accounts, ctx);
            if (account is null || !Guid.TryParse(ctx.User.FindFirst("jti")?.Value, out var login))
                return Results.Unauthorized();
            if (requestedFile is not { } file || pending is null || expectedScope is null)
                return Results.NotFound();
            var auth = await db.V8VolumeAuthorities.AsNoTracking().SingleOrDefaultAsync(a =>
                a.DeploymentId == deployment && a.VolumeId == file.VolumeId && !a.IsRetired, ctx.RequestAborted);
            var verified = await new V8RecipientFileReadService(db, storage).DescribeAsync(file, account.Id,
                requestedSlot, 2, ctx.RequestAborted);
            var registration = await slots.ReadOwnAsync(account.Id, deployment, requestedSlot, ctx.RequestAborted);
            if (auth is null || verified is null || registration is null || auth.CatalogRevision is not long revision)
                return Results.NotFound();
            var scope = new V8SessionEnvelopeScope(deployment, login, account.Id, file.VolumeId,
                auth.KeyEpoch, revision, V8SessionEnvelopeRole.Recipient, requestedSlot, registration.Policy.Generation,
                Convert.ToHexString(V8SlotSignatures.GetPolicyDigest(registration.Policy)));
            if (scope != expectedScope) return Results.NotFound();
            // The challenge comes from fixture-owned in-process state; there is no general signer endpoint.
            byte[] body = verified.EncryptedMetadata;
            return Results.Json(new FixtureEnvelope(body, V8SlotSignatures.Sign(pending.CreateSigningMessage(body), serverKey)));
        }).RequireAuthorization();
        byte[] password = "owner-volume-fixture-only"u8.ToArray();
        byte[] ownerCommunication = "owner-communication-fixture-only"u8.ToArray();
        byte[] recipientCommunication = "recipient-communication-fixture-only"u8.ToArray();
        byte[] slotPassword = "recipient-slot-fixture-only"u8.ToArray();
        try
        {
            string ownerToken, otherToken, ownerId, otherId;
            V8IdentityEnrollment ownerEnrollment, receiverEnrollment;
            await using (var setup = app.Services.CreateAsyncScope())
            {
                var db = setup.ServiceProvider.GetRequiredService<AppDbContext>();
                await db.Database.MigrateAsync();
                var users = setup.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
                var owner = new ApplicationUser { UserName = "owner-fixture" };
                var other = new ApplicationUser { UserName = "other-fixture" };
                const string loginPassword = "Synthetic-fixture-Password-8!";
                Assert.True((await users.CreateAsync(owner, loginPassword)).Succeeded);
                Assert.True((await users.CreateAsync(other, loginPassword)).Succeeded);
                Assert.True(await users.CheckPasswordAsync(owner, loginPassword));
                Assert.True(await users.CheckPasswordAsync(other, loginPassword));
                ownerId = owner.Id;
                otherId = other.Id;
                var identities = setup.ServiceProvider.GetRequiredService<V8SigningIdentityRegistry>();
                ownerEnrollment = V8CommunicationIdentity.CreateEnrollment(ownerCommunication,
                    V8CommunicationIdentity.CreateSalt(), V8CommunicationIdentity.DerivationVersion, deployment, ownerId);
                receiverEnrollment = V8CommunicationIdentity.CreateEnrollment(recipientCommunication,
                    V8CommunicationIdentity.CreateSalt(), V8CommunicationIdentity.DerivationVersion, deployment, otherId);
                Assert.Equal(V8EnrollmentResult.Created,
                    await identities.RegisterOwnAsync(deployment, ownerId, ownerEnrollment, CancellationToken.None));
                Assert.Equal(V8EnrollmentResult.Created,
                    await identities.RegisterOwnAsync(deployment, otherId, receiverEnrollment, CancellationToken.None));
            }

            await app.StartAsync();
            var address = Assert.Single(app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses);
            var origin = new Uri(address);
            string target = $"/api/v8/owner/volumes/{volume:D}";
            HttpClientHandler NewHandler() => new()
            {
                AllowAutoRedirect = false, UseCookies = false, UseProxy = false,
                ServerCertificateCustomValidationCallback = (_, peer, _, errors) =>
                    peer is not null && (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) == SslPolicyErrors.None
                    && CryptographicOperations.FixedTimeEquals(
                        peer.GetCertHash(HashAlgorithmName.SHA256), cert.GetCertHash(HashAlgorithmName.SHA256)),
            };
            HttpClient OpenSession(string? token = null)
            {
                var session = new HttpClient(NewHandler()) { BaseAddress = origin, Timeout = TimeSpan.FromSeconds(15) };
                if (token is not null)
                    session.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
                return session;
            }
            using var client = OpenSession();
            async Task<string> LoginAsync(string username)
            {
                using var response = await client.PostAsJsonAsync("/api/v1/auth/login",
                    new LoginRequest(username, "Synthetic-fixture-Password-8!"));
                response.EnsureSuccessStatusCode();
                var login = Assert.IsType<LoginResponse>(await response.Content.ReadFromJsonAsync<LoginResponse>());
                Assert.Equal("Bearer", login.TokenType);
                Assert.InRange(login.ExpiresAt, DateTimeOffset.UtcNow.AddMinutes(4), DateTimeOffset.UtcNow.AddMinutes(6));
                return login.AccessToken;
            }
            ownerToken = await LoginAsync("owner-fixture");
            otherToken = await LoginAsync("other-fixture");
            if (string.IsNullOrEmpty(new JwtSecurityTokenHandler().ReadJwtToken(otherToken).Id))
            {
                await using var probe = app.Services.CreateAsyncScope();
                var users = probe.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
                var account = Assert.IsType<ApplicationUser>(await users.FindByNameAsync("other-fixture"));
                var auth = probe.ServiceProvider.GetRequiredService<AuthService>();
                bool collision = false;
                for (int i = 0; i < 8 && !collision; i++)
                {
                    var one = await auth.IssueTokenAsync(account);
                    var two = await auth.IssueTokenAsync(account);
                    collision = one.AccessToken == two.AccessToken;
                }
                Assert.False(collision, "The actual product auth service issued identical same-account JWT bytes within a second; product HTTP login has no jti.");
            }
            Assert.True(Guid.TryParse(new JwtSecurityTokenHandler().ReadJwtToken(otherToken).Id, out _),
                "Product authentication must issue a unique trusted login instance claim.");

            using (var anonymous = await client.GetAsync(target))
                Assert.Equal(HttpStatusCode.Unauthorized, anonymous.StatusCode);

            var expected = new V8OwnerBootstrapScope(deployment, volume, ownerId, 8, 1);
            var ownerPin = new V8SlotSignerPin(ownerId, ownerEnrollment.Card.Fingerprint);
            using var typedOwner = new CistaNasV8SigningIdentityClient(origin, ownerToken, NewHandler());
            var identity = Assert.IsType<V8OwnSigningIdentity>(await typedOwner.GetOwnAsync());
            Assert.True(await typedOwner.IsOwnerVolumeManagementAvailableAsync(identity));
            using (var capabilityRequest = new HttpRequestMessage(HttpMethod.Head, "/api/v8/owner/volumes/capability"))
            using (var noLogin = await client.SendAsync(capabilityRequest))
                Assert.Equal(HttpStatusCode.Unauthorized, noLogin.StatusCode);
            var ownerBinding = typedOwner.BindOwnerVolumes(identity, deployment, ownerPin);
            var draft = typedOwner.PrepareOwnerVolume(ownerBinding, volume, password);
            Assert.Equal(V8OwnerVolumeCreation.Created, await typedOwner.CreateOwnerVolumeAsync(ownerBinding, draft));
            Assert.Equal(V8OwnerVolumeCreation.AlreadyCreated, await typedOwner.CreateOwnerVolumeAsync(ownerBinding, draft));
            string ownerList = "/api/v8/owner/volumes";
            using (var anonymousList = await client.GetAsync(ownerList))
                Assert.Equal(HttpStatusCode.Unauthorized, anonymousList.StatusCode);
            using (var otherClient = OpenSession(otherToken))
            using (var foreignList = await otherClient.GetAsync(ownerList))
            {
                Assert.Equal(HttpStatusCode.OK, foreignList.StatusCode);
                Assert.True(foreignList.Headers.CacheControl?.NoStore);
                using var json = JsonDocument.Parse(await foreignList.Content.ReadAsStringAsync());
                Assert.Equal(otherId, json.RootElement.GetProperty("ownerId").GetString());
                Assert.Equal(0, json.RootElement.GetProperty("volumeIds").GetArrayLength());
                Assert.Equal(4, json.RootElement.EnumerateObject().Count());
            }
            var secondId = Guid.NewGuid();
            var secondDraft = typedOwner.PrepareOwnerVolume(ownerBinding, secondId, password);
            Assert.Equal(V8OwnerVolumeCreation.Created, await typedOwner.CreateOwnerVolumeAsync(ownerBinding, secondDraft));
            var ordered = new[] { volume, secondId }.Order().ToArray();
            var page1 = Assert.IsType<V8OwnerVolumePage>(await typedOwner.ListOwnerVolumesAsync(ownerBinding, limit: 1));
            Assert.Equal(ordered[0], Assert.Single(page1.VolumeIds));
            Assert.Equal((Guid?)ordered[0], page1.NextAfter);
            var page2 = Assert.IsType<V8OwnerVolumePage>(
                await typedOwner.ListOwnerVolumesAsync(ownerBinding, page1.NextAfter, limit: 1));
            Assert.Equal(ordered[1], Assert.Single(page2.VolumeIds));
            Assert.Null(page2.NextAfter);
            await using (var retire = app.Services.CreateAsyncScope())
            {
                var db = retire.ServiceProvider.GetRequiredService<AppDbContext>();
                Assert.True(await new V8VolumeAuthorityStore(db).RetireAsync(deployment, secondId, ownerId, 1));
            }
            var refreshed = Assert.IsType<V8OwnerVolumePage>(await typedOwner.ListOwnerVolumesAsync(ownerBinding));
            Assert.Equal(volume, Assert.Single(refreshed.VolumeIds));
            Assert.Null(refreshed.NextAfter);
            var typedRead = Assert.IsType<V8OwnOwnerVolume>(await typedOwner.ReadOwnOwnerVolumeAsync(ownerBinding, volume));
            Assert.Equal(expected, typedRead.Scope);
            using var expectedKey = V8OwnerPasswordBootstrap.Open(expected, typedRead.PasswordWrap, password);
            var request = new V8OwnerVolumeEndpoints.CreateOwnerVolume(typedRead.PasswordWrap);
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", ownerToken);
            using (var read = await client.GetAsync(target))
            {
                Assert.Equal(HttpStatusCode.OK, read.StatusCode);
                Assert.True(read.Headers.CacheControl?.NoStore);
                var response = await read.Content.ReadFromJsonAsync<OwnerRead>();
                Assert.NotNull(response);
                Assert.Equal(expected, response.Scope);
                using var actual = V8OwnerPasswordBootstrap.Open(expected, response.PasswordWrap, password);
                Assert.True(CryptographicOperations.FixedTimeEquals(expectedKey.Borrow(), actual.Borrow()));
            }

            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", otherToken);
            using (var otherRead = await client.GetAsync(target))
                Assert.Equal(HttpStatusCode.NotFound, otherRead.StatusCode);
            using (var otherPut = await client.PutAsJsonAsync(target, request))
            {
                Assert.Equal(HttpStatusCode.Conflict, otherPut.StatusCode);
                Assert.Equal("v8_volume_id_unavailable", (await otherPut.Content.ReadFromJsonAsync<Error>())?.Code);
            }

            // The fixture pins both public signing identities before any share API read.
            var recipientPin = new V8SlotSignerPin(otherId, receiverEnrollment.Card.Fingerprint);
            Guid slotId = Guid.NewGuid();
            byte[] salt = V8SlotIdentity.CreateSalt();
            byte[] publicSlotKey = V8SlotIdentity.DerivePublicKey(slotPassword, salt, 1, slotId, otherId);
            var policy = new V8SlotPolicy(deployment, slotId, otherId, SHA256.HashData(publicSlotKey), salt, 1, 1, 1, [ownerPin]);
            var proof = V8CommunicationIdentity.SignPolicy(recipientCommunication, receiverEnrollment.Salt,
                receiverEnrollment.DerivationVersion, deployment, recipientPin, policy);
            string receiveUrl = $"/api/v8/receiver-slots/{slotId:D}/volumes/{volume:D}/key-envelope";
            var file = new V8FileDekContext(deployment, volume, Guid.NewGuid(), 1);
            string ownerFile = $"/api/v8/owner/volumes/{volume:D}/files/{file.FileId:D}";
            string recipientFile = $"/api/v8/receiver-slots/{slotId:D}/volumes/{volume:D}/files/{file.FileId:D}";
            string fileList = $"/api/v8/receiver-slots/{slotId:D}/volumes/{volume:D}/files";
            var anotherFile = file with { FileId = Guid.NewGuid() };

            async Task<V8ReceivedFileHintPage> FilePageAsync(HttpClient session, int epoch = 1, int offset = 0)
            {
                using var response = await session.GetAsync(fileList + $"?epoch={epoch}&offset={offset}&limit=1");
                response.EnsureSuccessStatusCode();
                Assert.True(response.Headers.CacheControl?.NoStore);
                return Assert.IsType<V8ReceivedFileHintPage>(await response.Content.ReadFromJsonAsync<V8ReceivedFileHintPage>());
            }

            byte[] first = Enumerable.Range(0, 4133).Select(i => (byte)(i * 31 + 7)).ToArray();
            // The second generation is losslessly viewable as text in the native smoke.
            byte[] second = Enumerable.Range(0, first.Length).Select(i => (byte)('A' + (i * 7) % 26)).ToArray();

            V8ConferredFileProof? publishedSecondProof = null;
            byte[]? publishedSecondMetadata = null;
            async Task PublishAsync(long previous, byte[] plaintext, V8FileDekContext? alternate = null)
            {
                var targetFile = alternate ?? file;
                byte[] groupKey = expectedKey.Borrow().ToArray();
                try
                {
                    string filePath = $"/api/v8/owner/volumes/{volume:D}/files/{targetFile.FileId:D}";
                    Guid saveId = Guid.NewGuid();
                    string save = $"{filePath}/saves/{saveId:D}";
                    const string epoch = "?epoch=1";
                    using var writer = OpenSession(ownerToken);
                    using var nonOwner = OpenSession(otherToken);
                    using var lostResponse = new LoseV8CommitResponse(NewHandler());
                    using var saveClient = new CistaNasV8SigningIdentityClient(origin, ownerToken, lostResponse);
                    var fileOwner = Assert.IsType<V8OwnSigningIdentity>(await saveClient.GetOwnAsync());
                    var localScope = saveClient.BindOwnerVolumes(fileOwner, deployment, ownerPin);
                    if (previous == 0 && alternate is null)
                    {
                        using var truncated = new MemoryStream(plaintext, writable: false);
                        await Assert.ThrowsAsync<EndOfStreamException>(() => saveClient.PrepareOwnerFileFromStreamAsync(
                            localScope, typedRead, targetFile, saveId, previous, truncated, plaintext.Length + 1,
                            password, loginLifetime.Token, chunkSize: 4096));
                        using var grown = new MemoryStream(plaintext, writable: false);
                        await Assert.ThrowsAsync<InvalidDataException>(() => saveClient.PrepareOwnerFileFromStreamAsync(
                            localScope, typedRead, targetFile, saveId, previous, grown, plaintext.Length - 1,
                            password, loginLifetime.Token, chunkSize: 4096));
                        using var wrongUnlock = new MemoryStream(plaintext, writable: false);
                        await Assert.ThrowsAnyAsync<CryptographicException>(() => saveClient.PrepareOwnerFileFromStreamAsync(
                            localScope, typedRead, targetFile, saveId, previous, wrongUnlock, plaintext.Length,
                            "wrong-volume-password"u8, loginLifetime.Token, chunkSize: 4096));
                    }

                    var fixtureSource = Path.Combine(root.FullName, $"synthetic-source-{saveId:N}.bin");
                    CistaNasV8SigningIdentityClient.OwnerFileSaveDraft draft;
                    await File.WriteAllBytesAsync(fixtureSource, plaintext);
                    try
                    {
                        await using var stream = new FileStream(fixtureSource, FileMode.Open, FileAccess.Read,
                            FileShare.Read, 4096, FileOptions.Asynchronous | FileOptions.SequentialScan);
                        draft = await saveClient.PrepareOwnerFileFromStreamAsync(localScope, typedRead, targetFile,
                            saveId, previous, stream, stream.Length, password, loginLifetime.Token, chunkSize: 4096);
                    }
                    finally { File.Delete(fixtureSource); } // Transmission must not reopen the source.

                    using var planBody = draft.Admission();
                    var plan = Assert.IsType<V8AdmittedFileWriteEndpoints.SavePlan>(
                        await planBody.ReadFromJsonAsync<V8AdmittedFileWriteEndpoints.SavePlan>());
                    using var commitBody = draft.Commit();
                    var commit = Assert.IsType<V8AdmittedFileWriteEndpoints.CommitRequest>(
                        await commitBody.ReadFromJsonAsync<V8AdmittedFileWriteEndpoints.CommitRequest>());
                    using (await SendJsonAsync(nonOwner, HttpMethod.Put, "/admission", plan, HttpStatusCode.NotFound)) { }
                    using (var cancelled = new CancellationTokenSource())
                    {
                        cancelled.Cancel();
                        await Assert.ThrowsAnyAsync<OperationCanceledException>(
                            () => saveClient.BeginOwnerFileSaveAsync(localScope, draft, cancelled.Token));
                    }
                    var rebound = saveClient.BindOwnerVolumes(fileOwner, deployment, ownerPin);
                    await Assert.ThrowsAsync<ArgumentException>(
                        () => saveClient.BeginOwnerFileSaveAsync(rebound, draft, loginLifetime.Token));
                    await saveClient.BeginOwnerFileSaveAsync(localScope, draft, loginLifetime.Token);
                    await saveClient.BeginOwnerFileSaveAsync(localScope, draft, loginLifetime.Token);
                    for (int ordinal = 0; ordinal < draft.ChunkCount; ordinal++)
                    {
                        string path = $"{save}/chunks/{ordinal}{epoch}&sha256={draft.Digest(ordinal)}";
                        if (ordinal == 0)
                        {
                            using var ciphertext = draft.Chunk(ordinal);
                            byte[] wrong = (await ciphertext.ReadAsByteArrayAsync()).ToArray();
                            wrong[0] ^= 1;
                            await StageAsync(path, wrong, HttpStatusCode.BadRequest);
                        }
                        await saveClient.StageOwnerFileChunkAsync(localScope, draft, ordinal, loginLifetime.Token);
                        if (ordinal == 0)
                        {
                            using (await SendJsonAsync(writer, HttpMethod.Post, "/commit", commit, HttpStatusCode.Conflict)) { }
                            await DeniedAsync(writer, filePath + Query(previous + 1), HttpStatusCode.NotFound);
                            if (previous > 0)
                                await ReadExactAsync(writer, filePath, targetFile, previous, groupKey, first);
                            await saveClient.StageOwnerFileChunkAsync(localScope, draft, ordinal, loginLifetime.Token);
                        }
                    }
                    if (previous > 0)
                    {
                        lostResponse.DropNextCommit = true;
                        await Assert.ThrowsAsync<HttpRequestException>(
                            () => saveClient.CommitOwnerFileSaveAsync(localScope, draft, loginLifetime.Token));
                        Assert.True(lostResponse.Dropped);
                    }
                    else
                    {
                        Assert.Equal(new CistaNasV8SigningIdentityClient.OwnerFileSaveReceipt(previous + 1, false),
                            await saveClient.CommitOwnerFileSaveAsync(localScope, draft, loginLifetime.Token));
                    }
                    var confirmed = await saveClient.ConfirmOwnerFileSaveAsync(localScope, draft, loginLifetime.Token);
                    Assert.Equal(new CistaNasV8SigningIdentityClient.OwnerFileSaveReceipt(previous + 1, true), confirmed.Receipt);
                    if (previous == 1 && alternate is null)
                    {
                        Assert.Throws<ArgumentException>(() => saveClient.SignConfirmedOwnerFileMetadata(rebound, confirmed,
                            ownerCommunication, loginLifetime.Token));
                        var signedFile = saveClient.SignConfirmedOwnerFileMetadata(localScope, confirmed,
                            ownerCommunication, loginLifetime.Token);
                        publishedSecondMetadata = signedFile.EncryptedMetadata;
                        publishedSecondProof = signedFile.Proof;
                        Assert.Equal(plan.EncryptedMetadata, publishedSecondMetadata);
                    }

                    async Task StageAsync(string path, byte[] body, HttpStatusCode status)
                    {
                        using var content = new ByteArrayContent(body);
                        content.Headers.ContentType = new("application/octet-stream");
                        using var response = await writer.PutAsync(path, content);
                        Assert.Equal(status, response.StatusCode);
                        Assert.True(response.Headers.CacheControl?.NoStore);
                    }

                    async Task<HttpResponseMessage> SendJsonAsync<T>(HttpClient session, HttpMethod method,
                        string suffix, T value, HttpStatusCode status)
                    {
                        using var body = new ByteArrayContent(JsonSerializer.SerializeToUtf8Bytes(value,
                            new JsonSerializerOptions(JsonSerializerDefaults.Web)));
                        body.Headers.ContentType = new("application/json");
                        using var request = new HttpRequestMessage(method, save + suffix + epoch) { Content = body };
                        var response = await session.SendAsync(request);
                        try
                        {
                            Assert.Equal(status, response.StatusCode);
                            Assert.True(response.Headers.CacheControl?.NoStore);
                            return response;
                        }
                        catch { response.Dispose(); throw; }
                    }
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(groupKey);
                }
            }

            // The same isolated HTTPS service handles staging, publication and readback.
            await PublishAsync(0, first);
            using var ownerFiles = OpenSession(ownerToken);
            using var recipientFiles = OpenSession(otherToken);
            await PublishAsync(0, second, anotherFile);
            Assert.Empty((await FilePageAsync(recipientFiles)).Items);
            Assert.Empty((await FilePageAsync(ownerFiles)).Items);
            await DeniedAsync(client, ownerFile + Query(1), HttpStatusCode.NotFound);
            await DeniedAsync(ownerFiles, recipientFile + Query(1), HttpStatusCode.NotFound);
            await DeniedAsync(recipientFiles, recipientFile + "/chunks/0" + Query(1), HttpStatusCode.NotFound);
            await DeniedAsync(ownerFiles, ownerFile + "?epoch=1", HttpStatusCode.BadRequest);
            var ownerKey = expectedKey.Borrow().ToArray();
            try { await ReadExactAsync(ownerFiles, ownerFile, file, 1, ownerKey, first); }
            finally { CryptographicOperations.ZeroMemory(ownerKey); }

            using (var receiverSession = new CistaNasV8SigningIdentityClient(origin, otherToken, NewHandler()))
            {
                var receiverIdentity = Assert.IsType<V8OwnSigningIdentity>(await receiverSession.GetOwnAsync());
                var receiverBinding = receiverSession.BindReceiverSlots(receiverIdentity, deployment, recipientPin);
                var registered = await receiverSession.CreateReceiverSlotAsync(receiverBinding,
                    new V8ReceiverSlotRegistration(policy, proof.Signature, publicSlotKey, proof.UserSet));
                Assert.Equal(V8ReceiverSlotCreation.Created, registered);
                var receiverSlot = Assert.IsType<V8ReceiverSlotRegistration>(
                    await receiverSession.ReadReceiverSlotAsync(receiverBinding, slotId));
                var expectedShare = new V8SlotGroupKeyScope(deployment, slotId, volume, ownerId, 1, 1,
                    V8SlotSignatures.GetPolicyDigest(policy));
                Assert.Null(await receiverSession.ReadReceivedKeyAsync(receiverBinding, expectedShare, receiverSlot, ownerPin));
                Assert.Empty((await receiverSession.ListReceivedVolumeHintsAsync(receiverBinding, receiverSlot))!.Items);
            } // The recipient session is now closed before the owner shares.

            using (var ownerSession = OpenSession(ownerToken))
            {
                await Assert.ThrowsAsync<InvalidDataException>(() => typedOwner.ReadShareTargetAsync(ownerBinding, slotId,
                    recipientPin with { Fingerprint = new string('F', 64) }));
                var verifiedTarget = Assert.IsType<CistaNasV8SigningIdentityClient.V8VerifiedShareTarget>(
                    await typedOwner.ReadShareTargetAsync(ownerBinding, slotId, recipientPin));
                var volumeForShare = Assert.IsType<V8OwnOwnerVolume>(
                    await typedOwner.ReadOwnOwnerVolumeAsync(ownerBinding, volume));
                using var ownerShareLifetime = new CancellationTokenSource();
                using var abandonedShare = new CancellationTokenSource();
                abandonedShare.Cancel();
                Assert.ThrowsAny<OperationCanceledException>(() => typedOwner.PreparePasswordOwnerDelivery(
                    ownerBinding, volume, volumeForShare, verifiedTarget, password, ownerCommunication, abandonedShare.Token));
                Assert.Throws<ArgumentException>(() => typedOwner.PreparePasswordOwnerDelivery(
                    ownerBinding, Guid.NewGuid(), volumeForShare, verifiedTarget, password, ownerCommunication, ownerShareLifetime.Token));
                Assert.ThrowsAny<CryptographicException>(() => typedOwner.PreparePasswordOwnerDelivery(
                    ownerBinding, volume, volumeForShare, verifiedTarget, "wrong-fixture-password"u8,
                    ownerCommunication, ownerShareLifetime.Token));
                var shareDraft = typedOwner.PreparePasswordOwnerDelivery(ownerBinding, volume, volumeForShare,
                    verifiedTarget, password, ownerCommunication, ownerShareLifetime.Token);
                Assert.Equal(V8OwnerDeliveryResult.Shared, await typedOwner.SendOwnerDeliveryAsync(ownerBinding, shareDraft));
                Assert.Equal(V8OwnerDeliveryResult.AlreadyShared, await typedOwner.SendOwnerDeliveryAsync(ownerBinding, shareDraft));
                using var noRead = await ownerSession.GetAsync(receiveUrl + "?epoch=1");
                Assert.Equal(HttpStatusCode.NotFound, noRead.StatusCode);
                using var noList = await ownerSession.GetAsync($"/api/v8/receiver-slots/{slotId:D}/received-volumes");
                noList.EnsureSuccessStatusCode();
                Assert.Empty((await noList.Content.ReadFromJsonAsync<CistaNasV8SigningIdentityClient.V8ReceivedVolumeHintPage>())!.Items);
            }

            await VerifyMobileOwnerVolumesAsync(origin, ownerToken, deployment, ownerId, ownerPin.Fingerprint,
                NewHandler, System.Text.Encoding.UTF8.GetString(password), ownerCommunication, ownerFiles);

            await VerifyMobileReceivedSlotAsync(origin, otherToken, deployment, recipientPin, ownerPin,
                ownerEnrollment.Card, slotId, volume, file.FileId, anotherFile.FileId, NewHandler);

            using (var observed = new ObserveV8DiscoveryFixtureRequests(NewHandler()))
            using (var receiverSession = new CistaNasV8SigningIdentityClient(origin, otherToken, observed))
            {
                var receiverIdentity = Assert.IsType<V8OwnSigningIdentity>(await receiverSession.GetOwnAsync());
                var receiverBinding = receiverSession.BindReceiverSlots(receiverIdentity, deployment, recipientPin);
                var receiverSlot = Assert.IsType<V8ReceiverSlotRegistration>(
                    await receiverSession.ReadReceiverSlotAsync(receiverBinding, slotId));
                var expectedShare = new V8SlotGroupKeyScope(deployment, slotId, volume, ownerId, 1, 1,
                    V8SlotSignatures.GetPolicyDigest(policy));
                var received = Assert.IsType<CistaNasV8SigningIdentityClient.V8ReceivedKey>(
                    await receiverSession.ReadReceivedKeyAsync(receiverBinding, expectedShare, receiverSlot, ownerPin));
                Assert.Equal((volume, 1), (received.VolumeId, received.KeyEpoch));
                var found = Assert.Single((await receiverSession.ListReceivedVolumeHintsAsync(receiverBinding, receiverSlot, limit: 1))!.Items);
                Assert.Equal((volume, ownerId, 1), (found.VolumeId, found.OwnerId, found.KeyEpoch));
                Assert.Empty((await receiverSession.ListReceivedVolumeHintsAsync(receiverBinding, receiverSlot, offset: 1, limit: 1))!.Items);
                Assert.Null(await receiverSession.ReadReceivedKeyAsync(receiverBinding, expectedShare with { KeyEpoch = 2 },
                    receiverSlot, ownerPin));
                await Assert.ThrowsAsync<InvalidDataException>(() => receiverSession.ReadReceivedKeyAsync(receiverBinding,
                    expectedShare, receiverSlot, ownerPin with { Fingerprint = new string('A', 64) }));
                var pinnedOwner = V8VerifiedSlotOwner.Confirm(ownerEnrollment.Card, deployment, ownerId, ownerPin.Fingerprint);
                var pinnedSelfInstead = V8VerifiedSlotOwner.Confirm(receiverEnrollment.Card, deployment, otherId, recipientPin.Fingerprint);
                using var discoveryLifetime = new CancellationTokenSource();
                using var discovery = new V8RecipientDiscoveryModel(receiverSession, receiverIdentity, deployment,
                    recipientPin, discoveryLifetime.Token);
                Assert.Null(discovery.CurrentPage);
                int envelopeRequests = observed.EnvelopeRequests;
                await Assert.ThrowsAsync<InvalidOperationException>(() => discovery.CertifyAsync(volume, pinnedOwner));
                var listed = Assert.IsType<V8RecipientDiscoveryPage>(await discovery.RefreshAsync(slotId, limit: 1));
                Assert.Same(listed, discovery.CurrentPage);
                Assert.Equal(found, Assert.Single(listed.Hints));
                Assert.Equal(envelopeRequests, observed.EnvelopeRequests); // Listing does not fetch or unlock.
                await Assert.ThrowsAsync<ArgumentException>(() => discovery.CertifyAsync(volume, pinnedSelfInstead));
                await Assert.ThrowsAsync<ArgumentException>(() => discovery.CertifyAsync(Guid.NewGuid(), pinnedOwner));
                Assert.Equal(envelopeRequests, observed.EnvelopeRequests);
                Assert.Equal(new V8CertifiedRecipientVolume(slotId, volume, ownerId, 1),
                    await discovery.CertifyAsync(volume, pinnedOwner));
                Assert.Equal(envelopeRequests + 1, observed.EnvelopeRequests);

                // Hold a real successful HTTPS page after receipt, then simulate endpoint/logout
                // before the presentation model can publish it.
                observed.HoldNextPage = true;
                var lateRefresh = discovery.RefreshAsync(slotId);
                try
                {
                    await observed.PageHeld.Task.WaitAsync(TimeSpan.FromSeconds(15));
                    discoveryLifetime.Cancel();
                    Assert.Null(discovery.CurrentPage);
                }
                finally { observed.ReleasePage.TrySetResult(); }
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => lateRefresh);
                Assert.Null(discovery.CurrentPage);
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => discovery.CertifyAsync(volume, pinnedOwner));

                byte[] key = receiverSession.OpenReceivedKey(receiverBinding, received, slotPassword);
                try
                {
                    Assert.True(CryptographicOperations.FixedTimeEquals(expectedKey.Borrow(), key));
                    await ReadExactAsync(recipientFiles, recipientFile, file, 1, key, first);
                    await PublishAsync(1, second);
                    int fileListRequests = observed.FileListRequests;
                    using (var cancelledList = new CancellationTokenSource())
                    {
                        cancelledList.Cancel();
                        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                            receiverSession.ListReceivedFileHintsAsync(receiverBinding, received, cancelledList.Token));
                    }
                    Assert.Equal(fileListRequests, observed.FileListRequests);
                    var typedFirst = Assert.IsType<CistaNasV8SigningIdentityClient.V8ReceivedFileHintPage>(
                        await receiverSession.ListReceivedFileHintsAsync(receiverBinding, received, loginLifetime.Token, limit: 1));
                    var typedSecond = Assert.IsType<CistaNasV8SigningIdentityClient.V8ReceivedFileHintPage>(
                        await receiverSession.ListReceivedFileHintsAsync(receiverBinding, received, loginLifetime.Token,
                            offset: Assert.IsType<int>(typedFirst.NextOffset), limit: 1));
                    Assert.Null(typedSecond.NextOffset);
                    Assert.Equal(fileListRequests + 2, observed.FileListRequests);
                    var selected = Assert.Single(typedFirst.Items.Concat(typedSecond.Items), h => h.FileId == file.FileId);
                    Assert.Equal(2L, selected.ContentGeneration);
                    var firstFilePage = await FilePageAsync(recipientFiles);
                    var secondFilePage = await FilePageAsync(recipientFiles, offset: 1);
                    Assert.Equal(1, firstFilePage.NextOffset);
                    Assert.Null(secondFilePage.NextOffset);
                    var allFileHints = firstFilePage.Items.Concat(secondFilePage.Items).ToArray();
                    Assert.Equal(2, allFileHints.Length);
                    Assert.Contains(new V8ReceivedFileHint(file.FileId, 2), allFileHints);
                    Assert.Contains(new V8ReceivedFileHint(anotherFile.FileId, 1), allFileHints);
                    Assert.Empty((await FilePageAsync(recipientFiles, epoch: 2)).Items);
                    Assert.Empty((await FilePageAsync(ownerFiles)).Items);
                    await DeniedAsync(ownerFiles, ownerFile + Query(1), HttpStatusCode.NotFound);
                    await DeniedAsync(recipientFiles, recipientFile + "/chunks/0" + Query(1), HttpStatusCode.NotFound);
                    await DeniedAsync(recipientFiles, recipientFile + "/chunks/2" + Query(2), HttpStatusCode.NotFound);
                    await DeniedAsync(ownerFiles, ownerFile + "/chunks/0?epoch=2&generation=2", HttpStatusCode.NotFound);
                    await ReadExactAsync(ownerFiles, ownerFile, file, 2, key, second);
                    await ReadExactAsync(recipientFiles, recipientFile, file, 2, key, second);
                    bool nativeFixture = Environment.GetEnvironmentVariable("CISTANAS_V8_NATIVE_RECIPIENT_FIXTURE") == "1";
                    string? androidUiDirectory = Environment.GetEnvironmentVariable("CISTANAS_ANDROID_UI_FIXTURE_DIR");
                    bool androidUiFixture = !string.IsNullOrWhiteSpace(androidUiDirectory);
                    if (nativeFixture && androidUiFixture) throw new InvalidOperationException("Select one native fixture.");
                    var imageFile = new V8FileDekContext(deployment, volume, Guid.NewGuid(), 1);
                    var videoFile = new V8FileDekContext(deployment, volume, Guid.NewGuid(), 1);
#if !CISTANAS_ANDROID_RECIPIENT_HOST
                    var silentVideoFile = new V8FileDekContext(deployment, volume, Guid.NewGuid(), 1);
                    bool silentVideoUploaded = false;
#endif
                    string? mp4Fixture = Environment.GetEnvironmentVariable("CISTANAS_V8_MP4_FIXTURE");
                    // Publish the PNG before capturing the canonical catalog revision for the
                    // later multi-login fixture. A real extra file commit advances that revision.
                    if (nativeFixture || androidUiFixture)
                    {
                        if (androidUiFixture && mp4Fixture is null) throw new InvalidOperationException("Android UI fixture MP4 required.");
                        // A tiny genuine PNG lives only in this synthetic owner/recipient fixture.
                        using (var raster = new SkiaSharp.SKBitmap(13, 7))
                        {
                            raster.Erase(SkiaSharp.SKColors.CornflowerBlue);
                            using var png = raster.Encode(SkiaSharp.SKEncodedImageFormat.Png, 100);
                            using var input = new MemoryStream(png.ToArray(), writable: false);
                            var imageSave = await typedOwner.PrepareOwnerFileFromStreamAsync(ownerBinding, typedRead,
                                imageFile, Guid.NewGuid(), 0, input, input.Length, password, loginLifetime.Token);
                            await typedOwner.BeginOwnerFileSaveAsync(ownerBinding, imageSave, loginLifetime.Token);
                            await typedOwner.StageOwnerFileChunkAsync(ownerBinding, imageSave, 0, loginLifetime.Token);
                            var imageConfirmed = await typedOwner.ConfirmOwnerFileSaveAsync(ownerBinding, imageSave, loginLifetime.Token);
                            var imageProof = typedOwner.SignConfirmedOwnerFileMetadata(ownerBinding, imageConfirmed, ownerCommunication, loginLifetime.Token);
                            await typedOwner.PublishConfirmedOwnerFileProofAsync(ownerBinding, imageConfirmed, imageProof, loginLifetime.Token);
                        }
                        if (mp4Fixture is not null)
                        {
                            async Task PublishClipAsync(string path, V8FileDekContext context)
                            {
                                using var clip = File.OpenRead(path);
                                await CistaNAS.Shared.Media.V8SelfContainedMp4.VerifyAsync(clip, loginLifetime.Token);
                                var save = await typedOwner.PrepareOwnerFileFromStreamAsync(ownerBinding, typedRead,
                                    context, Guid.NewGuid(), 0, clip, clip.Length, password, loginLifetime.Token);
                                await typedOwner.BeginOwnerFileSaveAsync(ownerBinding, save, loginLifetime.Token);
                                for (int i = 0; i < save.ChunkCount; i++)
                                    await typedOwner.StageOwnerFileChunkAsync(ownerBinding, save, i, loginLifetime.Token);
                                var confirmed = await typedOwner.ConfirmOwnerFileSaveAsync(ownerBinding, save, loginLifetime.Token);
                                var videoProof = typedOwner.SignConfirmedOwnerFileMetadata(ownerBinding, confirmed, ownerCommunication, loginLifetime.Token);
                                await typedOwner.PublishConfirmedOwnerFileProofAsync(ownerBinding, confirmed, videoProof, loginLifetime.Token);
                            }
                            await PublishClipAsync(mp4Fixture, videoFile);
#if !CISTANAS_ANDROID_RECIPIENT_HOST
                            if (nativeFixture)
                            {
                                // Test-only silent variant of the existing synthetic CI clip.
                                // No FFmpeg dependency is added to the product or runtime.
                                // Match the original fixture's bitexact remux policy: FFmpeg otherwise
                                // inserts a muxer signature rejected by the unchanged strict MP4 verifier.
                                var silentRoot = Directory.CreateTempSubdirectory("cistanas-native-silent-fixture-");
                                try
                                {
                                    string silentPath = Path.Combine(silentRoot.FullName, "silent.mp4");
                                    var spec = new System.Diagnostics.ProcessStartInfo("ffmpeg")
                                    { UseShellExecute=false, CreateNoWindow=true, RedirectStandardError=true, RedirectStandardOutput=true };
                                    foreach (var arg in new[] { "-nostdin","-hide_banner","-loglevel","error","-i",mp4Fixture,
                                        "-map","0:v:0","-c:v","copy","-an","-map_metadata","-1","-fflags","+bitexact","-flags:v","+bitexact","-movflags","+faststart",silentPath })
                                        spec.ArgumentList.Add(arg);
                                    using var process = System.Diagnostics.Process.Start(spec) ?? throw new IOException("Silent synthetic fixture process unavailable.");
                                    using var stop = CancellationTokenSource.CreateLinkedTokenSource(loginLifetime.Token);
                                    stop.CancelAfter(TimeSpan.FromSeconds(25));
                                    var stderr = process.StandardError.ReadToEndAsync(stop.Token);
                                    var stdout = process.StandardOutput.ReadToEndAsync(stop.Token);
                                    try
                                    {
                                        await Task.WhenAll(process.WaitForExitAsync(stop.Token), stderr, stdout);
                                        Assert.True(process.ExitCode==0, "Silent synthetic MP4 creation failed: "+await stderr);
                                    }
                                    finally { if (!process.HasExited) { process.Kill(entireProcessTree:true); await process.WaitForExitAsync(); } }
                                    Assert.True(File.Exists(silentPath) && new FileInfo(silentPath).Length>0);
                                    await PublishClipAsync(silentPath,silentVideoFile);
                                    silentVideoUploaded=true;
                                }
                                finally { silentRoot.Delete(recursive:true); }
                            }
#endif
                        }
                    }
                    await using var services = app.Services.CreateAsyncScope();
                    var registry = services.ServiceProvider.GetRequiredService<V8VolumeSlotRegistry>();
                    var scopeDb = services.ServiceProvider.GetRequiredService<AppDbContext>();
                    var authority = await scopeDb.V8VolumeAuthorities.AsNoTracking()
                        .SingleAsync(a => a.DeploymentId == deployment && a.VolumeId == volume);
                    requestedFile = file;
                    requestedSlot = slotId;
                    var expectedRegistration = Assert.IsType<V8ReceiverSlotRegistration>(
                        await registry.ReadOwnAsync(otherId, deployment, slotId, CancellationToken.None));
                    expectedScope = new(deployment, Guid.Parse(new JwtSecurityTokenHandler().ReadJwtToken(otherToken).Id),
                        otherId, volume, authority.KeyEpoch, authority.CatalogRevision!.Value,
                        V8SessionEnvelopeRole.Recipient, slotId, expectedRegistration.Policy.Generation,
                        Convert.ToHexString(V8SlotSignatures.GetPolicyDigest(expectedRegistration.Policy)));
                    var serverTrust = V8ServerTrust.Provision(origin, deployment,
                        new(serverCard.UserId, serverCard.Fingerprint));
                    pending = new(serverTrust, expectedScope, loginLifetime.Token);
                    using (var signed = await recipientFiles.GetAsync("/fixture/signed-current"))
                    {
                        signed.EnsureSuccessStatusCode();
                        var envelope = Assert.IsType<FixtureEnvelope>(await signed.Content.ReadFromJsonAsync<FixtureEnvelope>());
                        var observedOrigin = new Uri(signed.RequestMessage!.RequestUri!.GetLeftPart(UriPartial.Authority));
                        var verifiedOpaque = pending.VerifyOpaqueEnvelope(observedOrigin, serverCard,
                            expectedScope, envelope.Body, envelope.Signature);
                        Assert.Equal(envelope.Body, verifiedOpaque);
                        var verifiedBytes = verifiedOpaque ?? throw new InvalidDataException("Fixture signature was not verified.");
                        using var openedLogin = CancellationTokenSource.CreateLinkedTokenSource(loginLifetime.Token);
                        var fileScope = new V8PinnedReadScope(file, 2);
                        Assert.Throws<ArgumentException>(() =>
                        {
                            _ = receiverSession.OpenSelectedRecipientFileAsync(receiverBinding, received,
                                selected with { ContentGeneration = 1 }, fileScope, verifiedBytes, slotPassword, openedLogin.Token);
                        });
                        using (var opened = await receiverSession.OpenSelectedRecipientFileAsync(receiverBinding, received,
                            selected, fileScope, verifiedBytes, slotPassword, openedLogin.Token))
                        {
                            byte[] readBack = new byte[second.Length];
                            Assert.Equal(second.Length, await opened.ReadAsync(0, readBack));
                            Assert.Equal(SHA256.HashData(second), SHA256.HashData(readBack));
                            byte[] crossing = new byte[9];
                            Assert.Equal(9, await opened.ReadAsync(4092, crossing));
                            Assert.Equal(second.AsSpan(4092, 9).ToArray(), crossing);
                            openedLogin.Cancel();
                            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => opened.ReadAsync(0, readBack).AsTask());
                        }
                        var ownerFileProof = Assert.IsType<V8ConferredFileProof>(publishedSecondProof);
                        var provenMetadata = Assert.IsType<byte[]>(publishedSecondMetadata);
                        string ownerProofUrl = ownerFile + "/owner-proof" + Query(2);
                        string recipientProofUrl = recipientFile + "/owner-proof" + Query(2);
                        using (var missing = await recipientFiles.GetAsync(recipientProofUrl))
                            Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);
                        using (var foreign = await recipientFiles.PutAsJsonAsync(ownerProofUrl, ownerFileProof))
                            Assert.Equal(HttpStatusCode.BadRequest, foreign.StatusCode);
                        using (var forged = await ownerFiles.PutAsJsonAsync(ownerProofUrl,
                            ownerFileProof with { Signature = new byte[ownerFileProof.Signature.Length] }))
                            Assert.Equal(HttpStatusCode.BadRequest, forged.StatusCode);
                        for (int attempt = 0; attempt < 2; attempt++)
                        {
                            using var put = await ownerFiles.PutAsJsonAsync(ownerProofUrl, ownerFileProof);
                            Assert.Equal(HttpStatusCode.NoContent, put.StatusCode);
                            Assert.True(put.Headers.CacheControl?.NoStore);
                        }
                        using (var otherScope = await ownerFiles.GetAsync(recipientProofUrl))
                            Assert.Equal(HttpStatusCode.NotFound, otherScope.StatusCode);
                        using (var staleProof = await recipientFiles.GetAsync(recipientFile + "/owner-proof" + Query(1)))
                            Assert.Equal(HttpStatusCode.NotFound, staleProof.StatusCode);
                        using (var delivered = await recipientFiles.GetAsync(recipientProofUrl))
                        {
                            delivered.EnsureSuccessStatusCode();
                            Assert.True(delivered.Headers.CacheControl?.NoStore);
                            var statement = Assert.IsType<V8PinnedFileReadEndpoints.OwnerProofReply>(
                                await delivered.Content.ReadFromJsonAsync<V8PinnedFileReadEndpoints.OwnerProofReply>());
                            Assert.Equal(ownerFileProof.Signature, statement.Proof.Signature);
                            Assert.Equal(provenMetadata, statement.EncryptedMetadata);
                            ownerFileProof = statement.Proof;
                            provenMetadata = statement.EncryptedMetadata;
                        }
                        using (var invalidProofLogin = new CancellationTokenSource())
                        {
                            int countBeforeProof = observed.ChunkRequests.Count;
                            await Assert.ThrowsAsync<InvalidDataException>(() => receiverSession.OpenOwnerSignedRecipientFileAsync(
                                receiverBinding, received, selected, fileScope,
                                ownerFileProof with { Signature = new byte[ownerFileProof.Signature.Length] },
                                provenMetadata, slotPassword, invalidProofLogin.Token));
                            Assert.Equal(countBeforeProof, observed.ChunkRequests.Count);
                        }
                        using (var ownedProofReader = await receiverSession.OpenDeliveredRecipientFileAsync(
                            receiverBinding, received, selected, fileScope, slotPassword, loginLifetime.Token))
                        {
                            byte[] output = new byte[second.Length];
                            Assert.Equal(second.Length, await ownedProofReader.ReadAsync(0, output));
                            Assert.Equal(second, output);
                            Assert.Equal(SHA256.HashData(second), SHA256.HashData(output));
                        }
                        await VerifyMobileReceivedPreviewAsync(origin, otherToken, deployment, recipientPin, ownerPin,
                            ownerEnrollment.Card, slotId, file.FileId, anotherFile.FileId,
                            System.Text.Encoding.UTF8.GetString(slotPassword), second, NewHandler,
                            (nativeFixture || androidUiFixture) && mp4Fixture is not null ? videoFile.FileId : null,
                            (nativeFixture || androidUiFixture) ? mp4Fixture : null);
                        if (androidUiFixture)
                        {
                            await HoldForAndroidUiAsync(androidUiDirectory!, origin, cert, deployment, recipientPin, ownerPin,
                                ownerEnrollment.Card, slotId, volume, videoFile.FileId,
                                System.Text.Encoding.UTF8.GetString(slotPassword), mp4Fixture!);
                            return;
                        }
                        byte[] otherMetadata = verifiedBytes.ToArray();
                        otherMetadata[0] ^= 1;
                        await Assert.ThrowsAsync<InvalidDataException>(() => receiverSession.OpenRecipientPinnedFileAsync(
                            receiverBinding, received, fileScope, otherMetadata, slotPassword, loginLifetime.Token));
#if CISTANAS_ANDROID_RECIPIENT_HOST
                        Assert.False(nativeFixture, "Windows native fixture is unavailable in the portable Android test host.");
#else
                        if (nativeFixture)
                        {
                            // This test-only handoff uses the returning recipient's real HTTPS login,
                            // independently pinned signed state and obtained group key in-process.
                            int chunksBeforeViewer = observed.ChunkRequests.Count;
                            using var uiReader = await receiverSession.OpenSelectedRecipientFileAsync(receiverBinding,
                                received, selected, fileScope, verifiedBytes, slotPassword, loginLifetime.Token);
                            Assert.Equal(chunksBeforeViewer, observed.ChunkRequests.Count);
                            Guid ownerUiSlot = Guid.NewGuid();
                            byte[] ownerUiSalt = V8SlotIdentity.CreateSalt();
                            byte[] ownerUiPublic = V8SlotIdentity.DerivePublicKey(slotPassword, ownerUiSalt, 1, ownerUiSlot, otherId);
                            var ownerUiPolicy = new V8SlotPolicy(deployment, ownerUiSlot, otherId, SHA256.HashData(ownerUiPublic),
                                ownerUiSalt, 1, 1, 1, [ownerPin]);
                            var ownerUiProof = V8CommunicationIdentity.SignPolicy(recipientCommunication, receiverEnrollment.Salt,
                                receiverEnrollment.DerivationVersion, deployment, recipientPin, ownerUiPolicy);
                            Assert.Equal(V8ReceiverSlotCreation.Created, await receiverSession.CreateReceiverSlotAsync(receiverBinding,
                                new V8ReceiverSlotRegistration(ownerUiPolicy, ownerUiProof.Signature, ownerUiPublic, ownerUiProof.UserSet)));
                            await NativeV8RecipientViewerFixtureApp.RunAsync(uiReader, second, async ownerWindow =>
                            {
                                // Distinguish explicit receiver dialog opens from the unrelated mounted Viewer below.
                                using var inlineObserved = new ObserveV8DiscoveryFixtureRequests(NewHandler());
                                using var inlineSession = new CistaNasV8SigningIdentityClient(origin, otherToken, inlineObserved);
                                var inlineIdentity = Assert.IsType<V8OwnSigningIdentity>(await inlineSession.GetOwnAsync());
                                await NativeV8ReceivedSharesFixture.RunAsync(ownerWindow,
                                    new CistaNAS.Client.ViewModels.DesktopV8ReceiverSession(
                                        inlineSession, inlineIdentity, loginLifetime.Token), slotId, volume, ownerEnrollment.Card,
                                    file.FileId, System.Text.Encoding.UTF8.GetString(slotPassword), System.Text.Encoding.UTF8.GetString(second),
                                    inlineObserved.ChunkRequests.ToArray, imageFile.FileId, mp4Fixture is null ? null : videoFile.FileId,
                                    silentVideoUploaded ? silentVideoFile.FileId : null);
                                await NativeV8OwnerShareFixture.RunAsync(ownerWindow, origin, ownerToken, NewHandler,
                                    ownerEnrollment.Card, receiverEnrollment.Card, volume, ownerUiSlot,
                                    System.Text.Encoding.UTF8.GetString(password), System.Text.Encoding.UTF8.GetString(ownerCommunication));
                                var uiScope = new V8SlotGroupKeyScope(deployment, ownerUiSlot, volume, ownerId, 1, 1,
                                    V8SlotSignatures.GetPolicyDigest(ownerUiPolicy));
                                var uiSlot = Assert.IsType<V8ReceiverSlotRegistration>(
                                    await receiverSession.ReadReceiverSlotAsync(receiverBinding, ownerUiSlot));
                                var uiReceived = Assert.IsType<CistaNasV8SigningIdentityClient.V8ReceivedKey>(
                                    await receiverSession.ReadReceivedKeyAsync(receiverBinding, uiScope, uiSlot, ownerPin));
                                byte[] uiKey = receiverSession.OpenReceivedKey(receiverBinding, uiReceived, slotPassword);
                                try { Assert.True(CryptographicOperations.FixedTimeEquals(expectedKey.Borrow(), uiKey)); }
                                finally { CryptographicOperations.ZeroMemory(uiKey); }
                                using (var revokeObserved = new ObserveV8DiscoveryFixtureRequests(NewHandler()))
                                using (var revokeSession = new CistaNasV8SigningIdentityClient(origin, otherToken, revokeObserved))
                                {
                                    var revokeIdentity = Assert.IsType<V8OwnSigningIdentity>(await revokeSession.GetOwnAsync());
                                    await NativeV8ReceivedSharesFixture.RunRevokeAsync(ownerWindow,
                                        new CistaNAS.Client.ViewModels.DesktopV8ReceiverSession(revokeSession, revokeIdentity, loginLifetime.Token),
                                        ownerUiSlot, volume, ownerEnrollment.Card, file.FileId,
                                        System.Text.Encoding.UTF8.GetString(slotPassword), System.Text.Encoding.UTF8.GetString(second),
                                        revokeObserved.DeleteStatuses.ToArray);
                                }
                                Assert.Null(await receiverSession.ReadReceivedKeyAsync(receiverBinding, uiScope, uiSlot, ownerPin));
                                await ReadExactAsync(recipientFiles, recipientFile, file, 2, key, second);
                                await ReadExactAsync(ownerFiles, ownerFile, file, 2, key, second);
                                Guid newlyCreated = await NativeV8OwnerVolumesFixture.RunAsync(ownerWindow, origin, ownerToken,
                                    NewHandler, deployment, ownerId, ownerEnrollment.Card.Fingerprint,
                                    System.Text.Encoding.UTF8.GetString(password));
                                var discovered = Assert.IsType<V8OwnOwnerVolume>(
                                    await typedOwner.ReadOwnOwnerVolumeAsync(ownerBinding, newlyCreated));
                                using (var local = V8OwnerPasswordBootstrap.Open(discovered.Scope, discovered.PasswordWrap, password))
                                    Assert.Equal(32, local.Borrow().Length);
                                var uploadVolumeId = Guid.NewGuid();
                                string selectedPath = Path.Combine(root.FullName, "native-owner-selected.txt");
                                await File.WriteAllBytesAsync(selectedPath, second);
                                Guid uploadedId = await NativeV8OwnerSaveFixture.RunAsync(ownerWindow, origin, ownerToken,
                                    NewHandler, async client =>
                                    {
                                        var state = Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync());
                                        var bound = client.BindOwnerVolumes(state, deployment, ownerPin);
                                        var ownerDraft = client.PrepareOwnerVolume(bound, uploadVolumeId, password);
                                        Assert.Equal(V8OwnerVolumeCreation.Created, await client.CreateOwnerVolumeAsync(bound, ownerDraft));
                                        var bootstrap = Assert.IsType<V8OwnOwnerVolume>(
                                            await client.ReadOwnOwnerVolumeAsync(bound, uploadVolumeId));
                                        return (bound, bootstrap);
                                    }, selectedPath, System.Text.Encoding.UTF8.GetString(password),
                                        System.Text.Encoding.UTF8.GetString(ownerCommunication));
                                var openedUpload = Assert.IsType<V8OwnOwnerVolume>(
                                    await typedOwner.ReadOwnOwnerVolumeAsync(ownerBinding, uploadVolumeId));
                                using var uploadedGroupKey = V8OwnerPasswordBootstrap.Open(
                                    openedUpload.Scope, openedUpload.PasswordWrap, password);
                                byte[] openedKey = uploadedGroupKey.Borrow().ToArray();
                                try
                                {
                                    var uploadedFile = new V8FileDekContext(deployment, uploadVolumeId, uploadedId, 1);
                                    var names = Assert.IsType<V8VerifiedNamespace>(await typedOwner.ListVerifiedOwnerNamespaceAsync(
                                        ownerBinding, ownerEnrollment.Card, uploadVolumeId, 1, openedKey, loginLifetime.Token));
                                    Assert.Equal(new V8PinnedReadScope(uploadedFile, 1),
                                        Assert.Single(names.Entries.Where(e => e.RelativePath == Path.GetFileName(selectedPath))).FileScope);
                                    await ReadExactAsync(ownerFiles,
                                        $"/api/v8/owner/volumes/{uploadVolumeId:D}/files/{uploadedId:D}",
                                        uploadedFile, 1, openedKey, second);
                                    await DeniedAsync(ownerFiles,
                                        $"/api/v8/owner/volumes/{uploadVolumeId:D}/files/{uploadedId:D}" + Query(2),
                                        HttpStatusCode.NotFound);
                                }
                                finally { CryptographicOperations.ZeroMemory(openedKey); }
                                Console.WriteLine("Native Windows owner save: source-selected, explicit confirmation, commit-only retry, and full byte readback.");
                            });
                            Assert.Equal(new[] { 0, 1 }, observed.ChunkRequests.Skip(chunksBeforeViewer));
                            Console.WriteLine("V8 returning recipient: native Viewer rendered all 4133 verified bytes read over HTTPS.");
                        }
#endif
                        var atomicFile = new V8FileDekContext(deployment, volume, Guid.NewGuid(), file.KeyEpoch);
                        using var atomicSource = new MemoryStream(second, writable: false);
                        Assert.True(await typedOwner.IsSignedOwnerFileSaveAvailableAsync(ownerBinding, loginLifetime.Token));
                        var localDraft = await typedOwner.PrepareOwnerFileFromStreamAsync(ownerBinding, typedRead,
                            atomicFile, Guid.NewGuid(), 0, atomicSource, second.Length, password, loginLifetime.Token,
                            chunkSize: 4096);
                        string signedRoot = $"/api/v8/owner/volumes/{volume:D}/files/{atomicFile.FileId:D}/signed-saves/{localDraft.SaveId:D}";
                        using (var rejected = await ownerFiles.PutAsync(signedRoot + $"/admission?epoch={atomicFile.KeyEpoch}", localDraft.Admission()))
                            Assert.Equal(HttpStatusCode.BadRequest, rejected.StatusCode);
                        var atomicDraft = typedOwner.SignPreparedOwnerFileSave(ownerBinding, localDraft,
                            ownerCommunication, loginLifetime.Token);
                        await typedOwner.BeginOwnerFileSaveAsync(ownerBinding, atomicDraft, loginLifetime.Token);
                        for (int ordinal = 0; ordinal < atomicDraft.ChunkCount; ordinal++)
                            await typedOwner.StageOwnerFileChunkAsync(ownerBinding, atomicDraft, ordinal, loginLifetime.Token);
                        string atomicRecipient = $"/api/v8/receiver-slots/{slotId:D}/volumes/{volume:D}/files/{atomicFile.FileId:D}";
                        await DeniedAsync(recipientFiles, atomicRecipient + "/owner-proof" + Query(1), HttpStatusCode.NotFound);
                        Assert.Equal(new CistaNasV8SigningIdentityClient.OwnerFileSaveReceipt(1, false),
                            await typedOwner.CommitOwnerFileSaveAsync(ownerBinding, atomicDraft, loginLifetime.Token));
                        Assert.Equal(new CistaNasV8SigningIdentityClient.OwnerFileSaveReceipt(1, true),
                            await typedOwner.CommitOwnerFileSaveAsync(ownerBinding, atomicDraft, loginLifetime.Token));
                        using var atomicReader = await receiverSession.OpenDeliveredRecipientFileAsync(
                            receiverBinding, received, new(atomicFile.FileId, 1), new(atomicFile, 1), slotPassword, loginLifetime.Token);
                        byte[] atomicBytes = new byte[second.Length];
                        Assert.Equal(atomicBytes.Length, await atomicReader.ReadAsync(0, atomicBytes));
                        Assert.Equal(second, atomicBytes);
                        Assert.Equal(SHA256.HashData(second), SHA256.HashData(atomicBytes));
                        Console.WriteLine("V8 signed save and owner proof committed together; returning recipient full SHA matches.");
                    }
                    // The atomically committed new file advances the volume revision, while
                    // its exact replay does not. A challenge for the old revision must fail.
                    await DeniedAsync(recipientFiles, "/fixture/signed-current", HttpStatusCode.NotFound);
                    var currentAuthority = await scopeDb.V8VolumeAuthorities.AsNoTracking()
                        .SingleAsync(a => a.DeploymentId == deployment && a.VolumeId == volume);
                    Assert.Equal(expectedScope.AuthorityRevision + 1, currentAuthority.CatalogRevision);
                    expectedScope = expectedScope with { AuthorityRevision = currentAuthority.CatalogRevision!.Value };
                    var users = services.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
                    var account = Assert.IsType<ApplicationUser>(await users.FindByIdAsync(otherId));
                    Assert.True(await users.CheckPasswordAsync(account, "Synthetic-fixture-Password-8!"));
                    string otherDeviceToken = await LoginAsync("other-fixture");
                    var secondLogin = Guid.Parse(new JwtSecurityTokenHandler().ReadJwtToken(otherDeviceToken).Id);
                    Assert.NotEqual(expectedScope.LoginInstance, secondLogin);
                    using (var changedLogin = OpenSession(otherDeviceToken))
                        await DeniedAsync(changedLogin, "/fixture/signed-current", HttpStatusCode.NotFound);
                    var firstScope = expectedScope;
                    expectedScope = firstScope with { LoginInstance = secondLogin };
                    using var secondLifetime = new CancellationTokenSource();
                    pending = new(serverTrust, expectedScope, secondLifetime.Token);
                    using var secondDevice = OpenSession(otherDeviceToken);
                    var secondProof = Assert.IsType<FixtureEnvelope>(
                        await secondDevice.GetFromJsonAsync<FixtureEnvelope>("/fixture/signed-current"));
                    Assert.Equal(secondProof.Body, pending.VerifyOpaqueEnvelope(origin, serverCard,
                        expectedScope, secondProof.Body, secondProof.Signature));
                    await ReadExactAsync(secondDevice, recipientFile, file, 2, key, second);
                    expectedScope = firstScope;
                    pending = new(serverTrust, expectedScope, loginLifetime.Token);
                    var late = Assert.IsType<FixtureEnvelope>(await recipientFiles.GetFromJsonAsync<FixtureEnvelope>("/fixture/signed-current"));
                    loginLifetime.Cancel(); // Local logout cancels only the first session's proof.
                    Assert.Null(pending.VerifyOpaqueEnvelope(origin, serverCard, firstScope, late.Body, late.Signature));
                    Assert.False(secondLifetime.IsCancellationRequested);
                    // A local lifetime cancellation does not revoke a previously issued bearer.
                    using (var stillValidBearer = await recipientFiles.GetAsync(recipientFile + Query(2)))
                        Assert.Equal(HttpStatusCode.OK, stillValidBearer.StatusCode);
                    await ReadExactAsync(secondDevice, recipientFile, file, 2, key, second);
                    // Ordinary authenticated recipient voluntarily removes their
                    // own delivered attachment. The owner and a stale epoch cannot
                    // use this route to mutate the recipient's slot.
                    string revokePath = $"/api/v8/receiver-slots/{slotId:D}/volumes/{volume:D}?epoch=1";
                    using (var wrongActor = await ownerFiles.DeleteAsync(revokePath))
                        Assert.Equal(HttpStatusCode.NotFound, wrongActor.StatusCode);
                    using (var wrongEpoch = await secondDevice.DeleteAsync(revokePath.Replace("epoch=1", "epoch=2")))
                        Assert.Equal(HttpStatusCode.NotFound, wrongEpoch.StatusCode);
                    using var secondTyped = new CistaNasV8SigningIdentityClient(origin, otherDeviceToken, NewHandler());
                    var secondBinding = secondTyped.BindReceiverSlots(Assert.IsType<V8OwnSigningIdentity>(
                        await secondTyped.GetOwnAsync()), deployment, recipientPin);
                    var secondSlot = Assert.IsType<V8ReceiverSlotRegistration>(await secondTyped.ReadReceiverSlotAsync(secondBinding, slotId));
                    var secondAttachment = Assert.IsType<CistaNasV8SigningIdentityClient.V8ReceivedKey>(
                        await secondTyped.ReadReceivedKeyAsync(secondBinding, expectedShare, secondSlot, ownerPin));
                    using var heldRecipient = await secondTyped.OpenDeliveredRecipientFileAsync(secondBinding, secondAttachment,
                        new(file.FileId, 2), new(file, 2), slotPassword, secondLifetime.Token, allowAuthenticatedRamCache: false);
                    byte[] heldBytes = new byte[second.Length];
                    Assert.Equal(heldBytes.Length, await heldRecipient.ReadAsync(0, heldBytes));
                    Assert.Equal(second, heldBytes);
                    var originalCount = await scopeDb.V8VolumeSlots.AsNoTracking().Where(x => x.SlotId == slotId).Select(x => x.VolumeCount).SingleAsync();
                    var originalKeys = (await storage.ListAsync(null)).Order(StringComparer.Ordinal).ToArray();
                    Assert.True(await secondTyped.RevokeReceivedVolumeAsync(secondBinding, secondAttachment, secondLifetime.Token));
                    Assert.True(await secondTyped.RevokeReceivedVolumeAsync(secondBinding, secondAttachment, secondLifetime.Token));
                    Assert.Equal(originalCount - 1, await scopeDb.V8VolumeSlots.AsNoTracking().Where(x => x.SlotId == slotId).Select(x => x.VolumeCount).SingleAsync());
                    var revokedGrant = await scopeDb.Set<V8SlotVolume>().AsNoTracking().SingleAsync(x => x.SlotId == slotId && x.VolumeId == volume);
                    Assert.True(revokedGrant.IsRevoked);
                    Assert.Null(revokedGrant.SignedEnvelope);
                    byte[] untouched = Enumerable.Repeat((byte)0xA6, 64).ToArray(), deniedBuffer = untouched.ToArray();
                    var deniedRead = await Assert.ThrowsAsync<HttpRequestException>(async () =>
                    {
                        _ = await heldRecipient.ReadAsync(4096, deniedBuffer, secondLifetime.Token);
                    });
                    Assert.Equal(HttpStatusCode.NotFound, deniedRead.StatusCode);
                    Assert.Equal(untouched, deniedBuffer);
                    Assert.Equal(originalKeys, (await storage.ListAsync(null)).Order(StringComparer.Ordinal).ToArray());
                    Console.WriteLine("V8_RISK_RECIPIENT_REVOKE ID=R-177 ACTUAL_HTTPS_DELETE REPLAY_IDEMPOTENT OWNER_WRONG_EPOCH_DENIED OLD_HANDLE_404_UNCHANGED QUOTA_ONCE OBJECT_KEYS_EXACT");
                    Assert.Empty((await FilePageAsync(recipientFiles)).Items);
                    Assert.Empty((await receiverSession.ListReceivedVolumeHintsAsync(receiverBinding, receiverSlot))!.Items);
                    var noCurrent = await new V8RecipientFileReadService(scopeDb, storage).DescribeAsync(
                        file, otherId, slotId, 2, CancellationToken.None);
                    Assert.Null(noCurrent);
                    await DeniedAsync(secondDevice, recipientFile + "/chunks/1" + Query(2), HttpStatusCode.NotFound);
                    await DeniedAsync(recipientFiles, "/fixture/signed-current", HttpStatusCode.NotFound);
                    await DeniedAsync(recipientFiles, recipientFile + Query(2), HttpStatusCode.NotFound);
                    await DeniedAsync(recipientFiles, recipientFile + "/chunks/1" + Query(2), HttpStatusCode.NotFound);
                    await ReadExactAsync(ownerFiles, ownerFile, file, 2, key, second);
                    Console.WriteLine($"V8_RISK_RECIPIENT_REVOKE OWNER_FULL_SHA={Convert.ToHexString(SHA256.HashData(second))}");
                    var db = services.ServiceProvider.GetRequiredService<AppDbContext>();
                    Assert.True(await new V8VolumeAuthorityStore(db).RetireAsync(deployment, volume, ownerId, 1));
                    await DeniedAsync(ownerFiles, ownerFile + Query(2), HttpStatusCode.NotFound);
                    await DeniedAsync(ownerFiles, ownerFile + "/chunks/1" + Query(2), HttpStatusCode.NotFound);
                }
                finally { CryptographicOperations.ZeroMemory(key); }

            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(password);
            CryptographicOperations.ZeroMemory(ownerCommunication);
            CryptographicOperations.ZeroMemory(recipientCommunication);
            CryptographicOperations.ZeroMemory(slotPassword);
            await app.StopAsync();
            root.Delete(recursive: true);
        }


    }

    private sealed record FixtureEnvelope(byte[] Body, byte[] Signature);

    private static string Query(long generation) => FormattableString.Invariant($"?epoch=1&generation={generation}");

    private static async Task DeniedAsync(HttpClient session, string url, HttpStatusCode expected)
    {
        using var response = await session.GetAsync(url);
        Assert.Equal(expected, response.StatusCode);
    }

    private static async Task<V8PinnedFileReader> OpenVerifiedReaderAsync(HttpClient session, string url,
        V8FileDekContext file, long generation, byte[] groupKey, List<int> fetched,
        CancellationToken lifetime, byte[]? signedOpaque = null, int expectedChunkCount = 2)
    {
        using var response = await session.GetAsync(url + Query(generation));
        response.EnsureSuccessStatusCode();
        Assert.True(response.Headers.CacheControl?.NoStore);
        var descriptor = Assert.IsType<V8PinnedFileReadEndpoints.Descriptor>(
            await response.Content.ReadFromJsonAsync<V8PinnedFileReadEndpoints.Descriptor>());
        var scope = new V8PinnedReadScope(file, generation);
        Assert.Equal(scope, descriptor.Scope);
        Assert.Equal(expectedChunkCount, descriptor.Chunks.Length);
        if (signedOpaque is not null) Assert.Equal(signedOpaque, descriptor.EncryptedMetadata);
        byte[] dek = V8FileDekRecords.Unwrap(descriptor.Dek, groupKey, scope.File);
        V8ReadLayoutCommitment commitment;
        try
        {
            var opaque = E2eeCrypto.DecryptStrictPinnedChunk(descriptor.EncryptedMetadata, dek, int.MaxValue, 0);
            try { commitment = Assert.IsType<V8ReadLayoutCommitment>(JsonSerializer.Deserialize<V8ReadLayoutCommitment>(opaque)); }
            finally { CryptographicOperations.ZeroMemory(opaque); }
        }
        finally { CryptographicOperations.ZeroMemory(dek); }
        // This bounded full-replacement fixture uses revision zero for each chunk.
        // A future wire schema for partial writes must carry and authenticate the actual per-chunk revision.
        var pinned = V8ReadManifestCommitment.Bind(scope, commitment, descriptor.Dek,
            descriptor.Chunks.Select(c => new V8PinnedChunkMetadata(c.Ordinal, 0, c.CiphertextSha256)).ToArray());
        return V8PinnedFileReader.Open(scope, pinned, groupKey, async (request, buffer, ct) =>
        {
            fetched.Add(request.Ordinal);
            Assert.Equal(descriptor.Chunks[request.Ordinal].CiphertextLength, request.BodyLength);
            using var reply = await session.GetAsync(url + $"/chunks/{request.Ordinal}" + Query(request.Scope.ContentGeneration),
                HttpCompletionOption.ResponseHeadersRead, ct);
            reply.EnsureSuccessStatusCode();
            Assert.True(reply.Headers.CacheControl?.NoStore);
            Assert.Equal(request.BodyLength, reply.Content.Headers.ContentLength);
            Assert.Equal(generation.ToString(CultureInfo.InvariantCulture),
                Assert.Single(reply.Headers.GetValues("X-Cista-V8-Generation")));
            Assert.Equal(request.Ordinal.ToString(CultureInfo.InvariantCulture),
                Assert.Single(reply.Headers.GetValues("X-Cista-V8-Ordinal")));
            await using var body = await reply.Content.ReadAsStreamAsync(ct);
            await body.ReadExactlyAsync(buffer, ct);
            Assert.Equal(0, await body.ReadAsync(new byte[1], ct));
            return new V8PinnedChunkReceipt(request, buffer.Length);
        }, lifetime);
    }

    private static async Task ReadExactAsync(HttpClient session, string url, V8FileDekContext file, long generation,
        byte[] groupKey, byte[] expected)
    {
        using var sessionLife = new CancellationTokenSource();
        var fetched = new List<int>();
        using var reader = await OpenVerifiedReaderAsync(session, url, file, generation, groupKey, fetched, sessionLife.Token);
        byte[] seek = new byte[13];
        Assert.Equal(seek.Length, await reader.ReadAsync(4106, seek));
        Assert.Equal(expected.AsSpan(4106, seek.Length).ToArray(), seek);
        Assert.Equal(1, Assert.Single(fetched));
        fetched.Clear();
        Assert.Equal(seek.Length, await reader.ReadAsync(4090, seek));
        Assert.Equal(expected.AsSpan(4090, seek.Length).ToArray(), seek);
        Assert.Equal(new[] { 0, 1 }, fetched);
        byte[] all = new byte[expected.Length];
        Assert.Equal(expected.Length, await reader.ReadAsync(0, all));
        Assert.Equal(expected, all);
        Assert.Equal(SHA256.HashData(expected), SHA256.HashData(all));
        Assert.Equal(0, await reader.ReadAsync(expected.Length, seek));
    }

    private sealed record OwnerRead(V8OwnerBootstrapScope Scope, V8OwnerPasswordWrap PasswordWrap);
    private sealed record Error(string Code);

    private static X509Certificate2 CreateLocalCertificate()
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=127.0.0.1", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        names.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new("1.3.6.1.5.5.7.3.1") }, false));
        using var generated = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(20));
        // Schannel needs a disposable key-set handle. No certificate trust is installed.
        byte[] pfx = generated.Export(X509ContentType.Pkcs12);
        try
        {
            return X509CertificateLoader.LoadPkcs12(pfx, string.Empty, OperatingSystem.IsWindows()
                ? X509KeyStorageFlags.UserKeySet : X509KeyStorageFlags.DefaultKeySet);
        }
        finally { CryptographicOperations.ZeroMemory(pfx); }
    }
    private sealed class LoseV8CommitResponse(HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        public bool DropNextCommit { get; set; }
        public bool Dropped { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var response = await base.SendAsync(request, ct);
            if (!DropNextCommit || request.RequestUri?.AbsolutePath.EndsWith("/commit", StringComparison.Ordinal) != true
                || response.StatusCode != HttpStatusCode.OK) return response;
            DropNextCommit = false;
            Dropped = true;
            response.Dispose();
            throw new HttpRequestException("Synthetic lost response after a real V8 commit.");
        }
    }

    private sealed class ObserveV8DiscoveryFixtureRequests(HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        private int _envelopeRequests;
        private int _fileListRequests;
        public int EnvelopeRequests => Volatile.Read(ref _envelopeRequests);
        public int FileListRequests => Volatile.Read(ref _fileListRequests);
        public System.Collections.Concurrent.ConcurrentQueue<int> ChunkRequests { get; } = new();
        public System.Collections.Concurrent.ConcurrentQueue<int> DeleteStatuses { get; } = new();
        public bool HoldNextPage { get; set; }
        public TaskCompletionSource PageHeld { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource ReleasePage { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            string? path = request.RequestUri?.AbsolutePath;
            if (path?.EndsWith("/key-envelope", StringComparison.Ordinal) == true)
                Interlocked.Increment(ref _envelopeRequests);
            if (path?.Contains("/volumes/", StringComparison.Ordinal) == true
                && path.EndsWith("/files", StringComparison.Ordinal))
                Interlocked.Increment(ref _fileListRequests);
            if (path is not null && path.Contains("/chunks/", StringComparison.Ordinal)
                && int.TryParse(path[(path.LastIndexOf('/') + 1)..], out int ordinal))
                ChunkRequests.Enqueue(ordinal);
            var response = await base.SendAsync(request, ct);
            if (request.Method == HttpMethod.Delete && path?.StartsWith("/api/v8/receiver-slots/", StringComparison.Ordinal) == true)
                DeleteStatuses.Enqueue((int)response.StatusCode);
            if (!HoldNextPage || path?.EndsWith("/received-volumes", StringComparison.Ordinal) != true)
                return response;
            HoldNextPage = false;
            try
            {
                response.EnsureSuccessStatusCode();
                PageHeld.TrySetResult();
                await ReleasePage.Task.WaitAsync(TimeSpan.FromSeconds(20));
                return response;
            }
            catch { response.Dispose(); throw; }
        }
    }
}
