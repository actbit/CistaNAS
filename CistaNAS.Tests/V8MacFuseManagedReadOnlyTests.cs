using Microsoft.Data.Sqlite;
using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;
using Xunit;
using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Services;
using CistaNAS.Web.Models;
using CistaNAS.Web.Api;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.Security;
using System.Security.Claims;
using System.Security.Cryptography.X509Certificates;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;

namespace CistaNAS.Tests;

using CistaNAS.FileSystem.Fuse;
using CistaNAS.Client.Api;

public sealed class MacFuseManagedOnlyFactAttribute : FactAttribute
{
    public MacFuseManagedOnlyFactAttribute()
    {
        if (!OperatingSystem.IsMacOS() || MacFuseNativeContext.HasKnownRuntimeFiles())
            Skip = "Managed macFUSE fixture requires a hosted macOS pool with native support absent.";
    }
}

public sealed class V8MacFuseManagedReadOnlyTests
{
    [MacFuseManagedOnlyFact]
    public async Task ExplicitMacOwnerReadOnlyBackendWorksWithoutAllocatingNativeContext()
    {
        Assert.True(OperatingSystem.IsMacOS());
        const string owner = "v8-macfuse-synthetic-owner", name = "macfuse-ro-note.bin", pw = "Synthetic-mac-Fixture-18!";
        using var lifecycle = new CancellationTokenSource();
        var root = Directory.CreateTempSubdirectory("qa-v8-macfuse-managed-");
        string dbPath = Path.Combine(root.FullName, "catalog.sqlite");
        var mountDirectory = root.CreateSubdirectory("private-managed-mount");
        mountDirectory.UnixFileMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
        using var cert = CreateServerCertificate(Path.Combine(root.FullName, "test-public-ca.pem"));
        byte[] jwtKey = RandomNumberGenerator.GetBytes(32), phrase = "synthetic owner phrase"u8.ToArray(),
            volumePass = "synthetic separately entered volume password"u8.ToArray();
        byte[] original = Enumerable.Range(0, 2 * 65536 + 19).Select(i => (byte)(i * 37 + 23)).ToArray();
        Guid deployment = Guid.NewGuid(), volume = Guid.NewGuid();
        var enrollment = V8CommunicationIdentity.CreateEnrollment(phrase, V8CommunicationIdentity.CreateSalt(), 1, deployment, owner);
        var ownerPin = new V8SlotSignerPin(owner, enrollment.Card.Fingerprint);
        var storage = new LocalStorageProvider(Path.Combine(root.FullName, "objects"), enableImmutableCreate: true);
        try
        {
            {
                await using var setupHost = BuildHttps(writes: true, createNamed: true);
                await using (var setup = setupHost.Services.CreateAsyncScope())
                {
                    var db = setup.ServiceProvider.GetRequiredService<AppDbContext>();
                    await db.Database.MigrateAsync();
                    var users = setup.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
                    Assert.True((await users.CreateAsync(new() { Id = owner, UserName = owner }, pw)).Succeeded);
                    var registry = setup.ServiceProvider.GetRequiredService<V8SigningIdentityRegistry>();
                    Assert.Equal(V8EnrollmentResult.Created, await registry.RegisterOwnAsync(deployment, owner, enrollment, default));
                }
                await setupHost.StartAsync();
                using var client = await LoginOwnerAsync(setupHost);
                var scope = client.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync()), deployment, ownerPin);
                Assert.Equal(V8OwnerVolumeCreation.Created, await client.CreateOwnerVolumeAsync(scope,
                    client.PrepareOwnerVolume(scope, volume, volumePass)));
                var vol = Assert.IsType<V8OwnOwnerVolume>(await client.ReadOwnOwnerVolumeAsync(scope, volume));
                using var input = new MemoryStream(original, writable: false);
                var draft = await client.PrepareNamedOwnerRootFileAsync(scope, vol, name, input, input.Length,
                    volumePass, phrase, lifecycle.Token, chunkSize: 65536);
                await client.BeginOwnerFileSaveAsync(scope, draft, lifecycle.Token);
                for (int i = 0; i < draft.ChunkCount; i++) await client.StageOwnerFileChunkAsync(scope, draft, i, lifecycle.Token);
                Assert.Equal(1, (await client.CommitOwnerFileSaveAsync(scope, draft, lifecycle.Token)).Generation);
                await setupHost.StopAsync();
            }
            {
                await using var host = BuildHttps(writes: false);
                await host.StartAsync();
                using var client = await LoginOwnerAsync(host);
                var scope = client.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync()), deployment, ownerPin);
                var vol = Assert.IsType<V8OwnOwnerVolume>(await client.ReadOwnOwnerVolumeAsync(scope, volume));
                await using var managed = await V8FuseVerifiedOwnerMount.OpenAsync(mountDirectory.FullName, true,
                    client, scope, vol, enrollment.Card, _ => ValueTask.FromResult(volumePass.ToArray()),
                    _ => throw new InvalidOperationException("The Mac owner mount must stay read-only."), lifecycle.Token,
                    readOnly: true, platform: E2eeFusePlatform.MacFuse);
                var backend = managed.Projection;
                Assert.True(backend.Options.ReadOnly);
                Assert.False(backend.Options.AllowOther);
                Assert.Equal(E2eeFusePlatform.MacFuse, backend.Options.Platform);
                Assert.Equal(name, Assert.Single(await backend.ReadDirAsync("/")).Name);
                Assert.Equal(original.Length, (await backend.GetAttrAsync("/" + name)).Length);
                await Assert.ThrowsAsync<UnauthorizedAccessException>(() => backend.OpenAsync("/" + name,
                    write: true, create: false, truncate: false));
                using var hostBoundary = new MacFuseMountHost();
                Assert.False(MacFuseNativeContext.HasKnownRuntimeFiles());
                await Assert.ThrowsAsync<PlatformNotSupportedException>(() => hostBoundary.MountV8ReadOnlyAsync(backend, lifecycle.Token));
                Assert.Empty(mountDirectory.EnumerateFileSystemInfos()); // No native mount or file publication.
                ulong handle = await backend.OpenAsync("/" + name, write: false, create: false, truncate: false);
                try
                {
                    Assert.Equal(original.Length, backend.GetOpenFileAttr(handle).Length);
                    using var digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                    byte[] bytes = new byte[65536];
                    for (long off = 0; off < original.Length;)
                    {
                        int read = await backend.ReadAsync(handle, bytes, off, lifecycle.Token);
                        Assert.True(read > 0);
                        digest.AppendData(bytes.AsSpan(0, read));
                        off += read;
                    }
                    byte[] actual = digest.GetHashAndReset();
                    Assert.Equal(SHA256.HashData(original), actual);
                    CryptographicOperations.ZeroMemory(bytes);
                    Console.WriteLine($"V8_MACFUSE_MANAGED_ONLY_READ_ONLY_SHA {Convert.ToHexString(actual)} NATIVE_DRIVER_ABSENT");
                }
                finally { await backend.ReleaseAsync(handle); }
                await host.StopAsync();
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(jwtKey);
            CryptographicOperations.ZeroMemory(phrase);
            CryptographicOperations.ZeroMemory(volumePass);
            root.Delete(recursive: true);
        }

        async Task<CistaNasV8SigningIdentityClient> LoginOwnerAsync(WebApplication host)
        {
            var endpoint = new Uri(Assert.Single(host.Services.GetRequiredService<IServer>().Features
                .Get<IServerAddressesFeature>()!.Addresses));
            using var http = new HttpClient(PinFixture()) { BaseAddress = endpoint };
            using var response = await http.PostAsJsonAsync("/api/v1/auth/login", new LoginRequest(owner, pw));
            response.EnsureSuccessStatusCode();
            var reply = Assert.IsType<LoginResponse>(await response.Content.ReadFromJsonAsync<LoginResponse>());
            return new CistaNasV8SigningIdentityClient(endpoint, reply.AccessToken, PinFixture());
        }

        HttpClientHandler PinFixture() => new()
        {
            AllowAutoRedirect = false, UseProxy = false, UseCookies = false,
            ServerCertificateCustomValidationCallback = (_, peer, _, errors) =>
                peer is not null && (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) == SslPolicyErrors.None
                && CryptographicOperations.FixedTimeEquals(peer.GetCertHash(HashAlgorithmName.SHA256), cert.GetCertHash(HashAlgorithmName.SHA256))
        };
        WebApplication BuildHttps(bool writes, bool createNamed = false)
        {
            const string issuer = "sequential-commit-fixture";
            const string audience = "sequential-commit-loopback-client";
            var builder = WebApplication.CreateBuilder(new WebApplicationOptions { Args = [] });
            builder.Configuration["AllowedHosts"] = "127.0.0.1";
            builder.WebHost.ConfigureKestrel(o =>
            {
                o.Limits.MaxRequestBodySize = 2L * 1024 * 1024;
                o.Listen(IPAddress.Loopback, 0, l => l.UseHttps(cert!));
            });
            string path = dbPath;
            var options = new CistaNasOptions
            {
                DataRoot = root.FullName,
                Database = new DatabaseOptions { Provider = "sqlite", ConnectionString = path },
            };
            options.V8.DeploymentId = deployment;
            options.Jwt.Issuer = issuer;
            options.Jwt.Audience = audience;
            options.Jwt.AccessTokenMinutes = 5;
            options.V8.EnrollmentEnabled = true;
            options.V8.ReceiverSlotManagementEnabled = true;
            builder.Services.AddSingleton(Microsoft.Extensions.Options.Options.Create(options));
            builder.Services.AddSingleton(new JwtSigningKey(jwtKey));
            builder.Services.AddCistaNasServices(options);
            builder.Services.AddScoped<V8VolumeBootstrap>();
            builder.Services.AddScoped<V8SigningIdentityRegistry>();
            builder.Services.AddScoped<V8VolumeSlotRegistry>();
            builder.Services.AddScoped<V8SignedAttachmentService>();
            builder.Services.ConfigureDbContext<AppDbContext>(o => o.UseSqlite(
                new SqliteConnectionStringBuilder { DataSource = path, Pooling = false }.ToString(),
                sqlite => sqlite.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite")));
            builder.Services.AddDataProtection().UseEphemeralDataProtectionProvider();
            builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer(o =>
            {
                o.TokenValidationParameters = new TokenValidationParameters
                {
                    ValidIssuer = issuer, ValidAudience = audience, IssuerSigningKey = new SymmetricSecurityKey(jwtKey),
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
            var app = builder.Build();
            app.UseRouting();
            app.UseAuthentication();
            app.UseAuthorization();
            app.UseRateLimiter();
            app.MapCistaNasApi(app.MapGroup("/api/v1"));
            app.MapV8SigningIdentity(deployment);
            app.MapV8OwnerVolumes(deployment);
            app.MapV8ReceiverSlots(deployment);
            app.MapV8NamespaceReads(deployment, storage);
            app.MapV8PinnedFileReads(deployment, storage);
            if (createNamed) app.MapV8NamedAdmittedFileWrites(deployment, storage);
            if (writes) app.MapV8SignedAdmittedFileWrites(deployment, storage);
            return app;
        }


    }

    [DllImport("libc", EntryPoint = "open", SetLastError = true)]
    private static extern int OpenExistingReadWrite([MarshalAs(UnmanagedType.LPUTF8Str)] string path, int flags);

    [DllImport("libc", EntryPoint = "fsync", SetLastError = true)]
    private static extern int FlushExistingHandle(SafeFileHandle handle);


    private static X509Certificate2 CreateServerCertificate(string caPem)
    {
        using var caKey = RSA.Create(2048);
        var caReq = new CertificateRequest("CN=CistaNAS isolated fixture CA", caKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        caReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        caReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        caReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(caReq.PublicKey, false));
        var now = DateTimeOffset.UtcNow;
        using var ca = caReq.CreateSelfSigned(now.AddMinutes(-2), now.AddMinutes(30));
        File.WriteAllText(caPem, ca.ExportCertificatePem());
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=127.0.0.1", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        names.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.1") }, false));
        using var leaf = request.Create(ca, now.AddMinutes(-1), now.AddMinutes(20), RandomNumberGenerator.GetBytes(16));
        using var linked = leaf.CopyWithPrivateKey(key);
        byte[] pfx = linked.Export(X509ContentType.Pkcs12);
        try
        {
            return X509CertificateLoader.LoadPkcs12(pfx, string.Empty, OperatingSystem.IsWindows()
                ? X509KeyStorageFlags.UserKeySet : X509KeyStorageFlags.DefaultKeySet);
        }
        finally { CryptographicOperations.ZeroMemory(pfx); }
    }
}
