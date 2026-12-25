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

using DokanNet;
using DokanFileAccess = DokanNet.FileAccess;
using CistaNAS.Client;
using CistaNAS.Client.Api;

public sealed class V8DokanManagedReadOnlyTests
{
    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task ExistingOwnerSessionServesManagedCallbacksWithoutLoadingDokan(bool write, bool sequential)
    {
        const string owner = "v8-dokan-synthetic-owner", name = "dokan-ro-note.bin", pw = "Synthetic-dokan-Fixture-18!";
        using var lifecycle = new CancellationTokenSource();
        var root = Directory.CreateTempSubdirectory("qa-v8-dokan-managed-");
        string dbPath = Path.Combine(root.FullName, "catalog.sqlite");
        using var cert = CreateServerCertificate(Path.Combine(root.FullName, "test-public-ca.pem"));
        byte[] jwtKey = RandomNumberGenerator.GetBytes(32), phrase = "synthetic owner phrase"u8.ToArray(),
            volumePass = "synthetic separately entered volume password"u8.ToArray();
        byte[] original = Enumerable.Range(0, 2 * 65536 + 19).Select(i => (byte)(i * 37 + 23)).ToArray();
        Guid deployment = Guid.NewGuid(), volume = Guid.NewGuid();
        var enrollment = V8CommunicationIdentity.CreateEnrollment(phrase, V8CommunicationIdentity.CreateSalt(), 1, deployment, owner);
        var ownerPin = new V8SlotSignerPin(owner, enrollment.Card.Fingerprint);
        var storage = new LocalStorageProvider(Path.Combine(root.FullName, "objects"), enableImmutableCreate: true);
        V8PinnedReadScope? seededTarget = null;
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
                seededTarget = new(draft.File, 2);
                await setupHost.StopAsync();
            }
            if (write && !sequential)
            {
                // Two separate signed path projections. Cleanup never publishes; only the explicit flush does.
                byte[] next = original[..^17].Select((b, offset) => (byte)(b ^ (offset % 211))).ToArray();
                string mountedPath = "\\" + name;
                await using (var writing = BuildHttps(writes: true))
                {
                    await writing.StartAsync();
                    using var client = await LoginOwnerAsync(writing);
                    var scope = client.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync()), deployment, ownerPin);
                    var vol = Assert.IsType<V8OwnOwnerVolume>(await client.ReadOwnOwnerVolumeAsync(scope, volume));
                    var mode = DokanFileAccess.ReadData | DokanFileAccess.WriteData;
                    using var abandoned = await V8DokanReadOnlyFileSystem.OpenPrivateWriteFixtureAsync(client, scope, vol,
                        enrollment.Card, volumePass, mountedPath, _ => ValueTask.FromResult(volumePass.ToArray()),
                        _ => ValueTask.FromResult(phrase.ToArray()), lifecycle.Token);
                    var edit = new CallbackInfo();
                    Assert.Equal(DokanResult.Success, abandoned.CreateFile(mountedPath, mode, FileShare.None,
                        FileMode.Open, FileOptions.None, FileAttributes.Normal, edit));
                    Assert.Equal(DokanResult.Success, abandoned.WriteFile(mountedPath, next, out int written, 0, edit));
                    Assert.Equal(next.Length, written);
                    abandoned.Cleanup(mountedPath, edit);
                    abandoned.CloseFile(mountedPath, edit);

                    using var commit = await V8DokanReadOnlyFileSystem.OpenPrivateWriteFixtureAsync(client, scope, vol,
                        enrollment.Card, volumePass, mountedPath, _ => ValueTask.FromResult(volumePass.ToArray()),
                        _ => ValueTask.FromResult(phrase.ToArray()), lifecycle.Token);
                    var writer = new CallbackInfo();
                    Assert.Equal(DokanResult.Success, commit.CreateFile(mountedPath, mode, FileShare.None,
                        FileMode.Open, FileOptions.None, FileAttributes.Normal, writer));
                    Assert.Equal(DokanResult.SharingViolation, commit.CreateFile(mountedPath, DokanFileAccess.GenericRead,
                        FileShare.Read, FileMode.Open, FileOptions.None, FileAttributes.Normal, new CallbackInfo()));
                    var previous = new byte[original.Length];
                    Assert.Equal(DokanResult.Success, commit.ReadFile(mountedPath, previous, out int oldCount, 0, writer));
                    Assert.Equal(original.Length, oldCount);
                    Assert.Equal(SHA256.HashData(original), SHA256.HashData(previous));
                    Console.WriteLine($"V8_DOKAN_CLEANUP_BASIS_SHA {Convert.ToHexString(SHA256.HashData(previous))}");
                    Assert.Equal(DokanResult.Success, commit.WriteFile(mountedPath, next, out written, 0, writer));
                    Assert.Equal(next.Length, written);
                    Assert.Equal(DokanResult.Success, commit.SetEndOfFile(mountedPath, next.Length, writer));
                    Assert.Equal(DokanResult.Success, commit.FlushFileBuffers(mountedPath, writer));
                    Assert.Equal(DokanResult.Success, commit.FlushFileBuffers(mountedPath, writer));
                    Assert.Equal(DokanResult.Success, commit.FindFiles("\\", out var refreshed, new CallbackInfo { IsDirectory = true }));
                    var refreshedFile = Assert.Single(refreshed);
                    Assert.Equal(name, refreshedFile.FileName);
                    Assert.Equal(next.LongLength, refreshedFile.Length);
                    Assert.Equal(DokanResult.Success, commit.GetFileInformation(mountedPath, out var refreshedStat, new CallbackInfo()));
                    Assert.Equal(next.LongLength, refreshedStat.Length);
                    // A post-flush edit is discarded by Close just like the first unflushed write.
                    Assert.Equal(DokanResult.Success, commit.WriteFile(mountedPath, [99], out written, 0, writer));
                    commit.Cleanup(mountedPath, writer);
                    var reopened = new CallbackInfo();
                    Assert.Equal(DokanResult.Success, commit.CreateFile(mountedPath, DokanFileAccess.GenericRead, FileShare.Read,
                        FileMode.Open, FileOptions.None, FileAttributes.Normal, reopened));
                    var sameSessionBytes = new byte[next.Length];
                    Assert.Equal(DokanResult.Success, commit.ReadFile(mountedPath, sameSessionBytes, out int freshCount, 0, reopened));
                    Assert.Equal(next.Length, freshCount);
                    Assert.Equal(SHA256.HashData(next), SHA256.HashData(sameSessionBytes));
                    commit.CloseFile(mountedPath, reopened);
                    Console.WriteLine($"V8_DOKAN_REFRESHED_LIST_AND_REOPEN_SHA {freshCount} {Convert.ToHexString(SHA256.HashData(sameSessionBytes))}");
                    await writing.StopAsync();
                }
                original = next;
            }
            if (sequential)
            {
                // Real authenticated private sequential route, genuine managed
                // Dokan callbacks only. Never load/install the native driver.
                var target = Assert.IsType<V8PinnedReadScope>(seededTarget);
                byte[] next = Enumerable.Range(0, 5 * 1024 * 1024 + 19).Select(i => (byte)(i * 31 + 17)).ToArray();
                string mountedPath = "\\" + name;
                await using (var writing = BuildHttps(writes: true, sequentialTarget: target))
                {
                    await writing.StartAsync();
                    using var client = await LoginOwnerAsync(writing);
                    var scope = client.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync()), deployment, ownerPin);
                    var vol = Assert.IsType<V8OwnOwnerVolume>(await client.ReadOwnOwnerVolumeAsync(scope, volume));
                    var mode = DokanFileAccess.WriteData;
                    using (var abandoned = await V8DokanReadOnlyFileSystem.OpenPrivateSequentialWriteFixtureAsync(
                        client, scope, vol, enrollment.Card, volumePass, _ => ValueTask.FromResult(phrase.ToArray()), lifecycle.Token))
                    {
                        var edit = new CallbackInfo();
                        Assert.Equal(DokanResult.Success, abandoned.CreateFile(mountedPath, mode, FileShare.None,
                            FileMode.Open, FileOptions.None, FileAttributes.Normal, edit));
                        Assert.Equal(DokanResult.Success, abandoned.SetEndOfFile(mountedPath, next.Length, edit));
                        Assert.Equal(DokanResult.Success, abandoned.WriteFile(mountedPath, next[..65536], out int written, 0, edit));
                        Assert.Equal(65536, written);
                        abandoned.Cleanup(mountedPath, edit);
                        abandoned.CloseFile(mountedPath, edit);
                        var previous = new CallbackInfo();
                        Assert.Equal(DokanResult.Success, abandoned.CreateFile(mountedPath, DokanFileAccess.GenericRead, FileShare.Read,
                            FileMode.Open, FileOptions.None, FileAttributes.Normal, previous));
                        var old = new byte[original.Length];
                        Assert.Equal(DokanResult.Success, abandoned.ReadFile(mountedPath, old, out int read, 0, previous));
                        Assert.Equal(original.Length, read);
                        Assert.Equal(SHA256.HashData(original), SHA256.HashData(old));
                        abandoned.CloseFile(mountedPath, previous);
                    }
                    using var commit = await V8DokanReadOnlyFileSystem.OpenPrivateSequentialWriteFixtureAsync(
                        client, scope, vol, enrollment.Card, volumePass, _ => ValueTask.FromResult(phrase.ToArray()), lifecycle.Token);
                    Assert.Equal(DokanResult.AccessDenied, commit.CreateFile(mountedPath,
                        DokanFileAccess.ReadData | DokanFileAccess.WriteData, FileShare.None,
                        FileMode.Open, FileOptions.None, FileAttributes.Normal, new CallbackInfo()));
                    var writer = new CallbackInfo();
                    Assert.Equal(DokanResult.Success, commit.CreateFile(mountedPath, mode, FileShare.None,
                        FileMode.Open, FileOptions.None, FileAttributes.Normal, writer));
                    Assert.Equal(DokanResult.Success, commit.SetEndOfFile(mountedPath, next.Length, writer));
                    for (int offset = 0; offset < next.Length;)
                    {
                        int n = Math.Min(65536, next.Length - offset);
                        Assert.Equal(DokanResult.Success, commit.WriteFile(mountedPath, next.AsSpan(offset, n).ToArray(),
                            out int written, offset, writer));
                        Assert.Equal(n, written);
                        offset += n;
                    }
                    Assert.Equal(DokanResult.Success, commit.FlushFileBuffers(mountedPath, writer));
                    Assert.Equal(DokanResult.Success, commit.FlushFileBuffers(mountedPath, writer));
                    Assert.Equal(DokanResult.Success, commit.GetFileInformation(mountedPath, out var stat, new CallbackInfo()));
                    Assert.Equal(next.LongLength, stat.Length);
                    commit.Cleanup(mountedPath, writer);
                    var readHandle = new CallbackInfo();
                    Assert.Equal(DokanResult.Success, commit.CreateFile(mountedPath, DokanFileAccess.GenericRead, FileShare.Read,
                        FileMode.Open, FileOptions.None, FileAttributes.Normal, readHandle));
                    byte[] observed = new byte[next.Length];
                    Assert.Equal(DokanResult.Success, commit.ReadFile(mountedPath, observed, out int total, 0, readHandle));
                    Assert.Equal(next.Length, total);
                    Assert.Equal(SHA256.HashData(next), SHA256.HashData(observed));
                    commit.CloseFile(mountedPath, readHandle);
                    await using var verify = writing.Services.CreateAsyncScope();
                    var db = verify.ServiceProvider.GetRequiredService<AppDbContext>();
                    Assert.Equal(2, await db.Set<V8SaveOperationReceipt>().CountAsync());
                    Assert.Equal(2L, (await db.V8VolumeAuthorities.AsNoTracking().SingleAsync()).CatalogRevision);
                    Console.WriteLine($"V8_DOKAN_PRIVATE_SEQUENTIAL_MANAGED_SHA BYTES={total} SHA={Convert.ToHexString(SHA256.HashData(observed))} CLEANUP_UNPUBLISHED FLUSH_ONCE");
                    await writing.StopAsync();
                }
                original = next;
            }
            {
                await using var host = BuildHttps(writes: false);
                await host.StartAsync();
                using var client = await LoginOwnerAsync(host);
                var scope = client.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync()), deployment, ownerPin);
                var vol = Assert.IsType<V8OwnOwnerVolume>(await client.ReadOwnOwnerVolumeAsync(scope, volume));
                // Invoke the real managed adapter only. Do not construct Dokan(), mount a drive, or install a driver.
                using var fs = await V8DokanReadOnlyFileSystem.OpenAsync(client, scope, vol, enrollment.Card, volumePass, lifecycle.Token);
                string path = "\\" + name;
                var rootInfo = new CallbackInfo { IsDirectory = true };
                Assert.Equal(DokanResult.Success, fs.FindFiles("\\", out var files, rootInfo));
                Assert.Equal(name, Assert.Single(files).FileName);
                Assert.Equal(DokanResult.Success, fs.GetFileInformation(path, out var stat, new CallbackInfo()));
                Assert.Equal(original.LongLength, stat.Length);
                Assert.True(stat.Attributes.HasFlag(FileAttributes.ReadOnly));
                var denied = new CallbackInfo();
                Assert.Equal(DokanResult.AccessDenied, fs.CreateFile(path, DokanFileAccess.GenericWrite, FileShare.None,
                    FileMode.Open, FileOptions.None, FileAttributes.Normal, denied));
                Assert.Equal(DokanResult.AccessDenied, fs.DeleteFile(path, denied));
                Assert.Equal(DokanResult.AccessDenied, fs.WriteFile(path, [1], out int written, 0, denied));
                Assert.Equal(0, written);

                var first = new CallbackInfo();
                var second = new CallbackInfo();
                Assert.Equal(DokanResult.Success, fs.CreateFile(path, DokanFileAccess.GenericRead, FileShare.Read,
                    FileMode.Open, FileOptions.None, FileAttributes.Normal, first));
                Assert.Equal(DokanResult.Success, fs.CreateFile(path, DokanFileAccess.GenericRead, FileShare.Read,
                    FileMode.Open, FileOptions.None, FileAttributes.Normal, second));
                Assert.Equal(DokanResult.SharingViolation, fs.CreateFile(path, DokanFileAccess.GenericRead, FileShare.None,
                    FileMode.Open, FileOptions.None, FileAttributes.Normal, new CallbackInfo()));
                var whole = new byte[original.Length];
                Assert.Equal(DokanResult.Success, fs.ReadFile(path, whole, out int count, 0, first));
                Assert.Equal(original.Length, count);
                byte[] observed = SHA256.HashData(whole);
                Assert.Equal(SHA256.HashData(original), observed);
                fs.Cleanup(path, first);
                fs.CloseFile(path, first);
                byte[] tail = new byte[19];
                Assert.Equal(DokanResult.Success, fs.ReadFile(path, tail, out count, original.Length - tail.Length, second));
                Assert.Equal(tail.Length, count);
                Assert.Equal(original[^tail.Length..], tail);
                lifecycle.Cancel();
                Assert.Equal(DokanResult.AccessDenied, fs.ReadFile(path, tail, out count, 0, second));
                Assert.Equal(0, count);
                Assert.All(tail, b => Assert.Equal((byte)0, b));
                fs.Cleanup(path, second);
                Console.WriteLine($"V8_DOKAN_MANAGED_CALLBACK_SHA writes={write} {Convert.ToHexString(observed)}");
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
        WebApplication BuildHttps(bool writes, bool createNamed = false, V8PinnedReadScope? sequentialTarget = null)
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
            if (sequentialTarget is not null)
                app.MapPrivateNamedSequentialReplacement(sequentialTarget, ownerPin,
                    () => new AppDbContext(new DbContextOptionsBuilder<AppDbContext>()
                        .UseSqlite($"Data Source={dbPath};Pooling=False",
                            sqlite => sqlite.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite")).Options),
                    storage, explicitlyEnabled: true);
            return app;
        }


    }

    [DllImport("libc", EntryPoint = "open", SetLastError = true)]
    private static extern int OpenExistingReadWrite([MarshalAs(UnmanagedType.LPUTF8Str)] string path, int flags);

    [DllImport("libc", EntryPoint = "fsync", SetLastError = true)]
    private static extern int FlushExistingHandle(SafeFileHandle handle);


    private sealed class CallbackInfo : IDokanFileInfo
    {
        public object? Context { get; set; }
        public bool DeletePending { get; set; }
        public bool IsDirectory { get; set; }
        public bool NoCache => false;
        public bool PagingIo => false;
        public int ProcessId => Environment.ProcessId;
        public bool SynchronousIo => true;
        public bool WriteToEndOfFile => false;
        public bool TryResetTimeout(int milliseconds) => true;
        public System.Security.Principal.WindowsIdentity GetRequestor() => throw new NotSupportedException("The managed fixture does not access a native request token.");
    }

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
