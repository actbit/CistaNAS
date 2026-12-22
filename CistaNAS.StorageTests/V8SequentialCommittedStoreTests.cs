using System.Data.Common;
using System.Diagnostics;
using Microsoft.Data.Sqlite;
using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Npgsql;
using Xunit;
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

namespace CistaNAS.StorageTests;

public sealed class V8SequentialCommittedPostgreSqlFactAttribute : FactAttribute
{
    public V8SequentialCommittedPostgreSqlFactAttribute()
    {
        if (Environment.GetEnvironmentVariable("CISTANAS_QA_SEQUENTIAL_PG") is null)
            Skip = "Requires the isolated sequential PostgreSQL fixture service.";
    }
}

public sealed class V8SequentialCommittedStoreTests
{
    [Fact] public Task SqliteAtomicSwitchAndRestorePreserveBothGenerations() => VerifyAsync(false);
    [V8SequentialCommittedPostgreSqlFact] public Task PostgreSqlAtomicSwitchAndRestorePreserveBothGenerations() => VerifyAsync(true);

    [Fact] public Task SqliteIsolatedHttpsRestartFullSha() => VerifyAsync(false, true);

    private static async Task VerifyAsync(bool pg, bool https = false)
    {
        const string owner = "qa-sequential-store-owner";
        const string fixturePassword = "Synthetic-seq-Pass-17!";
        var root = Directory.CreateTempSubdirectory("qa-v8-sequential-commit-");
        byte[] group = RandomNumberGenerator.GetBytes(32), communication = "synthetic sequential durable storage"u8.ToArray();
        var scope = new V8FileDekContext(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), 1);
        var enrollment = V8CommunicationIdentity.CreateEnrollment(communication,
            V8CommunicationIdentity.CreateSalt(), 1, scope.DeploymentId, owner);
        var pin = new V8SlotSignerPin(owner, enrollment.Card.Fingerprint);
        var storage = new LocalStorageProvider(Path.Combine(root.FullName, "authoritative-objects"), enableImmutableCreate: true);
        byte[] old = Enumerable.Range(0, 4133).Select(i => (byte)(i * 17 + 3)).ToArray();
        using var login = new CancellationTokenSource();
        var abort = new RejectReadyCommit();
        using var cert = https ? CreateHttpsCertificate() : null;
        byte[] jwtKey = https ? RandomNumberGenerator.GetBytes(32) : [];
        try
        {
            await using (var setup = Open())
            {
                await setup.Database.MigrateAsync();
                var user = new ApplicationUser { Id = owner, UserName = owner, NormalizedUserName = owner.ToUpperInvariant() };
                if (https)
                {
                    user.PasswordHash = new PasswordHasher<ApplicationUser>().HashPassword(user, fixturePassword);
                    user.SecurityStamp = Guid.NewGuid().ToString("N");
                }
                setup.Users.Add(user);
                await setup.SaveChangesAsync();
                setup.ChangeTracker.Clear();
                var wrap = new V8OwnerPasswordWrap("password", new("argon2id", 600_000, 65_536, 4, 4, new byte[16]),
                    new("aes-256-gcm", new byte[12], new byte[32], new byte[16]));
                Assert.Equal(V8BootstrapResult.Created,
                    await new V8VolumeBootstrap(setup).CreateAsync(scope.DeploymentId, owner, scope.VolumeId, wrap));
                Assert.Equal(V8EnrollmentResult.Created, await new V8SigningIdentityRegistry(setup)
                    .RegisterOwnAsync(scope.DeploymentId, owner, enrollment, default));
                await PublishOldAsync(setup);
            }

            var priorScope = new V8PinnedReadScope(scope, 1);
            var beforeObjects = new LocalStorageProvider(Path.Combine(root.FullName, "restore-before-objects"), enableImmutableCreate: true);
            V8StagedObjectManifest retainedOld;
            await using (var sourceDb = Open())
            {
                var before = Assert.IsType<V8FileDescriptor>(await new V8FileDescriptorStore(sourceDb)
                    .ReadCommittedOwnAsync(scope, owner, 1));
                retainedOld = before.Manifest!;
            }
            await RestoreCopyAsync("before");
            foreach (var item in retainedOld.Chunks)
                await CopyObjectAsync(retainedOld.Key(scope, item.Ordinal), beforeObjects);

            var request = new V8SequentialReservation(new(scope, 2), Guid.NewGuid(),
                5 * 1024 * 1024 + 19, V8SequentialSavePreparation.PlainChunkLimit);
            if (https)
            {
                string writeLogin;
                {
                    await using var server = BuildHttps(request);
                    await server.StartAsync();
                    using var handler = new LoseOneCommitResponse(TrustLoopback());
                    using var writeClient = await OpenLoginAsync(server, handler);
                    writeLogin = writeClient.DefaultRequestHeaders.Authorization!.Parameter!;
                    using (var before = await writeClient.GetAsync(V8SequentialHttpsTransport.Route + "/current"))
                        Assert.Equal(HttpStatusCode.NotFound, before.StatusCode);
                    using var input = new GeneratedBytes(request.Length);
                    var transport = new V8SequentialHttpsTransport(writeClient);
                    var done = await V8SequentialSavePreparation.SaveAsync(request, input, group, pin,
                        communication, enrollment.Salt, 1, transport);
                    Assert.Equal(request.Target, done.Published);
                    Assert.Equal(6, transport.ConfirmedStages);
                    Assert.Equal(1, handler.Dropped);
                    Assert.Equal(2, handler.SuccessfulCommitRoundTrips);
                    Assert.InRange(transport.LargestStageBody, 1024 * 1024, 1024 * 1024 + 44);
                }
                {
                    // New host and JWT login, same persistent SQLite and immutable object roots.
                    await using var server = BuildHttps(request);
                    await server.StartAsync();
                    using var readHandler = TrustLoopback();
                    using var readClient = await OpenLoginAsync(server, readHandler);
                    Assert.NotEqual(writeLogin, readClient.DefaultRequestHeaders.Authorization!.Parameter!);
                    var intent = Assert.IsType<V8SequentialCommitIntent>(
                        await readClient.GetFromJsonAsync<V8SequentialCommitIntent>(V8SequentialHttpsTransport.Route + "/current"));
                    var meta = V8ConferredFileVerification.VerifyMetadata(request.Target, pin, enrollment.Card,
                        intent.OwnerProof, intent.EncryptedMetadata);
                    Assert.NotNull(meta);
                    var descriptor = V8ReadManifestCommitment.OpenVerifiedLayout(request.Target, meta, intent.Dek, group,
                        intent.Objects.Select(x => new V8PinnedChunkMetadata(x.Ordinal, 0, x.CiphertextSha256)).ToArray());
                    int fetches = 0;
                    using var reader = V8PinnedFileReader.Open(descriptor.Scope, descriptor, group, async (chunk, dst, ct) =>
                    {
                        using var response = await readClient.GetAsync(V8SequentialHttpsTransport.Route + $"/current/{chunk.Ordinal}",
                            HttpCompletionOption.ResponseHeadersRead, ct);
                        response.EnsureSuccessStatusCode();
                        Assert.Equal(true, response.Headers.CacheControl?.NoStore);
                        int expectedLength = intent.Objects[chunk.Ordinal].CiphertextLength;
                        Assert.Equal(expectedLength, response.Content.Headers.ContentLength);
                        Assert.True(expectedLength <= dst.Length);
                        await using var stream = await response.Content.ReadAsStreamAsync(ct);
                        await stream.ReadExactlyAsync(dst[..expectedLength], ct);
                        fetches++;
                        return new(chunk, expectedLength);
                    }, login.Token);
                    using var networkSha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                    byte[] window = new byte[64 * 1024];
                    try
                    {
                        for (long at = 0; at < reader.Length;)
                        {
                            int got = await reader.ReadAsync(at, window);
                            Assert.True(got > 0);
                            networkSha.AppendData(window.AsSpan(0, got));
                            at += got;
                        }
                        Assert.Equal(request.Length, reader.Length);
                        using var generated = new GeneratedBytes(request.Length);
                        byte[] observed = networkSha.GetHashAndReset();
                        Assert.Equal(SHA256.HashData(generated), observed);
                        Console.WriteLine($"V8_SEQ_HTTPS_RESTART_FULL_SHA {Convert.ToHexString(observed)} CHUNKS {fetches}");
                    }
                    finally { CryptographicOperations.ZeroMemory(window); }
                }
                await using var db = Open();
                Assert.Equal(2L, (await db.V8VolumeAuthorities.AsNoTracking().SingleAsync()).CatalogRevision);
                Assert.Equal(2, await db.Set<V8SaveOperationReceipt>().CountAsync());
                return;
            }

            var real = new TestTransport(addAbort => Open(addAbort), storage, owner, scope, pin);
            using var source = new GeneratedBytes(request.Length);
            var published = await V8SequentialSavePreparation.SaveAsync(request,
                source, group, pin, communication, enrollment.Salt, 1, real);
            Assert.Equal(request.Target, published.Published);
            Assert.True(real.AbortVerified);
            Assert.Equal(2, real.RetryCount);

            await using (var fresh = Open())
            {
                var anchor = await fresh.Set<V8SequentialAdmissionRecord>().AsNoTracking().SingleAsync();
                Assert.Equal(request.SaveId, anchor.SaveId);
                Assert.Equal(32, anchor.ReadyCommitSha256!.Length);
                Assert.Equal(6, await fresh.Set<V8SequentialOrdinalRecord>().CountAsync());
                Assert.Equal(2L, (await fresh.V8VolumeAuthorities.AsNoTracking().SingleAsync()).CatalogRevision);
                Assert.Equal(2, await fresh.Set<V8SaveOperationReceipt>().CountAsync());
                Assert.Null(await new V8FileDescriptorStore(fresh).ReadCommittedOwnAsync(scope, owner, 1));
                Assert.Null(await new V8FileDescriptorStore(fresh).ReadCommittedOwnAsync(scope, owner, 2));
            }

            await RestoreCopyAsync("after");
            var afterObjects = new LocalStorageProvider(Path.Combine(root.FullName, "restore-after-objects"), enableImmutableCreate: true);
            for (int ordinal = 0; ordinal < 6; ordinal++)
                await CopyObjectAsync(V8SequentialStagingService.ObjectKey(request, ordinal), afterObjects);
            await using var beforePair = Open(phase: "before");
            await using var afterPair = Open(phase: "after");
            Assert.Equal(2, (await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(beforePair, beforeObjects,
                new(scope.DeploymentId, scope.VolumeId, 1, 1), pin)).Objects);
            Assert.Equal(6, (await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(afterPair, afterObjects,
                new(scope.DeploymentId, scope.VolumeId, 1, 2), pin)).Objects);
            var stillOld = Assert.IsType<V8FileDescriptor>(await new V8FileDescriptorStore(beforePair)
                .ReadCommittedOwnAsync(scope, owner, 1));
            var oldLayout = V8ReadManifestCommitment.OpenVerifiedLayout(priorScope,
                stillOld.EncryptedMetadata, stillOld.Dek, group,
                retainedOld.Chunks.Select(item => new V8PinnedChunkMetadata(item.Ordinal, 0,
                    Convert.ToHexString(item.Sha256))).ToArray());
            Assert.Equal(SHA256.HashData(old),
                await ReadShaAsync(oldLayout, ix => retainedOld.Key(scope, ix), beforeObjects));
            foreach (var chunk in retainedOld.Chunks)
            {
                byte[] still = Assert.IsType<byte[]>(await storage.ReadAsync(retainedOld.Key(scope, chunk.Ordinal), default));
                Assert.Equal(chunk.Sha256, SHA256.HashData(still));
            }

            // New authorized ordinary pinned handle discovers the committed marker
            // and independently verifies its exact descriptor before using any body.
            var sealedIntent = Assert.IsType<V8SequentialCommitIntent>(
                await new V8SequentialCommittedReadService(afterPair).DescribeOwnAsync(request.Target, pin));
            Assert.Null(await new V8SequentialCommittedReadService(afterPair).DescribeOwnAsync(priorScope, pin));
            var verified = V8ConferredFileVerification.VerifyMetadata(request.Target, pin, enrollment.Card,
                sealedIntent.OwnerProof, sealedIntent.EncryptedMetadata);
            Assert.NotNull(verified);
            var layout = V8ReadManifestCommitment.OpenVerifiedLayout(request.Target, verified, sealedIntent.Dek,
                group, sealedIntent.Objects.Select(item => new V8PinnedChunkMetadata(item.Ordinal, 0, item.CiphertextSha256)).ToArray());
            byte[] sha = await ReadShaAsync(layout, ix => V8SequentialStagingService.ObjectKey(request, ix), afterObjects);
            using var expected = new GeneratedBytes(request.Length);
            Assert.Equal(SHA256.HashData(expected), sha);
            Console.WriteLine($"V8_SEQ_COMMITTED_{(pg ? "PG" : "SQLITE")}_RESTORED_FULL_SHA {Convert.ToHexString(sha)}");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(jwtKey);
            CryptographicOperations.ZeroMemory(group);
            CryptographicOperations.ZeroMemory(communication);
            root.Delete(recursive: true);
        }

        WebApplication BuildHttps(V8SequentialReservation request)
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
            string path = Path.Combine(root.FullName, "src.sqlite");
            var options = new CistaNasOptions
            {
                DataRoot = root.FullName,
                Database = new DatabaseOptions { Provider = "sqlite", ConnectionString = path },
            };
            options.V8.DeploymentId = scope.DeploymentId;
            options.Jwt.Issuer = issuer;
            options.Jwt.Audience = audience;
            options.Jwt.AccessTokenMinutes = 5;
            builder.Services.AddSingleton(Microsoft.Extensions.Options.Options.Create(options));
            builder.Services.AddSingleton(new JwtSigningKey(jwtKey));
            builder.Services.AddCistaNasServices(options);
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
            V8SequentialHttpsTransport.MapIsolated(app, request, pin, () => Open(), storage, explicitlyEnabled: true);
            return app;
        }

        HttpClientHandler TrustLoopback() => new()
        {
            AllowAutoRedirect = false, UseCookies = false, UseProxy = false,
            ServerCertificateCustomValidationCallback = (_, peer, _, errors) =>
                peer is not null && (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) == SslPolicyErrors.None
                && CryptographicOperations.FixedTimeEquals(
                    peer.GetCertHash(HashAlgorithmName.SHA256), cert!.GetCertHash(HashAlgorithmName.SHA256))
        };

        async Task<HttpClient> OpenLoginAsync(WebApplication app, HttpMessageHandler handler)
        {
            var origin = new Uri(Assert.Single(app.Services.GetRequiredService<IServer>().Features
                .Get<IServerAddressesFeature>()!.Addresses));
            Assert.Equal("https", origin.Scheme);
            Assert.Equal("127.0.0.1", origin.Host);
            var client = new HttpClient(handler, disposeHandler: false) { BaseAddress = origin, Timeout = TimeSpan.FromSeconds(45) };
            try
            {
                using var response = await client.PostAsJsonAsync("/api/v1/auth/login", new LoginRequest(owner, fixturePassword));
                response.EnsureSuccessStatusCode();
                var loginReply = Assert.IsType<LoginResponse>(await response.Content.ReadFromJsonAsync<LoginResponse>());
                client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", loginReply.AccessToken);
                return client;
            }
            catch { client.Dispose(); throw; }
        }

        AppDbContext Open(bool addAbort = false, string phase = "src")
        {
            var options = new DbContextOptionsBuilder<AppDbContext>();
            if (pg)
            {
                var cs = new NpgsqlConnectionStringBuilder(Environment.GetEnvironmentVariable("CISTANAS_QA_SEQUENTIAL_PG"));
                Assert.Equal("127.0.0.1", cs.Host);
                Assert.Equal("sequential_store_fixture", cs.Database);
                Assert.Equal("fixture", cs.Username);
                if (phase != "src") cs.Database += "_" + phase;
                options.UseNpgsql(cs.ConnectionString, b => b.MigrationsAssembly("CistaNAS.Web.Migrations.PostgreSql"));
            }
            else options.UseSqlite($"Data Source={Path.Combine(root.FullName, phase + ".sqlite")};Pooling=False",
                b => b.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite"));
            if (addAbort) options.AddInterceptors(abort);
            return new AppDbContext(options.Options);
        }

        async Task CopyObjectAsync(string key, LocalStorageProvider target)
        {
            using var body = new MemoryStream(Assert.IsType<byte[]>(await storage.ReadAsync(key, default)));
            Assert.True(await target.TryCreateImmutableAsync(key, body, default));
        }

        async Task RestoreCopyAsync(string phase)
        {
            if (!pg)
            {
                using var from = new SqliteConnection($"Data Source={Path.Combine(root.FullName, "src.sqlite")};Mode=ReadOnly;Pooling=False");
                using var to = new SqliteConnection($"Data Source={Path.Combine(root.FullName, phase + ".sqlite")};Pooling=False");
                from.Open(); to.Open(); from.BackupDatabase(to);
                return;
            }
            string container = Environment.GetEnvironmentVariable("CISTANAS_QA_SEQUENTIAL_PG_CONTAINER")!;
            Assert.Matches("^[0-9a-f]{12,64}$", container);
            string destination = "sequential_store_fixture_" + phase;
            string archive = Path.Combine(root.FullName, phase + ".dump");
            await using (var output = File.Create(archive))
                await RunContainerAsync(null, output, "pg_dump", "-U", "fixture", "-Fc", "--no-owner",
                    "--no-privileges", "-d", "sequential_store_fixture");
            await RunContainerAsync(null, null, "createdb", "-U", "fixture", destination);
            await using var input = File.OpenRead(archive);
            await RunContainerAsync(input, null, "pg_restore", "-U", "fixture", "-d", destination,
                "--exit-on-error", "--single-transaction", "--no-owner", "--no-privileges");

            async Task RunContainerAsync(Stream? input, Stream? output, params string[] args)
            {
                var info = new ProcessStartInfo("docker") { UseShellExecute = false,
                    RedirectStandardInput = input is not null, RedirectStandardOutput = true, RedirectStandardError = true };
                info.ArgumentList.Add("exec");
                if (input is not null) info.ArgumentList.Add("-i");
                info.ArgumentList.Add(container);
                foreach (var arg in args) info.ArgumentList.Add(arg);
                using var process = Process.Start(info) ?? throw new IOException("Could not start a disposable PG fixture process.");
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
                var stderr = process.StandardError.ReadToEndAsync(timeout.Token);
                var stdout = process.StandardOutput.BaseStream.CopyToAsync(output ?? Stream.Null, timeout.Token);
                if (input is not null)
                {
                    await input.CopyToAsync(process.StandardInput.BaseStream, timeout.Token);
                    process.StandardInput.Close();
                }
                await Task.WhenAll(stdout, process.WaitForExitAsync(timeout.Token));
                Assert.True(process.ExitCode == 0, await stderr);
            }
        }

        async Task PublishOldAsync(AppDbContext db)
        {
            const int size = 4096;
            var oldScope = new V8PinnedReadScope(scope, 1);
            byte[] key = E2eeCrypto.GenerateMasterKey(), salt = E2eeCrypto.GenerateFileSalt();
            try
            {
                byte[][] chunks =
                [
                    E2eeCrypto.EncryptChunk(old.AsSpan(0, size).ToArray(), key, 0, salt, true, algorithm: "chacha20-poly1305"),
                    E2eeCrypto.EncryptChunk(old.AsSpan(size).ToArray(), key, 1, salt, false, algorithm: "chacha20-poly1305")
                ];
                var refs = chunks.Select((body, ordinal) => new V8StagedObjectReference(ordinal, body.Length, SHA256.HashData(body))).ToArray();
                var layout = V8ReadManifestCommitment.Create(oldScope, old.Length, size, Convert.ToHexString(salt),
                    refs.Select(x => new V8PinnedChunkMetadata(x.Ordinal, 0, Convert.ToHexString(x.Sha256))).ToArray());
                var opaque = E2eeCrypto.EncryptChunk(JsonSerializer.SerializeToUtf8Bytes(layout), key,
                    int.MaxValue, [], false, algorithm: "chacha20-poly1305");
                var proof = V8CommunicationIdentity.SignFileProof(communication, enrollment.Salt, 1,
                    scope.DeploymentId, pin, oldScope, opaque);
                Guid save = Guid.NewGuid();
                var draft = new V8AdmissionPlan(scope, save, 0, refs.Select(x => x.Length).ToArray(), opaque,
                    V8FileDekRecords.Wrap(key, group, scope), proof);
                var staging = new V8AdmittedObjectStaging(new(db), new(db), storage);
                Assert.Equal(V8AdmissionResult.Bound, await staging.BeginAsync(draft, owner));
                foreach (var item in refs)
                    Assert.Equal(V8AdmissionResult.Bound, await staging.StageOrdinalAsync(
                        new(scope, save, item.Ordinal, item.Length, item.Sha256), owner, chunks[item.Ordinal]));
                Assert.Equal(V8DescriptorWriteResult.Written,
                    (await staging.PublishAsync(draft, owner, new(save, refs))).Status);
            }
            finally { CryptographicOperations.ZeroMemory(key); }
        }

        async Task<byte[]> ReadShaAsync(V8AuthenticatedFileReadDescriptor descriptor, Func<int, string> key, LocalStorageProvider source)
        {
            using var reader = V8PinnedFileReader.Open(descriptor.Scope, descriptor, group, async (chunk, dst, ct) =>
            {
                byte[] body = Assert.IsType<byte[]>(await source.ReadAsync(key(chunk.Ordinal), ct));
                body.AsSpan().CopyTo(dst.Span);
                return new(chunk, body.Length);
            }, login.Token);
            using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            byte[] window = new byte[64 * 1024];
            for (long offset = 0; offset < reader.Length;)
            {
                int n = await reader.ReadAsync(offset, window);
                Assert.True(n > 0);
                sha.AppendData(window.AsSpan(0, n));
                offset += n;
            }
            CryptographicOperations.ZeroMemory(window);
            return sha.GetHashAndReset();
        }
    }

    private static X509Certificate2 CreateHttpsCertificate()
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=127.0.0.1", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        names.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.1") }, false));
        using var generated = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(20));
        byte[] pfx = generated.Export(X509ContentType.Pkcs12);
        try { return X509CertificateLoader.LoadPkcs12(pfx, string.Empty); }
        finally { CryptographicOperations.ZeroMemory(pfx); }
    }

    private sealed class LoseOneCommitResponse(HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        internal int Dropped;
        internal int SuccessfulCommitRoundTrips;
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var response = await base.SendAsync(request, ct);
            if (response.IsSuccessStatusCode && request.RequestUri?.AbsolutePath == V8SequentialHttpsTransport.Route + "/final")
            {
                SuccessfulCommitRoundTrips++;
                if (Dropped == 0)
                {
                    Dropped++;
                    response.Dispose();
                    throw new V8SequentialUnknownResultException();
                }
            }
            return response;
        }
    }

    private sealed class DoNotCommitFixture : IOException { }

    private sealed class RejectReadyCommit : DbTransactionInterceptor
    {
        public override ValueTask<InterceptionResult> TransactionCommittingAsync(
            DbTransaction transaction, TransactionEventData eventData, InterceptionResult result,
            CancellationToken cancellationToken = default) => throw new DoNotCommitFixture();
    }

    private sealed class TestTransport(Func<bool, AppDbContext> open, IStorageProvider objects, string owner,
        V8FileDekContext file, V8SlotSignerPin pinnedOwner) : IV8SequentialSaveTransport
    {
        internal bool AbortVerified;
        internal int RetryCount;
        internal V8SequentialCommitIntent? LastIntent;

        public async Task BeginAsync(V8SequentialReservation request, CancellationToken ct)
        {
            await using (var first = open(false)) await new V8SequentialStagingService(first, objects, owner).CreateAsync(request, ct);
            await using var after = open(false);
            await new V8SequentialStagingService(after, objects, owner).CreateAsync(request, ct);
        }

        public async Task<V8SequentialStageReceipt> StageAsync(V8SequentialReservation request, V8SequentialObject item,
            ReadOnlyMemory<byte> payload, CancellationToken ct)
        {
            await using var independent = open(false);
            var before = await new V8FileDescriptorStore(independent).ReadCommittedOwnAsync(file, owner, 1, ct);
            Assert.NotNull(before);
            var result = await new V8SequentialStagingService(independent, objects, owner).StageAsync(request, item, payload, ct);
            if (item.Ordinal == 1 && RetryCount == 0)
            {
                RetryCount++;
                throw new V8SequentialUnknownResultException();
            }
            return result;
        }

        public async Task<V8SequentialCommitReceipt> CommitAsync(V8SequentialCommitIntent intent, CancellationToken ct)
        {
            LastIntent = intent;
            if (!AbortVerified)
            {
                await using (var ready = open(false))
                    await new V8SequentialStagingService(ready, objects, owner).VerifyAndMarkReadyAsync(intent, ct);
                await using (var failing = open(true))
                    await Assert.ThrowsAsync<DoNotCommitFixture>(() =>
                        new V8SequentialCommittedStore(failing, owner).PublishUnnamedReplacementAsync(intent, ct));
                await using (var oldDb = open(false))
                {
                    Assert.NotNull(await new V8FileDescriptorStore(oldDb).ReadCommittedOwnAsync(file, owner, 1, ct));
                    Assert.Null(await new V8SequentialCommittedReadService(oldDb).DescribeOwnAsync(intent.Reservation.Target,
                        pinnedOwner, ct));
                    Assert.Equal(1L, (await oldDb.V8VolumeAuthorities.AsNoTracking().SingleAsync(ct)).CatalogRevision);
                    Assert.Single(await oldDb.Set<V8SaveOperationReceipt>().ToArrayAsync(ct));
                }
                AbortVerified = true;
                await using var succeed = open(false);
                await new V8SequentialCommittedStore(succeed, owner).PublishUnnamedReplacementAsync(intent, ct);
                RetryCount++;
                throw new V8SequentialUnknownResultException();
            }
            await using var replay = open(false);
            return await new V8SequentialCommittedStore(replay, owner).PublishUnnamedReplacementAsync(intent, ct);
        }
    }

    private sealed class GeneratedBytes(long length) : Stream
    {
        private long _offset;
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => length;
        public override long Position { get => _offset; set => throw new NotSupportedException(); }
        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));
        public override int Read(Span<byte> destination)
        {
            int n = (int)Math.Min(destination.Length, length - _offset);
            for (int i = 0; i < n; i++) destination[i] = unchecked((byte)((_offset + i) * 53 + 11));
            _offset += n;
            return n;
        }
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
        {
            ct.ThrowIfCancellationRequested();
            return ValueTask.FromResult(Read(buffer.Span));
        }
        public override void Flush() => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long length) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
