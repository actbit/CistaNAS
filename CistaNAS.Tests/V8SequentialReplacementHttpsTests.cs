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

using CistaNAS.Client.Api;

namespace CistaNAS.Tests;

public sealed class V8SequentialReplacementHttpsTests
{
    [Fact]
    public async Task ExistingUnnamedFileClientGeneratedReplacementSurvivesHttpsRestart()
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
        using var cert = CreateHttpsCertificate();
        byte[] jwtKey = RandomNumberGenerator.GetBytes(32);
        try
        {
            await using (var setup = Open())
            {
                await setup.Database.MigrateAsync();
                var user = new ApplicationUser { Id = owner, UserName = owner, NormalizedUserName = owner.ToUpperInvariant() };
                user.PasswordHash = new PasswordHasher<ApplicationUser>().HashPassword(user, fixturePassword);
                user.SecurityStamp = Guid.NewGuid().ToString("N");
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

            var target = new V8PinnedReadScope(scope, 2);
            const long expectedLength = 5 * 1024 * 1024 + 19;
            Guid operationId;
            string writeLogin;
            {
                await using var server = BuildHttps(target);
                await server.StartAsync();
                using var handler = new LoseOneCommitResponse(TrustLoopback());
                using var writeClient = await OpenLoginAsync(server, handler);
                writeLogin = writeClient.DefaultRequestHeaders.Authorization!.Parameter!;
                using (var before = await writeClient.GetAsync(V8SequentialReplacementHttp.Route + "/current"))
                    Assert.Equal(HttpStatusCode.NotFound, before.StatusCode);
                operationId = Guid.NewGuid(); // Server is already listening, with only the target capability.
                using var input = new GeneratedBytes(expectedLength);
                using var apiClient = new CistaNasV8SigningIdentityClient(Origin(server), writeLogin, handler);
                var enrolled = Assert.IsType<V8OwnSigningIdentity>(await apiClient.GetOwnAsync());
                var session = apiClient.BindOwnerVolumes(enrolled, scope.DeploymentId, pin);
                var done = await apiClient.ReplacePrivateSequentialOwnerFileAsync(session, target, operationId,
                    expectedLength, input, group, communication, login.Token);
                Assert.Equal(target, done);
                Assert.Equal(6, handler.SuccessfulStages);
                Assert.Equal(1, handler.Dropped);
                Assert.Equal(2, handler.SuccessfulCommitRoundTrips);
                Assert.True(handler.DigestMismatchDenied);
                Assert.Equal(2, handler.CompactBodies.Count);
                Assert.Equal(handler.CompactBodies[0], handler.CompactBodies[1]);
                Assert.InRange(handler.CompactBodies[0].Length, 1, 8192);
                Console.WriteLine($"V8_SEQ_COMPACT_FINAL_HTTPS EXACT_REPLAY MISMATCH_DENIED BYTES={handler.CompactBodies[0].Length}");
                Assert.InRange(handler.LargestStageBody, 1024 * 1024, 1024 * 1024 + 44);
            }
            {
                // New host and JWT login, same persistent SQLite and immutable object roots.
                await using var server = BuildHttps(target);
                await server.StartAsync();
                using var readHandler = TrustLoopback();
                using var readClient = await OpenLoginAsync(server, readHandler);
                Assert.NotEqual(writeLogin, readClient.DefaultRequestHeaders.Authorization!.Parameter!);
                var intent = Assert.IsType<V8SequentialCommitIntent>(
                    await readClient.GetFromJsonAsync<V8SequentialCommitIntent>(V8SequentialReplacementHttp.Route + "/current"));
                // Older clients may still acknowledge the original full-intent
                // final route, with the same digest and no new publication.
                using var legacyBody = new ByteArrayContent(JsonSerializer.SerializeToUtf8Bytes(intent, new JsonSerializerOptions(JsonSerializerDefaults.Web)));
                legacyBody.Headers.ContentType = new("application/json");
                using (var legacy = await readClient.PostAsync(V8SequentialReplacementHttp.Route + "/final", legacyBody))
                {
                    legacy.EnsureSuccessStatusCode();
                    Assert.Equal(new V8SequentialCommitReceipt(operationId, target),
                        await legacy.Content.ReadFromJsonAsync<V8SequentialCommitReceipt>());
                }
                var meta = V8ConferredFileVerification.VerifyMetadata(target, pin, enrollment.Card,
                    intent.OwnerProof, intent.EncryptedMetadata);
                Assert.NotNull(meta);
                var descriptor = V8ReadManifestCommitment.OpenVerifiedLayout(target, meta, intent.Dek, group,
                    intent.Objects.Select(x => new V8PinnedChunkMetadata(x.Ordinal, 0, x.CiphertextSha256)).ToArray());
                int fetches = 0;
                using var reader = V8PinnedFileReader.Open(descriptor.Scope, descriptor, group, async (chunk, dst, ct) =>
                {
                    using var response = await readClient.GetAsync(V8SequentialReplacementHttp.Route + $"/current/{chunk.Ordinal}",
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
                    Assert.Equal(expectedLength, reader.Length);
                    using var generated = new GeneratedBytes(expectedLength);
                    byte[] observed = networkSha.GetHashAndReset();
                    Assert.Equal(SHA256.HashData(generated), observed);
                    Console.WriteLine($"V8_SEQ_REUSABLE_HTTPS_RESTART_FULL_SHA {Convert.ToHexString(observed)} CHUNKS {fetches}");
                }
                finally { CryptographicOperations.ZeroMemory(window); }
            }
            await using var db = Open();
            Assert.Equal(2L, (await db.V8VolumeAuthorities.AsNoTracking().SingleAsync()).CatalogRevision);
            Assert.Equal(2, await db.Set<V8SaveOperationReceipt>().CountAsync());
            var durable = await db.Set<V8SequentialAdmissionRecord>().AsNoTracking().SingleAsync();
            Assert.Equal(operationId, durable.SaveId);
            Assert.Equal(expectedLength, durable.ExpectedPlaintextLength);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(jwtKey);
            CryptographicOperations.ZeroMemory(group);
            CryptographicOperations.ZeroMemory(communication);
            root.Delete(recursive: true);
        }

        WebApplication BuildHttps(V8PinnedReadScope target)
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
            options.V8.EnrollmentEnabled = true;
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
            app.MapV8SigningIdentity(scope.DeploymentId);
            app.MapPrivateSequentialReplacement(target, pin, () => Open(), storage, explicitlyEnabled: true);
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
            var origin = Origin(app);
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

        AppDbContext Open() => new(new DbContextOptionsBuilder<AppDbContext>()
            .UseSqlite($"Data Source={Path.Combine(root.FullName, "src.sqlite")};Pooling=False",
                sqlite => sqlite.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite")).Options);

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

    }

    private static Uri Origin(WebApplication server) =>
        new(Assert.Single(server.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses));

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
        try
        {
            return X509CertificateLoader.LoadPkcs12(pfx, string.Empty, OperatingSystem.IsWindows()
                ? X509KeyStorageFlags.UserKeySet : X509KeyStorageFlags.DefaultKeySet);
        }
        finally { CryptographicOperations.ZeroMemory(pfx); }
    }

    private sealed class LoseOneCommitResponse(HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        internal int Dropped;
        internal int SuccessfulCommitRoundTrips;
        internal int SuccessfulStages;
        internal int LargestStageBody;
        internal bool DigestMismatchDenied;
        internal List<(string Sha, int Length)> CompactBodies { get; } = [];
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            bool compact = request.RequestUri?.AbsolutePath == V8SequentialReplacementHttp.Route + "/final-compact";
            if (compact)
            {
                byte[] body = await request.Content!.ReadAsByteArrayAsync(ct);
                using var json = JsonDocument.Parse(body);
                Assert.False(json.RootElement.TryGetProperty("objects", out _));
                Assert.True(json.RootElement.TryGetProperty("intentSha256", out _));
                CompactBodies.Add((Convert.ToHexString(SHA256.HashData(body)), body.Length));
                if (!DigestMismatchDenied)
                {
                    var header = JsonSerializer.Deserialize<V8SequentialCompactFinal>(body, new JsonSerializerOptions(JsonSerializerDefaults.Web))!;
                    byte[] wrong = header.IntentSha256.ToArray(); wrong[0] ^= 1;
                    using var invalid = new HttpRequestMessage(HttpMethod.Post, request.RequestUri)
                        { Content = new ByteArrayContent(JsonSerializer.SerializeToUtf8Bytes(header with { IntentSha256 = wrong },
                            new JsonSerializerOptions(JsonSerializerDefaults.Web))) };
                    invalid.Content.Headers.ContentType = new("application/json");
                    invalid.Headers.Authorization = request.Headers.Authorization;
                    using var refused = await base.SendAsync(invalid, ct);
                    Assert.Equal(HttpStatusCode.Conflict, refused.StatusCode);
                    DigestMismatchDenied = true;
                }
            }
            var response = await base.SendAsync(request, ct);
            if (response.IsSuccessStatusCode && request.RequestUri?.AbsolutePath.StartsWith(
                V8SequentialReplacementHttp.Route + "/stage/", StringComparison.Ordinal) == true)
            {
                SuccessfulStages++;
                LargestStageBody = Math.Max(LargestStageBody, checked((int)request.Content!.Headers.ContentLength!.Value));
            }
            if (response.IsSuccessStatusCode && compact)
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
