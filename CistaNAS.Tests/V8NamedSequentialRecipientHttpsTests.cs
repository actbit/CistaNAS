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

public sealed class V8NamedSequentialRecipientHttpsTests
{
    [Fact]
    public async Task OfflineRecipientReturnsAndReadsNamedSequentialGenerationAfterRestart()
    {
        const string owner = "named-sequential-owner", receiver = "named-sequential-receiver", filename = "received-large.bin";
        const string fixturePassword = "Synthetic-seq-Pass-17!";
        const long length = 5 * 1024 * 1024 + 19;
        Guid deployment = Guid.NewGuid(), volume = Guid.NewGuid(), slot = Guid.NewGuid();
        var root = Directory.CreateTempSubdirectory("qa-named-sequential-receiver-");
        using var cert = CreateHttpsCertificate();
        using var login = new CancellationTokenSource();
        byte[] jwtKey = RandomNumberGenerator.GetBytes(32), phrase = "synthetic sequential owner"u8.ToArray(),
            receiverPhrase = "synthetic sequential receiver"u8.ToArray(),
            slotPass = "synthetic slot unlock"u8.ToArray(), volumePass = "synthetic volume unlock"u8.ToArray();
        var storage = new LocalStorageProvider(Path.Combine(root.FullName, "objects"), enableImmutableCreate: true);
        var ownerEnrollment = V8CommunicationIdentity.CreateEnrollment(phrase, V8CommunicationIdentity.CreateSalt(), 1, deployment, owner);
        var receiverEnrollment = V8CommunicationIdentity.CreateEnrollment(receiverPhrase, V8CommunicationIdentity.CreateSalt(), 1, deployment, receiver);
        var ownerPin = new V8SlotSignerPin(owner, ownerEnrollment.Card.Fingerprint);
        var recipientPin = new V8SlotSignerPin(receiver, receiverEnrollment.Card.Fingerprint);
        var slotSalt = V8SlotIdentity.CreateSalt();
        byte[] slotKey = V8SlotIdentity.DerivePublicKey(slotPass, slotSalt, 1, slot, receiver);
        var policy = new V8SlotPolicy(deployment, slot, receiver, SHA256.HashData(slotKey), slotSalt, 1, 1, 1, [ownerPin]);
        var expectedKey = new V8SlotGroupKeyScope(deployment, slot, volume, owner, 1, 1, V8SlotSignatures.GetPolicyDigest(policy));
        try
        {
            V8PinnedReadScope expected;
            string firstReceiverToken;
            V8NamespaceMutation originalName;
            {
                await using var server = BuildHttps();
                await using (var setup = server.Services.CreateAsyncScope())
                {
                    var db = setup.ServiceProvider.GetRequiredService<AppDbContext>();
                    await db.Database.MigrateAsync();
                    var users = setup.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
                    Assert.True((await users.CreateAsync(new() { Id = owner, UserName = owner }, fixturePassword)).Succeeded);
                    Assert.True((await users.CreateAsync(new() { Id = receiver, UserName = receiver }, fixturePassword)).Succeeded);
                    var enroll = setup.ServiceProvider.GetRequiredService<V8SigningIdentityRegistry>();
                    Assert.Equal(V8EnrollmentResult.Created, await enroll.RegisterOwnAsync(deployment, owner, ownerEnrollment, default));
                    Assert.Equal(V8EnrollmentResult.Created, await enroll.RegisterOwnAsync(deployment, receiver, receiverEnrollment, default));
                }
                await server.StartAsync();
                firstReceiverToken = await LoginAsync(server, receiver);
                using (var installingClient = new CistaNasV8SigningIdentityClient(Origin(server), firstReceiverToken, TrustLoopback()))
                {
                    var scope = installingClient.BindReceiverSlots(Assert.IsType<V8OwnSigningIdentity>(await installingClient.GetOwnAsync()),
                        deployment, recipientPin);
                    var proof = V8CommunicationIdentity.SignPolicy(receiverPhrase, receiverEnrollment.Salt, 1,
                        deployment, recipientPin, policy);
                    Assert.Equal(V8ReceiverSlotCreation.Created, await installingClient.CreateReceiverSlotAsync(scope,
                        new(policy, proof.Signature, slotKey, proof.UserSet)));
                } // Receiver has no client running while owner creates, updates, and shares.
                using var ownerClient = new CistaNasV8SigningIdentityClient(Origin(server), await LoginAsync(server, owner), TrustLoopback());
                var ownerSession = ownerClient.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await ownerClient.GetOwnAsync()),
                    deployment, ownerPin);
                var create = ownerClient.PrepareOwnerVolume(ownerSession, volume, volumePass);
                Assert.Equal(V8OwnerVolumeCreation.Created, await ownerClient.CreateOwnerVolumeAsync(ownerSession, create));
                var state = Assert.IsType<V8OwnOwnerVolume>(await ownerClient.ReadOwnOwnerVolumeAsync(ownerSession, volume));
                using var groupKey = V8OwnerPasswordBootstrap.Open(state.Scope, state.PasswordWrap, volumePass);
                byte[] group = groupKey.Borrow().ToArray();
                try
                {
                    using var initial = new GeneratedBytes(4133);
                    var draft = await ownerClient.PrepareNamedOwnerRootFileAsync(ownerSession, state, filename,
                        initial, initial.Length, volumePass, phrase, login.Token, chunkSize: 4096);
                    await ownerClient.BeginOwnerFileSaveAsync(ownerSession, draft, login.Token);
                    for (int ordinal = 0; ordinal < draft.ChunkCount; ordinal++)
                        await ownerClient.StageOwnerFileChunkAsync(ownerSession, draft, ordinal, login.Token);
                    var completed = await ownerClient.CommitOwnerFileSaveAsync(ownerSession, draft, login.Token);
                    Assert.Equal(1, completed.Generation);
                    var initialListing = Assert.IsType<V8VerifiedNamespace>(await ownerClient.ListVerifiedOwnerNamespaceAsync(
                        ownerSession, ownerEnrollment.Card, volume, 1, group, login.Token));
                    originalName = Assert.IsType<V8AuthenticatedNamespaceRecord>(Assert.Single(initialListing.Entries).AuthenticatedName).Mutation;
                    expected = new(draft.File, 2);
                    // Existing internal named publication only; the focused HTTP proof
                    // is the receiver's ordinary signed read path, not an active named writer API.
                    var request = new V8SequentialReservation(expected, Guid.NewGuid(), length, V8SequentialSavePreparation.PlainChunkLimit);
                    using var next = new GeneratedBytes(length);
                    var update = await V8SequentialSavePreparation.SaveAsync(request, next, group, ownerPin,
                        phrase, ownerEnrollment.Salt, 1, new PrepareNamedTransport(Open, storage, owner));
                    Assert.Equal(expected, update.Published);
                    var target = Assert.IsType<CistaNasV8SigningIdentityClient.V8VerifiedShareTarget>(
                        await ownerClient.ReadShareTargetAsync(ownerSession, slot, recipientPin));
                    var delivery = ownerClient.PreparePasswordOwnerDelivery(ownerSession, volume, state, target,
                        volumePass, phrase, login.Token);
                    Assert.Equal(V8OwnerDeliveryResult.Shared, await ownerClient.SendOwnerDeliveryAsync(ownerSession, delivery));
                }
                finally { CryptographicOperations.ZeroMemory(group); }
            }
            {
                await using var restarted = BuildHttps();
                await restarted.StartAsync();
                string currentToken = await LoginAsync(restarted, receiver);
                Assert.NotEqual(firstReceiverToken, currentToken);
                using var client = new CistaNasV8SigningIdentityClient(Origin(restarted), currentToken, TrustLoopback());
                var receiverScope = client.BindReceiverSlots(Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync()),
                    deployment, recipientPin);
                var registered = Assert.IsType<V8ReceiverSlotRegistration>(await client.ReadReceiverSlotAsync(receiverScope, slot));
                var received = Assert.IsType<CistaNasV8SigningIdentityClient.V8ReceivedKey>(
                    await client.ReadReceivedKeyAsync(receiverScope, expectedKey, registered, ownerPin));
                var listing = Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedReceiverNamespaceAsync(
                    receiverScope, received, slotPass, login.Token));
                var item = Assert.Single(listing.Entries);
                Assert.Equal(filename, item.RelativePath);
                Assert.Equal(expected, item.FileScope);
                Assert.Equal(originalName, Assert.IsType<V8AuthenticatedNamespaceRecord>(item.AuthenticatedName).Mutation);
                using var reader = await client.OpenRecipientPinnedFileAsync(receiverScope, received,
                    expected, item.VerifiedMetadata!, slotPass, login.Token);
                Assert.Equal(length, reader.Length);
                using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                byte[] window = new byte[64 * 1024];
                try
                {
                    for (long at = 0; at < reader.Length;)
                    {
                        int got = await reader.ReadAsync(at, window);
                        Assert.True(got > 0);
                        sha.AppendData(window.AsSpan(0, got));
                        at += got;
                    }
                    Assert.Equal(0, await reader.ReadAsync(length, window));
                    using var source = new GeneratedBytes(length);
                    byte[] observed = sha.GetHashAndReset();
                    Assert.Equal(SHA256.HashData(source), observed);
                    Console.WriteLine($"V8_SEQ_RECIPIENT_NAMED_RESTART_FULL_SHA {Convert.ToHexString(observed)}");
                }
                finally { CryptographicOperations.ZeroMemory(window); }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(jwtKey);
            CryptographicOperations.ZeroMemory(phrase);
            CryptographicOperations.ZeroMemory(receiverPhrase);
            CryptographicOperations.ZeroMemory(slotPass);
            CryptographicOperations.ZeroMemory(volumePass);
            root.Delete(recursive: true);
        }

        WebApplication BuildHttps()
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
            app.MapV8SigningIdentity(scope.DeploymentId);
            app.MapV8OwnerVolumes(deployment);
            app.MapV8ReceiverSlots(deployment);
            app.MapV8SlotDelivery(deployment);
            app.MapV8NamespaceReads(deployment, storage);
            app.MapV8PinnedFileReads(deployment, storage);
            app.MapV8NamedAdmittedFileWrites(deployment, storage);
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

        async Task<string> LoginAsync(WebApplication app, string username)
        {
            var origin = Origin(app);
            Assert.Equal("https", origin.Scheme);
            Assert.Equal("127.0.0.1", origin.Host);
            using var client = new HttpClient(TrustLoopback()) { BaseAddress = origin, Timeout = TimeSpan.FromSeconds(45) };
            using var response = await client.PostAsJsonAsync("/api/v1/auth/login", new LoginRequest(username, fixturePassword));
            response.EnsureSuccessStatusCode();
            return Assert.IsType<LoginResponse>(await response.Content.ReadFromJsonAsync<LoginResponse>()).AccessToken;
        }

        AppDbContext Open() => new(new DbContextOptionsBuilder<AppDbContext>()
            .UseSqlite($"Data Source={Path.Combine(root.FullName, "src.sqlite")};Pooling=False",
                sqlite => sqlite.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite")).Options);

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


    private sealed class PrepareNamedTransport(Func<AppDbContext> open, IStorageProvider objects, string owner)
        : IV8SequentialSaveTransport
    {
        public async Task BeginAsync(V8SequentialReservation request, CancellationToken ct)
        {
            await using var db = open();
            await new V8SequentialStagingService(db, objects, owner).CreateAsync(request, ct);
        }
        public async Task<V8SequentialStageReceipt> StageAsync(V8SequentialReservation request, V8SequentialObject item,
            ReadOnlyMemory<byte> ciphertext, CancellationToken ct)
        {
            await using var db = open();
            return await new V8SequentialStagingService(db, objects, owner).StageAsync(request, item, ciphertext, ct);
        }
        public async Task<V8SequentialCommitReceipt> CommitAsync(V8SequentialCommitIntent intent, CancellationToken ct)
        {
            await using (var db = open())
                await new V8SequentialStagingService(db, objects, owner).VerifyAndMarkReadyAsync(intent, ct);
            await using var fresh = open();
            return await new V8SequentialCommittedStore(fresh, owner).PublishNamedReplacementAsync(intent, ct);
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
