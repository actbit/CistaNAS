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

public sealed class V8PostgreSqlNamespaceFactAttribute : FactAttribute
{
    public V8PostgreSqlNamespaceFactAttribute()
    {
        if (string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("CISTANAS_QA_NAMESPACE_HTTP_PG")))
            Skip = "Requires a disposable empty CISTANAS_QA_NAMESPACE_HTTP_PG database.";
    }
}

public sealed partial class V8OwnerVolumeEndpointTests
{
    [Fact]
    public Task RealHttpsNamespaceProjectsVerifiedNamesForOwnerAndLiveReceiverOnly()
        => RunNamespaceHttpAsync(null);

    [Fact]
    public Task RealHttpsExpandedNamespaceOwnerAndReceiverVerify128Entries()
        => RunNamespaceHttpAsync(null, checkExpandedCapacity: true);

    [V8PostgreSqlNamespaceFact]
    public Task RealHttpsNamespacePostgreSqlProjectsVerifiedNamesAcrossOverwrite()
        => RunNamespaceHttpAsync(Environment.GetEnvironmentVariable("CISTANAS_QA_NAMESPACE_HTTP_PG")!, checkExpandedCapacity: true);

    private static async Task RunNamespaceHttpAsync(string? pg, bool checkExpandedCapacity = false)
    {
        Guid deployment = Guid.NewGuid(), volume = Guid.NewGuid(), slotId = Guid.NewGuid();
        var root = Directory.CreateTempSubdirectory("qa-v8-names-http-");
        string path = Path.Combine(root.FullName, "catalog.sqlite");
        var storage = new LocalStorageProvider(Path.Combine(root.FullName, "objects"), enableImmutableCreate: true);
        using var cert = CreateLocalCertificate();
        byte[] jwtKey = RandomNumberGenerator.GetBytes(32);
        const string issuer = "v8-name-fixture", audience = "v8-name-fixture";
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { Args = [] });
        builder.Configuration["AllowedHosts"] = "127.0.0.1";
        builder.WebHost.ConfigureKestrel(o => o.Listen(IPAddress.Loopback, 0, l => l.UseHttps(cert)));
        var options = new CistaNasOptions
        {
            DataRoot = root.FullName,
            Database = new DatabaseOptions { Provider = pg is null ? "sqlite" : "postgresql", ConnectionString = pg ?? path },
        };
        options.Jwt.Issuer = issuer;
        options.Jwt.Audience = audience;
        options.Jwt.AccessTokenMinutes = 5;
        builder.Services.AddSingleton(Microsoft.Extensions.Options.Options.Create(options));
        builder.Services.AddSingleton(new JwtSigningKey(jwtKey));
        builder.Services.AddCistaNasServices(options);
        builder.Services.ConfigureDbContext<AppDbContext>(o =>
        {
            if (pg is null)
                o.UseSqlite(new SqliteConnectionStringBuilder { DataSource = path, Pooling = false }.ToString(),
                    x => x.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite"));
            else
                o.UseNpgsql(pg, x => x.MigrationsAssembly("CistaNAS.Web.Migrations.PostgreSql"));
        });
        builder.Services.AddDataProtection().UseEphemeralDataProtectionProvider();
        builder.Services.AddScoped<V8VolumeBootstrap>();
        builder.Services.AddScoped<V8SigningIdentityRegistry>();
        builder.Services.AddScoped<V8VolumeSlotRegistry>();
        builder.Services.AddScoped<V8SignedAttachmentService>();
        builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer(o =>
        {
            o.MapInboundClaims = true;
            o.TokenValidationParameters = new()
            {
                ValidIssuer = issuer, ValidAudience = audience, IssuerSigningKey = new SymmetricSecurityKey(jwtKey),
                ValidateIssuer = true, ValidateAudience = true, ValidateIssuerSigningKey = true,
                ValidateLifetime = true, NameClaimType = ClaimTypes.Name,
            };
        });
        builder.Services.AddAuthorization();
        builder.Services.AddRateLimiter(o =>
        {
            o.AddPolicy("api", _ => RateLimitPartition.GetNoLimiter("namespace-fixture"));
            o.AddPolicy("auth", _ => RateLimitPartition.GetNoLimiter("namespace-auth-fixture"));
        });
        await using var app = builder.Build();
        app.UseRouting();
        app.UseAuthentication();
        app.UseAuthorization();
        app.UseRateLimiter();
        app.MapCistaNasApi(app.MapGroup("/api/v1"));
        app.MapV8OwnerVolumes(deployment);
        app.MapV8SigningIdentity(deployment);
        app.MapV8ReceiverSlots(deployment);
        app.MapV8SlotDelivery(deployment);
        app.MapV8NamespaceReads(deployment, storage);
        app.MapV8NamespaceDirectories(deployment);
        app.MapV8NamespaceChildDirectories(deployment);
        app.MapV8DirectoryMutations(deployment);
        app.MapV8NamespaceRenames(deployment);
        app.MapV8NamespaceUnlinks(deployment);
        app.MapV8PinnedFileReads(deployment, storage);
        const int expandedInlineLimit = 36;
        var inlinePolicy = checkExpandedCapacity
            ? V8AdmissionLimits.Default with { RetainedCount = expandedInlineLimit }
            : V8AdmissionLimits.Default;
        app.MapV8SignedAdmittedFileWrites(deployment, storage, admissionLimits: inlinePolicy);
        app.MapV8NamedAdmittedFileWrites(deployment, storage, admissionLimits: inlinePolicy);
        app.MapV8NamedChildAdmittedFileWrites(deployment, storage, admissionLimits: inlinePolicy);
        app.MapV8NamedDeeperAdmittedFileWrites(deployment, storage, admissionLimits: inlinePolicy);
        byte[] ownerPass = "synthetic owner communication phrase"u8.ToArray();
        byte[] recipientPass = "synthetic receiver communication phrase"u8.ToArray();
        byte[] volumePass = "synthetic owner volume password"u8.ToArray();
        byte[] slotPass = "synthetic receiver slot password"u8.ToArray();
        using var lifetime = new CancellationTokenSource();
        try
        {
            const string loginPassword = "Synthetic-fixture-Password-8!";
            string ownerId, receiverId;
            V8IdentityEnrollment ownerEnrollment, receiverEnrollment;
            await using (var setup = app.Services.CreateAsyncScope())
            {
                var db = setup.ServiceProvider.GetRequiredService<AppDbContext>();
                if (pg is not null)
                {
                    // This fixture must never migrate an existing database.
                    await db.Database.OpenConnectionAsync();
                    await using var cmd = db.Database.GetDbConnection().CreateCommand();
                    cmd.CommandText = "SELECT COUNT(*) FROM pg_catalog.pg_tables WHERE schemaname = current_schema()";
                    Assert.Equal(0L, (long)(await cmd.ExecuteScalarAsync())!);
                    await db.Database.CloseConnectionAsync();
                }
                await db.Database.MigrateAsync();
                var users = setup.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
                var owner = new ApplicationUser { UserName = "owner-fixture" };
                var receiver = new ApplicationUser { UserName = "receiver-fixture" };
                Assert.True((await users.CreateAsync(owner, loginPassword)).Succeeded);
                Assert.True((await users.CreateAsync(receiver, loginPassword)).Succeeded);
                (ownerId, receiverId) = (owner.Id, receiver.Id);
                var registry = setup.ServiceProvider.GetRequiredService<V8SigningIdentityRegistry>();
                ownerEnrollment = V8CommunicationIdentity.CreateEnrollment(ownerPass,
                    V8CommunicationIdentity.CreateSalt(), 1, deployment, ownerId);
                receiverEnrollment = V8CommunicationIdentity.CreateEnrollment(recipientPass,
                    V8CommunicationIdentity.CreateSalt(), 1, deployment, receiverId);
                Assert.Equal(V8EnrollmentResult.Created, await registry.RegisterOwnAsync(deployment, ownerId, ownerEnrollment, default));
                Assert.Equal(V8EnrollmentResult.Created, await registry.RegisterOwnAsync(deployment, receiverId, receiverEnrollment, default));
            }

            await app.StartAsync();
            var origin = new Uri(Assert.Single(app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses));
            HttpClientHandler Handler() => new()
            {
                AllowAutoRedirect = false, UseCookies = false, UseProxy = false,
                ServerCertificateCustomValidationCallback = (_, peer, _, errors) =>
                    peer is not null && (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) == SslPolicyErrors.None
                    && CryptographicOperations.FixedTimeEquals(peer.GetCertHash(HashAlgorithmName.SHA256),
                        cert.GetCertHash(HashAlgorithmName.SHA256)),
            };
            using var anonymous = new HttpClient(Handler()) { BaseAddress = origin };
            async Task<string> LoginAsync(string user)
            {
                using var response = await anonymous.PostAsJsonAsync("/api/v1/auth/login", new LoginRequest(user, loginPassword));
                response.EnsureSuccessStatusCode();
                return Assert.IsType<LoginResponse>(await response.Content.ReadFromJsonAsync<LoginResponse>()).AccessToken;
            }
            var ownerToken = await LoginAsync("owner-fixture");
            var receiverToken = await LoginAsync("receiver-fixture");
            var ownerPin = new V8SlotSignerPin(ownerId, ownerEnrollment.Card.Fingerprint);
            var recipientPin = new V8SlotSignerPin(receiverId, receiverEnrollment.Card.Fingerprint);
            using var ownerClient = new CistaNasV8SigningIdentityClient(origin, ownerToken, Handler());
            using var receiverClient = new CistaNasV8SigningIdentityClient(origin, receiverToken, Handler());
            using var ownerHttp = new HttpClient(Handler()) { BaseAddress = origin };
            using var receiverHttp = new HttpClient(Handler()) { BaseAddress = origin };
            ownerHttp.DefaultRequestHeaders.Authorization = new("Bearer", ownerToken);
            receiverHttp.DefaultRequestHeaders.Authorization = new("Bearer", receiverToken);
            var ownerBinding = ownerClient.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await ownerClient.GetOwnAsync()),
                deployment, ownerPin);
            var receiverBinding = receiverClient.BindReceiverSlots(Assert.IsType<V8OwnSigningIdentity>(await receiverClient.GetOwnAsync()),
                deployment, recipientPin);
            var draft = ownerClient.PrepareOwnerVolume(ownerBinding, volume, volumePass);
            Assert.Equal(V8OwnerVolumeCreation.Created, await ownerClient.CreateOwnerVolumeAsync(ownerBinding, draft));
            var volumeState = Assert.IsType<V8OwnOwnerVolume>(await ownerClient.ReadOwnOwnerVolumeAsync(ownerBinding, volume));
            using var groupKey = V8OwnerPasswordBootstrap.Open(volumeState.Scope, volumeState.PasswordWrap, volumePass);
            byte[] group = groupKey.Borrow().ToArray();
            try
            {
                var file = new V8FileDekContext(deployment, volume, Guid.NewGuid(), 1);
                Guid save = Guid.NewGuid(), parent = Guid.NewGuid();
                byte[] firstBytes = Enumerable.Range(0, 37).Select(i => (byte)(2 * i + 1)).ToArray();
                using var firstStream = new MemoryStream(firstBytes, writable: false);
                var g1 = await ownerClient.PrepareOwnerFileFromStreamAsync(ownerBinding, volumeState, file, save,
                    0, firstStream, firstStream.Length, volumePass, lifetime.Token, chunkSize: 4096);
                using var g1Admission = g1.Admission();
                var g1Plan = Assert.IsType<V8AdmittedFileWriteEndpoints.SavePlan>(
                    await g1Admission.ReadFromJsonAsync<V8AdmittedFileWriteEndpoints.SavePlan>());
                using var g1Chunk = g1.Chunk(0);
                byte[] body = await g1Chunk.ReadAsByteArrayAsync();
                var digest = SHA256.HashData(body);
                var signature = V8CommunicationIdentity.SignFileProof(ownerPass, ownerEnrollment.Salt, 1, deployment,
                    ownerPin, new(file, 1), g1Plan.EncryptedMetadata);
                var folder = V8NamespaceRecords.Seal("資料", group,
                    new(deployment, volume, parent, null, null, 1, 1, 0, Guid.NewGuid()), ownerPin, ownerPass, ownerEnrollment.Salt, 1);
                var named = V8NamespaceRecords.Seal("private-note.txt", group,
                    new(deployment, volume, Guid.NewGuid(), parent, file.FileId, 1, 1, 1, save),
                    ownerPin, ownerPass, ownerEnrollment.Salt, 1);
                await using (var seed = app.Services.CreateAsyncScope())
                {
                    var db = seed.ServiceProvider.GetRequiredService<AppDbContext>();
                    // Isolated fixture directory only; no product mkdir route.
                    db.Set<V8NamespaceNodeRecord>().Add(new()
                    {
                        DeploymentId = deployment, VolumeId = volume, NodeId = parent, ParentCollisionKey = Guid.Empty,
                        KeyEpoch = 1, NodeRevision = 1, NameLookupToken = folder.NameLookupToken,
                        EncryptedName = V8AtomicNamedCreate.Pack(folder), OwnerNameSignature = folder.Signature,
                    });
                    await db.SaveChangesAsync();
                    db.ChangeTracker.Clear();
                    var stage = new V8AdmittedObjectStaging(new(db), new(db), storage);
                    // Seed the nested file through the verified internal staging workflow. The
                    // root-only route below is tested with a separate normal selected source.
                    var plan = g1Plan.Bind(file, save) with { OwnerProof = signature, NamespaceRecord = named };
                    Assert.Equal(V8AdmissionResult.Bound, await stage.BeginAsync(plan, ownerId));
                    Assert.Equal(V8AdmissionResult.Bound,
                        await stage.StageOrdinalAsync(new(file, save, 0, body.Length, digest), ownerId, body));
                    Assert.Equal(V8DescriptorWriteResult.Written,
                        (await stage.PublishAsync(plan, ownerId, new(save, [new(0, body.Length, digest)]))).Status);
                }
                string ownerUrl = $"/api/v8/owner/volumes/{volume:D}/namespace?epoch=1";
                string receiverUrl = $"/api/v8/receiver-slots/{slotId:D}/volumes/{volume:D}/namespace?epoch=1";
                await DeniedAsync(anonymous, ownerUrl, HttpStatusCode.Unauthorized);
                await DeniedAsync(receiverHttp, ownerUrl, HttpStatusCode.NotFound);
                await DeniedAsync(receiverHttp, receiverUrl, HttpStatusCode.NotFound);
                const string selectedName = "root-document-fixture.txt";
                byte[] payload = Enumerable.Range(0, 4133).Select(i => (byte)(i % 251)).ToArray();
                Assert.True(await ownerClient.IsNamedOwnerRootSaveAvailableAsync(ownerBinding, lifetime.Token));
                Assert.False(await ownerClient.IsOwnerFileSaveAvailableAsync(ownerBinding, lifetime.Token));
                using var selectedSource = new MemoryStream(payload, writable: false);
                var signedDraft = await ownerClient.PrepareNamedOwnerRootFileAsync(ownerBinding, volumeState,
                    selectedName, selectedSource, payload.LongLength, volumePass, ownerPass, lifetime.Token, chunkSize: 4096);
                Assert.True(signedDraft.IsNamed && signedDraft.IsAtomicSigned);
                foreach (var wireBody in new[] { signedDraft.Admission(), signedDraft.Commit() })
                {
                    using (wireBody) Assert.DoesNotContain(selectedName, await wireBody.ReadAsStringAsync());
                }
                await ownerClient.BeginOwnerFileSaveAsync(ownerBinding, signedDraft, lifetime.Token);
                for (int ordinal = 0; ordinal < signedDraft.ChunkCount; ordinal++)
                    await ownerClient.StageOwnerFileChunkAsync(ownerBinding, signedDraft, ordinal, lifetime.Token);
                var beforeCommit = Assert.IsType<V8VerifiedNamespace>(await ownerClient.ListVerifiedOwnerNamespaceAsync(
                    ownerBinding, ownerEnrollment.Card, volume, 1, group, lifetime.Token));
                Assert.DoesNotContain(beforeCommit.Entries, e => e.RelativePath == selectedName);
                Assert.NotEqual(folder.Mutation.NodeId, folder.Mutation.OperationId);
                Assert.Null(Assert.Single(beforeCommit.Entries.Where(e => e.RelativePath == "資料")).FileScope);
                Assert.Equal(new V8PinnedReadScope(file, 1), Assert.Single(beforeCommit.Entries.Where(e =>
                    e.RelativePath == "資料/private-note.txt")).FileScope);
                Assert.Equal(new CistaNasV8SigningIdentityClient.OwnerFileSaveReceipt(1, false),
                    await ownerClient.CommitOwnerFileSaveAsync(ownerBinding, signedDraft, lifetime.Token));
                Assert.Equal(new CistaNasV8SigningIdentityClient.OwnerFileSaveReceipt(1, true),
                    await ownerClient.CommitOwnerFileSaveAsync(ownerBinding, signedDraft, lifetime.Token));
                // The legacy signed directory remains readable, but must
                // never become a canonical movable or removable directory.
                // Check after G1 has completed so a pending admission does
                // not explain a rejection.
                var legacyMove = V8NamespaceRecords.Seal("legacy-moved", group,
                    folder.Mutation with { NodeRevision = 2, OperationId = Guid.NewGuid(),
                        PreviousNameSha256 = V8NamespaceRecords.PreviousNameDigest(folder) },
                    ownerPin, ownerPass, ownerEnrollment.Salt, 1);
                Assert.Null(V8DirectoryHistory.VerifyLive(folder, [], ownerEnrollment.Card, beforeCommit.CatalogRevision + 1));
                Assert.NotNull(V8DirectoryHistory.VerifyReadSnapshot(folder, [], ownerEnrollment.Card, beforeCommit.CatalogRevision + 1));
                Assert.False(await ownerClient.MoveVerifiedOwnerDirectoryAsync(ownerBinding, folder, legacyMove, lifetime.Token));
                Assert.False(await ownerClient.UnlinkVerifiedOwnerDirectoryAsync(ownerBinding,
                    V8NamespaceRecords.SealDirectoryUnlink(folder, Guid.NewGuid(), ownerPin, ownerPass, ownerEnrollment.Salt, 1),
                    lifetime.Token));
                await using (var unchanged = app.Services.CreateAsyncScope())
                    Assert.Empty(await unchanged.ServiceProvider.GetRequiredService<AppDbContext>()
                        .Set<V8DirectoryMutationReceiptRecord>().AsNoTracking().ToArrayAsync());
                var legacyAfter = Assert.IsType<V8VerifiedNamespace>(await ownerClient.ListVerifiedOwnerNamespaceAsync(
                    ownerBinding, ownerEnrollment.Card, volume, 1, group, lifetime.Token));
                Assert.Equal(beforeCommit.CatalogRevision + 1, legacyAfter.CatalogRevision);
                Assert.DoesNotContain(legacyAfter.Entries, e => e.RelativePath == "legacy-moved");
                Assert.Equal(new V8PinnedReadScope(file, 1), Assert.Single(legacyAfter.Entries.Where(e =>
                    e.RelativePath == "資料/private-note.txt")).FileScope);
                Console.WriteLine("V8_DIRECTORY_LEGACY_SIGNED_IMMUTABLE_READ_MUTATION_DENIED");
                byte[] wire;
                using (var response = await ownerHttp.GetAsync(ownerUrl))
                {
                    response.EnsureSuccessStatusCode();
                    Assert.True(response.Headers.CacheControl?.NoStore);
                    wire = await response.Content.ReadAsByteArrayAsync();
                }
                Assert.DoesNotContain("private-note.txt", System.Text.Encoding.UTF8.GetString(wire));
                Assert.DoesNotContain(selectedName, System.Text.Encoding.UTF8.GetString(wire));
                var snapshot = Assert.IsType<V8NamespaceSnapshot>(JsonSerializer.Deserialize<V8NamespaceSnapshot>(wire,
                    new JsonSerializerOptions(JsonSerializerDefaults.Web)));
                Assert.Throws<InvalidDataException>(() => V8NamespaceProjection.Open(
                    snapshot with { CatalogRevision = snapshot.CatalogRevision + 1,
                        Entries = snapshot.Entries.Select(e => e.Name.Mutation.NodeId == parent
                            ? new V8NamespaceSnapshotEntry(legacyMove, null, null, folder) : e).ToArray() },
                    deployment, volume, 1, ownerPin, ownerEnrollment.Card, group));
                byte[] damaged = folder.Signature.ToArray();
                damaged[0] ^= 1;
                Assert.Throws<InvalidDataException>(() => V8NamespaceProjection.Open(
                    snapshot with { Entries = snapshot.Entries.Select(e => e.Name.Mutation.NodeId == parent
                        ? e with { Name = folder with { Signature = damaged } } : e).ToArray() },
                    deployment, volume, 1, ownerPin, ownerEnrollment.Card, group));
                Assert.Throws<InvalidDataException>(() => V8NamespaceProjection.Open(
                    snapshot with { Entries = snapshot.Entries.Where(e => e.Name.Mutation.FileId is not null).ToArray() },
                    deployment, volume, 1, ownerPin, ownerEnrollment.Card, group));
                Assert.Throws<InvalidDataException>(() => V8NamespaceProjection.Open(
                    snapshot with { Entries = [.. snapshot.Entries, snapshot.Entries[0]] },
                    deployment, volume, 1, ownerPin, ownerEnrollment.Card, group));
                Assert.Throws<InvalidDataException>(() => V8NamespaceProjection.Open(snapshot, deployment, volume, 1,
                    ownerPin, ownerEnrollment.Card, group, snapshot.CatalogRevision + 1));
                var ownerListing = Assert.IsType<V8VerifiedNamespace>(await ownerClient.ListVerifiedOwnerNamespaceAsync(
                    ownerBinding, ownerEnrollment.Card, volume, 1, group, lifetime.Token));
                Assert.Equal(new V8PinnedReadScope(file, 1), Assert.Single(ownerListing.Entries.Where(x =>
                    x.RelativePath == "資料/private-note.txt")).FileScope);

                Assert.Equal(beforeCommit.CatalogRevision + 1, ownerListing.CatalogRevision);
                Assert.Equal(new V8PinnedReadScope(signedDraft.File, 1), Assert.Single(ownerListing.Entries.Where(x =>
                    x.RelativePath == selectedName)).FileScope);

                byte[] salt = V8SlotIdentity.CreateSalt();
                byte[] slotKey = V8SlotIdentity.DerivePublicKey(slotPass, salt, 1, slotId, receiverId);
                var policy = new V8SlotPolicy(deployment, slotId, receiverId, SHA256.HashData(slotKey),
                    salt, 1, 1, 1, [ownerPin]);
                var policyProof = V8CommunicationIdentity.SignPolicy(recipientPass, receiverEnrollment.Salt, 1,
                    deployment, recipientPin, policy);
                Assert.Equal(V8ReceiverSlotCreation.Created, await receiverClient.CreateReceiverSlotAsync(receiverBinding,
                    new(policy, policyProof.Signature, slotKey, policyProof.UserSet)));
                var slot = Assert.IsType<V8ReceiverSlotRegistration>(await receiverClient.ReadReceiverSlotAsync(receiverBinding, slotId));
                var target = Assert.IsType<CistaNasV8SigningIdentityClient.V8VerifiedShareTarget>(
                    await ownerClient.ReadShareTargetAsync(ownerBinding, slotId, recipientPin));
                var share = ownerClient.PreparePasswordOwnerDelivery(ownerBinding, volume, volumeState, target, volumePass,
                    ownerPass, lifetime.Token);
                Assert.Equal(V8OwnerDeliveryResult.Shared, await ownerClient.SendOwnerDeliveryAsync(ownerBinding, share));
                var expected = new V8SlotGroupKeyScope(deployment, slotId, volume, ownerId, 1, 1,
                    V8SlotSignatures.GetPolicyDigest(policy));
                var received = Assert.IsType<CistaNasV8SigningIdentityClient.V8ReceivedKey>(
                    await receiverClient.ReadReceivedKeyAsync(receiverBinding, expected, slot, ownerPin));
                var actual = Assert.IsType<V8VerifiedNamespace>(await receiverClient.ListVerifiedReceiverNamespaceAsync(
                    receiverBinding, received, slotPass, lifetime.Token));
                Assert.Equal(ownerListing.Entries.Select(e => (e.RelativePath, e.FileScope)),
                    actual.Entries.Select(e => (e.RelativePath, e.FileScope)));
                var returned = Assert.Single(actual.Entries.Where(x => x.RelativePath == selectedName));
                var returnedScope = Assert.IsType<V8PinnedReadScope>(returned.FileScope);
                using (var reader = await receiverClient.OpenDeliveredRecipientFileAsync(receiverBinding, received,
                    new(returnedScope.File.FileId, returnedScope.ContentGeneration), returnedScope, slotPass, lifetime.Token))
                {
                    byte[] readback = new byte[payload.Length];
                    Assert.Equal(readback.Length, await reader.ReadAsync(0, readback));
                    Assert.Equal(payload, readback);
                    Assert.Equal(SHA256.HashData(payload), SHA256.HashData(readback));
                }
                async Task<byte[]> ReadPlainAsync(V8VerifiedNamespaceEntry entry, int bytes)
                {
                    using var reader = await receiverClient.OpenRecipientPinnedFileAsync(receiverBinding, received,
                        entry.FileScope!, entry.VerifiedMetadata!, slotPass, lifetime.Token);
                    var result = new byte[bytes];
                    Assert.Equal(bytes, await reader.ReadAsync(0, result));
                    Assert.Equal(0, await reader.ReadAsync(bytes, new byte[1]));
                    return SHA256.HashData(result);
                }
                var before = Assert.Single(actual.Entries.Where(x => x.FileScope?.File == file));
                Assert.Equal(SHA256.HashData(firstBytes), await ReadPlainAsync(before, firstBytes.Length));
                byte[] changed = Enumerable.Range(0, 4133).Select(i => (byte)(i * 31 + 7)).ToArray();
                using var updatedStream = new MemoryStream(changed, writable: false);
                var prepared = await ownerClient.PrepareOwnerFileFromStreamAsync(ownerBinding, volumeState, file,
                    Guid.NewGuid(), 1, updatedStream, updatedStream.Length, volumePass, lifetime.Token, chunkSize: 4096);
                var g2 = ownerClient.SignPreparedOwnerFileSave(ownerBinding, prepared, ownerPass, lifetime.Token);
                Assert.True(await ownerClient.IsSignedOwnerFileSaveAvailableAsync(ownerBinding, lifetime.Token));
                await ownerClient.BeginOwnerFileSaveAsync(ownerBinding, g2, lifetime.Token);
                for (int ordinal = 0; ordinal < g2.ChunkCount; ordinal++)
                    await ownerClient.StageOwnerFileChunkAsync(ownerBinding, g2, ordinal, lifetime.Token);
                Assert.Equal(new CistaNasV8SigningIdentityClient.OwnerFileSaveReceipt(2, false),
                    await ownerClient.CommitOwnerFileSaveAsync(ownerBinding, g2, lifetime.Token));
                Assert.Equal(new CistaNasV8SigningIdentityClient.OwnerFileSaveReceipt(2, true),
                    await ownerClient.CommitOwnerFileSaveAsync(ownerBinding, g2, lifetime.Token));
                var current = Assert.IsType<V8VerifiedNamespace>(await receiverClient.ListVerifiedReceiverNamespaceAsync(
                    receiverBinding, received, slotPass, lifetime.Token, actual.CatalogRevision));
                var afterOverwrite = Assert.Single(current.Entries.Where(x => x.FileScope?.File == file));
                Assert.Equal(returnedScope, Assert.Single(current.Entries.Where(x => x.RelativePath == selectedName)).FileScope);
                Assert.Equal(before.RelativePath, afterOverwrite.RelativePath);
                Assert.Equal(new V8PinnedReadScope(file, 2), afterOverwrite.FileScope);
                Assert.Equal(SHA256.HashData(changed), await ReadPlainAsync(afterOverwrite, changed.Length));
                using (var currentRaw = await ownerHttp.GetAsync(ownerUrl))
                {
                    currentRaw.EnsureSuccessStatusCode();
                    var currentSnapshot = Assert.IsType<V8NamespaceSnapshot>(
                        await currentRaw.Content.ReadFromJsonAsync<V8NamespaceSnapshot>());
                    var entry = Assert.Single(currentSnapshot.Entries.Where(x => x.Name.Mutation.FileId == file.FileId));
                    Assert.Equal(1, entry.Name.Mutation.ContentGeneration);
                    Assert.Equal(save, entry.Name.Mutation.OperationId);
                    Assert.Equal(2, entry.FileProof!.Scope.ContentGeneration);
                }

                // Damage only the isolated catalog to verify no partial snapshot is returned.
                await using (var missing = app.Services.CreateAsyncScope())
                {
                    var db = missing.ServiceProvider.GetRequiredService<AppDbContext>();
                    var receipts = db.Set<V8SaveOperationReceipt>().Where(r => r.FileId == file.FileId && r.SaveId == save);
                    var initial = await receipts.AsNoTracking().SingleAsync();
                    Assert.Equal(1, await receipts.ExecuteDeleteAsync());
                    await DeniedAsync(ownerHttp, ownerUrl, HttpStatusCode.NotFound);
                    await DeniedAsync(receiverHttp, receiverUrl, HttpStatusCode.NotFound);
                    db.Add(initial);
                    await db.SaveChangesAsync();
                    var nameRows = db.Set<V8NamespaceNodeRecord>().Where(n => n.FileId == file.FileId);
                    var initialName = await nameRows.AsNoTracking().SingleAsync();
                    Assert.Equal(1, await nameRows.ExecuteDeleteAsync());
                    await DeniedAsync(ownerHttp, ownerUrl, HttpStatusCode.NotFound);
                    await DeniedAsync(receiverHttp, receiverUrl, HttpStatusCode.NotFound);
                    db.Add(initialName);
                    await db.SaveChangesAsync();
                }

                var ownerCurrent = Assert.IsType<V8VerifiedNamespace>(await ownerClient.ListVerifiedOwnerNamespaceAsync(
                    ownerBinding, ownerEnrollment.Card, volume, 1, group, lifetime.Token, current.CatalogRevision));
                var ownerEntry = Assert.Single(ownerCurrent.Entries.Where(x => x.FileScope?.File == file));
                using (var ownerReader = await ownerClient.OpenVerifiedOwnerPinnedFileAsync(ownerBinding,
                    ownerEntry.FileScope!, ownerEntry.VerifiedMetadata!, group, lifetime.Token))
                {
                    byte[] ownerBytes = new byte[changed.Length];
                    Assert.Equal(ownerBytes.Length, await ownerReader.ReadAsync(0, ownerBytes));
                    Assert.Equal(SHA256.HashData(changed), SHA256.HashData(ownerBytes));
                }
                if (pg is null && Environment.GetEnvironmentVariable("CISTANAS_QA_NATIVE_NAMED_FUSE") == "1")
                    await VerifyActualNamedKernelOverwriteAsync(origin, ownerToken, Handler, ownerEnrollment.Card, ownerPin,
                        volumeState, volumePass, ownerPass, changed, lifetime.Token);
                if (pg is null && Environment.GetEnvironmentVariable("CISTANAS_QA_NATIVE_NAMED_CREATE") == "1")
                    await VerifyActualNamedKernelCreateAsync(origin, ownerToken, Handler, ownerEnrollment.Card, ownerPin,
                        volumeState, volumePass, ownerPass, changed, lifetime.Token);
                if (pg is null && Environment.GetEnvironmentVariable("CISTANAS_QA_NATIVE_NAMED_RENAME") == "1")
                    await VerifyActualNamedKernelRenameAsync(origin, ownerToken, Handler, ownerEnrollment.Card, ownerPin,
                        volumeState, volumePass, ownerPass, lifetime.Token);
                if (pg is null && Environment.GetEnvironmentVariable("CISTANAS_QA_NATIVE_NAMED_UNLINK") == "1")
                {
                    await VerifyActualNamedKernelUnlinkAsync(origin, ownerToken, Handler, ownerEnrollment.Card, ownerPin,
                        volumeState, volumePass, ownerPass, changed, lifetime.Token);
                    await using var audit = app.Services.CreateAsyncScope();
                    var ctx = audit.ServiceProvider.GetRequiredService<AppDbContext>();
                    var terminal = await ctx.Set<V8NamespaceFileTombstoneRecord>().AsNoTracking().SingleAsync();
                    var descriptor = await ctx.Set<V8FileDescriptorRecord>().AsNoTracking()
                        .SingleAsync(d => d.FileId == terminal.FileId);
                    var retained = Assert.IsType<V8StagedObjectManifest>(
                        JsonSerializer.Deserialize<V8StagedObjectManifest>(descriptor.ObjectManifest!));
                    var retainedScope = new V8FileDekContext(deployment, volume, terminal.FileId, 1);
                    foreach (var chunk in retained.Chunks)
                    {
                        var bytes = Assert.IsType<byte[]>(await storage.ReadAsync(retained.Key(retainedScope, chunk.Ordinal), default));
                        Assert.Equal(chunk.Length, bytes.Length);
                        Assert.Equal(chunk.Sha256, SHA256.HashData(bytes));
                    }
                    Console.WriteLine("QA_UNLINK_NATIVE_RETAINED_EXACT_OLD_CIPHERTEXT");
                }
                if (pg is null && Environment.GetEnvironmentVariable("CISTANAS_QA_NATIVE_NAMED_CHILD") == "1")
                    await VerifyActualNamedKernelChildAsync(origin, ownerToken, Handler, ownerEnrollment.Card, ownerPin,
                        volumeState, volumePass, ownerPass, lifetime.Token);
                if (pg is null && Environment.GetEnvironmentVariable("CISTANAS_QA_NATIVE_NAMED_CHILD_MKDIR") == "1")
                    await VerifyActualNamedKernelChildMkdirAsync(origin, ownerToken, Handler, ownerEnrollment.Card, ownerPin,
                        volumeState, volumePass, ownerPass, changed, lifetime.Token);
                if (pg is null && Environment.GetEnvironmentVariable("CISTANAS_QA_NATIVE_NAMED_DEEPER_FILE") == "1")
                    await VerifyActualNamedKernelDeeperFileAsync(origin, ownerToken, Handler, ownerEnrollment.Card, ownerPin,
                        volumeState, volumePass, ownerPass, lifetime.Token);
                if (pg is null && Environment.GetEnvironmentVariable("CISTANAS_QA_NATIVE_PINNED_READ") == "1")
                    await VerifyActualKernelPinnedReadAsync(origin, ownerToken, Handler, ownerEnrollment.Card, ownerPin,
                        volumeState, volumePass, ownerPass, lifetime.Token);
                // Exercise the same immutable mkdir request on either provider, even without kernel FUSE.
                Guid directoryOp = Guid.NewGuid();
                var mkdir = V8NamespaceRecords.Seal("server-empty", group,
                    new(deployment, volume, directoryOp, null, null, 1, 1, 0, directoryOp),
                    ownerPin, ownerPass, ownerEnrollment.Salt, 1);
                Assert.True(await ownerClient.CreateVerifiedOwnerRootDirectoryAsync(ownerBinding, mkdir, lifetime.Token));
                var withDirectory = Assert.IsType<V8VerifiedNamespace>(await ownerClient.ListVerifiedOwnerNamespaceAsync(
                    ownerBinding, ownerEnrollment.Card, volume, 1, group, lifetime.Token));
                Assert.True(await ownerClient.CreateVerifiedOwnerRootDirectoryAsync(ownerBinding, mkdir, lifetime.Token));
                var afterDirectoryReplay = Assert.IsType<V8VerifiedNamespace>(await ownerClient.ListVerifiedOwnerNamespaceAsync(
                    ownerBinding, ownerEnrollment.Card, volume, 1, group, lifetime.Token));
                Assert.Equal(withDirectory.CatalogRevision, afterDirectoryReplay.CatalogRevision);
                Assert.Null(Assert.Single(afterDirectoryReplay.Entries.Where(x => x.RelativePath == "server-empty")).FileScope);
                Assert.Equal(new V8PinnedReadScope(file, 2), Assert.Single(afterDirectoryReplay.Entries.Where(x =>
                    x.RelativePath == "資料/private-note.txt")).FileScope);
                if (pg is null && Environment.GetEnvironmentVariable("CISTANAS_QA_NATIVE_NAMED_MKDIR") == "1")
                    await VerifyActualNamedKernelMkdirAsync(origin, ownerToken, Handler, ownerEnrollment.Card, ownerPin,
                        volumeState, volumePass, ownerPass, changed, lifetime.Token);
                if (checkExpandedCapacity)
                {
                    var initialListing = Assert.IsType<V8VerifiedNamespace>(await ownerClient.ListVerifiedOwnerNamespaceAsync(
                        ownerBinding, ownerEnrollment.Card, volume, 1, group, lifetime.Token));
                    byte[] baseKey = Argon2idKdf.Derive(ownerPass, ownerEnrollment.Salt, timeCost: 4, memoryKiB: 65536, parallelism: 4, length: 32);
                    try
                    {
                        using var signer = V8CommunicationIdentity.CreateScopedSignerFromArgonBase(baseKey, ownerEnrollment.Salt, 1, deployment, ownerPin);
                        V8AuthenticatedNamespaceRecord CreateDirectory(int index)
                        {
                            Guid id = Guid.NewGuid();
                            return V8NamespaceRecords.SealWithSigner("capacity-" + index.ToString("D3"), group,
                                new(deployment, volume, id, null, null, 1, 1, 0, id), ownerPin, signer);
                        }
                        // Synthetic boundary on this isolated fixture only: publication must refuse
                        // a next revision that the stopped verifier cannot represent, even with room for names.
                        await using (var cap = app.Services.CreateAsyncScope())
                        {
                            var db = cap.ServiceProvider.GetRequiredService<AppDbContext>();
                            var authority = db.V8VolumeAuthorities.Where(v => v.DeploymentId == deployment && v.VolumeId == volume);
                            Assert.Equal(1, await authority.ExecuteUpdateAsync(u => u.SetProperty(v => v.CatalogRevision, (long?)V8PairedSnapshotVerifier.MaxReceipts)));
                            try
                            {
                                var denied = CreateDirectory(999);
                                Assert.False(await ownerClient.CreateVerifiedOwnerRootDirectoryAsync(ownerBinding, denied, lifetime.Token));
                                Assert.False(await db.Set<V8NamespaceNodeRecord>().AnyAsync(n => n.NodeId == denied.Mutation.NodeId));
                                Assert.Equal((long?)V8PairedSnapshotVerifier.MaxReceipts, await authority.Select(v => v.CatalogRevision).SingleAsync());
                                Assert.True(await ownerClient.CreateVerifiedOwnerRootDirectoryAsync(ownerBinding, mkdir, lifetime.Token));
                            }
                            finally
                            {
                                Assert.Equal(1, await authority.ExecuteUpdateAsync(u => u.SetProperty(v => v.CatalogRevision, (long?)initialListing.CatalogRevision)));
                            }
                        }
                        // Real small-file admission and exact immutable publication,
                        // through the public client route. Keep the original namespace
                        // boundary test, but use actual files for part of the 128 names.
                        int initialAdmissions;
                        await using (var initialScope = app.Services.CreateAsyncScope())
                            initialAdmissions = await initialScope.ServiceProvider.GetRequiredService<AppDbContext>()
                                .Set<V8UploadAdmissionRecord>().CountAsync(a => a.DeploymentId == deployment && a.VolumeId == volume);
                        var expandedFiles = new Dictionary<string, byte[]>(StringComparer.Ordinal);
                        for (int n = initialAdmissions; n < expandedInlineLimit; n++)
                        {
                            string inlineName = $"inline-capacity-{n:D2}.bin";
                            byte[] inlineBytes = Enumerable.Range(0, 101 + n).Select(i => (byte)(i * 31 + n * 7)).ToArray();
                            using var inlineSource = new MemoryStream(inlineBytes, writable: false);
                            var inlineDraft = await ownerClient.PrepareNamedOwnerRootFileAsync(ownerBinding, volumeState, inlineName,
                                inlineSource, inlineBytes.Length, volumePass, ownerPass, lifetime.Token);
                            await ownerClient.BeginOwnerFileSaveAsync(ownerBinding, inlineDraft, lifetime.Token);
                            for (int ordinal = 0; ordinal < inlineDraft.ChunkCount; ordinal++)
                                await ownerClient.StageOwnerFileChunkAsync(ownerBinding, inlineDraft, ordinal, lifetime.Token);
                            Assert.Equal(new CistaNasV8SigningIdentityClient.OwnerFileSaveReceipt(1, false),
                                await ownerClient.CommitOwnerFileSaveAsync(ownerBinding, inlineDraft, lifetime.Token));
                            if (n == expandedInlineLimit - 1)
                                Assert.Equal(new CistaNasV8SigningIdentityClient.OwnerFileSaveReceipt(1, true),
                                    await ownerClient.CommitOwnerFileSaveAsync(ownerBinding, inlineDraft, lifetime.Token));
                            expandedFiles.Add(inlineName, inlineBytes);
                        }
                        Assert.Equal(33, expandedFiles.Count);
                        using (var overflowSource = new MemoryStream([0x31], writable: false))
                        {
                            var overflow = await ownerClient.PrepareNamedOwnerRootFileAsync(ownerBinding, volumeState, "inline-capacity-overflow.bin",
                                overflowSource, 1, volumePass, ownerPass, lifetime.Token);
                            var keys = (await storage.ListAsync(null)).OrderBy(k => k, StringComparer.Ordinal).ToArray();
                            using var overflowBody = overflow.Admission();
                            using var rejected = await ownerHttp.PutAsync($"/api/v8/owner/volumes/{volume:D}/files/{overflow.File.FileId:D}/named-saves/{overflow.SaveId:D}/admission?epoch=1", overflowBody, lifetime.Token);
                            Assert.Equal(HttpStatusCode.TooManyRequests, rejected.StatusCode);
                            Assert.Equal(keys, (await storage.ListAsync(null)).OrderBy(k => k, StringComparer.Ordinal));
                            await using var deniedScope = app.Services.CreateAsyncScope();
                            var db = deniedScope.ServiceProvider.GetRequiredService<AppDbContext>();
                            Assert.Equal(expandedInlineLimit, await db.Set<V8UploadAdmissionRecord>()
                                .CountAsync(a => a.DeploymentId == deployment && a.VolumeId == volume));
                            Assert.False(await db.Set<V8FileDescriptorRecord>().AnyAsync(f => f.FileId == overflow.File.FileId));
                        }
                        var firstExpanded = CreateDirectory(initialListing.Entries.Count + expandedFiles.Count);
                        Assert.True(await ownerClient.CreateVerifiedOwnerRootDirectoryAsync(ownerBinding, firstExpanded, lifetime.Token));
                        for (int index = initialListing.Entries.Count + expandedFiles.Count + 1; index < V8NamespaceProjection.MaxEntries; index++)
                            Assert.True(await ownerClient.CreateVerifiedOwnerRootDirectoryAsync(ownerBinding, CreateDirectory(index), lifetime.Token));
                        var full = Assert.IsType<V8VerifiedNamespace>(await ownerClient.ListVerifiedOwnerNamespaceAsync(
                            ownerBinding, ownerEnrollment.Card, volume, 1, group, lifetime.Token));
                        Assert.Equal(128, full.Entries.Count);
                        Assert.Equal(initialListing.CatalogRevision + 128 - initialListing.Entries.Count, full.CatalogRevision);
                        Assert.False(await ownerClient.CreateVerifiedOwnerRootDirectoryAsync(ownerBinding, CreateDirectory(128), lifetime.Token));
                        Assert.True(await ownerClient.CreateVerifiedOwnerRootDirectoryAsync(ownerBinding, firstExpanded, lifetime.Token));
                        using (var response = await ownerHttp.GetAsync(ownerUrl))
                        {
                            response.EnsureSuccessStatusCode();
                            byte[] expandedWire = await response.Content.ReadAsByteArrayAsync();
                            Assert.InRange(expandedWire.Length, 512 * 1024 + 1, V8NamespaceProjection.MaxResponseBytes);
                            Assert.DoesNotContain("capacity-127", System.Text.Encoding.UTF8.GetString(expandedWire));
                        }
                        var sharedFull = Assert.IsType<V8VerifiedNamespace>(await receiverClient.ListVerifiedReceiverNamespaceAsync(
                            receiverBinding, received, slotPass, lifetime.Token, full.CatalogRevision));
                        Assert.Equal(full.Entries.Select(e => (e.RelativePath, e.FileScope)), sharedFull.Entries.Select(e => (e.RelativePath, e.FileScope)));
                        using (var hashSet = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
                        {
                            foreach (var (name, expectedBytes) in expandedFiles.OrderBy(kv => kv.Key, StringComparer.Ordinal))
                            {
                                var inlineOwnerEntry = Assert.Single(full.Entries, e => e.RelativePath == name);
                                var inlineReceiverEntry = Assert.Single(sharedFull.Entries, e => e.RelativePath == name);
                                var hash = SHA256.HashData(expectedBytes);
                                using var inlineReader = await ownerClient.OpenVerifiedOwnerPinnedFileAsync(ownerBinding,
                                    inlineOwnerEntry.FileScope!, inlineOwnerEntry.VerifiedMetadata!, group, lifetime.Token, lifetime.Token);
                                byte[] actualBytes = new byte[expectedBytes.Length];
                                Assert.Equal(expectedBytes.Length, await inlineReader.ReadAsync(0, actualBytes));
                                Assert.Equal(expectedBytes, actualBytes);
                                Assert.Equal(0, await inlineReader.ReadAsync(expectedBytes.Length, new byte[1]));
                                Assert.Equal(hash, await ReadPlainAsync(inlineReceiverEntry, expectedBytes.Length));
                                hashSet.AppendData(hash);
                            }
                            Console.WriteLine($"V8_INLINE_CAPACITY RETAINED=36 NEW_FILES={expandedFiles.Count} OVERFLOW_REFUSED OWNER_RECEIVER_HASH_SET_SHA={Convert.ToHexString(hashSet.GetHashAndReset())}");
                        }
                        var sharedEntry = Assert.Single(sharedFull.Entries.Where(e => e.FileScope?.File == file));
                        Assert.Equal(SHA256.HashData(changed), await ReadPlainAsync(sharedEntry, changed.Length));
#if WINDOWS
                        using (var dokan = await CistaNAS.Client.V8DokanReadOnlyFileSystem.OpenAsync(ownerClient, ownerBinding, volumeState,
                            ownerEnrollment.Card, volumePass, lifetime.Token))
                        {
                            Assert.Equal(DokanNet.DokanResult.Success, dokan.FindFiles("\\", out var children, new E2eeDiffAppendTests.StubFileInfo { IsDirectory = true }));
                            Assert.Equal(full.Entries.Where(e => !e.RelativePath.Contains('/')).Select(e => e.RelativePath).Order(), children.Select(e => e.FileName).Order());
                            Console.WriteLine("V8_NAMESPACE_EXPANDED_128_DOKAN_CALLBACK_ROOT_ALL_NAMES");
                        }
#endif
                        Console.WriteLine("V8_NAMESPACE_EXPANDED_128 OWNER_RECEIVER_FULL_NAMES SHA_EQUAL OLD_512K_EXCEEDED 129_REFUSED EXACT_REPLAY");
                    }
                    finally { CryptographicOperations.ZeroMemory(baseKey); }
                }
                await using (var revoke = app.Services.CreateAsyncScope())
                {
                    var registry = revoke.ServiceProvider.GetRequiredService<V8VolumeSlotRegistry>();
                    Assert.True(await registry.RevokeOwnAttachmentAsync(deployment, receiverId, slotId, volume));
                }
                Assert.Null(await receiverClient.ListVerifiedReceiverNamespaceAsync(receiverBinding, received, slotPass, lifetime.Token));
                await DeniedAsync(ownerHttp, ownerUrl.Replace("epoch=1", "epoch=2"), HttpStatusCode.NotFound);
            }
            finally { CryptographicOperations.ZeroMemory(group); }
        }
        finally
        {
            await app.StopAsync();
            CryptographicOperations.ZeroMemory(ownerPass);
            CryptographicOperations.ZeroMemory(recipientPass);
            CryptographicOperations.ZeroMemory(volumePass);
            CryptographicOperations.ZeroMemory(slotPass);
            root.Delete(recursive: true);
        }
    }
}
