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

public sealed class V8OwnerVolumeEndpointTests
{
    [Fact]
    public async Task RealHttpsOwnerSharesToOfflineRecipientWhoReturnsAndOpensTheSameGroupKey()
    {
        Guid deployment = Guid.NewGuid(), volume = Guid.NewGuid();
        string path = Path.Combine(Path.GetTempPath(), $"cista-v8-owner-{Guid.NewGuid():N}.sqlite");
        using var cert = CreateLocalCertificate();
        var tokenKey = new SymmetricSecurityKey(RandomNumberGenerator.GetBytes(32));
        const string issuer = "v8-tests";
        const string audience = "v8-owner-bootstrap";
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { Args = [] });
        // The referenced product config allows localhost only; this fixture binds an IPv4 literal.
        builder.Configuration["AllowedHosts"] = "127.0.0.1";
        builder.WebHost.ConfigureKestrel(o => o.Listen(IPAddress.Loopback, 0, l => l.UseHttps(cert)));
        builder.Services.AddDataProtection().UseEphemeralDataProtectionProvider();
        builder.Services.AddDbContext<AppDbContext>(o =>
            o.UseSqlite($"Data Source={path};Pooling=False",
                b => b.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite")));
        builder.Services.AddIdentityCore<ApplicationUser>().AddEntityFrameworkStores<AppDbContext>();
        builder.Services.AddScoped<V8VolumeBootstrap>();
        builder.Services.AddScoped<V8SigningIdentityRegistry>();
        builder.Services.AddScoped<V8VolumeSlotRegistry>();
        builder.Services.AddScoped<V8SignedAttachmentService>();
        builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer(o =>
        {
            o.MapInboundClaims = false;
            o.TokenValidationParameters = new TokenValidationParameters
            {
                ValidIssuer = issuer, ValidAudience = audience, IssuerSigningKey = tokenKey,
                ValidateIssuer = true, ValidateAudience = true, ValidateIssuerSigningKey = true,
                ValidateLifetime = true, NameClaimType = "name",
            };
        });
        builder.Services.AddAuthorization();
        builder.Services.AddRateLimiter(o => o.AddPolicy("api", _ => RateLimitPartition.GetNoLimiter("fixture")));
        await using var app = builder.Build();
        app.UseRouting();
        app.UseAuthentication();
        app.UseAuthorization();
        app.UseRateLimiter();
        app.MapV8OwnerVolumes(deployment); // This candidate route is not mapped by the product.
        app.MapV8SigningIdentity(deployment);
        app.MapV8ReceiverSlots(deployment);
        app.MapV8SlotDelivery(deployment); // Test fixture only.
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
                Assert.True((await users.CreateAsync(owner)).Succeeded);
                Assert.True((await users.CreateAsync(other)).Succeeded);
                ownerToken = Token(owner);
                otherToken = Token(other);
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
            using (var anonymous = await client.GetAsync(target))
                Assert.Equal(HttpStatusCode.Unauthorized, anonymous.StatusCode);

            var expected = new V8OwnerBootstrapScope(deployment, volume, ownerId, 8, 1);
            var ownerPin = new V8SlotSignerPin(ownerId, ownerEnrollment.Card.Fingerprint);
            using var typedOwner = new CistaNasV8SigningIdentityClient(origin, ownerToken, NewHandler());
            var identity = Assert.IsType<V8OwnSigningIdentity>(await typedOwner.GetOwnAsync());
            var ownerBinding = typedOwner.BindOwnerVolumes(identity, deployment, ownerPin);
            var draft = typedOwner.PrepareOwnerVolume(ownerBinding, volume, password);
            Assert.Equal(V8OwnerVolumeCreation.Created, await typedOwner.CreateOwnerVolumeAsync(ownerBinding, draft));
            Assert.Equal(V8OwnerVolumeCreation.AlreadyCreated, await typedOwner.CreateOwnerVolumeAsync(ownerBinding, draft));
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
            } // The recipient session is now closed before the owner shares.

            using (var ownerSession = OpenSession(ownerToken))
            {
                await Assert.ThrowsAsync<InvalidDataException>(() => typedOwner.ReadShareTargetAsync(ownerBinding, slotId,
                    recipientPin with { Fingerprint = new string('F', 64) }));
                var verifiedTarget = Assert.IsType<CistaNasV8SigningIdentityClient.V8VerifiedShareTarget>(
                    await typedOwner.ReadShareTargetAsync(ownerBinding, slotId, recipientPin));
                var shareDraft = typedOwner.PrepareOwnerDelivery(ownerBinding, volume, verifiedTarget, expectedKey.Borrow(),
                    ownerCommunication);
                Assert.Equal(V8OwnerDeliveryResult.Shared, await typedOwner.SendOwnerDeliveryAsync(ownerBinding, shareDraft));
                Assert.Equal(V8OwnerDeliveryResult.AlreadyShared, await typedOwner.SendOwnerDeliveryAsync(ownerBinding, shareDraft));
                using var noRead = await ownerSession.GetAsync(receiveUrl + "?epoch=1");
                Assert.Equal(HttpStatusCode.NotFound, noRead.StatusCode);
            }

            using (var receiverSession = new CistaNasV8SigningIdentityClient(origin, otherToken, NewHandler()))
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
                byte[] key = receiverSession.OpenReceivedKey(receiverBinding, received, slotPassword);
                try { Assert.True(CryptographicOperations.FixedTimeEquals(expectedKey.Borrow(), key)); }
                finally { CryptographicOperations.ZeroMemory(key); }
                Assert.Null(await receiverSession.ReadReceivedKeyAsync(receiverBinding, expectedShare with { KeyEpoch = 2 },
                    receiverSlot, ownerPin));
                await Assert.ThrowsAsync<InvalidDataException>(() => receiverSession.ReadReceivedKeyAsync(receiverBinding,
                    expectedShare, receiverSlot, ownerPin with { Fingerprint = new string('A', 64) }));
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(password);
            CryptographicOperations.ZeroMemory(ownerCommunication);
            CryptographicOperations.ZeroMemory(recipientCommunication);
            CryptographicOperations.ZeroMemory(slotPassword);
            await app.StopAsync();
            File.Delete(path);
        }

        string Token(ApplicationUser user) => new JwtSecurityTokenHandler().WriteToken(new JwtSecurityToken(
            issuer, audience, [new Claim("name", user.UserName!), new Claim("secst", user.SecurityStamp!)],
            expires: DateTime.UtcNow.AddMinutes(3), signingCredentials: new SigningCredentials(tokenKey, SecurityAlgorithms.HmacSha256)));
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
}
