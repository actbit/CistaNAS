using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Tests;

public sealed class V8OwnerVolumeClientTests
{
    private static readonly Guid Deployment = Guid.NewGuid();
    private static readonly Guid Volume = Guid.NewGuid();
    private const string Owner = "synthetic-owner";
    private static readonly Uri Origin = new("https://owner.example.test/");
    private static readonly string Path = $"/api/v8/owner/volumes/{Volume:D}";
    private static readonly V8OwnerBootstrapScope Expected = new(Deployment, Volume, Owner, 8, 1);
    private static readonly Lazy<V8IdentityEnrollment> Identity = new(() =>
        V8CommunicationIdentity.CreateEnrollment("synthetic enrollment phrase"u8, V8CommunicationIdentity.CreateSalt(),
            V8CommunicationIdentity.DerivationVersion, Deployment, Owner));
    private static V8SlotSignerPin Pin => new(Owner, Identity.Value.Card.Fingerprint);

    [Fact]
    public async Task PrepareCreateAndReadOnlySendPublicEnvelopeAndExplicitRetryIsByteIdentical()
    {
        var bodies = new List<byte[]>();
        V8OwnerPasswordWrap? submitted = null;
        var handler = new Handler(async (request, ct) =>
        {
            Assert.Equal(Origin.GetLeftPart(UriPartial.Authority), request.RequestUri!.GetLeftPart(UriPartial.Authority));
            Assert.Equal(Path, request.RequestUri.PathAndQuery);
            Assert.Equal("synthetic-owner-bearer", request.Headers.Authorization?.Parameter);
            Assert.True(request.Headers.CacheControl?.NoStore);
            if (request.Method == HttpMethod.Get)
                return Json(new { scope = Expected, passwordWrap = submitted });

            Assert.Equal(HttpMethod.Put, request.Method);
            var body = await request.Content!.ReadAsByteArrayAsync(ct);
            bodies.Add(body);
            using var json = JsonDocument.Parse(body);
            Assert.Equal("passwordWrap", Assert.Single(json.RootElement.EnumerateObject()).Name);
            Assert.DoesNotContain("distinct owner bootstrap phrase", System.Text.Encoding.UTF8.GetString(body));
            submitted = json.RootElement.GetProperty("passwordWrap")
                .Deserialize<V8OwnerPasswordWrap>(new JsonSerializerOptions(JsonSerializerDefaults.Web))!;
            Assert.True(V8OwnerPasswordBootstrap.HasSupportedWrap(submitted));
            if (bodies.Count == 1) throw new HttpRequestException("synthetic lost acknowledgement");
            if (bodies.Count == 3) return new HttpResponseMessage(HttpStatusCode.NoContent);
            var created = new HttpResponseMessage(HttpStatusCode.Created);
            created.Headers.Location = new Uri(Path, UriKind.Relative);
            return created;
        });
        using var client = NewClient(handler);
        var session = client.BindOwnerVolumes((await client.GetOwnAsync())!, Deployment, Pin);
        var draft = client.PrepareOwnerVolume(session, Volume, "distinct owner bootstrap phrase"u8);
        Assert.Equal(Volume, draft.VolumeId);
        await Assert.ThrowsAsync<HttpRequestException>(() => client.CreateOwnerVolumeAsync(session, draft));
        Assert.Equal(V8OwnerVolumeCreation.Created, await client.CreateOwnerVolumeAsync(session, draft));
        Assert.Equal(V8OwnerVolumeCreation.AlreadyCreated, await client.CreateOwnerVolumeAsync(session, draft));
        Assert.Equal(bodies[0], bodies[1]);
        Assert.Equal(bodies[0], bodies[2]);
        var result = await client.ReadOwnOwnerVolumeAsync(session, Volume);
        Assert.Equal(Expected, result!.Scope);
        using var key = V8OwnerPasswordBootstrap.Open(Expected, result.PasswordWrap, "distinct owner bootstrap phrase"u8);
        Assert.Equal(32, key.Borrow().Length);
    }

    [Fact]
    public async Task FirstOwnerCommissionDraftRemainsInMemoryBoundedAndBoundToLogin()
    {
        static Task<HttpResponseMessage> NoOwnerRequest(HttpRequestMessage _, CancellationToken __) =>
            throw new InvalidOperationException("Preparing a signed draft must not call an owner endpoint.");
        using var client = NewClient(new Handler(NoOwnerRequest, firstCommissioning: true));
        var session = client.BindOwnerVolumes((await client.GetOwnAsync())!, Deployment, Pin);
        var draft = client.PrepareSignedOwnerVolume(session, Volume,
            "separate first-owner volume phrase"u8, "synthetic enrollment phrase"u8);
        using var content = draft.CreateContent();
        byte[] body = await content.ReadAsByteArrayAsync();
        Assert.InRange(body.Length, 1, 8192);
        string json = System.Text.Encoding.UTF8.GetString(body);
        Assert.DoesNotContain("separate first-owner volume phrase", json);
        Assert.DoesNotContain("synthetic enrollment phrase", json);
        using var document = JsonDocument.Parse(body);
        Assert.Equal(new[] { "passwordWrap", "proof" }.Order(), document.RootElement.EnumerateObject().Select(p => p.Name).Order());
        var strict = new JsonSerializerOptions(JsonSerializerDefaults.Web)
        {
            UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow,
            AllowDuplicateProperties = false, MaxDepth = 8,
            PropertyNameCaseInsensitive = false
        };
        var signed = Assert.IsType<V8SignedOwnerVolumeBootstrap>(JsonSerializer.Deserialize<V8SignedOwnerVolumeBootstrap>(body, strict));
        Assert.True(V8OwnerVolumeCreationVerification.Verify(signed, Expected, Pin, Identity.Value.Card));
        using var key = V8OwnerPasswordBootstrap.Open(Expected, signed.PasswordWrap, "separate first-owner volume phrase"u8);
        Assert.Equal(32, key.Borrow().Length);
        using var other = NewClient(new Handler(NoOwnerRequest, firstCommissioning: true));
        var otherSession = other.BindOwnerVolumes((await other.GetOwnAsync())!, Deployment, Pin);
        Assert.Throws<ArgumentException>(() => other.PrepareSignedOwnerVolume(session, Volume,
            "separate first-owner volume phrase"u8, "synthetic enrollment phrase"u8));
        await Assert.ThrowsAsync<ArgumentException>(() => other.CreateSignedOwnerVolumeAsync(otherSession, draft));
    }

    [Theory]
    [InlineData("verified-normal-writer-strict-signed-volume-control-v1", false)]
    [InlineData("verified-normal-writer-strict-signed-volume-vault-control-v1", true)]
    [InlineData("verified-normal-writer-mixed-strict-signed-volume-control-v1", false)]
    [InlineData("verified-normal-writer-mixed-strict-signed-volume-vault-control-v1", true)]
    [InlineData("verified-normal-writer-mixed-existing-signed-v1", false)]
    [InlineData("verified-normal-writer-mixed-standard-signed-volume-v1", false)]
    [InlineData("verified-normal-writer-mixed-standard-existing-control-v1", false)]
    [InlineData("verified-normal-writer-mixed-standard-signed-volume-control-v1", false)]
    [InlineData("verified-normal-writer-mixed-standard-existing-vault-control-v1", true)]
    [InlineData("verified-normal-writer-mixed-standard-signed-volume-vault-control-v1", true)]
    public async Task StrictNormalReadRequiresMatchingIndependentSignedProof(string mode, bool vault)
    {
        V8SignedOwnerVolumeBootstrap? signed = null;
        int fault = 0, proofReads = 0;
        using var client = NewClient(new Handler((request, _) =>
        {
            if (request.Method == HttpMethod.Head)
            {
                var capability = new HttpResponseMessage(HttpStatusCode.NoContent);
                capability.Headers.CacheControl = new() { NoStore = true };
                capability.Headers.Add("X-CistaNAS-V8-Owner-Capability", "owner-volumes-v1");
                capability.Headers.Add("X-CistaNAS-V8-Owner-Mode", fault == 4 ? "verified-normal-writer-signed-volume-control-v1" : mode);
                return Task.FromResult(capability);
            }
            if (request.RequestUri!.AbsolutePath == Path)
                return Task.FromResult(Json(new { scope = Expected, passwordWrap = fault == 3
                    ? signed!.PasswordWrap with { WrappedMasterKey = signed.PasswordWrap.WrappedMasterKey with { Tag = new byte[16] } }
                    : signed!.PasswordWrap }));
            Assert.Equal(Path + "/signed-creation", request.RequestUri.AbsolutePath);
            proofReads++;
            if (fault == 1) return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
            if (fault == 2)
            {
                byte[] signature = signed!.Proof.Signature.ToArray(); signature[0] ^= 1;
                return Task.FromResult(Json(signed with { Proof = signed.Proof with { Signature = signature } }));
            }
            return Task.FromResult(Json(signed!));
        }, servingMode: mode));
        var own = (await client.GetOwnAsync())!;
        Assert.True(client.IsVerifiedNormalWriterSession && client.RequiresSignedOwnerVolumeProof);
        bool existingOnly = mode is "verified-normal-writer-mixed-existing-signed-v1" or "verified-normal-writer-mixed-standard-existing-control-v1" or "verified-normal-writer-mixed-standard-existing-vault-control-v1";
        Assert.Equal(!existingOnly, client.CanCreateSignedOwnerVolume);
        if (mode == "verified-normal-writer-mixed-standard-signed-volume-v1") Assert.False(client.CanWriteExistingVolumeControlPlane);
        if (mode == "verified-normal-writer-mixed-standard-signed-volume-control-v1") Assert.True(client.CanWriteExistingVolumeControlPlane);
        bool mixed = mode.Contains("-mixed-", StringComparison.Ordinal);
        Assert.Equal(mixed, client.IsVerifiedMixedV8WriterSession);
        Assert.Equal(!mixed, client.IsExclusiveV8VolumeHome);
        Assert.True(client.IsNormalControlPlaneReadOnly);
        Assert.Equal(vault, client.CanUsePasswordVault);
        Assert.True(await client.IsOwnerVolumeManagementAvailableAsync(own));
        var session = client.BindOwnerVolumes(own, Deployment, Pin);
        if (existingOnly)
        {
            // Existing-only owner creation and mutable recipient control are
            // independent capabilities in the new admitted standard mode.
            Assert.Equal(mode is "verified-normal-writer-mixed-standard-existing-control-v1" or "verified-normal-writer-mixed-standard-existing-vault-control-v1",
                client.CanWriteExistingVolumeControlPlane);
            Assert.Throws<NotSupportedException>(() => client.PrepareSignedOwnerVolume(session, Volume,
                "synthetic strict volume phrase"u8, "synthetic enrollment phrase"u8));
            // This volume was already signed during registration; reading it
            // verifies that proof but does not advertise a creation mutation.
            using var material = V8OwnerPasswordBootstrap.Create(Expected, "synthetic strict volume phrase"u8);
            signed = V8CommunicationIdentity.SignOwnerVolumeCreation("synthetic enrollment phrase"u8,
                own.Enrollment!.Salt, 1, Expected, Pin, material.PasswordWrap);
        }
        else
        {
            var draft = client.PrepareSignedOwnerVolume(session, Volume, "synthetic strict volume phrase"u8, "synthetic enrollment phrase"u8);
            using var body = draft.CreateContent();
            signed = Assert.IsType<V8SignedOwnerVolumeBootstrap>(await body.ReadFromJsonAsync<V8SignedOwnerVolumeBootstrap>());
        }
        var opened = Assert.IsType<V8OwnOwnerVolume>(await client.ReadOwnOwnerVolumeAsync(session, Volume));
        Assert.Equal(V8OwnerVolumeCreationVerification.WrapDigest(signed.PasswordWrap), V8OwnerVolumeCreationVerification.WrapDigest(opened.PasswordWrap));
        for (fault = 1; fault <= 3; fault++)
            await Assert.ThrowsAsync<InvalidDataException>(() => client.ReadOwnOwnerVolumeAsync(session, Volume));
        Assert.Equal(4, proofReads);
        await Assert.ThrowsAsync<InvalidDataException>(() => client.IsOwnerVolumeManagementAvailableAsync(own));
        await Assert.ThrowsAsync<InvalidDataException>(() => client.ReadOwnOwnerVolumeAsync(session, Volume));
    }

    [Fact]
    public async Task BindingRequiresExpectedIdentityAndDoesNotTransferAcrossLogin()
    {
        using var client = NewClient(new Handler((_, _) => throw new InvalidOperationException("Unexpected owner request.")));
        var state = (await client.GetOwnAsync())!;
        Assert.Throws<ArgumentException>(() => client.BindOwnerVolumes(state, Guid.NewGuid(), Pin));
        Assert.Throws<ArgumentException>(() => client.BindOwnerVolumes(state, Deployment, Pin with { UserId = "other" }));
        Assert.Throws<InvalidDataException>(() => client.BindOwnerVolumes(state, Deployment, Pin with { Fingerprint = new string('0', 64) }));
        var scope = client.BindOwnerVolumes(state, Deployment, Pin);
        using var other = NewClient(new Handler((_, _) => throw new InvalidOperationException("Unexpected owner request.")));
        await Assert.ThrowsAsync<ArgumentException>(() => other.ReadOwnOwnerVolumeAsync(scope, Volume));
        await Assert.ThrowsAsync<ArgumentException>(() => client.ReadOwnOwnerVolumeAsync(scope, Guid.Empty));
    }

    [Fact]
    public async Task RejectsWrongScopeUnsupportedEnvelopeAndOversizedJson()
    {
        V8OwnerPasswordWrap valid = new("password", new("argon2id", 600_000, 65_536, 4, 4, new byte[16]),
            new("aes-256-gcm", new byte[12], new byte[32], new byte[16]));
        var responses = new Queue<HttpResponseMessage>([
            Json(new { scope = Expected with { OwnerId = "different" }, passwordWrap = valid }),
            Json(new { scope = Expected with { DeploymentId = Guid.NewGuid() }, passwordWrap = valid }),
            Json(new { scope = Expected with { VolumeId = Guid.NewGuid() }, passwordWrap = valid }),
            Json(new { scope = Expected with { ProtocolVersion = 7 }, passwordWrap = valid }),
            Json(new { scope = Expected with { KeyEpoch = 2 }, passwordWrap = valid }),
            Json(new { scope = Expected, passwordWrap = valid with { WrapType = "slot" } }),
            Json(new { scope = Expected, passwordWrap = valid with { WrappedMasterKey = valid.WrappedMasterKey with { Tag = new byte[17] } } }),
            Json(new { padding = new string('x', 4097) }),
            new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("{\"scope\":null,\"scope\":null,\"passwordWrap\":null}",
                    System.Text.Encoding.UTF8, "application/json"),
            },
            new HttpResponseMessage(HttpStatusCode.NotFound),
        ]);
        using var client = NewClient(new Handler((_, _) => Task.FromResult(responses.Dequeue())));
        var session = client.BindOwnerVolumes((await client.GetOwnAsync())!, Deployment, Pin);
        for (int i = 0; i < 9; i++)
            await Assert.ThrowsAsync<InvalidDataException>(() => client.ReadOwnOwnerVolumeAsync(session, Volume));
        Assert.Null(await client.ReadOwnOwnerVolumeAsync(session, Volume));
    }

    [Fact]
    public async Task RedirectAndWrongCreatedLocationNeverProduceSuccessOrAnotherRequest()
    {
        int calls = 0;
        using var client = NewClient(new Handler((_, _) =>
        {
            var result = new HttpResponseMessage(++calls == 1 ? HttpStatusCode.TemporaryRedirect :
                calls == 2 ? HttpStatusCode.Created : HttpStatusCode.Conflict);
            result.Headers.Location = new Uri("https://different.example.test/incorrect");
            if (calls == 3) result.Content = JsonContent.Create(new { code = "v8_volume_id_unavailable" });
            return Task.FromResult(result);
        }));
        var session = client.BindOwnerVolumes((await client.GetOwnAsync())!, Deployment, Pin);
        var draft = client.PrepareOwnerVolume(session, Volume, "synthetic password"u8);
        await Assert.ThrowsAsync<HttpRequestException>(() => client.ReadOwnOwnerVolumeAsync(session, Volume));
        Assert.Equal(1, calls);
        await Assert.ThrowsAsync<InvalidDataException>(() => client.CreateOwnerVolumeAsync(session, draft));
        Assert.Equal(2, calls);
        Assert.Equal(V8OwnerVolumeCreation.Conflict, await client.CreateOwnerVolumeAsync(session, draft));
        Assert.Equal(3, calls);
        using var wire = CistaNasV8SigningIdentityClient.CreateWireHandler();
        Assert.False(wire.AllowAutoRedirect);
        Assert.False(wire.UseCookies);
    }

    private static CistaNasV8SigningIdentityClient NewClient(Handler handler)
        => new(Origin, "synthetic-owner-bearer", handler);
    private static HttpResponseMessage Json(object value) => new(HttpStatusCode.OK) { Content = JsonContent.Create(value) };

    private sealed class Handler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> ownerReply,
        bool firstCommissioning = false, string? servingMode = null) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (request.RequestUri!.AbsolutePath != "/api/v8/signing-identity")
                return ownerReply(request, ct);
            var response = Json(new { deploymentId = Deployment, userId = Owner, enrollment = Identity.Value });
            if (firstCommissioning || servingMode is not null)
            {
                response.Headers.CacheControl = new System.Net.Http.Headers.CacheControlHeaderValue { NoStore = true };
                response.Headers.Add("X-CistaNAS-V8-Owner-Mode", servingMode ?? "verified-first-owner-commission-v1");
            }
            return Task.FromResult(response);
        }
    }
}
