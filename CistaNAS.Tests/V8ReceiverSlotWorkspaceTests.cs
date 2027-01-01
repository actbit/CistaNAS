using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto.V8;
using Org.BouncyCastle.Crypto.Parameters;

namespace CistaNAS.Tests;

public sealed class V8ReceiverSlotWorkspaceTests
{
    private static readonly Guid Deployment = Guid.Parse("b89aa44f-c6bc-4f14-b41e-24c4afcda68c");
    private static readonly Uri Origin = new("https://receiver-workspace.example.test/");
    private const string Self = "test-receiver";
    private static ReadOnlySpan<byte> CommunicationPhrase => "synthetic separate communication phrase"u8;
    private static ReadOnlySpan<byte> SlotPhrase => "synthetic first slot phrase"u8;

    [Fact]
    public async Task PreparesMultipleIndependentSlotsThenExplicitlySubmitsOnlyPublicMetadata()
    {
        var identity = Identity();
        var posted = new List<string>();
        var seen = new HashSet<Guid>();
        using var handler = new Fake(identity, async (request, ct) =>
        {
            Assert.Equal(HttpMethod.Post, request.Method);
            Assert.Equal("/api/v8/receiver-slots", request.RequestUri!.AbsolutePath);
            string body = await request.Content!.ReadAsStringAsync(ct);
            posted.Add(body);
            var d = Parse(body);
            return seen.Add(d.Policy.SlotId)
                ? Json(new { slotId = d.Policy.SlotId }, HttpStatusCode.Created)
                : Json(new { code = "v8_receiver_slot_already_registered" }, HttpStatusCode.Conflict);
        });
        using var login = new CancellationTokenSource();
        using var client = new CistaNasV8SigningIdentityClient(Origin, "synthetic-login-token", handler);
        var self = (await client.GetOwnAsync())!;
        using var workspace = new V8ReceiverSlotWorkspace(client, self, Deployment, Pin(identity), login.Token);
        var ownerA = Confirm("owner-a");
        var ownerB = Confirm("owner-b");
        Assert.Equal(1, handler.Calls);

        byte[] slotBytes = SlotPhrase.ToArray(), commBytes = CommunicationPhrase.ToArray();
        V8PreparedReceiverSlot first;
        V8PreparedReceiverSlot second;
        try
        {
            first = workspace.PrepareCreate([ownerA, ownerB], 3, slotBytes, commBytes);
            second = workspace.PrepareCreate([ownerB], 1, "different synthetic slot phrase"u8, commBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(slotBytes);
            CryptographicOperations.ZeroMemory(commBytes);
        }

        Assert.NotEqual(first.SlotId, second.SlotId);
        Assert.Equal(2, first.AllowedOwnerCount);
        Assert.Equal(3, first.MaxVolumes);
        Assert.Equal(1, second.AllowedOwnerCount);
        Assert.Equal(1, handler.Calls); // Preparation never publishes automatically.
        Assert.Equal(V8ReceiverSlotCreation.Created, await workspace.SubmitAsync(first));
        Assert.Equal(V8ReceiverSlotCreation.Created, await workspace.SubmitAsync(second));
        Assert.Equal(V8ReceiverSlotCreation.AlreadyRegistered, await workspace.SubmitAsync(first));
        Assert.Equal(posted[0], posted[2]);
        Assert.All(posted, body =>
        {
            Assert.DoesNotContain("synthetic separate communication phrase", body, StringComparison.Ordinal);
            Assert.DoesNotContain(Convert.ToBase64String(CommunicationPhrase), body, StringComparison.Ordinal);
            Assert.DoesNotContain(Convert.ToBase64String(SlotPhrase), body, StringComparison.Ordinal);
            using var json = JsonDocument.Parse(body);
            Assert.Equal(new[] { "policy", "policySignature", "slotEncryptionPublicKey", "userSet" },
                json.RootElement.EnumerateObject().Select(p => p.Name));
        });
        var firstDto = Parse(posted[0]);
        var secondDto = Parse(posted[1]);
        Assert.False(firstDto.Policy.DerivationSalt.SequenceEqual(secondDto.Policy.DerivationSalt));
        Assert.False(firstDto.SlotEncryptionPublicKey.SequenceEqual(secondDto.SlotEncryptionPublicKey));
        Assert.Equal(firstDto.SlotEncryptionPublicKey, V8SlotIdentity.DerivePublicKey(SlotPhrase,
            firstDto.Policy.DerivationSalt, V8SlotIdentity.DerivationVersion, first.SlotId, Self));
        Assert.Equal(new[] { "owner-a", "owner-b" }, firstDto.UserSet.Select(x => x.UserId));
        Assert.True(V8SlotSignatures.VerifyPolicy(firstDto.Policy, firstDto.PolicySignature, Pin(identity),
            identity.Card.SigningPublicKey, Deployment, first.SlotId, 1));
        Assert.All(firstDto.UserSet, member => Assert.True(V8SlotSignatures.VerifyUserSetEntry(firstDto.Policy,
            member, Pin(identity), identity.Card.SigningPublicKey)));
    }

    [Fact]
    public async Task InvalidContactOptionsAndCommunicationSecretNeverSendToServer()
    {
        var identity = Identity();
        var card = OwnerCard("seeded-owner", Deployment);
        Assert.Throws<InvalidDataException>(() => V8VerifiedSlotOwner.Confirm(card, Deployment, "wrong-account", card.Fingerprint));
        Assert.Throws<InvalidDataException>(() => V8VerifiedSlotOwner.Confirm(card, Deployment, card.UserId, card.Fingerprint[..32]));
        Assert.Throws<InvalidDataException>(() => V8VerifiedSlotOwner.Confirm(card, Deployment, card.UserId, new string('0', 64)));
        Assert.Throws<InvalidDataException>(() => V8VerifiedSlotOwner.Confirm(card, Guid.NewGuid(), card.UserId, card.Fingerprint));
        var owner = V8VerifiedSlotOwner.Confirm(card, Deployment, card.UserId, card.Fingerprint.ToLowerInvariant());
        Assert.Equal(card.Fingerprint, owner.SigningFingerprint);
        var differentDeployment = Confirm("other", Guid.NewGuid());

        using var login = new CancellationTokenSource();
        using var handler = new Fake(identity, (_, _) => throw new InvalidOperationException("Unexpected network request."));
        using var client = new CistaNasV8SigningIdentityClient(Origin, "token", handler);
        var self = (await client.GetOwnAsync())!;
        Assert.Throws<ArgumentException>(() => new V8ReceiverSlotWorkspace(client, self, Deployment, Pin(identity), CancellationToken.None));
        using var workspace = new V8ReceiverSlotWorkspace(client, self, Deployment, Pin(identity), login.Token);
        Assert.Throws<ArgumentException>(() => workspace.PrepareCreate([], 1, SlotPhrase, CommunicationPhrase));
        Assert.Throws<ArgumentException>(() => workspace.PrepareCreate(Enumerable.Repeat(owner, 65).ToArray(),
            1, SlotPhrase, CommunicationPhrase));
        Assert.Throws<ArgumentException>(() => workspace.PrepareCreate([owner, owner], 1, SlotPhrase, CommunicationPhrase));
        Assert.Throws<ArgumentException>(() => workspace.PrepareCreate([differentDeployment], 1, SlotPhrase, CommunicationPhrase));
        Assert.Throws<ArgumentOutOfRangeException>(() => workspace.PrepareCreate([owner], 0, SlotPhrase, CommunicationPhrase));
        Assert.Throws<ArgumentOutOfRangeException>(() => workspace.PrepareCreate([owner], 1025, SlotPhrase, CommunicationPhrase));
        Assert.Throws<ArgumentException>(() => workspace.PrepareCreate([owner], 1, SlotPhrase, SlotPhrase));
        var invalid = Assert.Throws<ArgumentException>(() => workspace.PrepareCreate([owner], 1, new byte[] { 0xff }, CommunicationPhrase));
        Assert.Null(invalid.InnerException);
        Assert.Throws<CryptographicException>(() => workspace.PrepareCreate([owner], 1, SlotPhrase, "wrong communication phrase"u8));
        Assert.Equal(1, handler.Calls);
    }

    [Fact]
    public async Task LoginCancellationReachesNetworkAndDiscardsLateListResponse()
    {
        var identity = Identity();
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var login = new CancellationTokenSource();
        using var handler = new Fake(identity, async (_, operation) =>
        {
            started.SetResult();
            await release.Task; // Simulate an old endpoint that completes despite cancellation.
            Assert.True(operation.IsCancellationRequested);
            return Json(new V8ReceiverSlotPage([], null));
        });
        using var client = new CistaNasV8SigningIdentityClient(Origin, "token", handler);
        var self = (await client.GetOwnAsync())!;
        using var workspace = new V8ReceiverSlotWorkspace(client, self, Deployment, Pin(identity), login.Token);
        var pending = workspace.ListAsync();
        await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
        login.Cancel();
        release.SetResult();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => workspace.ListAsync());
        Assert.ThrowsAny<OperationCanceledException>(() => workspace.PrepareCreate([Confirm("owner-a")], 1, SlotPhrase, CommunicationPhrase));
        Assert.Equal(2, handler.Calls);
    }

    [Fact]
    public async Task EndpointChangeCancelsAnInFlightSubmissionWithoutReportingStaleSuccess()
    {
        var identity = Identity();
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var login = new CancellationTokenSource();
        using var handler = new Fake(identity, async (request, operation) =>
        {
            var posted = Parse(await request.Content!.ReadAsStringAsync(operation));
            started.SetResult();
            await release.Task;
            Assert.True(operation.IsCancellationRequested);
            return Json(new { slotId = posted.Policy.SlotId }, HttpStatusCode.Created);
        });
        using var client = new CistaNasV8SigningIdentityClient(Origin, "token", handler);
        var self = (await client.GetOwnAsync())!;
        using var workspace = new V8ReceiverSlotWorkspace(client, self, Deployment, Pin(identity), login.Token);
        var prepared = workspace.PrepareCreate([Confirm("owner-a")], 1, SlotPhrase, CommunicationPhrase);
        var pending = workspace.SubmitAsync(prepared);
        await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
        login.Cancel();
        release.SetResult();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => workspace.SubmitAsync(prepared));
        Assert.Equal(2, handler.Calls);
    }

    [Fact]
    public async Task ListingAndDetailAreManualAndPreparedSlotCannotCrossWorkspaces()
    {
        var identity = Identity();
        var shown = Guid.NewGuid();
        using var login = new CancellationTokenSource();
        using var handler = new Fake(identity, (request, _) => Task.FromResult(request.RequestUri!.AbsolutePath.EndsWith(shown.ToString("D"), StringComparison.Ordinal)
            ? new HttpResponseMessage(HttpStatusCode.NotFound)
            : Json(new V8ReceiverSlotPage([new(shown, 4, 1)], null))));
        using var client = new CistaNasV8SigningIdentityClient(Origin, "token", handler);
        var self = (await client.GetOwnAsync())!;
        using var workspace = new V8ReceiverSlotWorkspace(client, self, Deployment, Pin(identity), login.Token);
        using var other = new V8ReceiverSlotWorkspace(client, self, Deployment, Pin(identity), login.Token);
        var prepared = workspace.PrepareCreate([Confirm("owner-a")], 1, SlotPhrase, CommunicationPhrase);
        await Assert.ThrowsAsync<ArgumentException>(() => other.SubmitAsync(prepared));
        Assert.Equal(1, handler.Calls);
        var page = await workspace.ListAsync();
        Assert.Equal(shown, Assert.Single(page!.Slots).SlotId);
        Assert.Null(await workspace.ReadAsync(shown));
        workspace.Dispose();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => workspace.ListAsync());
        Assert.Equal(3, handler.Calls);
    }

    [Fact]
    public async Task VaultSlotCreationUsesOnlyScopedCommunicationEntryAndRechecksConsentBeforePosting()
    {
        var identity = Identity();
        var owner = Confirm("owner-a");
        byte[]? envelope = null;
        long revision = 1;
        bool enabled = false;
        bool otherAccount = false;
        int vaultReads = 0, posted = 0;
        using var handler = new Fake(identity, async (request, ct) =>
        {
            var path = request.RequestUri!.AbsolutePath;
            if (path == "/api/v8/password-vault/consent")
            {
                Assert.Equal(HttpMethod.Get, request.Method);
                var consent = Json(new { deploymentId = Deployment, userId = otherAccount ? "different-account" : Self, revision, enabled });
                consent.Headers.CacheControl = new System.Net.Http.Headers.CacheControlHeaderValue { NoStore = true };
                return consent;
            }
            if (path == "/api/v8/password-vault/envelope")
            {
                Assert.Contains($"consentRevision={revision}", request.RequestUri.Query);
                if (request.Method == HttpMethod.Put)
                {
                    envelope = await request.Content!.ReadAsByteArrayAsync(ct);
                    return new HttpResponseMessage(HttpStatusCode.NoContent);
                }

                Assert.Equal(HttpMethod.Get, request.Method);
                vaultReads++;
                if (envelope is null) return new HttpResponseMessage(HttpStatusCode.NotFound);
                var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(envelope) };
                response.Content.Headers.ContentType = new("application/octet-stream");
                response.Headers.CacheControl = new System.Net.Http.Headers.CacheControlHeaderValue { NoStore = true };
                response.Headers.Add("X-CistaNAS-Vault-Deployment", Deployment.ToString("D"));
                response.Headers.Add("X-CistaNAS-Vault-Account", Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(Self)));
                response.Headers.Add("X-CistaNAS-Vault-Revision", "1");
                return response;
            }

            Assert.Equal(HttpMethod.Post, request.Method);
            Assert.Equal("/api/v8/receiver-slots", path);
            string body = await request.Content!.ReadAsStringAsync(ct);
            Assert.DoesNotContain("synthetic separate communication phrase", body, StringComparison.Ordinal);
            Assert.DoesNotContain("vault fixture passphrase", body, StringComparison.Ordinal);
            Assert.DoesNotContain(Convert.ToBase64String(CommunicationPhrase), body, StringComparison.Ordinal);
            Assert.DoesNotContain(Convert.ToBase64String(SlotPhrase), body, StringComparison.Ordinal);
            posted++;
            var slot = Parse(body);
            Assert.True(V8SlotSignatures.VerifyPolicy(slot.Policy, slot.PolicySignature, Pin(identity),
                identity.Card.SigningPublicKey, Deployment, slot.Policy.SlotId, 1));
            return Json(new { slotId = slot.Policy.SlotId }, HttpStatusCode.Created);
        });
        using var lifetime = new CancellationTokenSource();
        using var client = new CistaNasV8SigningIdentityClient(Origin, "synthetic-login-token", handler);
        using var workspace = new V8ReceiverSlotWorkspace(client, (await client.GetOwnAsync())!, Deployment,
            Pin(identity), lifetime.Token);
        var vaultPhrase = "vault fixture passphrase"u8.ToArray();
        var slotPhrase = SlotPhrase.ToArray();
        var communication = CommunicationPhrase.ToArray();
        try
        {
            Task<V8PreparedReceiverSlot> FromVault() => workspace.PrepareCreateWithVaultAsync([owner], 1, slotPhrase, vaultPhrase);
            await Assert.ThrowsAsync<V8SlotVaultUnavailableException>(FromVault);
            enabled = true;
            otherAccount = true;
            await Assert.ThrowsAsync<InvalidDataException>(FromVault);
            otherAccount = false;
            Assert.Equal(0, vaultReads);
            await Assert.ThrowsAsync<V8SlotVaultUnavailableException>(FromVault); // No saved vault.
            var state = (await client.GetVaultConsentAsync(Deployment, Self))!;
            Assert.Equal(V8VaultEnvelopeWrite.Written, await client.SaveLocalVaultAsync(state, 0, vaultPhrase,
                [new(V8VaultSecretKind.Slot, Guid.NewGuid(), slotPhrase)]));
            await Assert.ThrowsAsync<V8SlotVaultUnavailableException>(FromVault); // Do not use a slot entry.
            Assert.Equal(V8VaultEnvelopeWrite.Written, await client.SaveLocalVaultAsync(state, 0, vaultPhrase,
                [new(V8VaultSecretKind.Communication, Guid.Empty, communication)]));
            await Assert.ThrowsAnyAsync<CryptographicException>(() =>
                workspace.PrepareCreateWithVaultAsync([owner], 1, slotPhrase, "wrong fixture password"u8.ToArray()));

            var stale = await FromVault();
            Assert.Equal(0, posted);
            revision += 2; // Disabled then enabled elsewhere.
            await Assert.ThrowsAsync<V8SlotVaultUnavailableException>(() => workspace.SubmitAsync(stale));
            Assert.Equal(0, posted);

            var current = await FromVault();
            Assert.Equal(V8ReceiverSlotCreation.Created, await workspace.SubmitAsync(current));
            Assert.Equal(1, posted);
            lifetime.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(FromVault);
            Assert.Equal(1, posted);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(vaultPhrase);
            CryptographicOperations.ZeroMemory(slotPhrase);
            CryptographicOperations.ZeroMemory(communication);
        }
    }

    [Fact]
    public async Task ReviewedUnusedEditRequiresCapabilityAndNeverRebasesStaleSignedPolicy()
    {
        var identity = Identity();
        V8ReceiverSlotRegistration? current = null;
        bool advertised = false, reject = false;
        string[] activeCapabilities = [];
        int puts = 0;
        using var handler = new Fake(identity, async (request, ct) =>
        {
            if (request.Method == HttpMethod.Get && request.RequestUri!.AbsolutePath == "/api/v8/receiver-slots")
            {
                var response = Json(new V8ReceiverSlotPage([new(current!.Policy.SlotId, current.Policy.MaxVolumes, 0)], null));
                if (advertised) response.Headers.Add("X-CistaNAS-V8-Slot-Edit", "unused-v1");
                if (activeCapabilities.Length > 0) response.Headers.Add("X-CistaNAS-V8-Slot-Active-Edit", activeCapabilities);
                return response;
            }
            Assert.Equal($"/api/v8/receiver-slots/{current!.Policy.SlotId:D}", request.RequestUri!.AbsolutePath);
            if (request.Method == HttpMethod.Get) return Json(current);
            Assert.Equal(HttpMethod.Put, request.Method);
            puts++;
            var body = await request.Content!.ReadAsStringAsync(ct);
            Assert.DoesNotContain(Convert.ToBase64String(CommunicationPhrase), body, StringComparison.Ordinal);
            Assert.DoesNotContain("synthetic separate communication phrase", body, StringComparison.Ordinal);
            var update = JsonSerializer.Deserialize<V8ReceiverSlotUpdate>(body, new JsonSerializerOptions(JsonSerializerDefaults.Web))!;
            Assert.Equal(current.Policy.Generation, update.ExpectedGeneration);
            Assert.Equal(V8SlotSignatures.GetPolicyDigest(current.Policy), update.ExpectedPolicySha256);
            Assert.Equal(current.SlotEncryptionPublicKey, update.Registration.SlotEncryptionPublicKey);
            if (reject) return Json(new { code = "v8_slot_update_conflict" }, HttpStatusCode.Conflict);
            current = update.Registration;
            return new HttpResponseMessage(HttpStatusCode.NoContent);
        });
        using var lifetime = new CancellationTokenSource();
        using var client = new CistaNasV8SigningIdentityClient(Origin, "synthetic-login-token", handler);
        var self = (await client.GetOwnAsync())!;
        using var workspace = new V8ReceiverSlotWorkspace(client, self, Deployment, Pin(identity), lifetime.Token);
        var owner = Confirm("reviewed-owner");
        var other = Confirm("replacement-owner");
        byte[] phrase = CommunicationPhrase.ToArray();
        try
        {
            current = workspace.PrepareCreate([owner], 3, SlotPhrase, phrase).Registration;
            var reviewed = current;
            await workspace.ListAsync();
            Assert.False(workspace.CanEditUnusedSlots);
            await Assert.ThrowsAsync<NotSupportedException>(() => workspace.PrepareReviewedUnusedUpdateAsync(
                reviewed.Policy.SlotId, reviewed.Policy.Generation, V8SlotSignatures.GetPolicyDigest(reviewed.Policy), [other], 2, phrase));
            advertised = true;
            await workspace.ListAsync();
            Assert.True(workspace.CanEditUnusedSlots);
            var unusedSummary = new V8ReceiverSlotSummary(reviewed.Policy.SlotId, 3, 0);
            var activeSummary = unusedSummary with { ActiveVolumes = 1 };
            Assert.True(workspace.CanEditSlot(unusedSummary));
            Assert.False(workspace.CanEditSlot(activeSummary));
            activeCapabilities = ["retained-v1", "retained-v1"];
            await workspace.ListAsync();
            Assert.False(workspace.CanEditActiveSlots);
            activeCapabilities = ["retained-v2"];
            await workspace.ListAsync();
            Assert.False(workspace.CanEditActiveSlots);
            activeCapabilities = ["retained-v1"];
            await workspace.ListAsync();
            Assert.True(workspace.CanEditActiveSlots);
            Assert.True(workspace.CanEditSlot(activeSummary));
            advertised = false; // Active capability alone must not grant a writable route.
            await workspace.ListAsync();
            Assert.False(workspace.CanEditActiveSlots);
            Assert.False(workspace.CanEditSlot(activeSummary));
            advertised = true;
            await workspace.ListAsync();
            var signed = await workspace.PrepareReviewedUnusedUpdateAsync(reviewed.Policy.SlotId, reviewed.Policy.Generation,
                V8SlotSignatures.GetPolicyDigest(reviewed.Policy), [other], 2, phrase);
            Assert.Equal(0, puts);
            Assert.True(await workspace.SubmitUpdateAsync(signed));
            Assert.True(signed.Matches(await workspace.ReadAsync(signed.SlotId)));
            Assert.Equal(1, puts);
            await Assert.ThrowsAsync<InvalidDataException>(() => workspace.PrepareReviewedUnusedUpdateAsync(
                reviewed.Policy.SlotId, reviewed.Policy.Generation, V8SlotSignatures.GetPolicyDigest(reviewed.Policy), [owner], 4, phrase));
            Assert.Equal(1, puts);
            var latest = (await workspace.ReadAsync(signed.SlotId))!;
            var again = await workspace.PrepareReviewedUnusedUpdateAsync(latest.Policy.SlotId, latest.Policy.Generation,
                V8SlotSignatures.GetPolicyDigest(latest.Policy), [owner], 4, phrase);
            reject = true;
            Assert.False(await workspace.SubmitUpdateAsync(again));
            Assert.Equal(2, puts); // Exactly one explicit request on conflict.
            Assert.True(signed.Matches(await workspace.ReadAsync(signed.SlotId)));
            advertised = false;
            await workspace.ListAsync();
            Assert.False(workspace.CanEditUnusedSlots);
            Assert.False(workspace.CanEditActiveSlots);
        }
        finally { CryptographicOperations.ZeroMemory(phrase); }
    }

    private static V8ReceiverSlotRegistration Parse(string body)
        => JsonSerializer.Deserialize<V8ReceiverSlotRegistration>(body, new JsonSerializerOptions(JsonSerializerDefaults.Web))!;

    private static V8VerifiedSlotOwner Confirm(string id, Guid? deployment = null)
    {
        var d = deployment ?? Deployment;
        var card = OwnerCard(id, d);
        return V8VerifiedSlotOwner.Confirm(card, d, id, card.Fingerprint);
    }

    private static V8ContactIdentityCard OwnerCard(string id, Guid d)
    {
        var owner = MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_65, RandomNumberGenerator.GetBytes(32));
        return V8ContactIdentity.CreateCard(d, id, owner.GetPublicKeyEncoded());
    }

    private static V8IdentityEnrollment Identity() =>
        V8CommunicationIdentity.CreateEnrollment(CommunicationPhrase, V8CommunicationIdentity.CreateSalt(), 1, Deployment, Self);
    private static V8SlotSignerPin Pin(V8IdentityEnrollment identity) => new(Self, identity.Card.Fingerprint);
    private static HttpResponseMessage Json<T>(T payload, HttpStatusCode status = HttpStatusCode.OK)
        => new(status) { Content = JsonContent.Create(payload) };

    private sealed class Fake(V8IdentityEnrollment identity, Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> slots)
        : HttpMessageHandler
    {
        public int Calls { get; private set; }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Calls++;
            return request.RequestUri!.AbsolutePath == "/api/v8/signing-identity"
                ? Task.FromResult(Json(new { deploymentId = Deployment, userId = Self, enrollment = identity }))
                : slots(request, cancellationToken);
        }
    }
}
