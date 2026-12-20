using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Tests;

public sealed class V8ReceiverSlotClientTests
{
    private static readonly Uri Origin = new("https://receiver.example.test/");
    private static readonly Guid Deployment = Guid.Parse("7f9944bc-be5c-4334-bbcd-0be3f5c83091");
    private const string Receiver = "self-account";
    private const string Token = "synthetic-receiver-token";

    [Fact]
    public async Task OptionalAvailabilityRequiresActiveEnrollmentAndReceiverRouteWithoutTrustOrMutation()
    {
        var test = new Fixture();
        int requests = 0;
        using var handler = new Handler(test, (request, _) =>
        {
            Assert.Equal(HttpMethod.Get, request.Method);
            Assert.Equal("/api/v8/receiver-slots?offset=0", request.RequestUri!.PathAndQuery);
            Assert.Equal(Token, request.Headers.Authorization?.Parameter);
            Assert.True(request.Headers.CacheControl?.NoStore);
            Assert.Null(request.Content);
            return Task.FromResult(++requests == 1 ? new HttpResponseMessage(HttpStatusCode.NotFound)
                : Json(new V8ReceiverSlotPage([], null)));
        });
        using var client = new CistaNasV8SigningIdentityClient(Origin, Token, handler);
        var own = (await client.GetOwnAsync())!;
        using var otherClient = new CistaNasV8SigningIdentityClient(Origin, Token, handler);
        await Assert.ThrowsAsync<ArgumentException>(() => otherClient.IsReceiverSlotManagementAvailableAsync(own));
        Assert.False(await client.IsReceiverSlotManagementAvailableAsync(own));
        Assert.True(await client.IsReceiverSlotManagementAvailableAsync(own));
        Assert.Equal(2, requests);
        client.Dispose();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => client.IsReceiverSlotManagementAvailableAsync(own));
    }

    [Fact]
    public async Task CreateListAndReadUseExistingHttpsSessionAndPublicServerContract()
    {
        var test = new Fixture();
        var sent = new Queue<string>();
        using var handler = new Handler(test, async (request, ct) =>
        {
            Assert.Equal(Origin.GetLeftPart(UriPartial.Authority), request.RequestUri!.GetLeftPart(UriPartial.Authority));
            Assert.Equal("Bearer", request.Headers.Authorization?.Scheme);
            Assert.Equal(Token, request.Headers.Authorization?.Parameter);
            Assert.True(request.Headers.CacheControl?.NoStore);
            Assert.Contains(request.Headers.Accept, a => a.MediaType == "application/json");
            sent.Enqueue(request.Method + " " + request.RequestUri.PathAndQuery);
            if (request.Method == HttpMethod.Post)
            {
                Assert.Equal("application/json", request.Content!.Headers.ContentType?.MediaType);
                using var doc = JsonDocument.Parse(await request.Content.ReadAsByteArrayAsync(ct));
                Assert.Equal(new[] { "policy", "policySignature", "slotEncryptionPublicKey", "userSet" },
                    doc.RootElement.EnumerateObject().Select(p => p.Name));
                var submitted = doc.RootElement.Deserialize<V8ReceiverSlotRegistration>(new JsonSerializerOptions(JsonSerializerDefaults.Web))!;
                Assert.Equal(test.Registration.Policy.SlotId, submitted.Policy.SlotId);
                Assert.Equal(test.Registration.SlotEncryptionPublicKey, submitted.SlotEncryptionPublicKey);
                Assert.Equal(test.Registration.PolicySignature, submitted.PolicySignature);
                return Json(new { slotId = submitted.Policy.SlotId }, HttpStatusCode.Created);
            }
            if (request.RequestUri.Query.Length > 0)
                return Json(new V8ReceiverSlotPage([new(test.Registration.Policy.SlotId, 3, 0)], null));
            return Json(test.Registration); // Normally >16 KiB; only the slot route has the larger cap.
        });
        using var client = new CistaNasV8SigningIdentityClient(Origin, Token, handler);
        var self = await client.GetOwnAsync();
        var scope = client.BindReceiverSlots(self!, Deployment, test.Pin);
        Assert.Equal(V8ReceiverSlotCreation.Created, await client.CreateReceiverSlotAsync(scope, test.Registration));
        var page = await client.ListReceiverSlotsAsync(scope, 25);
        Assert.Equal(test.Registration.Policy.SlotId, Assert.Single(page!.Slots).SlotId);
        var slot = await client.ReadReceiverSlotAsync(scope, test.Registration.Policy.SlotId);
        Assert.NotNull(slot);
        Assert.Equal(test.Registration.PolicySignature, slot.PolicySignature);
        Assert.Equal(test.Registration.UserSet[0].Signature, slot.UserSet[0].Signature);
        Assert.Equal(new[]
        {
            "POST /api/v8/receiver-slots",
            "GET /api/v8/receiver-slots?offset=25",
            $"GET /api/v8/receiver-slots/{test.Registration.Policy.SlotId:D}",
        }, sent);
    }

    [Fact]
    public async Task RejectsUnboundScopeAndMalformedSignedRequestsBeforeNetwork()
    {
        var test = new Fixture();
        using var handler = new Handler(test, (_, _) => throw new InvalidOperationException("Unexpected slot request."));
        using var client = new CistaNasV8SigningIdentityClient(Origin, Token, handler);
        var self = await client.GetOwnAsync();
        Assert.Throws<ArgumentException>(() => client.BindReceiverSlots(self!, Guid.NewGuid(), test.Pin));
        Assert.Throws<ArgumentException>(() => client.BindReceiverSlots(self!, Deployment, test.Pin with { UserId = "different-account" }));
        Assert.Throws<InvalidDataException>(() => client.BindReceiverSlots(self!, Deployment, test.Pin with { Fingerprint = new string('0', 64) }));
        var scope = client.BindReceiverSlots(self!, Deployment, test.Pin);
        using var different = new CistaNasV8SigningIdentityClient(Origin, Token, handler);
        await Assert.ThrowsAsync<ArgumentException>(() => different.ListReceiverSlotsAsync(scope));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => client.ListReceiverSlotsAsync(scope, 100_001));
        await Assert.ThrowsAsync<ArgumentException>(() => client.ReadReceiverSlotAsync(scope, Guid.Empty));
        await Invalid(test.Registration with { Policy = test.Registration.Policy with { Generation = 2 } });
        await Invalid(test.Registration with { Policy = test.Registration.Policy with { DerivationVersion = 2 } });
        await Invalid(test.Registration with { Policy = test.Registration.Policy with { RecipientId = "different-account" } });
        await Invalid(test.Registration with { Policy = test.Registration.Policy with { DeploymentId = Guid.NewGuid() } });
        await Invalid(test.Registration with { PolicySignature = new byte[3309] });
        await Invalid(test.Registration with { SlotEncryptionPublicKey = new byte[22696] });
        await Invalid(test.Registration with { UserSet = [test.Registration.UserSet[0], test.Registration.UserSet[0]] });
        await Invalid(test.Registration with { UserSet = [test.Registration.UserSet[0]] });
        Assert.Equal(1, handler.Calls);

        Task Invalid(V8ReceiverSlotRegistration r) =>
            Assert.ThrowsAsync<InvalidDataException>(() => client.CreateReceiverSlotAsync(scope, r));
    }

    [Fact]
    public async Task RejectsReadbackSlotSubstitutionAndUnsignedOrDuplicateEntries()
    {
        var test = new Fixture();
        var slotId = test.Registration.Policy.SlotId;
        var responses = new Queue<V8ReceiverSlotRegistration>([
            test.Registration,
            test.Registration with { Policy = test.Registration.Policy with { DeploymentId = Guid.NewGuid() } },
            test.Registration with { PolicySignature = new byte[3309] },
            test.Registration with { UserSet = [test.Registration.UserSet[0], test.Registration.UserSet[0]] },
            test.Registration with { UserSet = [test.Registration.UserSet[0], test.Registration.UserSet[1] with { Signature = new byte[3309] }] },
        ]);
        using var client = new CistaNasV8SigningIdentityClient(Origin, Token, new Handler(test, (_, _) => Task.FromResult(Json(responses.Dequeue()))));
        var scope = client.BindReceiverSlots((await client.GetOwnAsync())!, Deployment, test.Pin);
        await Assert.ThrowsAsync<InvalidDataException>(() => client.ReadReceiverSlotAsync(scope, Guid.NewGuid()));
        for (int i = 0; i < 4; i++)
            await Assert.ThrowsAsync<InvalidDataException>(() => client.ReadReceiverSlotAsync(scope, slotId));
    }

    [Fact]
    public async Task StatusConflictsUnavailableAndMalformedPaginationRemainDistinct()
    {
        var test = new Fixture();
        var replies = new Queue<HttpResponseMessage>([
            Json(new { code = "v8_receiver_slot_already_registered" }, HttpStatusCode.Conflict),
            Json(new { code = "v8_signing_identity_required" }, HttpStatusCode.Conflict),
            Json(new { code = "other" }, HttpStatusCode.Conflict),
            Json(new { slotId = Guid.NewGuid() }, HttpStatusCode.Created),
            new(HttpStatusCode.NotFound),
            new(HttpStatusCode.OK) { Content = new StringContent("<html>SPA</html>", Encoding.UTF8, "text/html") },
            new(HttpStatusCode.TemporaryRedirect),
            new(HttpStatusCode.Unauthorized),
            Json(new V8ReceiverSlotPage([new(Guid.NewGuid(), 3, 0)], 25)),
            Json(new V8ReceiverSlotPage([new(Guid.NewGuid(), 3, 4)], null)),
        ]);
        using var handler = new Handler(test, (_, _) => Task.FromResult(replies.Dequeue()));
        using var client = new CistaNasV8SigningIdentityClient(Origin, Token, handler);
        var scope = client.BindReceiverSlots((await client.GetOwnAsync())!, Deployment, test.Pin);
        Assert.Equal(V8ReceiverSlotCreation.AlreadyRegistered, await client.CreateReceiverSlotAsync(scope, test.Registration));
        Assert.Equal(V8ReceiverSlotCreation.SigningIdentityRequired, await client.CreateReceiverSlotAsync(scope, test.Registration));
        var conflict = await Assert.ThrowsAsync<HttpRequestException>(() => client.CreateReceiverSlotAsync(scope, test.Registration));
        Assert.Equal(HttpStatusCode.Conflict, conflict.StatusCode);
        await Assert.ThrowsAsync<InvalidDataException>(() => client.CreateReceiverSlotAsync(scope, test.Registration));
        Assert.Null(await client.ListReceiverSlotsAsync(scope));
        Assert.Null(await client.ReadReceiverSlotAsync(scope, test.Registration.Policy.SlotId));
        var redirect = await Assert.ThrowsAsync<HttpRequestException>(() => client.ReadReceiverSlotAsync(scope, test.Registration.Policy.SlotId));
        Assert.Equal(HttpStatusCode.TemporaryRedirect, redirect.StatusCode);
        var unauth = await Assert.ThrowsAsync<HttpRequestException>(() => client.ListReceiverSlotsAsync(scope));
        Assert.Equal(HttpStatusCode.Unauthorized, unauth.StatusCode);
        await Assert.ThrowsAsync<InvalidDataException>(() => client.ListReceiverSlotsAsync(scope));
        await Assert.ThrowsAsync<InvalidDataException>(() => client.ListReceiverSlotsAsync(scope));
        Assert.Equal(11, handler.Calls);
    }

    [Fact]
    public async Task DetailWithoutLengthStopsReadingAtLimitAndIdentityRemainsSmall()
    {
        var test = new Fixture();
        using var stream = new UnboundedProbe();
        using var content = new StreamContent(stream);
        content.Headers.ContentType = new("application/json");
        using var client = new CistaNasV8SigningIdentityClient(Origin, Token, new Handler(test, (_, _) => Task.FromResult(
            new HttpResponseMessage(HttpStatusCode.OK) { Content = content })));
        var scope = client.BindReceiverSlots((await client.GetOwnAsync())!, Deployment, test.Pin);
        await Assert.ThrowsAsync<InvalidDataException>(() => client.ReadReceiverSlotAsync(scope, test.Registration.Policy.SlotId));
        Assert.Equal(384 * 1024 + 1, stream.ReadCount);

        using var oversizedIdentity = new CistaNasV8SigningIdentityClient(Origin, Token,
            new Handler(test, (_, _) => throw new InvalidOperationException(), oversizedIdentity: true));
        await Assert.ThrowsAsync<HttpRequestException>(() => oversizedIdentity.GetOwnAsync());
    }

    private static HttpResponseMessage Json<T>(T payload, HttpStatusCode status = HttpStatusCode.OK)
        => new(status) { Content = JsonContent.Create(payload) };

    private sealed class Handler(Fixture test, Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> slot,
        bool oversizedIdentity = false) : HttpMessageHandler
    {
        public int Calls { get; private set; }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Calls++;
            if (request.RequestUri!.AbsolutePath != "/api/v8/signing-identity")
                return slot(request, cancellationToken);
            if (oversizedIdentity)
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(new byte[17 * 1024]) });
            return Task.FromResult(Json(new { deploymentId = Deployment, userId = Receiver, enrollment = test.Enrollment }));
        }
    }

    private sealed class Fixture
    {
        public Fixture()
        {
            Enrollment = V8CommunicationIdentity.CreateEnrollment("synthetic communication phrase"u8,
                V8CommunicationIdentity.CreateSalt(), 1, Deployment, Receiver);
            Pin = new(Receiver, Enrollment.Card.Fingerprint);
            var slotId = Guid.NewGuid();
            var salt = V8SlotIdentity.CreateSalt();
            byte[] slotKey = V8SlotIdentity.DerivePublicKey("synthetic receiver passphrase", salt, 1, slotId, Receiver);
            var policy = new V8SlotPolicy(Deployment, slotId, Receiver, SHA256.HashData(slotKey),
                salt, 1, 3, 1, [new("owner-a", new string('1', 64)), new("owner-b", new string('2', 64))]);
            var signed = V8CommunicationIdentity.SignPolicy("synthetic communication phrase"u8, Enrollment.Salt,
                Enrollment.DerivationVersion, Deployment, Pin, policy);
            Registration = new(policy, signed.Signature, slotKey, signed.UserSet);
        }

        public V8IdentityEnrollment Enrollment { get; }
        public V8SlotSignerPin Pin { get; }
        public V8ReceiverSlotRegistration Registration { get; }
    }

    private sealed class UnboundedProbe : Stream
    {
        public int ReadCount { get; private set; }
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override int Read(byte[] buffer, int offset, int count) => Fill(buffer.AsSpan(offset, count));
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
        {
            ct.ThrowIfCancellationRequested();
            return ValueTask.FromResult(Fill(buffer.Span));
        }
        private int Fill(Span<byte> bytes)
        {
            bytes.Fill((byte)' ');
            ReadCount += bytes.Length;
            return bytes.Length;
        }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void Flush() => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
