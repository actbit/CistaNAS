using System.Net;
using System.Net.Http.Json;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Tests;

public sealed class V8SigningIdentityClientTests
{
    private static readonly Uri Origin = new("https://nas.example.test/");
    private static readonly Guid Deployment = Guid.Parse("a2fd4a96-d68f-4774-a284-1ff3a0b0818b");
    private const string UserId = "stable-account-id";
    private const string Token = "synthetic-access-token";

    [Fact]
    public async Task GetThenPrepareAndPutSendsOnlyPublicFieldsAndKeepsConflictsDistinct()
    {
        var statuses = new Queue<HttpStatusCode>([HttpStatusCode.Created, HttpStatusCode.NoContent, HttpStatusCode.Conflict,
            HttpStatusCode.TemporaryRedirect, HttpStatusCode.NotFound, HttpStatusCode.BadRequest]);
        using var handler = new Stub(async (request, ct) =>
        {
            Assert.Equal(new Uri(Origin, "/api/v8/signing-identity"), request.RequestUri);
            Assert.Equal("Bearer", request.Headers.Authorization?.Scheme);
            Assert.Equal(Token, request.Headers.Authorization?.Parameter);
            Assert.True(request.Headers.CacheControl?.NoStore);
            if (request.Method == HttpMethod.Get)
            {
                Assert.Null(request.Content);
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(new
                    { deploymentId = Deployment, userId = UserId, enrollment = (object?)null }) };
            }
            Assert.Equal(HttpMethod.Put, request.Method);
            Assert.Equal("application/json", request.Content?.Headers.ContentType?.MediaType);
            string body = await request.Content!.ReadAsStringAsync(ct);
            using var parsed = JsonDocument.Parse(body);
            Assert.Equal(new[] { "card", "derivationVersion", "salt", "signature" },
                parsed.RootElement.EnumerateObject().Select(o => o.Name).Order(StringComparer.Ordinal));
            Assert.Equal(new[] { "deploymentId", "fingerprint", "signingPublicKey", "userId" },
                parsed.RootElement.GetProperty("card").EnumerateObject().Select(o => o.Name).Order(StringComparer.Ordinal));
            Assert.DoesNotContain("synthetic communication passphrase", body, StringComparison.Ordinal);
            Assert.DoesNotContain(Token, body, StringComparison.Ordinal);
            Assert.True(V8IdentityEnrollmentProof.Verify(JsonSerializer.Deserialize<V8IdentityEnrollment>(body,
                new JsonSerializerOptions(JsonSerializerDefaults.Web)), Deployment, UserId));
            return new HttpResponseMessage(statuses.Dequeue());
        });
        using var client = new CistaNasV8SigningIdentityClient(Origin, Token, handler);
        var owns = Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync());
        Assert.Equal(Deployment, owns.DeploymentId);
        Assert.Equal(UserId, owns.UserId);
        Assert.Null(owns.Enrollment);

        byte[] secret = "synthetic communication passphrase"u8.ToArray();
        V8IdentityEnrollment enrollment;
        try
        {
            enrollment = client.PrepareEnrollment(owns, secret);
            Assert.Equal(1, handler.Calls);
            Assert.Equal("synthetic communication passphrase"u8.ToArray(), secret);
        }
        finally { CryptographicOperations.ZeroMemory(secret); }

        Assert.All(secret, b => Assert.Equal(0, b));
        Assert.Equal(V8SigningIdentityRegistration.Created, await client.PutOwnAsync(owns, enrollment));
        Assert.Equal(V8SigningIdentityRegistration.AlreadyRegistered, await client.PutOwnAsync(owns, enrollment));
        Assert.Equal(V8SigningIdentityRegistration.Conflict, await client.PutOwnAsync(owns, enrollment));
        foreach (var status in new[] { HttpStatusCode.TemporaryRedirect, HttpStatusCode.NotFound, HttpStatusCode.BadRequest })
        {
            var ex = await Assert.ThrowsAsync<HttpRequestException>(() => client.PutOwnAsync(owns, enrollment));
            Assert.Equal(status, ex.StatusCode);
        }
        Assert.Equal(7, handler.Calls);

        using var other = new CistaNasV8SigningIdentityClient(Origin, Token, new Stub((_, _) =>
            throw new InvalidOperationException("Another session must not send this request.")));
        await Assert.ThrowsAsync<ArgumentException>(() => other.PutOwnAsync(owns, enrollment));
        var badProof = enrollment with { Signature = new byte[3309] };
        await Assert.ThrowsAsync<ArgumentException>(() => client.PutOwnAsync(owns, badProof));
        Assert.Equal(7, handler.Calls);
    }

    [Fact]
    public async Task ValidReadbackPreservesProofButDoesNotConfirmContactOrReenroll()
    {
        var enrollment = V8CommunicationIdentity.CreateEnrollment("synthetic portable phrase"u8,
            V8CommunicationIdentity.CreateSalt(), V8CommunicationIdentity.DerivationVersion, Deployment, UserId);
        using var client = new CistaNasV8SigningIdentityClient(Origin, Token, new Stub((_, _) => Task.FromResult(
            new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(new
                { deploymentId = Deployment, userId = UserId, enrollment }) })));
        var own = Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync());
        Assert.Equal(enrollment.Card.Fingerprint, own.Enrollment!.Card.Fingerprint);
        Assert.False(V8ContactIdentity.TryConfirmPin(own.Enrollment.Card, Deployment, UserId, null, out _));
        Assert.True(V8ContactIdentity.TryConfirmPin(own.Enrollment.Card, Deployment, UserId, enrollment.Card.Fingerprint, out _));
        Assert.Throws<InvalidOperationException>(() => client.PrepareEnrollment(own, "different passphrase"u8));

        using var wrongAccount = new CistaNasV8SigningIdentityClient(Origin, Token, new Stub((_, _) => Task.FromResult(
            new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(new
                { deploymentId = Deployment, userId = "different-account", enrollment }) })));
        await Assert.ThrowsAsync<InvalidDataException>(() => wrongAccount.GetOwnAsync());
    }

    [Theory]
    [InlineData(404, null)]
    [InlineData(200, "text/html")]
    public async Task DisabledEndpointHasNoEnrollmentStateOrFallback(int status, string? type)
    {
        using var handler = new Stub((_, _) => Task.FromResult(new HttpResponseMessage((HttpStatusCode)status)
            { Content = new StringContent("unavailable", Encoding.UTF8, type ?? "text/plain") }));
        using var client = new CistaNasV8SigningIdentityClient(Origin, Token, handler);
        Assert.Null(await client.GetOwnAsync());
        Assert.Equal(1, handler.Calls);
    }

    [Theory]
    [InlineData(307)]
    [InlineData(401)]
    [InlineData(403)]
    [InlineData(429)]
    [InlineData(500)]
    public async Task NonOptionalGetErrorsAreNotHidden(int status)
    {
        using var handler = new Stub((_, _) => Task.FromResult(new HttpResponseMessage((HttpStatusCode)status)));
        using var client = new CistaNasV8SigningIdentityClient(Origin, Token, handler);
        var ex = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetOwnAsync());
        Assert.Equal((HttpStatusCode)status, ex.StatusCode);
        Assert.Equal(1, handler.Calls);
    }

    [Theory]
    [InlineData("http://nas.example.test/")]
    [InlineData("ftp://nas.example.test/")]
    [InlineData("https://name@nas.example.test/")]
    [InlineData("https://nas.example.test/?x=1")]
    [InlineData("https://nas.example.test/path")]
    public void InvalidOriginRejectedBeforeAnyRequest(string address)
    {
        using var handler = new Stub((_, _) => throw new InvalidOperationException("No request permitted."));
        Assert.Throws<ArgumentException>(() => new CistaNasV8SigningIdentityClient(new Uri(address), Token, handler));
        Assert.Equal(0, handler.Calls);
    }

    [Fact]
    public async Task ActualTlsResponseCannotRedirectEnrollmentTransportToCleartext()
    {
        using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var destination = new TcpListener(IPAddress.Loopback, 0);
        using var server = new TcpListener(IPAddress.Loopback, 0);
        destination.Start();
        server.Start();
        var plainPort = ((IPEndPoint)destination.LocalEndpoint).Port;
        var tlsPort = ((IPEndPoint)server.LocalEndpoint).Port;

        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(1));
        using var handler = CistaNasV8SigningIdentityClient.CreateWireHandler();
        Assert.False(handler.AllowAutoRedirect);
        Assert.False(handler.UseCookies);
        handler.UseProxy = false;
        handler.ServerCertificateCustomValidationCallback = (_, seen, _, _) => seen is not null
            && CryptographicOperations.FixedTimeEquals(seen.GetCertHash(HashAlgorithmName.SHA256), cert.GetCertHash(HashAlgorithmName.SHA256));

        using var client = new CistaNasV8SigningIdentityClient(new Uri($"https://localhost:{tlsPort}/"), Token, handler);
        var serverTask = ReplyOnce();
        var ex = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetOwnAsync(cancellation.Token));
        Assert.Equal(HttpStatusCode.TemporaryRedirect, ex.StatusCode);
        await serverTask;
        Assert.False(destination.Pending());

        async Task ReplyOnce()
        {
            using var socket = await server.AcceptTcpClientAsync(cancellation.Token);
            using var tls = new SslStream(socket.GetStream());
            await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = cert }, cancellation.Token);
            using var reader = new StreamReader(tls, Encoding.ASCII, leaveOpen: true);
            Assert.Equal("GET /api/v8/signing-identity HTTP/1.1", await reader.ReadLineAsync(cancellation.Token));
            bool authorization = false;
            while (await reader.ReadLineAsync(cancellation.Token) is { Length: > 0 } header)
                authorization |= header.Equals("Authorization: Bearer " + Token, StringComparison.OrdinalIgnoreCase);
            Assert.True(authorization);
            byte[] response = Encoding.ASCII.GetBytes("HTTP/1.1 307 Temporary Redirect\r\nLocation: http://127.0.0.1:" +
                plainPort + "/leak\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            await tls.WriteAsync(response, cancellation.Token);
        }
    }

    private sealed class Stub(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        public int Calls { get; private set; }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Calls++;
            return send(request, cancellationToken);
        }
    }
}
