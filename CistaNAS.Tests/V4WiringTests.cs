using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto.V4;
using CistaNAS.Web.Api;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Crypto.V4;
using CistaNAS.Web.Services;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http.Metadata;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace CistaNAS.Tests;

/// <summary>
/// v4 の「配線」そのものを検証するテスト。
/// 暗号プリミティブが正しくても、ルート・DI・HTTP ヘッダーがずれると実運用では動かないため、
/// v3 と同じ API 面が v4 の入口からサービスまで接続されていることを確認する。
/// </summary>
public sealed class V4WiringTests
{
    [Fact]
    public void AddCistaNasServices_RegistersTheV4StackWithConfiguredSuites()
    {
        var services = new ServiceCollection();
        var options = new CistaNasOptions
        {
            DataRoot = Path.Combine(Path.GetTempPath(), "cista-v4-di-" + Guid.NewGuid().ToString("N")),
            V4 = new V4Options
            {
                CamelliaCcmValidated = true,
                HybridKemValidated = false,
            },
        };

        services.AddCistaNasServices(options);

        var registryDescriptor = services.Single(d =>
            d.ServiceType == typeof(CistaNAS.Shared.Crypto.V4.CryptoSuiteRegistry));
        var registry = Assert.IsType<CistaNAS.Shared.Crypto.V4.CryptoSuiteRegistry>(
            registryDescriptor.ImplementationInstance);

        Assert.True(registry.CamelliaCcmValidated);
        Assert.False(registry.HybridKemValidated);
        Assert.Equal(ServiceLifetime.Singleton,
            services.Single(d => d.ServiceType == typeof(V4KeyStore)).Lifetime);
        Assert.Equal(ServiceLifetime.Singleton,
            services.Single(d => d.ServiceType == typeof(V4ServerUnlockService)).Lifetime);
        Assert.Equal(ServiceLifetime.Scoped,
            services.Single(d => d.ServiceType == typeof(V4CryptoService)).Lifetime);
    }

    [Fact]
    public void MapV4Api_RegistersTheCompleteDedicatedRouteSurface()
    {
        var builder = WebApplication.CreateBuilder();
        builder.Services.AddRouting();
        builder.Services.AddAuthorization();
        builder.Services.AddRateLimiter();
        // Request-delegate metadata generation must know these parameters are DI services;
        // the test does not execute the handlers, so their dependencies need not be built.
        builder.Services.AddSingleton<V4CryptoService>();
        builder.Services.AddSingleton<V4ServerUnlockService>();
        builder.Services.AddSingleton<AccountService>();

        using var app = builder.Build();
        app.MapGroup("/api/v1").MapV4Api();

        var actual = ((IEndpointRouteBuilder)app).DataSources
            .SelectMany(dataSource => dataSource.Endpoints)
            .OfType<RouteEndpoint>()
            .Select(endpoint =>
            {
                string methods = string.Join(',',
                    endpoint.Metadata.GetMetadata<HttpMethodMetadata>()?.HttpMethods ?? []);
                return $"{methods} {endpoint.RoutePattern.RawText}";
            })
            .Where(route => route.Contains(" /api/v1/v4/", StringComparison.Ordinal))
            .ToHashSet(StringComparer.Ordinal);

        var expected = new HashSet<string>(StringComparer.Ordinal)
        {
            "GET /api/v1/v4/crypto/parameters/{username}",
            "POST /api/v1/v4/auth/login",
            "GET /api/v1/v4/crypto/bootstrap",
            "POST /api/v1/v4/crypto/initialize",
            "POST /api/v1/v4/crypto/change-password",
            "POST /api/v1/v4/crypto/identity",
            "POST /api/v1/v4/crypto/rotate-server-secret",
            "GET /api/v1/v4/crypto/identity/{userId}",
            "GET /api/v1/v4/crypto/identity/private",
            "POST /api/v1/v4/volumes",
            "GET /api/v1/v4/volumes/{volumeId}",
            "POST /api/v1/v4/volumes/{volumeId}/unlock",
            "POST /api/v1/v4/volumes/{volumeId}/lock",
            "POST /api/v1/v4/volumes/{volumeId}/files",
            "GET /api/v1/v4/volumes/{volumeId}/files/{fileId}",
            "GET /api/v1/v4/volumes/{volumeId}/files",
            "DELETE /api/v1/v4/volumes/{volumeId}/files/{fileId}",
            "PUT /api/v1/v4/volumes/{volumeId}/files/{fileId}/chunks/{chunkIndex}",
            "GET /api/v1/v4/volumes/{volumeId}/files/{fileId}/chunks/{chunkIndex}",
            "POST /api/v1/v4/volumes/{volumeId}/members",
            "POST /api/v1/v4/volumes/{volumeId}/revoke",
            "POST /api/v1/v4/volumes/{volumeId}/sessions/lock-all",
        };

        Assert.True(expected.SetEquals(actual),
            $"v4 route surface mismatch. Missing: {string.Join(", ", expected.Except(actual))}; " +
            $"unexpected: {string.Join(", ", actual.Except(expected))}");
    }

    [Fact]
    public async Task V4Client_UsesDedicatedPathsAndSessionHeadersForFileTransfer()
    {
        string volumeId = Guid.NewGuid().ToString("N");
        string fileId = Guid.NewGuid().ToString("N");
        const string sessionId = "v4-wiring-session";
        byte[] clientUnlockKey = RandomNumberGenerator.GetBytes(V4Constants.KeySize);
        byte[] serverUnlockKey = RandomNumberGenerator.GetBytes(V4Constants.KeySize);
        byte[] plaintext = "v4 wired payload"u8.ToArray();

        var parameters = new V4CryptoParametersResponse(
            V4Constants.CryptoFormatVersion, "instance", "user", new byte[V4Constants.PasswordSaltSize],
            V4Constants.PasswordKdfAlgorithm, V4Constants.Argon2Version,
            8192, 1, 1, V4Constants.KeySize, V4Constants.DerivationVersion);
        using var login = new V4ClientLoginResult(parameters, clientUnlockKey, serverUnlockKey);
        var handler = new RecordingHandler();
        using var http = new HttpClient(handler) { BaseAddress = new Uri("https://localhost/") };
        var client = new CistaNasApiClient(http);

        using var volume = await client.CreateV4VolumeAsync(login, volumeId);
        using var file = await client.CreateV4FileAsync(
            volume, sessionId, fileId, "wired.bin", plaintext.Length);
        await client.UploadV4ChunkAsync(file, sessionId, 0, 1, plaintext);

        var uploaded = handler.Requests[2];
        var uploadedInner = OuterChunkCrypto.ParseInner(uploaded.Body);
        try
        {
            Assert.Equal(HttpMethod.Put, uploaded.Method);
            Assert.Equal(
                $"/api/v1/v4/volumes/{volumeId}/files/{fileId}/chunks/0", uploaded.Path);
            Assert.Equal(sessionId, uploaded.SessionId);
            Assert.Equal(0, uploadedInner.Context.ChunkIndex);
            Assert.Equal(1, uploadedInner.Context.Revision);
            Assert.Equal(plaintext.Length, uploadedInner.Context.PayloadLength);
        }
        finally
        {
            OuterChunkCrypto.Clear(uploadedInner);
        }

        handler.DownloadBody = file.EncryptV4InnerChunk(0, 1, plaintext);
        byte[] downloaded = await client.DownloadV4ChunkAsync(file, sessionId, 0);
        Assert.Equal(plaintext, downloaded);
        CryptographicOperations.ZeroMemory(downloaded);

        _ = await client.ListV4FilesAsync(volume, sessionId);
        await client.DeleteV4FileAsync(file, sessionId);

        Assert.Collection(handler.Requests,
            request =>
            {
                Assert.Equal(HttpMethod.Post, request.Method);
                Assert.Equal("/api/v1/v4/volumes", request.Path);
            },
            request =>
            {
                Assert.Equal(HttpMethod.Post, request.Method);
                Assert.Equal($"/api/v1/v4/volumes/{volumeId}/files", request.Path);
                Assert.Equal(sessionId, request.SessionId);
            },
            _ => { },
            request =>
            {
                Assert.Equal(HttpMethod.Get, request.Method);
                Assert.Equal(
                    $"/api/v1/v4/volumes/{volumeId}/files/{fileId}/chunks/0", request.Path);
                Assert.Equal(sessionId, request.SessionId);
            },
            request =>
            {
                Assert.Equal(HttpMethod.Get, request.Method);
                Assert.Equal($"/api/v1/v4/volumes/{volumeId}/files", request.Path);
                Assert.Equal(sessionId, request.SessionId);
            },
            request =>
            {
                Assert.Equal(HttpMethod.Delete, request.Method);
                Assert.Equal($"/api/v1/v4/volumes/{volumeId}/files/{fileId}", request.Path);
                Assert.Equal(sessionId, request.SessionId);
            });

        CryptographicOperations.ZeroMemory(handler.DownloadBody);
    }

    private sealed class RecordingHandler : HttpMessageHandler
    {
        public List<CapturedRequest> Requests { get; } = [];
        public byte[] DownloadBody { get; set; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            byte[] body = request.Content is null
                ? []
                : await request.Content.ReadAsByteArrayAsync(cancellationToken);
            string? sessionId = request.Headers.TryGetValues("X-CistaNAS-V4-Session", out var values)
                ? values.Single()
                : null;
            Requests.Add(new CapturedRequest(
                request.Method, request.RequestUri!.PathAndQuery, sessionId, body));

            if (request.Method == HttpMethod.Get
                && request.RequestUri.AbsolutePath.Contains("/chunks/", StringComparison.Ordinal))
            {
                var response = new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new ByteArrayContent(DownloadBody),
                };
                response.Headers.Add("X-CistaNAS-V4-Revision", "1");
                return response;
            }

            if (request.Method == HttpMethod.Get
                && request.RequestUri.AbsolutePath.EndsWith("/files", StringComparison.Ordinal))
            {
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = JsonContent.Create(Array.Empty<object>()),
                };
            }

            return new HttpResponseMessage(HttpStatusCode.NoContent);
        }
    }

    private sealed record CapturedRequest(
        HttpMethod Method, string Path, string? SessionId, byte[] Body);
}

[Collection("Aspire")]
public sealed class V4HttpWiringTests(AspireFixture fixture)
{
    [Fact]
    public async Task V4Client_RoundTripsThroughTheRealApiWiring()
    {
        using var http = CistaNAS.Testing.LocalTestHttpClient.Create(fixture.Http.BaseAddress!);
        var client = new CistaNasApiClient(http);
        client.SetToken(fixture.Token);

        await client.InitializeV4CryptoAsync(
            AspireFixture.Username, AspireFixture.Password,
            memoryCostKiB: 8192, timeCost: 1, parallelism: 1);
        using var login = await client.LoginV4Async(AspireFixture.Username, AspireFixture.Password);

        string volumeId = Guid.NewGuid().ToString("N");
        string fileId = Guid.NewGuid().ToString("N");
        const string sessionId = "v4-http-wiring-session";
        byte[] plaintext = "v4 real api wiring"u8.ToArray();

        using var createdVolume = await client.CreateV4VolumeAsync(login, volumeId);
        using var volume = await client.OpenV4VolumeAsync(login, volumeId);
        Assert.Equal(V4Constants.CryptoFormatVersion, login.Parameters.CryptoFormatVersion);
        Assert.Equal(volumeId, volume.VolumeId);

        var unlock = await client.UnlockV4VolumeAsync(volume, sessionId);
        Assert.Equal(sessionId, unlock.SessionId);
        Assert.Equal(volumeId, unlock.VolumeId);

        using var file = await client.CreateV4FileAsync(
            volume, sessionId, fileId, "wired-real.bin", plaintext.Length);
        await client.UploadV4ChunkAsync(file, sessionId, 0, 1, plaintext);

        byte[] downloaded = await client.DownloadV4ChunkAsync(file, sessionId, 0);
        try
        {
            Assert.Equal(plaintext, downloaded);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(downloaded);
        }

        var files = await client.ListV4FilesAsync(volume, sessionId);
        Assert.Contains(files, item => item.FileId == fileId && item.IsComplete);

        await client.DeleteV4FileAsync(file, sessionId);
        Assert.DoesNotContain(await client.ListV4FilesAsync(volume, sessionId),
            item => item.FileId == fileId);

        using var lockRequest = new HttpRequestMessage(
            HttpMethod.Post, $"/api/v1/v4/volumes/{volumeId}/lock")
        {
            Content = JsonContent.Create(new { sessionId }),
        };
        using var lockResponse = await http.SendAsync(lockRequest);
        Assert.Equal(HttpStatusCode.NoContent, lockResponse.StatusCode);
    }
}
