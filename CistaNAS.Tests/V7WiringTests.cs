using CistaNAS.Shared.Crypto;
using CistaNAS.Web.Services;
using CistaNAS.Web.Models;
using CistaNAS.Web.Volume;
using System.Security.Cryptography;
using CistaNAS.Web.Api;
using CistaNAS.Web.Crypto.V7;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http.Metadata;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace CistaNAS.Tests;

public sealed class V7WiringTests
{
    [Fact]
    public async Task OwnerCanRegisterAndRotateWithV7Identity()
    {
        var (provider, _) = TestHelper.BuildTestServices();
        await using var lifetime = (IAsyncDisposable)provider;
        using var scope = provider.CreateScope();
        var services = scope.ServiceProvider;
        var accounts = services.GetRequiredService<AccountService>();
        await accounts.CreateUserAsync("alice", Guid.NewGuid().ToString("N"), "user");
        var identity = await accounts.GetOrCreateEcdhIdentityAsync("alice");
        var pair = V7IdentityKey.DeriveKeyPair("alice", "pw", identity.IdentitySalt, KdfSpec.LegacyPbkdf2(1000));
        await accounts.UpdatePublicKeyAsync("alice", Convert.ToBase64String(pair.PublicKey));
        await services.GetRequiredService<GroupService>().CreateGroupAsync("team", "alice");
        var service = services.GetRequiredService<V7TransportService>();
        await service.CreateGroupVolumeAsync("team", "alice",
            new CreateGroupE2eeVolumeRequest("team", new VolumeHeader.UserWrappedKey(), 4096));
        var owner = Assert.Single(await service.GetMemberPublicKeysAsync("team", "alice"));
        Assert.Equal(V7IdentityKey.Algorithm, owner.Algorithm);
        var info = await service.GetGroupKeyInfoAsync("team", "alice");
        var key = RandomNumberGenerator.GetBytes(32);
        var w = V7IdentityKey.Wrap(key, pair.PublicKey, info.VolumeId, 1, "alice");
        var wrap = new VolumeHeader.UserWrappedKey
        {
            WrapType = V7IdentityKey.Algorithm, KemCiphertext = w.KemCiphertext,
            WrappedMasterKey = new() { Algorithm = "camellia-256-ccm", Nonce = w.Nonce, Ciphertext = w.Ciphertext, Tag = w.Tag }
        };
        await service.RotateGroupKeyAsync("team", "alice", new E2eeRotateGroupKeyRequest(1, new() { ["alice"] = wrap }));
        var saved = Assert.Single((await service.GetGroupKeyInfoAsync("team", "alice")).MyGroupKeys);
        Assert.Equal(key, V7IdentityKey.Unwrap(Convert.FromBase64String(saved.Nonce),
            Convert.FromBase64String(saved.Ciphertext), Convert.FromBase64String(saved.Tag),
            Convert.FromBase64String(saved.KemCiphertext!), pair.PrivateSeed, info.VolumeId, saved.Epoch, "alice"));
    }

    [Fact]
    public void MapV7ApiUsesPostKeyExchangeAndIndependentRoutes()
    {
        var builder = WebApplication.CreateBuilder();
        builder.Services.AddRouting();
        builder.Services.AddAuthorization();
        builder.Services.AddRateLimiter();
        builder.Services.AddSingleton<V7TransportService>();

        using var app = builder.Build();
        app.MapGroup("/api").MapV7Api();

        var actual = ((IEndpointRouteBuilder)app).DataSources
            .SelectMany(dataSource => dataSource.Endpoints)
            .OfType<RouteEndpoint>()
            .Select(endpoint =>
            {
                string methods = string.Join(',',
                    endpoint.Metadata.GetMetadata<HttpMethodMetadata>()?.HttpMethods ?? []);
                return $"{methods} {endpoint.RoutePattern.RawText}";
            })
            .ToHashSet(StringComparer.Ordinal);

        Assert.Contains("POST /api/v7/groups/{groupName}/transport-key", actual);
        Assert.Contains("GET /api/v7/group-volumes", actual);
        Assert.Contains("PUT /api/v7/groups/{groupName}/files/{fileId}/chunks/{chunkIndex}", actual);
        Assert.DoesNotContain(actual, route => route.Contains("/api/v1/v7", StringComparison.Ordinal));
    }

    [Fact]
    public void TransportKeyResponseDoesNotExposeRawTransportKey()
    {
        Assert.DoesNotContain(typeof(CistaNAS.Web.Models.V7TransportKeyResponse).GetProperties(),
            property => string.Equals(property.Name, "Key", StringComparison.Ordinal));
    }
}
