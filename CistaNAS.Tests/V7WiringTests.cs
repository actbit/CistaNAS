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
    public async Task GrantRacingWithRotationRejectsStaleSingleAndBatchBeforeModifyingAccess()
    {
        var (provider, _) = TestHelper.BuildTestServices();
        await using var lifetime = (IAsyncDisposable)provider;
        using var scope = provider.CreateScope();
        var sp = scope.ServiceProvider;
        var accounts = sp.GetRequiredService<AccountService>();
        var groups = sp.GetRequiredService<GroupService>();
        var service = sp.GetRequiredService<V7TransportService>();
        var keys = new Dictionary<string, (byte[] PublicKey, byte[] PrivateSeed)>();
        foreach (var user in new[] { "alice", "bob", "carol" })
        {
            await accounts.CreateUserAsync(user, Guid.NewGuid().ToString("N"), "user");
            var identity = await accounts.GetOrCreateEcdhIdentityAsync(user);
            keys[user] = V7IdentityKey.DeriveKeyPair(user, "pw", identity.IdentitySalt, KdfSpec.LegacyPbkdf2(1000));
            await accounts.UpdatePublicKeyAsync(user, Convert.ToBase64String(keys[user].PublicKey));
        }
        await groups.CreateGroupAsync("team", "alice");
        await groups.AddMemberAsync("team", "alice", "bob");
        await groups.AddMemberAsync("team", "alice", "carol");
        await service.CreateGroupVolumeAsync("team", "alice", new("team", new VolumeHeader.UserWrappedKey(), 4096));
        string id = (await service.GetGroupKeyInfoAsync("team", "alice")).VolumeId;
        VolumeHeader.UserWrappedKey Wrap(string user, int epoch, byte[] key)
        {
            var w = V7IdentityKey.Wrap(key, keys[user].PublicKey, id, epoch, user);
            return new()
            {
                WrapType = V7IdentityKey.Algorithm, KemCiphertext = w.KemCiphertext,
                WrappedMasterKey = new() { Algorithm = "camellia-256-ccm", Nonce = w.Nonce, Ciphertext = w.Ciphertext, Tag = w.Tag }
            };
        }

        var first = E2eeV2.GenerateGroupKey();
        await service.RotateGroupKeyAsync("team", "alice", new(1, new() { ["alice"] = Wrap("alice", 1, first) }));
        await service.AddWrappedKeyAsync("team", "alice", new("bob", Wrap("bob", 1, first), 1));
        var stale = Wrap("carol", 1, first);
        var second = E2eeV2.GenerateGroupKey();
        await service.RotateGroupKeyAsync("team", "alice", new(2, new() { ["alice"] = Wrap("alice", 2, second) }, "bob"));
        await Assert.ThrowsAsync<E2eeCatalogConflictException>(() =>
            service.AddWrappedKeyAsync("team", "alice", new("carol", stale, 1)));
        await Assert.ThrowsAsync<E2eeCatalogConflictException>(() =>
            service.AddWrappedKeyAsync("team", "alice", new("carol", stale)));
        await Assert.ThrowsAsync<E2eeCatalogConflictException>(() =>
            service.AddWrappedKeysBatchAsync("team", "alice", new(new() { ["carol"] = stale }, 1)));
        Assert.Equal("alice", Assert.Single(await service.GetMemberPublicKeysAsync("team", "alice")).Username);
        Assert.Equal(2, (await service.GetGroupKeyInfoAsync("team", "alice")).MyGroupKeys.Count);

        await service.AddWrappedKeyAsync("team", "alice", new("carol", Wrap("carol", 2, second), 2));
        var saved = Assert.Single((await service.GetGroupKeyInfoAsync("team", "carol")).MyGroupKeys);
        Assert.Equal(second, V7IdentityKey.Unwrap(Convert.FromBase64String(saved.Nonce),
            Convert.FromBase64String(saved.Ciphertext), Convert.FromBase64String(saved.Tag),
            Convert.FromBase64String(saved.KemCiphertext!), keys["carol"].PrivateSeed, id, saved.Epoch, "carol"));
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
