using System.Security.Cryptography;
using CistaNAS.Web.Models;
using CistaNAS.Shared.Crypto.V5;
using CistaNAS.Web.Crypto.V5;
using CistaNAS.Web.Services;
using CistaNAS.Web.Volume;
using Microsoft.Extensions.DependencyInjection;

namespace CistaNAS.Tests;

public sealed class V5BoundaryTests : IAsyncDisposable
{
    private readonly IServiceProvider _services;
    private readonly VolumeService _volumes;

    public V5BoundaryTests()
    {
        (_services, _) = TestHelper.BuildTestServices();
        _volumes = _services.GetRequiredService<VolumeService>();
    }

    [Fact]
    public void GroupVolumeNameIsV5OnlyEvenWhenTheHeaderIsLegacy()
    {
        var header = VolumeHeader.CreateE2ee(
            "group__legacy", "alice", new VolumeHeader.UserWrappedKey(), 4096);

        Assert.True(header.RequiresV5GroupTransport);

        header.TransportProtocol = "";
        Assert.True(header.RequiresV5GroupTransport);
    }

    [Fact]
    public async Task CreatedGroupVolumePersistsV5BoundaryAndRejectsLegacyMounts()
    {
        using var scope = _services.CreateScope();
        var groups = scope.ServiceProvider.GetRequiredService<GroupService>();
        await groups.CreateGroupAsync("v5-boundary", "alice");

        var info = await _volumes.CreateGroupE2eeAsync(
            "v5-boundary", "alice", new VolumeHeader.UserWrappedKey(), 4096);
        var header = await _volumes.GetVolumeHeaderAsync(info.Name);

        Assert.True(info.RequiresV5GroupTransport);
        Assert.Equal(VolumeHeader.V5GroupTransportProtocol, header.TransportProtocol);
        Assert.True(await _volumes.RequiresV5GroupTransportAsync(info.Name));
        Assert.False(await _volumes.HasAccessAsync(info.Name, "alice"));

        await _volumes.LockAsync(info.Name, "alice");
        await Assert.ThrowsAsync<VolumeException>(() =>
            _volumes.MountE2eeAsync(info.Name, "alice"));
        await Assert.ThrowsAsync<VolumeException>(() =>
            _volumes.MountAsync(info.Name, "alice", null));
    }

    [Fact]
    public async Task V5ManagementAndDataServiceRoundTripUsesInnerE2eeBytes()
    {
        using var scope = _services.CreateScope();
        var accounts = scope.ServiceProvider.GetRequiredService<AccountService>();
        await accounts.CreateUserAsync("alice", "password123", "user");
        var groups = scope.ServiceProvider.GetRequiredService<GroupService>();
        await groups.CreateGroupAsync("v5-service", "alice");
        var service = scope.ServiceProvider.GetRequiredService<V5TransportService>();

        var created = await service.CreateGroupVolumeAsync(
            "v5-service", "alice",
            new CreateGroupE2eeVolumeRequest("v5-service", new VolumeHeader.UserWrappedKey(), 4096));
        var keyInfo = await service.GetGroupKeyInfoAsync("v5-service", "alice");
        var transport = await service.GetTransportKeyAsync("v5-service", "alice");

        byte[] inner = new byte[44];
        RandomNumberGenerator.Fill(inner);
        var entry = await service.CreateFileAsync(
            "v5-service", "alice",
            new E2eeCreateFileRequest("encrypted-name", inner.Length, 1));
        byte[] envelope = V5TransportChunkCrypto.Encrypt(
            new V5TransportChunkContext(
                "v5-service", keyInfo.VolumeId, entry.FileId, 0, 0, 0,
                transport.KeyEpoch, inner.Length),
            transport.Key, inner);

        await service.UploadChunkAsync(
            "v5-service", "alice", entry.FileId, 0,
            new MemoryStream(envelope), envelope.Length, false,
            entry.WriteLeaseToken);
        await service.FinalizeFileAsync(
            "v5-service", "alice", entry.FileId,
            new E2eeFinalizeFileRequest(inner.Length), entry.WriteLeaseToken);

        var downloaded = await service.DownloadChunkAsync(
            "v5-service", "alice", entry.FileId, 0);
        byte[] roundTrip = V5TransportChunkCrypto.Decrypt(
            downloaded.Envelope, transport.Key, out var context);

        Assert.Equal("group__v5-service", created.Name);
        Assert.Equal(inner, roundTrip);
        Assert.Equal(keyInfo.VolumeId, context.VolumeId);
        Assert.Equal(transport.KeyEpoch, context.GroupKeyEpoch);

        CryptographicOperations.ZeroMemory(inner);
        CryptographicOperations.ZeroMemory(roundTrip);
        CryptographicOperations.ZeroMemory(envelope);
    }

    [Fact]
    public async Task LockedSharedVolumeAllowsMobileKeyLookupAndGuardsGroupLifetime()
    {
        using var scope = _services.CreateScope();
        var groups = scope.ServiceProvider.GetRequiredService<GroupService>();
        var service = scope.ServiceProvider.GetRequiredService<V5TransportService>();
        await groups.CreateGroupAsync("locked", "alice");
        var volume = await _volumes.CreateGroupE2eeAsync("locked", "alice", new VolumeHeader.UserWrappedKey(), 4096);
        await service.RotateGroupKeyAsync("locked", "alice", new E2eeRotateGroupKeyRequest(1,
            new() { ["alice"] = new VolumeHeader.UserWrappedKey() }));
        await service.LockVolumeAsync("locked", "alice");
        var info = await service.GetGroupKeyInfoAsync("locked", "alice");
        Assert.Equal(1, info.KeyEpoch);
        Assert.False(_volumes.IsMounted(volume.Name));
        await Assert.ThrowsAsync<InvalidOperationException>(() => groups.DeleteGroupAsync("locked", "alice"));
        Assert.True(await groups.IsMemberAsync("locked", "alice"));
        await Assert.ThrowsAsync<VolumeException>(() => service.RevokeAccessAsync("locked", "alice", "bob", default));
    }

    [Fact]
    public async Task StaleRevisionDoesNotChangeCommittedChunk()
    {
        using var scope = _services.CreateScope();
        var groups = scope.ServiceProvider.GetRequiredService<GroupService>();
        var service = scope.ServiceProvider.GetRequiredService<V5TransportService>();
        await groups.CreateGroupAsync("revision", "alice");
        await _volumes.CreateGroupE2eeAsync("revision", "alice", new VolumeHeader.UserWrappedKey(), 4096);
        var info = await service.GetGroupKeyInfoAsync("revision", "alice");
        var key = await service.GetTransportKeyAsync("revision", "alice");
        var entry = await service.CreateFileAsync("revision", "alice", new E2eeCreateFileRequest("file", 44, 1));
        var wire = V5TransportChunkCrypto.Encrypt(new V5TransportChunkContext("revision",
            info.VolumeId, entry.FileId, 0, 0, 0, key.KeyEpoch, 44), key.Key, new byte[44]);
        Task Upload(bool replace) => service.UploadChunkAsync("revision", "alice", entry.FileId, 0,
            new MemoryStream(wire), wire.Length, replace, entry.WriteLeaseToken);
        await Upload(false);
        await service.FinalizeFileAsync("revision", "alice", entry.FileId, new E2eeFinalizeFileRequest(44), entry.WriteLeaseToken);
        await Assert.ThrowsAsync<FileServiceException>(() => Upload(true));
        Assert.Equal(0, (await service.DownloadChunkAsync("revision", "alice", entry.FileId, 0)).Context.Revision);
    }

    public async ValueTask DisposeAsync()
    {
        if (_services is IAsyncDisposable disposable)
            await disposable.DisposeAsync();
    }
}
