using System.Security.Cryptography;
using CistaNAS.Web.Models;
using CistaNAS.Shared.Crypto.V5;
using CistaNAS.Shared.Crypto.V7;
using CistaNAS.Web.Crypto.V5;
using CistaNAS.Web.Crypto.V7;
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
            "v5-boundary", "alice", new VolumeHeader.UserWrappedKey(), 4096, transportProtocol: VolumeHeader.V5GroupTransportProtocol);
        var header = await _volumes.GetVolumeHeaderAsync(info.Name);

        Assert.True(info.RequiresV5GroupTransport);
        Assert.False(info.UsesChaCha20Chunks);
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
    public async Task V7GroupVolumeDoesNotAdvertiseOrAcceptV5TransportKeyExchange()
    {
        using var scope = _services.CreateScope();
        var accounts = scope.ServiceProvider.GetRequiredService<AccountService>();
        await accounts.CreateUserAsync("alice", "password123", "user");
        var groups = scope.ServiceProvider.GetRequiredService<GroupService>();
        await groups.CreateGroupAsync("v7-no-v5", "alice");
        var v7 = scope.ServiceProvider.GetRequiredService<V7TransportService>();
        var v5 = scope.ServiceProvider.GetRequiredService<V5TransportService>();

        var info = await v7.CreateGroupVolumeAsync(
            "v7-no-v5", "alice",
            new CreateGroupE2eeVolumeRequest("v7-no-v5", new VolumeHeader.UserWrappedKey(), 4096));
        var header = await _volumes.GetVolumeHeaderAsync(info.Name);

        Assert.False(header.RequiresV5GroupTransport);
        Assert.True(header.RequiresV7GroupTransport);
        Assert.False(info.RequiresV5GroupTransport);
        Assert.True(info.RequiresV7GroupTransport);
        await Assert.ThrowsAsync<VolumeException>(() => _volumes.AddE2eeWrappedKeyAsync(
            info.Name, "alice", "bob", new VolumeHeader.UserWrappedKey { WrapType = "ml-kem-768" }));
        await Assert.ThrowsAsync<VolumeException>(() => v7.RotateGroupKeyAsync("v7-no-v5", "alice",
            new E2eeRotateGroupKeyRequest(1, new() { ["alice"] = new() { WrapType = "ecdh" } })));
        Assert.True(info.UsesChaCha20Chunks);
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            v7.GetTransportKeyAsync("v7-no-v5", "alice", new V7TransportKeyRequest([])));
        var pair = V7HybridKemProvider.GenerateKeyPair();
        try
        {
            var exchange = await v7.GetTransportKeyAsync("v7-no-v5", "alice",
                new V7TransportKeyRequest(V7HybridKemProvider.SerializePublicKey(pair.PublicKey), true));
            Assert.Equal("v7-no-v5", exchange.GroupName);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pair.PrivateKey.Sntrup761);
            CryptographicOperations.ZeroMemory(pair.PrivateKey.FrodoKem1344Shake);
        }
        Assert.True(header.UsesChaCha20Chunks);
        Assert.True((await v7.MountAsync("v7-no-v5", "alice")).UsesChaCha20Chunks);
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            v5.GetTransportKeyAsync("v7-no-v5", "alice"));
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
            new E2eeCreateFileRequest("encrypted-name", inner.Length, 1, StagedUpload: true));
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
            new E2eeFinalizeFileRequest(inner.Length, ExpectedRevision: (await service.ListEntriesAsync("v5-service", "alice")).Revision), entry.WriteLeaseToken);

        var downloaded = await service.DownloadChunkAsync(
            "v5-service", "alice", entry.FileId, 0);
        byte[] roundTrip = V5TransportChunkCrypto.Decrypt(
            downloaded.Envelope, transport.Key, out var context, V5Direction.Download);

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
        var volume = await _volumes.CreateGroupE2eeAsync("locked", "alice", new VolumeHeader.UserWrappedKey(), 4096, transportProtocol: VolumeHeader.V5GroupTransportProtocol);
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
        await _volumes.CreateGroupE2eeAsync("revision", "alice", new VolumeHeader.UserWrappedKey(), 4096, transportProtocol: VolumeHeader.V5GroupTransportProtocol);
        var info = await service.GetGroupKeyInfoAsync("revision", "alice");
        var key = await service.GetTransportKeyAsync("revision", "alice");
        var entry = await service.CreateFileAsync("revision", "alice", new E2eeCreateFileRequest("file", 44, 1, StagedUpload: true));
        var wire = V5TransportChunkCrypto.Encrypt(new V5TransportChunkContext("revision",
            info.VolumeId, entry.FileId, 0, 0, 0, key.KeyEpoch, 44), key.Key, new byte[44]);
        Task Upload(bool replace) => service.UploadChunkAsync("revision", "alice", entry.FileId, 0,
            new MemoryStream(wire), wire.Length, replace, entry.WriteLeaseToken);
        await Upload(false);
        await service.FinalizeFileAsync("revision", "alice", entry.FileId, new E2eeFinalizeFileRequest(44, ExpectedRevision: (await service.ListEntriesAsync("revision", "alice")).Revision), entry.WriteLeaseToken);
        await Assert.ThrowsAsync<FileServiceException>(() => Upload(true));
        Assert.Equal(0, (await service.DownloadChunkAsync("revision", "alice", entry.FileId, 0)).Context.Revision);
    }

    [Fact]
    public async Task SnapshotRequiredAndOnlyOneConcurrentMoveWins()
    {
        using var scope = _services.CreateScope();
        using var second = _services.CreateScope();
        const string group = "concurrent";
        var groups = scope.ServiceProvider.GetRequiredService<GroupService>();
        await groups.CreateGroupAsync(group, "alice");
        await groups.AddMemberAsync(group, "alice", "bob");
        var volume = await _volumes.CreateGroupE2eeAsync(group, "alice", new VolumeHeader.UserWrappedKey(), 4096, transportProtocol: VolumeHeader.V5GroupTransportProtocol);
        await _volumes.AddE2eeWrappedKeyAsync(volume.Name, "alice", "bob", new VolumeHeader.UserWrappedKey());
        var service = scope.ServiceProvider.GetRequiredService<V5TransportService>();
        var other = second.ServiceProvider.GetRequiredService<V5TransportService>();
        await Assert.ThrowsAsync<ArgumentException>(() => service.CreateFileAsync(group, "alice", new("file", 44, 1)));
        var file = await service.CreateFileAsync(group, "alice", new("file", 44, 1, StagedUpload: true));
        await Assert.ThrowsAsync<ArgumentException>(() => service.FinalizeFileAsync(group, "alice", file.FileId, new(44), file.WriteLeaseToken));
        await Assert.ThrowsAsync<ArgumentException>(() => service.DeleteFileAsync(group, "alice", file.FileId, file.WriteLeaseToken));
        await Assert.ThrowsAsync<E2eeCatalogConflictException>(() => service.DeleteFileAsync(group, "alice", file.FileId, file.WriteLeaseToken, expectedRevision: 0));
        await Assert.ThrowsAsync<E2eeCatalogConflictException>(() => service.FinalizeFileAsync(group, "alice", file.FileId,
            new(44, ExpectedRevision: 0), file.WriteLeaseToken));
        long first = (await service.ListEntriesAsync(group, "alice")).Revision;
        var dir = await service.CreateDirectoryAsync(group, "alice", new("dir", ExpectedRevision: first));
        var move = new E2eeMoveEntryRequest("directory", dir.DirectoryId, "renamed");
        await Assert.ThrowsAsync<ArgumentException>(() => service.MoveEntryAsync(group, "alice", move));
        await Assert.ThrowsAsync<ArgumentException>(() => service.ReplaceFileAsync(group, "alice", file.FileId, move));
        await Assert.ThrowsAsync<ArgumentException>(() => service.DeleteDirectoryAsync(group, "alice", dir.DirectoryId));
        await Assert.ThrowsAsync<E2eeCatalogConflictException>(() => service.DeleteDirectoryAsync(group, "alice", dir.DirectoryId, 0));
        long revision = (await service.ListEntriesAsync(group, "alice")).Revision;
        var outcomes = await Task.WhenAll(
            Record.ExceptionAsync(() => service.MoveEntryAsync(group, "alice", move with { ExpectedRevision = revision })),
            Record.ExceptionAsync(() => other.MoveEntryAsync(group, "bob", move with { ExpectedRevision = revision, EncryptedName = "other" })));
        Assert.Single(outcomes, e => e is null);
        Assert.Single(outcomes, e => e is E2eeCatalogConflictException);
    }

    [Fact]
    public async Task MembershipLockSerializesMutationsAndCancellationReleasesWaiters()
    {
        using var scope = _services.CreateScope();
        const string group = "membership";
        var groups = scope.ServiceProvider.GetRequiredService<GroupService>();
        var keys = scope.ServiceProvider.GetRequiredService<V5GroupTransportKeyStore>();
        await groups.CreateGroupAsync(group, "alice");
        await groups.AddMemberAsync(group, "alice", "bob");
        var volume = await _volumes.CreateGroupE2eeAsync(group, "alice", new VolumeHeader.UserWrappedKey(), 4096, transportProtocol: VolumeHeader.V5GroupTransportProtocol);
        await _volumes.AddE2eeWrappedKeyAsync(volume.Name, "alice", "bob", new VolumeHeader.UserWrappedKey());
        var service = scope.ServiceProvider.GetRequiredService<V5TransportService>();
        var transport = await service.GetTransportKeyAsync(group, "bob");
        var file = await service.CreateFileAsync(group, "bob", new("file", 44, 1, StagedUpload: true));
        long rev = (await service.ListEntriesAsync(group, "bob")).Revision;
        Func<CancellationToken,Task>[] changes = [
            ct => service.CreateFileAsync(group, "bob", new("another", 44, 1, StagedUpload: true), ct),
            ct => service.CreateDirectoryAsync(group, "bob", new("folder", ExpectedRevision: rev), ct),
            ct => service.MoveEntryAsync(group, "bob", new("file", file.FileId, "moved", ExpectedRevision: rev), ct),
            ct => service.DeleteFileAsync(group, "bob", file.FileId, file.WriteLeaseToken, ct, rev),
            ct => service.FinalizeFileAsync(group, "bob", file.FileId, new(44, ExpectedRevision: rev), file.WriteLeaseToken, ct)
        ];
        using (await keys.EnterAsync(group))
        {
            using var stopped = new CancellationTokenSource();
            var waiting = changes.Select(change => change(stopped.Token)).ToArray();
            stopped.Cancel();
            foreach (var task in waiting)
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => task.WaitAsync(TimeSpan.FromSeconds(5)));
        }
        // Pause an authorized transfer while reading the body, then revoke access in another scope.
        using var other = _services.CreateScope();
        var info = await service.GetGroupKeyInfoAsync(group, "bob");
        var wire = V5TransportChunkCrypto.Encrypt(new(group, info.VolumeId, file.FileId, 0, 0, 0,
            transport.KeyEpoch, 44), transport.Key, new byte[44]);
        using var stream = new PausedStream(wire);
        var uploading = service.UploadChunkAsync(group, "bob", file.FileId, 0, stream, wire.Length, false, file.WriteLeaseToken);
        await stream.Started.Task.WaitAsync(TimeSpan.FromSeconds(10));
        try
        {
            await other.ServiceProvider.GetRequiredService<GroupService>().RemoveMemberAsync(group, "alice", "bob")
                .WaitAsync(TimeSpan.FromSeconds(10));
        }
        finally { stream.Resume.TrySetResult(); }
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => uploading);

        foreach (var change in changes) await Assert.ThrowsAsync<UnauthorizedAccessException>(() => change(default));
        Assert.Equal(rev, (await service.ListEntriesAsync(group, "alice")).Revision);
        Assert.True((await service.GetTransportKeyAsync(group, "alice")).KeyEpoch > transport.KeyEpoch);
    }

    [Fact]
    public async Task LegacyHeaderAndInterruptedUploadSurviveRotationAndReconnect()
    {
        const string group = "upgrade";
        using var scope = _services.CreateScope();
        var sp = scope.ServiceProvider;
        var groups = sp.GetRequiredService<GroupService>();
        var service = sp.GetRequiredService<V5TransportService>();
        var metadata = sp.GetRequiredService<CistaNAS.Web.Storage.VolumeMetadataStore>();
        await groups.CreateGroupAsync(group, "alice");
        var volume = await _volumes.CreateGroupE2eeAsync(group, "alice", new VolumeHeader.UserWrappedKey(), 4096, transportProtocol: VolumeHeader.V5GroupTransportProtocol);
        await _volumes.LockAsync(volume.Name, "alice");
        var header = await metadata.LoadAsync(volume.Name);
        Assert.NotNull(header);
        header.TransportProtocol = "";
        await metadata.SaveAsync(volume.Name, header);
        await Assert.ThrowsAsync<VolumeException>(() => _volumes.MountE2eeAsync(volume.Name, "alice"));
        await service.MountAsync(group, "alice");
        var old = await service.GetTransportKeyAsync(group, "alice");
        var file = await service.CreateFileAsync(group, "alice", new("file", 44, 1, StagedUpload: true));
        var info = await service.GetGroupKeyInfoAsync(group, "alice");
        var context = new V5TransportChunkContext(group, info.VolumeId, file.FileId, 0, 0, 0, old.KeyEpoch, 44);
        var data = RandomNumberGenerator.GetBytes(44);
        var wire = V5TransportChunkCrypto.Encrypt(context, old.Key, data);
        Task Upload(byte[] body) => service.UploadChunkAsync(group, "alice", file.FileId, 0,
            new MemoryStream(body), wire.Length, false, file.WriteLeaseToken);
        await Assert.ThrowsAsync<InvalidDataException>(() => Upload(wire[..^1]));
        await groups.AddMemberAsync(group, "alice", "bob");
        await Assert.ThrowsAsync<V5EpochChangedException>(() => Upload(wire));
        Assert.Empty((await service.ListEntriesAsync(group, "alice")).Files);
        var fresh = await service.GetTransportKeyAsync(group, "alice");
        await Upload(V5TransportChunkCrypto.Encrypt(context with { GroupKeyEpoch = fresh.KeyEpoch }, fresh.Key, data));
        await service.LockVolumeAsync(group, "alice");
        await service.MountAsync(group, "alice");
        var snapshot = await service.ListEntriesAsync(group, "alice");
        Assert.Empty(snapshot.Files);
        await service.FinalizeFileAsync(group, "alice", file.FileId, new(44, ExpectedRevision: snapshot.Revision), file.WriteLeaseToken);
        var result = await service.DownloadChunkAsync(group, "alice", file.FileId, 0);
        Assert.Equal(data, V5TransportChunkCrypto.Decrypt(result.Envelope, fresh.Key, out _, V5Direction.Download));
    }

    private sealed class PausedStream(byte[] data) : MemoryStream(data)
    {
        public TaskCompletionSource Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource Resume { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            Started.TrySetResult();
            await Resume.Task.WaitAsync(cancellationToken);
            return await base.ReadAsync(buffer, cancellationToken);
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_services is IAsyncDisposable disposable)
            await disposable.DisposeAsync();
    }
}
