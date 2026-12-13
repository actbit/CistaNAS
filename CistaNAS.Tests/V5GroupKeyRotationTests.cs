using CistaNAS.Shared.Crypto.V5;
using CistaNAS.Web.Storage;
using CistaNAS.Web.Configuration;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Options;
using System.Security.Cryptography;
using CistaNAS.Web.Crypto.V5;
using CistaNAS.Web.Crypto.V7;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services;
using Microsoft.Extensions.DependencyInjection;

namespace CistaNAS.Tests;

public sealed class V5GroupKeyRotationTests : IAsyncDisposable
{
    private readonly IServiceProvider _services;
    private readonly string _dataRoot;

    public V5GroupKeyRotationTests()
    {
        (_services, _dataRoot) = TestHelper.BuildTestServices();
    }

    [Fact]
    public async Task AddingAndRemovingMembersRotatesAnInitializedTransportKey()
    {
        using var scope = _services.CreateAsyncScope();
        var groups = scope.ServiceProvider.GetRequiredService<GroupService>();
        var keys = scope.ServiceProvider.GetRequiredService<V5GroupTransportKeyStore>();

        await groups.CreateGroupAsync("v5-team", "alice");
        using V5GroupTransportKey first = await keys.EnsureAsync("v5-team");
        byte[] firstKey = first.Key.ToArray();

        try
        {
            await groups.AddMemberAsync("v5-team", "alice", "bob");
            using V5GroupTransportKey? second = await keys.LoadAsync("v5-team");
            Assert.NotNull(second);
            Assert.Equal(2, second!.Epoch);
            Assert.False(firstKey.AsSpan().SequenceEqual(second.Key));

            await groups.RemoveMemberAsync("v5-team", "alice", "bob");
            using V5GroupTransportKey? third = await keys.LoadAsync("v5-team");
            Assert.NotNull(third);
            Assert.Equal(3, third!.Epoch);
            Assert.False(second.Key.AsSpan().SequenceEqual(third.Key));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(firstKey);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task V7KeyDistributionWaitsForMembershipRemovalToCommit(bool removeFromAll)
    {
        await using var scope = _services.CreateAsyncScope();
        var groups = scope.ServiceProvider.GetRequiredService<GroupService>();
        var keys = scope.ServiceProvider.GetRequiredService<V7GroupTransportKeyStore>();
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        string[] names = removeFromAll ? ["team-b", "team-a"] : ["team-a"];
        foreach (string name in names)
        {
            await groups.CreateGroupAsync(name, "alice");
            await groups.AddMemberAsync(name, "alice", "bob");
            using var initial = await keys.EnsureAsync(name);
            Assert.Equal(1, initial.Epoch);
        }

        // Local storage attempts the lock synchronously before waiting on contention.
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var readers = new List<Task<IDisposable>>();
        bool enteredBeforeCommit = false;
        db.SavingChanges += (_, _) =>
        {
            foreach (string name in names)
            {
                var reader = keys.EnterAsync(name, timeout.Token);
                enteredBeforeCommit |= reader.IsCompletedSuccessfully;
                readers.Add(reader);
            }
        };
        if (removeFromAll)
            await groups.RemoveUserFromAllGroupsAsync("bob");
        else
            await groups.RemoveMemberAsync(names[0], "alice", "bob");

        foreach (var reader in readers)
            (await reader).Dispose();
        Assert.Equal(names.Length, readers.Count);
        Assert.False(enteredBeforeCommit);
        foreach (string name in names)
        {
            Assert.False(await groups.IsMemberAsync(name, "bob"));
            using var current = await keys.LoadAsync(name);
            Assert.Equal(2, current?.Epoch);
        }
    }

    [Fact]
    public async Task KeyReadFailureLeavesMembershipUnchanged()
    {
        using var scope = _services.CreateScope();
        var groups = scope.ServiceProvider.GetRequiredService<GroupService>();
        var keys = scope.ServiceProvider.GetRequiredService<V5GroupTransportKeyStore>();
        await groups.CreateGroupAsync("rotation", "alice");
        await groups.AddMemberAsync("rotation", "alice", "bob");
        using var key = await keys.EnsureAsync("rotation");
        string record = Directory.GetFiles(Path.Combine(_dataRoot, "v5", "groups"), "*.json").Single();
        await File.WriteAllTextAsync(record, "{}");
        await Assert.ThrowsAsync<InvalidDataException>(() => groups.RemoveMemberAsync("rotation", "alice", "bob"));
        using var check = _services.CreateScope();
        Assert.True(await check.ServiceProvider.GetRequiredService<GroupService>().IsMemberAsync("rotation", "bob"));
    }

    [Fact]
    public async Task BackupRestoresProtectedCountersAndRotationRejectsOldWire()
    {
        string data = Path.Combine(_dataRoot, "store");
        string backup = Path.Combine(_dataRoot, "backup");
        V5GroupTransportKeyStore Store(string path, string ring) => new(new LocalStorageProvider(path),
            DataProtectionProvider.Create(Directory.CreateDirectory(ring)), Options.Create(new CistaNasOptions()));
        var original = Store(data, Path.Combine(data, "ring"));
        using var first = await original.EnsureAsync("team");
        using (await original.EnterAsync("team"))
        using (await original.ReserveLockedAsync("team", 4096, default)) { }
        foreach (var file in Directory.EnumerateFiles(data, "*", SearchOption.AllDirectories))
        {
            string destination = Path.Combine(backup, Path.GetRelativePath(data, file));
            Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
            File.Copy(file, destination);
        }

        var wrongRing = Store(backup, Path.Combine(_dataRoot, "other-ring"));
        await Assert.ThrowsAsync<CryptographicException>(() => wrongRing.LoadAsync("team"));
        var restored = Store(backup, Path.Combine(backup, "ring"));
        using var loaded = await restored.LoadAsync("team");
        Assert.NotNull(loaded);
        Assert.Equal(first.Key, loaded.Key);
        Assert.Equal(16, loaded.Messages);
        Assert.Equal(1024 * 1024, loaded.Bytes);
        var context = new V5TransportChunkContext("team", "volume", "file", 0, 0, 0, loaded.Epoch, 32);
        var old = V5TransportChunkCrypto.Encrypt(context, loaded.Key, new byte[32]);
        Guid restoreId = Guid.NewGuid();
        await Assert.ThrowsAsync<InvalidOperationException>(() => restored.RequireRestoreCompleteAsync(restoreId.ToString()));
        await restored.RotateRestoredKeysAsync(restoreId, Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance);
        await restored.RequireRestoreCompleteAsync(restoreId.ToString());
        await Assert.ThrowsAsync<InvalidOperationException>(() => restored.RequireRestoreCompleteAsync(Guid.NewGuid().ToString()));
        using var fresh = await restored.EnsureAsync("team");
        Assert.Throws<CryptographicException>(() => V5TransportChunkCrypto.Decrypt(old, fresh.Key, out _));
        Assert.Equal(0, fresh.Messages);
        Assert.Equal(loaded.Epoch + 1, fresh.Epoch);
    }

    [Fact]
    public void LifetimeLimitsReserveHeadroomAndRejectClockRollback()
    {
        var now = DateTimeOffset.UtcNow;
        using var normal = new V5GroupTransportKey("team", 1, new byte[32]) { Created = now.ToUnixTimeSeconds() };
        using var count = new V5GroupTransportKey("team", 1, new byte[32]) { Messages = V5Constants.MaxMessagesPerEpoch - 1 };
        using var bytes = new V5GroupTransportKey("team", 1, new byte[32]) { Bytes = V5Constants.MaxBytesPerEpoch - V5Constants.MaxEnvelopeLength };
        Assert.True(V5GroupTransportKeyStore.CanReserve(normal, now));
        Assert.False(V5GroupTransportKeyStore.CanReserve(normal, now + V5Constants.MaxKeyAge));
        Assert.False(V5GroupTransportKeyStore.CanReserve(normal, now.AddSeconds(-1)));
        Assert.False(V5GroupTransportKeyStore.CanReserve(count, now));
        Assert.False(V5GroupTransportKeyStore.CanReserve(bytes, now));
    }

    [Fact]
    public async Task TwoStoresReserveDisjointCreditsAndCrashDiscardsUnusedCapacity()
    {
        var ring = DataProtectionProvider.Create(Directory.CreateDirectory(Path.Combine(_dataRoot, "shared-ring")));
        V5GroupTransportKeyStore Server() => new(new LocalStorageProvider(_dataRoot), ring, Options.Create(new CistaNasOptions()));
        var first = Server();
        var second = Server();
        async Task Transfer(V5GroupTransportKeyStore store)
        {
            using var guard = await store.EnterAsync("cluster");
            using var key = await store.ReserveLockedAsync("cluster", 1024, default);
        }
        await Task.WhenAll(Transfer(first), Transfer(second));
        using var debit = await first.LoadAsync("cluster");
        Assert.Equal(32, debit!.Messages);
        for (int i = 0; i < 15; i++) await Transfer(first);
        using var after = await second.LoadAsync("cluster");
        Assert.Equal(debit.Messages, after!.Messages);
        await Transfer(Server());
        using var restarted = await first.LoadAsync("cluster");
        Assert.Equal(48, restarted!.Messages);
        await Task.WhenAll(first.RotateIfInitializedAsync("cluster"), second.RotateIfInitializedAsync("cluster"));
        await Transfer(first);
        using var rotated = await second.LoadAsync("cluster");
        Assert.Equal(3, rotated!.Epoch);
        Assert.Equal(16, rotated.Messages);
    }

    [Fact]
    public async Task FailedRestoreBlocksStartupEvenWithoutConfiguredId()
    {
        var store = _services.GetRequiredService<V5GroupTransportKeyStore>();
        using var key = await store.EnsureAsync("broken");
        string record = Directory.GetFiles(Path.Combine(_dataRoot, "v5", "groups"), "*.json").Single();
        await File.WriteAllTextAsync(record, "{}");
        var id = Guid.NewGuid();
        await Assert.ThrowsAsync<InvalidDataException>(() =>
            store.RotateRestoredKeysAsync(id, Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance));
        await Assert.ThrowsAsync<InvalidOperationException>(() => store.RequireRestoreCompleteAsync(null));
        await Assert.ThrowsAsync<InvalidOperationException>(() => store.RequireRestoreCompleteAsync(id.ToString()));
    }

    [Fact]
    public async Task BusyTransfersLeaveRoomForOtherUsersAndReleaseOnCancellation()
    {
        var admission = new V5TransferAdmission(Options.Create(new CistaNasOptions
            { V5 = new() { TransferWaitSeconds = 1, TransferTimeoutSeconds = 1 } }));
        using var slow = await admission.EnterAsync("slow", default);
        Assert.NotNull(slow);
        Assert.Null(await admission.EnterAsync("slow", default));
        using var other = await admission.EnterAsync("other", default);
        Assert.NotNull(other);
        using var stop = new CancellationTokenSource();
        var waiting = admission.EnterAsync("third", stop.Token);
        stop.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => waiting);
        Assert.Null(await admission.EnterAsync("third", default));
        slow.Dispose();
        using var resumed = await admission.EnterAsync("third", default);
        Assert.NotNull(resumed);
    }

    [Fact]
    public async Task ByteCapRotatesOnceAcrossSimultaneousConsumers()
    {
        var ring = DataProtectionProvider.Create(Directory.CreateDirectory(Path.Combine(_dataRoot, "ring")));
        V5GroupTransportKeyStore Node() => new(new LocalStorageProvider(_dataRoot), ring, Options.Create(new CistaNasOptions()));
        var one = Node();
        var two = Node();
        async Task<int> Reserve(V5GroupTransportKeyStore store)
        {
            using var guard = await store.EnterAsync("cap");
            using var key = await store.ReserveLockedAsync("cap", V5Constants.MaxEnvelopeLength, default);
            return key.Epoch;
        }
        // One fresh node per batch simulates a restart that loses its remaining credit.
        for (int i = 0; i < V5Constants.MaxBytesPerEpoch / (16L * V5Constants.MaxEnvelopeLength); i++) Assert.Equal(1, await Reserve(Node()));
        var epochs = await Task.WhenAll(Reserve(one), Reserve(two));
        Assert.All(epochs, e => Assert.Equal(2, e));
    }

    public async ValueTask DisposeAsync()
    {
        if (_services is IAsyncDisposable asyncDisposable)
            await asyncDisposable.DisposeAsync();
        else if (_services is IDisposable disposable)
            disposable.Dispose();

        try
        {
            if (Directory.Exists(_dataRoot))
                Directory.Delete(_dataRoot, recursive: true);
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }
}
