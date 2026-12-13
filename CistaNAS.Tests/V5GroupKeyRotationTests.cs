using CistaNAS.Shared.Crypto.V5;
using CistaNAS.Web.Storage;
using CistaNAS.Web.Configuration;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Options;
using System.Security.Cryptography;
using CistaNAS.Web.Crypto.V5;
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
        Assert.Equal(1, loaded.Messages);
        Assert.Equal(4096, loaded.Bytes);
        var context = new V5TransportChunkContext("team", "volume", "file", 0, 0, 0, loaded.Epoch, 32);
        var old = V5TransportChunkCrypto.Encrypt(context, loaded.Key, new byte[32]);
        Assert.True(await restored.RotateIfInitializedAsync("team"));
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
