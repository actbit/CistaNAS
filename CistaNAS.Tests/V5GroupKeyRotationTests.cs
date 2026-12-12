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
