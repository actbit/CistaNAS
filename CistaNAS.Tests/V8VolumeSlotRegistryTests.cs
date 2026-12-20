using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Tests;

public sealed class V8VolumeSlotRegistryTests
{
    private static readonly Guid Volume = Guid.Parse("c17249ce-4242-4d01-96ee-1eb0fbc2d8ee");
    private static readonly Guid Slot = Guid.Parse("e7189b3b-31b6-47f0-9f32-038cfacb7fcb");
    private static readonly byte[] Salt = new byte[V8SlotIdentity.SaltSize];
    private static readonly Lazy<byte[]> Key = new(() =>
        V8SlotIdentity.DerivePublicKey("synthetic registry test", Salt, 1, Volume, Slot, "recipient"));
    private static readonly V8SlotAccess Recipient = new(Volume, "recipient", true, false, 3);
    private static readonly V8SlotAccess Owner = new(Volume, "owner", true, true, 3);
    private static readonly V8SlotAccess AnotherMember = new(Volume, "other", true, false, 3);
    // The registry stores a verified approval's bytes. Cryptographic approval verification
    // itself belongs to the future service that creates the registry request.
    private static readonly byte[] Envelope = [5, 17, 23];
    private static string Fingerprint => Convert.ToHexString(SHA256.HashData(Key.Value));

    [Fact]
    public async Task OnlyOwnerCanApproveAndOnlyIntendedMemberCanRead()
    {
        await using var connection = new SqliteConnection("Data Source=:memory:");
        await connection.OpenAsync();
        await using (var db = Open(connection))
        {
            await db.Database.EnsureCreatedAsync();
            var registry = new V8VolumeSlotRegistry(db);
            Assert.Equal(V8SlotRegistration.Created, await Register(registry));
            Assert.Null(await registry.ReadApprovedAsync(Recipient, Slot));
            await Assert.ThrowsAsync<UnauthorizedAccessException>(() =>
                registry.ApproveAsync(Recipient, Slot, Fingerprint, 3, Envelope));
            Assert.False(await registry.ApproveAsync(Owner, Slot, new string('0', 64), 3, Envelope));
            Assert.False(await registry.ApproveAsync(Owner, Slot, Fingerprint, 2, Envelope));
            Assert.True(await registry.ApproveAsync(Owner, Slot, Fingerprint, 3, Envelope));
            Assert.False(await registry.ApproveAsync(Owner, Slot, Fingerprint, 3, [9]));
        }

        await using var anotherContext = Open(connection);
        var reader = new V8VolumeSlotRegistry(anotherContext);
        Assert.Equal(Envelope, await reader.ReadApprovedAsync(Recipient, Slot));
        Assert.Null(await reader.ReadApprovedAsync(AnotherMember, Slot));
        Assert.Null(await reader.ReadApprovedAsync(Owner, Slot));
        Assert.Null(await reader.ReadApprovedAsync(Recipient with { GroupKeyEpoch = 4 }, Slot));
        Assert.Null(await reader.ReadApprovedAsync(Recipient with { VolumeId = Guid.NewGuid() }, Slot));
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() =>
            reader.ReadApprovedAsync(Recipient with { IsCurrentMember = false }, Slot));
    }

    [Fact]
    public async Task DuplicateRegistrationCannotReplaceKeyAndRevocationRemovesEnvelope()
    {
        await using var connection = new SqliteConnection("Data Source=:memory:");
        await connection.OpenAsync();
        await using var db = Open(connection);
        await db.Database.EnsureCreatedAsync();
        var registry = new V8VolumeSlotRegistry(db);

        Assert.Equal(V8SlotRegistration.Created, await Register(registry));
        Assert.Equal(V8SlotRegistration.AlreadyRegistered, await Register(registry));
        Assert.Equal(V8SlotRegistration.Conflict, await registry.RegisterAsync(Recipient, Slot, 1,
            Enumerable.Repeat((byte)1, Salt.Length).ToArray(), Key.Value));
        Assert.Equal(V8SlotRegistration.Conflict, await registry.RegisterAsync(AnotherMember, Slot, 1, Salt, Key.Value));
        Assert.True(await registry.ApproveAsync(Owner, Slot, Fingerprint, 3, Envelope));
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => registry.RevokeAsync(Recipient, Slot));
        Assert.True(await registry.RevokeAsync(Owner, Slot));
        Assert.Null(await registry.ReadApprovedAsync(Recipient, Slot));
        Assert.False(await registry.ApproveAsync(Owner, Slot, Fingerprint, 3, Envelope));
        Assert.Equal(V8SlotRegistration.Conflict, await Register(registry));
        var stored = await db.V8VolumeSlots.AsNoTracking().SingleAsync();
        Assert.Equal(V8VolumeSlotState.Revoked, stored.State);
        Assert.Null(stored.ApprovedEpoch);
        Assert.Null(stored.SignedEnvelope);
        Assert.Equal(Key.Value, stored.PublicKey);
    }

    [Fact]
    public async Task InvalidOrNonMemberRegistrationDoesNotAddRow()
    {
        await using var connection = new SqliteConnection("Data Source=:memory:");
        await connection.OpenAsync();
        await using var db = Open(connection);
        await db.Database.EnsureCreatedAsync();
        var registry = new V8VolumeSlotRegistry(db);
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => registry.RegisterAsync(
            Recipient with { IsCurrentMember = false }, Slot, 1, Salt, Key.Value));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            registry.RegisterAsync(Recipient, Slot, 1, Salt, new byte[Key.Value.Length]));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            registry.RegisterAsync(Recipient, Slot, 2, Salt, Key.Value));
        Assert.Equal(0, await db.V8VolumeSlots.CountAsync());
    }

    [Fact]
    public async Task RejectedEnrollmentCannotBeApprovedOrReadByAThirdMember()
    {
        await using var connection = new SqliteConnection("Data Source=:memory:");
        await connection.OpenAsync();
        await using var db = Open(connection);
        await db.Database.EnsureCreatedAsync();
        var registry = new V8VolumeSlotRegistry(db);
        Assert.Equal(V8SlotRegistration.Created, await Register(registry));
        Assert.Equal(V8VolumeSlotState.Pending, (await registry.ReadStatusAsync(Owner, Slot))?.State);
        Assert.Null(await registry.ReadStatusAsync(AnotherMember, Slot));
        Assert.True(await registry.RejectAsync(Owner, Slot));
        Assert.Equal(V8VolumeSlotState.Rejected, (await registry.ReadStatusAsync(Recipient, Slot))?.State);
        Assert.False(await registry.ApproveAsync(Owner, Slot, Fingerprint, 3, Envelope));
        Assert.Null(await registry.ReadApprovedAsync(Recipient, Slot));
        Assert.Equal(V8SlotRegistration.Conflict, await Register(registry));
    }

    private static AppDbContext Open(SqliteConnection connection)
        => new(new DbContextOptionsBuilder<AppDbContext>().UseSqlite(connection).Options);

    private static Task<V8SlotRegistration> Register(V8VolumeSlotRegistry registry)
        => registry.RegisterAsync(Recipient, Slot, 1, Salt, Key.Value);
}
