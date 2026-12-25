using CistaNAS.Web.Identity;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Tests;

public sealed class V8NamespaceStorageModelTests
{
    [Fact]
    public async Task RootTokenCollisionRollsBackNewNodeDescriptorAndReceiptTogether()
    {
        await using var connection = new SqliteConnection("Data Source=:memory:;Foreign Keys=True");
        await connection.OpenAsync();
        var options = CreateOptions(connection);
        Guid deployment = Guid.NewGuid(), volume = Guid.NewGuid(), file = Guid.NewGuid(), save = Guid.NewGuid();
        var occupied = Node(deployment, volume, 1);
        await using (var setup = new AppDbContext(options))
        {
            await setup.Database.MigrateAsync();
            setup.Add(Authority(deployment, volume));
            setup.Add(occupied);
            await setup.SaveChangesAsync();
        }

        await using (var collision = new AppDbContext(options))
        {
            await using var tx = await collision.Database.BeginTransactionAsync();
            collision.Add(Descriptor(deployment, volume, file));
            collision.Add(Receipt(deployment, volume, file, save));
            await collision.SaveChangesAsync();
            var collidingName = Node(deployment, volume, 1, file);
            collision.Add(collidingName);
            await Assert.ThrowsAsync<DbUpdateException>(() => collision.SaveChangesAsync());
            await tx.RollbackAsync();
        }

        await using (var inspect = new AppDbContext(options))
        {
            Assert.Single(await inspect.Set<V8NamespaceNodeRecord>().ToListAsync());
            Assert.Empty(await inspect.Set<V8FileDescriptorRecord>().ToListAsync());
            Assert.Empty(await inspect.Set<V8SaveOperationReceipt>().ToListAsync());
        }

        await using (var write = new AppDbContext(options))
        {
            await using var tx = await write.Database.BeginTransactionAsync();
            write.Add(Descriptor(deployment, volume, file));
            write.Add(Receipt(deployment, volume, file, save));
            write.Add(Node(deployment, volume, 2, file));
            await write.SaveChangesAsync();
            await tx.CommitAsync();
        }

        await using var read = new AppDbContext(options);
        var committed = await read.Set<V8NamespaceNodeRecord>().Include(node => node.File)
            .SingleAsync(node => node.FileId == file);
        Assert.Equal(1L, committed.File?.Generation);
        Assert.Equal(1L, (await read.Set<V8SaveOperationReceipt>().SingleAsync()).CompletedGeneration);
        Assert.Equal(new byte[] { 2, 62, 63, 64 }, committed.EncryptedName);
    }

    [Fact]
    public async Task RenameCompareAndSwapPreservesStableLinkAndRejectsCrossVolumeParent()
    {
        await using var connection = new SqliteConnection("Data Source=:memory:;Foreign Keys=True");
        await connection.OpenAsync();
        var options = CreateOptions(connection);
        Guid deployment = Guid.NewGuid(), volume = Guid.NewGuid(), another = Guid.NewGuid(), file = Guid.NewGuid();
        var oldParent = Node(deployment, volume, 1);
        var newParent = Node(deployment, volume, 2);
        var remoteParent = Node(deployment, another, 1);
        var target = Node(deployment, volume, 3, file);
        target.ParentNodeId = target.ParentCollisionKey = oldParent.NodeId;

        await using (var setup = new AppDbContext(options))
        {
            await setup.Database.MigrateAsync();
            setup.AddRange(Authority(deployment, volume), Authority(deployment, another));
            setup.Add(Descriptor(deployment, volume, file));
            setup.AddRange(oldParent, newParent, remoteParent, target);
            await setup.SaveChangesAsync();
        }

        // Exercise storage shape with an authenticated-input stand-in. This
        // direct DB mutation is not an authorization or normal product rename path.
        await using (var move = new AppDbContext(options))
        {
            await using var tx = await move.Database.BeginTransactionAsync();
            var selected = move.Set<V8NamespaceNodeRecord>().Where(n => n.DeploymentId == deployment
                && n.VolumeId == volume && n.NodeId == target.NodeId && n.NodeRevision == 1);
            byte[] newOpaque = [4, 66, 67, 68];
            byte[] newSignature = [74, 75, 76];
            Assert.Equal(1, await selected.ExecuteUpdateAsync(update => update
                .SetProperty(n => n.ParentNodeId, (Guid?)newParent.NodeId)
                .SetProperty(n => n.ParentCollisionKey, newParent.NodeId)
                .SetProperty(n => n.NameLookupToken, Token(4))
                .SetProperty(n => n.EncryptedName, newOpaque)
                .SetProperty(n => n.OwnerNameSignature, newSignature)
                .SetProperty(n => n.NodeRevision, 2L)));
            Assert.Equal(0, await selected.ExecuteUpdateAsync(update => update.SetProperty(n => n.NodeRevision, 3L)));
            await tx.CommitAsync();
        }

        await using (var invalid = new AppDbContext(options))
        {
            var moved = await invalid.Set<V8NamespaceNodeRecord>().SingleAsync(n => n.NodeId == target.NodeId);
            moved.ParentNodeId = moved.ParentCollisionKey = remoteParent.NodeId;
            await Assert.ThrowsAsync<DbUpdateException>(() => invalid.SaveChangesAsync());
        }

        await using var read = new AppDbContext(options);
        var confirmed = await read.Set<V8NamespaceNodeRecord>().Include(n => n.File)
            .SingleAsync(n => n.NodeId == target.NodeId);
        Assert.Equal(file, confirmed.FileId);
        Assert.Equal(newParent.NodeId, confirmed.ParentNodeId);
        Assert.Equal(2L, confirmed.NodeRevision);
        Assert.Equal(1L, confirmed.File?.Generation);
        Assert.Equal(new byte[] { 4, 66, 67, 68 }, confirmed.EncryptedName);
        Assert.Equal(new byte[] { 74, 75, 76 }, confirmed.OwnerNameSignature);
    }

    private static DbContextOptions<AppDbContext> CreateOptions(SqliteConnection sql)
        => new DbContextOptionsBuilder<AppDbContext>().UseSqlite(sql,
            b => b.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite")).Options;

    private static V8VolumeAuthorityRecord Authority(Guid deployment, Guid volume)
        => new() { DeploymentId = deployment, VolumeId = volume, OwnerId = "synthetic-owner", KeyEpoch = 1 };

    private static string Token(byte marker) => Convert.ToHexString(Enumerable.Repeat(marker, 32).ToArray());

    private static V8NamespaceNodeRecord Node(Guid deployment, Guid volume, byte marker, Guid? file = null)
        => new()
        {
            DeploymentId = deployment, VolumeId = volume, NodeId = Guid.NewGuid(), FileId = file,
            KeyEpoch = 1, NodeRevision = 1, NameLookupToken = Token(marker),
            EncryptedName = [marker, 62, 63, 64], OwnerNameSignature = [71, 72, 73]
        };

    private static V8FileDescriptorRecord Descriptor(Guid deployment, Guid volume, Guid file)
        => new()
        {
            DeploymentId = deployment, VolumeId = volume, FileId = file, KeyEpoch = 1, Generation = 1,
            DekFormat = "synthetic-wire", EncodedDek = [1], EncryptedMetadata = [2], ObjectManifest = [3]
        };

    private static V8SaveOperationReceipt Receipt(Guid deployment, Guid volume, Guid file, Guid save)
        => new()
        {
            DeploymentId = deployment, VolumeId = volume, FileId = file, SaveId = save, OwnerId = "synthetic-owner",
            KeyEpoch = 1, ExpectedGeneration = 0, CompletedGeneration = 1, IntentSha256 = new byte[32]
        };
}
