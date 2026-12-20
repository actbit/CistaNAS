using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using CistaNAS.Web.Storage;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Tests;

public sealed class V8PairedSnapshotVerifierTests
{
    [Fact]
    public async Task RestoredCanonicalPairVerifiesButMismatchedOrPendingPairIsRejectedReadOnly()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        var ct = timeout.Token;
        var root = Directory.CreateTempSubdirectory("cista-v8-verify-");
        try
        {
            string Source(string name) => Path.Combine(root.FullName, name);
            var scope = new V8FileDekContext(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), 1);
            var expected = new V8ExpectedSnapshot(scope.DeploymentId, scope.VolumeId, 1, 1);
            const string owner = "synthetic-test-owner";
            var groupKey = RandomNumberGenerator.GetBytes(32);
            var fileKey = RandomNumberGenerator.GetBytes(32);
            V8FileDekRecord dek;
            try { dek = V8FileDekRecords.Wrap(fileKey, groupKey, scope); }
            finally
            {
                CryptographicOperations.ZeroMemory(fileKey);
                CryptographicOperations.ZeroMemory(groupKey);
            }

            await using var live = Open(Source("live.sqlite"));
            await live.Database.MigrateAsync(ct);
            var wrap = new V8OwnerPasswordWrap("password", new("argon2id", 600_000, 65_536, 4, 4, new byte[16]),
                new("aes-256-gcm", new byte[12], new byte[32], new byte[16]));
            Assert.Equal(V8BootstrapResult.Created,
                await new V8VolumeBootstrap(live).CreateAsync(scope.DeploymentId, owner, scope.VolumeId, wrap, ct));
            var source = new LocalStorageProvider(Source("objects"), enableImmutableCreate: true);
            var restored = new LocalStorageProvider(Source("restored"), enableImmutableCreate: true);
            var corrupt = new LocalStorageProvider(Source("corrupt"), enableImmutableCreate: true);
            var staging = new V8EncryptedObjectStaging(new V8FileDescriptorStore(live), source);

            byte[] body1 = RandomNumberGenerator.GetBytes(155);
            byte[] body2 = RandomNumberGenerator.GetBytes(300);
            var save1 = Guid.NewGuid();
            var save2 = Guid.NewGuid();
            var chunk1 = new V8EncryptedChunk(body1, body1.Length, SHA256.HashData(body1));
            var chunk2 = new V8EncryptedChunk(body2, body2.Length, SHA256.HashData(body2));
            Assert.Equal(V8DescriptorWriteResult.Written, (await staging.StageAndPublishAsync(scope, owner, save1,
                0, [14, 12], dek, [chunk1], ct)).Status);
            Backup(Source("live.sqlite"), Source("g1.sqlite"));
            string object1 = new V8StagedObjectManifest(save1, []).Key(scope, 0);
            await using (var verifiedCopy = new MemoryStream())
            {
                Assert.True(await source.CopyToAsync(object1, verifiedCopy, ct));
                verifiedCopy.Position = 0;
                Assert.True(await restored.TryCreateImmutableAsync(object1, verifiedCopy, ct));
            }
            var wrongBytes = body1.Select(x => (byte)(x ^ 1)).ToArray();
            await using (var wrongCopy = new MemoryStream(wrongBytes))
                Assert.True(await corrupt.TryCreateImmutableAsync(object1, wrongCopy, ct));
            Assert.Equal(V8DescriptorWriteResult.Written, (await staging.StageAndPublishAsync(scope, owner, save2,
                1, [5, 7], dek, [chunk2], ct)).Status);
            Backup(Source("live.sqlite"), Source("g2.sqlite"));

            await using var g1 = Open(Source("g1.sqlite"), readOnly: true);
            var report = await V8PairedSnapshotVerifier.VerifyAsync(g1, restored, expected, ct);
            Assert.Equal(new V8PairedSnapshotReport(1, 1, 1, 1, body1.Length), report);
            await Assert.ThrowsAsync<InvalidDataException>(() => V8PairedSnapshotVerifier.VerifyAsync(
                g1, restored, expected with { DeploymentId = Guid.NewGuid() }, ct));
            await Assert.ThrowsAsync<InvalidDataException>(() =>
                V8PairedSnapshotVerifier.VerifyAsync(g1, corrupt, expected, ct));

            await using var g2 = Open(Source("g2.sqlite"), readOnly: true);
            await Assert.ThrowsAsync<InvalidDataException>(() =>
                V8PairedSnapshotVerifier.VerifyAsync(g2, restored, expected with { CatalogRevision = 2 }, ct));
            string object2 = new V8StagedObjectManifest(save2, []).Key(scope, 0);
            Assert.False(await restored.ExistsAsync(object2, ct));
            Assert.True(await source.ExistsAsync(object1, ct));
            Assert.True(await source.ExistsAsync(object2, ct));

            Backup(Source("g1.sqlite"), Source("pending.sqlite"));
            await using (var corruptDb = Open(Source("pending.sqlite")))
                await corruptDb.Set<V8SaveOperationReceipt>().ExecuteUpdateAsync(r => r.SetProperty(
                    receipt => receipt.CompletedGeneration, (long?)null), ct);
            await using var pending = Open(Source("pending.sqlite"), readOnly: true);
            var pendingError = await Assert.ThrowsAsync<InvalidDataException>(() =>
                V8PairedSnapshotVerifier.VerifyAsync(pending, restored, expected, ct));
            Assert.Contains("pending", pendingError.Message, StringComparison.Ordinal);

            Backup(Source("g1.sqlite"), Source("tampered.sqlite"));
            await using (var corruptDb = Open(Source("tampered.sqlite")))
                await corruptDb.Set<V8SaveOperationReceipt>().ExecuteUpdateAsync(r => r.SetProperty(
                    receipt => receipt.IntentSha256, new byte[32]), ct);
            await using var tampered = Open(Source("tampered.sqlite"), readOnly: true);
            var digestError = await Assert.ThrowsAsync<InvalidDataException>(() =>
                V8PairedSnapshotVerifier.VerifyAsync(tampered, restored, expected, ct));
            Assert.Contains("intent", digestError.Message, StringComparison.Ordinal);
            Assert.DoesNotContain(object1, digestError.ToString(), StringComparison.Ordinal);
            Assert.Equal(report, await V8PairedSnapshotVerifier.VerifyAsync(g1, restored, expected, ct));
        }
        finally { root.Delete(recursive: true); }
    }

    private static AppDbContext Open(string path, bool readOnly = false) => new(new DbContextOptionsBuilder<AppDbContext>()
        .UseSqlite(new SqliteConnectionStringBuilder { DataSource = path, Pooling = false,
            Mode = readOnly ? SqliteOpenMode.ReadOnly : SqliteOpenMode.ReadWriteCreate }.ConnectionString,
            b => b.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite")).Options);

    private static void Backup(string source, string destination)
    {
        using var from = new SqliteConnection(new SqliteConnectionStringBuilder
            { DataSource = source, Pooling = false, Mode = SqliteOpenMode.ReadOnly }.ConnectionString);
        using var to = new SqliteConnection(new SqliteConnectionStringBuilder
            { DataSource = destination, Pooling = false }.ConnectionString);
        from.Open();
        to.Open();
        from.BackupDatabase(to);
    }
}
