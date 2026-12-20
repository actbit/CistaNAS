using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Tests;

public sealed class V8EncryptedObjectStagingTests
{
    [Fact]
    public async Task TwoChunksSurviveRestartAndSecondStageFailureDoesNotReplaceOldReferences()
    {
        const string owner = "test-owner";
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var ct = timeout.Token;
        var dir = Directory.CreateTempSubdirectory("cista-v8-stage-");
        try
        {
            string path = Path.Combine(dir.FullName, "catalog.db");
            string objects = Path.Combine(dir.FullName, "objects");
            var options = new DbContextOptionsBuilder<AppDbContext>().UseSqlite(
                $"Data Source={path};Pooling=False", b => b.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite")).Options;
            var scope = new V8FileDekContext(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), 1);
            byte[] group = RandomNumberGenerator.GetBytes(32);
            byte[] key = RandomNumberGenerator.GetBytes(32);
            byte[] updatedKey = RandomNumberGenerator.GetBytes(32);
            var plain = new[] { RandomNumberGenerator.GetBytes(64 * 1024 + 3), RandomNumberGenerator.GetBytes(33 * 1024 + 7) };
            var updatedPlain = new[] { RandomNumberGenerator.GetBytes(61 * 1024 + 11), RandomNumberGenerator.GetBytes(30 * 1024 + 17) };
            var metadata = Encrypt("synthetic encrypted metadata"u8.ToArray(), key);
            var updatedMetadata = Encrypt("synthetic updated encrypted metadata"u8.ToArray(), updatedKey);
            var chunks = plain.Select(x => Chunk(x, key)).ToArray();
            var updated = updatedPlain.Select(x => Chunk(x, updatedKey)).ToArray();
            var dek = V8FileDekRecords.Wrap(key, group, scope);
            var updatedDek = V8FileDekRecords.Wrap(updatedKey, group, scope);
            V8StagedObjectManifest previousManifest;
            try
            {
                await using (var db = new AppDbContext(options))
                {
                    await db.Database.MigrateAsync(ct);
                    var wrap = new V8OwnerPasswordWrap("password", new("argon2id", 600_000, 65_536, 4, 4, new byte[16]),
                        new("aes-256-gcm", new byte[12], new byte[32], new byte[16]));
                    Assert.Equal(V8BootstrapResult.Created,
                        await new V8VolumeBootstrap(db).CreateAsync(scope.DeploymentId, owner, scope.VolumeId, wrap, ct));
                    var local = new LocalStorageProvider(objects, enableImmutableCreate: true);
                    var descriptors = new V8FileDescriptorStore(db);
                    var service = new V8EncryptedObjectStaging(descriptors, local);

                    Assert.Equal(V8DescriptorWriteResult.Denied,
                        (await service.StageAndPublishAsync(scope, "not-owner", Guid.NewGuid(), 0, metadata, dek, chunks, ct)).Status);
                    var malformed = chunks.ToArray();
                    malformed[1] = malformed[1] with { Sha256 = new byte[32] };
                    Assert.Equal(V8DescriptorWriteResult.Invalid,
                        (await service.StageAndPublishAsync(scope, owner, Guid.NewGuid(), 0, metadata, dek, malformed, ct)).Status);
                    Assert.Empty(await local.ListAsync(null, ct));

                    Assert.Equal(V8DescriptorWriteResult.Written,
                        (await service.StageAndPublishAsync(scope, owner, Guid.NewGuid(), 0, metadata, dek, chunks, ct)).Status);
                    Assert.Null(await service.ReadOwnAsync(scope, owner, 2, ct));
                    Assert.Null(await service.ReadOwnAsync(scope with { KeyEpoch = 2 }, owner, 1, ct));
                    Assert.Null(await service.ReadOwnAsync(scope with { DeploymentId = Guid.NewGuid() }, owner, 1, ct));
                    Assert.Null(await descriptors.ReadMetadataOnlyOwnAsync(scope, owner, ct));
                    var first = (await service.ReadOwnAsync(scope, owner, 1, ct))!;
                    previousManifest = first.Descriptor.Manifest!;
                    Assert.Equal(1, first.Descriptor.Generation);
                    Assert.Equal(2, (await local.ListAsync(null, ct)).Count);
                    Verify(first, group, scope, plain, chunks, metadata);

                    var faults = new StageFault(local, 1);
                    await Assert.ThrowsAsync<IOException>(() => new V8EncryptedObjectStaging(descriptors, faults)
                        .StageAndPublishAsync(scope, owner, Guid.NewGuid(), 1, updatedMetadata, updatedDek, updated, ct));
                    Assert.Equal(2, faults.Attempts); // A real first immutable object, then an injected second write failure.
                    Assert.Equal(3, (await local.ListAsync(null, ct)).Count);
                    var corrupt = new StageFault(local, 2);
                    await Assert.ThrowsAsync<IOException>(() => new V8EncryptedObjectStaging(descriptors, corrupt)
                        .StageAndPublishAsync(scope, owner, Guid.NewGuid(), 1, updatedMetadata, updatedDek, updated, ct));
                    Assert.Equal(2, corrupt.Attempts); // Both immutable writes succeed, but second readback is missing.
                    var changedBytes = new StageFault(local, 3);
                    await Assert.ThrowsAsync<IOException>(() => new V8EncryptedObjectStaging(descriptors, changedBytes)
                        .StageAndPublishAsync(scope, owner, Guid.NewGuid(), 1, updatedMetadata, updatedDek, updated, ct));
                    Assert.Equal(2, changedBytes.Attempts); // The size is correct, but the digest differs.

                    // Force the catalog revision CAS to fail after successful stage readback.
                    // Descriptor SQL must roll back with its manifest, not just report failure.
                    var dbFault = new StageFault(local, 4, async () =>
                    {
                        await db.V8VolumeAuthorities.ExecuteUpdateAsync(
                            u => u.SetProperty(v => v.CatalogRevision, long.MaxValue), ct);
                    });
                    Assert.Equal(V8DescriptorWriteResult.Conflict,
                        (await new V8EncryptedObjectStaging(descriptors, dbFault)
                            .StageAndPublishAsync(scope, owner, Guid.NewGuid(), 1, updatedMetadata, updatedDek, updated, ct)).Status);
                    var afterRollback = (await service.ReadOwnAsync(scope, owner, 1, ct))!;
                    Assert.Equal(1, afterRollback.Descriptor.Generation);
                    Assert.Equal(previousManifest.SaveId, afterRollback.Descriptor.Manifest!.SaveId);
                    Verify(afterRollback, group, scope, plain, chunks, metadata);
                    // Reset only the disposable fixture's intentionally injected revision limit.
                    await db.V8VolumeAuthorities.ExecuteUpdateAsync(u => u.SetProperty(v => v.CatalogRevision, 1L), ct);

                    Assert.Equal(V8DescriptorWriteResult.Conflict,
                        await descriptors.WriteOwnAsync(scope, owner, 1, updatedMetadata, updatedDek, ct));
                    Assert.Equal(1L, (await db.V8VolumeAuthorities.AsNoTracking().SingleAsync(ct)).CatalogRevision);
                }

                // New EF context and local provider; no process memory or staged hints are reused.
                await using var reopened = new AppDbContext(options);
                var storage = new LocalStorageProvider(objects, enableImmutableCreate: true);
                var recovered = new V8EncryptedObjectStaging(new V8FileDescriptorStore(reopened), storage);
                Assert.Null(await recovered.ReadOwnAsync(scope, "not-owner", 1, ct));
                var intact = (await recovered.ReadOwnAsync(scope, owner, 1, ct))!;
                Assert.Equal(previousManifest.SaveId, intact.Descriptor.Manifest!.SaveId);
                Assert.Equal(1, intact.Descriptor.Generation);
                Verify(intact, group, scope, plain, chunks, metadata);

                Assert.Equal(V8DescriptorWriteResult.Written,
                    (await recovered.StageAndPublishAsync(scope, owner, Guid.NewGuid(), 1, updatedMetadata, updatedDek, updated, ct)).Status);
                Assert.Null(await recovered.ReadOwnAsync(scope, owner, 1, ct));
                var complete = (await recovered.ReadOwnAsync(scope, owner, 2, ct))!;
                Assert.NotEqual(previousManifest.SaveId, complete.Descriptor.Manifest!.SaveId);
                Assert.Equal(2, complete.Descriptor.Generation);
                Verify(complete, group, scope, updatedPlain, updated, updatedMetadata);
                Assert.Equal(2L, (await reopened.V8VolumeAuthorities.AsNoTracking().SingleAsync(ct)).CatalogRevision);
                foreach (var reference in previousManifest.Chunks)
                    Assert.True(await storage.ExistsAsync(previousManifest.Key(scope, reference.Ordinal), ct));

                var files = reopened.Set<V8FileDescriptorRecord>();
                byte[] oldManifest = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(previousManifest);
                byte[] latestManifest = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(complete.Descriptor.Manifest);
                await files.ExecuteUpdateAsync(u => u.SetProperty(f => f.ObjectManifest, oldManifest), ct);
                Assert.Null(await recovered.ReadOwnAsync(scope, owner, 2, ct)); // Don't mix generation-2 metadata with old refs.
                await files.ExecuteUpdateAsync(u => u.SetProperty(f => f.ObjectManifest, latestManifest), ct);
                Verify((await recovered.ReadOwnAsync(scope, owner, 2, ct))!, group, scope, updatedPlain, updated, updatedMetadata);

                await reopened.V8VolumeAuthorities.ExecuteUpdateAsync(u =>
                    u.SetProperty(v => v.ProtocolVersion, (int?)null), ct);
                Assert.Null(await recovered.ReadOwnAsync(scope, owner, 2, ct));
                await reopened.V8VolumeAuthorities.ExecuteUpdateAsync(u =>
                    u.SetProperty(v => v.ProtocolVersion, 8), ct);

                var corruptRead = new V8EncryptedObjectStaging(new V8FileDescriptorStore(reopened), new StageFault(storage, 6));
                await Assert.ThrowsAsync<IOException>(() => corruptRead.ReadOwnAsync(scope, owner, 2, ct));
                var authority = new V8VolumeAuthorityStore(reopened);
                Assert.True(await authority.AdvanceEpochAsync(scope.DeploymentId, scope.VolumeId, owner, 1, ct));
                Assert.Null(await recovered.ReadOwnAsync(scope, owner, 2, ct));
                Assert.Null(await recovered.ReadOwnAsync(scope with { KeyEpoch = 2 }, owner, 2, ct));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
                CryptographicOperations.ZeroMemory(updatedKey);
                CryptographicOperations.ZeroMemory(group);
            }
        }
        finally { dir.Delete(recursive: true); }
    }

    [Fact]
    public async Task StableReceiptReplaysAcknowledgmentAndFencesAllDifferentIntentsAndRacingSaves()
    {
        const string owner = "receipt-owner";
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(35));
        var ct = deadline.Token;
        var root = Directory.CreateTempSubdirectory("v8-ops-");
        byte[] group = RandomNumberGenerator.GetBytes(32);
        byte[] key = RandomNumberGenerator.GetBytes(32);
        try
        {
            string path = Path.Combine(root.FullName, "receipts.sqlite");
            string objectPath = Path.Combine(root.FullName, "objects");
            var options = new DbContextOptionsBuilder<AppDbContext>().UseSqlite(
                $"Data Source={path};Pooling=False", b => b.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite")).Options;
            var scope = new V8FileDekContext(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), 1);
            Guid saveId = Guid.NewGuid();
            byte[] meta = Encrypt("receipt metadata"u8.ToArray(), key);
            byte[][] plain = ["initial first"u8.ToArray(), "initial second"u8.ToArray()];
            var chunks = plain.Select(p => Chunk(p, key)).ToArray();
            var dek = V8FileDekRecords.Wrap(key, group, scope);

            await using (var setup = new AppDbContext(options))
            {
                await setup.Database.MigrateAsync(ct);
                var wrap = new V8OwnerPasswordWrap("password", new("argon2id", 600_000, 65_536, 4, 4, new byte[16]),
                    new("aes-256-gcm", new byte[12], new byte[32], new byte[16]));
                Assert.Equal(V8BootstrapResult.Created, await new V8VolumeBootstrap(setup)
                    .CreateAsync(scope.DeploymentId, owner, scope.VolumeId, wrap, ct));
                var local = new LocalStorageProvider(objectPath, true);
                var half = new StageFault(local, 1);
                await Assert.ThrowsAsync<IOException>(() => new V8EncryptedObjectStaging(new V8FileDescriptorStore(setup), half)
                    .StageAndPublishAsync(scope, owner, saveId, 0, meta, dek, chunks, ct));
                var pending = Assert.Single(await setup.Set<V8SaveOperationReceipt>().AsNoTracking().ToListAsync(ct));
                Assert.Null(pending.CompletedGeneration);
                Assert.Single(await local.ListAsync(null, ct));
                var changedWhilePending = new StageFault(local, 1);
                Assert.Equal(V8DescriptorWriteResult.Conflict,
                    (await new V8EncryptedObjectStaging(new V8FileDescriptorStore(setup), changedWhilePending)
                        .StageAndPublishAsync(scope, owner, saveId, 0, [1], dek, chunks, ct)).Status);
                Assert.Equal(0, changedWhilePending.Attempts);
            }

            await using (var retry = new AppDbContext(options))
            {
                var local = new LocalStorageProvider(objectPath, true);
                // Second PUT is applied then its acknowledgment is lost; exact readback reconciles it.
                var lostPutAck = new StageFault(local, 5);
                _ = await new V8EncryptedObjectStaging(new V8FileDescriptorStore(retry), lostPutAck)
                    .StageAndPublishAsync(scope, owner, saveId, 0, meta, dek, chunks, ct);
                // Simulate losing the caller's final acknowledgment as well: discard the result.
                Assert.Equal(2, lostPutAck.Attempts);
                Assert.Equal(2, (await local.ListAsync(null, ct)).Count);
            }

            await using var db = new AppDbContext(options);
            var storage = new LocalStorageProvider(objectPath, true);
            var noReplayWrites = new StageFault(storage, 1);
            var service = new V8EncryptedObjectStaging(new V8FileDescriptorStore(db), noReplayWrites);
            Assert.Equal(new(V8DescriptorWriteResult.AlreadyWritten, 1),
                await service.StageAndPublishAsync(scope, owner, saveId, 0, meta, dek, chunks, ct));
            foreach (var mismatch in new[]
            {
                (Epoch: 0L, Metadata: new byte[] { 1 }, Key: dek, Chunks: chunks),
                (Epoch: 1L, Metadata: meta, Key: dek, Chunks: chunks),
                (Epoch: 0L, Metadata: meta, Key: V8FileDekRecords.Wrap(key, group, scope), Chunks: chunks),
                (Epoch: 0L, Metadata: meta, Key: dek, Chunks: chunks.Reverse().ToArray()),
            })
                Assert.Equal(V8DescriptorWriteResult.Conflict, (await service.StageAndPublishAsync(scope, owner,
                    saveId, mismatch.Epoch, mismatch.Metadata, mismatch.Key, mismatch.Chunks, ct)).Status);
            Assert.Equal(0, noReplayWrites.Attempts);
            var first = (await new V8EncryptedObjectStaging(new V8FileDescriptorStore(db), storage)
                .ReadOwnAsync(scope, owner, 1, ct))!;
            Verify(first, group, scope, plain, chunks, meta);
            Assert.Equal(1L, (await db.V8VolumeAuthorities.AsNoTracking().SingleAsync(ct)).CatalogRevision);

            var barrier = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            int arrivals = 0;
            async Task Started(int attempt)
            {
                if (attempt != 1) return;
                if (Interlocked.Increment(ref arrivals) == 2) barrier.TrySetResult();
                await barrier.Task.WaitAsync(ct);
            }
            byte[][][] alternatives = [
                ["left first"u8.ToArray(), "left second"u8.ToArray()],
                ["right first"u8.ToArray(), "right second"u8.ToArray()]
            ];
            var alternativeChunks = alternatives.Select(data => data.Select(p => Chunk(p, key)).ToArray()).ToArray();
            var ids = new[] { Guid.NewGuid(), Guid.NewGuid() };
            async Task<V8StagedSaveResult> Save(int index)
            {
                await using var writer = new AppDbContext(options);
                var provider = new StageFault(new LocalStorageProvider(objectPath, true), 0, beforeWrite: Started);
                return await new V8EncryptedObjectStaging(new V8FileDescriptorStore(writer), provider)
                    .StageAndPublishAsync(scope, owner, ids[index], 1, meta, dek, alternativeChunks[index], ct);
            }
            var raced = await Task.WhenAll(Task.Run(() => Save(0), ct), Task.Run(() => Save(1), ct));
            Assert.Single(raced, r => r == new V8StagedSaveResult(V8DescriptorWriteResult.Written, 2));
            Assert.Single(raced, r => r == new V8StagedSaveResult(V8DescriptorWriteResult.Conflict, null));
            int winner = raced[0].Status == V8DescriptorWriteResult.Written ? 0 : 1;
            var latest = (await new V8EncryptedObjectStaging(new V8FileDescriptorStore(db), storage)
                .ReadOwnAsync(scope, owner, 2, ct))!;
            Assert.Equal(ids[winner], latest.Descriptor.Manifest!.SaveId);
            Verify(latest, group, scope, alternatives[winner], alternativeChunks[winner], meta);
            Assert.Equal(new(V8DescriptorWriteResult.AlreadyWritten, 1),
                await service.StageAndPublishAsync(scope, owner, saveId, 0, meta, dek, chunks, ct));
            Assert.Equal(0, noReplayWrites.Attempts);
            foreach (var entry in first.Descriptor.Manifest!.Chunks)
            {
                var preserved = (await storage.ReadAsync(first.Descriptor.Manifest.Key(scope, entry.Ordinal), ct))!;
                Assert.Equal(entry.Sha256, SHA256.HashData(preserved));
            }
            Assert.Equal(2L, (await db.V8VolumeAuthorities.AsNoTracking().SingleAsync(ct)).CatalogRevision);
            Assert.True(await new V8VolumeAuthorityStore(db).RetireAsync(scope.DeploymentId, scope.VolumeId, owner, 1, ct));
            Assert.Null(await new V8EncryptedObjectStaging(new V8FileDescriptorStore(db), storage)
                .ReadOwnAsync(scope, owner, 2, ct));
            Assert.Equal(V8DescriptorWriteResult.Denied,
                (await service.StageAndPublishAsync(scope, owner, saveId, 0, meta, dek, chunks, ct)).Status);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(group);
            CryptographicOperations.ZeroMemory(key);
            root.Delete(recursive: true);
        }
    }

    private static void Verify(V8StagedEncryptedFile read, byte[] group, V8FileDekContext scope,
        byte[][] plain, V8EncryptedChunk[] chunks, byte[] metadata)
    {
        Assert.Equal(chunks.Length, read.Chunks.Count);
        Assert.Equal(metadata, read.Descriptor.EncryptedMetadata);
        byte[] key = V8FileDekRecords.Unwrap(read.Descriptor.Dek, group, scope);
        try
        {
            using var full = new MemoryStream();
            for (int i = 0; i < chunks.Length; i++)
            {
                Assert.Equal(chunks[i].Ciphertext, read.Chunks[i]);
                Assert.Equal(chunks[i].Sha256, SHA256.HashData(read.Chunks[i]));
                var clear = Decrypt(read.Chunks[i], key);
                Assert.Equal(plain[i], clear);
                full.Write(clear);
            }
            Assert.Equal(SHA256.HashData(plain.SelectMany(x => x).ToArray()), SHA256.HashData(full.ToArray()));
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    private static V8EncryptedChunk Chunk(byte[] plain, byte[] key)
    {
        var cipher = Encrypt(plain, key);
        return new(cipher, cipher.Length, SHA256.HashData(cipher));
    }

    // Test client only: established AEAD, distinct random nonces, no server encryption/decryption.
    private static byte[] Encrypt(byte[] plain, byte[] key)
    {
        byte[] result = new byte[12 + 16 + plain.Length];
        RandomNumberGenerator.Fill(result.AsSpan(0, 12));
        using var aead = new AesGcm(key, 16);
        aead.Encrypt(result.AsSpan(0, 12), plain, result.AsSpan(28), result.AsSpan(12, 16));
        return result;
    }

    private static byte[] Decrypt(byte[] wire, byte[] key)
    {
        byte[] plain = new byte[wire.Length - 28];
        using var aead = new AesGcm(key, 16);
        aead.Decrypt(wire.AsSpan(0, 12), wire.AsSpan(28), wire.AsSpan(12, 16), plain);
        return plain;
    }

    private sealed class StageFault(LocalStorageProvider real, int mode, Func<Task>? fault = null, Func<int, Task>? beforeWrite = null) : IStorageProvider
    {
        public int Attempts { get; private set; }
        public bool SupportsImmutableCreate => true;
        public async Task<bool> TryCreateImmutableAsync(string key, Stream content, CancellationToken ct)
        {
            Attempts++;
            if (beforeWrite is not null) await beforeWrite(Attempts);
            if (Attempts == 2 && mode == 1) throw new IOException("Synthetic second stage failure");
            bool result = await real.TryCreateImmutableAsync(key, content, ct);
            if (Attempts == 2 && mode == 5) throw new IOException("Synthetic lost PUT acknowledgment");
            return result;
        }
        public async Task<bool> CopyToAsync(string key, Stream destination, CancellationToken ct)
        {
            if (Attempts == 2 && mode == 2) return false;
            var copied = await real.CopyToAsync(key, destination, ct);
            if ((Attempts == 2 && mode == 3) || mode == 6)
            {
                long length = destination.Length;
                destination.Position = 0;
                int original = destination.ReadByte();
                destination.Position = 0;
                destination.WriteByte((byte)(original ^ 1));
                destination.Position = length;
            }
            if (Attempts == 2 && mode == 4) await fault!();
            return copied;
        }
        public Task<byte[]?> ReadAsync(string key, CancellationToken ct) => real.ReadAsync(key, ct);
        public Task<bool> ExistsAsync(string key, CancellationToken ct) => real.ExistsAsync(key, ct);
        public Task<IReadOnlyList<string>> ListAsync(string? prefix, CancellationToken ct) => real.ListAsync(prefix, ct);
        public Task WriteAsync(string key, Stream content, CancellationToken ct) => throw new NotSupportedException();
        public Task WriteAtomicAsync(string key, Stream content, CancellationToken ct) => throw new NotSupportedException();
        public Task DeleteAsync(string key, CancellationToken ct) => throw new NotSupportedException();
        public Task<IDisposable> AcquireLockAsync(string key, CancellationToken ct) => throw new NotSupportedException();
        public void RemoveLock(string key) => throw new NotSupportedException();
    }
}
