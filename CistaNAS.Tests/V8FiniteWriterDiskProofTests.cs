using System.Security.Cryptography;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Tests;

public sealed class V8FiniteWriterDiskProofTests
{
    private const string Owner = "finite-proof-owner";

    [Fact]
    public async Task RealImmutableObjectsAndSqliteReceiptExposeOnlyCompletedFiniteSaves()
    {
        using var login = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var ct = login.Token;
        var directory = Directory.CreateTempSubdirectory("v8-finite-proof-");
        byte[] group = RandomNumberGenerator.GetBytes(32), key = RandomNumberGenerator.GetBytes(32);
        try
        {
            var file = new V8FileDekContext(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), 1);
            var options = new DbContextOptionsBuilder<AppDbContext>().UseSqlite(
                $"Data Source={Path.Combine(directory.FullName, "proof.db")};Pooling=False",
                b => b.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite")).Options;
            string objectPath = Path.Combine(directory.FullName, "objects");
            var storage = new LocalStorageProvider(objectPath, enableImmutableCreate: true);
            var dek = V8FileDekRecords.Wrap(key, group, file);
            var salt = E2eeCrypto.GenerateFileSalt();
            byte[] Seal(byte[] plain, int index) => E2eeCrypto.EncryptChunk(plain, key, index, salt, index == 0, algorithm: "chacha20-poly1305");
            byte[] previousBody = Seal("previous committed generation"u8.ToArray(), 0);
            byte[] metadata = Seal("synthetic encrypted metadata"u8.ToArray(), 0);
            var previousId = Guid.NewGuid();
            await using (var db = new AppDbContext(options))
            {
                await db.Database.MigrateAsync(ct);
                var bootstrap = new V8OwnerPasswordWrap("password", new("argon2id", 600_000, 65_536, 4, 4, new byte[16]),
                    new("aes-256-gcm", new byte[12], new byte[32], new byte[16]));
                Assert.Equal(V8BootstrapResult.Created, await new V8VolumeBootstrap(db).CreateAsync(file.DeploymentId,
                    Owner, file.VolumeId, bootstrap, ct));
                var published = await new V8EncryptedObjectStaging(new V8FileDescriptorStore(db), storage).StageAndPublishAsync(
                    file, Owner, previousId, 0, metadata, dek,
                    [new(previousBody, previousBody.Length, SHA256.HashData(previousBody))], ct);
                Assert.Equal(V8DescriptorWriteResult.Written, published.Status);
            }

            int[] lengths =
            [
                65_536 + E2eeCrypto.SaltSize + E2eeCrypto.ChunkOverhead,
                117 + E2eeCrypto.ChunkOverhead,
            ];
            var interrupted = new V8FiniteSaveScope(file, Guid.NewGuid(), 1);
            byte[] firstInterrupted = Seal(new byte[65_536], 0);
            using (var writer = new V8FiniteStagedWriter(new LocalTarget(interrupted, lengths, options, storage),
                interrupted, metadata, dek, lengths, ct))
            {
                await writer.WriteChunkAsync(0, firstInterrupted, ct);
                await Assert.ThrowsAsync<InvalidOperationException>(() => writer.CommitAsync(ct));
            }
            using (var restarted = new V8FiniteStagedWriter(new LocalTarget(interrupted, lengths, options, storage),
                interrupted, metadata, dek, lengths, ct))
            {
                byte[] changed = firstInterrupted.ToArray();
                changed[^1] ^= 1;
                await Assert.ThrowsAsync<InvalidDataException>(() => restarted.WriteChunkAsync(0, changed, ct));
            }
            Assert.Equal(firstInterrupted, (await storage.ReadAsync(Key(interrupted, 0), ct))!);
            Assert.Equal(previousBody, (await Read(1)).Chunks[0]);

            var save = new V8FiniteSaveScope(file, Guid.NewGuid(), 1);
            var target = new LocalTarget(save, lengths, options, storage) { DropCreate = true, DropCommit = true };
            int[] supplied = [0, 0];
            using (var writer = new V8FiniteStagedWriter(target, save, metadata, dek, lengths, ct, retryWindow: TimeSpan.FromSeconds(8)))
            {
                for (int ordinal = 0; ordinal < 2; ordinal++)
                {
                    Assert.Equal(1, ++supplied[ordinal]); // Single producer pass; no prehash or reread.
                    byte[] body = Seal(Data(ordinal), ordinal);
                    try { await writer.WriteChunkAsync(ordinal, body, ct); }
                    finally { CryptographicOperations.ZeroMemory(body); }
                    var old = await Read(1);
                    Assert.Equal(previousId, old.Descriptor.Manifest!.SaveId);
                    Assert.Equal(previousBody, old.Chunks[0]);
                }
                var receipt = await writer.CommitAsync(ct);
                Assert.Equal(V8FiniteWriteOutcome.AlreadyApplied, receipt.Outcome);
                Assert.Equal(2, receipt.OriginalGeneration);
                Assert.Equal(receipt, await writer.CommitAsync(ct));
            }
            Assert.Equal(new[] { 1, 1 }, supplied);
            Assert.Equal(3, target.StageCalls.Count);
            Assert.Equal(target.StageCalls[0], target.StageCalls[1]);
            Assert.Equal(2, target.CommitIntents.Count);
            Assert.Equal(target.CommitIntents[0], target.CommitIntents[1]);

            // New DB context and storage instance, not the writer's process state.
            Assert.Null(await ReadPinned(1));
            var visible = await Read(2);
            Assert.Equal(2, visible.Descriptor.Generation);
            Assert.Equal(save.SaveId, visible.Descriptor.Manifest!.SaveId);
            byte[] dekBytes = V8FileDekRecords.Unwrap(visible.Descriptor.Dek, group, file);
            try
            {
                byte[] one = E2eeCrypto.DecryptChunk(visible.Chunks[0], dekBytes, 0, salt, algorithm: "chacha20-poly1305");
                byte[] two = E2eeCrypto.DecryptChunk(visible.Chunks[1], dekBytes, 1, salt, algorithm: "chacha20-poly1305");
                byte[] expected = [.. Data(0), .. Data(1)];
                byte[] actual = [.. one, .. two];
                Assert.Equal(SHA256.HashData(expected), SHA256.HashData(actual));
            }
            finally { CryptographicOperations.ZeroMemory(dekBytes); }
            await using var readDb = new AppDbContext(options);
            Assert.Equal(2L, (await readDb.V8VolumeAuthorities.AsNoTracking().SingleAsync(ct)).CatalogRevision);
            Assert.Equal(2, await readDb.Set<V8SaveOperationReceipt>().CountAsync(ct));
            Assert.Equal(previousBody, (await storage.ReadAsync(Key(new(file, previousId, 0), 0), ct))!);

            async Task<V8StagedEncryptedFile> Read(long generation) =>
                (await ReadPinned(generation)) ?? throw new InvalidOperationException("Expected committed generation was not readable.");

            async Task<V8StagedEncryptedFile?> ReadPinned(long generation)
            {
                await using var db = new AppDbContext(options);
                return (await new V8EncryptedObjectStaging(new V8FileDescriptorStore(db), new LocalStorageProvider(objectPath, true))
                    .ReadOwnAsync(file, Owner, generation, ct));
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(group);
            CryptographicOperations.ZeroMemory(key);
            directory.Delete(recursive: true);
        }
    }

    private static byte[] Data(int ordinal) => Enumerable.Range(0, ordinal == 0 ? 65_536 : 117)
        .Select(i => (byte)((i * 71 + ordinal * 83 + i / 256) % 256)).ToArray();
    private static string Key(V8FiniteSaveScope scope, int ordinal)
        => new V8StagedObjectManifest(scope.SaveId, []).Key(scope.File, ordinal);

    // Disposable test-only synthetic admission. No production pre-PUT reservation.
    private sealed class LocalTarget(V8FiniteSaveScope admitted, int[] lengths, DbContextOptions<AppDbContext> options,
        IStorageProvider storage) : IV8FiniteSaveTarget
    {
        internal readonly List<V8FiniteStageRequest> StageCalls = [];
        internal readonly List<string> CommitIntents = [];
        internal bool DropCreate, DropCommit;

        public async Task<V8FiniteStageReceipt> StageAsync(V8FiniteStageRequest request, ReadOnlyMemory<byte> body, CancellationToken ct)
        {
            StageCalls.Add(request);
            var stamp = request.Chunk;
            if (request.Scope != admitted || stamp.Ordinal < 0 || stamp.Ordinal >= lengths.Length
                || stamp.Length != lengths[stamp.Ordinal] || body.Length != stamp.Length
                || stamp.CiphertextSha256 != Convert.ToHexString(SHA256.HashData(body.Span)))
                return new(request, V8FiniteWriteOutcome.Rejected);
            string key = Key(admitted, stamp.Ordinal);
            using var input = new MemoryStream(body.ToArray(), writable: false);
            bool created = await storage.TryCreateImmutableAsync(key, input, ct);
            if (!await Verify(stamp, ct)) return new(request, V8FiniteWriteOutcome.Rejected);
            if (created && DropCreate)
            {
                DropCreate = false;
                throw new V8FiniteAmbiguousResponseException("response lost after real immutable creation");
            }
            return new(request, created ? V8FiniteWriteOutcome.Applied : V8FiniteWriteOutcome.AlreadyApplied);
        }

        public async Task<V8FiniteCommitReceipt> CommitAsync(V8FiniteCommitRequest request, CancellationToken ct)
        {
            CommitIntents.Add(request.IntentSha256);
            V8FiniteCommitReceipt Fail() => new(request.Scope, request.IntentSha256, V8FiniteWriteOutcome.Rejected, null);
            if (request.Scope != admitted || request.Chunks.Length != lengths.Length
                || request.IntentSha256 != V8FiniteStagedWriter.ComputeIntentDigest(request.Scope, request.EncryptedMetadata,
                    request.Dek, request.Chunks))
                return Fail();
            var refs = new V8StagedObjectReference[lengths.Length];
            for (int i = 0; i < refs.Length; i++)
            {
                var chunk = request.Chunks[i];
                if (chunk.Ordinal != i || chunk.Length != lengths[i] || !await Verify(chunk, ct)) return Fail();
                refs[i] = new(i, chunk.Length, Convert.FromHexString(chunk.CiphertextSha256));
            }
            var manifest = new V8StagedObjectManifest(admitted.SaveId, refs);
            var intent = V8SaveOperationIntent.Create(admitted.File, Owner, admitted.ExpectedGeneration,
                request.EncryptedMetadata, request.Dek, manifest);
            await using var db = new AppDbContext(options);
            var descriptors = new V8FileDescriptorStore(db);
            var result = await descriptors.ReserveAsync(intent, ct);
            if (result == V8DescriptorWriteResult.Written)
                result = await descriptors.PublishVerifiedAsync(admitted.File, Owner, admitted.ExpectedGeneration,
                    request.EncryptedMetadata, request.Dek, manifest, ct);
            if (result is not (V8DescriptorWriteResult.Written or V8DescriptorWriteResult.AlreadyWritten)) return Fail();
            if (result == V8DescriptorWriteResult.Written && DropCommit)
            {
                DropCommit = false;
                throw new V8FiniteAmbiguousResponseException("response lost after real SQLite catalog commit");
            }
            return new(request.Scope, request.IntentSha256,
                result == V8DescriptorWriteResult.Written ? V8FiniteWriteOutcome.Applied : V8FiniteWriteOutcome.AlreadyApplied,
                admitted.ExpectedGeneration + 1);
        }

        private async Task<bool> Verify(V8FiniteChunkStamp stamp, CancellationToken ct)
        {
            byte[] bytes = new byte[stamp.Length];
            using var sink = new MemoryStream(bytes, writable: true);
            sink.SetLength(0);
            return await storage.CopyToAsync(Key(admitted, stamp.Ordinal), sink, ct) && sink.Length == stamp.Length &&
                Convert.ToHexString(SHA256.HashData(bytes)) == stamp.CiphertextSha256;
        }
    }
}
