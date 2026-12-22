using System.Data.Common;
using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Npgsql;
using Xunit;

namespace CistaNAS.StorageTests;

public sealed class V8SequentialStoragePostgreSqlFactAttribute : FactAttribute
{
    public V8SequentialStoragePostgreSqlFactAttribute()
    {
        if (Environment.GetEnvironmentVariable("CISTANAS_QA_SEQUENTIAL_PG") is null)
            Skip = "Requires the isolated sequential PostgreSQL fixture service.";
    }
}

public sealed class V8SequentialDurableStagingTests
{
    [Fact] public Task SqliteDurableReadyRetainsOldBytes() => VerifyAsync(false);
    [V8SequentialStoragePostgreSqlFact] public Task PostgreSqlDurableReadyRetainsOldBytes() => VerifyAsync(true);

    private static async Task VerifyAsync(bool pg)
    {
        const string owner = "qa-sequential-store-owner";
        var root = Directory.CreateTempSubdirectory("qa-v8-sequential-storage-");
        byte[] group = RandomNumberGenerator.GetBytes(32), communication = "synthetic sequential durable storage"u8.ToArray();
        var scope = new V8FileDekContext(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), 1);
        var enrollment = V8CommunicationIdentity.CreateEnrollment(communication,
            V8CommunicationIdentity.CreateSalt(), 1, scope.DeploymentId, owner);
        var pin = new V8SlotSignerPin(owner, enrollment.Card.Fingerprint);
        var storage = new LocalStorageProvider(Path.Combine(root.FullName, "authoritative-objects"), enableImmutableCreate: true);
        byte[] old = Enumerable.Range(0, 4133).Select(i => (byte)(i * 17 + 3)).ToArray();
        using var login = new CancellationTokenSource();
        var abort = new RejectReadyCommit();
        try
        {
            await using (var setup = Open())
            {
                await setup.Database.MigrateAsync();
                setup.Users.Add(new() { Id = owner, UserName = owner, NormalizedUserName = owner.ToUpperInvariant() });
                await setup.SaveChangesAsync();
                setup.ChangeTracker.Clear();
                var wrap = new V8OwnerPasswordWrap("password", new("argon2id", 600_000, 65_536, 4, 4, new byte[16]),
                    new("aes-256-gcm", new byte[12], new byte[32], new byte[16]));
                Assert.Equal(V8BootstrapResult.Created,
                    await new V8VolumeBootstrap(setup).CreateAsync(scope.DeploymentId, owner, scope.VolumeId, wrap));
                Assert.Equal(V8EnrollmentResult.Created, await new V8SigningIdentityRegistry(setup)
                    .RegisterOwnAsync(scope.DeploymentId, owner, enrollment, default));
                await PublishOldAsync(setup);
            }

            var request = new V8SequentialReservation(new(scope, 2), Guid.NewGuid(),
                5 * 1024 * 1024 + 19, V8SequentialSavePreparation.PlainChunkLimit);
            var real = new TestTransport(Open, storage, owner, scope);
            using var source = new GeneratedBytes(request.Length);
            // Ready is deliberately not a published generation. The test bridge
            // refuses to manufacture a successful publication receipt.
            await Assert.ThrowsAsync<NotPublishedInThisFixture>(() => V8SequentialSavePreparation.SaveAsync(request,
                source, group, pin, communication, enrollment.Salt, 1, real));
            Assert.True(real.AbortVerified);
            Assert.Equal(2, real.RetryCount);
            await using var fresh = Open();
            var anchor = await fresh.Set<V8SequentialAdmissionRecord>().AsNoTracking().SingleAsync();
            Assert.Equal(request.SaveId, anchor.SaveId);
            Assert.Equal(1L, anchor.ExpectedGeneration);
            Assert.Equal(32, anchor.ReadyCommitSha256!.Length);
            Assert.Equal(6, await fresh.Set<V8SequentialOrdinalRecord>().CountAsync());
            Assert.Equal(1L, (await fresh.V8VolumeAuthorities.AsNoTracking().SingleAsync()).CatalogRevision);
            var stillOld = Assert.IsType<V8FileDescriptor>(await new V8FileDescriptorStore(fresh)
                .ReadCommittedOwnAsync(scope, owner, 1));
            Assert.Null(await new V8FileDescriptorStore(fresh).ReadCommittedOwnAsync(scope, owner, 2));

            var oldManifest = stillOld.Manifest!;
            var oldRead = new V8PinnedReadScope(scope, 1);
            var oldLayout = V8ReadManifestCommitment.OpenVerifiedLayout(oldRead,
                stillOld.EncryptedMetadata, stillOld.Dek, group,
                oldManifest.Chunks.Select(item => new V8PinnedChunkMetadata(item.Ordinal, 0,
                    Convert.ToHexString(item.Sha256))).ToArray());
            Assert.Equal(SHA256.HashData(old), await ReadShaAsync(oldLayout, ix => oldManifest.Key(scope, ix)));

            var sealedIntent = Assert.IsType<V8SequentialCommitIntent>(real.LastIntent);
            var verified = V8ConferredFileVerification.VerifyMetadata(request.Target, pin, enrollment.Card,
                sealedIntent.OwnerProof, sealedIntent.EncryptedMetadata);
            Assert.NotNull(verified);
            var stagedLayout = V8ReadManifestCommitment.OpenVerifiedLayout(request.Target, verified, sealedIntent.Dek,
                group, sealedIntent.Objects.Select(item => new V8PinnedChunkMetadata(item.Ordinal, 0, item.CiphertextSha256)).ToArray());
            byte[] readySha = await ReadShaAsync(stagedLayout, ix => V8SequentialStagingService.ObjectKey(request, ix));
            using var expected = new GeneratedBytes(request.Length);
            Assert.Equal(SHA256.HashData(expected), readySha);
            Console.WriteLine($"V8_SEQ_DURABLE_{(pg ? "PG" : "SQLITE")}_READY_ONLY_SHA {Convert.ToHexString(readySha)}");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(group);
            CryptographicOperations.ZeroMemory(communication);
            root.Delete(recursive: true);
        }

        AppDbContext Open(bool addAbort = false)
        {
            var options = new DbContextOptionsBuilder<AppDbContext>();
            if (pg)
            {
                var cs = new NpgsqlConnectionStringBuilder(Environment.GetEnvironmentVariable("CISTANAS_QA_SEQUENTIAL_PG"));
                Assert.Equal("127.0.0.1", cs.Host);
                Assert.Equal("sequential_store_fixture", cs.Database);
                Assert.Equal("fixture", cs.Username);
                options.UseNpgsql(cs.ConnectionString, b => b.MigrationsAssembly("CistaNAS.Web.Migrations.PostgreSql"));
            }
            else options.UseSqlite($"Data Source={Path.Combine(root.FullName, "state.sqlite")};Pooling=False",
                b => b.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite"));
            if (addAbort) options.AddInterceptors(abort);
            return new AppDbContext(options.Options);
        }

        async Task PublishOldAsync(AppDbContext db)
        {
            const int size = 4096;
            var oldScope = new V8PinnedReadScope(scope, 1);
            byte[] key = E2eeCrypto.GenerateMasterKey(), salt = E2eeCrypto.GenerateFileSalt();
            try
            {
                byte[][] chunks =
                [
                    E2eeCrypto.EncryptChunk(old.AsSpan(0, size).ToArray(), key, 0, salt, true, algorithm: "chacha20-poly1305"),
                    E2eeCrypto.EncryptChunk(old.AsSpan(size).ToArray(), key, 1, salt, false, algorithm: "chacha20-poly1305")
                ];
                var refs = chunks.Select((body, ordinal) => new V8StagedObjectReference(ordinal, body.Length, SHA256.HashData(body))).ToArray();
                var layout = V8ReadManifestCommitment.Create(oldScope, old.Length, size, Convert.ToHexString(salt),
                    refs.Select(x => new V8PinnedChunkMetadata(x.Ordinal, 0, Convert.ToHexString(x.Sha256))).ToArray());
                var opaque = E2eeCrypto.EncryptChunk(JsonSerializer.SerializeToUtf8Bytes(layout), key,
                    int.MaxValue, [], false, algorithm: "chacha20-poly1305");
                var proof = V8CommunicationIdentity.SignFileProof(communication, enrollment.Salt, 1,
                    scope.DeploymentId, pin, oldScope, opaque);
                Guid save = Guid.NewGuid();
                var draft = new V8AdmissionPlan(scope, save, 0, refs.Select(x => x.Length).ToArray(), opaque,
                    V8FileDekRecords.Wrap(key, group, scope), proof);
                var staging = new V8AdmittedObjectStaging(new(db), new(db), storage);
                Assert.Equal(V8AdmissionResult.Bound, await staging.BeginAsync(draft, owner));
                foreach (var item in refs)
                    Assert.Equal(V8AdmissionResult.Bound, await staging.StageOrdinalAsync(
                        new(scope, save, item.Ordinal, item.Length, item.Sha256), owner, chunks[item.Ordinal]));
                Assert.Equal(V8DescriptorWriteResult.Written,
                    (await staging.PublishAsync(draft, owner, new(save, refs))).Status);
            }
            finally { CryptographicOperations.ZeroMemory(key); }
        }

        async Task<byte[]> ReadShaAsync(V8AuthenticatedFileReadDescriptor descriptor, Func<int, string> key)
        {
            using var reader = V8PinnedFileReader.Open(descriptor.Scope, descriptor, group, async (chunk, dst, ct) =>
            {
                byte[] body = Assert.IsType<byte[]>(await storage.ReadAsync(key(chunk.Ordinal), ct));
                body.AsSpan().CopyTo(dst.Span);
                return new(chunk, body.Length);
            }, login.Token);
            using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            byte[] window = new byte[64 * 1024];
            for (long offset = 0; offset < reader.Length;)
            {
                int n = await reader.ReadAsync(offset, window);
                Assert.True(n > 0);
                sha.AppendData(window.AsSpan(0, n));
                offset += n;
            }
            CryptographicOperations.ZeroMemory(window);
            return sha.GetHashAndReset();
        }
    }

    private sealed class NotPublishedInThisFixture : IOException { }
    private sealed class DoNotCommitFixture : IOException { }

    private sealed class RejectReadyCommit : DbTransactionInterceptor
    {
        public override ValueTask<InterceptionResult> TransactionCommittingAsync(
            DbTransaction transaction, TransactionEventData eventData, InterceptionResult result,
            CancellationToken cancellationToken = default) => throw new DoNotCommitFixture();
    }

    private sealed class TestTransport(Func<bool, AppDbContext> open, IStorageProvider objects, string owner,
        V8FileDekContext file) : IV8SequentialSaveTransport
    {
        internal bool AbortVerified;
        internal int RetryCount;
        internal V8SequentialCommitIntent? LastIntent;

        public async Task BeginAsync(V8SequentialReservation request, CancellationToken ct)
        {
            await using (var first = open(false)) await new V8SequentialStagingService(first, objects, owner).CreateAsync(request, ct);
            await using var after = open(false);
            await new V8SequentialStagingService(after, objects, owner).CreateAsync(request, ct);
        }

        public async Task<V8SequentialStageReceipt> StageAsync(V8SequentialReservation request, V8SequentialObject item,
            ReadOnlyMemory<byte> payload, CancellationToken ct)
        {
            await using var independent = open(false);
            var before = await new V8FileDescriptorStore(independent).ReadCommittedOwnAsync(file, owner, 1, ct);
            Assert.NotNull(before);
            var result = await new V8SequentialStagingService(independent, objects, owner).StageAsync(request, item, payload, ct);
            if (item.Ordinal == 1 && RetryCount == 0)
            {
                RetryCount++;
                throw new V8SequentialUnknownResultException();
            }
            return result;
        }

        public async Task<V8SequentialCommitReceipt> CommitAsync(V8SequentialCommitIntent intent, CancellationToken ct)
        {
            LastIntent = intent;
            if (!AbortVerified)
            {
                await using (var failing = open(true))
                    await Assert.ThrowsAsync<DoNotCommitFixture>(() =>
                        new V8SequentialStagingService(failing, objects, owner).VerifyAndMarkReadyAsync(intent, ct));
                await using (var old = open(false))
                {
                    Assert.Null((await old.Set<V8SequentialAdmissionRecord>().AsNoTracking().SingleAsync(ct)).ReadyCommitSha256);
                    Assert.NotNull(await new V8FileDescriptorStore(old).ReadCommittedOwnAsync(file, owner, 1, ct));
                }
                AbortVerified = true;
                await using var succeed = open(false);
                await new V8SequentialStagingService(succeed, objects, owner).VerifyAndMarkReadyAsync(intent, ct);
                RetryCount++;
                throw new V8SequentialUnknownResultException();
            }
            await using var replay = open(false);
            await new V8SequentialStagingService(replay, objects, owner).VerifyAndMarkReadyAsync(intent, ct);
            throw new NotPublishedInThisFixture();
        }
    }

    private sealed class GeneratedBytes(long length) : Stream
    {
        private long _offset;
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => length;
        public override long Position { get => _offset; set => throw new NotSupportedException(); }
        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));
        public override int Read(Span<byte> destination)
        {
            int n = (int)Math.Min(destination.Length, length - _offset);
            for (int i = 0; i < n; i++) destination[i] = unchecked((byte)((_offset + i) * 53 + 11));
            _offset += n;
            return n;
        }
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
        {
            ct.ThrowIfCancellationRequested();
            return ValueTask.FromResult(Read(buffer.Span));
        }
        public override void Flush() => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long length) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
