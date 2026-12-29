using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using CistaNAS.Web.Storage;
using Xunit;

namespace CistaNAS.Tests;

// This fixture is never enabled in an ordinary run. The dedicated hosted
// workflow deliberately terminates its disposable testhost process only.
public sealed class V8SqliteWalRecoveryFactAttribute : FactAttribute
{
    public V8SqliteWalRecoveryFactAttribute()
    {
        if (!OperatingSystem.IsLinux() || Environment.GetEnvironmentVariable("CISTANAS_QA_SQLITE_WAL_RECOVER") != "1")
            Skip = "Requires an isolated testhost killed at the real SQLite WAL commit boundary.";
    }
}

public sealed partial class V8NamedSequentialOwnerReopenHttpsTests
{
    private sealed record WalExpected(V8FileDekContext File, V8SlotSignerPin Pin, long Length, string G1Sha, string G2Sha);
    private sealed record WalKilled(string Phase, Guid SaveId, long WalBytes, int Pid, string FinalSha, string ObjectsSha, long Synchronous);
    private static readonly JsonSerializerOptions WalJson = new(JsonSerializerDefaults.Web);

    private static DirectoryInfo RequireWalFixtureRoot(bool empty)
    {
        Assert.True(OperatingSystem.IsLinux() && Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true"
            && Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted");
        string runner = Path.GetFullPath(Environment.GetEnvironmentVariable("RUNNER_TEMP")!);
        string path = Path.GetFullPath(Environment.GetEnvironmentVariable("CISTANAS_QA_SQLITE_WAL_ROOT")!);
        Assert.StartsWith(runner.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar, path, StringComparison.Ordinal);
        Assert.StartsWith("cista-wal-", Path.GetFileName(path), StringComparison.Ordinal);
        var root = new DirectoryInfo(path);
        Assert.True(root.Exists);
        if (empty) Assert.Empty(root.EnumerateFileSystemInfos());
        return root;
    }

    private static void WriteWalFixtureFile(string path, byte[] bytes)
    {
        using var f = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        f.Write(bytes);
        f.Flush(flushToDisk: true);
    }

    [V8SqliteWalRecoveryFact]
    public async Task RecoverSqliteWalAfterActualTesthostKill()
    {
        var root = RequireWalFixtureRoot(empty: false);
        string phase = Environment.GetEnvironmentVariable("CISTANAS_QA_SQLITE_WAL_PHASE")!;
        Assert.True(phase is "before" or "after");
        var expected = Assert.IsType<WalExpected>(JsonSerializer.Deserialize<WalExpected>(
            File.ReadAllBytes(Path.Combine(root.FullName, "expected.json")), WalJson));
        var killed = Assert.IsType<WalKilled>(JsonSerializer.Deserialize<WalKilled>(
            File.ReadAllBytes(Path.Combine(root.FullName, "killed.json")), WalJson));
        Assert.Equal(phase, killed.Phase);
        Assert.NotEqual(Environment.ProcessId, killed.Pid);
        Assert.True(killed.WalBytes > 32);
        Assert.InRange(killed.Synchronous, 1L, 2L);
        string source = Path.Combine(root.FullName, "src.sqlite");
        string wal = source + "-wal";
        Assert.True(File.Exists(wal));
        Assert.Equal(killed.WalBytes, new FileInfo(wal).Length);
        byte[] wire = File.ReadAllBytes(Path.Combine(root.FullName, "exact-final.json"));
        Assert.Equal(killed.FinalSha, Convert.ToHexString(SHA256.HashData(wire)));
        var header = Assert.IsType<V8SequentialCompactFinal>(JsonSerializer.Deserialize<V8SequentialCompactFinal>(wire, WalJson));
        Assert.Equal(new V8PinnedReadScope(expected.File, 2), header.Reservation.Target);
        Assert.Equal(killed.SaveId, header.Reservation.SaveId);
        var storage = new LocalStorageProvider(Path.Combine(root.FullName, "objects"), enableImmutableCreate: true);
        using var stop = new CancellationTokenSource(TimeSpan.FromMinutes(4));
        CancellationToken ct = stop.Token;
        long visible = phase == "before" ? 1 : 2;
        Assert.Equal(killed.ObjectsSha, await PhysicalSha());
        // The first connection after the SIGKILL must recover the actual WAL,
        // not a cleanly closed DB or an earlier copy.
        await using (var recovered = Open(source))
        {
            await recovered.Database.OpenConnectionAsync(ct);
            var connection = Assert.IsType<SqliteConnection>(recovered.Database.GetDbConnection());
            using (var check = connection.CreateCommand())
            {
                check.CommandText = "PRAGMA integrity_check;";
                Assert.Equal("ok", await check.ExecuteScalarAsync(ct));
            }
            var currentRow = await recovered.Set<V8FileDescriptorRecord>().AsNoTracking().SingleAsync(r =>
                r.DeploymentId == expected.File.DeploymentId && r.VolumeId == expected.File.VolumeId && r.FileId == expected.File.FileId, ct);
            Assert.Equal(visible, currentRow.Generation);
            var receipts = await recovered.Set<V8SaveOperationReceipt>().AsNoTracking().Where(r =>
                r.DeploymentId == expected.File.DeploymentId && r.VolumeId == expected.File.VolumeId && r.FileId == expected.File.FileId)
                .OrderBy(r => r.CompletedGeneration).Select(r => r.CompletedGeneration).ToArrayAsync(ct);
            Assert.Equal(phase == "before" ? new long?[] { 1 } : new long?[] { 1, 2 }, receipts);
            var (pin, card, group, revision) = await OpenVolumeAsync(recovered);
            try
            {
                Assert.Equal(visible + 2, revision);
                // Complete the crash-recovery read phase on a fresh
                // connection before the normal authority-fenced descriptor
                // transaction; do not let a read cursor/connection from the
                // diagnostic checks keep any WAL locks alive.
                await recovered.Database.CloseConnectionAsync();
                Console.WriteLine($"V8_RISK_SQLITE_WAL ID=R-117 PHASE={phase} INTEGRITY_AND_GENERATION_OK READ_CONNECTION_CLOSED G{visible}");
                var current = Assert.IsType<V8SequentialCommitIntent>(await new V8SequentialCommittedReadService(recovered)
                    .DescribeNamedOwnAsync(new(expected.File, visible), pin, ct));
                await VerifyBytes(current, storage, group, visible, visible == 1 ? expected.G1Sha : expected.G2Sha, "RECOVERED");
                if (visible == 2)
                {
                    Assert.True(V8InitialNameLineage.TryRead(currentRow, out var initial));
                    var old = Assert.IsType<V8SequentialCommitIntent>(await V8RetainedInitialStreamProof.ReadAsync(recovered, expected.File, initial!, pin, card, ct));
                    await VerifyBytes(old, storage, group, 1, expected.G1Sha, "RECOVERED_RETAINED");
                }
            }
            finally { CryptographicOperations.ZeroMemory(group); }
            Console.WriteLine($"V8_RISK_SQLITE_WAL ID=R-117 PHASE={phase} REAL_KILLED_TESTHOST WAL_BYTES={killed.WalBytes} SYNCHRONOUS={killed.Synchronous} INTEGRITY_OK G{visible}_CURRENT RECEIPTS={receipts.Length}");
        }

        // Reconstruct the exact body captured from the actual HTTPS finalize.
        // Pre-commit needs one durable switch; post-commit must replay only.
        V8SequentialCommitIntent intent;
        await using (var db = Open(source))
            intent = await new V8SequentialStagingService(db, storage, expected.Pin.UserId,
                enableNamedInitialContinuation: true).ReconstructCompactAsync(header, ct);
        if (visible == 1)
            await using (var ready = Open(source))
                await new V8SequentialStagingService(ready, storage, expected.Pin.UserId,
                    enableNamedInitialContinuation: true).VerifyAndMarkReadyAsync(intent, ct, compact: true);
        V8SequentialCommitReceipt receipt;
        await using (var db = Open(source))
            receipt = await new V8SequentialCommittedStore(db, expected.Pin.UserId, enableNamedInitialContinuation: true)
                .PublishNamedReplacementAsync(intent, ct);
        await using (var db = Open(source))
            Assert.Equal(receipt, await new V8SequentialCommittedStore(db, expected.Pin.UserId, enableNamedInitialContinuation: true)
                .PublishNamedReplacementAsync(intent, ct));

        Assert.Equal(killed.ObjectsSha, await PhysicalSha());
        string copy = Path.Combine(root.FullName, "independent.sqlite");
        Assert.False(File.Exists(copy));
        await using (var original = new SqliteConnection($"Data Source={source};Mode=ReadWrite;Pooling=False"))
        await using (var independent = new SqliteConnection($"Data Source={copy};Pooling=False"))
        {
            await original.OpenAsync(ct); await independent.OpenAsync(ct);
            original.BackupDatabase(independent);
        }
        await using var restored = Open(copy);
        var (restoredPin, restoredCard, restoredGroup, restoredRevision) = await OpenVolumeAsync(restored);
        try
        {
            Assert.Equal(4L, restoredRevision);
            var cut = new V8ExpectedSnapshot(expected.File.DeploymentId, expected.File.VolumeId, 1, restoredRevision);
            var copiedObjects = new LocalStorageProvider(Path.Combine(root.FullName, "independent-objects"), enableImmutableCreate: true);
            var report = await V8PairedSnapshotVerifier.CopyVerifiedSignedNamespaceAsync(restored, storage, copiedObjects, cut, restoredPin, ct);
            Assert.Equal(report, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(restored, copiedObjects, cut, restoredPin, ct));
            var finalRow = await restored.Set<V8FileDescriptorRecord>().AsNoTracking().SingleAsync(r =>
                r.DeploymentId == expected.File.DeploymentId && r.VolumeId == expected.File.VolumeId && r.FileId == expected.File.FileId, ct);
            Assert.Equal(2L, finalRow.Generation);
            Assert.True(V8InitialNameLineage.TryRead(finalRow, out var initial));
            var oldProof = Assert.IsType<V8SequentialCommitIntent>(await V8RetainedInitialStreamProof.ReadAsync(restored, expected.File, initial!, restoredPin, restoredCard, ct));
            var newProof = Assert.IsType<V8SequentialCommitIntent>(await new V8SequentialCommittedReadService(restored)
                .DescribeNamedOwnAsync(new(expected.File, 2), restoredPin, ct));
            await VerifyBytes(oldProof, copiedObjects, restoredGroup, 1, expected.G1Sha, "INDEPENDENT");
            await VerifyBytes(newProof, copiedObjects, restoredGroup, 2, expected.G2Sha, "INDEPENDENT");
            var generations = await restored.Set<V8SaveOperationReceipt>().AsNoTracking().Where(r =>
                r.DeploymentId == expected.File.DeploymentId && r.VolumeId == expected.File.VolumeId && r.FileId == expected.File.FileId)
                .OrderBy(r => r.CompletedGeneration).Select(r => r.CompletedGeneration).ToArrayAsync(ct);
            Assert.Equal(new long?[] { 1, 2 }, generations);
            Console.WriteLine($"V8_RISK_SQLITE_WAL ID=R-117 PHASE={phase} EXACT_FINAL_RETRY SAME_RECEIPT OBJECTS_SHA_UNCHANGED INDEPENDENT_G1_G2 FULL_SHA");
        }
        finally { CryptographicOperations.ZeroMemory(restoredGroup); }

        async Task<string> PhysicalSha()
        {
            var keys = (await storage.ListAsync(null, ct)).Order(StringComparer.Ordinal).ToArray();
            Assert.InRange(keys.Length, 1, 256);
            long total = 0;
            var manifest = new List<(string Key, long Bytes, string Sha)>(keys.Length);
            foreach (string key in keys)
            {
                byte[] bytes = Assert.IsType<byte[]>(await storage.ReadAsync(key, ct));
                try
                {
                    total = checked(total + bytes.LongLength);
                    Assert.InRange(total, 1, 128L * 1024 * 1024);
                    manifest.Add((key, bytes.LongLength, Convert.ToHexString(SHA256.HashData(bytes))));
                }
                finally { CryptographicOperations.ZeroMemory(bytes); }
            }
            return Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(
                manifest.Select(x => new { x.Key, x.Bytes, x.Sha }).ToArray())));
        }
        AppDbContext Open(string path) => new(new DbContextOptionsBuilder<AppDbContext>().UseSqlite(
            $"Data Source={path};Mode=ReadWrite;Pooling=False").Options);
        async Task<(V8SlotSignerPin Pin, V8ContactIdentityCard Card, byte[] Group, long Revision)> OpenVolumeAsync(AppDbContext db)
        {
            var authority = await db.V8VolumeAuthorities.AsNoTracking().SingleAsync(r => r.DeploymentId == expected.File.DeploymentId && r.VolumeId == expected.File.VolumeId, ct);
            Assert.Equal(expected.Pin.UserId, authority.OwnerId);
            var identity = await db.V8SigningIdentities.AsNoTracking().SingleAsync(r => r.DeploymentId == expected.File.DeploymentId && r.UserId == authority.OwnerId, ct);
            var card = new V8ContactIdentityCard(identity.DeploymentId, identity.UserId, identity.SigningPublicKey, identity.Fingerprint);
            Assert.True(V8ContactIdentity.TryConfirmPin(card, expected.File.DeploymentId, expected.Pin.UserId, expected.Pin.Fingerprint, out var pin));
            Assert.Equal(expected.Pin, pin);
            Assert.True(V8IdentityEnrollmentProof.Verify(new(card, identity.DerivationVersion, identity.Salt, identity.EnrollmentSignature),
                expected.File.DeploymentId, authority.OwnerId));
            var wrap = Assert.IsType<V8OwnerPasswordWrap>(JsonSerializer.Deserialize<V8OwnerPasswordWrap>(authority.OwnerPasswordWrappedGroupKey!));
            using var unlocked = V8OwnerPasswordBootstrap.Open(new(expected.File.DeploymentId, expected.File.VolumeId,
                authority.OwnerId, authority.ProtocolVersion!.Value, authority.KeyEpoch), wrap, "synthetic volume unlock"u8);
            return (expected.Pin, card, unlocked.Borrow().ToArray(), authority.CatalogRevision!.Value);
        }
        async Task VerifyBytes(V8SequentialCommitIntent proof, IStorageProvider objects, byte[] group, long generation, string sha, string route)
        {
            var layout = V8ReadManifestCommitment.OpenVerifiedLayout(proof.Reservation.Target, proof.EncryptedMetadata, proof.Dek, group,
                proof.Objects.Select(o => new V8PinnedChunkMetadata(o.Ordinal, 0, o.CiphertextSha256)).ToArray());
            using var reader = V8PinnedFileReader.Open(proof.Reservation.Target, layout, group, async (request, destination, token) =>
            {
                byte[] body = Assert.IsType<byte[]>(await objects.ReadAsync(V8SequentialStagingService.ObjectKey(proof.Reservation, request.Ordinal), token));
                body.AsSpan().CopyTo(destination.Span); return new(request, body.Length);
            }, ct);
            Assert.Equal(expected.Length, reader.Length);
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            byte[] buffer = new byte[65536];
            try
            {
                for (long at = 0; at < reader.Length;)
                {
                    int n = await reader.ReadAsync(at, buffer.AsMemory(0, (int)Math.Min(buffer.Length, reader.Length - at)), ct);
                    Assert.InRange(n, 1, buffer.Length); hash.AppendData(buffer, 0, n); at += n;
                }
            }
            finally { CryptographicOperations.ZeroMemory(buffer); }
            string actual = Convert.ToHexString(hash.GetHashAndReset());
            Assert.Equal(sha, actual);
            Console.WriteLine($"V8_RISK_SQLITE_WAL ID=R-117 PHASE={phase} {route}_G{generation} BYTES={reader.Length} SHA={actual}");
        }
    }
}
