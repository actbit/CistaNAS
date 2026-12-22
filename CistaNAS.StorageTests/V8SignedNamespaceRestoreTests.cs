using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using CistaNAS.Web.Storage;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Npgsql;
using Xunit;

namespace CistaNAS.StorageTests;

public sealed class V8PairedPostgreSqlFactAttribute : FactAttribute
{
    public V8PairedPostgreSqlFactAttribute()
    {
        if (Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_PG") is null
            || Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_PG_CONTAINER") is null)
            Skip = "Requires isolated paired-backup PostgreSQL QA service.";
    }
}

public sealed partial class V8SignedNamespaceRestoreTests
{
    [Fact] public Task SqliteSignedPairRestoresFullFileAndEmptyName() => RunAsync(false);
    [V8PairedPostgreSqlFact] public Task PostgreSqlSignedPairRestoresFullFileAndEmptyName() => RunAsync(true);

    private static async Task RunAsync(bool pg)
    {
        var root = Directory.CreateTempSubdirectory("qa-v8-signed-pair-");
        byte[] phrase = "synthetic fixture signed snapshot backup"u8.ToArray();
        byte[] group = RandomNumberGenerator.GetBytes(32);
        Guid deployment = Guid.NewGuid(), volume = Guid.NewGuid();
        const string owner = "qa-snapshot-owner";
        string? container = pg ? Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_PG_CONTAINER") : null;
        if (pg) Assert.Matches("^[0-9a-f]{12,64}$", container!);
        string SqlitePath(string phase) => !pg && (phase is "one" or "unlink_before" or "unlink_after" or "nested_empty" or "nested_file")
            ? Path.Combine(root.FullName, "restore-" + phase, V8QuiescedLocalPair.DatabaseFile)
            : Path.Combine(root.FullName, phase + ".sqlite");
        string DbName(string phase) => "backup_" + phase;
        var srcObjects = Provider("src");
        var secondObjects = Provider("objects2");
        byte[] g1 = Enumerable.Range(0, 37).Select(i => (byte)(i * 17 + 2)).ToArray();
        byte[] g2 = Enumerable.Range(0, 4133).Select(i => (byte)(i * 31 + 7)).ToArray();
        var main = new V8FileDekContext(deployment, volume, Guid.NewGuid(), 1);
        var empty = new V8FileDekContext(deployment, volume, Guid.NewGuid(), 1);
        var enrollment = V8CommunicationIdentity.CreateEnrollment(phrase,
            V8CommunicationIdentity.CreateSalt(), 1, deployment, owner);
        var pin = new V8SlotSignerPin(owner, enrollment.Card.Fingerprint);
        using var liveRead = new CancellationTokenSource();
        var pgPublished = new List<(string Dump, byte[] Sha256)>();
        try
        {
            V8StagedObjectManifest initial, emptyManifest;
            await using (var source = Open("src"))
            {
                if (pg)
                {
                    await source.Database.OpenConnectionAsync();
                    await using var cmd = source.Database.GetDbConnection().CreateCommand();
                    cmd.CommandText = "SELECT COUNT(*) FROM pg_catalog.pg_tables WHERE schemaname = current_schema()";
                    Assert.Equal(0L, (long)(await cmd.ExecuteScalarAsync())!);
                    await source.Database.CloseConnectionAsync();
                }
                await source.Database.MigrateAsync();
                source.Users.Add(new() { Id = owner, UserName = owner, NormalizedUserName = owner.ToUpperInvariant() });
                await source.SaveChangesAsync();
                source.ChangeTracker.Clear();
                var wrap = new V8OwnerPasswordWrap("password", new("argon2id", 600_000, 65_536, 4, 4, new byte[16]),
                    new("aes-256-gcm", new byte[12], new byte[32], new byte[16]));
                Assert.Equal(V8BootstrapResult.Created, await new V8VolumeBootstrap(source).CreateAsync(deployment, owner, volume, wrap));
                Assert.Equal(V8EnrollmentResult.Created, await new V8SigningIdentityRegistry(source)
                    .RegisterOwnAsync(deployment, owner, enrollment, default));
                initial = await CommitAsync(source, main, 0, g1, "survey.bin");
                emptyManifest = await CommitAsync(source, empty, 0, Array.Empty<byte>(), "no-bytes.bin");
                Guid folder = Guid.NewGuid();
                var mkdir = V8NamespaceRecords.Seal("empty-directory", group,
                    new(deployment, volume, folder, null, null, 1, 1, 0, folder),
                    pin, phrase, enrollment.Salt, 1);
                Assert.Equal(V8DescriptorWriteResult.Written, await new V8NamespaceDirectoryStore(source)
                    .CreateRootAsync(deployment, volume, 1, owner, mkdir));
            }
            // No HTTP server, writer, maintenance job, or GC exists in this isolated capture.
            LocalStorageProvider firstObjects;
            if (pg)
            {
                firstObjects = await CaptureAndRestorePostgreSqlPairAsyncForFixture("one", 3);
            }
            else
            {
                string sourceObjects = Path.Combine(root.FullName, "src");
                const string unrelated = "v8/fixture-independent-orphan.bin";
                using (var orphan = new MemoryStream(new byte[] { 99 }))
                    Assert.True(await srcObjects.TryCreateImmutableAsync(unrelated, orphan));
                firstObjects = await CaptureAndRestoreSqlitePairAsync("one", 3);
                Assert.False(await firstObjects.ExistsAsync(unrelated));
                var expected = new V8ExpectedSnapshot(deployment, volume, 1, 4);
                string rejected = Path.Combine(root.FullName, "rejected-copy");
                await Assert.ThrowsAsync<InvalidDataException>(() => V8QuiescedLocalPair.CopyAsync(
                    SqlitePath("src"), sourceObjects, rejected, expected, pin));
                Assert.False(Directory.Exists(rejected));
                Assert.Empty(Directory.EnumerateDirectories(root.FullName, ".v8-pair-tmp-*"));
            }

            V8StagedObjectManifest latest;
            await using (var source = Open("src"))
                latest = await CommitAsync(source, main, 1, g2, null);
            await BackupRestoreAsync("two");
            await CopyObjectsAsync(secondObjects, (main, latest), (empty, emptyManifest));

            await using var first = Open("one");
            await using var second = Open("two");
            var root1 = new V8ExpectedSnapshot(deployment, volume, 1, 3);
            var root2 = root1 with { CatalogRevision = 4 };
            var v1 = await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(first, firstObjects, root1, pin);
            var v2 = await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(second, secondObjects, root2, pin);
            Assert.Equal((2, 2, 1, 2), (v1.Files, v1.NamedFiles, v1.ImmutableRootDirectories, v1.CompletedReceipts));
            Assert.Equal((2, 2, 1, 3), (v2.Files, v2.NamedFiles, v2.ImmutableRootDirectories, v2.CompletedReceipts));
            Assert.Equal(2, v1.Objects);
            Assert.Equal(3, v2.Objects);
            await Assert.ThrowsAsync<InvalidDataException>(() =>
                V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(second, firstObjects, root2, pin));

            await OpenPairAsync(first, firstObjects, g1, 1);
            await OpenPairAsync(second, secondObjects, g2, 2);

            // Derive the deliberately incomplete pair exclusively in the isolated restore DB.
            var dirs = second.Set<V8NamespaceNodeRecord>().Where(n => n.FileId == null);
            var restoredDir = await dirs.AsNoTracking().SingleAsync();
            Assert.Equal(1, await dirs.ExecuteDeleteAsync());
            await Assert.ThrowsAsync<InvalidDataException>(() =>
                V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(second, secondObjects, root2, pin));
            second.Add(restoredDir);
            await second.SaveChangesAsync();
            second.ChangeTracker.Clear();
            Assert.Equal(v2, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(second, secondObjects, root2, pin));
            Assert.Equal(v1, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(first, firstObjects, root1, pin));

            // Persist one routine root no-replace rename before capturing a third quiescent pair.
            await using (var source = Open("src"))
            {
                var nsBefore = Assert.IsType<V8NamespaceSnapshot>(await new V8NamespaceReadService(source, srcObjects)
                    .ListAsync(deployment, volume, 1, owner, null, default));
                // Older strict readers must continue to see their exact unchanged JSON shape.
                var wireOptions = new JsonSerializerOptions(JsonSerializerDefaults.Web);
                Assert.DoesNotContain("\"initialName\":", JsonSerializer.Serialize(nsBefore, wireOptions));
                var signedBefore = nsBefore.Entries.Single(e => e.Name.Mutation.FileId == main.FileId).Name;
                var verifiedBefore = V8NamespaceProjection.Open(nsBefore, deployment, volume, 1, pin, enrollment.Card, group)
                    .Entries.Single(e => e.RelativePath == "survey.bin");
                var renameCoordinates = signedBefore.Mutation with
                {
                    NodeRevision = 2, ContentGeneration = 2, OperationId = Guid.NewGuid()
                };
                var taken = V8NamespaceRecords.Seal("no-bytes.bin", group, renameCoordinates,
                    pin, phrase, enrollment.Salt, 1);
                var destination = V8NamespaceRecords.Seal("renamed-survey.bin", group, renameCoordinates,
                    pin, phrase, enrollment.Salt, 1);
                var store = new V8RootNoReplaceRenameStore(source);
                int fileReceiptCount = await source.Set<V8SaveOperationReceipt>().CountAsync();
                Assert.Equal(V8DescriptorWriteResult.Conflict, await store.RenameFirstRootFileAsync(owner, signedBefore, taken));
                Assert.Empty(await source.Set<V8NamespaceRenameReceiptRecord>().ToListAsync());
                Assert.Equal(4L, (await source.V8VolumeAuthorities.AsNoTracking().SingleAsync()).CatalogRevision);
                Assert.Equal(V8DescriptorWriteResult.Written, await store.RenameFirstRootFileAsync(owner, signedBefore, destination));

                await using var fresh = Open("src");
                Assert.Equal(V8DescriptorWriteResult.AlreadyWritten,
                    await new V8RootNoReplaceRenameStore(fresh).RenameFirstRootFileAsync(owner, signedBefore, destination));
                Assert.Equal(5L, (await fresh.V8VolumeAuthorities.AsNoTracking().SingleAsync()).CatalogRevision);
                var receipt = await fresh.Set<V8NamespaceRenameReceiptRecord>().AsNoTracking().SingleAsync();
                Assert.Equal((renameCoordinates.OperationId, 2L, 5L), (receipt.OperationId, receipt.ObservedContentGeneration, receipt.CatalogRevision));
                var row = await fresh.Set<V8NamespaceNodeRecord>().AsNoTracking().SingleAsync(n => n.FileId == main.FileId);
                var signedAfter = Assert.IsType<V8AuthenticatedNamespaceRecord>(V8AtomicNamedCreate.Unpack(row, owner));
                Assert.Equal("renamed-survey.bin", V8NamespaceRecords.Open(renameCoordinates, pin, enrollment.Card, signedAfter, group));
                Assert.Equal(fileReceiptCount, await fresh.Set<V8SaveOperationReceipt>().CountAsync());
                var current = Assert.IsType<V8FileDescriptor>(await new V8FileDescriptorStore(fresh)
                    .ReadCommittedOwnAsync(main, owner, 2, default));
                Assert.True(current.HasAtomicOwnerProof);
                Assert.Equal(signedBefore.Mutation.OperationId, current.Manifest!.InitialNameSaveId);
                Assert.Equal(V8AtomicNamedCreate.Digest(signedBefore), current.Manifest.NamedCreateSha256);
                var scope = new V8PinnedReadScope(main, 2);
                var descriptor = V8ReadManifestCommitment.OpenVerifiedLayout(scope, verifiedBefore.VerifiedMetadata!, current.Dek,
                    group, current.Manifest.Chunks.Select(c => new V8PinnedChunkMetadata(c.Ordinal, 0, Convert.ToHexString(c.Sha256))).ToArray());
                using var reader = V8PinnedFileReader.Open(scope, descriptor, group, async (request, dst, ct) =>
                {
                    var encrypted = Assert.IsType<byte[]>(await srcObjects.ReadAsync(current.Manifest.Key(main, request.Ordinal), ct));
                    encrypted.AsSpan().CopyTo(dst.Span);
                    return new(request, encrypted.Length);
                }, liveRead.Token);
                byte[] actual = new byte[g2.Length];
                Assert.Equal(g2.Length, await reader.ReadAsync(0, actual));
                Assert.Equal(SHA256.HashData(g2), SHA256.HashData(actual));
                var listed = Assert.IsType<V8NamespaceSnapshot>(await new V8NamespaceReadService(fresh, srcObjects)
                    .ListAsync(deployment, volume, 1, owner, null, default));
                Assert.Contains("\"initialName\":", JsonSerializer.Serialize(listed, wireOptions));
                var views = V8NamespaceProjection.Open(listed, deployment, volume, 1, pin, enrollment.Card, group);
                Assert.DoesNotContain(views.Entries, entry => entry.RelativePath == "survey.bin");
                var renamedEntry = Assert.Single(views.Entries.Where(entry => entry.RelativePath == "renamed-survey.bin"));
                Assert.Equal(new V8PinnedReadScope(main, 2), renamedEntry.FileScope);
                Assert.Equal(verifiedBefore.VerifiedMetadata, renamedEntry.VerifiedMetadata);
                Console.WriteLine($"V8_RENAME_{(pg ? "PG" : "SQLITE")}_VERIFIED_NEW_NAME");

                Console.WriteLine($"V8_RENAME_{(pg ? "PG" : "SQLITE")}_4133_SHA {Convert.ToHexString(SHA256.HashData(actual))}");
            }
            // Same-cut database and object capture, followed by a genuinely fresh independent restore.
            await BackupRestoreAsync("three");
            var thirdObjects = Provider("objects3");
            await CopyObjectsAsync(thirdObjects, (main, latest), (empty, emptyManifest));
            await using var third = Open("three");
            var root3 = root2 with { CatalogRevision = 5 };
            var v3 = await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(third, thirdObjects, root3, pin);
            Assert.Equal((2, 2, 1, 3, 1), (v3.Files, v3.NamedFiles, v3.ImmutableRootDirectories,
                v3.CompletedReceipts, v3.RootFileRenames));
            Assert.Equal(v2.CiphertextBytes, v3.CiphertextBytes);
            Assert.Equal(v2.Objects, v3.Objects);
            await Assert.ThrowsAsync<InvalidDataException>(() =>
                V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(third, firstObjects, root3, pin));
            Assert.Equal(v1, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(first, firstObjects, root1, pin));
            Assert.Equal(v2, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(second, secondObjects, root2, pin));
            await OpenPairAsync(third, thirdObjects, g2, 2, "renamed-survey.bin");
            var restored = Assert.IsType<V8NamespaceSnapshot>(await new V8NamespaceReadService(third, thirdObjects)
                .ListAsync(deployment, volume, 1, owner, null, default));
            var names = V8NamespaceProjection.Open(restored, deployment, volume, 1, pin, enrollment.Card, group);
            Assert.DoesNotContain(names.Entries, e => e.RelativePath == "survey.bin");
            Console.WriteLine($"V8_PAIR_RESTORED_RENAME_{(pg ? "PG" : "SQLITE")}_4133_SHA {Convert.ToHexString(SHA256.HashData(g2))}");
            // Exercise a separate unrenamed root file without changing either tested backup pair.
            var retired = new V8FileDekContext(deployment, volume, Guid.NewGuid(), 1);
            V8StagedObjectManifest retained;
            V8RootFileUnlinkProof unlink;
            await using (var source = Open("src"))
            {
                retained = await CommitAsync(source, retired, 0, g2, "unlink-candidate.bin");
                var baseRow = await source.Set<V8NamespaceNodeRecord>().AsNoTracking()
                    .SingleAsync(row => row.FileId == retired.FileId);
                var signed = Assert.IsType<V8AuthenticatedNamespaceRecord>(V8AtomicNamedCreate.Unpack(baseRow, owner));
                unlink = V8NamespaceRecords.SealRootUnlink(signed, 1, Guid.NewGuid(),
                    pin, phrase, enrollment.Salt, 1);
                Assert.True(V8NamespaceRecords.VerifyRootUnlink(unlink, pin, enrollment.Card));
            }
            // Quiesce and capture the complete pre-delete file set, including the future terminal file.
            LocalStorageProvider beforeUnlink;
            if (pg)
            {
                beforeUnlink = await CaptureAndRestorePostgreSqlPairAsyncForFixture("unlink_before", 6);
            }
            else
                beforeUnlink = await CaptureAndRestoreSqlitePairAsync("unlink_before", 6);
            var aborted = new AbortTombstoneCommit();
            await using (var aborting = Open("src", aborted))
                await Assert.ThrowsAsync<UnlinkFixtureTransactionAborted>(() =>
                    new V8RootFileUnlinkStore(aborting).UnlinkAsync(owner, unlink));
            await using (var source = Open("src"))
            {
                Assert.Equal(6L, (await source.V8VolumeAuthorities.AsNoTracking().SingleAsync()).CatalogRevision);
                Assert.Empty(await source.Set<V8NamespaceFileTombstoneRecord>().ToListAsync());
                Assert.True(await source.Set<V8NamespaceNodeRecord>().AnyAsync(row => row.FileId == retired.FileId));
                Assert.Equal(V8DescriptorWriteResult.Written, await new V8RootFileUnlinkStore(source).UnlinkAsync(owner, unlink));
            }
            await using (var fresh = Open("src"))
            {
                Assert.Equal(7L, (await fresh.V8VolumeAuthorities.AsNoTracking().SingleAsync()).CatalogRevision);
                Assert.Equal(V8DescriptorWriteResult.AlreadyWritten, await new V8RootFileUnlinkStore(fresh).UnlinkAsync(owner, unlink));
                Assert.Equal(7L, (await fresh.V8VolumeAuthorities.AsNoTracking().SingleAsync()).CatalogRevision);
                Assert.False(await fresh.Set<V8NamespaceNodeRecord>().AnyAsync(row => row.FileId == retired.FileId));
                var terminal = await fresh.Set<V8NamespaceFileTombstoneRecord>().AsNoTracking().SingleAsync();
                Assert.Equal((retired.FileId, unlink.OperationId, 1L, 7L),
                    (terminal.FileId, terminal.OperationId, terminal.ObservedContentGeneration, terminal.CatalogRevision));
                Assert.True(await fresh.Set<V8FileDescriptorRecord>().AnyAsync(row => row.FileId == retired.FileId && row.Generation == 1));
                Assert.True(await fresh.Set<V8SaveOperationReceipt>().AnyAsync(row => row.FileId == retired.FileId && row.CompletedGeneration == 1));
                foreach (var chunk in retained.Chunks)
                {
                    byte[] ciphertext = Assert.IsType<byte[]>(await srcObjects.ReadAsync(retained.Key(retired, chunk.Ordinal), default));
                    Assert.Equal(chunk.Length, ciphertext.Length);
                    Assert.Equal(chunk.Sha256, SHA256.HashData(ciphertext));
                }

                var after = Assert.IsType<V8NamespaceSnapshot>(await new V8NamespaceReadService(fresh, srcObjects)
                    .ListAsync(deployment, volume, 1, owner, null, default));
                var afterNames = V8NamespaceProjection.Open(after, deployment, volume, 1, pin, enrollment.Card, group);
                Assert.DoesNotContain(afterNames.Entries, entry => entry.RelativePath == "unlink-candidate.bin");
                Assert.Null(await new V8FileDescriptorStore(fresh).ReadCommittedOwnAsync(retired, owner, 1));
                await CommitAsync(fresh, retired, 1, g2, null, mustRefuseTombstone: true);

                // Separate matched DB and immutable-object capture after unlink, before name recreation.
                LocalStorageProvider afterObjects;
                if (pg)
                {
                    await fresh.Database.CloseConnectionAsync();
                    afterObjects = await CaptureAndRestorePostgreSqlPairAsyncForFixture("unlink_after", 7);
                }
                else
                    afterObjects = await CaptureAndRestoreSqlitePairAsync("unlink_after", 7);
                await using var oldPair = Open("unlink_before");
                await using var newPair = Open("unlink_after");
                var priorScope = root2 with { CatalogRevision = 6 };
                var afterScope = root2 with { CatalogRevision = 7 };
                var priorProof = await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(oldPair, beforeUnlink, priorScope, pin);
                var afterProof = await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(newPair, afterObjects, afterScope, pin);
                Assert.Equal((0, 1), (priorProof.TerminalUnlinks, afterProof.TerminalUnlinks));
                Assert.Equal((priorProof.Files, priorProof.Objects, priorProof.CiphertextBytes),
                    (afterProof.Files, afterProof.Objects, afterProof.CiphertextBytes));
                await OpenPairAsync(oldPair, beforeUnlink, g2, 1, "unlink-candidate.bin");
                await OpenPairAsync(oldPair, beforeUnlink, g2, 2, "renamed-survey.bin");
                await OpenPairAsync(newPair, afterObjects, g2, 2, "renamed-survey.bin");
                var restoredAfter = Assert.IsType<V8NamespaceSnapshot>(await new V8NamespaceReadService(newPair, afterObjects)
                    .ListAsync(deployment, volume, 1, owner, null, default));
                Assert.DoesNotContain(V8NamespaceProjection.Open(restoredAfter, deployment, volume, 1, pin, enrollment.Card, group)
                    .Entries, e => e.RelativePath == "unlink-candidate.bin");
                Assert.Null(await new V8FileDescriptorStore(newPair).ReadCommittedOwnAsync(retired, owner, 1));
                // A complete matching pair still carries the exact former object bytes.
                foreach (var chunk in retained.Chunks)
                {
                    byte[] cipher = Assert.IsType<byte[]>(await afterObjects.ReadAsync(retained.Key(retired, chunk.Ordinal), default));
                    Assert.Equal(chunk.Length, cipher.Length);
                    Assert.Equal(chunk.Sha256, SHA256.HashData(cipher));
                }
                await Assert.ThrowsAsync<InvalidDataException>(() =>
                    V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(newPair, secondObjects, afterScope, pin));
                Assert.Equal(priorProof, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(oldPair, beforeUnlink, priorScope, pin));
                Console.WriteLine($"V8_UNLINK_PAIRED_{(pg ? "PG" : "SQLITE")}_GUARD_SHA {Convert.ToHexString(SHA256.HashData(g2))}");

                var replacement = new V8FileDekContext(deployment, volume, Guid.NewGuid(), 1);
                var replacementManifest = await CommitAsync(fresh, replacement, 0, g1, "unlink-candidate.bin");
                var recreated = Assert.IsType<V8NamespaceSnapshot>(await new V8NamespaceReadService(fresh, srcObjects)
                    .ListAsync(deployment, volume, 1, owner, null, default));
                var entry = Assert.Single(V8NamespaceProjection.Open(recreated, deployment, volume, 1, pin, enrollment.Card, group)
                    .Entries.Where(e => e.RelativePath == "unlink-candidate.bin"));
                Assert.Equal(replacement.FileId, entry.FileScope!.File.FileId);
                Assert.Null(await new V8FileDescriptorStore(fresh).ReadCommittedOwnAsync(retired, owner, 1));
                Assert.Equal(8L, recreated.CatalogRevision);
                Console.WriteLine($"V8_UNLINK_{(pg ? "PG" : "SQLITE")}_ATOMIC_ROLLBACK_REPLAY_RETAINED_OBJECTS");
                Console.WriteLine($"V8_UNLINK_{(pg ? "PG" : "SQLITE")}_VISIBLE_AND_FENCES_OLD_ID");

                Guid parentNode = Guid.NewGuid(), childNode = Guid.NewGuid();
                var parent = V8NamespaceRecords.Seal("nested-dir-parent", group,
                    new(deployment, volume, parentNode, null, null, 1, 1, 0, parentNode), pin, phrase, enrollment.Salt, 1);
                var child = V8NamespaceRecords.Seal("nested-dir-empty", group,
                    new(deployment, volume, childNode, parentNode, null, 1, 1, 0, childNode), pin, phrase, enrollment.Salt, 1);
                var directories = new V8NamespaceDirectoryStore(fresh);
                Assert.Equal(V8DescriptorWriteResult.Written, await directories.CreateRootAsync(deployment, volume, 1, owner, parent));
                Assert.Equal(V8DescriptorWriteResult.Written, await directories.CreateRootChildAsync(deployment, volume, 1, owner, child));
                Assert.Equal(V8DescriptorWriteResult.AlreadyWritten, await directories.CreateRootChildAsync(deployment, volume, 1, owner, child));

                LocalStorageProvider nestedFiles;
                if (pg)
                {
                    nestedFiles = Provider("objects-nested-dir");
                    await BackupRestoreAsync("nested_empty");
                    await CopyObjectsAsync(nestedFiles, (main, latest), (empty, emptyManifest),
                        (retired, retained), (replacement, replacementManifest));
                }
                else nestedFiles = await CaptureAndRestoreSqlitePairAsync("nested_empty", 10);
                await using var independentlyRestored = Open("nested_empty");
                var verifiedNested = await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(independentlyRestored,
                    nestedFiles, new(deployment, volume, 1, 10), pin);
                Assert.Equal((2, 1, 1, 1), (verifiedNested.ImmutableRootDirectories, verifiedNested.ImmutableChildDirectories,
                    verifiedNested.TerminalUnlinks, verifiedNested.RootFileRenames));
                var nesting = Assert.IsType<V8NamespaceSnapshot>(await new V8NamespaceReadService(independentlyRestored, nestedFiles)
                    .ListAsync(deployment, volume, 1, owner, null, default));
                var listedNested = V8NamespaceProjection.Open(nesting, deployment, volume, 1, pin, enrollment.Card, group);
                const string nested = "nested-dir-parent/nested-dir-empty";
                Assert.Null(Assert.Single(listedNested.Entries.Where(e => e.RelativePath == nested)).FileScope);
                Assert.DoesNotContain(listedNested.Entries, e => e.RelativePath.StartsWith(nested + "/", StringComparison.Ordinal));
                await OpenPairAsync(independentlyRestored, nestedFiles, g2, 2, "renamed-survey.bin");
                Console.WriteLine($"V8_PAIRED_NESTED_MKDIR_{(pg ? "PG" : "SQLITE")}_EMPTY_GUARD_SHA {Convert.ToHexString(SHA256.HashData(g2))}");
                var deeper = new V8FileDekContext(deployment, volume, Guid.NewGuid(), 1);
                var nestedInitial = await CommitAsync(fresh, deeper, 0, g1, "two-deep.bin",
                    parent: childNode, nameParentDepth: 2);
                Assert.Single(nestedInitial.Chunks);
                var nestedLatest = await CommitAsync(fresh, deeper, 1, g2, null);

                LocalStorageProvider nestedPairObjects;
                if (pg)
                {
                    await BackupRestoreAsync("nested_file");
                    nestedPairObjects = Provider("objects-nested-file");
                    await CopyObjectsAsync(nestedPairObjects, (main, latest), (empty, emptyManifest),
                        (retired, retained), (replacement, replacementManifest), (deeper, nestedLatest));
                }
                else nestedPairObjects = await CaptureAndRestoreSqlitePairAsync("nested_file", 12);
                await using var deepPair = Open("nested_file");
                var deepPairResult = await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(deepPair,
                    nestedPairObjects, new(deployment, volume, 1, 12), pin);
                Assert.Equal((2, 1, 1, 1), (deepPairResult.ImmutableRootDirectories,
                    deepPairResult.ImmutableChildDirectories, deepPairResult.TerminalUnlinks, deepPairResult.RootFileRenames));
                await OpenPairAsync(deepPair, nestedPairObjects, g2, 2, nested + "/two-deep.bin");
                await OpenPairAsync(deepPair, nestedPairObjects, g2, 2, "renamed-survey.bin");
                Assert.Equal(verifiedNested, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(independentlyRestored,
                    nestedFiles, new(deployment, volume, 1, 10), pin));
                Console.WriteLine($"V8_PAIRED_DEEPER_FILE_{(pg ? "PG" : "SQLITE")}_4133_SHA {Convert.ToHexString(SHA256.HashData(g2))}");



            }
            if (Environment.GetEnvironmentVariable("CISTANAS_QA_CERTIFY_TERMINAL") == "1")
            {
                var pending = new V8UploadAdmissionRecord
                {
                    DeploymentId=deployment, VolumeId=volume, FileId=Guid.NewGuid(), SaveId=Guid.NewGuid(),
                    OwnerId=owner, KeyEpoch=1, ExpectedGeneration=0, ChunkCount=1, ReservedBytes=64,
                    ExpiresAtUnixMilliseconds=DateTimeOffset.UtcNow.AddMinutes(10).ToUnixTimeMilliseconds(),
                    ChunkLayout=[64,0,0,0], IntentSha256=SHA256.HashData(new byte[] { 3 })
                };
                second.Add(pending);
                await second.SaveChangesAsync();
                var ordinal = new V8UploadOrdinalRecord
                {
                    DeploymentId=deployment, VolumeId=volume, FileId=pending.FileId, SaveId=pending.SaveId,
                    Ordinal=0, Length=64, CiphertextSha256=SHA256.HashData(new byte[64])
                };
                second.Add(ordinal);
                await second.SaveChangesAsync();
                var pendingScope = new V8FileDekContext(deployment,volume,pending.FileId,1);
                var pendingObject = V8StagedObjectManifest.ObjectKey(pendingScope,pending.SaveId,0);
                using (var staged = new MemoryStream(new byte[64]))
                    Assert.True(await secondObjects.TryCreateImmutableAsync(pendingObject,staged,default));
                var refused = await Assert.ThrowsAsync<InvalidDataException>(() =>
                    V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(second,secondObjects,root2,pin));
                Assert.Contains("unfinished admitted save",refused.Message,StringComparison.Ordinal);
                var old = await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(first,firstObjects,root1,pin);
                var chargedCount = await second.Set<V8UploadAdmissionRecord>().CountAsync();
                var chargedBytes = await second.Set<V8UploadAdmissionRecord>().SumAsync(a=>a.ReservedBytes);
                var completed = await second.Set<V8SaveOperationReceipt>().CountAsync();
                var ordinalCount = await second.Set<V8UploadOrdinalRecord>().CountAsync();
                Task<V8OfflineTerminalUploadAdmissions.Result> Certify(bool stopped, Guid file, Guid save) =>
                    V8OfflineTerminalUploadAdmissions.CertifyAsync(second,first,firstObjects,root1,root2,pin,file,save,stopped);
                Assert.Equal(V8OfflineTerminalUploadAdmissions.Result.Refused,await Certify(true,pending.FileId,pending.SaveId));
                pending.IsExpired = true;
                await second.SaveChangesAsync();
                Assert.Equal(V8OfflineTerminalUploadAdmissions.Result.Refused,await Certify(false,pending.FileId,pending.SaveId));
                await Assert.ThrowsAsync<InvalidDataException>(() => V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(second,secondObjects,root2,pin));
                Assert.Equal(V8OfflineTerminalUploadAdmissions.Result.Refused,await Certify(true,main.FileId,latest.SaveId));
                Assert.Equal(V8OfflineTerminalUploadAdmissions.Result.Certified,await Certify(true,pending.FileId,pending.SaveId));
                Assert.Equal(V8OfflineTerminalUploadAdmissions.Result.AlreadyCertified,await Certify(true,pending.FileId,pending.SaveId));
                Assert.Equal(chargedCount,await second.Set<V8UploadAdmissionRecord>().CountAsync());
                Assert.Equal(chargedBytes,await second.Set<V8UploadAdmissionRecord>().SumAsync(a=>a.ReservedBytes));
                Assert.Equal(completed,await second.Set<V8SaveOperationReceipt>().CountAsync());
                Assert.Equal(ordinalCount,await second.Set<V8UploadOrdinalRecord>().CountAsync());
                Assert.Equal(new byte[64],await secondObjects.ReadAsync(pendingObject,default));

                // Capture the terminal DB through the actual provider restore path, copy only verified
                // current ciphertext, independently verify and read prior/current pairs. No deletion.
                var restoredObjects = Provider("terminal-objects");
                var pair = await V8PairedSnapshotVerifier.CopyVerifiedSignedNamespaceAsync(second,secondObjects,restoredObjects,root2,pin,default);
                Assert.Equal(1,pair.TerminalAdmissions);
                Assert.False(await restoredObjects.ExistsAsync(pendingObject));
                await BackupRestoreAsync("terminal","two");
                await using var terminal = Open("terminal");
                Assert.Equal(pair,await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(terminal,restoredObjects,root2,pin));
                Assert.Equal(old,await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(first,firstObjects,root1,pin));
                await OpenPairAsync(first,firstObjects,g1,1);
                await OpenPairAsync(terminal,restoredObjects,g2,2);
                string priorRoot=JsonSerializer.Deserialize<string[]>(firstObjects.RecoveryIdentity)![1];
                var sourcePair=new V8OfflineTerminalReclaimPlan.Pair(second,Path.Combine(root.FullName,"objects2"),root2);
                var previousPair=new V8OfflineTerminalReclaimPlan.Pair(first,priorRoot,root1);
                var freshPair=new V8OfflineTerminalReclaimPlan.Pair(terminal,Path.Combine(root.FullName,"terminal-objects"),root2);
                Assert.Null(await V8OfflineTerminalReclaimPlan.InspectAsync(sourcePair,previousPair,freshPair,pin,pending.FileId,pending.SaveId,false));
                Assert.Null(await V8OfflineTerminalReclaimPlan.InspectAsync(sourcePair,previousPair,freshPair,pin,main.FileId,latest.SaveId,true));
                Assert.Null(await V8OfflineTerminalReclaimPlan.InspectAsync(sourcePair,previousPair,sourcePair,pin,pending.FileId,pending.SaveId,true));
                var plan=Assert.IsType<V8OfflineTerminalReclaimPlan.Plan>(await V8OfflineTerminalReclaimPlan.InspectAsync(
                    sourcePair,previousPair,freshPair,pin,pending.FileId,pending.SaveId,true));
                var exact=Assert.Single(plan.PresentAndMatched);
                Assert.Equal((0,pendingObject,64,Convert.ToHexString(SHA256.HashData(new byte[64]))),
                    (exact.Ordinal,exact.ExactKey,exact.Length,exact.Sha256));
                Assert.Empty(plan.AbsentAtInspection);
                Assert.Equal(64L,plan.RetainedBytes);
                Assert.Equal(new byte[64],await secondObjects.ReadAsync(pendingObject));
                Assert.Equal(chargedBytes,await second.Set<V8UploadAdmissionRecord>().SumAsync(a=>a.ReservedBytes));
                Console.WriteLine($"V8_LOCAL_RECLAIM_PLAN_ONLY {(pg?"PG":"SQLITE")} candidates=1 matching_bytes=64 deleted=0 credited=0");
                Console.WriteLine($"V8_CERTIFIED_TERMINAL_PAIR_{(pg?"PG":"SQLITE")} charged_anchors={chargedCount} charged_bytes={chargedBytes} ordinals={ordinalCount} receipts={completed} certified=1 prior_sha={Convert.ToHexString(SHA256.HashData(g1))} live_sha={Convert.ToHexString(SHA256.HashData(g2))}");
            }
            Console.WriteLine($"V8_PAIR_RESTORE_{(pg ? "PG" : "SQLITE")}_37_SHA {Convert.ToHexString(SHA256.HashData(g1))}");
            Console.WriteLine($"V8_PAIR_RESTORE_{(pg ? "PG" : "SQLITE")}_4133_SHA {Convert.ToHexString(SHA256.HashData(g2))}");
            Console.WriteLine("V8_PAIR_RESTORE_EMPTY_FILE_AND_DIRECTORY");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(group);
            CryptographicOperations.ZeroMemory(phrase);
            root.Delete(recursive: true);
        }

        LocalStorageProvider Provider(string name) => new(Path.Combine(root.FullName, name), enableImmutableCreate: true);

        AppDbContext Open(string phase, SaveChangesInterceptor? interceptor = null)
        {
            var opts = new DbContextOptionsBuilder<AppDbContext>();
            if (pg)
            {
                var pgOptions = new NpgsqlConnectionStringBuilder(Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_PG"));
                Assert.Equal("127.0.0.1", pgOptions.Host);
                Assert.Equal("backup_src", pgOptions.Database);
                Assert.Equal("fixture", pgOptions.Username);
                pgOptions.Database = DbName(phase);
                pgOptions.Pooling = false;
                opts.UseNpgsql(pgOptions.ConnectionString, m => m.MigrationsAssembly("CistaNAS.Web.Migrations.PostgreSql"));
            }
            else opts.UseSqlite($"Data Source={SqlitePath(phase)};Pooling=False", m =>
                m.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite"));
            if (interceptor is not null) opts.AddInterceptors(interceptor);
            return new(opts.Options);
        }

        async Task<V8StagedObjectManifest> CommitAsync(AppDbContext db, V8FileDekContext file, long expected,
            byte[] bytes, string? name, bool mustRefuseTombstone = false, Guid? parent = null, int? nameParentDepth = null)
        {
            const int chunkSize = 4096;
            Guid save = Guid.NewGuid();
            byte[] dekBytes = E2eeCrypto.GenerateMasterKey();
            try
            {
                byte[] salt = RandomNumberGenerator.GetBytes(E2eeCrypto.SaltSize);
                var scope = new V8PinnedReadScope(file, expected + 1);
                var refs = new List<V8StagedObjectReference>();
                var metadata = new List<V8PinnedChunkMetadata>();
                var upload = new List<byte[]>();
                for (int i = 0, n = Math.Max(1, (bytes.Length + chunkSize - 1) / chunkSize); i < n; i++)
                {
                    byte[] plain = bytes.AsSpan(i * chunkSize, Math.Min(chunkSize, bytes.Length - i * chunkSize)).ToArray();
                    try { upload.Add(E2eeCrypto.EncryptChunk(plain, dekBytes, i, salt, i == 0, algorithm: "chacha20-poly1305")); }
                    finally { CryptographicOperations.ZeroMemory(plain); }
                    byte[] hash = SHA256.HashData(upload[i]);
                    refs.Add(new(i, upload[i].Length, hash));
                    metadata.Add(new(i, 0, Convert.ToHexString(hash)));
                }
                var layout = V8ReadManifestCommitment.Create(scope, bytes.Length, chunkSize, Convert.ToHexString(salt), metadata);
                byte[] opaque = E2eeCrypto.EncryptChunk(JsonSerializer.SerializeToUtf8Bytes(layout), dekBytes,
                    int.MaxValue, [], false, algorithm: "chacha20-poly1305");
                var signed = V8CommunicationIdentity.SignFileProof(phrase, enrollment.Salt, 1, deployment, pin, scope, opaque);
                var named = name is null ? null : V8NamespaceRecords.Seal(name, group,
                    new(deployment, volume, Guid.NewGuid(), parent, file.FileId, 1, 1, 1, save),
                    pin, phrase, enrollment.Salt, 1);
                var draft = new V8AdmissionPlan(file, save, expected, refs.Select(x => x.Length).ToArray(), opaque,
                    V8FileDekRecords.Wrap(dekBytes, group, file), signed, named, nameParentDepth);
                var staging = new V8AdmittedObjectStaging(new(db), new(db), srcObjects);
                var admitted = await staging.BeginAsync(draft, owner);
                if (mustRefuseTombstone)
                {
                    Assert.Equal(V8AdmissionResult.Denied, admitted);
                    return new V8StagedObjectManifest(save, refs.ToArray());
                }
                Assert.Equal(V8AdmissionResult.Bound, admitted);
                foreach (var entry in refs)
                    Assert.Equal(V8AdmissionResult.Bound, await staging.StageOrdinalAsync(
                        new(file, save, entry.Ordinal, entry.Length, entry.Sha256), owner, upload[entry.Ordinal]));
                var manifest = new V8StagedObjectManifest(save, refs.ToArray());
                Assert.Equal(V8DescriptorWriteResult.Written, (await staging.PublishAsync(draft, owner, manifest)).Status);
                return manifest;
            }
            finally { CryptographicOperations.ZeroMemory(dekBytes); }
        }

        async Task CopyObjectsAsync(LocalStorageProvider target,
            params (V8FileDekContext File, V8StagedObjectManifest Manifest)[] current)
        {
            foreach (var (file, manifest) in current)
            foreach (var c in manifest.Chunks)
            {
                string key = manifest.Key(file, c.Ordinal);
                using var data = new MemoryStream(Assert.IsType<byte[]>(await srcObjects.ReadAsync(key, default)));
                Assert.True(await target.TryCreateImmutableAsync(key, data, default));
            }
        }

        async Task OpenPairAsync(AppDbContext db, LocalStorageProvider objects, byte[] expected, long generation,
            string mainName = "survey.bin")
        {
            var ns = Assert.IsType<V8NamespaceSnapshot>(await new V8NamespaceReadService(db, objects)
                .ListAsync(deployment, volume, 1, owner, null, default));
            var projected = V8NamespaceProjection.Open(ns, deployment, volume, 1, pin, enrollment.Card, group);
            Assert.Null(Assert.Single(projected.Entries.Where(x => x.RelativePath == "empty-directory")).FileScope);
            await ReadFileAsync(mainName, expected, generation);
            await ReadFileAsync("no-bytes.bin", Array.Empty<byte>(), 1);

            async Task ReadFileAsync(string name, byte[] clear, long contentGeneration)
            {
                var entry = Assert.Single(projected.Entries.Where(x => x.RelativePath == name));
                var scope = Assert.IsType<V8PinnedReadScope>(entry.FileScope);
                Assert.Equal(contentGeneration, scope.ContentGeneration);
                var row = Assert.IsType<V8FileDescriptor>(await new V8FileDescriptorStore(db)
                    .ReadCommittedOwnAsync(scope.File, owner, contentGeneration, default));
                var wire = row.Manifest!;
                var descriptor = V8ReadManifestCommitment.OpenVerifiedLayout(scope, entry.VerifiedMetadata!, row.Dek,
                    group, wire.Chunks.Select(c => new V8PinnedChunkMetadata(c.Ordinal, 0, Convert.ToHexString(c.Sha256))).ToArray());
                using var reader = V8PinnedFileReader.Open(scope, descriptor, group, async (request, dst, ct) =>
                {
                    byte[] encrypted = Assert.IsType<byte[]>(await objects.ReadAsync(wire.Key(scope.File, request.Ordinal), ct));
                    encrypted.AsSpan().CopyTo(dst.Span);
                    return new(request, encrypted.Length);
                }, liveRead.Token);
                byte[] actual = new byte[clear.Length];
                Assert.Equal(clear.Length, reader.Length);
                Assert.Equal(clear.Length, await reader.ReadAsync(0, actual));
                Assert.Equal(SHA256.HashData(clear), SHA256.HashData(actual));
            }
        }

        async Task<LocalStorageProvider> CaptureAndRestoreSqlitePairAsync(string phase, long revision)
        {
            var expected = new V8ExpectedSnapshot(deployment, volume, 1, revision);
            string backup = Path.Combine(root.FullName, "backup-" + phase);
            string restore = Path.Combine(root.FullName, "restore-" + phase);
            var captured = await V8QuiescedLocalPair.CopyAsync(
                SqlitePath("src"), Path.Combine(root.FullName, "src"), backup, expected, pin);
            Assert.True(File.Exists(Path.Combine(backup, V8QuiescedLocalPair.ReceiptFile)));
            if (!OperatingSystem.IsWindows())
                Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute,
                    File.GetUnixFileMode(backup));
            var recovered = await V8QuiescedLocalPair.CopyAsync(
                Path.Combine(backup, V8QuiescedLocalPair.DatabaseFile),
                Path.Combine(backup, V8QuiescedLocalPair.ObjectsDirectory), restore, expected, pin);
            Assert.Equal(captured, recovered);
            Console.WriteLine($"V8_QUIESCED_SQLITE_PAIRED_COPY phase={phase} revision={revision} objects={captured.Objects} unlinks={captured.TerminalUnlinks}");
            return new LocalStorageProvider(Path.Combine(restore, V8QuiescedLocalPair.ObjectsDirectory));
        }

        Task<LocalStorageProvider> CaptureAndRestorePostgreSqlPairAsyncForFixture(string phase, long revision)
            => CaptureAndRestorePostgreSqlPairAsync(root, srcObjects, phase, new(deployment, volume, 1, revision),
                pin, name => Open(name), ContainerAsync, pgPublished);

        async Task BackupRestoreAsync(string phase,string fromPhase="src")
        {
            if (!pg)
            {
                using var from = new SqliteConnection($"Data Source={SqlitePath(fromPhase)};Mode=ReadOnly;Pooling=False");
                using var to = new SqliteConnection($"Data Source={SqlitePath(phase)};Pooling=False");
                from.Open(); to.Open(); from.BackupDatabase(to);
                return;
            }
            string artifact = Path.Combine(root.FullName, phase + ".dump");
            await using (var destination = File.Create(artifact))
                await ContainerAsync(null, destination, "pg_dump", "-U", "fixture", "-Fc", "--no-owner",
                    "--no-privileges", "-d", DbName(fromPhase));
            await ContainerAsync(null, null, "createdb", "-U", "fixture", DbName(phase));
            await using var input = File.OpenRead(artifact);
            await ContainerAsync(input, null, "pg_restore", "-U", "fixture", "-d", DbName(phase),
                "--exit-on-error", "--single-transaction", "--no-owner", "--no-privileges");
        }

        async Task ContainerAsync(Stream? input, Stream? output, params string[] cmd)
        {
            var info = new ProcessStartInfo("docker") { UseShellExecute = false, RedirectStandardError = true,
                RedirectStandardInput = input is not null, RedirectStandardOutput = true };
            info.ArgumentList.Add("exec");
            if (input is not null) info.ArgumentList.Add("-i");
            info.ArgumentList.Add(container!);
            foreach (var arg in cmd) info.ArgumentList.Add(arg);
            using var process = Process.Start(info) ?? throw new IOException("Could not run disposable PostgreSQL fixture.");
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var err = process.StandardError.ReadToEndAsync(timeout.Token);
            var drain = process.StandardOutput.BaseStream.CopyToAsync(output ?? Stream.Null, timeout.Token);
            if (input is not null)
            {
                await input.CopyToAsync(process.StandardInput.BaseStream, timeout.Token);
                process.StandardInput.Close();
            }
            await Task.WhenAll(process.WaitForExitAsync(timeout.Token), drain, err);
            Assert.True(process.ExitCode == 0, "Disposable PostgreSQL backup/restore command failed.");
        }
    }
    private sealed class UnlinkFixtureTransactionAborted : IOException { }

    private sealed class AbortTombstoneCommit : SaveChangesInterceptor
    {
        public override ValueTask<InterceptionResult<int>> SavingChangesAsync(DbContextEventData eventData,
            InterceptionResult<int> result, CancellationToken cancellationToken = default)
        {
            if (eventData.Context!.ChangeTracker.Entries<V8NamespaceFileTombstoneRecord>()
                .Any(entry => entry.State == EntityState.Added)) throw new UnlinkFixtureTransactionAborted();
            return base.SavingChangesAsync(eventData, result, cancellationToken);
        }
    }
}
