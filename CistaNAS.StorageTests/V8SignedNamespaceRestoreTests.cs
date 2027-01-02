using System.Diagnostics;
using System.Runtime.InteropServices;
using Amazon.S3;
using System.Security.Cryptography;
using System.Text.Json;
using System.Net.Http.Json;
using System.Security.Cryptography.X509Certificates;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Services;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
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

public sealed class V8PairedSeaweedMultiFactAttribute : FactAttribute
{
    public V8PairedSeaweedMultiFactAttribute()
    {
        bool native = !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_PG_NATIVE_BIN"))
            && !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_PG_NATIVE_DATADIR"));
        if (Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_SEAWEED") is null
            || Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_PG") is null
            || (!native && Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_PG_CONTAINER") is null))
            Skip = "Requires the isolated multi-volume SeaweedFS source fixture.";
    }
}

public sealed partial class V8SignedNamespaceRestoreTests
{
    [Fact] public Task SqliteSignedPairRestoresFullFileAndEmptyName() => RunAsync(false);
    [Fact] public Task SqliteExpandedNamespaceRestores128EntriesAndFullFileSha() => RunAsync(false, checkExpandedNamespace: true);
    [V8PairedPostgreSqlFact] public Task PostgreSqlSignedPairRestoresFullFileAndEmptyName() => RunAsync(true);

    [Fact] public Task SqliteStoppedSequentialAbandonmentPreservesPairs() => RunAsync(false, true);
    [Fact] public Task SqliteStoppedPairIncludesEveryIndependentlyPinnedVolume() => RunAsync(false, checkMultipleVolumes: true);
    [V8PairedSeaweedMultiFact] public Task PostgreSqlSeaweedStoppedPairIncludesEveryIndependentlyPinnedVolume()
        => RunAsync(true, checkMultipleVolumes: true, seaweed: true);
    [V8PairedPostgreSqlFact] public Task PostgreSqlStoppedSequentialAbandonmentPreservesPairs() => RunAsync(true, true);

    [Fact]
    public void SignedPairReferenceSetFingerprintIsOrderIndependentAndBindsExactReferences()
    {
        byte[] a = SHA256.HashData(new byte[] { 1, 2, 3 });
        byte[] b = SHA256.HashData(new byte[] { 4, 5, 6 });
        string fingerprint = V8PairedSnapshotVerifier.ComputeReferenceSetDigest(
            [("fixture/a", 3, a), ("fixture/b", 3, b)]);
        Assert.Equal(64, fingerprint.Length);
        Assert.Equal(fingerprint, V8PairedSnapshotVerifier.ComputeReferenceSetDigest(
            [("fixture/b", 3, b), ("fixture/a", 3, a)]));
        Assert.NotEqual(fingerprint, V8PairedSnapshotVerifier.ComputeReferenceSetDigest(
            [("fixture/a", 3, a), ("fixture/c", 3, b)]));
        Assert.NotEqual(fingerprint, V8PairedSnapshotVerifier.ComputeReferenceSetDigest(
            [("fixture/a", 3, b), ("fixture/b", 3, a)]));
        Assert.NotEqual(fingerprint, V8PairedSnapshotVerifier.ComputeReferenceSetDigest(
            [("fixture/a", 2, a), ("fixture/b", 4, b)]));
    }

    private static async Task RunAsync(bool pg, bool checkStoppedAbandonment = false, bool checkMultipleVolumes = false, bool seaweed = false, bool checkExpandedNamespace = false)
    {
        var root = Directory.CreateTempSubdirectory("qa-v8-signed-pair-");
        byte[] phrase = "synthetic fixture signed snapshot backup"u8.ToArray();
        byte[] group = RandomNumberGenerator.GetBytes(32);
        Guid deployment = Guid.NewGuid(), volume = Guid.NewGuid();
        const string owner = "qa-snapshot-owner";
        const string stockLoginPassword = "synthetic-PG-login9!";
        byte[] stockVolumePassword = "synthetic PG volume password"u8.ToArray();
        string? container = pg ? Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_PG_CONTAINER") : null;
        string? nativeBin = pg ? Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_PG_NATIVE_BIN") : null;
        string? nativeData = pg ? Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_PG_NATIVE_DATADIR") : null;
        NpgsqlConnectionStringBuilder? nativeConnection = null;
        if (pg && (!string.IsNullOrEmpty(nativeBin) || !string.IsNullOrEmpty(nativeData)))
        {
            // Only this explicit disposable Windows or Linux fixture may use native tools.
            // Prove the exact separately initialized data directory before touching a database.
            Assert.True((OperatingSystem.IsWindows() || OperatingSystem.IsLinux()) && seaweed && checkMultipleVolumes);
            Assert.True(!OperatingSystem.IsWindows() || GetConsoleProcessList(new uint[1], 1) != 0,
                "Launch the native qualification in a dedicated console so scoped graceful shutdown is available.");
            Assert.True(string.IsNullOrEmpty(container) && !string.IsNullOrEmpty(nativeBin) && !string.IsNullOrEmpty(nativeData));
            Assert.True(Path.IsPathFullyQualified(nativeBin!) && Path.IsPathFullyQualified(nativeData!));
            Assert.True(Directory.Exists(nativeData));
            foreach (string tool in new[] { "pg_dump", "pg_restore", "createdb" }.Select(n => n + (OperatingSystem.IsWindows() ? ".exe" : "")))
                Assert.True(File.Exists(Path.Combine(nativeBin!, tool)));
            nativeConnection = new NpgsqlConnectionStringBuilder(Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_PG"));
            Assert.True(nativeConnection.Host == "127.0.0.1" && nativeConnection.Port is >= 49152 and <= 65535
                && nativeConnection.Database == "backup_src" && nativeConnection.Username == "fixture"
                && !nativeConnection.Pooling && nativeConnection.Password is { Length: >= 24 });
            await using var check = new NpgsqlConnection(nativeConnection.ConnectionString);
            await check.OpenAsync();
            await using var dataDirectory = new NpgsqlCommand("SHOW data_directory", check);
            var actual = Assert.IsType<string>(await dataDirectory.ExecuteScalarAsync());
            Assert.True(string.Equals(Path.TrimEndingDirectorySeparator(Path.GetFullPath(nativeData!)),
                Path.TrimEndingDirectorySeparator(Path.GetFullPath(actual)), StringComparison.OrdinalIgnoreCase),
                "Native PostgreSQL must be the exact independently initialized disposable cluster.");
            Console.WriteLine("V8_PG_NATIVE_DISPOSABLE_CLUSTER_CONFIRMED");
        }
        else if (pg) Assert.Matches("^[0-9a-f]{12,64}$", container!);
        string SqlitePath(string phase) => !pg && (phase is "one" or "unlink_before" or "unlink_after" or "nested_empty" or "nested_file" or "seq_abandoned" or "seq_absence_observed" or "seq_credit_recorded" or "seq_credit_used" or "seq_orphan_reclaimed")
            ? Path.Combine(root.FullName, "restore-" + phase, V8QuiescedLocalPair.DatabaseFile)
            : Path.Combine(root.FullName, phase + ".sqlite");
        string DbName(string phase) => "backup_" + phase;
        await using var sourceS3 = seaweed ? OpenMultiSeaweedFixture() : null;
        IStorageProvider srcObjects = sourceS3 is not null ? sourceS3 : Provider("src");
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
            if (checkStoppedAbandonment) await CheckAbsenceMigrationUpgradeAsync();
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
                var ownerAccount = new ApplicationUser { Id = owner, UserName = owner, NormalizedUserName = owner.ToUpperInvariant() };
                if (seaweed)
                {
                    ownerAccount.SecurityStamp = Guid.NewGuid().ToString("N");
                    ownerAccount.PasswordHash = new Argon2PasswordHasher(Options.Create(new CistaNasOptions())).HashPassword(ownerAccount, stockLoginPassword);
                }
                source.Users.Add(ownerAccount);
                await source.SaveChangesAsync();
                source.ChangeTracker.Clear();
                var wrap = new V8OwnerPasswordWrap("password", new("argon2id", 600_000, 65_536, 4, 4, new byte[16]),
                    new("aes-256-gcm", new byte[12], new byte[32], new byte[16]));
                if (seaweed)
                {
                    using var material = V8OwnerPasswordBootstrap.Create(new(deployment, volume, owner, 8, 1), stockVolumePassword);
                    CryptographicOperations.ZeroMemory(group); group = material.GroupKey.Borrow().ToArray();
                    wrap = material.PasswordWrap;
                }
                Assert.Equal(V8EnrollmentResult.Created, await new V8SigningIdentityRegistry(source)
                    .RegisterOwnAsync(deployment, owner, enrollment, default));
                if (seaweed)
                {
                    string program = Environment.GetEnvironmentVariable("CISTANAS_QA_V8_PAIR_PROGRAM_DLL")
                        ?? throw new InvalidOperationException("Stock first-owner commissioning program required.");
                    byte[] commissionedGroup = await V8StockFirstOwnerQualification.RegisterAsync(program, root.FullName, source,
                        srcObjects, deployment, volume, owner, pin, stockLoginPassword, stockVolumePassword, phrase);
                    CryptographicOperations.ZeroMemory(group); group = commissionedGroup;
                }
                else Assert.Equal(V8BootstrapResult.Created, await new V8VolumeBootstrap(source).CreateAsync(deployment, owner, volume, wrap));
                initial = await CommitAsync(source, main, 0, g1, "survey.bin");
                emptyManifest = await CommitAsync(source, empty, 0, Array.Empty<byte>(), "no-bytes.bin");
                Guid folder = Guid.NewGuid();
                var mkdir = V8NamespaceRecords.Seal("empty-directory", group,
                    new(deployment, volume, folder, null, null, 1, 1, 0, folder),
                    pin, phrase, enrollment.Salt, 1);
                Assert.Equal(V8DescriptorWriteResult.Written, await new V8NamespaceDirectoryStore(source)
                    .CreateRootAsync(deployment, volume, 1, owner, mkdir));
                if (checkExpandedNamespace)
                {
                    byte[] baseKey = Argon2idKdf.Derive(phrase, enrollment.Salt, timeCost: 4, memoryKiB: 65536, parallelism: 4, length: 32);
                    try
                    {
                        using var signer = V8CommunicationIdentity.CreateScopedSignerFromArgonBase(baseKey, enrollment.Salt, 1, deployment, pin);
                        var store = new V8NamespaceDirectoryStore(source);
                        for (int i = 3; i < V8NamespaceProjection.MaxEntries; i++)
                        {
                            Guid id = Guid.NewGuid();
                            var extra = V8NamespaceRecords.SealWithSigner("expanded-" + i.ToString("D3"), group,
                                new(deployment, volume, id, null, null, 1, 1, 0, id), pin, signer);
                            Assert.Equal(V8DescriptorWriteResult.Written, await store.CreateRootAsync(deployment, volume, 1, owner, extra));
                        }
                    }
                    finally { CryptographicOperations.ZeroMemory(baseKey); }
                }
            }
            if (checkExpandedNamespace)
            {
                var restoredObjects = await CaptureAndRestoreSqlitePairAsync("one", 128);
                await using var expandedRestored = Open("one");
                var cut = new V8ExpectedSnapshot(deployment, volume, 1, 128);
                var report = await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(expandedRestored, restoredObjects, cut, pin);
                Assert.Equal(2, report.NamedFiles); Assert.Equal(126, report.ImmutableRootDirectories);
                var snapshot = Assert.IsType<V8NamespaceSnapshot>(await new V8NamespaceReadService(expandedRestored, restoredObjects).ListAsync(deployment, volume, 1, owner, null, default));
                var projected = V8NamespaceProjection.Open(snapshot, deployment, volume, 1, pin, enrollment.Card, group);
                Assert.Equal(128, projected.Entries.Count);
                await OpenPairAsync(expandedRestored, restoredObjects, g1, 1);
                Console.WriteLine("V8_NAMESPACE_EXPANDED_128_INDEPENDENT_SQLITE_RESTORE EXACT_NAMES_AND_FULL_SHA");
                return;
            }
            if (checkMultipleVolumes)
            {
                await VerifyMultipleVolumesAsync();
                return;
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
            if (checkStoppedAbandonment)
            {
                await CheckStoppedAbandonmentAsync(firstObjects);
                return;
            }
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
            Console.WriteLine($"V8_PAIR_RESTORE_{(pg ? "PG" : "SQLITE")}_37_SHA {Convert.ToHexString(SHA256.HashData(g1))}");
            Console.WriteLine($"V8_PAIR_RESTORE_{(pg ? "PG" : "SQLITE")}_4133_SHA {Convert.ToHexString(SHA256.HashData(g2))}");
            Console.WriteLine("V8_PAIR_RESTORE_EMPTY_FILE_AND_DIRECTORY");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(group);
            CryptographicOperations.ZeroMemory(phrase);
            CryptographicOperations.ZeroMemory(stockVolumePassword);
            root.Delete(recursive: true);
        }

        S3StorageProvider OpenMultiSeaweedFixture(string suffix = "", bool isolatedImmutableFixture = true, string bucket = "paired-multi-fixture")
        {
            var endpoint = new Uri(Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_SEAWEED")!);
            Assert.Equal("http", endpoint.Scheme);
            Assert.Equal("127.0.0.1", endpoint.Host);
            Assert.Equal("/", endpoint.AbsolutePath);
            Assert.True(endpoint.Port > 1024 && string.IsNullOrEmpty(endpoint.UserInfo)
                && string.IsNullOrEmpty(endpoint.Query) && string.IsNullOrEmpty(endpoint.Fragment));
            string access = Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_SEAWEED_ACCESS")!;
            string secret = Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_SEAWEED_SECRET")!;
            Assert.StartsWith("fixture-", access);
            Assert.StartsWith("fixture-", secret);
            var client = new AmazonS3Client(access, secret, new AmazonS3Config
            {
                RegionEndpoint = Amazon.RegionEndpoint.USEast1, ServiceURL = endpoint.AbsoluteUri, ForcePathStyle = true
            });
            return new S3StorageProvider(bucket, "us-east-1", endpoint.AbsoluteUri,
                "paired-multi/" + deployment.ToString("N") + suffix, client,
                new S3ConditionalRequestOptions(), enableImmutableCreate: true, isolatedImmutableFixture: isolatedImmutableFixture);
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
            byte[] bytes, string? name, bool mustRefuseTombstone = false, Guid? parent = null, int? nameParentDepth = null,
            byte[]? volumeGroup = null, int chunkSize = 4096)
        {
            byte[] fileGroup = volumeGroup ?? group;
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
                var named = name is null ? null : V8NamespaceRecords.Seal(name, fileGroup,
                    new(deployment, file.VolumeId, Guid.NewGuid(), parent, file.FileId, 1, 1, 1, save),
                    pin, phrase, enrollment.Salt, 1);
                var draft = new V8AdmissionPlan(file, save, expected, refs.Select(x => x.Length).ToArray(), opaque,
                    V8FileDekRecords.Wrap(dekBytes, fileGroup, file), signed, named, nameParentDepth);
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

        async Task VerifyMultipleVolumesAsync()
        {
            Assert.Equal(pg, seaweed);
            Guid otherVolume = Guid.NewGuid();
            var otherFile = new V8FileDekContext(deployment, otherVolume, Guid.NewGuid(), 1);
            byte[] otherBytes = Enumerable.Range(0, 8193).Select(i => (byte)(i * 43 + 13)).ToArray();
            byte[] otherGroup = RandomNumberGenerator.GetBytes(32);
            byte[] recipientSecret = "synthetic fixture recipient communication"u8.ToArray();
            byte[] slotSecret = "synthetic fixture recipient slot"u8.ToArray();
            const string recipient = "qa-snapshot-recipient";
            const string newRecipient = "qa-snapshot-new-recipient";
            const string newRecipientLogin = "synthetic PG new receiver9!";
            byte[] newRecipientSecret = "synthetic new receiver communication"u8.ToArray();
            byte[] newSlotSecret = "synthetic new receiver slot unlock"u8.ToArray();
            byte[] vaultPassphrase = "synthetic independently unlocked vault fixture!"u8.ToArray();
            V8IdentityEnrollment? newEnrollment = null;
            Guid newSlotId = Guid.Empty;
            Guid slotId = Guid.NewGuid();
            V8IdentityEnrollment? recipientEnrollment = null;
            try
            {
                await using (var source = Open("src"))
                {
                    var wrap = new V8OwnerPasswordWrap("password", new("argon2id", 600_000, 65_536, 4, 4, new byte[16]),
                        new("aes-256-gcm", new byte[12], new byte[32], new byte[16]));
                    if (seaweed)
                    {
                        using var material = V8OwnerPasswordBootstrap.Create(new(deployment, otherVolume, owner, 8, 1), stockVolumePassword);
                        CryptographicOperations.ZeroMemory(otherGroup); otherGroup = material.GroupKey.Borrow().ToArray(); wrap = material.PasswordWrap;
                    }
                    if (seaweed)
                    {
                        var bootstrap = new V8VolumeBootstrap(source);
                        var initial = new V8OwnerBootstrapScope(deployment, otherVolume, owner, 8, 1);
                        var signedBootstrap = V8CommunicationIdentity.SignOwnerVolumeCreation(phrase, enrollment.Salt, 1, initial, pin, wrap);
                        Assert.Equal(V8BootstrapResult.Created, await bootstrap.CreateSignedAsync(deployment, owner, otherVolume, pin, signedBootstrap));
                        Assert.Equal(V8BootstrapResult.AlreadyCreated, await bootstrap.CreateSignedAsync(deployment, owner, otherVolume, pin, signedBootstrap));
                        Assert.Equal(V8BootstrapResult.Conflict, await bootstrap.CreateAsync(deployment, owner, otherVolume, wrap));
                        byte[] invalidSignature = signedBootstrap.Proof.Signature.ToArray(); invalidSignature[0] ^= 1;
                        Assert.Equal(V8BootstrapResult.Invalid, await bootstrap.CreateSignedAsync(deployment, owner, otherVolume, pin,
                            signedBootstrap with { Proof = signedBootstrap.Proof with { Signature = invalidSignature } }));
                    }
                    else Assert.Equal(V8BootstrapResult.Created,
                        await new V8VolumeBootstrap(source).CreateAsync(deployment, owner, otherVolume, wrap));
                    await CommitAsync(source, otherFile, 0, otherBytes, "other-volume.bin", volumeGroup: otherGroup);
                    if (seaweed)
                    {
                        var account = new ApplicationUser { Id = recipient, UserName = recipient, NormalizedUserName = recipient.ToUpperInvariant(),
                            SecurityStamp = Guid.NewGuid().ToString("N") };
                        account.PasswordHash = new Argon2PasswordHasher(Options.Create(new CistaNasOptions())).HashPassword(account, "synthetic-PG-recipient9!");
                        var newAccount = new ApplicationUser { Id = newRecipient, UserName = newRecipient, NormalizedUserName = newRecipient.ToUpperInvariant(), SecurityStamp = Guid.NewGuid().ToString("N") };
                        newAccount.PasswordHash = new Argon2PasswordHasher(Options.Create(new CistaNasOptions())).HashPassword(newAccount, newRecipientLogin);
                        source.Users.AddRange(account, newAccount); await source.SaveChangesAsync();
                        // Test-only prior encrypted vaults: enabled owner, disabled retained recipient,
                        // no row for the third account (default off). No clear secret in the DB.
                        byte[] ownerVaultBody = V8PasswordVaultCodec.EncodeEntries([new(V8VaultSecretKind.Communication, Guid.Empty, phrase),
                            new(V8VaultSecretKind.Volume, volume, stockVolumePassword)]);
                        byte[] receiverVaultBody = V8PasswordVaultCodec.EncodeEntries([new(V8VaultSecretKind.Slot, slotId, slotSecret)]);
                        try
                        {
                            source.Set<V8PasswordVaultConsentRecord>().AddRange(
                                new V8PasswordVaultConsentRecord { DeploymentId = deployment, AccountId = owner, Revision = 1, Enabled = true },
                                new V8PasswordVaultConsentRecord { DeploymentId = deployment, AccountId = recipient, Revision = 2, Enabled = false });
                            source.Set<V8PasswordVaultRecord>().AddRange(
                                new V8PasswordVaultRecord { DeploymentId = deployment, AccountId = owner, Revision = 1,
                                    Envelope = V8PasswordVaultCodec.Seal(deployment, owner, 1, vaultPassphrase, ownerVaultBody) },
                                new V8PasswordVaultRecord { DeploymentId = deployment, AccountId = recipient, Revision = 1,
                                    Envelope = V8PasswordVaultCodec.Seal(deployment, recipient, 1, vaultPassphrase, receiverVaultBody) });
                            await source.SaveChangesAsync();
                        }
                        finally { CryptographicOperations.ZeroMemory(ownerVaultBody); CryptographicOperations.ZeroMemory(receiverVaultBody); }
                        var identities = new V8SigningIdentityRegistry(source);
                        recipientEnrollment = V8CommunicationIdentity.CreateEnrollment(recipientSecret, V8CommunicationIdentity.CreateSalt(), 1, deployment, recipient);
                        Assert.Equal(V8EnrollmentResult.Created, await identities.RegisterOwnAsync(deployment, recipient, recipientEnrollment, default));
                        byte[] salt = RandomNumberGenerator.GetBytes(V8SlotIdentity.SaltSize);
                        byte[] slotPublic = V8SlotIdentity.DerivePublicKey(slotSecret, salt, 1, slotId, recipient);
                        var policy = new V8SlotPolicy(deployment, slotId, recipient, SHA256.HashData(slotPublic), salt, 1, 2, 1, [pin]);
                        var recipientPin = new V8SlotSignerPin(recipient, recipientEnrollment.Card.Fingerprint);
                        var signedPolicy = V8CommunicationIdentity.SignPolicy(recipientSecret, recipientEnrollment.Salt, 1, deployment, recipientPin, policy);
                        var slots = new V8VolumeSlotRegistry(source);
                        Assert.True(await slots.DefineAsync(recipient, deployment, policy, signedPolicy.Signature,
                            recipientPin, recipientEnrollment.Card.SigningPublicKey, slotPublic, signedPolicy.UserSet));
                        var service = new V8SignedAttachmentService(identities, slots);
                        foreach (var (id, key) in new[] { (volume, group), (otherVolume, otherGroup) })
                        {
                            var fixtureGrantScope = new V8SlotGroupKeyScope(deployment, slotId, id, owner, 1, 1, V8SlotSignatures.GetPolicyDigest(policy));
                            var attachment = V8SlotGroupKeyEnvelope.WrapForOwner(key, fixtureGrantScope, policy, signedPolicy.Signature,
                                recipientPin, recipientEnrollment.Card.SigningPublicKey, slotPublic);
                            var signed = new V8SignedOwnerAttachment(attachment, V8CommunicationIdentity.SignAttachment(
                                phrase, enrollment.Salt, 1, deployment, pin, attachment));
                            Assert.Equal(V8AttachResult.Added, await service.AttachAsync(deployment, owner, id, slotId, signed));
                        }
                        Assert.True(await slots.RevokeOwnAttachmentAsync(deployment, recipient, slotId, otherVolume));
                    }
                }
                // No active writer/provider or host exists. One actual database
                // cut must name both independently pinned volume authorities.
                var first = new V8QuiescedLocalPair.VolumeCut(new(deployment, volume, 1, 3), pin);
                var second = new V8QuiescedLocalPair.VolumeCut(new(deployment, otherVolume, 1, 1), pin);
                string sourceRoot = Path.Combine(root.FullName, "src");
                string omitted = Path.Combine(root.FullName, "multi-omitted");
                string wrong = Path.Combine(root.FullName, "multi-wrong-cut");
                string captured = Path.Combine(root.FullName, "multi-captured");
                string restored = Path.Combine(root.FullName, "multi-restored");
                var wrongCut = second with { Expected = second.Expected with { CatalogRevision = 2 } };
                V8QuiescedLocalPair.VolumeReport[] recovery;
                AppDbContext recoveredDb;
                LocalStorageProvider objects;
                if (!pg)
                {
                    await Assert.ThrowsAsync<InvalidDataException>(() => V8QuiescedLocalPair.CopyManyAsync(
                        SqlitePath("src"), sourceRoot, omitted, [first]));
                    await Assert.ThrowsAsync<InvalidDataException>(() => V8QuiescedLocalPair.CopyManyAsync(
                        SqlitePath("src"), sourceRoot, wrong, [first, wrongCut]));
                    Assert.Empty(Directory.EnumerateDirectories(root.FullName, ".v8-pair-tmp-*"));
                    var capture = await V8QuiescedLocalPair.CopyManyAsync(SqlitePath("src"), sourceRoot,
                        captured, [first, second]);
                    recovery = await V8QuiescedLocalPair.CopyManyAsync(
                        Path.Combine(captured, V8QuiescedLocalPair.DatabaseFile),
                        Path.Combine(captured, V8QuiescedLocalPair.ObjectsDirectory), restored, [first, second]);
                    Assert.Equal(capture, recovery);
                    // Exercise the actual stopped operator entry with independently
                    // supplied public cuts, then independently restore its output.
                    string cutsFile = Path.Combine(root.FullName, "operator-public-cuts.json");
                    await File.WriteAllTextAsync(cutsFile, JsonSerializer.Serialize(new[] { first, second }.Select(c => new
                    {
                        deploymentId = c.Expected.DeploymentId.ToString("D"), volumeId = c.Expected.VolumeId.ToString("D"),
                        keyEpoch = c.Expected.KeyEpoch, catalogRevision = c.Expected.CatalogRevision,
                        ownerId = c.IndependentlyPinnedOwner.UserId, ownerFingerprint = c.IndependentlyPinnedOwner.Fingerprint,
                    })));
                    string operatorPair = Path.Combine(root.FullName, "operator-published");
                    string[] argv = [V8StoppedBackupPairCommand.Name, "--database", SqlitePath("src"),
                        "--objects-root", sourceRoot, "--output", operatorPair, "--cuts-json", cutsFile];
                    string? program = Environment.GetEnvironmentVariable("CISTANAS_QA_V8_PAIR_PROGRAM_DLL");
                    if (program is not null)
                    {
                        Assert.True(Path.IsPathFullyQualified(program) && File.Exists(program));
                        await RunOperatorAsync(argv, 3);
                        Assert.False(Directory.Exists(operatorPair));
                        string result = await RunOperatorAsync([.. argv, "--confirm-stopped-and-drained"], 0);
                        using var output = JsonDocument.Parse(result);
                        Assert.True(output.RootElement.GetProperty("verified").GetBoolean());
                        Assert.Equal(2, output.RootElement.GetProperty("volumes").GetInt32());
                        Assert.Equal(5, output.RootElement.GetProperty("objects").GetInt32());
                        Console.WriteLine("V8_STOPPED_MULTI_SQLITE_OPERATOR_ACTUAL_PROGRAM STOP_REQUIRED COMPLETE_PAIR VOLUMES=2 OBJECTS=5");
                    }
                    else
                    {
                        Assert.Equal(3, await V8StoppedBackupPairCommand.RunAsync(argv));
                        Assert.False(Directory.Exists(operatorPair));
                        Assert.Equal(0, await V8StoppedBackupPairCommand.RunAsync([.. argv, "--confirm-stopped-and-drained"]));
                    }
                    string operatorRestore = Path.Combine(root.FullName, "operator-independent-restore");
                    var operatorReports = await V8QuiescedLocalPair.CopyManyAsync(
                        Path.Combine(operatorPair, V8QuiescedLocalPair.DatabaseFile),
                        Path.Combine(operatorPair, V8QuiescedLocalPair.ObjectsDirectory),
                        operatorRestore, [first, second]);
                    Assert.Equal(recovery, operatorReports);
                    objects = new LocalStorageProvider(Path.Combine(operatorRestore, V8QuiescedLocalPair.ObjectsDirectory));
                    recoveredDb = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>()
                        .UseSqlite($"Data Source={Path.Combine(operatorRestore, V8QuiescedLocalPair.DatabaseFile)};Mode=ReadOnly;Pooling=False").Options);

                    async Task<string> RunOperatorAsync(string[] arguments, int exitCode)
                    {
                        var start = new ProcessStartInfo("dotnet")
                        {
                            UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true
                        };
                        start.ArgumentList.Add(program!);
                        foreach (string value in arguments) start.ArgumentList.Add(value);
                        using var cancel = new CancellationTokenSource(TimeSpan.FromSeconds(60));
                        using var process = Process.Start(start) ?? throw new IOException("Could not launch the detached backup operator fixture.");
                        try
                        {
                            Task<string> stdout = process.StandardOutput.ReadToEndAsync(cancel.Token);
                            Task<string> stderr = process.StandardError.ReadToEndAsync(cancel.Token);
                            await Task.WhenAll(process.WaitForExitAsync(cancel.Token), stdout, stderr);
                            Assert.Equal(exitCode, process.ExitCode);
                            return await stdout;
                        }
                        finally
                        {
                            if (!process.HasExited) { process.Kill(entireProcessTree: true); await process.WaitForExitAsync(); }
                        }
                    }
                }
                else
                {
                    // Only the disposable PG/Seaweed fixture is in scope; no
                    // other client connections or provider writes remain.
                    var control = new NpgsqlConnectionStringBuilder(Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_PG"));
                    Assert.Equal("127.0.0.1", control.Host);
                    Assert.Equal("backup_src", control.Database);
                    Assert.Equal("fixture", control.Username);
                    control.Database = "postgres";
                    control.Pooling = false;
                    await using (var check = new NpgsqlConnection(control.ConnectionString))
                    {
                        await check.OpenAsync();
                        await using var cmd = check.CreateCommand();
                        cmd.CommandText = "SELECT count(*) FROM pg_stat_activity WHERE datname = 'backup_src' AND backend_type = 'client backend'";
                        Assert.Equal(0L, (long)(await cmd.ExecuteScalarAsync())!);
                    }
                    string sourceLogical, sourceLegacyLogical;
                    // The stopped shared DB contains the account/group/legacy rows as
                    // well as V8. Compare both logical domains from the same dump.
                    await using (var source = Open("src"))
                    {
                        sourceLogical = await V8PostgreSqlLogicalCut.ComputeAsync(source);
                        sourceLegacyLogical = await V8PostgreSqlLogicalCut.ComputeLegacyAsync(source);
                    }
                    Assert.Equal(64, sourceLogical.Length);
                    Assert.Equal(64, sourceLegacyLogical.Length);
                    string spool = Path.Combine(root.FullName, "multi-input.dump");
                    await using (var output = File.Create(spool))
                        await ContainerAsync(null, output, "pg_dump", "-U", "fixture", "-Fc", "--no-owner",
                            "--no-privileges", "-d", "backup_src");
                    async Task<AppDbContext> RestoreMulti(Stream dump, string phase, CancellationToken ct)
                    {
                        ct.ThrowIfCancellationRequested();
                        await ContainerAsync(null, null, "createdb", "-U", "fixture", DbName(phase));
                        await ContainerAsync(dump, null, "pg_restore", "-U", "fixture", "-d", DbName(phase),
                            "--exit-on-error", "--single-transaction", "--no-owner", "--no-privileges");
                        ct.ThrowIfCancellationRequested();
                        return Open(phase);
                    }
                    await using (var input = File.OpenRead(spool))
                        await Assert.ThrowsAsync<InvalidDataException>(() => V8QuiescedPostgreSqlPair.CaptureManyAsync(
                            input, srcObjects, omitted, (dump, ct) => RestoreMulti(dump, "multi_omitted", ct), [first]));
                    await using (var input = File.OpenRead(spool))
                        await Assert.ThrowsAsync<InvalidDataException>(() => V8QuiescedPostgreSqlPair.CaptureManyAsync(
                            input, srcObjects, wrong, (dump, ct) => RestoreMulti(dump, "multi_wrong", ct), [first, wrongCut]));
                    Assert.Empty(Directory.EnumerateDirectories(root.FullName, ".v8-pg-pair-tmp-*"));
                    V8PostgreSqlMultiPairCapture capture;
                    await using (var input = File.OpenRead(spool))
                        capture = await V8QuiescedPostgreSqlPair.CaptureManyAsync(input, srcObjects, captured,
                            (dump, ct) => RestoreMulti(dump, "multi_verified", ct), [first, second]);
                    string publishedDump = Path.Combine(captured, V8QuiescedPostgreSqlPair.DumpFile);
                    await using (var published = File.OpenRead(publishedDump))
                    {
                        Assert.Equal(capture.DumpSha256, Convert.ToHexString(await SHA256.HashDataAsync(published)));
                        published.Position = 0;
                        recoveredDb = await RestoreMulti(published, "multi_independent", default);
                    }
                    objects = new LocalStorageProvider(Path.Combine(restored, V8QuiescedLocalPair.ObjectsDirectory),
                        enableImmutableCreate: true);
                    var publishedObjects = new LocalStorageProvider(Path.Combine(captured, V8QuiescedLocalPair.ObjectsDirectory));
                    async Task VerifyMixedAdmissionAsync()
                    {
                        // Use two independently named buckets in the already isolated
                        // SeaweedFS fixture. No existing production/fixture bucket is changed.
                        string v8Bucket = "qa-mixed-v8-" + Guid.NewGuid().ToString("N");
                        string oldBucket = "qa-mixed-v7-" + Guid.NewGuid().ToString("N");
                        var endpoint = new Uri(Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_SEAWEED")!);
                        Assert.Equal("127.0.0.1", endpoint.Host);
                        using (var client = new AmazonS3Client(Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_SEAWEED_ACCESS")!,
                            Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_SEAWEED_SECRET")!, new AmazonS3Config
                            { RegionEndpoint = Amazon.RegionEndpoint.USEast1, ServiceURL = endpoint.AbsoluteUri, ForcePathStyle = true }))
                        {
                            await client.PutBucketAsync(v8Bucket, default);
                            await client.PutBucketAsync(oldBucket, default);
                        }
                        await using var liveV8 = OpenMultiSeaweedFixture("-mixed", false, v8Bucket);
                        await using var liveLegacy = OpenMultiSeaweedFixture("-mixed", false, oldBucket);
                        foreach (string key in await publishedObjects.ListAsync(null))
                            await liveV8.WriteAsync(key, new MemoryStream(Assert.IsType<byte[]>(await publishedObjects.ReadAsync(key)), writable: false));
                        const string legacyName = "legacy-v7/chunks/existing.bin";
                        byte[] original = Enumerable.Range(0, 65537).Select(i => (byte)(i * 23 + 5)).ToArray();
                        byte[] newer = original.ToArray(); newer[17] ^= 0x42;
                        await liveLegacy.WriteAsync(legacyName, new MemoryStream(original, writable: false));
                        await using var input = File.OpenRead(publishedDump);
                        await using var candidate = await RestoreMulti(input, "mixed_candidate", default);
                        var cuts = new[] { first, second };
                        var legacyBudget = new V8PairVerificationBudget(64L * 1024 * 1024, TimeSpan.FromMinutes(2));
                        var budget = legacyBudget;
                        // Only the opt-in synthetic boundary suite adds 74MiB of fixture data.
                        // Scale the offline verification ceiling for this fixture alone; never weaken pairing checks.
                        if (V8MixedStockProtocolQualification.BoundaryQualificationRequested)
                            budget = new V8PairVerificationBudget(256L * 1024 * 1024, TimeSpan.FromMinutes(3));
#if CISTANAS_PG_NATIVE_QA
                        // The dedicated native case adds a distinct 17MiB G1/G2/G3
                        // retained lineage to the already qualified mixed fixture.
                        // Keep V7's original bound and all product defaults unchanged;
                        // explicitly size only this isolated V8 restore verification.
                        if (V8StockPgNativeAndroidQualification.MixedSparseRequested || V8StockPgNativeGuiQualification.MixedWindowsRequested)
                            budget = new V8PairVerificationBudget(128L * 1024 * 1024, TimeSpan.FromMinutes(2));
#endif
#if CISTANAS_PG_BROWSER_QA
                        if (V8StockPgNativeGuiQualification.FourGibBoundaryRequested)
                            budget = new V8PairVerificationBudget(32L * 1024 * 1024 * 1024, TimeSpan.FromMinutes(100));
                        else if (V8StockPgNativeGuiQualification.TwoGibBoundaryRequested)
                            budget = new V8PairVerificationBudget(16L * 1024 * 1024 * 1024, TimeSpan.FromMinutes(50));
                        else if (V8StockPgNativeGuiQualification.GigabyteLinuxRequested)
                            budget = new V8PairVerificationBudget(8L * 1024 * 1024 * 1024, TimeSpan.FromMinutes(25));
                        else if (V8StockPgNativeGuiQualification.DenseLinuxRequested)
                            budget = new V8PairVerificationBudget(1024L * 1024 * 1024, TimeSpan.FromMinutes(8));
                        else if (V8StockPgNativeGuiQualification.MixedLinuxRequested)
                            budget = new V8PairVerificationBudget(128L * 1024 * 1024, TimeSpan.FromMinutes(2));
#endif
#if CISTANAS_PG_NATIVE_QA || CISTANAS_PG_BROWSER_QA
                        if (V8StockPgNativeGuiQualification.NativeRandomRequested)
                            budget = new V8PairVerificationBudget(512L * 1024 * 1024, TimeSpan.FromMinutes(8));
#endif
                        // Apply this explicit synthetic fixture floor AFTER the native
                        // profile selection, which otherwise overwrites it with 128MiB.
                        // Two additional 17MiB files with retained G1/G2/G3 require
                        // the complete aggregate verification, not a product change.
                        if (V8MixedStockProtocolQualification.ChangedCapRequested)
                        {
                            budget = new V8PairVerificationBudget(Math.Max(budget.MaxCiphertextBytes, 256L * 1024 * 1024),
                                budget.PerVerificationTimeout < TimeSpan.FromMinutes(5) ? TimeSpan.FromMinutes(5) : budget.PerVerificationTimeout);
                            Console.WriteLine($"V8_RISK_CHANGED_CAP_RESTORE_BUDGET_BYTES={budget.MaxCiphertextBytes}");
                        }
                        using var protocol = new V8MixedStockProtocolQualification(
                            Environment.GetEnvironmentVariable("CISTANAS_QA_V8_PAIR_PROGRAM_DLL")!, root.FullName, candidate, deployment,
                            "paired-multi/" + deployment.ToString("N") + "-mixed", oldBucket, v8Bucket, owner, stockLoginPassword);
                        await protocol.SeedExistingV7Async();
                        // Establish independent retained legacy DB and objects from the
                        // ordinary stopped V7 server, before any mixed writer claim.
                        string seedDump = Path.Combine(root.FullName, "mixed-seeded-v7.dump");
                        await using (var output = File.Create(seedDump))
                            await ContainerAsync(null, output, "pg_dump", "-U", "fixture", "-Fc", "--no-owner", "--no-privileges", "-d", DbName("mixed_candidate"));
                        await using var seedInput = File.OpenRead(seedDump);
                        await using var seededDb = await RestoreMulti(seedInput, "mixed_seed_independent", default);
                        string retainedRoot = Path.Combine(root.FullName, "mixed-legacy-retained");
                        await V8MixedLegacyCutVerifier.CopyStoppedObjectsAsync(liveLegacy, retainedRoot, legacyBudget);
                        var retainedLegacy = new LocalStorageProvider(retainedRoot);
                        var mixed = new V8MixedLegacyStorageSet(liveLegacy, retainedLegacy, legacyBudget);
                        Assert.Throws<InvalidDataException>(() => new V8MixedLegacyStorageSet(liveV8, retainedLegacy, legacyBudget).ValidateLive(liveV8));
                        await V8PostgreSqlWriterAdmission.PrepareStoppedAsync(seededDb, publishedObjects, candidate, liveV8,
                            cuts, true, budget, explicitlyQualifyCompatibleS3: true, requireSignedVolumeCreationProofs: true, mixed: mixed);
                        var closed = (await V8PostgreSqlWriterAdmission.InspectStoppedAsync(candidate, liveV8, default, mixed))!.Value;
                        Assert.True(closed.Matches); Assert.Null(closed.State.WriterId);
                        Assert.False((await V8PostgreSqlWriterAdmission.InspectStoppedAsync(candidate, liveV8, default))!.Value.Matches);
                        Assert.Null(await V8PostgreSqlWriterAdmission.TryAcquireStoppedAsync(candidate, liveV8, cuts, true, budget,
                            explicitlyQualifyCompatibleS3: true, requireSignedVolumeCreationProofs: true));
                        await Assert.ThrowsAsync<InvalidOperationException>(() => V8OrdinaryWriterAdmissionGuard.RequireUnmarkedStorageAsync(liveLegacy, default));
                        await Assert.ThrowsAsync<InvalidOperationException>(() => V8OrdinaryWriterAdmissionGuard.RefusePostgreSqlClaimAsync(candidate, default));
                        byte[] oldMarker = Assert.IsType<byte[]>(await V8WriterStorageAdmission.ReadAsync(liveLegacy, default));
                        byte[] badMarker = "synthetic torn mixed marker"u8.ToArray();
                        // Test-only fault injection on this unique disposable bucket.
                        // The production admission implementation never compensates.
                        Assert.True(await V8WriterStorageAdmission.CompareExchangeAsync(liveLegacy, oldMarker, badMarker, default));
                        Assert.False((await V8PostgreSqlWriterAdmission.InspectStoppedAsync(candidate, liveV8, default, mixed))!.Value.Matches);
                        Assert.Null(await V8PostgreSqlWriterAdmission.TryAcquireStoppedAsync(candidate, liveV8, cuts, true, budget,
                            explicitlyQualifyCompatibleS3: true, requireSignedVolumeCreationProofs: true, mixed: mixed));
                        Assert.True(await V8WriterStorageAdmission.CompareExchangeAsync(liveLegacy, badMarker, oldMarker, default));
                        var active = Assert.IsType<V8PostgreSqlWriterAdmission.Claim>(await V8PostgreSqlWriterAdmission.TryAcquireStoppedAsync(candidate,
                            liveV8, cuts, true, budget, explicitlyQualifyCompatibleS3: true, requireSignedVolumeCreationProofs: true, mixed: mixed));
                        Assert.True(await V8PostgreSqlWriterAdmission.MatchesAsync(candidate, liveV8, active.Active, mixed: mixed));
                        Assert.Null(await V8PostgreSqlWriterAdmission.TryAcquireStoppedAsync(candidate, liveV8, cuts, true, budget,
                            explicitlyQualifyCompatibleS3: true, requireSignedVolumeCreationProofs: true, mixed: mixed));
                        // Simulate an ordinary legacy data replacement and account update
                        // under the one synthetic admitted writer; V8 bytes stay intact.
                        await liveLegacy.WriteAsync(legacyName, new MemoryStream(newer, writable: false));
                        var account = await candidate.Users.SingleAsync(u => u.Id == owner);
                        account.DefaultEncryptionMode = account.DefaultEncryptionMode == "server" ? "e2ee" : "server";
                        await candidate.SaveChangesAsync(); candidate.ChangeTracker.Clear();
                        await active.Drain.StopAndDrainAsync(default);
                        string dump = Path.Combine(root.FullName, "mixed-active.dump");
                        await using (var output = File.Create(dump))
                            await ContainerAsync(null, output, "pg_dump", "-U", "fixture", "-Fc", "--no-owner", "--no-privileges", "-d", DbName("mixed_candidate"));
                        await using var activeDump = File.OpenRead(dump);
                        await using var fresh = await RestoreMulti(activeDump, "mixed_fresh", default);
                        Assert.False(await V8PostgreSqlWriterAdmission.TryCloseExternallyStoppedAsync(candidate, liveV8, fresh, publishedObjects,
                            cuts, active.Active.WriterId!.Value, active.Active.Revision, true, budget,
                            explicitlyQualifyCompatibleS3: true, requireSignedVolumeCreationProofs: true, mixed: mixed));
                        Assert.True(await V8PostgreSqlWriterAdmission.MatchesAsync(candidate, liveV8, active.Active, mixed: mixed));
                        // Capture the actual joined stopped dump and both live
                        // object namespaces atomically in one private pair.
                        string joinedPair = Path.Combine(root.FullName, "mixed-joined-fresh");
                        V8PostgreSqlMultiPairCapture joined;
                        await using (var backup = File.OpenRead(dump))
                            joined = await V8QuiescedPostgreSqlPair.CaptureManyAsync(backup, liveV8, joinedPair,
                                (archive, ct) => RestoreMulti(archive, "mixed_joined_restore", ct),
                                cuts, budget: budget, mixed: new(candidate, liveLegacy, legacyBudget));
                        Assert.Equal(64, joined.DumpSha256.Length);
                        var joinedLegacy = new LocalStorageProvider(Path.Combine(joinedPair, "legacy-objects"));
                        Assert.Equal(newer, await joinedLegacy.ReadAsync(legacyName));
                        Assert.False(await joinedLegacy.ExistsAsync(V8WriterStorageAdmission.Key));
                        var exact = mixed with { Retained = joinedLegacy };
                        Assert.True(await V8PostgreSqlWriterAdmission.TryCloseExternallyStoppedAsync(candidate, liveV8, fresh, publishedObjects,
                            cuts, active.Active.WriterId!.Value, active.Active.Revision, true, budget,
                            explicitlyQualifyCompatibleS3: true, requireSignedVolumeCreationProofs: true, mixed: exact));
                        var after = (await V8PostgreSqlWriterAdmission.InspectStoppedAsync(candidate, liveV8, default, exact))!.Value;
                        Assert.True(after.Matches); Assert.Null(after.State.WriterId);
                        Assert.Equal(newer, await liveLegacy.ReadAsync(legacyName));
                        Assert.Equal(newer, await joinedLegacy.ReadAsync(legacyName));
                        Assert.Equal(original, await retainedLegacy.ReadAsync(legacyName));
                        Assert.Equal(sourceLogical, await V8PostgreSqlLogicalCut.ComputeAsync(fresh));
                        Console.WriteLine("V8_MIXED_TRIPLE_CLAIM DISTINCT_BUCKETS SHARED_PG TORN_MARKER_REFUSED ORDINARY_EXCLUSIVE_REFUSED ACTIVE_RESTART_REFUSED STALE_LEGACY_REFUSED FRESH_JOINT_CLOSE");
                        var mixedStartCuts = cuts;
                        if (V8MixedStockProtocolQualification.DefaultRiskRequested)
                        {
                            Assert.Null(nativeConnection);
                            await protocol.VerifyDefaultRiskAsync(cuts, pin, enrollment, stockVolumePassword, phrase);
                            var defaultActive = (await V8PostgreSqlWriterAdmission.InspectStoppedAsync(candidate, liveV8, default, mixed))!.Value;
                            Assert.True(defaultActive.Matches); Assert.NotNull(defaultActive.State.WriterId);
                            mixedStartCuts = await V8PostgreSqlWriterAdmission.ReadCurrentPinnedCutsAsync(candidate, cuts, default,
                                allowSignedExtensions: true, requireSignedVolumeCreationProofs: true);
                            Assert.Equal(cuts.Length + 1, mixedStartCuts.Length);
                            string defaultDump = Path.Combine(root.FullName, "mixed-default-risk.dump");
                            await using (var dumpOutput = File.Create(defaultDump))
                                await ContainerAsync(null, dumpOutput, "pg_dump", "-U", "fixture", "-Fc", "--no-owner", "--no-privileges", "-d", DbName("mixed_candidate"));
                            await using var defaultInput = File.OpenRead(defaultDump);
                            await using var defaultDb = await RestoreMulti(defaultInput, "mixed_default_risk", default);
                            var defaultV8 = new LocalStorageProvider(Path.Combine(root.FullName, "mixed-default-risk-v8"), enableImmutableCreate: true);
                            string defaultLegacyPath = Path.Combine(root.FullName, "mixed-default-risk-v7");
                            await V8QuiescedLocalPair.CopyVerifiedVolumeSetAsync(defaultDb, liveV8, defaultV8, mixedStartCuts, default, budget);
                            await V8MixedLegacyCutVerifier.CopyStoppedObjectsAsync(liveLegacy, defaultLegacyPath, legacyBudget);
                            var defaultLegacy = new LocalStorageProvider(defaultLegacyPath);
                            Assert.Equal(await V8PostgreSqlLogicalCut.ComputeAsync(candidate), await V8PostgreSqlLogicalCut.ComputeAsync(defaultDb));
                            Assert.Equal(await V8PostgreSqlLogicalCut.ComputeLegacyAsync(candidate), await V8PostgreSqlLogicalCut.ComputeLegacyAsync(defaultDb));
                            await protocol.VerifyRetainedDefaultRiskAsync(defaultDb, defaultV8, defaultLegacy, pin, enrollment.Card, stockVolumePassword, liveRead.Token);
                            Assert.True(await V8PostgreSqlWriterAdmission.TryCloseExternallyStoppedAsync(candidate, liveV8, defaultDb, defaultV8,
                                mixedStartCuts, defaultActive.State.WriterId!.Value, defaultActive.State.Revision, true, budget,
                                explicitlyQualifyCompatibleS3: true, priorPinnedCuts: cuts, requireSignedVolumeCreationProofs: true,
                                mixed: mixed with { Retained = defaultLegacy }));
                            var defaultClosed = (await V8PostgreSqlWriterAdmission.InspectStoppedAsync(candidate, liveV8, default, mixed))!.Value;
                            Assert.True(defaultClosed.Matches); Assert.Null(defaultClosed.State.WriterId);
                            Console.WriteLine("V8_RISK_DEFAULT_INDEPENDENT_PAIR_CLOSED DEFAULT_LIMITS PRIOR_PAIR_RETAINED");
                        }
                        bool activeBackupRisk = Environment.GetEnvironmentVariable("CISTANAS_QA_PG_R129_ACTIVE_CAPTURE") == "1";
                        if (activeBackupRisk) Assert.NotNull(nativeConnection);
                        await protocol.VerifyMixedAsync(mixedStartCuts, pin, enrollment, stockVolumePassword, phrase,
                            activeBackupRisk ? VerifyActiveBackupRefusalAsync : null);
                        async Task VerifyActiveBackupRefusalAsync(V8FileDekContext file, Guid save, CancellationToken stop)
                        {
                            // Isolated native PG/S3 only. Never assert writer stopped
                            // while a real acknowledged ordinal is still in progress.
                            Assert.NotNull(nativeConnection);
                            var inFlight = await V8PostgreSqlWriterAdmission.InspectStoppedAsync(candidate, liveV8, stop, mixed);
                            Assert.NotNull(inFlight); Assert.True(inFlight.Value.Matches); Assert.NotNull(inFlight.Value.State.WriterId);
                            var pending = await candidate.Set<V8SequentialAdmissionRecord>().AsNoTracking().SingleAsync(r => r.SaveId == save, stop);
                            Assert.Null(pending.ReadyCommitSha256);
                            var current = await candidate.Set<V8FileDescriptorRecord>().AsNoTracking().SingleAsync(r =>
                                r.DeploymentId == file.DeploymentId && r.VolumeId == file.VolumeId && r.FileId == file.FileId, stop);
                            Assert.Equal(1L, current.Generation);
                            var ordinals = await candidate.Set<V8SequentialOrdinalRecord>().AsNoTracking().Where(r => r.SaveId == save).ToArrayAsync(stop);
                            Assert.Equal(0, Assert.Single(ordinals).Ordinal);
                            Assert.False(await candidate.Set<V8SaveOperationReceipt>().AnyAsync(r => r.SaveId == save, stop));
                            string logical = await V8PostgreSqlLogicalCut.ComputeAsync(candidate, stop);
                            string legacyLogical = await V8PostgreSqlLogicalCut.ComputeLegacyAsync(candidate, stop);
                            var legacyInventory = await V8MixedLegacyCutVerifier.ComputeObjectsAsync(liveLegacy, legacyBudget.MaxCiphertextBytes, stop);
                            var v8Inventory = await V8MixedLegacyCutVerifier.ComputeObjectsAsync(liveV8, budget.MaxCiphertextBytes, stop);
                            await ContainerAsync(null, null, "createdb", "-U", "fixture", DbName("mixed_active_capture_empty"));
                            await using var independentEmpty = Open("mixed_active_capture_empty");
                            async Task<long> PublicTableCount()
                            {
                                await using var connection = new NpgsqlConnection(independentEmpty.Database.GetConnectionString());
                                await connection.OpenAsync(stop);
                                await using var command = new NpgsqlCommand("SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public'", connection);
                                return (long)(await command.ExecuteScalarAsync(stop))!;
                            }
                            Assert.Equal(0L, await PublicTableCount());
                            string refused = Path.Combine(root.FullName, "mixed-active-capture-refused");
                            var beforeCaptureEntries = Directory.GetFileSystemEntries(root.FullName).OrderBy(x => x, StringComparer.Ordinal).ToArray();
                            Assert.Equal(3, await RunCapture(refused, independentEmpty, true, false, confirmStopped: false,
                                expectedRefusal: "OperatorStopOrIndependentRestoreNotConfirmed"));
                            Assert.False(Directory.Exists(refused));
                            Assert.Equal(beforeCaptureEntries, Directory.GetFileSystemEntries(root.FullName).OrderBy(x => x, StringComparer.Ordinal).ToArray());
                            Assert.Equal(0L, await PublicTableCount());
                            Assert.Equal(inFlight, await V8PostgreSqlWriterAdmission.InspectStoppedAsync(candidate, liveV8, stop, mixed));
                            Assert.Equal(logical, await V8PostgreSqlLogicalCut.ComputeAsync(candidate, stop));
                            Assert.Equal(legacyLogical, await V8PostgreSqlLogicalCut.ComputeLegacyAsync(candidate, stop));
                            Assert.Equal(legacyInventory, await V8MixedLegacyCutVerifier.ComputeObjectsAsync(liveLegacy, legacyBudget.MaxCiphertextBytes, stop));
                            Assert.Equal(v8Inventory, await V8MixedLegacyCutVerifier.ComputeObjectsAsync(liveV8, budget.MaxCiphertextBytes, stop));
                            Console.WriteLine("V8_R129_PG_ACTUAL_G2_FIRST_ORDINAL_ACK_HELD G1_CURRENT NO_READY_NO_RECEIPT OPERATOR_STOP_NOT_CONFIRMED NO_CAPTURE DB_BOTH_STORES_CLAIM_UNCHANGED");
                        }
                        var actualActive = (await V8PostgreSqlWriterAdmission.InspectStoppedAsync(candidate, liveV8, default, mixed))!.Value;
                        Assert.True(actualActive.Matches); Assert.NotNull(actualActive.State.WriterId);
                        var actualCuts = await V8PostgreSqlWriterAdmission.ReadCurrentPinnedCutsAsync(candidate, mixedStartCuts, default,
                            allowSignedExtensions: true, requireSignedVolumeCreationProofs: true);
                        Assert.Equal(3 + (protocol.BrowserVolume.HasValue ? 1 : 0) + (protocol.AndroidVolume.HasValue ? 1 : 0) + (protocol.WindowsVolume.HasValue ? 1 : 0) + (protocol.LinuxVolume.HasValue ? 1 : 0) + (protocol.DenseLinuxVolume.HasValue ? 1 : 0) + (protocol.RecoveryVolume.HasValue ? 1 : 0) + protocol.BoundaryVolumeCount + protocol.DefaultRiskVolumeCount + protocol.CrossVolumeCount + (protocol.ChangedCapVolume.HasValue ? 1 : 0), actualCuts.Length);
                        async Task<int> RunCapture(string operatorPair, AppDbContext operatorDb, bool confirmRestore, bool useSourceAsRestore, Guid? closeWriter = null, Guid? closeRevision = null, bool confirmStopped = true, string? expectedRefusal = null)
                        {
                            string pgProgram = Environment.GetEnvironmentVariable("CISTANAS_QA_V8_PAIR_PROGRAM_DLL")!;
                            var spec = new ProcessStartInfo("dotnet") { UseShellExecute = false,
                                RedirectStandardOutput = true, RedirectStandardError = true,
                                WorkingDirectory = Path.GetDirectoryName(pgProgram)! };
                            string exe = OperatingSystem.IsWindows() ? ".exe" : "";
                            foreach (string arg in new[] { pgProgram, V8MixedStoppedPairCaptureCommand.Name,
                                "--pg-dump", Path.Combine(nativeBin!, "pg_dump" + exe),
                                "--pg-restore", Path.Combine(nativeBin!, "pg_restore" + exe),
                                "--output", operatorPair })
                                spec.ArgumentList.Add(arg);
                            if (confirmStopped) spec.ArgumentList.Add("--confirm-all-writers-stopped-and-drained");
                            if (confirmRestore) spec.ArgumentList.Add("--confirm-empty-independent-restore");
                            if (closeWriter.HasValue && closeRevision.HasValue)
                            {
                                spec.ArgumentList.Add("--close-expected-writer-id");
                                spec.ArgumentList.Add(closeWriter.Value.ToString("D"));
                                spec.ArgumentList.Add("--close-expected-revision");
                                spec.ArgumentList.Add(closeRevision.Value.ToString("D"));
                            }
                            var env = spec.Environment;
                            env["CistaNas__Database__Provider"] = "postgresql";
                            env["CistaNas__Database__ConnectionString"] = candidate.Database.GetConnectionString()!;
                            env["CISTANAS_V8_RETAINED_PG_CONNECTION"] = (useSourceAsRestore ? candidate : operatorDb).Database.GetConnectionString()!;
                            env["CistaNas__Storage__Provider"] = "s3";
                            env["CistaNas__Storage__BucketOrContainer"] = oldBucket;
                            env["CistaNas__Storage__PathPrefix"] = "paired-multi/" + deployment.ToString("N") + "-mixed";
                            env["CistaNas__Storage__RegionOrConnectionString"] = "us-east-1";
                            env["CistaNas__Storage__EndpointOverride"] = endpoint.AbsoluteUri;
                            env["CistaNas__Storage__EnableImmutableCreate"] = "true";
                            env["AWS_ACCESS_KEY_ID"] = Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_SEAWEED_ACCESS")!;
                            env["AWS_SECRET_ACCESS_KEY"] = Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_SEAWEED_SECRET")!;
                            env.Remove("AWS_SESSION_TOKEN");
                            env["CistaNas__V8__DeploymentId"] = deployment.ToString("D");
                            const string mode = "CistaNas__V8__NormalPostgreSqlWriteServing__";
                            env[mode + "RequireSignedVolumeCreationProofs"] = "true";
                            env[mode + "CompatibleS3OptIn"] = "true";
                            env[mode + "VerificationMaxCiphertextBytes"] = budget.MaxCiphertextBytes.ToString(System.Globalization.CultureInfo.InvariantCulture);
                            env[mode + "VerificationTimeoutSeconds"] = (Environment.GetEnvironmentVariable("CISTANAS_QA_PG_WINDOWS_RISK_RANDOM") == "1" || Environment.GetEnvironmentVariable("CISTANAS_QA_PG_WINDOWS_RISK_TRUNCATE") == "1" || Environment.GetEnvironmentVariable("CISTANAS_QA_PG_WINDOWS_RISK_NOOP_OVERFLOW") == "1" || Environment.GetEnvironmentVariable("CISTANAS_QA_PG_WINDOWS_RISK_HANDLES") == "1" || Environment.GetEnvironmentVariable("CISTANAS_QA_PG_WINDOWS_RISK_OPEN_MOVE") == "1") ? "480" : "120";
                            env[mode + "MixedLegacy__Enabled"] = "true";
                            env[mode + "MixedLegacy__V8BucketOrContainer"] = v8Bucket;
                            env[mode + "MixedLegacy__V8PathPrefix"] = "paired-multi/" + deployment.ToString("N") + "-mixed";
                            env[mode + "MixedLegacy__VerificationMaxBytes"] = "67108864";
                            env[mode + "MixedLegacy__VerificationTimeoutSeconds"] = "120";
                            for (int i = 0; i < cuts.Length; i++)
                            {
                                var c = cuts[i]; string prefix = mode + "Volumes__" + i + "__";
                                env[prefix + "VolumeId"] = c.Expected.VolumeId.ToString("D");
                                env[prefix + "Epoch"] = "1";
                                env[prefix + "OwnerId"] = c.IndependentlyPinnedOwner.UserId;
                                env[prefix + "OwnerFingerprint"] = c.IndependentlyPinnedOwner.Fingerprint;
                            }
                            using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes((Environment.GetEnvironmentVariable("CISTANAS_QA_PG_WINDOWS_RISK_RANDOM") == "1" || Environment.GetEnvironmentVariable("CISTANAS_QA_PG_WINDOWS_RISK_TRUNCATE") == "1" || Environment.GetEnvironmentVariable("CISTANAS_QA_PG_WINDOWS_RISK_NOOP_OVERFLOW") == "1" || Environment.GetEnvironmentVariable("CISTANAS_QA_PG_WINDOWS_RISK_HANDLES") == "1" || Environment.GetEnvironmentVariable("CISTANAS_QA_PG_WINDOWS_RISK_OPEN_MOVE") == "1") ? 10 : 3));
                            using var process = Process.Start(spec) ?? throw new IOException("Capture operator unavailable.");
                            try
                            {
                                var stdout = process.StandardOutput.ReadToEndAsync(timeout.Token);
                                var stderr = process.StandardError.ReadToEndAsync(timeout.Token);
                                await Task.WhenAll(process.WaitForExitAsync(timeout.Token), stdout, stderr);
                                if (process.ExitCode == 0)
                                {
                                    using var result = JsonDocument.Parse(await stdout);
                                    Assert.True(result.RootElement.GetProperty("verified").GetBoolean());
                                    Assert.Equal(closeWriter.HasValue, result.RootElement.GetProperty("activeWriterClosed").GetBoolean());
                                }
                                else
                                {
                                    // Operator emits only static phase and exception type, not connection details.
                                    string reason = (await stderr).Trim();
                                    if (expectedRefusal is not null) Assert.Equal(expectedRefusal, reason);
                                    if (reason.Length <= 160 && reason.All(ch => char.IsAsciiLetterOrDigit(ch) || ch is ':' or '-'))
                                        Console.WriteLine("V8_MIXED_OPERATOR_REFUSED " + reason);
                                }
                                return process.ExitCode;
                            }
                            finally { if (!process.HasExited) { process.Kill(entireProcessTree: true); await process.WaitForExitAsync(); } }
                        }
                        if (nativeConnection is not null)
                        {
                            // Native isolated PG tools are actual official binaries;
                            // Docker CI still exercises the identical capture helper.
                            await ContainerAsync(null, null, "createdb", "-U", "fixture", DbName("mixed_operator_empty"));
                            await using var operatorDb = Open("mixed_operator_empty");
                            string operatorPair = Path.Combine(root.FullName, "mixed-operator-captured");
                            Assert.Equal(3, await RunCapture(operatorPair, operatorDb, false, false)); Assert.False(Directory.Exists(operatorPair));
                            Assert.Equal(3, await RunCapture(operatorPair, operatorDb, true, true)); Assert.False(Directory.Exists(operatorPair));
                            Assert.Equal(0, await RunCapture(operatorPair, operatorDb, true, false));
                            Assert.True(File.Exists(Path.Combine(operatorPair, V8QuiescedPostgreSqlPair.DumpFile)));
                            var operatorLegacy = new LocalStorageProvider(Path.Combine(operatorPair, "legacy-objects"));
                            var operatorV8 = new LocalStorageProvider(Path.Combine(operatorPair, V8QuiescedLocalPair.ObjectsDirectory));
                            await protocol.VerifyRetainedLegacyAsync(operatorLegacy, operatorDb);
                            Assert.Equal(await V8PostgreSqlLogicalCut.ComputeAsync(candidate), await V8PostgreSqlLogicalCut.ComputeAsync(operatorDb));
                            Assert.Equal(await V8PostgreSqlLogicalCut.ComputeLegacyAsync(candidate), await V8PostgreSqlLogicalCut.ComputeLegacyAsync(operatorDb));
                            Assert.Equal(await V8MixedLegacyCutVerifier.ComputeObjectsAsync(liveLegacy, legacyBudget.MaxCiphertextBytes),
                                await V8MixedLegacyCutVerifier.ComputeObjectsAsync(operatorLegacy, legacyBudget.MaxCiphertextBytes));
                            await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(operatorDb, operatorV8,
                                Assert.Single(actualCuts, c => c.Expected.VolumeId == protocol.NewVolume).Expected, pin);
                            Assert.Equal(actualActive, (await V8PostgreSqlWriterAdmission.InspectStoppedAsync(candidate, liveV8, default, mixed))!.Value);
                            Assert.Equal(2, await RunCapture(operatorPair, operatorDb, true, false)); // no replacement of existing pair/restore DB
                            Console.WriteLine("V8_MIXED_OPERATOR_CAPTURE EXPLICIT_STOP INDEPENDENT_EMPTY_REQUIRED ACTUAL_PG_DUMP_RESTORE BOTH_COPIES SOURCE_ACTIVE_UNCHANGED NO_REPLACE");
                        }

                        string actualDump = Path.Combine(root.FullName, "mixed-actual-active.dump");
                        await using (var output = File.Create(actualDump))
                            await ContainerAsync(null, output, "pg_dump", "-U", "fixture", "-Fc", "--no-owner", "--no-privileges", "-d", DbName("mixed_candidate"));
                        string actualPair = Path.Combine(root.FullName, "mixed-actual-retained-pair");
                        bool includeRetainedDeltaHistory = V8MixedStockProtocolQualification.ReplayRiskRequested || V8MixedStockProtocolQualification.ChangedCapRequested;
#if CISTANAS_PG_BROWSER_QA
                        includeRetainedDeltaHistory |= V8StockPgNativeGuiQualification.DenseLinuxRequested;
#endif
#if CISTANAS_PG_NATIVE_QA || CISTANAS_PG_BROWSER_QA
                        includeRetainedDeltaHistory |= V8StockPgNativeGuiQualification.NativeRandomRequested;
#endif
                        await using (var archive = File.OpenRead(actualDump))
                            await V8QuiescedPostgreSqlPair.CaptureManyAsync(archive, liveV8, actualPair,
                                (staged, ct) => RestoreMulti(staged, "mixed_actual_captured", ct), actualCuts, budget: budget,
                                mixed: new(candidate, liveLegacy, legacyBudget), includeRetainedDeltaHistory: includeRetainedDeltaHistory);
                        await using var independentDump = File.OpenRead(Path.Combine(actualPair, V8QuiescedPostgreSqlPair.DumpFile));
                        await using var independent = await RestoreMulti(independentDump, "mixed_actual_independent", default);
                        var actualLegacy = new LocalStorageProvider(Path.Combine(actualPair, "legacy-objects"));
                        var actualV8 = new LocalStorageProvider(Path.Combine(actualPair, V8QuiescedLocalPair.ObjectsDirectory));
                        await protocol.VerifyRetainedLegacyAsync(actualLegacy, independent);
                        if (V8MixedStockProtocolQualification.DefaultRiskRequested)
                            await protocol.VerifyRetainedDefaultRiskAsync(independent, actualV8, actualLegacy, pin, enrollment.Card, stockVolumePassword, liveRead.Token);
                        if (V8MixedStockProtocolQualification.BoundaryQualificationRequested)
                            await protocol.VerifyRetainedBoundariesAsync(independent, actualV8, pin, enrollment.Card, stockVolumePassword, liveRead.Token);
                        if (V8MixedStockProtocolQualification.CrossVolumeRequested)
                            await protocol.VerifyRetainedCrossVolumeAsync(independent, actualV8, pin, enrollment.Card, stockVolumePassword, liveRead.Token);
                        if (V8MixedStockProtocolQualification.ChangedCapRequested)
                        {
                            var historyObjects = new LocalStorageProvider(Path.Combine(actualPair, V8RetainedDeltaHistorySupplement.ObjectsDirectory));
                            var history = await V8RetainedDeltaHistorySupplement.VerifyAsync(independent, actualV8, historyObjects, actualCuts, budget, liveRead.Token);
                            await protocol.VerifyRetainedChangedCapAsync(independent, actualV8, historyObjects,
                                history.Keys.ToHashSet(StringComparer.Ordinal), pin, enrollment.Card, stockVolumePassword, liveRead.Token);
                        }
                        var actualProof = Assert.IsType<V8SignedOwnerVolumeBootstrap>(await new V8VolumeBootstrap(independent)
                            .ReadVerifiedCreationAsync(deployment, protocol.NewVolume, pin, default));
                        using var actualKey = V8OwnerPasswordBootstrap.Open(actualProof.Proof.Scope, actualProof.PasswordWrap, stockVolumePassword);
                        byte[] restoredGroup = actualKey.Borrow().ToArray();
                        try
                        {
                            var snapshot = Assert.IsType<V8NamespaceSnapshot>(await new V8NamespaceReadService(independent, actualV8)
                                .ListAsync(deployment, protocol.NewVolume, 1, owner, null, default));
                            var projection = V8NamespaceProjection.Open(snapshot, deployment, protocol.NewVolume, 1, pin, enrollment.Card, restoredGroup);
                            var entry = Assert.Single(projection.Entries, e => e.RelativePath == V8MixedStockProtocolQualification.NewV8Name);
                            var scope = Assert.IsType<V8PinnedReadScope>(entry.FileScope);
                            var descriptor = Assert.IsType<V8SequentialCommitIntent>(await new V8SequentialCommittedReadService(independent)
                                .DescribeNamedOwnForAccountAsync(scope, owner, default));
                            var layout = V8ReadManifestCommitment.OpenVerifiedLayout(scope, entry.VerifiedMetadata!, descriptor.Dek, restoredGroup,
                                descriptor.Objects.Select(c => new V8PinnedChunkMetadata(c.Ordinal, 0, c.CiphertextSha256)).ToArray());
                            using var reader = V8PinnedFileReader.Open(scope, layout, restoredGroup, async (request, dst, ct) =>
                            {
                                byte[] body = Assert.IsType<byte[]>(await actualV8.ReadAsync(V8SequentialStagingService.ObjectKey(descriptor.Reservation, request.Ordinal), ct));
                                body.AsSpan().CopyTo(dst.Span); return new(request, body.Length);
                            }, liveRead.Token);
                            byte[] read = new byte[protocol.NewV8Bytes.Length]; int offset = 0;
                            while (offset < read.Length) { int count = await reader.ReadAsync(offset, read.AsMemory(offset), liveRead.Token); Assert.InRange(count, 1, read.Length - offset); offset += count; }
                            Assert.Equal(protocol.NewV8Bytes, read);
                            Console.WriteLine("V8_MIXED_RETAINED_V8_FULL_SHA=" + Convert.ToHexString(SHA256.HashData(read)));
                            if (V8MixedStockProtocolQualification.MalformedRiskRequested || V8MixedStockProtocolQualification.AuthRiskRequested)
                                await protocol.VerifyRetainedMalformedHttpAsync(independent, liveV8, actualV8, liveRead.Token);
                            await protocol.VerifyRetainedPracticalAsync(independent, actualV8, projection, owner,
                                restoredGroup, liveRead.Token);
                            if (V8MixedStockProtocolQualification.ReplayRiskRequested)
                            {
                                var historyObjects = new LocalStorageProvider(Path.Combine(actualPair, V8RetainedDeltaHistorySupplement.ObjectsDirectory));
                                var history = await V8RetainedDeltaHistorySupplement.VerifyAsync(independent, actualV8, historyObjects, actualCuts, budget, liveRead.Token);
                                await protocol.VerifyRetainedReplayRiskAsync(independent, actualV8, historyObjects,
                                    history.Keys.ToHashSet(StringComparer.Ordinal), liveV8, projection, owner, pin, enrollment.Card, restoredGroup, liveRead.Token);
                            }
                        }
                        finally { CryptographicOperations.ZeroMemory(restoredGroup); }
#if CISTANAS_PG_BROWSER_QA
                        Guid browserVolume = Assert.IsType<Guid>(protocol.BrowserVolume);
                        var browserProof = Assert.IsType<V8SignedOwnerVolumeBootstrap>(await new V8VolumeBootstrap(independent)
                            .ReadVerifiedCreationAsync(deployment, browserVolume, pin, liveRead.Token));
                        using (var browserKey = V8OwnerPasswordBootstrap.Open(browserProof.Proof.Scope, browserProof.PasswordWrap, stockVolumePassword))
                        {
                            byte[] groupKey = browserKey.Borrow().ToArray();
                            try
                            {
                                var snapshot = Assert.IsType<V8NamespaceSnapshot>(await new V8NamespaceReadService(independent, actualV8)
                                    .ListAsync(deployment, browserVolume, 1, owner, null, liveRead.Token));
                                var names = V8NamespaceProjection.Open(snapshot, deployment, browserVolume, 1, pin, enrollment.Card, groupKey);
                                var entry = Assert.Single(names.Entries, e => e.RelativePath == V8MixedStockBrowserQualification.FileName);
                                var scope = Assert.IsType<V8PinnedReadScope>(entry.FileScope);
                                var descriptor = Assert.IsType<V8SequentialCommitIntent>(await new V8SequentialCommittedReadService(independent)
                                    .DescribeNamedOwnForAccountAsync(scope, owner, liveRead.Token));
                                var layout = V8ReadManifestCommitment.OpenVerifiedLayout(scope, entry.VerifiedMetadata!, descriptor.Dek, groupKey,
                                    descriptor.Objects.Select(c => new V8PinnedChunkMetadata(c.Ordinal, 0, c.CiphertextSha256)).ToArray());
                                using var reader = V8PinnedFileReader.Open(scope, layout, groupKey, async (request, dst, ct) =>
                                {
                                    byte[] body = Assert.IsType<byte[]>(await actualV8.ReadAsync(V8SequentialStagingService.ObjectKey(descriptor.Reservation, request.Ordinal), ct));
                                    body.AsSpan().CopyTo(dst.Span); return new(request, body.Length);
                                }, liveRead.Token);
                                byte[] read = new byte[V8MixedStockBrowserQualification.Oracle.Length]; int offset = 0;
                                while (offset < read.Length)
                                {
                                    int count = await reader.ReadAsync(offset, read.AsMemory(offset), liveRead.Token);
                                    Assert.InRange(count, 1, read.Length - offset); offset += count;
                                }
                                Assert.Equal(V8MixedStockBrowserQualification.Oracle, read);
                                Console.WriteLine("V8_MIXED_BROWSER_RESTORED_FULL_SHA=" + Convert.ToHexString(SHA256.HashData(read)));
                                if (V8MixedStockBrowserQualification.RiskNamesRequested)
                                    await V8MixedStockBrowserQualification.VerifyRetainedNameRisksAsync(independent, actualV8, names, owner, groupKey, liveRead.Token);
                            }
                            finally { CryptographicOperations.ZeroMemory(groupKey); }
                        }
#endif
#if CISTANAS_PG_NATIVE_QA || CISTANAS_PG_BROWSER_QA
                        if (protocol.AndroidVolume.HasValue || protocol.WindowsVolume.HasValue || protocol.LinuxVolume.HasValue)
                        {
                            bool windows = protocol.WindowsVolume.HasValue, linux = protocol.LinuxVolume.HasValue;
                            Assert.Single(new[] { protocol.WindowsVolume, protocol.LinuxVolume, protocol.AndroidVolume }.Where(v => v.HasValue));
                            Guid nativeVolume = protocol.WindowsVolume ?? protocol.LinuxVolume ?? protocol.AndroidVolume!.Value;
                            string nativeName = linux ? V8StockPgNativeGuiQualification.MixedLinuxFileName : V8StockPgNativeGuiQualification.MixedFileName;
                            byte[] expected = V8StockPgNativeGuiQualification.MixedWindowsOracle(3);
                            string expectedSha = V8StockPgNativeGuiQualification.MixedWindowsFinalSha;
                            string platform = linux ? "LINUX" : "WINDOWS";
#if CISTANAS_PG_NATIVE_QA
                            if (!windows && !linux)
                            {
                                nativeName = V8StockPgNativeAndroidQualification.MixedFileName;
                                expected = V8StockPgNativeAndroidQualification.MixedOracle(3);
                                expectedSha = V8StockPgNativeAndroidQualification.MixedFinalSha;
                                platform = "ANDROID";
                            }
#endif
                            var proof = Assert.IsType<V8SignedOwnerVolumeBootstrap>(await new V8VolumeBootstrap(independent)
                                .ReadVerifiedCreationAsync(deployment, nativeVolume, pin, liveRead.Token));
                            using var unlocked = V8OwnerPasswordBootstrap.Open(proof.Proof.Scope, proof.PasswordWrap, stockVolumePassword);
                            byte[] group = unlocked.Borrow().ToArray();
                            try
                            {
                                var snapshot = Assert.IsType<V8NamespaceSnapshot>(await new V8NamespaceReadService(independent, actualV8)
                                    .ListAsync(deployment, nativeVolume, 1, owner, null, liveRead.Token));
                                var names = V8NamespaceProjection.Open(snapshot, deployment, nativeVolume, 1, pin, enrollment.Card, group);
                                bool boundaries = (linux || windows) && V8StockPgNativeGuiQualification.NativeBoundaryRequested;
                                bool random = (linux || windows) && V8StockPgNativeGuiQualification.NativeRandomRequested;
                                Assert.Equal(random ? V8StockPgNativeGuiQualification.NativeRandomIds.Length + 1 +
                                    (V8StockPgNativeGuiQualification.NativeFolderCreateRequested ? 1 : 0) : boundaries ? 9 : 1, names.Entries.Count);
                                var entry = Assert.Single(names.Entries, e => e.RelativePath == nativeName);
                                if (boundaries)
                                {
                                    for (int i = 0; i < V8StockPgNativeGuiQualification.NativeBoundaryLengths.Length; i++)
                                    {
                                        var boundary = Assert.Single(names.Entries, e => e.RelativePath == V8StockPgNativeGuiQualification.NativeBoundaryName(i));
                                        var bscope = Assert.IsType<V8PinnedReadScope>(boundary.FileScope);
                                        Assert.Equal(1, bscope.ContentGeneration);
                                        byte[] oracle = V8StockPgNativeGuiQualification.NativeBoundaryOracle(i);
                                        var descriptor = Assert.IsType<V8SequentialCommitIntent>(await new V8SequentialCommittedReadService(independent)
                                            .DescribeNamedOwnForAccountAsync(bscope, owner, liveRead.Token));
                                        Assert.Equal(Math.Max(1, (oracle.Length + 1048575) / 1048576), descriptor.Objects.Count);
                                        var blayout = V8ReadManifestCommitment.OpenVerifiedLayout(bscope, boundary.VerifiedMetadata!, descriptor.Dek,
                                            group, descriptor.Objects.Select(c => new V8PinnedChunkMetadata(c.Ordinal, 0, c.CiphertextSha256)).ToArray());
                                        using var breader = V8PinnedFileReader.Open(bscope, blayout, group, async (request, target, ct) =>
                                        {
                                            byte[] data = Assert.IsType<byte[]>(await actualV8.ReadAsync(
                                                V8SequentialStagingService.ObjectKey(descriptor.Reservation, request.Ordinal), ct));
                                            data.AsSpan().CopyTo(target.Span); return new(request, data.Length);
                                        }, liveRead.Token);
                                        Assert.Equal(oracle.LongLength, breader.Length);
                                        // Validate even the authenticated empty chunk; not merely the empty stream SHA.
                                        for (int ordinal = 0; ordinal < descriptor.Objects.Count; ordinal++)
                                        {
                                            int at = ordinal * 1048576;
                                            int count = Math.Min(1048576, oracle.Length - at);
                                            Assert.True(await breader.MatchesVerifiedChunkAsync(ordinal, oracle.AsMemory(at, count), liveRead.Token));
                                        }
                                        byte[] actual = new byte[oracle.Length];
                                        for (int at = 0; at < actual.Length;)
                                        {
                                            int count = await breader.ReadAsync(at, actual.AsMemory(at), liveRead.Token);
                                            Assert.InRange(count, 1, actual.Length - at); at += count;
                                        }
                                        Assert.Equal(oracle, actual);
                                        Console.WriteLine($"V8_RISK_NATIVE_SIZE_RESTORED ID=R-{i + 1:D3} BYTES={actual.Length} SHA={Convert.ToHexString(SHA256.HashData(actual))}");
                                    }
                                }
                                if (random)
                                {
                                    Assert.True(includeRetainedDeltaHistory);
                                    var historyObjects = new LocalStorageProvider(Path.Combine(actualPair, V8RetainedDeltaHistorySupplement.ObjectsDirectory));
                                    var history = await V8RetainedDeltaHistorySupplement.VerifyAsync(independent, actualV8, historyObjects,
                                        actualCuts, budget, liveRead.Token);
                                    Assert.True(history.Report.Objects >= 1);
                                    Assert.Empty((await actualV8.ListAsync(null, liveRead.Token)).Intersect(history.Keys, StringComparer.Ordinal));
                                    if (V8StockPgNativeGuiQualification.NativeOpenMoveRequested)
                                        Assert.DoesNotContain(names.Entries, e => e.RelativePath == "risk-random-041.bin");
                                    if (V8StockPgNativeGuiQualification.NativeMoveSaveRequested)
                                        Assert.DoesNotContain(names.Entries, e => e.RelativePath == "risk-random-074.bin");
                                    foreach (int risk in V8StockPgNativeGuiQualification.NativeRandomIds)
                                    {
                                        var item = Assert.Single(names.Entries, e => e.RelativePath == V8StockPgNativeGuiQualification.NativeRandomName(risk));
                                        var target = Assert.IsType<V8PinnedReadScope>(item.FileScope);
                                        Assert.Equal(risk is 26 or 38 or 40 ? 2 : 3, target.ContentGeneration);
                                        var canonical = await independent.Set<V8FileDescriptorRecord>().AsNoTracking()
                                            .SingleAsync(r => r.DeploymentId == deployment && r.VolumeId == nativeVolume && r.FileId == target.File.FileId, liveRead.Token);
                                        Assert.True(V8InitialNameLineage.TryRead(canonical, out var initial));
                                        var g1 = Assert.IsType<V8SequentialCommitIntent>(await V8RetainedInitialStreamProof.ReadAsync(
                                            independent, target.File, initial!, pin, enrollment.Card, liveRead.Token));
                                        await VerifyRandomSequential(g1.Reservation, g1.EncryptedMetadata, g1.Dek, g1.Objects, risk, 1);
                                        if (risk is 26 or 38 or 40)
                                        {
                                            var current = Assert.IsType<V8SequentialCommitIntent>(await new V8SequentialCommittedReadService(independent)
                                                .DescribeNamedOwnForAccountAsync(target, owner, liveRead.Token));
                                            Assert.Empty(await independent.Set<V8DeltaAdmissionRecord>().AsNoTracking()
                                                .Where(r => r.DeploymentId == deployment && r.VolumeId == nativeVolume && r.FileId == target.File.FileId).ToArrayAsync(liveRead.Token));
                                            await VerifyRandomSequential(current.Reservation, current.EncryptedMetadata, current.Dek, current.Objects, risk, 2);
                                            if (risk == 38)
                                            {
                                                Assert.Equal(V8StockPgNativeGuiQualification.NativeRandomOracle(risk, 2),
                                                    V8StockPgNativeGuiQualification.NativeRandomOracle(risk, 3));
                                                Assert.Empty(await independent.Set<V8DeltaOverlayPageRecord>().AsNoTracking()
                                                    .Where(r => r.DeploymentId == deployment && r.VolumeId == nativeVolume && r.FileId == target.File.FileId).ToArrayAsync(liveRead.Token));
                                                string suffix = FormattableString.Invariant($"{target.File.DeploymentId:N}/{target.File.VolumeId:N}/{target.File.FileId:N}/{target.File.KeyEpoch}/");
                                                var keys = await liveV8.ListAsync(null, liveRead.Token);
                                                Assert.Empty(keys.Where(k => k.StartsWith("v8/delta-objects/" + suffix, StringComparison.Ordinal)
                                                    || k.StartsWith("v8/delta-overlay/" + suffix, StringComparison.Ordinal)));
                                                var expectedKeys = g1.Objects.Select(c => V8SequentialStagingService.ObjectKey(g1.Reservation, c.Ordinal))
                                                    .Concat(current.Objects.Select(c => V8SequentialStagingService.ObjectKey(current.Reservation, c.Ordinal)))
                                                    .Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray();
                                                Assert.Equal(expectedKeys, keys.Where(k => k.StartsWith("v8/sequential-objects/" + suffix, StringComparison.Ordinal))
                                                    .Order(StringComparer.Ordinal).ToArray());
                                                Console.WriteLine("V8_RISK_SAME_BYTES_PHYSICAL_DELTA NEW_OBJECTS=0 NEW_CIPHERTEXT_BYTES=0 NO_DELTA_ADMISSION LIVE_KEYS_EXACT");
                                            }
                                            Console.WriteLine($"V8_RISK_RANDOM_NOOP ID=R-{risk:D3} GENERATION=2 NO_DELTA_ADMISSION");
                                            continue;
                                        }
                                        var currentDelta = Assert.IsType<V8DeltaCommitted>(await V8DeltaCommittedStore
                                            .DescribeNamedOwnForAccountAsync(independent, target, owner, liveRead.Token));
                                        int[] changed = currentDelta.Intent.Chunks.Where(c => c.Changed).Select(c => c.Ordinal).ToArray();
                                        Assert.Equal(V8StockPgNativeGuiQualification.NativeRandomChangedOrdinals(risk), changed);
                                        var anchor = await independent.Set<V8DeltaAdmissionRecord>().AsNoTracking()
                                            .SingleAsync(r => r.DeploymentId == deployment && r.VolumeId == nativeVolume && r.FileId == target.File.FileId && r.Committed, liveRead.Token);
                                        var prior = await independent.Set<V8SequentialAdmissionRecord>().AsNoTracking()
                                            .SingleAsync(r => r.DeploymentId == deployment && r.VolumeId == nativeVolume && r.FileId == target.File.FileId && r.SaveId == anchor.BaselineSaveId, liveRead.Token);
                                        Assert.Equal(1, prior.ExpectedGeneration);
                                        var g2 = new V8SequentialReservation(new(target.File, 2), prior.SaveId, prior.ExpectedPlaintextLength, 1048576);
                                        var ordinals = await independent.Set<V8SequentialOrdinalRecord>().AsNoTracking()
                                            .Where(r => r.DeploymentId == deployment && r.VolumeId == nativeVolume && r.FileId == target.File.FileId && r.SaveId == prior.SaveId)
                                            .OrderBy(r => r.Ordinal).ToArrayAsync(liveRead.Token);
                                        await VerifyRandomSequential(g2, anchor.BaselineEncryptedMetadata, currentDelta.Intent.Dek,
                                            ordinals.Select(r => new V8SequentialObject(r.Ordinal, r.CiphertextLength, Convert.ToHexString(r.CiphertextSha256))).ToArray(), risk, 2);
                                        var latestLayout = V8ReadManifestCommitment.OpenVerifiedLayout(target, item.VerifiedMetadata!, currentDelta.Intent.Dek, group,
                                            currentDelta.Objects.Select(c => new V8PinnedChunkMetadata(c.Ordinal, c.Revision, c.Sha256)).ToArray());
                                        using var latest = V8PinnedFileReader.Open(target, latestLayout, group, async (request, dst, ct) =>
                                        {
                                            byte[] body = Assert.IsType<byte[]>(await actualV8.ReadAsync(currentDelta.Objects[request.Ordinal].Key, ct));
                                            body.AsSpan().CopyTo(dst.Span); return new(request, body.Length);
                                        }, liveRead.Token);
                                        await VerifyRandomReader(latest, risk, 3);
                                        if (risk == 38)
                                        {
                                            Assert.Equal(V8StockPgNativeGuiQualification.NativeRandomOracle(risk, 2),
                                                V8StockPgNativeGuiQualification.NativeRandomOracle(risk, 3));
                                            var rewritten = Assert.Single(currentDelta.Objects.Where(c => changed.Contains(c.Ordinal)));
                                            var old = Assert.Single(ordinals.Where(c => c.Ordinal == rewritten.Ordinal));
                                            Assert.NotEqual(V8SequentialStagingService.ObjectKey(g2, old.Ordinal), rewritten.Key);
                                            Assert.Contains(V8SequentialStagingService.ObjectKey(g2, old.Ordinal), history.Keys);
                                            foreach (var retained in currentDelta.Objects.Where(c => !changed.Contains(c.Ordinal)))
                                                Assert.Equal(V8SequentialStagingService.ObjectKey(g2, retained.Ordinal), retained.Key);
                                            Console.WriteLine($"V8_RISK_SAME_BYTES_PHYSICAL_DELTA NEW_OBJECTS=1 NEW_CIPHERTEXT_BYTES={rewritten.Length} PRIOR_BODY_RETAINED");
                                        }
                                        if (risk is 68 or 69 or 74 or 75 or 76)
                                        {
                                            var admitted = await independent.Set<V8SequentialAdmissionRecord>().AsNoTracking()
                                                .Where(r => r.DeploymentId == deployment && r.VolumeId == nativeVolume && r.FileId == target.File.FileId)
                                                .OrderBy(r => r.ExpectedGeneration).ToArrayAsync(liveRead.Token);
                                            Assert.Equal(new long[] { 0, 1 }, admitted.Select(r => r.ExpectedGeneration).ToArray());
                                            Assert.All(admitted, r => Assert.NotNull(r.ReadyCommitSha256));
                                            var receipts = await independent.Set<V8SaveOperationReceipt>().AsNoTracking()
                                                .Where(r => r.DeploymentId == deployment && r.VolumeId == nativeVolume && r.FileId == target.File.FileId)
                                                .OrderBy(r => r.CompletedGeneration).Select(r => r.CompletedGeneration).ToArrayAsync(liveRead.Token);
                                            Assert.Equal(new long?[] { 1, 2, 3 }, receipts);
                                            if (risk == 76)
                                            {
                                                var parent = Assert.Single(names.Entries, e =>
                                                    e.RelativePath == "risk-parent-076-moved" && e.FileScope is null);
                                                Assert.DoesNotContain(names.Entries, e => e.RelativePath == "risk-parent-076" || e.RelativePath.EndsWith("/stale-child.bin", StringComparison.Ordinal));
                                                Assert.Equal(parent.AuthenticatedName!.Mutation.NodeId, item.AuthenticatedName!.Mutation.ParentNodeId);
                                                Assert.Equal(2L, parent.AuthenticatedName.Mutation.NodeRevision);
                                                Assert.Single(await independent.Set<V8DirectoryMutationReceiptRecord>().AsNoTracking().Where(r =>
                                                    r.DeploymentId == deployment && r.VolumeId == nativeVolume && r.NodeId == parent.AuthenticatedName.Mutation.NodeId).ToArrayAsync(liveRead.Token));
                                                Console.WriteLine("V8_RISK_NATIVE_FOLDER_CREATE_RESTORED ID=R-076 STABLE_PARENT NEW_PATH_ONLY EXACT_G1_G2_G3_RECEIPTS NO_STALE_CHILD");
                                            }
                                            else if (risk == 75)
                                            {
                                                // The independent post-unlink pair must also contain the
                                                // terminal original descriptor and every encrypted byte.
                                                var terminal = await independent.Set<V8NamespaceFileTombstoneRecord>().AsNoTracking()
                                                    .SingleAsync(r => r.DeploymentId == deployment && r.VolumeId == nativeVolume, liveRead.Token);
                                                Assert.NotEqual(target.File.FileId, terminal.FileId);
                                                Assert.Equal(1L, terminal.ObservedContentGeneration);
                                                Assert.DoesNotContain(names.Entries, e => e.FileScope?.File.FileId == terminal.FileId);
                                                var oldFile = target.File with { FileId = terminal.FileId };
                                                var oldDescriptor = await independent.Set<V8FileDescriptorRecord>().AsNoTracking()
                                                    .SingleAsync(r => r.DeploymentId == deployment && r.VolumeId == nativeVolume && r.FileId == terminal.FileId, liveRead.Token);
                                                Assert.Equal(1L, oldDescriptor.Generation);
                                                var oldReceipt = await independent.Set<V8SaveOperationReceipt>().AsNoTracking()
                                                    .SingleAsync(r => r.DeploymentId == deployment && r.VolumeId == nativeVolume && r.FileId == terminal.FileId, liveRead.Token);
                                                Assert.Equal(1L, oldReceipt.CompletedGeneration);
                                                var oldAdmission = await independent.Set<V8SequentialAdmissionRecord>().AsNoTracking()
                                                    .SingleAsync(r => r.DeploymentId == deployment && r.VolumeId == nativeVolume && r.FileId == terminal.FileId, liveRead.Token);
                                                Assert.Equal(0L, oldAdmission.ExpectedGeneration);
                                                Assert.NotNull(oldAdmission.ReadyCommitSha256);
                                                Assert.Empty(await independent.Set<V8DeltaAdmissionRecord>().AsNoTracking().Where(r =>
                                                    r.DeploymentId == deployment && r.VolumeId == nativeVolume && r.FileId == terminal.FileId).ToArrayAsync(liveRead.Token));
                                                Assert.Empty(await independent.Set<V8DeltaDraftRecord>().AsNoTracking().Where(r =>
                                                    r.DeploymentId == deployment && r.VolumeId == nativeVolume && r.FileId == terminal.FileId).ToArrayAsync(liveRead.Token));
                                                Assert.Empty(await independent.Set<V8DeltaOverlayPageRecord>().AsNoTracking().Where(r =>
                                                    r.DeploymentId == deployment && r.VolumeId == nativeVolume && r.FileId == terminal.FileId).ToArrayAsync(liveRead.Token));
                                                var oldOrdinals = await independent.Set<V8SequentialOrdinalRecord>().AsNoTracking().Where(r =>
                                                    r.DeploymentId == deployment && r.VolumeId == nativeVolume && r.FileId == terminal.FileId).ToArrayAsync(liveRead.Token);
                                                Assert.Equal(3, oldOrdinals.Length);
                                                Assert.All(oldOrdinals, r => Assert.Equal(oldAdmission.SaveId, r.SaveId));
                                                var oldProof = Assert.IsType<V8SequentialCommitIntent>(await V8SequentialCommittedReadService.ValidateCommittedAsync(
                                                    independent, oldDescriptor, oldReceipt, new(oldFile, 1), pin, enrollment.Card, liveRead.Token,
                                                    allowNamed: true, allowTerminalUnlink: true));
                                                await VerifyRandomSequential(oldProof.Reservation, oldProof.EncryptedMetadata, oldProof.Dek, oldProof.Objects, 75, 1, terminalOld: true);
                                                Console.WriteLine("V8_RISK_NATIVE_DELETE_SAVE_RESTORED ID=R-075 DISTINCT_FILE_IDS OLD_TOMBSTONE_EXACT_G1 NEW_EXACT_G1_G2_G3 NO_STALE_ADMISSION");
                                            }
                                            else if (risk == 74)
                                                Console.WriteLine("V8_RISK_NATIVE_MOVE_SAVE_RESTORED ID=R-074 SAME_ID EXACT_G1_G2_G3_RECEIPTS NEW_NAME_ONLY");
                                            else Console.WriteLine($"V8_RISK_NATIVE_CONCURRENT_RESTORED ID=R-{risk:D3} EXACT_G1_G2_G3_RECEIPTS NO_LOSER_ADMISSION");
                                        }
                                        Console.WriteLine($"V8_RISK_RANDOM_CHANGED ID=R-{risk:D3} ORDINALS={string.Join(",", changed)}");
                                    }
                                    async Task VerifyRandomSequential(V8SequentialReservation reservation, byte[] metadata, V8FileDekRecord dek,
                                        IReadOnlyList<V8SequentialObject> objects, int risk, int generation, bool terminalOld = false)
                                    {
                                        var layout = V8ReadManifestCommitment.OpenVerifiedLayout(reservation.Target, metadata, dek, group,
                                            objects.Select(c => new V8PinnedChunkMetadata(c.Ordinal, 0, c.CiphertextSha256)).ToArray());
                                        using var reader = V8PinnedFileReader.Open(reservation.Target, layout, group, async (request, dst, ct) =>
                                        {
                                            string key = V8SequentialStagingService.ObjectKey(reservation, request.Ordinal);
                                            IStorageProvider provider = history.Keys.Contains(key) ? historyObjects : actualV8;
                                            byte[] body = Assert.IsType<byte[]>(await provider.ReadAsync(key, ct));
                                            body.AsSpan().CopyTo(dst.Span); return new(request, body.Length);
                                        }, liveRead.Token);
                                        await VerifyRandomReader(reader, risk, generation, terminalOld);
                                    }
                                    async Task VerifyRandomReader(V8PinnedFileReader reader, int risk, int generation, bool terminalOld = false)
                                    {
                                        byte[] oracle = V8StockPgNativeGuiQualification.NativeRandomOracle(terminalOld ? 175 : risk, generation);
                                        Assert.Equal(oracle.LongLength, reader.Length);
                                        if (oracle.Length == 0)
                                            Assert.True(await reader.MatchesVerifiedChunkAsync(0, ReadOnlyMemory<byte>.Empty, liveRead.Token));
                                        byte[] read = new byte[oracle.Length];
                                        for (int at = 0; at < read.Length;)
                                        {
                                            int n = await reader.ReadAsync(at, read.AsMemory(at), liveRead.Token);
                                            Assert.InRange(n, 1, read.Length - at); at += n;
                                        }
                                        Assert.Equal(oracle, read);
                                        if (terminalOld) Console.WriteLine($"V8_RISK_NATIVE_DELETE_SAVE_OLD_RESTORED ID=R-075 GENERATION=1 BYTES={read.Length} SHA={Convert.ToHexString(SHA256.HashData(read))}");
                                        else Console.WriteLine($"V8_RISK_RANDOM_RESTORED ID=R-{risk:D3} GENERATION={generation} BYTES={read.Length} SHA={Convert.ToHexString(SHA256.HashData(read))}");
                                    }
                                }
                                var scope = Assert.IsType<V8PinnedReadScope>(entry.FileScope);
                                Assert.Equal(3, scope.ContentGeneration);
                                var delta = Assert.IsType<V8DeltaCommitted>(await V8DeltaCommittedStore
                                    .DescribeNamedOwnForAccountAsync(independent, scope, owner, liveRead.Token));
                                Assert.Single(delta.Intent.Chunks.Where(c => c.Changed));
                                var layout = V8ReadManifestCommitment.OpenVerifiedLayout(scope, entry.VerifiedMetadata!, delta.Intent.Dek, group,
                                    delta.Objects.Select(c => new V8PinnedChunkMetadata(c.Ordinal, c.Revision, c.Sha256)).ToArray());
                                using var reader = V8PinnedFileReader.Open(scope, layout, group, async (request, target, ct) =>
                                {
                                    byte[] body = Assert.IsType<byte[]>(await actualV8.ReadAsync(delta.Objects[request.Ordinal].Key, ct));
                                    body.AsSpan().CopyTo(target.Span); return new(request, body.Length);
                                }, liveRead.Token);
                                Assert.Equal(expected.LongLength, reader.Length);
                                for (int offset = 0, ordinal = 0; offset < expected.Length; ordinal++)
                                {
                                    int length = Math.Min(1048576, expected.Length - offset);
                                    Assert.True(await reader.MatchesVerifiedChunkAsync(ordinal, expected.AsMemory(offset, length), liveRead.Token));
                                    offset += length;
                                }
                                string sha = Convert.ToHexString(SHA256.HashData(expected));
                                Assert.Equal(expectedSha, sha);
                                Console.WriteLine($"V8_MIXED_NATIVE_{platform}_RESTORED_G3_ONE_CHANGED FULL_SHA={sha}");
                            }
                            finally { CryptographicOperations.ZeroMemory(group); }
                        }
#endif
#if CISTANAS_PG_BROWSER_QA
                        if (V8StockPgNativeGuiQualification.DenseLinuxRequested)
                        {
                            Assert.True(includeRetainedDeltaHistory);
                            string historyPath = Path.Combine(actualPair, V8RetainedDeltaHistorySupplement.ObjectsDirectory);
                            Assert.True(Directory.Exists(historyPath));
                            var historyObjects = new LocalStorageProvider(historyPath);
                            var history = await V8RetainedDeltaHistorySupplement.VerifyAsync(independent, actualV8, historyObjects,
                                actualCuts, budget, liveRead.Token);
                            Assert.True(history.Report.Objects >= 1);
                            Assert.Empty((await actualV8.ListAsync(null, liveRead.Token)).Intersect(history.Keys, StringComparer.Ordinal));
                            var historyReceipt = JsonSerializer.Deserialize<V8RetainedDeltaHistorySupplement.Report>(
                                await File.ReadAllTextAsync(Path.Combine(actualPair, V8RetainedDeltaHistorySupplement.ReceiptFile), liveRead.Token));
                            Assert.Equal(history.Report, historyReceipt);
                            Console.WriteLine($"V8_DENSE_HISTORY_SUPPLEMENT_INDEPENDENT VERIFIED_OBJECTS={history.Report.Objects} BYTES={history.Report.CiphertextBytes} SHA={history.Report.Sha256}");
                            Guid denseVolume = Assert.IsType<Guid>(protocol.DenseLinuxVolume);
                            var denseProof = Assert.IsType<V8SignedOwnerVolumeBootstrap>(await new V8VolumeBootstrap(independent)
                                .ReadVerifiedCreationAsync(deployment, denseVolume, pin, liveRead.Token));
                            using var denseKey = V8OwnerPasswordBootstrap.Open(denseProof.Proof.Scope, denseProof.PasswordWrap, stockVolumePassword);
                            byte[] denseGroup = denseKey.Borrow().ToArray();
                            try
                            {
                                var denseSnapshot = Assert.IsType<V8NamespaceSnapshot>(await new V8NamespaceReadService(independent, actualV8)
                                    .ListAsync(deployment, denseVolume, 1, owner, null, liveRead.Token));
                                var denseNames = V8NamespaceProjection.Open(denseSnapshot, deployment, denseVolume, 1, pin, enrollment.Card, denseGroup);
                                var denseEntry = Assert.Single(denseNames.Entries);
                                Assert.Equal(V8StockPgNativeGuiQualification.DenseLinuxFileName, denseEntry.RelativePath);
                                var denseScope = Assert.IsType<V8PinnedReadScope>(denseEntry.FileScope);
                                Assert.Equal(3, denseScope.ContentGeneration);
                                var retainedDraft = await independent.Set<V8InitialOverlayDraftRecord>().AsNoTracking()
                                    .SingleAsync(r => r.DeploymentId == deployment && r.VolumeId == denseVolume && r.FileId == denseScope.File.FileId, liveRead.Token);
                                Assert.True(retainedDraft.Completed);
                                Assert.Equal(V8StockPgNativeGuiQualification.DenseCandidateLimit, retainedDraft.MaxCandidates);
                                Assert.Equal(V8StockPgNativeGuiQualification.DenseLength, retainedDraft.FrozenPlaintextLength);
                                int candidates = await independent.Set<V8InitialOverlayCandidateRecord>().AsNoTracking()
                                    .CountAsync(r => r.DeploymentId == deployment && r.VolumeId == denseVolume && r.FileId == denseScope.File.FileId, liveRead.Token);
                                Assert.InRange(candidates, V8StockPgNativeGuiQualification.DensePageCount - 4,
                                    V8StockPgNativeGuiQualification.DenseCandidateLimit);
                                Console.WriteLine($"V8_DENSE_RESTORED_OVERLAY_CANDIDATES={candidates} LIMIT={V8StockPgNativeGuiQualification.DenseCandidateLimit}");
                                var denseDelta = Assert.IsType<V8DeltaCommitted>(await V8DeltaCommittedStore
                                    .DescribeNamedOwnForAccountAsync(independent, denseScope, owner, liveRead.Token));
                                Assert.Single(denseDelta.Intent.Chunks.Where(c => c.Changed));
                                var canonical = await independent.Set<V8FileDescriptorRecord>().AsNoTracking()
                                    .SingleAsync(r => r.DeploymentId == deployment && r.VolumeId == denseVolume && r.FileId == denseScope.File.FileId, liveRead.Token);
                                Assert.True(V8InitialNameLineage.TryRead(canonical, out var initial));
                                var g1 = Assert.IsType<V8SequentialCommitIntent>(await V8RetainedInitialStreamProof.ReadAsync(
                                    independent, denseScope.File, initial!, pin, enrollment.Card, liveRead.Token));
                                await VerifySequential(g1.Reservation, g1.EncryptedMetadata, g1.Dek, g1.Objects, 1);
                                // DescribeNamedOwnForAccountAsync above validates the complete historical baseline
                                // receipt with the signed G2 metadata and exact immutable ordinals.
                                var anchor = await independent.Set<V8DeltaAdmissionRecord>().AsNoTracking()
                                    .SingleAsync(r => r.DeploymentId == deployment && r.VolumeId == denseVolume && r.FileId == denseScope.File.FileId && r.Committed, liveRead.Token);
                                var prior = await independent.Set<V8SequentialAdmissionRecord>().AsNoTracking()
                                    .SingleAsync(r => r.DeploymentId == deployment && r.VolumeId == denseVolume && r.FileId == denseScope.File.FileId && r.SaveId == anchor.BaselineSaveId, liveRead.Token);
                                Assert.Equal(1, prior.ExpectedGeneration);
                                var g2 = new V8SequentialReservation(new(denseScope.File, 2), prior.SaveId, prior.ExpectedPlaintextLength, 1048576);
                                var ordinals = await independent.Set<V8SequentialOrdinalRecord>().AsNoTracking()
                                    .Where(r => r.DeploymentId == deployment && r.VolumeId == denseVolume && r.FileId == denseScope.File.FileId && r.SaveId == prior.SaveId)
                                    .OrderBy(r => r.Ordinal).ToArrayAsync(liveRead.Token);
                                await VerifySequential(g2, anchor.BaselineEncryptedMetadata, denseDelta.Intent.Dek,
                                    ordinals.Select(r => new V8SequentialObject(r.Ordinal, r.CiphertextLength, Convert.ToHexString(r.CiphertextSha256))).ToArray(), 2);
                                string overwritten = V8SequentialStagingService.ObjectKey(g2, V8StockPgNativeGuiQualification.DensePageCount - 1);
                                Assert.Contains(overwritten, history.Keys);
                                Assert.False(await actualV8.ExistsAsync(overwritten, liveRead.Token));
                                Assert.True(await historyObjects.ExistsAsync(overwritten, liveRead.Token));
                                var latestLayout = V8ReadManifestCommitment.OpenVerifiedLayout(denseScope, denseEntry.VerifiedMetadata!, denseDelta.Intent.Dek, denseGroup,
                                    denseDelta.Objects.Select(c => new V8PinnedChunkMetadata(c.Ordinal, c.Revision, c.Sha256)).ToArray());
                                using var latestReader = V8PinnedFileReader.Open(denseScope, latestLayout, denseGroup, async (request, dst, ct) =>
                                {
                                    byte[] body = Assert.IsType<byte[]>(await actualV8.ReadAsync(denseDelta.Objects[request.Ordinal].Key, ct));
                                    body.AsSpan().CopyTo(dst.Span); return new(request, body.Length);
                                }, liveRead.Token);
                                await VerifyDense(latestReader, 3);
                                async Task VerifySequential(V8SequentialReservation reservation, byte[] metadata, V8FileDekRecord dek,
                                    IReadOnlyList<V8SequentialObject> objects, int generation)
                                {
                                    var layout = V8ReadManifestCommitment.OpenVerifiedLayout(reservation.Target, metadata, dek, denseGroup,
                                        objects.Select(c => new V8PinnedChunkMetadata(c.Ordinal, 0, c.CiphertextSha256)).ToArray());
                                    using var reader = V8PinnedFileReader.Open(reservation.Target, layout, denseGroup, async (request, dst, ct) =>
                                    {
                                        string key = V8SequentialStagingService.ObjectKey(reservation, request.Ordinal);
                                        // G2's overwritten ordinal is deliberately absent from the old
                                        // current-pair format; the independently verified explicit supplement
                                        // contains only the missing authenticated historical references.
                                        IStorageProvider provider = history.Keys.Contains(key) ? historyObjects : actualV8;
                                        byte[] body = Assert.IsType<byte[]>(await provider.ReadAsync(key, ct));
                                        body.AsSpan().CopyTo(dst.Span); return new(request, body.Length);
                                    }, liveRead.Token);
                                    await VerifyDense(reader, generation);
                                }
                                async Task VerifyDense(V8PinnedFileReader reader, int generation)
                                {
                                    Assert.Equal(V8StockPgNativeGuiQualification.DenseLength, reader.Length);
                                    byte[] expected = new byte[1048576], read = new byte[1048576];
                                    using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                                    for (int ordinal = 0; ordinal < V8StockPgNativeGuiQualification.DensePageCount; ordinal++)
                                    {
                                        V8StockPgNativeGuiQualification.FillDensePage(expected, ordinal, generation);
                                        int count = V8StockPgNativeGuiQualification.DensePageBytes(ordinal);
                                        int offset = 0;
                                        while (offset < count)
                                        {
                                            int n = await reader.ReadAsync((long)ordinal * read.Length + offset, read.AsMemory(offset, count - offset), liveRead.Token);
                                            Assert.InRange(n, 1, count - offset); offset += n;
                                        }
                                        Assert.True(expected.AsSpan(0, count).SequenceEqual(read.AsSpan(0, count)));
                                        sha.AppendData(read, 0, count);
                                    }
                                    string digest = Convert.ToHexString(sha.GetHashAndReset());
                                    Assert.Equal(V8StockPgNativeGuiQualification.DenseSha(generation), digest);
                                    Console.WriteLine($"V8_DENSE_INDEPENDENT_RESTORED_G{generation} SHA={digest} BYTES={reader.Length}");
                                }
                            }
                            finally { CryptographicOperations.ZeroMemory(denseGroup); }
                        }
#endif
                        if (nativeConnection is not null)
                        {
                            await ContainerAsync(null, null, "createdb", "-U", "fixture", DbName("mixed_operator_close_empty"));
                            await using var closeDb = Open("mixed_operator_close_empty");
                            string closePair = Path.Combine(root.FullName, "mixed-operator-closed");
                            Guid activeWriter = actualActive.State.WriterId!.Value, activeRevision = actualActive.State.Revision;
                            Assert.Equal(3, await RunCapture(closePair, closeDb, true, false, activeWriter, Guid.NewGuid()));
                            Assert.False(Directory.Exists(closePair));
                            Assert.Equal(actualActive, (await V8PostgreSqlWriterAdmission.InspectStoppedAsync(candidate, liveV8, default, mixed))!.Value);
                            Assert.Equal(0, await RunCapture(closePair, closeDb, true, false, activeWriter, activeRevision));
                            var operatorClosed = (await V8PostgreSqlWriterAdmission.InspectStoppedAsync(candidate, liveV8, default, mixed))!.Value;
                            Assert.True(operatorClosed.Matches); Assert.Null(operatorClosed.State.WriterId);
                            Assert.Equal(V8PostgreSqlWriterAdmission.OwnerSetDigest(actualCuts), operatorClosed.State.VerifiedOwnerSetSha256);
                            var retainedActive = await closeDb.Set<V8LocalWriterAdmissionRecord>().AsNoTracking().SingleAsync();
                            Assert.Equal(activeWriter, retainedActive.WriterId); Assert.Equal(activeRevision, retainedActive.Revision);
                            await protocol.VerifyRetainedLegacyAsync(new LocalStorageProvider(Path.Combine(closePair, "legacy-objects")), closeDb);
                            var closeObjects = new LocalStorageProvider(Path.Combine(closePair, V8QuiescedLocalPair.ObjectsDirectory));
                            await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(closeDb, closeObjects,
                                Assert.Single(actualCuts, c => c.Expected.VolumeId == protocol.NewVolume).Expected, pin);
                            Console.WriteLine("V8_MIXED_OPERATOR_CAPTURE_CLOSE WRONG_ID_REFUSED EXACT_ACTIVE_FRESH_PAIR_CLOSED RETAINED_ACTIVE_UNCHANGED DERIVED_PRIOR_OWNER_SET");
                        }
                        else
                        {
                            Assert.True(await V8PostgreSqlWriterAdmission.TryCloseExternallyStoppedAsync(candidate, liveV8, independent,
                                actualV8, actualCuts, actualActive.State.WriterId!.Value, actualActive.State.Revision, true, budget,
                                explicitlyQualifyCompatibleS3: true, priorPinnedCuts: mixedStartCuts, requireSignedVolumeCreationProofs: true,
                                mixed: mixed with { Retained = actualLegacy }));
                        }
                        Console.WriteLine("V8_MIXED_STOCK_JOINT_RESTORE V7_V8_FULL_BYTES EXACT_ACTIVE_CLOSE");
                        if (Environment.GetEnvironmentVariable("CISTANAS_QA_PG_R139_RESTORE_AUTH") == "1")
                        {
                            // Native isolated fixture only. Capture a fresh closed
                            // source, not its earlier active-claim backup. Keep
                            // all claims and both sets of data intact.
                            Assert.NotNull(nativeConnection);
                            var sourceClosed = Assert.IsType<(V8PostgreSqlWriterAdmission.State State, bool Matches)>(
                                await V8PostgreSqlWriterAdmission.InspectStoppedAsync(candidate, liveV8, default, mixed));
                            Assert.True(sourceClosed.Matches); Assert.Null(sourceClosed.State.WriterId);
                            string sourceLogicalBefore = await V8PostgreSqlLogicalCut.ComputeAsync(candidate);
                            string sourceLegacyBefore = await V8PostgreSqlLogicalCut.ComputeLegacyAsync(candidate);
                            var sourceV8Before = await V8MixedLegacyCutVerifier.ComputeObjectsAsync(liveV8, budget.MaxCiphertextBytes);
                            var sourceLegacyObjectsBefore = await V8MixedLegacyCutVerifier.ComputeObjectsAsync(liveLegacy, legacyBudget.MaxCiphertextBytes);
                            await ContainerAsync(null, null, "createdb", "-U", "fixture", DbName("mixed_r139_retained"));
                            await using var retainedDb = Open("mixed_r139_retained");
                            string retainedPair = Path.Combine(root.FullName, "mixed-r139-closed-retained");
                            Assert.Equal(0, await RunCapture(retainedPair, retainedDb, true, false));
                            var retainedV8 = new LocalStorageProvider(Path.Combine(retainedPair, V8QuiescedLocalPair.ObjectsDirectory));
                            var r139RetainedLegacy = new LocalStorageProvider(Path.Combine(retainedPair, "legacy-objects"));
                            string dumpPath = Path.Combine(retainedPair, V8QuiescedPostgreSqlPair.DumpFile);
                            byte[] dumpSha;
                            await using (var r139DumpStream = File.OpenRead(dumpPath)) dumpSha = await SHA256.HashDataAsync(r139DumpStream);
                            await using var inputDump = File.OpenRead(dumpPath);
                            await using var restoredCandidate = await RestoreMulti(inputDump, "mixed_r139_candidate", default);
                            await V8PostgreSqlWriterAdmission.RequireIndependentDatabaseAsync(candidate, restoredCandidate, default);
                            await V8PostgreSqlWriterAdmission.RequireIndependentDatabaseAsync(retainedDb, restoredCandidate, default);
                            Assert.Equal(sourceLogicalBefore, await V8PostgreSqlLogicalCut.ComputeAsync(restoredCandidate));
                            Assert.Equal(sourceLegacyBefore, await V8PostgreSqlLogicalCut.ComputeLegacyAsync(restoredCandidate));
                            string restoredV8Bucket = "qa-mixed-v8-" + Guid.NewGuid().ToString("N");
                            string restoredLegacyBucket = "qa-mixed-v7-" + Guid.NewGuid().ToString("N");
                            using (var sdk = new AmazonS3Client(Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_SEAWEED_ACCESS")!,
                                Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_SEAWEED_SECRET")!, new AmazonS3Config
                                { RegionEndpoint = Amazon.RegionEndpoint.USEast1, ServiceURL = endpoint.AbsoluteUri, ForcePathStyle = true }))
                            {
                                await sdk.PutBucketAsync(restoredV8Bucket, default);
                                await sdk.PutBucketAsync(restoredLegacyBucket, default);
                            }
                            await using var restoredV8 = OpenMultiSeaweedFixture("-r139-restored", false, restoredV8Bucket);
                            await using var restoredLegacy = OpenMultiSeaweedFixture("-r139-restored", false, restoredLegacyBucket);
                            var restoredMixed = new V8MixedLegacyStorageSet(restoredLegacy, r139RetainedLegacy, legacyBudget);
                            foreach (var (source, dest) in new (IStorageProvider Source, S3StorageProvider Dest)[]
                                { (retainedV8, restoredV8), (r139RetainedLegacy, restoredLegacy) })
                            {
                                Assert.Empty(await dest.ListAsync(null));
                                await dest.QualifyCompatibleV8ImmutableWriterAsync(true, default);
                                foreach (string key in await source.ListAsync(null))
                                {
                                    byte[] bytes = Assert.IsType<byte[]>(await source.ReadAsync(key));
                                    using var data = new MemoryStream(bytes, writable: false);
                                    Assert.True(await dest.TryCreateImmutableAsync(key, data));
                                }
                            }
                            foreach (var cut in actualCuts)
                            {
                                var retainedReport = await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(retainedDb, retainedV8,
                                    cut.Expected, cut.IndependentlyPinnedOwner, default, budget);
                                Assert.Equal(retainedReport, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(restoredCandidate, restoredV8,
                                    cut.Expected, cut.IndependentlyPinnedOwner, default, budget));
                            }
                            var restoredLegacyBefore = await V8MixedLegacyCutVerifier.ComputeObjectsAsync(restoredLegacy, legacyBudget.MaxCiphertextBytes);
                            var restoredV8Before = await V8MixedLegacyCutVerifier.ComputeObjectsAsync(restoredV8, budget.MaxCiphertextBytes);
                            Assert.Equal(await V8MixedLegacyCutVerifier.ComputeObjectsAsync(r139RetainedLegacy, legacyBudget.MaxCiphertextBytes), restoredLegacyBefore);
                            Assert.Equal(await V8MixedLegacyCutVerifier.ComputeObjectsAsync(retainedV8, budget.MaxCiphertextBytes), restoredV8Before);
                            var copied = Assert.IsType<(V8PostgreSqlWriterAdmission.State State, bool Matches)>(
                                await V8PostgreSqlWriterAdmission.InspectStoppedAsync(restoredCandidate, restoredV8, default, restoredMixed));
                            Assert.Equal(sourceClosed.State, copied.State); Assert.False(copied.Matches);
                            var refusal = await Assert.ThrowsAsync<InvalidDataException>(() => V8PostgreSqlWriterAdmission.PrepareStoppedAsync(
                                retainedDb, retainedV8, restoredCandidate, restoredV8, actualCuts, true, budget,
                                explicitlyQualifyCompatibleS3: true, requireSignedVolumeCreationProofs: true, mixed: restoredMixed));
                            Assert.Equal("Existing or copied writer admission requires explicit recovery.", refusal.Message);
                            string runtimeRoot = Directory.CreateDirectory(Path.Combine(root.FullName, "r139-independent-runtime")).FullName;
                            using var restoredProtocol = new V8MixedStockProtocolQualification(
                                Environment.GetEnvironmentVariable("CISTANAS_QA_V8_PAIR_PROGRAM_DLL")!, runtimeRoot, restoredCandidate, deployment,
                                "paired-multi/" + deployment.ToString("N") + "-r139-restored", restoredLegacyBucket,
                                restoredV8Bucket, owner, stockLoginPassword);
                            await restoredProtocol.VerifyRestoredClaimRefusesBeforeListenAsync(actualCuts);
                            await restoredProtocol.VerifyRestoredClaimRefusesUnpreparedModesBeforeListenAsync();
                            // The new offline preflight certifies only the detached
                            // copies. It cannot grant admission or start any listener.
                            // Use the real operator entry point and exact closed revision.
                            string preflightCuts = Path.Combine(root.FullName, "r139-detached-cuts.json");
                            await File.WriteAllTextAsync(preflightCuts, JsonSerializer.Serialize(actualCuts.Select(c => new
                            {
                                deploymentId = c.Expected.DeploymentId.ToString("D"), volumeId = c.Expected.VolumeId.ToString("D"),
                                keyEpoch = c.Expected.KeyEpoch, catalogRevision = c.Expected.CatalogRevision,
                                ownerId = c.IndependentlyPinnedOwner.UserId, ownerFingerprint = c.IndependentlyPinnedOwner.Fingerprint
                            })));
                            async Task VerifyDetachedOperatorAsync(Guid revision, int expectedExit, string? v8Bucket = null, string? targetConnection = null, string? retainedConnection = null, string? s3Access = null, string? s3Secret = null)
                            {
                                string program = Environment.GetEnvironmentVariable("CISTANAS_QA_V8_PAIR_PROGRAM_DLL")!;
                                var start = new ProcessStartInfo("dotnet")
                                {
                                    UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true,
                                    WorkingDirectory = Path.GetDirectoryName(program)!
                                };
                                foreach (string arg in new[] { program, V8PostgreSqlWriterOperatorCommand.VerifyDetachedCopy,
                                    "--retained-pair", retainedPair, "--cuts-json", preflightCuts, "--expected-revision", revision.ToString("D"),
                                    "--confirm-all-writers-stopped-and-drained", "--confirm-source-retained",
                                    "--confirm-retained-db-restored-from-dump", "--confirm-compatible-s3-endpoint",
                                    "--max-ciphertext-bytes", budget.MaxCiphertextBytes.ToString(System.Globalization.CultureInfo.InvariantCulture),
                                    "--verification-timeout-seconds", "120" }) start.ArgumentList.Add(arg);
                                var env = start.Environment;
                                env["CistaNas__Database__Provider"] = "postgresql";
                                env["CistaNas__Database__ConnectionString"] = targetConnection ?? restoredCandidate.Database.GetConnectionString()!;
                                env["CISTANAS_V8_RETAINED_PG_CONNECTION"] = retainedConnection ?? retainedDb.Database.GetConnectionString()!;
                                env["CistaNas__Storage__Provider"] = "s3";
                                env["CistaNas__Storage__BucketOrContainer"] = restoredLegacyBucket;
                                env["CistaNas__Storage__RegionOrConnectionString"] = "us-east-1";
                                env["CistaNas__Storage__EndpointOverride"] = endpoint.AbsoluteUri;
                                env["CistaNas__Storage__PathPrefix"] = "paired-multi/" + deployment.ToString("N") + "-r139-restored";
                                env["CistaNas__Storage__EnableImmutableCreate"] = "true";
                                env["AWS_ACCESS_KEY_ID"] = s3Access ?? Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_SEAWEED_ACCESS")!;
                                env["AWS_SECRET_ACCESS_KEY"] = s3Secret ?? Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_SEAWEED_SECRET")!;
                                env.Remove("AWS_SESSION_TOKEN");
                                const string mode = "CistaNas__V8__NormalPostgreSqlWriteServing__";
                                env[mode + "RequireSignedVolumeCreationProofs"] = "true";
                                env[mode + "MixedLegacy__Enabled"] = "true";
                                env[mode + "MixedLegacy__V8BucketOrContainer"] = v8Bucket ?? restoredV8Bucket;
                                env[mode + "MixedLegacy__V8PathPrefix"] = "paired-multi/" + deployment.ToString("N") + "-r139-restored";
                                env[mode + "MixedLegacy__VerificationMaxBytes"] = legacyBudget.MaxCiphertextBytes.ToString(System.Globalization.CultureInfo.InvariantCulture);
                                env[mode + "MixedLegacy__VerificationTimeoutSeconds"] = "120";
                                using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(5));
                                using var process = Process.Start(start) ?? throw new IOException("Detached verification operator unavailable.");
                                try
                                {
                                    var stdout = process.StandardOutput.ReadToEndAsync(deadline.Token);
                                    var stderr = process.StandardError.ReadToEndAsync(deadline.Token);
                                    await Task.WhenAll(process.WaitForExitAsync(deadline.Token), stdout, stderr);
                                    Assert.Equal(expectedExit, process.ExitCode);
                                    Assert.DoesNotContain("Now listening on:", await stdout);
                                    Assert.DoesNotContain("Now listening on:", await stderr);
                                    if (expectedExit == 0)
                                    {
                                        using var result = JsonDocument.Parse(await stdout);
                                        Assert.True(result.RootElement.GetProperty("detachedCopyVerified").GetBoolean());
                                        Assert.Equal(revision, result.RootElement.GetProperty("closedRevision").GetGuid());
                                        Assert.Equal(actualCuts.Length, result.RootElement.GetProperty("volumes").GetInt32());
                                        Assert.False(result.RootElement.GetProperty("writerAdmissionGranted").GetBoolean());
                                        Assert.False(result.RootElement.GetProperty("ordinaryWriterStarted").GetBoolean());
                                        Assert.False(result.RootElement.GetProperty("normalReadServingStarted").GetBoolean());
                                    }
                                    else Assert.Equal("PairUnavailableOrUncertain", (await stderr).Trim());
                                }
                                finally { if (!process.HasExited) { process.Kill(entireProcessTree: true); await process.WaitForExitAsync(); } }
                            }
                            await VerifyDetachedOperatorAsync(Guid.NewGuid(), 3);
                            await VerifyDetachedOperatorAsync(sourceClosed.State.Revision, 0);

                            // Optional isolated least-privilege qualification.
                            // No mutation is attempted against the retained or
                            // positive candidate stores; the SQL role has only SELECT.
                            string? readAccess = Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_SEAWEED_READ_ACCESS");
                            string? readSecret = Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_SEAWEED_READ_SECRET");
                            if (!string.IsNullOrWhiteSpace(readAccess) && !string.IsNullOrWhiteSpace(readSecret))
                            {
                                string role = "qa_read_" + Guid.NewGuid().ToString("N");
                                string password = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
                                async Task<string> ReadOnlyConnectionAsync(AppDbContext db, bool createRole)
                                {
                                    var builder = new NpgsqlConnectionStringBuilder(db.Database.GetConnectionString()!);
                                    await using (var admin = new NpgsqlConnection(builder.ConnectionString))
                                    {
                                        await admin.OpenAsync();
                                        if (createRole)
                                        {
                                            await using var create = new NpgsqlCommand("CREATE ROLE " + role + " LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD '" + password + "'; ALTER ROLE " + role + " SET default_transaction_read_only = on", admin);
                                            await create.ExecuteNonQueryAsync();
                                        }
                                        await using var grant = new NpgsqlCommand("GRANT USAGE ON SCHEMA public TO " + role + "; GRANT SELECT ON ALL TABLES IN SCHEMA public TO " + role + "; GRANT SELECT ON ALL SEQUENCES IN SCHEMA public TO " + role, admin);
                                        await grant.ExecuteNonQueryAsync();
                                    }
                                    builder.Username = role; builder.Password = password; builder.Pooling = false;
                                    await using (var reader = new NpgsqlConnection(builder.ConnectionString))
                                    {
                                        await reader.OpenAsync();
                                        await using var check = new NpgsqlCommand("SELECT current_setting('transaction_read_only') = 'on' AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_tables WHERE schemaname = 'public' AND (has_table_privilege(current_user, format('%I.%I', schemaname, tablename), 'INSERT') OR has_table_privilege(current_user, format('%I.%I', schemaname, tablename), 'UPDATE') OR has_table_privilege(current_user, format('%I.%I', schemaname, tablename), 'DELETE') OR has_table_privilege(current_user, format('%I.%I', schemaname, tablename), 'TRUNCATE'))) AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_sequences WHERE schemaname = 'public' AND (has_sequence_privilege(current_user, format('%I.%I', schemaname, sequencename), 'USAGE') OR has_sequence_privilege(current_user, format('%I.%I', schemaname, sequencename), 'UPDATE')))", reader);
                                        Assert.True((bool)(await check.ExecuteScalarAsync())!);
                                    }
                                    return builder.ConnectionString;
                                }
                                string retainedRead = await ReadOnlyConnectionAsync(retainedDb, true);
                                string candidateRead = await ReadOnlyConnectionAsync(restoredCandidate, false);
                                await VerifyDetachedOperatorAsync(sourceClosed.State.Revision, 0, targetConnection: candidateRead,
                                    retainedConnection: retainedRead, s3Access: readAccess, s3Secret: readSecret);
                                Console.WriteLine("V8_R139_PG_DETACHED_READ_ONLY_CREDENTIALS PG_SELECT_ONLY READ_ONLY_TRANSACTION S3_READ_LIST_OPERATOR_VERIFIED");
                            }

                            // A complete signed namespace alone is insufficient:
                            // verify a separate synthetic V8 bucket with an extra
                            // unreferenced object, leaving the positive copy intact.
                            string extraV8Bucket = "qa-mixed-extra-" + Guid.NewGuid().ToString("N");
                            using (var sdk = new AmazonS3Client(Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_SEAWEED_ACCESS")!,
                                Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_SEAWEED_SECRET")!, new AmazonS3Config
                                { RegionEndpoint = Amazon.RegionEndpoint.USEast1, ServiceURL = endpoint.AbsoluteUri, ForcePathStyle = true }))
                                await sdk.PutBucketAsync(extraV8Bucket, default);
                            await using var extraV8 = OpenMultiSeaweedFixture("-r139-restored", false, extraV8Bucket);
                            Assert.Empty(await extraV8.ListAsync(null));
                            await extraV8.QualifyCompatibleV8ImmutableWriterAsync(true, default);
                            foreach (string key in await retainedV8.ListAsync(null))
                            {
                                byte[] bytes = Assert.IsType<byte[]>(await retainedV8.ReadAsync(key));
                                using var data = new MemoryStream(bytes, writable: false);
                                Assert.True(await extraV8.TryCreateImmutableAsync(key, data));
                            }
                            const string extraKey = "v8/fixture-independent-orphan.bin";
                            byte[] extraBytes = [19, 39, 81];
                            using (var orphan = new MemoryStream(extraBytes, writable: false))
                                Assert.True(await extraV8.TryCreateImmutableAsync(extraKey, orphan));
                            foreach (var cut in actualCuts)
                                Assert.Equal(await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(retainedDb, retainedV8,
                                    cut.Expected, cut.IndependentlyPinnedOwner, default, budget),
                                    await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(restoredCandidate, extraV8,
                                    cut.Expected, cut.IndependentlyPinnedOwner, default, budget));
                            var extraBefore = await V8MixedLegacyCutVerifier.ComputeObjectsAsync(extraV8, budget.MaxCiphertextBytes);
                            Assert.NotEqual(restoredV8Before, extraBefore);
                            Assert.Equal(restoredV8Before.Objects + 1, extraBefore.Objects);
                            await VerifyDetachedOperatorAsync(sourceClosed.State.Revision, 3, extraV8Bucket);
                            Assert.Equal(extraBefore, await V8MixedLegacyCutVerifier.ComputeObjectsAsync(extraV8, budget.MaxCiphertextBytes));
                            Assert.Equal(extraBytes, await extraV8.ReadAsync(extraKey));
                            Assert.Null(await V8WriterStorageAdmission.ReadAsync(extraV8, default));

                            Assert.Equal(sourceClosed, await V8PostgreSqlWriterAdmission.InspectStoppedAsync(candidate, liveV8, default, mixed));
                            Assert.Equal(copied, await V8PostgreSqlWriterAdmission.InspectStoppedAsync(restoredCandidate, restoredV8, default, restoredMixed));
                            Assert.Null(await V8WriterStorageAdmission.ReadAsync(restoredV8, default));
                            Assert.Null(await V8WriterStorageAdmission.ReadAsync(restoredLegacy, default));
                            Assert.Equal(sourceLogicalBefore, await V8PostgreSqlLogicalCut.ComputeAsync(candidate));
                            Assert.Equal(sourceLegacyBefore, await V8PostgreSqlLogicalCut.ComputeLegacyAsync(candidate));
                            Assert.Equal(sourceLogicalBefore, await V8PostgreSqlLogicalCut.ComputeAsync(restoredCandidate));
                            Assert.Equal(sourceLegacyBefore, await V8PostgreSqlLogicalCut.ComputeLegacyAsync(restoredCandidate));
                            Assert.Equal(sourceV8Before, await V8MixedLegacyCutVerifier.ComputeObjectsAsync(liveV8, budget.MaxCiphertextBytes));
                            Assert.Equal(sourceLegacyObjectsBefore, await V8MixedLegacyCutVerifier.ComputeObjectsAsync(liveLegacy, legacyBudget.MaxCiphertextBytes));
                            Assert.Equal(restoredV8Before, await V8MixedLegacyCutVerifier.ComputeObjectsAsync(restoredV8, budget.MaxCiphertextBytes));
                            Assert.Equal(restoredLegacyBefore, await V8MixedLegacyCutVerifier.ComputeObjectsAsync(restoredLegacy, legacyBudget.MaxCiphertextBytes));
                            await using (var r139DumpStream = File.OpenRead(dumpPath)) Assert.Equal(dumpSha, await SHA256.HashDataAsync(r139DumpStream));
                            Console.WriteLine("V8_R139_PG_INDEPENDENT_CLOSED_RESTORE EXACT_PAIRED_DATA COPIED_CLAIM_PREPARE_REFUSED ORDINARY_BEFORE_LISTEN BOTH_DB_AND_STORES_UNCHANGED");
                            Console.WriteLine("V8_R139_PG_RESTORED_UNPREPARED_ORDINARY_AND_LOCAL_READ_ONLY_REFUSED_BEFORE_LISTEN BOTH_DB_AND_STORES_UNCHANGED");
                            Console.WriteLine("V8_R139_PG_DETACHED_COPY_OPERATOR EXACT_CLOSED_REVISION_VERIFIED WRONG_REVISION_REFUSED NO_ADMISSION NO_LISTENER BOTH_DB_AND_STORES_UNCHANGED");
                            Console.WriteLine("V8_R139_PG_DETACHED_FULL_PHYSICAL_V8_INVENTORY EXTRA_UNREFERENCED_OBJECT_REFUSED SIGNED_NAMESPACE_EQUAL ALL_COPIES_UNCHANGED");
                        }


                        if (V8MixedStockProtocolQualification.CommitCrashRequested)
                        {
                            Assert.Null(nativeConnection);
                            Assert.False(includeRetainedDeltaHistory);
                            var previous = (await V8PostgreSqlWriterAdmission.InspectStoppedAsync(candidate, liveV8, default, mixed))!.Value;
                            Assert.True(previous.Matches); Assert.Null(previous.State.WriterId);
                            var priorKeys = (await liveV8.ListAsync(null, liveRead.Token)).ToHashSet(StringComparer.Ordinal);
                            var priorDb = await V8PostgreSqlLogicalCut.ComputeAsync(independent);
                            var crash = await protocol.VerifyCommitCrashAsync(actualCuts, pin, enrollment.Card, stockVolumePassword, phrase);
                            var crashWriter = (await V8PostgreSqlWriterAdmission.InspectStoppedAsync(candidate, liveV8, default, mixed))!.Value;
                            Assert.NotNull(crashWriter.State.WriterId); // never silently clear an abruptly killed writer
                            var afterKeys = (await liveV8.ListAsync(null, liveRead.Token)).ToHashSet(StringComparer.Ordinal);
                            Assert.Subset(afterKeys, priorKeys);
                            // Dump the stopped candidate even when its admission
                            // cannot yet qualify as a complete production backup.
                            // This is only a targeted file atomicity proof.
                            string crashDump = Path.Combine(root.FullName, "mixed-commit-crash.dump");
                            await using (var output = File.Create(crashDump))
                                await ContainerAsync(null, output, "pg_dump", "-U", "fixture", "-Fc", "--no-owner", "--no-privileges", "-d", DbName("mixed_candidate"));
                            await using var crashArchive = File.OpenRead(crashDump);
                            await using var crashDb = await RestoreMulti(crashArchive, "mixed_crash_independent", default);
                            var crashObjects = new LocalStorageProvider(Path.Combine(root.FullName, "mixed-crash-file-objects"));
                            async Task<string> VerifyCrashFileAsync(AppDbContext restoredDb, IStorageProvider sourceObjects,
                                IStorageProvider destinationObjects, long generation, byte[] expected)
                            {
                                var boot = Assert.IsType<V8SignedOwnerVolumeBootstrap>(await new V8VolumeBootstrap(restoredDb)
                                    .ReadVerifiedCreationAsync(deployment, protocol.NewVolume, pin, liveRead.Token));
                                using var unlock = V8OwnerPasswordBootstrap.Open(boot.Proof.Scope, boot.PasswordWrap, stockVolumePassword);
                                byte[] group = unlock.Borrow().ToArray();
                                try
                                {
                                    var snapshot = Assert.IsType<V8NamespaceSnapshot>(await new V8NamespaceReadService(restoredDb, sourceObjects)
                                        .ListAsync(deployment, protocol.NewVolume, 1, owner, null, liveRead.Token));
                                    var names = V8NamespaceProjection.Open(snapshot, deployment, protocol.NewVolume, 1, pin, enrollment.Card, group);
                                    var item = Assert.Single(names.Entries, e => e.RelativePath == V8MixedStockProtocolQualification.NewV8Name);
                                    var scope = Assert.IsType<V8PinnedReadScope>(item.FileScope);
                                    Assert.Equal(crash.Original.File, scope.File);
                                    Assert.Equal(generation, scope.ContentGeneration);
                                    var descriptor = Assert.IsType<V8SequentialCommitIntent>(await new V8SequentialCommittedReadService(restoredDb)
                                        .DescribeNamedOwnForAccountAsync(scope, owner, liveRead.Token));
                                    foreach (var chunk in descriptor.Objects)
                                    {
                                        string key = V8SequentialStagingService.ObjectKey(descriptor.Reservation, chunk.Ordinal);
                                        byte[] bytes = Assert.IsType<byte[]>(await sourceObjects.ReadAsync(key, liveRead.Token));
                                        Assert.Equal(chunk.CiphertextLength, bytes.Length);
                                        Assert.Equal(chunk.CiphertextSha256, Convert.ToHexString(SHA256.HashData(bytes)), ignoreCase: true);
                                        using var input = new MemoryStream(bytes, writable: false);
                                        await destinationObjects.WriteAsync(key, input, liveRead.Token);
                                    }
                                    var layout = V8ReadManifestCommitment.OpenVerifiedLayout(scope, item.VerifiedMetadata!, descriptor.Dek, group,
                                        descriptor.Objects.Select(c => new V8PinnedChunkMetadata(c.Ordinal, 0, c.CiphertextSha256)).ToArray());
                                    using var reader = V8PinnedFileReader.Open(scope, layout, group, async (request, dst, ct) =>
                                    {
                                        byte[] bytes = Assert.IsType<byte[]>(await destinationObjects.ReadAsync(
                                            V8SequentialStagingService.ObjectKey(descriptor.Reservation, request.Ordinal), ct));
                                        bytes.AsSpan().CopyTo(dst.Span); return new(request, bytes.Length);
                                    }, liveRead.Token);
                                    Assert.Equal(expected.LongLength, reader.Length);
                                    byte[] read = new byte[expected.Length];
                                    for (int offset = 0; offset < read.Length;)
                                    {
                                        int n = await reader.ReadAsync(offset, read.AsMemory(offset), liveRead.Token);
                                        Assert.InRange(n, 1, read.Length - offset); offset += n;
                                    }
                                    Assert.Equal(expected, read);
                                    return Convert.ToHexString(SHA256.HashData(read));
                                }
                                finally { CryptographicOperations.ZeroMemory(group); }
                            }
                            string oldSha = await VerifyCrashFileAsync(independent, actualV8,
                                new LocalStorageProvider(Path.Combine(root.FullName, "mixed-crash-prior-file")), 1, protocol.NewV8Bytes);
                            string liveSha = await VerifyCrashFileAsync(crashDb, liveV8, crashObjects,
                                crash.Published, crash.Published == 1 ? protocol.NewV8Bytes : protocol.CrashReplacementBytes);
                            Assert.Equal(priorDb, await V8PostgreSqlLogicalCut.ComputeAsync(independent));
                            await protocol.VerifyRetainedLegacyAsync(actualLegacy, independent);
                            Console.WriteLine($"V8_RISK_COMMIT_CRASH_INDEPENDENT G1={oldSha} CURRENT_G{crash.Published}={liveSha} PRIOR_KEYS={priorKeys.Count} NEW_KEYS={afterKeys.Except(priorKeys).Count()} WRITER_RETAINED");
                        }

                        if (V8MixedStockProtocolQualification.TokenExpiryRequested)
                        {
                            // Restart only the isolated disposable server with a
                            // one-minute token. Preserve the prior independent pair
                            // and verify both the database and every data object.
                            Assert.Null(nativeConnection);
                            Assert.False(includeRetainedDeltaHistory);
                            var previous = (await V8PostgreSqlWriterAdmission.InspectStoppedAsync(candidate, liveV8, default, mixed))!.Value;
                            Assert.True(previous.Matches); Assert.Null(previous.State.WriterId);
                            var dbCut = await V8PostgreSqlLogicalCut.ComputeAsync(candidate);
                            var dataCut = await V8MixedLegacyCutVerifier.ComputeObjectsAsync(liveV8, budget.MaxCiphertextBytes);
                            var oldCut = await V8MixedLegacyCutVerifier.ComputeObjectsAsync(liveLegacy, legacyBudget.MaxCiphertextBytes);
                            await protocol.VerifyTokenExpiryAsync(actualCuts, pin, enrollment.Card, stockVolumePassword, phrase);
                            var expiryActive = (await V8PostgreSqlWriterAdmission.InspectStoppedAsync(candidate, liveV8, default, mixed))!.Value;
                            Assert.True(expiryActive.Matches); Assert.NotNull(expiryActive.State.WriterId);
                            Assert.Equal(dbCut, await V8PostgreSqlLogicalCut.ComputeAsync(candidate));
                            Assert.Equal(dataCut, await V8MixedLegacyCutVerifier.ComputeObjectsAsync(liveV8, budget.MaxCiphertextBytes));
                            Assert.Equal(oldCut, await V8MixedLegacyCutVerifier.ComputeObjectsAsync(liveLegacy, legacyBudget.MaxCiphertextBytes));
                            var expiryCuts = await V8PostgreSqlWriterAdmission.ReadCurrentPinnedCutsAsync(candidate, actualCuts, default,
                                allowSignedExtensions: true, requireSignedVolumeCreationProofs: true);
                            Assert.Equal(V8PostgreSqlWriterAdmission.OwnerSetDigest(actualCuts), V8PostgreSqlWriterAdmission.OwnerSetDigest(expiryCuts));
                            string expiryDump = Path.Combine(root.FullName, "mixed-token-expiry.dump");
                            await using (var output = File.Create(expiryDump))
                                await ContainerAsync(null, output, "pg_dump", "-U", "fixture", "-Fc", "--no-owner", "--no-privileges", "-d", DbName("mixed_candidate"));
                            string expiryPair = Path.Combine(root.FullName, "mixed-token-expiry-pair");
                            await using (var archive = File.OpenRead(expiryDump))
                                await V8QuiescedPostgreSqlPair.CaptureManyAsync(archive, liveV8, expiryPair,
                                    (staged, ct) => RestoreMulti(staged, "mixed_expiry_captured", ct), expiryCuts, budget: budget,
                                    mixed: new(candidate, liveLegacy, legacyBudget));
                            await using var expiryArchive = File.OpenRead(Path.Combine(expiryPair, V8QuiescedPostgreSqlPair.DumpFile));
                            await using var expiryDb = await RestoreMulti(expiryArchive, "mixed_expiry_independent", default);
                            var expiryObjects = new LocalStorageProvider(Path.Combine(expiryPair, V8QuiescedLocalPair.ObjectsDirectory));
                            var expiryLegacy = new LocalStorageProvider(Path.Combine(expiryPair, "legacy-objects"));
                            Assert.Equal(dbCut, await V8PostgreSqlLogicalCut.ComputeAsync(expiryDb));
                            await protocol.VerifyRetainedLegacyAsync(expiryLegacy, expiryDb);
                            var expiryProof = Assert.IsType<V8SignedOwnerVolumeBootstrap>(await new V8VolumeBootstrap(expiryDb)
                                .ReadVerifiedCreationAsync(deployment, protocol.NewVolume, pin, liveRead.Token));
                            using var expiryUnlock = V8OwnerPasswordBootstrap.Open(expiryProof.Proof.Scope, expiryProof.PasswordWrap, stockVolumePassword);
                            byte[] expiryGroup = expiryUnlock.Borrow().ToArray();
                            try
                            {
                                var snapshot = Assert.IsType<V8NamespaceSnapshot>(await new V8NamespaceReadService(expiryDb, expiryObjects)
                                    .ListAsync(deployment, protocol.NewVolume, 1, owner, null, liveRead.Token));
                                var names = V8NamespaceProjection.Open(snapshot, deployment, protocol.NewVolume, 1, pin, enrollment.Card, expiryGroup);
                                var entry = Assert.Single(names.Entries, e => e.RelativePath == V8MixedStockProtocolQualification.NewV8Name);
                                var scope = Assert.IsType<V8PinnedReadScope>(entry.FileScope);
                                Assert.Equal(1, scope.ContentGeneration);
                                var descriptor = Assert.IsType<V8SequentialCommitIntent>(await new V8SequentialCommittedReadService(expiryDb)
                                    .DescribeNamedOwnForAccountAsync(scope, owner, liveRead.Token));
                                var layout = V8ReadManifestCommitment.OpenVerifiedLayout(scope, entry.VerifiedMetadata!, descriptor.Dek, expiryGroup,
                                    descriptor.Objects.Select(c => new V8PinnedChunkMetadata(c.Ordinal, 0, c.CiphertextSha256)).ToArray());
                                using var reader = V8PinnedFileReader.Open(scope, layout, expiryGroup, async (request, dst, ct) =>
                                {
                                    byte[] bytes = Assert.IsType<byte[]>(await expiryObjects.ReadAsync(V8SequentialStagingService.ObjectKey(
                                        descriptor.Reservation, request.Ordinal), ct));
                                    bytes.AsSpan().CopyTo(dst.Span); return new(request, bytes.Length);
                                }, liveRead.Token);
                                Assert.Equal(protocol.NewV8Bytes.LongLength, reader.Length);
                                byte[] read = new byte[protocol.NewV8Bytes.Length];
                                for (int offset = 0; offset < read.Length;)
                                {
                                    int count = await reader.ReadAsync(offset, read.AsMemory(offset), liveRead.Token);
                                    Assert.InRange(count, 1, read.Length - offset); offset += count;
                                }
                                Assert.Equal(protocol.NewV8Bytes, read);
                                Console.WriteLine("V8_RISK_TOKEN_EXPIRY_RESTORED_G1_SHA=" + Convert.ToHexString(SHA256.HashData(read)));
                                await protocol.VerifyRetainedPracticalAsync(expiryDb, expiryObjects, names, owner, expiryGroup, liveRead.Token);
                            }
                            finally { CryptographicOperations.ZeroMemory(expiryGroup); }
                            Assert.True(await V8PostgreSqlWriterAdmission.TryCloseExternallyStoppedAsync(candidate, liveV8, expiryDb,
                                expiryObjects, expiryCuts, expiryActive.State.WriterId!.Value, expiryActive.State.Revision, true, budget,
                                explicitlyQualifyCompatibleS3: true, priorPinnedCuts: actualCuts, requireSignedVolumeCreationProofs: true,
                                mixed: mixed with { Retained = expiryLegacy }));
                            Assert.Equal(dbCut, await V8PostgreSqlLogicalCut.ComputeAsync(independent));
                            Console.WriteLine("V8_RISK_TOKEN_EXPIRY_DURABLE V8_LOGICAL_CUT_DATA_OBJECTS_UNCHANGED PRIOR_PAIR_RETAINED NEW_PAIR_FULL_SHA EXACT_ACTIVE_CLOSE");
                        }

                        if (V8MixedStockProtocolQualification.NamedInitialRecoveryRequested)
                        {
                            // Actual normal stock mixed HTTPS on this container fixture.
                            // The earlier independent cut remains retained throughout both
                            // restart cycles. Nothing is deleted or quota-credited.
                            Assert.Null(nativeConnection);
                            var recoveryVolume = Assert.IsType<Guid>(protocol.RecoveryVolume);
                            var recoveryExpected = Assert.Single(actualCuts, c => c.Expected.VolumeId == recoveryVolume).Expected;
                            var abandoned = await protocol.InterruptNamedInitialAsync(actualCuts, pin, enrollment.Card, stockVolumePassword, phrase);
                            var stoppedInterrupted = (await V8PostgreSqlWriterAdmission.InspectStoppedAsync(candidate, liveV8, default, mixed))!.Value;
                            Assert.True(stoppedInterrupted.Matches);
                            Assert.NotNull(stoppedInterrupted.State.WriterId);
                            var candidateRow = Assert.Single(await candidate.Set<V8SequentialAdmissionRecord>().AsNoTracking()
                                .Where(r => r.DeploymentId == deployment && r.VolumeId == recoveryVolume
                                    && r.FileId == abandoned.FileId && r.SaveId == abandoned.SaveId).ToArrayAsync());
                            var initialName = Assert.IsType<V8AuthenticatedNamespaceRecord>(V8SequentialInitialNameBinding.Decode(candidateRow.InitialAuthenticatedName));
                            var abandonedFile = new V8FileDekContext(deployment, recoveryVolume, abandoned.FileId, 1);
                            var abandonedRequest = new V8SequentialReservation(new(abandonedFile, 1), abandoned.SaveId, candidateRow.ExpectedPlaintextLength,
                                V8SequentialSavePreparation.PlainChunkLimit, initialName);
                            Assert.Equal(V8OfflineNamedInitialRecoveryInspection.Certification.Recorded,
                                await V8OfflineNamedInitialRecoveryInspection.CertifyAsync(candidate, liveV8, independent, actualV8,
                                    recoveryExpected, pin, abandonedRequest, true, true, default, budget));
                            var terminalRow = Assert.Single(await candidate.Set<V8SequentialAdmissionRecord>().AsNoTracking()
                                .Where(r => r.DeploymentId == deployment && r.VolumeId == recoveryVolume && r.FileId == abandoned.FileId).ToArrayAsync());
                            Assert.Equal(candidateRow.ReservedCiphertextBytes, terminalRow.ReservedCiphertextBytes);
                            Assert.Equal(32, terminalRow.NamedInitialAbandonedInventorySha256!.Length);
                            Assert.Equal(32, terminalRow.NamedInitialAbandonedLogicalCutSha256!.Length);
                            Assert.Null(terminalRow.AdmissionOnlyCreditCatalogRevision);

                            async Task<(AppDbContext Db, IStorageProvider V8, IStorageProvider Legacy)> RetainRecoveryPairAsync(
                                string phase, IReadOnlyList<V8QuiescedLocalPair.VolumeCut> exactCuts)
                            {
                                string dumpPath = Path.Combine(root.FullName, phase + ".dump");
                                await using (var output = File.Create(dumpPath))
                                    await ContainerAsync(null, output, "pg_dump", "-U", "fixture", "-Fc", "--no-owner", "--no-privileges", "-d", DbName("mixed_candidate"));
                                await using var input = File.OpenRead(dumpPath);
                                var retainedDb = await RestoreMulti(input, phase, default);
                                var retainedV8 = new LocalStorageProvider(Path.Combine(root.FullName, phase + "-v8"), enableImmutableCreate: true);
                                string legacyPath = Path.Combine(root.FullName, phase + "-legacy");
                                try
                                {
                                    await V8QuiescedLocalPair.CopyVerifiedVolumeSetAsync(retainedDb, liveV8, retainedV8, exactCuts, default, budget);
                                    await V8MixedLegacyCutVerifier.CopyStoppedObjectsAsync(liveLegacy, legacyPath, legacyBudget);
                                    var retainedLegacyObjects = new LocalStorageProvider(legacyPath);
                                    Assert.Equal(await V8PostgreSqlLogicalCut.ComputeAsync(candidate), await V8PostgreSqlLogicalCut.ComputeAsync(retainedDb));
                                    Assert.Equal(await V8PostgreSqlLogicalCut.ComputeLegacyAsync(candidate), await V8PostgreSqlLogicalCut.ComputeLegacyAsync(retainedDb));
                                    return (retainedDb, retainedV8, retainedLegacyObjects);
                                }
                                catch { await retainedDb.DisposeAsync(); throw; }
                            }

                            var markerPair = await RetainRecoveryPairAsync("mixed_recovery_marker", actualCuts);
                            await using var markerDb = markerPair.Db;
                            Assert.True(await V8PostgreSqlWriterAdmission.TryCloseExternallyStoppedAsync(candidate, liveV8, markerDb,
                                markerPair.V8, actualCuts, stoppedInterrupted.State.WriterId!.Value, stoppedInterrupted.State.Revision,
                                true, budget, explicitlyQualifyCompatibleS3: true, priorPinnedCuts: actualCuts,
                                requireSignedVolumeCreationProofs: true, mixed: mixed with { Retained = markerPair.Legacy }));
                            var closedMarker = (await V8PostgreSqlWriterAdmission.InspectStoppedAsync(candidate, liveV8, default, mixed))!.Value;
                            Assert.True(closedMarker.Matches); Assert.Null(closedMarker.State.WriterId);

                            // Start the stock server on the same origin, with all
                            // retained charge intact. The old operation is refused;
                            // the exact same plaintext name can be used with a new ID.
                            var recoveredScope = await protocol.VerifyNamedInitialRecoveredAsync(actualCuts, pin, enrollment.Card,
                                stockVolumePassword, phrase, abandonedRequest);
                            var afterRecovery = (await V8PostgreSqlWriterAdmission.InspectStoppedAsync(candidate, liveV8, default, mixed))!.Value;
                            Assert.True(afterRecovery.Matches); Assert.NotNull(afterRecovery.State.WriterId);
                            var recoveredCuts = await V8PostgreSqlWriterAdmission.ReadCurrentPinnedCutsAsync(candidate, actualCuts, default,
                                allowSignedExtensions: true, requireSignedVolumeCreationProofs: true);
                            var finalPair = await RetainRecoveryPairAsync("mixed_recovery_final", recoveredCuts);
                            await using var finalDb = finalPair.Db;
                            Assert.True(await V8PostgreSqlWriterAdmission.TryCloseExternallyStoppedAsync(candidate, liveV8, finalDb,
                                finalPair.V8, recoveredCuts, afterRecovery.State.WriterId!.Value, afterRecovery.State.Revision,
                                true, budget, explicitlyQualifyCompatibleS3: true, priorPinnedCuts: actualCuts,
                                requireSignedVolumeCreationProofs: true, mixed: mixed with { Retained = finalPair.Legacy }));
                            var finalClosed = (await V8PostgreSqlWriterAdmission.InspectStoppedAsync(candidate, liveV8, default, mixed))!.Value;
                            Assert.True(finalClosed.Matches); Assert.Null(finalClosed.State.WriterId);
                            var retainedTerminal = Assert.Single(await finalDb.Set<V8SequentialAdmissionRecord>().AsNoTracking()
                                .Where(r => r.DeploymentId == deployment && r.VolumeId == recoveryVolume && r.FileId == abandoned.FileId).ToArrayAsync());
                            Assert.Equal(terminalRow.NamedInitialAbandonedInventorySha256, retainedTerminal.NamedInitialAbandonedInventorySha256);
                            Assert.Equal(terminalRow.NamedInitialAbandonedLogicalCutSha256, retainedTerminal.NamedInitialAbandonedLogicalCutSha256);
                            Assert.Equal(terminalRow.ReservedCiphertextBytes, retainedTerminal.ReservedCiphertextBytes);
                            Assert.Null(retainedTerminal.AdmissionOnlyCreditCatalogRevision);
                            Assert.False(await finalDb.Set<V8FileDescriptorRecord>().AnyAsync(r => r.DeploymentId == deployment
                                && r.VolumeId == recoveryVolume && r.FileId == abandoned.FileId));
                            var recoveryProof = Assert.IsType<V8SignedOwnerVolumeBootstrap>(await new V8VolumeBootstrap(finalDb)
                                .ReadVerifiedCreationAsync(deployment, recoveryVolume, pin, liveRead.Token));
                            using (var recoveryKey = V8OwnerPasswordBootstrap.Open(recoveryProof.Proof.Scope, recoveryProof.PasswordWrap, stockVolumePassword))
                            {
                                byte[] groupKey = recoveryKey.Borrow().ToArray();
                                try
                                {
                                    var snapshot = Assert.IsType<V8NamespaceSnapshot>(await new V8NamespaceReadService(finalDb, finalPair.V8)
                                        .ListAsync(deployment, recoveryVolume, 1, owner, null, liveRead.Token));
                                    var names = V8NamespaceProjection.Open(snapshot, deployment, recoveryVolume, 1, pin, enrollment.Card, groupKey);
                                    var entry = Assert.Single(names.Entries);
                                    Assert.Equal(V8MixedStockProtocolQualification.RecoveryFileName, entry.RelativePath);
                                    Assert.Equal(recoveredScope, entry.FileScope);
                                    var descriptor = Assert.IsType<V8SequentialCommitIntent>(await new V8SequentialCommittedReadService(finalDb)
                                        .DescribeNamedOwnForAccountAsync(recoveredScope, owner, liveRead.Token));
                                    var layout = V8ReadManifestCommitment.OpenVerifiedLayout(recoveredScope, entry.VerifiedMetadata!, descriptor.Dek, groupKey,
                                        descriptor.Objects.Select(c => new V8PinnedChunkMetadata(c.Ordinal, 0, c.CiphertextSha256)).ToArray());
                                    using var reader = V8PinnedFileReader.Open(recoveredScope, layout, groupKey, async (request, dst, ct) =>
                                    {
                                        byte[] bytes = Assert.IsType<byte[]>(await finalPair.V8.ReadAsync(
                                            V8SequentialStagingService.ObjectKey(descriptor.Reservation, request.Ordinal), ct));
                                        bytes.AsSpan().CopyTo(dst.Span); return new(request, bytes.Length);
                                    }, liveRead.Token);
                                    byte[] expectedRecovery = V8MixedStockProtocolQualification.RecoveryBytes;
                                    Assert.Equal(expectedRecovery.LongLength, reader.Length);
                                    Assert.True(await reader.MatchesVerifiedChunkAsync(0, expectedRecovery, liveRead.Token));
                                    Console.WriteLine("V8_MIXED_NAMED_INITIAL_RECOVERY_INDEPENDENT_G1_FULL_SHA=" + Convert.ToHexString(SHA256.HashData(expectedRecovery)));
                                }
                                finally { CryptographicOperations.ZeroMemory(groupKey); }
                            }
                            await protocol.VerifyRetainedLegacyAsync(finalPair.Legacy, finalDb);
                            if (V8MixedStockProtocolQualification.DefaultRiskRequested)
                                await protocol.VerifyRetainedDefaultRiskAsync(finalDb, finalPair.V8, finalPair.Legacy, pin, enrollment.Card, stockVolumePassword, liveRead.Token);
                            if (V8MixedStockProtocolQualification.BoundaryQualificationRequested)
                                await protocol.VerifyRetainedBoundariesAsync(finalDb, finalPair.V8, pin, enrollment.Card, stockVolumePassword, liveRead.Token);
                            var previousProof = Assert.IsType<V8SignedOwnerVolumeBootstrap>(await new V8VolumeBootstrap(finalDb)
                                .ReadVerifiedCreationAsync(deployment, protocol.NewVolume, pin, liveRead.Token));
                            using (var previousKey = V8OwnerPasswordBootstrap.Open(previousProof.Proof.Scope, previousProof.PasswordWrap, stockVolumePassword))
                            {
                                byte[] groupKey = previousKey.Borrow().ToArray();
                                try
                                {
                                    var snapshot = Assert.IsType<V8NamespaceSnapshot>(await new V8NamespaceReadService(finalDb, finalPair.V8)
                                        .ListAsync(deployment, protocol.NewVolume, 1, owner, null, liveRead.Token));
                                    var names = V8NamespaceProjection.Open(snapshot, deployment, protocol.NewVolume, 1, pin, enrollment.Card, groupKey);
                                    await protocol.VerifyRetainedPracticalAsync(finalDb, finalPair.V8, names, owner, groupKey, liveRead.Token);
                                }
                                finally { CryptographicOperations.ZeroMemory(groupKey); }
                            }
                            Console.WriteLine("V8_MIXED_NAMED_INITIAL_RECOVERY_FRESH_PAIR_CLOSED PRIOR_PAIR_RETAINED NO_CREDIT");
                            if (V8MixedStockProtocolQualification.BoundaryQualificationRequested)
                            {
                                var failedSources = await protocol.VerifyMismatchedSourcesAsync(recoveredCuts, pin,
                                    enrollment.Card, stockVolumePassword, phrase);
                                foreach (var failure in failedSources)
                                {
                                    var pending = Assert.Single(await candidate.Set<V8SequentialAdmissionRecord>().AsNoTracking()
                                        .Where(r => r.DeploymentId == deployment && r.VolumeId == failure.VolumeId
                                            && r.FileId == failure.FileId && r.SaveId == failure.SaveId).ToArrayAsync());
                                    Assert.Equal(1, pending.ExpectedGeneration);
                                    Assert.Equal(failure.Length, pending.ExpectedPlaintextLength);
                                    Assert.Null(pending.ReadyCommitSha256);
                                    Assert.Null(pending.AdmissionOnlyCreditCatalogRevision);
                                    var ordinal = Assert.Single(await candidate.Set<V8SequentialOrdinalRecord>().AsNoTracking()
                                        .Where(r => r.DeploymentId == deployment && r.VolumeId == failure.VolumeId
                                            && r.FileId == failure.FileId && r.SaveId == failure.SaveId).ToArrayAsync());
                                    Assert.Equal(0, ordinal.Ordinal);
                                    Assert.Null(await new V8SequentialCommittedReadService(candidate).DescribeNamedOwnForAccountAsync(
                                        new(new(deployment, failure.VolumeId, failure.FileId, 1), 2), owner));
                                }
                                // The deliberately non-ready live admissions remain charged.
                                // Recheck the prior independently restored pair, not a new
                                // backup that would silently drop those admissions.
                                await protocol.VerifyRetainedBoundariesAsync(finalDb, finalPair.V8, pin,
                                    enrollment.Card, stockVolumePassword, liveRead.Token);
                                Console.WriteLine("V8_RISK_SOURCE_MISMATCH_DURABLE TWO_ADMISSIONS TWO_ORDINALS NO_READY NO_G2 NO_CREDIT PRIOR_PAIR_FULL_SHA");
                            }
                        }
                    }
                    try
                    {
                        recovery = await V8QuiescedLocalPair.CopyVerifiedVolumeSetAsync(recoveredDb, publishedObjects,
                            objects, [first, second], default);
                        Assert.Equal(capture.Verified, recovery);
                        Assert.Equal(5, (await srcObjects.ListAsync(null)).Count);
                        Assert.Equal(sourceLogical, await V8PostgreSqlLogicalCut.ComputeAsync(recoveredDb));
                        Assert.Equal(sourceLegacyLogical, await V8PostgreSqlLogicalCut.ComputeLegacyAsync(recoveredDb));
                        await using (var changedDump = File.OpenRead(publishedDump))
                        await using (var legacyChanged = await RestoreMulti(changedDump, "legacy_logical_changed", default))
                        {
                            var account = await legacyChanged.Users.SingleAsync(u => u.Id == owner);
                            // Independent disposable restore only; changing a legacy
                            // account field must not be invisible to a mixed cut.
                            account.DefaultEncryptionMode = account.DefaultEncryptionMode == "server" ? "e2ee" : "server";
                            await legacyChanged.SaveChangesAsync();
                            legacyChanged.ChangeTracker.Clear();
                            Assert.Equal(sourceLogical, await V8PostgreSqlLogicalCut.ComputeAsync(legacyChanged));
                            Assert.NotEqual(sourceLegacyLogical, await V8PostgreSqlLogicalCut.ComputeLegacyAsync(legacyChanged));
                        }
                        Console.WriteLine("V8_MIXED_LEGACY_PG_LOGICAL_CUT INDEPENDENT_RESTORE_EQUAL LEGACY_ACCOUNT_CHANGE_REFUSED V8_CUT_UNCHANGED");
                        await VerifyMixedAdmissionAsync();
                        var verifiedControls = new V8StoppedControlPlaneVerifier.Report(2, 1, 1, 1);
                        Assert.Equal(verifiedControls, await V8StoppedControlPlaneVerifier.VerifyAsync(recoveredDb, [first, second], TimeSpan.FromMinutes(1)));
                        await using (var controlSource = Open("src"))
                            Assert.Equal(verifiedControls, await V8StoppedControlPlaneVerifier.VerifyAsync(controlSource, [first, second], TimeSpan.FromMinutes(1)));
                        var receiverCard = Assert.IsType<V8IdentityEnrollment>(recipientEnrollment).Card;
                        var restoredSlot = Assert.IsType<V8ReceiverSlotRegistration>(await new V8VolumeSlotRegistry(recoveredDb)
                            .ReadOwnAsync(recipient, deployment, slotId, default));
                        var restoredEnvelope = Assert.IsType<V8SignedOwnerAttachment>(JsonSerializer.Deserialize<V8SignedOwnerAttachment>(
                            Assert.IsType<byte[]>(await new V8VolumeSlotRegistry(recoveredDb).ReadEnvelopeAsync(deployment, recipient, slotId, volume, 1))));
                        var restoredScope = new V8SlotGroupKeyScope(deployment, slotId, volume, owner, 1, 1, V8SlotSignatures.GetPolicyDigest(restoredSlot.Policy));
                        byte[] receivedGroup = V8SlotGroupKeyEnvelope.OpenForRecipient(slotSecret, restoredScope, restoredSlot.Policy,
                            restoredSlot.PolicySignature, new(recipient, receiverCard.Fingerprint), receiverCard.SigningPublicKey,
                            restoredSlot.SlotEncryptionPublicKey, restoredEnvelope.Attachment, restoredEnvelope.Signature, enrollment.Card.SigningPublicKey);
                        try { Assert.Equal(group, receivedGroup); } finally { CryptographicOperations.ZeroMemory(receivedGroup); }
                        Assert.Null(await new V8VolumeSlotRegistry(recoveredDb).ReadEnvelopeAsync(deployment, recipient, slotId, otherVolume, 1));
                        await using (var controlDump = File.OpenRead(publishedDump))
                        await using (var tampered = await RestoreMulti(controlDump, "control_tampered", default))
                        {
                            var allowed = await tampered.Set<V8SlotAllowedOwner>().SingleAsync();
                            byte[] originalSignature = allowed.EntrySignature.ToArray();
                            allowed.EntrySignature = originalSignature.ToArray(); allowed.EntrySignature[0] ^= 1;
                            await tampered.SaveChangesAsync();
                            await Assert.ThrowsAsync<InvalidDataException>(() => V8StoppedControlPlaneVerifier.VerifyAsync(tampered, [first, second], TimeSpan.FromMinutes(1)));
                            allowed.EntrySignature = originalSignature; await tampered.SaveChangesAsync();
                            var attached = await tampered.Set<V8SlotVolume>().SingleAsync(v => !v.IsRevoked);
                            byte[] originalEnvelope = attached.SignedEnvelope!.ToArray();
                            var altered = JsonSerializer.Deserialize<V8SignedOwnerAttachment>(originalEnvelope)!;
                            altered.Signature[0] ^= 1; attached.SignedEnvelope = JsonSerializer.SerializeToUtf8Bytes(altered);
                            await tampered.SaveChangesAsync();
                            await Assert.ThrowsAsync<InvalidDataException>(() => V8StoppedControlPlaneVerifier.VerifyAsync(tampered, [first, second], TimeSpan.FromMinutes(1)));
                            attached.SignedEnvelope = originalEnvelope; await tampered.SaveChangesAsync();
                            var quota = await tampered.V8VolumeSlots.SingleAsync(); quota.VolumeCount++;
                            await tampered.SaveChangesAsync();
                            await Assert.ThrowsAsync<InvalidDataException>(() => V8StoppedControlPlaneVerifier.VerifyAsync(tampered, [first, second], TimeSpan.FromMinutes(1)));
                        }
                        Assert.True(await new V8VolumeBootstrap(recoveredDb).VerifyCreationProofAsync(deployment, otherVolume, pin, default));
                        await using (var proofDump = File.OpenRead(publishedDump))
                        await using (var proofDb = await RestoreMulti(proofDump, "creation_proof_tampered", default))
                        {
                            var proofRow = await proofDb.Set<V8OwnerVolumeCreationProofRecord>().SingleAsync(p => p.VolumeId == otherVolume);
                            var invalid = JsonSerializer.Deserialize<V8OwnerVolumeCreationProof>(proofRow.Proof)!;
                            invalid.Signature[0] ^= 1; proofRow.Proof = JsonSerializer.SerializeToUtf8Bytes(invalid);
                            await proofDb.SaveChangesAsync();
                            await Assert.ThrowsAsync<InvalidDataException>(() => V8StoppedControlPlaneVerifier.VerifyAsync(proofDb, [first, second], TimeSpan.FromMinutes(1)));
                            // Removing the corrupted row must not turn a signed-only volume into an unsigned one.
                            proofDb.Remove(proofRow); await proofDb.SaveChangesAsync();
                            Assert.Equal(verifiedControls, await V8StoppedControlPlaneVerifier.VerifyAsync(proofDb, [first, second], TimeSpan.FromMinutes(1)));
                            await Assert.ThrowsAsync<InvalidDataException>(() => V8StoppedControlPlaneVerifier.VerifyAsync(proofDb, [first, second], TimeSpan.FromMinutes(1), requireSignedVolumeCreationProofs: true));
                            await Assert.ThrowsAsync<InvalidDataException>(() => V8PostgreSqlWriterAdmission.ReadCurrentPinnedCutsAsync(proofDb, [first, second], requireSignedVolumeCreationProofs: true));
                        }
                        Assert.Equal(verifiedControls, await V8StoppedControlPlaneVerifier.VerifyAsync(recoveredDb, [first, second], TimeSpan.FromMinutes(1)));
                        Console.WriteLine("V8_PG_SIGNED_VOLUME_CREATION ATOMIC_PROOF EXACT_REPLAY UNSIGNED_REPLAY_REFUSED INDEPENDENT_RESTORE TAMPER_REFUSED");
                        Console.WriteLine("V8_PG_CONTROL_PLANE SIGNED_ID_SLOT_ATTACHMENT REVOKED_TOMBSTONE INDEPENDENT_KEY_EQUAL ROSTER_ATTACHMENT_QUOTA_REFUSED");
                        var expectedVaultReport = new V8StoppedVaultVerifier.Report(2, 1, 2);
                        Assert.Equal(expectedVaultReport, await V8StoppedVaultVerifier.VerifyAsync(recoveredDb, deployment, default));
                        Assert.False(await recoveredDb.Set<V8PasswordVaultConsentRecord>().AnyAsync(c => c.AccountId == newRecipient));
                        var restoredOwnerVault = await recoveredDb.Set<V8PasswordVaultRecord>().AsNoTracking().SingleAsync(v => v.AccountId == owner);
                        var restoredReceiverVault = await recoveredDb.Set<V8PasswordVaultRecord>().AsNoTracking().SingleAsync(v => v.AccountId == recipient);
                        using (var vault = V8PasswordVaultCodec.Open(deployment, owner, restoredOwnerVault.Revision, vaultPassphrase, restoredOwnerVault.Envelope))
                        {
                            byte[] communication = Assert.IsType<byte[]>(vault.CopySecret(V8VaultSecretKind.Communication, Guid.Empty));
                            byte[] volumeSecret = Assert.IsType<byte[]>(vault.CopySecret(V8VaultSecretKind.Volume, volume));
                            try { Assert.Equal(phrase, communication); Assert.Equal(stockVolumePassword, volumeSecret); }
                            finally { CryptographicOperations.ZeroMemory(communication); CryptographicOperations.ZeroMemory(volumeSecret); }
                        }
                        using (var vault = V8PasswordVaultCodec.Open(deployment, recipient, restoredReceiverVault.Revision, vaultPassphrase, restoredReceiverVault.Envelope))
                        {
                            byte[] secret = Assert.IsType<byte[]>(vault.CopySecret(V8VaultSecretKind.Slot, slotId));
                            try { Assert.Equal(slotSecret, secret); } finally { CryptographicOperations.ZeroMemory(secret); }
                        }
                        Assert.Throws<CryptographicException>(() =>
                        {
                            using var unexpected = V8PasswordVaultCodec.Open(deployment, recipient, restoredOwnerVault.Revision, vaultPassphrase, restoredOwnerVault.Envelope);
                        });
                        await using (var vaultDump = File.OpenRead(publishedDump))
                        await using (var isolatedVault = await RestoreMulti(vaultDump, "vault_tampered", default))
                        {
                            var orphanConsent = new V8PasswordVaultConsentRecord { DeploymentId = deployment,
                                AccountId = "synthetic-missing-vault-account", Revision = 1, Enabled = true };
                            isolatedVault.Set<V8PasswordVaultConsentRecord>().Add(orphanConsent);
                            await isolatedVault.SaveChangesAsync();
                            await Assert.ThrowsAsync<InvalidDataException>(() => V8StoppedVaultVerifier.VerifyAsync(isolatedVault, deployment, default));
                            // This row was inserted only into the disposable quarantine database.
                            isolatedVault.Set<V8PasswordVaultConsentRecord>().Remove(orphanConsent); await isolatedVault.SaveChangesAsync();
                            var consentRow = await isolatedVault.Set<V8PasswordVaultConsentRecord>().SingleAsync(c => c.AccountId == recipient);
                            consentRow.Enabled = true; await isolatedVault.SaveChangesAsync();
                            await Assert.ThrowsAsync<InvalidDataException>(() => V8StoppedVaultVerifier.VerifyAsync(isolatedVault, deployment, default));
                            consentRow.Enabled = false; await isolatedVault.SaveChangesAsync();
                            var vaultRow = await isolatedVault.Set<V8PasswordVaultRecord>().SingleAsync(v => v.AccountId == owner);
                            byte[] original = vaultRow.Envelope.ToArray();
                            vaultRow.Envelope = original.ToArray(); vaultRow.Envelope[0] ^= 1; await isolatedVault.SaveChangesAsync();
                            await Assert.ThrowsAsync<InvalidDataException>(() => V8StoppedVaultVerifier.VerifyAsync(isolatedVault, deployment, default));
                            vaultRow.Envelope = original.ToArray(); vaultRow.Envelope[^1] ^= 1; await isolatedVault.SaveChangesAsync();
                            Assert.Equal(expectedVaultReport, await V8StoppedVaultVerifier.VerifyAsync(isolatedVault, deployment, default));
                            Assert.NotEqual(sourceLogical, await V8PostgreSqlLogicalCut.ComputeAsync(isolatedVault));
                            Assert.Throws<CryptographicException>(() =>
                            {
                                using var unexpected = V8PasswordVaultCodec.Open(deployment, owner, vaultRow.Revision, vaultPassphrase, vaultRow.Envelope);
                            });
                        }
                        Console.WriteLine("V8_PG_STOPPED_VAULT DEFAULT_OFF DISABLED_RETAINED NATIVE_UNWRAP ACCOUNT_FRAMING_CONSENT_REFUSED TAG_LOGICAL_CUT_REJECTED");

                        await using (var quarantine = Open("multi_verified"))
                        {
                            Assert.Equal(sourceLogical, await V8PostgreSqlLogicalCut.ComputeAsync(quarantine));
                            quarantine.Set<V8LocalWriterAdmissionRecord>().Add(new()
                            {
                                DeploymentId = deployment, Revision = Guid.NewGuid(),
                                StorageIdentitySha256 = new string('A', 64), VerifiedOwnerSetSha256 = new string('B', 64),
                                VerifiedCutSha256 = sourceLogical,
                            });
                            await quarantine.SaveChangesAsync();
                            Assert.Equal(sourceLogical, await V8PostgreSqlLogicalCut.ComputeAsync(quarantine));
                            // Modify only the disposable verification copy, not the retained
                            // pair or live source; a different logical row must be detected.
                            var row = await quarantine.V8VolumeAuthorities.SingleAsync(v => v.VolumeId == otherVolume);
                            row.OwnerId += "-different";
                            await quarantine.SaveChangesAsync();
                            Assert.NotEqual(sourceLogical, await V8PostgreSqlLogicalCut.ComputeAsync(quarantine));
                        }
                        await using (var source = Open("src")) Assert.Equal(sourceLogical, await V8PostgreSqlLogicalCut.ComputeAsync(source));
                        Console.WriteLine("V8_PG_LOGICAL_CUT LIVE_INDEPENDENT_EQUAL CLAIM_EXCLUDED QUARANTINE_ROW_CHANGE_REFUSED SOURCE_UNCHANGED");
                        // A new disposable PG DB + separate Seaweed prefix; do not
                        // give the retained independent restore or live fixture a claim.
                        await using var writerObjects = OpenMultiSeaweedFixture("-writer", isolatedImmutableFixture: false);
                        await using var secondWriterObjects = OpenMultiSeaweedFixture("-writer", isolatedImmutableFixture: false);
                        await using var ordinaryObjects = OpenMultiSeaweedFixture("-writer", isolatedImmutableFixture: false);
                        Assert.False(writerObjects.SupportsImmutableCreate);
                        Assert.False(writerObjects.SupportsV8WriterAdmission);
                        await Assert.ThrowsAsync<NotSupportedException>(() => writerObjects.QualifyCompatibleV8ImmutableWriterAsync(false, default));
                        await writerObjects.QualifyCompatibleV8ImmutableWriterAsync(true, default);
                        await secondWriterObjects.QualifyCompatibleV8ImmutableWriterAsync(true, default);
                        Assert.True(writerObjects.SupportsImmutableCreate);
                        Assert.True(secondWriterObjects.SupportsV8WriterAdmission);
                        Assert.False(writerObjects.SupportsCanonicalAdmission);
                        Assert.False(ordinaryObjects.SupportsImmutableCreate);
                        Assert.False(ordinaryObjects.SupportsV8WriterAdmission);
                        await using var writerDump = File.OpenRead(publishedDump);
                        await using var writerDb = await RestoreMulti(writerDump, "multi_writer", default);
                        // The live candidate has its one reserved qualification probe;
                        // detached backup copies must still have an exact object union.
                        foreach (var (cut, expectedReport) in new[] { (first, recovery[0].Report), (second, recovery[1].Report) })
                        {
                            Assert.Equal(expectedReport, await V8PairedSnapshotVerifier.CopyVerifiedSignedNamespaceAsync(writerDb,
                                objects, writerObjects, cut.Expected, cut.IndependentlyPinnedOwner, default));
                            Assert.Equal(expectedReport, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(writerDb,
                                writerObjects, cut.Expected, cut.IndependentlyPinnedOwner, default));
                        }
                        var expectedKeys = (await objects.ListAsync(null)).Append(".v8-writer-admission.probe").Order(StringComparer.Ordinal);
                        Assert.Equal(expectedKeys, (await writerObjects.ListAsync(null)).Order(StringComparer.Ordinal));
                        var sampleKey = (await objects.ListAsync(null)).First();
                        byte[] originalCipher = Assert.IsType<byte[]>(await writerObjects.ReadAsync(sampleKey));
                        using (var different = new MemoryStream(new byte[] { 0x42 }, writable: false))
                            Assert.False(await secondWriterObjects.TryCreateImmutableAsync(sampleKey, different));
                        Assert.Equal(originalCipher, await writerObjects.ReadAsync(sampleKey));
                        Console.WriteLine("V8_COMPATIBLE_WRITER_EXPLICIT PER_INSTANCE NO_FIXTURE_BYPASS NO_REPLACE CANONICAL_DISABLED ORDINARY_DISABLED");
                        var budget = V8PairVerificationBudget.Default;
                        // Stock offline operator uses environment-only connections and
                        // the exact retained pair; no fixture provider bypass or host.
                        string program = Environment.GetEnvironmentVariable("CISTANAS_QA_V8_PAIR_PROGRAM_DLL")
                            ?? throw new InvalidOperationException("Stock Program binary required for V8 operator proof.");
                        Assert.True(Path.IsPathFullyQualified(program) && File.Exists(program));
                        string pgCutsJson = Path.Combine(root.FullName, "pg-writer-cuts.json");
                        await File.WriteAllTextAsync(pgCutsJson, JsonSerializer.Serialize(new[] { first, second }.Select(c => new
                        {
                            deploymentId = c.Expected.DeploymentId.ToString("D"), volumeId = c.Expected.VolumeId.ToString("D"),
                            keyEpoch = c.Expected.KeyEpoch, catalogRevision = c.Expected.CatalogRevision,
                            ownerId = c.IndependentlyPinnedOwner.UserId, ownerFingerprint = c.IndependentlyPinnedOwner.Fingerprint,
                        })));
                        await RunPgOperatorAsync(V8PostgreSqlWriterOperatorCommand.Prepare, recoveredDb, captured, 3, false);
                        var absentProof = await writerDb.Set<V8OwnerVolumeCreationProofRecord>().SingleAsync(p => p.VolumeId == volume);
                        writerDb.Remove(absentProof); await writerDb.SaveChangesAsync();
                        await RunPgOperatorAsync(V8PostgreSqlWriterOperatorCommand.Prepare, recoveredDb, captured, 3, true);
                        Assert.Empty(await writerDb.Set<V8LocalWriterAdmissionRecord>().AsNoTracking().ToArrayAsync());
                        Assert.Null(await V8WriterStorageAdmission.ReadAsync(writerObjects, default));
                        writerDb.Add(absentProof); await writerDb.SaveChangesAsync(); writerDb.ChangeTracker.Clear();
                        await RunPgOperatorAsync(V8PostgreSqlWriterOperatorCommand.Prepare, recoveredDb, captured, 0, true);
                        Console.WriteLine("V8_PG_STRICT_SIGNED_PROOF_SET MISSING_PROOF_REFUSED_NO_DB_OR_STORE_CLAIM");
                        await RunPgOperatorAsync(V8PostgreSqlWriterOperatorCommand.Inspect, recoveredDb, captured, 0, true);
                        await V8OrdinaryWriterAdmissionGuard.RequireUnmarkedStorageAsync(objects, default);
                        await V8OrdinaryWriterAdmissionGuard.RefusePostgreSqlClaimAsync(recoveredDb, default);
                        await Assert.ThrowsAsync<InvalidOperationException>(() => V8OrdinaryWriterAdmissionGuard.RequireUnmarkedStorageAsync(secondWriterObjects, default));
                        await Assert.ThrowsAsync<InvalidOperationException>(() => V8OrdinaryWriterAdmissionGuard.RefusePostgreSqlClaimAsync(writerDb, default));
                        Console.WriteLine("V8_PG_ORDINARY_GUARD INDEPENDENT_DB_AND_STORAGE_REFUSAL UNMARKED_RETAINED_ALLOWED");
                        // Stock Program must reject each side independently before
                        // migrations or serving. Both launched DBs are disposable.
                        string emptyStorageRoot = Directory.CreateDirectory(Path.Combine(root.FullName, "ordinary-claim-probe")).FullName;
                        await RunOrdinaryRefusalAsync(writerDb, emptyStorageRoot, "A durable V8 PostgreSQL writer claim requires explicit verified admission");
                        string markedRoot = Directory.CreateDirectory(Path.Combine(root.FullName, "ordinary-marker-probe")).FullName;
                        var markedLocal = new LocalStorageProvider(markedRoot, enableImmutableCreate: true);
                        Assert.True(await V8WriterStorageAdmission.CompareExchangeAsync(markedLocal, null, [0x01], default));
                        await using (var guardDump = File.OpenRead(publishedDump))
                        await using (var guardDb = await RestoreMulti(guardDump, "guard_unmarked", default))
                        {
                            await RunOrdinaryRefusalAsync(guardDb, markedRoot, "A V8 writer storage marker requires explicit verified V8 admission");
                            Assert.Equal(sourceLogical, await V8PostgreSqlLogicalCut.ComputeAsync(guardDb));
                        }
                        Console.WriteLine("V8_PG_ORDINARY_STOCK_REFUSED DB_ONLY STORAGE_ONLY");

                        async Task RunOrdinaryRefusalAsync(AppDbContext probeDb, string rootPath, string expectedError)
                        {
                            var spec = new ProcessStartInfo("dotnet") { UseShellExecute = false,
                                RedirectStandardOutput = true, RedirectStandardError = true, WorkingDirectory = Path.GetDirectoryName(program)! };
                            spec.ArgumentList.Add(program);
                            spec.Environment["ASPNETCORE_URLS"] = "http://127.0.0.1:0";
                            spec.Environment["AllowedHosts"] = "127.0.0.1";
                            spec.Environment["CistaNas__Network__SchemeMode"] = "http";
                            spec.Environment["CistaNas__DataRoot"] = rootPath;
                            spec.Environment["CistaNas__Storage__Provider"] = "local";
                            spec.Environment["CistaNas__Database__Provider"] = "postgresql";
                            spec.Environment["CistaNas__Database__ConnectionString"] = probeDb.Database.GetConnectionString()!;
                            spec.Environment["CistaNas__Database__CanonicalServerPasswordWrapsEnabled"] = "false";
                            spec.Environment["CistaNas__Backup__Enabled"] = "false";
                            spec.Environment["CistaNas__Jwt__SigningKey"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(48));
                            using var cancel = new CancellationTokenSource(TimeSpan.FromSeconds(60));
                            using var process = Process.Start(spec) ?? throw new IOException("Could not start ordinary V8 guard fixture.");
                            try
                            {
                                Task<string> stdout = process.StandardOutput.ReadToEndAsync(cancel.Token);
                                Task<string> stderr = process.StandardError.ReadToEndAsync(cancel.Token);
                                await Task.WhenAll(process.WaitForExitAsync(cancel.Token), stdout, stderr);
                                Assert.NotEqual(0, process.ExitCode);
                                Assert.True((await stdout).Contains(expectedError, StringComparison.Ordinal)
                                    || (await stderr).Contains(expectedError, StringComparison.Ordinal), "Stock refusal did not reach the expected V8 guard.");
                                Assert.DoesNotContain("Now listening on:", await stdout);
                            }
                            finally
                            {
                                if (!process.HasExited) { process.Kill(entireProcessTree: true); await process.WaitForExitAsync(); }
                            }
                        }
                        await using var competingDb = Open("multi_writer");
                        using var headroomTimeout = new CancellationTokenSource(TimeSpan.FromMinutes(2));
                        var beforeHeadroom = (await V8PostgreSqlWriterAdmission.InspectStoppedAsync(competingDb, secondWriterObjects, headroomTimeout.Token))!.Value;
                        Assert.True(beforeHeadroom.Matches); Assert.Null(beforeHeadroom.State.WriterId);
                        Assert.Null(await V8PostgreSqlWriterAdmission.TryAcquireStoppedAsync(competingDb, secondWriterObjects,
                            [first, second], true, budget, headroomTimeout.Token, futureCiphertextHeadroom: budget.MaxCiphertextBytes));
                        Assert.Equal(beforeHeadroom, (await V8PostgreSqlWriterAdmission.InspectStoppedAsync(competingDb, secondWriterObjects, headroomTimeout.Token))!.Value);
                        Console.WriteLine("V8_PG_RECOVERABLE_CAPACITY STARTING_CUT_PLUS_HEADROOM_REFUSED_WITHOUT_CLAIM");
                        var claims = await Task.WhenAll(
                            V8PostgreSqlWriterAdmission.TryAcquireStoppedAsync(writerDb, writerObjects, [first, second], true, budget),
                            V8PostgreSqlWriterAdmission.TryAcquireStoppedAsync(competingDb, secondWriterObjects, [first, second], true, budget));
                        var active = Assert.Single(claims.OfType<V8PostgreSqlWriterAdmission.Claim>());
                        Assert.True(await V8PostgreSqlWriterAdmission.MatchesAsync(competingDb, secondWriterObjects, active.Active));
                        Assert.Null(await V8PostgreSqlWriterAdmission.TryAcquireStoppedAsync(competingDb,
                            secondWriterObjects, [first, second], true, budget));
                        // The pre-claim backup cannot close the active claim.
                        Assert.False(await V8PostgreSqlWriterAdmission.TryCloseAfterDrainingAsync(active, writerDb,
                            writerObjects, recoveredDb, objects, [first, second], true, budget));
                        Assert.False(active.Drain.IsAccepting);
                        Assert.True(await V8PostgreSqlWriterAdmission.MatchesAsync(writerDb, writerObjects, active.Active));
                        string freshSpool = Path.Combine(root.FullName, "writer-active.dump");
                        await using (var output = File.Create(freshSpool))
                            await ContainerAsync(null, output, "pg_dump", "-U", "fixture", "-Fc", "--no-owner", "--no-privileges", "-d", DbName("multi_writer"));
                        string closePair = Path.Combine(root.FullName, "writer-close-pair");
                        V8PostgreSqlMultiPairCapture closeCapture;
                        await using (var inp = File.OpenRead(freshSpool))
                            closeCapture = await V8QuiescedPostgreSqlPair.CaptureManyAsync(inp, writerObjects, closePair,
                                (dump, ct) => RestoreMulti(dump, "writer_close_verified", ct), [first, second]);
                        Assert.Equal(recovery, closeCapture.Verified);
                        await using var closeDump = File.OpenRead(Path.Combine(closePair, V8QuiescedPostgreSqlPair.DumpFile));
                        await using var closeDb = await RestoreMulti(closeDump, "writer_close_independent", default);
                        var closeObjects = new LocalStorageProvider(Path.Combine(closePair, V8QuiescedLocalPair.ObjectsDirectory));
                        await RunPgOperatorAsync(V8PostgreSqlWriterOperatorCommand.Close, closeDb, closePair, 3, true,
                            active.Active.WriterId!.Value, Guid.NewGuid());
                        await RunPgOperatorAsync(V8PostgreSqlWriterOperatorCommand.Close, closeDb, closePair, 0, true,
                            active.Active.WriterId!.Value, active.Active.Revision);
                        await RunPgOperatorAsync(V8PostgreSqlWriterOperatorCommand.Inspect, closeDb, closePair, 0, true);
                        Console.WriteLine("V8_PG_STOCK_OPERATOR PREPARE INSPECT OLD_REVISION_REFUSED FRESH_ACTIVE_PAIR_CLOSED");
                        var closedRow = Assert.Single(await competingDb.Set<V8LocalWriterAdmissionRecord>().AsNoTracking().ToArrayAsync());
                        Assert.Null(closedRow.WriterId);
                        Assert.NotEqual(active.Active.Revision, closedRow.Revision);
                        var closed = active.Active with { WriterId = null, Revision = closedRow.Revision,
                            VerifiedCutSha256 = closedRow.VerifiedCutSha256 };
                        Assert.True(await V8PostgreSqlWriterAdmission.MatchesAsync(competingDb, secondWriterObjects, closed));
                        // Real prepared PostgreSQL/SeaweedFS stock HTTPS writer,
                        // ordinary login and existing-volume G1/G2 transfer.
                        var finalFirst = first with { Expected = first.Expected with { CatalogRevision = 5 } };
                        byte[] stockG2 = Enumerable.Range(0, 2 * 1024 * 1024 + 37).Select(i => (byte)(i * 17 + 23)).ToArray();
                        const string stockName = "pg-stock-actual.bin";
                        string runtimeRoot = Directory.CreateDirectory(Path.Combine(root.FullName, "pg-stock-runtime")).FullName;
                        string certPath = Path.Combine(runtimeRoot, "fixture.pfx");
                        string certPassword = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
                        using var rsa = RSA.Create(2048);
                        var certRequest = new CertificateRequest("CN=127.0.0.1", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                        var san = new SubjectAlternativeNameBuilder(); san.AddIpAddress(System.Net.IPAddress.Loopback);
                        certRequest.CertificateExtensions.Add(san.Build());
                        // Disposable test CA: ordinary native desktop HTTPS validates the chain,
                        // while all existing exact leaf/SPKI assertions remain unchanged.
                        using var qaCaKey = RSA.Create(2048);
                        var qaCaRequest = new CertificateRequest("CN=CistaNAS disposable PG fixture CA", qaCaKey,
                            HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                        qaCaRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
                        qaCaRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
                        qaCaRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(qaCaRequest.PublicKey, false));
                        using var qaCa = qaCaRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-10), DateTimeOffset.UtcNow.AddHours(2));
                        certRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
                        certRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
                        using var signedLeaf = certRequest.Create(qaCa, DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1), RandomNumberGenerator.GetBytes(16));
                        using var cert = signedLeaf.CopyWithPrivateKey(rsa);
                        string qaCaPath = Path.Combine(runtimeRoot, "fixture-ca.pem");
                        await File.WriteAllTextAsync(qaCaPath, qaCa.ExportCertificatePem());
                        await File.WriteAllBytesAsync(certPath, cert.Export(X509ContentType.Pfx, certPassword));
                        string certSha = cert.GetCertHashString(HashAlgorithmName.SHA256);
                        int port;
                        using (var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0))
                        { listener.Start(); port = ((System.Net.IPEndPoint)listener.LocalEndpoint).Port; }
                        var origin = new Uri($"https://127.0.0.1:{port}");
                        // The additional native UI process exercises three real attaches and
                        // logout; preserve the original fixture bound when it is not enabled.
                        using var lifetime = new CancellationTokenSource(TimeSpan.FromMinutes(
                            string.IsNullOrEmpty(Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_PROJECT")) ? 3 : 8));
                        var stop = lifetime.Token;
                        var spec = StockPgConfiguration();
                        using (var host = new Process { StartInfo = spec, EnableRaisingEvents = true })
                        {
                            var lines = new System.Collections.Concurrent.ConcurrentQueue<string>();
                            var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                            void Receive(string? line)
                            {
                                if (line is null) return;
                                lines.Enqueue(line);
                                if (line.Contains("Now listening on: " + origin.GetLeftPart(UriPartial.Authority), StringComparison.Ordinal)) ready.TrySetResult();
                            }
                            host.OutputDataReceived += (_, e) => Receive(e.Data);
                            host.ErrorDataReceived += (_, e) => Receive(e.Data);
                            host.Exited += (_, _) => ready.TrySetException(new IOException("Prepared PG host exited before listening."));
                            Assert.True(host.Start()); host.BeginOutputReadLine(); host.BeginErrorReadLine();
                            try
                            {
                                await ready.Task.WaitAsync(stop);
                                HttpClientHandler TrustFixture() => new()
                                {
                                    AllowAutoRedirect = false,
                                    ServerCertificateCustomValidationCallback = (_, serverCert, _, _) =>
                                        serverCert is not null && serverCert.GetCertHashString(HashAlgorithmName.SHA256) == certSha,
                                };
                                using var auth = new HttpClient(TrustFixture()) { BaseAddress = origin };
                                using var loginResponse = await auth.PostAsJsonAsync("/api/v1/auth/login",
                                    new { username = owner, password = stockLoginPassword }, stop);
                                Assert.Equal(HttpStatusCode.OK, loginResponse.StatusCode);
                                using var login = JsonDocument.Parse(await loginResponse.Content.ReadAsByteArrayAsync(stop));
                                string token = login.RootElement.GetProperty("accessToken").GetString() ?? throw new InvalidDataException();
                                using var client = new CistaNasV8SigningIdentityClient(origin, token, TrustFixture());
                                var identity = Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync(stop));
                                Assert.True(await client.IsOwnerVolumeManagementAvailableAsync(identity, stop));
                                var session = client.BindOwnerVolumes(identity, deployment, pin);
                                var ownerVolume = Assert.IsType<V8OwnOwnerVolume>(await client.ReadOwnOwnerVolumeAsync(session, volume, stop));
                                using var unlocked = V8OwnerPasswordBootstrap.Open(ownerVolume.Scope, ownerVolume.PasswordWrap, stockVolumePassword);
                                byte[] key = unlocked.Borrow().ToArray();
                                try
                                {
                                    var before = Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(session,
                                        enrollment.Card, volume, 1, key, stop, 3, stop));
                                    var original = Assert.Single(before.Entries.Where(e => e.RelativePath == "survey.bin"));
                                    using (var originalReader = await client.OpenVerifiedOwnerPinnedFileAsync(session, original.FileScope!,
                                        original.VerifiedMetadata!, key, stop, stop))
                                        Assert.Equal(g1, await ReadAllAsync(originalReader, stop));
                                    byte[] stockG1 = Enumerable.Range(0, 2 * 1024 * 1024 + 13).Select(i => (byte)(i * 11 + 7)).ToArray();
                                    using var draft1 = await client.PrepareNormalOwnerStreamAsync(session, ownerVolume, enrollment.Card,
                                        stockName, stockG1.Length, null, null, 3, stockVolumePassword, phrase, stop, stop);
                                    using var input1 = new MemoryStream(stockG1, writable: false);
                                    var saved1 = await draft1.SaveAsync(input1, stop);
                                    Assert.Equal(1, saved1.ContentGeneration);
                                    var after1 = Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(session,
                                        enrollment.Card, volume, 1, key, stop, 4, stop));
                                    var entry1 = Assert.Single(after1.Entries.Where(e => e.RelativePath == stockName));
                                    using (var firstSavedReader = await client.OpenVerifiedOwnerPinnedFileAsync(session, saved1, entry1.VerifiedMetadata!, key, stop, stop))
                                        Assert.Equal(stockG1, await ReadAllAsync(firstSavedReader, stop));
                                    using var draft2 = await client.PrepareNormalOwnerStreamAsync(session, ownerVolume, enrollment.Card,
                                        stockName, stockG2.Length, stockName, saved1, 4, stockVolumePassword, phrase, stop, stop);
                                    using var input2 = new MemoryStream(stockG2, writable: false);
                                    var saved2 = await draft2.SaveAsync(input2, stop);
                                    Assert.Equal(2, saved2.ContentGeneration);
                                    var after2 = Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(session,
                                        enrollment.Card, volume, 1, key, stop, 5, stop));
                                    Assert.Equal(5, after2.CatalogRevision);
                                    var entry2 = Assert.Single(after2.Entries.Where(e => e.RelativePath == stockName));
                                    using var finalReader = await client.OpenVerifiedOwnerPinnedFileAsync(session, saved2, entry2.VerifiedMetadata!, key, stop, stop);
                                    Assert.Equal(stockG2, await ReadAllAsync(finalReader, stop));
                                    // Explicit partial control-plane mode: new recipient enrolls
                                    // and creates a signed slot; owner shares an existing pinned
                                    // volume only. No volume creation or legacy fallback.
                                    Assert.True(client.IsVerifiedNormalWriterSession && client.CanWriteExistingVolumeControlPlane && client.IsNormalControlPlaneReadOnly);
                                    Assert.False(client.CanUsePasswordVault);
                                    Assert.Null(await client.GetVaultConsentAsync(deployment, owner, stop));
                                    Assert.Throws<NotSupportedException>(() => client.PrepareOwnerVolume(session, Guid.NewGuid(), stockVolumePassword));
                                    using (var forbidden = new HttpRequestMessage(HttpMethod.Put, "/api/v8/owner/volumes/" + Guid.NewGuid().ToString("D")))
                                    {
                                        forbidden.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);
                                        forbidden.Content = JsonContent.Create(new { passwordWrap = new { } });
                                        using var absent = await auth.SendAsync(forbidden, stop);
                                        Assert.True(absent.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.MethodNotAllowed);
                                    }
                                    using var newLoginResponse = await auth.PostAsJsonAsync("/api/v1/auth/login", new { username = newRecipient, password = newRecipientLogin }, stop);
                                    Assert.Equal(HttpStatusCode.OK, newLoginResponse.StatusCode);
                                    using var newLogin = JsonDocument.Parse(await newLoginResponse.Content.ReadAsByteArrayAsync(stop));
                                    using var receiver = new CistaNasV8SigningIdentityClient(origin, newLogin.RootElement.GetProperty("accessToken").GetString()!, TrustFixture());
                                    var unenrolled = Assert.IsType<V8OwnSigningIdentity>(await receiver.GetOwnAsync(stop));
                                    Assert.Null(unenrolled.Enrollment); Assert.True(receiver.CanWriteExistingVolumeControlPlane);
                                    newEnrollment = receiver.PrepareEnrollment(unenrolled, newRecipientSecret);
                                    Assert.Equal(V8SigningIdentityRegistration.Created, await receiver.PutOwnAsync(unenrolled, newEnrollment, stop));
                                    var enrolled = Assert.IsType<V8OwnSigningIdentity>(await receiver.GetOwnAsync(stop));
                                    var newPin = new V8SlotSignerPin(newRecipient, newEnrollment.Card.Fingerprint);
                                    using var workspace = new V8ReceiverSlotWorkspace(receiver, enrolled, deployment, newPin, stop);
                                    var verifiedOwner = V8VerifiedSlotOwner.Confirm(enrollment.Card, deployment, owner, pin.Fingerprint);
                                    var newSlot = workspace.PrepareCreate([verifiedOwner], 1, newSlotSecret, newRecipientSecret, stop);
                                    newSlotId = newSlot.SlotId;
                                    Assert.Equal(V8ReceiverSlotCreation.Created, await workspace.SubmitAsync(newSlot, stop));
                                    var newReceiverSession = receiver.BindReceiverSlots(enrolled, deployment, newPin);
                                    var registration = Assert.IsType<V8ReceiverSlotRegistration>(await receiver.ReadReceiverSlotAsync(newReceiverSession, newSlotId, stop));
                                    var target = Assert.IsType<CistaNasV8SigningIdentityClient.V8VerifiedShareTarget>(await client.ReadShareTargetAsync(session, newSlotId, newPin, stop));
                                    var delivery = client.PreparePasswordOwnerDelivery(session, volume, ownerVolume, target, stockVolumePassword, phrase, stop);
                                    Assert.Equal(V8OwnerDeliveryResult.Shared, await client.SendOwnerDeliveryAsync(session, delivery, stop));
                                    Assert.Equal(V8OwnerDeliveryResult.AlreadyShared, await client.SendOwnerDeliveryAsync(session, delivery, stop));
                                    var newShareScope = new V8SlotGroupKeyScope(deployment, newSlotId, volume, owner, 1, 1, V8SlotSignatures.GetPolicyDigest(registration.Policy));
                                    var received = Assert.IsType<CistaNasV8SigningIdentityClient.V8ReceivedKey>(await receiver.ReadReceivedKeyAsync(newReceiverSession, newShareScope, registration, pin, stop));
                                    byte[] unlockedReceiver = receiver.OpenReceivedKey(newReceiverSession, received, newSlotSecret);
                                    try
                                    {
                                        Assert.Equal(key, unlockedReceiver);
                                        var receiverNames = Assert.IsType<V8VerifiedNamespace>(await receiver.ListVerifiedReceiverNamespaceUsingGroupKeyAsync(newReceiverSession,
                                            received, unlockedReceiver, stop, 5, stop));
                                        var receiverEntry = Assert.Single(receiverNames.Entries.Where(e => e.RelativePath == stockName));
                                        using var receiverReader = await receiver.OpenRecipientPinnedFileUsingGroupKeyAsync(newReceiverSession, received, receiverEntry.FileScope!,
                                            receiverEntry.VerifiedMetadata!, unlockedReceiver, stop, stop);
                                        Assert.Equal(stockG2, await ReadAllAsync(receiverReader, stop));
                                    }
                                    finally { CryptographicOperations.ZeroMemory(unlockedReceiver); }
                                    Console.WriteLine("V8_PG_EXISTING_CONTROL_STOCK ENROLL_SLOT_SHARE EXACT_REPLAY RECIPIENT_G2_FULL_SHA VOLUME_CREATE_REFUSED");
                                }
                                finally { CryptographicOperations.ZeroMemory(key); }
                                await StopStockPgProcessAsync(host, stop);
                                Assert.Contains(lines, line => line.Contains("V8_PG_NORMAL_WRITER_DRAINED_ACTIVE_RETAINED", StringComparison.Ordinal));
                            }
                            finally { if (!host.HasExited) { host.Kill(entireProcessTree: true); await host.WaitForExitAsync(); } }
                        }
                        var runtimeActive = (await V8PostgreSqlWriterAdmission.InspectStoppedAsync(competingDb, secondWriterObjects, stop))!.Value;
                        Assert.True(runtimeActive.Matches); Assert.NotNull(runtimeActive.State.WriterId);
                        // A second prepared host may not restart an unclosed active pair even
                        // after the previous process stopped cleanly.
                        using (var refused = Process.Start(StockPgConfiguration()) ?? throw new IOException("Refusal process unavailable."))
                        {
                            try
                            {
                                Task<string> stdout = refused.StandardOutput.ReadToEndAsync(stop), stderr = refused.StandardError.ReadToEndAsync(stop);
                                await Task.WhenAll(refused.WaitForExitAsync(stop), stdout, stderr);
                                Assert.NotEqual(0, refused.ExitCode);
                                Assert.True((await stderr).Contains("The matching closed PostgreSQL V8 writer admission was refused", StringComparison.Ordinal)
                                    || (await stdout).Contains("The matching closed PostgreSQL V8 writer admission was refused", StringComparison.Ordinal));
                                Assert.DoesNotContain("Now listening on:", await stdout);
                            }
                            finally { if (!refused.HasExited) { refused.Kill(entireProcessTree: true); await refused.WaitForExitAsync(); } }
                        }
                        string runtimeSpool = Path.Combine(root.FullName, "pg-runtime-active.dump");
                        await using (var output = File.Create(runtimeSpool))
                            await ContainerAsync(null, output, "pg_dump", "-U", "fixture", "-Fc", "--no-owner", "--no-privileges", "-d", DbName("multi_writer"));
                        string runtimePair = Path.Combine(root.FullName, "pg-runtime-close-pair");
                        await using (var input = File.OpenRead(runtimeSpool))
                            await V8QuiescedPostgreSqlPair.CaptureManyAsync(input, writerObjects, runtimePair,
                                (dump, ct) => RestoreMulti(dump, "runtime_close_verified", ct), [finalFirst, second], stop);
                        await using var runtimeDump = File.OpenRead(Path.Combine(runtimePair, V8QuiescedPostgreSqlPair.DumpFile));
                        await using var runtimeDb = await RestoreMulti(runtimeDump, "runtime_close_independent", stop);
                        var runtimeObjects = new LocalStorageProvider(Path.Combine(runtimePair, V8QuiescedLocalPair.ObjectsDirectory));
                        Assert.Equal(new V8StoppedControlPlaneVerifier.Report(3, 2, 2, 1),
                            await V8StoppedControlPlaneVerifier.VerifyAsync(runtimeDb, [finalFirst, second], TimeSpan.FromMinutes(1), stop));
                        var recoveredNewEnrollment = Assert.IsType<V8IdentityEnrollment>(newEnrollment);
                        var finalSlot = Assert.IsType<V8ReceiverSlotRegistration>(await new V8VolumeSlotRegistry(runtimeDb).ReadOwnAsync(newRecipient, deployment, newSlotId, stop));
                        var finalEnvelope = Assert.IsType<V8SignedOwnerAttachment>(JsonSerializer.Deserialize<V8SignedOwnerAttachment>(Assert.IsType<byte[]>(await new V8VolumeSlotRegistry(runtimeDb).ReadEnvelopeAsync(deployment, newRecipient, newSlotId, volume, 1, stop))));
                        var finalShareScope = new V8SlotGroupKeyScope(deployment, newSlotId, volume, owner, 1, 1, V8SlotSignatures.GetPolicyDigest(finalSlot.Policy));
                        byte[] finalRecipientGroup = V8SlotGroupKeyEnvelope.OpenForRecipient(newSlotSecret, finalShareScope, finalSlot.Policy, finalSlot.PolicySignature,
                            new(newRecipient, recoveredNewEnrollment.Card.Fingerprint), recoveredNewEnrollment.Card.SigningPublicKey,
                            finalSlot.SlotEncryptionPublicKey, finalEnvelope.Attachment, finalEnvelope.Signature, enrollment.Card.SigningPublicKey);
                        try { Assert.Equal(group, finalRecipientGroup); } finally { CryptographicOperations.ZeroMemory(finalRecipientGroup); }
                        Console.WriteLine("V8_PG_EXISTING_CONTROL_INDEPENDENT ENROLL_SLOT_ATTACHMENT_RECOVERED RECIPIENT_KEY_EQUAL");
                        var runtimeSnapshot = Assert.IsType<V8NamespaceSnapshot>(await new V8NamespaceReadService(runtimeDb, runtimeObjects)
                            .ListAsync(deployment, volume, 1, owner, null, stop));
                        var runtimeListing = V8NamespaceProjection.Open(runtimeSnapshot, deployment, volume, 1, pin, enrollment.Card, group);
                        var runtimeEntry = Assert.Single(runtimeListing.Entries.Where(e => e.RelativePath == stockName));
                        var runtimeScope = Assert.IsType<V8PinnedReadScope>(runtimeEntry.FileScope); Assert.Equal(2, runtimeScope.ContentGeneration);
                        // The ordinary streamed G2 stores a sequential marker, not a legacy inline manifest.
                        var runtimeDescriptor = Assert.IsType<V8SequentialCommitIntent>(await new V8SequentialCommittedReadService(runtimeDb)
                            .DescribeNamedOwnForAccountAsync(runtimeScope, owner, stop));
                        var runtimeLayout = V8ReadManifestCommitment.OpenVerifiedLayout(runtimeScope, runtimeEntry.VerifiedMetadata!, runtimeDescriptor.Dek,
                            group, runtimeDescriptor.Objects.Select(c => new V8PinnedChunkMetadata(c.Ordinal, 0, c.CiphertextSha256)).ToArray());
                        using (var runtimeReader = V8PinnedFileReader.Open(runtimeScope, runtimeLayout, group, async (request, dst, ct) =>
                        {
                            byte[] body = Assert.IsType<byte[]>(await runtimeObjects.ReadAsync(V8SequentialStagingService.ObjectKey(runtimeDescriptor.Reservation, request.Ordinal), ct));
                            body.AsSpan().CopyTo(dst.Span); return new(request, body.Length);
                        }, stop))
                            Assert.Equal(stockG2, await ReadAllAsync(runtimeReader, stop));
                        await File.WriteAllTextAsync(pgCutsJson, JsonSerializer.Serialize(new[] { finalFirst, second }.Select(c => new
                        {
                            deploymentId = c.Expected.DeploymentId.ToString("D"), volumeId = c.Expected.VolumeId.ToString("D"),
                            keyEpoch = c.Expected.KeyEpoch, catalogRevision = c.Expected.CatalogRevision,
                            ownerId = c.IndependentlyPinnedOwner.UserId, ownerFingerprint = c.IndependentlyPinnedOwner.Fingerprint,
                        })), stop);
                        await RunPgOperatorAsync(V8PostgreSqlWriterOperatorCommand.Close, runtimeDb, runtimePair, 0, true,
                            runtimeActive.State.WriterId!.Value, runtimeActive.State.Revision);
                        var runtimeClosed = (await V8PostgreSqlWriterAdmission.InspectStoppedAsync(competingDb, secondWriterObjects, stop))!.Value;
                        Assert.True(runtimeClosed.Matches); Assert.Null(runtimeClosed.State.WriterId);
                        closedRow = await competingDb.Set<V8LocalWriterAdmissionRecord>().AsNoTracking().SingleAsync(stop);
                        Console.WriteLine($"V8_PG_SEAWEED_STOCK_HTTPS LOGIN G1_G2_FULL_SHA={Convert.ToHexString(SHA256.HashData(stockG2))} ACTIVE_RESTART_REFUSED INDEPENDENT_RESTORE FRESH_CLOSE");

                        ProcessStartInfo StockPgConfiguration()
                        {
                            var start = new ProcessStartInfo("dotnet") { UseShellExecute = false, RedirectStandardOutput = true,
                                RedirectStandardError = true, WorkingDirectory = Path.GetDirectoryName(program)! };
                            // .NET 10: Ctrl+Break is routed only to this newly created
                            // process group, never to the test host or the user's console group.
                            if (OperatingSystem.IsWindows()) start.CreateNewProcessGroup = true;
                            start.ArgumentList.Add(program);
                            start.Environment["ASPNETCORE_URLS"] = origin.GetLeftPart(UriPartial.Authority);
                            start.Environment["AllowedHosts"] = "127.0.0.1";
                            start.Environment["CistaNas__Network__SchemeMode"] = "https-redirect";
                            start.Environment["CistaNas__DataRoot"] = runtimeRoot;
                            start.Environment["CistaNas__Database__Provider"] = "postgresql";
                            start.Environment["CistaNas__Database__ConnectionString"] = writerDb.Database.GetConnectionString()!;
                            start.Environment["CistaNas__Database__CanonicalServerPasswordWrapsEnabled"] = "false";
                            start.Environment["CistaNas__Storage__Provider"] = "s3";
                            start.Environment["CistaNas__Storage__BucketOrContainer"] = "paired-multi-fixture";
                            start.Environment["CistaNas__Storage__RegionOrConnectionString"] = "us-east-1";
                            start.Environment["CistaNas__Storage__EndpointOverride"] = Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_SEAWEED")!;
                            start.Environment["CistaNas__Storage__PathPrefix"] = "paired-multi/" + deployment.ToString("N") + "-writer";
                            start.Environment["CistaNas__Storage__EnableImmutableCreate"] = "true";
                            start.Environment["AWS_ACCESS_KEY_ID"] = Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_SEAWEED_ACCESS")!;
                            start.Environment["AWS_SECRET_ACCESS_KEY"] = Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_SEAWEED_SECRET")!;
                            start.Environment.Remove("AWS_SESSION_TOKEN");
                            start.Environment["CistaNas__Backup__Enabled"] = "false";
                            start.Environment["CistaNas__Jwt__SigningKey"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(48));
                            start.Environment["CistaNas__V8__DeploymentId"] = deployment.ToString("D");
                            const string mode = "CistaNas__V8__NormalPostgreSqlWriteServing__";
                            start.Environment[mode + "Enabled"] = "true"; start.Environment[mode + "PreviousWritersStopped"] = "true";
                            start.Environment[mode + "CompatibleS3OptIn"] = "true";
                            start.Environment[mode + "ExistingVolumeControlPlaneEnabled"] = "true";
                            start.Environment[mode + "ListenAddress"] = "127.0.0.1";
                            start.Environment[mode + "ListenPort"] = port.ToString(System.Globalization.CultureInfo.InvariantCulture);
                            start.Environment[mode + "CertificatePath"] = certPath; start.Environment[mode + "CertificatePassword"] = certPassword;
                            foreach (var (index, cut) in new[] { (0, first), (1, second) })
                            {
                                string prefix = mode + "Volumes__" + index + "__";
                                start.Environment[prefix + "VolumeId"] = cut.Expected.VolumeId.ToString("D");
                                start.Environment[prefix + "Epoch"] = "1";
                                start.Environment[prefix + "OwnerId"] = cut.IndependentlyPinnedOwner.UserId;
                                start.Environment[prefix + "OwnerFingerprint"] = cut.IndependentlyPinnedOwner.Fingerprint;
                            }
                            return start;
                        }

                        static async Task<byte[]> ReadAllAsync(V8PinnedFileReader reader, CancellationToken ct)
                        {
                            byte[] result = new byte[checked((int)reader.Length)];
                            int offset = 0;
                            while (offset < result.Length)
                            {
                                int count = await reader.ReadAsync(offset, result.AsMemory(offset), ct);
                                Assert.InRange(count, 1, result.Length - offset); offset += count;
                            }
                            return result;
                        }
                        // Explicit monotone authority expansion under the durable active claim.
                        // This is the service foundation, not yet a mapped runtime volume-create route.
                        var priorPins = new[] { finalFirst, second };
                        var expansion = Assert.IsType<V8PostgreSqlWriterAdmission.Claim>(await V8PostgreSqlWriterAdmission.TryAcquireStoppedAsync(writerDb,
                            writerObjects, priorPins, true, budget, stop));
                        Guid addedVolume = Guid.NewGuid();
                        using var addedMaterial = V8OwnerPasswordBootstrap.Create(new(deployment, addedVolume, owner, 8, 1), stockVolumePassword);
                        var creation = V8CommunicationIdentity.SignOwnerVolumeCreation(phrase, enrollment.Salt, 1,
                            new(deployment, addedVolume, owner, 8, 1), pin, addedMaterial.PasswordWrap);
                        var bootstrapLive = new V8VolumeBootstrap(writerDb);
                        Assert.Equal(V8BootstrapResult.Invalid, await bootstrapLive.CreateSignedUnderActiveClaimAsync(expansion.Active, priorPins,
                            owner, addedVolume, new(owner, new string('0', 64)), creation, stop));
                        Assert.Equal(V8BootstrapResult.Conflict, await bootstrapLive.CreateSignedUnderActiveClaimAsync(expansion.Active with { Revision = Guid.NewGuid() },
                            priorPins, owner, addedVolume, pin, creation, stop));
                        Assert.Equal(V8BootstrapResult.Created, await bootstrapLive.CreateSignedUnderActiveClaimAsync(expansion.Active,
                            priorPins, owner, addedVolume, pin, creation, stop));
                        Assert.Equal(V8BootstrapResult.AlreadyCreated, await bootstrapLive.CreateSignedUnderActiveClaimAsync(expansion.Active,
                            priorPins, owner, addedVolume, pin, creation, stop));
                        await Assert.ThrowsAsync<InvalidDataException>(() => V8PostgreSqlWriterAdmission.ReadCurrentPinnedCutsAsync(writerDb, priorPins, stop));
                        var expanded = await V8PostgreSqlWriterAdmission.ReadCurrentPinnedCutsAsync(writerDb, priorPins, stop, allowSignedExtensions: true);
                        Assert.Equal(3, expanded.Length);
                        var extra = Assert.Single(expanded.Where(c => c.Expected.VolumeId == addedVolume));
                        Assert.Equal(0, extra.Expected.CatalogRevision); Assert.Equal(pin, extra.IndependentlyPinnedOwner);
                        await expansion.Drain.StopAndDrainAsync(stop);
                        string expansionSpool = Path.Combine(root.FullName, "expansion-active.dump");
                        await using (var output = File.Create(expansionSpool))
                            await ContainerAsync(null, output, "pg_dump", "-U", "fixture", "-Fc", "--no-owner", "--no-privileges", "-d", DbName("multi_writer"));
                        string expansionPair = Path.Combine(root.FullName, "expansion-close-pair");
                        await using (var input = File.OpenRead(expansionSpool))
                            await V8QuiescedPostgreSqlPair.CaptureManyAsync(input, writerObjects, expansionPair,
                                (dump, ct) => RestoreMulti(dump, "expansion_close_verified", ct), expanded, stop);
                        await using var expansionDump = File.OpenRead(Path.Combine(expansionPair, V8QuiescedPostgreSqlPair.DumpFile));
                        await using var expansionDb = await RestoreMulti(expansionDump, "expansion_close_independent", stop);
                        Assert.True(await new V8VolumeBootstrap(expansionDb).VerifyCreationProofAsync(deployment, addedVolume, pin, stop));
                        string priorCutsJson = Path.Combine(root.FullName, "pg-prior-owner-cuts.json");
                        await WriteCutsAsync(priorCutsJson, priorPins); await WriteCutsAsync(pgCutsJson, expanded);
                        await RunPgOperatorAsync(V8PostgreSqlWriterOperatorCommand.Close, expansionDb, expansionPair, 3, true,
                            expansion.Active.WriterId!.Value, expansion.Active.Revision);
                        await RunPgOperatorAsync(V8PostgreSqlWriterOperatorCommand.Close, expansionDb, expansionPair, 0, true,
                            expansion.Active.WriterId!.Value, expansion.Active.Revision, priorCutsJson);
                        var newClosed = (await V8PostgreSqlWriterAdmission.InspectStoppedAsync(competingDb, secondWriterObjects, stop))!.Value;
                        Assert.True(newClosed.Matches); Assert.Null(newClosed.State.WriterId);
                        Assert.Equal(V8PostgreSqlWriterAdmission.OwnerSetDigest(expanded), newClosed.State.VerifiedOwnerSetSha256);
                        Assert.NotEqual(expansion.Active.VerifiedOwnerSetSha256, newClosed.State.VerifiedOwnerSetSha256);
                        Assert.Equal(expanded, await V8PostgreSqlWriterAdmission.ReadCurrentPinnedCutsAsync(competingDb, priorPins, stop, allowSignedExtensions: true));
                        closedRow = await competingDb.Set<V8LocalWriterAdmissionRecord>().AsNoTracking().SingleAsync(stop);
                        Console.WriteLine("V8_PG_SIGNED_AUTHORITY_EXPANSION ACTIVE_CAS EXACT_REPLAY PRIOR_SET_REQUIRED FRESH_CLOSE DERIVED_PIN_SET");

                        // Ordinary stock HTTPS process with the separately opted-in dynamic mode.
                        // The original configuration pins remain unchanged after the prior signed expansion.
#if CISTANAS_PG_BROWSER_QA || CISTANAS_PG_NATIVE_QA
                        string? guiProject = Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_PROJECT");
                        bool nativeGui = !string.IsNullOrEmpty(guiProject);
                        // The additional actual Windows crash/reopen child adds a second
                        // independently bounded GUI read cycle; only the test harness deadline changes.
#if CISTANAS_PG_BROWSER_QA
                        // The stock recipient now exercises 100 actual preview
                        // text open/close operations, plus 50 still-image
                        // cycles in the default scenario. Bound the test harness
                        // deadline only; do not alter product timeouts.
                        using var dynamicLifetime = new CancellationTokenSource(TimeSpan.FromMinutes(nativeGui
                            ? (V8StockPgNativeGuiQualification.MixedWindowsRequested ? 16 : 13) + (V8StockPgBrowserQualification.IncludesPhoto ? 3 : 0)
                            : (V8StockPgBrowserQualification.IncludesPhoto ? 13 : 10)));
#else
                        using var dynamicLifetime = new CancellationTokenSource(TimeSpan.FromMinutes(nativeGui
                            ? (V8StockPgNativeGuiQualification.MixedWindowsRequested ? 12 : 9) : 6));
#endif
#if CISTANAS_PG_NATIVE_QA
                        Assert.True(nativeGui, "Explicit native GUI project required for native qualification.");
#endif
#else
                        // Native isolated test harness only; unchanged product limits and assertions.
                        using var dynamicLifetime = new CancellationTokenSource(TimeSpan.FromMinutes(nativeConnection is not null ? 9 : 3));
#endif
#if CISTANAS_PG_BROWSER_QA
                        (Guid VolumeId, Guid SlotId) browserCreation = default;
                        Guid? revokedBrowserSlot = null;
#endif
                        var dynamicStop = dynamicLifetime.Token;
                        var dynamicSpec = DynamicConfiguration();
#if CISTANAS_PG_BROWSER_QA || CISTANAS_PG_NATIVE_QA
                        if (nativeGui) dynamicSpec.Environment["CISTANAS_QA_V8_FUSE_DIAGNOSTICS"] = "1";
#endif
                        Guid dynamicVolumeId = Guid.NewGuid();
                        const string dynamicFileName = "pg-signed-created.bin";
                        const int practicalRoots = 32, inlineRoots = 17;
                        var inlineRootOracle = new Dictionary<string, byte[]>(StringComparer.Ordinal);
                        var newRootOracle = new Dictionary<string, byte[]>(StringComparer.Ordinal);
                        byte[] dynamicG1 = Enumerable.Range(0, 18 * 1048576 + 13).Select(i => (byte)(i * 7 + 3)).ToArray();
                        byte[] dynamicG2 = Enumerable.Range(0, 1048576 + 37).Select(i => (byte)(i * 13 + 9)).ToArray();
                        using (var dynamicHost = new Process { StartInfo = dynamicSpec, EnableRaisingEvents = true })
                        {
                            var dynamicLines = new System.Collections.Concurrent.ConcurrentQueue<string>();
                            var dynamicReady = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                            void DynamicReceive(string? line)
                            {
                                if (line is null) return;
                                dynamicLines.Enqueue(line);
                                if (line.Contains("Now listening on: " + origin.GetLeftPart(UriPartial.Authority), StringComparison.Ordinal)) dynamicReady.TrySetResult();
                            }
                            dynamicHost.OutputDataReceived += (_, e) => DynamicReceive(e.Data);
                            dynamicHost.ErrorDataReceived += (_, e) => DynamicReceive(e.Data);
                            dynamicHost.Exited += (_, _) => dynamicReady.TrySetException(new IOException("Dynamic PG host exited before listening."));
                            Assert.True(dynamicHost.Start()); dynamicHost.BeginOutputReadLine(); dynamicHost.BeginErrorReadLine();
                            try
                            {
                                await dynamicReady.Task.WaitAsync(dynamicStop);
                                HttpClientHandler DynamicTrust() => new()
                                {
                                    AllowAutoRedirect = false,
                                    ServerCertificateCustomValidationCallback = (_, serverCert, _, _) =>
                                        serverCert is not null && serverCert.GetCertHashString(HashAlgorithmName.SHA256) == certSha,
                                };
                                using var dynamicAuth = new HttpClient(DynamicTrust()) { BaseAddress = origin };
                                async Task<string> DynamicLogin(string username, string password)
                                {
                                    using var loginResult = await dynamicAuth.PostAsJsonAsync("/api/v1/auth/login", new { username, password }, dynamicStop);
                                    Assert.Equal(HttpStatusCode.OK, loginResult.StatusCode);
                                    using var loginDocument = JsonDocument.Parse(await loginResult.Content.ReadAsByteArrayAsync(dynamicStop));
                                    return loginDocument.RootElement.GetProperty("accessToken").GetString()!;
                                }
                                string dynamicToken = await DynamicLogin(owner, stockLoginPassword);
                                using var dynamicClient = new CistaNasV8SigningIdentityClient(origin, dynamicToken, DynamicTrust());
                                var dynamicIdentity = Assert.IsType<V8OwnSigningIdentity>(await dynamicClient.GetOwnAsync(dynamicStop));
                                Assert.True(dynamicClient.CanCreateSignedOwnerVolume && dynamicClient.CanWriteExistingVolumeControlPlane
                                    && dynamicClient.CanUsePasswordVault && dynamicClient.IsVerifiedNormalWriterSession && dynamicClient.IsNormalControlPlaneReadOnly);
                                Assert.True(await dynamicClient.IsOwnerVolumeManagementAvailableAsync(dynamicIdentity, dynamicStop));
                                var dynamicOwner = dynamicClient.BindOwnerVolumes(dynamicIdentity, deployment, pin);
                                Assert.True(dynamicClient.RequiresSignedOwnerVolumeProof);
                                Assert.NotNull(await dynamicClient.ReadOwnOwnerVolumeAsync(dynamicOwner, volume, dynamicStop));
                                var dynamicDraft = dynamicClient.PrepareSignedOwnerVolume(dynamicOwner, dynamicVolumeId, stockVolumePassword, phrase);
                                string signedRoute = "/api/v8/owner/volumes/" + dynamicVolumeId.ToString("D") + "/signed-creation";
                                string unpinnedToken = await DynamicLogin(newRecipient, newRecipientLogin);
                                // Dedicated ordinary-login account without consent. Explicit opt-in,
                                // revision-bound opaque storage and local unlock; no automatic use.
                                using var dynamicVaultClient = new CistaNasV8SigningIdentityClient(origin, unpinnedToken, DynamicTrust());
                                var vaultDefault = Assert.IsType<V8VaultConsentSnapshot>(await dynamicVaultClient.GetVaultConsentAsync(deployment, newRecipient, dynamicStop));
                                Assert.True(dynamicVaultClient.CanUsePasswordVault);
                                Assert.False(vaultDefault.Enabled); Assert.Equal(0, vaultDefault.Revision);
                                await Assert.ThrowsAsync<InvalidDataException>(() => dynamicVaultClient.GetVaultConsentAsync(deployment, owner, dynamicStop));
                                var vaultEnabled = Assert.IsType<V8VaultConsentSnapshot>(await dynamicVaultClient.SetAndVerifyVaultConsentAsync(vaultDefault, true, dynamicStop));
                                Assert.True(vaultEnabled.Enabled); Assert.Equal(1, vaultEnabled.Revision);
                                Assert.Equal(V8VaultEnvelopeWrite.Invalid, await dynamicVaultClient.PutVaultEnvelopeAsync(vaultEnabled, 0, new byte[16], dynamicStop));
                                Assert.Equal(V8VaultEnvelopeWrite.Written, await dynamicVaultClient.SaveLocalVaultAsync(vaultEnabled, 0,
                                    vaultPassphrase, [new(V8VaultSecretKind.Communication, Guid.Empty, newRecipientSecret),
                                    new(V8VaultSecretKind.Slot, newSlotId, newSlotSecret)], dynamicStop));
                                using (var unlockedVault = Assert.IsType<V8UnlockedPasswordVault>(await dynamicVaultClient.UnlockLocalVaultAsync(vaultEnabled, vaultPassphrase, dynamicStop)))
                                {
                                    byte[] unlockedCommunication = Assert.IsType<byte[]>(unlockedVault.CopySecret(V8VaultSecretKind.Communication, Guid.Empty));
                                    try { Assert.Equal(newRecipientSecret, unlockedCommunication); }
                                    finally { CryptographicOperations.ZeroMemory(unlockedCommunication); }
                                }
                                var vaultDisabled = Assert.IsType<V8VaultConsentSnapshot>(await dynamicVaultClient.SetAndVerifyVaultConsentAsync(vaultEnabled, false, dynamicStop));
                                Assert.False(vaultDisabled.Enabled); Assert.Equal(2, vaultDisabled.Revision);
                                Assert.Null(await dynamicVaultClient.UnlockLocalVaultAsync(vaultEnabled, vaultPassphrase, dynamicStop));
                                Assert.Equal(V8VaultEnvelopeWrite.Conflict, await dynamicVaultClient.SaveLocalVaultAsync(vaultEnabled, 1,
                                    vaultPassphrase, [new(V8VaultSecretKind.Communication, Guid.Empty, newRecipientSecret)], dynamicStop));
                                var vaultRenewed = Assert.IsType<V8VaultConsentSnapshot>(await dynamicVaultClient.SetAndVerifyVaultConsentAsync(vaultDisabled, true, dynamicStop));
                                Assert.Equal(3, vaultRenewed.Revision);
                                using (var renewedVault = Assert.IsType<V8UnlockedPasswordVault>(await dynamicVaultClient.UnlockLocalVaultAsync(vaultRenewed, vaultPassphrase, dynamicStop)))
                                {
                                    Assert.Equal(1, renewedVault.Revision);
                                    byte[] renewedSlot = Assert.IsType<byte[]>(renewedVault.CopySecret(V8VaultSecretKind.Slot, newSlotId));
                                    try { Assert.Equal(newSlotSecret, renewedSlot); }
                                    finally { CryptographicOperations.ZeroMemory(renewedSlot); }
                                }
                                Console.WriteLine("V8_PG_STOCK_VAULT DEFAULT_OFF EXPLICIT_CONSENT STRICT_FRAMING ACCOUNT_STALE_REFUSED LOCAL_UNLOCK DISABLED_RETAINED");

                                using (var unpinned = new HttpRequestMessage(HttpMethod.Put, signedRoute))
                                {
                                    unpinned.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", unpinnedToken);
                                    unpinned.Content = dynamicDraft.CreateContent();
                                    using var rejected = await dynamicAuth.SendAsync(unpinned, dynamicStop);
                                    Assert.Equal(HttpStatusCode.NotFound, rejected.StatusCode);
                                }
                                using (var unsigned = new HttpRequestMessage(HttpMethod.Put, "/api/v8/owner/volumes/" + dynamicVolumeId.ToString("D")))
                                {
                                    unsigned.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", dynamicToken);
                                    unsigned.Content = JsonContent.Create(new { passwordWrap = new { } });
                                    using var rejected = await dynamicAuth.SendAsync(unsigned, dynamicStop);
                                    Assert.True(rejected.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.MethodNotAllowed);
                                }
                                Assert.Equal(V8OwnerVolumeCreation.Created, await dynamicClient.CreateSignedOwnerVolumeAsync(dynamicOwner, dynamicDraft, dynamicStop));
                                Assert.Equal(V8OwnerVolumeCreation.AlreadyCreated, await dynamicClient.CreateSignedOwnerVolumeAsync(dynamicOwner, dynamicDraft, dynamicStop));
                                var differentDraft = dynamicClient.PrepareSignedOwnerVolume(dynamicOwner, dynamicVolumeId, stockVolumePassword, phrase);
                                Assert.Equal(V8OwnerVolumeCreation.Conflict, await dynamicClient.CreateSignedOwnerVolumeAsync(dynamicOwner, differentDraft, dynamicStop));
                                var dynamicVolume = await dynamicClient.ConfirmCreatedSignedOwnerVolumeAsync(dynamicOwner, dynamicDraft, dynamicStop);
                                string independentToken = await DynamicLogin(owner, stockLoginPassword);
                                using var independentClient = new CistaNasV8SigningIdentityClient(origin, independentToken, DynamicTrust());
                                var independentIdentity = Assert.IsType<V8OwnSigningIdentity>(await independentClient.GetOwnAsync(dynamicStop));
                                var independentScope = independentClient.BindOwnerVolumes(independentIdentity, deployment, pin);
                                var independentVolume = Assert.IsType<V8OwnOwnerVolume>(await independentClient.ReadOwnOwnerVolumeAsync(independentScope, dynamicVolumeId, dynamicStop));
                                Assert.Equal(V8OwnerVolumeCreationVerification.WrapDigest(dynamicVolume.PasswordWrap), V8OwnerVolumeCreationVerification.WrapDigest(independentVolume.PasswordWrap));
                                Console.WriteLine("V8_PG_STRICT_SIGNED_NORMAL SECOND_LOGIN_SERVER_PROOF_VERIFIED");
                                Assert.Contains(dynamicVolumeId, Assert.IsType<V8OwnerVolumePage>(await dynamicClient.ListOwnerVolumesAsync(dynamicOwner, ct: dynamicStop)).VolumeIds);
                                using var dynamicUnlocked = V8OwnerPasswordBootstrap.Open(dynamicVolume.Scope, dynamicVolume.PasswordWrap, stockVolumePassword);
                                byte[] dynamicKey = dynamicUnlocked.Borrow().ToArray();
                                try
                                {
                                    using var dynamicFirst = await dynamicClient.PrepareNormalOwnerStreamAsync(dynamicOwner, dynamicVolume, enrollment.Card,
                                        dynamicFileName, dynamicG1.Length, null, null, 0, stockVolumePassword, phrase, dynamicStop, dynamicStop);
                                    using var dynamicInput1 = new MemoryStream(dynamicG1, writable: false);
                                    var dynamicSaved1 = await dynamicFirst.SaveAsync(dynamicInput1, dynamicStop);
                                    Assert.Equal(1, dynamicSaved1.ContentGeneration);
                                    var largeListing = Assert.IsType<V8VerifiedNamespace>(await dynamicClient.ListVerifiedOwnerNamespaceAsync(dynamicOwner,
                                        enrollment.Card, dynamicVolumeId, 1, dynamicKey, dynamicStop, 1, dynamicStop));
                                    using (var largeReader = await dynamicClient.OpenVerifiedOwnerPinnedFileAsync(dynamicOwner, dynamicSaved1,
                                        Assert.Single(largeListing.Entries).VerifiedMetadata!, dynamicKey, dynamicStop, dynamicStop))
                                        Assert.Equal(dynamicG1, await ReadAllAsync(largeReader, dynamicStop));
                                    Console.WriteLine("V8_PG_RECOVERABLE_CAPACITY NORMAL_HTTPS_18MIB_FULL_SHA=" + Convert.ToHexString(SHA256.HashData(dynamicG1)));
                                    using var dynamicSecond = await dynamicClient.PrepareNormalOwnerStreamAsync(dynamicOwner, dynamicVolume, enrollment.Card,
                                        dynamicFileName, dynamicG2.Length, dynamicFileName, dynamicSaved1, 1, stockVolumePassword, phrase, dynamicStop, dynamicStop);
                                    using var dynamicInput2 = new MemoryStream(dynamicG2, writable: false);
                                    var dynamicSaved2 = await dynamicSecond.SaveAsync(dynamicInput2, dynamicStop);
                                    Assert.Equal(2, dynamicSaved2.ContentGeneration);
                                    var expandedDelta = Assert.IsType<V8PrivateDifferentialWriteCapability>(
                                        await dynamicClient.ReadPrivateDifferentialWriteCapabilityAsync(dynamicOwner, dynamicVolumeId,
                                            dynamicStop, dynamicSaved2.File, resolvedScope: true));
                                    Assert.Equal(3, expandedDelta.Target.ContentGeneration);
                                    Assert.Equal(32L * 1048576, expandedDelta.MaxPlainLength);
                                    Assert.Equal(32, expandedDelta.MaxChangedChunks);
                                    Console.WriteLine("V8_PG_EXPANDED_DIFFERENTIAL_NORMAL_CAPABILITY LENGTH=33554432 CHANGED=32");
                                    var dynamicListing = Assert.IsType<V8VerifiedNamespace>(await dynamicClient.ListVerifiedOwnerNamespaceAsync(dynamicOwner,
                                        enrollment.Card, dynamicVolumeId, 1, dynamicKey, dynamicStop, 2, dynamicStop));
                                    var dynamicEntry = Assert.Single(dynamicListing.Entries);
                                    using var dynamicReader = await dynamicClient.OpenVerifiedOwnerPinnedFileAsync(dynamicOwner, dynamicSaved2, dynamicEntry.VerifiedMetadata!, dynamicKey, dynamicStop, dynamicStop);
                                    Assert.Equal(dynamicG2, await ReadAllAsync(dynamicReader, dynamicStop));
                                }
                                finally { CryptographicOperations.ZeroMemory(dynamicKey); }
#if CISTANAS_PG_BROWSER_QA || CISTANAS_PG_NATIVE_QA
                                if (nativeGui)
                                {
#if CISTANAS_PG_NATIVE_QA
                                    if (V8StockPgNativeAndroidQualification.Requested)
                                        await V8StockPgNativeAndroidQualification.RunAsync(origin, cert.RawData, qaCa.RawData,
                                            deployment, dynamicVolumeId, pin, stockLoginPassword, phrase, stockVolumePassword, dynamicStop);
                                    else
#endif
                                        await V8StockPgNativeGuiQualification.RunAsync(guiProject!, origin, qaCaPath,
                                            deployment, dynamicVolumeId, pin, stockLoginPassword, phrase, stockVolumePassword, dynamicStop);
                                }
#endif
#if CISTANAS_PG_BROWSER_QA
                                browserCreation = await V8StockPgBrowserQualification.RunAsync(origin,
                                    Convert.ToBase64String(SHA256.HashData(rsa.ExportSubjectPublicKeyInfo())), deployment,
                                    enrollment.Card, stockLoginPassword, phrase, stockVolumePassword,
                                    Assert.IsType<V8IdentityEnrollment>(newEnrollment).Card, newRecipientLogin, newRecipientSecret, dynamicStop);
                                if (Environment.GetEnvironmentVariable("CISTANAS_QA_PG_RECIPIENT_REVOKE") == "1")
                                {
                                    // A second slot for the same verified user and existing browser file;
                                    // retain the original browser grant to prove independent visibility.
                                    var receiverEnrollment = Assert.IsType<V8IdentityEnrollment>(newEnrollment);
                                    var receiverPin = new V8SlotSignerPin(newRecipient, receiverEnrollment.Card.Fingerprint);
                                    Guid revokeSlot = Guid.NewGuid();
                                    byte[] slotPassword = "synthetic PG revoke-only slot"u8.ToArray();
                                    try
                                    {
                                        byte[] salt = V8SlotIdentity.CreateSalt();
                                        byte[] slotPublic = V8SlotIdentity.DerivePublicKey(slotPassword, salt, 1, revokeSlot, newRecipient);
                                        var policy = new V8SlotPolicy(deployment, revokeSlot, newRecipient, SHA256.HashData(slotPublic), salt, 1, 1, 1, [pin]);
                                        var policyProof = V8CommunicationIdentity.SignPolicy(newRecipientSecret, receiverEnrollment.Salt,
                                            receiverEnrollment.DerivationVersion, deployment, receiverPin, policy);
                                        using var receiver = new CistaNasV8SigningIdentityClient(origin,
                                            await DynamicLogin(newRecipient, newRecipientLogin), DynamicTrust());
                                        var binding = receiver.BindReceiverSlots(Assert.IsType<V8OwnSigningIdentity>(await receiver.GetOwnAsync(dynamicStop)), deployment, receiverPin);
                                        Assert.Equal(V8ReceiverSlotCreation.Created, await receiver.CreateReceiverSlotAsync(binding,
                                            new V8ReceiverSlotRegistration(policy, policyProof.Signature, slotPublic, policyProof.UserSet), dynamicStop));
                                        var slot = Assert.IsType<V8ReceiverSlotRegistration>(await receiver.ReadReceiverSlotAsync(binding, revokeSlot, dynamicStop));
                                        var target = Assert.IsType<CistaNasV8SigningIdentityClient.V8VerifiedShareTarget>(await dynamicClient.ReadShareTargetAsync(dynamicOwner, revokeSlot, receiverPin, dynamicStop));
                                        var ownerVolume = Assert.IsType<V8OwnOwnerVolume>(await dynamicClient.ReadOwnOwnerVolumeAsync(dynamicOwner, browserCreation.VolumeId, dynamicStop));
                                        var delivery = dynamicClient.PreparePasswordOwnerDelivery(dynamicOwner, browserCreation.VolumeId,
                                            ownerVolume, target, stockVolumePassword, phrase, dynamicStop);
                                        Assert.Equal(V8OwnerDeliveryResult.Shared, await dynamicClient.SendOwnerDeliveryAsync(dynamicOwner, delivery, dynamicStop));
                                        var share = new V8SlotGroupKeyScope(deployment, revokeSlot, browserCreation.VolumeId, owner, 1, 1, V8SlotSignatures.GetPolicyDigest(policy));
                                        var received = Assert.IsType<CistaNasV8SigningIdentityClient.V8ReceivedKey>(await receiver.ReadReceivedKeyAsync(binding, share, slot, pin, dynamicStop));
                                        var selected = Assert.Single(Assert.IsType<CistaNasV8SigningIdentityClient.V8ReceivedFileHintPage>(
                                            await receiver.ListReceivedFileHintsAsync(binding, received, dynamicStop, ct: dynamicStop)).Items);
                                        var file = new V8FileDekContext(deployment, browserCreation.VolumeId, selected.FileId, 1);
                                        var selectedScope = new V8PinnedReadScope(file, selected.ContentGeneration);
                                        using var held = await receiver.OpenDeliveredRecipientFileAsync(binding, received, selected,
                                            selectedScope, slotPassword, dynamicStop, dynamicStop, allowAuthenticatedRamCache: false);
                                        Assert.Equal(V8StockPgBrowserQualification.Oracle, await ReadAllAsync(held, dynamicStop));
                                        var originalKeys = (await secondWriterObjects.ListAsync(null, dynamicStop)).Order(StringComparer.Ordinal).ToArray();
                                        async Task<string> PhysicalDigest()
                                        {
                                            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                                            foreach (string key in originalKeys)
                                            {
                                                hash.AppendData(System.Text.Encoding.UTF8.GetBytes(key));
                                                byte[] body = Assert.IsType<byte[]>(await secondWriterObjects.ReadAsync(key, dynamicStop));
                                                hash.AppendData(SHA256.HashData(body));
                                            }
                                            return Convert.ToHexString(hash.GetHashAndReset());
                                        }
                                        string originalDigest = await PhysicalDigest();
                                        Assert.Equal(1, await competingDb.V8VolumeSlots.AsNoTracking().Where(x => x.SlotId == revokeSlot).Select(x => x.VolumeCount).SingleAsync(dynamicStop));
                                        using var other = new HttpClient(DynamicTrust()) { BaseAddress = origin };
                                        other.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", dynamicToken);
                                        string revokeRoute = $"/api/v8/receiver-slots/{revokeSlot:D}/volumes/{browserCreation.VolumeId:D}?epoch=1";
                                        using (var denied = await other.DeleteAsync(revokeRoute, dynamicStop)) Assert.Equal(HttpStatusCode.NotFound, denied.StatusCode);
                                        await V8StockPgBrowserQualification.RevokeAsync(origin,
                                            Convert.ToBase64String(SHA256.HashData(rsa.ExportSubjectPublicKeyInfo())), deployment,
                                            browserCreation.VolumeId, revokeSlot, enrollment.Card, receiverEnrollment.Card,
                                            newRecipientLogin, System.Text.Encoding.UTF8.GetString(slotPassword), dynamicStop);
                                        // The browser performed the first user-confirmed revoke. A
                                        // previously verified typed request remains idempotent.
                                        Assert.True(await receiver.RevokeReceivedVolumeAsync(binding, received, dynamicStop, dynamicStop));
                                        Assert.True(await receiver.RevokeReceivedVolumeAsync(binding, received, dynamicStop, dynamicStop));
                                        Assert.Equal(0, await competingDb.V8VolumeSlots.AsNoTracking().Where(x => x.SlotId == revokeSlot).Select(x => x.VolumeCount).SingleAsync(dynamicStop));
                                        var revoked = await competingDb.Set<V8SlotVolume>().AsNoTracking().SingleAsync(x => x.SlotId == revokeSlot && x.VolumeId == browserCreation.VolumeId, dynamicStop);
                                        Assert.True(revoked.IsRevoked); Assert.Null(revoked.SignedEnvelope);
                                        Assert.Null(await receiver.ReadReceivedKeyAsync(binding, share, slot, pin, dynamicStop));
                                        byte[] untouched = Enumerable.Repeat((byte)0xA6, 64).ToArray(), deniedBytes = untouched.ToArray();
                                        var deniedRead = await Assert.ThrowsAsync<HttpRequestException>(async () => { _ = await held.ReadAsync(0, deniedBytes, dynamicStop); });
                                        Assert.Equal(HttpStatusCode.NotFound, deniedRead.StatusCode); Assert.Equal(untouched, deniedBytes);
                                        Assert.Equal(originalKeys, (await secondWriterObjects.ListAsync(null, dynamicStop)).Order(StringComparer.Ordinal).ToArray());
                                        Assert.Equal(originalDigest, await PhysicalDigest());
                                        using var ownerOpened = V8OwnerPasswordBootstrap.Open(ownerVolume.Scope, ownerVolume.PasswordWrap, stockVolumePassword);
                                        byte[] ownerKey = ownerOpened.Borrow().ToArray();
                                        try
                                        {
                                            var revokeOwnerListing = Assert.IsType<V8VerifiedNamespace>(await dynamicClient.ListVerifiedOwnerNamespaceAsync(dynamicOwner,
                                                enrollment.Card, browserCreation.VolumeId, 1, ownerKey, dynamicStop, 1, dynamicStop));
                                            using var ownerReader = await dynamicClient.OpenVerifiedOwnerPinnedFileAsync(dynamicOwner, selectedScope,
                                                Assert.Single(revokeOwnerListing.Entries).VerifiedMetadata!, ownerKey, dynamicStop, dynamicStop);
                                            Assert.Equal(V8StockPgBrowserQualification.Oracle, await ReadAllAsync(ownerReader, dynamicStop));
                                        }
                                        finally { CryptographicOperations.ZeroMemory(ownerKey); }
                                        revokedBrowserSlot = revokeSlot;
                                        Console.WriteLine($"V8_RISK_RECIPIENT_REVOKE_PG ID=R-177 REAL_HTTPS_PG_S3 BROWSER_DELETE_TYPED_REPLAY_TWICE OLD_HANDLE_404 QUOTA_ONCE OBJECTS_SHA={originalDigest} OWNER_SHA={Convert.ToHexString(SHA256.HashData(V8StockPgBrowserQualification.Oracle))}");
                                    }
                                    finally { CryptographicOperations.ZeroMemory(slotPassword); }
                                }

#endif
                                // Exercise the same normal application upload path for many
                                // distinct files on the signed volume, not directory-only
                                // markers. Reuse the unlocked group only in RAM and derive
                                // independent disposable scoped signers from the same login.
                                byte[] manyGroup = dynamicUnlocked.Borrow().ToArray();
                                byte[] manyBase = Argon2idKdf.Derive(phrase, enrollment.Salt,
                                    timeCost: 4, memoryKiB: 65536, parallelism: 4, length: 32);
                                try
                                {
                                    var manyInitial = Assert.IsType<V8VerifiedNamespace>(await dynamicClient.ListVerifiedOwnerNamespaceAsync(dynamicOwner,
                                        enrollment.Card, dynamicVolumeId, 1, manyGroup, dynamicStop, 2, dynamicStop));
                                    var manyCapacity = Assert.IsType<V8OwnerWriterInitialCapacity>(await dynamicClient.ReadNormalWriterInitialCapacityAsync(
                                        dynamicOwner, dynamicVolumeId, dynamicStop));
                                    Assert.Equal(practicalRoots - manyInitial.Entries.Count, manyCapacity.AvailableInitialRoots);
                                    for (int n = 0; n < manyCapacity.AvailableInitialRoots; n++)
                                    {
                                        string name = $"normal-root-{n:D2}.bin";
                                        byte[] bytes = Enumerable.Range(0, 4096 + n).Select(i => (byte)(i * 17 + n * 23)).ToArray();
                                        using var signer = V8CommunicationIdentity.CreateScopedSignerFromArgonBase(manyBase, enrollment.Salt, 1, deployment, pin);
                                        using var upload = await dynamicClient.PrepareNormalOwnerStreamWithCryptoAsync(dynamicOwner, dynamicVolume,
                                            enrollment.Card, name, bytes.Length, null, null, manyInitial.CatalogRevision, manyGroup, signer,
                                            dynamicStop, dynamicStop);
                                        using var input = new MemoryStream(bytes, writable: false);
                                        var saved = await upload.SaveAsync(input, dynamicStop);
                                        Assert.Equal(1, saved.ContentGeneration);
                                        newRootOracle.Add(name, bytes);
                                    }
                                    var manyListing = Assert.IsType<V8VerifiedNamespace>(await dynamicClient.ListVerifiedOwnerNamespaceAsync(dynamicOwner,
                                        enrollment.Card, dynamicVolumeId, 1, manyGroup, dynamicStop, manyInitial.CatalogRevision, dynamicStop));
                                    Assert.Equal(practicalRoots, manyListing.Entries.Count);
                                    Assert.Equal(practicalRoots + 1, manyListing.CatalogRevision);
                                    using var groupHash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                                    foreach (var (name, bytes) in newRootOracle.OrderBy(kv => kv.Key, StringComparer.Ordinal))
                                    {
                                        var manyEntry = Assert.Single(manyListing.Entries, e => e.RelativePath == name);
                                        var saved = Assert.IsType<V8PinnedReadScope>(manyEntry.FileScope);
                                        using var manyReader = await dynamicClient.OpenVerifiedOwnerPinnedFileAsync(dynamicOwner, saved, manyEntry.VerifiedMetadata!,
                                            manyGroup, dynamicStop, dynamicStop);
                                        var actual = await ReadAllAsync(manyReader, dynamicStop);
                                        Assert.Equal(bytes, actual);
                                        groupHash.AppendData(actual);
                                    }
                                    var filled = Assert.IsType<V8OwnerWriterInitialCapacity>(await dynamicClient.ReadNormalWriterInitialCapacityAsync(
                                        dynamicOwner, dynamicVolumeId, dynamicStop));
                                    Assert.Equal(0, filled.AvailableInitialRoots);
                                    using var overflowSigner = V8CommunicationIdentity.CreateScopedSignerFromArgonBase(manyBase, enrollment.Salt, 1, deployment, pin);
                                    var rejected = await Assert.ThrowsAsync<V8InitialCapacityException>(() => dynamicClient.PrepareNormalOwnerStreamWithCryptoAsync(dynamicOwner,
                                        dynamicVolume, enrollment.Card, "normal-root-overflow.bin", 1, null, null, manyListing.CatalogRevision,
                                        manyGroup, overflowSigner, dynamicStop, dynamicStop));
                                    Assert.Equal(V8InitialCapacityFailure.NoReservationSlots, rejected.Failure);
                                    Assert.Equal(0, rejected.AvailableRoots);
                                    Assert.Equal(filled.InitialRootLimit, rejected.RootLimit);
                                    Assert.Equal(filled.MaxNewPlainLength, rejected.MaxBytes);
                                    Console.WriteLine($"V8_PG_NORMAL_MANY_ROOTS_32_NEW_FILES={newRootOracle.Count} OVERFLOW_REFUSED FULL_SHA={Convert.ToHexString(groupHash.GetHashAndReset())}");
                                }
                                finally { CryptographicOperations.ZeroMemory(manyBase); CryptographicOperations.ZeroMemory(manyGroup); }
                                // The full streamed-root pool must not consume the
                                // independently bounded inline admission pool. Both
                                // routes still share the same signed namespace.
                                byte[] inlineGroup = dynamicUnlocked.Borrow().ToArray();
                                try
                                {
                                    for (int n = 0; n < inlineRoots; n++)
                                    {
                                        string name = $"normal-inline-{n:D2}.bin";
                                        byte[] bytes = Enumerable.Range(0, 137 + n).Select(i => (byte)(i * 7 + n * 11)).ToArray();
                                        using var inlineInput = new MemoryStream(bytes, writable: false);
                                        var inlineDraft = await dynamicClient.PrepareNamedOwnerRootFileAsync(dynamicOwner, dynamicVolume, name,
                                            inlineInput, bytes.Length, stockVolumePassword, phrase, dynamicStop);
                                        await dynamicClient.BeginOwnerFileSaveAsync(dynamicOwner, inlineDraft, dynamicStop);
                                        for (int ordinal = 0; ordinal < inlineDraft.ChunkCount; ordinal++)
                                            await dynamicClient.StageOwnerFileChunkAsync(dynamicOwner, inlineDraft, ordinal, dynamicStop);
                                        Assert.Equal(new CistaNasV8SigningIdentityClient.OwnerFileSaveReceipt(1, false),
                                            await dynamicClient.CommitOwnerFileSaveAsync(dynamicOwner, inlineDraft, dynamicStop));
                                        inlineRootOracle.Add(name, bytes);
                                    }
                                    using var inlineOverflowSource = new MemoryStream([0x22], writable: false);
                                    var inlineOverflow = await dynamicClient.PrepareNamedOwnerRootFileAsync(dynamicOwner, dynamicVolume,
                                        "normal-inline-overflow.bin", inlineOverflowSource, 1, stockVolumePassword, phrase, dynamicStop);
                                    using var inlineRequest = new HttpRequestMessage(HttpMethod.Put,
                                        $"/api/v8/owner/volumes/{dynamicVolumeId:D}/files/{inlineOverflow.File.FileId:D}/named-saves/{inlineOverflow.SaveId:D}/admission?epoch=1");
                                    inlineRequest.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", dynamicToken);
                                    inlineRequest.Content = inlineOverflow.Admission();
                                    using var inlineRejected = await dynamicAuth.SendAsync(inlineRequest, dynamicStop);
                                    Assert.Equal(HttpStatusCode.TooManyRequests, inlineRejected.StatusCode);
                                    var inlineListing = Assert.IsType<V8VerifiedNamespace>(await dynamicClient.ListVerifiedOwnerNamespaceAsync(dynamicOwner,
                                        enrollment.Card, dynamicVolumeId, 1, inlineGroup, dynamicStop, practicalRoots + 1, dynamicStop));
                                    Assert.Equal(practicalRoots + inlineRoots, inlineListing.Entries.Count);
                                    Assert.Equal(practicalRoots + inlineRoots + 1, inlineListing.CatalogRevision);
                                    using var inlineHash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                                    foreach (var (name, bytes) in inlineRootOracle.OrderBy(kv => kv.Key, StringComparer.Ordinal))
                                    {
                                        var inlineEntry = Assert.Single(inlineListing.Entries, e => e.RelativePath == name);
                                        using var inlineReader = await dynamicClient.OpenVerifiedOwnerPinnedFileAsync(dynamicOwner, inlineEntry.FileScope!,
                                            inlineEntry.VerifiedMetadata!, inlineGroup, dynamicStop, dynamicStop);
                                        var inlineActual = await ReadAllAsync(inlineReader, dynamicStop);
                                        Assert.Equal(bytes, inlineActual);
                                        inlineHash.AppendData(inlineActual);
                                    }
                                    Console.WriteLine($"V8_PG_NORMAL_MIXED_ROOTS INLINE=17 STREAMED=32 OVERFLOW_REFUSED INLINE_FULL_SHA={Convert.ToHexString(inlineHash.GetHashAndReset())}");
                                }
                                finally { CryptographicOperations.ZeroMemory(inlineGroup); }
                                await StopStockPgProcessAsync(dynamicHost, dynamicStop);
                                Assert.Contains(dynamicLines, line => line.Contains("V8_PG_NORMAL_WRITER_DRAINED_ACTIVE_RETAINED", StringComparison.Ordinal));
                            }
                            finally
                            {
                                if (!dynamicHost.HasExited)
                                {
                                    dynamicHost.Kill(entireProcessTree: true);
                                    await dynamicHost.WaitForExitAsync();
                                }
                                dynamicHost.WaitForExit();
                                foreach (string line in dynamicLines.Where(line => line.StartsWith("V8_QA_RATE_LIMIT_REJECTED ROUTE=", StringComparison.Ordinal)))
                                    Console.WriteLine(line);
                            }
                        }
                        var dynamicActive = (await V8PostgreSqlWriterAdmission.InspectStoppedAsync(competingDb, secondWriterObjects, dynamicStop))!.Value;
                        Assert.True(dynamicActive.Matches); Assert.NotNull(dynamicActive.State.WriterId);
                        var dynamicFinalCuts = await V8PostgreSqlWriterAdmission.ReadCurrentPinnedCutsAsync(writerDb, priorPins, dynamicStop, allowSignedExtensions: true);
#if CISTANAS_PG_BROWSER_QA
                        Assert.Equal(5, dynamicFinalCuts.Length);
                        Assert.Equal(V8StockPgBrowserQualification.IncludesPhoto ? 2 : 1, Assert.Single(dynamicFinalCuts.Where(c => c.Expected.VolumeId == browserCreation.VolumeId)).Expected.CatalogRevision);
#else
                        Assert.Equal(4, dynamicFinalCuts.Length);
#endif
                        Assert.Equal(practicalRoots + inlineRoots + 1, Assert.Single(dynamicFinalCuts.Where(c => c.Expected.VolumeId == dynamicVolumeId)).Expected.CatalogRevision);
                        string dynamicSpool = Path.Combine(root.FullName, "dynamic-active.dump");
                        await using (var output = File.Create(dynamicSpool))
                            await ContainerAsync(null, output, "pg_dump", "-U", "fixture", "-Fc", "--no-owner", "--no-privileges", "-d", DbName("multi_writer"));
                        string dynamicPair = Path.Combine(root.FullName, "dynamic-close-pair");
                        await using (var input = File.OpenRead(dynamicSpool))
                            await V8QuiescedPostgreSqlPair.CaptureManyAsync(input, writerObjects, dynamicPair,
                                (dump, ct) => RestoreMulti(dump, "dynamic_close_verified", ct), dynamicFinalCuts, dynamicStop);
                        await using var dynamicDump = File.OpenRead(Path.Combine(dynamicPair, V8QuiescedPostgreSqlPair.DumpFile));
                        await using var dynamicDb = await RestoreMulti(dynamicDump, "dynamic_close_independent", dynamicStop);
                        var dynamicBootstrap = new V8VolumeBootstrap(dynamicDb);
                        Assert.Equal(new V8StoppedVaultVerifier.Report(3, 2, 3), await V8StoppedVaultVerifier.VerifyAsync(dynamicDb, deployment, dynamicStop));
                        var liveVaultConsent = await dynamicDb.Set<V8PasswordVaultConsentRecord>().AsNoTracking().SingleAsync(v => v.AccountId == newRecipient, dynamicStop);
                        Assert.True(liveVaultConsent.Enabled); Assert.Equal(3, liveVaultConsent.Revision);
                        var liveVault = await dynamicDb.Set<V8PasswordVaultRecord>().AsNoTracking().SingleAsync(v => v.AccountId == newRecipient, dynamicStop);
                        Assert.Equal(1, liveVault.Revision);
                        using (var independentlyOpenedVault = V8PasswordVaultCodec.Open(deployment, newRecipient, liveVault.Revision, vaultPassphrase, liveVault.Envelope))
                        {
                            byte[] independentlyOpenedSlot = Assert.IsType<byte[]>(independentlyOpenedVault.CopySecret(V8VaultSecretKind.Slot, newSlotId));
                            try { Assert.Equal(newSlotSecret, independentlyOpenedSlot); }
                            finally { CryptographicOperations.ZeroMemory(independentlyOpenedSlot); }
                        }
                        Console.WriteLine("V8_PG_STOCK_VAULT_INDEPENDENT RESTORED_ENVELOPE_CONSENT_REVISION SECRET_EQUAL");

                        var dynamicProof = Assert.IsType<V8SignedOwnerVolumeBootstrap>(await dynamicBootstrap.ReadVerifiedCreationAsync(deployment, dynamicVolumeId, pin, dynamicStop));
                        using var dynamicRestoredKey = V8OwnerPasswordBootstrap.Open(dynamicProof.Proof.Scope, dynamicProof.PasswordWrap, stockVolumePassword);
                        byte[] dynamicRestoredGroup = dynamicRestoredKey.Borrow().ToArray();
                        try
                        {
                            var dynamicObjects = new LocalStorageProvider(Path.Combine(dynamicPair, V8QuiescedLocalPair.ObjectsDirectory));
                            var dynamicSnapshot = Assert.IsType<V8NamespaceSnapshot>(await new V8NamespaceReadService(dynamicDb, dynamicObjects)
                                .ListAsync(deployment, dynamicVolumeId, 1, owner, null, dynamicStop));
                            var dynamicRestoredListing = V8NamespaceProjection.Open(dynamicSnapshot, deployment, dynamicVolumeId, 1, pin, enrollment.Card, dynamicRestoredGroup);
                            Assert.Equal(practicalRoots + inlineRoots, dynamicRestoredListing.Entries.Count);
                            Assert.Equal(practicalRoots + inlineRoots + 1, dynamicRestoredListing.CatalogRevision);
                            using (var groupHash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
                            {
                                foreach (var (name, bytes) in newRootOracle.OrderBy(kv => kv.Key, StringComparer.Ordinal))
                                {
                                    var manyEntry = Assert.Single(dynamicRestoredListing.Entries, e => e.RelativePath == name);
                                    var manyScope = Assert.IsType<V8PinnedReadScope>(manyEntry.FileScope);
                                    Assert.Equal(1, manyScope.ContentGeneration);
                                    var manyDescriptor = Assert.IsType<V8SequentialCommitIntent>(await new V8SequentialCommittedReadService(dynamicDb)
                                        .DescribeNamedOwnForAccountAsync(manyScope, owner, dynamicStop));
                                    var manyLayout = V8ReadManifestCommitment.OpenVerifiedLayout(manyScope, manyEntry.VerifiedMetadata!, manyDescriptor.Dek,
                                        dynamicRestoredGroup, manyDescriptor.Objects.Select(c => new V8PinnedChunkMetadata(c.Ordinal, 0, c.CiphertextSha256)).ToArray());
                                    using var manyReader = V8PinnedFileReader.Open(manyScope, manyLayout, dynamicRestoredGroup, async (request, dst, ct) =>
                                    {
                                        byte[] body = Assert.IsType<byte[]>(await dynamicObjects.ReadAsync(
                                            V8SequentialStagingService.ObjectKey(manyDescriptor.Reservation, request.Ordinal), ct));
                                        body.AsSpan().CopyTo(dst.Span); return new(request, body.Length);
                                    }, dynamicStop);
                                    var actual = await ReadAllAsync(manyReader, dynamicStop);
                                    Assert.Equal(bytes, actual);
                                    groupHash.AppendData(actual);
                                }
                                Console.WriteLine($"V8_PG_NORMAL_MANY_ROOTS_32_INDEPENDENT_NEW_FILES={newRootOracle.Count} FULL_SHA={Convert.ToHexString(groupHash.GetHashAndReset())}");
                            }
                            Assert.Equal(practicalRoots + inlineRoots, await dynamicDb.Set<V8FileDescriptorRecord>().CountAsync(f =>
                                f.DeploymentId == deployment && f.VolumeId == dynamicVolumeId, dynamicStop));
                            Assert.Equal(inlineRoots, await dynamicDb.Set<V8UploadAdmissionRecord>().CountAsync(a =>
                                a.DeploymentId == deployment && a.VolumeId == dynamicVolumeId, dynamicStop));
                            using (var inlineHash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
                            {
                                foreach (var (name, bytes) in inlineRootOracle.OrderBy(kv => kv.Key, StringComparer.Ordinal))
                                {
                                    var inlineEntry = Assert.Single(dynamicRestoredListing.Entries, e => e.RelativePath == name);
                                    var inlineScope = Assert.IsType<V8PinnedReadScope>(inlineEntry.FileScope);
                                    Assert.Equal(1, inlineScope.ContentGeneration);
                                    var inlineDescriptor = Assert.IsType<V8FileDescriptor>(await new V8FileDescriptorStore(dynamicDb)
                                        .ReadCommittedOwnAsync(inlineScope.File, owner, 1, dynamicStop));
                                    var inlineManifest = Assert.IsType<V8StagedObjectManifest>(inlineDescriptor.Manifest);
                                    var inlineLayout = V8ReadManifestCommitment.OpenVerifiedLayout(inlineScope, inlineEntry.VerifiedMetadata!, inlineDescriptor.Dek,
                                        dynamicRestoredGroup, inlineManifest.Chunks.Select(c => new V8PinnedChunkMetadata(c.Ordinal, 0, Convert.ToHexString(c.Sha256))).ToArray());
                                    using var inlineReader = V8PinnedFileReader.Open(inlineScope, inlineLayout, dynamicRestoredGroup,
                                        async (request, dst, ct) =>
                                        {
                                            byte[] body = Assert.IsType<byte[]>(await dynamicObjects.ReadAsync(inlineManifest.Key(inlineScope.File, request.Ordinal), ct));
                                            body.AsSpan().CopyTo(dst.Span); return new(request, body.Length);
                                        }, dynamicStop);
                                    var inlineActual = await ReadAllAsync(inlineReader, dynamicStop);
                                    Assert.Equal(bytes, inlineActual);
                                    inlineHash.AppendData(inlineActual);
                                }
                                Console.WriteLine($"V8_PG_NORMAL_MIXED_ROOTS_INDEPENDENT INLINE=17 STREAMED=32 INLINE_FULL_SHA={Convert.ToHexString(inlineHash.GetHashAndReset())}");
                            }
                            Assert.Equal(practicalRoots + 1, await dynamicDb.Set<V8SequentialAdmissionRecord>().CountAsync(a =>
                                a.DeploymentId == deployment && a.VolumeId == dynamicVolumeId, dynamicStop));
                            var dynamicRestoredEntry = Assert.Single(dynamicRestoredListing.Entries.Where(e => e.RelativePath == dynamicFileName));
                            var dynamicScope = Assert.IsType<V8PinnedReadScope>(dynamicRestoredEntry.FileScope); Assert.Equal(2, dynamicScope.ContentGeneration);
                            var dynamicDescriptor = Assert.IsType<V8SequentialCommitIntent>(await new V8SequentialCommittedReadService(dynamicDb)
                                .DescribeNamedOwnForAccountAsync(dynamicScope, owner, dynamicStop));
                            var dynamicLayout = V8ReadManifestCommitment.OpenVerifiedLayout(dynamicScope, dynamicRestoredEntry.VerifiedMetadata!, dynamicDescriptor.Dek,
                                dynamicRestoredGroup, dynamicDescriptor.Objects.Select(c => new V8PinnedChunkMetadata(c.Ordinal, 0, c.CiphertextSha256)).ToArray());
                            using var dynamicRestoredReader = V8PinnedFileReader.Open(dynamicScope, dynamicLayout, dynamicRestoredGroup, async (request, dst, ct) =>
                            {
                                byte[] body = Assert.IsType<byte[]>(await dynamicObjects.ReadAsync(V8SequentialStagingService.ObjectKey(dynamicDescriptor.Reservation, request.Ordinal), ct));
                                body.AsSpan().CopyTo(dst.Span); return new(request, body.Length);
                            }, dynamicStop);
                            Assert.Equal(dynamicG2, await ReadAllAsync(dynamicRestoredReader, dynamicStop));
                            var dynamicCanonical = await dynamicDb.Set<V8FileDescriptorRecord>().AsNoTracking()
                                .SingleAsync(r => r.DeploymentId == deployment && r.VolumeId == dynamicVolumeId
                                    && r.FileId == dynamicScope.File.FileId, dynamicStop);
                            Assert.True(V8InitialNameLineage.TryRead(dynamicCanonical, out var historicalLineage));
                            var historicalLarge = Assert.IsType<V8SequentialCommitIntent>(await V8RetainedInitialStreamProof.ReadAsync(
                                dynamicDb, dynamicScope.File, historicalLineage!, pin, enrollment.Card, dynamicStop));
                            var historicalLayout = V8ReadManifestCommitment.OpenVerifiedLayout(historicalLarge.Reservation.Target,
                                historicalLarge.EncryptedMetadata, historicalLarge.Dek, dynamicRestoredGroup,
                                historicalLarge.Objects.Select(c => new V8PinnedChunkMetadata(c.Ordinal, 0, c.CiphertextSha256)).ToArray());
                            using var historicalReader = V8PinnedFileReader.Open(historicalLarge.Reservation.Target, historicalLayout, dynamicRestoredGroup,
                                async (request, dst, ct) =>
                                {
                                    byte[] body = Assert.IsType<byte[]>(await dynamicObjects.ReadAsync(V8SequentialStagingService.ObjectKey(historicalLarge.Reservation, request.Ordinal), ct));
                                    body.AsSpan().CopyTo(dst.Span); return new(request, body.Length);
                                }, dynamicStop);
                            byte[] historicalBytes = await ReadAllAsync(historicalReader, dynamicStop);
                            Assert.Equal(dynamicG1, historicalBytes);
                            Console.WriteLine("V8_PG_RECOVERABLE_CAPACITY INDEPENDENT_RESTORED_G1_FULL_SHA=" + Convert.ToHexString(SHA256.HashData(historicalBytes)));
#if CISTANAS_PG_BROWSER_QA || CISTANAS_PG_NATIVE_QA
                            if (nativeGui)
                            {
                                var guiEntry = Assert.Single(dynamicRestoredListing.Entries.Where(e =>
                                    e.RelativePath == V8StockPgNativeGuiQualification.FileName));
                                var guiScope = Assert.IsType<V8PinnedReadScope>(guiEntry.FileScope);
                                Assert.Equal(1, guiScope.ContentGeneration);
                                var guiDescriptor = Assert.IsType<V8SequentialCommitIntent>(await new V8SequentialCommittedReadService(dynamicDb)
                                    .DescribeNamedOwnForAccountAsync(guiScope, owner, dynamicStop));
                                var guiLayout = V8ReadManifestCommitment.OpenVerifiedLayout(guiScope, guiEntry.VerifiedMetadata!, guiDescriptor.Dek,
                                    dynamicRestoredGroup, guiDescriptor.Objects.Select(c => new V8PinnedChunkMetadata(c.Ordinal, 0, c.CiphertextSha256)).ToArray());
                                using var guiReader = V8PinnedFileReader.Open(guiScope, guiLayout, dynamicRestoredGroup, async (request, dst, ct) =>
                                {
                                    byte[] body = Assert.IsType<byte[]>(await dynamicObjects.ReadAsync(V8SequentialStagingService.ObjectKey(guiDescriptor.Reservation, request.Ordinal), ct));
                                    body.AsSpan().CopyTo(dst.Span); return new(request, body.Length);
                                }, dynamicStop);
                                byte[] guiBytes = await ReadAllAsync(guiReader, dynamicStop);
                                Assert.Equal(V8StockPgNativeGuiQualification.Oracle(), guiBytes);
                                Console.WriteLine($"V8_PG_NATIVE_GUI_INDEPENDENT_RESTORE FULL_SHA={Convert.ToHexString(SHA256.HashData(guiBytes))}");
                            }
#endif
                        }
                        finally { CryptographicOperations.ZeroMemory(dynamicRestoredGroup); }
#if CISTANAS_PG_BROWSER_QA
                        // Independent official PG dump + local immutable copy, not the browser's live origin.
                        var browserProof = Assert.IsType<V8SignedOwnerVolumeBootstrap>(await dynamicBootstrap.ReadVerifiedCreationAsync(
                            deployment, browserCreation.VolumeId, pin, dynamicStop));
                        using var browserOwnerOpened = V8OwnerPasswordBootstrap.Open(browserProof.Proof.Scope, browserProof.PasswordWrap, stockVolumePassword);
                        var browserReceiver = Assert.IsType<V8IdentityEnrollment>(newEnrollment);
                        var browserRecipientPin = new V8SlotSignerPin(newRecipient, browserReceiver.Card.Fingerprint);
                        var browserSlot = Assert.IsType<V8ReceiverSlotRegistration>(await new V8VolumeSlotRegistry(dynamicDb)
                            .ReadOwnAsync(newRecipient, deployment, browserCreation.SlotId, dynamicStop));
                        var browserEnvelope = Assert.IsType<V8SignedOwnerAttachment>(JsonSerializer.Deserialize<V8SignedOwnerAttachment>(
                            Assert.IsType<byte[]>(await new V8VolumeSlotRegistry(dynamicDb).ReadEnvelopeAsync(deployment,
                                newRecipient, browserCreation.SlotId, browserCreation.VolumeId, 1, dynamicStop))));
                        var browserShareScope = new V8SlotGroupKeyScope(deployment, browserCreation.SlotId, browserCreation.VolumeId, owner, 1, 1,
                            V8SlotSignatures.GetPolicyDigest(browserSlot.Policy));
                        byte[] browserSlotPassword = System.Text.Encoding.UTF8.GetBytes(V8StockPgBrowserQualification.SlotPassword), browserRecipientKey = [];
                        try
                        {
                            browserRecipientKey = V8SlotGroupKeyEnvelope.OpenForRecipient(browserSlotPassword, browserShareScope, browserSlot.Policy,
                                browserSlot.PolicySignature, browserRecipientPin, browserReceiver.Card.SigningPublicKey,
                                browserSlot.SlotEncryptionPublicKey, browserEnvelope.Attachment, browserEnvelope.Signature, enrollment.Card.SigningPublicKey);
                            Assert.True(browserOwnerOpened.Borrow().SequenceEqual(browserRecipientKey));
                            var browserObjects = new LocalStorageProvider(Path.Combine(dynamicPair, V8QuiescedLocalPair.ObjectsDirectory));
                            var browserSnapshot = Assert.IsType<V8NamespaceSnapshot>(await new V8NamespaceReadService(dynamicDb, browserObjects)
                                .ListAsync(deployment, browserCreation.VolumeId, 1, owner, null, dynamicStop));
                            var browserListing = V8NamespaceProjection.Open(browserSnapshot, deployment, browserCreation.VolumeId, 1, pin, enrollment.Card, browserRecipientKey);
                            var browserEntry = Assert.Single(browserListing.Entries.Where(e => e.RelativePath == V8StockPgBrowserQualification.FileName));
                            var browserScope = Assert.IsType<V8PinnedReadScope>(browserEntry.FileScope); Assert.Equal(1, browserScope.ContentGeneration);
                            var browserDescriptor = Assert.IsType<V8SequentialCommitIntent>(await new V8SequentialCommittedReadService(dynamicDb)
                                .DescribeNamedOwnForAccountAsync(browserScope, owner, dynamicStop));
                            var browserLayout = V8ReadManifestCommitment.OpenVerifiedLayout(browserScope, browserEntry.VerifiedMetadata!,
                                browserDescriptor.Dek, browserRecipientKey, browserDescriptor.Objects.Select(c => new V8PinnedChunkMetadata(c.Ordinal, 0, c.CiphertextSha256)).ToArray());
                            using var browserRestoredReader = V8PinnedFileReader.Open(browserScope, browserLayout, browserRecipientKey, async (request, dst, ct) =>
                            {
                                byte[] body = Assert.IsType<byte[]>(await browserObjects.ReadAsync(
                                    V8SequentialStagingService.ObjectKey(browserDescriptor.Reservation, request.Ordinal), ct));
                                body.AsSpan().CopyTo(dst.Span); return new(request, body.Length);
                            }, dynamicStop);
                            Assert.Equal(V8StockPgBrowserQualification.Oracle, await ReadAllAsync(browserRestoredReader, dynamicStop));
                            Console.WriteLine($"V8_PG_BROWSER_INDEPENDENT_RESTORE SIGNED_VOLUME_SLOT_ATTACHMENT KEY_EQUAL FULL_SHA={Convert.ToHexString(SHA256.HashData(V8StockPgBrowserQualification.Oracle))}");
                            if (V8StockPgBrowserQualification.IncludesPhoto)
                            {
                                var photoEntry = Assert.Single(browserListing.Entries.Where(e => e.RelativePath == V8StockPgBrowserQualification.PhotoName));
                                var photoScope = Assert.IsType<V8PinnedReadScope>(photoEntry.FileScope); Assert.Equal(1, photoScope.ContentGeneration);
                                var photoDescriptor = Assert.IsType<V8SequentialCommitIntent>(await new V8SequentialCommittedReadService(dynamicDb)
                                    .DescribeNamedOwnForAccountAsync(photoScope, owner, dynamicStop));
                                var photoLayout = V8ReadManifestCommitment.OpenVerifiedLayout(photoScope, photoEntry.VerifiedMetadata!,
                                    photoDescriptor.Dek, browserRecipientKey, photoDescriptor.Objects.Select(c => new V8PinnedChunkMetadata(c.Ordinal, 0, c.CiphertextSha256)).ToArray());
                                using var photoReader = V8PinnedFileReader.Open(photoScope, photoLayout, browserRecipientKey, async (request, dst, ct) =>
                                {
                                    byte[] body = Assert.IsType<byte[]>(await browserObjects.ReadAsync(
                                        V8SequentialStagingService.ObjectKey(photoDescriptor.Reservation, request.Ordinal), ct));
                                    body.AsSpan().CopyTo(dst.Span); return new(request, body.Length);
                                }, dynamicStop);
                                Assert.Equal(V8StockPgBrowserQualification.PhotoOracle, await ReadAllAsync(photoReader, dynamicStop));
                                Console.WriteLine($"V8_R296_PG_BROWSER_PHOTO_INDEPENDENT_RESTORE FULL_SHA={Convert.ToHexString(SHA256.HashData(V8StockPgBrowserQualification.PhotoOracle))}");
                            }
                            if (revokedBrowserSlot is Guid removed)
                            {
                                var revoked = await dynamicDb.Set<V8SlotVolume>().AsNoTracking().SingleAsync(x =>
                                    x.SlotId == removed && x.VolumeId == browserCreation.VolumeId, dynamicStop);
                                Assert.True(revoked.IsRevoked); Assert.Null(revoked.SignedEnvelope);
                                Assert.Equal(0, await dynamicDb.V8VolumeSlots.AsNoTracking().Where(x => x.SlotId == removed).Select(x => x.VolumeCount).SingleAsync(dynamicStop));
                                Assert.Null(await new V8VolumeSlotRegistry(dynamicDb).ReadEnvelopeAsync(deployment,
                                    newRecipient, removed, browserCreation.VolumeId, 1, dynamicStop));
                                Console.WriteLine($"V8_RISK_RECIPIENT_REVOKE_PG INDEPENDENT_RESTORE REVOKED_SLOT_DENIED ORIGINAL_SLOT_FULL_SHA={Convert.ToHexString(SHA256.HashData(V8StockPgBrowserQualification.Oracle))}");
                            }

                        }
                        finally { CryptographicOperations.ZeroMemory(browserSlotPassword); CryptographicOperations.ZeroMemory(browserRecipientKey); }
#endif
                        await WriteCutsAsync(priorCutsJson, expanded, dynamicStop); await WriteCutsAsync(pgCutsJson, dynamicFinalCuts, dynamicStop);
                        await RunPgOperatorAsync(V8PostgreSqlWriterOperatorCommand.Close, dynamicDb, dynamicPair, 0, true,
                            dynamicActive.State.WriterId!.Value, dynamicActive.State.Revision, priorCutsJson);
                        var dynamicClosed = (await V8PostgreSqlWriterAdmission.InspectStoppedAsync(competingDb, secondWriterObjects, dynamicStop))!.Value;
                        Assert.True(dynamicClosed.Matches); Assert.Null(dynamicClosed.State.WriterId);
                        Assert.Equal(V8PostgreSqlWriterAdmission.OwnerSetDigest(dynamicFinalCuts), dynamicClosed.State.VerifiedOwnerSetSha256);
                        expanded = dynamicFinalCuts;
                        closedRow = await competingDb.Set<V8LocalWriterAdmissionRecord>().AsNoTracking().SingleAsync(dynamicStop);
                        Console.WriteLine($"V8_PG_DYNAMIC_SIGNED_STOCK CREATE EXACT_REPLAY UNPINNED_UNSIGNED_REFUSED G2_FULL_SHA={Convert.ToHexString(SHA256.HashData(dynamicG2))} INDEPENDENT_RESTORE FRESH_CLOSE");

                        ProcessStartInfo DynamicConfiguration()
                        {
                            var config = StockPgConfiguration();
                            config.Environment["CistaNas__V8__NormalPostgreSqlWriteServing__DynamicSignedVolumeCreationEnabled"] = "true";
                            config.Environment["CistaNas__V8__NormalPostgreSqlWriteServing__RequireSignedVolumeCreationProofs"] = "true";
                            config.Environment["CistaNas__V8__NormalPostgreSqlWriteServing__MaxInitialFileBytes"] = "33554432";
                            config.Environment["CistaNas__V8__NormalPostgreSqlWriteServing__MaxRetainedInitialRoots"] = practicalRoots.ToString(System.Globalization.CultureInfo.InvariantCulture);
                            config.Environment["CistaNas__V8__NormalPostgreSqlWriteServing__MaxRetainedInlineSaves"] = inlineRoots.ToString(System.Globalization.CultureInfo.InvariantCulture);
                            config.Environment["CistaNas__V8__NormalPostgreSqlWriteServing__MaxRetainedDifferentialSaves"] = "64";
                            config.Environment["CistaNas__V8__NormalPostgreSqlWriteServing__MaxDifferentialChangedChunks"] = "32";
                            config.Environment["CistaNas__V8__NormalPostgreSqlWriteServing__MaxRetainedDifferentialChangedBytes"] = "134217728";
                            config.Environment["CistaNas__V8__NormalPostgreSqlWriteServing__VerificationMaxCiphertextBytes"] = "68719476736";
                            config.Environment["CistaNas__V8__NormalPostgreSqlWriteServing__VerificationTimeoutSeconds"] = "300";
#if CISTANAS_PG_BROWSER_QA
                            // Same stock-build web root as the independently qualified SQLite browser fixture.
                            // The source build's bin directory contains the server DLL, not the WASM index/assets.
                            config.Environment["ASPNETCORE_ENVIRONMENT"] = "Production";
                            string browserRoot = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(program)!, "..", "..", "..", "wwwroot"));
                            Assert.True(File.Exists(Path.Combine(browserRoot, "index.html")));
                            config.Environment["ASPNETCORE_WEBROOT"] = browserRoot;
#endif

                            config.Environment["CistaNas__V8__NormalPostgreSqlWriteServing__PasswordVaultControlPlaneEnabled"] = "true";
                            return config;
                        }


                        Task WriteCutsAsync(string path, IReadOnlyList<V8QuiescedLocalPair.VolumeCut> cutsToWrite, CancellationToken? tokenOverride = null) => File.WriteAllTextAsync(path,
                            JsonSerializer.Serialize(cutsToWrite.Select(c => new
                            {
                                deploymentId = c.Expected.DeploymentId.ToString("D"), volumeId = c.Expected.VolumeId.ToString("D"),
                                keyEpoch = c.Expected.KeyEpoch, catalogRevision = c.Expected.CatalogRevision,
                                ownerId = c.IndependentlyPinnedOwner.UserId, ownerFingerprint = c.IndependentlyPinnedOwner.Fingerprint,
                            })), tokenOverride ?? stop);
                        // Simulate an incomplete DB/provider pair on the disposable
                        // prefix only. Never reset the marker or credit the storage.
                        byte[] exactMarker = Assert.IsType<byte[]>(await V8WriterStorageAdmission.ReadAsync(secondWriterObjects, default));
                        Assert.True(await V8WriterStorageAdmission.CompareExchangeAsync(secondWriterObjects, exactMarker, [0x01], default));
                        Assert.Null(await V8PostgreSqlWriterAdmission.TryAcquireStoppedAsync(competingDb, secondWriterObjects,
                            expanded, true, budget));
                        Assert.Equal(closedRow.Revision, (await competingDb.Set<V8LocalWriterAdmissionRecord>().AsNoTracking().SingleAsync()).Revision);
                        Assert.Equal(sourceLogical, await V8PostgreSqlLogicalCut.ComputeAsync(recoveredDb));
                        Assert.Equal(5, (await srcObjects.ListAsync(null)).Count);
                        Console.WriteLine("V8_PG_SEAWEED_TWO_SIDED_CLAIM SINGLE_ACQUIRE ACTIVE_RESTART_REFUSED OLD_BACKUP_REFUSED FRESH_PAIR_CLOSED MISMATCH_REFUSED RETAINED_SOURCE_UNCHANGED");

                        async Task RunPgOperatorAsync(string action, AppDbContext retainedDb, string retainedPair, int expectedExit,
                            bool confirmStop, Guid? writer = null, Guid? rev = null, string? priorPath = null)
                        {
                            var spec = new ProcessStartInfo("dotnet") { UseShellExecute = false, RedirectStandardOutput = true,
                                RedirectStandardError = true, WorkingDirectory = Path.GetDirectoryName(program)! };
                            spec.ArgumentList.Add(program); spec.ArgumentList.Add(action);
                            if (confirmStop) spec.ArgumentList.Add("--confirm-all-writers-stopped-and-drained");
                            if (action != V8PostgreSqlWriterOperatorCommand.Inspect)
                            {
                                foreach (var value in new[] { "--retained-pair", retainedPair, "--cuts-json", pgCutsJson,
                                    "--confirm-source-retained", "--confirm-retained-db-restored-from-dump", "--qualify-compatible-s3" }) spec.ArgumentList.Add(value);
                                foreach (var value in new[] { "--max-ciphertext-bytes", "68719476736", "--verification-timeout-seconds", "300" })
                                    spec.ArgumentList.Add(value);
                                if (writer is Guid w && rev is Guid r)
                                    foreach (var value in new[] { "--expected-writer-id", w.ToString("D"), "--expected-revision", r.ToString("D") }) spec.ArgumentList.Add(value);
                                if (priorPath is not null) { spec.ArgumentList.Add("--prior-cuts-json"); spec.ArgumentList.Add(priorPath); }
                            }
                            spec.Environment["CistaNas__Database__Provider"] = "postgresql";
                            spec.Environment["CistaNas__Database__ConnectionString"] = writerDb.Database.GetConnectionString()!;
                            spec.Environment["CISTANAS_V8_RETAINED_PG_CONNECTION"] = retainedDb.Database.GetConnectionString()!;
                            spec.Environment["CistaNas__V8__NormalPostgreSqlWriteServing__RequireSignedVolumeCreationProofs"] = "true";
                            spec.Environment["CistaNas__Storage__Provider"] = "s3";
                            spec.Environment["CistaNas__Storage__BucketOrContainer"] = "paired-multi-fixture";
                            spec.Environment["CistaNas__Storage__RegionOrConnectionString"] = "us-east-1";
                            spec.Environment["CistaNas__Storage__EndpointOverride"] = Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_SEAWEED")!;
                            spec.Environment["CistaNas__Storage__PathPrefix"] = "paired-multi/" + deployment.ToString("N") + "-writer";
                            spec.Environment["CistaNas__Storage__EnableImmutableCreate"] = "true";
                            spec.Environment["AWS_ACCESS_KEY_ID"] = Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_SEAWEED_ACCESS")!;
                            spec.Environment["AWS_SECRET_ACCESS_KEY"] = Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_SEAWEED_SECRET")!;
                            spec.Environment.Remove("AWS_SESSION_TOKEN");
                            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(90));
                            using var process = Process.Start(spec) ?? throw new IOException("Could not start offline PG operator fixture.");
                            try
                            {
                                Task<string> stdout = process.StandardOutput.ReadToEndAsync(timeout.Token);
                                Task<string> stderr = process.StandardError.ReadToEndAsync(timeout.Token);
                                await Task.WhenAll(process.WaitForExitAsync(timeout.Token), stdout, stderr);
                                Assert.Equal(expectedExit, process.ExitCode);
                                Assert.DoesNotContain("Now listening on:", await stdout);
                                if (expectedExit == 0)
                                {
                                    using var result = JsonDocument.Parse(await stdout);
                                    if (action == V8PostgreSqlWriterOperatorCommand.Inspect) Assert.True(result.RootElement.GetProperty("storageMatches").GetBoolean());
                                    else Assert.True(result.RootElement.GetProperty(action == V8PostgreSqlWriterOperatorCommand.Prepare ? "prepared" : "closed").GetBoolean());
                                }
                            }
                            finally { if (!process.HasExited) { process.Kill(entireProcessTree: true); await process.WaitForExitAsync(); } }
                        }
                    }
                    catch { await recoveredDb.DisposeAsync(); throw; }
                }
                Assert.False(Directory.Exists(omitted));
                Assert.False(Directory.Exists(wrong));
                Assert.Equal(2, recovery.Length);
                Assert.Equal(5, recovery.Sum(x => x.Report.Objects));
                Assert.All(recovery, x => Assert.Equal(64, x.Report.ReferencedCiphertextSetSha256!.Length));
                Assert.Equal(5, (await objects.ListAsync(null)).Count);
                await using var db = recoveredDb;
                await OpenPairAsync(db, objects, g1, 1);
                var snapshot = Assert.IsType<V8NamespaceSnapshot>(await new V8NamespaceReadService(db, objects)
                    .ListAsync(deployment, otherVolume, 1, owner, null, default));
                var listing = V8NamespaceProjection.Open(snapshot, deployment, otherVolume, 1, pin, enrollment.Card, otherGroup);
                var entry = Assert.Single(listing.Entries);
                Assert.Equal("other-volume.bin", entry.RelativePath);
                var scope = Assert.IsType<V8PinnedReadScope>(entry.FileScope);
                Assert.Equal(new V8PinnedReadScope(otherFile, 1), scope);
                var descriptor = Assert.IsType<V8FileDescriptor>(await new V8FileDescriptorStore(db)
                    .ReadCommittedOwnAsync(scope.File, owner, 1));
                var manifest = descriptor.Manifest!;
                var layout = V8ReadManifestCommitment.OpenVerifiedLayout(scope, entry.VerifiedMetadata!, descriptor.Dek,
                    otherGroup, manifest.Chunks.Select(c => new V8PinnedChunkMetadata(c.Ordinal, 0, Convert.ToHexString(c.Sha256))).ToArray());
                using var reader = V8PinnedFileReader.Open(scope, layout, otherGroup, async (request, dst, ct) =>
                {
                    byte[] encrypted = Assert.IsType<byte[]>(await objects.ReadAsync(manifest.Key(scope.File, request.Ordinal), ct));
                    encrypted.AsSpan().CopyTo(dst.Span);
                    return new(request, encrypted.Length);
                }, liveRead.Token);
                byte[] observed = new byte[otherBytes.Length];
                Assert.Equal(otherBytes.Length, reader.Length);
                Assert.Equal(otherBytes.Length, await reader.ReadAsync(0, observed));
                Assert.Equal(SHA256.HashData(otherBytes), SHA256.HashData(observed));
                Console.WriteLine($"V8_STOPPED_MULTI_{(pg ? "PG_SEAWEED" : "SQLITE")}_PAIR VOLUMES=2 OBJECTS=5 FIRST_SHA={Convert.ToHexString(SHA256.HashData(g1))} SECOND_SHA={Convert.ToHexString(SHA256.HashData(observed))} MISSING_AND_WRONG_CUT_REFUSED");
                await VerifyLargeBudgetAsync(otherVolume, otherGroup);

            }
            finally { CryptographicOperations.ZeroMemory(otherGroup); CryptographicOperations.ZeroMemory(recipientSecret); CryptographicOperations.ZeroMemory(slotSecret); CryptographicOperations.ZeroMemory(newRecipientSecret); CryptographicOperations.ZeroMemory(newSlotSecret); CryptographicOperations.ZeroMemory(vaultPassphrase); }
        }

        async Task VerifyLargeBudgetAsync(Guid otherVolume, byte[] otherGroup)
        {
            const int length = 3 * 1024 * 1024 + 512 * 1024 + 37;
            const int chunkBytes = 1024 * 1024 - 44;
            var expectedFiles = new List<(V8FileDekContext File, byte[] Sha)>();
            // Real authenticated ciphertext, within each existing writer's tiny
            // geometry/capacity, but the aggregate stopped cut exceeds 64 MiB.
            await using (var source = Open("src"))
            {
                foreach (var vol in new[] { volume, otherVolume })
                    for (int i = 0; i < 10; i++)
                    {
                        var file = new V8FileDekContext(deployment, vol, Guid.NewGuid(), 1);
                        var bytes = new byte[length];
                        for (int j = 0; j < bytes.Length; j++) bytes[j] = (byte)((j * 37 + i * 17) ^ (j >> 11));
                        try
                        {
                            await CommitAsync(source, file, 0, bytes, $"large-pair-{i}.bin",
                                volumeGroup: vol == volume ? group : otherGroup, chunkSize: chunkBytes);
                            expectedFiles.Add((file, SHA256.HashData(bytes)));
                        }
                        finally { CryptographicOperations.ZeroMemory(bytes); }
                    }
            }
            var cuts = new[] { new V8QuiescedLocalPair.VolumeCut(new(deployment, volume, 1, 13), pin),
                new V8QuiescedLocalPair.VolumeCut(new(deployment, otherVolume, 1, 11), pin) };
            var budget = new V8PairVerificationBudget(80L * 1024 * 1024, TimeSpan.FromMinutes(5));
            string denied = Path.Combine(root.FullName, "large-budget-default-denied");
            string captured = Path.Combine(root.FullName, "large-budget-captured");
            string restored = Path.Combine(root.FullName, "large-budget-restored");
            V8QuiescedLocalPair.VolumeReport[] reports;
            AppDbContext restoredDb;
            LocalStorageProvider restoredObjects;
            using var cancel = new CancellationTokenSource(TimeSpan.FromMinutes(10));
            if (!pg)
            {
                string sourceRoot = Path.Combine(root.FullName, "src");
                await Assert.ThrowsAsync<InvalidDataException>(() => V8QuiescedLocalPair.CopyManyAsync(
                    SqlitePath("src"), sourceRoot, denied, cuts, cancel.Token));
                Assert.False(Directory.Exists(denied));
                Assert.Empty(Directory.EnumerateDirectories(root.FullName, ".v8-pair-tmp-*"));
                string cutsFile = Path.Combine(root.FullName, "large-budget-public-cuts.json");
                await File.WriteAllTextAsync(cutsFile, JsonSerializer.Serialize(cuts.Select(c => new
                {
                    deploymentId = c.Expected.DeploymentId.ToString("D"), volumeId = c.Expected.VolumeId.ToString("D"),
                    keyEpoch = c.Expected.KeyEpoch, catalogRevision = c.Expected.CatalogRevision,
                    ownerId = c.IndependentlyPinnedOwner.UserId, ownerFingerprint = c.IndependentlyPinnedOwner.Fingerprint,
                })), cancel.Token);
                string[] argv = [V8StoppedBackupPairCommand.Name, "--database", SqlitePath("src"), "--objects-root", sourceRoot,
                    "--output", captured, "--cuts-json", cutsFile, "--confirm-stopped-and-drained"];
                await RunOperatorAsync([.. argv, "--max-ciphertext-bytes", "83886080"], 2);
                Assert.False(Directory.Exists(captured));
                await RunOperatorAsync([.. argv, "--max-ciphertext-bytes", "83886080", "--verification-timeout-seconds", "300"], 0);

                async Task RunOperatorAsync(string[] arguments, int expectedExit)
                {
                    string? program = Environment.GetEnvironmentVariable("CISTANAS_QA_V8_PAIR_PROGRAM_DLL");
                    if (program is null)
                    {
                        Assert.Equal(expectedExit, await V8StoppedBackupPairCommand.RunAsync(arguments));
                        return;
                    }
                    Assert.True(Path.IsPathFullyQualified(program) && File.Exists(program));
                    var start = new ProcessStartInfo("dotnet") { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
                    start.ArgumentList.Add(program);
                    foreach (string value in arguments) start.ArgumentList.Add(value);
                    using var process = Process.Start(start) ?? throw new IOException("Could not launch the stopped pair operator.");
                    try
                    {
                        Task<string> stdout = process.StandardOutput.ReadToEndAsync(cancel.Token);
                        Task<string> stderr = process.StandardError.ReadToEndAsync(cancel.Token);
                        await Task.WhenAll(process.WaitForExitAsync(cancel.Token), stdout, stderr);
                        Assert.Equal(expectedExit, process.ExitCode);
                        if (expectedExit == 0)
                        {
                            using var output = JsonDocument.Parse(await stdout);
                            Assert.True(output.RootElement.GetProperty("verified").GetBoolean());
                            Assert.Equal(85, output.RootElement.GetProperty("objects").GetInt32());
                            Console.WriteLine("V8_STOPPED_LARGE_BUDGET_SQLITE_ACTUAL_PROGRAM EXPLICIT_LIMIT OBJECTS=85");
                        }
                    }
                    finally { if (!process.HasExited) { process.Kill(entireProcessTree: true); await process.WaitForExitAsync(); } }
                }
                reports = await V8QuiescedLocalPair.CopyManyAsync(Path.Combine(captured, V8QuiescedLocalPair.DatabaseFile),
                    Path.Combine(captured, V8QuiescedLocalPair.ObjectsDirectory), restored, cuts, cancel.Token, budget);
                restoredObjects = new LocalStorageProvider(Path.Combine(restored, V8QuiescedLocalPair.ObjectsDirectory));
                restoredDb = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>().UseSqlite(
                    $"Data Source={Path.Combine(restored, V8QuiescedLocalPair.DatabaseFile)};Mode=ReadOnly;Pooling=False").Options);
            }
            else
            {
                // A new cut, independent disposable restore, exact staged dump;
                // no existing live service or reused previous dump is consulted.
                string spool = Path.Combine(root.FullName, "large-budget-input.dump");
                await using (var output = File.Create(spool))
                    await ContainerAsync(null, output, "pg_dump", "-U", "fixture", "-Fc", "--no-owner", "--no-privileges", "-d", "backup_src");
                async Task<AppDbContext> Restore(Stream dump, string phase, CancellationToken ct)
                {
                    ct.ThrowIfCancellationRequested();
                    await ContainerAsync(null, null, "createdb", "-U", "fixture", DbName(phase));
                    await ContainerAsync(dump, null, "pg_restore", "-U", "fixture", "-d", DbName(phase), "--exit-on-error", "--single-transaction", "--no-owner", "--no-privileges");
                    ct.ThrowIfCancellationRequested();
                    return Open(phase);
                }
                await using (var input = File.OpenRead(spool))
                    await Assert.ThrowsAsync<InvalidDataException>(() => V8QuiescedPostgreSqlPair.CaptureManyAsync(input, srcObjects,
                        denied, (dump, ct) => Restore(dump, "large_budget_denied", ct), cuts, cancel.Token));
                Assert.False(Directory.Exists(denied));
                Assert.Empty(Directory.EnumerateDirectories(root.FullName, ".v8-pg-pair-tmp-*"));
                V8PostgreSqlMultiPairCapture capture;
                await using (var input = File.OpenRead(spool))
                    capture = await V8QuiescedPostgreSqlPair.CaptureManyAsync(input, srcObjects, captured,
                        (dump, ct) => Restore(dump, "large_budget_verified", ct), cuts, cancel.Token, budget);
                await using (var published = File.OpenRead(Path.Combine(captured, V8QuiescedPostgreSqlPair.DumpFile)))
                {
                    Assert.Equal(capture.DumpSha256, Convert.ToHexString(await SHA256.HashDataAsync(published, cancel.Token)));
                    published.Position = 0;
                    restoredDb = await Restore(published, "large_budget_independent", cancel.Token);
                }
                restoredObjects = new LocalStorageProvider(Path.Combine(restored, V8QuiescedLocalPair.ObjectsDirectory), enableImmutableCreate: true);
                var publishedObjects = new LocalStorageProvider(Path.Combine(captured, V8QuiescedLocalPair.ObjectsDirectory));
                try
                {
                    reports = await V8QuiescedLocalPair.CopyVerifiedVolumeSetAsync(restoredDb, publishedObjects,
                        restoredObjects, cuts, cancel.Token, budget);
                    Assert.Equal(capture.Verified, reports);
                }
                catch { await restoredDb.DisposeAsync(); throw; }
            }
            await using var independent = restoredDb;
            long ciphertext = reports.Sum(r => r.Report.CiphertextBytes);
            Assert.InRange(ciphertext, 64L * 1024 * 1024 + 1, budget.MaxCiphertextBytes);
            Assert.Equal(85, reports.Sum(r => r.Report.Objects));
            Assert.Equal(85, (await restoredObjects.ListAsync(null, cancel.Token)).Count);
            foreach (var vol in cuts)
                Assert.Equal(reports.Single(r => r.Expected == vol.Expected).Report,
                    await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(independent, restoredObjects,
                        vol.Expected, pin, cancel.Token, budget));
            byte[] window = new byte[64 * 1024];
            try
            {
                foreach (var item in expectedFiles)
                {
                    var scope = new V8PinnedReadScope(item.File, 1);
                    var descriptor = Assert.IsType<V8FileDescriptor>(await new V8FileDescriptorStore(independent)
                        .ReadCommittedOwnAsync(item.File, owner, 1, cancel.Token));
                    var verified = V8ConferredFileVerification.VerifyMetadata(scope, pin, enrollment.Card,
                        descriptor.OwnerProof, descriptor.EncryptedMetadata);
                    Assert.NotNull(verified);
                    var manifest = descriptor.Manifest!;
                    byte[] key = item.File.VolumeId == volume ? group : otherGroup;
                    var layout = V8ReadManifestCommitment.OpenVerifiedLayout(scope, verified!, descriptor.Dek, key,
                        manifest.Chunks.Select(c => new V8PinnedChunkMetadata(c.Ordinal, 0, Convert.ToHexString(c.Sha256))).ToArray());
                    using var reader = V8PinnedFileReader.Open(scope, layout, key, async (request, dst, ct) =>
                    {
                        byte[] encrypted = Assert.IsType<byte[]>(await restoredObjects.ReadAsync(manifest.Key(item.File, request.Ordinal), ct));
                        encrypted.AsSpan().CopyTo(dst.Span);
                        return new(request, encrypted.Length);
                    }, cancel.Token, allowAuthenticatedRamCache: true);
                    using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                    Assert.Equal(length, reader.Length);
                    for (long at = 0; at < reader.Length;)
                    {
                        int got = await reader.ReadAsync(at, window, cancel.Token);
                        Assert.True(got > 0);
                        sha.AppendData(window.AsSpan(0, got)); at += got;
                    }
                    Assert.Equal(item.Sha, sha.GetHashAndReset());
                }
            }
            finally { CryptographicOperations.ZeroMemory(window); }
            Console.WriteLine($"V8_STOPPED_LARGE_BUDGET_{(pg ? "PG_SEAWEED" : "SQLITE")} BYTES={ciphertext} FILES=20 FULL_SHA DEFAULT_DENIED INDEPENDENT_RESTORE");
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
            string mainName = "survey.bin", byte[]? sequentialEmptyReplacement = null)
        {
            var ns = Assert.IsType<V8NamespaceSnapshot>(await new V8NamespaceReadService(db, objects)
                .ListAsync(deployment, volume, 1, owner, null, default));
            var projected = V8NamespaceProjection.Open(ns, deployment, volume, 1, pin, enrollment.Card, group);
            Assert.Null(Assert.Single(projected.Entries.Where(x => x.RelativePath == "empty-directory")).FileScope);
            await ReadFileAsync(mainName, expected, generation);
            if (sequentialEmptyReplacement is null)
                await ReadFileAsync("no-bytes.bin", Array.Empty<byte>(), 1);
            else
            {
                var entry = Assert.Single(projected.Entries.Where(x => x.RelativePath == "no-bytes.bin"));
                var scope = Assert.IsType<V8PinnedReadScope>(entry.FileScope);
                Assert.Equal(2L, scope.ContentGeneration);
                var service = new V8SequentialCommittedReadService(db);
                var intent = Assert.IsType<V8SequentialCommitIntent>(await service.DescribeNamedOwnAsync(scope, pin));
                Assert.Null(await service.DescribeNamedOwnAsync(new(scope.File, 1), pin));
                var verified = V8ConferredFileVerification.VerifyMetadata(scope, pin, enrollment.Card,
                    intent.OwnerProof, intent.EncryptedMetadata);
                Assert.NotNull(verified);
                var layout = V8ReadManifestCommitment.OpenVerifiedLayout(scope, verified, intent.Dek, group,
                    intent.Objects.Select(item => new V8PinnedChunkMetadata(item.Ordinal, 0, item.CiphertextSha256)).ToArray());
                using var reader = V8PinnedFileReader.Open(scope, layout, group, async (request, dst, ct) =>
                {
                    byte[] encrypted = Assert.IsType<byte[]>(await objects.ReadAsync(
                        V8SequentialStagingService.ObjectKey(intent.Reservation, request.Ordinal), ct));
                    encrypted.AsSpan().CopyTo(dst.Span);
                    return new(request, encrypted.Length);
                }, liveRead.Token);
                Assert.Equal(sequentialEmptyReplacement.Length, reader.Length);
                using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                byte[] window = new byte[64 * 1024];
                long total = 0;
                while (total < reader.Length)
                {
                    int count = await reader.ReadAsync(total, window);
                    Assert.True(count > 0);
                    sha.AppendData(window.AsSpan(0, count));
                    total += count;
                }
                var digest = sha.GetHashAndReset();
                Assert.Equal(sequentialEmptyReplacement.Length, total);
                Assert.Equal(SHA256.HashData(sequentialEmptyReplacement), digest);
                Assert.Equal(5L, (await db.V8VolumeAuthorities.AsNoTracking().SingleAsync()).CatalogRevision);
                Console.WriteLine($"V8_STOPPED_CREDIT_SAVED_{(pg ? "PG" : "SQLITE")} BYTES={total} FULL_SHA={Convert.ToHexString(digest)} REVISION=5");
            }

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

        async Task CheckAbsenceMigrationUpgradeAsync()
        {
            const string phase = "absence_upgrade";
            if (pg) await ContainerAsync(null, null, "createdb", "-U", "fixture", DbName(phase));
            await using var old = Open(phase);
            await old.Database.MigrateAsync(pg ? "20261222175343_V8SequentialStoppedAbandonment"
                : "20261222175330_V8SequentialStoppedAbandonment");
            old.Users.Add(new() { Id = owner, UserName = owner, NormalizedUserName = owner.ToUpperInvariant() });
            await old.SaveChangesAsync();
            old.ChangeTracker.Clear();
            Guid migrationVolume = Guid.NewGuid(), migrationFile = Guid.NewGuid(), migrationSave = Guid.NewGuid();
            var wrap = new V8OwnerPasswordWrap("password", new("argon2id", 600_000, 65_536, 4, 4, new byte[16]),
                new("aes-256-gcm", new byte[12], new byte[32], new byte[16]));
            Assert.Equal(V8BootstrapResult.Created, await new V8VolumeBootstrap(old)
                .CreateAsync(deployment, owner, migrationVolume, wrap));
            // Simulate an actual legacy-schema terminal admission in this detached
            // upgrade-only fixture, before the new nullable columns exist.
            Assert.Equal(1, await old.Database.ExecuteSqlInterpolatedAsync($"""
                INSERT INTO "V8SequentialAdmissions"
                  ("DeploymentId", "VolumeId", "FileId", "SaveId", "OwnerId", "FormatVersion", "KeyEpoch",
                   "ExpectedGeneration", "ExpectedPlaintextLength", "ReservedCiphertextBytes",
                   "AbandonedCatalogRevision", "AbandonedPriorRevision")
                VALUES ({deployment}, {migrationVolume}, {migrationFile}, {migrationSave}, {owner}, 1, 1, 0, 0, 44, 0, 0)
                """));
            old.ChangeTracker.Clear();
            await old.Database.MigrateAsync();
            Assert.Empty(await old.Database.GetPendingMigrationsAsync());
            var retained = await old.Set<V8SequentialAdmissionRecord>().AsNoTracking().SingleAsync();
            Assert.Equal((deployment, migrationVolume, migrationFile, migrationSave),
                (retained.DeploymentId, retained.VolumeId, retained.FileId, retained.SaveId));
            Assert.Equal(44L, retained.ReservedCiphertextBytes);
            Assert.Equal(0L, retained.AbandonedCatalogRevision);
            Assert.Null(retained.AbsenceObservedCatalogRevision);
            Assert.Null(retained.AbsenceObservedReferenceSetSha256);
            Assert.Null(retained.AdmissionOnlyCreditCatalogRevision);
            Assert.Null(retained.AdmissionOnlyCreditPriorSetSha256);
            Console.WriteLine($"V8_ABSENCE_MIGRATION_UPGRADE_{(pg ? "PG" : "SQLITE")} RETAINED_ADMISSION_V1");
        }

        async Task CheckStoppedAbandonmentAsync(LocalStorageProvider priorObjects)
        {
            // The standard backup service must not publish a storage-only
            // snapshot merely because the selected provider has no V8 bytes.
            // Its separate, real source DB still contains the V8 authority.
            string guardRoot = Path.Combine(root.FullName, "ordinary-backup-guard-source");
            string guardDestination = Path.Combine(root.FullName, "ordinary-backup-guard-destination");
            var emptyStore = new LocalStorageProvider(guardRoot);
            await emptyStore.WriteAtomicAsync("legacy-marker.txt", new MemoryStream("synthetic ordinary marker"u8.ToArray()));
            using (var services = new ServiceCollection().AddScoped<AppDbContext>(_ => Open("src")).BuildServiceProvider())
            using (var ordinary = new AutoBackupService(emptyStore, Options.Create(new CistaNasOptions
            {
                DataRoot = guardRoot, Storage = new StorageOptions { Provider = "local" },
                Database = new DatabaseOptions { Provider = pg ? "postgresql" : "sqlite" },
                Backup = new BackupOptions { Enabled = true, DestinationPath = guardDestination, IncludeDatabase = false },
            }), services, NullLogger<AutoBackupService>.Instance))
            {
                Assert.Empty(await emptyStore.ListAsync("v8/"));
                await Assert.ThrowsAnyAsync<InvalidOperationException>(() => ordinary.RunOnceAsync());
                Assert.Contains("V8", ordinary.GetStatus().LastError);
                Assert.Null(ordinary.GetStatus().LastSuccessfulBackupAt);
                Assert.Empty(Directory.GetDirectories(guardDestination));
                Assert.NotNull(await emptyStore.ReadAsync("legacy-marker.txt"));
                Console.WriteLine($"V8_ORDINARY_BACKUP_GUARD_{(pg ? "PG" : "SQLITE")} AUTHORITY_WITH_NO_OBJECTS REFUSED_NO_SNAPSHOT");
            }
            var priorCut = new V8ExpectedSnapshot(deployment, volume, 1, 3);
            var liveCut = priorCut with { CatalogRevision = 4 };
            int chunkBytes = V8SequentialSavePreparation.PlainChunkLimit;
            long reservedLength = 2L * chunkBytes + 37;
            byte[] body = Enumerable.Range(0, chunkBytes).Select(i => (byte)(i * 7)).ToArray();
            byte[] key = E2eeCrypto.GenerateMasterKey();
            byte[] ciphertext, unavailable;
            try
            {
                byte[] salt = E2eeCrypto.GenerateFileSalt();
                ciphertext = E2eeCrypto.EncryptChunk(body, key, 0, salt, true,
                    algorithm: "chacha20-poly1305");
                unavailable = E2eeCrypto.EncryptChunk(body, key, 1, salt, false,
                    algorithm: "chacha20-poly1305");
            }
            finally { CryptographicOperations.ZeroMemory(key); CryptographicOperations.ZeroMemory(body); }
            var reservation = new V8SequentialReservation(new(main, 3), Guid.NewGuid(), reservedLength,
                V8SequentialSavePreparation.PlainChunkLimit);
            // Independent admission-only save: no ordinal has ever been bound
            // and no object PUT is requested. Keep both retained reservations.
            var admissionOnly = new V8SequentialReservation(new(main, 3), Guid.NewGuid(), chunkBytes + 37L,
                V8SequentialSavePreparation.PlainChunkLimit);
            var digest = SHA256.HashData(ciphertext);
            var item = new V8SequentialObject(0, ciphertext.Length, Convert.ToHexString(digest));
            string stagedKey = V8SequentialStagingService.ObjectKey(reservation, 0);
            string absentKey = V8SequentialStagingService.ObjectKey(reservation, 1);
            byte[] absentDigest = SHA256.HashData(unavailable);
            var absent = new V8SequentialObject(1, unavailable.Length, Convert.ToHexString(absentDigest));
            await using (var writer = Open("src"))
            {
                var staging = new V8SequentialStagingService(writer, srcObjects, owner);
                await staging.CreateAsync(reservation);
                await staging.CreateAsync(admissionOnly);
                await staging.StageAsync(reservation, item, ciphertext);
                var interrupted = new V8SequentialStagingService(writer, new RejectNextImmutableWrite(srcObjects), owner);
                await Assert.ThrowsAsync<IOException>(() => interrupted.StageAsync(reservation, absent, unavailable));
                Assert.False(await srcObjects.ExistsAsync(absentKey));
                await Assert.ThrowsAsync<InvalidDataException>(() =>
                    V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(writer, srcObjects, liveCut, pin));
            }

            // All fixture writer contexts have closed; no HTTP host, background
            // writer, or provider operation exists for either capture.
            await using (var prior = Open("one"))
            await using (var source = Open("src"))
            {
                Task<V8OfflineSequentialAbandonment.Result> FinishAsync(bool drained, V8SequentialReservation request)
                    => V8OfflineSequentialAbandonment.CertifyAsync(source, prior, priorObjects, priorCut,
                        liveCut, pin, request, drained);
                Assert.Equal(V8OfflineSequentialAbandonment.Result.Refused, await FinishAsync(false, reservation));
                Assert.Equal(V8OfflineSequentialAbandonment.Result.Refused,
                    await FinishAsync(true, reservation with { Length = reservedLength - 1 }));
                Assert.Equal(V8OfflineSequentialAbandonment.Result.Certified, await FinishAsync(true, reservation));
                Assert.Equal(V8OfflineSequentialAbandonment.Result.AlreadyCertified, await FinishAsync(true, reservation));
                Assert.Equal(V8OfflineSequentialAbandonment.Result.Certified, await FinishAsync(true, admissionOnly));
                var stage = new V8SequentialStagingService(source, srcObjects, owner);
                await Assert.ThrowsAsync<InvalidDataException>(() => stage.CreateAsync(reservation));
                await Assert.ThrowsAsync<InvalidDataException>(() => stage.StageAsync(reservation, item, ciphertext));
                var terminal = await source.Set<V8SequentialAdmissionRecord>().AsNoTracking().SingleAsync(x => x.SaveId == reservation.SaveId);
                Assert.Equal(4L, terminal.AbandonedCatalogRevision);
                Assert.Equal(3L, terminal.AbandonedPriorRevision);
                Assert.Equal(reservedLength + 3L * E2eeCrypto.ChunkOverhead + E2eeCrypto.SaltSize, terminal.ReservedCiphertextBytes);
                Assert.Null(terminal.ReadyCommitSha256);
                var boundOrdinals = await source.Set<V8SequentialOrdinalRecord>().AsNoTracking().OrderBy(x => x.Ordinal).ToArrayAsync();
                Assert.Equal(2, boundOrdinals.Length);
                Assert.Equal(digest, boundOrdinals[0].CiphertextSha256);
                Assert.Equal(absentDigest, boundOrdinals[1].CiphertextSha256);
                Assert.Equal(3, await source.Set<V8SaveOperationReceipt>().CountAsync());
                using var retained = new MemoryStream();
                Assert.True(await srcObjects.CopyToAsync(stagedKey, retained));
                Assert.Equal(digest, SHA256.HashData(retained.ToArray()));
            }
            var newObjects = pg ? await CaptureAndRestorePostgreSqlPairAsyncForFixture("seq_abandoned", 4)
                : await CaptureAndRestoreSqlitePairAsync("seq_abandoned", 4);
            Assert.False(await newObjects.ExistsAsync(stagedKey));
            Assert.True(await srcObjects.ExistsAsync(stagedKey));
            await using var restoredPrior = Open("one");
            await using var restoredCurrent = Open("seq_abandoned");
            await OpenPairAsync(restoredPrior, priorObjects, g1, 1);
            await OpenPairAsync(restoredCurrent, newObjects, g2, 2);
            Assert.Equal(3, await restoredCurrent.Set<V8SaveOperationReceipt>().CountAsync());
            Assert.NotNull((await restoredCurrent.Set<V8SequentialAdmissionRecord>().SingleAsync(x => x.SaveId == reservation.SaveId)).AbandonedCatalogRevision);
            await using (var live = Open("src"))
            {
                var priorReport = await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(restoredPrior, priorObjects, priorCut, pin);
                var currentReport = await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(restoredCurrent, newObjects, liveCut, pin);
                var sourceReport = await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(live, srcObjects, liveCut, pin);
                Assert.Equal(64, Assert.IsType<string>(currentReport.ReferencedCiphertextSetSha256).Length);
                Assert.Equal(currentReport.ReferencedCiphertextSetSha256, sourceReport.ReferencedCiphertextSetSha256);
                Assert.NotEqual(priorReport.ReferencedCiphertextSetSha256, currentReport.ReferencedCiphertextSetSha256);
                Console.WriteLine($"V8_STOPPED_REFERENCE_SET_{(pg ? "PG" : "SQLITE")} MATCHED {currentReport.ReferencedCiphertextSetSha256}");
                Task<V8OfflineSequentialAbandonment.Inventory?> Inspect(bool drained, IStorageProvider restoredObjects) =>
                    V8OfflineSequentialAbandonment.InspectCertifiedAsync(live, srcObjects, restoredCurrent,
                        restoredObjects, liveCut, pin, reservation, drained);
                Assert.Null(await Inspect(false, newObjects));
                Assert.Null(await Inspect(true, srcObjects));
                var inventory = Assert.IsType<V8OfflineSequentialAbandonment.Inventory>(await Inspect(true, newObjects));
                var entries = inventory.Ordinals;
                Assert.Equal(3, entries.Count);
                Assert.False(inventory.AllOrdinalsAbsent);
                Assert.Equal(currentReport.ReferencedCiphertextSetSha256, inventory.VerifiedCurrentReferenceSetSha256);
                Assert.Equal(V8OfflineSequentialAbandonment.InventoryState.VerifiedPresent, entries[0].State);
                Assert.Equal(stagedKey, entries[0].ObjectKey);
                Assert.Equal(Convert.ToHexString(digest), entries[0].BoundCiphertextSha256);
                Assert.Equal(V8OfflineSequentialAbandonment.InventoryState.BoundAbsent, entries[1].State);
                Assert.Equal(absentKey, entries[1].ObjectKey);
                Assert.Equal(Convert.ToHexString(absentDigest), entries[1].BoundCiphertextSha256);
                Assert.Equal(V8OfflineSequentialAbandonment.InventoryState.UnstagedAbsent, entries[2].State);
                Assert.Null(entries[2].BoundCiphertextLength);
                Assert.Null(entries[2].BoundCiphertextSha256);
                Assert.Equal(reservedLength + 3L * E2eeCrypto.ChunkOverhead + E2eeCrypto.SaltSize, inventory.StillReservedCiphertextBytes);
                Assert.Equal(inventory.StillReservedCiphertextBytes,
                    (await live.Set<V8SequentialAdmissionRecord>().AsNoTracking().SingleAsync(x => x.SaveId == reservation.SaveId)).ReservedCiphertextBytes);
                Assert.Equal(2, await live.Set<V8SequentialOrdinalRecord>().CountAsync());
                Assert.True(await srcObjects.ExistsAsync(stagedKey));
                Assert.False(await srcObjects.ExistsAsync(absentKey));
                Assert.False(await srcObjects.ExistsAsync(entries[2].ObjectKey));
                Console.WriteLine($"V8_STOPPED_INVENTORY_{(pg ? "PG" : "SQLITE")} PRESENT=1 BOUND_ABSENT=1 UNSTAGED_ABSENT=1 RESERVED={inventory.StillReservedCiphertextBytes}");
                // Empty prefix, no durable ordinal binding, and independent exact
                // read-absence of every expected key in both verified providers.
                var emptyInventory = Assert.IsType<V8OfflineSequentialAbandonment.Inventory>(
                    await V8OfflineSequentialAbandonment.InspectCertifiedAsync(live, srcObjects, restoredCurrent,
                        newObjects, liveCut, pin, admissionOnly, true));
                Assert.True(emptyInventory.AllOrdinalsAbsent);
                Assert.Equal(currentReport.ReferencedCiphertextSetSha256, emptyInventory.VerifiedCurrentReferenceSetSha256);
                Assert.Equal(2, emptyInventory.Ordinals.Count);
                Assert.All(emptyInventory.Ordinals, entry =>
                {
                    Assert.Equal(V8OfflineSequentialAbandonment.InventoryState.UnstagedAbsent, entry.State);
                    Assert.Null(entry.BoundCiphertextLength);
                    Assert.Null(entry.BoundCiphertextSha256);
                });
                Assert.Equal(chunkBytes + 37L + 2L * E2eeCrypto.ChunkOverhead + E2eeCrypto.SaltSize,
                    emptyInventory.StillReservedCiphertextBytes);
                Assert.Equal(2, await live.Set<V8SequentialAdmissionRecord>().CountAsync());
                Assert.Equal(inventory.StillReservedCiphertextBytes + emptyInventory.StillReservedCiphertextBytes,
                    await live.Set<V8SequentialAdmissionRecord>().SumAsync(a => a.ReservedCiphertextBytes));
                Assert.Equal(2, await restoredCurrent.Set<V8SequentialAdmissionRecord>().CountAsync());
                Console.WriteLine($"V8_STOPPED_ALL_ABSENT_{(pg ? "PG" : "SQLITE")} ORDINALS=2 RESERVED={emptyInventory.StillReservedCiphertextBytes} NO_OBJECT_PUT");
                Task<V8OfflineSequentialAbandonment.ObservationResult> Record(bool drained, V8SequentialReservation target)
                    => V8OfflineSequentialAbandonment.RecordAdmissionOnlyAbsenceAsync(live, srcObjects, restoredCurrent,
                        newObjects, liveCut, pin, target, drained);
                Assert.Equal(V8OfflineSequentialAbandonment.ObservationResult.Refused, await Record(false, admissionOnly));
                Assert.Equal(V8OfflineSequentialAbandonment.ObservationResult.Refused, await Record(true, reservation));
                Assert.Equal(V8OfflineSequentialAbandonment.ObservationResult.Observed, await Record(true, admissionOnly));
                var recorded = await live.Set<V8SequentialAdmissionRecord>().AsNoTracking().SingleAsync(x => x.SaveId == admissionOnly.SaveId);
                Assert.Equal(4L, recorded.AbsenceObservedCatalogRevision);
                Assert.Equal(Convert.FromHexString(emptyInventory.VerifiedCurrentReferenceSetSha256), recorded.AbsenceObservedReferenceSetSha256);
                Assert.Equal(emptyInventory.StillReservedCiphertextBytes, recorded.ReservedCiphertextBytes);
                Assert.Null((await restoredCurrent.Set<V8SequentialAdmissionRecord>().AsNoTracking()
                    .SingleAsync(x => x.SaveId == admissionOnly.SaveId)).AbsenceObservedCatalogRevision);
                // The pre-observation restore cannot be presented as the newly
                // observed state, and neither operation permits capacity credit.
                Assert.Null(await V8OfflineSequentialAbandonment.InspectCertifiedAsync(live, srcObjects, restoredCurrent,
                    newObjects, liveCut, pin, admissionOnly, true));
                var stillBound = new V8SequentialStagingService(live, srcObjects, owner);
                await Assert.ThrowsAsync<InvalidDataException>(() => stillBound.CreateAsync(admissionOnly));
                await Assert.ThrowsAsync<InvalidDataException>(() =>
                    stillBound.CreateAsync(admissionOnly with { SaveId = Guid.NewGuid() }));
            }

            // Capture a fresh, independently restored pair after persisting the
            // observation. Keep the prior and pre-observation pairs unchanged.
            var observedObjects = pg ? await CaptureAndRestorePostgreSqlPairAsyncForFixture("seq_absence_observed", 4)
                : await CaptureAndRestoreSqlitePairAsync("seq_absence_observed", 4);
            await using var observedRestore = Open("seq_absence_observed");
            await OpenPairAsync(observedRestore, observedObjects, g2, 2);
            await using (var live = Open("src"))
            {
                var observed = await observedRestore.Set<V8SequentialAdmissionRecord>().AsNoTracking()
                    .SingleAsync(a => a.SaveId == admissionOnly.SaveId);
                Assert.Equal(4L, observed.AbsenceObservedCatalogRevision);
                var inventory = Assert.IsType<V8OfflineSequentialAbandonment.Inventory>(
                    await V8OfflineSequentialAbandonment.InspectCertifiedAsync(live, srcObjects, observedRestore,
                        observedObjects, liveCut, pin, admissionOnly, true));
                Assert.True(inventory.AllOrdinalsAbsent);
                Assert.Equal(Convert.FromHexString(inventory.VerifiedCurrentReferenceSetSha256), observed.AbsenceObservedReferenceSetSha256);
                Assert.Equal(observed.ReservedCiphertextBytes, inventory.StillReservedCiphertextBytes);
                Assert.Equal(2, await live.Set<V8SequentialAdmissionRecord>().CountAsync());
                Assert.Equal(2, await observedRestore.Set<V8SequentialAdmissionRecord>().CountAsync());
                Assert.Equal(2, await live.Set<V8SequentialOrdinalRecord>().CountAsync());
                Assert.Equal(V8OfflineSequentialAbandonment.ObservationResult.AlreadyObserved,
                    await V8OfflineSequentialAbandonment.RecordAdmissionOnlyAbsenceAsync(live, srcObjects, observedRestore,
                        observedObjects, liveCut, pin, admissionOnly, true));
                Console.WriteLine($"V8_STOPPED_ABSENCE_OBSERVED_{(pg ? "PG" : "SQLITE")} CUT=4 RESERVED={observed.ReservedCiphertextBytes} FRESH_RESTORE_MATCH NO_CREDIT");

                // Separate read-only accounting review requires both independently
                // restored cuts and an explicit retention prerequisite. It is not
                // itself a retention fence or a credit transition.
                Task<V8OfflineSequentialAbandonment.AdmissionOnlyCreditAssessment?> Review(
                    AppDbContext priorDb, IStorageProvider priorProvider, V8ExpectedSnapshot expectedPrior,
                    AppDbContext currentDb, IStorageProvider currentProvider, V8SequentialReservation target,
                    bool drained = true, bool retained = true)
                    => V8OfflineSequentialAbandonment.ReviewAdmissionOnlyCreditAsync(live, srcObjects,
                        priorDb, priorProvider, expectedPrior, currentDb, currentProvider, liveCut, pin, target, drained, retained);
                Assert.Null(await Review(restoredPrior, priorObjects, priorCut, observedRestore, observedObjects,
                    admissionOnly, drained: false));
                Assert.Null(await Review(restoredPrior, priorObjects, priorCut, observedRestore, observedObjects,
                    admissionOnly, retained: false));
                Assert.Null(await Review(observedRestore, observedObjects, priorCut, observedRestore, observedObjects,
                    admissionOnly));
                Assert.Null(await Review(restoredPrior, priorObjects, priorCut, restoredCurrent, newObjects,
                    admissionOnly));
                Assert.Null(await Review(restoredPrior, priorObjects, liveCut, observedRestore, observedObjects, admissionOnly));
                Assert.Null(await Review(restoredPrior, priorObjects, priorCut, observedRestore, observedObjects, reservation));
                var credit = Assert.IsType<V8OfflineSequentialAbandonment.AdmissionOnlyCreditAssessment>(
                    await Review(restoredPrior, priorObjects, priorCut, observedRestore, observedObjects, admissionOnly));
                Assert.Equal(admissionOnly.SaveId, credit.SaveId);
                Assert.Equal(3L, credit.PriorRevision);
                Assert.Equal(4L, credit.CurrentRevision);
                Assert.Equal((await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(restoredPrior,
                    priorObjects, priorCut, pin)).ReferencedCiphertextSetSha256, credit.VerifiedPriorReferenceSetSha256);
                Assert.Equal(inventory.VerifiedCurrentReferenceSetSha256, credit.VerifiedCurrentReferenceSetSha256);
                Assert.Equal(2, credit.RetainedReservations);
                Assert.Equal(1, credit.ProjectedCountAfterCredit);
                Assert.Equal(observed.ReservedCiphertextBytes, credit.CandidateCiphertextBytes);
                Assert.Equal(await live.Set<V8SequentialAdmissionRecord>().SumAsync(a => a.ReservedCiphertextBytes),
                    credit.RetainedCiphertextBytes);
                Assert.Equal(reservedLength + 3L * E2eeCrypto.ChunkOverhead + E2eeCrypto.SaltSize,
                    credit.ProjectedBytesAfterCredit);
                var unchanged = new V8SequentialStagingService(live, srcObjects, owner);
                await Assert.ThrowsAsync<InvalidDataException>(() => unchanged.CreateAsync(admissionOnly));
                await Assert.ThrowsAsync<InvalidDataException>(() =>
                    unchanged.CreateAsync(admissionOnly with { SaveId = Guid.NewGuid() }));
                Assert.Equal(2, await live.Set<V8SequentialAdmissionRecord>().CountAsync());
                Assert.Equal(2, await live.Set<V8SequentialOrdinalRecord>().CountAsync());
                Console.WriteLine($"V8_STOPPED_CREDIT_REVIEW_{(pg ? "PG" : "SQLITE")} RETAINED={credit.RetainedCiphertextBytes} CANDIDATE={credit.CandidateCiphertextBytes} PROJECTED={credit.ProjectedBytesAfterCredit} NO_CREDIT");

                Task<V8OfflineSequentialAbandonment.CreditResult> RecordCredit(
                    AppDbContext currentDb, IStorageProvider currentProvider, V8SequentialReservation target,
                    bool drained = true, bool retained = true)
                    => V8OfflineSequentialAbandonment.RecordAdmissionOnlyCreditAsync(live, srcObjects,
                        restoredPrior, priorObjects, priorCut, currentDb, currentProvider, liveCut, pin, target, drained, retained);
                Assert.Equal(V8OfflineSequentialAbandonment.CreditResult.Refused,
                    await RecordCredit(observedRestore, observedObjects, admissionOnly, retained: false));
                Assert.Equal(V8OfflineSequentialAbandonment.CreditResult.Refused,
                    await RecordCredit(restoredCurrent, newObjects, admissionOnly));
                Assert.Equal(V8OfflineSequentialAbandonment.CreditResult.Refused,
                    await RecordCredit(observedRestore, observedObjects, reservation));
                // An absence observation alone does not authorize the new
                // stopped accounting admission.
                var provisional = admissionOnly with { SaveId = Guid.NewGuid() };
                await Assert.ThrowsAsync<InvalidDataException>(() => unchanged.CreateAfterStoppedAdmissionOnlyCreditAsync(
                    provisional, admissionOnly, restoredPrior, priorObjects, priorCut, observedRestore,
                    observedObjects, liveCut, pin, true, true));
                Assert.Equal(V8OfflineSequentialAbandonment.CreditResult.Recorded,
                    await RecordCredit(observedRestore, observedObjects, admissionOnly));
                var recordedCredit = await live.Set<V8SequentialAdmissionRecord>().AsNoTracking()
                    .SingleAsync(a => a.SaveId == admissionOnly.SaveId);
                Assert.Equal(4L, recordedCredit.AdmissionOnlyCreditCatalogRevision);
                Assert.Equal(Convert.FromHexString(credit.VerifiedPriorReferenceSetSha256),
                    recordedCredit.AdmissionOnlyCreditPriorSetSha256);
                Assert.Equal(observed.ReservedCiphertextBytes, recordedCredit.ReservedCiphertextBytes);
                Assert.Null((await observedRestore.Set<V8SequentialAdmissionRecord>().AsNoTracking()
                    .SingleAsync(a => a.SaveId == admissionOnly.SaveId)).AdmissionOnlyCreditCatalogRevision);
                Assert.Equal(V8OfflineSequentialAbandonment.CreditResult.Refused,
                    await RecordCredit(observedRestore, observedObjects, admissionOnly));
                await Assert.ThrowsAsync<InvalidDataException>(() => unchanged.CreateAfterStoppedAdmissionOnlyCreditAsync(
                    provisional, admissionOnly, restoredPrior, priorObjects, priorCut, observedRestore,
                    observedObjects, liveCut, pin, true, true));
                await Assert.ThrowsAsync<InvalidDataException>(() => unchanged.CreateAsync(provisional));

                // A body with no ordinal binding is not eligible for classification.
                // This extra object exists only in the disposable source fixture.
                string unknownKey = V8SequentialStagingService.ObjectKey(reservation, 2);
                using var unknown = new MemoryStream(new byte[] { 1, 2, 3 });
                Assert.True(await srcObjects.TryCreateImmutableAsync(unknownKey, unknown));
                Assert.Null(await V8OfflineSequentialAbandonment.InspectCertifiedAsync(live, srcObjects, observedRestore,
                    observedObjects, liveCut, pin, reservation, true));
                Assert.True(await srcObjects.ExistsAsync(unknownKey));
                Assert.True(await srcObjects.ExistsAsync(stagedKey));
                Assert.Equal(reservedLength + 3L * E2eeCrypto.ChunkOverhead + E2eeCrypto.SaltSize,
                    (await live.Set<V8SequentialAdmissionRecord>().AsNoTracking().SingleAsync(x => x.SaveId == reservation.SaveId)).ReservedCiphertextBytes);
                Assert.Equal(2, await live.Set<V8SequentialOrdinalRecord>().CountAsync());
                Console.WriteLine($"V8_STOPPED_INVENTORY_{(pg ? "PG" : "SQLITE")} UNBOUND_PRESENT_REFUSED");
            }
            // Independently preserve and verify the new marker before allowing
            // a single additional reservation. Never remove any historical row,
            // staged body, or prior/current committed object.
            var creditedObjects = pg ? await CaptureAndRestorePostgreSqlPairAsyncForFixture("seq_credit_recorded", 4)
                : await CaptureAndRestoreSqlitePairAsync("seq_credit_recorded", 4);
            await using var creditedRestore = Open("seq_credit_recorded");
            await OpenPairAsync(creditedRestore, creditedObjects, g2, 2);
            // Use the released slot to replace a different signed G1 named file
            // through the existing real sequential publisher, not an extra
            // synthetic admission or a new public route.
            var next = new V8SequentialReservation(new(empty, 2), Guid.NewGuid(), admissionOnly.Length,
                V8SequentialSavePreparation.PlainChunkLimit);
            byte[] replacement = Enumerable.Range(0, (int)next.Length).Select(i => (byte)(i * 29 + 17)).ToArray();
            await using (var live = Open("src"))
            {
                var persisted = await creditedRestore.Set<V8SequentialAdmissionRecord>().AsNoTracking()
                    .SingleAsync(a => a.SaveId == admissionOnly.SaveId);
                Assert.Equal(4L, persisted.AdmissionOnlyCreditCatalogRevision);
                Assert.Equal(32, persisted.AdmissionOnlyCreditPriorSetSha256!.Length);
                Assert.Equal(V8OfflineSequentialAbandonment.CreditResult.AlreadyRecorded,
                    await V8OfflineSequentialAbandonment.RecordAdmissionOnlyCreditAsync(live, srcObjects,
                        restoredPrior, priorObjects, priorCut, creditedRestore, creditedObjects, liveCut, pin,
                        admissionOnly, true, true));
                var staging = new V8SequentialStagingService(live, srcObjects, owner);
                await Assert.ThrowsAsync<InvalidDataException>(() => staging.CreateAsync(next));
                await Assert.ThrowsAsync<InvalidDataException>(() => staging.CreateAsync(admissionOnly));
                await staging.CreateAfterStoppedAdmissionOnlyCreditAsync(next, admissionOnly,
                    restoredPrior, priorObjects, priorCut, creditedRestore, creditedObjects, liveCut, pin, true, true);
                Assert.Equal(3, await live.Set<V8SequentialAdmissionRecord>().CountAsync());
                Assert.Equal(2, await live.Set<V8SequentialOrdinalRecord>().CountAsync());
                Assert.Equal(3, await live.Set<V8SaveOperationReceipt>().CountAsync());
                var extra = await live.Set<V8SequentialAdmissionRecord>().AsNoTracking()
                    .SingleAsync(a => a.SaveId == next.SaveId);
                Assert.Equal(persisted.ReservedCiphertextBytes, extra.ReservedCiphertextBytes);
                Assert.Null(extra.AdmissionOnlyCreditCatalogRevision);
                Assert.Equal(1, await live.Set<V8SequentialAdmissionRecord>()
                    .CountAsync(a => a.AdmissionOnlyCreditCatalogRevision != null));
                Assert.False(await srcObjects.ExistsAsync(V8SequentialStagingService.ObjectKey(next, 0)));
                Assert.False(await srcObjects.ExistsAsync(V8SequentialStagingService.ObjectKey(next, 1)));
                Assert.True(await srcObjects.ExistsAsync(stagedKey));
                await Assert.ThrowsAsync<InvalidDataException>(() => staging.CreateAsync(next with { SaveId = Guid.NewGuid() }));
            }
            var transport = new StoppedCreditFixtureTransport(() => Open("src"), srcObjects, owner, pin, next);
            using (var newSource = new MemoryStream(replacement, writable: false))
            {
                var published = await V8SequentialSavePreparation.SaveAsync(next, newSource, group, pin,
                    phrase, enrollment.Salt, 1, transport);
                Assert.Equal(next.Target, published.Published);
                Assert.Equal(2, transport.PublishAttempts);
            }
            await using (var source = Open("src"))
            {
                Assert.Equal(5L, (await source.V8VolumeAuthorities.AsNoTracking().SingleAsync()).CatalogRevision);
                Assert.Equal(4, await source.Set<V8SaveOperationReceipt>().CountAsync());
                Assert.Equal(4, await source.Set<V8SequentialOrdinalRecord>().CountAsync());
                Assert.True(await srcObjects.ExistsAsync(stagedKey));
                Assert.False(await srcObjects.ExistsAsync(absentKey));
                var historical = await source.Set<V8SequentialAdmissionRecord>().AsNoTracking()
                    .SingleAsync(a => a.SaveId == admissionOnly.SaveId);
                Assert.Equal(4L, historical.AdmissionOnlyCreditCatalogRevision);
                Assert.Equal(1_048_685L, historical.ReservedCiphertextBytes);
                Assert.NotNull((await source.Set<V8SequentialAdmissionRecord>().AsNoTracking()
                    .SingleAsync(a => a.SaveId == next.SaveId)).ReadyCommitSha256);
            }
            var publishedCut = liveCut with { CatalogRevision = 5 };
            var finalObjects = pg ? await CaptureAndRestorePostgreSqlPairAsyncForFixture("seq_credit_used", 5)
                : await CaptureAndRestoreSqlitePairAsync("seq_credit_used", 5);
            await using var finalRestore = Open("seq_credit_used");
            await OpenPairAsync(finalRestore, finalObjects, g2, 2, sequentialEmptyReplacement: replacement);
            // The independently restored previous cut remains on both originals.
            await OpenPairAsync(creditedRestore, creditedObjects, g2, 2);
            await OpenPairAsync(restoredPrior, priorObjects, g1, 1);
            await using (var live = Open("src"))
            {
                var rows = await finalRestore.Set<V8SequentialAdmissionRecord>().AsNoTracking().ToArrayAsync();
                Assert.Equal(3, rows.Length);
                Assert.Equal(1, rows.Count(a => a.AdmissionOnlyCreditCatalogRevision != null));
                Assert.Equal(3_145_974L, rows.Where(a => a.AdmissionOnlyCreditCatalogRevision == null)
                    .Sum(a => a.ReservedCiphertextBytes));
                Assert.Equal(4_194_659L, rows.Sum(a => a.ReservedCiphertextBytes));
                Assert.Equal(4, await finalRestore.Set<V8SaveOperationReceipt>().CountAsync());
                Assert.Equal(4, await finalRestore.Set<V8SequentialOrdinalRecord>().CountAsync());
                Assert.NotNull(rows.Single(a => a.SaveId == next.SaveId).ReadyCommitSha256);
                Assert.NotNull(rows.Single(a => a.SaveId == admissionOnly.SaveId).AdmissionOnlyCreditPriorSetSha256);
                var staging = new V8SequentialStagingService(live, srcObjects, owner);
                await Assert.ThrowsAsync<InvalidDataException>(() => staging.CreateAfterStoppedAdmissionOnlyCreditAsync(
                    next with { SaveId = Guid.NewGuid() }, admissionOnly, restoredPrior, priorObjects, priorCut,
                    finalRestore, finalObjects, publishedCut, pin, true, true));
                Console.WriteLine($"V8_STOPPED_CREDIT_USED_{(pg ? "PG" : "SQLITE")} RETAINED=3 CHARGED=2 CHARGED_BYTES=3145974 HISTORICAL_BYTES=4194659 FRESH_RESTORE_MATCH");
            }
            Console.WriteLine($"SEQUENTIAL_NONREADY_STOPPED_PAIRED_SHA old={Convert.ToHexString(SHA256.HashData(g1))} current={Convert.ToHexString(SHA256.HashData(g2))} receiptCount=4 stagedObjectRetained");

            // A separate final stopped step. The earlier inventory, observation,
            // credit and publication checks above preserved their original semantics.
            // The only unrelated unbound body was injected by this disposable fixture.
            string injectedKey = V8SequentialStagingService.ObjectKey(reservation, 2);
            await using (var live = Open("src"))
            {
                Task<V8OfflineSequentialOrphanReclamation.Plan?> Prepare(bool stopped = true, bool retained = true)
                    => V8OfflineSequentialOrphanReclamation.PrepareAsync(live, srcObjects, restoredPrior, priorObjects,
                        priorCut, finalRestore, finalObjects, publishedCut, pin, reservation, stopped, retained);
                Assert.True(await srcObjects.ExistsAsync(injectedKey));
                Assert.Null(await Prepare());
                Assert.True(await srcObjects.ExistsAsync(stagedKey));
                // Remove only the test's deliberately injected unbound object, outside
                // the reclamation service. It was never eligible for that service.
                await srcObjects.DeleteAsync(injectedKey);
                Assert.True(await V8OfflineSequentialAbandonment.ObserveAbsentAsync(srcObjects, injectedKey, default));
                Assert.Null(await Prepare(stopped: false));
                Assert.Null(await Prepare(retained: false));
                var plan = Assert.IsType<V8OfflineSequentialOrphanReclamation.Plan>(await Prepare());
                Assert.Single(plan.Inventory.Ordinals, o => o.State == V8OfflineSequentialAbandonment.InventoryState.VerifiedPresent);
                Assert.Equal(stagedKey, plan.Inventory.Ordinals[0].ObjectKey);
                Task<V8OfflineSequentialOrphanReclamation.Result> Reclaim(V8OfflineSequentialOrphanReclamation.Plan value,
                    bool stopped = true, bool retained = true)
                    => V8OfflineSequentialOrphanReclamation.ReclaimAsync(value, live, srcObjects, restoredPrior,
                        priorObjects, finalRestore, finalObjects, stopped, retained);
                Assert.Equal(V8OfflineSequentialOrphanReclamation.Result.Refused, await Reclaim(plan, stopped: false));
                Assert.Equal(V8OfflineSequentialOrphanReclamation.Result.Refused, await Reclaim(plan, retained: false));
                Assert.Equal(V8OfflineSequentialOrphanReclamation.Result.Refused,
                    await Reclaim(plan with { CurrentLogicalSha256 = new string('0', 64) }));
                Assert.True(await srcObjects.ExistsAsync(stagedKey));
                // A changed prefix invalidates a previously valid deletion plan.
                using (var injected = new MemoryStream(new byte[] { 9 }))
                    Assert.True(await srcObjects.TryCreateImmutableAsync(injectedKey, injected));
                Assert.Equal(V8OfflineSequentialOrphanReclamation.Result.Refused, await Reclaim(plan));
                Assert.True(await srcObjects.ExistsAsync(stagedKey));
                Assert.True(await srcObjects.ExistsAsync(injectedKey));
                await srcObjects.DeleteAsync(injectedKey); // only the exact synthetic injection
                Assert.Equal(V8OfflineSequentialOrphanReclamation.Result.Reclaimed, await Reclaim(plan));
                Assert.True(await V8OfflineSequentialAbandonment.ObserveAbsentAsync(srcObjects, stagedKey, default));
                Assert.Equal(V8OfflineSequentialOrphanReclamation.Result.Refused, await Reclaim(plan)); // stale plan
                var absentPlan = Assert.IsType<V8OfflineSequentialOrphanReclamation.Plan>(await Prepare());
                Assert.True(absentPlan.Inventory.AllOrdinalsAbsent);
                Assert.Equal(V8OfflineSequentialOrphanReclamation.Result.AlreadyAbsent, await Reclaim(absentPlan));
                Assert.Equal(plan.CurrentLogicalSha256, absentPlan.CurrentLogicalSha256);
                Assert.Equal(plan.Inventory.VerifiedCurrentReferenceSetSha256, absentPlan.Inventory.VerifiedCurrentReferenceSetSha256);
                Assert.Equal(plan.Inventory.StillReservedCiphertextBytes, absentPlan.Inventory.StillReservedCiphertextBytes);
                Assert.Equal(3, await live.Set<V8SequentialAdmissionRecord>().CountAsync());
                Assert.Equal(4, await live.Set<V8SequentialOrdinalRecord>().CountAsync());
                Assert.Equal(4, await live.Set<V8SaveOperationReceipt>().CountAsync());
                Assert.Equal(4_194_659L, await live.Set<V8SequentialAdmissionRecord>().SumAsync(r => r.ReservedCiphertextBytes));
                Console.WriteLine($"V8_STOPPED_ORPHAN_RECLAIM_{(pg ? "PG" : "SQLITE")} EXACT_ONE_DELETED UNKNOWN_STALE_REFUSED NO_CREDIT DB_UNCHANGED");
            }
            var reclaimedObjects = pg ? await CaptureAndRestorePostgreSqlPairAsyncForFixture("seq_orphan_reclaimed", 5)
                : await CaptureAndRestoreSqlitePairAsync("seq_orphan_reclaimed", 5);
            await using var reclaimedRestore = Open("seq_orphan_reclaimed");
            await OpenPairAsync(reclaimedRestore, reclaimedObjects, g2, 2, sequentialEmptyReplacement: replacement);
            await OpenPairAsync(finalRestore, finalObjects, g2, 2, sequentialEmptyReplacement: replacement);
            await OpenPairAsync(restoredPrior, priorObjects, g1, 1);
            Assert.False(await reclaimedObjects.ExistsAsync(stagedKey));
            Assert.Equal(await V8StoppedNamedInitialLogicalCut.ComputeAsync(finalRestore, null, default),
                await V8StoppedNamedInitialLogicalCut.ComputeAsync(reclaimedRestore, null, default));
            Console.WriteLine($"V8_STOPPED_ORPHAN_RECLAIM_RESTORED_{(pg ? "PG" : "SQLITE")} G1_G2_AND_REPLACEMENT_FULL_SHA RETAINED_PAIRS_VERIFIED");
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

        async Task BackupRestoreAsync(string phase)
        {
            if (!pg)
            {
                using var from = new SqliteConnection($"Data Source={SqlitePath("src")};Mode=ReadOnly;Pooling=False");
                using var to = new SqliteConnection($"Data Source={SqlitePath(phase)};Pooling=False");
                from.Open(); to.Open(); from.BackupDatabase(to);
                return;
            }
            string artifact = Path.Combine(root.FullName, phase + ".dump");
            await using (var destination = File.Create(artifact))
                await ContainerAsync(null, destination, "pg_dump", "-U", "fixture", "-Fc", "--no-owner",
                    "--no-privileges", "-d", "backup_src");
            await ContainerAsync(null, null, "createdb", "-U", "fixture", DbName(phase));
            await using var input = File.OpenRead(artifact);
            await ContainerAsync(input, null, "pg_restore", "-U", "fixture", "-d", DbName(phase),
                "--exit-on-error", "--single-transaction", "--no-owner", "--no-privileges");
        }

        async Task ContainerAsync(Stream? input, Stream? output, params string[] cmd)
        {
            ProcessStartInfo info;
            if (nativeConnection is not null)
            {
                Assert.True(cmd.Length > 0 && cmd[0] is "pg_dump" or "pg_restore" or "createdb");
                info = new ProcessStartInfo(Path.Combine(nativeBin!, cmd[0] + (OperatingSystem.IsWindows() ? ".exe" : "")));
                foreach (string key in info.Environment.Keys.Where(k => k.StartsWith("PG", StringComparison.OrdinalIgnoreCase)).ToArray())
                    info.Environment.Remove(key);
                info.Environment["PGPASSWORD"] = nativeConnection.Password!;
                info.Environment["PGCONNECT_TIMEOUT"] = "5";
                info.ArgumentList.Add("-h");
                info.ArgumentList.Add(nativeConnection.Host);
                info.ArgumentList.Add("-p");
                info.ArgumentList.Add(nativeConnection.Port.ToString(System.Globalization.CultureInfo.InvariantCulture));
                foreach (var arg in cmd.Skip(1)) info.ArgumentList.Add(arg);
            }
            else
            {
                info = new ProcessStartInfo("docker");
                info.ArgumentList.Add("exec");
                if (input is not null) info.ArgumentList.Add("-i");
                info.ArgumentList.Add(container!);
                foreach (var arg in cmd) info.ArgumentList.Add(arg);
            }
            info.UseShellExecute = false;
            info.RedirectStandardError = true;
            info.RedirectStandardInput = input is not null;
            info.RedirectStandardOutput = true;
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
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint GetConsoleProcessList([Out] uint[] processList, uint processCount);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GenerateConsoleCtrlEvent(uint ctrlEvent, uint processGroupId);

    internal static async Task StopStockPgProcessAsync(Process process, CancellationToken ct)
    {
        Assert.False(process.HasExited);
        if (OperatingSystem.IsWindows())
        {
            Assert.True(process.StartInfo.CreateNewProcessGroup && process.Id > 0
                && process.Id != Environment.ProcessId);
            // CTRL_BREAK_EVENT maps to ConsoleLifetime's graceful SIGQUIT.
            // Refuse a missing console or failed targeted signal; never broadcast.
            Assert.True(GenerateConsoleCtrlEvent(1, checked((uint)process.Id)),
                "Could not signal only the disposable stock PG host: " + Marshal.GetLastWin32Error());
        }
        else
        {
            using var terminate = Process.Start(new ProcessStartInfo("kill") { UseShellExecute = false,
                ArgumentList = { "-TERM", process.Id.ToString(System.Globalization.CultureInfo.InvariantCulture) } })
                ?? throw new IOException("Fixture stop unavailable.");
            await terminate.WaitForExitAsync(ct); Assert.Equal(0, terminate.ExitCode);
        }
        await process.WaitForExitAsync(ct); process.WaitForExit();
        Assert.Equal(0, process.ExitCode);
    }

    // Positive synthetic saved-file transport uses the existing private staging,
    // verification, and publication implementations in fresh actual DB contexts.
    private sealed class StoppedCreditFixtureTransport(Func<AppDbContext> open, IStorageProvider objects,
        string owner, V8SlotSignerPin pin, V8SequentialReservation admitted) : IV8SequentialSaveTransport
    {
        internal int PublishAttempts;

        public async Task BeginAsync(V8SequentialReservation request, CancellationToken ct)
        {
            Assert.Equal(admitted, request);
            await using var db = open();
            // The default path accepts only an exact replay of this existing
            // reservation; it does not admit another reservation on credit.
            await new V8SequentialStagingService(db, objects, owner).CreateAsync(request, ct);
        }

        public async Task<V8SequentialStageReceipt> StageAsync(V8SequentialReservation request,
            V8SequentialObject item, ReadOnlyMemory<byte> payload, CancellationToken ct)
        {
            Assert.Equal(admitted, request);
            await using var db = open();
            Assert.NotNull(await new V8FileDescriptorStore(db).ReadCommittedOwnAsync(
                request.Target.File, owner, request.PreviousGeneration, ct));
            Assert.Null(await new V8SequentialCommittedReadService(db).DescribeNamedOwnAsync(request.Target, pin, ct));
            return await new V8SequentialStagingService(db, objects, owner).StageAsync(request, item, payload, ct);
        }

        public async Task<V8SequentialCommitReceipt> CommitAsync(V8SequentialCommitIntent intent, CancellationToken ct)
        {
            Assert.Equal(admitted, intent.Reservation);
            if (PublishAttempts++ == 0)
            {
                await using (var ready = open())
                    await new V8SequentialStagingService(ready, objects, owner).VerifyAndMarkReadyAsync(intent, ct);
                await using (var before = open())
                {
                    Assert.NotNull(await new V8FileDescriptorStore(before).ReadCommittedOwnAsync(
                        admitted.Target.File, owner, admitted.PreviousGeneration, ct));
                    Assert.Null(await new V8SequentialCommittedReadService(before).DescribeNamedOwnAsync(admitted.Target, pin, ct));
                    Assert.Equal(4L, (await before.V8VolumeAuthorities.AsNoTracking().SingleAsync(ct)).CatalogRevision);
                    Assert.Equal(3, await before.Set<V8SaveOperationReceipt>().CountAsync(ct));
                }
                await using var published = open();
                await new V8SequentialCommittedStore(published, owner).PublishNamedReplacementAsync(intent, ct);
                // Exercise the existing exact-operation retry after an
                // otherwise successful publication without its acknowledgement.
                throw new V8SequentialUnknownResultException();
            }
            await using var replay = open();
            return await new V8SequentialCommittedStore(replay, owner).PublishNamedReplacementAsync(intent, ct);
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
    // A deterministic interrupted object PUT after the real durable ordinal
    // transaction; no bytes are published for this synthetic operation.
    private sealed class RejectNextImmutableWrite(IStorageProvider inner) : IStorageProvider
    {
        public string RecoveryIdentity => inner.RecoveryIdentity;
        public bool SupportsImmutableCreate => inner.SupportsImmutableCreate;
        public Task<bool> TryCreateImmutableAsync(string key, Stream body, CancellationToken ct = default) =>
            throw new IOException("Synthetic interruption before immutable object publication.");
        public Task<byte[]?> ReadAsync(string key, CancellationToken ct = default) => inner.ReadAsync(key, ct);
        public Task<bool> CopyToAsync(string key, Stream destination, CancellationToken ct = default) => inner.CopyToAsync(key, destination, ct);
        public Task WriteAsync(string key, Stream body, CancellationToken ct = default) => inner.WriteAsync(key, body, ct);
        public Task WriteAtomicAsync(string key, Stream body, CancellationToken ct = default) => inner.WriteAtomicAsync(key, body, ct);
        public Task DeleteAsync(string key, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<bool> ExistsAsync(string key, CancellationToken ct = default) => inner.ExistsAsync(key, ct);
        public Task<IReadOnlyList<string>> ListAsync(string? prefix = null, CancellationToken ct = default) => inner.ListAsync(prefix, ct);
        public Task<IDisposable> AcquireLockAsync(string key, CancellationToken ct = default) => inner.AcquireLockAsync(key, ct);
        public void RemoveLock(string key) => inner.RemoveLock(key);
    }

}
