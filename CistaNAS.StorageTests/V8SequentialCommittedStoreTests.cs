using Amazon.S3;
using CistaNAS.Web.Configuration;
using System.Data.Common;
using System.Diagnostics;
using Microsoft.Data.Sqlite;
using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Npgsql;
using Xunit;

namespace CistaNAS.StorageTests;

public sealed class V8SequentialCommittedPostgreSqlFactAttribute : FactAttribute
{
    public V8SequentialCommittedPostgreSqlFactAttribute()
    {
        if (Environment.GetEnvironmentVariable("CISTANAS_QA_SEQUENTIAL_PG") is null)
            Skip = "Requires the isolated sequential PostgreSQL fixture service.";
    }
}

public sealed class V8SequentialCommittedSeaweedFactAttribute : FactAttribute
{
    public V8SequentialCommittedSeaweedFactAttribute()
    {
        if (Environment.GetEnvironmentVariable("CISTANAS_QA_SEQUENTIAL_PG") is null
            || Environment.GetEnvironmentVariable("CISTANAS_QA_SEQUENTIAL_SEAWEED") is null)
            Skip = "Requires disposable sequential PostgreSQL and SeaweedFS fixture services.";
    }
}

public sealed class V8SequentialCommittedStoreTests
{
    [Fact] public Task SqliteAtomicSwitchAndRestorePreserveBothGenerations() => VerifyAsync(false);
    [V8SequentialCommittedPostgreSqlFact] public Task PostgreSqlAtomicSwitchAndRestorePreserveBothGenerations() => VerifyAsync(true);

    [Fact] public Task SqliteMultipleCompletedInitialOverlayRoots() => VerifyAsync(false, named: true, initialStreaming: true, initialOverlayDraft: true, initialOverlayPublish: true, initialOverlayContinuation: true, multiOverlay: true);
    [V8SequentialCommittedSeaweedFact] public Task PostgreSqlSeaweedMultipleCompletedInitialOverlayRoots() =>
        VerifyAsync(true, named: true, seaweed: true, initialStreaming: true, initialOverlayDraft: true, initialOverlayPublish: true, initialOverlayContinuation: true, multiOverlay: true);

    [Fact] public Task SqliteRootUnknownLengthInitialOverlayContinuation() => VerifyAsync(false, named: true, initialStreaming: true, initialOverlayDraft: true, initialOverlayPublish: true, initialOverlayContinuation: true, initialOverlayRoot: true);
    [V8SequentialCommittedSeaweedFact] public Task PostgreSqlSeaweedRootUnknownLengthInitialOverlayContinuation() =>
        VerifyAsync(true, named: true, seaweed: true, initialStreaming: true, initialOverlayDraft: true, initialOverlayPublish: true, initialOverlayContinuation: true, initialOverlayRoot: true);

    [Fact] public Task SqliteUnknownLengthInitialOverlayContinuation() => VerifyAsync(false, named: true, initialStreaming: true, initialOverlayDraft: true, initialOverlayPublish: true, initialOverlayContinuation: true);
    [V8SequentialCommittedSeaweedFact] public Task PostgreSqlSeaweedUnknownLengthInitialOverlayContinuation() =>
        VerifyAsync(true, named: true, seaweed: true, initialStreaming: true, initialOverlayDraft: true, initialOverlayPublish: true, initialOverlayContinuation: true);

    [Fact] public Task SqliteUnknownLengthInitialOverlayPublication() => VerifyAsync(false, named: true, initialStreaming: true, initialOverlayDraft: true, initialOverlayPublish: true);
    [V8SequentialCommittedSeaweedFact] public Task PostgreSqlSeaweedUnknownLengthInitialOverlayPublication() =>
        VerifyAsync(true, named: true, seaweed: true, initialStreaming: true, initialOverlayDraft: true, initialOverlayPublish: true);

    [Fact] public Task SqliteUnknownLengthInitialOverlayDraft() => VerifyAsync(false, named: true, initialStreaming: true, initialOverlayDraft: true);
    [V8SequentialCommittedSeaweedFact] public Task PostgreSqlSeaweedUnknownLengthInitialOverlayDraft() =>
        VerifyAsync(true, named: true, seaweed: true, initialStreaming: true, initialOverlayDraft: true);

    [Fact] public Task SqliteNormalDefaultFourStreamRootsBoundaryRestore() => VerifyAsync(false, named: true, initialStreaming: true, defaultStreamRoots: true);

    [Fact] public Task SqliteMultipleLargeInitialStreamRootsRestore() => VerifyAsync(false, named: true, initialStreaming: true, multiInitial: true);
    [V8SequentialCommittedSeaweedFact] public Task PostgreSqlSeaweedMultipleLargeInitialStreamRootsRestore() =>
        VerifyAsync(true, named: true, seaweed: true, initialStreaming: true, multiInitial: true);

    [Fact] public Task SqliteInitialStreamBoundaryThreeGenerationsRestore() =>
        VerifyAsync(false, named: true, initialStreaming: true, initialContinuation: true, initialDelta: true, initialBoundary: true);
    [V8SequentialCommittedSeaweedFact] public Task PostgreSqlSeaweedInitialStreamBoundaryThreeGenerationsRestore() =>
        VerifyAsync(true, named: true, seaweed: true, initialStreaming: true, initialContinuation: true, initialDelta: true, initialBoundary: true);

    [Fact] public Task SqliteLargeNamedInitialStreamDeltaRestore() => VerifyAsync(false, named: true, initialStreaming: true, initialContinuation: true, initialDelta: true);
    [V8SequentialCommittedSeaweedFact] public Task PostgreSqlSeaweedLargeNamedInitialStreamDeltaRestore() =>
        VerifyAsync(true, named: true, seaweed: true, initialStreaming: true, initialContinuation: true, initialDelta: true);

    [Fact] public Task SqliteLargeNamedInitialStreamContinuationRestore() => VerifyAsync(false, named: true, initialStreaming: true, initialContinuation: true);
    [V8SequentialCommittedSeaweedFact] public Task PostgreSqlSeaweedLargeNamedInitialStreamContinuationRestore() =>
        VerifyAsync(true, named: true, seaweed: true, initialStreaming: true, initialContinuation: true);

    [Fact] public Task SqliteLargeNamedInitialStreamingRestore() => VerifyAsync(false, named: true, initialStreaming: true);
    [V8SequentialCommittedSeaweedFact] public Task PostgreSqlSeaweedLargeNamedInitialStreamingRestore() =>
        VerifyAsync(true, named: true, seaweed: true, initialStreaming: true);

    [Fact] public Task SqliteNamedAtomicSwitchAndRestore() => VerifyAsync(false, named: true);
    [V8SequentialCommittedPostgreSqlFact] public Task PostgreSqlNamedAtomicSwitchAndRestore() => VerifyAsync(true, named: true);

    [V8SequentialCommittedSeaweedFact] public Task PostgreSqlSeaweedNamedAtomicSwitchAndRestore() =>
        VerifyAsync(true, named: true, seaweed: true);

    [Fact] public Task SqliteLargeNamedSequentialRestore() => VerifyAsync(false, named: true, largeSequential: true);
    [V8SequentialCommittedSeaweedFact] public Task PostgreSqlSeaweedLargeNamedSequentialRestore() =>
        VerifyAsync(true, named: true, seaweed: true, largeSequential: true);

    [Fact]
    public void DifferentialHardGeometryIsNotTheDefaultOrRetainedBudget()
    {
        long hard = V8DeltaSavePreparation.MaxSupportedLength;
        Assert.Equal(64L * 1024 * 1024 * 1024, hard);
        var file = new V8FileDekContext(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), 1);
        var target = new V8PinnedReadScope(file, 3);
        var prior = Guid.NewGuid(); var save = Guid.NewGuid();
        Assert.Throws<InvalidDataException>(() => V8DeltaSavePreparation.CreateDraftPlan(target, prior, save, hard, hard, [65535]));
        var plan = V8DeltaSavePreparation.CreateDraftPlan(target, prior, save, hard, hard, [65535], hard);
        Assert.Equal(65535, Assert.Single(plan.ChangedOrdinals));
        Assert.Equal(65536, V8DeltaSavePreparation.ChunkCount(hard));
        Assert.Throws<InvalidDataException>(() => V8DeltaSavePreparation.CreateDraftPlan(target, prior, save, hard, hard + 1, [65535], hard));
        Assert.True(V8DeltaSavePreparation.ValidRetainedGeometry([hard, hard]));
        Assert.False(V8DeltaSavePreparation.ValidRetainedGeometry([hard, hard, 0]));
        Assert.False(V8DeltaSavePreparation.ValidRetainedGeometry([hard], V8DeltaSavePreparation.DefaultRetainedManifestRows));
        Assert.Throws<ArgumentOutOfRangeException>(() => new V8DeltaWriteLimits(hard, 65535));
        var expanded = Enumerable.Range(0, 128).ToArray();
        var wider = V8DeltaSavePreparation.CreateDraftPlan(target, prior, save, hard, hard, expanded, hard, 128);
        Assert.Equal(V8DeltaSavePreparation.MaxSupportedChangedCiphertextBytes, wider.ReservedCiphertextBytes);
        Assert.Throws<InvalidDataException>(() => V8DeltaSavePreparation.CreateDraftPlan(target, prior, save, hard, hard, expanded, hard));
        Assert.Throws<InvalidDataException>(() => V8DeltaSavePreparation.CreateDraftPlan(target, prior, save, hard, hard,
            Enumerable.Range(0, 129).ToArray(), hard, 128));
        Assert.Throws<ArgumentOutOfRangeException>(() => new V8DeltaWriteLimits(hard, 65536, maxChangedChunks: 128));
        Assert.Equal(128, new V8DeltaWriteLimits(hard, 65536, maxChangedChunks: 128,
            retainedChangedBytes: V8DeltaSavePreparation.MaxRetainedChangedBytes).MaxChangedChunks);
    }

    [Fact] public Task SqliteLargeNamedDifferentialRestore() => VerifyAsync(false, named: true, largeSequential: true, largeDifferential: true);
    [V8SequentialCommittedSeaweedFact] public Task PostgreSqlSeaweedLargeNamedDifferentialRestore() =>
        VerifyAsync(true, named: true, seaweed: true, largeSequential: true, largeDifferential: true);

    [Fact] public Task SqliteExpandedChangedRestore() => VerifyAsync(false, named: true, largeSequential: true, largeDifferential: true, expandedChanged: true);
    [V8SequentialCommittedSeaweedFact] public Task PostgreSqlSeaweedExpandedChangedRestore() =>
        VerifyAsync(true, named: true, seaweed: true, largeSequential: true, largeDifferential: true, expandedChanged: true);

    [Fact] public Task SqliteLargeOverlayRestore() => VerifyAsync(false, named: true, largeSequential: true, largeDifferential: true, overlay: true);
    [V8SequentialCommittedSeaweedFact] public Task PostgreSqlSeaweedLargeOverlayRestore() =>
        VerifyAsync(true, named: true, seaweed: true, largeSequential: true, largeDifferential: true, overlay: true);

    [Fact] public Task SqliteOverlayAbandonmentRestore() =>
        VerifyAsync(false, named: true, largeSequential: true, largeDifferential: true, overlay: true, abandonOverlay: true);
    [V8SequentialCommittedSeaweedFact] public Task PostgreSqlSeaweedOverlayAbandonmentRestore() =>
        VerifyAsync(true, named: true, seaweed: true, largeSequential: true, largeDifferential: true, overlay: true, abandonOverlay: true);

    [Fact] public Task SqliteDraftAbandonmentRestore() =>
        VerifyAsync(false, named: true, largeSequential: true, largeDifferential: true, overlay: true, abandonOverlay: true, abandonDraft: true);
    [V8SequentialCommittedSeaweedFact] public Task PostgreSqlSeaweedDraftAbandonmentRestore() =>
        VerifyAsync(true, named: true, seaweed: true, largeSequential: true, largeDifferential: true, overlay: true, abandonOverlay: true, abandonDraft: true);

    [Fact] public Task SqliteAdmissionAbandonmentRestore() =>
        VerifyAsync(false, named: true, largeSequential: true, largeDifferential: true, overlay: true, abandonAdmission: true);
    [V8SequentialCommittedSeaweedFact] public Task PostgreSqlSeaweedAdmissionAbandonmentRestore() =>
        VerifyAsync(true, named: true, seaweed: true, largeSequential: true, largeDifferential: true, overlay: true, abandonAdmission: true);

    [Fact] public Task SqliteNestedHierarchyRestore() => VerifyAsync(false, named: true, hierarchy: true);
    [V8SequentialCommittedSeaweedFact] public Task PostgreSqlSeaweedNestedHierarchyRestore() =>
        VerifyAsync(true, named: true, seaweed: true, hierarchy: true);

    [Fact] public Task SqliteRepeatedFileMovesRestore() => VerifyAsync(false, named: true, hierarchy: true, hierarchyMoves: true);
    [V8SequentialCommittedSeaweedFact] public Task PostgreSqlSeaweedRepeatedFileMovesRestore() =>
        VerifyAsync(true, named: true, seaweed: true, hierarchy: true, hierarchyMoves: true);

    [Fact] public Task SqliteNestedFileUnlinksRestore() => VerifyAsync(false, named: true, hierarchy: true, hierarchyMoves: true, hierarchyUnlinks: true);
    [V8SequentialCommittedSeaweedFact] public Task PostgreSqlSeaweedNestedFileUnlinksRestore() =>
        VerifyAsync(true, named: true, seaweed: true, hierarchy: true, hierarchyMoves: true, hierarchyUnlinks: true);

    [Fact] public Task SqliteAtomicFileReplacementRestore() => VerifyAsync(false, named: true, hierarchy: true, atomicReplacement: true);
    [V8SequentialCommittedSeaweedFact] public Task PostgreSqlSeaweedAtomicFileReplacementRestore() =>
        VerifyAsync(true, named: true, seaweed: true, hierarchy: true, atomicReplacement: true);

    [Fact] public Task SqliteDirectoryMutationsRestore() => VerifyAsync(false, named: true, hierarchy: true, directoryMutations: true);
    [V8SequentialCommittedSeaweedFact] public Task PostgreSqlSeaweedDirectoryMutationsRestore() =>
        VerifyAsync(true, named: true, seaweed: true, hierarchy: true, directoryMutations: true);

    [Fact] public Task SqliteFourInitialNamedRootsRestore() => VerifyAsync(false, named: true, multiDifferential: true, manyRoots: true);
    [V8SequentialCommittedSeaweedFact] public Task PostgreSqlSeaweedFourInitialNamedRootsRestore() =>
        VerifyAsync(true, named: true, seaweed: true, multiDifferential: true, manyRoots: true);

    [Fact] public Task SqliteTwoNamedDifferentialFilesRestore() => VerifyAsync(false, named: true, multiDifferential: true);
    [V8SequentialCommittedSeaweedFact] public Task PostgreSqlSeaweedTwoNamedDifferentialFilesRestore() =>
        VerifyAsync(true, named: true, seaweed: true, multiDifferential: true);

    [Fact] public Task SqliteNamedDifferentialReferencesAndAtomicRestore() => VerifyAsync(false, named: true, differential: true);
    [V8SequentialCommittedSeaweedFact] public Task PostgreSqlSeaweedNamedDifferentialReferencesAndAtomicRestore() =>
        VerifyAsync(true, named: true, seaweed: true, differential: true);

    [Theory]
    [InlineData(15)]
    [InlineData(16)]
    public Task SqliteDefaultChangedCountBoundaryRestoresThreeGenerations(int changedCount)
        => VerifyAsync(false, named: true, differential: true, defaultChangedCount: changedCount);

    [Fact] public Task SqliteExpandedDifferentialHistoryRestore() => VerifyAsync(false, named: true, manyDifferentialHistory: true);
    [V8SequentialCommittedSeaweedFact] public Task PostgreSqlSeaweedExpandedDifferentialHistoryRestore() =>
        VerifyAsync(true, named: true, seaweed: true, manyDifferentialHistory: true);

    [Fact] public Task SqliteShrinkRegrowAppendIndependentHistoryRestore() =>
        VerifyAsync(false, named: true, resizeHistory: true);
    [V8SequentialCommittedSeaweedFact] public Task PostgreSqlSeaweedShrinkRegrowAppendIndependentHistoryRestore() =>
        VerifyAsync(true, named: true, seaweed: true, resizeHistory: true);

    [Fact] public Task SqliteMaximumDifferentialHistoryBoundaryRestore() =>
        VerifyAsync(false, named: true, manyDifferentialHistory: true, maximumHistoryBoundary: true);
    [V8SequentialCommittedSeaweedFact] public Task PostgreSqlSeaweedMaximumDifferentialHistoryBoundaryRestore() =>
        VerifyAsync(true, named: true, seaweed: true, manyDifferentialHistory: true, maximumHistoryBoundary: true);

    [Fact] public Task SqliteMaximumChangedCountBoundaryRestore() =>
        VerifyAsync(false, named: true, largeSequential: true, maximumChangedBoundary: true);
    [V8SequentialCommittedSeaweedFact] public Task PostgreSqlSeaweedMaximumChangedCountBoundaryRestore() =>
        VerifyAsync(true, named: true, seaweed: true, largeSequential: true, maximumChangedBoundary: true);

    private static async Task VerifyAsync(bool pg, bool named = false, bool seaweed = false, bool differential = false, bool largeSequential = false, bool largeDifferential = false, bool overlay = false, bool abandonOverlay = false, bool abandonDraft = false, bool abandonAdmission = false, bool expandedChanged = false, bool multiDifferential = false, bool manyRoots = false, bool hierarchy = false, bool hierarchyMoves = false, bool hierarchyUnlinks = false, bool directoryMutations = false, bool atomicReplacement = false, bool initialStreaming = false, bool initialContinuation = false, bool initialDelta = false, bool multiInitial = false, bool initialOverlayDraft = false, bool initialOverlayPublish = false, bool initialOverlayContinuation = false, bool initialOverlayRoot = false, bool multiOverlay = false, bool manyDifferentialHistory = false, int defaultChangedCount = 0, bool defaultStreamRoots = false, bool initialBoundary = false, bool resizeHistory = false, bool maximumHistoryBoundary = false, bool maximumChangedBoundary = false)
    {
        const string owner = "qa-sequential-store-owner";
        string fixtureDb = maximumChangedBoundary ? "sequential_store_changed_128" : resizeHistory ? "sequential_store_resize_history" : initialBoundary ? "sequential_store_initial_delta_boundary" : maximumHistoryBoundary ? "sequential_store_history_256" : manyDifferentialHistory ? "sequential_store_many_history" : multiOverlay ? "sequential_store_initial_overlay_multi" : initialOverlayRoot ? "sequential_store_initial_overlay_root" : initialOverlayContinuation ? "sequential_store_initial_overlay_continuation" : initialOverlayPublish ? "sequential_store_initial_overlay_publish" : initialOverlayDraft ? "sequential_store_initial_overlay" : multiInitial ? "sequential_store_initial_multi" : initialDelta ? "sequential_store_initial_delta" : initialContinuation ? "sequential_store_initial_continuation" : initialStreaming ? "sequential_store_initial_stream" : atomicReplacement ? "sequential_store_atomic_replace" : directoryMutations ? "sequential_store_directory_mutations" : hierarchyUnlinks ? "sequential_store_file_unlinks" : hierarchyMoves ? "sequential_store_file_moves" : hierarchy ? "sequential_store_nested_hierarchy" : manyRoots ? "sequential_store_many_roots" : multiDifferential ? "sequential_store_multi_delta" : expandedChanged ? "sequential_store_expanded_changed" : abandonAdmission ? "sequential_store_abandon_admission" : abandonDraft ? "sequential_store_abandon_draft" : abandonOverlay ? "sequential_store_abandon_overlay" : overlay ? "sequential_store_fixture_overlay" : largeDifferential ? "sequential_store_fixture_delta_large" : largeSequential ? "sequential_store_fixture_large" : "sequential_store_fixture";
        var limits = maximumChangedBoundary ? new V8SequentialWriteLimits(160L * 1024 * 1024, 192L * 1024 * 1024)
            : largeSequential ? new V8SequentialWriteLimits(128L * 1024 * 1024, 160L * 1024 * 1024) : null;
        var backupBudget = maximumChangedBoundary ? new V8PairVerificationBudget(512L * 1024 * 1024, TimeSpan.FromMinutes(10))
            : largeSequential ? new V8PairVerificationBudget(128L * 1024 * 1024, TimeSpan.FromMinutes(5)) : null;
        var root = Directory.CreateTempSubdirectory("qa-v8-sequential-commit-");
        byte[] group = RandomNumberGenerator.GetBytes(32), communication = "synthetic sequential durable storage"u8.ToArray();
        var scope = new V8FileDekContext(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), 1);
        var enrollment = V8CommunicationIdentity.CreateEnrollment(communication,
            V8CommunicationIdentity.CreateSalt(), 1, scope.DeploymentId, owner);
        var pin = new V8SlotSignerPin(owner, enrollment.Card.Fingerprint);
        await using var sourceS3 = seaweed ? OpenSeaweedFixture() : null;
        IStorageProvider storage = sourceS3 is not null ? sourceS3 :
            new LocalStorageProvider(Path.Combine(root.FullName, "authoritative-objects"), enableImmutableCreate: true);
        const string originalName = "measured-large-file.bin";
        byte[] old = Enumerable.Range(0, 4133).Select(i => (byte)(i * 17 + 3)).ToArray();
        using var login = new CancellationTokenSource();
        var abort = new RejectReadyCommit();
        try
        {
            if (seaweed) Assert.Empty(await storage.ListAsync());
            await using (var setup = Open())
            {
                await setup.Database.MigrateAsync();
                Assert.False(setup.Database.HasPendingModelChanges());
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

            if (initialStreaming)
            {
                // Existing ordinary root plus a nested parent, then one large
                // not-yet-visible named G1 stream. The initial streamName is durable
                // before any ciphertext object or content proof exists.
                Guid streamDirectory = Guid.NewGuid();
                var streamDir = V8NamespaceRecords.Seal("streaming-parent", group,
                    new(scope.DeploymentId, scope.VolumeId, streamDirectory, null, null, 1, 1, 0, streamDirectory),
                    pin, communication, enrollment.Salt, 1);
                await using (var db = Open())
                    Assert.Equal(V8DescriptorWriteResult.Written, await new V8NamespaceDirectoryStore(db).CreateRootAsync(
                        scope.DeploymentId, scope.VolumeId, 1, owner, streamDir));
                var streamFile = new V8FileDekContext(scope.DeploymentId, scope.VolumeId, Guid.NewGuid(), 1);
                Guid streamOp = Guid.NewGuid();
                var streamName = V8NamespaceRecords.Seal("large-initial.bin", group,
                    new(streamFile.DeploymentId, streamFile.VolumeId, Guid.NewGuid(), initialOverlayRoot ? null : streamDirectory, streamFile.FileId, 1, 1, 1, streamOp),
                    pin, communication, enrollment.Salt, 1);
                var streamAlternate = V8NamespaceRecords.Seal("different-initial.bin", group, streamName.Mutation,
                    pin, communication, enrollment.Salt, 1);
                long streamLength = initialBoundary ? 1048576L + 37 : 9L * 1024 * 1024 + 37;
                var streamRequest = new V8SequentialReservation(new(streamFile, 1), streamOp, streamLength,
                    V8SequentialSavePreparation.PlainChunkLimit, streamName);
                if (initialOverlayDraft)
                {
                    var initialDraft = new V8InitialOverlayReservation(streamRequest.Target, Guid.NewGuid(), streamOp, streamLength, streamName);
                    var draftPolicy = new V8InitialOverlayWriteLimits(V8SequentialSavePreparation.MaxPlainLength, 3, 64L * 1024 * 1024);
                    Assert.True(initialDraft.HasValidShape);
                    Assert.Throws<InvalidDataException>(() => initialDraft.Freeze(streamLength + 1));
                    await using (var draftDb = Open())
                    {
                        await Assert.ThrowsAsync<InvalidDataException>(() => new V8InitialOverlayStore(draftDb, storage,
                            new V8SlotSignerPin(owner, new string('0', 64)), draftPolicy).BeginAsync(initialDraft));
                        var draftStore = new V8InitialOverlayStore(draftDb, storage, pin, draftPolicy);
                        if (initialOverlayRoot)
                        {
                            Assert.Null(streamName.Mutation.ParentNodeId);
                            Assert.Equal(V8DescriptorWriteResult.Written, await V8AtomicNamedCreate.CheckExactInitialStreamNameAsync(draftDb, streamName, owner, login.Token));
                            Assert.Equal(V8DescriptorWriteResult.Conflict, await V8AtomicNamedCreate.CheckExactNameAsync(draftDb, streamName, owner, V8AtomicNamedCreate.AnyParentDepth, login.Token));
                            byte[] invalidSignature = streamName.Signature.ToArray();
                            invalidSignature[0] ^= 1;
                            await Assert.ThrowsAsync<InvalidDataException>(() => draftStore.BeginAsync(initialDraft with { InitialName = streamName with { Signature = invalidSignature } }));
                            var missingParent = V8NamespaceRecords.Seal("large-initial.bin", group,
                                streamName.Mutation with { ParentNodeId = Guid.NewGuid() }, pin, communication, enrollment.Salt, 1);
                            await Assert.ThrowsAsync<InvalidDataException>(() => draftStore.BeginAsync(initialDraft with { InitialName = missingParent }));
                            Assert.Empty(await draftDb.Set<V8InitialOverlayDraftRecord>().AsNoTracking().ToArrayAsync());
                        }
                        await draftStore.BeginAsync(initialDraft);
                        await draftStore.BeginAsync(initialDraft);
                        var durable = Assert.Single(await draftDb.Set<V8InitialOverlayDraftRecord>().AsNoTracking().ToArrayAsync());
                        Assert.Equal(JsonSerializer.SerializeToUtf8Bytes(streamName), durable.InitialAuthenticatedName);
                        Assert.Equal(V8InitialOverlayWriteLimits.Charge(streamLength, 3), durable.ReservedCiphertextBytes);
                        Assert.Null(durable.FrozenPlaintextLength);
                        await Assert.ThrowsAsync<InvalidDataException>(() => draftStore.BeginAsync(initialDraft with { InitialName = streamAlternate }));
                        await Assert.ThrowsAsync<InvalidDataException>(() => new V8SequentialStagingService(draftDb, storage, owner,
                            enableNamedInitial: true).CreateAsync(streamRequest));
                        await PublishOldAsync(draftDb, new(streamFile.DeploymentId, streamFile.VolumeId, Guid.NewGuid(), 1),
                            "draft-conflict.bin", expectedBegin: V8AdmissionResult.Conflict);
                        var moved = V8NamespaceRecords.Seal("renamed-parent", group, streamDir.Mutation with
                        {
                            OperationId = Guid.NewGuid(), NodeRevision = 2, PreviousNameSha256 = V8NamespaceRecords.PreviousNameDigest(streamDir)
                        }, pin, communication, enrollment.Salt, 1);
                        Assert.Equal(V8DescriptorWriteResult.Conflict, await new V8DirectoryMutationStore(draftDb).MoveAsync(owner, streamDir, moved));
                        Assert.Null(await new V8SequentialCommittedReadService(draftDb).DescribeNamedOwnAsync(streamRequest.Target, pin));
                        await Assert.ThrowsAsync<InvalidDataException>(() => V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(draftDb,
                            storage, new(scope.DeploymentId, scope.VolumeId, 1, 2), pin));
                    }
                    byte[] tempKey = RandomNumberGenerator.GetBytes(32), page = new byte[V8InitialOverlayPage.PlainBytes];
                    using (var data = new GeneratedBytes(page.Length, 71)) data.ReadExactly(page);
                    var retainedKeys = (await storage.ListAsync()).ToHashSet(StringComparer.Ordinal);
                    try
                    {
                        var initialFirst = new V8InitialOverlayCoordinate(initialDraft.Target, initialDraft.DraftId, initialDraft.SaveId, Guid.NewGuid(), 1);
                        var secondPage = initialFirst with { CandidateId = Guid.NewGuid() };
                        var thirdPage = initialFirst with { CandidateId = Guid.NewGuid(), Ordinal = 7 };
                        var fourthPage = initialFirst with { CandidateId = Guid.NewGuid(), Ordinal = 8 };
                        var wrongScope = initialFirst with { Target = new(initialFirst.Target.File, 2) };
                        Assert.False(V8InitialOverlayPage.Valid(wrongScope));
                        Assert.False(V8InitialOverlayPage.Matches(initialDraft, initialFirst with { Ordinal = 10 }));
                        byte[] firstCipher = V8InitialOverlayPage.Seal(initialFirst, page, tempKey);
                        var firstDecl = new V8InitialOverlayDeclaration(initialFirst, Convert.ToHexString(SHA256.HashData(firstCipher)));
                        Assert.Equal(page, V8InitialOverlayPage.Open(firstDecl, firstCipher, tempKey));
                        await using (var stageDb = Open())
                        {
                            var draftStore = new V8InitialOverlayStore(stageDb, storage, pin, draftPolicy);
                            using (var input = new MemoryStream(firstCipher, writable: false)) await draftStore.StageAsync(initialDraft, firstDecl, input);
                            using (var replay = new MemoryStream(firstCipher, writable: false)) await draftStore.StageAsync(initialDraft, firstDecl, replay);
                        }
                        byte[] previousPage = page.ToArray();
                        page[123] ^= 0xA5;
                        byte[] secondCipher = V8InitialOverlayPage.Seal(secondPage, page, tempKey);
                        var secondDecl = new V8InitialOverlayDeclaration(secondPage, Convert.ToHexString(SHA256.HashData(secondCipher)));
                        Assert.ThrowsAny<CryptographicException>(() => V8InitialOverlayPage.Open(secondDecl with { Coordinate = initialFirst }, secondCipher, tempKey));
                        await using (var stageDb = Open())
                        {
                            var draftStore = new V8InitialOverlayStore(stageDb, storage, pin, draftPolicy);
                            using (var wrong = new MemoryStream(secondCipher, writable: false))
                                await Assert.ThrowsAsync<InvalidDataException>(() => draftStore.StageAsync(initialDraft,
                                    secondDecl with { Coordinate = initialFirst }, wrong));
                            using var input = new MemoryStream(secondCipher, writable: false);
                            await draftStore.StageAsync(initialDraft, secondDecl, input);
                            Assert.Equal(previousPage, V8InitialOverlayPage.Open(firstDecl, await draftStore.ReadAsync(initialDraft, firstDecl), tempKey));
                            Assert.Equal(page, V8InitialOverlayPage.Open(secondDecl, await draftStore.ReadAsync(initialDraft, secondDecl), tempKey));
                        }
                        byte[] thirdCipher = V8InitialOverlayPage.Seal(thirdPage, page, tempKey);
                        var thirdDecl = new V8InitialOverlayDeclaration(thirdPage, Convert.ToHexString(SHA256.HashData(thirdCipher)));
                        await using (var missing = Open())
                        {
                            var draftStore = new V8InitialOverlayStore(missing, storage, pin, draftPolicy);
                            using var shortBody = new MemoryStream(thirdCipher, 0, thirdCipher.Length - 1, writable: false);
                            await Assert.ThrowsAsync<EndOfStreamException>(() => draftStore.StageAsync(initialDraft, thirdDecl, shortBody));
                            Assert.Equal(3, await missing.Set<V8InitialOverlayCandidateRecord>().CountAsync());
                            Assert.DoesNotContain(V8InitialOverlayStore.ObjectKey(thirdPage), await storage.ListAsync());
                        }
                        await using (var retryDb = Open())
                        {
                            var draftStore = new V8InitialOverlayStore(retryDb, storage, pin, draftPolicy);
                            using var retry = new MemoryStream(thirdCipher, writable: false);
                            await draftStore.StageAsync(initialDraft, thirdDecl, retry);
                            byte[] fourthCipher = V8InitialOverlayPage.Seal(fourthPage, page, tempKey);
                            using var refused = new MemoryStream(fourthCipher, writable: false);
                            await Assert.ThrowsAsync<InvalidDataException>(() => draftStore.StageAsync(initialDraft,
                                new(fourthPage, Convert.ToHexString(SHA256.HashData(fourthCipher))), refused));
                            Assert.DoesNotContain(V8InitialOverlayStore.ObjectKey(fourthPage), await storage.ListAsync());
                            var exact = await draftStore.FreezeAsync(initialDraft, 5L * 1024 * 1024 + 17);
                            Assert.Equal(JsonSerializer.SerializeToUtf8Bytes(exact),
                                JsonSerializer.SerializeToUtf8Bytes(await draftStore.FreezeAsync(initialDraft, exact.Length)));
                            await Assert.ThrowsAsync<InvalidDataException>(() => draftStore.FreezeAsync(initialDraft, exact.Length + 1));
                            using var late = new MemoryStream(firstCipher, writable: false);
                            await Assert.ThrowsAsync<InvalidDataException>(() => draftStore.StageAsync(initialDraft, firstDecl, late));
                            Assert.Equal(page, V8InitialOverlayPage.Open(thirdDecl, await draftStore.ReadAsync(initialDraft, thirdDecl), tempKey));
                            Assert.False(await retryDb.Set<V8FileDescriptorRecord>().AnyAsync(r => r.FileId == streamFile.FileId));
                            Assert.Equal(2, (await retryDb.V8VolumeAuthorities.AsNoTracking().SingleAsync()).CatalogRevision);
                            Assert.Equal(V8InitialOverlayWriteLimits.Charge(streamLength, 3),
                                (await retryDb.Set<V8InitialOverlayDraftRecord>().AsNoTracking().SingleAsync()).ReservedCiphertextBytes);
                            await Assert.ThrowsAsync<InvalidDataException>(() => V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(retryDb,
                                storage, new(scope.DeploymentId, scope.VolumeId, 1, 2), pin));
                        }
                        await RestoreCopyAsync("pending_initial_overlay");
                        await using var frozenDb = Open(phase: "pending_initial_overlay");
                        var restarted = new V8InitialOverlayStore(frozenDb, storage, pin, draftPolicy);
                        Assert.Equal(page, V8InitialOverlayPage.Open(secondDecl, await restarted.ReadAsync(initialDraft, secondDecl), tempKey));
                        string oldSchema = pg ? "20261226124715_V8RetainedInitialStreamProof" : "20261226124710_V8RetainedInitialStreamProof";
                        await Assert.ThrowsAnyAsync<DbException>(() => frozenDb.Database.GetService<IMigrator>().MigrateAsync(oldSchema));
                        Assert.True(retainedKeys.IsSubsetOf(await storage.ListAsync()));
                        Assert.Equal(3, await frozenDb.Set<V8InitialOverlayCandidateRecord>().CountAsync());
                        Console.WriteLine($"V8_INITIAL_OVERLAY_{(seaweed ? "PG_SEAWEED" : "SQLITE")}_FROZEN_DRAFT_BOUND_NAME_CANDIDATES 3 BYTE_CHARGE_RETAINED_NO_PUBLISH");
                        Console.WriteLine("V8_INITIAL_OVERLAY_EXACT_REPLAY_CROSS_SCOPE_CHANGED_CANDIDATE_QUOTA_PENDING_PAIR_DOWNGRADE_DENIED");
                        if (initialOverlayPublish)
                        {
                            long exactLength = 5L * 1024 * 1024 + 17;
                            // A test oracle constructs expected bytes independently.
                            // The production sequential publisher consumes the
                            // frozen source one canonical chunk at a time.
                            byte[] expectedInitial = new byte[checked((int)exactLength)];
                            page.CopyTo(expectedInitial, V8InitialOverlayPage.PlainBytes);
                            var initialExact = initialDraft.Freeze(exactLength);
                            var beforePublish = (await storage.ListAsync()).ToHashSet(StringComparer.Ordinal);
                            var finalTransport = new TestTransport(addAbort => Open(addAbort), storage, owner, streamFile, pin,
                                named: true, expectedCatalogBefore: 2, expectedReceiptCountBefore: 1, enableNamedInitial: true);
                            using (var initialSource = new MemoryStream(expectedInitial, writable: false))
                                Assert.Equal(initialExact.Target, (await V8SequentialSavePreparation.SaveAsync(initialExact, initialSource, group,
                                    pin, communication, enrollment.Salt, 1, finalTransport)).Published);
                            Assert.True(finalTransport.AbortVerified); Assert.Equal(2, finalTransport.RetryCount);
                            Assert.True(beforePublish.IsSubsetOf(await storage.ListAsync()));
                            await using (var live = Open())
                            {
                                var completed = Assert.Single(await live.Set<V8InitialOverlayDraftRecord>().AsNoTracking().ToArrayAsync());
                                Assert.True(completed.Completed);
                                Assert.Equal(exactLength, completed.FrozenPlaintextLength);
                                Assert.Equal(V8InitialOverlayWriteLimits.Charge(streamLength, 3), completed.ReservedCiphertextBytes);
                                Assert.Equal(3, await live.Set<V8InitialOverlayCandidateRecord>().CountAsync());
                                await Assert.ThrowsAsync<InvalidDataException>(() => new V8InitialOverlayStore(live, storage, pin, draftPolicy)
                                    .ReadAsync(initialDraft, firstDecl));
                                await Assert.ThrowsAsync<InvalidDataException>(() => new V8SequentialStagingService(live, storage, owner).CreateAsync(new(new(streamFile, 2), Guid.NewGuid(), exactLength, V8SequentialSavePreparation.PlainChunkLimit)));
                            }
                            await RestoreCopyAsync("initial_overlay_published");
                            await using var publishedDb = Open(phase: "initial_overlay_published");
                            var publishedObjects = new LocalStorageProvider(Path.Combine(root.FullName, "initial-overlay-published-objects"), enableImmutableCreate: true);
                            var publishedCut = new V8ExpectedSnapshot(scope.DeploymentId, scope.VolumeId, 1, 3);
                            var publishedReport = await V8PairedSnapshotVerifier.CopyVerifiedSignedNamespaceAsync(publishedDb,
                                storage, publishedObjects, publishedCut, pin, login.Token);
                            Assert.Equal(8, publishedReport.Objects);
                            Assert.Equal(publishedReport, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(publishedDb, publishedObjects,
                                publishedCut, pin, login.Token));
                            var opened = Assert.IsType<V8SequentialCommitIntent>(await new V8SequentialCommittedReadService(publishedDb)
                                .DescribeNamedOwnAsync(initialExact.Target, pin));
                            var publishedLayout = V8ReadManifestCommitment.OpenVerifiedLayout(initialExact.Target, opened.EncryptedMetadata, opened.Dek, group,
                                opened.Objects.Select(c => new V8PinnedChunkMetadata(c.Ordinal, 0, c.CiphertextSha256)).ToArray());
                            var overlayFullHash = await ReadShaAsync(publishedLayout, i => V8SequentialStagingService.ObjectKey(initialExact, i), publishedObjects);
                            Assert.Equal(SHA256.HashData(expectedInitial), overlayFullHash);
                            Assert.DoesNotContain(V8InitialOverlayStore.ObjectKey(firstDecl.Coordinate), await publishedObjects.ListAsync(null, login.Token));
                            Assert.Contains(V8InitialOverlayStore.ObjectKey(firstDecl.Coordinate), await storage.ListAsync());
                            if (initialOverlayContinuation)
                            {
                                var overlayNext = new V8SequentialReservation(new(streamFile, 2), Guid.NewGuid(), exactLength + 17,
                                    V8SequentialSavePreparation.PlainChunkLimit);
                                byte[] overlayNextBytes = new byte[checked((int)overlayNext.Length)];
                                expectedInitial.CopyTo(overlayNextBytes, 0);
                                overlayNextBytes[2 * V8InitialOverlayPage.PlainBytes + 5] = 0xAB;
                                overlayNextBytes[^1] = 0xCD;
                                var afterG1Keys = (await storage.ListAsync()).ToHashSet(StringComparer.Ordinal);
                                var continuationTransport = new TestTransport(addAbort => Open(addAbort), storage, owner, streamFile, pin,
                                    named: true, expectedCatalogBefore: 3, expectedReceiptCountBefore: 2, enableInitialContinuation: true);
                                using (var nextSource = new MemoryStream(overlayNextBytes, writable: false))
                                    Assert.Equal(overlayNext.Target, (await V8SequentialSavePreparation.SaveAsync(overlayNext, nextSource, group,
                                        pin, communication, enrollment.Salt, 1, continuationTransport)).Published);
                                Assert.True(continuationTransport.AbortVerified); Assert.Equal(2, continuationTransport.RetryCount);
                                Assert.True(afterG1Keys.IsSubsetOf(await storage.ListAsync()));
                                await RestoreCopyAsync("initial_overlay_continuation");
                                await using var overlayG2Db = Open(phase: "initial_overlay_continuation");
                                var overlayG2Objects = new LocalStorageProvider(Path.Combine(root.FullName, "initial-overlay-g2-objects"), enableImmutableCreate: true);
                                var overlayG2Cut = new V8ExpectedSnapshot(scope.DeploymentId, scope.VolumeId, 1, 4);
                                var overlayG2Report = await V8PairedSnapshotVerifier.CopyVerifiedSignedNamespaceAsync(overlayG2Db,
                                    storage, overlayG2Objects, overlayG2Cut, pin, login.Token);
                                Assert.Equal(14, overlayG2Report.Objects); // ordinary root + 6 G1 + 6 G2
                                Assert.Equal(overlayG2Report, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(overlayG2Db,
                                    overlayG2Objects, overlayG2Cut, pin, login.Token));
                                Assert.Equal(publishedReport, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(publishedDb,
                                    publishedObjects, publishedCut, pin, login.Token));
                                var overlayG2 = Assert.IsType<V8SequentialCommitIntent>(await new V8SequentialCommittedReadService(overlayG2Db)
                                    .DescribeNamedOwnAsync(overlayNext.Target, pin));
                                var overlayG2Layout = V8ReadManifestCommitment.OpenVerifiedLayout(overlayNext.Target, overlayG2.EncryptedMetadata, overlayG2.Dek, group,
                                    overlayG2.Objects.Select(c => new V8PinnedChunkMetadata(c.Ordinal, 0, c.CiphertextSha256)).ToArray());
                                byte[] overlayG2Sha = await ReadShaAsync(overlayG2Layout, i => V8SequentialStagingService.ObjectKey(overlayNext, i), overlayG2Objects);
                                Assert.Equal(SHA256.HashData(overlayNextBytes), overlayG2Sha);
                                var overlayG2Descriptor = await overlayG2Db.Set<V8FileDescriptorRecord>().AsNoTracking().SingleAsync(r => r.FileId == streamFile.FileId);
                                Assert.True(V8SequentialMarker.IsOverlayContinuation(overlayG2Descriptor.ObjectManifest));
                                Assert.True(V8InitialNameLineage.TryRead(overlayG2Descriptor, out var overlayLineage));
                                var historicalG1 = Assert.IsType<V8SequentialCommitIntent>(await V8RetainedInitialStreamProof.ReadAsync(overlayG2Db,
                                    streamFile, overlayLineage!, pin, enrollment.Card, login.Token));
                                var historicalG1Layout = V8ReadManifestCommitment.OpenVerifiedLayout(initialExact.Target, historicalG1.EncryptedMetadata,
                                    historicalG1.Dek, group, historicalG1.Objects.Select(c => new V8PinnedChunkMetadata(c.Ordinal, 0, c.CiphertextSha256)).ToArray());
                                Assert.Equal(overlayFullHash, await ReadShaAsync(historicalG1Layout,
                                    i => V8SequentialStagingService.ObjectKey(initialExact, i), overlayG2Objects));
                                Assert.Equal(3, await overlayG2Db.Set<V8InitialOverlayCandidateRecord>().CountAsync());
                                var completed = Assert.Single(await overlayG2Db.Set<V8InitialOverlayDraftRecord>().AsNoTracking().ToArrayAsync());
                                Assert.True(completed.Completed);
                                Assert.Equal(V8InitialOverlayWriteLimits.Charge(streamLength, 3), completed.ReservedCiphertextBytes);
                                byte[] g3Bytes = overlayNextBytes.ToArray();
                                g3Bytes[1234567] ^= 0xA5;
                                using var nextDelta = await V8DeltaSavePreparation.PrepareAsync(overlayG2Layout, overlayNext.SaveId, Guid.NewGuid(),
                                    overlayNext.Length, [1], (ordinal, len, _) => ValueTask.FromResult(g3Bytes.AsSpan(ordinal * 1024 * 1024, len).ToArray()),
                                    group, pin, communication, enrollment.Salt, 1, login.Token);
                                await using (var blocked = Open())
                                    await Assert.ThrowsAsync<InvalidDataException>(() => new V8DeltaCommittedStore(blocked, storage,
                                        new V8SlotSignerPin(owner, new string('0', 64))).BeginAsync(nextDelta.Intent, login.Token));
                                var priorKeys = (await storage.ListAsync()).ToHashSet(StringComparer.Ordinal);
                                await using (var begin = Open())
                                    await new V8DeltaCommittedStore(begin, storage, pin).BeginAsync(nextDelta.Intent, login.Token);
                                await using (var stage = Open())
                                {
                                    using var body = new MemoryStream(nextDelta.ChangedCiphertext[1], writable: false);
                                    await new V8DeltaCommittedStore(stage, storage, pin).StageChunkAsync(nextDelta.Intent, 1, body, login.Token);
                                }
                                await using (var overlayAbort = Open(interceptor: new RejectDeltaFinalize()))
                                    await Assert.ThrowsAsync<DoNotCommitFixture>(() => new V8DeltaCommittedStore(overlayAbort, storage, pin).FinalizeAsync(nextDelta.Intent, login.Token));
                                await using (var stillG2 = Open())
                                {
                                    Assert.NotNull(await new V8SequentialCommittedReadService(stillG2).DescribeNamedOwnAsync(overlayNext.Target, pin));
                                    Assert.Null(await new V8DeltaCommittedStore(stillG2, storage, pin).DescribeOwnAsync(nextDelta.Intent.Target));
                                }
                                await using (var retry = Open())
                                {
                                    var store = new V8DeltaCommittedStore(retry, storage, pin);
                                    Assert.Equal(nextDelta.Intent.Target, await store.FinalizeAsync(nextDelta.Intent, login.Token));
                                    Assert.Equal(nextDelta.Intent.Target, await store.FinalizeAsync(nextDelta.Intent, login.Token));
                                }
                                Assert.True(priorKeys.IsSubsetOf(await storage.ListAsync()));
                                await RestoreCopyAsync("initial_overlay_delta");
                                await using var g3Db = Open(phase: "initial_overlay_delta");
                                var g3Objects = new LocalStorageProvider(Path.Combine(root.FullName, "initial-overlay-g3-objects"), enableImmutableCreate: true);
                                var g3Cut = new V8ExpectedSnapshot(scope.DeploymentId, scope.VolumeId, 1, 5);
                                var g3Report = await V8PairedSnapshotVerifier.CopyVerifiedSignedNamespaceAsync(g3Db, storage, g3Objects, g3Cut, pin, login.Token);
                                Assert.Equal(14, g3Report.Objects);
                                Assert.Equal(g3Report, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(g3Db, g3Objects, g3Cut, pin, login.Token));
                                Assert.Equal(overlayG2Report, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(overlayG2Db, overlayG2Objects, overlayG2Cut, pin));
                                var g3Store = new V8DeltaCommittedStore(g3Db, g3Objects, pin);
                                var g3 = Assert.IsType<V8DeltaCommitted>(await g3Store.DescribeOwnAsync(nextDelta.Intent.Target));
                                var g3Layout = V8ReadManifestCommitment.OpenVerifiedLayout(g3.Intent.Target, g3.Intent.EncryptedMetadata, g3.Intent.Dek, group,
                                    g3.Objects.Select(c => new V8PinnedChunkMetadata(c.Ordinal, c.Revision, c.Sha256)).ToArray());
                                byte[] g3Sha = await ReadShaAsync(g3Layout, i => g3.Objects[i].Key, g3Objects);
                                Assert.Equal(SHA256.HashData(g3Bytes), g3Sha);
                                Assert.Equal(overlayFullHash, await ReadShaAsync(historicalG1Layout,
                                    i => V8SequentialStagingService.ObjectKey(initialExact, i), g3Objects));
                                if (multiOverlay)
                                {
                                    var other = new V8FileDekContext(scope.DeploymentId, scope.VolumeId, Guid.NewGuid(), 1);
                                    Guid otherSave = Guid.NewGuid();
                                    var otherName = V8NamespaceRecords.Seal("second-initial.bin", group,
                                        new(other.DeploymentId, other.VolumeId, Guid.NewGuid(), null, other.FileId, 1, 1, 1, otherSave),
                                        pin, communication, enrollment.Salt, 1);
                                    var otherDraft = new V8InitialOverlayReservation(new(other, 1), Guid.NewGuid(), otherSave, streamLength, otherName);
                                    var secondPolicy = new V8InitialOverlayWriteLimits(V8SequentialSavePreparation.MaxPlainLength, 3, 64L * 1024 * 1024, 2);
                                    var sequentialPolicy = new V8SequentialWriteLimits(V8SequentialSavePreparation.MaxPlainLength, 64L * 1024 * 1024, maxStreamedInitialRoots: 2);
                                    var third = new V8FileDekContext(scope.DeploymentId, scope.VolumeId, Guid.NewGuid(), 1);
                                    Guid thirdSave = Guid.NewGuid();
                                    var thirdName = V8NamespaceRecords.Seal("third-initial.bin", group,
                                        new(third.DeploymentId, third.VolumeId, Guid.NewGuid(), null, third.FileId, 1, 1, 1, thirdSave),
                                        pin, communication, enrollment.Salt, 1);
                                    var thirdDraft = new V8InitialOverlayReservation(new(third, 1), Guid.NewGuid(), thirdSave, streamLength, thirdName);
                                    const int otherLength = 2 * 1024 * 1024 + 13;
                                    V8SequentialReservation otherExact;
                                    await using (var otherDb = Open())
                                    {
                                        await Assert.ThrowsAsync<InvalidDataException>(() => new V8InitialOverlayStore(otherDb, storage, pin, draftPolicy).BeginAsync(otherDraft));
                                        var otherStore = new V8InitialOverlayStore(otherDb, storage, pin, secondPolicy);
                                        await otherStore.BeginAsync(otherDraft);
                                        // Even a deliberately larger bound does not authorize a second pending root.
                                        await Assert.ThrowsAsync<InvalidDataException>(() => new V8InitialOverlayStore(otherDb, storage, pin,
                                            new V8InitialOverlayWriteLimits(V8SequentialSavePreparation.MaxPlainLength, 3, 96L * 1024 * 1024, 3)).BeginAsync(thirdDraft));
                                        otherExact = await otherStore.FreezeAsync(otherDraft, otherLength);
                                        Assert.Equal(2, await otherDb.Set<V8InitialOverlayDraftRecord>().CountAsync());
                                    }
                                    byte[] otherBytes = new byte[otherLength];
                                    using (var secondOverlaySource = new GeneratedBytes(otherLength, 91)) secondOverlaySource.ReadExactly(otherBytes);
                                    var otherTransport = new TestTransport(addAbort => Open(addAbort), storage, owner, other, pin,
                                        named: true, expectedCatalogBefore: 5, expectedReceiptCountBefore: 4, enableNamedInitial: true, limits: sequentialPolicy);
                                    using (var secondOverlaySource = new MemoryStream(otherBytes, writable: false))
                                        Assert.Equal(otherExact.Target, (await V8SequentialSavePreparation.SaveAsync(otherExact, secondOverlaySource, group,
                                            pin, communication, enrollment.Salt, 1, otherTransport)).Published);
                                    byte[] otherG1Sha = SHA256.HashData(otherBytes);
                                    otherBytes[12345] ^= 0x71;
                                    var otherNext = new V8SequentialReservation(new(other, 2), Guid.NewGuid(), otherLength, V8SequentialSavePreparation.PlainChunkLimit);
                                    var otherContinuation = new TestTransport(addAbort => Open(addAbort), storage, owner, other, pin,
                                        named: true, expectedCatalogBefore: 6, expectedReceiptCountBefore: 5, enableInitialContinuation: true, limits: sequentialPolicy);
                                    using (var secondOverlaySource = new MemoryStream(otherBytes, writable: false))
                                        Assert.Equal(otherNext.Target, (await V8SequentialSavePreparation.SaveAsync(otherNext, secondOverlaySource, group,
                                            pin, communication, enrollment.Salt, 1, otherContinuation)).Published);
                                    await using (var limited = Open())
                                    {
                                        await Assert.ThrowsAsync<InvalidDataException>(() => new V8InitialOverlayStore(limited, storage, pin, secondPolicy).BeginAsync(thirdDraft));
                                        var retainedDrafts = await limited.Set<V8InitialOverlayDraftRecord>().AsNoTracking().ToArrayAsync();
                                        Assert.Equal(2, retainedDrafts.Length);
                                        Assert.All(retainedDrafts, r =>
                                        {
                                            Assert.True(r.Completed);
                                            Assert.Equal(V8InitialOverlayWriteLimits.Charge(streamLength, 3), r.ReservedCiphertextBytes);
                                        });
                                    }
                                    await RestoreCopyAsync("initial_overlay_multi");
                                    await using var multiDb = Open(phase: "initial_overlay_multi");
                                    var multiObjects = new LocalStorageProvider(Path.Combine(root.FullName, "initial-overlay-multi-objects"), enableImmutableCreate: true);
                                    var multiCut = new V8ExpectedSnapshot(scope.DeploymentId, scope.VolumeId, 1, 7);
                                    var multiReport = await V8PairedSnapshotVerifier.CopyVerifiedSignedNamespaceAsync(multiDb, storage, multiObjects, multiCut, pin, login.Token);
                                    Assert.Equal(multiReport, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(multiDb, multiObjects, multiCut, pin, login.Token));
                                    Assert.Equal(20, multiReport.Objects);
                                    Assert.Equal(g3Report, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(g3Db, g3Objects, g3Cut, pin, login.Token));
                                    Assert.Equal(g3Sha, await ReadShaAsync(g3Layout, i => g3.Objects[i].Key, multiObjects));
                                    var otherG2 = Assert.IsType<V8SequentialCommitIntent>(await new V8SequentialCommittedReadService(multiDb).DescribeNamedOwnAsync(otherNext.Target, pin));
                                    var otherLayout = V8ReadManifestCommitment.OpenVerifiedLayout(otherNext.Target, otherG2.EncryptedMetadata, otherG2.Dek, group,
                                        otherG2.Objects.Select(c => new V8PinnedChunkMetadata(c.Ordinal, 0, c.CiphertextSha256)).ToArray());
                                    var otherSha = await ReadShaAsync(otherLayout, i => V8SequentialStagingService.ObjectKey(otherNext, i), multiObjects);
                                    Assert.Equal(SHA256.HashData(otherBytes), otherSha);
                                    var otherDescriptor = await multiDb.Set<V8FileDescriptorRecord>().AsNoTracking().SingleAsync(r => r.FileId == other.FileId);
                                    Assert.True(V8InitialNameLineage.TryRead(otherDescriptor, out var otherLineage));
                                    var otherPrior = Assert.IsType<V8SequentialCommitIntent>(await V8RetainedInitialStreamProof.ReadAsync(multiDb, other,
                                        otherLineage!, pin, enrollment.Card, login.Token));
                                    var otherPriorLayout = V8ReadManifestCommitment.OpenVerifiedLayout(otherExact.Target, otherPrior.EncryptedMetadata, otherPrior.Dek, group,
                                        otherPrior.Objects.Select(c => new V8PinnedChunkMetadata(c.Ordinal, 0, c.CiphertextSha256)).ToArray());
                                    Assert.Equal(otherG1Sha, await ReadShaAsync(otherPriorLayout, i => V8SequentialStagingService.ObjectKey(otherExact, i), multiObjects));
                                    Console.WriteLine($"V8_MULTI_OVERLAY_{(seaweed ? "PG_SEAWEED" : "SQLITE")}_INDEPENDENT_TWO_SHA {Convert.ToHexString(g3Sha)} BYTES={g3Bytes.Length} G3 {Convert.ToHexString(otherSha)} BYTES={otherLength} G2");
                                    Console.WriteLine("V8_MULTI_OVERLAY_PENDING_THIRD_DENIED_RETAINED_CHARGE_NO_CREDIT");
                                }
                                var g3Descriptor = await g3Db.Set<V8FileDescriptorRecord>().AsNoTracking().SingleAsync(r => r.FileId == streamFile.FileId);
                                Assert.True(V8DeltaMarker.HasOverlayInitial(g3Descriptor.ObjectManifest));
                                byte[] exactG3Marker = g3Descriptor.ObjectManifest!.ToArray(), downgraded = exactG3Marker.ToArray();
                                downgraded[3] = 2;
                                await g3Db.Set<V8FileDescriptorRecord>().Where(r => r.FileId == streamFile.FileId)
                                    .ExecuteUpdateAsync(u => u.SetProperty(r => r.ObjectManifest, downgraded));
                                Assert.Null(await g3Store.DescribeOwnAsync(nextDelta.Intent.Target));
                                await Assert.ThrowsAsync<InvalidDataException>(() => V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(g3Db, g3Objects, g3Cut, pin));
                                await g3Db.Set<V8FileDescriptorRecord>().Where(r => r.FileId == streamFile.FileId)
                                    .ExecuteUpdateAsync(u => u.SetProperty(r => r.ObjectManifest, exactG3Marker));
                                await g3Db.Set<V8InitialOverlayCandidateRecord>().Where(r => r.CandidateId == firstDecl.Coordinate.CandidateId).ExecuteDeleteAsync();
                                Assert.Null(await g3Store.DescribeOwnAsync(nextDelta.Intent.Target));
                                await Assert.ThrowsAsync<InvalidDataException>(() => V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(g3Db, g3Objects, g3Cut, pin));
                                Console.WriteLine($"V8_INITIAL_OVERLAY_DELTA_{(seaweed ? "PG_SEAWEED" : "SQLITE")}_RESTORED_FULL_SHA {Convert.ToHexString(g3Sha)} BYTES={g3Bytes.Length} G3 RETAINED_G1={Convert.ToHexString(overlayFullHash)} PRIOR_G2={Convert.ToHexString(overlayG2Sha)}");
                                Console.WriteLine("V8_INITIAL_OVERLAY_DELTA_G1_G2_G3_ATOMIC_REPLAY_HISTORY_TAMPER_DOWNGRADE_DENIED");
                                byte[] exactG2Marker = overlayG2Descriptor.ObjectManifest!.ToArray(), oldG2Marker = exactG2Marker.ToArray();
                                oldG2Marker[3] = 4;
                                await overlayG2Db.Set<V8FileDescriptorRecord>().Where(r => r.FileId == streamFile.FileId)
                                    .ExecuteUpdateAsync(u => u.SetProperty(r => r.ObjectManifest, oldG2Marker));
                                Assert.Null(await new V8SequentialCommittedReadService(overlayG2Db).DescribeNamedOwnAsync(overlayNext.Target, pin));
                                await Assert.ThrowsAsync<InvalidDataException>(() => V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(overlayG2Db, overlayG2Objects, overlayG2Cut, pin));
                                await overlayG2Db.Set<V8FileDescriptorRecord>().Where(r => r.FileId == streamFile.FileId)
                                    .ExecuteUpdateAsync(u => u.SetProperty(r => r.ObjectManifest, exactG2Marker));
                                await overlayG2Db.Set<V8InitialOverlayCandidateRecord>().Where(r => r.CandidateId == firstDecl.Coordinate.CandidateId).ExecuteDeleteAsync();
                                Assert.Null(await new V8SequentialCommittedReadService(overlayG2Db).DescribeNamedOwnAsync(overlayNext.Target, pin));
                                await Assert.ThrowsAsync<InvalidDataException>(() => V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(overlayG2Db, overlayG2Objects, overlayG2Cut, pin));
                                Console.WriteLine($"V8_INITIAL_OVERLAY_CONTINUATION_{(seaweed ? "PG_SEAWEED" : "SQLITE")}_RESTORED_FULL_SHA {Convert.ToHexString(overlayG2Sha)} BYTES={overlayNext.Length} G2 RETAINED_G1={Convert.ToHexString(overlayFullHash)}");
                                Console.WriteLine("V8_INITIAL_OVERLAY_CONTINUATION_G1_G2_REPLAY_HISTORY_TAMPER_DOWNGRADE_WRONG_PIN_DENIED");
                                if (initialOverlayRoot)
                                    Console.WriteLine("V8_INITIAL_STREAM_ROOT_EXACT_SIGNATURE_AND_NESTED_ONLY_FENCE_G1_G2_RESTORE");
                            }
                            var canonicalOverlay = await publishedDb.Set<V8FileDescriptorRecord>().AsNoTracking().SingleAsync(r => r.FileId == streamFile.FileId);
                            Assert.True(V8SequentialMarker.IsOverlayInitial(canonicalOverlay.ObjectManifest));
                            byte[] overlayMarker = canonicalOverlay.ObjectManifest!.ToArray(), olderMarker = overlayMarker.ToArray();
                            olderMarker[3] = 3;
                            await publishedDb.Set<V8FileDescriptorRecord>().Where(r => r.FileId == streamFile.FileId)
                                .ExecuteUpdateAsync(u => u.SetProperty(r => r.ObjectManifest, olderMarker));
                            Assert.Null(await new V8SequentialCommittedReadService(publishedDb).DescribeNamedOwnAsync(initialExact.Target, pin));
                            await Assert.ThrowsAsync<InvalidDataException>(() => V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(publishedDb, publishedObjects, publishedCut, pin));
                            await publishedDb.Set<V8FileDescriptorRecord>().Where(r => r.FileId == streamFile.FileId)
                                .ExecuteUpdateAsync(u => u.SetProperty(r => r.ObjectManifest, overlayMarker));
                            await publishedDb.Set<V8InitialOverlayCandidateRecord>().Where(r => r.CandidateId == firstDecl.Coordinate.CandidateId).ExecuteDeleteAsync();
                            Assert.Null(await new V8SequentialCommittedReadService(publishedDb).DescribeNamedOwnAsync(initialExact.Target, pin));
                            await Assert.ThrowsAsync<InvalidDataException>(() => V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(publishedDb, publishedObjects, publishedCut, pin));
                            Console.WriteLine($"V8_INITIAL_OVERLAY_PUBLISH_{(seaweed ? "PG_SEAWEED" : "SQLITE")}_RESTORED_FULL_SHA {Convert.ToHexString(overlayFullHash)} BYTES={exactLength} G1 RETAINED_CHARGE_NO_CREDIT");
                            Console.WriteLine("V8_INITIAL_OVERLAY_PUBLISH_G1_ATOMIC_REPLAY_TAMPER_DOWNGRADE_DENIED");
                        }
                    }
                    finally { CryptographicOperations.ZeroMemory(tempKey); CryptographicOperations.ZeroMemory(page); }
                    return;
                }
                bool inspectUnstaged = !initialContinuation && !initialDelta && !multiInitial && !defaultStreamRoots;
                var inspectionCut = new V8ExpectedSnapshot(scope.DeploymentId, scope.VolumeId, 1, 2);
                LocalStorageProvider? inspectionObjects = null;
                if (inspectUnstaged)
                {
                    // Independently retained same committed cut before the synthetic
                    // direct named reservation. The source remains the existing fixture.
                    await RestoreCopyAsync("initial_inspection_prior");
                    await using var prior = Open(phase: "initial_inspection_prior");
                    inspectionObjects = new LocalStorageProvider(Path.Combine(root.FullName, "initial-inspection-prior-objects"), enableImmutableCreate: true);
                    await V8PairedSnapshotVerifier.CopyVerifiedSignedNamespaceAsync(prior, storage, inspectionObjects,
                        inspectionCut, pin, login.Token);
                }
                await RestoreCopyAsync("ordinary_pending");
                await using (var occupied = Open(phase: "ordinary_pending"))
                {
                    await PublishOldAsync(occupied, new(streamFile.DeploymentId, streamFile.VolumeId, Guid.NewGuid(), 1), "earlier-pending.bin", admitOnly: true);
                    occupied.ChangeTracker.Clear();
                    await Assert.ThrowsAsync<InvalidDataException>(() => new V8SequentialStagingService(occupied, storage, owner,
                        enableNamedInitial: true).CreateAsync(streamRequest));
                    Assert.Empty(await occupied.Set<V8SequentialAdmissionRecord>().AsNoTracking().ToArrayAsync());
                }
                await using (var db = Open())
                {
                    await Assert.ThrowsAsync<InvalidDataException>(() => new V8SequentialStagingService(db, storage, owner).CreateAsync(streamRequest));
                    await Assert.ThrowsAsync<InvalidDataException>(() => new V8SequentialStagingService(db, storage, "different-owner",
                        enableNamedInitial: true).CreateAsync(streamRequest));
                    var service = new V8SequentialStagingService(db, storage, owner, limits: defaultStreamRoots ? V8NormalWriterAdmissionLimits.Default.Sequential : null, enableNamedInitial: true);
                    await service.CreateAsync(streamRequest);
                    db.ChangeTracker.Clear();
                    await service.CreateAsync(streamRequest);
                    var anchor = Assert.Single(await db.Set<V8SequentialAdmissionRecord>().AsNoTracking().ToArrayAsync());
                    Assert.Equal(JsonSerializer.SerializeToUtf8Bytes(streamName), anchor.InitialAuthenticatedName);
                    Assert.Null(anchor.ReadyCommitSha256);
                    Assert.Equal(0, anchor.ExpectedGeneration);
                    Assert.Empty(await db.Set<V8SequentialOrdinalRecord>().AsNoTracking().ToArrayAsync());
                    Assert.Null(await new V8SequentialCommittedReadService(db).DescribeNamedOwnAsync(streamRequest.Target, pin));
                    Assert.Null(await new V8FileDescriptorStore(db).ReadCommittedOwnAsync(streamFile, owner, 1));
                    await Assert.ThrowsAsync<InvalidDataException>(() => service.CreateAsync(streamRequest with { InitialName = streamAlternate }));
                    await Assert.ThrowsAsync<InvalidDataException>(() => service.CreateAsync(streamRequest with { InitialName = null }));
                    var other = new V8FileDekContext(streamFile.DeploymentId, streamFile.VolumeId, Guid.NewGuid(), 1);
                    await PublishOldAsync(db, other, "conflict-new.bin", expectedBegin: V8AdmissionResult.Conflict);
                    var moved = V8NamespaceRecords.Seal("renamed-parent", group, streamDir.Mutation with
                    {
                        OperationId = Guid.NewGuid(), NodeRevision = 2, PreviousNameSha256 = V8NamespaceRecords.PreviousNameDigest(streamDir)
                    }, pin, communication, enrollment.Salt, 1);
                    Assert.Equal(V8DescriptorWriteResult.Conflict, await new V8DirectoryMutationStore(db).MoveAsync(owner, streamDir, moved));
                    Assert.Equal(V8DescriptorWriteResult.Conflict, await new V8DirectoryMutationStore(db).RemoveAsync(owner,
                        V8NamespaceRecords.SealDirectoryUnlink(streamDir, Guid.NewGuid(), pin, communication, enrollment.Salt, 1)));
                    byte[] fake = new byte[V8SequentialSavePreparation.PlainChunkLimit + E2eeCrypto.ChunkOverhead + E2eeCrypto.SaltSize];
                    var ordinal = new V8SequentialObject(0, fake.Length, Convert.ToHexString(SHA256.HashData(fake)));
                    await Assert.ThrowsAsync<InvalidDataException>(() => service.StageAsync(streamRequest with { InitialName = streamAlternate }, ordinal, fake));
                    await Assert.ThrowsAsync<InvalidDataException>(() => service.StageAsync(streamRequest with { InitialName = null }, ordinal, fake));
                    Assert.Empty(await db.Set<V8SequentialOrdinalRecord>().AsNoTracking().ToArrayAsync());
                    Assert.Equal(2, (await db.V8VolumeAuthorities.AsNoTracking().SingleAsync()).CatalogRevision);
                    await Assert.ThrowsAsync<InvalidDataException>(() => V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(db, storage,
                        new(scope.DeploymentId, scope.VolumeId, 1, 2), pin));
                    if (inspectionObjects is not null)
                    {
                        await using var prior = Open(phase: "initial_inspection_prior");
                        var priorReport = await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(
                            prior, inspectionObjects, inspectionCut, pin, login.Token);
                        var beforeInspectionObjects = (await storage.ListAsync()).OrderBy(x => x, StringComparer.Ordinal).ToArray();
                        Task<V8OfflineNamedInitialRecoveryInspection.Result?> Inspect(bool stopped, V8SequentialReservation request,
                            IStorageProvider sourceObjects) => V8OfflineNamedInitialRecoveryInspection.InspectAsync(
                                db, sourceObjects, prior, inspectionObjects, inspectionCut, pin, request, stopped, login.Token);
                        Assert.Null(await Inspect(false, streamRequest, storage));
                        Assert.Null(await Inspect(true, streamRequest with { InitialName = streamAlternate }, storage));
                        Assert.Null(await V8OfflineNamedInitialRecoveryInspection.InspectAsync(db, storage, db, inspectionObjects,
                            inspectionCut, pin, streamRequest, true, login.Token));
                        var inspected = Assert.IsType<V8OfflineNamedInitialRecoveryInspection.Result>(
                            await Inspect(true, streamRequest, storage));
                        Assert.Equal(10, inspected.UnstagedOrdinals);
                        Assert.Equal(anchor.ReservedCiphertextBytes, inspected.StillReservedCiphertextBytes);
                        Assert.Equal(priorReport.ReferencedCiphertextSetSha256, inspected.VerifiedReferenceSetSha256);
                        string priorLogical = await V8StoppedNamedInitialLogicalCut.ComputeAsync(prior, null, login.Token);
                        Assert.Equal(priorLogical, inspected.VerifiedLogicalCutSha256);
                        Assert.Equal(priorLogical, await V8StoppedNamedInitialLogicalCut.ComputeAsync(db, streamRequest, login.Token));

                        // A different encrypted bootstrap wrap in an otherwise
                        // identical same-cut prior can leave the reference report
                        // unchanged. Exact logical DB comparison must still refuse.
                        await RestoreCopyAsync("initial_prior_bad", "initial_inspection_prior");
                        await using (var alteredPrior = Open(phase: "initial_prior_bad"))
                        {
                            var originalWrap = Assert.IsType<V8OwnerPasswordWrap>(JsonSerializer.Deserialize<V8OwnerPasswordWrap>(
                                (await alteredPrior.V8VolumeAuthorities.AsNoTracking().SingleAsync()).OwnerPasswordWrappedGroupKey!));
                            byte[] changedWrap = originalWrap.WrappedMasterKey.Ciphertext.ToArray();
                            changedWrap[0] ^= 1;
                            byte[] changedEnvelope = JsonSerializer.SerializeToUtf8Bytes(originalWrap with
                            { WrappedMasterKey = originalWrap.WrappedMasterKey with { Ciphertext = changedWrap } });
                            Assert.Equal(1, await alteredPrior.V8VolumeAuthorities.ExecuteUpdateAsync(
                                u => u.SetProperty(v => v.OwnerPasswordWrappedGroupKey, changedEnvelope), login.Token));
                            Assert.Equal(priorReport, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(
                                alteredPrior, inspectionObjects, inspectionCut, pin, login.Token));
                            Assert.NotEqual(priorLogical, await V8StoppedNamedInitialLogicalCut.ComputeAsync(alteredPrior, null, login.Token));
                            Assert.Null(await V8OfflineNamedInitialRecoveryInspection.InspectAsync(
                                db, storage, alteredPrior, inspectionObjects, inspectionCut, pin, streamRequest, true, login.Token));
                        }

                        // A separate disposable provider with exact committed bytes,
                        // plus an unexpected body at one candidate key, must refuse.
                        var contaminated = new LocalStorageProvider(Path.Combine(root.FullName, "initial-inspection-contaminated"), enableImmutableCreate: true);
                        await V8PairedSnapshotVerifier.CopyVerifiedSignedNamespaceAsync(prior, inspectionObjects, contaminated,
                            inspectionCut, pin, login.Token);
                        using (var rogue = new MemoryStream(new byte[] { 1 }, writable: false))
                            Assert.True(await contaminated.TryCreateImmutableAsync(V8SequentialStagingService.ObjectKey(streamRequest, 0), rogue, login.Token));
                        Assert.Null(await Inspect(true, streamRequest, contaminated));

                        // CertifyInitialInspection a separate pending database copied from the
                        // synthetic source. The actual source provider remains
                        // unchanged, and the original exact retry below still works.
                        await RestoreCopyAsync("initial_cert");
                        await using var inspectionTerminalDb = Open(phase: "initial_cert");
                        Task<V8OfflineNamedInitialRecoveryInspection.Certification> CertifyInitialInspection(bool stopped, bool retained,
                            V8SequentialReservation request) => V8OfflineNamedInitialRecoveryInspection.CertifyAsync(
                                inspectionTerminalDb, storage, prior, inspectionObjects, inspectionCut, pin, request, stopped, retained, login.Token);
                        Assert.Equal(V8OfflineNamedInitialRecoveryInspection.Certification.Refused, await CertifyInitialInspection(false, true, streamRequest));
                        Assert.Equal(V8OfflineNamedInitialRecoveryInspection.Certification.Refused, await CertifyInitialInspection(true, false, streamRequest));
                        Assert.Equal(V8OfflineNamedInitialRecoveryInspection.Certification.Refused,
                            await CertifyInitialInspection(true, true, streamRequest with { InitialName = streamAlternate }));
                        Assert.Equal(V8OfflineNamedInitialRecoveryInspection.Certification.Recorded, await CertifyInitialInspection(true, true, streamRequest));
                        Assert.Equal(V8OfflineNamedInitialRecoveryInspection.Certification.AlreadyRecorded, await CertifyInitialInspection(true, true, streamRequest));
                        var inspectionTerminalRow = Assert.Single(await inspectionTerminalDb.Set<V8SequentialAdmissionRecord>().AsNoTracking().ToArrayAsync());
                        Assert.Equal(inspectionCut.CatalogRevision, inspectionTerminalRow.AbandonedCatalogRevision);
                        Assert.Equal(inspectionCut.CatalogRevision, inspectionTerminalRow.AbandonedPriorRevision);
                        Assert.Equal(inspectionCut.CatalogRevision, inspectionTerminalRow.AbsenceObservedCatalogRevision);
                        Assert.Equal(Convert.FromHexString(priorReport.ReferencedCiphertextSetSha256!), inspectionTerminalRow.AbsenceObservedReferenceSetSha256);
                        Assert.Equal(32, inspectionTerminalRow.NamedInitialAbandonedInventorySha256!.Length);
                        Assert.Equal(Convert.FromHexString(priorLogical), inspectionTerminalRow.NamedInitialAbandonedLogicalCutSha256);
                        Assert.Equal(anchor.ReservedCiphertextBytes, inspectionTerminalRow.ReservedCiphertextBytes);
                        Assert.Null(inspectionTerminalRow.ReadyCommitSha256);
                        Assert.Null(inspectionTerminalRow.AdmissionOnlyCreditCatalogRevision);
                        Assert.Empty(await inspectionTerminalDb.Set<V8SequentialOrdinalRecord>().AsNoTracking().ToArrayAsync());
                        Assert.Equal(priorReport, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(
                            inspectionTerminalDb, storage, inspectionCut, pin, login.Token));
                        // The old operation identity cannot be retried or staged
                        // once terminal, and the independent prospective inspection
                        // does not release its capacity.
                        await Assert.ThrowsAsync<InvalidDataException>(() => new V8SequentialStagingService(
                            inspectionTerminalDb, storage, owner, enableNamedInitial: true).CreateAsync(streamRequest));

                        await RestoreCopyAsync("initial_cert_pair", "initial_cert");
                        await using var inspectionTerminalPair = Open(phase: "initial_cert_pair");
                        var inspectionTerminalObjects = new LocalStorageProvider(Path.Combine(root.FullName, "initial-terminal-pair-objects"), enableImmutableCreate: true);
                        Assert.Equal(priorReport, await V8PairedSnapshotVerifier.CopyVerifiedSignedNamespaceAsync(
                            inspectionTerminalPair, storage, inspectionTerminalObjects, inspectionCut, pin, login.Token));
                        Assert.Equal(priorReport, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(
                            inspectionTerminalPair, inspectionTerminalObjects, inspectionCut, pin, login.Token));
                        Assert.Equal(await V8StoppedNamedInitialLogicalCut.ComputeAsync(inspectionTerminalDb, null, login.Token),
                            await V8StoppedNamedInitialLogicalCut.ComputeAsync(inspectionTerminalPair, null, login.Token));
                        Console.WriteLine($"V8_NAMED_INITIAL_LOGICAL_CUT_{(seaweed ? "PG_SEAWEED" : "SQLITE")} MATCH_EXCEPT_EXACT_CANDIDATE CHANGED_WRAP_REFUSED FULL_POST_MARKER_DB_EQUAL");
                        // The marker is not dropped on downgrade.
                        string inspectionPreviousMigration = pg ? "20261227230937_V8ExpandedDifferentialHistory" : "20261227230931_V8ExpandedDifferentialHistory";
                        string inspectionTerminalMigration = pg ? "20261228190001_V8NamedInitialAbandonment" : "20261228190000_V8NamedInitialAbandonment";
                        string inspectionOverlayMigration = pg ? "20261228220801_V8ExpandedInitialOverlayCandidates" : "20261228220800_V8ExpandedInitialOverlayCandidates";
                        var inspectionMigrator = inspectionTerminalPair.Database.GetService<IMigrator>();
                        // Isolate the actual named terminal marker guard from the
                        // newer, here empty, representable overlay geometry migration.
                        await inspectionMigrator.MigrateAsync(inspectionTerminalMigration, login.Token);
                        Assert.Equal(new[] { inspectionOverlayMigration, pg ? "20270102031001_V8ReceiverSlotPolicyHistory" : "20270102031000_V8ReceiverSlotPolicyHistory" }, await inspectionTerminalPair.Database.GetPendingMigrationsAsync(login.Token));
                        var appliedBeforeRefusal = (await inspectionTerminalPair.Database.GetAppliedMigrationsAsync(login.Token)).ToArray();
                        await Assert.ThrowsAnyAsync<DbException>(() => inspectionMigrator.MigrateAsync(inspectionPreviousMigration, login.Token));
                        Assert.Equal(appliedBeforeRefusal, await inspectionTerminalPair.Database.GetAppliedMigrationsAsync(login.Token));
                        Assert.Equal(new[] { inspectionOverlayMigration, pg ? "20270102031001_V8ReceiverSlotPolicyHistory" : "20270102031000_V8ReceiverSlotPolicyHistory" }, await inspectionTerminalPair.Database.GetPendingMigrationsAsync(login.Token));
                        await inspectionTerminalPair.Database.MigrateAsync(login.Token);
                        Assert.Empty(await inspectionTerminalPair.Database.GetPendingMigrationsAsync(login.Token));
                        Assert.Equal(priorReport, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(
                            inspectionTerminalPair, inspectionTerminalObjects, inspectionCut, pin, login.Token));

                        // Marker digest and provider absence are independently
                        // required even though no capacity credit is available.
                        Assert.Equal(1, await inspectionTerminalPair.Set<V8SequentialAdmissionRecord>().ExecuteUpdateAsync(
                            u => u.SetProperty(r => r.NamedInitialAbandonedInventorySha256, new byte[32]), login.Token));
                        await Assert.ThrowsAsync<InvalidDataException>(() => V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(
                            inspectionTerminalPair, inspectionTerminalObjects, inspectionCut, pin, login.Token));
                        Assert.Equal(1, await inspectionTerminalPair.Set<V8SequentialAdmissionRecord>().ExecuteUpdateAsync(
                            u => u.SetProperty(r => r.NamedInitialAbandonedInventorySha256, inspectionTerminalRow.NamedInitialAbandonedInventorySha256), login.Token));
                        Assert.Equal(1, await inspectionTerminalPair.Set<V8SequentialAdmissionRecord>().ExecuteUpdateAsync(
                            u => u.SetProperty(r => r.NamedInitialAbandonedLogicalCutSha256, new byte[32]), login.Token));
                        await Assert.ThrowsAsync<InvalidDataException>(() => V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(
                            inspectionTerminalPair, inspectionTerminalObjects, inspectionCut, pin, login.Token));
                        Assert.Equal(1, await inspectionTerminalPair.Set<V8SequentialAdmissionRecord>().ExecuteUpdateAsync(
                            u => u.SetProperty(r => r.NamedInitialAbandonedLogicalCutSha256, inspectionTerminalRow.NamedInitialAbandonedLogicalCutSha256), login.Token));
                        using (var rogue = new MemoryStream(new byte[] { 1 }, writable: false))
                            Assert.True(await inspectionTerminalObjects.TryCreateImmutableAsync(V8SequentialStagingService.ObjectKey(streamRequest, 0), rogue, login.Token));
                        await Assert.ThrowsAsync<InvalidDataException>(() => V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(
                            inspectionTerminalPair, inspectionTerminalObjects, inspectionCut, pin, login.Token));
                        Console.WriteLine($"V8_NAMED_INITIAL_TERMINAL_{(seaweed ? "PG_SEAWEED" : "SQLITE")}_INDEPENDENT_RESTORE EXACT_MARKER NO_CREDIT RETRY_TAMPER_ROGUE_DOWNGRADE_REFUSED");

                        // No certification, metadata transition, root/byte credit,
                        // publication, or ordinary backup acceptance occurred.
                        var still = Assert.Single(await db.Set<V8SequentialAdmissionRecord>().AsNoTracking().ToArrayAsync());
                        Assert.Null(still.AbandonedCatalogRevision);
                        Assert.Null(still.AbsenceObservedCatalogRevision);
                        Assert.Null(still.AdmissionOnlyCreditCatalogRevision);
                        Assert.Null(still.ReadyCommitSha256);
                        Assert.Equal(anchor.ReservedCiphertextBytes, still.ReservedCiphertextBytes);
                        Assert.Empty(await db.Set<V8SequentialOrdinalRecord>().AsNoTracking().ToArrayAsync());
                        Assert.Equal(beforeInspectionObjects, (await storage.ListAsync()).OrderBy(x => x, StringComparer.Ordinal).ToArray());
                        Assert.Equal(priorReport, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(
                            prior, inspectionObjects, inspectionCut, pin, login.Token));
                        await Assert.ThrowsAsync<InvalidDataException>(() => V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(
                            db, storage, inspectionCut, pin));
                        Console.WriteLine($"V8_NAMED_INITIAL_UNSTAGED_INSPECTION_{(seaweed ? "PG_SEAWEED" : "SQLITE")} SAME_CUT_REFERENCE_SET NO_MUTATION NO_CREDIT ROGUE_BODY_REFUSED");
                    }
                }
                Console.WriteLine("V8_INITIAL_STREAM_NAME_DURABLE_EXCLUSIVE_ORDINARY_PARENT_REBIND_DENIED");
                var streamTransport = new TestTransport(addAbort => Open(addAbort), storage, owner, streamFile, pin, named: true,
                    expectedCatalogBefore: 2, expectedReceiptCountBefore: 1, enableNamedInitial: true,
                    limits: defaultStreamRoots ? V8NormalWriterAdmissionLimits.Default.Sequential : null);
                using (var data = new GeneratedBytes(streamLength, 39))
                    Assert.Equal(streamRequest.Target, (await V8SequentialSavePreparation.SaveAsync(streamRequest, data, group,
                        pin, communication, enrollment.Salt, 1, streamTransport)).Published);
                Assert.True(streamTransport.AbortVerified);
                Assert.Equal(2, streamTransport.RetryCount);
                await RestoreCopyAsync("initial_stream_final");
                await using var streamPair = Open(phase: "initial_stream_final");
                var streamObjects = new LocalStorageProvider(Path.Combine(root.FullName, "initial-stream-streamObjects"), enableImmutableCreate: true);
                var streamCut = new V8ExpectedSnapshot(scope.DeploymentId, scope.VolumeId, 1, 3);
                var streamPairReport = await V8PairedSnapshotVerifier.CopyVerifiedSignedNamespaceAsync(streamPair, storage, streamObjects, streamCut, pin, login.Token);
                Assert.Equal(streamPairReport, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(streamPair, streamObjects, streamCut, pin, login.Token));
                var streamSnapshot = Assert.IsType<V8NamespaceSnapshot>(await new V8NamespaceReadService(streamPair, streamObjects)
                    .ListAsync(scope.DeploymentId, scope.VolumeId, 1, owner, null, login.Token));
                var streamView = V8NamespaceProjection.Open(streamSnapshot, scope.DeploymentId, scope.VolumeId, 1, pin, enrollment.Card, group);
                var streamFileEntry = Assert.Single(streamView.Entries.Where(e => e.RelativePath == "streaming-parent/large-initial.bin"));
                Assert.Equal(streamRequest.Target, streamFileEntry.FileScope);
                Assert.Equal(V8AtomicNamedCreate.Digest(streamName), V8AtomicNamedCreate.Digest(streamFileEntry.AuthenticatedName!));
                var streamOpened = Assert.IsType<V8SequentialCommitIntent>(await new V8SequentialCommittedReadService(streamPair).DescribeNamedOwnAsync(streamRequest.Target, pin));
                Assert.Equal(JsonSerializer.SerializeToUtf8Bytes(streamName), JsonSerializer.SerializeToUtf8Bytes(streamOpened.Reservation.InitialName));
                var streamReadLayout = V8ReadManifestCommitment.OpenVerifiedLayout(streamRequest.Target, streamOpened.EncryptedMetadata, streamOpened.Dek, group,
                    streamOpened.Objects.Select(item => new V8PinnedChunkMetadata(item.Ordinal, 0, item.CiphertextSha256)).ToArray());
                using var streamExpectedData = new GeneratedBytes(streamLength, 39);
                byte[] streamFullHash = await ReadShaAsync(streamReadLayout, i => V8SequentialStagingService.ObjectKey(streamOpened.Reservation, i), streamObjects);
                Assert.Equal(SHA256.HashData(streamExpectedData), streamFullHash);
                Assert.Equal(initialBoundary ? 2 : 10, streamOpened.Objects.Count);
                Console.WriteLine($"V8_INITIAL_STREAM_{(seaweed ? "PG_SEAWEED" : "SQLITE")}_RESTORED_FULL_SHA {Convert.ToHexString(streamFullHash)} BYTES={streamLength} G1");
                if (defaultStreamRoots)
                {
                    Assert.False(pg);
                    var normal = V8NormalWriterAdmissionLimits.Default;
                    var policy = normal.Sequential;
                    Assert.Equal(4, policy.MaxStreamedInitialRoots);
                    var capacityScope = new V8FileDekContext(scope.DeploymentId, scope.VolumeId, Guid.Empty, 1);
                    var accepted = new List<(V8SequentialReservation Request, byte Seed)> { (streamRequest, 39) };
                    V8SequentialReservation NewRoot(int index)
                    {
                        var file = new V8FileDekContext(scope.DeploymentId, scope.VolumeId, Guid.NewGuid(), 1);
                        Guid operation = Guid.NewGuid();
                        var name = V8NamespaceRecords.Seal($"default-cap-root-{index}.bin", group,
                            new(file.DeploymentId, file.VolumeId, Guid.NewGuid(), streamDirectory, file.FileId, 1, 1, 1, operation),
                            pin, communication, enrollment.Salt, 1);
                        return new(new(file, 1), operation, 1048576L + 37 + index,
                            V8SequentialSavePreparation.PlainChunkLimit, name);
                    }
                    async Task CheckCapacityAsync(int count)
                    {
                        await using var db = Open();
                        var roots = await db.Set<V8SequentialAdmissionRecord>().AsNoTracking().ToArrayAsync();
                        Assert.Equal(count, roots.Length);
                        Assert.Equal(count, roots.Select(r => r.FileId).Distinct().Count());
                        Assert.All(roots, r => Assert.NotNull(r.ReadyCommitSha256));
                        Assert.Equal(accepted.Sum(x => E2eeCrypto.ComputeEncryptedLength(x.Request.Length, V8SequentialSavePreparation.PlainChunkLimit)),
                            roots.Sum(r => r.ReservedCiphertextBytes));
                        Assert.Equal(count + 1, await db.Set<V8SaveOperationReceipt>().CountAsync());
                        Assert.Equal(4 - count, await new V8InitialOverlayStore(db, storage, pin, normal.Overlay, policy)
                            .ReadAvailableInitialRootsAsync(capacityScope, policy, login.Token));
                    }
                    await CheckCapacityAsync(1);
                    for (int ix = 2; ix <= 4; ix++)
                    {
                        var next = NewRoot(ix); byte seed = (byte)(39 + ix * 17);
                        var transport = new TestTransport(addAbort => Open(addAbort), storage, owner, next.Target.File, pin,
                            named: true, limits: policy, expectedCatalogBefore: ix + 1, expectedReceiptCountBefore: ix,
                            enableNamedInitial: true);
                        using var data = new GeneratedBytes(next.Length, seed);
                        Assert.Equal(next.Target, (await V8SequentialSavePreparation.SaveAsync(next, data, group, pin, communication,
                            enrollment.Salt, 1, transport, login.Token)).Published);
                        Assert.Equal(next.Length, data.Position);
                        accepted.Add((next, seed));
                        await CheckCapacityAsync(ix);
                    }
                    var fifth = NewRoot(5);
                    var cut = new V8ExpectedSnapshot(scope.DeploymentId, scope.VolumeId, 1, 6);
                    V8PairedSnapshotReport? before = null;
                    await using (var db = Open())
                        before = await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(db, storage, cut, pin, login.Token);
                    var keys = (await storage.ListAsync()).OrderBy(k => k, StringComparer.Ordinal).ToArray();
                    var hashes = new Dictionary<string, string>(StringComparer.Ordinal);
                    foreach (string key in keys)
                        hashes.Add(key, Convert.ToHexString(SHA256.HashData(Assert.IsType<byte[]>(await storage.ReadAsync(key, login.Token)))));
                    var deniedTransport = new TestTransport(addAbort => Open(addAbort), storage, owner, fifth.Target.File, pin,
                        named: true, limits: policy, expectedCatalogBefore: 6, expectedReceiptCountBefore: 5, enableNamedInitial: true);
                    using (var data = new GeneratedBytes(fifth.Length, 88))
                    {
                        await Assert.ThrowsAsync<InvalidDataException>(() => V8SequentialSavePreparation.SaveAsync(fifth, data, group, pin,
                            communication, enrollment.Salt, 1, deniedTransport, login.Token));
                        Assert.Equal(0, data.Position);
                    }
                    await CheckCapacityAsync(4);
                    await using (var db = Open())
                    {
                        Assert.False(await db.Set<V8SequentialAdmissionRecord>().AnyAsync(r => r.SaveId == fifth.SaveId));
                        Assert.False(await db.Set<V8SequentialOrdinalRecord>().AnyAsync(r => r.SaveId == fifth.SaveId));
                        Assert.False(await db.Set<V8SaveOperationReceipt>().AnyAsync(r => r.SaveId == fifth.SaveId));
                        Assert.Null(await new V8SequentialCommittedReadService(db).DescribeNamedOwnAsync(fifth.Target, pin));
                        Assert.Equal(before, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(db, storage, cut, pin, login.Token));
                    }
                    Assert.Equal(keys, (await storage.ListAsync()).OrderBy(k => k, StringComparer.Ordinal));
                    foreach (string key in keys)
                        Assert.Equal(hashes[key], Convert.ToHexString(SHA256.HashData(Assert.IsType<byte[]>(await storage.ReadAsync(key, login.Token)))));
                    await RestoreCopyAsync("default_four_stream_roots");
                    await using var restored = Open(phase: "default_four_stream_roots");
                    var objects = new LocalStorageProvider(Path.Combine(root.FullName, "default-four-stream-roots-objects"), enableImmutableCreate: true);
                    var pair = await V8PairedSnapshotVerifier.CopyVerifiedSignedNamespaceAsync(restored, storage, objects, cut, pin, login.Token);
                    Assert.Equal(before, pair);
                    Assert.Equal(pair, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(restored, objects, cut, pin, login.Token));
                    foreach (var (rootRequest, seed) in accepted)
                    {
                        var opened = Assert.IsType<V8SequentialCommitIntent>(await new V8SequentialCommittedReadService(restored).DescribeNamedOwnAsync(rootRequest.Target, pin));
                        var readLayout = V8ReadManifestCommitment.OpenVerifiedLayout(rootRequest.Target, opened.EncryptedMetadata, opened.Dek, group,
                            opened.Objects.Select(c => new V8PinnedChunkMetadata(c.Ordinal, 0, c.CiphertextSha256)).ToArray());
                        using var data = new GeneratedBytes(rootRequest.Length, seed);
                        byte[] rootSha = await ReadShaAsync(readLayout, i => V8SequentialStagingService.ObjectKey(rootRequest, i), objects);
                        Assert.Equal(SHA256.HashData(data), rootSha);
                        Console.WriteLine($"V8_RISK_SQLITE_DEFAULT_ROOT RESTORED G1 SHA={Convert.ToHexString(rootSha)} BYTES={rootRequest.Length}");
                    }
                    Console.WriteLine("V8_RISK_SQLITE_DEFAULT_ROOT ID=R-158 ROOTS=4/4 AVAILABLE_SEQUENCE=3,2,1,0 EXACT_RECEIPTS_AND_RESTORE");
                    Console.WriteLine("V8_RISK_SQLITE_DEFAULT_ROOT ID=R-159 FIFTH_SOURCE_0 NO_ADMISSION_NO_ORDINAL_NO_RECEIPT DB_AND_OBJECTS_EXACT");
                    return;
                }
                if (multiInitial)
                {
                    var multiPolicy = new V8SequentialWriteLimits(V8SequentialSavePreparation.MaxPlainLength,
                        64L * 1024 * 1024, maxStreamedInitialRoots: 2);
                    var secondFile = new V8FileDekContext(scope.DeploymentId, scope.VolumeId, Guid.NewGuid(), 1);
                    Guid secondOp = Guid.NewGuid();
                    var secondName = V8NamespaceRecords.Seal("another-initial.bin", group,
                        new(secondFile.DeploymentId, secondFile.VolumeId, Guid.NewGuid(), streamDirectory, secondFile.FileId, 1, 1, 1, secondOp),
                        pin, communication, enrollment.Salt, 1);
                    var secondRequest = new V8SequentialReservation(new(secondFile, 1), secondOp, 5L * 1024 * 1024 + 3,
                        V8SequentialSavePreparation.PlainChunkLimit, secondName);
                    var thirdFile = new V8FileDekContext(scope.DeploymentId, scope.VolumeId, Guid.NewGuid(), 1);
                    Guid thirdOp = Guid.NewGuid();
                    var thirdName = V8NamespaceRecords.Seal("third-initial.bin", group,
                        new(thirdFile.DeploymentId, thirdFile.VolumeId, Guid.NewGuid(), streamDirectory, thirdFile.FileId, 1, 1, 1, thirdOp),
                        pin, communication, enrollment.Salt, 1);
                    var thirdRequest = new V8SequentialReservation(new(thirdFile, 1), thirdOp, 4097,
                        V8SequentialSavePreparation.PlainChunkLimit, thirdName);
                    await using (var init = Open())
                    {
                        await Assert.ThrowsAsync<InvalidDataException>(() => new V8SequentialStagingService(init, storage, owner,
                            enableNamedInitial: true).CreateAsync(secondRequest));
                        var multi = new V8SequentialStagingService(init, storage, owner, limits: multiPolicy, enableNamedInitial: true);
                        await multi.CreateAsync(secondRequest);
                        init.ChangeTracker.Clear();
                        Assert.NotNull(await new V8SequentialCommittedReadService(init).DescribeNamedOwnAsync(streamRequest.Target, pin));
                        Assert.Null(await new V8SequentialCommittedReadService(init).DescribeNamedOwnAsync(secondRequest.Target, pin));
                        await Assert.ThrowsAsync<InvalidDataException>(() => multi.CreateAsync(thirdRequest));
                        var thirdPolicy = new V8SequentialWriteLimits(V8SequentialSavePreparation.MaxPlainLength,
                            64L * 1024 * 1024, maxStreamedInitialRoots: 3);
                        await Assert.ThrowsAsync<InvalidDataException>(() => new V8SequentialStagingService(init, storage, owner,
                            limits: thirdPolicy, enableNamedInitial: true).CreateAsync(thirdRequest));
                    }
                    var secondTransport = new TestTransport(addAbort => Open(addAbort), storage, owner, secondFile, pin,
                        named: true, limits: multiPolicy, expectedCatalogBefore: 3, expectedReceiptCountBefore: 2, enableNamedInitial: true);
                    using (var data = new GeneratedBytes(secondRequest.Length, 77))
                        Assert.Equal(secondRequest.Target, (await V8SequentialSavePreparation.SaveAsync(secondRequest, data, group,
                            pin, communication, enrollment.Salt, 1, secondTransport)).Published);
                    Assert.True(secondTransport.AbortVerified); Assert.Equal(2, secondTransport.RetryCount);
                    await using (var full = Open())
                        await Assert.ThrowsAsync<InvalidDataException>(() => new V8SequentialStagingService(full, storage, owner,
                            limits: multiPolicy, enableNamedInitial: true).CreateAsync(thirdRequest));
                    var g2a = new V8SequentialReservation(new(streamFile, 2), Guid.NewGuid(), streamLength + 17,
                        V8SequentialSavePreparation.PlainChunkLimit);
                    var g2b = new V8SequentialReservation(new(secondFile, 2), Guid.NewGuid(), secondRequest.Length + 11,
                        V8SequentialSavePreparation.PlainChunkLimit);
                    foreach (var (nextRequest, seed, cut, receiptsBefore) in new[] { (g2a, (byte)63, 4L, 3L), (g2b, (byte)89, 5L, 4L) })
                    {
                        var continuationTransport = new TestTransport(addAbort => Open(addAbort), storage, owner,
                            nextRequest.Target.File, pin, named: true, limits: multiPolicy, expectedCatalogBefore: cut,
                            expectedReceiptCountBefore: receiptsBefore, enableInitialContinuation: true);
                        using var data = new GeneratedBytes(nextRequest.Length, seed);
                        Assert.Equal(nextRequest.Target, (await V8SequentialSavePreparation.SaveAsync(nextRequest, data, group,
                            pin, communication, enrollment.Salt, 1, continuationTransport)).Published);
                        Assert.True(continuationTransport.AbortVerified); Assert.Equal(2, continuationTransport.RetryCount);
                    }
                    await RestoreCopyAsync("multi_initial_final");
                    await using var multiPair = Open(phase: "multi_initial_final");
                    var multiObjects = new LocalStorageProvider(Path.Combine(root.FullName, "multi-initial-objects"), enableImmutableCreate: true);
                    var multiCut = new V8ExpectedSnapshot(scope.DeploymentId, scope.VolumeId, 1, 6);
                    var multiReport = await V8PairedSnapshotVerifier.CopyVerifiedSignedNamespaceAsync(multiPair, storage, multiObjects, multiCut, pin, login.Token);
                    Assert.Equal(34, multiReport.Objects); // ordinary root + 10/6 G1 and 10/6 G2
                    Assert.Equal(multiReport, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(multiPair, multiObjects, multiCut, pin, login.Token));
                    foreach (var (initialRequest, latest, oldSeed, newSeed) in new[] { (streamRequest, g2a, (byte)39, (byte)63), (secondRequest, g2b, (byte)77, (byte)89) })
                    {
                        var opened = Assert.IsType<V8SequentialCommitIntent>(await new V8SequentialCommittedReadService(multiPair).DescribeNamedOwnAsync(latest.Target, pin));
                        var latestLayout = V8ReadManifestCommitment.OpenVerifiedLayout(latest.Target, opened.EncryptedMetadata, opened.Dek, group,
                            opened.Objects.Select(c => new V8PinnedChunkMetadata(c.Ordinal, 0, c.CiphertextSha256)).ToArray());
                        using var latestExpected = new GeneratedBytes(latest.Length, newSeed);
                        var currentHash = await ReadShaAsync(latestLayout, i => V8SequentialStagingService.ObjectKey(latest, i), multiObjects);
                        Assert.Equal(SHA256.HashData(latestExpected), currentHash);
                        var currentDescriptor = await multiPair.Set<V8FileDescriptorRecord>().AsNoTracking().SingleAsync(r => r.FileId == initialRequest.Target.File.FileId);
                        Assert.True(V8InitialNameLineage.TryRead(currentDescriptor, out var initialLineage));
                        var oldIntent = Assert.IsType<V8SequentialCommitIntent>(await V8RetainedInitialStreamProof.ReadAsync(multiPair,
                            initialRequest.Target.File, initialLineage!, pin, enrollment.Card, login.Token));
                        var oldStreamLayout = V8ReadManifestCommitment.OpenVerifiedLayout(initialRequest.Target, oldIntent.EncryptedMetadata, oldIntent.Dek, group,
                            oldIntent.Objects.Select(c => new V8PinnedChunkMetadata(c.Ordinal, 0, c.CiphertextSha256)).ToArray());
                        using var oldExpected = new GeneratedBytes(initialRequest.Length, oldSeed);
                        var oldHash = await ReadShaAsync(oldStreamLayout, i => V8SequentialStagingService.ObjectKey(initialRequest, i), multiObjects);
                        Assert.Equal(SHA256.HashData(oldExpected), oldHash);
                        Console.WriteLine($"V8_MULTI_INITIAL_{(seaweed ? "PG_SEAWEED" : "SQLITE")}_RESTORED_FULL_SHA {Convert.ToHexString(currentHash)} BYTES={latest.Length} G2 RETAINED_G1={Convert.ToHexString(oldHash)}");
                    }
                    await multiPair.Set<V8SequentialAdmissionRecord>().Where(r => r.SaveId == secondOp)
                        .ExecuteUpdateAsync(u => u.SetProperty(r => r.InitialCommittedCompact, (byte[]?)null)
                            .SetProperty(r => r.InitialAuthenticatedName, (byte[]?)null));
                    Assert.Null(await new V8SequentialCommittedReadService(multiPair).DescribeNamedOwnAsync(g2b.Target, pin));
                    Assert.NotNull(await new V8SequentialCommittedReadService(multiPair).DescribeNamedOwnAsync(g2a.Target, pin));
                    await Assert.ThrowsAsync<InvalidDataException>(() => V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(multiPair, multiObjects, multiCut, pin));
                    Console.WriteLine("V8_MULTI_INITIAL_TWO_ROOTS_DEFAULT_THIRD_DENIED_INDEPENDENT_REPLAY_TAMPER_DENIED");
                    return;
                }
                if (initialContinuation)
                {
                    var nextStream = new V8SequentialReservation(new(streamFile, 2), Guid.NewGuid(), initialBoundary ? streamLength : streamLength + 17,
                        V8SequentialSavePreparation.PlainChunkLimit);
                    await using (var db = Open())
                    {
                        await Assert.ThrowsAsync<InvalidDataException>(() => new V8SequentialStagingService(db, storage, owner).CreateAsync(nextStream));
                        Assert.Null((await db.Set<V8SequentialAdmissionRecord>().AsNoTracking().SingleAsync()).InitialCommittedCompact);
                    }
                    var nextTransport = new TestTransport(addAbort => Open(addAbort), storage, owner, streamFile, pin,
                        named: true, expectedCatalogBefore: 3, expectedReceiptCountBefore: 2, enableInitialContinuation: true);
                    using (var data = new GeneratedBytes(nextStream.Length, 63))
                        Assert.Equal(nextStream.Target, (await V8SequentialSavePreparation.SaveAsync(nextStream, data, group,
                            pin, communication, enrollment.Salt, 1, nextTransport)).Published);
                    Assert.True(nextTransport.AbortVerified); Assert.Equal(2, nextTransport.RetryCount);
                    await RestoreCopyAsync("initial_continuation_final");
                    await using var laterPair = Open(phase: "initial_continuation_final");
                    var laterObjects = new LocalStorageProvider(Path.Combine(root.FullName, "initial-continuation-objects"), enableImmutableCreate: true);
                    var laterCut = new V8ExpectedSnapshot(scope.DeploymentId, scope.VolumeId, 1, 4);
                    var laterReport = await V8PairedSnapshotVerifier.CopyVerifiedSignedNamespaceAsync(laterPair, storage, laterObjects, laterCut, pin, login.Token);
                    Assert.Equal(laterReport, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(laterPair, laterObjects, laterCut, pin, login.Token));
                    Assert.Equal(initialBoundary ? 6 : 22, laterReport.Objects); // ordinary root, retained G1, current G2
                    var finalStream = Assert.IsType<V8SequentialCommitIntent>(await new V8SequentialCommittedReadService(laterPair).DescribeNamedOwnAsync(nextStream.Target, pin));
                    var laterLayout = V8ReadManifestCommitment.OpenVerifiedLayout(nextStream.Target, finalStream.EncryptedMetadata, finalStream.Dek, group,
                        finalStream.Objects.Select(c => new V8PinnedChunkMetadata(c.Ordinal, 0, c.CiphertextSha256)).ToArray());
                    using var wanted = new GeneratedBytes(nextStream.Length, 63);
                    byte[] nextSha = await ReadShaAsync(laterLayout, i => V8SequentialStagingService.ObjectKey(nextStream, i), laterObjects);
                    Assert.Equal(SHA256.HashData(wanted), nextSha);
                    var canonical = await laterPair.Set<V8FileDescriptorRecord>().AsNoTracking().SingleAsync(r => r.FileId == streamFile.FileId);
                    Assert.True(V8SequentialMarker.IsNamedContinuation(canonical.ObjectManifest));
                    Assert.True(V8InitialNameLineage.TryRead(canonical, out var lineage));
                    var historical = Assert.IsType<V8SequentialCommitIntent>(await V8RetainedInitialStreamProof.ReadAsync(laterPair, streamFile,
                        lineage!, pin, enrollment.Card, login.Token));
                    var historicalLayout = V8ReadManifestCommitment.OpenVerifiedLayout(streamRequest.Target, historical.EncryptedMetadata, historical.Dek, group,
                        historical.Objects.Select(c => new V8PinnedChunkMetadata(c.Ordinal, 0, c.CiphertextSha256)).ToArray());
                    Assert.Equal(streamFullHash, await ReadShaAsync(historicalLayout, i => V8SequentialStagingService.ObjectKey(streamRequest, i), laterObjects));
                    Assert.Null(await new V8SequentialCommittedReadService(laterPair).DescribeNamedOwnAsync(streamRequest.Target, pin));
                    Assert.NotNull(await new V8SequentialCommittedReadService(streamPair).DescribeNamedOwnAsync(streamRequest.Target, pin));
                    Assert.Equal(streamPairReport, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(streamPair, streamObjects, streamCut, pin, login.Token));
                    Console.WriteLine($"V8_INITIAL_CONTINUATION_{(seaweed ? "PG_SEAWEED" : "SQLITE")}_RESTORED_FULL_SHA {Convert.ToHexString(nextSha)} BYTES={nextStream.Length} G2 RETAINED_G1={Convert.ToHexString(streamFullHash)}");
                    if (initialDelta)
                    {
                        var oldKeys = (await storage.ListAsync()).ToHashSet(StringComparer.Ordinal);
                        byte[] nextBytes = new byte[checked((int)nextStream.Length)];
                        using (var deltaSource = new GeneratedBytes(nextStream.Length, 63)) deltaSource.ReadExactly(nextBytes);
                        nextBytes[initialBoundary ? 1048576 + 5 : 1234567] ^= 0xA5;
                        using var delta = await V8DeltaSavePreparation.PrepareAsync(laterLayout, nextStream.SaveId, Guid.NewGuid(),
                            nextBytes.Length, [1], (ordinal, len, _) => ValueTask.FromResult(nextBytes.AsSpan(ordinal * 1024 * 1024, len).ToArray()),
                            group, pin, communication, enrollment.Salt, 1, login.Token);
                        if (initialBoundary) Assert.Equal(1, Assert.Single(delta.ChangedCiphertext).Key);
                        await using (var begin = Open())
                            await new V8DeltaCommittedStore(begin, storage, pin).BeginAsync(delta.Intent, login.Token);
                        await using (var stage = Open())
                        {
                            using var chunk = new MemoryStream(delta.ChangedCiphertext[1], writable: false);
                            await new V8DeltaCommittedStore(stage, storage, pin).StageChunkAsync(delta.Intent, 1, chunk, login.Token);
                        }
                        await using (var deltaAbort = Open(interceptor: new RejectDeltaFinalize()))
                            await Assert.ThrowsAsync<DoNotCommitFixture>(() => new V8DeltaCommittedStore(deltaAbort, storage, pin).FinalizeAsync(delta.Intent, login.Token));
                        await using (var uncommitted = Open())
                        {
                            Assert.NotNull(await new V8SequentialCommittedReadService(uncommitted).DescribeNamedOwnAsync(nextStream.Target, pin));
                            Assert.Null(await new V8DeltaCommittedStore(uncommitted, storage, pin).DescribeOwnAsync(delta.Intent.Target));
                        }
                        await using (var retry = Open())
                        {
                            var store = new V8DeltaCommittedStore(retry, storage, pin);
                            Assert.Equal(delta.Intent.Target, await store.FinalizeAsync(delta.Intent, login.Token));
                            Assert.Equal(delta.Intent.Target, await store.FinalizeAsync(delta.Intent, login.Token));
                        }
                        Assert.True(oldKeys.IsSubsetOf(await storage.ListAsync()));
                        if (initialBoundary) Assert.Single((await storage.ListAsync()).Except(oldKeys, StringComparer.Ordinal));
                        await RestoreCopyAsync("initial_delta_final");
                        await using var g3Pair = Open(phase: "initial_delta_final");
                        var g3Objects = new LocalStorageProvider(Path.Combine(root.FullName, "initial-delta-objects"), enableImmutableCreate: true);
                        var g3Cut = new V8ExpectedSnapshot(scope.DeploymentId, scope.VolumeId, 1, 5);
                        var g3Report = await V8PairedSnapshotVerifier.CopyVerifiedSignedNamespaceAsync(g3Pair, storage, g3Objects, g3Cut, pin, login.Token);
                        Assert.Equal(g3Report, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(g3Pair, g3Objects, g3Cut, pin, login.Token));
                        Assert.Equal(initialBoundary ? 6 : 22, g3Report.Objects); // root, retained G1, current G3. Independently retain the prior G2 pair.
                        var g3 = Assert.IsType<V8DeltaCommitted>(await new V8DeltaCommittedStore(g3Pair, g3Objects, pin).DescribeOwnAsync(delta.Intent.Target));
                        Assert.Single(g3.Intent.Chunks.Where(c => c.Changed));
                        var deltaLayout = V8ReadManifestCommitment.OpenVerifiedLayout(delta.Intent.Target, g3.Intent.EncryptedMetadata, g3.Intent.Dek, group,
                            g3.Objects.Select(c => new V8PinnedChunkMetadata(c.Ordinal, c.Revision, c.Sha256)).ToArray());
                        byte[] g3Sha = await ReadShaAsync(deltaLayout, i => g3.Objects[i].Key, g3Objects);
                        Assert.Equal(SHA256.HashData(nextBytes), g3Sha);
                        Assert.Equal(streamFullHash, await ReadShaAsync(historicalLayout, i => V8SequentialStagingService.ObjectKey(streamRequest, i), g3Objects));
                        Assert.Equal(nextSha, await ReadShaAsync(laterLayout, i => V8SequentialStagingService.ObjectKey(nextStream, i), laterObjects));
                        Assert.Equal(laterReport, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(laterPair, laterObjects, laterCut, pin, login.Token));
                        // Verify the explicit supplement for overwritten G2 data without
                        // expanding or reinterpreting the historical current-pair receipt.
                        var historyObjects = new LocalStorageProvider(Path.Combine(root.FullName, "initial-delta-history"), enableImmutableCreate: true);
                        V8QuiescedLocalPair.VolumeCut[] historyCuts = [new(g3Cut, pin)];
                        var historyReport = await V8RetainedDeltaHistorySupplement.CopyAsync(g3Pair, storage, g3Objects,
                            historyObjects, historyCuts, [new(g3Cut, g3Report)], V8PairVerificationBudget.Default, login.Token);
                        var verifiedHistory = await V8RetainedDeltaHistorySupplement.VerifyAsync(g3Pair, g3Objects,
                            historyObjects, historyCuts, V8PairVerificationBudget.Default, login.Token);
                        Assert.Equal(historyReport, verifiedHistory.Report);
                        Assert.Equal(1, historyReport.Objects);
                        Assert.Equal(nextSha, await ReadShaAsync(laterLayout, i => V8SequentialStagingService.ObjectKey(nextStream, i),
                            g3Objects, historyObjects, verifiedHistory.Keys));
                        Assert.Equal(g3Report, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(g3Pair, g3Objects, g3Cut, pin, login.Token));
                        if (initialBoundary)
                        {
                            Assert.Equal(1048576L + 37, streamRequest.Length);
                            Assert.Equal(streamRequest.Length, nextStream.Length);
                            Assert.Equal(streamFile.FileId, nextStream.Target.File.FileId);
                            Assert.Equal(streamFile.FileId, delta.Intent.Target.File.FileId);
                            var receipts = await g3Pair.Set<V8SaveOperationReceipt>().AsNoTracking()
                                .Where(r => r.FileId == streamFile.FileId).OrderBy(r => r.CompletedGeneration).ToArrayAsync();
                            Assert.Equal(new long?[] { 1, 2, 3 }, receipts.Select(r => r.CompletedGeneration));
                            Assert.Equal(new[] { streamOp, nextStream.SaveId, delta.Intent.SaveId }, receipts.Select(r => r.SaveId));
                            var sequence = await g3Pair.Set<V8SequentialAdmissionRecord>().AsNoTracking()
                                .Where(r => r.FileId == streamFile.FileId).ToArrayAsync();
                            Assert.Equal(2, sequence.Length);
                            Assert.All(sequence, r =>
                            {
                                Assert.Equal(streamLength, r.ExpectedPlaintextLength);
                                Assert.Equal(E2eeCrypto.ComputeEncryptedLength(streamLength, V8SequentialSavePreparation.PlainChunkLimit),
                                    r.ReservedCiphertextBytes);
                                Assert.NotNull(r.ReadyCommitSha256);
                            });
                            var admitted = Assert.Single(await g3Pair.Set<V8DeltaAdmissionRecord>().AsNoTracking()
                                .Where(r => r.FileId == streamFile.FileId).ToArrayAsync());
                            Assert.True(admitted.Committed);
                            Assert.Equal(delta.Intent.SaveId, admitted.SaveId);
                            Assert.Equal((long)V8DeltaSavePreparation.BodyLength(streamLength, 1), admitted.ReservedCiphertextBytes);
                            Console.WriteLine($"V8_RISK_INITIAL_BOUNDARY_{(seaweed ? "PG_SEAWEED" : "SQLITE")} ID=R-145 BYTES={streamLength} SAME_FILE_ID EXACT_G1_G2_RECEIPTS_RESTORE G1_SHA={Convert.ToHexString(streamFullHash)} G2_SHA={Convert.ToHexString(nextSha)}");
                            Console.WriteLine($"V8_RISK_INITIAL_BOUNDARY_{(seaweed ? "PG_SEAWEED" : "SQLITE")} ID=R-146 CHANGED=1 NEW_OBJECTS=1 EXACT_G1_G2_G3_RECEIPTS_RESTORE G3_SHA={Convert.ToHexString(g3Sha)}");
                        }
                        // A foreign object in this disposable supplement must not become
                        // an authenticated history reference.
                        using (var unexpected = new MemoryStream(new byte[] { 1 }))
                            Assert.True(await historyObjects.TryCreateImmutableAsync("v8/fixture-extra", unexpected, login.Token));
                        await Assert.ThrowsAsync<InvalidDataException>(() => V8RetainedDeltaHistorySupplement.VerifyAsync(g3Pair,
                            g3Objects, historyObjects, historyCuts, V8PairVerificationBudget.Default, login.Token));
                        await historyObjects.DeleteAsync("v8/fixture-extra", login.Token);
                        Assert.Equal(historyReport, (await V8RetainedDeltaHistorySupplement.VerifyAsync(g3Pair,
                            g3Objects, historyObjects, historyCuts, V8PairVerificationBudget.Default, login.Token)).Report);
                        Assert.Empty((await g3Objects.ListAsync(null, login.Token)).Intersect(verifiedHistory.Keys, StringComparer.Ordinal));
                        // The v1 verifier is a reference verifier and can coexist with
                        // unrelated source objects. A staged supplement pair, however,
                        // must have exactly its independently verified inventory.
                        using (var unexpected = new MemoryStream(new byte[] { 1 }))
                            Assert.True(await g3Objects.TryCreateImmutableAsync("v8/foreign-current-pair", unexpected, login.Token));
                        Assert.Equal(g3Report, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(g3Pair, g3Objects, g3Cut, pin, login.Token));
                        await Assert.ThrowsAsync<InvalidDataException>(() => V8RetainedDeltaHistorySupplement.VerifyAsync(g3Pair,
                            g3Objects, historyObjects, historyCuts, V8PairVerificationBudget.Default, login.Token));
                        var rejectedHistory = new LocalStorageProvider(Path.Combine(root.FullName, "rejected-delta-history"), enableImmutableCreate: true);
                        await Assert.ThrowsAsync<InvalidDataException>(() => V8RetainedDeltaHistorySupplement.CopyAsync(g3Pair,
                            storage, g3Objects, rejectedHistory, historyCuts, [new(g3Cut, g3Report)], V8PairVerificationBudget.Default, login.Token));
                        Assert.Empty(await rejectedHistory.ListAsync(null, login.Token));
                        await g3Objects.DeleteAsync("v8/foreign-current-pair", login.Token);
                        Assert.Equal(historyReport, (await V8RetainedDeltaHistorySupplement.VerifyAsync(g3Pair,
                            g3Objects, historyObjects, historyCuts, V8PairVerificationBudget.Default, login.Token)).Report);
                        Console.WriteLine($"V8_RETAINED_DELTA_SUPPLEMENT_{(seaweed ? "PG_SEAWEED" : "SQLITE")}_EXACT_PAIR FOREIGN_CURRENT_REFUSED NO_COPY DISJOINT");
                        Console.WriteLine($"V8_RETAINED_DELTA_SUPPLEMENT_{(seaweed ? "PG_SEAWEED" : "SQLITE")} G2_FULL_SHA={Convert.ToHexString(nextSha)} EXACT_ONE_MISSING_KEY FOREIGN_REFUSED CURRENT_RECEIPT_UNCHANGED");
                        var current = await g3Pair.Set<V8FileDescriptorRecord>().AsNoTracking().SingleAsync(r => r.FileId == streamFile.FileId);
                        Assert.True(V8DeltaMarker.HasRetainedInitial(current.ObjectManifest));
                        byte[] originalMarker = current.ObjectManifest!.ToArray();
                        byte[] downgradedMarker = originalMarker.ToArray();
                        downgradedMarker[3] = 1;
                        await g3Pair.Set<V8FileDescriptorRecord>().Where(r => r.FileId == streamFile.FileId)
                            .ExecuteUpdateAsync(u => u.SetProperty(r => r.ObjectManifest, downgradedMarker));
                        Assert.Null(await new V8DeltaCommittedStore(g3Pair, g3Objects, pin).DescribeOwnAsync(delta.Intent.Target));
                        await Assert.ThrowsAsync<InvalidDataException>(() => V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(g3Pair, g3Objects, g3Cut, pin, login.Token));
                        await g3Pair.Set<V8FileDescriptorRecord>().Where(r => r.FileId == streamFile.FileId)
                            .ExecuteUpdateAsync(u => u.SetProperty(r => r.ObjectManifest, originalMarker));
                        await g3Pair.Set<V8SequentialAdmissionRecord>().Where(r => r.SaveId == streamOp)
                            .ExecuteUpdateAsync(u => u.SetProperty(r => r.InitialCommittedCompact, (byte[]?)null)
                                .SetProperty(r => r.InitialAuthenticatedName, (byte[]?)null));
                        Assert.Null(await new V8DeltaCommittedStore(g3Pair, g3Objects, pin).DescribeOwnAsync(delta.Intent.Target));
                        await Assert.ThrowsAsync<InvalidDataException>(() => V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(g3Pair, g3Objects, g3Cut, pin, login.Token));
                        Console.WriteLine($"V8_INITIAL_DELTA_{(seaweed ? "PG_SEAWEED" : "SQLITE")}_RESTORED_FULL_SHA {Convert.ToHexString(g3Sha)} BYTES={nextBytes.Length} G3 RETAINED_G1={Convert.ToHexString(streamFullHash)} PRIOR_G2={Convert.ToHexString(nextSha)}");
                        Console.WriteLine("V8_INITIAL_DELTA_G1_G2_G3_ATOMIC_REPLAY_HISTORY_TAMPER_DOWNGRADE_DENIED");
                    }
                    string earlier = pg ? "20261226123215_V8NamedInitialSequentialAdmission" : "20261226123210_V8NamedInitialSequentialAdmission";
                    await Assert.ThrowsAnyAsync<DbException>(() => laterPair.Database.GetService<IMigrator>().MigrateAsync(earlier));
                    // The newer empty overlay schema can be rolled back, but
                    // the nonempty historical G1 proof guard must still deny.
                    Assert.Equal(new[] { pg ? "20261226134148_V8InitialOverlayDrafts" : "20261226134127_V8InitialOverlayDrafts", pg ? "20261227044001_V8LocalWriterAdmission" : "20261227044000_V8LocalWriterAdmission", pg ? "20261227140201_V8OwnerVolumeCreationProof" : "20261227140200_V8OwnerVolumeCreationProof", pg ? "20261227230937_V8ExpandedDifferentialHistory" : "20261227230931_V8ExpandedDifferentialHistory", pg ? "20261228190001_V8NamedInitialAbandonment" : "20261228190000_V8NamedInitialAbandonment", pg ? "20261228220801_V8ExpandedInitialOverlayCandidates" : "20261228220800_V8ExpandedInitialOverlayCandidates", pg ? "20270102031001_V8ReceiverSlotPolicyHistory" : "20270102031000_V8ReceiverSlotPolicyHistory" }, await laterPair.Database.GetPendingMigrationsAsync());
                    await laterPair.Database.MigrateAsync();
                    Assert.Empty(await laterPair.Database.GetPendingMigrationsAsync());
                    Assert.Equal(laterReport, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(laterPair, laterObjects, laterCut, pin, login.Token));
                    // Stripping both optional columns must not disguise the
                    // original streamed G1 as an ordinary inline-file anchor.
                    await laterPair.Set<V8SequentialAdmissionRecord>().Where(r => r.SaveId == streamOp)
                        .ExecuteUpdateAsync(u => u.SetProperty(r => r.InitialCommittedCompact, (byte[]?)null)
                            .SetProperty(r => r.InitialAuthenticatedName, (byte[]?)null));
                    Assert.Null(await new V8SequentialCommittedReadService(laterPair).DescribeNamedOwnAsync(nextStream.Target, pin));
                    await Assert.ThrowsAsync<InvalidDataException>(() => V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(laterPair, laterObjects, laterCut, pin, login.Token));
                    Console.WriteLine("V8_INITIAL_CONTINUATION_G1_G2_ATOMIC_REPLAY_HISTORY_TAMPER_DOWNGRADE_DENIED");
                    return;
                }
                string streamPreviousSchema = pg ? "20261226120615_V8AtomicFileReplaceReceipts" : "20261226120610_V8AtomicFileReplaceReceipts";
                string streamSchema = pg ? "20261226123215_V8NamedInitialSequentialAdmission" : "20261226123210_V8NamedInitialSequentialAdmission";
                string historyMigration = pg ? "20261226124715_V8RetainedInitialStreamProof" : "20261226124710_V8RetainedInitialStreamProof";
                var streamMigrator = streamPair.Database.GetService<IMigrator>();
                await streamMigrator.MigrateAsync(streamSchema);
                Assert.Equal(new[] { historyMigration, pg ? "20261226134148_V8InitialOverlayDrafts" : "20261226134127_V8InitialOverlayDrafts", pg ? "20261227044001_V8LocalWriterAdmission" : "20261227044000_V8LocalWriterAdmission", pg ? "20261227140201_V8OwnerVolumeCreationProof" : "20261227140200_V8OwnerVolumeCreationProof", pg ? "20261227230937_V8ExpandedDifferentialHistory" : "20261227230931_V8ExpandedDifferentialHistory", pg ? "20261228190001_V8NamedInitialAbandonment" : "20261228190000_V8NamedInitialAbandonment", pg ? "20261228220801_V8ExpandedInitialOverlayCandidates" : "20261228220800_V8ExpandedInitialOverlayCandidates", pg ? "20270102031001_V8ReceiverSlotPolicyHistory" : "20270102031000_V8ReceiverSlotPolicyHistory" }, await streamPair.Database.GetPendingMigrationsAsync());
                await Assert.ThrowsAnyAsync<DbException>(() => streamMigrator.MigrateAsync(streamPreviousSchema));
                Assert.Equal(new[] { historyMigration, pg ? "20261226134148_V8InitialOverlayDrafts" : "20261226134127_V8InitialOverlayDrafts", pg ? "20261227044001_V8LocalWriterAdmission" : "20261227044000_V8LocalWriterAdmission", pg ? "20261227140201_V8OwnerVolumeCreationProof" : "20261227140200_V8OwnerVolumeCreationProof", pg ? "20261227230937_V8ExpandedDifferentialHistory" : "20261227230931_V8ExpandedDifferentialHistory", pg ? "20261228190001_V8NamedInitialAbandonment" : "20261228190000_V8NamedInitialAbandonment", pg ? "20261228220801_V8ExpandedInitialOverlayCandidates" : "20261228220800_V8ExpandedInitialOverlayCandidates", pg ? "20270102031001_V8ReceiverSlotPolicyHistory" : "20270102031000_V8ReceiverSlotPolicyHistory" }, await streamPair.Database.GetPendingMigrationsAsync());
                await streamPair.Database.MigrateAsync();
                Assert.Empty(await streamPair.Database.GetPendingMigrationsAsync());
                await streamPair.Set<V8SequentialAdmissionRecord>().Where(r => r.SaveId == streamOp)
                    .ExecuteUpdateAsync(u => u.SetProperty(r => r.InitialAuthenticatedName, JsonSerializer.SerializeToUtf8Bytes(streamAlternate)));
                Assert.Null(await new V8SequentialCommittedReadService(streamPair).DescribeNamedOwnAsync(streamRequest.Target, pin));
                Assert.Null(await new V8NamespaceReadService(streamPair, streamObjects).ListAsync(scope.DeploymentId, scope.VolumeId, 1, owner, null, login.Token));
                await Assert.ThrowsAsync<InvalidDataException>(() => V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(streamPair, streamObjects, streamCut, pin, login.Token));
                Console.WriteLine("V8_INITIAL_STREAM_ATOMIC_ROLLBACK_REPLAY_DOWNGRADE_TAMPER_DENIED");
                return;
            }

            var priorScope = new V8PinnedReadScope(scope, 1);
            var beforeObjects = new LocalStorageProvider(Path.Combine(root.FullName, "restore-before-objects"), enableImmutableCreate: true);
            V8StagedObjectManifest retainedOld;
            await using (var sourceDb = Open())
            {
                var before = Assert.IsType<V8FileDescriptor>(await new V8FileDescriptorStore(sourceDb)
                    .ReadCommittedOwnAsync(scope, owner, 1));
                retainedOld = before.Manifest!;
            }
            await RestoreCopyAsync("before");
            foreach (var item in retainedOld.Chunks)
                await CopyObjectAsync(retainedOld.Key(scope, item.Ordinal), beforeObjects);

            var request = new V8SequentialReservation(new(scope, 2), Guid.NewGuid(),
                maximumChangedBoundary ? 128L * 1024 * 1024 + 37 : largeSequential ? 96L * 1024 * 1024 + 37 : 5 * 1024 * 1024 + 19, V8SequentialSavePreparation.PlainChunkLimit);
            int objectCount = maximumChangedBoundary ? 129 : largeSequential ? 97 : 6;
            if (largeSequential)
            {
                await using var denied = Open();
                await Assert.ThrowsAsync<InvalidDataException>(() => new V8SequentialStagingService(denied, storage, owner).CreateAsync(request));
                Assert.Empty(await denied.Set<V8SequentialAdmissionRecord>().ToArrayAsync());
            }
            var real = new TestTransport(addAbort => Open(addAbort), storage, owner, scope, pin, named, limits: limits);
            using var source = new GeneratedBytes(request.Length);
            var published = await V8SequentialSavePreparation.SaveAsync(request,
                source, group, pin, communication, enrollment.Salt, 1, real, maxPlainLength: limits?.MaxPlainLength ?? V8SequentialSavePreparation.MaxPlainLength);
            Assert.Equal(request.Target, published.Published);
            Assert.True(real.AbortVerified);
            Assert.Equal(2, real.RetryCount);

            await using (var fresh = Open())
            {
                var anchor = await fresh.Set<V8SequentialAdmissionRecord>().AsNoTracking().SingleAsync();
                Assert.Equal(request.SaveId, anchor.SaveId);
                Assert.Equal(32, anchor.ReadyCommitSha256!.Length);
                Assert.Equal(objectCount, await fresh.Set<V8SequentialOrdinalRecord>().CountAsync());
                Assert.Equal(2L, (await fresh.V8VolumeAuthorities.AsNoTracking().SingleAsync()).CatalogRevision);
                Assert.Equal(2, await fresh.Set<V8SaveOperationReceipt>().CountAsync());
                Assert.Null(await new V8FileDescriptorStore(fresh).ReadCommittedOwnAsync(scope, owner, 1));
                Assert.Null(await new V8FileDescriptorStore(fresh).ReadCommittedOwnAsync(scope, owner, 2));
            }

            await RestoreCopyAsync("after");
            var afterObjects = new LocalStorageProvider(Path.Combine(root.FullName, "restore-after-objects"), enableImmutableCreate: true);
            for (int ordinal = 0; ordinal < objectCount; ordinal++)
                await CopyObjectAsync(V8SequentialStagingService.ObjectKey(request, ordinal), afterObjects);
            await using var beforePair = Open(phase: "before");
            await using var afterPair = Open(phase: "after");
            Assert.Equal(2, (await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(beforePair, beforeObjects,
                new(scope.DeploymentId, scope.VolumeId, 1, 1), pin)).Objects);
            Assert.Equal(objectCount, (await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(afterPair, afterObjects,
                new(scope.DeploymentId, scope.VolumeId, 1, 2), pin, budget: backupBudget)).Objects);
            if (named)
            {
                var beforeName = await VerifyListedNameAsync(beforePair, beforeObjects, 1);
                var afterName = await VerifyListedNameAsync(afterPair, afterObjects, 2);
                Assert.Equal(beforeName.Mutation, afterName.Mutation);
                Assert.Equal(V8AtomicNamedCreate.Digest(beforeName), V8AtomicNamedCreate.Digest(afterName));
                Assert.Equal(beforeName.Signature, afterName.Signature);
                Assert.Equal(beforeName.EncryptedName, afterName.EncryptedName);
                Assert.Null(await new V8SequentialCommittedReadService(afterPair).DescribeOwnAsync(request.Target, pin));
            }
            var stillOld = Assert.IsType<V8FileDescriptor>(await new V8FileDescriptorStore(beforePair)
                .ReadCommittedOwnAsync(scope, owner, 1));
            var oldLayout = V8ReadManifestCommitment.OpenVerifiedLayout(priorScope,
                stillOld.EncryptedMetadata, stillOld.Dek, group,
                retainedOld.Chunks.Select(item => new V8PinnedChunkMetadata(item.Ordinal, 0,
                    Convert.ToHexString(item.Sha256))).ToArray());
            Assert.Equal(SHA256.HashData(old),
                await ReadShaAsync(oldLayout, ix => retainedOld.Key(scope, ix), beforeObjects));
            foreach (var chunk in retainedOld.Chunks)
            {
                byte[] still = Assert.IsType<byte[]>(await storage.ReadAsync(retainedOld.Key(scope, chunk.Ordinal), default));
                Assert.Equal(chunk.Sha256, SHA256.HashData(still));
            }

            // New authorized ordinary pinned handle discovers the committed marker
            // and independently verifies its exact descriptor before using any body.
            var readerService = new V8SequentialCommittedReadService(afterPair);
            var sealedIntent = Assert.IsType<V8SequentialCommitIntent>(named
                ? await readerService.DescribeNamedOwnAsync(request.Target, pin)
                : await readerService.DescribeOwnAsync(request.Target, pin));
            if (named) Assert.Null(await readerService.DescribeNamedOwnAsync(priorScope, pin));
            Assert.Null(await new V8SequentialCommittedReadService(afterPair).DescribeOwnAsync(priorScope, pin));
            var verified = V8ConferredFileVerification.VerifyMetadata(request.Target, pin, enrollment.Card,
                sealedIntent.OwnerProof, sealedIntent.EncryptedMetadata);
            Assert.NotNull(verified);
            var layout = V8ReadManifestCommitment.OpenVerifiedLayout(request.Target, verified, sealedIntent.Dek,
                group, sealedIntent.Objects.Select(item => new V8PinnedChunkMetadata(item.Ordinal, 0, item.CiphertextSha256)).ToArray());
            byte[] sha = await ReadShaAsync(layout, ix => V8SequentialStagingService.ObjectKey(request, ix), afterObjects);
            using var expected = new GeneratedBytes(request.Length);
            Assert.Equal(SHA256.HashData(expected), sha);
            Console.WriteLine($"V8_SEQ_{(named ? "NAMED" : "COMMITTED")}_{(pg ? "PG" : "SQLITE")}_RESTORED_FULL_SHA {Convert.ToHexString(sha)}");

            if (maximumChangedBoundary)
            {
                // One deterministic 129-chunk baseline, streamed rather than
                // allocated whole, then two consecutive explicit-capacity saves.
                int changedSize = V8DeltaSavePreparation.ChunkBytes;
                long changedLength = request.Length;
                Assert.Equal(129, V8DeltaSavePreparation.ChunkCount(changedLength));
                var changedPolicy = new V8DeltaWriteLimits(limits!.MaxPlainLength,
                    V8DeltaSavePreparation.DefaultRetainedManifestRows, maxChangedChunks: 128,
                    retainedChangedBytes: V8DeltaSavePreparation.MaxRetainedChangedBytes);
                int[][] changedGroups = [Enumerable.Range(0, 127).ToArray(), Enumerable.Range(1, 128).ToArray()];
                byte[] ExpectedChangedChunk(int phase, int ordinal, int length)
                {
                    int seed = phase == 0 ? 11 : phase == 1 ? (ordinal < 127 ? 31 : 11) : (ordinal == 0 ? 31 : 47);
                    var block = new byte[length];
                    for (int j = 0; j < length; j++) block[j] = unchecked((byte)(((long)ordinal * changedSize + j) * 53 + seed));
                    return block;
                }
                byte[] ExpectedChangedSha(int phase)
                {
                    using var digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                    for (int ordinal = 0; ordinal < 129; ordinal++)
                        digest.AppendData(ExpectedChangedChunk(phase, ordinal, V8DeltaSavePreparation.PlainLength(changedLength, ordinal)));
                    return digest.GetHashAndReset();
                }
                Assert.Equal(sha, ExpectedChangedSha(0));
                var changedLayout = layout;
                Guid changedPrior = request.SaveId;
                var changedIds = new List<Guid>();
                var changedCharges = new List<long>();
                var changedRefs = new List<V8DeltaObject[]>();
                byte[] changedSignerBase = Argon2idKdf.Derive(communication, enrollment.Salt, timeCost: 4, memoryKiB: 65536, parallelism: 4, length: 32);
                try
                {
                    using var changedSigner = V8CommunicationIdentity.CreateScopedSignerFromArgonBase(changedSignerBase, enrollment.Salt, 1, scope.DeploymentId, pin);
                    for (int phase = 0; phase < 2; phase++)
                    {
                        int generation = phase + 3;
                        int[] ordinals = changedGroups[phase];
                        Guid changedId = Guid.NewGuid();
                        var changedPlan = V8DeltaSavePreparation.CreateDraftPlan(new(scope, generation), changedPrior, changedId,
                            changedLength, changedLength, ordinals, changedPolicy.MaxPlainLength, changedPolicy.MaxChangedChunks);
                        int readCount = 0, stageCount = 0;
                        var changedIntent = await V8DeltaSavePreparation.PrepareStreamingAsync(changedLayout, changedPrior, changedId, changedLength, ordinals,
                            (ordinal, length, _) => { readCount++; return ValueTask.FromResult(ExpectedChangedChunk(phase + 1, ordinal, length)); },
                            async (decl, body, ct) =>
                            {
                                stageCount++;
                                await using var changedStage = Open();
                                using var bodyStream = new MemoryStream(body.ToArray(), writable: false);
                                await new V8DeltaCommittedStore(changedStage, storage, pin, changedPolicy)
                                    .StageDraftChunkAsync(changedPlan.Target, changedId, decl, bodyStream, ct);
                            }, group, pin, communication, enrollment.Salt, 1, login.Token, async (actualPlan, ct) =>
                            {
                                Assert.Equal(changedPlan.Target, actualPlan.Target);
                                Assert.Equal(changedPlan.ReservedCiphertextBytes, actualPlan.ReservedCiphertextBytes);
                                await using var changedBegin = Open();
                                await new V8DeltaCommittedStore(changedBegin, storage, pin, changedPolicy).BeginDraftAsync(actualPlan, ct);
                            }, maxLength: changedPolicy.MaxPlainLength, maxChangedChunks: changedPolicy.MaxChangedChunks, signer: changedSigner);
                        Assert.Equal(ordinals.Length, readCount); Assert.Equal(ordinals.Length, stageCount);
                        await using (var changedFinish = Open())
                        {
                            var changedWriter = new V8DeltaCommittedStore(changedFinish, storage, pin, changedPolicy);
                            Assert.Equal(changedPlan.Target, await changedWriter.FinalizeCompactDraftAsync(V8DeltaDraftFinalHeader.FromIntent(changedIntent, bindDigest: true), login.Token));
                            Assert.Equal(changedPlan.Target, await changedWriter.FinalizeCompactDraftAsync(V8DeltaDraftFinalHeader.FromIntent(changedIntent, bindDigest: true), login.Token));
                        }
                        await using (var changedRead = Open())
                        {
                            var changedActual = Assert.IsType<V8DeltaCommitted>(await new V8DeltaCommittedStore(changedRead, storage, pin).DescribeOwnAsync(changedPlan.Target, login.Token));
                            Assert.Equal(changedPlan.Target, changedActual.Intent.Target);
                            Assert.Equal(changedId, changedActual.Intent.SaveId);
                            Assert.Equal(ordinals, changedActual.Intent.Chunks.Where(c => c.Changed).Select(c => c.Ordinal).ToArray());
                            Assert.Equal(129, changedActual.Objects.Count);
                            foreach (var item in changedActual.Objects)
                            {
                                if (ordinals.Contains(item.Ordinal))
                                {
                                    Assert.Equal(2, item.OriginKind);
                                    Assert.Equal(changedId, item.OriginSaveId);
                                    Assert.Equal(V8DeltaSavePreparation.RevisionForChange(generation, true), item.Revision);
                                }
                                else if (phase == 0)
                                {
                                    Assert.Equal(1, item.OriginKind); Assert.Equal(request.SaveId, item.OriginSaveId);
                                    Assert.Equal(V8SequentialStagingService.ObjectKey(request, item.Ordinal), item.Key);
                                    Assert.Equal(changedLayout.Chunks[item.Ordinal].CiphertextSha256, item.Sha256);
                                }
                                else
                                {
                                    var prevRef = changedRefs[^1][item.Ordinal];
                                    Assert.Equal(prevRef with { OriginKind = prevRef.OriginKind == 1 ? 1 : 3 }, item);
                                }
                            }
                            changedLayout = OpenChangedLayout(changedActual.Intent, changedActual.Objects);
                            Assert.Equal(ExpectedChangedSha(phase + 1), await ReadShaAsync(changedLayout, i => changedActual.Objects[i].Key, storage));
                            changedIds.Add(changedId); changedCharges.Add(changedPlan.ReservedCiphertextBytes); changedRefs.Add(changedActual.Objects.ToArray());
                            Console.WriteLine($"V8_RISK_CHANGED_128_{(seaweed ? "PG_SEAWEED" : "SQLITE")} ID=R-154 CAP=128 CHANGED={ordinals.Length} GENERATION={generation} CHARGE={changedPlan.ReservedCiphertextBytes} FULL_SHA={Convert.ToHexString(ExpectedChangedSha(phase + 1))}");
                        }
                        changedPrior = changedId;
                    }

                    async Task<string[]> PhysicalChangedAsync()
                    {
                        var inventory = new List<string>();
                        foreach (string key in (await storage.ListAsync()).OrderBy(x => x, StringComparer.Ordinal))
                            inventory.Add(key + "|" + Convert.ToHexString(SHA256.HashData(Assert.IsType<byte[]>(await storage.ReadAsync(key, login.Token)))));
                        return inventory.ToArray();
                    }
                    await using (var rejectedDb = Open())
                    {
                        var beforeAdmissions = await rejectedDb.Set<V8DeltaAdmissionRecord>().AsNoTracking().Where(r => r.FileId == scope.FileId)
                            .OrderBy(r => r.ExpectedGeneration).Select(r => new { r.SaveId, r.ExpectedGeneration, r.ReservedCiphertextBytes }).ToArrayAsync();
                        var beforeReceipts = await rejectedDb.Set<V8SaveOperationReceipt>().AsNoTracking().Where(r => r.FileId == scope.FileId)
                            .OrderBy(r => r.CompletedGeneration).Select(r => new { r.SaveId, r.CompletedGeneration }).ToArrayAsync();
                        var beforePhysical = await PhysicalChangedAsync();
                        var tooManyOrdinals = Enumerable.Range(0, 129).ToArray();
                        Guid rejectedId = Guid.NewGuid();
                        var rejectedScope = new V8PinnedReadScope(scope, 5);
                        int readCount = 0, stageCount = 0, reserveCount = 0;
                        await Assert.ThrowsAsync<InvalidDataException>(() => V8DeltaSavePreparation.PrepareStreamingAsync(changedLayout,
                            changedPrior, rejectedId, changedLength, tooManyOrdinals,
                            (_, _, _) => { readCount++; throw new InvalidOperationException("Must refuse before read."); },
                            (_, _, _) => { stageCount++; throw new InvalidOperationException("Must refuse before stage."); },
                            group, pin, communication, enrollment.Salt, 1, login.Token,
                            (_, _) => { reserveCount++; throw new InvalidOperationException("Must refuse before reservation."); },
                            maxLength: changedPolicy.MaxPlainLength, maxChangedChunks: changedPolicy.MaxChangedChunks, signer: changedSigner));
                        Assert.Equal(0, readCount); Assert.Equal(0, stageCount); Assert.Equal(0, reserveCount);
                        var tooMany = new V8DeltaDraftPlan(rejectedScope, rejectedId, changedPrior, changedLength, changedSize, tooManyOrdinals,
                            tooManyOrdinals.Sum(i => (long)V8DeltaSavePreparation.BodyLength(changedLength, i)));
                        await Assert.ThrowsAsync<InvalidDataException>(() => new V8DeltaCommittedStore(rejectedDb, storage, pin, changedPolicy)
                            .BeginDraftAsync(tooMany, login.Token));
                        rejectedDb.ChangeTracker.Clear();
                        Assert.Empty(await rejectedDb.Set<V8DeltaDraftRecord>().ToArrayAsync());
                        Assert.Equal(beforeAdmissions, await rejectedDb.Set<V8DeltaAdmissionRecord>().AsNoTracking().Where(r => r.FileId == scope.FileId)
                            .OrderBy(r => r.ExpectedGeneration).Select(r => new { r.SaveId, r.ExpectedGeneration, r.ReservedCiphertextBytes }).ToArrayAsync());
                        Assert.Equal(beforeReceipts, await rejectedDb.Set<V8SaveOperationReceipt>().AsNoTracking().Where(r => r.FileId == scope.FileId)
                            .OrderBy(r => r.CompletedGeneration).Select(r => new { r.SaveId, r.CompletedGeneration }).ToArrayAsync());
                        Assert.Equal(beforePhysical, await PhysicalChangedAsync());
                        Assert.Equal(4, (await rejectedDb.V8VolumeAuthorities.AsNoTracking().SingleAsync()).CatalogRevision);
                        Console.WriteLine($"V8_RISK_CHANGED_128_{(seaweed ? "PG_SEAWEED" : "SQLITE")} ID=R-154 CAP=128 CHANGED=129 REFUSED_CLIENT_AND_STORE BEFORE_BODY DB_RECEIPTS_CHARGES_OBJECTS_EXACT");
                    }

                    var changedCut = new V8ExpectedSnapshot(scope.DeploymentId, scope.VolumeId, 1, 4);
                    await RestoreCopyAsync("changed_128_g4");
                    await using var changedPair = Open(phase: "changed_128_g4");
                    var changedCurrent = new LocalStorageProvider(Path.Combine(root.FullName, "changed128-current"), enableImmutableCreate: true);
                    var changedCopy = await V8PairedSnapshotVerifier.CopyVerifiedSignedNamespaceAsync(changedPair, storage, changedCurrent, changedCut, pin, login.Token, backupBudget);
                    Assert.Equal(changedCopy, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(changedPair, changedCurrent, changedCut, pin, login.Token, backupBudget));
                    var changedHistory = new LocalStorageProvider(Path.Combine(root.FullName, "changed128-retained"), enableImmutableCreate: true);
                    V8QuiescedLocalPair.VolumeCut[] changedCuts = [new(changedCut, pin)];
                    var changedHistoryCopy = await V8RetainedDeltaHistorySupplement.CopyAsync(changedPair, storage, changedCurrent, changedHistory,
                        changedCuts, [new(changedCut, changedCopy)], backupBudget!, login.Token);
                    var changedHistoryProof = await V8RetainedDeltaHistorySupplement.VerifyAsync(changedPair, changedCurrent, changedHistory, changedCuts, backupBudget!, login.Token);
                    Assert.Equal(changedHistoryCopy, changedHistoryProof.Report);
                    var changedRows = await changedPair.Set<V8DeltaAdmissionRecord>().AsNoTracking().Where(r => r.FileId == scope.FileId)
                        .OrderBy(r => r.ExpectedGeneration).ToArrayAsync();
                    Assert.Equal(changedIds, changedRows.Select(r => r.SaveId).ToArray());
                    Assert.Equal(changedCharges, changedRows.Select(r => r.ReservedCiphertextBytes).ToArray());
                    var changedReceipts = await changedPair.Set<V8SaveOperationReceipt>().AsNoTracking().Where(r => r.FileId == scope.FileId)
                        .OrderBy(r => r.CompletedGeneration).ToArrayAsync();
                    Assert.Equal(Enumerable.Range(1, 4).Select(g => (long?)g), changedReceipts.Select(r => r.CompletedGeneration));
                    Assert.Equal(new[] { retainedOld.SaveId, request.SaveId }.Concat(changedIds), changedReceipts.Select(r => r.SaveId));
                    Assert.Equal(SHA256.HashData(old), await ReadShaAsync(oldLayout, i => retainedOld.Key(scope, i), beforeObjects));
                    Assert.Equal(sha, await ReadShaAsync(layout, i => V8SequentialStagingService.ObjectKey(request, i), changedCurrent, changedHistory, changedHistoryProof.Keys));
                    var changedFinal = await changedPair.Set<V8FileDescriptorRecord>().AsNoTracking().SingleAsync(r => r.FileId == scope.FileId);
                    for (int phase = 0; phase < 2; phase++)
                    {
                        V8DeltaIntent? restoredChangedIntent = null; V8DeltaObject[]? restoredChangedRefs = null;
                        Assert.NotNull(await V8DeltaCommittedStore.ValidateCommittedAsync(changedPair, changedFinal, changedLayout.Scope,
                            pin, login.Token, captureGeneration: phase + 3,
                            capture: (intent, refs) => { restoredChangedIntent = intent; restoredChangedRefs = refs; }));
                        Assert.NotNull(restoredChangedIntent); Assert.NotNull(restoredChangedRefs);
                        Assert.Equal(changedIds[phase], restoredChangedIntent.SaveId);
                        Assert.Equal(changedRefs[phase], restoredChangedRefs);
                        byte[] restoredSha = await ReadShaAsync(OpenChangedLayout(restoredChangedIntent, restoredChangedRefs),
                            i => restoredChangedRefs[i].Key, changedCurrent, changedHistory, changedHistoryProof.Keys);
                        Assert.Equal(ExpectedChangedSha(phase + 1), restoredSha);
                        Console.WriteLine($"V8_RISK_CHANGED_128_{(seaweed ? "PG_SEAWEED" : "SQLITE")} ID=R-154 INDEPENDENT_GENERATION={phase + 3} BYTES={changedLength} FULL_SHA={Convert.ToHexString(restoredSha)}");
                    }
                    Console.WriteLine($"V8_RISK_CHANGED_128_{(seaweed ? "PG_SEAWEED" : "SQLITE")} ID=R-154 EXACT_G1_G2_G3_G4_RECEIPTS_REFS_CHARGES_INDEPENDENT_SHA");
                }
                finally { CryptographicOperations.ZeroMemory(changedSignerBase); }
                return;

                V8AuthenticatedFileReadDescriptor OpenChangedLayout(V8DeltaIntent intent, IReadOnlyList<V8DeltaObject> refs)
                {
                    byte[] meta = Assert.IsType<byte[]>(V8ConferredFileVerification.VerifyMetadata(intent.Target, pin, enrollment.Card, intent.OwnerProof, intent.EncryptedMetadata));
                    return V8ReadManifestCommitment.OpenVerifiedLayout(intent.Target, meta, intent.Dek, group,
                        refs.Select(c => new V8PinnedChunkMetadata(c.Ordinal, c.Revision, c.Sha256)).ToArray());
                }
            }

            if (hierarchy)
            {
                var dirs = new List<Guid>();
                V8AuthenticatedNamespaceRecord DirectoryRecord(Guid node, Guid? parent, string name) =>
                    V8NamespaceRecords.Seal(name, group, new(scope.DeploymentId, scope.VolumeId, node, parent, null, 1, 1, 0, node),
                        pin, communication, enrollment.Salt, 1);
                for (int depth = 1; depth <= V8NamespaceProjection.MaxDepth; depth++)
                {
                    Guid node = Guid.NewGuid();
                    var directory = DirectoryRecord(node, dirs.Count == 0 ? null : dirs[^1], $"dir{depth:D2}");
                    await using var db = Open();
                    var store = new V8NamespaceDirectoryStore(db);
                    Assert.Equal(V8DescriptorWriteResult.Written, depth == 1
                        ? await store.CreateRootAsync(scope.DeploymentId, scope.VolumeId, 1, owner, directory)
                        : await store.CreateNestedAsync(scope.DeploymentId, scope.VolumeId, 1, owner, directory));
                    if (depth > 1)
                        Assert.Equal(V8DescriptorWriteResult.AlreadyWritten, await store.CreateNestedAsync(scope.DeploymentId, scope.VolumeId, 1, owner, directory));
                    dirs.Add(node);
                }
                await using (var denied = Open())
                {
                    var store = new V8NamespaceDirectoryStore(denied);
                    Assert.Equal(V8DescriptorWriteResult.Conflict, await store.CreateNestedAsync(scope.DeploymentId, scope.VolumeId, 1, owner,
                        DirectoryRecord(Guid.NewGuid(), dirs[^1], "too-deep")));
                    Assert.Equal(V8DescriptorWriteResult.Conflict, await store.CreateNestedAsync(scope.DeploymentId, scope.VolumeId, 1, owner,
                        DirectoryRecord(Guid.NewGuid(), Guid.NewGuid(), "missing")));
                    Assert.Equal(V8DescriptorWriteResult.Conflict, await store.CreateNestedAsync(scope.DeploymentId, scope.VolumeId, 1, owner,
                        DirectoryRecord(Guid.NewGuid(), dirs[2], "DIR04")));
                    Assert.Equal(V8DescriptorWriteResult.Conflict, await store.CreateRootChildAsync(scope.DeploymentId, scope.VolumeId, 1, owner,
                        DirectoryRecord(Guid.NewGuid(), dirs[2], "old-route")));
                    Assert.Equal(18, (await denied.V8VolumeAuthorities.AsNoTracking().SingleAsync()).CatalogRevision);
                }
                await using (var denied = Open())
                    await PublishOldAsync(denied, new(scope.DeploymentId, scope.VolumeId, Guid.NewGuid(), 1), "too-deep.bin",
                        dirs[^1], V8AtomicNamedCreate.AnyParentDepth, V8AdmissionResult.Conflict);
                await using (var denied = Open())
                    await PublishOldAsync(denied, new(scope.DeploymentId, scope.VolumeId, Guid.NewGuid(), 1), "old-depth.bin",
                        dirs[14], 2, V8AdmissionResult.Conflict);
                var nestedFile = new V8FileDekContext(scope.DeploymentId, scope.VolumeId, Guid.NewGuid(), 1);
                await using (var db = Open())
                    await PublishOldAsync(db, nestedFile, "leaf.bin", dirs[14], V8AtomicNamedCreate.AnyParentDepth);
                async Task MoveNested(Guid? parent, string leaf, long generation)
                {
                    await using var moveDb = Open();
                    var live = await moveDb.Set<V8NamespaceNodeRecord>().AsNoTracking().SingleAsync(n => n.FileId == nestedFile.FileId);
                    var prior = V8AtomicNamedCreate.Unpack(live, owner)!;
                    var renamed = V8NamespaceRecords.Seal(leaf, group, prior.Mutation with
                    {
                        ParentNodeId = parent, NodeRevision = prior.Mutation.NodeRevision + 1,
                        ContentGeneration = generation, OperationId = Guid.NewGuid(),
                        PreviousNameSha256 = V8NamespaceRecords.PreviousNameDigest(prior)
                    }, pin, communication, enrollment.Salt, 1);
                    var writer = new V8RootNoReplaceRenameStore(moveDb);
                    Assert.Equal(V8DescriptorWriteResult.Written, await writer.MoveFileAsync(owner, prior, renamed));
                    moveDb.ChangeTracker.Clear();
                    Assert.Equal(V8DescriptorWriteResult.AlreadyWritten, await writer.MoveFileAsync(owner, prior, renamed));
                }
                if (hierarchyMoves) await MoveNested(null, "root-moved.bin", 1);
                var nestedSave = new V8SequentialReservation(new(nestedFile, 2), Guid.NewGuid(), 2L * 1024 * 1024 + 17, V8SequentialSavePreparation.PlainChunkLimit);
                var nestedTransport = new TestTransport(addAbort => Open(addAbort), storage, owner, nestedFile, pin, named: true,
                    expectedCatalogBefore: hierarchyMoves ? 20 : 19, expectedReceiptCountBefore: 3);
                using (var input = new GeneratedBytes(nestedSave.Length))
                    Assert.Equal(nestedSave.Target, (await V8SequentialSavePreparation.SaveAsync(nestedSave,
                        input, group, pin, communication, enrollment.Salt, 1, nestedTransport)).Published);
                if (hierarchyMoves) await MoveNested(dirs[3], "root-moved.bin", 2);
                V8AuthenticatedFileReadDescriptor nestedLayout;
                await using (var db = Open())
                {
                    var intent = Assert.IsType<V8SequentialCommitIntent>(await new V8SequentialCommittedReadService(db).DescribeNamedOwnAsync(nestedSave.Target, pin));
                    nestedLayout = V8ReadManifestCommitment.OpenVerifiedLayout(nestedSave.Target, intent.EncryptedMetadata, intent.Dek, group,
                        intent.Objects.Select(c => new V8PinnedChunkMetadata(c.Ordinal, 0, c.CiphertextSha256)).ToArray());
                }
                byte[] nestedBytes = new byte[checked((int)nestedSave.Length)];
                using (var input = new GeneratedBytes(nestedSave.Length)) input.ReadExactly(nestedBytes);
                nestedBytes[123] = 0xAD;
                using var prepared = await V8DeltaSavePreparation.PrepareAsync(nestedLayout, nestedSave.SaveId, Guid.NewGuid(),
                    nestedBytes.Length, [0], (ordinal, len, _) => ValueTask.FromResult(nestedBytes.AsSpan(ordinal * 1024 * 1024, len).ToArray()),
                    group, pin, communication, enrollment.Salt, 1, login.Token);
                await using (var db = Open())
                {
                    var service = new V8DeltaCommittedStore(db, storage, pin);
                    Assert.Equal(prepared.Intent.Target, await service.StageAndPublishAsync(prepared, login.Token));
                }
                if (hierarchyMoves) await MoveNested(dirs[14], "leaf.bin", 3);
                if (atomicReplacement)
                {
                    async Task<V8AuthenticatedNamespaceRecord> NameOf(V8FileDekContext file)
                    {
                        await using var read = Open();
                        return V8AtomicNamedCreate.Unpack(await read.Set<V8NamespaceNodeRecord>().AsNoTracking()
                            .SingleAsync(r => r.FileId == file.FileId), owner)!;
                    }
                    var sourceName = await NameOf(nestedFile);
                    var destinationName = await NameOf(scope);
                    V8FileReplaceProof Replace(long sourceGeneration, long destinationGeneration)
                    {
                        var next = V8NamespaceRecords.Seal(originalName, group, sourceName.Mutation with
                        {
                            ParentNodeId = null, NodeRevision = sourceName.Mutation.NodeRevision + 1,
                            ContentGeneration = sourceGeneration, OperationId = Guid.NewGuid(), IsReplacement = true,
                            PreviousNameSha256 = V8NamespaceRecords.PreviousNameDigest(sourceName)
                        }, pin, communication, enrollment.Salt, 1);
                        var terminal = V8NamespaceRecords.SealFileReplacementUnlink(destinationName, destinationGeneration,
                            Guid.NewGuid(), next.Mutation.OperationId, pin, communication, enrollment.Salt, 1);
                        return V8NamespaceRecords.SealFileReplace(sourceName, next, terminal, pin, communication, enrollment.Salt, 1);
                    }
                    var exact = Replace(3, 2);
                    var staleSource = Replace(4, 2);
                    var staleDestination = Replace(3, 1);
                    var keysBefore = (await storage.ListAsync()).OrderBy(k => k, StringComparer.Ordinal).ToArray();
                    await using (var writer = Open())
                    {
                        Assert.Equal(V8DescriptorWriteResult.Invalid, await new V8RootNoReplaceRenameStore(writer)
                            .MoveFileAsync(owner, exact.Source, exact.Proposed));
                        Assert.Equal(V8DescriptorWriteResult.Invalid, await new V8RootFileUnlinkStore(writer)
                            .UnlinkFileAsync(owner, exact.Destination));
                        Assert.Equal(V8DescriptorWriteResult.Denied, await new V8AtomicFileReplaceStore(writer)
                            .ReplaceAsync("other-account", exact));
                        Assert.Equal(V8DescriptorWriteResult.Conflict, await new V8AtomicFileReplaceStore(writer)
                            .ReplaceAsync(owner, staleDestination));
                        Assert.Equal(V8DescriptorWriteResult.Conflict, await new V8AtomicFileReplaceStore(writer)
                            .ReplaceAsync(owner, staleSource));
                        // The destination step had a valid exact G2 proof in the
                        // stale-source case. Its tentative deletion must roll back.
                        Assert.Equal(21, (await writer.V8VolumeAuthorities.AsNoTracking().SingleAsync()).CatalogRevision);
                        Assert.Equal(2, await writer.Set<V8NamespaceNodeRecord>().CountAsync(r => r.FileId != null));
                        Assert.Empty(await writer.Set<V8NamespaceRenameReceiptRecord>().ToArrayAsync());
                        Assert.Empty(await writer.Set<V8NamespaceFileTombstoneRecord>().ToArrayAsync());
                        Assert.Equal(V8AtomicNamedCreate.Digest(destinationName), V8AtomicNamedCreate.Digest(await NameOf(scope)));
                        Assert.Equal(V8DescriptorWriteResult.Written, await new V8AtomicFileReplaceStore(writer).ReplaceAsync(owner, exact));
                        Assert.Equal(V8DescriptorWriteResult.AlreadyWritten, await new V8AtomicFileReplaceStore(writer).ReplaceAsync(owner, exact));
                        Assert.Equal(23, (await writer.V8VolumeAuthorities.AsNoTracking().SingleAsync()).CatalogRevision);
                        Assert.Single(await writer.Set<V8NamespaceNodeRecord>().Where(r => r.FileId != null).ToArrayAsync());
                        Assert.Single(await writer.Set<V8NamespaceRenameReceiptRecord>().ToArrayAsync());
                        Assert.Single(await writer.Set<V8NamespaceFileTombstoneRecord>().ToArrayAsync());
                    }
                    Assert.Equal(keysBefore, (await storage.ListAsync()).OrderBy(k => k, StringComparer.Ordinal).ToArray());
                    await RestoreCopyAsync("atomic_replace");
                    await using var restored = Open(phase: "atomic_replace");
                    var objects = new LocalStorageProvider(Path.Combine(root.FullName, "atomic-replace-objects"), enableImmutableCreate: true);
                    var cut = new V8ExpectedSnapshot(scope.DeploymentId, scope.VolumeId, 1, 23);
                    var replaceReport = await V8PairedSnapshotVerifier.CopyVerifiedSignedNamespaceAsync(restored, storage, objects, cut, pin, login.Token);
                    Assert.Equal(replaceReport, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(restored, objects, cut, pin, login.Token));
                    var snap = Assert.IsType<V8NamespaceSnapshot>(await new V8NamespaceReadService(restored, objects)
                        .ListAsync(scope.DeploymentId, scope.VolumeId, 1, owner, null, login.Token));
                    var replacementEntry = Assert.Single(V8NamespaceProjection.Open(snap, scope.DeploymentId, scope.VolumeId, 1, pin,
                        enrollment.Card, group).Entries.Where(e => e.FileScope is not null));
                    Assert.Equal(originalName, replacementEntry.RelativePath);
                    Assert.Equal(prepared.Intent.Target, replacementEntry.FileScope);
                    Assert.Null(await new V8SequentialCommittedReadService(restored).DescribeNamedOwnAsync(request.Target, pin));
                    var hiddenDescriptor = await restored.Set<V8FileDescriptorRecord>().AsNoTracking().SingleAsync(r => r.FileId == scope.FileId);
                    var hiddenReceipt = await restored.Set<V8SaveOperationReceipt>().AsNoTracking().SingleAsync(r => r.FileId == scope.FileId && r.SaveId == request.SaveId);
                    var hidden = Assert.IsType<V8SequentialCommitIntent>(await V8SequentialCommittedReadService.ValidateCommittedAsync(
                        restored, hiddenDescriptor, hiddenReceipt, request.Target, pin, enrollment.Card, login.Token, allowNamed: true, allowTerminalUnlink: true));
                    var hiddenLayout = V8ReadManifestCommitment.OpenVerifiedLayout(hidden.Reservation.Target, hidden.EncryptedMetadata, hidden.Dek, group,
                        hidden.Objects.Select(c => new V8PinnedChunkMetadata(c.Ordinal, 0, c.CiphertextSha256)).ToArray());
                    Assert.Equal(sha, await ReadShaAsync(hiddenLayout, i => V8SequentialStagingService.ObjectKey(request, i), objects));
                    Console.WriteLine("V8_ATOMIC_REPLACE_HIDDEN_TARGET_FULL_SHA_RETAINED_NO_CREDIT");
                    var retained = Assert.IsType<V8DeltaCommitted>(await new V8DeltaCommittedStore(restored, objects, pin).DescribeOwnAsync(prepared.Intent.Target));
                    var replacementLayout = V8ReadManifestCommitment.OpenVerifiedLayout(retained.Intent.Target, retained.Intent.EncryptedMetadata,
                        retained.Intent.Dek, group, retained.Intent.Chunks.Select(c => new V8PinnedChunkMetadata(c.Ordinal,c.Revision,c.CiphertextSha256)).ToArray());
                    byte[] finalHash = await ReadShaAsync(replacementLayout, i => retained.Objects[i].Key, objects);
                    Assert.Equal(SHA256.HashData(nestedBytes), finalHash);
                    Console.WriteLine($"V8_ATOMIC_REPLACE_{(seaweed ? "PG_SEAWEED" : "SQLITE")}_RESTORED_FULL_SHA {Convert.ToHexString(finalHash)} BYTES={nestedBytes.Length} G3");
                    string previousSchema = pg ? "20261226101117_V8DirectoryMutationReceipts" : "20261226101112_V8DirectoryMutationReceipts";
                    string initialMigration = pg ? "20261226123215_V8NamedInitialSequentialAdmission" : "20261226123210_V8NamedInitialSequentialAdmission";
                    string historyMigration = pg ? "20261226124715_V8RetainedInitialStreamProof" : "20261226124710_V8RetainedInitialStreamProof";
                    string replaceSchema = pg ? "20261226120615_V8AtomicFileReplaceReceipts" : "20261226120610_V8AtomicFileReplaceReceipts";
                    var replaceMigrator = restored.Database.GetService<IMigrator>();
                    await replaceMigrator.MigrateAsync(replaceSchema);
                    Assert.Equal(new[] { initialMigration, historyMigration, pg ? "20261226134148_V8InitialOverlayDrafts" : "20261226134127_V8InitialOverlayDrafts", pg ? "20261227044001_V8LocalWriterAdmission" : "20261227044000_V8LocalWriterAdmission", pg ? "20261227140201_V8OwnerVolumeCreationProof" : "20261227140200_V8OwnerVolumeCreationProof", pg ? "20261227230937_V8ExpandedDifferentialHistory" : "20261227230931_V8ExpandedDifferentialHistory", pg ? "20261228190001_V8NamedInitialAbandonment" : "20261228190000_V8NamedInitialAbandonment", pg ? "20261228220801_V8ExpandedInitialOverlayCandidates" : "20261228220800_V8ExpandedInitialOverlayCandidates", pg ? "20270102031001_V8ReceiverSlotPolicyHistory" : "20270102031000_V8ReceiverSlotPolicyHistory" }, await restored.Database.GetPendingMigrationsAsync());
                    await Assert.ThrowsAnyAsync<DbException>(() => replaceMigrator.MigrateAsync(previousSchema));
                    Assert.Equal(new[] { initialMigration, historyMigration, pg ? "20261226134148_V8InitialOverlayDrafts" : "20261226134127_V8InitialOverlayDrafts", pg ? "20261227044001_V8LocalWriterAdmission" : "20261227044000_V8LocalWriterAdmission", pg ? "20261227140201_V8OwnerVolumeCreationProof" : "20261227140200_V8OwnerVolumeCreationProof", pg ? "20261227230937_V8ExpandedDifferentialHistory" : "20261227230931_V8ExpandedDifferentialHistory", pg ? "20261228190001_V8NamedInitialAbandonment" : "20261228190000_V8NamedInitialAbandonment", pg ? "20261228220801_V8ExpandedInitialOverlayCandidates" : "20261228220800_V8ExpandedInitialOverlayCandidates", pg ? "20270102031001_V8ReceiverSlotPolicyHistory" : "20270102031000_V8ReceiverSlotPolicyHistory" }, await restored.Database.GetPendingMigrationsAsync());
                    await restored.Database.MigrateAsync();
                    Assert.Empty(await restored.Database.GetPendingMigrationsAsync());
                    var receipt = await restored.Set<V8NamespaceRenameReceiptRecord>().AsNoTracking().SingleAsync();
                    var corrupted = receipt.ReplacementSignature!.ToArray(); corrupted[0] ^= 1;
                    await restored.Set<V8NamespaceRenameReceiptRecord>().Where(r => r.OperationId == receipt.OperationId)
                        .ExecuteUpdateAsync(u => u.SetProperty(r => r.ReplacementSignature, corrupted));
                    Assert.Null(await new V8NamespaceReadService(restored, objects).ListAsync(scope.DeploymentId, scope.VolumeId, 1, owner, null, login.Token));
                    Assert.Null(await new V8DeltaCommittedStore(restored, objects, pin).DescribeOwnAsync(prepared.Intent.Target));
                    await Assert.ThrowsAsync<InvalidDataException>(() => V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(restored, objects, cut, pin, login.Token));
                    await restored.Set<V8NamespaceRenameReceiptRecord>().Where(r => r.OperationId == receipt.OperationId)
                        .ExecuteUpdateAsync(u => u.SetProperty(r => r.ReplacementSignature, (byte[]?)null));
                    Assert.Null(await new V8NamespaceReadService(restored, objects).ListAsync(scope.DeploymentId, scope.VolumeId, 1, owner, null, login.Token));
                    await Assert.ThrowsAsync<InvalidDataException>(() => V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(restored, objects, cut, pin, login.Token));
                    Console.WriteLine("V8_ATOMIC_REPLACE_STALE_ROLLBACK_EXACT_REPLAY_TAMPER_DOWNGRADE_DENIED");
                    return;
                }
                if (directoryMutations)
                {
                    string priorSchema = pg ? "20261226073701_V8DifferentialChangedCapacity"
                        : "20261226073700_V8DifferentialChangedCapacity";
                    await using (var upgrade = Open())
                    {
                        await upgrade.Database.GetService<IMigrator>().MigrateAsync(priorSchema);
                        await upgrade.Database.MigrateAsync();
                        Assert.Empty(await upgrade.Database.GetPendingMigrationsAsync());
                    }
                    async Task<V8AuthenticatedNamespaceRecord> Name(Guid node)
                    {
                        await using var read = Open();
                        return V8AtomicNamedCreate.Unpack(await read.Set<V8NamespaceNodeRecord>().AsNoTracking()
                            .SingleAsync(r => r.NodeId == node && r.VolumeId == scope.VolumeId), owner)!;
                    }
                    V8AuthenticatedNamespaceRecord Sign(V8AuthenticatedNamespaceRecord previous, Guid? parent, string leaf)
                        => V8NamespaceRecords.Seal(leaf, group, previous.Mutation with
                        {
                            ParentNodeId = parent, NodeRevision = previous.Mutation.NodeRevision + 1, OperationId = Guid.NewGuid(),
                            PreviousNameSha256 = V8NamespaceRecords.PreviousNameDigest(previous)
                        }, pin, communication, enrollment.Salt, 1);
                    async Task Move(Guid node, Guid? parent, string leaf)
                    {
                        var old = await Name(node);
                        var next = Sign(old, parent, leaf);
                        await using var db = Open();
                        var service = new V8DirectoryMutationStore(db);
                        Assert.Equal(V8DescriptorWriteResult.Written, await service.MoveAsync(owner, old, next));
                        db.ChangeTracker.Clear();
                        Assert.Equal(V8DescriptorWriteResult.AlreadyWritten, await service.MoveAsync(owner, old, next));
                    }
                    async Task Remove(Guid node)
                    {
                        var old = await Name(node);
                        var proof = V8NamespaceRecords.SealDirectoryUnlink(old, Guid.NewGuid(), pin, communication, enrollment.Salt, 1);
                        await using var db = Open();
                        var service = new V8DirectoryMutationStore(db);
                        Assert.Equal(V8DescriptorWriteResult.Written, await service.RemoveAsync(owner, proof));
                        db.ChangeTracker.Clear();
                        Assert.Equal(V8DescriptorWriteResult.AlreadyWritten, await service.RemoveAsync(owner, proof));
                    }
                    Guid overflowParent = Guid.NewGuid();
                    await using (var db = Open())
                        Assert.Equal(V8DescriptorWriteResult.Written, await new V8NamespaceDirectoryStore(db).CreateRootAsync(
                            scope.DeploymentId, scope.VolumeId, 1, owner, DirectoryRecord(overflowParent, null, "overflow-parent")));
                    await using (var db = Open())
                    {
                        var oldRoot = await Name(dirs[0]);
                        // The moved node itself would fit, but its deepest descendant would be depth 17.
                        Assert.Equal(V8DescriptorWriteResult.Conflict, await new V8DirectoryMutationStore(db)
                            .MoveAsync(owner, oldRoot, Sign(oldRoot, overflowParent, "would-overflow")));
                    }
                    await Remove(overflowParent);
                    var initial = await Name(dirs[2]);
                    await Move(dirs[2], null, "moved-tree");
                    await Move(dirs[2], dirs[0], "moved");
                    await using (var db = Open())
                    {
                        var service = new V8DirectoryMutationStore(db);
                        var current = await Name(dirs[2]);
                        Assert.Equal(V8DescriptorWriteResult.Conflict, await service.MoveAsync(owner, current, Sign(current, dirs[3], "cycle")));
                        Assert.Equal(V8DescriptorWriteResult.Conflict, await service.MoveAsync(owner, initial, Sign(initial, null, "stale")));
                        Assert.Equal(V8DescriptorWriteResult.Conflict, await service.RemoveAsync(owner,
                            V8NamespaceRecords.SealDirectoryUnlink(current, Guid.NewGuid(), pin, communication, enrollment.Salt, 1)));
                    }
                    await Remove(dirs[15]);
                    Guid recreation = Guid.NewGuid();
                    await using (var db = Open())
                        Assert.Equal(V8DescriptorWriteResult.Written, await new V8NamespaceDirectoryStore(db).CreateNestedAsync(
                            scope.DeploymentId, scope.VolumeId, 1, owner, DirectoryRecord(recreation, dirs[14], "dir16")));
                    await Move(recreation, null, "empty-moved");
                    await Remove(recreation);
                    var extra = new V8FileDekContext(scope.DeploymentId, scope.VolumeId, Guid.NewGuid(), 1);
                    await using (var db = Open())
                        await PublishOldAsync(db, extra, "after-move.bin", dirs[2], V8AtomicNamedCreate.AnyParentDepth);
                    // Case-only transitions use exactly the same signed
                    // parent/token, never replace another node or change data.
                    var directoryBeforeCase = await Name(dirs[2]);
                    await Move(dirs[2], dirs[0], "MOVED");
                    var directoryAfterCase = await Name(dirs[2]);
                    Assert.Equal(directoryBeforeCase.NameLookupToken, directoryAfterCase.NameLookupToken);
                    Assert.Equal(directoryBeforeCase.Mutation.NodeId, directoryAfterCase.Mutation.NodeId);
                    await Move(dirs[2], dirs[0], "moved");
                    // The original first-root rename API is deliberately
                    // still not authorized to keep its own lookup token.
                    await using (var legacy = Open())
                    {
                        var rootRow = await legacy.Set<V8NamespaceNodeRecord>().AsNoTracking().SingleAsync(r => r.FileId == scope.FileId);
                        var rootName = V8AtomicNamedCreate.Unpack(rootRow, owner)!;
                        var legacyCase = V8NamespaceRecords.Seal(originalName.ToUpperInvariant(), group,
                            rootName.Mutation with { NodeRevision = 2, ContentGeneration = 2, OperationId = Guid.NewGuid() },
                            pin, communication, enrollment.Salt, 1);
                        Assert.Equal(rootName.NameLookupToken, legacyCase.NameLookupToken);
                        Assert.Equal(V8DescriptorWriteResult.Invalid, await new V8RootNoReplaceRenameStore(legacy)
                            .RenameFirstRootFileAsync(owner, rootName, legacyCase));
                    }
                    var beforeFileCase = await ReadCaseFileNameAsync();
                    await MoveNested(dirs[14], "LEAF.BIN", 3);
                    var afterFileCase = await ReadCaseFileNameAsync();
                    Assert.Equal(beforeFileCase.NameLookupToken, afterFileCase.NameLookupToken);
                    Assert.Equal(beforeFileCase.Mutation.FileId, afterFileCase.Mutation.FileId);
                    await MoveNested(dirs[14], "leaf.bin", 3);
                    async Task<V8AuthenticatedNamespaceRecord> ReadCaseFileNameAsync()
                    {
                        await using var db = Open();
                        var fileNode = await db.Set<V8NamespaceNodeRecord>().AsNoTracking().SingleAsync(r => r.FileId == nestedFile.FileId);
                        return V8AtomicNamedCreate.Unpack(fileNode, owner)!;
                    }
                    await RestoreCopyAsync("directory_mutations");
                    await using var restored = Open(phase: "directory_mutations");
                    var objects = new LocalStorageProvider(Path.Combine(root.FullName, "directory-mutations-objects"), enableImmutableCreate: true);
                    var cut = new V8ExpectedSnapshot(scope.DeploymentId, scope.VolumeId, 1, 34);
                    var proof = await V8PairedSnapshotVerifier.CopyVerifiedSignedNamespaceAsync(restored, storage, objects, cut, pin, login.Token);
                    Assert.Equal(proof, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(restored, objects, cut, pin, login.Token));
                    string directorySchema = pg ? "20261226101117_V8DirectoryMutationReceipts" : "20261226101112_V8DirectoryMutationReceipts";
                    string replaceMigration = pg ? "20261226120615_V8AtomicFileReplaceReceipts" : "20261226120610_V8AtomicFileReplaceReceipts";
                    string initialMigration = pg ? "20261226123215_V8NamedInitialSequentialAdmission" : "20261226123210_V8NamedInitialSequentialAdmission";
                    string historyMigration = pg ? "20261226124715_V8RetainedInitialStreamProof" : "20261226124710_V8RetainedInitialStreamProof";
                    var directoryMigrator = restored.Database.GetService<IMigrator>();
                    await directoryMigrator.MigrateAsync(directorySchema);
                    Assert.Equal(new[] { replaceMigration, initialMigration, historyMigration, pg ? "20261226134148_V8InitialOverlayDrafts" : "20261226134127_V8InitialOverlayDrafts", pg ? "20261227044001_V8LocalWriterAdmission" : "20261227044000_V8LocalWriterAdmission", pg ? "20261227140201_V8OwnerVolumeCreationProof" : "20261227140200_V8OwnerVolumeCreationProof", pg ? "20261227230937_V8ExpandedDifferentialHistory" : "20261227230931_V8ExpandedDifferentialHistory", pg ? "20261228190001_V8NamedInitialAbandonment" : "20261228190000_V8NamedInitialAbandonment", pg ? "20261228220801_V8ExpandedInitialOverlayCandidates" : "20261228220800_V8ExpandedInitialOverlayCandidates", pg ? "20270102031001_V8ReceiverSlotPolicyHistory" : "20270102031000_V8ReceiverSlotPolicyHistory" }, await restored.Database.GetPendingMigrationsAsync());
                    await Assert.ThrowsAnyAsync<DbException>(() => directoryMigrator.MigrateAsync(priorSchema));
                    Assert.Equal(new[] { replaceMigration, initialMigration, historyMigration, pg ? "20261226134148_V8InitialOverlayDrafts" : "20261226134127_V8InitialOverlayDrafts", pg ? "20261227044001_V8LocalWriterAdmission" : "20261227044000_V8LocalWriterAdmission", pg ? "20261227140201_V8OwnerVolumeCreationProof" : "20261227140200_V8OwnerVolumeCreationProof", pg ? "20261227230937_V8ExpandedDifferentialHistory" : "20261227230931_V8ExpandedDifferentialHistory", pg ? "20261228190001_V8NamedInitialAbandonment" : "20261228190000_V8NamedInitialAbandonment", pg ? "20261228220801_V8ExpandedInitialOverlayCandidates" : "20261228220800_V8ExpandedInitialOverlayCandidates", pg ? "20270102031001_V8ReceiverSlotPolicyHistory" : "20270102031000_V8ReceiverSlotPolicyHistory" }, await restored.Database.GetPendingMigrationsAsync());
                    await restored.Database.MigrateAsync();
                    Assert.Empty(await restored.Database.GetPendingMigrationsAsync());
                    Console.WriteLine("V8_DIRECTORY_OLD_SCHEMA_UPGRADE_PRESERVED_DOWNGRADE_DENIED");
                    var snap = Assert.IsType<V8NamespaceSnapshot>(await new V8NamespaceReadService(restored, objects)
                        .ListAsync(scope.DeploymentId, scope.VolumeId, 1, owner, null, login.Token));
                    var view = V8NamespaceProjection.Open(snap, scope.DeploymentId, scope.VolumeId, 1, pin, enrollment.Card, group);
                    string movedPath = "dir01/moved/" + string.Join("/", Enumerable.Range(4, 12).Select(d => $"dir{d:D2}")) + "/leaf.bin";
                    Assert.Equal(prepared.Intent.Target, Assert.Single(view.Entries.Where(e => e.RelativePath == movedPath)).FileScope);
                    Assert.Equal(extra, Assert.Single(view.Entries.Where(e => e.RelativePath == "dir01/moved/after-move.bin")).FileScope!.File);
                    Assert.DoesNotContain(view.Entries, e => e.RelativePath.EndsWith("/dir16", StringComparison.Ordinal) || e.RelativePath == "empty-moved");
                    Assert.Equal(15, view.Entries.Count(e => e.FileScope is null));
                    var dirFinal = Assert.IsType<V8DeltaCommitted>(await new V8DeltaCommittedStore(restored, objects, pin).DescribeOwnAsync(prepared.Intent.Target));
                    var resultLayout = V8ReadManifestCommitment.OpenVerifiedLayout(dirFinal.Intent.Target, dirFinal.Intent.EncryptedMetadata,
                        dirFinal.Intent.Dek, group, dirFinal.Intent.Chunks.Select(c => new V8PinnedChunkMetadata(c.Ordinal,c.Revision,c.CiphertextSha256)).ToArray());
                    byte[] finalHash = await ReadShaAsync(resultLayout, i => dirFinal.Objects[i].Key, objects);
                    Assert.Equal(SHA256.HashData(nestedBytes), finalHash);
                    Console.WriteLine($"V8_DIRECTORY_{(seaweed ? "PG_SEAWEED" : "SQLITE")}_RESTORED_FULL_SHA {Convert.ToHexString(finalHash)} BYTES={nestedBytes.Length} G3");
                    Console.WriteLine($"V8_CASE_RENAME_{(seaweed ? "PG_SEAWEED" : "SQLITE")}_SIGNED_HISTORY_RESTORED");
                    // Use a separate restored working DB so the admitted-only
                    // negative does not mask the later signed-terminal tamper check.
                    await RestoreCopyAsync("directory_pending");
                    await using (var pending = Open(phase: "directory_pending"))
                    {
                        var pendingFile = new V8FileDekContext(scope.DeploymentId, scope.VolumeId, Guid.NewGuid(), 1);
                        await PublishOldAsync(pending, pendingFile, "pending-child.bin", dirs[2], V8AtomicNamedCreate.AnyParentDepth, admitOnly: true);
                        pending.ChangeTracker.Clear();
                        var mover = new V8DirectoryMutationStore(pending);
                        var moving = V8AtomicNamedCreate.Unpack(await pending.Set<V8NamespaceNodeRecord>().AsNoTracking()
                            .SingleAsync(r => r.NodeId == dirs[2]), owner)!;
                        Assert.Equal(V8DescriptorWriteResult.Conflict, await mover.MoveAsync(owner, moving, Sign(moving, null, "blocked-pending")));
                        var unused = V8AtomicNamedCreate.Unpack(await pending.Set<V8NamespaceNodeRecord>().AsNoTracking()
                            .SingleAsync(r => r.NodeId == dirs[1]), owner)!;
                        Assert.Equal(V8DescriptorWriteResult.Conflict, await mover.RemoveAsync(owner,
                            V8NamespaceRecords.SealDirectoryUnlink(unused, Guid.NewGuid(), pin, communication, enrollment.Salt, 1)));
                        Assert.Equal(34, (await pending.V8VolumeAuthorities.AsNoTracking().SingleAsync()).CatalogRevision);
                        Assert.False(await pending.Set<V8FileDescriptorRecord>().AnyAsync(r => r.FileId == pendingFile.FileId));
                    }
                    Console.WriteLine("V8_DIRECTORY_PENDING_INITIAL_ADMISSION_DENIED");
                    var terminal = await restored.Set<V8DirectoryMutationReceiptRecord>().AsNoTracking().SingleAsync(r => r.NodeId == recreation && r.TerminalSignature != null);
                    var broken = terminal.TerminalSignature!.ToArray(); broken[0] ^= 1;
                    await restored.Set<V8DirectoryMutationReceiptRecord>().Where(r => r.OperationId == terminal.OperationId)
                        .ExecuteUpdateAsync(u => u.SetProperty(r => r.TerminalSignature, broken));
                    Assert.Null(await new V8NamespaceReadService(restored, objects).ListAsync(scope.DeploymentId, scope.VolumeId, 1, owner, null, login.Token));
                    await Assert.ThrowsAsync<InvalidDataException>(() => V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(restored, objects, cut, pin, login.Token));
                    Console.WriteLine("V8_DIRECTORY_CYCLE_DESCENDANT_DEPTH_STALE_NONEMPTY_TAMPER_DENIED");
                    return;
                }
                if (hierarchyUnlinks)
                {
                    var g1 = new V8FileDekContext(scope.DeploymentId, scope.VolumeId, Guid.NewGuid(), 1);
                    const string leaf = "terminal-g1.bin";
                    await using (var db = Open())
                        await PublishOldAsync(db, g1, leaf, dirs[14], V8AtomicNamedCreate.AnyParentDepth);
                    async Task Unlink(V8PinnedReadScope target)
                    {
                        await using var db = Open();
                        var row = await db.Set<V8NamespaceNodeRecord>().AsNoTracking().SingleAsync(r => r.FileId == target.File.FileId);
                        var current = V8AtomicNamedCreate.Unpack(row, owner)!;
                        var proof = V8NamespaceRecords.SealFileUnlink(current, target.ContentGeneration, Guid.NewGuid(),
                            pin, communication, enrollment.Salt, 1);
                        var store = new V8RootFileUnlinkStore(db);
                        Assert.Equal(V8DescriptorWriteResult.Invalid, await store.UnlinkAsync(owner, proof));
                        Assert.Equal(V8DescriptorWriteResult.Written, await store.UnlinkFileAsync(owner, proof));
                        db.ChangeTracker.Clear();
                        Assert.Equal(V8DescriptorWriteResult.AlreadyWritten, await store.UnlinkFileAsync(owner, proof));
                    }
                    await Unlink(new(g1, 1));
                    await Unlink(request.Target);
                    await Unlink(prepared.Intent.Target);
                    var recreation = new V8FileDekContext(scope.DeploymentId, scope.VolumeId, Guid.NewGuid(), 1);
                    await using (var db = Open())
                        await PublishOldAsync(db, recreation, leaf, dirs[14], V8AtomicNamedCreate.AnyParentDepth);
                    await RestoreCopyAsync("nested_unlinked_tree");
                    await using var removedDb = Open(phase: "nested_unlinked_tree");
                    var retainedObjects = new LocalStorageProvider(Path.Combine(root.FullName, "nested-unlinked-tree-objects"), enableImmutableCreate: true);
                    var cut = new V8ExpectedSnapshot(scope.DeploymentId, scope.VolumeId, 1, 29);
                    var removedReport = await V8PairedSnapshotVerifier.CopyVerifiedSignedNamespaceAsync(removedDb, storage, retainedObjects, cut, pin, login.Token);
                    Assert.Equal(removedReport, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(removedDb, retainedObjects, cut, pin, login.Token));
                    var live = Assert.IsType<V8NamespaceSnapshot>(await new V8NamespaceReadService(removedDb, retainedObjects)
                        .ListAsync(scope.DeploymentId, scope.VolumeId, 1, owner, null, login.Token));
                    var projected = V8NamespaceProjection.Open(live, scope.DeploymentId, scope.VolumeId, 1, pin, enrollment.Card, group);
                    Assert.Equal(recreation, Assert.Single(projected.Entries.Where(e => e.FileScope is not null)).FileScope!.File);
                    Assert.Equal(3, await removedDb.Set<V8NamespaceFileTombstoneRecord>().CountAsync());
                    Assert.Equal(4, await removedDb.Set<V8FileDescriptorRecord>().CountAsync());
                    Assert.Null(await new V8FileDescriptorStore(removedDb).ReadCommittedOwnAsync(g1, owner, 1, login.Token));
                    Assert.Null(await new V8SequentialCommittedReadService(removedDb).DescribeNamedOwnAsync(request.Target, pin));
                    Assert.Null(await new V8DeltaCommittedStore(removedDb, retainedObjects, pin).DescribeOwnAsync(prepared.Intent.Target));
                    // Offline verifier only, on this synthetic independent pair:
                    // the hidden descriptor/object reference set is still intact.
                    var descriptor = await removedDb.Set<V8FileDescriptorRecord>().AsNoTracking().SingleAsync(r => r.FileId == nestedFile.FileId);
                    var terminalDelta = Assert.IsType<V8DeltaCommitted>(await V8DeltaCommittedStore.ValidateCommittedAsync(
                        removedDb, descriptor, prepared.Intent.Target, pin, login.Token, allowTerminalUnlinkedForPair: true));
                    var terminalLayout = V8ReadManifestCommitment.OpenVerifiedLayout(terminalDelta.Intent.Target, terminalDelta.Intent.EncryptedMetadata,
                        terminalDelta.Intent.Dek, group, terminalDelta.Intent.Chunks.Select(c =>
                            new V8PinnedChunkMetadata(c.Ordinal, c.Revision, c.CiphertextSha256)).ToArray());
                    byte[] retainedHash = await ReadShaAsync(terminalLayout, i => terminalDelta.Objects[i].Key, retainedObjects);
                    Assert.Equal(SHA256.HashData(nestedBytes), retainedHash);
                    Console.WriteLine($"V8_UNLINK_{(seaweed ? "PG_SEAWEED" : "SQLITE")}_TERMINAL_RETAINED_SHA {Convert.ToHexString(retainedHash)} BYTES={nestedBytes.Length} G3");
                    // A prior valid name with an exact different path cannot be
                    // substituted into a terminal proof; its signature binds the frame.
                    var tombstone = await removedDb.Set<V8NamespaceFileTombstoneRecord>().AsNoTracking().SingleAsync(t => t.FileId == nestedFile.FileId);
                    var initialFrame = await removedDb.Set<V8NamespaceRenameReceiptRecord>().AsNoTracking()
                        .SingleAsync(r => r.NodeId == tombstone.NodeId && r.NodeRevision == 2);
                    await removedDb.Set<V8NamespaceFileTombstoneRecord>().Where(t => t.FileId == nestedFile.FileId)
                        .ExecuteUpdateAsync(u => u.SetProperty(t => t.PreviousAuthenticatedName, initialFrame.PreviousAuthenticatedName));
                    await Assert.ThrowsAsync<InvalidDataException>(() => V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(
                        removedDb, retainedObjects, cut, pin, login.Token));
                    Console.WriteLine("V8_UNLINK_G1_G2_G3_HIDDEN_RECREATED_SUBSTITUTED_FRAME_DENIED");
                    return;
                }
                await RestoreCopyAsync("nested_tree");
                await using var treeDb = Open(phase: "nested_tree");
                var treeObjects = new LocalStorageProvider(Path.Combine(root.FullName, "nested-tree-objects"), enableImmutableCreate: true);
                var treeCut = new V8ExpectedSnapshot(scope.DeploymentId, scope.VolumeId, 1, hierarchyMoves ? 24 : 21);
                var report = await V8PairedSnapshotVerifier.CopyVerifiedSignedNamespaceAsync(treeDb, storage, treeObjects, treeCut, pin, login.Token);
                Assert.Equal(report, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(treeDb, treeObjects, treeCut, pin, login.Token));
                var listing = Assert.IsType<V8NamespaceSnapshot>(await new V8NamespaceReadService(treeDb, treeObjects)
                    .ListAsync(scope.DeploymentId, scope.VolumeId, 1, owner, null, login.Token));
                var opened = V8NamespaceProjection.Open(listing, scope.DeploymentId, scope.VolumeId, 1, pin, enrollment.Card, group);
                string path = string.Join("/", Enumerable.Range(1, 15).Select(d => $"dir{d:D2}")) + "/leaf.bin";
                Assert.Equal(prepared.Intent.Target, Assert.Single(opened.Entries.Where(e => e.RelativePath == path)).FileScope);
                Assert.Equal(16, opened.Entries.Count(e => e.FileScope is null));
                var final = Assert.IsType<V8DeltaCommitted>(await new V8DeltaCommittedStore(treeDb, treeObjects, pin).DescribeOwnAsync(prepared.Intent.Target));
                var finalLayout = V8ReadManifestCommitment.OpenVerifiedLayout(final.Intent.Target, final.Intent.EncryptedMetadata, final.Intent.Dek, group,
                    final.Intent.Chunks.Select(c => new V8PinnedChunkMetadata(c.Ordinal,c.Revision,c.CiphertextSha256)).ToArray());
                byte[] full = await ReadShaAsync(finalLayout, i => final.Objects[i].Key, treeObjects);
                Assert.Equal(SHA256.HashData(nestedBytes), full);
                Assert.Equal(sha, await ReadShaAsync(layout, i => V8SequentialStagingService.ObjectKey(request, i), treeObjects));
                Console.WriteLine($"V8_HIERARCHY_{(seaweed ? "PG_SEAWEED" : "SQLITE")}_DEPTH16_RESTORED_FULL_SHA {Convert.ToHexString(full)} BYTES={nestedBytes.Length} G3");
                if (hierarchyMoves)
                {
                    Console.WriteLine($"V8_MOVES_{(seaweed ? "PG_SEAWEED" : "SQLITE")}_RESTORED_FULL_SHA {Convert.ToHexString(full)} BYTES={nestedBytes.Length} G3");
                    var row = await treeDb.Set<V8NamespaceRenameReceiptRecord>().AsNoTracking()
                        .SingleAsync(r => r.NodeRevision == 3 && r.VolumeId == scope.VolumeId);
                    // Substitute a different, fully valid owner-signed frame from the
                    // preceding receipt: unlike random damage, its signature still verifies.
                    var first = await treeDb.Set<V8NamespaceRenameReceiptRecord>().AsNoTracking()
                        .SingleAsync(r => r.NodeId == row.NodeId && r.NodeRevision == 2 && r.VolumeId == scope.VolumeId);
                    byte[] altered = first.PreviousAuthenticatedName;
                    await treeDb.Set<V8NamespaceRenameReceiptRecord>().Where(r => r.OperationId == row.OperationId)
                        .ExecuteUpdateAsync(u => u.SetProperty(r => r.PreviousAuthenticatedName, altered));
                    await Assert.ThrowsAsync<InvalidDataException>(() => V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(treeDb, treeObjects, treeCut, pin, login.Token));
                    Assert.Null(await new V8NamespaceReadService(treeDb, treeObjects).ListAsync(scope.DeploymentId, scope.VolumeId, 1, owner, null, login.Token));
                    Console.WriteLine("V8_MOVES_ALTERED_INTERMEDIATE_RECEIPT_DENIED");
                    return;
                }
                // Fully signed but cyclic topology in an independent restored
                // database must be refused even though each signature is valid.
                var cycle = DirectoryRecord(dirs[0], dirs[^1], "dir01");
                byte[] packed = V8AtomicNamedCreate.Pack(cycle);
                await treeDb.Set<V8NamespaceNodeRecord>().Where(n => n.DeploymentId == scope.DeploymentId && n.VolumeId == scope.VolumeId && n.NodeId == dirs[0])
                    .ExecuteUpdateAsync(u => u.SetProperty(n => n.ParentNodeId, (Guid?)dirs[^1])
                        .SetProperty(n => n.ParentCollisionKey, dirs[^1]).SetProperty(n => n.NameLookupToken, cycle.NameLookupToken)
                        .SetProperty(n => n.EncryptedName, packed).SetProperty(n => n.OwnerNameSignature, cycle.Signature));
                treeDb.ChangeTracker.Clear();
                await Assert.ThrowsAsync<InvalidDataException>(() => V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(treeDb, treeObjects, treeCut, pin, login.Token));
                Console.WriteLine("V8_HIERARCHY_DEPTH17_MISSING_ALIAS_LEGACY_AND_SIGNED_CYCLE_DENIED");
                return;
            }

            if (multiDifferential)
            {
                var other = new V8FileDekContext(scope.DeploymentId, scope.VolumeId, Guid.NewGuid(), scope.KeyEpoch);
                await using (var create = Open()) await PublishOldAsync(create, other, "second-measured-file.bin");
                var secondRequest = new V8SequentialReservation(new(other, 2), Guid.NewGuid(), request.Length - 123, V8SequentialSavePreparation.PlainChunkLimit);
                var transport = new TestTransport(addAbort => Open(addAbort), storage, owner, other, pin, named: true, expectedCatalogBefore: 3);
                using (var input = new GeneratedBytes(secondRequest.Length))
                    Assert.Equal(secondRequest.Target, (await V8SequentialSavePreparation.SaveAsync(secondRequest,
                        input, group, pin, communication, enrollment.Salt, 1, transport)).Published);
                await RestoreCopyAsync("multi_prior");
                await using var priorDb = Open(phase: "multi_prior");
                var priorObjects = new LocalStorageProvider(Path.Combine(root.FullName, "multi-prior-objects"), enableImmutableCreate: true);
                var priorCut = new V8ExpectedSnapshot(scope.DeploymentId, scope.VolumeId, 1, 4);
                var priorReport = await V8PairedSnapshotVerifier.CopyVerifiedSignedNamespaceAsync(priorDb, storage, priorObjects, priorCut, pin, login.Token);
                var secondIntent = Assert.IsType<V8SequentialCommitIntent>(await new V8SequentialCommittedReadService(priorDb).DescribeNamedOwnAsync(secondRequest.Target, pin));
                var secondLayout = V8ReadManifestCommitment.OpenVerifiedLayout(secondRequest.Target, secondIntent.EncryptedMetadata,
                    secondIntent.Dek, group, secondIntent.Objects.Select(r => new V8PinnedChunkMetadata(r.Ordinal, 0, r.CiphertextSha256)).ToArray());
                byte[] a = new byte[checked((int)request.Length)], b = new byte[checked((int)secondRequest.Length)];
                using (var input = new GeneratedBytes(request.Length)) input.ReadExactly(a);
                using (var input = new GeneratedBytes(secondRequest.Length)) input.ReadExactly(b);
                Assert.Equal(SHA256.HashData(a), await ReadShaAsync(layout, i => V8SequentialStagingService.ObjectKey(request, i), priorObjects));
                Assert.Equal(SHA256.HashData(b), await ReadShaAsync(secondLayout, i => V8SequentialStagingService.ObjectKey(secondRequest, i), priorObjects));
                var firstLayout = layout;
                Guid firstSave = request.SaveId, secondSave = secondRequest.SaveId;
                for (int step = 0; step < 3; step++)
                {
                    bool secondFile = step == 1;
                    var previousLayout = secondFile ? secondLayout : firstLayout;
                    Guid previousSave = secondFile ? secondSave : firstSave;
                    byte[] data = secondFile ? b : a;
                    int[] changed;
                    if (step == 0)
                    {
                        changed = [0, 1, 2, 3, 4];
                        foreach (int ordinal in changed) data[ordinal * 1024 * 1024 + 71] = 0xE3;
                    }
                    else if (step == 1) { changed = [0]; new byte[] { 0xB1, 0xA7, 0x4D }.CopyTo(data, 123); }
                    else { changed = [0]; data[93] = 0xD2; }
                    using var prepared = await V8DeltaSavePreparation.PrepareAsync(previousLayout, previousSave, Guid.NewGuid(),
                        data.Length, changed, (ordinal, len, _) => ValueTask.FromResult(data.AsSpan(ordinal * 1024 * 1024, len).ToArray()),
                        group, pin, communication, enrollment.Salt, 1, login.Token);
                    await using (var db = Open())
                    {
                        var service = new V8DeltaCommittedStore(db, storage, pin);
                        Assert.Equal(prepared.Intent.Target, await service.StageAndPublishAsync(prepared, login.Token));
                        Assert.Equal(prepared.Intent.Target, await service.StageAndPublishAsync(prepared, login.Token));
                    }
                    var current = V8ReadManifestCommitment.OpenVerifiedLayout(prepared.Intent.Target, prepared.Intent.EncryptedMetadata,
                        prepared.Intent.Dek, group, prepared.Intent.Chunks.Select(c => new V8PinnedChunkMetadata(c.Ordinal, c.Revision, c.CiphertextSha256)).ToArray());
                    if (secondFile) { secondLayout = current; secondSave = prepared.Intent.SaveId; }
                    else { firstLayout = current; firstSave = prepared.Intent.SaveId; }
                }
                var expectedFiles = new List<(V8AuthenticatedFileReadDescriptor Layout, byte[] Data)> { (firstLayout, a), (secondLayout, b) };
                long finalRevision = 7;
                V8FileDekContext? untouched = null;
                if (manyRoots)
                {
                    var rootPolicy = new V8SequentialWriteLimits(V8SequentialSavePreparation.MaxPlainLength,
                        V8SequentialStagingService.MaxReservedBytesPerVolume, maxInitialNamedRoots: 4);
                    Assert.Throws<ArgumentOutOfRangeException>(() => new V8SequentialWriteLimits(V8SequentialSavePreparation.MaxPlainLength,
                        V8SequentialStagingService.MaxReservedBytesPerVolume, maxInitialNamedRoots: V8NamespaceProjection.MaxEntries + 1));
                    for (int ix = 0; ix < 2; ix++)
                    {
                        var additional = new V8FileDekContext(scope.DeploymentId, scope.VolumeId, Guid.NewGuid(), scope.KeyEpoch);
                        await using (var create = Open()) await PublishOldAsync(create, additional, $"additional-file-{ix}.bin");
                        finalRevision++;
                        long newLength = (2L + ix) * 1024 * 1024 + 37;
                        var extraRoot = new V8SequentialReservation(new(additional, 2), Guid.NewGuid(), newLength, V8SequentialSavePreparation.PlainChunkLimit);
                        long retained, body;
                        bool exactCapacityRisk = Environment.GetEnvironmentVariable("CISTANAS_QA_SEQUENTIAL_CAPACITY_LAST_BYTE") == "1";
                        long remaining = ix; // first save exactly at quota, second one encrypted byte below
                        await using (var blocked = Open())
                        {
                            if (ix == 0)
                                Assert.Contains("quota", (await Assert.ThrowsAsync<InvalidDataException>(() =>
                                    new V8SequentialStagingService(blocked, storage, owner).CreateAsync(extraRoot))).Message);
                            retained = await blocked.Set<V8SequentialAdmissionRecord>().SumAsync(r => r.ReservedCiphertextBytes);
                            body = E2eeCrypto.ComputeEncryptedLength(newLength, V8SequentialSavePreparation.PlainChunkLimit);
                            if (ix == 0 || exactCapacityRisk)
                            {
                                var tooSmall = new V8SequentialWriteLimits(newLength, checked(retained + body - 1), maxInitialNamedRoots: 4);
                                var before = await blocked.Set<V8SequentialAdmissionRecord>().AsNoTracking()
                                    .OrderBy(r => r.SaveId).Select(r => new { r.SaveId, r.ReservedCiphertextBytes, r.ExpectedGeneration }).ToArrayAsync();
                                var oldKeys = (await storage.ListAsync(null, login.Token)).Order(StringComparer.Ordinal).ToArray();
                                Assert.Contains("quota", (await Assert.ThrowsAsync<InvalidDataException>(() =>
                                    new V8SequentialStagingService(blocked, storage, owner, limits: tooSmall).CreateAsync(extraRoot))).Message);
                                await using var fresh = Open();
                                Assert.Equal(before, await fresh.Set<V8SequentialAdmissionRecord>().AsNoTracking()
                                    .OrderBy(r => r.SaveId).Select(r => new { r.SaveId, r.ReservedCiphertextBytes, r.ExpectedGeneration }).ToArrayAsync());
                                Assert.Equal(2 + ix, before.Length);
                                Assert.False(await fresh.Set<V8SequentialOrdinalRecord>().AnyAsync(r => r.SaveId == extraRoot.SaveId));
                                Assert.False(await fresh.Set<V8SaveOperationReceipt>().AnyAsync(r => r.SaveId == extraRoot.SaveId));
                                Assert.Equal(1L, (await fresh.Set<V8FileDescriptorRecord>().AsNoTracking().SingleAsync(r => r.FileId == additional.FileId)).Generation);
                                Assert.Equal(oldKeys, (await storage.ListAsync(null, login.Token)).Order(StringComparer.Ordinal).ToArray());
                                if (exactCapacityRisk)
                                    Console.WriteLine($"V8_RISK_CAPACITY_LAST_BYTE ID=R-121 MODE={(seaweed ? "PG_SEAWEED" : "SQLITE")} REQUIRED={retained + body} LIMIT={retained + body - 1} PLUS_ONE_DENIED NO_ADMISSION_NO_ORDINAL_NO_RECEIPT G1_CURRENT OBJECT_KEYS_EXACT");
                            }
                        }
                        var selectedLimits = exactCapacityRisk
                            ? new V8SequentialWriteLimits(newLength, checked(retained + body + remaining), maxInitialNamedRoots: 4)
                            : rootPolicy;
                        var rootTransport = new TestTransport(addAbort => Open(addAbort), storage, owner, additional, pin, named: true,
                            limits: selectedLimits, expectedCatalogBefore: finalRevision, retryWithDefaultPolicy: true);
                        using (var input = new GeneratedBytes(newLength))
                            Assert.Equal(extraRoot.Target, (await V8SequentialSavePreparation.SaveAsync(extraRoot,
                                input, group, pin, communication, enrollment.Salt, 1, rootTransport)).Published);
                        if (exactCapacityRisk)
                        {
                            await using var charged = Open();
                            Assert.Equal(retained + body, await charged.Set<V8SequentialAdmissionRecord>().SumAsync(r => r.ReservedCiphertextBytes));
                            var row = await charged.Set<V8SequentialAdmissionRecord>().AsNoTracking().SingleAsync(r => r.SaveId == extraRoot.SaveId);
                            Assert.Equal(body, row.ReservedCiphertextBytes);
                            Assert.NotNull(row.ReadyCommitSha256);
                            var receipts = await charged.Set<V8SaveOperationReceipt>().AsNoTracking().Where(r => r.SaveId == extraRoot.SaveId).ToArrayAsync();
                            Assert.Equal(2L, Assert.Single(receipts).CompletedGeneration);
                            Assert.Equal(remaining, selectedLimits.MaxRetainedCiphertextBytes - retained - body);
                            Console.WriteLine($"V8_RISK_CAPACITY_LAST_BYTE ID=R-121 MODE={(seaweed ? "PG_SEAWEED" : "SQLITE")} PLAIN={newLength} CHARGED_CIPHER={body} REMAINING={remaining} EXACT_RECEIPT");
                        }
                        finalRevision++;
                        V8AuthenticatedFileReadDescriptor baseLayout;
                        await using (var db = Open())
                        {
                            var initialRoot = Assert.IsType<V8SequentialCommitIntent>(await new V8SequentialCommittedReadService(db).DescribeNamedOwnAsync(extraRoot.Target, pin));
                            baseLayout = V8ReadManifestCommitment.OpenVerifiedLayout(extraRoot.Target, initialRoot.EncryptedMetadata,
                                initialRoot.Dek, group, initialRoot.Objects.Select(c => new V8PinnedChunkMetadata(c.Ordinal, 0, c.CiphertextSha256)).ToArray());
                        }
                        byte[] data = new byte[checked((int)newLength)];
                        using (var input = new GeneratedBytes(newLength)) input.ReadExactly(data);
                        data[71] = (byte)(0x91 + ix);
                        using var prepared = await V8DeltaSavePreparation.PrepareAsync(baseLayout, extraRoot.SaveId, Guid.NewGuid(),
                            newLength, [0], (ordinal, len, _) => ValueTask.FromResult(data.AsSpan(ordinal * 1024 * 1024, len).ToArray()),
                            group, pin, communication, enrollment.Salt, 1, login.Token);
                        await using (var db = Open())
                        {
                            var service = new V8DeltaCommittedStore(db, storage, pin);
                            Assert.Equal(prepared.Intent.Target, await service.StageAndPublishAsync(prepared, login.Token));
                            Assert.Equal(prepared.Intent.Target, await service.StageAndPublishAsync(prepared, login.Token));
                        }
                        finalRevision++;
                        expectedFiles.Add((V8ReadManifestCommitment.OpenVerifiedLayout(prepared.Intent.Target, prepared.Intent.EncryptedMetadata,
                            prepared.Intent.Dek, group, prepared.Intent.Chunks.Select(c => new V8PinnedChunkMetadata(c.Ordinal,c.Revision,c.CiphertextSha256)).ToArray()), data));
                    }
                    untouched = new(scope.DeploymentId, scope.VolumeId, Guid.NewGuid(), scope.KeyEpoch);
                    await using (var create = Open()) await PublishOldAsync(create, untouched, "fifth-denied-file.bin");
                    finalRevision++;
                    await using (var blocked = Open())
                    {
                        var fifth = new V8SequentialReservation(new(untouched, 2), Guid.NewGuid(), 4097, V8SequentialSavePreparation.PlainChunkLimit);
                        await Assert.ThrowsAsync<InvalidDataException>(() => new V8SequentialStagingService(blocked, storage, owner, limits: rootPolicy).CreateAsync(fifth));
                        Assert.Equal(4, await blocked.Set<V8SequentialAdmissionRecord>().CountAsync());
                        Assert.False(await blocked.Set<V8SequentialAdmissionRecord>().AnyAsync(r => r.SaveId == fifth.SaveId));
                        Console.WriteLine("V8_BOOTSTRAP_STORAGE_DEFAULT_THIRD_BYTE_FIFTH_DENIED FOUR_ROOTS NO_CREDIT");
                    }
                }
                await RestoreCopyAsync("multi_final");
                await using var restored = Open(phase: "multi_final");
                var finalObjects = new LocalStorageProvider(Path.Combine(root.FullName, "multi-final-objects"), enableImmutableCreate: true);
                var finalCut = new V8ExpectedSnapshot(scope.DeploymentId, scope.VolumeId, 1, finalRevision);
                var finalReport = await V8PairedSnapshotVerifier.CopyVerifiedSignedNamespaceAsync(restored, storage, finalObjects, finalCut, pin, login.Token);
                Assert.Equal(finalReport, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(restored, finalObjects, finalCut, pin, login.Token));
                Assert.Equal(priorReport, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(priorDb, priorObjects, priorCut, pin, login.Token));
                foreach (var item in expectedFiles)
                {
                    var committed = Assert.IsType<V8DeltaCommitted>(await new V8DeltaCommittedStore(restored, finalObjects, pin).DescribeOwnAsync(item.Layout.Scope));
                    var finalLayout = V8ReadManifestCommitment.OpenVerifiedLayout(item.Layout.Scope, committed.Intent.EncryptedMetadata,
                        committed.Intent.Dek, group, committed.Intent.Chunks.Select(c => new V8PinnedChunkMetadata(c.Ordinal,c.Revision,c.CiphertextSha256)).ToArray());
                    var full = await ReadShaAsync(finalLayout, i => committed.Objects[i].Key, finalObjects);
                    Assert.Equal(SHA256.HashData(item.Data), full);
                    Console.WriteLine($"V8_{(manyRoots ? "BOOTSTRAP_FOUR" : "DELTA_MULTI")}_{(seaweed ? "PG_SEAWEED" : "SQLITE")}_RESTORED_FULL_SHA {Convert.ToHexString(full)} BYTES={item.Data.Length} G{item.Layout.Scope.ContentGeneration}");
                }
                Assert.Equal(manyRoots ? 5 : 3, await restored.Set<V8DeltaAdmissionRecord>().CountAsync(r => r.Committed));
                Assert.Equal(manyRoots ? 4 : 2, await restored.Set<V8SequentialAdmissionRecord>().CountAsync());
                if (untouched is not null)
                {
                    var original = Assert.IsType<V8FileDescriptor>(await new V8FileDescriptorStore(restored).ReadCommittedOwnAsync(untouched, owner, 1));
                    var manifest = original.Manifest!;
                    var originalLayout = V8ReadManifestCommitment.OpenVerifiedLayout(new(untouched, 1), original.EncryptedMetadata,
                        original.Dek, group, manifest.Chunks.Select(c => new V8PinnedChunkMetadata(c.Ordinal,0,Convert.ToHexString(c.Sha256))).ToArray());
                    Assert.Equal(SHA256.HashData(old), await ReadShaAsync(originalLayout, i => manifest.Key(untouched, i), finalObjects));
                    var altered = await restored.Set<V8SequentialAdmissionRecord>().FirstAsync();
                    altered.ReadyCommitSha256 = new byte[32];
                    await restored.SaveChangesAsync();
                    restored.ChangeTracker.Clear();
                    await Assert.ThrowsAsync<InvalidDataException>(() => V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(restored, finalObjects, finalCut, pin, login.Token));
                    Console.WriteLine("V8_BOOTSTRAP_STORAGE_ALTERED_ROOT_RECEIPT_DENIED");
                }
                return;
            }

            if (largeSequential)
            {
                var cut = new V8ExpectedSnapshot(scope.DeploymentId, scope.VolumeId, 1, 2);
                await Assert.ThrowsAsync<InvalidDataException>(() => V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(afterPair, afterObjects, cut, pin));
                // Verify the real independent DB/object copy, then copy its exact
                // authenticated references into another independent object root.
                var secondCopy = new LocalStorageProvider(Path.Combine(root.FullName, "restored-large-pair-objects"), enableImmutableCreate: true);
                var report = await V8PairedSnapshotVerifier.CopyVerifiedSignedNamespaceAsync(afterPair, afterObjects, secondCopy, cut, pin, login.Token, backupBudget);
                Assert.Equal(report, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(afterPair, secondCopy, cut, pin, budget: backupBudget));
                Assert.Equal(sha, await ReadShaAsync(layout, ix => V8SequentialStagingService.ObjectKey(request, ix), secondCopy));
                await using (var denied = Open())
                {
                    var next = new V8SequentialReservation(new(scope, 3), Guid.NewGuid(), request.Length, request.PlainChunkBytes);
                    await Assert.ThrowsAsync<InvalidDataException>(() => new V8SequentialStagingService(denied, storage, owner,
                        enableSecondNamedReplacement: true, limits: limits).CreateAsync(next));
                    Assert.Single(await denied.Set<V8SequentialAdmissionRecord>().ToArrayAsync());
                }
                // The older schema cannot express the retained large row or
                // ordinal. Refuse the downgrade before changing the schema.
                await using (var downgrade = Open(phase: "after"))
                {
                    await VerifyLegacyDowngradeDeniedAsync(downgrade, pg ? "20261226015805_V8RetainedRenameReceiptAuthority" : "20261226015737_V8RetainedRenameReceiptAuthority");
                }
                Assert.Empty(await afterPair.Database.GetPendingMigrationsAsync());
                Assert.Equal(objectCount, await afterPair.Set<V8SequentialOrdinalRecord>().CountAsync());
                Assert.NotNull(await readerService.DescribeNamedOwnAsync(request.Target, pin));
                Console.WriteLine($"V8_SEQ_LARGE_{(pg ? "PG_SEAWEED" : "SQLITE")}_RESTORED_FULL_SHA {Convert.ToHexString(sha)} BYTES={request.Length} ORDINALS={objectCount} DEFAULT_AND_QUOTA_DENIED DOWNGRADE_DENIED");
                if (largeDifferential)
                {
                    var policy = new V8DeltaWriteLimits(100L * 1024 * 1024, abandonDraft || abandonAdmission ? 400 : 200, overlay ? (abandonOverlay ? 9 : abandonAdmission ? 8 : 7) : 0, expandedChanged ? 24 : V8DeltaSavePreparation.DefaultChangedChunks);
                    long shortened = 96L * 1024 * 1024 - 17, end = request.Length + 4;
                    long patchOffset = 80L * 1024 * 1024 - 2;
                    byte[] patch = [0x81, 0x42, 0x63, 0x94];
                    byte[] PatternLarge(int ordinal, int count)
                    {
                        var result = new byte[count];
                        long start = (long)ordinal * V8DeltaSavePreparation.ChunkBytes;
                        for (int i = 0; i < count; i++) result[i] = unchecked((byte)((start + i) * 53 + 11));
                        if ((overlay || expandedChanged) && ordinal >= 10 && ordinal < (expandedChanged ? 30 : 16))
                        {
                            Array.Fill(result, (byte)(0xA0 + ordinal));
                            if (ordinal == 10 && count >= 127) new byte[] { 0x39, 0x51, 0x73, 0x95 }.CopyTo(result, 123);
                        }
                        for (int i = 0; i < patch.Length; i++)
                            if (patchOffset + i >= start && patchOffset + i < start + count)
                                result[patchOffset + i - start] = patch[i];
                        return result;
                    }
                    var priorLayout = layout;
                    Guid priorSave = request.SaveId;
                    foreach (var step in new[] { (Length: shortened, Changed: (overlay || expandedChanged) ? Enumerable.Range(10, expandedChanged ? 20 : 6).Concat(new[] { 79, 80, 95 }).ToArray() : new[] { 79, 80, 95 }),
                        (Length: end, Changed: new[] { 95, 96 }) })
                    {
                        Guid save = Guid.NewGuid();
                        var staged = new Dictionary<int, V8DeltaOverlayDeclaration>();
                        byte[] pageKey = V8FileDekRecords.Unwrap(priorLayout.FileDek, group, scope);
                        try
                        {
                        if (abandonAdmission)
                        {
                            long generation = priorLayout.Scope.ContentGeneration;
                            var stoppedCut = new V8ExpectedSnapshot(scope.DeploymentId, scope.VolumeId, 1, generation);
                            var target = new V8PinnedReadScope(scope, generation + 1);
                            Guid stoppedSave = Guid.NewGuid();
                            // Fresh independent prior DB/objects for each stopped cut, including historical G3.
                            string phase = $"admission_prior{generation}";
                            await RestoreCopyAsync(phase);
                            await using var priorDb = Open(phase: phase);
                            var priorObjects = new LocalStorageProvider(Path.Combine(root.FullName, phase), enableImmutableCreate: true);
                            var priorReport = await V8PairedSnapshotVerifier.CopyVerifiedSignedNamespaceAsync(priorDb, storage, priorObjects,
                                stoppedCut, pin, login.Token, backupBudget);
                            using var preparedStopped = await V8DeltaSavePreparation.PrepareAsync(priorLayout, priorSave, stoppedSave,
                                priorLayout.PlaintextLength, new[] { 1, 2 }, (ordinal, len, token) => ValueTask.FromResult(PatternLarge(ordinal, len)),
                                group, pin, communication, enrollment.Salt, 1, login.Token, policy.MaxPlainLength);
                            var stoppedIntent = preparedStopped.Intent;
                            V8DeltaOverlayDeclaration? heldOverlay = null;
                            await using (var pending = Open())
                            {
                                var service = new V8DeltaCommittedStore(pending, storage, pin, policy);
                                if (generation == 2)
                                {
                                    await service.BeginAsync(stoppedIntent, login.Token);
                                    using var first = new MemoryStream(preparedStopped.ChangedCiphertext[1], writable: false);
                                    await service.StageChunkAsync(stoppedIntent, 1, first, login.Token);
                                    await Assert.ThrowsAsync<IOException>(() => service.FinalizeAsync(stoppedIntent, login.Token));
                                }
                                else
                                {
                                    var coordinate = new V8DeltaOverlayCoordinate(target, priorSave, stoppedSave, Guid.NewGuid(), 1);
                                    byte[] page = new byte[V8DeltaOverlayPage.PlainBytes];
                                    byte[] body = V8DeltaOverlayPage.Seal(coordinate, page, pageKey);
                                    heldOverlay = new(coordinate, Convert.ToHexString(SHA256.HashData(body)));
                                    using var input = new MemoryStream(body, writable: false);
                                    await service.StageOverlayPageAsync(heldOverlay, input, login.Token);
                                    CryptographicOperations.ZeroMemory(body);
                                    var stoppedPlan = V8DeltaSavePreparation.CreateDraftPlan(target, priorSave, stoppedSave,
                                        priorLayout.PlaintextLength, priorLayout.PlaintextLength, [1, 2], policy.MaxPlainLength);
                                    await service.BeginDraftAsync(stoppedPlan, login.Token);
                                    using var first = new MemoryStream(preparedStopped.ChangedCiphertext[1], writable: false);
                                    await service.StageDraftChunkAsync(target, stoppedSave, stoppedIntent.Chunks[1], first, login.Token);
                                    using var missing = new MemoryStream(Array.Empty<byte>(), writable: false);
                                    await Assert.ThrowsAsync<EndOfStreamException>(() => service.StageDraftChunkAsync(target, stoppedSave, stoppedIntent.Chunks[2], missing, login.Token));
                                    await Assert.ThrowsAsync<IOException>(() => service.FinalizeDraftAsync(stoppedIntent, login.Token));
                                }
                                var a = await pending.Set<V8DeltaAdmissionRecord>().AsNoTracking().SingleAsync(r => r.SaveId == stoppedSave);
                                Assert.False(a.Committed);
                                Assert.Null(a.AbandonedCatalogRevision);
                                Assert.False(await pending.Set<V8SaveOperationReceipt>().AnyAsync(r => r.SaveId == stoppedSave));
                                Assert.False(await pending.Set<V8DeltaDraftRecord>().AnyAsync(r => r.SaveId == stoppedSave));
                                Assert.Equal(generation, (await pending.V8VolumeAuthorities.AsNoTracking().SingleAsync()).CatalogRevision);
                                var rows = await pending.Set<V8DeltaOverlayPageRecord>().AsNoTracking().Where(r => r.SaveId == stoppedSave).ToArrayAsync();
                                var inventory = await V8OfflineAdmissionAbandonment.LoadAsync(pending, a, rows, login.Token);
                                var digest = V8OfflineAdmissionAbandonment.Digest(inventory);
                                var overlayDigest = V8OfflineOverlayAbandonment.InventoryDigest(rows);
                                await Assert.ThrowsAsync<InvalidDataException>(() => V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(pending, storage, stoppedCut, pin, login.Token, backupBudget));
                                Task<V8OfflineOverlayAbandonment.Result> Certify(bool stopped, string? exact, AppDbContext prior)
                                    => V8OfflineOverlayAbandonment.CertifyAsync(pending, storage, prior, priorObjects, stoppedCut, pin, target,
                                        priorSave, stoppedSave, overlayDigest, stopped, login.Token, backupBudget, exactAdmissionInventorySha256: exact);
                                Assert.Equal(V8OfflineOverlayAbandonment.Result.Refused, await Certify(false, digest, priorDb));
                                Assert.Equal(V8OfflineOverlayAbandonment.Result.Refused, await Certify(true, digest, pending));
                                Assert.Equal(V8OfflineOverlayAbandonment.Result.Refused, await Certify(true, null, priorDb));
                                Assert.Equal(V8OfflineOverlayAbandonment.Result.Refused, await Certify(true, new string('0',64), priorDb));
                                Assert.Equal(V8OfflineOverlayAbandonment.Result.Certified, await Certify(true, digest, priorDb));
                                Assert.Equal(V8OfflineOverlayAbandonment.Result.AlreadyCertified, await Certify(true, digest, priorDb));
                                Assert.Null(await service.LoadBoundIntentAsync(target, stoppedSave, login.Token));
                                using var unread = new MemoryStream(preparedStopped.ChangedCiphertext[1], writable: false);
                                await Assert.ThrowsAsync<InvalidDataException>(() => service.StageChunkAsync(stoppedIntent, 1, unread, login.Token));
                                Assert.Equal(0, unread.Position);
                                await Assert.ThrowsAsync<InvalidDataException>(() => service.BeginAsync(stoppedIntent, login.Token));
                                await Assert.ThrowsAsync<InvalidDataException>(() => service.FinalizeAsync(stoppedIntent, login.Token));
                                await Assert.ThrowsAsync<InvalidDataException>(() => service.FinalizeDraftAsync(stoppedIntent, login.Token));
                                var reused = V8DeltaSavePreparation.CreateDraftPlan(target, priorSave, stoppedSave,
                                    priorLayout.PlaintextLength, priorLayout.PlaintextLength, [1, 2], policy.MaxPlainLength);
                                await Assert.ThrowsAsync<InvalidDataException>(() => service.BeginDraftAsync(reused, login.Token));
                                if (heldOverlay is not null)
                                    await Assert.ThrowsAsync<InvalidDataException>(() => service.ReadOverlayPageAsync(heldOverlay, login.Token));
                                Assert.Equal(priorReport, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(pending, storage, stoppedCut, pin, login.Token, backupBudget));
                            }
                            string restoredPhase = $"admission_terminal{generation}";
                            await RestoreCopyAsync(restoredPhase);
                            await using var restoredDb = Open(phase: restoredPhase);
                            var restoredObjects = new LocalStorageProvider(Path.Combine(root.FullName, restoredPhase), enableImmutableCreate: true);
                            Assert.Equal(priorReport, await V8PairedSnapshotVerifier.CopyVerifiedSignedNamespaceAsync(restoredDb, storage, restoredObjects, stoppedCut, pin, login.Token, backupBudget));
                            string prefix = $"v8/delta-objects/{scope.DeploymentId:N}/{scope.VolumeId:N}/{scope.FileId:N}/{scope.KeyEpoch}/{stoppedSave:N}/";
                            Assert.Equal(prefix + "1", Assert.Single(await storage.ListAsync(prefix)));
                            Assert.Empty(await restoredObjects.ListAsync(prefix));
                            if (generation == 2)
                                Assert.Equal(sha, await ReadShaAsync(layout, ix => V8SequentialStagingService.ObjectKey(request, ix), restoredObjects));
                            else
                            {
                                var stable = Assert.IsType<V8DeltaCommitted>(await new V8DeltaCommittedStore(restoredDb, restoredObjects, pin).DescribeOwnAsync(priorLayout.Scope));
                                using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                                for (int q = 0; q < stable.Objects.Count; q++) hash.AppendData(PatternLarge(q, V8DeltaSavePreparation.PlainLength(priorLayout.PlaintextLength,q)));
                                Assert.Equal(hash.GetHashAndReset(), await ReadShaAsync(priorLayout, ix => stable.Objects[ix].Key, restoredObjects));
                            }
                            await using (var downgrade = Open(phase: restoredPhase))
                                await VerifyLegacyDowngradeDeniedAsync(downgrade, pg ? "20261226063444_V8DraftTerminalAbandonment" : "20261226063426_V8DraftTerminalAbandonment");
                            Assert.Empty(await restoredDb.Database.GetPendingMigrationsAsync());
                            var altered = await restoredDb.Set<V8DeltaChunkRecord>().SingleAsync(r => r.SaveId == stoppedSave && r.Ordinal == 1);
                            altered.CiphertextSha256 = new byte[32];
                            await restoredDb.SaveChangesAsync();
                            restoredDb.ChangeTracker.Clear();
                            await Assert.ThrowsAsync<InvalidDataException>(() => V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(restoredDb, restoredObjects, stoppedCut, pin, login.Token, backupBudget));
                            Console.WriteLine($"V8_ADMISSION_ABANDON_G{generation}_RESTORE_MISSING_BODY_REPLAY_TAMPER_DENIED");
                        }
                        if (overlay && priorLayout.Scope.ContentGeneration == 2)
                        {
                            var target = new V8PinnedReadScope(scope, 3);
                            async Task<V8DeltaIntent> CreateInterruptedDraft(Guid stoppedSave)
                            {
                                using var preparedDraft = await V8DeltaSavePreparation.PrepareAsync(priorLayout, priorSave, stoppedSave,
                                    request.Length, new[] { 1, 2 }, (ordinal, len, token) => ValueTask.FromResult(PatternLarge(ordinal, len)),
                                    group, pin, communication, enrollment.Salt, 1, login.Token, policy.MaxPlainLength);
                                var draftIntent = preparedDraft.Intent;
                                var draftPlan = V8DeltaSavePreparation.CreateDraftPlan(target, priorSave, stoppedSave,
                                    request.Length, request.Length, [1, 2], policy.MaxPlainLength);
                                await using var work = Open();
                                var service = new V8DeltaCommittedStore(work, storage, pin, policy);
                                await service.BeginDraftAsync(draftPlan, login.Token);
                                var first = draftIntent.Chunks[1];
                                using var body = new MemoryStream(preparedDraft.ChangedCiphertext[1], writable: false);
                                await service.StageDraftChunkAsync(target, stoppedSave, first, body, login.Token);
                                string prefix = $"v8/delta-objects/{scope.DeploymentId:N}/{scope.VolumeId:N}/{scope.FileId:N}/{scope.KeyEpoch}/{stoppedSave:N}/";
                                Assert.Equal(prefix + "1", Assert.Single(await storage.ListAsync(prefix)));
                                Assert.Equal(first.CiphertextSha256, Convert.ToHexString(SHA256.HashData(
                                    Assert.IsType<byte[]>(await storage.ReadAsync(prefix + "1", login.Token)))));
                                return draftIntent;
                            }
                            if (abandonDraft)
                            {
                                Guid standaloneSave = Guid.NewGuid();
                                var oldIntent = await CreateInterruptedDraft(standaloneSave);
                                await using (var pendingDraft = Open())
                                {
                                    var row = await pendingDraft.Set<V8DeltaDraftRecord>().AsNoTracking().SingleAsync();
                                    var inv = await V8OfflineDraftAbandonment.LoadAsync(pendingDraft, row, [], login.Token);
                                    Assert.Equal(2, inv.Chunks.Length);
                                    Assert.NotNull(inv.Chunks[0].CiphertextSha256);
                                    Assert.Null(inv.Chunks[1].CiphertextSha256);
                                    var draftHash = V8OfflineDraftAbandonment.Digest(inv);
                                    var emptyOverlayHash = V8OfflineOverlayAbandonment.InventoryDigest([]);
                                    await Assert.ThrowsAsync<InvalidDataException>(() => V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(
                                        pendingDraft, storage, cut, pin, login.Token, backupBudget));
                                    Assert.Equal(V8OfflineOverlayAbandonment.Result.Refused, await V8OfflineOverlayAbandonment.CertifyAsync(
                                        pendingDraft, storage, afterPair, secondCopy, cut, pin, target, priorSave, standaloneSave,
                                        emptyOverlayHash, true, login.Token, backupBudget));
                                    Assert.Equal(V8OfflineOverlayAbandonment.Result.Certified, await V8OfflineOverlayAbandonment.CertifyAsync(
                                        pendingDraft, storage, afterPair, secondCopy, cut, pin, target, priorSave, standaloneSave,
                                        emptyOverlayHash, true, login.Token, backupBudget, draftHash));
                                    Assert.Equal(V8OfflineOverlayAbandonment.Result.AlreadyCertified, await V8OfflineOverlayAbandonment.CertifyAsync(
                                        pendingDraft, storage, afterPair, secondCopy, cut, pin, target, priorSave, standaloneSave,
                                        emptyOverlayHash, true, login.Token, backupBudget, draftHash));
                                    var service = new V8DeltaCommittedStore(pendingDraft, storage, pin, policy);
                                    using var noRead = new MemoryStream(new byte[oldIntent.Chunks[1].CiphertextLength]);
                                    await Assert.ThrowsAsync<InvalidDataException>(() => service.StageDraftChunkAsync(target, standaloneSave, oldIntent.Chunks[1], noRead, login.Token));
                                    Assert.Equal(0, noRead.Position);
                                    await Assert.ThrowsAsync<InvalidDataException>(() => service.FinalizeDraftAsync(oldIntent, login.Token));
                                    var samePlan = V8DeltaSavePreparation.CreateDraftPlan(target, priorSave, standaloneSave,
                                        request.Length, request.Length, [1, 2], policy.MaxPlainLength);
                                    await Assert.ThrowsAsync<InvalidDataException>(() => service.BeginDraftAsync(samePlan, login.Token));
                                    Assert.Equal(report, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(pendingDraft, storage, cut, pin, login.Token, backupBudget));
                                }
                                await RestoreCopyAsync("draft_abandoned");
                                await using var draftPair = Open(phase: "draft_abandoned");
                                var draftObjects = new LocalStorageProvider(Path.Combine(root.FullName, "draft-abandoned"), enableImmutableCreate: true);
                                Assert.Equal(report, await V8PairedSnapshotVerifier.CopyVerifiedSignedNamespaceAsync(draftPair, storage, draftObjects, cut, pin, login.Token, backupBudget));
                                Assert.Equal(sha, await ReadShaAsync(layout, ix => V8SequentialStagingService.ObjectKey(request, ix), draftObjects));
                                Assert.Single(await draftPair.Set<V8DeltaDraftRecord>().AsNoTracking().ToArrayAsync());
                                Assert.Equal(2, await draftPair.Set<V8DeltaDraftChunkRecord>().CountAsync());
                                await using (var downgrade = Open(phase: "draft_abandoned"))
                                    await VerifyLegacyDowngradeDeniedAsync(downgrade, pg ? "20261226060755_V8OverlayTerminalAbandonment" : "20261226060736_V8OverlayTerminalAbandonment");
                                Assert.Empty(await draftPair.Database.GetPendingMigrationsAsync());
                                Console.WriteLine("V8_DRAFT_ABANDON_STANDALONE_G2_RESTORE_BOUND_AND_UNBOUND_RETAINED");
                            }
                            if (abandonOverlay)
                            {
                                Guid abandonedSave = Guid.NewGuid();
                                var declarations = new List<V8DeltaOverlayDeclaration>();
                                byte[] abandonedPlain = new byte[V8DeltaOverlayPage.PlainBytes];
                                for (int a = 0; a < 2; a++)
                                {
                                    var coordinate = new V8DeltaOverlayCoordinate(target, priorSave, abandonedSave, Guid.NewGuid(), a + 1);
                                    byte[] body = V8DeltaOverlayPage.Seal(coordinate, abandonedPlain, pageKey);
                                    var declaration = new V8DeltaOverlayDeclaration(coordinate, Convert.ToHexString(SHA256.HashData(body)));
                                    declarations.Add(declaration);
                                    await using var interrupted = Open();
                                    using var input = new MemoryStream(a == 0 ? body : Array.Empty<byte>(), writable: false);
                                    var service = new V8DeltaCommittedStore(interrupted, storage, pin, policy);
                                    if (a == 0) await service.StageOverlayPageAsync(declaration, input, login.Token);
                                    else await Assert.ThrowsAsync<EndOfStreamException>(() => service.StageOverlayPageAsync(declaration, input, login.Token));
                                    CryptographicOperations.ZeroMemory(body);
                                }
                                V8DeltaIntent? abandonedDraftIntent = abandonDraft ? await CreateInterruptedDraft(abandonedSave) : null;
                                await using (var interrupted = Open())
                                {
                                    var rows = await interrupted.Set<V8DeltaOverlayPageRecord>().AsNoTracking().ToArrayAsync();
                                    Assert.Equal(2, rows.Length);
                                    Assert.Equal(1, (await storage.ListAsync("v8/delta-overlay/")).Count);
                                    string digest = V8OfflineOverlayAbandonment.InventoryDigest(rows);
                                    await Assert.ThrowsAsync<InvalidDataException>(() => V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(
                                        interrupted, storage, cut, pin, login.Token, backupBudget));
                                    string? draftDigest = null;
                                    if (abandonDraft)
                                    {
                                        var draft = await interrupted.Set<V8DeltaDraftRecord>().AsNoTracking().SingleAsync(d => d.SaveId == abandonedSave);
                                        var inv = await V8OfflineDraftAbandonment.LoadAsync(interrupted, draft, rows, login.Token);
                                        draftDigest = V8OfflineDraftAbandonment.Digest(inv);
                                        Assert.Equal(V8OfflineOverlayAbandonment.Result.Refused, await V8OfflineOverlayAbandonment.CertifyAsync(
                                            interrupted, storage, afterPair, secondCopy, cut, pin, target, priorSave, abandonedSave,
                                            digest, true, login.Token, backupBudget));
                                        Assert.Equal(V8OfflineOverlayAbandonment.Result.Refused, await V8OfflineOverlayAbandonment.CertifyAsync(
                                            interrupted, storage, afterPair, secondCopy, cut, pin, target, priorSave, abandonedSave,
                                            digest, true, login.Token, backupBudget, new string('0', 64)));
                                    }
                                    Task<V8OfflineOverlayAbandonment.Result> Certify(bool stopped, string exact, AppDbContext prior)
                                        => V8OfflineOverlayAbandonment.CertifyAsync(interrupted, storage, prior, secondCopy, cut,
                                            pin, target, priorSave, abandonedSave, exact, stopped, login.Token, backupBudget, draftDigest);
                                    Assert.Equal(V8OfflineOverlayAbandonment.Result.Refused, await Certify(false, digest, afterPair));
                                    Assert.Equal(V8OfflineOverlayAbandonment.Result.Refused, await Certify(true, digest, interrupted));
                                    Assert.Equal(V8OfflineOverlayAbandonment.Result.Refused, await Certify(true, new string('0', 64), afterPair));
                                    Assert.Equal(V8OfflineOverlayAbandonment.Result.Certified, await Certify(true, digest, afterPair));
                                    Assert.Equal(V8OfflineOverlayAbandonment.Result.AlreadyCertified, await Certify(true, digest, afterPair));
                                    var retained = await interrupted.Set<V8DeltaOverlayPageRecord>().AsNoTracking().ToArrayAsync();
                                    Assert.Equal(2, retained.Length);
                                    Assert.All(retained, r => { Assert.False(r.Completed); Assert.Equal(2L, r.AbandonedCatalogRevision); });
                                    var service = new V8DeltaCommittedStore(interrupted, storage, pin, policy);
                                    await Assert.ThrowsAsync<InvalidDataException>(() => service.ReadOverlayPageAsync(declarations[0], login.Token));
                                    using var noRead = new MemoryStream(new byte[V8DeltaOverlayPage.CiphertextBytes]);
                                    await Assert.ThrowsAsync<InvalidDataException>(() => service.StageOverlayPageAsync(declarations[0], noRead, login.Token));
                                    await Assert.ThrowsAsync<InvalidDataException>(() => service.StageOverlayPageAsync(declarations[0] with {
                                        Coordinate = declarations[0].Coordinate with { CandidateId = Guid.NewGuid() } }, noRead, login.Token));
                                    Assert.Equal(0, noRead.Position);
                                    if (abandonedDraftIntent is not null)
                                    {
                                        using var unconsumed = new MemoryStream(new byte[abandonedDraftIntent.Chunks[1].CiphertextLength]);
                                        await Assert.ThrowsAsync<InvalidDataException>(() => service.StageDraftChunkAsync(
                                            target, abandonedSave, abandonedDraftIntent.Chunks[1], unconsumed, login.Token));
                                        Assert.Equal(0, unconsumed.Position);
                                        await Assert.ThrowsAsync<InvalidDataException>(() => service.FinalizeDraftAsync(abandonedDraftIntent, login.Token));
                                        Assert.Equal(2, await interrupted.Set<V8DeltaDraftRecord>().CountAsync(d => d.AbandonedCatalogRevision == 2));
                                    }
                                    var oldSave = V8DeltaSavePreparation.CreateDraftPlan(target, priorSave, abandonedSave,
                                        request.Length, request.Length, [1], policy.MaxPlainLength);
                                    await Assert.ThrowsAsync<InvalidDataException>(() => service.BeginDraftAsync(oldSave, login.Token));
                                    Assert.Equal(report, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(interrupted, storage, cut, pin, login.Token, backupBudget));
                                    if (abandonDraft)
                                    {
                                        var lowPolicy = new V8DeltaWriteLimits(policy.MaxPlainLength, 200, 9);
                                        var fresh = V8DeltaSavePreparation.CreateDraftPlan(target, priorSave, Guid.NewGuid(),
                                            request.Length, request.Length, [1], policy.MaxPlainLength);
                                        Assert.Contains("manifest row budget", (await Assert.ThrowsAsync<InvalidDataException>(
                                            () => new V8DeltaCommittedStore(interrupted, storage, pin, lowPolicy).BeginDraftAsync(fresh, login.Token))).Message);
                                    }
                                }
                                // Fresh independently restored DB and only canonical ciphertext,
                                // still the exact old G2. The retained orphan never enters the pair.
                                await RestoreCopyAsync("overlay_abandoned");
                                await using var abandonedDb = Open(phase: "overlay_abandoned");
                                var abandonedObjects = new LocalStorageProvider(Path.Combine(root.FullName, "overlay-abandoned-restore"), enableImmutableCreate: true);
                                Assert.Equal(report, await V8PairedSnapshotVerifier.CopyVerifiedSignedNamespaceAsync(abandonedDb, storage, abandonedObjects, cut, pin, login.Token, backupBudget));
                                Assert.Equal(report, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(abandonedDb, abandonedObjects, cut, pin, login.Token, backupBudget));
                                Assert.Equal(sha, await ReadShaAsync(layout, ix => V8SequentialStagingService.ObjectKey(request, ix), abandonedObjects));
                                Assert.Empty(await abandonedObjects.ListAsync("v8/delta-overlay/"));
                                Assert.Equal(2, await abandonedDb.Set<V8DeltaOverlayPageRecord>().CountAsync());
                                // Independently tamper one restored row; ordinary verifier must fail closed.
                                if (abandonDraft)
                                {
                                    var alteredDraft = await abandonedDb.Set<V8DeltaDraftChunkRecord>().FirstAsync(d => d.SaveId == abandonedSave && d.Ordinal == 2);
                                    alteredDraft.CiphertextSha256 = new byte[32];
                                }
                                else
                                {
                                    var altered = await abandonedDb.Set<V8DeltaOverlayPageRecord>().FirstAsync();
                                    altered.CiphertextSha256 = new byte[32];
                                }
                                await abandonedDb.SaveChangesAsync();
                                abandonedDb.ChangeTracker.Clear();
                                await Assert.ThrowsAsync<InvalidDataException>(() => V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(
                                    abandonedDb, abandonedObjects, cut, pin, login.Token, backupBudget));
                                Console.WriteLine(abandonDraft ? "V8_DRAFT_ABANDON_COMBINED_G2_RESTORE_OVERLAY_AND_DRAFT_REPLAY_TAMPER_DENIED" :
                                    "V8_OVERLAY_ABANDONMENT_G2_RESTORED_PRESENT_AND_BOUND_ABSENT_RETAINED_REPLAY_TAMPER_DENIED");
                            }
                            for (int i = 0; i < 7; i++)
                            {
                                int ordinal = i == 6 ? 10 : 10 + i;
                                byte[] page = new byte[V8DeltaOverlayPage.PlainBytes];
                                Array.Fill(page, (byte)(0xA0 + ordinal));
                                if (i == 6) new byte[] { 0x39, 0x51, 0x73, 0x95 }.CopyTo(page, 123);
                                var coordinate = new V8DeltaOverlayCoordinate(target, priorSave, save, Guid.NewGuid(), ordinal);
                                byte[] body = V8DeltaOverlayPage.Seal(coordinate, page, pageKey);
                                var d = new V8DeltaOverlayDeclaration(coordinate, Convert.ToHexString(SHA256.HashData(body)));
                                try
                                {
                                    if (i == 0)
                                    {
                                        await using var denied = Open();
                                        using var noRead = new MemoryStream(body, writable: false);
                                        await Assert.ThrowsAsync<InvalidDataException>(() => new V8DeltaCommittedStore(denied, storage, pin)
                                            .StageOverlayPageAsync(d, noRead, login.Token));
                                        Assert.Equal(0, noRead.Position);
                                        Assert.Equal(abandonOverlay ? 2 : 0, await denied.Set<V8DeltaOverlayPageRecord>().CountAsync());
                                    }
                                    await using (var candidate = Open())
                                    {
                                        using var input = new MemoryStream(body, writable: false);
                                        await new V8DeltaCommittedStore(candidate, storage, pin, policy).StageOverlayPageAsync(d, input, login.Token);
                                    }
                                    await using (var retry = Open())
                                    {
                                        var same = new V8DeltaCommittedStore(retry, storage, pin);
                                        using var input = new MemoryStream(body, writable: false);
                                        await same.StageOverlayPageAsync(d, input, login.Token);
                                        byte[] observed = await same.ReadOverlayPageAsync(d, login.Token);
                                        Assert.Equal(page, V8DeltaOverlayPage.Open(d, observed, pageKey));
                                        Assert.ThrowsAny<CryptographicException>(() => V8DeltaOverlayPage.Open(d with {
                                            Coordinate = coordinate with { Ordinal = ordinal + 1 } }, observed, pageKey));
                                        var different = body.ToArray(); different[^1] ^= 1;
                                        using var conflict = new MemoryStream(different, writable: false);
                                        var bad = d with { CiphertextSha256 = Convert.ToHexString(SHA256.HashData(different)) };
                                        await Assert.ThrowsAsync<InvalidDataException>(() => same.StageOverlayPageAsync(bad, conflict, login.Token));
                                        Assert.Equal(0, conflict.Position);
                                        Assert.Equal(i + 1 + (abandonOverlay ? 2 : 0), await retry.Set<V8DeltaOverlayPageRecord>().CountAsync());
                                    }
                                    staged[ordinal] = d;
                                }
                                finally { CryptographicOperations.ZeroMemory(page); CryptographicOperations.ZeroMemory(body); }
                            }
                            await using var pending = Open();
                            Assert.Equal(2L, (await pending.V8VolumeAuthorities.AsNoTracking().SingleAsync()).CatalogRevision);
                            Assert.Equal(abandonAdmission ? 1 : 0, await pending.Set<V8DeltaAdmissionRecord>().CountAsync());
                            var extraPage = staged[10] with { Coordinate = staged[10].Coordinate with { CandidateId = Guid.NewGuid() } };
                            using var unread = new MemoryStream(new byte[V8DeltaOverlayPage.CiphertextBytes]);
                            Assert.Contains("candidate quota", (await Assert.ThrowsAsync<InvalidDataException>(() =>
                                new V8DeltaCommittedStore(pending, storage, pin, abandonAdmission ? new V8DeltaWriteLimits(policy.MaxPlainLength, policy.RetainedManifestRows, 7) : policy).StageOverlayPageAsync(extraPage, unread, login.Token))).Message);
                            Assert.Equal(0, unread.Position);
                            await Assert.ThrowsAsync<InvalidDataException>(() => V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(pending, storage,
                                new(scope.DeploymentId, scope.VolumeId, 1, 2), pin, login.Token, backupBudget));
                            Console.WriteLine("V8_DELTA_OVERLAY_DURABLE_EXACT_RETRY_CHANGED_DENIED_AAD_DENIED_QUOTA_DENIED_PENDING_PAIR_DENIED");
                        }
                        if (expandedChanged)
                        {
                            var target = new V8PinnedReadScope(scope, priorLayout.Scope.ContentGeneration + 1);
                            var expandedPlan = V8DeltaSavePreparation.CreateDraftPlan(target, priorSave, save,
                                priorLayout.PlaintextLength, step.Length, step.Changed, policy.MaxPlainLength, policy.MaxChangedChunks);
                            if (target.ContentGeneration == 3)
                            {
                                Assert.Equal(23, expandedPlan.ChangedOrdinals.Count);
                                Assert.Throws<InvalidDataException>(() => V8DeltaSavePreparation.CreateDraftPlan(target, priorSave, save,
                                    priorLayout.PlaintextLength, step.Length, step.Changed, policy.MaxPlainLength));
                                await using var denied = Open();
                                var defaultCount = new V8DeltaWriteLimits(policy.MaxPlainLength, policy.RetainedManifestRows);
                                Assert.Contains("changed-ordinal capacity", (await Assert.ThrowsAsync<InvalidDataException>(() =>
                                    new V8DeltaCommittedStore(denied, storage, pin, defaultCount).BeginDraftAsync(expandedPlan, login.Token))).Message);
                                Assert.Empty(await denied.Set<V8DeltaDraftRecord>().ToArrayAsync());
                                Assert.Empty(await storage.ListAsync("v8/delta-objects/"));
                                Console.WriteLine("V8_DELTA_EXPANDED_DEFAULT_23_DENIED_BEFORE_STAGING");
                            }
                            int acknowledged = 0;
                            var streamed = await V8DeltaSavePreparation.PrepareStreamingAsync(priorLayout, priorSave, save,
                                step.Length, step.Changed, (ordinal, len, token) => ValueTask.FromResult(PatternLarge(ordinal, len)),
                                async (chunk, bytes, token) =>
                                {
                                    await using var stage = Open();
                                    byte[] copy = bytes.ToArray();
                                    try
                                    {
                                        using var body = new MemoryStream(copy, writable: false);
                                        var store = new V8DeltaCommittedStore(stage, storage, pin); // exact retry under lower policy
                                        await store.StageDraftChunkAsync(target, save, chunk, body, token);
                                        body.Position = 0;
                                        await store.StageDraftChunkAsync(target, save, chunk, body, token);
                                        acknowledged++;
                                    }
                                    finally { CryptographicOperations.ZeroMemory(copy); }
                                }, group, pin, communication, enrollment.Salt, 1, login.Token,
                                async (reservation, token) =>
                                {
                                    await using var work = Open();
                                    Assert.Equal(expandedPlan.ReservedCiphertextBytes, reservation.ReservedCiphertextBytes);
                                    await new V8DeltaCommittedStore(work, storage, pin, policy).BeginDraftAsync(reservation, token);
                                    await new V8DeltaCommittedStore(work, storage, pin).BeginDraftAsync(reservation, token);
                                }, policy.MaxPlainLength, policy.MaxChangedChunks);
                            Assert.Equal(step.Changed.Length, acknowledged);
                            await using (var work = Open())
                            {
                                Assert.Equal(target.ContentGeneration - 1, (await work.V8VolumeAuthorities.AsNoTracking().SingleAsync()).CatalogRevision);
                                var service = new V8DeltaCommittedStore(work, storage, pin);
                                var expandedHeader = V8DeltaDraftFinalHeader.FromIntent(streamed, bindDigest: true);
                                Assert.Equal(target, await service.FinalizeCompactDraftAsync(expandedHeader, login.Token));
                                Assert.Equal(target, await service.FinalizeCompactDraftAsync(expandedHeader, login.Token));
                            }
                            priorLayout = V8ReadManifestCommitment.OpenVerifiedLayout(streamed.Target, streamed.EncryptedMetadata,
                                streamed.Dek, group, streamed.Chunks.Select(c => new V8PinnedChunkMetadata(c.Ordinal, c.Revision, c.CiphertextSha256)).ToArray());
                            priorSave = save;
                            continue;
                        }
                        using var prepared = await V8DeltaSavePreparation.PrepareAsync(priorLayout, priorSave, save,
                            step.Length, step.Changed, async (ordinal, len, token) =>
                            {
                                if (staged.TryGetValue(ordinal, out var d))
                                {
                                    await using var reader = Open();
                                    byte[] body = await new V8DeltaCommittedStore(reader, storage, pin).ReadOverlayPageAsync(d, token);
                                    try { return V8DeltaOverlayPage.Open(d, body, pageKey); }
                                    finally { CryptographicOperations.ZeroMemory(body); }
                                }
                                return PatternLarge(ordinal, len);
                            },
                            group, pin, communication, enrollment.Salt, 1, login.Token, policy.MaxPlainLength);
                        var intent = prepared.Intent;
                        var plan = V8DeltaSavePreparation.CreateDraftPlan(intent.Target, priorSave, save,
                            priorLayout.PlaintextLength, intent.Length, step.Changed, policy.MaxPlainLength);
                        await using (var work = Open())
                        {
                            var oldPolicy = new V8DeltaCommittedStore(work, storage, pin);
                            Assert.Contains("logical capacity", (await Assert.ThrowsAsync<InvalidDataException>(() => oldPolicy.BeginDraftAsync(plan, login.Token))).Message);
                            Assert.Equal(abandonDraft ? 2 : 0, await work.Set<V8DeltaDraftRecord>().CountAsync());
                        Assert.Empty(await work.Set<V8DeltaDraftRecord>().Where(d => d.AbandonedCatalogRevision == null).ToArrayAsync());
                            await new V8DeltaCommittedStore(work, storage, pin, policy).BeginDraftAsync(plan, login.Token);
                        }
                        foreach (var chunk in intent.Chunks.Where(c => c.Changed))
                        {
                            await using var stage = Open();
                            using var body = new MemoryStream(prepared.ChangedCiphertext[chunk.Ordinal], writable: false);
                            // Exact pre-charged reservation resumes even with default policy.
                            await new V8DeltaCommittedStore(stage, storage, pin).StageDraftChunkAsync(intent.Target, save, chunk, body, login.Token);
                        }
                        var header = V8DeltaDraftFinalHeader.FromIntent(intent, bindDigest: true);
                        Assert.Equal(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(intent)), header.IntentSha256);
                        await using (var work = Open())
                        {
                            var service = new V8DeltaCommittedStore(work, storage, pin);
                            await Assert.ThrowsAsync<InvalidDataException>(() => service.FinalizeCompactDraftAsync(header with { IntentSha256 = null }, login.Token));
                            var different = header.IntentSha256!.ToArray(); different[0] ^= 1;
                            await Assert.ThrowsAsync<InvalidDataException>(() => service.FinalizeCompactDraftAsync(header with { IntentSha256 = different }, login.Token));
                            Assert.Equal(abandonDraft ? 3 : 1, await work.Set<V8DeltaDraftRecord>().CountAsync());
                            Assert.NotNull(await work.Set<V8DeltaDraftRecord>().SingleOrDefaultAsync(d => d.AbandonedCatalogRevision == null));
                            Assert.Equal(intent.Target, await service.FinalizeCompactDraftAsync(header, login.Token));
                            Assert.Equal(intent.Target, await service.FinalizeCompactDraftAsync(header, login.Token));
                            await Assert.ThrowsAsync<InvalidDataException>(() => service.FinalizeCompactDraftAsync(header with { IntentSha256 = different }, login.Token));
                        }
                        priorLayout = V8ReadManifestCommitment.OpenVerifiedLayout(intent.Target, intent.EncryptedMetadata,
                            intent.Dek, group, intent.Chunks.Select(c => new V8PinnedChunkMetadata(c.Ordinal, c.Revision, c.CiphertextSha256)).ToArray());
                        priorSave = save;
                        }
                        finally { CryptographicOperations.ZeroMemory(pageKey); }
                    }
                    var endScope = priorLayout.Scope;
                    await using (var work = Open())
                    {
                        var rows = await work.Set<V8DeltaChunkRecord>().ToArrayAsync();
                        Assert.Equal(abandonAdmission ? 386 : 193, rows.Length);
                        Assert.Equal(expandedChanged ? 25 : overlay ? (abandonAdmission ? 15 : 11) : 5, rows.Count(c => c.OriginKind == 2));
                        var extra = V8DeltaSavePreparation.CreateDraftPlan(new(scope, 5), priorSave, Guid.NewGuid(),
                            end, end, [0], policy.MaxPlainLength);
                        var service = new V8DeltaCommittedStore(work, storage, pin, policy);
                        if (expandedChanged)
                        {
                            long retained = await work.Set<V8DeltaAdmissionRecord>().SumAsync(a => a.ReservedCiphertextBytes);
                            var limited = new V8DeltaWriteLimits(policy.MaxPlainLength, 400, maxChangedChunks: 24,
                                retainedChangedBytes: retained);
                            Assert.Contains("byte budget", (await Assert.ThrowsAsync<InvalidDataException>(() =>
                                new V8DeltaCommittedStore(work, storage, pin, limited).BeginDraftAsync(extra, login.Token))).Message);
                            Assert.Equal(retained, await work.Set<V8DeltaAdmissionRecord>().SumAsync(a => a.ReservedCiphertextBytes));
                        }
                        Assert.Contains("manifest row budget", (await Assert.ThrowsAsync<InvalidDataException>(() => service.BeginDraftAsync(extra, login.Token))).Message);
                        Assert.Equal(abandonDraft ? 2 : 0, await work.Set<V8DeltaDraftRecord>().CountAsync());
                        Assert.Empty(await work.Set<V8DeltaDraftRecord>().Where(d => d.AbandonedCatalogRevision == null).ToArrayAsync());
                    }
                    await RestoreCopyAsync("delta_large");
                    await using var largePair = Open(phase: "delta_large");
                    var largeObjects = new LocalStorageProvider(Path.Combine(root.FullName, "delta-large-restore"), enableImmutableCreate: true);
                    var endCut = new V8ExpectedSnapshot(scope.DeploymentId, scope.VolumeId, 1, 4);
                    var copied = await V8PairedSnapshotVerifier.CopyVerifiedSignedNamespaceAsync(largePair, storage, largeObjects,
                        endCut, pin, login.Token, backupBudget);
                    Assert.Equal(97, copied.Objects);
                    Assert.Equal(copied, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(largePair, largeObjects, endCut, pin, login.Token, backupBudget));
                    var result = Assert.IsType<V8DeltaCommitted>(await new V8DeltaCommittedStore(largePair, largeObjects, pin).DescribeOwnAsync(endScope));
                    using var expectedHash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                    for (int ordinal = 0; ordinal < V8DeltaSavePreparation.ChunkCount(end); ordinal++)
                        expectedHash.AppendData(PatternLarge(ordinal, V8DeltaSavePreparation.PlainLength(end, ordinal)));
                    var restoredMetadata = V8ConferredFileVerification.VerifyMetadata(endScope, pin, enrollment.Card,
                        result.Intent.OwnerProof, result.Intent.EncryptedMetadata);
                    Assert.NotNull(restoredMetadata);
                    var restoredLayout = V8ReadManifestCommitment.OpenVerifiedLayout(endScope, restoredMetadata,
                        result.Intent.Dek, group, result.Intent.Chunks.Select(c => new V8PinnedChunkMetadata(c.Ordinal, c.Revision, c.CiphertextSha256)).ToArray());
                    var finalSha = await ReadShaAsync(restoredLayout, ix => result.Objects[ix].Key, largeObjects);
                    Assert.Equal(expectedHash.GetHashAndReset(), finalSha);
                    Assert.Equal(sha, await ReadShaAsync(layout, ix => V8SequentialStagingService.ObjectKey(request, ix), afterObjects));
                    await using (var downgrade = Open(phase: "delta_large"))
                        await VerifyLegacyDowngradeDeniedAsync(downgrade, pg ? "20261226040611_V8SequentialExtendedGeometry" : "20261226040554_V8SequentialExtendedGeometry");
                    Assert.Empty(await largePair.Database.GetPendingMigrationsAsync());
                    Assert.Equal(abandonAdmission ? 386 : 193, await largePair.Set<V8DeltaChunkRecord>().CountAsync());
                    if (overlay)
                    {
                        var candidates = await largePair.Set<V8DeltaOverlayPageRecord>().ToArrayAsync();
                        Assert.Equal(abandonOverlay ? 9 : abandonAdmission ? 8 : 7, candidates.Length);
                        Assert.Equal(7, candidates.Count(c => c.Completed));
                        Assert.Equal(abandonOverlay ? 2 : 0, candidates.Count(c => c.AbandonedCatalogRevision == 2));
                        Assert.Equal(abandonOverlay || abandonAdmission ? 8 : 7, (await storage.ListAsync("v8/delta-overlay/")).Count);
                        Assert.Empty(await largeObjects.ListAsync("v8/delta-overlay/"));
                        if (abandonAdmission)
                        {
                            Assert.Equal(2, await largePair.Set<V8DeltaAdmissionRecord>().CountAsync(a => !a.Committed && a.AbandonedCatalogRevision != null));
                            Assert.Equal(2, await largePair.Set<V8DeltaAdmissionRecord>().CountAsync(a => a.Committed));
                            Assert.Single(candidates.Where(a => a.AbandonedCatalogRevision == 3));
                            var committed = await largePair.Set<V8DeltaAdmissionRecord>().AsNoTracking().SingleAsync(a => a.SaveId == priorSave);
                            var finalInventory = await V8OfflineAdmissionAbandonment.LoadAsync(largePair, committed, [], login.Token);
                            await using (var sourceDb = Open())
                                Assert.Equal(V8OfflineOverlayAbandonment.Result.Refused, await V8OfflineOverlayAbandonment.CertifyAsync(
                                    sourceDb, storage, largePair, largeObjects, endCut, pin, endScope,
                                    committed.BaselineSaveId, committed.SaveId, V8OfflineOverlayAbandonment.InventoryDigest([]), true,
                                    login.Token, backupBudget, exactAdmissionInventorySha256: V8OfflineAdmissionAbandonment.Digest(finalInventory)));
                            foreach (var a in await largePair.Set<V8DeltaAdmissionRecord>().AsNoTracking().Where(a => !a.Committed).ToArrayAsync())
                            {
                                string prefix = $"v8/delta-objects/{scope.DeploymentId:N}/{scope.VolumeId:N}/{scope.FileId:N}/{scope.KeyEpoch}/{a.SaveId:N}/";
                                Assert.Equal(prefix + "1", Assert.Single(await storage.ListAsync(prefix)));
                                Assert.Empty(await largeObjects.ListAsync(prefix));
                                var bound = await largePair.Set<V8DeltaChunkRecord>().SingleAsync(c => c.SaveId == a.SaveId && c.Ordinal == 1);
                                Assert.Equal(bound.CiphertextSha256, SHA256.HashData(Assert.IsType<byte[]>(await storage.ReadAsync(prefix + "1", login.Token))));
                            }
                            Console.WriteLine($"V8_ADMISSION_ABANDON_{(seaweed ? "PG_SEAWEED" : "SQLITE")}_SUCCESSOR_RESTORED_FULL_SHA {Convert.ToHexString(finalSha)} BYTES={end} TERMINAL=2 COMMITTED=2 ROWS=386 NO_CREDIT");
                        }
                        else if (abandonDraft)
                        {
                            Assert.Equal(2, await largePair.Set<V8DeltaDraftRecord>().CountAsync(d => d.AbandonedCatalogRevision == 2));
                            Assert.Equal(4, await largePair.Set<V8DeltaDraftChunkRecord>().CountAsync());
                            Assert.Equal(2, await largePair.Set<V8DeltaDraftChunkRecord>().CountAsync(c => c.CiphertextSha256 != null));
                            foreach (var d in await largePair.Set<V8DeltaDraftRecord>().AsNoTracking().ToArrayAsync())
                            {
                                string prefix = $"v8/delta-objects/{scope.DeploymentId:N}/{scope.VolumeId:N}/{scope.FileId:N}/{scope.KeyEpoch}/{d.SaveId:N}/";
                                Assert.Equal(prefix + "1", Assert.Single(await storage.ListAsync(prefix)));
                                Assert.Empty(await largeObjects.ListAsync(prefix));
                                var bound = await largePair.Set<V8DeltaDraftChunkRecord>().SingleAsync(c => c.SaveId == d.SaveId && c.Ordinal == 1);
                                Assert.Equal(bound.CiphertextSha256, SHA256.HashData(Assert.IsType<byte[]>(await storage.ReadAsync(prefix + "1", login.Token))));
                            }
                            Console.WriteLine($"V8_DRAFT_ABANDON_{(seaweed ? "PG_SEAWEED" : "SQLITE")}_SUCCESSOR_RESTORED_FULL_SHA {Convert.ToHexString(finalSha)} BYTES={end} DRAFTS=2 CHUNKS=4 OVERLAYS=2 NO_CREDIT");
                        }
                        else if (abandonOverlay)
                            Console.WriteLine($"V8_OVERLAY_ABANDONMENT_{(seaweed ? "PG_SEAWEED" : "SQLITE")}_SUCCESSOR_RESTORED_FULL_SHA {Convert.ToHexString(finalSha)} BYTES={end} TERMINAL=2 COMPLETED=7 NO_CREDIT");
                        else Console.WriteLine($"V8_DELTA_OVERLAY_{(seaweed ? "PG_SEAWEED" : "SQLITE")}_RESTORED_FULL_SHA {Convert.ToHexString(finalSha)} BYTES={end} CANDIDATES=7 CHANGED=11 NO_CREDIT DOWNGRADE_DENIED");
                    }
                    else if (expandedChanged) Console.WriteLine($"V8_DELTA_EXPANDED_{(seaweed ? "PG_SEAWEED" : "SQLITE")}_RESTORED_FULL_SHA {Convert.ToHexString(finalSha)} BYTES={end} ROWS=193 CHANGED=25 DEFAULT_AND_BYTE_ROW_QUOTA_DENIED NO_CREDIT");
                    else Console.WriteLine($"V8_DELTA_LARGE_{(seaweed ? "PG_SEAWEED" : "SQLITE")}_RESTORED_FULL_SHA {Convert.ToHexString(finalSha)} BYTES={end} ROWS=193 CHANGED=5 DEFAULT_AND_ROW_QUOTA_DENIED DIGEST_MISMATCH_DENIED DOWNGRADE_DENIED");
                }
                return;
            }
            if (resizeHistory)
            {
                // The G2 sequential baseline is deterministic and independently
                // readable. Preserve its prefix through a shrink, a zero-filled
                // regrow across chunk boundaries and a subsequent append.
                int chunkBytes = V8DeltaSavePreparation.ChunkBytes;
                byte[] resizeG2 = new byte[checked((int)request.Length)];
                using (var oracle = new GeneratedBytes(request.Length)) oracle.ReadExactly(resizeG2);
                Assert.Equal(sha, SHA256.HashData(resizeG2));
                byte[] resizeG3 = resizeG2[..(chunkBytes + 17)];
                byte[] resizeG4 = new byte[3 * chunkBytes + 37];
                resizeG3.CopyTo(resizeG4, 0);
                byte[] resizeG5 = new byte[resizeG4.Length + chunkBytes + 123];
                resizeG4.CopyTo(resizeG5, 0);
                for (int j = resizeG4.Length; j < resizeG5.Length; j++)
                    resizeG5[j] = (byte)(j * 29 + 17);
                byte[][] resizeExpected = [resizeG3, resizeG4, resizeG5];
                int[][] resizeOrdinals = [[1], [1, 2, 3], [3, 4]];
                var resizePolicy = new V8DeltaWriteLimits(V8DeltaSavePreparation.MaxLength, V8DeltaSavePreparation.DefaultRetainedManifestRows);
                var resizeLayout = layout;
                Guid resizePrior = request.SaveId;
                var resizeIds = new List<Guid>();
                var resizeCharges = new List<long>();
                var resizeRefs = new List<V8DeltaObject[]>();
                byte[] resizeSignerBase = Argon2idKdf.Derive(communication, enrollment.Salt, timeCost: 4, memoryKiB: 65536, parallelism: 4, length: 32);
                try
                {
                    using var resizeSigner = V8CommunicationIdentity.CreateScopedSignerFromArgonBase(resizeSignerBase, enrollment.Salt, 1, scope.DeploymentId, pin);
                    for (int phase = 0; phase < resizeExpected.Length; phase++)
                    {
                        int generation = phase + 3;
                        byte[] targetBytes = resizeExpected[phase];
                        int[] ordinals = resizeOrdinals[phase];
                        Guid resizeId = Guid.NewGuid();
                        var resizePlan = V8DeltaSavePreparation.CreateDraftPlan(new(scope, generation), resizePrior, resizeId,
                            resizeLayout.PlaintextLength, targetBytes.Length, ordinals);
                        var resizeIntent = await V8DeltaSavePreparation.PrepareStreamingAsync(resizeLayout, resizePrior, resizeId,
                            targetBytes.Length, ordinals, (ordinal, length, _) =>
                                ValueTask.FromResult(targetBytes.AsSpan(checked(ordinal * chunkBytes), length).ToArray()),
                            async (decl, body, ct) =>
                            {
                                await using var resizeStage = Open();
                                using var cipherBody = new MemoryStream(body.ToArray(), writable: false);
                                await new V8DeltaCommittedStore(resizeStage, storage, pin, resizePolicy)
                                    .StageDraftChunkAsync(resizePlan.Target, resizeId, decl, cipherBody, ct);
                            }, group, pin, communication, enrollment.Salt, 1, login.Token, async (actualPlan, ct) =>
                            {
                                Assert.Equal(resizePlan.Target, actualPlan.Target);
                                Assert.Equal(resizePlan.ReservedCiphertextBytes, actualPlan.ReservedCiphertextBytes);
                                await using var resizeBegin = Open();
                                await new V8DeltaCommittedStore(resizeBegin, storage, pin, resizePolicy).BeginDraftAsync(actualPlan, ct);
                            }, signer: resizeSigner);
                        await using (var resizeFinish = Open())
                        {
                            var resizeWriter = new V8DeltaCommittedStore(resizeFinish, storage, pin, resizePolicy);
                            Assert.Equal(resizePlan.Target, await resizeWriter.FinalizeCompactDraftAsync(V8DeltaDraftFinalHeader.FromIntent(resizeIntent), login.Token));
                            Assert.Equal(resizePlan.Target, await resizeWriter.FinalizeCompactDraftAsync(V8DeltaDraftFinalHeader.FromIntent(resizeIntent), login.Token));
                        }
                        await using (var resizeRead = Open())
                        {
                            var resizeActual = Assert.IsType<V8DeltaCommitted>(await new V8DeltaCommittedStore(resizeRead, storage, pin)
                                .DescribeOwnAsync(resizePlan.Target, login.Token));
                            Assert.Equal(resizePlan.Target, resizeActual.Intent.Target);
                            Assert.Equal(resizeId, resizeActual.Intent.SaveId);
                            Assert.Equal(ordinals, resizeActual.Intent.Chunks.Where(c => c.Changed).Select(c => c.Ordinal).ToArray());
                            Assert.Equal(V8DeltaSavePreparation.ChunkCount(targetBytes.Length), resizeActual.Objects.Count);
                            foreach (var item in resizeActual.Objects)
                            {
                                if (ordinals.Contains(item.Ordinal))
                                {
                                    Assert.Equal(resizeId, item.OriginSaveId);
                                    Assert.Equal(2, item.OriginKind);
                                    Assert.Equal(V8DeltaSavePreparation.RevisionForChange(generation, item.Ordinal < resizeLayout.Chunks.Count), item.Revision);
                                }
                                else if (phase == 0)
                                {
                                    Assert.Equal(V8SequentialStagingService.ObjectKey(request, item.Ordinal), item.Key);
                                    Assert.Equal(request.SaveId, item.OriginSaveId);
                                    Assert.Equal(1, item.OriginKind);
                                    Assert.Equal(0, item.Revision);
                                    Assert.Equal(resizeLayout.Chunks[item.Ordinal].CiphertextSha256, item.Sha256);
                                }
                                else
                                {
                                    // The exact physical reference remains unchanged; a
                                    // previously newly-written delta is now retained (kind 3).
                                    var previousRef = resizeRefs[^1][item.Ordinal];
                                    Assert.Equal(previousRef with { OriginKind = previousRef.OriginKind == 1 ? 1 : 3 }, item);
                                }
                            }
                            resizeLayout = OpenResizeLayout(resizeActual.Intent, resizeActual.Objects);
                            Assert.Equal(targetBytes.Length, resizeLayout.PlaintextLength);
                            Assert.Equal(SHA256.HashData(targetBytes), await ReadShaAsync(resizeLayout, i => resizeActual.Objects[i].Key, storage));
                            resizeRefs.Add(resizeActual.Objects.ToArray());
                        }
                        resizeIds.Add(resizeId);
                        resizeCharges.Add(resizePlan.ReservedCiphertextBytes);
                        resizePrior = resizeId;
                    }
                    var resizeCut = new V8ExpectedSnapshot(scope.DeploymentId, scope.VolumeId, 1, 5);
                    await RestoreCopyAsync("resize_history_g5");
                    await using var resizePair = Open(phase: "resize_history_g5");
                    var resizeCurrentObjects = new LocalStorageProvider(Path.Combine(root.FullName, "resize-history-current"), enableImmutableCreate: true);
                    var resizeCopy = await V8PairedSnapshotVerifier.CopyVerifiedSignedNamespaceAsync(resizePair, storage, resizeCurrentObjects, resizeCut, pin, login.Token);
                    Assert.Equal(resizeCopy, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(resizePair, resizeCurrentObjects, resizeCut, pin, login.Token));
                    var resizeRetained = new LocalStorageProvider(Path.Combine(root.FullName, "resize-history-retained"), enableImmutableCreate: true);
                    V8QuiescedLocalPair.VolumeCut[] resizeCuts = [new(resizeCut, pin)];
                    var resizeHistoryCopy = await V8RetainedDeltaHistorySupplement.CopyAsync(resizePair, storage, resizeCurrentObjects,
                        resizeRetained, resizeCuts, [new(resizeCut, resizeCopy)], V8PairVerificationBudget.Default, login.Token);
                    var resizeHistoryProof = await V8RetainedDeltaHistorySupplement.VerifyAsync(resizePair, resizeCurrentObjects,
                        resizeRetained, resizeCuts, V8PairVerificationBudget.Default, login.Token);
                    Assert.Equal(resizeHistoryCopy, resizeHistoryProof.Report);
                    var resizeRows = await resizePair.Set<V8DeltaAdmissionRecord>().AsNoTracking().Where(r => r.FileId == scope.FileId)
                        .OrderBy(r => r.ExpectedGeneration).ToArrayAsync();
                    Assert.Equal(resizeIds, resizeRows.Select(r => r.SaveId).ToArray());
                    Assert.Equal(resizeCharges, resizeRows.Select(r => r.ReservedCiphertextBytes).ToArray());
                    var resizeReceipts = await resizePair.Set<V8SaveOperationReceipt>().AsNoTracking().Where(r => r.FileId == scope.FileId)
                        .OrderBy(r => r.CompletedGeneration).ToArrayAsync();
                    Assert.Equal(Enumerable.Range(1, 5).Select(g => (long?)g), resizeReceipts.Select(r => r.CompletedGeneration));
                    Assert.Equal(new[] { retainedOld.SaveId, request.SaveId }.Concat(resizeIds), resizeReceipts.Select(r => r.SaveId));
                    Assert.Equal(5, resizeReceipts.Select(r => r.SaveId).Distinct().Count());
                    Assert.Equal(SHA256.HashData(old), await ReadShaAsync(oldLayout, i => retainedOld.Key(scope, i), beforeObjects));
                    Assert.Equal(sha, await ReadShaAsync(layout, i => V8SequentialStagingService.ObjectKey(request, i), resizeCurrentObjects,
                        resizeRetained, resizeHistoryProof.Keys));
                    var resizeFinal = await resizePair.Set<V8FileDescriptorRecord>().AsNoTracking().SingleAsync(r => r.FileId == scope.FileId);
                    for (int phase = 0; phase < resizeExpected.Length; phase++)
                    {
                        V8DeltaIntent? restoredResizeIntent = null; V8DeltaObject[]? restoredResizeRefs = null;
                        Assert.NotNull(await V8DeltaCommittedStore.ValidateCommittedAsync(resizePair, resizeFinal, resizeLayout.Scope,
                            pin, login.Token, captureGeneration: phase + 3,
                            capture: (intent, refs) => { restoredResizeIntent = intent; restoredResizeRefs = refs; }));
                        Assert.NotNull(restoredResizeIntent); Assert.NotNull(restoredResizeRefs);
                        Assert.Equal(resizeIds[phase], restoredResizeIntent.SaveId);
                        Assert.Equal(resizeRefs[phase], restoredResizeRefs);
                        var restoredResizeLayout = OpenResizeLayout(restoredResizeIntent, restoredResizeRefs);
                        byte[] resizeSha = await ReadShaAsync(restoredResizeLayout, i => restoredResizeRefs[i].Key, resizeCurrentObjects,
                            resizeRetained, resizeHistoryProof.Keys);
                        Assert.Equal(SHA256.HashData(resizeExpected[phase]), resizeSha);
                        Console.WriteLine($"V8_RISK_RESIZE_HISTORY_{(seaweed ? "PG_SEAWEED" : "SQLITE")} ID=R-147 GENERATION={phase + 3} BYTES={resizeExpected[phase].Length} CHARGE={resizeCharges[phase]} FULL_SHA={Convert.ToHexString(resizeSha)}");
                    }
                    Console.WriteLine($"V8_RISK_RESIZE_HISTORY_{(seaweed ? "PG_SEAWEED" : "SQLITE")} ID=R-147 SHRINK_REGROW_ZERO_APPEND_G3_G4_G5_EXACT_RECEIPTS_REFS_CHARGES_INDEPENDENT_SHA");
                }
                finally { CryptographicOperations.ZeroMemory(resizeSignerBase); }
                return;

                V8AuthenticatedFileReadDescriptor OpenResizeLayout(V8DeltaIntent intent, IReadOnlyList<V8DeltaObject> refs)
                {
                    byte[] metadata = Assert.IsType<byte[]>(V8ConferredFileVerification.VerifyMetadata(intent.Target, pin,
                        enrollment.Card, intent.OwnerProof, intent.EncryptedMetadata));
                    return V8ReadManifestCommitment.OpenVerifiedLayout(intent.Target, metadata, intent.Dek, group,
                        refs.Select(c => new V8PinnedChunkMetadata(c.Ordinal, c.Revision, c.Sha256)).ToArray());
                }
            }

            if (manyDifferentialHistory)
            {
                int maximum = maximumHistoryBoundary ? 256 : 34;
                string riskId = maximumHistoryBoundary ? "R-150" : "R-148";
                if (maximumHistoryBoundary)
                {
                    Assert.Equal(256, V8DeltaSavePreparation.MaxRetainedAdmissions);
                    Assert.Throws<ArgumentOutOfRangeException>(() => new V8DeltaWriteLimits(V8DeltaSavePreparation.MaxLength,
                        V8DeltaSavePreparation.DefaultRetainedManifestRows, retainedAdmissions: 257));
                }
                const int smallLength = 4096 + 17;
                var policy = new V8DeltaWriteLimits(V8DeltaSavePreparation.MaxLength,
                    V8DeltaSavePreparation.DefaultRetainedManifestRows, retainedAdmissions: maximum);
                var current = layout;
                Guid priorSave = request.SaveId;
                byte[] baseKey = Argon2idKdf.Derive(communication, enrollment.Salt, timeCost: 4, memoryKiB: 65536, parallelism: 4, length: 32);
                try
                {
                    using var signer = V8CommunicationIdentity.CreateScopedSignerFromArgonBase(baseKey, enrollment.Salt, 1, scope.DeploymentId, pin);
                    byte[] Expected(int n) => Enumerable.Range(0, smallLength).Select(i => (byte)(i * 19 + n * 11)).ToArray();
                    V8DeltaIntent? last = null;
                    for (int n = 1; n <= maximum; n++)
                    {
                        Guid id = Guid.NewGuid();
                        var plan = V8DeltaSavePreparation.CreateDraftPlan(new(scope, current.Scope.ContentGeneration + 1),
                            priorSave, id, current.PlaintextLength, smallLength, [0]);
                        if (n == V8DeltaSavePreparation.DefaultRetainedAdmissions + 1)
                        {
                            await using var denied = Open();
                            int rows = await denied.Set<V8DeltaAdmissionRecord>().CountAsync();
                            var keys = (await storage.ListAsync()).OrderBy(x => x, StringComparer.Ordinal).ToArray();
                            Assert.Contains("byte budget", (await Assert.ThrowsAsync<InvalidDataException>(() =>
                                new V8DeltaCommittedStore(denied, storage, pin).BeginDraftAsync(plan, login.Token))).Message);
                            Assert.Equal(rows, await denied.Set<V8DeltaAdmissionRecord>().CountAsync());
                            Assert.Empty(await denied.Set<V8DeltaDraftRecord>().ToArrayAsync());
                            Assert.Equal(keys, (await storage.ListAsync()).OrderBy(x => x, StringComparer.Ordinal));
                        }
                        byte[] contents = Expected(n);
                        var intent = await V8DeltaSavePreparation.PrepareStreamingAsync(current, priorSave, id, smallLength, [0],
                            (ordinal, length, _) =>
                            {
                                Assert.Equal(0, ordinal); Assert.Equal(smallLength, length);
                                return ValueTask.FromResult(contents.ToArray());
                            }, async (declaration, body, ct) =>
                            {
                                await using var stage = Open();
                                using var stream = new MemoryStream(body.ToArray(), writable: false);
                                await new V8DeltaCommittedStore(stage, storage, pin, policy)
                                    .StageDraftChunkAsync(plan.Target, plan.SaveId, declaration, stream, ct);
                            }, group, pin, communication, enrollment.Salt, 1, login.Token,
                            async (actual, ct) =>
                            {
                                Assert.Equal(plan.Target, actual.Target);
                                await using var begin = Open();
                                await new V8DeltaCommittedStore(begin, storage, pin, policy).BeginDraftAsync(actual, ct);
                            }, signer: signer);
                        await using (var finish = Open())
                        {
                            var writer = new V8DeltaCommittedStore(finish, storage, pin, policy);
                            Assert.Equal(plan.Target, await writer.FinalizeCompactDraftAsync(V8DeltaDraftFinalHeader.FromIntent(intent), login.Token));
                            if (n == maximum)
                                Assert.Equal(plan.Target, await writer.FinalizeCompactDraftAsync(V8DeltaDraftFinalHeader.FromIntent(intent), login.Token));
                        }
                        await using (var read = Open())
                        {
                            var actual = Assert.IsType<V8DeltaCommitted>(await new V8DeltaCommittedStore(read, storage, pin).DescribeOwnAsync(plan.Target, login.Token));
                            Assert.Equal(n, actual.History.Count);
                            Assert.Equal(n, Assert.Single(actual.Objects).Revision);
                            current = OpenHistoryLayout(actual);
                            Assert.Equal(SHA256.HashData(contents), await ReadShaAsync(current, i => actual.Objects[i].Key, storage));
                        }
                        if (maximumHistoryBoundary && n >= maximum - 1)
                        {
                            await using var boundary = Open();
                            var rows = await boundary.Set<V8DeltaAdmissionRecord>().AsNoTracking()
                                .Where(r => r.FileId == scope.FileId).OrderBy(r => r.ExpectedGeneration).ToArrayAsync();
                            Assert.Equal(n, rows.Length);
                            Assert.Equal(id, rows[^1].SaveId);
                            Assert.Equal((long)n * plan.ReservedCiphertextBytes, rows.Sum(r => r.ReservedCiphertextBytes));
                            Assert.Equal(n + 2, await boundary.Set<V8SaveOperationReceipt>().CountAsync(r => r.FileId == scope.FileId));
                            Assert.Empty(await boundary.Set<V8DeltaDraftRecord>().ToArrayAsync());
                            Console.WriteLine($"V8_RISK_MAX_HISTORY_{(seaweed ? "PG_SEAWEED" : "SQLITE")} ID=R-150 ADMISSIONS={n} GENERATION={current.Scope.ContentGeneration} CHARGE={rows.Sum(r => r.ReservedCiphertextBytes)} FULL_SHA={Convert.ToHexString(SHA256.HashData(contents))}");
                        }
                        priorSave = id;
                        last = intent;
                    }
                    Assert.NotNull(last);
                    var cut = new V8ExpectedSnapshot(scope.DeploymentId, scope.VolumeId, 1, maximum + 2);
                    await using (var full = Open())
                    {
                        Assert.Equal(maximum, await full.Set<V8DeltaAdmissionRecord>().CountAsync());
                        var nextScope = new V8PinnedReadScope(scope, current.Scope.ContentGeneration + 1);
                        if (maximumHistoryBoundary)
                        {
                            Assert.Equal(258, current.Scope.ContentGeneration);
                            Assert.Equal(259, nextScope.ContentGeneration);
                            var nextId = Guid.NewGuid();
                            var beforeAdmissions = await full.Set<V8DeltaAdmissionRecord>().AsNoTracking()
                                .Where(r => r.FileId == scope.FileId).OrderBy(r => r.ExpectedGeneration)
                                .Select(r => new { r.SaveId, r.ExpectedGeneration, r.ReservedCiphertextBytes }).ToArrayAsync();
                            var beforeReceipts = await full.Set<V8SaveOperationReceipt>().AsNoTracking()
                                .Where(r => r.FileId == scope.FileId).OrderBy(r => r.CompletedGeneration)
                                .Select(r => new { r.SaveId, r.CompletedGeneration }).ToArrayAsync();
                            async Task<string[]> PhysicalAsync()
                            {
                                var result = new List<string>();
                                foreach (string key in (await storage.ListAsync()).OrderBy(x => x, StringComparer.Ordinal))
                                {
                                    var bytes = Assert.IsType<byte[]>(await storage.ReadAsync(key, login.Token));
                                    result.Add(key + "|" + Convert.ToHexString(SHA256.HashData(bytes)));
                                }
                                return result.ToArray();
                            }
                            string[] physicalBefore = await PhysicalAsync();
                            // Both normal client geometry and the store's own independent
                            // pre-admission checks must refuse the 257th reservation.
                            Assert.Throws<InvalidDataException>(() => V8DeltaSavePreparation.CreateDraftPlan(nextScope,
                                priorSave, nextId, current.PlaintextLength, smallLength, [0]));
                            int bodyReads = 0, reserveCalls = 0, stageCalls = 0;
                            await Assert.ThrowsAsync<ArgumentException>(() => V8DeltaSavePreparation.PrepareStreamingAsync(
                                current, priorSave, nextId, smallLength, [0],
                                (_, _, _) => { bodyReads++; throw new InvalidOperationException("Unexpected read."); },
                                (_, _, _) => { stageCalls++; throw new InvalidOperationException("Unexpected stage."); },
                                group, pin, communication, enrollment.Salt, 1, login.Token,
                                (_, _) => { reserveCalls++; throw new InvalidOperationException("Unexpected reserve."); }, signer: signer));
                            Assert.Equal(0, bodyReads); Assert.Equal(0, reserveCalls); Assert.Equal(0, stageCalls);
                            var rejected = new V8DeltaDraftPlan(nextScope, nextId, priorSave, smallLength,
                                V8DeltaSavePreparation.ChunkBytes, [0], V8DeltaSavePreparation.BodyLength(smallLength, 0));
                            await Assert.ThrowsAsync<InvalidDataException>(() =>
                                new V8DeltaCommittedStore(full, storage, pin, policy).BeginDraftAsync(rejected, login.Token));
                            full.ChangeTracker.Clear();
                            Assert.Equal(beforeAdmissions, await full.Set<V8DeltaAdmissionRecord>().AsNoTracking()
                                .Where(r => r.FileId == scope.FileId).OrderBy(r => r.ExpectedGeneration)
                                .Select(r => new { r.SaveId, r.ExpectedGeneration, r.ReservedCiphertextBytes }).ToArrayAsync());
                            Assert.Equal(beforeReceipts, await full.Set<V8SaveOperationReceipt>().AsNoTracking()
                                .Where(r => r.FileId == scope.FileId).OrderBy(r => r.CompletedGeneration)
                                .Select(r => new { r.SaveId, r.CompletedGeneration }).ToArrayAsync());
                            Assert.Equal(physicalBefore, await PhysicalAsync());
                            var unchanged = Assert.IsType<V8DeltaCommitted>(await new V8DeltaCommittedStore(full, storage, pin)
                                .DescribeOwnAsync(current.Scope, login.Token));
                            Assert.Equal(last.SaveId, unchanged.Intent.SaveId);
                            Assert.Equal(SHA256.HashData(Expected(maximum)), await ReadShaAsync(OpenHistoryLayout(unchanged),
                                i => unchanged.Objects[i].Key, storage));
                            Console.WriteLine($"V8_RISK_MAX_HISTORY_{(seaweed ? "PG_SEAWEED" : "SQLITE")} ID=R-150 ADMISSION=257 REFUSED_CLIENT_AND_STORE BEFORE_BODY DB_RECEIPTS_CHARGES_OBJECTS_EXACT");
                        }
                        else
                        {
                            var next = V8DeltaSavePreparation.CreateDraftPlan(nextScope,
                                priorSave, Guid.NewGuid(), current.PlaintextLength, smallLength, [0]);
                            await Assert.ThrowsAsync<InvalidDataException>(() =>
                                new V8DeltaCommittedStore(full, storage, pin, policy).BeginDraftAsync(next, login.Token));
                        }
                        Assert.Empty(await full.Set<V8DeltaDraftRecord>().ToArrayAsync());
                        Assert.Equal(cut.CatalogRevision, (await full.V8VolumeAuthorities.AsNoTracking().SingleAsync()).CatalogRevision);
                    }
                    await RestoreCopyAsync("history36");
                    var restoreObjects = new LocalStorageProvider(Path.Combine(root.FullName, "restore-history36"), enableImmutableCreate: true);
                    var historyCounter = new HistoryQueryCounter();
                    await using var historyPair = Open(phase: "history36");
                    var copy = await V8PairedSnapshotVerifier.CopyVerifiedSignedNamespaceAsync(historyPair, storage, restoreObjects, cut, pin, login.Token);
                    Assert.Equal(copy, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(historyPair, restoreObjects, cut, pin, login.Token));
                    await using (var counted = Open(phase: "history36", commandInterceptor: historyCounter))
                    {
                        var actual = Assert.IsType<V8DeltaCommitted>(await new V8DeltaCommittedStore(counted, restoreObjects, pin).DescribeOwnAsync(current.Scope, login.Token));
                        Assert.Equal(maximum, actual.History.Count);
                        Assert.Equal(maximum, Assert.Single(actual.Objects).Revision);
                        Assert.Equal(1, historyCounter.ChunkQueries); Assert.Equal(1, historyCounter.HistoryReceiptQueries);
                        byte[] finalHash = await ReadShaAsync(OpenHistoryLayout(actual), i => actual.Objects[i].Key, restoreObjects);
                        Assert.Equal(SHA256.HashData(Expected(maximum)), finalHash);
                        Console.WriteLine($"V8_DELTA_EXPANDED_HISTORY_{(seaweed ? "PG_SEAWEED" : "SQLITE")}_G{maximum + 2} SAVES={maximum} DEFAULT_32_REFUSED EXACT_LIMIT_REFUSED CHUNKS_QUERY=1 RECEIPTS_QUERY=1 FULL_SHA={Convert.ToHexString(finalHash)}");
                    }
                    // Reconstruct each old signed generation from the independent
                    // final database, not a live cached descriptor. The history
                    // supplement carries every exact overwritten reference.
                    var historyObjects = new LocalStorageProvider(Path.Combine(root.FullName, "restore-history36-retained"), enableImmutableCreate: true);
                    V8QuiescedLocalPair.VolumeCut[] allHistoryCuts = [new(cut, pin)];
                    var historical = await V8RetainedDeltaHistorySupplement.CopyAsync(historyPair, storage,
                        restoreObjects, historyObjects, allHistoryCuts, [new(cut, copy)], V8PairVerificationBudget.Default, login.Token);
                    var verifiedHistorical = await V8RetainedDeltaHistorySupplement.VerifyAsync(historyPair,
                        restoreObjects, historyObjects, allHistoryCuts, V8PairVerificationBudget.Default, login.Token);
                    Assert.Equal(historical, verifiedHistorical.Report);
                    var finalHistoryRow = await historyPair.Set<V8FileDescriptorRecord>().AsNoTracking().SingleAsync(r => r.FileId == scope.FileId);
                    var allHistoryRows = await historyPair.Set<V8DeltaAdmissionRecord>().AsNoTracking()
                        .Where(r => r.FileId == scope.FileId).OrderBy(r => r.ExpectedGeneration).ToArrayAsync();
                    Assert.Equal(maximum, allHistoryRows.Length);
                    var allHistoryReceipts = await historyPair.Set<V8SaveOperationReceipt>().AsNoTracking()
                        .Where(r => r.FileId == scope.FileId).OrderBy(r => r.CompletedGeneration).ToArrayAsync();
                    Assert.Equal(Enumerable.Range(1, maximum + 2).Select(n => (long?)n), allHistoryReceipts.Select(r => r.CompletedGeneration));
                    Assert.Equal(maximum + 2, allHistoryReceipts.Select(r => r.SaveId).Distinct().Count());
                    // The original inline G1 predecessor has its own retained
                    // independent pair (beforePair/beforeObjects). The final
                    // differential pair and supplement cover G2 onward; do not
                    // pretend they contain the old inline predecessor.
                    var priorRecord = Assert.IsType<V8FileDescriptor>(await new V8FileDescriptorStore(beforePair)
                        .ReadCommittedOwnAsync(scope, owner, 1));
                    Assert.Equal(retainedOld.SaveId, priorRecord.Manifest!.SaveId);
                    Assert.Equal(allHistoryReceipts[0].SaveId, retainedOld.SaveId);
                    foreach (var item in retainedOld.Chunks)
                    {
                        string key = retainedOld.Key(scope, item.Ordinal);
                        byte[] original = Assert.IsType<byte[]>(await storage.ReadAsync(key, login.Token));
                        byte[] previous = Assert.IsType<byte[]>(await beforeObjects.ReadAsync(key, login.Token));
                        Assert.Equal(item.Sha256, SHA256.HashData(original));
                        Assert.Equal(item.Sha256, SHA256.HashData(previous));
                    }
                    Assert.Equal(SHA256.HashData(old), await ReadShaAsync(oldLayout, i => retainedOld.Key(scope, i), beforeObjects));
                    Console.WriteLine($"V8_RISK_RETAINED_HISTORY_{(seaweed ? "PG_SEAWEED" : "SQLITE")} ID={riskId} G1_SEPARATE_PRIOR_PAIR_RETAINED SOURCE_OBJECTS_EXACT FULL_SHA={Convert.ToHexString(SHA256.HashData(old))}");
                    Assert.Equal(sha, await ReadShaAsync(layout, i => V8SequentialStagingService.ObjectKey(request, i),
                        restoreObjects, historyObjects, verifiedHistorical.Keys));
                    using var restoredHashes = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                    restoredHashes.AppendData(SHA256.HashData(old)); restoredHashes.AppendData(sha);
                    for (int n = 1; n <= maximum; n++)
                    {
                        V8DeltaIntent? retainedIntent = null;
                        V8DeltaObject[]? retainedObjects = null;
                        Assert.NotNull(await V8DeltaCommittedStore.ValidateCommittedAsync(historyPair, finalHistoryRow,
                            current.Scope, pin, login.Token, captureGeneration: n + 2,
                            capture: (intent, refs) => { retainedIntent = intent; retainedObjects = refs; }));
                        Assert.NotNull(retainedIntent); Assert.NotNull(retainedObjects);
                        Assert.Equal(scope, retainedIntent.Target.File);
                        Assert.Equal(n + 2L, retainedIntent.Target.ContentGeneration);
                        Assert.Equal(allHistoryRows[n - 1].SaveId, retainedIntent.SaveId);
                        Assert.Equal(allHistoryReceipts[n + 1].SaveId, retainedIntent.SaveId);
                        Assert.Equal((long)V8DeltaSavePreparation.BodyLength(smallLength, 0), allHistoryRows[n - 1].ReservedCiphertextBytes);
                        Assert.Equal(n, Assert.Single(retainedObjects).Revision);
                        Assert.Equal(2, retainedObjects[0].OriginKind);
                        Assert.Equal(retainedIntent.SaveId, retainedObjects[0].OriginSaveId);
                        var retainedLayout = OpenHistoryLayout(new(retainedIntent, retainedObjects, []));
                        byte[] fullSha = await ReadShaAsync(retainedLayout, i => retainedObjects[i].Key, restoreObjects,
                            historyObjects, verifiedHistorical.Keys);
                        Assert.Equal(SHA256.HashData(Expected(n)), fullSha);
                        restoredHashes.AppendData(fullSha);
                        Console.WriteLine($"V8_RISK_RETAINED_HISTORY_{(seaweed ? "PG_SEAWEED" : "SQLITE")} ID={riskId} GENERATION={n + 2} FULL_SHA={Convert.ToHexString(fullSha)}");
                    }
                    Console.WriteLine($"V8_RISK_RETAINED_HISTORY_{(seaweed ? "PG_SEAWEED" : "SQLITE")} ID={riskId} ALL_GENERATIONS={maximum + 2} DELTA_SAVES={maximum} EXACT_RECEIPTS_CHARGES_PHYSICAL_REFS INDEPENDENT_FULL_SHA_SET={Convert.ToHexString(restoredHashes.GetHashAndReset())}");
                    var oldMigration = pg ? "20261227140201_V8OwnerVolumeCreationProof" : "20261227140200_V8OwnerVolumeCreationProof";
                    string expandedHistoryMigration = pg ? "20261227230937_V8ExpandedDifferentialHistory" : "20261227230931_V8ExpandedDifferentialHistory";
                    string namedTerminalMigration = pg ? "20261228190001_V8NamedInitialAbandonment" : "20261228190000_V8NamedInitialAbandonment";
                    string expandedOverlayMigration = pg ? "20261228220801_V8ExpandedInitialOverlayCandidates" : "20261228220800_V8ExpandedInitialOverlayCandidates";
                    // This fixture exercises the expanded history guard, not the new
                    // named terminal guard. Roll back its unrelated empty additive
                    // migration explicitly, then compare the exact historical schema.
                    Assert.False(await historyPair.Set<V8SequentialAdmissionRecord>().AnyAsync(r => r.NamedInitialAbandonedInventorySha256 != null));
                    var historyMigrator = historyPair.Database.GetService<IMigrator>();
                    await historyMigrator.MigrateAsync(expandedHistoryMigration);
                    Assert.Equal(new[] { namedTerminalMigration, expandedOverlayMigration, pg ? "20270102031001_V8ReceiverSlotPolicyHistory" : "20270102031000_V8ReceiverSlotPolicyHistory" }, await historyPair.Database.GetPendingMigrationsAsync());
                    var applied = (await historyPair.Database.GetAppliedMigrationsAsync()).ToArray();
                    await Assert.ThrowsAnyAsync<DbException>(() => historyMigrator.MigrateAsync(oldMigration));
                    Assert.Equal(applied, await historyPair.Database.GetAppliedMigrationsAsync());
                    Assert.Equal(new[] { namedTerminalMigration, expandedOverlayMigration, pg ? "20270102031001_V8ReceiverSlotPolicyHistory" : "20270102031000_V8ReceiverSlotPolicyHistory" }, await historyPair.Database.GetPendingMigrationsAsync());
                    await historyPair.Database.MigrateAsync(login.Token);
                    Assert.Empty(await historyPair.Database.GetPendingMigrationsAsync());
                    Assert.Equal(copy, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(historyPair, restoreObjects, cut, pin, login.Token));
                    Console.WriteLine($"V8_DELTA_EXPANDED_HISTORY_{(seaweed ? "PG_SEAWEED" : "SQLITE")}_DOWNGRADE_REFUSED_HISTORY_RETAINED");
                }
                finally { CryptographicOperations.ZeroMemory(baseKey); }
                return;

                V8AuthenticatedFileReadDescriptor OpenHistoryLayout(V8DeltaCommitted value)
                {
                    byte[] verified = Assert.IsType<byte[]>(V8ConferredFileVerification.VerifyMetadata(value.Intent.Target,
                        pin, enrollment.Card, value.Intent.OwnerProof, value.Intent.EncryptedMetadata));
                    return V8ReadManifestCommitment.OpenVerifiedLayout(value.Intent.Target, verified, value.Intent.Dek, group,
                        value.Objects.Select(c => new V8PinnedChunkMetadata(c.Ordinal, c.Revision, c.Sha256)).ToArray());
                }
            }
            if (differential)
            {
                // Keep four immutable G2 objects, modify one existing chunk,
                // and extend through the old 16 MiB logical wire ceiling.
                const long finalLength = 17L * 1024 * 1024 + 37;
                int size = V8DeltaSavePreparation.ChunkBytes;
                int count = V8DeltaSavePreparation.ChunkCount(finalLength);
                int[] changed = Enumerable.Range(1, defaultChangedCount == 0 ? 1 : defaultChangedCount - 13)
                    .Concat(Enumerable.Range(5, count - 5)).ToArray();
                if (defaultChangedCount != 0)
                {
                    Assert.False(pg);
                    Assert.Equal(defaultChangedCount, changed.Length);
                    if (defaultChangedCount == 16)
                    {
                        // Check the default count limit before reserving or reading any new byte.
                        var boundaryTooMany = changed.Append(4).OrderBy(i => i).ToArray();
                        Assert.Equal(17, boundaryTooMany.Length);
                        int boundarySourceReads = 0, boundaryStageCalls = 0, boundaryReservations = 0;
                        await Assert.ThrowsAsync<InvalidDataException>(() => V8DeltaSavePreparation.PrepareStreamingAsync(
                            layout, request.SaveId, Guid.NewGuid(), finalLength, boundaryTooMany,
                            (_, _, _) => { boundarySourceReads++; throw new InvalidOperationException("Rejected save must not read source."); },
                            (_, _, _) => { boundaryStageCalls++; throw new InvalidOperationException("Rejected save must not stage content."); },
                            group, pin, communication, enrollment.Salt, 1, login.Token,
                            (_, _) => { boundaryReservations++; throw new InvalidOperationException("Rejected save must not reserve."); }));
                        Assert.Equal(0, boundarySourceReads); Assert.Equal(0, boundaryStageCalls); Assert.Equal(0, boundaryReservations);
                        var boundaryKeys = (await storage.ListAsync()).OrderBy(k => k, StringComparer.Ordinal).ToArray();
                        var boundaryCiphertext = new Dictionary<string, string>(StringComparer.Ordinal);
                        foreach (string key in boundaryKeys)
                            boundaryCiphertext.Add(key, Convert.ToHexString(SHA256.HashData(Assert.IsType<byte[]>(await storage.ReadAsync(key, login.Token)))));
                        await using var boundaryDenied = Open();
                        int boundaryReceipts = await boundaryDenied.Set<V8SaveOperationReceipt>().CountAsync();
                        var boundaryPlan = V8DeltaSavePreparation.CreateDraftPlan(new(scope, 3), request.SaveId, Guid.NewGuid(),
                            request.Length, finalLength, boundaryTooMany, maxChangedChunks: 17);
                        Assert.Contains("changed-ordinal capacity", (await Assert.ThrowsAsync<InvalidDataException>(() =>
                            new V8DeltaCommittedStore(boundaryDenied, storage, pin).BeginDraftAsync(boundaryPlan, login.Token))).Message);
                        Assert.Empty(await boundaryDenied.Set<V8DeltaAdmissionRecord>().ToArrayAsync());
                        Assert.Empty(await boundaryDenied.Set<V8DeltaDraftRecord>().ToArrayAsync());
                        Assert.Empty(await boundaryDenied.Set<V8DeltaChunkRecord>().ToArrayAsync());
                        Assert.Equal(boundaryReceipts, await boundaryDenied.Set<V8SaveOperationReceipt>().CountAsync());
                        Assert.Equal(2L, (await boundaryDenied.V8VolumeAuthorities.AsNoTracking().SingleAsync()).CatalogRevision);
                        Assert.Equal(boundaryKeys, (await storage.ListAsync()).OrderBy(k => k, StringComparer.Ordinal));
                        foreach (string key in boundaryKeys)
                            Assert.Equal(boundaryCiphertext[key], Convert.ToHexString(SHA256.HashData(Assert.IsType<byte[]>(await storage.ReadAsync(key, login.Token)))));
                        Assert.Equal(sha, await ReadShaAsync(layout, ix => V8SequentialStagingService.ObjectKey(request, ix), storage));
                        Console.WriteLine($"V8_RISK_SQLITE_CHANGED_CAP ID=R-153 REQUESTED=17 CAP=16 SOURCE_0 STAGE_0 NO_ADMISSION G2_SHA={Convert.ToHexString(sha)} RECEIPTS_AND_CIPHERTEXT_EXACT");
                    }
                }
                byte[] Pattern(int ordinal, int length)
                {
                    byte[] bytes = new byte[length];
                    long start = (long)ordinal * size;
                    for (int i = 0; i < bytes.Length; i++)
                        bytes[i] = unchecked((byte)((start + i) * 53 + 11));
                    if (ordinal == 1) bytes.AsSpan(13, 4).Fill(0xa5);
                    if (defaultChangedCount != 0 && ordinal is >= 2 and <= 4 && changed.Contains(ordinal))
                        bytes.AsSpan(17, 4).Fill((byte)(0xa0 + ordinal));
                    return bytes;
                }
                ReadOnlyMemory<byte> priorBody = default;
                byte[]? priorPlain = null;
                var seen = new List<V8DeltaChunk>();
                V8DeltaDraftPlan? reservedPlan = null;
                var streaming = await V8DeltaSavePreparation.PrepareStreamingAsync(layout, request.SaveId, Guid.NewGuid(),
                    finalLength, changed, (ordinal, length, _) =>
                    {
                        Assert.NotNull(reservedPlan);
                        Assert.True(priorBody.Span.IndexOfAnyExcept((byte)0) < 0);
                        priorPlain = Pattern(ordinal, length);
                        return ValueTask.FromResult(priorPlain);
                    }, async (chunk, body, token) =>
                    {
                        Assert.NotNull(priorPlain);
                        Assert.True(priorPlain.AsSpan().IndexOfAnyExcept((byte)0) < 0);
                        Assert.Equal(chunk.CiphertextLength, body.Length);
                        Assert.Equal(chunk.CiphertextSha256, Convert.ToHexString(SHA256.HashData(body.Span)));
                        await Task.Yield();
                        token.ThrowIfCancellationRequested();
                        Assert.Equal(chunk.CiphertextSha256, Convert.ToHexString(SHA256.HashData(body.Span)));
                        priorBody = body;
                        seen.Add(chunk);
                    }, group, pin, communication, enrollment.Salt, 1, login.Token, (plan, token) =>
                    {
                        token.ThrowIfCancellationRequested();
                        Assert.Null(priorPlain);
                        Assert.Empty(seen);
                        Assert.Equal(changed, plan.ChangedOrdinals);
                        Assert.Equal(finalLength, plan.Length);
                        Assert.Equal(request.SaveId, plan.BaselineSaveId);
                        Assert.Equal(changed.Sum(i => (long)V8DeltaSavePreparation.BodyLength(finalLength, i)), plan.ReservedCiphertextBytes);
                        reservedPlan = plan;
                        return ValueTask.CompletedTask;
                    });
                Assert.Equal(reservedPlan!.Target, streaming.Target);
                Assert.Equal(reservedPlan.SaveId, streaming.SaveId);
                Assert.Equal(changed, seen.Select(c => c.Ordinal));
                Assert.Equal(seen, streaming.Chunks.Where(c => c.Changed));
                Assert.True(priorBody.Span.IndexOfAnyExcept((byte)0) < 0);
                Assert.NotNull(V8ConferredFileVerification.VerifyMetadata(streaming.Target, pin, enrollment.Card,
                    streaming.OwnerProof, streaming.EncryptedMetadata));
                int failedReads = 0;
                await Assert.ThrowsAsync<IOException>(() => V8DeltaSavePreparation.PrepareStreamingAsync(layout,
                    request.SaveId, Guid.NewGuid(), finalLength, changed, (ordinal, length, _) =>
                    {
                        failedReads++;
                        return ValueTask.FromResult(Pattern(ordinal, length));
                    }, (_, body, _) =>
                    {
                        priorBody = body;
                        throw new IOException("synthetic acknowledgement loss");
                    }, group, pin, communication, enrollment.Salt, 1, login.Token));
                Assert.Equal(1, failedReads);
                Assert.True(priorBody.Span.IndexOfAnyExcept((byte)0) < 0);
                await Assert.ThrowsAsync<IOException>(() => V8DeltaSavePreparation.PrepareStreamingAsync(layout,
                    request.SaveId, Guid.NewGuid(), finalLength, changed, (_, _, _) =>
                        throw new InvalidOperationException("A denied reservation must not read plaintext."),
                    (_, _, _) => throw new InvalidOperationException("A denied reservation must not encrypt a body."),
                    group, pin, communication, enrollment.Salt, 1, login.Token,
                    (_, _) => throw new IOException("synthetic reservation denial")));
                await Assert.ThrowsAsync<CryptographicException>(() => V8DeltaSavePreparation.PrepareStreamingAsync(layout,
                    request.SaveId, Guid.NewGuid(), finalLength, changed,
                    (_, _, _) => throw new InvalidOperationException("Wrong password must not read plaintext."),
                    (_, _, _) => throw new InvalidOperationException("Wrong password must not encrypt a body."),
                    group, pin, "wrong synthetic communication password"u8.ToArray(), enrollment.Salt, 1, login.Token,
                    (_, _) => throw new InvalidOperationException("Wrong password must not reserve capacity.")));
                Console.WriteLine("V8_DELTA_STREAM_PREPARATION_ACK_THEN_WIPE ONE_BODY FAILED_ACK_STOPS RESERVE_BEFORE_READ WRONG_PASSWORD_NO_RESERVE");

                using var draft = await V8DeltaSavePreparation.PrepareAsync(layout, request.SaveId, Guid.NewGuid(),
                    finalLength, changed, (ordinal, length, _) => ValueTask.FromResult(Pattern(ordinal, length)),
                    group, pin, communication, enrollment.Salt, 1, login.Token);
                Assert.Equal(count - changed.Length, draft.Intent.Chunks.Count(c => !c.Changed));
                Assert.Equal(changed.Length, draft.Intent.Chunks.Count(c => c.Changed));
                Assert.Equal(1, draft.Intent.Chunks[1].Revision);
                Assert.Equal(1, draft.Intent.Chunks[5].Revision);
                Assert.Equal(0, draft.Intent.Chunks[6].Revision);
                Assert.True(draft.Intent.Length > V8SequentialSavePreparation.MaxPlainLength);
                Assert.Equal(layout.FileDek.EncodedEnvelope, draft.Intent.Dek.EncodedEnvelope);

                // Durable intent then independent, bounded per-ordinal streams.
                // The first request is acknowledged independently; a new context
                // resumes it without a new operation ID or a complete upload body.
                await using (var begin = Open())
                    await new V8DeltaCommittedStore(begin, storage, pin).BeginAsync(draft.Intent, login.Token);
                int first = changed[0];
                byte[] firstBody = draft.ChangedCiphertext[first];
                await using (var stage = Open())
                {
                    var service = new V8DeltaCommittedStore(stage, storage, pin);
                    using var shortBody = new MemoryStream(firstBody, 0, firstBody.Length - 1, writable: false);
                    await Assert.ThrowsAsync<EndOfStreamException>(() => service.StageChunkAsync(draft.Intent, first, shortBody, login.Token));
                    using var overlong = new MemoryStream(firstBody.Concat(new byte[] { 0 }).ToArray(), writable: false);
                    await Assert.ThrowsAsync<InvalidDataException>(() => service.StageChunkAsync(draft.Intent, first, overlong, login.Token));
                    byte[] different = firstBody.ToArray();
                    different[^1] ^= 1;
                    using var mismatched = new MemoryStream(different, writable: false);
                    await Assert.ThrowsAsync<InvalidDataException>(() => service.StageChunkAsync(draft.Intent, first, mismatched, login.Token));
                    using var unchanged = new MemoryStream(firstBody, writable: false);
                    await Assert.ThrowsAsync<InvalidDataException>(() => service.StageChunkAsync(draft.Intent, 0, unchanged, login.Token));
                    Assert.Equal(0, unchanged.Position);
                    using var stream = new FragmentedCiphertext(firstBody);
                    await service.StageChunkAsync(draft.Intent, first, stream, login.Token);
                    Assert.Equal(firstBody.Length, stream.Consumed);
                    Assert.True(stream.ReadCalls > 1);
                }
                var firstKeys = (await storage.ListAsync()).OrderBy(k => k, StringComparer.Ordinal).ToArray();
                await using (var incomplete = Open())
                {
                    var service = new V8DeltaCommittedStore(incomplete, storage, pin);
                    await Assert.ThrowsAsync<IOException>(() => service.FinalizeAsync(draft.Intent, login.Token));
                    Assert.NotNull(await new V8SequentialCommittedReadService(incomplete).DescribeNamedOwnAsync(request.Target, pin));
                    Assert.Null(await service.DescribeOwnAsync(draft.Intent.Target));
                }
                await using (var resume = Open())
                {
                    var service = new V8DeltaCommittedStore(resume, storage, pin);
                    using var duplicate = new MemoryStream(firstBody, writable: false);
                    await service.StageChunkAsync(draft.Intent, first, duplicate, login.Token);
                    Assert.Equal(firstKeys, (await storage.ListAsync()).OrderBy(k => k, StringComparer.Ordinal));
                }
                foreach (int ordinal in changed.Skip(1))
                {
                    await using var stage = Open();
                    using var stream = new MemoryStream(draft.ChangedCiphertext[ordinal], writable: false);
                    await new V8DeltaCommittedStore(stage, storage, pin).StageChunkAsync(draft.Intent, ordinal, stream, login.Token);
                }

                // Abort the final transaction after all immutable objects have
                // been staged. Its admission is retained, but no descriptor,
                // visible generation, revision increment or receipt may leak.
                var failFinalize = new RejectDeltaFinalize();
                await using (var failing = Open(interceptor: failFinalize))
                    await Assert.ThrowsAsync<DoNotCommitFixture>(() =>
                        new V8DeltaCommittedStore(failing, storage, pin).FinalizeAsync(draft.Intent, login.Token));
                await using (var beforeCommit = Open())
                {
                    Assert.Equal(2L, (await beforeCommit.V8VolumeAuthorities.AsNoTracking().SingleAsync()).CatalogRevision);
                    Assert.Equal(2, await beforeCommit.Set<V8SaveOperationReceipt>().CountAsync());
                    Assert.False((await beforeCommit.Set<V8DeltaAdmissionRecord>().AsNoTracking().SingleAsync()).Committed);
                    Assert.NotNull(await new V8SequentialCommittedReadService(beforeCommit).DescribeNamedOwnAsync(request.Target, pin));
                    Assert.Null(await new V8DeltaCommittedStore(beforeCommit, storage, pin).DescribeOwnAsync(draft.Intent.Target));
                    await Assert.ThrowsAsync<InvalidDataException>(() => V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(
                        beforeCommit, storage, new(scope.DeploymentId, scope.VolumeId, 1, 2), pin));
                }

                // Retry the SAME operation and already staged ciphertext, then
                // replay the completed receipt without advancing it again.
                var keysBeforeRetry = (await storage.ListAsync()).OrderBy(k => k, StringComparer.Ordinal).ToArray();
                await using (var retry = Open())
                {
                    var service = new V8DeltaCommittedStore(retry, storage, pin);
                    Assert.Equal(draft.Intent.Target, await service.FinalizeAsync(draft.Intent, login.Token));
                    Assert.Equal(draft.Intent.Target, await service.FinalizeAsync(draft.Intent, login.Token));
                }
                Assert.Equal(keysBeforeRetry, (await storage.ListAsync()).OrderBy(k => k, StringComparer.Ordinal));
                await using var committedDb = Open();
                Assert.Equal(3L, (await committedDb.V8VolumeAuthorities.AsNoTracking().SingleAsync()).CatalogRevision);
                Assert.Equal(3, await committedDb.Set<V8SaveOperationReceipt>().CountAsync());
                var anchor = await committedDb.Set<V8DeltaAdmissionRecord>().AsNoTracking().SingleAsync();
                Assert.True(anchor.Committed);
                Assert.Equal(draft.Intent.SaveId, anchor.SaveId);
                var rows = await committedDb.Set<V8DeltaChunkRecord>().AsNoTracking().OrderBy(r => r.Ordinal).ToArrayAsync();
                Assert.Equal(count, rows.Length);
                Assert.All(rows.Where(r => r.OriginKind == 1), r => Assert.Equal(request.SaveId, r.OriginSaveId));
                Assert.All(rows.Where(r => r.OriginKind == 2), r => Assert.Equal(draft.Intent.SaveId, r.OriginSaveId));

                var sourceStore = new V8DeltaCommittedStore(committedDb, storage, pin);
                var current = Assert.IsType<V8DeltaCommitted>(await sourceStore.DescribeOwnAsync(draft.Intent.Target));
                Assert.Null(await sourceStore.ReadOwnChunkAsync(draft.Intent.Target, 1, 0));
                byte[] changedRead = Assert.IsType<byte[]>(await sourceStore.ReadOwnChunkAsync(draft.Intent.Target, 1, 1));
                Assert.Equal(draft.Intent.Chunks[1].CiphertextSha256, Convert.ToHexString(SHA256.HashData(changedRead)));
                Assert.Null(await sourceStore.DescribeOwnAsync(request.Target));
                Assert.Equal(V8AtomicNamedCreate.Digest(await VerifyListedNameAsync(afterPair, afterObjects, 2)),
                    V8AtomicNamedCreate.Digest(await VerifyListedNameAsync(committedDb, storage, 3)));

                await RestoreCopyAsync("delta");
                var finalObjects = new LocalStorageProvider(Path.Combine(root.FullName, "restore-delta-objects"), enableImmutableCreate: true);
                // Exercise the real signed paired inventory/copy, not a
                // synthetic list of object keys supplied by the test.
                var copied = await V8PairedSnapshotVerifier.CopyVerifiedSignedNamespaceAsync(committedDb, storage,
                    finalObjects, new(scope.DeploymentId, scope.VolumeId, 1, 3), pin, login.Token);
                Assert.Equal(count, copied.Objects);
                await using var finalPair = Open(phase: "delta");
                var report = await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(finalPair, finalObjects,
                    new(scope.DeploymentId, scope.VolumeId, 1, 3), pin);
                Assert.Equal(count, report.Objects);
                Assert.Equal(copied.ReferencedCiphertextSetSha256, report.ReferencedCiphertextSetSha256);
                var restored = Assert.IsType<V8DeltaCommitted>(
                    await new V8DeltaCommittedStore(finalPair, finalObjects, pin).DescribeOwnAsync(draft.Intent.Target));
                byte[] finalVerified = Assert.IsType<byte[]>(V8ConferredFileVerification.VerifyMetadata(
                    draft.Intent.Target, pin, enrollment.Card, restored.Intent.OwnerProof, restored.Intent.EncryptedMetadata));
                var finalLayout = V8ReadManifestCommitment.OpenVerifiedLayout(draft.Intent.Target, finalVerified,
                    restored.Intent.Dek, group, restored.Objects.Select(c => new V8PinnedChunkMetadata(c.Ordinal, c.Revision, c.Sha256)).ToArray());
                byte[] finalSha = await ReadShaAsync(finalLayout, ordinal => restored.Objects[ordinal].Key, finalObjects);
                using var expectedSha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                for (int ordinal = 0; ordinal < count; ordinal++)
                    expectedSha.AppendData(Pattern(ordinal, V8DeltaSavePreparation.PlainLength(finalLength, ordinal)));
                Assert.Equal(expectedSha.GetHashAndReset(), finalSha);
                Assert.Equal(sha, await ReadShaAsync(layout, ordinal => V8SequentialStagingService.ObjectKey(request, ordinal), afterObjects));
                Assert.Equal(SHA256.HashData(old), await ReadShaAsync(oldLayout, ordinal => retainedOld.Key(scope, ordinal), beforeObjects));
                Assert.Equal(keysBeforeRetry, (await storage.ListAsync()).OrderBy(k => k, StringComparer.Ordinal));
                if (defaultChangedCount != 0)
                {
                    Assert.Equal(changed, rows.Where(r => r.OriginKind == 2).Select(r => r.Ordinal));
                    Assert.Equal(3, await finalPair.Set<V8SaveOperationReceipt>().CountAsync());
                    var restoredAnchor = Assert.Single(await finalPair.Set<V8DeltaAdmissionRecord>().ToArrayAsync());
                    Assert.True(restoredAnchor.Committed);
                    Assert.Equal(draft.Intent.SaveId, restoredAnchor.SaveId);
                    Assert.Equal(changed.Sum(i => (long)V8DeltaSavePreparation.BodyLength(finalLength, i)), restoredAnchor.ReservedCiphertextBytes);
                    string risk = defaultChangedCount == 15 ? "R-151" : "R-152";
                    Console.WriteLine($"V8_RISK_SQLITE_CHANGED_CAP ID={risk} CAP=16 ACTUAL_CHANGED={defaultChangedCount} EXACT_G1_G2_G3_RECEIPTS G1_SHA={Convert.ToHexString(SHA256.HashData(old))} G2_SHA={Convert.ToHexString(sha)} G3_SHA={Convert.ToHexString(finalSha)}");
                    return;
                }
                // Upgrade a populated G3 database in place, preserving all
                // signed admission/ordinal rows and the independent prior pair.
                await using (var upgrade = Open())
                {
                    // Exercise a populated synthetic G3 old schema, then upgrade it.
                    await upgrade.Database.GetService<IMigrator>().MigrateAsync(pg
                        ? "20261225230543_V8DifferentialManifest" : "20261225230519_V8DifferentialManifest");
                    await upgrade.Database.MigrateAsync();
                    Assert.Empty(await upgrade.Database.GetPendingMigrationsAsync());
                    var migrated = Assert.IsType<V8DeltaCommitted>(await new V8DeltaCommittedStore(upgrade, storage, pin)
                        .DescribeOwnAsync(draft.Intent.Target));
                    Assert.Equal(finalSha, await ReadShaAsync(OpenDeltaLayout(migrated), i => migrated.Objects[i].Key, storage));
                }

                // Shrink away two live ordinals without writing any unchanged
                // bytes, then reintroduce those ordinals in G5. The generation
                // floor advances across removal; previous origin references stay exact.
                const long shrink = 16L * 1024 * 1024;
                using var smaller = await V8DeltaSavePreparation.PrepareAsync(finalLayout, draft.Intent.SaveId,
                    Guid.NewGuid(), shrink, [], (_, _, _) => throw new InvalidOperationException("No chunk should change."),
                    group, pin, communication, enrollment.Salt, 1, login.Token);
                Assert.Empty(smaller.ChangedCiphertext);
                await using (var shrinkDb = Open())
                {
                    var stage = new V8DeltaCommittedStore(shrinkDb, storage, pin);
                    await stage.BeginAsync(smaller.Intent, login.Token);
                    Assert.Equal(smaller.Intent.Target, await stage.FinalizeAsync(smaller.Intent, login.Token));
                }
                Assert.Equal(keysBeforeRetry, (await storage.ListAsync()).OrderBy(k => k, StringComparer.Ordinal));
                await using var shrinkRead = Open();
                var shrunk = Assert.IsType<V8DeltaCommitted>(await new V8DeltaCommittedStore(shrinkRead, storage, pin).DescribeOwnAsync(smaller.Intent.Target));
                Assert.Equal(4, shrunk.Intent.Target.ContentGeneration);
                Assert.Equal(16, shrunk.Objects.Count);
                Assert.Equal(3, shrunk.Objects[1].OriginKind);
                Assert.Equal(draft.Intent.SaveId, shrunk.Objects[1].OriginSaveId);
                var shrunkLayout = OpenDeltaLayout(shrunk);
                V8DeltaDraftPlan? growPlan = null;
                int stageCount = 0;
                var grown = await V8DeltaSavePreparation.PrepareStreamingAsync(shrunkLayout, smaller.Intent.SaveId, Guid.NewGuid(),
                    finalLength, [0, 16, 17], (ordinal, length, _) => ValueTask.FromResult(Pattern(ordinal, length)),
                    async (chunk, body, token) =>
                    {
                        Assert.NotNull(growPlan);
                        Assert.Equal(3, chunk.Revision);
                        byte[] exact = body.ToArray();
                        try
                        {
                            await using var stageDb = Open();
                            var service = new V8DeltaCommittedStore(stageDb, storage, pin);
                            if (stageCount == 0)
                            {
                                using var misSized = new MemoryStream(exact, writable: false);
                                await Assert.ThrowsAsync<InvalidDataException>(() => service.StageDraftChunkAsync(growPlan.Target,
                                    growPlan.SaveId, chunk with { CiphertextLength = chunk.CiphertextLength - 1 }, misSized, token));
                                Assert.Equal(0, misSized.Position);
                                using var shortBody = new MemoryStream(exact, 0, exact.Length - 1, writable: false);
                                await Assert.ThrowsAsync<EndOfStreamException>(() => service.StageDraftChunkAsync(growPlan.Target,
                                    growPlan.SaveId, chunk, shortBody, token));
                                using var conflicting = new MemoryStream(exact, writable: false);
                                await Assert.ThrowsAsync<InvalidDataException>(() => service.StageDraftChunkAsync(growPlan.Target,
                                    growPlan.SaveId, chunk with { CiphertextSha256 = new string('0', 64) }, conflicting, token));
                                Assert.Equal(0, conflicting.Position);
                            }
                            using var stream = new FragmentedCiphertext(exact);
                            await service.StageDraftChunkAsync(growPlan.Target, growPlan.SaveId, chunk, stream, token);
                            Assert.Equal(exact.Length, stream.Consumed);
                            var keys = (await storage.ListAsync()).OrderBy(k => k, StringComparer.Ordinal).ToArray();
                            await using var restarted = Open();
                            using var retryBody = new MemoryStream(exact, writable: false);
                            await new V8DeltaCommittedStore(restarted, storage, pin).StageDraftChunkAsync(growPlan.Target,
                                growPlan.SaveId, chunk, retryBody, token);
                            Assert.Equal(keys, (await storage.ListAsync()).OrderBy(k => k, StringComparer.Ordinal));
                            stageCount++;
                        }
                        finally { CryptographicOperations.ZeroMemory(exact); }
                    }, group, pin, communication, enrollment.Salt, 1, login.Token, async (plan, token) =>
                    {
                        growPlan = plan;
                        await using (var firstDraftDb = Open())
                            await new V8DeltaCommittedStore(firstDraftDb, storage, pin).BeginDraftAsync(plan, token);
                        await using var resumed = Open();
                        var service = new V8DeltaCommittedStore(resumed, storage, pin);
                        await service.BeginDraftAsync(plan, token);
                        await Assert.ThrowsAsync<InvalidDataException>(() => service.BeginDraftAsync(plan with { SaveId = Guid.NewGuid() }, token));
                        Assert.Equal(1, await resumed.Set<V8DeltaDraftRecord>().CountAsync(token));
                        Assert.Equal(3, await resumed.Set<V8DeltaDraftChunkRecord>().CountAsync(token));
                        Assert.Equal(0, await resumed.Set<V8DeltaAdmissionRecord>().CountAsync(r => r.SaveId == plan.SaveId, token));
                        await using (var rollbackAttempt = Open())
                            await VerifyLegacyDowngradeDeniedAsync(rollbackAttempt, pg ? "20261225233959_V8RepeatedDifferentialManifest" : "20261225233955_V8RepeatedDifferentialManifest", token);
                        Assert.Equal(1, await resumed.Set<V8DeltaDraftRecord>().CountAsync(token));
                        Assert.Empty(await resumed.Database.GetPendingMigrationsAsync(token));
                        Assert.Equal(4L, (await resumed.V8VolumeAuthorities.AsNoTracking().SingleAsync(token)).CatalogRevision);
                        Assert.NotNull(await service.DescribeOwnAsync(smaller.Intent.Target, token));
                        Assert.Null(await service.DescribeOwnAsync(plan.Target, token));
                        var visibleName = await VerifyListedNameAsync(resumed, storage, 4);
                        var blockedRename = V8NamespaceRecords.Seal("draft-blocked-rename.bin", group, visibleName.Mutation with
                        {
                            NodeRevision = 2, ContentGeneration = 4, OperationId = Guid.NewGuid()
                        }, pin, communication, enrollment.Salt, 1);
                        var blockedUnlink = V8NamespaceRecords.SealRootUnlink(visibleName, 4, Guid.NewGuid(), pin,
                            communication, enrollment.Salt, 1);
                        await using (var attempt = Open())
                            Assert.Equal(V8DescriptorWriteResult.Conflict, await new V8RootNoReplaceRenameStore(attempt)
                                .RenameFirstRootFileAsync(owner, visibleName, blockedRename, token));
                        await using (var attempt = Open())
                            Assert.Equal(V8DescriptorWriteResult.Conflict, await new V8RootFileUnlinkStore(attempt)
                                .UnlinkAsync(owner, blockedUnlink, token));
                        await Assert.ThrowsAsync<InvalidDataException>(() => V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(
                            resumed, storage, new(scope.DeploymentId, scope.VolumeId, 1, 4), pin, token));
                    });
                Assert.Equal(3, stageCount);
                Assert.All(grown.Chunks.Where(c => c.Changed), c => Assert.Equal(3, c.Revision));
                await using (var preConversion = Open())
                {
                    Assert.Equal(3, await preConversion.Set<V8DeltaDraftChunkRecord>().CountAsync(r => r.CiphertextSha256 != null));
                    Assert.Equal(0, await preConversion.Set<V8DeltaAdmissionRecord>().CountAsync(r => r.SaveId == grown.SaveId));
                    var changedHash = grown.Chunks.Select(c => c.Ordinal == 0
                        ? c with { CiphertextSha256 = new string('0', 64) } : c).ToArray();
                    await Assert.ThrowsAsync<InvalidDataException>(() => new V8DeltaCommittedStore(preConversion, storage, pin)
                        .FinalizeDraftAsync(grown with { Chunks = changedHash }, login.Token));
                    var compact = V8DeltaDraftFinalHeader.FromIntent(grown);
                    await Assert.ThrowsAsync<InvalidDataException>(() => new V8DeltaCommittedStore(preConversion, storage, pin)
                        .FinalizeCompactDraftAsync(compact with { BaselineSaveId = Guid.NewGuid() }, login.Token));
                    byte[] altered = compact.EncryptedMetadata.ToArray();
                    altered[^1] ^= 1;
                    await Assert.ThrowsAsync<InvalidDataException>(() => new V8DeltaCommittedStore(preConversion, storage, pin)
                        .FinalizeCompactDraftAsync(compact with { EncryptedMetadata = altered }, login.Token));
                    Assert.Equal(1, await preConversion.Set<V8DeltaDraftRecord>().CountAsync());
                }
                Console.WriteLine("V8_DELTA_DURABLE_DRAFT_STAGE_REPLAY ONE_AT_A_TIME CONFLICT_DENIED PAIR_BLOCKED DOWNGRADE_DENIED RENAME_UNLINK_DENIED");
                await using (var commitG5 = Open())
                {
                    var service = new V8DeltaCommittedStore(commitG5, storage, pin);
                    var compact = V8DeltaDraftFinalHeader.FromIntent(grown);
                    Assert.Equal(grown.Target, await service.FinalizeCompactDraftAsync(compact, login.Token));
                    Assert.Equal(grown.Target, await service.FinalizeCompactDraftAsync(compact, login.Token));
                    await Assert.ThrowsAsync<InvalidDataException>(() => service.FinalizeCompactDraftAsync(
                        compact with { Length = compact.Length - 1 }, login.Token));
                    Console.WriteLine("V8_DELTA_COMPACT_FINAL_RECONSTRUCTED EXACT_REPLAY MISMATCH_DENIED");
                    // Retrying old operation IDs returns their historical exact
                    // result, not a new publication or the current generation.
                    Assert.Equal(draft.Intent.Target, await service.FinalizeAsync(draft.Intent, login.Token));
                    Assert.Equal(smaller.Intent.Target, await service.FinalizeAsync(smaller.Intent, login.Token));
                }
                await using var latestDb = Open();
                Assert.Empty(await latestDb.Set<V8DeltaDraftRecord>().ToArrayAsync());
                Assert.Empty(await latestDb.Set<V8DeltaDraftChunkRecord>().ToArrayAsync());
                Assert.Equal(growPlan!.ReservedCiphertextBytes,
                    (await latestDb.Set<V8DeltaAdmissionRecord>().SingleAsync(r => r.SaveId == grown.SaveId)).ReservedCiphertextBytes);
                Assert.Equal(5, await latestDb.Set<V8SaveOperationReceipt>().CountAsync());
                Assert.Equal(5L, (await latestDb.V8VolumeAuthorities.AsNoTracking().SingleAsync()).CatalogRevision);
                var latestStore = new V8DeltaCommittedStore(latestDb, storage, pin);
                Assert.Null(await latestStore.DescribeOwnAsync(smaller.Intent.Target));
                var newest = Assert.IsType<V8DeltaCommitted>(await latestStore.DescribeOwnAsync(grown.Target));
                Assert.Equal(3, newest.History.Count);
                Assert.Equal(3, newest.Objects[16].Revision);
                Assert.Equal(3, newest.Objects[17].Revision);
                Assert.Equal(1, newest.Objects[1].Revision);
                Assert.Equal(draft.Intent.SaveId, newest.Objects[1].OriginSaveId);
                Assert.Null(await latestStore.ReadOwnChunkAsync(grown.Target, 16, 0));
                Assert.Equal(keysBeforeRetry.Length + 3, (await storage.ListAsync()).Count);
                Assert.Equal(finalSha, await ReadShaAsync(OpenDeltaLayout(newest), i => newest.Objects[i].Key, storage));
                Assert.Equal(V8AtomicNamedCreate.Digest(await VerifyListedNameAsync(afterPair, afterObjects, 2)),
                    V8AtomicNamedCreate.Digest(await VerifyListedNameAsync(latestDb, storage, 5)));
                await RestoreCopyAsync("delta5");
                var latestObjects = new LocalStorageProvider(Path.Combine(root.FullName, "restore-delta5-objects"), enableImmutableCreate: true);
                var latestCopy = await V8PairedSnapshotVerifier.CopyVerifiedSignedNamespaceAsync(latestDb, storage,
                    latestObjects, new(scope.DeploymentId, scope.VolumeId, 1, 5), pin, login.Token);
                await using var latestPair = Open(phase: "delta5");
                Assert.Equal(latestCopy, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(latestPair, latestObjects,
                    new(scope.DeploymentId, scope.VolumeId, 1, 5), pin));
                var historyCommands = new HistoryQueryCounter();
                await using var countedPair = Open(phase: "delta5", commandInterceptor: historyCommands);
                var latestRestored = Assert.IsType<V8DeltaCommitted>(
                    await new V8DeltaCommittedStore(countedPair, latestObjects, pin).DescribeOwnAsync(grown.Target));
                Assert.Equal(3, latestRestored.History.Count);
                Assert.Equal(1, historyCommands.ChunkQueries);
                Assert.Equal(1, historyCommands.HistoryReceiptQueries);
                Assert.Equal(finalSha, await ReadShaAsync(OpenDeltaLayout(latestRestored), i => latestRestored.Objects[i].Key, latestObjects));
                Console.WriteLine($"V8_DELTA_HISTORY_{(seaweed ? "PG_SEAWEED" : "SQLITE")}_G5 BATCH_CHUNKS=1 BATCH_RECEIPTS=1 FULL_SHA={Convert.ToHexString(finalSha)}");
                // A first root rename updates only the signed namespace, not the
                // immutable file generation or bytes. A later differential save
                // must preserve that rename and verify the original signed anchor.
                var oldName = await VerifyListedNameAsync(latestDb, storage, 5);
                // Independent G5 terminal unlink keeps all committed objects
                // and history for the stopped paired verifier but hides the path.
                await RestoreCopyAsync("deltaunlink");
                var unlink = V8NamespaceRecords.SealRootUnlink(oldName, 5, Guid.NewGuid(), pin,
                    communication, enrollment.Salt, 1);
                var unlinkKeys = (await latestObjects.ListAsync(null)).OrderBy(k => k, StringComparer.Ordinal).ToArray();
                await using (var deleting = Open(phase: "deltaunlink"))
                    Assert.Equal(V8DescriptorWriteResult.Written, await new V8RootFileUnlinkStore(deleting).UnlinkAsync(owner, unlink));
                await using (var replayUnlink = Open(phase: "deltaunlink"))
                    Assert.Equal(V8DescriptorWriteResult.AlreadyWritten, await new V8RootFileUnlinkStore(replayUnlink).UnlinkAsync(owner, unlink));
                await using (var terminalDb = Open(phase: "deltaunlink"))
                {
                    Assert.Null(await new V8DeltaCommittedStore(terminalDb, latestObjects, pin).DescribeOwnAsync(grown.Target));
                    var hidden = Assert.IsType<V8NamespaceSnapshot>(await new V8NamespaceReadService(terminalDb, latestObjects)
                        .ListAsync(scope.DeploymentId, scope.VolumeId, scope.KeyEpoch, owner, null, login.Token));
                    Assert.Empty(hidden.Entries);
                    Assert.Equal(6, hidden.CatalogRevision);
                    Assert.Equal(unlinkKeys, (await latestObjects.ListAsync(null)).OrderBy(k => k, StringComparer.Ordinal));
                    var terminalObjects = new LocalStorageProvider(Path.Combine(root.FullName, "restore-terminal-objects"), enableImmutableCreate: true);
                    var terminalCopy = await V8PairedSnapshotVerifier.CopyVerifiedSignedNamespaceAsync(terminalDb, latestObjects,
                        terminalObjects, new(scope.DeploymentId, scope.VolumeId, 1, 6), pin, login.Token);
                    Assert.Equal(terminalCopy, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(terminalDb, terminalObjects,
                        new(scope.DeploymentId, scope.VolumeId, 1, 6), pin));
                    Assert.Equal(latestCopy.ReferencedCiphertextSetSha256, terminalCopy.ReferencedCiphertextSetSha256);
                    Console.WriteLine($"V8_DELTA_{(seaweed ? "PG_SEAWEED" : "SQLITE")}_TERMINAL_UNLINK_PAIR_RETAINED OBJECTS={terminalCopy.Objects} G5 HIDDEN=1");
                }
                var proposed = V8NamespaceRecords.Seal("renamed-differential.bin", group, oldName.Mutation with
                {
                    NodeRevision = 2, ContentGeneration = 5, OperationId = Guid.NewGuid()
                }, pin, communication, enrollment.Salt, 1);
                int beforeRenameCount = (await storage.ListAsync()).Count;
                // A disposable G5 copy with admitted but unfinished next save
                // refuses the rename; no catalog revision or objects change.
                await RestoreCopyAsync("renamepending");
                await using (var pending = Open(phase: "renamepending"))
                {
                    using var pendingSave = await V8DeltaSavePreparation.PrepareAsync(OpenDeltaLayout(newest), grown.SaveId,
                        Guid.NewGuid(), finalLength, [0], (ordinal, length, _) => ValueTask.FromResult(Pattern(ordinal, length)),
                        group, pin, communication, enrollment.Salt, 1, login.Token);
                    await new V8DeltaCommittedStore(pending, latestObjects, pin).BeginAsync(pendingSave.Intent, login.Token);
                    Assert.Equal(V8DescriptorWriteResult.Conflict,
                        await new V8RootNoReplaceRenameStore(pending).RenameFirstRootFileAsync(owner, oldName, proposed));
                    Assert.Equal(5L, (await pending.V8VolumeAuthorities.AsNoTracking().SingleAsync()).CatalogRevision);
                }
                await using (var renaming = Open())
                    Assert.Equal(V8DescriptorWriteResult.Written,
                        await new V8RootNoReplaceRenameStore(renaming).RenameFirstRootFileAsync(owner, oldName, proposed));
                await using (var replay = Open())
                    Assert.Equal(V8DescriptorWriteResult.AlreadyWritten,
                        await new V8RootNoReplaceRenameStore(replay).RenameFirstRootFileAsync(owner, oldName, proposed));
                Assert.Equal(beforeRenameCount, (await storage.ListAsync()).Count);
                await using var renamedDb = Open();
                var renamed = Assert.IsType<V8DeltaCommitted>(await new V8DeltaCommittedStore(renamedDb, storage, pin).DescribeOwnAsync(grown.Target));
                using var afterRenameSave = await V8DeltaSavePreparation.PrepareAsync(OpenDeltaLayout(renamed), grown.SaveId, Guid.NewGuid(),
                    finalLength, [0], (ordinal, length, _) => ValueTask.FromResult(Pattern(ordinal, length)), group, pin, communication,
                    enrollment.Salt, 1, login.Token);
                await using (var savingRenamed = Open())
                    Assert.Equal(afterRenameSave.Intent.Target, await new V8DeltaCommittedStore(savingRenamed, storage, pin)
                        .StageAndPublishAsync(afterRenameSave, login.Token));
                await using var named6Db = Open();
                var named6 = Assert.IsType<V8DeltaCommitted>(await new V8DeltaCommittedStore(named6Db, storage, pin).DescribeOwnAsync(afterRenameSave.Intent.Target));
                Assert.Equal(finalSha, await ReadShaAsync(OpenDeltaLayout(named6), i => named6.Objects[i].Key, storage));
                await RestoreCopyAsync("renameddelta");
                var named6Objects = new LocalStorageProvider(Path.Combine(root.FullName, "restore-renameddelta-objects"), enableImmutableCreate: true);
                var named6Copy = await V8PairedSnapshotVerifier.CopyVerifiedSignedNamespaceAsync(named6Db, storage,
                    named6Objects, new(scope.DeploymentId, scope.VolumeId, 1, 7), pin, login.Token);
                await using var named6Pair = Open(phase: "renameddelta");
                Assert.Equal(named6Copy, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(named6Pair, named6Objects,
                    new(scope.DeploymentId, scope.VolumeId, 1, 7), pin));
                var renamedSnapshot = Assert.IsType<V8NamespaceSnapshot>(await new V8NamespaceReadService(named6Pair, named6Objects)
                    .ListAsync(scope.DeploymentId, scope.VolumeId, scope.KeyEpoch, owner, null, login.Token));
                var renamedListing = V8NamespaceProjection.Open(renamedSnapshot, scope.DeploymentId, scope.VolumeId, scope.KeyEpoch,
                    pin, enrollment.Card, group);
                var renamedEntry = Assert.Single(renamedListing.Entries);
                Assert.Equal("renamed-differential.bin", renamedEntry.RelativePath);
                Assert.Equal(afterRenameSave.Intent.Target, renamedEntry.FileScope);
                Assert.Equal(proposed.Mutation, renamedEntry.AuthenticatedName!.Mutation);
                var renamedRestored = Assert.IsType<V8DeltaCommitted>(await new V8DeltaCommittedStore(named6Pair, named6Objects, pin)
                    .DescribeOwnAsync(afterRenameSave.Intent.Target));
                Assert.Equal(finalSha, await ReadShaAsync(OpenDeltaLayout(renamedRestored), i => renamedRestored.Objects[i].Key, named6Objects));
                Assert.Equal(latestCopy, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(latestPair, latestObjects,
                    new(scope.DeploymentId, scope.VolumeId, 1, 5), pin));
                Console.WriteLine($"V8_DELTA_{(seaweed ? "PG_SEAWEED" : "SQLITE")}_RENAMED_G6_RESTORE_FULL_SHA {Convert.ToHexString(finalSha)} BYTES={finalLength} NAME_REVISION=2 PRIOR_G5_VERIFIED");

                // Delete after a verified rename and a later G6 publication.
                // The exact initial G1 anchor and the first signed rename must
                // outlive the live node, and every paired object remains retained.
                await RestoreCopyAsync("renamedunlink");
                var renamedProof = V8NamespaceRecords.SealRootUnlink(proposed, 6, Guid.NewGuid(), pin,
                    communication, enrollment.Salt, 1);
                var obsoleteProof = V8NamespaceRecords.SealRootUnlink(proposed, 5, Guid.NewGuid(), pin,
                    communication, enrollment.Salt, 1);
                var oldNameProof = V8NamespaceRecords.SealRootUnlink(oldName, 6, Guid.NewGuid(), pin,
                    communication, enrollment.Salt, 1);
                var renamedUnlinkKeys = (await named6Objects.ListAsync(null)).OrderBy(k => k, StringComparer.Ordinal).ToArray();
                await using (var deletingRenamed = Open(phase: "renamedunlink"))
                {
                    var unlinkStore = new V8RootFileUnlinkStore(deletingRenamed);
                    Assert.Equal(V8DescriptorWriteResult.Conflict, await unlinkStore.UnlinkAsync(owner, obsoleteProof));
                    Assert.Equal(V8DescriptorWriteResult.Conflict, await unlinkStore.UnlinkAsync(owner, oldNameProof));
                    Assert.Equal(V8DescriptorWriteResult.Written, await unlinkStore.UnlinkAsync(owner, renamedProof));
                }
                await using (var replayDeleted = Open(phase: "renamedunlink"))
                    Assert.Equal(V8DescriptorWriteResult.AlreadyWritten,
                        await new V8RootFileUnlinkStore(replayDeleted).UnlinkAsync(owner, renamedProof));
                await using (var historicalRename = Open(phase: "renamedunlink"))
                    Assert.Equal(V8DescriptorWriteResult.AlreadyWritten,
                        await new V8RootNoReplaceRenameStore(historicalRename).RenameFirstRootFileAsync(owner, oldName, proposed));
                await using (var renamedTerminalDb = Open(phase: "renamedunlink"))
                {
                    Assert.Empty(await renamedTerminalDb.Set<V8NamespaceNodeRecord>().ToArrayAsync());
                    Assert.Single(await renamedTerminalDb.Set<V8NamespaceRenameReceiptRecord>().ToArrayAsync());
                    Assert.Single(await renamedTerminalDb.Set<V8NamespaceFileTombstoneRecord>().ToArrayAsync());
                    Assert.Null(await new V8DeltaCommittedStore(renamedTerminalDb, named6Objects, pin)
                        .DescribeOwnAsync(afterRenameSave.Intent.Target));
                    var hidden = Assert.IsType<V8NamespaceSnapshot>(await new V8NamespaceReadService(renamedTerminalDb, named6Objects)
                        .ListAsync(scope.DeploymentId, scope.VolumeId, scope.KeyEpoch, owner, null, login.Token));
                    Assert.Empty(hidden.Entries);
                    Assert.Equal(8L, hidden.CatalogRevision);
                    Assert.Equal(renamedUnlinkKeys, (await named6Objects.ListAsync(null)).OrderBy(k => k, StringComparer.Ordinal));
                    var terminalObjects = new LocalStorageProvider(Path.Combine(root.FullName, "restore-renamed-terminal-objects"),
                        enableImmutableCreate: true);
                    var terminal = await V8PairedSnapshotVerifier.CopyVerifiedSignedNamespaceAsync(renamedTerminalDb, named6Objects, terminalObjects,
                        new(scope.DeploymentId, scope.VolumeId, 1, 8), pin, login.Token);
                    Assert.Equal(terminal, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(renamedTerminalDb, terminalObjects,
                        new(scope.DeploymentId, scope.VolumeId, 1, 8), pin));
                    Assert.Equal(named6Copy.ReferencedCiphertextSetSha256, terminal.ReferencedCiphertextSetSha256);
                    Assert.Equal(named6Copy.Objects, terminal.Objects);
                    await using (var downgrade = Open(phase: "renamedunlink"))
                        await VerifyLegacyDowngradeDeniedAsync(downgrade, pg ? "20261226013733_V8DifferentialDraftReservation" : "20261226013704_V8DifferentialDraftReservation", login.Token);
                    Assert.Single(await renamedTerminalDb.Set<V8NamespaceRenameReceiptRecord>().ToArrayAsync());
                    Console.WriteLine($"V8_DELTA_{(seaweed ? "PG_SEAWEED" : "SQLITE")}_RENAMED_G6_TERMINAL_PAIR_RETAINED OBJECTS={terminal.Objects} HIDDEN=1 NAME_REVISION=2");
                    // An altered historical frame must invalidate the otherwise
                    // intact retired object's paired verification and listing.
                    await renamedTerminalDb.Set<V8NamespaceRenameReceiptRecord>().ExecuteUpdateAsync(
                        u => u.SetProperty(r => r.NewAuthenticatedName, r => r.PreviousAuthenticatedName));
                    Assert.Null(await new V8NamespaceReadService(renamedTerminalDb, terminalObjects)
                        .ListAsync(scope.DeploymentId, scope.VolumeId, scope.KeyEpoch, owner, null, login.Token));
                    await Assert.ThrowsAsync<InvalidDataException>(() => V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(
                        renamedTerminalDb, terminalObjects, new(scope.DeploymentId, scope.VolumeId, 1, 8), pin));
                }

                // A disposable copy with inconsistent historical reference
                // metadata is not a verified signed pair, even if its current
                // generation's referenced objects remain complete.
                var historicalRow = latestPair.Set<V8DeltaChunkRecord>()
                    .Where(r => r.SaveId == draft.Intent.SaveId && r.Ordinal == 16);
                byte[] originalHistoricalHash = await historicalRow.AsNoTracking().Select(r => r.CiphertextSha256).SingleAsync();
                Assert.Equal(1, await historicalRow.ExecuteUpdateAsync(u => u.SetProperty(r => r.CiphertextSha256, new byte[32])));
                Assert.Null(await new V8DeltaCommittedStore(latestPair, latestObjects, pin).DescribeOwnAsync(grown.Target));
                await Assert.ThrowsAsync<InvalidDataException>(() => V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(
                    latestPair, latestObjects, new(scope.DeploymentId, scope.VolumeId, 1, 5), pin));
                Assert.Equal(1, await historicalRow.ExecuteUpdateAsync(u => u.SetProperty(r => r.CiphertextSha256, originalHistoricalHash)));
                Assert.NotNull(await new V8DeltaCommittedStore(latestPair, latestObjects, pin).DescribeOwnAsync(grown.Target));
                // Remove just one historical metadata row from the disposable
                // restored database; every immutable object remains intact.
                Assert.Equal(1, await historicalRow.ExecuteDeleteAsync());
                Assert.Null(await new V8DeltaCommittedStore(latestPair, latestObjects, pin).DescribeOwnAsync(grown.Target));
                await Assert.ThrowsAsync<InvalidDataException>(() => V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(
                    latestPair, latestObjects, new(scope.DeploymentId, scope.VolumeId, 1, 5), pin));
                Console.WriteLine($"V8_DELTA_HISTORY_{(seaweed ? "PG_SEAWEED" : "SQLITE")}_HISTORICAL_HASH_AND_MISSING_ROW_DENIED");
                Assert.Equal(report, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(finalPair, finalObjects,
                    new(scope.DeploymentId, scope.VolumeId, 1, 3), pin));
                Assert.Equal(finalSha, await ReadShaAsync(finalLayout, i => restored.Objects[i].Key, finalObjects));
                Console.WriteLine($"V8_DELTA_{(seaweed ? "PG_SEAWEED" : "SQLITE")}_REPEATED_G5_RESTORED_FULL_SHA {Convert.ToHexString(finalSha)} BYTES={finalLength} REMOVED=2 REINTRODUCED=2 REVISION=3 PRIOR_G3_VERIFIED");

                V8AuthenticatedFileReadDescriptor OpenDeltaLayout(V8DeltaCommitted value)
                {
                    byte[] verified = Assert.IsType<byte[]>(V8ConferredFileVerification.VerifyMetadata(value.Intent.Target,
                        pin, enrollment.Card, value.Intent.OwnerProof, value.Intent.EncryptedMetadata));
                    return V8ReadManifestCommitment.OpenVerifiedLayout(value.Intent.Target, verified, value.Intent.Dek, group,
                        value.Objects.Select(c => new V8PinnedChunkMetadata(c.Ordinal, c.Revision, c.Sha256)).ToArray());
                }

                // Tamper only with the disposable independent restore. A valid
                // signed manifest cannot be redirected to a different origin.
                await finalPair.Set<V8DeltaChunkRecord>().Where(r => r.Ordinal == 0)
                    .ExecuteUpdateAsync(u => u.SetProperty(r => r.OriginSaveId, Guid.NewGuid()));
                Assert.Null(await new V8DeltaCommittedStore(finalPair, finalObjects, pin).DescribeOwnAsync(draft.Intent.Target));
                await Assert.ThrowsAsync<InvalidDataException>(() => V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(
                    finalPair, finalObjects, new(scope.DeploymentId, scope.VolumeId, 1, 3), pin));
                Console.WriteLine($"V8_DELTA_{(seaweed ? "PG_SEAWEED" : "SQLITE")}_STREAM_STAGE_RESTART_FULL_SHA {Convert.ToHexString(finalSha)} BYTES={finalLength} CHANGED=14");
                Console.WriteLine($"V8_DELTA_{(seaweed ? "PG_SEAWEED" : "SQLITE")}_ATOMIC_REPLAY_PAIRED_FULL_SHA {Convert.ToHexString(finalSha)} BYTES={finalLength} REUSED=4 CHANGED=14 PRIOR_G2_VERIFIED");
            }
            else if (named)
            {
                // The second private sequential replacement uses the exact
                // previous signed G2 marker, without relaxing retained quota.
                var next = new V8SequentialReservation(new(scope, 3), Guid.NewGuid(),
                    2 * 1024 * 1024 + 37, V8SequentialSavePreparation.PlainChunkLimit);
                var second = new TestTransport(addAbort => Open(addAbort), storage, owner, scope, pin,
                    named: true, enableSecondNamedReplacement: true);
                using var nextSource = new GeneratedBytes(next.Length, seed: 73);
                var completed = await V8SequentialSavePreparation.SaveAsync(next, nextSource, group,
                    pin, communication, enrollment.Salt, 1, second);
                Assert.Equal(next.Target, completed.Published);
                Assert.True(second.AbortVerified);
                Assert.Equal(2, second.RetryCount);

                await using (var fresh = Open())
                {
                    Assert.Equal(2, await fresh.Set<V8SequentialAdmissionRecord>().CountAsync());
                    Assert.Equal(3, await fresh.Set<V8SaveOperationReceipt>().CountAsync());
                    Assert.Equal(3L, (await fresh.V8VolumeAuthorities.AsNoTracking().SingleAsync()).CatalogRevision);
                    var current = new V8SequentialCommittedReadService(fresh);
                    Assert.IsType<V8SequentialCommitIntent>(await current.DescribeNamedOwnAsync(next.Target, pin));
                    Assert.Equal(next.Target, Assert.IsType<V8SequentialCommitIntent>(
                        await current.DescribeNamedOwnForAccountAsync(next.Target, owner)).Reservation.Target);
                    Assert.Equal(3, (await fresh.Set<V8SequentialOrdinalRecord>().CountAsync(x => x.SaveId == next.SaveId)));
                }

                await RestoreCopyAsync("third");
                var thirdObjects = new LocalStorageProvider(Path.Combine(root.FullName, "restore-third-objects"),
                    enableImmutableCreate: true);
                for (int ordinal = 0; ordinal < 3; ordinal++)
                    await CopyObjectAsync(V8SequentialStagingService.ObjectKey(next, ordinal), thirdObjects);
                await using var thirdPair = Open(phase: "third");
                Assert.Equal(3, (await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(thirdPair, thirdObjects,
                    new(scope.DeploymentId, scope.VolumeId, 1, 3), pin)).Objects);
                var g1Name = await VerifyListedNameAsync(beforePair, beforeObjects, 1);
                var g2Name = await VerifyListedNameAsync(afterPair, afterObjects, 2);
                var g3Name = await VerifyListedNameAsync(thirdPair, thirdObjects, 3);
                Assert.Equal(V8AtomicNamedCreate.Digest(g1Name), V8AtomicNamedCreate.Digest(g3Name));
                Assert.Equal(V8AtomicNamedCreate.Digest(g2Name), V8AtomicNamedCreate.Digest(g3Name));
                var final = Assert.IsType<V8SequentialCommitIntent>(
                    await new V8SequentialCommittedReadService(thirdPair).DescribeNamedOwnAsync(next.Target, pin));
                var finalVerified = V8ConferredFileVerification.VerifyMetadata(next.Target, pin, enrollment.Card,
                    final.OwnerProof, final.EncryptedMetadata);
                Assert.NotNull(finalVerified);
                var finalLayout = V8ReadManifestCommitment.OpenVerifiedLayout(next.Target, finalVerified,
                    final.Dek, group, final.Objects.Select(item => new V8PinnedChunkMetadata(item.Ordinal, 0,
                        item.CiphertextSha256)).ToArray());
                byte[] finalSha = await ReadShaAsync(finalLayout,
                    ix => V8SequentialStagingService.ObjectKey(next, ix), thirdObjects);
                using var finalExpected = new GeneratedBytes(next.Length, seed: 73);
                Assert.Equal(SHA256.HashData(finalExpected), finalSha);
                Assert.NotEqual(sha, finalSha);

                // Previously restored G1 and G2 remain independently readable;
                // old source ciphertext objects also remain byte-for-byte intact.
                Assert.Equal(SHA256.HashData(old),
                    await ReadShaAsync(oldLayout, ix => retainedOld.Key(scope, ix), beforeObjects));
                Assert.Equal(sha, await ReadShaAsync(layout,
                    ix => V8SequentialStagingService.ObjectKey(request, ix), afterObjects));
                foreach (var item in sealedIntent.Objects)
                {
                    byte[] retained = Assert.IsType<byte[]>(await storage.ReadAsync(
                        V8SequentialStagingService.ObjectKey(request, item.Ordinal), default));
                    Assert.Equal(item.CiphertextSha256, Convert.ToHexString(SHA256.HashData(retained)));
                }
                foreach (var item in retainedOld.Chunks)
                {
                    byte[] retained = Assert.IsType<byte[]>(await storage.ReadAsync(retainedOld.Key(scope, item.Ordinal)));
                    Assert.Equal(item.Sha256, SHA256.HashData(retained));
                }
                if (seaweed)
                {
                    // The disposable source prefix still contains all three immutable
                    // generations; independently restored pairs are local copies.
                    var expectedKeys = retainedOld.Chunks.Select(item => retainedOld.Key(scope, item.Ordinal))
                        .Concat(sealedIntent.Objects.Select(item => V8SequentialStagingService.ObjectKey(request, item.Ordinal)))
                        .Concat(final.Objects.Select(item => V8SequentialStagingService.ObjectKey(next, item.Ordinal)))
                        .OrderBy(key => key, StringComparer.Ordinal).ToArray();
                    var actualKeys = (await storage.ListAsync()).OrderBy(key => key, StringComparer.Ordinal).ToArray();
                    Assert.Equal(11, expectedKeys.Length);
                    Assert.Equal(expectedKeys, actualKeys);
                    Console.WriteLine($"V8_SEQ_NAMED_G3_PG_SEAWEED_SOURCE_LOCAL_RESTORES_FULL_SHA {Convert.ToHexString(finalSha)} RETAINED {actualKeys.Length}");
                }
                else
                    Console.WriteLine($"V8_SEQ_NAMED_G3_{(pg ? "PG" : "SQLITE")}_RESTORED_FULL_SHA {Convert.ToHexString(finalSha)}");

                // A further replacement exercises the bounded completed-lineage
                // accounting without releasing old physical bytes or changing
                // the default two-reservation rule.
                var fourth = new V8SequentialReservation(new(scope, 4), Guid.NewGuid(),
                    V8SequentialSavePreparation.MaxPlainLength, V8SequentialSavePreparation.PlainChunkLimit);
                await using (var unchanged = Open())
                {
                    await Assert.ThrowsAsync<InvalidDataException>(() =>
                        new V8SequentialStagingService(unchanged, storage, owner).CreateAsync(fourth));
                    Assert.Equal(2, await unchanged.Set<V8SequentialAdmissionRecord>().CountAsync());
                }
                var extended = new TestTransport(addAbort => Open(addAbort), storage, owner, scope, pin,
                    named: true, enableBoundedNamedHistory: true);
                using var fourthSource = new GeneratedBytes(fourth.Length, seed: 97);
                var fourthResult = await V8SequentialSavePreparation.SaveAsync(fourth, fourthSource, group,
                    pin, communication, enrollment.Salt, 1, extended);
                Assert.Equal(fourth.Target, fourthResult.Published);
                Assert.True(extended.AbortVerified);
                Assert.Equal(2, extended.RetryCount);
                await using (var fresh = Open())
                {
                    var all = await fresh.Set<V8SequentialAdmissionRecord>().AsNoTracking().OrderBy(a => a.ExpectedGeneration).ToArrayAsync();
                    Assert.Equal(3, all.Length);
                    Assert.Equal(new long[] { 1, 2, 3 }, all.Select(a => a.ExpectedGeneration));
                    Assert.All(all, a => Assert.NotNull(a.ReadyCommitSha256));
                    Assert.Equal(all.Sum(a => a.ExpectedPlaintextLength + Math.Max(1,
                        (a.ExpectedPlaintextLength + V8SequentialSavePreparation.PlainChunkLimit - 1) /
                            V8SequentialSavePreparation.PlainChunkLimit) * E2eeCrypto.ChunkOverhead + E2eeCrypto.SaltSize),
                        all.Sum(a => a.ReservedCiphertextBytes));
                    Assert.True(all.Sum(a => a.ReservedCiphertextBytes) <= V8SequentialStagingService.MaxReservedBytesPerVolume);
                    Assert.Equal(4, await fresh.Set<V8SaveOperationReceipt>().CountAsync());
                    Assert.Equal(4L, (await fresh.V8VolumeAuthorities.AsNoTracking().SingleAsync()).CatalogRevision);
                    Assert.NotNull(await new V8SequentialCommittedReadService(fresh).DescribeNamedOwnAsync(fourth.Target, pin));
                    // A second maximum-size body would exceed the unchanged
                    // original retained byte quota. It cannot reserve capacity,
                    // even with the explicit bounded lineage flag.
                    var overBudget = new V8SequentialReservation(new(scope, 5), Guid.NewGuid(),
                        V8SequentialSavePreparation.MaxPlainLength, V8SequentialSavePreparation.PlainChunkLimit);
                    await Assert.ThrowsAsync<InvalidDataException>(() =>
                        new V8SequentialStagingService(fresh, storage, owner, enableBoundedNamedHistory: true).CreateAsync(overBudget));
                    Assert.Equal(3, await fresh.Set<V8SequentialAdmissionRecord>().CountAsync());
                }
                await RestoreCopyAsync("fourth");
                var fourthObjects = new LocalStorageProvider(Path.Combine(root.FullName, "restore-fourth-objects"), enableImmutableCreate: true);
                for (int ordinal = 0; ordinal < V8SequentialSavePreparation.MaxObjects; ordinal++)
                    await CopyObjectAsync(V8SequentialStagingService.ObjectKey(fourth, ordinal), fourthObjects);
                await using var fourthPair = Open(phase: "fourth");
                Assert.Equal(V8SequentialSavePreparation.MaxObjects, (await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(fourthPair, fourthObjects,
                    new(scope.DeploymentId, scope.VolumeId, 1, 4), pin)).Objects);
                Assert.Equal(V8AtomicNamedCreate.Digest(g1Name),
                    V8AtomicNamedCreate.Digest(await VerifyListedNameAsync(fourthPair, fourthObjects, 4)));
                var sealedFourth = Assert.IsType<V8SequentialCommitIntent>(
                    await new V8SequentialCommittedReadService(fourthPair).DescribeNamedOwnAsync(fourth.Target, pin));
                var fourthVerified = V8ConferredFileVerification.VerifyMetadata(fourth.Target, pin, enrollment.Card,
                    sealedFourth.OwnerProof, sealedFourth.EncryptedMetadata);
                Assert.NotNull(fourthVerified);
                var fourthLayout = V8ReadManifestCommitment.OpenVerifiedLayout(fourth.Target, fourthVerified,
                    sealedFourth.Dek, group, sealedFourth.Objects.Select(item => new V8PinnedChunkMetadata(item.Ordinal,
                        0, item.CiphertextSha256)).ToArray());
                byte[] fourthSha = await ReadShaAsync(fourthLayout,
                    ix => V8SequentialStagingService.ObjectKey(fourth, ix), fourthObjects);
                using var fourthExpected = new GeneratedBytes(fourth.Length, seed: 97);
                Assert.Equal(SHA256.HashData(fourthExpected), fourthSha);
                Assert.Equal(finalSha, await ReadShaAsync(finalLayout,
                    ix => V8SequentialStagingService.ObjectKey(next, ix), thirdObjects));
                Assert.Equal(sha, await ReadShaAsync(layout,
                    ix => V8SequentialStagingService.ObjectKey(request, ix), afterObjects));
                Assert.Equal(SHA256.HashData(old), await ReadShaAsync(oldLayout,
                    ix => retainedOld.Key(scope, ix), beforeObjects));
                var allKeys = retainedOld.Chunks.Select(item => retainedOld.Key(scope, item.Ordinal))
                    .Concat(sealedIntent.Objects.Select(item => V8SequentialStagingService.ObjectKey(request, item.Ordinal)))
                    .Concat(final.Objects.Select(item => V8SequentialStagingService.ObjectKey(next, item.Ordinal)))
                    .Concat(sealedFourth.Objects.Select(item => V8SequentialStagingService.ObjectKey(fourth, item.Ordinal)))
                    .OrderBy(key => key, StringComparer.Ordinal).ToArray();
                Assert.Equal(27, allKeys.Length);
                if (seaweed)
                    Assert.Equal(allKeys, (await storage.ListAsync()).OrderBy(key => key, StringComparer.Ordinal).ToArray());
                else
                    foreach (string objectKey in allKeys) Assert.True(await storage.ExistsAsync(objectKey));
                Console.WriteLine($"V8_SEQ_NAMED_G4_{(seaweed ? "PG_SEAWEED" : pg ? "PG" : "SQLITE")}_RESTORED_FULL_SHA {Convert.ToHexString(fourthSha)} RETAINED=27 NO_BYTE_CREDIT OVER_BUDGET_REFUSED");
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(group);
            CryptographicOperations.ZeroMemory(communication);
            root.Delete(recursive: true);
        }

        S3StorageProvider OpenSeaweedFixture()
        {
            // This constructor's isolated fixture option is intentionally restricted
            // to disposable test storage, not a compatible-endpoint product opt-in.
            var endpoint = new Uri(Environment.GetEnvironmentVariable("CISTANAS_QA_SEQUENTIAL_SEAWEED")!);
            Assert.Equal("http", endpoint.Scheme);
            Assert.Equal("127.0.0.1", endpoint.Host);
            Assert.Equal("/", endpoint.AbsolutePath);
            Assert.True(endpoint.Port > 1024 && string.IsNullOrEmpty(endpoint.UserInfo)
                && string.IsNullOrEmpty(endpoint.Query) && string.IsNullOrEmpty(endpoint.Fragment));
            string access = Environment.GetEnvironmentVariable("CISTANAS_QA_SEQUENTIAL_SEAWEED_ACCESS")!;
            string secret = Environment.GetEnvironmentVariable("CISTANAS_QA_SEQUENTIAL_SEAWEED_SECRET")!;
            Assert.StartsWith("fixture-", access);
            Assert.StartsWith("fixture-", secret);
            var client = new AmazonS3Client(access, secret, new AmazonS3Config
            {
                RegionEndpoint = Amazon.RegionEndpoint.USEast1,
                ServiceURL = endpoint.AbsoluteUri, ForcePathStyle = true
            });
            return new S3StorageProvider("sequential-fixture", "us-east-1", endpoint.AbsoluteUri,
                "sequential/" + scope.DeploymentId.ToString("N"), client,
                new S3ConditionalRequestOptions(), enableImmutableCreate: true, isolatedImmutableFixture: true);
        }

        async Task VerifyLegacyDowngradeDeniedAsync(AppDbContext db, string target, CancellationToken ct = default)
        {
            // EF can commit a successful Down of the newest, empty additive
            // table before an older migration's downgrade guard is reached.
            // Exercise the old guard from its previous latest schema, and
            // verify no other migration was removed before it refused.
            string previousLatest = pg ? "20261226073701_V8DifferentialChangedCapacity"
                : "20261226073700_V8DifferentialChangedCapacity";
            string directoryMigration = pg ? "20261226101117_V8DirectoryMutationReceipts"
                : "20261226101112_V8DirectoryMutationReceipts";
            string replaceMigration = pg ? "20261226120615_V8AtomicFileReplaceReceipts" : "20261226120610_V8AtomicFileReplaceReceipts";
            string initialMigration = pg ? "20261226123215_V8NamedInitialSequentialAdmission" : "20261226123210_V8NamedInitialSequentialAdmission";
                    string historyMigration = pg ? "20261226124715_V8RetainedInitialStreamProof" : "20261226124710_V8RetainedInitialStreamProof";
            Assert.Empty(await db.Set<V8DirectoryMutationReceiptRecord>().AsNoTracking().ToArrayAsync(ct));
            Assert.False(await db.Set<V8NamespaceRenameReceiptRecord>().AnyAsync(r => r.ReplacementSignature != null, ct));
            Assert.False(await db.Set<V8NamespaceFileTombstoneRecord>().AnyAsync(r => r.ReplacementMoveOperationId != null, ct));
            var migrator = db.Database.GetService<IMigrator>();
            await migrator.MigrateAsync(previousLatest, ct);
            Assert.Equal(new[] { directoryMigration, replaceMigration, initialMigration, historyMigration, pg ? "20261226134148_V8InitialOverlayDrafts" : "20261226134127_V8InitialOverlayDrafts", pg ? "20261227044001_V8LocalWriterAdmission" : "20261227044000_V8LocalWriterAdmission", pg ? "20261227140201_V8OwnerVolumeCreationProof" : "20261227140200_V8OwnerVolumeCreationProof", pg ? "20261227230937_V8ExpandedDifferentialHistory" : "20261227230931_V8ExpandedDifferentialHistory", pg ? "20261228190001_V8NamedInitialAbandonment" : "20261228190000_V8NamedInitialAbandonment", pg ? "20261228220801_V8ExpandedInitialOverlayCandidates" : "20261228220800_V8ExpandedInitialOverlayCandidates", pg ? "20270102031001_V8ReceiverSlotPolicyHistory" : "20270102031000_V8ReceiverSlotPolicyHistory" }, await db.Database.GetPendingMigrationsAsync(ct));
            await Assert.ThrowsAnyAsync<DbException>(() => migrator.MigrateAsync(target, ct));
            Assert.Equal(new[] { directoryMigration, replaceMigration, initialMigration, historyMigration, pg ? "20261226134148_V8InitialOverlayDrafts" : "20261226134127_V8InitialOverlayDrafts", pg ? "20261227044001_V8LocalWriterAdmission" : "20261227044000_V8LocalWriterAdmission", pg ? "20261227140201_V8OwnerVolumeCreationProof" : "20261227140200_V8OwnerVolumeCreationProof", pg ? "20261227230937_V8ExpandedDifferentialHistory" : "20261227230931_V8ExpandedDifferentialHistory", pg ? "20261228190001_V8NamedInitialAbandonment" : "20261228190000_V8NamedInitialAbandonment", pg ? "20261228220801_V8ExpandedInitialOverlayCandidates" : "20261228220800_V8ExpandedInitialOverlayCandidates", pg ? "20270102031001_V8ReceiverSlotPolicyHistory" : "20270102031000_V8ReceiverSlotPolicyHistory" }, await db.Database.GetPendingMigrationsAsync(ct));
            await db.Database.MigrateAsync(ct);
            Assert.Empty(await db.Database.GetPendingMigrationsAsync(ct));
            Assert.Empty(await db.Set<V8DirectoryMutationReceiptRecord>().AsNoTracking().ToArrayAsync(ct));
            Console.WriteLine($"V8_DIRECTORY_LEGACY_DOWNGRADE_GUARD_PRESERVED_REUPGRADE {(pg ? "PG" : "SQLITE")}");
        }

        AppDbContext Open(bool addAbort = false, string phase = "src", DbTransactionInterceptor? interceptor = null,
            DbCommandInterceptor? commandInterceptor = null)
        {
            var options = new DbContextOptionsBuilder<AppDbContext>();
            if (pg)
            {
                var cs = new NpgsqlConnectionStringBuilder(Environment.GetEnvironmentVariable("CISTANAS_QA_SEQUENTIAL_PG"));
                Assert.Equal("127.0.0.1", cs.Host);
                Assert.Equal("sequential_store_fixture", cs.Database);
                Assert.Equal("fixture", cs.Username);
                cs.Database = fixtureDb;
                if (phase != "src") cs.Database += "_" + phase;
                options.UseNpgsql(cs.ConnectionString, b => b.MigrationsAssembly("CistaNAS.Web.Migrations.PostgreSql"));
            }
            else options.UseSqlite($"Data Source={Path.Combine(root.FullName, phase + ".sqlite")};Pooling=False",
                b => b.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite"));
            if (addAbort) options.AddInterceptors(abort);
            if (interceptor is not null) options.AddInterceptors(interceptor);
            if (commandInterceptor is not null) options.AddInterceptors(commandInterceptor);
            return new AppDbContext(options.Options);
        }

        async Task CopyObjectAsync(string key, LocalStorageProvider target)
        {
            using var body = new MemoryStream(Assert.IsType<byte[]>(await storage.ReadAsync(key, default)));
            Assert.True(await target.TryCreateImmutableAsync(key, body, default));
        }

        async Task RestoreCopyAsync(string phase, string originatingPhase = "src")
        {
            if (!pg)
            {
                using var from = new SqliteConnection($"Data Source={Path.Combine(root.FullName, originatingPhase + ".sqlite")};Mode=ReadOnly;Pooling=False");
                using var to = new SqliteConnection($"Data Source={Path.Combine(root.FullName, phase + ".sqlite")};Pooling=False");
                from.Open(); to.Open(); from.BackupDatabase(to);
                return;
            }
            string container = Environment.GetEnvironmentVariable("CISTANAS_QA_SEQUENTIAL_PG_CONTAINER")!;
            Assert.Matches("^[0-9a-f]{12,64}$", container);
            string destination = fixtureDb + "_" + phase;
            string archive = Path.Combine(root.FullName, phase + ".dump");
            await using (var output = File.Create(archive))
                await RunContainerAsync(null, output, "pg_dump", "-U", "fixture", "-Fc", "--no-owner",
                    "--no-privileges", "-d", originatingPhase == "src" ? fixtureDb : fixtureDb + "_" + originatingPhase);
            await RunContainerAsync(null, null, "createdb", "-U", "fixture", destination);
            await using var input = File.OpenRead(archive);
            await RunContainerAsync(input, null, "pg_restore", "-U", "fixture", "-d", destination,
                "--exit-on-error", "--single-transaction", "--no-owner", "--no-privileges");

            async Task RunContainerAsync(Stream? input, Stream? output, params string[] args)
            {
                var info = new ProcessStartInfo("docker") { UseShellExecute = false,
                    RedirectStandardInput = input is not null, RedirectStandardOutput = true, RedirectStandardError = true };
                info.ArgumentList.Add("exec");
                if (input is not null) info.ArgumentList.Add("-i");
                info.ArgumentList.Add(container);
                foreach (var arg in args) info.ArgumentList.Add(arg);
                using var process = Process.Start(info) ?? throw new IOException("Could not start a disposable PG fixture process.");
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
                var stderr = process.StandardError.ReadToEndAsync(timeout.Token);
                var stdout = process.StandardOutput.BaseStream.CopyToAsync(output ?? Stream.Null, timeout.Token);
                if (input is not null)
                {
                    await input.CopyToAsync(process.StandardInput.BaseStream, timeout.Token);
                    process.StandardInput.Close();
                }
                await Task.WhenAll(stdout, process.WaitForExitAsync(timeout.Token));
                Assert.True(process.ExitCode == 0, await stderr);
            }
        }

        async Task<V8AuthenticatedNamespaceRecord> VerifyListedNameAsync(AppDbContext db, IStorageProvider objects, long generation)
        {
            var snapshot = Assert.IsType<V8NamespaceSnapshot>(await new V8NamespaceReadService(db, objects)
                .ListAsync(scope.DeploymentId, scope.VolumeId, scope.KeyEpoch, owner, null, default));
            Assert.Equal(generation, snapshot.CatalogRevision);
            var verified = Assert.IsType<V8VerifiedNamespace>(V8NamespaceProjection.Open(snapshot,
                scope.DeploymentId, scope.VolumeId, scope.KeyEpoch, pin, enrollment.Card, group));
            var entry = Assert.Single(verified.Entries);
            Assert.Equal(originalName, entry.RelativePath);
            Assert.Equal(new V8PinnedReadScope(scope, generation), entry.FileScope);
            return Assert.IsType<V8AuthenticatedNamespaceRecord>(entry.AuthenticatedName);
        }

        async Task PublishOldAsync(AppDbContext db, V8FileDekContext? alternate = null, string? alternateName = null,
            Guid? parent = null, int? parentMode = null, V8AdmissionResult expectedBegin = V8AdmissionResult.Bound,
            bool admitOnly = false)
        {
            const int size = 4096;
            var file = alternate ?? scope;
            var oldScope = new V8PinnedReadScope(file, 1);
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
                    file.DeploymentId, pin, oldScope, opaque);
                Guid save = Guid.NewGuid();
                var name = !named ? null : V8NamespaceRecords.Seal(alternateName ?? originalName, group,
                    new(file.DeploymentId, file.VolumeId, Guid.NewGuid(), parent, file.FileId, file.KeyEpoch, 1, 1, save),
                    pin, communication, enrollment.Salt, 1);
                var draft = new V8AdmissionPlan(file, save, 0, refs.Select(x => x.Length).ToArray(), opaque,
                    V8FileDekRecords.Wrap(key, group, file), proof, name, parentMode);
                var staging = new V8AdmittedObjectStaging(new(db), new(db), storage);
                Assert.Equal(expectedBegin, await staging.BeginAsync(draft, owner));
                if (expectedBegin != V8AdmissionResult.Bound || admitOnly) return;
                foreach (var item in refs)
                    Assert.Equal(V8AdmissionResult.Bound, await staging.StageOrdinalAsync(
                        new(file, save, item.Ordinal, item.Length, item.Sha256), owner, chunks[item.Ordinal]));
                Assert.Equal(V8DescriptorWriteResult.Written,
                    (await staging.PublishAsync(draft, owner, new(save, refs))).Status);
            }
            finally { CryptographicOperations.ZeroMemory(key); }
        }

        async Task<byte[]> ReadShaAsync(V8AuthenticatedFileReadDescriptor descriptor, Func<int, string> key, IStorageProvider source,
            IStorageProvider? supplement = null, IReadOnlySet<string>? supplementKeys = null)
        {
            using var reader = V8PinnedFileReader.Open(descriptor.Scope, descriptor, group, async (chunk, dst, ct) =>
            {
                string objectKey = key(chunk.Ordinal);
                var provider = supplementKeys?.Contains(objectKey) == true ? supplement! : source;
                byte[] body = Assert.IsType<byte[]>(await provider.ReadAsync(objectKey, ct));
                body.AsSpan().CopyTo(dst.Span);
                return new(chunk, body.Length);
            }, login.Token, allowAuthenticatedRamCache: largeSequential);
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

    private sealed class HistoryQueryCounter : DbCommandInterceptor
    {
        internal int ChunkQueries { get; private set; }
        internal int HistoryReceiptQueries { get; private set; }
        public override ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(
            DbCommand command, CommandEventData eventData, InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default)
        {
            if (command.CommandText.Contains("FROM \"V8DeltaChunks\"", StringComparison.Ordinal)) ChunkQueries++;
            if (command.CommandText.Contains("V8 committed history receipts", StringComparison.Ordinal)) HistoryReceiptQueries++;
            return ValueTask.FromResult(result);
        }
    }

    private sealed class DoNotCommitFixture : IOException { }

    private sealed class RejectDeltaFinalize : DbTransactionInterceptor
    {
        private int _commits;
        public override ValueTask<InterceptionResult> TransactionCommittingAsync(
            DbTransaction transaction, TransactionEventData eventData, InterceptionResult result,
            CancellationToken cancellationToken = default)
        {
            if (Interlocked.Increment(ref _commits) == 2) throw new DoNotCommitFixture();
            return ValueTask.FromResult(result);
        }
    }

    private sealed class RejectReadyCommit : DbTransactionInterceptor
    {
        public override ValueTask<InterceptionResult> TransactionCommittingAsync(
            DbTransaction transaction, TransactionEventData eventData, InterceptionResult result,
            CancellationToken cancellationToken = default) => throw new DoNotCommitFixture();
    }

    private sealed class TestTransport(Func<bool, AppDbContext> open, IStorageProvider objects, string owner,
        V8FileDekContext file, V8SlotSignerPin pinnedOwner, bool named,
        bool enableSecondNamedReplacement = false, bool enableBoundedNamedHistory = false, V8SequentialWriteLimits? limits = null, long? expectedCatalogBefore = null, bool retryWithDefaultPolicy = false, long? expectedReceiptCountBefore = null, bool enableNamedInitial = false, bool enableInitialContinuation = false) : IV8SequentialSaveTransport
    {
        internal bool AbortVerified;
        internal int RetryCount;
        internal V8SequentialCommitIntent? LastIntent;

        public async Task BeginAsync(V8SequentialReservation request, CancellationToken ct)
        {
            await using (var first = open(false))
                await new V8SequentialStagingService(first, objects, owner, enableSecondNamedReplacement, enableBoundedNamedHistory, limits, enableNamedInitial, enableInitialContinuation).CreateAsync(request, ct);
            await using var after = open(false);
            await new V8SequentialStagingService(after, objects, owner, enableSecondNamedReplacement, enableBoundedNamedHistory,
                retryWithDefaultPolicy ? null : limits, enableNamedInitial, enableInitialContinuation).CreateAsync(request, ct);
        }

        public async Task<V8SequentialStageReceipt> StageAsync(V8SequentialReservation request, V8SequentialObject item,
            ReadOnlyMemory<byte> payload, CancellationToken ct)
        {
            await using var independent = open(false);
            await AssertPriorAsync(independent, request, ct);
            if (Environment.GetEnvironmentVariable("CISTANAS_QA_SEQUENTIAL_S3_ERRORS") == "1"
                && objects is S3StorageProvider && named && request.PreviousGeneration == 1 && item.Ordinal == 1 && RetryCount == 0)
            {
                Assert.True(Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true"
                    && Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted");
                string key = V8SequentialStagingService.ObjectKey(request, item.Ordinal);
                Assert.False(await objects.ExistsAsync(key, ct));
                foreach (var (status, code, risk) in new[]
                {
                    (System.Net.HttpStatusCode.Forbidden, "AccessDenied", "R-104"),
                    (System.Net.HttpStatusCode.ServiceUnavailable, "ServiceUnavailable", "R-105"),
                })
                {
                    // Actual SDK HTTP response, not a thrown fake exception. The
                    // isolated error endpoint has no upstream and never writes.
                    // Existing real SeaweedFS objects remain on the original provider.
                    await using var failedContext = open(false);
                    var tcp = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
                    tcp.Start();
                    int port = ((System.Net.IPEndPoint)tcp.LocalEndpoint).Port;
                    tcp.Stop();
                    string endpoint = $"http://127.0.0.1:{port}/";
                    using var listener = new System.Net.HttpListener();
                    listener.Prefixes.Add(endpoint);
                    listener.Start();
                    using var expires = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    expires.CancelAfter(TimeSpan.FromSeconds(45));
                    async Task RejectPutAsync()
                    {
                        var incoming = await listener.GetContextAsync().WaitAsync(expires.Token);
                        try
                        {
                            Assert.Equal("PUT", incoming.Request.HttpMethod);
                            Assert.Equal("*", incoming.Request.Headers["If-None-Match"]);
                            Assert.EndsWith("/" + key, incoming.Request.Url!.AbsolutePath, StringComparison.Ordinal);
                            // Drain only the encrypted request; never publish it.
                            await incoming.Request.InputStream.CopyToAsync(Stream.Null, expires.Token);
                            byte[] xml = System.Text.Encoding.UTF8.GetBytes($"<Error><Code>{code}</Code><Message>isolated qualification</Message></Error>");
                            incoming.Response.StatusCode = (int)status;
                            incoming.Response.ContentType = "application/xml";
                            incoming.Response.ContentLength64 = xml.Length;
                            await incoming.Response.OutputStream.WriteAsync(xml, expires.Token);
                        }
                        finally { incoming.Response.Close(); }
                    }
                    Task reject = RejectPutAsync();
                    var sdk = new AmazonS3Client("synthetic-fault-access", "synthetic-fault-secret", new AmazonS3Config
                    {
                        RegionEndpoint = Amazon.RegionEndpoint.USEast1,
                        ServiceURL = endpoint, ForcePathStyle = true, MaxErrorRetry = 0,
                    });
                    await using var deniedProvider = new S3StorageProvider("sequential-fixture", "us-east-1",
                        endpoint, "isolated-http-fault", sdk, new S3ConditionalRequestOptions(),
                        enableImmutableCreate: true, isolatedImmutableFixture: true);
                    try
                    {
                        var denied = await Assert.ThrowsAsync<AmazonS3Exception>(() => new V8SequentialStagingService(
                            failedContext, deniedProvider, owner, enableSecondNamedReplacement, enableBoundedNamedHistory,
                            limits, enableNamedInitial, enableInitialContinuation).StageAsync(request, item, payload, expires.Token));
                        Assert.Equal(status, denied.StatusCode);
                        await reject;
                    }
                    finally
                    {
                        listener.Stop();
                        if (!reject.IsCompleted) await reject.WaitAsync(TimeSpan.FromSeconds(5));
                    }
                    await using var afterFault = open(false);
                    await AssertPriorAsync(afterFault, request, ct);
                    var row = Assert.Single(await afterFault.Set<V8SequentialOrdinalRecord>().AsNoTracking()
                        .Where(r => r.SaveId == request.SaveId && r.Ordinal == item.Ordinal).ToArrayAsync(ct));
                    Assert.Equal(Convert.FromHexString(item.CiphertextSha256), row.CiphertextSha256);
                    Assert.Equal(item.CiphertextLength, row.CiphertextLength);
                    var admission = Assert.Single(await afterFault.Set<V8SequentialAdmissionRecord>().AsNoTracking()
                        .Where(r => r.SaveId == request.SaveId).ToArrayAsync(ct));
                    Assert.Null(admission.ReadyCommitSha256);
                    Assert.False(await afterFault.Set<V8SaveOperationReceipt>().AnyAsync(r => r.SaveId == request.SaveId, ct));
                    Assert.False(await objects.ExistsAsync(key, ct));
                    Console.WriteLine($"V8_RISK_S3_HTTP ID={risk} HTTP={(int)status} EXACT_ORDINAL_BOUND OLD_G1 NO_READY_NO_RECEIPT NO_OBJECT");
                }
                Console.WriteLine("V8_RISK_S3_HTTP EXACT_RETRY_REAL_SEAWEEDFS");
            }
            var result = await new V8SequentialStagingService(independent, objects, owner, enableSecondNamedReplacement, enableBoundedNamedHistory,
                retryWithDefaultPolicy ? null : limits, enableNamedInitial, enableInitialContinuation).StageAsync(request, item, payload, ct);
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
            var header = V8SequentialCompactFinal.From(intent);
            Assert.Equal(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(intent)), header.IntentSha256);
            byte[] wrong = header.IntentSha256.ToArray(); wrong[0] ^= 1;
            await using (var binding = open(false))
            {
                var service = new V8SequentialStagingService(binding, objects, owner, enableSecondNamedReplacement, enableBoundedNamedHistory, limits, enableNamedInitial, enableInitialContinuation);
                await Assert.ThrowsAsync<InvalidDataException>(() => service.ReconstructCompactAsync(header with { IntentSha256 = wrong }, ct));
                intent = await service.ReconstructCompactAsync(header, ct);
                Assert.Equal(header.IntentSha256, V8SequentialCommitBinding.Digest(intent));
            }
            if (!AbortVerified)
            {
                await using (var ready = open(false))
                    await new V8SequentialStagingService(ready, objects, owner, enableSecondNamedReplacement, enableBoundedNamedHistory, limits, enableNamedInitial, enableInitialContinuation)
                        .VerifyAndMarkReadyAsync(intent, ct, compact: true);
                await using (var failing = open(true))
                    await Assert.ThrowsAsync<DoNotCommitFixture>(() =>
                        PublishAsync(failing, intent, ct));
                await using (var oldDb = open(false))
                {
                    await AssertPriorAsync(oldDb, intent.Reservation, ct);
                    var pending = new V8SequentialCommittedReadService(oldDb);
                    Assert.Null(named ? await pending.DescribeNamedOwnAsync(intent.Reservation.Target, pinnedOwner, ct)
                        : await pending.DescribeOwnAsync(intent.Reservation.Target, pinnedOwner, ct));
                    Assert.Equal(expectedCatalogBefore ?? intent.Reservation.PreviousGeneration,
                        (await oldDb.V8VolumeAuthorities.AsNoTracking().SingleAsync(ct)).CatalogRevision);
                    Assert.Equal(expectedReceiptCountBefore ?? expectedCatalogBefore ?? intent.Reservation.PreviousGeneration, await oldDb.Set<V8SaveOperationReceipt>().LongCountAsync(ct));
                }
                AbortVerified = true;
                await using var succeed = open(false);
                await PublishAsync(succeed, intent, ct);
                RetryCount++;
                throw new V8SequentialUnknownResultException();
            }
            await using var replay = open(false);
            var result = await PublishAsync(replay, intent, ct);
            Console.WriteLine("V8_SEQ_COMPACT_FINAL_RECONSTRUCTED EXACT_REPLAY MISMATCH_DENIED LEGACY_DIGEST_UNCHANGED");
            return result;
        }

        private async Task AssertPriorAsync(AppDbContext db, V8SequentialReservation request, CancellationToken ct)
        {
            if (enableNamedInitial)
            {
                Assert.Equal(0, request.PreviousGeneration);
                Assert.False(await db.Set<V8FileDescriptorRecord>().AnyAsync(f => f.FileId == file.FileId, ct));
                Assert.False(await db.Set<V8NamespaceNodeRecord>().AnyAsync(n => n.FileId == file.FileId, ct));
            }
            else if (enableInitialContinuation)
            {
                Assert.Equal(1, request.PreviousGeneration);
                Assert.NotNull(await new V8SequentialCommittedReadService(db).DescribeNamedOwnAsync(new(file, 1), pinnedOwner, ct));
            }
            else if (enableSecondNamedReplacement || enableBoundedNamedHistory)
            {
                Assert.True(named);
                if (enableSecondNamedReplacement) Assert.Equal(2, request.PreviousGeneration);
                else Assert.InRange(request.PreviousGeneration, 3, V8SequentialNamedLineage.MaxNamedContentGeneration - 1);
                Assert.NotNull(await new V8SequentialCommittedReadService(db)
                    .DescribeNamedOwnAsync(new(file, request.PreviousGeneration), pinnedOwner, ct));
            }
            else
                Assert.NotNull(await new V8FileDescriptorStore(db)
                    .ReadCommittedOwnAsync(file, owner, request.PreviousGeneration, ct));
        }

        private Task<V8SequentialCommitReceipt> PublishAsync(AppDbContext db, V8SequentialCommitIntent intent, CancellationToken ct)
        {
            var store = new V8SequentialCommittedStore(db, owner, enableSecondNamedReplacement, enableBoundedNamedHistory, enableInitialContinuation);
            return enableNamedInitial ? store.PublishNamedInitialAsync(intent, ct)
                : named ? store.PublishNamedReplacementAsync(intent, ct) : store.PublishUnnamedReplacementAsync(intent, ct);
        }
    }

    // Models partial network reads with no seek or length support.
    private sealed class FragmentedCiphertext(byte[] bytes) : Stream
    {
        public int Consumed { get; private set; }
        public int ReadCalls { get; private set; }
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            ReadCalls++;
            int n = Math.Min(4096, Math.Min(buffer.Length, bytes.Length - Consumed));
            bytes.AsSpan(Consumed, n).CopyTo(buffer.Span);
            Consumed += n;
            return ValueTask.FromResult(n);
        }
        public override void Flush() => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private sealed class GeneratedBytes(long length, byte seed = 11) : Stream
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
            for (int i = 0; i < n; i++) destination[i] = unchecked((byte)((_offset + i) * 53 + seed));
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
