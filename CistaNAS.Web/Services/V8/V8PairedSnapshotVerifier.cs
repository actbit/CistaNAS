using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

internal sealed record V8ExpectedSnapshot(Guid DeploymentId, Guid VolumeId, int KeyEpoch, long CatalogRevision);
internal sealed record V8PairedSnapshotReport(long CatalogRevision, int Files, int CompletedReceipts, int Objects, long CiphertextBytes)
{
    internal int ImmutableRootDirectories { get; init; }
    internal int ImmutableChildDirectories { get; init; }
    internal int NamedFiles { get; init; }
    internal int RootFileRenames { get; init; }
    internal int TerminalUnlinks { get; init; }
    // Exact set of verified current ciphertext references, not a database identity or retention certificate.
    internal string? ReferencedCiphertextSetSha256 { get; init; }
}

/// <summary>Explicit trusted resource ceiling for stopped verification, independent of the source or receipt.</summary>
internal sealed record V8PairVerificationBudget
{
    internal long MaxCiphertextBytes { get; }
    internal TimeSpan PerVerificationTimeout { get; }
    internal static V8PairVerificationBudget Default { get; } = new(V8PairedSnapshotVerifier.MaxCiphertextBytes, TimeSpan.FromMinutes(1));

    // Trusted offline operator budget, not file metadata or a client-supplied
    // entitlement. Geometry and receipt/object verification remain unchanged.
    internal V8PairVerificationBudget(long maxCiphertextBytes, TimeSpan perVerificationTimeout)
    {
        if (maxCiphertextBytes <= 0 || maxCiphertextBytes > (1L << 40)
            || perVerificationTimeout <= TimeSpan.Zero || perVerificationTimeout > TimeSpan.FromHours(24))
            throw new ArgumentOutOfRangeException(nameof(maxCiphertextBytes), "Invalid bounded stopped pair verification budget.");
        MaxCiphertextBytes = maxCiphertextBytes;
        PerVerificationTimeout = perVerificationTimeout;
    }
}

/// <summary>Checks a single already isolated, quiesced restored V8 pair. Does not establish
/// quiescence, copy backups, restore, validate access grants, or open any E2EE envelope.</summary>
internal static class V8PairedSnapshotVerifier
{
    internal const int MaxFiles = 128;
    internal const int MaxReceipts = 4096;
    internal const long MaxCiphertextBytes = 64 * 1024 * 1024;
    private static readonly JsonSerializerOptions StrictJson = new()
    {
        MaxDepth = 8,
        AllowDuplicateProperties = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    };

    internal static Task<V8PairedSnapshotReport> VerifyAsync(AppDbContext db, IStorageProvider storage,
        V8ExpectedSnapshot expected, CancellationToken ct = default)
        => VerifyCoreBoundaryAsync(db, storage, expected, null, null, V8PairVerificationBudget.Default, ct);

    internal static Task<V8PairedSnapshotReport> VerifySignedNamespaceAsync(AppDbContext db,
        IStorageProvider storage, V8ExpectedSnapshot expected, V8SlotSignerPin independentlyPinnedOwner,
        CancellationToken ct = default, V8PairVerificationBudget? budget = null)
    {
        ArgumentNullException.ThrowIfNull(independentlyPinnedOwner);
        return VerifyCoreBoundaryAsync(db, storage, expected, independentlyPinnedOwner, null, budget ?? V8PairVerificationBudget.Default, ct);
    }

    /// <summary>Copies supported ciphertext only after its exact durable reference and bytes verify.
    /// The destination is trusted caller-owned staging; an exception may leave a partial stage.</summary>
    internal static Task<V8PairedSnapshotReport> CopyVerifiedSignedNamespaceAsync(AppDbContext db,
        IStorageProvider storage, IStorageProvider staging, V8ExpectedSnapshot expected,
        V8SlotSignerPin independentlyPinnedOwner, CancellationToken ct, V8PairVerificationBudget? budget = null)
    {
        ArgumentNullException.ThrowIfNull(independentlyPinnedOwner);
        ArgumentNullException.ThrowIfNull(staging);
        if (ReferenceEquals(storage, staging) || !staging.SupportsImmutableCreate)
            throw new ArgumentException("An independent immutable staging provider is required.", nameof(staging));
        return VerifyCoreBoundaryAsync(db, storage, expected, independentlyPinnedOwner, staging, budget ?? V8PairVerificationBudget.Default, ct);
    }

    // Prospective operator check only: no copying, no ordinary verifier bypass.
    // The precise pending group must match the independently verified prior
    // reference set, and all other normal checks still apply.
    internal static Task<V8PairedSnapshotReport> VerifyProspectiveOverlayAbandonmentAsync(AppDbContext db,
        IStorageProvider source, V8ExpectedSnapshot expected, V8SlotSignerPin pin,
        V8OfflineOverlayAbandonment.Proposal proposal, CancellationToken ct, V8PairVerificationBudget? budget)
        => VerifyCoreBoundaryAsync(db, source, expected, pin, null, budget ?? V8PairVerificationBudget.Default, ct, proposal);

    // Read-only stopped candidate inspection; never creates a verified pair.
    internal static Task<V8PairedSnapshotReport> VerifyProspectiveNamedInitialAbandonmentAsync(AppDbContext db,
        IStorageProvider source, V8ExpectedSnapshot expected, V8SlotSignerPin pin,
        V8OfflineNamedInitialRecoveryInspection.Proposal proposal, CancellationToken ct, V8PairVerificationBudget? budget)
        => VerifyCoreBoundaryAsync(db, source, expected, pin, null, budget ?? V8PairVerificationBudget.Default, ct,
            prospectiveNamedInitial: proposal);

    private static async Task<V8PairedSnapshotReport> VerifyCoreBoundaryAsync(AppDbContext db, IStorageProvider storage,
        V8ExpectedSnapshot expected, V8SlotSignerPin? pinnedOwner, IStorageProvider? staging, V8PairVerificationBudget budget, CancellationToken ct, V8OfflineOverlayAbandonment.Proposal? prospectiveOverlay = null,
        V8OfflineNamedInitialRecoveryInspection.Proposal? prospectiveNamedInitial = null)
    {
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(storage);
        ArgumentNullException.ThrowIfNull(expected);
        if (prospectiveNamedInitial is not null && (pinnedOwner is null || staging is not null || prospectiveOverlay is not null))
            throw new InvalidOperationException("Prospective named initial verification is read-only and exclusive.");
        if (expected.DeploymentId == Guid.Empty || expected.VolumeId == Guid.Empty || expected.KeyEpoch != 1
            || expected.CatalogRevision is < 0 or > MaxReceipts)
            throw new ArgumentException("An exact supported V8 deployment, volume, epoch and revision are required.", nameof(expected));
        if (db.ChangeTracker.HasChanges() || db.Database.CurrentTransaction is not null
            || System.Transactions.Transaction.Current is not null)
            throw new InvalidOperationException("Use a clean, isolated V8 restore database context.");

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(budget.PerVerificationTimeout);
        try
        {
            return await VerifyCoreAsync(db, storage, expected, pinnedOwner, staging, budget, timeout.Token, prospectiveOverlay, prospectiveNamedInitial);
        }
        catch (SnapshotRejection rejected)
        {
            throw new InvalidDataException(rejected.Message);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new TimeoutException("V8 paired snapshot verification timed out.");
        }
        catch (OperationCanceledException)
        {
            throw new OperationCanceledException(ct);
        }
        catch (Exception)
        {
            // Provider errors can include URLs, object keys, or DB connection information.
            // Do not attach provider exceptions to the operator-facing error.
            throw new InvalidDataException("V8 paired snapshot could not be read or verified.");
        }
    }

    private static async Task<V8PairedSnapshotReport> VerifyCoreAsync(AppDbContext db, IStorageProvider storage,
        V8ExpectedSnapshot expected, V8SlotSignerPin? pinnedOwner, IStorageProvider? staging, V8PairVerificationBudget budget, CancellationToken ct, V8OfflineOverlayAbandonment.Proposal? prospectiveOverlay = null,
        V8OfflineNamedInitialRecoveryInspection.Proposal? prospectiveNamedInitial = null)
    {
        ct.ThrowIfCancellationRequested();
        var authority = await db.V8VolumeAuthorities.AsNoTracking().Where(a =>
            a.DeploymentId == expected.DeploymentId && a.VolumeId == expected.VolumeId
            && !a.IsRetired && a.ProtocolVersion == V8VolumeBootstrap.ProtocolVersion
            && a.KeyEpoch == expected.KeyEpoch && a.CatalogRevision == expected.CatalogRevision
            && a.OwnerId.Length >= 1 && a.OwnerId.Length <= 256
            && a.OwnerPasswordWrappedGroupKey != null && a.OwnerPasswordWrappedGroupKey.Length >= 1
            && a.OwnerPasswordWrappedGroupKey.Length <= 1024).SingleOrDefaultAsync(ct);
        if (authority is null || string.IsNullOrWhiteSpace(authority.OwnerId)
            || !V8OwnerPasswordBootstrap.HasSupportedWrap(Parse<V8OwnerPasswordWrap>(authority.OwnerPasswordWrappedGroupKey!)))
            throw new SnapshotRejection("V8 snapshot authority or bootstrap envelope does not match.");

        V8ContactIdentityCard? card = null;
        int directories = 0, childDirectories = 0, changes = 0, unlinks = 0;
        var removed = new Dictionary<Guid, V8NamespaceFileTombstoneRecord>();
        var renames = new Dictionary<Guid, V8NamespaceRenameReceiptRecord[]>();
        var names = new Dictionary<Guid, V8AuthenticatedNamespaceRecord>();
        if (pinnedOwner is not null)
        {
            var signing = await db.V8SigningIdentities.AsNoTracking().SingleOrDefaultAsync(
                r => r.DeploymentId == expected.DeploymentId && r.UserId == authority.OwnerId, ct);
            if (signing is null || !string.Equals(pinnedOwner.UserId, authority.OwnerId, StringComparison.Ordinal))
                throw new SnapshotRejection("V8 backup owner is not independently pinned.");
            card = new(signing.DeploymentId, signing.UserId, signing.SigningPublicKey, signing.Fingerprint);
            if (!V8ContactIdentity.TryConfirmPin(card, expected.DeploymentId, pinnedOwner.UserId,
                    pinnedOwner.Fingerprint, out _)
                || !V8IdentityEnrollmentProof.Verify(new(card, signing.DerivationVersion, signing.Salt,
                    signing.EnrollmentSignature), expected.DeploymentId, authority.OwnerId))
                throw new SnapshotRejection("V8 backup owner enrollment does not match.");
            (directories, childDirectories, var directoryChanges, var directoryRevisions, names) =
                await ReadSignedNamesAsync(db, expected, pinnedOwner, card, ct);
            var rows = await db.Set<V8NamespaceRenameReceiptRecord>().AsNoTracking()
                .Where(r => r.DeploymentId == expected.DeploymentId && r.VolumeId == expected.VolumeId)
                .Take(MaxReceipts + 1).ToArrayAsync(ct);
            if (rows.Length > MaxReceipts || rows.Any(r => r.KeyEpoch != expected.KeyEpoch
                || r.NodeRevision < 2 || r.OperationId == Guid.Empty || r.ObservedContentGeneration is < 1 or > MaxReceipts
                || r.CatalogRevision <= r.ObservedContentGeneration || r.CatalogRevision > expected.CatalogRevision)
                || rows.Select(r => r.CatalogRevision).Distinct().Count() != rows.Length
                || rows.Any(r => directoryRevisions.Contains(r.CatalogRevision)))
                throw new SnapshotRejection("V8 snapshot contains unsupported rename receipt coordinates.");
            renames = rows.GroupBy(r => r.NodeId).ToDictionary(g => g.Key, g => g.ToArray());
            changes = rows.Length + directoryChanges;
            var terminal = await db.Set<V8NamespaceFileTombstoneRecord>().AsNoTracking()
                .Where(r => r.DeploymentId == expected.DeploymentId && r.VolumeId == expected.VolumeId)
                .Take(V8NamespaceProjection.MaxEntries + 1).ToArrayAsync(ct);
            var revisions = rows.Select(r => r.CatalogRevision).Concat(directoryRevisions).ToHashSet();
            var terminalNodes = new HashSet<Guid>();
            if (terminal.Length > V8NamespaceProjection.MaxEntries || terminal.Any(r => r.KeyEpoch != expected.KeyEpoch
                || r.CatalogRevision <= r.ObservedContentGeneration || r.CatalogRevision > expected.CatalogRevision
                || r.ObservedContentGeneration is < 1 or > MaxReceipts || r.OperationId == Guid.Empty
                || !revisions.Add(r.CatalogRevision) || !terminalNodes.Add(r.NodeId)))
                throw new SnapshotRejection("V8 snapshot contains unsupported terminal unlink coordinates.");
            if (!V8FileReplacementHistory.Verify(rows, terminal, expected.DeploymentId, expected.VolumeId,
                    expected.KeyEpoch, card))
                throw new SnapshotRejection("V8 snapshot contains an incomplete or mismatched compound filename replacement.");
            foreach (var row in terminal)
                if (!removed.TryAdd(row.FileId, row))
                    throw new SnapshotRejection("V8 snapshot has conflicting unlink receipts.");
            unlinks = removed.Count;
        }
        var filesQuery = db.Set<V8FileDescriptorRecord>().AsNoTracking().Where(f =>
            f.DeploymentId == expected.DeploymentId && f.VolumeId == expected.VolumeId);
        if (await filesQuery.AnyAsync(f => f.ObjectManifest == null || f.ObjectManifest.Length < 1
            || f.ObjectManifest.Length > 1024 || f.EncryptedMetadata.Length < 1
            || f.EncryptedMetadata.Length > V8FileDescriptorStore.MaxEncryptedMetadataBytes
            || f.EncodedDek.Length < 1 || f.EncodedDek.Length > 128 || f.DekFormat.Length > 32, ct))
            throw new SnapshotRejection("A V8 descriptor lacks bounded canonical metadata.");
        var files = await filesQuery.OrderBy(f => f.FileId).Take(MaxFiles + 1).ToListAsync(ct);
        if (files.Count > MaxFiles)
            throw new SnapshotRejection("V8 snapshot file limit exceeded.");

        var receiptQuery = db.Set<V8SaveOperationReceipt>().AsNoTracking().Where(r =>
            r.DeploymentId == expected.DeploymentId && r.VolumeId == expected.VolumeId);
        if (await receiptQuery.AnyAsync(r => r.CompletedGeneration == null || r.OwnerId.Length > 256
            || r.IntentSha256.Length != 32, ct))
            throw new SnapshotRejection("V8 snapshot has a pending or malformed save receipt.");
        var receipts = await receiptQuery.OrderBy(r => r.FileId).ThenBy(r => r.ExpectedGeneration)
            .Take(MaxReceipts + 1).ToListAsync(ct);

        // Each successful save and supported namespace mutation accounts for exactly
        // one revision; a rename or unlink never changes content generation.
        if (receipts.Count > MaxReceipts || receipts.Count + directories + childDirectories + changes + unlinks != expected.CatalogRevision)
            throw new SnapshotRejection("V8 snapshot receipt count does not match the exact catalog revision.");
        var canonical = files.ToDictionary(f => f.FileId);
        var generations = new Dictionary<(Guid FileId, long Generation), V8SaveOperationReceipt>();
        foreach (var receipt in receipts)
        {
            if (!canonical.TryGetValue(receipt.FileId, out var file) || receipt.SaveId == Guid.Empty
                || receipt.OwnerId != authority.OwnerId || receipt.KeyEpoch != expected.KeyEpoch
                || receipt.ExpectedGeneration < 0 || receipt.ExpectedGeneration >= file.Generation
                || receipt.CompletedGeneration != receipt.ExpectedGeneration + 1
                || !generations.TryAdd((receipt.FileId, receipt.ExpectedGeneration + 1), receipt))
                throw new SnapshotRejection("V8 snapshot has a conflicting or orphaned save receipt.");
        }

        if (pinnedOwner is not null && await db.Set<V8UploadAdmissionRecord>().AsNoTracking().AnyAsync(a =>
            a.DeploymentId == expected.DeploymentId && a.VolumeId == expected.VolumeId
            && !receiptQuery.Any(r => r.FileId == a.FileId && r.SaveId == a.SaveId
                && r.OwnerId == a.OwnerId && r.KeyEpoch == a.KeyEpoch && r.CompletedGeneration == a.ExpectedGeneration + 1), ct))
            throw new SnapshotRejection("V8 restore contains an unfinished admitted save.");
        if (pinnedOwner is null && await db.Set<V8SequentialAdmissionRecord>().AsNoTracking().AnyAsync(r =>
            r.DeploymentId == expected.DeploymentId && r.VolumeId == expected.VolumeId
            && r.NamedInitialAbandonedInventorySha256 != null, ct))
            throw new SnapshotRejection("V8 named initial terminal proof requires independent owner verification.");
        if (pinnedOwner is not null && !await V8OfflineSequentialAbandonment.VerifySequentialStateAsync(
                db, expected, pinnedOwner.UserId, receipts, ct, prospectiveNamedInitial, pinnedOwner, storage))
            throw new SnapshotRejection("V8 restore contains an unpublished sequential reservation.");

        // Retain all charged drafts, including exact certified terminal rows.
        // Pending rows still fail normal backup verification.
        var draftRows = await db.Set<V8DeltaDraftRecord>().AsNoTracking().Where(a =>
                a.DeploymentId == expected.DeploymentId && a.VolumeId == expected.VolumeId)
            .Take(V8DeltaSavePreparation.MaxRetainedAdmissions + 1).ToArrayAsync(ct);
        var deltaAnchors = await db.Set<V8DeltaAdmissionRecord>().AsNoTracking()
            .Where(a => a.DeploymentId == expected.DeploymentId && a.VolumeId == expected.VolumeId)
            .Take(V8DeltaSavePreparation.MaxRetainedAdmissions + 1).ToArrayAsync(ct);
        if (deltaAnchors.Length + draftRows.Length > V8DeltaSavePreparation.MaxRetainedAdmissions
            || !V8DeltaSavePreparation.ValidRetainedGeometry(deltaAnchors.Select(a => a.PlaintextLength).Concat(draftRows.Select(a => a.PlaintextLength)))
            || deltaAnchors.Sum(a => a.ReservedCiphertextBytes) + draftRows.Sum(a => a.ReservedCiphertextBytes) > V8DeltaSavePreparation.MaxRetainedChangedBytes || deltaAnchors.Any(a => a.Committed && !V8OfflineAdmissionAbandonment.EmptyMarker(a) || a.KeyEpoch != expected.KeyEpoch
            || a.OwnerId != authority.OwnerId || a.SaveId == Guid.Empty)
            || pinnedOwner is null && (deltaAnchors.Length != 0 || draftRows.Length != 0))
            throw new SnapshotRejection("V8 restore contains an unpublished or unverified differential reservation.");
        var deltaSaves = deltaAnchors.Where(a => a.Committed).Select(a => (a.FileId, a.SaveId)).ToHashSet();
        // Pending temporary candidates prevent a certified stopped pair except
        // a previously certified exact terminal group. No credit follows.
        // Completed candidates retain their charge, tied to the independently
        // verified canonical differential receipt below. They are not referenced
        // file objects and never authorize deletion or capacity credit.
        if (!await V8InitialOverlayPublication.VerifyPairDraftsAsync(db, expected, ct))
            throw new SnapshotRejection("V8 restore contains an uncertified initial overlay draft.");
        var overlayRows = await db.Set<V8DeltaOverlayPageRecord>().AsNoTracking()
            .Where(a => a.DeploymentId == expected.DeploymentId && a.VolumeId == expected.VolumeId)
            .Take(V8DeltaOverlayPage.MaxRetainedCandidates + 1).ToArrayAsync(ct);
        if (overlayRows.Length > V8DeltaOverlayPage.MaxRetainedCandidates
            || overlayRows.Any(a => pinnedOwner is null || a.KeyEpoch != expected.KeyEpoch
                || a.OwnerId != authority.OwnerId || !string.Equals(a.OwnerFingerprint, pinnedOwner.Fingerprint, StringComparison.OrdinalIgnoreCase)
                || !V8DeltaCommittedStore.ValidOverlayRow(a)
                || a.Completed && (!V8OfflineOverlayAbandonment.EmptyMarker(a)
                    || !deltaAnchors.Any(d => d.Committed && d.FileId == a.FileId && d.SaveId == a.SaveId
                        && d.BaselineSaveId == a.BaselineSaveId && d.ExpectedGeneration == a.ExpectedGeneration)))
            || overlayRows.GroupBy(a => (a.FileId, a.SaveId)).Any(g => g.Any(a => !a.Completed)
                && (pinnedOwner is null || !V8OfflineOverlayAbandonment.VerifyGroup(g.ToArray(), expected, pinnedOwner, receipts, prospectiveOverlay)))
            || prospectiveOverlay is not null && (staging is not null || (prospectiveOverlay.AdmissionInventorySha256 is not null
                ? !deltaAnchors.Any(a => !a.Committed && a.FileId == prospectiveOverlay.FileId && a.SaveId == prospectiveOverlay.SaveId
                    && V8OfflineAdmissionAbandonment.EmptyMarker(a))
                : prospectiveOverlay.DraftInventorySha256 is null
                ? !overlayRows.Any(a => !a.Completed && a.FileId == prospectiveOverlay.FileId && a.SaveId == prospectiveOverlay.SaveId
                    && V8OfflineOverlayAbandonment.EmptyMarker(a))
                : !draftRows.Any(a => a.FileId == prospectiveOverlay.FileId && a.SaveId == prospectiveOverlay.SaveId
                    && V8OfflineDraftAbandonment.EmptyMarker(a)))))
            throw new SnapshotRejection("V8 restore contains an unfinished or unbound overlay candidate.");

        foreach (var g in overlayRows.Where(r => !r.Completed).GroupBy(r => (r.FileId, r.SaveId)))
        {
            var key = g.Key;
            if (deltaAnchors.Any(a => a.Committed && a.FileId == key.FileId && a.SaveId == key.SaveId)
                || await db.Set<V8SequentialAdmissionRecord>().AsNoTracking().AnyAsync(a => a.DeploymentId == expected.DeploymentId
                    && a.VolumeId == expected.VolumeId && a.FileId == key.FileId && a.SaveId == key.SaveId, ct)
                || await db.Set<V8UploadAdmissionRecord>().AsNoTracking().AnyAsync(a => a.DeploymentId == expected.DeploymentId
                    && a.VolumeId == expected.VolumeId && a.FileId == key.FileId && a.SaveId == key.SaveId, ct))
                throw new SnapshotRejection("V8 abandoned overlay conflicts with an admitted operation.");
        }

        foreach (var draft in draftRows)
        {
            var inventory = await V8OfflineDraftAbandonment.LoadAsync(db, draft,
                overlayRows.Where(r => r.FileId == draft.FileId && r.SaveId == draft.SaveId).ToArray(), ct);
            if (pinnedOwner is null || !await V8OfflineDraftAbandonment.VerifyAsync(db, inventory, expected,
                pinnedOwner, receipts, prospectiveOverlay, ct))
                throw new SnapshotRejection("V8 restore contains an unfinished or inconsistent differential pre-admission.");
        }

        foreach (var admission in deltaAnchors.Where(a => !a.Committed))
        {
            var inventory = await V8OfflineAdmissionAbandonment.LoadAsync(db, admission,
                overlayRows.Where(r => r.FileId == admission.FileId && r.SaveId == admission.SaveId).ToArray(), ct);
            if (pinnedOwner is null || !await V8OfflineAdmissionAbandonment.VerifyAsync(db, inventory, expected, pinnedOwner, receipts, prospectiveOverlay, ct))
                throw new SnapshotRejection("V8 restore contains an unpublished or inconsistent signed admission.");
        }

        var objects = new List<(string Key, int Length, byte[] Sha256)>();
        long bytes = 0, fileGenerations = 0;
        foreach (var file in files)
        {
            if (file.FileId == Guid.Empty || file.KeyEpoch != expected.KeyEpoch
                || file.Generation is < 1 or > MaxReceipts)
                throw new SnapshotRejection("V8 snapshot descriptor scope or generation is invalid.");
            fileGenerations += file.Generation;
            var scope = new V8FileDekContext(expected.DeploymentId, expected.VolumeId, file.FileId, expected.KeyEpoch);
            if (V8DeltaMarker.TryRead(file.ObjectManifest, out var deltaSave, out _, out _))
            {
                bool terminal = removed.ContainsKey(file.FileId);
                if (pinnedOwner is null || card is null || names.ContainsKey(file.FileId) == terminal
                    || !deltaSaves.Contains((file.FileId, deltaSave))
                    || await V8DeltaCommittedStore.ValidateCommittedAsync(db, file,
                        new(scope, file.Generation), pinnedOwner, ct, allowTerminalUnlinkedForPair: terminal) is not { } delta
                    || delta.History.Any(step => !deltaSaves.Remove((file.FileId, step.SaveId))))
                    throw new SnapshotRejection("V8 differential descriptor lacks its exact signed manifest and receipt.");
                if (terminal)
                {
                    if (!removed.Remove(file.FileId, out var tombstone)
                        || tombstone.ObservedContentGeneration != file.Generation)
                        throw new SnapshotRejection("V8 differential snapshot lacks its exact terminal unlink proof.");
                    renames.TryGetValue(tombstone.NodeId, out var terminalHistory);
                    if (V8RootUnlinkVisibility.VerifyOriginal(tombstone, card, terminalHistory ?? [], out _) is null)
                        throw new SnapshotRejection("V8 differential snapshot terminal rename/unlink lineage is invalid.");
                    if (terminalHistory is not null) renames.Remove(tombstone.NodeId);
                }
                else
                {
                var currentName = names[file.FileId];
                if (currentName.Mutation.NodeRevision > 1)
                {
                    if (!renames.Remove(currentName.Mutation.NodeId, out var rename)
                        || V8FileNameHistory.Verify(currentName, rename, card, file.Generation, expected.CatalogRevision) is null)
                        throw new SnapshotRejection("V8 differential snapshot root rename lacks its exact signed history.");
                }
                else if (currentName.Mutation.NodeRevision != 1 || renames.ContainsKey(currentName.Mutation.NodeId))
                    throw new SnapshotRejection("V8 differential snapshot has unexpected name history.");
                names.Remove(file.FileId);
                }
                if (V8DeltaMarker.HasRetainedInitial(file.ObjectManifest))
                {
                    if (!V8InitialNameLineage.TryRead(file, out var initial) || initial is null
                        || await V8RetainedInitialStreamProof.ReadAsync(db, scope, initial, pinnedOwner, card, ct) is not { } historical)
                        throw new SnapshotRejection("The differential snapshot lacks its verified historical G1 proof.");
                    foreach (var old in historical.Objects)
                    {
                        bytes += old.CiphertextLength;
                        if (bytes > budget.MaxCiphertextBytes) throw new SnapshotRejection("V8 snapshot ciphertext byte limit exceeded.");
                        objects.Add((V8SequentialStagingService.ObjectKey(historical.Reservation, old.Ordinal),
                            old.CiphertextLength, Convert.FromHexString(old.CiphertextSha256)));
                    }
                }
                foreach (var reference in delta.Objects)
                {
                    bytes += reference.Length;
                    if (bytes > budget.MaxCiphertextBytes) throw new SnapshotRejection("V8 snapshot ciphertext byte limit exceeded.");
                    objects.Add((reference.Key, reference.Length, Convert.FromHexString(reference.Sha256)));
                }
                continue;
            }
            if (V8SequentialMarker.TryRead(file.ObjectManifest, out _, out _, out _))
            {
                // Only the independently pinned signed verifier understands this exact marker.
                // No reinterpretation as legacy metadata and no skipping missing object references.
                bool named = V8SequentialMarker.IsNamed(file.ObjectManifest);
                bool terminalSequential = removed.ContainsKey(file.FileId);
                if (pinnedOwner is null || card is null || named != (names.ContainsKey(file.FileId) || terminalSequential)
                    || terminalSequential && names.ContainsKey(file.FileId)
                    || !generations.TryGetValue((file.FileId, file.Generation), out var sequentialReceipt)
                    || await V8SequentialCommittedReadService.ValidateCommittedAsync(db, file, sequentialReceipt,
                        new(scope, file.Generation), pinnedOwner, card, ct, allowNamed: named, allowTerminalUnlink: terminalSequential) is not { } sequential)
                    throw new SnapshotRejection("V8 sequential descriptor does not match its committed ready receipt.");
                if (terminalSequential)
                {
                    var tombstone = removed[file.FileId];
                    renames.TryGetValue(tombstone.NodeId, out var terminalHistory);
                    if (tombstone.ObservedContentGeneration != file.Generation
                        || V8RootUnlinkVisibility.VerifyOriginal(tombstone, card, terminalHistory ?? [], out bool general) is null || !general)
                        throw new SnapshotRejection("V8 sequential snapshot terminal unlink lacks the exact general signature.");
                    if (terminalHistory is not null) renames.Remove(tombstone.NodeId);
                    removed.Remove(file.FileId);
                }
                else if (named)
                {
                    var currentName = names[file.FileId];
                    if (currentName.Mutation.NodeRevision > 1)
                    {
                        if (!renames.Remove(currentName.Mutation.NodeId, out var history)
                            || V8FileNameHistory.Verify(currentName, history, card, file.Generation, expected.CatalogRevision) is null)
                            throw new SnapshotRejection("V8 sequential snapshot lacks its exact signed name history.");
                    }
                    else if (renames.ContainsKey(currentName.Mutation.NodeId))
                        throw new SnapshotRejection("V8 sequential snapshot contains an unexpected rename.");
                    names.Remove(file.FileId);
                }
                // The streamed G1 bytes remain a distinct retained history
                // reference set after the G2 pointer switches. Verify its exact
                // compact signed body proof and include every historical object.
                if (V8SequentialMarker.IsNamedContinuation(file.ObjectManifest))
                {
                    if (!V8InitialNameLineage.TryRead(file, out var initial) || initial is null
                        || await V8RetainedInitialStreamProof.ReadAsync(db, scope, initial, pinnedOwner!, card!, ct) is not { } historical)
                        throw new SnapshotRejection("The retained initial streamed file proof is missing or inconsistent.");
                    foreach (var old in historical.Objects)
                    {
                        bytes += old.CiphertextLength;
                        if (bytes > budget.MaxCiphertextBytes) throw new SnapshotRejection("V8 snapshot ciphertext byte limit exceeded.");
                        objects.Add((V8SequentialStagingService.ObjectKey(historical.Reservation, old.Ordinal),
                            old.CiphertextLength, Convert.FromHexString(old.CiphertextSha256)));
                    }
                }
                foreach (var reference in sequential.Objects)
                {
                    bytes += reference.CiphertextLength;
                    if (bytes > budget.MaxCiphertextBytes)
                        throw new SnapshotRejection("V8 snapshot ciphertext byte limit exceeded.");
                    objects.Add((V8SequentialStagingService.ObjectKey(sequential.Reservation, reference.Ordinal),
                        reference.CiphertextLength, Convert.FromHexString(reference.CiphertextSha256)));
                }
                continue;
            }
            var dek = new V8FileDekRecord(file.DekFormat, scope.DeploymentId, scope.VolumeId, scope.FileId,
                scope.KeyEpoch, file.EncodedDek);
            var manifest = Parse<V8StagedObjectManifest>(file.ObjectManifest!);
            if (!V8FileDekRecords.MatchesForStorage(dek, scope) || !V8StagedObjectManifest.IsValid(manifest)
                || !generations.TryGetValue((file.FileId, file.Generation), out var receipt)
                || receipt.SaveId != manifest!.SaveId)
                throw new SnapshotRejection("V8 snapshot descriptor does not match its committed manifest and receipt.");
            if (pinnedOwner is null)
            {
                var intent = V8SaveOperationIntent.Create(scope, authority.OwnerId, file.Generation - 1,
                    file.EncryptedMetadata, dek, manifest);
                if (!CryptographicOperations.FixedTimeEquals(receipt.IntentSha256, intent.Sha256))
                    throw new SnapshotRejection("V8 snapshot descriptor does not match the committed save intent.");
            }
            else
            {
                var valid = V8CommittedDescriptorValidation.Validate(scope, authority.OwnerId, file.Generation,
                    file, receipt.SaveId, receipt.IntentSha256);
                if (valid is null || !V8InitialNameLineage.TryRead(file, out var initial))
                    throw new SnapshotRejection("V8 snapshot descriptor does not match the committed save intent.");
                if (valid.HasAtomicOwnerProof &&
                    (valid.OwnerProof is not { } proof || V8ConferredFileVerification.VerifyMetadata(
                        new(scope, file.Generation), pinnedOwner, card, proof, valid.EncryptedMetadata) is null))
                    throw new SnapshotRejection("V8 snapshot signed file proof does not match its owner.");
                if (initial is null)
                {
                    if (names.ContainsKey(file.FileId) || removed.ContainsKey(file.FileId))
                        throw new SnapshotRejection("V8 namespace file has no immutable initial lineage.");
                }
                else
                {
                    if (!valid.HasAtomicOwnerProof)
                        throw new SnapshotRejection("V8 snapshot named descriptor lacks its owner proof.");
                    V8AuthenticatedNamespaceRecord name;
                    if (removed.Remove(file.FileId, out var tombstone))
                    {
                        renames.TryGetValue(tombstone.NodeId, out var terminalHistory);
                        if (names.ContainsKey(file.FileId) || card is null
                            || tombstone.ObservedContentGeneration != file.Generation
                            || V8RootUnlinkVisibility.VerifyOriginal(tombstone, card, terminalHistory ?? [], out bool general) is not { } removedName
                            || !general && terminalHistory is not null)
                            throw new SnapshotRejection("V8 snapshot terminal file lacks authenticated unlink history.");
                        if (terminalHistory is not null) renames.Remove(tombstone.NodeId);
                        name = removedName;
                    }
                    else
                    {
                        if (!names.Remove(file.FileId, out var currentName))
                            throw new SnapshotRejection("V8 snapshot named descriptor lacks its authenticated name.");
                        name = currentName;
                    }
                    if (name.Mutation.NodeRevision > 1)
                    {
                        if (!renames.Remove(name.Mutation.NodeId, out var rename) || card is null
                            || V8FileNameHistory.Verify(name, rename, card, file.Generation, expected.CatalogRevision) is not { } originalName)
                            throw new SnapshotRejection("V8 snapshot root rename is missing its exact signed history.");
                        name = originalName;
                    }
                    if (name.Mutation.NodeRevision != 1 || name.Mutation.OperationId != initial.SaveId
                        || name.Mutation.ContentGeneration != initial.Generation
                        || !generations.TryGetValue((file.FileId, initial.Generation), out var original)
                        || original.SaveId != initial.SaveId
                        || !CryptographicOperations.FixedTimeEquals(initial.Sha256, V8AtomicNamedCreate.Digest(name)))
                        throw new SnapshotRejection("V8 snapshot initial name or its receipt does not match.");
                }
            }
            foreach (var reference in manifest.Chunks)
            {
                bytes += reference.Length;
                if (bytes > budget.MaxCiphertextBytes)
                    throw new SnapshotRejection("V8 snapshot ciphertext byte limit exceeded.");
                objects.Add((manifest.Key(scope, reference.Ordinal), reference.Length, reference.Sha256));
            }
        }

        if (deltaSaves.Count != 0 || names.Count != 0 || renames.Count != 0 || removed.Count != 0 || fileGenerations + directories + childDirectories + changes + unlinks != expected.CatalogRevision)
            throw new SnapshotRejection("V8 snapshot descriptor history does not cover the required catalog revision.");

        foreach (var (key, length, sha256) in objects)
        {
            ct.ThrowIfCancellationRequested();
            byte[] buffer = new byte[length];
            using var output = new MemoryStream(buffer, writable: true);
            output.SetLength(0);
            if (!await storage.CopyToAsync(key, output, ct) || output.Length != length
                || !CryptographicOperations.FixedTimeEquals(SHA256.HashData(buffer), sha256))
                throw new SnapshotRejection("V8 snapshot is missing matching committed ciphertext.");
            if (staging is not null)
            {
                output.Position = 0;
                if (!await staging.TryCreateImmutableAsync(key, output, ct))
                    throw new SnapshotRejection("V8 snapshot ciphertext could not be staged independently.");
            }
        }

        ct.ThrowIfCancellationRequested();
        string? referenceSetDigest = pinnedOwner is null ? null : ComputeReferenceSetDigest(objects);
        if (referenceSetDigest is not null && !await V8OfflineSequentialAbandonment.VerifyAbsenceObservationsAtCurrentCutAsync(
                db, expected, referenceSetDigest, ct))
            throw new SnapshotRejection("V8 snapshot absence observation does not bind its exact current reference set.");
        if (prospectiveNamedInitial is not null && referenceSetDigest != prospectiveNamedInitial.ReferenceSetSha256)
            throw new SnapshotRejection("V8 prospective initial reservation does not bind the exact same-cut reference set.");
        if (prospectiveOverlay is not null && referenceSetDigest != prospectiveOverlay.ReferenceSetSha256
            || overlayRows.Any(a => a.AbandonedCatalogRevision == expected.CatalogRevision
                && (referenceSetDigest is null || Convert.ToHexString(a.AbandonedReferenceSetSha256!) != referenceSetDigest))
            || draftRows.Any(a => a.AbandonedCatalogRevision == expected.CatalogRevision
                && (referenceSetDigest is null || Convert.ToHexString(a.AbandonedReferenceSetSha256!) != referenceSetDigest))
            || deltaAnchors.Any(a => a.AbandonedCatalogRevision == expected.CatalogRevision
                && (referenceSetDigest is null || Convert.ToHexString(a.AbandonedReferenceSetSha256!) != referenceSetDigest)))
            throw new SnapshotRejection("V8 overlay abandonment does not bind its exact same-cut reference set.");
        return new(expected.CatalogRevision, files.Count, receipts.Count, objects.Count, bytes)
        {
            ImmutableRootDirectories = directories,
            ImmutableChildDirectories = childDirectories,
            NamedFiles = pinnedOwner is null ? 0 : files.Count(f => f.InitialNameSaveId != null),
            RootFileRenames = changes,
            TerminalUnlinks = unlinks,
            ReferencedCiphertextSetSha256 = referenceSetDigest,
        };
    }

    // Canonical, bounded reference inventory independent of DB ordering and provider paths.
    // Frame the UTF-8 key and the ciphertext length before the exact 32-byte SHA.
    internal static string ComputeReferenceSetDigest(List<(string Key, int Length, byte[] Sha256)> objects)
    {
        using var digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        digest.AppendData("CistaNAS/v8/paired-current-reference-set/v1"u8);
        Span<byte> number = stackalloc byte[4];
        BinaryPrimitives.WriteInt32BigEndian(number, objects.Count);
        digest.AppendData(number);
        string? previous = null;
        foreach (var entry in objects.OrderBy(x => x.Key, StringComparer.Ordinal))
        {
            if (string.Equals(previous, entry.Key, StringComparison.Ordinal) || entry.Sha256.Length != 32)
                throw new SnapshotRejection("V8 snapshot contains duplicate or malformed ciphertext references.");
            previous = entry.Key;
            byte[] key = Encoding.UTF8.GetBytes(entry.Key);
            BinaryPrimitives.WriteInt32BigEndian(number, key.Length);
            digest.AppendData(number);
            digest.AppendData(key);
            BinaryPrimitives.WriteInt32BigEndian(number, entry.Length);
            digest.AppendData(number);
            digest.AppendData(entry.Sha256);
        }
        return Convert.ToHexString(digest.GetHashAndReset());
    }

    // Bounded immutable directory trees. A renamed file's initial anchor and new
    // signed frame are checked separately against its exact durable receipt.
    private static async Task<(int, int, int, HashSet<long>, Dictionary<Guid, V8AuthenticatedNamespaceRecord>)> ReadSignedNamesAsync(
        AppDbContext db, V8ExpectedSnapshot expected, V8SlotSignerPin pin, V8ContactIdentityCard card, CancellationToken ct)
    {
        var rows = await db.Set<V8NamespaceNodeRecord>().AsNoTracking().Where(n => n.DeploymentId == expected.DeploymentId
            && n.VolumeId == expected.VolumeId).OrderBy(n => n.NodeId).Take(V8NamespaceProjection.MaxEntries + 1).ToArrayAsync(ct);
        if (rows.Length > V8NamespaceProjection.MaxEntries)
            throw new SnapshotRejection("V8 snapshot namespace exceeds its bound.");
        var dirs = rows.Where(n => n.FileId is null).ToDictionary(n => n.NodeId);
        var history = await V8DirectoryHistory.ReadAsync(db, expected.DeploymentId, expected.VolumeId, expected.KeyEpoch, ct);
        if (history is null) throw new SnapshotRejection("V8 directory history exceeds its bound.");
        var directoryRevisions = history.Values.SelectMany(r => r).Select(r => r.CatalogRevision).ToHashSet();
        int roots = 0, nested = 0;
        var names = new Dictionary<Guid, V8AuthenticatedNamespaceRecord>();
        var siblingKeys = new HashSet<(Guid?, string)>();
        foreach (var row in rows)
        {
            var name = V8AtomicNamedCreate.Unpack(row, pin.UserId);
            if (name is null || row.KeyEpoch != expected.KeyEpoch || row.NodeRevision < 1 || row.NodeRevision > expected.CatalogRevision
                || (row.ParentNodeId ?? Guid.Empty) != row.ParentCollisionKey
                || !V8NamespaceRecords.Verify(name.Mutation, pin, card, name)
                || !siblingKeys.Add((row.ParentNodeId, name.NameLookupToken))
                || !V8DirectoryParentChain.TryDepth(dirs, expected.DeploymentId, expected.VolumeId, expected.KeyEpoch, row.NodeId, row.ParentNodeId, out _))
                throw new SnapshotRejection("V8 snapshot contains an invalid signed name.");
            if (row.FileId is { } file)
            {
                if ((row.NodeRevision == 1 && name.Mutation.ContentGeneration != 1)
                    || (row.NodeRevision > 1 && name.Mutation.ContentGeneration < 1)
                    || (row.ParentNodeId is { } parent && !dirs.ContainsKey(parent))
                    || !names.TryAdd(file, name))
                    throw new SnapshotRejection("V8 snapshot name does not resolve to one initial file.");
            }
            else
            {
                history.Remove(row.NodeId, out var receipts);
                if (V8DirectoryHistory.VerifyLive(name, receipts ?? [], card, expected.CatalogRevision) is not { } initial)
                    throw new SnapshotRejection("V8 snapshot contains an invalid directory history.");
                if (initial.Mutation.ParentNodeId is null) roots++; else nested++;
            }
        }
        foreach (var terminal in history)
        {
            if (rows.Any(r => r.NodeId == terminal.Key) || V8DirectoryHistory.VerifyTerminal(terminal.Value, card,
                expected.CatalogRevision) is not { } initial)
                throw new SnapshotRejection("V8 snapshot contains an invalid terminal directory history.");
            if (initial.Mutation.ParentNodeId is null) roots++; else nested++;
        }
        return (roots, nested, directoryRevisions.Count, directoryRevisions, names);
    }

    private static T? Parse<T>(byte[] json)
    {
        try { return JsonSerializer.Deserialize<T>(json, StrictJson); }
        catch (JsonException) { throw new SnapshotRejection("V8 snapshot contains invalid typed JSON."); }
    }

    private sealed class SnapshotRejection(string message) : Exception(message);
}
