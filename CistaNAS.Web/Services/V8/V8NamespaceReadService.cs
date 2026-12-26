using System.Data;
using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;
using Microsoft.Data.Sqlite;

namespace CistaNAS.Web.Services.V8;

/// <summary>Guarded small namespace snapshot. No object I/O, filenames or group keys server-side.</summary>
internal sealed class V8NamespaceReadService(AppDbContext db, IStorageProvider storage)
{
    internal async Task<V8NamespaceSnapshot?> ListAsync(Guid deployment, Guid volume, int epoch, string caller,
        Guid? receiverSlot, CancellationToken ct)
    {
        if (deployment == Guid.Empty || volume == Guid.Empty || epoch < 1 || receiverSlot == Guid.Empty
            || string.IsNullOrWhiteSpace(caller) || caller.Length > 256) return null;
        // A whole snapshot is intentional: a paged reader could see inconsistent parent paths
        // or blend pre-revoke and post-revoke state. No storage request occurs inside this transaction.
        // A deferred SQLite transaction gives the same read snapshot without reserving
        // the writer slot (BEGIN IMMEDIATE). This is the existing catalog pattern.
        if (db.Database.IsSqlite() && db.Database.GetDbConnection() is SqliteConnection sqlite)
        {
            await db.Database.OpenConnectionAsync(ct);
            try
            {
                ct.ThrowIfCancellationRequested();
                await using var read = sqlite.BeginTransaction(IsolationLevel.Serializable, deferred: true);
                await using var enlisted = await db.Database.UseTransactionAsync(read, ct)
                    ?? throw new InvalidOperationException("Could not enlist the V8 namespace read snapshot.");
                var snapshot = await ReadAsync(deployment, volume, epoch, caller, receiverSlot, ct);
                await enlisted.CommitAsync(ct);
                return snapshot;
            }
            finally { await db.Database.CloseConnectionAsync(); }
        }
        await using var tx = await db.Database.BeginTransactionAsync(IsolationLevel.RepeatableRead, ct);
        var result = await ReadAsync(deployment, volume, epoch, caller, receiverSlot, ct);
        await tx.CommitAsync(ct);
        return result;
    }

    private async Task<V8NamespaceSnapshot?> ReadAsync(Guid deployment, Guid volume, int epoch, string caller,
        Guid? receiverSlot, CancellationToken ct)
    {
        var volumeScope = await db.V8VolumeAuthorities.AsNoTracking().Where(v => v.DeploymentId == deployment
            && v.VolumeId == volume && v.KeyEpoch == epoch && !v.IsRetired
            && v.ProtocolVersion == V8VolumeBootstrap.ProtocolVersion && v.CatalogRevision.HasValue
            && v.OwnerPasswordWrappedGroupKey != null && (receiverSlot != null || v.OwnerId == caller))
            .Select(v => new { v.OwnerId, Revision = v.CatalogRevision!.Value }).SingleOrDefaultAsync(ct);
        if (volumeScope is null || volumeScope.Revision < 0) return null;

        if (receiverSlot is { } incoming && await new V8VolumeSlotRegistry(db)
            .ReadEnvelopeAsync(deployment, caller, incoming, volume, epoch, ct) is null) return null;
        var rows = await db.Set<V8NamespaceNodeRecord>().AsNoTracking()
            .Where(n => n.DeploymentId == deployment && n.VolumeId == volume)
            .OrderBy(n => n.NodeId).Take(V8NamespaceProjection.MaxEntries + 1).ToArrayAsync(ct);
        if (rows.Length > V8NamespaceProjection.MaxEntries || rows.Any(n => n.KeyEpoch != epoch))
            return null;
        // The descriptor establishes which names are required; enumerating names alone
        // would silently lose files if a namespace row were missing. Unnamed descriptors
        // without lineage stay outside this projection.
        var expected = await db.Set<V8FileDescriptorRecord>().AsNoTracking()
            .Where(f => f.DeploymentId == deployment && f.VolumeId == volume
                && (f.InitialNameSha256 != null || f.InitialNameSaveId != null || f.InitialNameGeneration != null))
            .OrderBy(f => f.FileId).Take(V8NamespaceProjection.MaxEntries + 1)
            .Select(f => new { f.FileId, f.KeyEpoch, f.Generation, f.InitialNameSaveId,
                f.InitialNameGeneration, f.InitialNameSha256, f.ObjectManifest }).ToArrayAsync(ct);
        if (expected.Length > V8NamespaceProjection.MaxEntries
            || expected.Any(f => f.KeyEpoch != epoch || f.InitialNameSaveId is null || f.InitialNameSaveId == Guid.Empty
                || f.InitialNameGeneration != 1 || f.InitialNameSha256 is not { Length: 32 }
                || f.Generation < 1 || f.Generation > volumeScope.Revision))
            return null;
        var byFile = expected.ToDictionary(f => f.FileId);
        // Only exactly verified tombstones may account for a retained descriptor
        // without a live name; never interpret a missing name as implicit deletion.
        var unlinked = await db.Set<V8NamespaceFileTombstoneRecord>().AsNoTracking()
            .Where(r => r.DeploymentId == deployment && r.VolumeId == volume)
            .Take(V8NamespaceProjection.MaxEntries + 1).ToArrayAsync(ct);
        if (unlinked.Length > V8NamespaceProjection.MaxEntries || unlinked.Any(t => t.KeyEpoch != epoch
            || t.CatalogRevision > volumeScope.Revision)) return null;
        // All rename rows and names are read in this same database snapshot.
        var renamed = await db.Set<V8NamespaceRenameReceiptRecord>().AsNoTracking()
            .Where(r => r.DeploymentId == deployment && r.VolumeId == volume)
            .Take(V8FileNameHistory.MaxReceipts + 1).ToArrayAsync(ct);
        if (renamed.Length > V8FileNameHistory.MaxReceipts || renamed.Any(r => r.KeyEpoch != epoch
            || r.NodeRevision < 2 || r.CatalogRevision is < 2 || r.CatalogRevision > volumeScope.Revision)
            || renamed.Select(r => r.CatalogRevision).Distinct().Count() != renamed.Length)
            return null;
        var history = renamed.GroupBy(r => r.NodeId).ToDictionary(g => g.Key, g => g.ToArray());
        var directoryHistory = await V8DirectoryHistory.ReadAsync(db, deployment, volume, epoch, ct);
        if (directoryHistory is null) return null;
        var directories = rows.Where(r => r.FileId is null).ToDictionary(r => r.NodeId);
        foreach (var row in rows)
            if (row.ParentCollisionKey != (row.ParentNodeId ?? Guid.Empty)
                || !V8DirectoryParentChain.TryDepth(directories, deployment, volume, epoch, row.NodeId, row.ParentNodeId, out _))
                return null;
        V8ContactIdentityCard? historyOwner = null;
        if (directories.Count > 0 || directoryHistory.Count > 0 || history.Count > 0 || unlinked.Length > 0 || expected.Any(f => V8SequentialMarker.IsNamed(f.ObjectManifest) || V8DeltaMarker.TryRead(f.ObjectManifest, out _, out _, out _)))
        {
            var identity = await db.V8SigningIdentities.AsNoTracking().SingleOrDefaultAsync(
                i => i.DeploymentId == deployment && i.UserId == volumeScope.OwnerId, ct);
            if (identity is null) return null;
            historyOwner = new(deployment, volumeScope.OwnerId, identity.SigningPublicKey, identity.Fingerprint);
            if (!V8IdentityEnrollmentProof.Verify(new(historyOwner, identity.DerivationVersion, identity.Salt,
                    identity.EnrollmentSignature), deployment, volumeScope.OwnerId)) return null;
        }

        if ((renamed.Length > 0 || unlinked.Length > 0) && (historyOwner is null
            || !V8FileReplacementHistory.Verify(renamed, unlinked, deployment, volume, epoch, historyOwner))) return null;

        foreach (var gone in unlinked)
        {
            history.TryGetValue(gone.NodeId, out var terminalHistory);
            if (historyOwner is null || !byFile.Remove(gone.FileId, out var retained)
                || gone.ObservedContentGeneration != retained.Generation
                || V8RootUnlinkVisibility.VerifyOriginal(gone, historyOwner, terminalHistory ?? [], out bool general) is not { } original
                || !general && (terminalHistory is not null && !V8DeltaMarker.TryRead(retained.ObjectManifest, out _, out _, out _)
                    || V8SequentialMarker.IsNamed(retained.ObjectManifest))
                || original.Mutation.OperationId != retained.InitialNameSaveId
                || original.Mutation.ContentGeneration != retained.InitialNameGeneration
                || !CryptographicOperations.FixedTimeEquals(retained.InitialNameSha256!, V8AtomicNamedCreate.Digest(original))
                || !await db.Set<V8SaveOperationReceipt>().AsNoTracking().AnyAsync(r =>
                    r.DeploymentId == deployment && r.VolumeId == volume && r.FileId == gone.FileId
                    && r.KeyEpoch == epoch && r.OwnerId == volumeScope.OwnerId
                    && r.SaveId == original.Mutation.OperationId && r.CompletedGeneration == 1 && r.ExpectedGeneration == 0, ct))
                return null;
            if (terminalHistory is not null) history.Remove(gone.NodeId);
        }
        if (rows.Count(n => n.FileId is not null) != byFile.Count
            || rows.Any(n => n.FileId is { } fileId && !byFile.ContainsKey(fileId)))
            return null;
        var descriptors = new V8FileDescriptorStore(db);
        var recipient = new V8RecipientFileReadService(db, storage);
        var entries = new List<V8NamespaceSnapshotEntry>(rows.Length);
        bool verifiedRecipient = receiverSlot is null;
        foreach (var row in rows)
        {
            var record = V8AtomicNamedCreate.Unpack(row, volumeScope.OwnerId);
            if (record is null || record.Mutation.NodeRevision < 1 || record.Mutation.NodeRevision > volumeScope.Revision)
                return null;
            if (row.FileId is not { } file)
            {
                directoryHistory.Remove(row.NodeId, out var dirHistory);
                if (historyOwner is null || V8DirectoryHistory.VerifyReadSnapshot(record, dirHistory ?? [], historyOwner, volumeScope.Revision) is not { } initialDirectory)
                    return null;
                entries.Add(new(record, null, null, row.NodeRevision == 1 ? null : initialDirectory));
                continue;
            }
            var scope = new V8FileDekContext(deployment, volume, file, epoch);
            var initial = byFile[file];
            long generation = initial.Generation;
            V8AuthenticatedNamespaceRecord initialName = record;
            if (record.Mutation.NodeRevision != 1
                || history.ContainsKey(record.Mutation.NodeId))
            {
                if (!history.Remove(record.Mutation.NodeId, out var move) || historyOwner is null
                    || V8FileNameHistory.Verify(record, move, historyOwner, generation, volumeScope.Revision) is not { } provenInitial)
                    return null;
                initialName = provenInitial;
            }
            var m = initialName.Mutation;
            if (m.ContentGeneration != initial.InitialNameGeneration || m.OperationId != initial.InitialNameSaveId
                || !CryptographicOperations.FixedTimeEquals(initial.InitialNameSha256!, V8AtomicNamedCreate.Digest(initialName))
                || !await db.Set<V8SaveOperationReceipt>().AsNoTracking().AnyAsync(r =>
                    r.DeploymentId == deployment && r.VolumeId == volume && r.FileId == file && r.KeyEpoch == epoch
                    && r.OwnerId == volumeScope.OwnerId && r.SaveId == m.OperationId
                    && r.CompletedGeneration == m.ContentGeneration && r.ExpectedGeneration == m.ContentGeneration - 1, ct))
                return null;
            if (V8DeltaMarker.TryRead(initial.ObjectManifest, out _, out long deltaGeneration, out _))
            {
                if (historyOwner is null || deltaGeneration != generation)
                    return null;
                V8DeltaCommitted? delta;
                if (receiverSlot is { } deltaSlot)
                {
                    delta = await recipient.DescribeNamedDeltaAsync(scope, caller, deltaSlot, generation, ct);
                    if (delta is null) return null;
                    verifiedRecipient = true;
                }
                else
                    delta = await V8DeltaCommittedStore.ReadNamedOwnInSnapshotAsync(db,
                        new(scope, generation), volumeScope.OwnerId, ct);
                if (delta is null) return null;
                entries.Add(new(record, delta.Intent.OwnerProof, delta.Intent.EncryptedMetadata,
                    ReferenceEquals(initialName, record) ? null : initialName));
                continue;
            }
            if (V8SequentialMarker.IsNamed(initial.ObjectManifest))
            {
                // Keep the complete slot authorization and current named receipt
                // in this existing snapshot. A legacy parse failure is no grant.
                if (historyOwner is null
                    || !V8SequentialMarker.TryRead(initial.ObjectManifest, out var save, out long markerGeneration, out _)
                    || markerGeneration != generation) return null;
                if (receiverSlot is { } sequentialSlot)
                {
                    var selected = await recipient.DescribeNamedSequentialAsync(scope, caller, sequentialSlot, generation, ct);
                    if (selected is null) return null;
                    verifiedRecipient = true;
                    entries.Add(new(record, selected.OwnerProof, selected.EncryptedMetadata,
                        ReferenceEquals(initialName, record) ? null : initialName));
                    continue;
                }
                var fileRow = await db.Set<V8FileDescriptorRecord>().AsNoTracking().SingleOrDefaultAsync(f =>
                    f.DeploymentId == deployment && f.VolumeId == volume && f.FileId == file && f.KeyEpoch == epoch
                    && f.Generation == generation, ct);
                var fileReceipt = await db.Set<V8SaveOperationReceipt>().AsNoTracking().SingleOrDefaultAsync(r =>
                    r.DeploymentId == deployment && r.VolumeId == volume && r.FileId == file && r.SaveId == save, ct);
                var pin = new V8SlotSignerPin(volumeScope.OwnerId, historyOwner.Fingerprint);
                if (fileRow is null || fileReceipt is null || await V8SequentialCommittedReadService.ValidateCommittedAsync(
                    db, fileRow, fileReceipt, new(scope, generation), pin, historyOwner, ct, allowNamed: true) is not { } sequential)
                    return null;
                entries.Add(new(record, sequential.OwnerProof, sequential.EncryptedMetadata,
                    ReferenceEquals(initialName, record) ? null : initialName));
                continue;
            }
            V8FileDescriptor? descriptor;
            // Authenticates the complete roster and signed slot attachment once, inside the same
            // snapshot. All later descriptors share the same volume/epoch/owner and authorization.
            if (!verifiedRecipient)
            {
                descriptor = await recipient.DescribeAsync(scope, caller, receiverSlot!.Value, generation, ct);
                verifiedRecipient = descriptor is not null;
            }
            else descriptor = await descriptors.ReadCommittedOwnAsync(scope, volumeScope.OwnerId, generation, ct);
            if (descriptor is not { HasAtomicOwnerProof: true, OwnerProof: { } proof }
                || descriptor.EncryptedMetadata is not { Length: >= 1 and <= V8ConferredFileVerification.MaxEncryptedMetadataBytes }
                || descriptor.Manifest?.InitialNameSaveId != m.OperationId
                || descriptor.Manifest?.InitialNameGeneration != m.ContentGeneration
                || (descriptor.Manifest?.NamedCreateSha256 is not { Length: 32 } hash
                    || !CryptographicOperations.FixedTimeEquals(hash, initial.InitialNameSha256!)))
                return null;
            entries.Add(new(record, proof, descriptor.EncryptedMetadata,
                ReferenceEquals(initialName, record) ? null : initialName));
        }
        foreach (var removedDirectory in directoryHistory)
        {
            if (historyOwner is null || rows.Any(r => r.NodeId == removedDirectory.Key)
                || V8DirectoryHistory.VerifyTerminal(removedDirectory.Value, historyOwner, volumeScope.Revision) is null)
                return null;
        }
        // Do not expose a directory-only snapshot to a receiver until a reusable verified
        // recipient-grant service is factored out. Empty means no data to reveal.
        if (history.Count != 0 || !verifiedRecipient && entries.Count > 0) return null;
        return new(deployment, volume, epoch, volumeScope.Revision, entries.ToArray());
    }
}
