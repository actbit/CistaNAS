using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

/// <summary>Opt-in isolated compound file replacement. No HTTP route, provider
/// deletion, capacity credit or general runtime activation.</summary>
internal sealed class V8AtomicFileReplaceStore(AppDbContext db)
{
    internal async Task<V8DescriptorWriteResult> ReplaceAsync(string owner, V8FileReplaceProof? supplied,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(owner) || owner.Length > 256 || supplied?.Source?.Mutation is not { } scope
            || scope.DeploymentId == Guid.Empty || scope.VolumeId == Guid.Empty || scope.KeyEpoch < 1)
            return V8DescriptorWriteResult.Invalid;
        if (db.ChangeTracker.HasChanges() || db.Database.CurrentTransaction is not null
            || System.Transactions.Transaction.Current is not null)
            throw new InvalidOperationException("A compound V8 namespace mutation requires a standalone context.");
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        try
        {
            var locked = await new V8FileDescriptorStore(db).LockCatalogAuthorityAsync(scope.DeploymentId,
                scope.VolumeId, scope.KeyEpoch, owner, ct);
            if (locked != V8DescriptorWriteResult.Written) return locked;
            var card = await V8SequentialNamedLineage.ReadOwnerCardAsync(db, scope.DeploymentId, owner, ct);
            if (card is null || V8NamespaceRecords.VerifyFileReplace(supplied, new(owner, card.Fingerprint), card) is not { } proof)
                return V8DescriptorWriteResult.Invalid;
            // Validate all already retained compound transitions before changing anything.
            if (!await V8FileReplacementHistory.VerifyAsync(db, scope.DeploymentId, scope.VolumeId, scope.KeyEpoch, card, ct))
                return V8DescriptorWriteResult.Conflict;
            var before = proof.Source.Mutation;
            var destination = proof.Destination.PreviousName.Mutation;
            var priorMove = await db.Set<V8NamespaceRenameReceiptRecord>().AsNoTracking().SingleOrDefaultAsync(r =>
                r.DeploymentId == scope.DeploymentId && r.VolumeId == scope.VolumeId && r.KeyEpoch == scope.KeyEpoch
                && r.OperationId == proof.Proposed.Mutation.OperationId, ct);
            var priorTerminal = await db.Set<V8NamespaceFileTombstoneRecord>().AsNoTracking().SingleOrDefaultAsync(r =>
                r.DeploymentId == scope.DeploymentId && r.VolumeId == scope.VolumeId && r.FileId == destination.FileId, ct);
            if (priorMove is not null || priorTerminal is not null)
            {
                // An exact historical replay may be resolved after additional
                // legitimate saves or moves. Never resurrect a previous name.
                if (priorMove is not { ReplacementSignature: { } signature } || priorTerminal is null
                    || !signature.AsSpan().SequenceEqual(proof.Signature)
                    || !priorMove.PreviousAuthenticatedName.AsSpan().SequenceEqual(JsonSerializer.SerializeToUtf8Bytes(proof.Source))
                    || !priorMove.NewAuthenticatedName.AsSpan().SequenceEqual(JsonSerializer.SerializeToUtf8Bytes(proof.Proposed))
                    || priorTerminal.ReplacementMoveOperationId != priorMove.OperationId || priorTerminal.OperationId != proof.Destination.OperationId
                    || priorTerminal.CatalogRevision != priorMove.CatalogRevision - 1
                    || priorTerminal.ObservedContentGeneration != proof.Destination.ObservedContentGeneration
                    || !priorTerminal.PreviousAuthenticatedName.AsSpan().SequenceEqual(JsonSerializer.SerializeToUtf8Bytes(proof.Destination.PreviousName))
                    || !priorTerminal.OwnerUnlinkSignature.AsSpan().SequenceEqual(proof.Destination.Signature)
                    || !await RetainedLineageAsync(before.FileId!.Value, requireTerminal: false)
                    || !await RetainedLineageAsync(destination.FileId!.Value, requireTerminal: true))
                    return V8DescriptorWriteResult.Conflict;
                await tx.CommitAsync(ct);
                return V8DescriptorWriteResult.AlreadyWritten;
            }
            // Both helpers use this same transaction. A stale source, wrong destination,
            // receipt mismatch or failed second step rolls the first step back as well.
            var removed = await new V8RootFileUnlinkStore(db).UnlinkReplacementUnderTransactionAsync(owner, proof, ct);
            if (removed is not (V8DescriptorWriteResult.Written or V8DescriptorWriteResult.AlreadyWritten)) return removed;
            var moved = await new V8RootNoReplaceRenameStore(db).MoveReplacementUnderTransactionAsync(owner, proof, ct);
            if (moved is not (V8DescriptorWriteResult.Written or V8DescriptorWriteResult.AlreadyWritten)) return moved;
            if (removed != V8DescriptorWriteResult.Written || moved != V8DescriptorWriteResult.Written
                || !await V8FileReplacementHistory.VerifyAsync(db, scope.DeploymentId, scope.VolumeId, scope.KeyEpoch, card, ct))
                return V8DescriptorWriteResult.Conflict;
            await tx.CommitAsync(ct);
            return moved;

            async Task<bool> RetainedLineageAsync(Guid fileId, bool requireTerminal)
            {
                var current = await db.Set<V8FileDescriptorRecord>().AsNoTracking().SingleOrDefaultAsync(r =>
                    r.DeploymentId == scope.DeploymentId && r.VolumeId == scope.VolumeId && r.KeyEpoch == scope.KeyEpoch
                    && r.FileId == fileId, ct);
                if (current is null || !V8InitialNameLineage.TryRead(current, out var initial) || initial is null) return false;
                var file = new V8FileDekContext(scope.DeploymentId, scope.VolumeId, fileId, scope.KeyEpoch);
                if (requireTerminal && await db.Set<V8NamespaceNodeRecord>().AsNoTracking().AnyAsync(r =>
                    r.DeploymentId == scope.DeploymentId && r.VolumeId == scope.VolumeId && r.FileId == fileId, ct)) return false;
                return await V8SequentialNamedLineage.VerifyInitialAsync(db, file, initial, card, ct,
                    allowFirstRenameAtGeneration: current.Generation, allowTerminalUnlinkAtGeneration: current.Generation) is not null;
            }
        }
        finally { db.ChangeTracker.Clear(); }
    }
}

/// <summary>Validate both sides of every signed compound transition. The source
/// name itself signs the replacement domain, so dropping the extra receipt fields
/// cannot silently turn it into a standalone move.</summary>
internal static class V8FileReplacementHistory
{
    internal static async Task<bool> VerifyAsync(AppDbContext db, Guid deployment, Guid volume, int epoch,
        V8ContactIdentityCard card, CancellationToken ct)
    {
        var moves = await db.Set<V8NamespaceRenameReceiptRecord>().AsNoTracking()
            .Where(r => r.DeploymentId == deployment && r.VolumeId == volume)
            .Take(V8FileNameHistory.MaxReceipts + 1).ToArrayAsync(ct);
        var terminal = await db.Set<V8NamespaceFileTombstoneRecord>().AsNoTracking()
            .Where(r => r.DeploymentId == deployment && r.VolumeId == volume)
            .Take(V8NamespaceProjection.MaxEntries + 1).ToArrayAsync(ct);
        return Verify(moves, terminal, deployment, volume, epoch, card);
    }

    // Verify the particular history used in pinned reads and writes. Ignore
    // unrelated rows here: a compound transaction temporarily contains an
    // unpaired new destination tombstone before it writes its exact move.
    internal static async Task<bool> VerifyForFileAsync(AppDbContext db,
        Guid deployment, Guid volume, int epoch, V8ContactIdentityCard card,
        IReadOnlyCollection<V8NamespaceRenameReceiptRecord> history,
        V8NamespaceFileTombstoneRecord? ownTerminal, CancellationToken ct)
    {
        var relevant = history.Where(r => r.ReplacementSignature is not null).ToList();
        if (ownTerminal?.ReplacementMoveOperationId is { } move && relevant.All(r => r.OperationId != move))
        {
            var pairedMove = await db.Set<V8NamespaceRenameReceiptRecord>().AsNoTracking().SingleOrDefaultAsync(r =>
                r.DeploymentId == deployment && r.VolumeId == volume && r.KeyEpoch == epoch && r.OperationId == move, ct);
            if (pairedMove is null) return false;
            relevant.Add(pairedMove);
        }
        if (relevant.Count == 0) return true;
        var ids = relevant.Select(r => r.OperationId).ToArray();
        var tombstones = await db.Set<V8NamespaceFileTombstoneRecord>().AsNoTracking().Where(r =>
            r.DeploymentId == deployment && r.VolumeId == volume && r.ReplacementMoveOperationId.HasValue
            && ids.Contains(r.ReplacementMoveOperationId.Value)).Take(V8NamespaceProjection.MaxEntries + 1).ToArrayAsync(ct);
        return Verify(relevant, tombstones, deployment, volume, epoch, card);
    }

    internal static bool Verify(IReadOnlyCollection<V8NamespaceRenameReceiptRecord> moves,
        IReadOnlyCollection<V8NamespaceFileTombstoneRecord> terminal, Guid deployment, Guid volume, int epoch,
        V8ContactIdentityCard card)
    {
        if (moves.Count > V8FileNameHistory.MaxReceipts || terminal.Count > V8NamespaceProjection.MaxEntries
            || moves.Any(r => r.DeploymentId != deployment || r.VolumeId != volume || r.KeyEpoch != epoch)
            || terminal.Any(r => r.DeploymentId != deployment || r.VolumeId != volume || r.KeyEpoch != epoch)) return false;
        var paired = new HashSet<Guid>();
        var pin = new V8SlotSignerPin(card.UserId, card.Fingerprint);
        foreach (var row in moves)
        {
            var proposed = ReadFrame(row.NewAuthenticatedName);
            if (proposed is null || proposed.Mutation.IsReplacement != (row.ReplacementSignature is not null)) return false;
            if (!proposed.Mutation.IsReplacement) continue;
            if (row.ReplacementSignature is not { Length: 3309 }
                || proposed.Mutation.OperationId != row.OperationId || proposed.Mutation.NodeId != row.NodeId
                || proposed.Mutation.NodeRevision != row.NodeRevision || proposed.Mutation.ContentGeneration != row.ObservedContentGeneration
                || proposed.Mutation.DeploymentId != deployment || proposed.Mutation.VolumeId != volume
                || proposed.Mutation.KeyEpoch != epoch || row.CatalogRevision <= 2) return false;
            var candidates = terminal.Where(t => t.ReplacementMoveOperationId == row.OperationId).Take(2).ToArray();
            if (candidates.Length != 1) return false;
            var gone = candidates[0];
            var target = ReadFrame(gone.PreviousAuthenticatedName);
            var previous = ReadFrame(row.PreviousAuthenticatedName);
            if (target is null || previous is null || !paired.Add(gone.FileId)
                || gone.CatalogRevision != row.CatalogRevision - 1 || gone.FileId != target.Mutation.FileId
                || gone.NodeId != target.Mutation.NodeId || gone.ObservedContentGeneration >= gone.CatalogRevision
                || gone.OwnerUnlinkSignature is not { Length: 3309 }
                || V8NamespaceRecords.VerifyFileReplace(new(previous, proposed,
                    new(target, gone.ObservedContentGeneration, gone.OperationId, gone.OwnerUnlinkSignature,
                        gone.ReplacementMoveOperationId), row.ReplacementSignature), pin, card) is null) return false;
        }
        return terminal.All(t => (t.ReplacementMoveOperationId is not null) == paired.Contains(t.FileId));
    }

    private static V8AuthenticatedNamespaceRecord? ReadFrame(byte[]? bytes)
    {
        if (bytes is not { Length: > 0 and <= 8192 }) return null;
        try
        {
            var frame = JsonSerializer.Deserialize<V8AuthenticatedNamespaceRecord>(bytes);
            return frame?.Mutation is not null && JsonSerializer.SerializeToUtf8Bytes(frame).AsSpan().SequenceEqual(bytes) ? frame : null;
        }
        catch (JsonException) { return null; }
    }
}
