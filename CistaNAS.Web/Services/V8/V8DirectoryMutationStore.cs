using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

// Same short authority transaction as file namespace operations. Directory
// moves change only the authenticated node and therefore all descendant paths;
// empty rmdir removes only that node, retaining its signed terminal receipt.
internal sealed class V8DirectoryMutationStore(AppDbContext db)
{
    internal Task<V8DescriptorWriteResult> MoveAsync(string owner, V8AuthenticatedNamespaceRecord previous,
        V8AuthenticatedNamespaceRecord proposed, CancellationToken ct = default)
        => ApplyAsync(owner, previous, proposed, null, ct);

    internal Task<V8DescriptorWriteResult> RemoveAsync(string owner, V8DirectoryUnlinkProof proof, CancellationToken ct = default)
        => ApplyAsync(owner, proof.PreviousName, null, proof, ct);

    private async Task<V8DescriptorWriteResult> ApplyAsync(string owner, V8AuthenticatedNamespaceRecord? previous,
        V8AuthenticatedNamespaceRecord? proposed, V8DirectoryUnlinkProof? terminal, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(owner) || owner.Length > 256
            || previous is not { Mutation: { FileId: null, ContentGeneration: 0 } before,
                EncryptedName.Length: >= V8NamespaceRecords.MinEncryptedNameLength and <= V8NamespaceRecords.MaxEncryptedNameLength, Signature.Length: 3309, NameLookupToken.Length: 64 }
            || previous.OwnerId != owner || before.NodeId == Guid.Empty || before.NodeRevision < 1
            || before.NodeRevision >= V8PairedSnapshotVerifier.MaxReceipts || (proposed is null) == (terminal is null))
            return V8DescriptorWriteResult.Invalid;
        previous = V8AtomicNamedCreate.Copy(previous);
        Guid operation;
        Guid? parent;
        if (proposed is not null)
        {
            if (proposed is not { Mutation: { FileId: null, ContentGeneration: 0 } after,
                    EncryptedName.Length: >= V8NamespaceRecords.MinEncryptedNameLength and <= V8NamespaceRecords.MaxEncryptedNameLength, Signature.Length: 3309, NameLookupToken.Length: 64 }
                || proposed.OwnerId != owner || after.DeploymentId != before.DeploymentId || after.VolumeId != before.VolumeId
                || after.KeyEpoch != before.KeyEpoch || after.NodeId != before.NodeId || after.NodeRevision != before.NodeRevision + 1
                || after.PreviousNameSha256 != V8NamespaceRecords.PreviousNameDigest(previous))
                return V8DescriptorWriteResult.Invalid;
            proposed = V8AtomicNamedCreate.Copy(proposed);
            operation = after.OperationId;
            parent = after.ParentNodeId;
        }
        else
        {
            if (terminal?.Signature is not { Length: 3309 }) return V8DescriptorWriteResult.Invalid;
            terminal = terminal with { PreviousName = previous, Signature = terminal.Signature.ToArray() };
            operation = terminal.OperationId;
            parent = before.ParentNodeId;
        }
        if (operation == Guid.Empty || operation == before.OperationId || operation == before.NodeId) return V8DescriptorWriteResult.Invalid;
        var beforeBytes = JsonSerializer.SerializeToUtf8Bytes(previous);
        var afterBytes = proposed is null ? null : JsonSerializer.SerializeToUtf8Bytes(proposed);
        if (beforeBytes.Length > 8192 || afterBytes is { Length: > 8192 }) return V8DescriptorWriteResult.Invalid;
        if (db.ChangeTracker.HasChanges() || db.Database.CurrentTransaction is not null
            || System.Transactions.Transaction.Current is not null)
            throw new InvalidOperationException("An isolated namespace write requires a standalone context.");

        Guid deployment = before.DeploymentId, volume = before.VolumeId;
        int epoch = before.KeyEpoch;
        var files = new V8FileDescriptorStore(db);
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        var locked = await files.LockCatalogAuthorityAsync(deployment, volume, epoch, owner, ct);
        if (locked != V8DescriptorWriteResult.Written) return locked;
        if (await V8SequentialInitialNameBinding.HasPendingAsync(db, deployment, volume, ct)) return V8DescriptorWriteResult.Conflict;
        var card = await V8SequentialNamedLineage.ReadOwnerCardAsync(db, deployment, owner, ct);
        if (card is null) return V8DescriptorWriteResult.Invalid;
        var pin = new V8SlotSignerPin(owner, card.Fingerprint);
        if (!V8NamespaceRecords.Verify(before, pin, card, previous)
            || (proposed is not null ? !V8NamespaceRecords.Verify(proposed.Mutation, pin, card, proposed)
                : !V8NamespaceRecords.VerifyDirectoryUnlink(terminal, pin, card)))
            return V8DescriptorWriteResult.Invalid;
        var catalog = files.OwnedCatalog(deployment, volume, owner).Where(r => r.KeyEpoch == epoch);
        long? revision = await catalog.Select(r => r.CatalogRevision).SingleOrDefaultAsync(ct);
        if (revision is null || revision < 1 || revision > V8PairedSnapshotVerifier.MaxReceipts)
            return V8DescriptorWriteResult.Conflict;
        var names = db.Set<V8NamespaceNodeRecord>().AsNoTracking().Where(n => n.DeploymentId == deployment && n.VolumeId == volume);
        var rows = await names.Take(V8NamespaceProjection.MaxEntries + 1).ToArrayAsync(ct);
        var history = await V8DirectoryHistory.ReadAsync(db, deployment, volume, epoch, ct);
        if (rows.Length > V8NamespaceProjection.MaxEntries || history is null) return V8DescriptorWriteResult.Conflict;
        var dirs = rows.Where(r => r.FileId is null).ToDictionary(r => r.NodeId);
        foreach (var row in rows)
        {
            if (row.KeyEpoch != epoch || row.ParentCollisionKey != (row.ParentNodeId ?? Guid.Empty)
                || V8AtomicNamedCreate.Unpack(row, owner) is not { } signed
                || !V8NamespaceRecords.Verify(signed.Mutation, pin, card, signed)
                || !V8DirectoryParentChain.TryDepth(dirs, deployment, volume, epoch, row.NodeId, row.ParentNodeId, out _))
                return V8DescriptorWriteResult.Conflict;
            if (row.FileId is null && V8DirectoryHistory.VerifyLive(signed, history.GetValueOrDefault(row.NodeId) ?? [], card, revision.Value) is null)
                return V8DescriptorWriteResult.Conflict;
        }
        foreach (var missing in history.Where(pair => !dirs.ContainsKey(pair.Key)))
            if (rows.Any(r => r.NodeId == missing.Key) || V8DirectoryHistory.VerifyTerminal(missing.Value, card, revision.Value) is null)
                return V8DescriptorWriteResult.Conflict;

        var current = dirs.GetValueOrDefault(before.NodeId);
        var actual = current is null ? null : V8AtomicNamedCreate.Unpack(current, owner);
        var replay = history.Values.SelectMany(x => x).SingleOrDefault(r => r.OperationId == operation);
        if (replay is not null)
        {
            if (replay.NodeId != before.NodeId || replay.NodeRevision != before.NodeRevision + 1
                || !replay.PreviousAuthenticatedName.AsSpan().SequenceEqual(beforeBytes)
                || (proposed is null ? replay.NewAuthenticatedName is not null || replay.TerminalSignature is null
                        || !replay.TerminalSignature.AsSpan().SequenceEqual(terminal!.Signature)
                    : replay.TerminalSignature is not null || replay.NewAuthenticatedName is null
                        || !replay.NewAuthenticatedName.AsSpan().SequenceEqual(afterBytes)))
                return V8DescriptorWriteResult.Conflict;
            if (proposed is null) return current is null ? V8DescriptorWriteResult.AlreadyWritten : V8DescriptorWriteResult.Conflict;
            return actual is not null && CryptographicOperations.FixedTimeEquals(V8AtomicNamedCreate.Digest(actual), V8AtomicNamedCreate.Digest(proposed))
                ? V8DescriptorWriteResult.AlreadyWritten : V8DescriptorWriteResult.Conflict;
        }
        if (actual is null || revision.Value >= V8PairedSnapshotVerifier.MaxReceipts
            || !CryptographicOperations.FixedTimeEquals(V8AtomicNamedCreate.Digest(actual), V8AtomicNamedCreate.Digest(previous))
            || rows.Any(r => r.NodeId == operation)
            || await db.Set<V8NamespaceRenameReceiptRecord>().AsNoTracking().AnyAsync(r => r.DeploymentId == deployment
                && r.VolumeId == volume && r.KeyEpoch == epoch && r.OperationId == operation, ct)
            || await db.Set<V8NamespaceFileTombstoneRecord>().AsNoTracking().AnyAsync(r => r.DeploymentId == deployment
                && r.VolumeId == volume && r.KeyEpoch == epoch && r.OperationId == operation, ct))
            return V8DescriptorWriteResult.Conflict;
        // G1 admissions bind the parent in their signed intent but do not
        // persist a searchable parent ID. Until they do, fence every pending
        // initial admission in this volume rather than orphaning a child.
        var saves = db.Set<V8SaveOperationReceipt>().AsNoTracking().Where(r => r.DeploymentId == deployment && r.VolumeId == volume);
        if (await db.Set<V8UploadAdmissionRecord>().AsNoTracking().AnyAsync(a => a.DeploymentId == deployment
            && a.VolumeId == volume && a.ExpectedGeneration == 0
            && !saves.Any(r => r.FileId == a.FileId && r.SaveId == a.SaveId && r.OwnerId == a.OwnerId
                && r.KeyEpoch == a.KeyEpoch && r.CompletedGeneration == 1), ct))
            return V8DescriptorWriteResult.Conflict;
        var exact = names.Where(n => n.NodeId == before.NodeId && n.NodeRevision == before.NodeRevision && n.FileId == null);
        if (proposed is not null)
        {
            Guid destination = parent ?? Guid.Empty;
            if (rows.Any(n => n.NodeId != before.NodeId && n.ParentCollisionKey == destination && n.NameLookupToken == proposed.NameLookupToken))
                return V8DescriptorWriteResult.Conflict;
            // No tracked entity is mutated. Simulate the new parent and check
            // every descendant (including files) for cycle and depth.
            current!.ParentNodeId = parent;
            current.ParentCollisionKey = destination;
            foreach (var row in rows)
                if (!V8DirectoryParentChain.TryDepth(dirs, deployment, volume, epoch, row.NodeId, row.ParentNodeId, out _))
                    return V8DescriptorWriteResult.Conflict;
            if (await exact.ExecuteUpdateAsync(u => u.SetProperty(r => r.ParentNodeId, parent)
                .SetProperty(r => r.ParentCollisionKey, destination).SetProperty(r => r.NodeRevision, before.NodeRevision + 1)
                .SetProperty(r => r.NameLookupToken, proposed.NameLookupToken).SetProperty(r => r.EncryptedName, V8AtomicNamedCreate.Pack(proposed))
                .SetProperty(r => r.OwnerNameSignature, proposed.Signature), ct) != 1)
                return V8DescriptorWriteResult.Conflict;
        }
        else
        {
            if (rows.Any(r => r.ParentNodeId == before.NodeId)) return V8DescriptorWriteResult.Conflict;
            if (await exact.ExecuteDeleteAsync(ct) != 1) return V8DescriptorWriteResult.Conflict;
        }
        if (await catalog.Where(r => r.CatalogRevision == revision).ExecuteUpdateAsync(u =>
            u.SetProperty(r => r.CatalogRevision, revision + 1), ct) != 1)
            return V8DescriptorWriteResult.Conflict;
        db.Add(new V8DirectoryMutationReceiptRecord
        {
            DeploymentId = deployment, VolumeId = volume, KeyEpoch = epoch, NodeId = before.NodeId,
            OperationId = operation, NodeRevision = before.NodeRevision + 1, CatalogRevision = revision.Value + 1,
            PreviousAuthenticatedName = beforeBytes, NewAuthenticatedName = afterBytes, TerminalSignature = terminal?.Signature
        });
        await db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);
        return V8DescriptorWriteResult.Written;
    }
}
