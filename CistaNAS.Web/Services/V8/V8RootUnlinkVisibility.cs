using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

internal static class V8RootUnlinkVisibility
{
    internal static Task<bool> ExistsAsync(AppDbContext db, V8FileDekContext scope, CancellationToken ct)
        => db.Set<V8NamespaceFileTombstoneRecord>().AnyAsync(t => t.DeploymentId == scope.DeploymentId
            && t.VolumeId == scope.VolumeId && t.FileId == scope.FileId, ct);

    // Legacy first-root rename replay callers retain their strict one-receipt shape.
    internal static V8AuthenticatedNamespaceRecord? VerifyOriginal(V8NamespaceFileTombstoneRecord row,
        V8ContactIdentityCard owner, V8NamespaceRenameReceiptRecord? rename)
        => VerifyOriginal(row, owner, rename is null ? [] : [rename], out _);

    internal static V8AuthenticatedNamespaceRecord? VerifyOriginal(V8NamespaceFileTombstoneRecord row,
        V8ContactIdentityCard owner, IReadOnlyList<V8NamespaceRenameReceiptRecord> history, out bool general)
    {
        general = false;
        if (Verify(row, owner, out general) is not { } terminal) return null;
        if (history.Any(r => r.OperationId == row.OperationId)) return null;
        if (terminal.Mutation.NodeRevision == 1) return history.Count == 0 ? terminal : null;
        V8AuthenticatedNamespaceRecord? first;
        if (general)
            first = V8FileNameHistory.Verify(terminal, history, owner, row.ObservedContentGeneration, row.CatalogRevision - 1);
        else
        {
            if (terminal.Mutation.NodeRevision != 2 || history.Count != 1
                || history[0].CatalogRevision >= row.CatalogRevision
                || history[0].CatalogRevision <= history[0].ObservedContentGeneration)
                return null;
            first = V8RootRenameReadProof.Verify(terminal, history[0], owner, row.ObservedContentGeneration);
        }
        return first is not null && first.Mutation.OperationId != row.OperationId ? first : null;
    }

    internal static V8AuthenticatedNamespaceRecord? Verify(V8NamespaceFileTombstoneRecord row, V8ContactIdentityCard owner)
        => Verify(row, owner, out _);

    private static V8AuthenticatedNamespaceRecord? Verify(V8NamespaceFileTombstoneRecord row, V8ContactIdentityCard owner, out bool general)
    {
        general = false;
        if (row is not { PreviousAuthenticatedName.Length: > 0 and <= 8192, OwnerUnlinkSignature.Length: 3309 }
            || row.CatalogRevision <= row.ObservedContentGeneration || row.ObservedContentGeneration < 1)
            return null;
        V8AuthenticatedNamespaceRecord? initial;
        try { initial = JsonSerializer.Deserialize<V8AuthenticatedNamespaceRecord>(row.PreviousAuthenticatedName); }
        catch (JsonException) { return null; }
        if (initial?.Mutation is not { } m || m.DeploymentId != row.DeploymentId || m.VolumeId != row.VolumeId
            || m.KeyEpoch != row.KeyEpoch || m.NodeId != row.NodeId || m.FileId != row.FileId
            || !JsonSerializer.SerializeToUtf8Bytes(initial).AsSpan().SequenceEqual(row.PreviousAuthenticatedName))
            return null;
        var proof = new V8RootFileUnlinkProof(initial, row.ObservedContentGeneration, row.OperationId, row.OwnerUnlinkSignature, row.ReplacementMoveOperationId);
        var pin = new V8SlotSignerPin(owner.UserId, owner.Fingerprint);
        general = row.ReplacementMoveOperationId is { } move
            ? V8NamespaceRecords.VerifyFileReplacementUnlink(proof, move, pin, owner)
            : V8NamespaceRecords.VerifyFileUnlink(proof, pin, owner);
        return general || V8NamespaceRecords.VerifyRootUnlink(proof, pin, owner) ? initial : null;
    }
}
