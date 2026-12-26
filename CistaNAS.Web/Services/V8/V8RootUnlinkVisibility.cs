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

    /// <summary>Resolve the exact initial signed name for a terminal unlink.
    /// The first rename receipt is retained and must bind both signed names
    /// and precede the terminal catalog revision. An orphan is not a tombstone.</summary>
    internal static V8AuthenticatedNamespaceRecord? VerifyOriginal(V8NamespaceFileTombstoneRecord row,
        V8ContactIdentityCard owner, V8NamespaceRenameReceiptRecord? rename)
    {
        if (Verify(row, owner) is not { } terminal) return null;
        if (terminal.Mutation.NodeRevision == 1) return rename is null ? terminal : null;
        if (terminal.Mutation.NodeRevision != 2 || rename is null || rename.CatalogRevision >= row.CatalogRevision
            || rename.CatalogRevision <= rename.ObservedContentGeneration)
            return null;
        var first = V8RootRenameReadProof.Verify(terminal, rename, owner, row.ObservedContentGeneration);
        return first is not null && first.Mutation.OperationId != row.OperationId ? first : null;
    }

    internal static V8AuthenticatedNamespaceRecord? Verify(V8NamespaceFileTombstoneRecord row, V8ContactIdentityCard owner)
    {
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
        return V8NamespaceRecords.VerifyRootUnlink(new(initial, row.ObservedContentGeneration,
            row.OperationId, row.OwnerUnlinkSignature), new(owner.UserId, owner.Fingerprint), owner) ? initial : null;
    }
}
