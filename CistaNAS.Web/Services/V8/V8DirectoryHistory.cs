using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

internal static class V8DirectoryHistory
{
    internal static async Task<Dictionary<Guid, V8DirectoryMutationReceiptRecord[]>?> ReadAsync(
        AppDbContext db, Guid deployment, Guid volume, int epoch, CancellationToken ct)
    {
        var rows = await db.Set<V8DirectoryMutationReceiptRecord>().AsNoTracking()
            .Where(r => r.DeploymentId == deployment && r.VolumeId == volume)
            .Take(V8PairedSnapshotVerifier.MaxReceipts + 1).ToArrayAsync(ct);
        if (rows.Length > V8PairedSnapshotVerifier.MaxReceipts
            || rows.Any(r => r.KeyEpoch != epoch || r.CatalogRevision < 2 || r.NodeRevision < 2)
            || rows.Select(r => r.CatalogRevision).Distinct().Count() != rows.Length)
            return null;
        return rows.GroupBy(r => r.NodeId).ToDictionary(g => g.Key, g => g.OrderBy(r => r.NodeRevision).ToArray());
    }

    internal static V8AuthenticatedNamespaceRecord? VerifyLive(V8AuthenticatedNamespaceRecord? current,
        IReadOnlyList<V8DirectoryMutationReceiptRecord> history, V8ContactIdentityCard owner, long catalogRevision)
        => VerifyLiveCore(current, history, owner, catalogRevision, allowLegacyImmutableInitial: false);

    // The pre-directory-mutation namespace endpoint accepted an authenticated
    // revision-one directory whose operation ID differs from its node ID.
    // Preserve that exact immutable read format only. All mutation, parent,
    // terminal and paired-snapshot checks keep the ordinary canonical rule.
    internal static V8AuthenticatedNamespaceRecord? VerifyReadSnapshot(V8AuthenticatedNamespaceRecord? current,
        IReadOnlyList<V8DirectoryMutationReceiptRecord> history, V8ContactIdentityCard owner, long catalogRevision)
        => VerifyLiveCore(current, history, owner, catalogRevision, allowLegacyImmutableInitial: true);

    private static V8AuthenticatedNamespaceRecord? VerifyLiveCore(V8AuthenticatedNamespaceRecord? current,
        IReadOnlyList<V8DirectoryMutationReceiptRecord> history, V8ContactIdentityCard owner,
        long catalogRevision, bool allowLegacyImmutableInitial)
    {
        if (current?.Mutation is not { FileId: null, ContentGeneration: 0 } final
            || final.DeploymentId != owner.DeploymentId || final.NodeRevision != history.Count + 1L
            || final.NodeRevision > catalogRevision || history.Count > V8PairedSnapshotVerifier.MaxReceipts)
            return null;
        var pin = new V8SlotSignerPin(owner.UserId, owner.Fingerprint);
        if (!V8NamespaceRecords.Verify(final, pin, owner, current)) return null;
        var operations = new HashSet<Guid>();
        long laterCatalog = catalogRevision == long.MaxValue ? long.MaxValue : catalogRevision + 1;
        for (int i = history.Count - 1; i >= 0; i--)
        {
            var r = history[i];
            var next = current.Mutation;
            if (r is not { PreviousAuthenticatedName.Length: > 0 and <= 8192, NewAuthenticatedName.Length: > 0 and <= 8192, TerminalSignature: null }
                || r.DeploymentId != final.DeploymentId || r.VolumeId != final.VolumeId || r.KeyEpoch != final.KeyEpoch
                || r.NodeId != final.NodeId || r.OperationId != next.OperationId || !operations.Add(r.OperationId)
                || r.NodeRevision != i + 2 || next.NodeRevision != i + 2
                || r.CatalogRevision < r.NodeRevision || r.CatalogRevision > catalogRevision || r.CatalogRevision >= laterCatalog
                || !JsonSerializer.SerializeToUtf8Bytes(current).AsSpan().SequenceEqual(r.NewAuthenticatedName))
                return null;
            var prior = Parse(r.PreviousAuthenticatedName);
            if (prior?.Mutation is not { FileId: null, ContentGeneration: 0 } old
                || old.DeploymentId != final.DeploymentId || old.VolumeId != final.VolumeId || old.KeyEpoch != final.KeyEpoch
                || old.NodeId != final.NodeId || old.NodeRevision != i + 1 || old.OperationId == next.OperationId
                || old.ParentNodeId == next.ParentNodeId && prior.NameLookupToken == current.NameLookupToken
                || !V8NamespaceRecords.Verify(old, pin, owner, prior)
                || next.PreviousNameSha256 != V8NamespaceRecords.PreviousNameDigest(prior))
                return null;
            current = prior;
            laterCatalog = r.CatalogRevision;
        }
        return current.Mutation is { NodeRevision: 1, ContentGeneration: 0, FileId: null } first
            && (first.NodeId == first.OperationId || allowLegacyImmutableInitial && history.Count == 0)
            && !operations.Contains(first.OperationId) ? current : null;
    }

    internal static V8AuthenticatedNamespaceRecord? VerifyTerminal(IReadOnlyList<V8DirectoryMutationReceiptRecord> history,
        V8ContactIdentityCard owner, long catalogRevision)
    {
        if (history.Count == 0 || history[^1] is not { NewAuthenticatedName: null, TerminalSignature.Length: 3309 } terminal
            || terminal.CatalogRevision <= 1 || terminal.CatalogRevision > catalogRevision
            || terminal.NodeRevision != history.Count + 1L)
            return null;
        var prior = Parse(terminal.PreviousAuthenticatedName);
        if (prior?.Mutation is not { FileId: null, ContentGeneration: 0 } m
            || m.NodeRevision + 1 != terminal.NodeRevision || m.NodeId != terminal.NodeId
            || m.DeploymentId != terminal.DeploymentId || m.VolumeId != terminal.VolumeId || m.KeyEpoch != terminal.KeyEpoch
            || history.Take(history.Count - 1).Any(r => r.OperationId == terminal.OperationId)
            || !V8NamespaceRecords.VerifyDirectoryUnlink(new(prior, terminal.OperationId, terminal.TerminalSignature),
                new(owner.UserId, owner.Fingerprint), owner))
            return null;
        var first = VerifyLive(prior, history.Take(history.Count - 1).ToArray(), owner, terminal.CatalogRevision - 1);
        return first?.Mutation.OperationId == terminal.OperationId ? null : first;
    }

    private static V8AuthenticatedNamespaceRecord? Parse(byte[] bytes)
    {
        if (bytes is not { Length: > 0 and <= 8192 }) return null;
        try
        {
            var record = JsonSerializer.Deserialize<V8AuthenticatedNamespaceRecord>(bytes);
            return record is not null && JsonSerializer.SerializeToUtf8Bytes(record).AsSpan().SequenceEqual(bytes) ? record : null;
        }
        catch (JsonException) { return null; }
    }
}
