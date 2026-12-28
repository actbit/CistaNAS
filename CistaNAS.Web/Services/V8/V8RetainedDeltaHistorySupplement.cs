using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

/// <summary>Explicit, separate stopped-pair supplement for overwritten committed
/// G2+ objects still bound by verified delta history. The existing current-pair
/// reference set, receipt, and old restore format remain unchanged. The caller
/// must retain both directories and independently verify them against the same
/// restored DB. No publication, capacity credit, or physical deletion.</summary>
internal static class V8RetainedDeltaHistorySupplement
{
    internal const string ObjectsDirectory = "retained-history-objects";
    internal const string ReceiptFile = "v8-retained-history.json";
    internal sealed record Report(int Objects, long CiphertextBytes, string Sha256);
    private sealed record Reference(string Key, int Length, string Sha256);

    internal static async Task<Report> CopyAsync(AppDbContext db, IStorageProvider source,
        IStorageProvider currentPair, IStorageProvider destination,
        IReadOnlyList<V8QuiescedLocalPair.VolumeCut> cuts,
        IReadOnlyList<V8QuiescedLocalPair.VolumeReport> verifiedCurrent,
        V8PairVerificationBudget budget, CancellationToken ct)
    {
        if (!V8OfflineSequentialAbandonment.DistinctProviders(source, currentPair)
            || !V8OfflineSequentialAbandonment.DistinctProviders(source, destination)
            || !V8OfflineSequentialAbandonment.DistinctProviders(currentPair, destination)
            || (await destination.ListAsync(null, ct)).Count != 0)
            throw new InvalidDataException("A separate, empty historical supplement staging provider is required.");
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(budget.PerVerificationTimeout);
        var stop = deadline.Token;
        var refs = await EnumerateAsync(db, currentPair, cuts, verifiedCurrent, budget, stop);
        foreach (var item in refs)
        {
            stop.ThrowIfCancellationRequested();
            byte[] body = await V8EncryptedObjectStaging.ReadVerifiedChunkAsync(source, item.Key,
                new(0, item.Length, Convert.FromHexString(item.Sha256)), stop);
            try
            {
                using var input = new MemoryStream(body, writable: false);
                if (!await destination.TryCreateImmutableAsync(item.Key, input, stop))
                    throw new InvalidDataException("A historical supplement key could not be created independently.");
            }
            finally { CryptographicOperations.ZeroMemory(body); }
        }
        return await VerifyReferencesAsync(destination, refs, stop);
    }

    // Reconstruct the exact old references from the independently restored DB
    // and independently supplied pins, never trusting the informational receipt.
    internal static async Task<(Report Report, IReadOnlySet<string> Keys)> VerifyAsync(AppDbContext db,
        IStorageProvider currentPair, IStorageProvider supplement,
        IReadOnlyList<V8QuiescedLocalPair.VolumeCut> cuts, V8PairVerificationBudget budget, CancellationToken ct)
    {
        if (!V8OfflineSequentialAbandonment.DistinctProviders(currentPair, supplement))
            throw new InvalidDataException("An independent current pair and historical supplement are required.");
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(budget.PerVerificationTimeout);
        var stop = deadline.Token;
        var verified = new List<V8QuiescedLocalPair.VolumeReport>();
        foreach (var cut in cuts)
            verified.Add(new(cut.Expected, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(
                db, currentPair, cut.Expected, cut.IndependentlyPinnedOwner, stop, budget)));
        var refs = await EnumerateAsync(db, currentPair, cuts, verified, budget, stop);
        var report = await VerifyReferencesAsync(supplement, refs, stop);
        return (report, refs.Select(r => r.Key).ToHashSet(StringComparer.Ordinal));
    }

    private static async Task<Reference[]> EnumerateAsync(AppDbContext db, IStorageProvider currentPair,
        IReadOnlyList<V8QuiescedLocalPair.VolumeCut> cuts,
        IReadOnlyList<V8QuiescedLocalPair.VolumeReport> verifiedCurrent,
        V8PairVerificationBudget budget, CancellationToken ct)
    {
        var frozen = V8QuiescedLocalPair.FreezeCuts(cuts);
        if (verifiedCurrent.Count != frozen.Length || frozen.Any(c =>
            !verifiedCurrent.Any(v => v.Expected == c.Expected && v.Report.ReferencedCiphertextSetSha256 is { Length: 64 })))
            throw new InvalidDataException("The exact complete verified current cut is required.");
        // The verified v1 pair can also contain retained G1 and terminal
        // objects; an unchanged G1 key subsequently overwritten must not be
        // copied again into the supplement. Validate each overlapping binding.
        var pairedInventory = await currentPair.ListAsync(null, ct);
        var pairedKeys = pairedInventory.ToHashSet(StringComparer.Ordinal);
        if (pairedKeys.Count != pairedInventory.Count || pairedKeys.Count != verifiedCurrent.Sum(v => v.Report.Objects))
            throw new InvalidDataException("The current pair contains unverified or duplicate objects.");
        var refs = new Dictionary<string, Reference>(StringComparer.Ordinal);
        long total = checked(verifiedCurrent.Sum(v => v.Report.CiphertextBytes));
        if (total > budget.MaxCiphertextBytes)
            throw new InvalidDataException("The current pair already exceeds the shared ciphertext budget.");
        foreach (var cut in frozen)
        {
            var expected = cut.Expected;
            var rows = await db.Set<V8FileDescriptorRecord>().AsNoTracking().Where(f =>
                f.DeploymentId == expected.DeploymentId && f.VolumeId == expected.VolumeId
                && f.KeyEpoch == expected.KeyEpoch).Take(V8PairedSnapshotVerifier.MaxFiles + 1).ToArrayAsync(ct);
            if (rows.Length > V8PairedSnapshotVerifier.MaxFiles) throw new InvalidDataException("The file inventory is out of bounds.");
            foreach (var row in rows)
            {
                if (!V8DeltaMarker.TryRead(row.ObjectManifest, out _, out _, out _)) continue;
                var retained = new Dictionary<string, Reference>(StringComparer.Ordinal);
                var file = new V8FileDekContext(row.DeploymentId, row.VolumeId, row.FileId, row.KeyEpoch);
                bool terminal = await V8RootUnlinkVisibility.ExistsAsync(db, file, ct);
                var current = await V8DeltaCommittedStore.ValidateCommittedAsync(db, row, new(file, row.Generation),
                    cut.IndependentlyPinnedOwner, ct, allowTerminalUnlinkedForPair: terminal,
                    captureRetainedReferences: objects =>
                    {
                        foreach (var o in objects)
                        {
                            var item = new Reference(o.Key, o.Length, o.Sha256);
                            if (!retained.TryAdd(item.Key, item) && retained[item.Key] != item)
                                throw new InvalidDataException("A retained key carries inconsistent authenticated ciphertext bindings.");
                        }
                    }) ?? throw new InvalidDataException("The exact signed retained delta history cannot be reconstructed.");
                // G1 and current G3+ are already included in the existing
                // paired verifier. Only overwritten G2+ keys are supplemented.
                foreach (var o in current.Objects)
                    if (!retained.Remove(o.Key, out var item) || item.Length != o.Length || item.Sha256 != o.Sha256)
                        throw new InvalidDataException("The current reference does not match its retained history.");
                foreach (var item in retained.Values)
                {
                    if (pairedKeys.Contains(item.Key))
                    {
                        byte[] paired = await V8EncryptedObjectStaging.ReadVerifiedChunkAsync(currentPair, item.Key,
                            new(0, item.Length, Convert.FromHexString(item.Sha256)), ct);
                        CryptographicOperations.ZeroMemory(paired);
                        continue;
                    }
                    if (!refs.TryAdd(item.Key, item))
                        throw new InvalidDataException("A history key aliases an unrelated file or volume.");
                    total = checked(total + item.Length);
                    if (total > budget.MaxCiphertextBytes)
                        throw new InvalidDataException("The pair plus retained history exceeds the explicit aggregate ciphertext budget.");
                }
            }
        }
        return refs.Values.OrderBy(r => r.Key, StringComparer.Ordinal).ToArray();
    }

    private static async Task<Report> VerifyReferencesAsync(IStorageProvider storage, Reference[] refs, CancellationToken ct)
    {
        var keys = await storage.ListAsync(null, ct);
        if (keys.Count != refs.Length || keys.Distinct(StringComparer.Ordinal).Count() != keys.Count
            || !keys.ToHashSet(StringComparer.Ordinal).SetEquals(refs.Select(r => r.Key)))
            throw new InvalidDataException("The supplement is not the exact retained historical reference set.");
        foreach (var item in refs)
        {
            byte[] body = await V8EncryptedObjectStaging.ReadVerifiedChunkAsync(storage, item.Key,
                new(0, item.Length, Convert.FromHexString(item.Sha256)), ct);
            CryptographicOperations.ZeroMemory(body);
        }
        string framed = V8PairedSnapshotVerifier.ComputeReferenceSetDigest(
            refs.Select(r => (r.Key, r.Length, Convert.FromHexString(r.Sha256))).ToList());
        string digest = Convert.ToHexString(SHA256.HashData(
            System.Text.Encoding.ASCII.GetBytes("CistaNAS/v8/retained-delta-supplement/v1:" + framed)));
        return new(refs.Length, refs.Sum(r => (long)r.Length), digest);
    }
}
