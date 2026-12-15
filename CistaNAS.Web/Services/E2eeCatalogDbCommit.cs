using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Web.Identity;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services;

// Storage primitive only. The caller must authenticate, validate the lease and
// operation's recovery namespace, and stage immutable objects before calling.
internal static class E2eeCatalogDbCommit
{
    internal static async Task<long> PublishAsync(
        AppDbContext db, string catalogId, string fileId, Guid operationId,
        long expectedGeneration, string requestSha256, E2eeCatalogImportedEntry replacement, CancellationToken ct = default, E2eeCatalogDbFence? fence = null)
    {
        if (operationId == Guid.Empty || expectedGeneration < 0 || replacement.IsDirectory
            || replacement.ImportId != catalogId || replacement.EntryId != fileId)
            throw new ArgumentException("Invalid E2EE database publication request.");

        // A dedicated context owns this unit of work; never flush unrelated tracked changes.
        if (db.ChangeTracker.Entries().Any())
            throw new InvalidOperationException("Publication requires a fresh database context.");

        var prior = await FindAsync(db, catalogId, fileId, operationId, expectedGeneration, requestSha256, ct, fence);
        if (prior.HasValue) return prior.Value;
        string key = operationId.ToString("N");

        var snapshot = await db.Set<E2eeCatalogImport>().SingleAsync(x => x.Id == catalogId, ct);
        fence?.RequireMatch(snapshot);
        var current = await db.Set<E2eeCatalogImportedEntry>().Include(x => x.Chunks)
            .SingleAsync(x => x.ImportId == catalogId && !x.IsDirectory && x.EntryId == fileId, ct);
        if (current.ContentGeneration != expectedGeneration)
            throw new Models.E2eeCatalogConflictException("The file generation changed before publication.");

        long next = checked(snapshot.CatalogRevision + 1);
        bool wasPending = JsonSerializer.Deserialize<Models.E2eeFileEntry>(current.Metadata)!.UploadPending;
        bool changed = wasPending || !current.Chunks.OrderBy(x => x.Index).Select(E2eeCatalogDbStore.ChunkIdentity)
            .SequenceEqual(replacement.Chunks.OrderBy(x => x.Index).Select(E2eeCatalogDbStore.ChunkIdentity));
        long publishedGeneration = changed ? next : current.ContentGeneration;
        if (replacement.ContentGeneration != publishedGeneration)
            throw new Models.E2eeCatalogConflictException("The catalog revision changed before publication.");
        var probe = new E2eeCatalogImport
        {
            Id = catalogId, CatalogRevision = next, SourceSha256 = snapshot.SourceSha256, Entries = [replacement]
        };
        _ = E2eeCatalogDbSnapshot.Read(probe);

        E2eeCatalogDbStore.ApplyEntry(db, current, replacement);
        snapshot.CatalogRevision = next;
        db.Add(new E2eeCatalogSaveReceipt
        {
            ImportId = catalogId, OperationId = key, EntryId = fileId, RequestSha256 = requestSha256,
            ExpectedGeneration = expectedGeneration, CommittedGeneration = publishedGeneration
        });

        // EF uses one transaction for the CAS, metadata, chunk changes and receipt.
        // A failure or unknown response must be reconciled using a new context.
        await db.SaveChangesAsync(ct);
        return publishedGeneration;
    }

    // Call on a fresh, authoritative primary connection before uploading again.
    // The caller obtains the actor and lease from authorization, not client input.
    internal static async Task<long?> FindAsync(AppDbContext db, string catalogId, string fileId,
        Guid operationId, long expectedGeneration, string requestSha256, CancellationToken ct = default,
        E2eeCatalogDbFence? fence = null)
    {
        if (operationId == Guid.Empty || expectedGeneration < 0
            || requestSha256 is not { Length: 64 } || !requestSha256.All(Uri.IsHexDigit))
            throw new ArgumentException("Invalid E2EE save operation identity.");
        string key = operationId.ToString("N");
        var query =
            from root in db.Set<E2eeCatalogImport>().AsNoTracking()
            where root.Id == catalogId
            join candidate in db.Set<E2eeCatalogSaveReceipt>().AsNoTracking().Where(x => x.OperationId == key)
                on root.Id equals candidate.ImportId into receipts
            from saved in receipts.DefaultIfEmpty()
            select new { root.AuthorityEpoch, root.AuthorityBaselineRevision, root.CatalogRevision, Saved = saved };
        var matched = await query.SingleOrDefaultAsync(ct)
            ?? throw new InvalidDataException("The requested E2EE database catalog does not exist.");
        fence?.RequireMatch(matched.AuthorityEpoch, matched.AuthorityBaselineRevision, matched.CatalogRevision);
        var receipt = matched.Saved;
        if (receipt is null)
            return null;
        if (receipt.EntryId != fileId || receipt.ExpectedGeneration != expectedGeneration
            || !string.Equals(receipt.RequestSha256, requestSha256, StringComparison.Ordinal))
            throw new Models.E2eeCatalogConflictException("The save operation ID is already in use.");
        return receipt.CommittedGeneration;
    }

    internal static string RequestFingerprint(string recoveryNamespace, string catalogId,
        string fileId, string actorId, string leaseHash, long expectedGeneration,
        long actualEncryptedLength, int? chunkCount, long? expectedRevision)
        => Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(new
        {
            Domain = "cistanas-e2ee-save-v1", recoveryNamespace, catalogId, fileId, actorId, leaseHash,
            expectedGeneration, actualEncryptedLength, chunkCount, expectedRevision
        })));
}
