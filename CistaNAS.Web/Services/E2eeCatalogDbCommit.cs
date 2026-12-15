using CistaNAS.Web.Identity;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services;

// Storage primitive only. The caller must authenticate, validate the lease and
// operation's recovery namespace, and stage immutable objects before calling.
internal static class E2eeCatalogDbCommit
{
    internal static async Task<long> PublishAsync(
        AppDbContext db, string catalogId, string fileId, Guid operationId,
        long expectedGeneration, E2eeCatalogImportedEntry replacement, CancellationToken ct = default)
    {
        if (operationId == Guid.Empty || expectedGeneration < 0 || replacement.IsDirectory
            || replacement.ImportId != catalogId || replacement.EntryId != fileId)
            throw new ArgumentException("Invalid E2EE database publication request.");

        // A dedicated context owns this unit of work; never flush unrelated tracked changes.
        if (db.ChangeTracker.Entries().Any())
            throw new InvalidOperationException("Publication requires a fresh database context.");

        string key = operationId.ToString("N");
        var receipt = await db.Set<E2eeCatalogSaveReceipt>().AsNoTracking()
            .SingleOrDefaultAsync(x => x.ImportId == catalogId && x.OperationId == key, ct);
        if (receipt is not null)
        {
            if (receipt.EntryId != fileId || receipt.ExpectedGeneration != expectedGeneration)
                throw new Models.E2eeCatalogConflictException("The save operation ID is already in use.");
            return receipt.CommittedGeneration;
        }

        var snapshot = await db.Set<E2eeCatalogImport>().SingleAsync(x => x.Id == catalogId, ct);
        var current = await db.Set<E2eeCatalogImportedEntry>().Include(x => x.Chunks)
            .SingleAsync(x => x.ImportId == catalogId && !x.IsDirectory && x.EntryId == fileId, ct);
        if (current.ContentGeneration != expectedGeneration)
            throw new Models.E2eeCatalogConflictException("The file generation changed before publication.");

        long next = checked(snapshot.CatalogRevision + 1);
        if (replacement.ContentGeneration != next)
            throw new Models.E2eeCatalogConflictException("The catalog revision changed before publication.");
        var probe = new E2eeCatalogImport
        {
            Id = catalogId, CatalogRevision = next, SourceSha256 = snapshot.SourceSha256, Entries = [replacement]
        };
        _ = E2eeCatalogDbSnapshot.Read(probe);

        // Update only this file, not the entire catalog. Keep unchanged chunk rows.
        var oldChunks = current.Chunks.ToDictionary(x => x.Index);
        foreach (var chunk in replacement.Chunks)
        {
            if (oldChunks.Remove(chunk.Index, out var old))
            {
                old.ObjectId = chunk.ObjectId;
                old.CiphertextSha256 = chunk.CiphertextSha256;
                old.EncryptedLength = chunk.EncryptedLength;
                old.Revision = chunk.Revision;
                old.KeyEpoch = chunk.KeyEpoch;
            }
            else current.Chunks.Add(chunk);
        }
        db.RemoveRange(oldChunks.Values);
        current.ContentGeneration = next;
        current.Metadata = replacement.Metadata;
        snapshot.CatalogRevision = next;
        db.Add(new E2eeCatalogSaveReceipt
        {
            ImportId = catalogId, OperationId = key, EntryId = fileId,
            ExpectedGeneration = expectedGeneration, CommittedGeneration = next
        });

        // EF uses one transaction for the CAS, metadata, chunk changes and receipt.
        // A failure or unknown response must be reconciled using a new context.
        await db.SaveChangesAsync(ct);
        return next;
    }
}
