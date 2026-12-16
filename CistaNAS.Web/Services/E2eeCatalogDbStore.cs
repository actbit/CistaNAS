using System.Text.Json;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Models;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services;

internal static class E2eeCatalogDbStore
{
    // Persist normal catalog mutations (lease-bound staging, creates, removals and
    // encrypted metadata changes). Final publication with a save receipt uses
    // E2eeCatalogDbCommit instead, so it cannot commit without its receipt.
    internal static async Task SaveAsync(AppDbContext db, string catalogId,
        E2eeCatalog catalog, CancellationToken ct = default, E2eeCatalogDbFence? fence = null)
    {
        if (db.ChangeTracker.Entries().Any())
            throw new InvalidOperationException("Saving requires a fresh database context.");

        var persisted = await db.Set<E2eeCatalogImport>()
            .Include(x => x.Entries).ThenInclude(x => x.Chunks).AsSplitQuery()
            .SingleOrDefaultAsync(x => x.Id == catalogId, ct)
            ?? throw new InvalidDataException("The requested E2EE database catalog does not exist.");
        fence?.RequireMatch(persisted);
        if (persisted.CatalogRevision != catalog.Revision)
            throw new E2eeCatalogConflictException("The catalog changed before it could be saved.");

        var next = new E2eeCatalogImport
        {
            Id = persisted.Id, SourceSha256 = persisted.SourceSha256,
            CatalogRevision = checked(catalog.Revision + 1)
        };
        foreach (var (fileId, file) in catalog.Files)
        {
            if (fileId != file.FileId) throw new InvalidDataException("Inconsistent E2EE file ID.");
            next.Entries.Add(E2eeCatalogDbSnapshot.EncodeFile(catalogId, file));
        }
        foreach (var (id, directory) in catalog.Directories)
        {
            if (id != directory.DirectoryId) throw new InvalidDataException("Inconsistent E2EE directory ID.");
            next.Entries.Add(new E2eeCatalogImportedEntry
            {
                ImportId = catalogId, EntryId = id, IsDirectory = true,
                Metadata = JsonSerializer.SerializeToUtf8Bytes(directory)
            });
        }
        _ = E2eeCatalogDbSnapshot.Read(next, includeStaging: true);

        var old = persisted.Entries.ToDictionary(x => (x.IsDirectory, x.EntryId));
        foreach (var updated in next.Entries)
        {
            if (!old.Remove((updated.IsDirectory, updated.EntryId), out var existing))
            {
                // A newly reserved file is not a published generation.
                if (!updated.IsDirectory &&
                    (updated.ContentGeneration != 0
                     || !JsonSerializer.Deserialize<E2eeFileEntry>(updated.Metadata)!.UploadPending))
                    throw new E2eeCatalogConflictException("A new file must be staged before publication.");
                persisted.Entries.Add(updated);
                continue;
            }
            if (existing.ContentGeneration != updated.ContentGeneration)
                throw new E2eeCatalogConflictException("A file generation can only change through publication.");
            if (!updated.IsDirectory)
            {
                bool wasPending = JsonSerializer.Deserialize<E2eeFileEntry>(existing.Metadata)!.UploadPending;
                bool isPending = JsonSerializer.Deserialize<E2eeFileEntry>(updated.Metadata)!.UploadPending;
                if (wasPending != isPending)
                    throw new E2eeCatalogConflictException("Publication must update the file's visibility atomically.");
                var previous = existing.Chunks.OrderBy(x => x.Index).Select(ChunkIdentity);
                var candidate = updated.Chunks.OrderBy(x => x.Index).Select(ChunkIdentity);
                if (!wasPending && !previous.SequenceEqual(candidate))
                    throw new E2eeCatalogConflictException("Committed ciphertext references need a publication receipt.");
            }
            ApplyEntry(db, existing, updated);
        }
        db.RemoveRange(old.Values);
        persisted.CatalogRevision = next.CatalogRevision;
        await db.SaveChangesAsync(ct);
        catalog.Revision = next.CatalogRevision;
    }

    internal static (int, string, string, int, int, int) ChunkIdentity(E2eeCatalogImportedChunk x)
        => (x.Index, x.ObjectId, x.CiphertextSha256, x.EncryptedLength, x.Revision, x.KeyEpoch);

    internal static void ApplyEntry(AppDbContext db, E2eeCatalogImportedEntry current, E2eeCatalogImportedEntry replacement)
    {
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
        current.ContentGeneration = replacement.ContentGeneration;
        if (!current.Metadata.AsSpan().SequenceEqual(replacement.Metadata))
            current.Metadata = replacement.Metadata;
    }
}
