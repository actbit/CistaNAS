using System.Text.Json;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Models;

namespace CistaNAS.Web.Services;

// Only for committed snapshots. A missing/inconsistent DB row is an error, not
// permission to reconstruct from the retired JSON or return an empty catalog.
internal static class E2eeCatalogDbSnapshot
{
    internal static E2eeCatalog Read(E2eeCatalogImport snapshot)
    {
        if (snapshot.CatalogRevision < 0)
            throw new InvalidDataException("Invalid E2EE database catalog revision.");

        var catalog = new E2eeCatalog { Revision = snapshot.CatalogRevision };
        foreach (var row in snapshot.Entries)
        {
            if (!string.Equals(row.ImportId, snapshot.Id, StringComparison.Ordinal))
                throw new InvalidDataException("E2EE database entry belongs to another snapshot.");

            if (row.IsDirectory)
            {
                var directory = JsonSerializer.Deserialize<E2eeDirectoryEntry>(row.Metadata);
                if (directory is null || directory.DirectoryId != row.EntryId || row.Chunks.Count != 0
                    || row.ContentGeneration != 0 || !catalog.Directories.TryAdd(row.EntryId, directory))
                    throw new InvalidDataException("Invalid E2EE database directory row.");
                continue;
            }

            var file = JsonSerializer.Deserialize<E2eeFileEntry>(row.Metadata);
            if (file is null || file.FileId != row.EntryId || file.ContentGeneration != row.ContentGeneration
                || row.ContentGeneration < 0 || row.ContentGeneration > snapshot.CatalogRevision
                || file.ChunkCount != row.Chunks.Count || file.UploadPending || file.WriteLeaseToken is not null
                || file.PendingChunks is not null || file.PendingLeaseHash is not null || file.NeedsRepair
                || file.ChunkSizes is not { Count: 0 } || file.ChunkHashes is not { Count: 0 }
                || file.ChunkObjectIds is not { Count: 0 } || file.ChunkRevisions is not { Count: 0 }
                || file.ChunkKeyEpochs is not { Count: 0 })
                throw new InvalidDataException("Invalid E2EE database file row.");

            long total = 0;
            foreach (var chunk in row.Chunks.OrderBy(x => x.Index))
            {
                if (chunk.Index != file.ChunkSizes.Count || chunk.ImportId != row.ImportId
                    || chunk.EntryId != row.EntryId || chunk.IsDirectory
                    || !E2eeCatalogShadowImport.IsObjectId(row.EntryId, chunk.ObjectId)
                    || chunk.EncryptedLength <= 0 || chunk.Revision < 0 || chunk.KeyEpoch < 0
                    || chunk.CiphertextSha256 is not { Length: 64 } || !chunk.CiphertextSha256.All(Uri.IsHexDigit))
                    throw new InvalidDataException("Invalid E2EE database chunk row.");

                total = checked(total + chunk.EncryptedLength);
                file.ChunkSizes.Add(chunk.EncryptedLength);
                file.ChunkHashes.Add(chunk.CiphertextSha256);
                file.ChunkObjectIds.Add(chunk.ObjectId);
                file.ChunkRevisions.Add(chunk.Revision);
                file.ChunkKeyEpochs.Add(chunk.KeyEpoch);
            }
            if (file.EncryptedLength != total || !catalog.Files.TryAdd(row.EntryId, file))
                throw new InvalidDataException("Invalid E2EE database file length or duplicate entry.");
        }
        return catalog;
    }
}
