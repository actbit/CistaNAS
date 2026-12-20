using System.Data;
using System.Text.Json;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Models;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services;

internal readonly record struct E2eeCatalogDbFence(Guid? Epoch, long? BaselineRevision)
{
    internal void RequireMatch(Guid? actualEpoch, long? actualBaseline, long actualRevision)
    {
        if (actualEpoch != Epoch || actualBaseline != BaselineRevision ||
            (BaselineRevision is long baseline && actualRevision < baseline))
            throw new InvalidDataException("The DB catalog authority changed after mount.");
    }

    internal void RequireMatch(E2eeCatalogImport row)
        => RequireMatch(row.AuthorityEpoch, row.AuthorityBaselineRevision, row.CatalogRevision);
}

// Only for committed snapshots. A missing/inconsistent DB row is an error, not
// permission to reconstruct from the retired JSON or return an empty catalog.
internal static class E2eeCatalogDbSnapshot
{
    internal static async Task<E2eeCatalog> LoadAsync(AppDbContext db, string catalogId,
        CancellationToken ct = default, bool includeStaging = false, E2eeCatalogDbFence? fence = null,
        string? fileId = null)
    {
        // Keep the revision, entries and chunks in one read snapshot.
        // A default SQLite serializable transaction uses BEGIN IMMEDIATE and
        // reserves the single writer slot even though this path never writes.
        if (db.Database.IsSqlite() && db.Database.GetDbConnection() is SqliteConnection sqlite)
        {
            await db.Database.OpenConnectionAsync(ct);
            try
            {
                ct.ThrowIfCancellationRequested();
                await using var read = sqlite.BeginTransaction(IsolationLevel.Serializable, deferred: true);
                await using var enlisted = await db.Database.UseTransactionAsync(read, ct)
                    ?? throw new InvalidOperationException("Could not enlist the SQLite catalog snapshot.");
                var catalog = await ReadRowsAsync(db, catalogId, ct, includeStaging, fence, fileId);
                await enlisted.CommitAsync(ct);
                return catalog;
            }
            finally { await db.Database.CloseConnectionAsync(); }
        }

        var isolation = db.Database.IsNpgsql() ? IsolationLevel.RepeatableRead : IsolationLevel.Serializable;
        await using var snapshot = await db.Database.BeginTransactionAsync(isolation, ct);
        var result = await ReadRowsAsync(db, catalogId, ct, includeStaging, fence, fileId);
        await snapshot.CommitAsync(ct);
        return result;
    }

    private static async Task<E2eeCatalog> ReadRowsAsync(AppDbContext db, string catalogId,
        CancellationToken ct, bool includeStaging, E2eeCatalogDbFence? fence, string? fileId)
    {
        var roots = db.Set<E2eeCatalogImport>().AsNoTracking();
        var graph = fileId is null
            ? roots.Include(x => x.Entries).ThenInclude(x => x.Chunks)
            : roots.Include(x => x.Entries.Where(x => !x.IsDirectory && x.EntryId == fileId)).ThenInclude(x => x.Chunks);
        var rows = await graph.AsSplitQuery()
            .SingleOrDefaultAsync(x => x.Id == catalogId, ct)
            ?? throw new InvalidDataException("The requested E2EE database catalog does not exist.");
        fence?.RequireMatch(rows);
        return Read(rows, includeStaging);
    }

    internal static E2eeCatalog Read(E2eeCatalogImport snapshot, bool includeStaging = false)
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
                || file.ChunkCount < 0 || row.Chunks.Count > file.ChunkCount
                || (!file.UploadPending && file.ChunkCount != row.Chunks.Count)
                || file.WriteLeaseToken is not null
                || (!includeStaging && (file.UploadPending || file.PendingChunks is not null
                    || file.PendingLeaseHash is not null || file.NeedsRepair))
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
            if (file.PendingChunks is { Count: > 0 } pending)
            {
                if (file.PendingLeaseHash is not { Length: 64 } || !file.PendingLeaseHash.All(Uri.IsHexDigit))
                    throw new InvalidDataException("Invalid staged E2EE upload lease.");
                foreach (var (index, chunk) in pending)
                {
                    if (index < 0 || chunk is null || chunk.Size <= 0 || chunk.Revision < 0 || chunk.KeyEpoch < 0
                        || !E2eeCatalogShadowImport.IsObjectId(row.EntryId, chunk.ObjectId)
                        || string.Equals(row.EntryId, chunk.ObjectId, StringComparison.Ordinal)
                        || chunk.Hash is not { Length: 64 } || !chunk.Hash.All(Uri.IsHexDigit))
                        throw new InvalidDataException("Invalid staged E2EE ciphertext reference.");
                }
            }
            if ((!file.UploadPending && file.EncryptedLength != total) || !catalog.Files.TryAdd(row.EntryId, file))
                throw new InvalidDataException("Invalid E2EE database file length or duplicate entry.");
        }
        return catalog;
    }

    internal static E2eeCatalogImportedEntry EncodeFile(string catalogId, E2eeFileEntry file)
    {
        // Clone metadata so taking a snapshot cannot mutate the service's active model.
        var metadata = JsonSerializer.Deserialize<E2eeFileEntry>(JsonSerializer.SerializeToUtf8Bytes(file))
            ?? throw new InvalidDataException("Invalid E2EE file metadata.");
        metadata.WriteLeaseToken = null;
        int written = file.ChunkSizes.Count;
        if (written != file.ChunkHashes.Count || written > file.ChunkCount
            || (!file.UploadPending && written != file.ChunkCount))
            throw new InvalidDataException("Invalid stored E2EE chunk arrays.");

        var row = new E2eeCatalogImportedEntry
        {
            ImportId = catalogId, EntryId = file.FileId, ContentGeneration = file.ContentGeneration, Metadata = []
        };
        for (int i = 0; i < written; i++)
        {
            string reference = i < file.ChunkObjectIds.Count && !string.IsNullOrEmpty(file.ChunkObjectIds[i])
                ? file.ChunkObjectIds[i] : file.FileId;
            row.Chunks.Add(new E2eeCatalogImportedChunk
            {
                ImportId = catalogId, EntryId = file.FileId, Index = i, ObjectId = reference,
                EncryptedLength = file.ChunkSizes[i], CiphertextSha256 = file.ChunkHashes[i],
                Revision = i < file.ChunkRevisions.Count ? file.ChunkRevisions[i] : 0,
                KeyEpoch = i < file.ChunkKeyEpochs.Count ? file.ChunkKeyEpochs[i] : file.KeyEpoch
            });
        }
        metadata.ChunkSizes.Clear();
        metadata.ChunkHashes.Clear();
        metadata.ChunkObjectIds.Clear();
        metadata.ChunkRevisions.Clear();
        metadata.ChunkKeyEpochs.Clear();
        row.Metadata = JsonSerializer.SerializeToUtf8Bytes(metadata);
        return row;
    }
}
