using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Models;
using CistaNAS.Web.Storage;
using CistaNAS.Web.Volume;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services;

internal static class E2eeCatalogShadowImport
{
    internal static async Task<(int Entries, int Chunks, bool AlreadyImported)> RunAsync(
        AppDbContext db, IStorageProvider storage, string volume, IChunkStore? verifyChunks = null, CancellationToken ct = default)
    {
        if (volume.Length is 0 or > 128 || volume is "." or ".."
            || volume.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_' or '.')))
            throw new InvalidDataException("Invalid E2EE shadow-import volume name.");

        // Same cross-process lock as E2eeFileService. Import captures a stable source
        // revision, not a later mutable reread or a live dual-write.
        using var gate = await storage.AcquireLockAsync($"catalog-e2ee/{Uri.EscapeDataString(volume)}", ct);
        byte[] headerBytes = await ReadAsync(storage, $"{volume}/{VolumeHeader.FileName}", 4 * 1024 * 1024, ct);
        var header = JsonSerializer.Deserialize<VolumeHeader>(headerBytes);
        if (header is not { IsE2ee: true, StorageMode: "chunk" }
            || !Guid.TryParseExact(header.VolumeId, "N", out var volumeId) || volumeId == Guid.Empty)
            throw new InvalidDataException("A chunk-mode E2EE volume with a stable ID is required.");

        byte[] bytes = await ReadAsync(storage, $"{volume}/catalog-e2ee.json", 16 * 1024 * 1024, ct);
        var catalog = JsonSerializer.Deserialize<E2eeCatalog>(bytes)
            ?? throw new InvalidDataException("Missing E2EE catalog.");
        if (catalog.Revision < 0 || catalog.Files is null)
            throw new InvalidDataException("Invalid E2EE catalog revision or file set.");

        string hash = Convert.ToHexString(SHA256.HashData(bytes));
        string id = GetCatalogId(storage, volumeId);
        var old = await db.Set<E2eeCatalogImport>().AsNoTracking().SingleOrDefaultAsync(x => x.Id == id, ct);
        if (old is not null && (old.CatalogRevision != catalog.Revision || old.SourceSha256 != hash))
            throw new InvalidOperationException("A different revision is already shadow-imported; no rows were changed.");

        var import = new E2eeCatalogImport { Id = id, SourceSha256 = hash, CatalogRevision = catalog.Revision };
        int chunkTotal = 0;
        foreach (var (key, file) in catalog.Files)
        {
            if (file is null || !string.Equals(key, file.FileId, StringComparison.Ordinal) || !IsId(key)
                || file.UploadPending || file.PendingChunks is { Count: > 0 } || file.NeedsRepair)
                throw new InvalidDataException("Catalog includes invalid, uncommitted or damaged file metadata.");
            if (file.ChunkCount is < 1 or > 100_000 || file.ChunkHashes?.Count != file.ChunkCount
                || file.ChunkSizes?.Count != file.ChunkCount || file.ContentGeneration < 0
                || file.ChunkObjectIds is null || file.ChunkRevisions is null || file.ChunkKeyEpochs is null
                || file.ChunkObjectIds.Count > file.ChunkCount || file.ChunkRevisions.Count > file.ChunkCount
                || file.ChunkKeyEpochs.Count > file.ChunkCount)
                throw new InvalidDataException("Missing or inconsistent encrypted chunk metadata.");
            if (checked(chunkTotal += file.ChunkCount) > 100_000)
                throw new InvalidDataException("Shadow import exceeds the per-volume chunk limit.");

            var row = new E2eeCatalogImportedEntry
            {
                ImportId = id, EntryId = key, ContentGeneration = file.ContentGeneration, Metadata = []
            };
            long encryptedLength = 0;
            for (int i = 0; i < file.ChunkCount; i++)
            {
                string objectId = i < file.ChunkObjectIds.Count && !string.IsNullOrEmpty(file.ChunkObjectIds[i])
                    ? file.ChunkObjectIds[i] : key;
                string sha = file.ChunkHashes[i];
                int size = file.ChunkSizes[i];
                int rev = i < file.ChunkRevisions.Count ? file.ChunkRevisions[i] : 0;
                int epoch = i < file.ChunkKeyEpochs.Count ? file.ChunkKeyEpochs[i] : file.KeyEpoch;
                if (!IsObjectId(key, objectId) || sha is not { Length: 64 } || !sha.All(Uri.IsHexDigit)
                    || size <= 0 || rev < 0 || epoch < 0)
                    throw new InvalidDataException("Invalid ciphertext reference, hash, length or revision.");
                encryptedLength = checked(encryptedLength + size);
                row.Chunks.Add(new E2eeCatalogImportedChunk
                {
                    ImportId = id, EntryId = key, Index = i, ObjectId = objectId,
                    CiphertextSha256 = sha, EncryptedLength = size, Revision = rev, KeyEpoch = epoch
                });
            }
            if (file.EncryptedLength != encryptedLength)
                throw new InvalidDataException("Encrypted file length does not match its chunks.");
            file.WriteLeaseToken = null;
            file.PendingLeaseHash = null;
            file.PendingChunks = null;
            file.ChunkSizes.Clear();
            file.ChunkHashes.Clear();
            file.ChunkObjectIds.Clear();
            file.ChunkRevisions.Clear();
            file.ChunkKeyEpochs.Clear();
            row.Metadata = JsonSerializer.SerializeToUtf8Bytes(file);
            import.Entries.Add(row);
        }

        foreach (var (key, directory) in catalog.Directories ?? [])
        {
            if (directory is null || !IsId(key) || !string.Equals(key, directory.DirectoryId, StringComparison.Ordinal))
                throw new InvalidDataException("Invalid encrypted directory metadata.");
            import.Entries.Add(new E2eeCatalogImportedEntry
            {
                ImportId = id, EntryId = key, IsDirectory = true,
                Metadata = JsonSerializer.SerializeToUtf8Bytes(directory)
            });
        }

        if (verifyChunks is not null)
        {
            foreach (var chunk in import.Entries.SelectMany(x => x.Chunks))
            {
                byte[]? ciphertext = await verifyChunks.ReadChunkAsync(volume, chunk.ObjectId, chunk.Index, ct);
                if (ciphertext?.Length != chunk.EncryptedLength
                    || !string.Equals(Convert.ToHexString(SHA256.HashData(ciphertext)), chunk.CiphertextSha256,
                        StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException("A committed ciphertext object is missing or does not match its recorded length and SHA-256.");
            }
            byte[] current = await ReadAsync(storage, $"{volume}/catalog-e2ee.json", 16 * 1024 * 1024, ct);
            if (!string.Equals(hash, Convert.ToHexString(SHA256.HashData(current)), StringComparison.Ordinal))
                throw new InvalidOperationException("The authoritative catalog changed during verification.");
        }

        if (old is null)
        {
            // One EF SaveChanges transaction for the snapshot and all dependent rows.
            db.Set<E2eeCatalogImport>().Add(import);
            await db.SaveChangesAsync(ct);
        }
        {
            var persisted = await db.Set<E2eeCatalogImport>().AsNoTracking()
                .Include(x => x.Entries).ThenInclude(x => x.Chunks).AsSplitQuery()
                .SingleAsync(x => x.Id == id, ct);
            if (!SameEntries(import.Entries, persisted.Entries))
                throw new InvalidDataException("Existing shadow rows differ from the authoritative catalog.");
        }
        return (import.Entries.Count, chunkTotal, old is not null);
    }

    internal static string GetCatalogId(IStorageProvider storage, Guid volumeId)
        => GetCatalogId(storage.RecoveryIdentity, volumeId);

    internal static string GetCatalogId(string sourceStorageIdentity, Guid volumeId)
    {
        if (volumeId == Guid.Empty) throw new ArgumentException("An immutable volume ID is required.", nameof(volumeId));
        return Convert.ToHexString(SHA256.HashData(
            JsonSerializer.SerializeToUtf8Bytes(new[] { sourceStorageIdentity, volumeId.ToString("N") })));
    }

    private static bool IsId(string? id) => Guid.TryParseExact(id, "N", out var parsed) && parsed != Guid.Empty;

    internal static bool IsObjectId(string fileId, string? objectId)
    {
        if (string.Equals(fileId, objectId, StringComparison.Ordinal)) return true;
        string prefix = fileId + "/versions/";
        return objectId is not null && objectId.StartsWith(prefix, StringComparison.Ordinal)
            && IsId(objectId[prefix.Length..]);
    }

    private static bool SameEntries(List<E2eeCatalogImportedEntry> expected, List<E2eeCatalogImportedEntry> stored)
    {
        if (expected.Count != stored.Count) return false;
        var lookup = stored.ToDictionary(x => (x.IsDirectory, x.EntryId));
        return expected.All(e => lookup.TryGetValue((e.IsDirectory, e.EntryId), out var a)
            && e.ContentGeneration == a.ContentGeneration && e.Metadata.AsSpan().SequenceEqual(a.Metadata)
            && e.Chunks.OrderBy(x => x.Index).Select(ChunkValue)
                .SequenceEqual(a.Chunks.OrderBy(x => x.Index).Select(ChunkValue)));
    }

    private static (int, string, string, int, int, int) ChunkValue(E2eeCatalogImportedChunk c)
        => (c.Index, c.ObjectId, c.CiphertextSha256, c.EncryptedLength, c.Revision, c.KeyEpoch);

    internal static async Task<byte[]> ReadAsync(IStorageProvider storage, string path, int limit, CancellationToken ct)
        => await TryReadAsync(storage, path, limit, ct)
            ?? throw new InvalidDataException("Required E2EE shadow-import metadata object is missing.");

    internal static async Task<byte[]?> TryReadAsync(IStorageProvider storage, string path, int limit, CancellationToken ct)
    {
        using var destination = new BoundedMemoryStream(limit);
        return await storage.CopyToAsync(path, destination, ct) ? destination.ToArray() : null;
    }

    private sealed class BoundedMemoryStream(int limit) : MemoryStream
    {
        private void Check(int count)
        {
            if (Position + count > limit) throw new InvalidDataException("E2EE shadow-import metadata is too large.");
        }

        public override void Write(byte[] buffer, int offset, int count)
        {
            Check(count);
            base.Write(buffer, offset, count);
        }

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            Check(buffer.Length);
            base.Write(buffer);
        }

        public override void WriteByte(byte value)
        {
            Check(1);
            base.WriteByte(value);
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            Check(buffer.Length);
            return base.WriteAsync(buffer, cancellationToken);
        }

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            Check(count);
            return base.WriteAsync(buffer, offset, count, cancellationToken);
        }
    }
}
