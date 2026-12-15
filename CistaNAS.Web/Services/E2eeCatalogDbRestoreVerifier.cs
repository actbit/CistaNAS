using System.Security.Cryptography;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using CistaNAS.Web.Volume;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services;

// The input is a matched DB and object-store restore candidate. No object or
// catalog is modified. Run this against an offline, disposable restore first.
internal static class E2eeCatalogDbRestoreVerifier
{
    internal static async Task<(long CatalogRevision, int Files, int Chunks)> VerifyAsync(
        AppDbContext db, IStorageProvider storage, IChunkStore chunks, string volume,
        Guid expectedVolumeId, string sourceStorageIdentity, CancellationToken ct = default)
    {
        if (volume.Length is 0 or > 128 || volume is "." or ".."
            || volume.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_' or '.')))
            throw new InvalidDataException("Invalid E2EE restore volume name.");

        if (string.IsNullOrWhiteSpace(sourceStorageIdentity) || sourceStorageIdentity.Length > 4096)
            throw new InvalidDataException("The backup manifest did not identify the source database catalog.");

        using var guard = await storage.AcquireLockAsync($"catalog-e2ee/{Uri.EscapeDataString(volume)}", ct);
        // Read the volume header (not the legacy catalog) to bind the restored object
        // namespace to the exact immutable volume identity supplied by the operator.
        byte[] headerBytes = await E2eeCatalogShadowImport.ReadAsync(storage,
            $"{volume}/{VolumeHeader.FileName}", 4 * 1024 * 1024, ct);
        var header = System.Text.Json.JsonSerializer.Deserialize<VolumeHeader>(headerBytes);
        if (header is not { IsE2ee: true, StorageMode: "chunk" }
            || !Guid.TryParseExact(header.VolumeId, "N", out var actualVolumeId)
            || actualVolumeId == Guid.Empty || expectedVolumeId != actualVolumeId)
            throw new InvalidDataException("The restored volume does not match the expected E2EE identity.");

        string sourceCatalogId = E2eeCatalogShadowImport.GetCatalogId(sourceStorageIdentity, actualVolumeId);
        if (await db.Set<E2eeCatalogImportedChunk>().LongCountAsync(x => x.ImportId == sourceCatalogId, ct) > 100_000)
            throw new InvalidDataException("The restore candidate exceeds the rehearsal chunk limit.");
        var catalog = await E2eeCatalogDbSnapshot.LoadAsync(db, sourceCatalogId, ct);
        int count = 0;
        foreach (var file in catalog.Files.Values)
        {
            foreach (var (reference, index) in file.ChunkObjectIds.Select((id, index) => (id, index)))
            {
                if (++count > 100_000)
                    throw new InvalidDataException("The restore candidate exceeds the rehearsal chunk limit.");
                byte[]? payload = await chunks.ReadChunkAsync(volume, reference, index, ct);
                if (payload?.Length != file.ChunkSizes[index] ||
                    !string.Equals(Convert.ToHexString(SHA256.HashData(payload)), file.ChunkHashes[index],
                        StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException("The restore candidate contains missing or inconsistent ciphertext.");
            }
        }
        return (catalog.Revision, catalog.Files.Count, count);
    }
}
