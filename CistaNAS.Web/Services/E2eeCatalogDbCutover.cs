using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using CistaNAS.Web.Volume;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services;

// A durable witness beside the original JSON and a matching DB epoch must
// agree before the DB can be selected. A half-cutover is not a legacy volume.
internal static class E2eeCatalogDbCutover
{
    internal const string MarkerName = "catalog-e2ee.authority.json";

    internal sealed record Witness(int Format, string CatalogId, Guid VolumeId,
        Guid Epoch, long BaselineRevision, string BaselineSha256);

    internal static async Task<Witness?> InspectAsync(AppDbContext db, IStorageProvider storage,
        string volume, Guid volumeId, CancellationToken ct = default)
    {
        ValidateVolume(volume);
        using var guard = await storage.AcquireLockAsync(LockName(volume), ct);
        return await InspectUnderLockAsync(db, storage, volume, volumeId, ct);
    }

    internal static async Task<Witness?> InspectUnderLockAsync(AppDbContext db, IStorageProvider storage,
        string volume, Guid volumeId, CancellationToken ct)
    {
        ValidateVolume(volume);
        string catalogId = E2eeCatalogShadowImport.GetCatalogId(storage, volumeId);
        var row = await db.Set<E2eeCatalogImport>().AsNoTracking().SingleOrDefaultAsync(x => x.Id == catalogId, ct);
        var marker = await ReadMarkerAsync(storage, volume, ct);
        if (marker is null && row?.AuthorityEpoch is null && row?.AuthorityBaselineRevision is null) return null;
        if (marker is null || row?.AuthorityEpoch is null || !Matches(marker, row, catalogId, volumeId))
            throw new InvalidDataException("The E2EE authority witness and database epoch disagree. Refusing legacy fallback.");
        return marker;
    }

    // Call on a quiesced, disposable copy before exposing this through an
    // operator command. The candidate restore must already be verified.
    internal static async Task<Witness> RecordPreparedAsync(AppDbContext db,
        IStorageProvider storage, string volume, Guid volumeId, Guid epoch,
        long baselineRevision, string baselineSha256, CancellationToken ct = default)
    {
        ValidateVolume(volume);
        if (epoch == Guid.Empty || baselineRevision < 0 ||
            baselineSha256 is not { Length: 64 } || !baselineSha256.All(Uri.IsHexDigit))
            throw new ArgumentException("An immutable cutover plan and verified baseline are required.");
        if (db.ChangeTracker.Entries().Any())
            throw new InvalidOperationException("Recording a cutover requires a dedicated DB context.");

        string id = E2eeCatalogShadowImport.GetCatalogId(storage, volumeId);
        using var guard = await storage.AcquireLockAsync(LockName(volume), ct);
        byte[] header = await E2eeCatalogShadowImport.ReadAsync(storage, $"{volume}/{VolumeHeader.FileName}",
            4 * 1024 * 1024, ct);
        var storedVolume = JsonSerializer.Deserialize<VolumeHeader>(header);
        if (storedVolume is not { IsE2ee: true, StorageMode: "chunk" } ||
            !Guid.TryParseExact(storedVolume.VolumeId, "N", out var storedId) || storedId != volumeId)
            throw new InvalidDataException("The immutable E2EE volume identity changed before cutover.");
        var marker = await ReadMarkerAsync(storage, volume, ct);
        var row = await db.Set<E2eeCatalogImport>().SingleOrDefaultAsync(x => x.Id == id, ct)
            ?? throw new InvalidDataException("A verified DB import is required.");
        var expected = new Witness(1, id, volumeId, epoch, baselineRevision, baselineSha256);
        if (marker is not null)
        {
            if (marker != expected || !Matches(marker, row, id, volumeId))
                throw new InvalidDataException("An incompatible E2EE authority witness already exists.");
            return marker;
        }

        if (row.AuthorityEpoch is not null && !Matches(expected, row, id, volumeId))
            throw new InvalidDataException("Another E2EE cutover epoch has already started.");
        if (row.CatalogRevision != baselineRevision || row.SourceSha256 != baselineSha256)
            throw new InvalidDataException("The imported baseline does not match the cutover plan.");
        byte[] bytes = await E2eeCatalogShadowImport.ReadAsync(storage,
            $"{volume}/catalog-e2ee.json", 16 * 1024 * 1024, ct);
        if (!string.Equals(Convert.ToHexString(SHA256.HashData(bytes)), baselineSha256, StringComparison.Ordinal))
            throw new InvalidDataException("The legacy catalog changed after the verified import.");

        if (row.AuthorityEpoch is null)
        {
            row.AuthorityEpoch = epoch;
            row.AuthorityBaselineRevision = baselineRevision;
            // DB write is first. If the object write fails or its acknowledgement is
            // lost, InspectAsync refuses JSON fallback; retry only the exact plan.
            await db.SaveChangesAsync(ct);
        }

        using var content = new MemoryStream(JsonSerializer.SerializeToUtf8Bytes(expected));
        await storage.WriteAtomicAsync($"{volume}/{MarkerName}", content, ct);
        if (await ReadMarkerAsync(storage, volume, ct) != expected)
            throw new InvalidDataException("The durable E2EE authority witness could not be confirmed.");
        return expected;
    }

    // Same storage namespace only. The caller must verify the restored pair and
    // keep the volume offline until this fresh recovery epoch is recorded.
    internal static async Task<Witness> RotateRecoveryEpochAsync(AppDbContext db, IStorageProvider storage,
        string volume, Guid volumeId, Guid previousEpoch, Guid nextEpoch, long restoredRevision,
        CancellationToken ct = default)
    {
        ValidateVolume(volume);
        if (previousEpoch == Guid.Empty || nextEpoch == Guid.Empty || previousEpoch == nextEpoch
            || restoredRevision < 0 || db.ChangeTracker.Entries().Any())
            throw new ArgumentException("A fresh recovery epoch and an untracked restored database are required.");

        string id = E2eeCatalogShadowImport.GetCatalogId(storage, volumeId);
        using var guard = await storage.AcquireLockAsync(LockName(volume), ct);
        var marker = await ReadMarkerAsync(storage, volume, ct)
            ?? throw new InvalidDataException("The existing authority witness is required in this storage namespace.");
        var row = await db.Set<E2eeCatalogImport>().SingleOrDefaultAsync(x => x.Id == id, ct)
            ?? throw new InvalidDataException("The restored database has no matching E2EE catalog.");
        if (marker.Format != 1 || marker.CatalogId != id || marker.VolumeId != volumeId
            || marker.BaselineSha256 != row.SourceSha256)
            throw new InvalidDataException("The restored database and storage witness belong to different catalogs.");

        var expected = new Witness(1, id, volumeId, nextEpoch, restoredRevision, row.SourceSha256);
        if (marker == expected && Matches(marker, row, id, volumeId))
            return marker;
        if (marker.Epoch != previousEpoch || row.CatalogRevision != restoredRevision)
            throw new InvalidDataException("The restored E2EE catalog or authority epoch no longer matches the plan.");
        if (row.AuthorityEpoch == previousEpoch && Matches(marker, row, id, volumeId))
        {
            row.AuthorityEpoch = nextEpoch;
            row.AuthorityBaselineRevision = restoredRevision;
            await db.SaveChangesAsync(ct);
        }
        else if (!Matches(expected, row, id, volumeId))
            throw new InvalidDataException("A different E2EE recovery epoch was already recorded.");

        using var content = new MemoryStream(JsonSerializer.SerializeToUtf8Bytes(expected));
        await storage.WriteAtomicAsync($"{volume}/{MarkerName}", content, ct);
        if (await ReadMarkerAsync(storage, volume, ct) != expected)
            throw new InvalidDataException("The E2EE recovery epoch could not be confirmed.");
        return expected;
    }

    // The operator verified all referenced ciphertext in the destination first.
    // Clone only the authoritative graph. Never transfer old save receipts to
    // another storage namespace, and never overwrite an unrelated target row.
    internal static async Task<Witness> BindRestoredCopyAsync(AppDbContext db, IStorageProvider storage,
        string volume, Guid volumeId, string sourceStorageIdentity, Guid sourceEpoch, Guid nextEpoch,
        long restoredRevision, CancellationToken ct = default)
    {
        ValidateVolume(volume);
        if (sourceEpoch == Guid.Empty || nextEpoch == Guid.Empty || sourceEpoch == nextEpoch ||
            restoredRevision < 0 || string.IsNullOrWhiteSpace(sourceStorageIdentity) ||
            sourceStorageIdentity == storage.RecoveryIdentity || db.ChangeTracker.Entries().Any())
            throw new ArgumentException("A distinct verified source and fresh recovery epoch are required.");

        string sourceId = E2eeCatalogShadowImport.GetCatalogId(sourceStorageIdentity, volumeId);
        string id = E2eeCatalogShadowImport.GetCatalogId(storage, volumeId);
        using var guard = await storage.AcquireLockAsync(LockName(volume), ct);
        var marker = await ReadMarkerAsync(storage, volume, ct);
        var source = await db.Set<E2eeCatalogImport>().AsNoTracking()
            .Include(x => x.Entries).ThenInclude(x => x.Chunks).AsSplitQuery()
            .SingleOrDefaultAsync(x => x.Id == sourceId, ct)
            ?? throw new InvalidDataException("The source catalog is not present in the restored database.");
        if (source.AuthorityEpoch != sourceEpoch || source.CatalogRevision != restoredRevision
            || source.AuthorityBaselineRevision is not long baseline || baseline > restoredRevision)
            throw new InvalidDataException("The verified source database has a different authority or revision.");
        _ = E2eeCatalogDbSnapshot.Read(source);

        var expected = new Witness(1, id, volumeId, nextEpoch, restoredRevision, source.SourceSha256);
        var target = await db.Set<E2eeCatalogImport>().SingleOrDefaultAsync(x => x.Id == id, ct);
        if (marker is not null)
        {
            if (marker != expected || target is null || !Matches(marker, target, id, volumeId))
                throw new InvalidDataException("The destination already has a different database authority.");
            return marker;
        }
        if (target is null)
        {
            target = new E2eeCatalogImport
            {
                Id = id,
                SourceSha256 = source.SourceSha256,
                CatalogRevision = restoredRevision,
                AuthorityEpoch = nextEpoch,
                AuthorityBaselineRevision = restoredRevision,
                Entries = source.Entries.Select(entry => new E2eeCatalogImportedEntry
                {
                    ImportId = id, EntryId = entry.EntryId, IsDirectory = entry.IsDirectory,
                    ContentGeneration = entry.ContentGeneration, Metadata = entry.Metadata.ToArray(),
                    Chunks = entry.Chunks.Select(chunk => new E2eeCatalogImportedChunk
                    {
                        ImportId = id, EntryId = chunk.EntryId, IsDirectory = chunk.IsDirectory,
                        Index = chunk.Index, ObjectId = chunk.ObjectId, CiphertextSha256 = chunk.CiphertextSha256,
                        EncryptedLength = chunk.EncryptedLength, Revision = chunk.Revision, KeyEpoch = chunk.KeyEpoch
                    }).ToList(),
                }).ToList(),
            };
            db.Add(target);
            await db.SaveChangesAsync(ct);
        }
        else if (!Matches(expected, target, id, volumeId) || target.CatalogRevision != restoredRevision)
            throw new InvalidDataException("A different database catalog already occupies the restore destination.");

        using var content = new MemoryStream(JsonSerializer.SerializeToUtf8Bytes(expected));
        await storage.WriteAtomicAsync($"{volume}/{MarkerName}", content, ct);
        if (await ReadMarkerAsync(storage, volume, ct) != expected)
            throw new InvalidDataException("The destination E2EE authority witness could not be confirmed.");
        return expected;
    }

    private static bool Matches(Witness marker, E2eeCatalogImport row, string catalogId, Guid volumeId)
        => marker.Format == 1 && marker.CatalogId == catalogId && marker.VolumeId == volumeId
           && marker.Epoch != Guid.Empty && marker.Epoch == row.AuthorityEpoch
           && marker.BaselineRevision == row.AuthorityBaselineRevision
           && row.CatalogRevision >= marker.BaselineRevision && marker.BaselineSha256 == row.SourceSha256;

    private static string LockName(string volume) => $"catalog-e2ee/{Uri.EscapeDataString(volume)}";

    private static void ValidateVolume(string volume)
    {
        if (volume.Length is 0 or > 128 || volume is "." or ".."
            || volume.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_' or '.')))
            throw new InvalidDataException("Invalid E2EE authority volume name.");
    }

    private static async Task<Witness?> ReadMarkerAsync(IStorageProvider storage, string volume, CancellationToken ct)
    {
        byte[]? bytes = await E2eeCatalogShadowImport.TryReadAsync(storage, $"{volume}/{MarkerName}", 4096, ct);
        if (bytes is null) return null;
        try
        {
            return JsonSerializer.Deserialize<Witness>(bytes)
                ?? throw new InvalidDataException("The E2EE authority witness is not valid.");
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException("The E2EE authority witness is not valid.", ex);
        }
    }
}
