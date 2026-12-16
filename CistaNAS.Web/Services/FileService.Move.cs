using CistaNAS.Web.Models;

namespace CistaNAS.Web.Services;

public sealed partial class FileService
{
    // File renames only. One catalog publication changes both names; never
    // implement this as an upload followed by a separate delete.
    internal async Task MoveFileAsync(string volumeName, string source, string destination, bool replace,
        Guid sourceEntryId, Guid destinationEntryId, CancellationToken ct)
    {
        var (header, _) = _volumeService.GetMountedKeys(volumeName);
        if (header.IsE2ee)
            throw new FileServiceException("Use the E2EE file API for this volume.");

        // Use the same lock hierarchy as ordinary reads and writes: acquire
        // both name gates in ordinal order, then the two catalog locks.
        var samePath = StringComparer.Ordinal.Equals(source, destination);
        var (first, second) = StringComparer.Ordinal.Compare(source, destination) <= 0
            ? (source, destination) : (destination, source);
        var firstGate = _fileGates.GetOrAdd((volumeName, first), _ => new AsyncFileGate());
        using var firstGuard = await firstGate.EnterWriteAsync(ct);
        using var secondGuard = samePath ? null
            : await _fileGates.GetOrAdd((volumeName, second), _ => new AsyncFileGate()).EnterWriteAsync(ct);
        var catLock = _catalogLocks.GetOrAdd(volumeName, _ => new SemaphoreSlim(1, 1));
        await catLock.WaitAsync(ct);
        try
        {
            using var distributedCatalogLock = await AcquireCatalogLockAsync(volumeName, ct);
            var catalog = await LoadCatalogAsync(volumeName, ct);
            if (!catalog.Files.TryGetValue(source, out var entry))
                throw new FileNotFoundException("The source file no longer exists.");
            EnsureEntryIdentity(entry, sourceEntryId);
            if (samePath) return;

            // Dokan can submit a directory marker to this file-only endpoint.
            // Check the current catalog under its locks, before moving anything.
            var sourcePrefix = source + "/";
            if (catalog.Files.Keys.Any(path => path.StartsWith(sourcePrefix, StringComparison.Ordinal)))
                throw new FileServiceException("Moving non-empty directories is not supported by the file move API.");

            catalog.Files.TryGetValue(destination, out var previous);
            if (previous is not null && !replace)
                throw new FileMoveCollisionException();
            EnsureEntryIdentity(previous, destinationEntryId);
            if (entry.NeedsRepair || previous?.NeedsRepair == true)
                throw new FileServiceException("Repair the affected file before renaming it.");
            if (catalog.Files.Keys.Any(path => path != source && path != destination
                && (path.StartsWith(destination + "/", StringComparison.Ordinal)
                    || destination.StartsWith(path + "/", StringComparison.Ordinal))))
                throw new FileMoveCollisionException();

            // A legacy catalog may use the file name as its physical chunk ID.
            // Pin it before changing the visible name, without moving bytes.
            if (header.StorageMode == "chunk")
                entry.ChunkObjectId ??= source;
            entry.EntryId = sourceEntryId;
            entry.Name = destination;
            catalog.Files.Remove(source);
            catalog.Files[destination] = entry;
            await SaveCatalogAsync(volumeName, catalog, ct);
            // Keep the prior destination's bytes out of this commit entirely.
            // Space in the local file is reusable; unreferenced chunks are
            // reclaimed by the existing age-gated collector.
        }
        finally { catLock.Release(); }
    }

    private static void EnsureEntryIdentity(FileMetadata? existing, Guid? expected)
    {
        if (expected is Guid id && (existing?.EntryId ?? Guid.Empty) != id)
            throw new FileVersionConflictException();
    }

    private async Task VerifyExpectedEntryAsync(string volumeName, string opId, FileMetadata? existing,
        Guid? expected, CancellationToken ct)
    {
        if (expected is not Guid id || (existing?.EntryId ?? Guid.Empty) == id) return;
        await _journalService.CommitAsync(volumeName, opId, ct);
        throw new FileVersionConflictException();
    }
}
