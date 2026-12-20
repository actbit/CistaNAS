using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

internal sealed record V8ExpectedSnapshot(Guid DeploymentId, Guid VolumeId, int KeyEpoch, long CatalogRevision);
internal sealed record V8PairedSnapshotReport(long CatalogRevision, int Files, int CompletedReceipts, int Objects, long CiphertextBytes);

/// <summary>Checks a single already isolated, quiesced restored V8 pair. Does not establish
/// quiescence, copy backups, restore, validate access grants, or open any E2EE envelope.</summary>
internal static class V8PairedSnapshotVerifier
{
    internal const int MaxFiles = 128;
    internal const int MaxReceipts = 4096;
    internal const long MaxCiphertextBytes = 64 * 1024 * 1024;
    private static readonly JsonSerializerOptions StrictJson = new()
    {
        MaxDepth = 8,
        AllowDuplicateProperties = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    };

    internal static async Task<V8PairedSnapshotReport> VerifyAsync(AppDbContext db, IStorageProvider storage,
        V8ExpectedSnapshot expected, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(storage);
        ArgumentNullException.ThrowIfNull(expected);
        if (expected.DeploymentId == Guid.Empty || expected.VolumeId == Guid.Empty || expected.KeyEpoch != 1
            || expected.CatalogRevision is < 0 or > MaxReceipts)
            throw new ArgumentException("An exact supported V8 deployment, volume, epoch and revision are required.", nameof(expected));
        if (db.ChangeTracker.HasChanges() || db.Database.CurrentTransaction is not null
            || System.Transactions.Transaction.Current is not null)
            throw new InvalidOperationException("Use a clean, isolated V8 restore database context.");

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromMinutes(1));
        try
        {
            return await VerifyCoreAsync(db, storage, expected, timeout.Token);
        }
        catch (SnapshotRejection rejected)
        {
            throw new InvalidDataException(rejected.Message);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new TimeoutException("V8 paired snapshot verification timed out.");
        }
        catch (OperationCanceledException)
        {
            throw new OperationCanceledException(ct);
        }
        catch (Exception)
        {
            // Provider errors can include URLs, object keys, or DB connection information.
            // Do not attach provider exceptions to the operator-facing error.
            throw new InvalidDataException("V8 paired snapshot could not be read or verified.");
        }
    }

    private static async Task<V8PairedSnapshotReport> VerifyCoreAsync(AppDbContext db, IStorageProvider storage,
        V8ExpectedSnapshot expected, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var authority = await db.V8VolumeAuthorities.AsNoTracking().Where(a =>
            a.DeploymentId == expected.DeploymentId && a.VolumeId == expected.VolumeId
            && !a.IsRetired && a.ProtocolVersion == V8VolumeBootstrap.ProtocolVersion
            && a.KeyEpoch == expected.KeyEpoch && a.CatalogRevision == expected.CatalogRevision
            && a.OwnerId.Length >= 1 && a.OwnerId.Length <= 256
            && a.OwnerPasswordWrappedGroupKey != null && a.OwnerPasswordWrappedGroupKey.Length >= 1
            && a.OwnerPasswordWrappedGroupKey.Length <= 1024).SingleOrDefaultAsync(ct);
        if (authority is null || string.IsNullOrWhiteSpace(authority.OwnerId)
            || !V8OwnerPasswordBootstrap.HasSupportedWrap(Parse<V8OwnerPasswordWrap>(authority.OwnerPasswordWrappedGroupKey!)))
            throw new SnapshotRejection("V8 snapshot authority or bootstrap envelope does not match.");

        var filesQuery = db.Set<V8FileDescriptorRecord>().AsNoTracking().Where(f =>
            f.DeploymentId == expected.DeploymentId && f.VolumeId == expected.VolumeId);
        if (await filesQuery.AnyAsync(f => f.ObjectManifest == null || f.ObjectManifest.Length < 1
            || f.ObjectManifest.Length > 1024 || f.EncryptedMetadata.Length < 1
            || f.EncryptedMetadata.Length > V8FileDescriptorStore.MaxEncryptedMetadataBytes
            || f.EncodedDek.Length < 1 || f.EncodedDek.Length > 128 || f.DekFormat.Length > 32, ct))
            throw new SnapshotRejection("A V8 descriptor lacks bounded canonical metadata.");
        var files = await filesQuery.OrderBy(f => f.FileId).Take(MaxFiles + 1).ToListAsync(ct);
        if (files.Count > MaxFiles)
            throw new SnapshotRejection("V8 snapshot file limit exceeded.");

        var receiptQuery = db.Set<V8SaveOperationReceipt>().AsNoTracking().Where(r =>
            r.DeploymentId == expected.DeploymentId && r.VolumeId == expected.VolumeId);
        if (await receiptQuery.AnyAsync(r => r.CompletedGeneration == null || r.OwnerId.Length > 256
            || r.IntentSha256.Length != 32, ct))
            throw new SnapshotRejection("V8 snapshot has a pending or malformed save receipt.");
        var receipts = await receiptQuery.OrderBy(r => r.FileId).ThenBy(r => r.ExpectedGeneration)
            .Take(MaxReceipts + 1).ToListAsync(ct);

        // The initial protocol increments both generation and catalog revision once per staged save.
        // No history, replacement envelope or descriptor-only write is reconstructed here.
        if (receipts.Count != expected.CatalogRevision)
            throw new SnapshotRejection("V8 snapshot receipt count does not match the exact catalog revision.");
        var canonical = files.ToDictionary(f => f.FileId);
        var generations = new Dictionary<(Guid FileId, long Generation), V8SaveOperationReceipt>();
        foreach (var receipt in receipts)
        {
            if (!canonical.TryGetValue(receipt.FileId, out var file) || receipt.SaveId == Guid.Empty
                || receipt.OwnerId != authority.OwnerId || receipt.KeyEpoch != expected.KeyEpoch
                || receipt.ExpectedGeneration < 0 || receipt.ExpectedGeneration >= file.Generation
                || receipt.CompletedGeneration != receipt.ExpectedGeneration + 1
                || !generations.TryAdd((receipt.FileId, receipt.ExpectedGeneration + 1), receipt))
                throw new SnapshotRejection("V8 snapshot has a conflicting or orphaned save receipt.");
        }

        var objects = new List<(string Key, V8StagedObjectReference Reference)>();
        long bytes = 0, fileGenerations = 0;
        foreach (var file in files)
        {
            if (file.FileId == Guid.Empty || file.KeyEpoch != expected.KeyEpoch
                || file.Generation is < 1 or > MaxReceipts)
                throw new SnapshotRejection("V8 snapshot descriptor scope or generation is invalid.");
            fileGenerations += file.Generation;
            var scope = new V8FileDekContext(expected.DeploymentId, expected.VolumeId, file.FileId, expected.KeyEpoch);
            var dek = new V8FileDekRecord(file.DekFormat, scope.DeploymentId, scope.VolumeId, scope.FileId,
                scope.KeyEpoch, file.EncodedDek);
            var manifest = Parse<V8StagedObjectManifest>(file.ObjectManifest!);
            if (!V8FileDekRecords.MatchesForStorage(dek, scope) || !V8StagedObjectManifest.IsValid(manifest)
                || !generations.TryGetValue((file.FileId, file.Generation), out var receipt)
                || receipt.SaveId != manifest!.SaveId)
                throw new SnapshotRejection("V8 snapshot descriptor does not match its committed manifest and receipt.");
            var intent = V8SaveOperationIntent.Create(scope, authority.OwnerId, file.Generation - 1,
                file.EncryptedMetadata, dek, manifest);
            if (!CryptographicOperations.FixedTimeEquals(receipt.IntentSha256, intent.Sha256))
                throw new SnapshotRejection("V8 snapshot descriptor does not match the committed save intent.");
            foreach (var reference in manifest.Chunks)
            {
                bytes += reference.Length;
                if (bytes > MaxCiphertextBytes)
                    throw new SnapshotRejection("V8 snapshot ciphertext byte limit exceeded.");
                objects.Add((manifest.Key(scope, reference.Ordinal), reference));
            }
        }

        if (fileGenerations != expected.CatalogRevision)
            throw new SnapshotRejection("V8 snapshot descriptor history does not cover the required catalog revision.");

        foreach (var (key, reference) in objects)
        {
            ct.ThrowIfCancellationRequested();
            byte[] buffer = new byte[reference.Length];
            using var output = new MemoryStream(buffer, writable: true);
            output.SetLength(0);
            if (!await storage.CopyToAsync(key, output, ct) || output.Length != reference.Length
                || !CryptographicOperations.FixedTimeEquals(SHA256.HashData(buffer), reference.Sha256))
                throw new SnapshotRejection("V8 snapshot is missing matching committed ciphertext.");
        }

        ct.ThrowIfCancellationRequested();
        return new(expected.CatalogRevision, files.Count, receipts.Count, objects.Count, bytes);
    }

    private static T? Parse<T>(byte[] json)
    {
        try { return JsonSerializer.Deserialize<T>(json, StrictJson); }
        catch (JsonException) { throw new SnapshotRejection("V8 snapshot contains invalid typed JSON."); }
    }

    private sealed class SnapshotRejection(string message) : Exception(message);
}
