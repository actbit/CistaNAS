using System.Buffers.Binary;
using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

/// <summary>Private versioned pointer for one sequential replacement.
/// The binary marker cannot be read as a legacy inline JSON manifest.</summary>
internal static class V8SequentialMarker
{
    private const int Size = 5 + 16 + 8 + 32;

    internal static byte[] Encode(Guid saveId, long generation, byte[] intent, bool named = false)
    {
        var result = new byte[Size];
        (named ? "C8Q\x02\x00"u8 : "C8Q\x01\x00"u8).CopyTo(result);
        saveId.TryWriteBytes(result.AsSpan(5, 16), true, out _);
        BinaryPrimitives.WriteInt64BigEndian(result.AsSpan(21, 8), generation);
        intent.CopyTo(result, 29);
        return result;
    }

    internal static bool TryRead(byte[]? value, out Guid saveId, out long generation, out byte[] intent)
    {
        saveId = Guid.Empty; generation = 0; intent = [];
        if (value is not { Length: Size } || !value.AsSpan().StartsWith("C8Q\x01\x00"u8) && !IsNamed(value)) return false;
        saveId = new(value.AsSpan(5, 16), true);
        generation = BinaryPrimitives.ReadInt64BigEndian(value.AsSpan(21, 8));
        intent = value.AsSpan(29, 32).ToArray();
        return saveId != Guid.Empty && (IsNamedInitial(value) ? generation == 1 : IsNamedContinuation(value) ? generation == 2 : generation >= 2);
    }

    internal static bool IsNamed(byte[]? value)
        => value is { Length: Size } && (value.AsSpan().StartsWith("C8Q\x02\x00"u8) || IsNamedInitial(value) || IsNamedContinuation(value));

    internal static bool IsNamedInitial(byte[]? value)
        => value is { Length: Size } && (value.AsSpan().StartsWith("C8Q\x03\x00"u8) || IsOverlayInitial(value));

    internal static bool IsOverlayInitial(byte[]? value)
        => value is { Length: Size } && value.AsSpan().StartsWith("C8Q\x05\x00"u8);

    internal static bool IsNamedContinuation(byte[]? value)
        => value is { Length: Size } && (value.AsSpan().StartsWith("C8Q\x04\x00"u8) || IsOverlayContinuation(value));

    internal static bool IsOverlayContinuation(byte[]? value)
        => value is { Length: Size } && value.AsSpan().StartsWith("C8Q\x06\x00"u8);

    internal static byte[] EncodeNamedContinuation(Guid saveId, byte[] intent, bool overlay = false)
    {
        byte[] marker = Encode(saveId, 2, intent, named: true);
        (overlay ? "C8Q\x06\x00"u8 : "C8Q\x04\x00"u8).CopyTo(marker);
        return marker;
    }

    internal static byte[] EncodeNamedInitial(Guid saveId, byte[] intent, bool overlay = false)
    {
        byte[] marker = Encode(saveId, 1, intent, named: true);
        (overlay ? "C8Q\x05\x00"u8 : "C8Q\x03\x00"u8).CopyTo(marker);
        return marker;
    }
}

/// <summary>Optional isolated publisher only after all immutable objects were
/// verified and the exact ready receipt committed. No route or general writer.</summary>
internal sealed class V8SequentialCommittedStore(AppDbContext db, string owner,
    bool enableSecondNamedReplacement = false, bool enableBoundedNamedHistory = false, bool enableNamedInitialContinuation = false)
{
    internal Task<V8SequentialCommitReceipt> PublishUnnamedReplacementAsync(V8SequentialCommitIntent supplied,
        CancellationToken ct = default) => PublishAsync(supplied, named: false, ct);

    internal Task<V8SequentialCommitReceipt> PublishNamedReplacementAsync(V8SequentialCommitIntent supplied,
        CancellationToken ct = default) => PublishAsync(supplied, named: true, ct);

    // Explicit initial publisher only; no legacy route or implicit activation.
    internal async Task<V8SequentialCommitReceipt> PublishNamedInitialAsync(V8SequentialCommitIntent supplied, CancellationToken ct = default)
    {
        var frozen = V8SequentialCommitBinding.Snapshot(supplied);
        var request = frozen.Reservation;
        var scope = request.Target.File;
        if (request.InitialName is not { } name || request.PreviousGeneration != 0 || frozen.OwnerProof.OwnerId != owner
            || name.OwnerId != owner || string.IsNullOrWhiteSpace(owner) || owner.Length > 256 || db.ChangeTracker.HasChanges()
            || db.Database.CurrentTransaction is not null || System.Transactions.Transaction.Current is not null)
            throw new InvalidDataException("A standalone authorized named initial sequential publication is required.");
        byte[] digest = V8SequentialCommitBinding.Digest(frozen);
        var initial = new V8InitialNameLineage(request.SaveId, 1, V8AtomicNamedCreate.Digest(name));
        byte[] receiptDigest = V8SequentialNamedLineage.BindReceipt(digest, initial);
        var descriptors = new V8FileDescriptorStore(db);
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        if (await descriptors.LockCatalogAuthorityAsync(scope.DeploymentId, scope.VolumeId, scope.KeyEpoch, owner, ct)
            != V8DescriptorWriteResult.Written || await V8RootUnlinkVisibility.ExistsAsync(db, scope, ct))
            throw new InvalidDataException("The named initial publication scope is not authorized.");
        var ready = await V8SequentialCommitBinding.FindAdmissionAsync(db, scope, request.SaveId, ct);
        if (!V8SequentialCommitBinding.Matches(ready, request, owner, digest))
            throw new InvalidDataException("The initial file has no exact verified-ready name and body receipt.");
        var rows = db.Set<V8FileDescriptorRecord>().AsNoTracking().Where(f => f.DeploymentId == scope.DeploymentId
            && f.VolumeId == scope.VolumeId && f.FileId == scope.FileId);
        var receipts = db.Set<V8SaveOperationReceipt>().AsNoTracking().Where(r => r.DeploymentId == scope.DeploymentId
            && r.VolumeId == scope.VolumeId && r.FileId == scope.FileId);
        var replay = await receipts.SingleOrDefaultAsync(r => r.SaveId == request.SaveId, ct);
        var card = await V8SequentialNamedLineage.ReadOwnerCardAsync(db, scope.DeploymentId, owner, ct);
        if (card is null) throw new InvalidDataException("The initial owner is not enrolled.");
        var overlay = await V8InitialOverlayPublication.BindAsync(db, request, new(owner, card.Fingerprint),
            receiptDigest, ready!.InitialOverlayDraftId, completed: replay is not null, ct)
            ?? throw new InvalidDataException("The exact initial overlay draft or retained inventory is inconsistent.");
        receiptDigest = overlay.Digest;
        if (replay is not null)
        {
            var existing = await rows.SingleOrDefaultAsync(ct);
            if (!V8SequentialCommitBinding.Matches(replay, request, owner, receiptDigest) || existing is null
                || await V8SequentialCommittedReadService.ValidateCommittedAsync(db, existing, replay, request.Target,
                    new(owner, card.Fingerprint), card, ct, allowNamed: true) is null)
                throw new InvalidDataException("The existing named initial receipt does not match.");
            await tx.CommitAsync(ct);
            return new(request.SaveId, request.Target);
        }
        if (await rows.AnyAsync(ct) || await receipts.AnyAsync(ct)
            || await V8SequentialInitialNameBinding.HasPendingOrdinaryAsync(db, scope.DeploymentId, scope.VolumeId, ct)
            || await V8AtomicNamedCreate.CheckExactInitialStreamNameAsync(db, name, owner, ct)
                != V8DescriptorWriteResult.Written)
            throw new InvalidDataException("The initial name or file has changed or collided before publication.");
        db.Add(new V8FileDescriptorRecord
        {
            DeploymentId = scope.DeploymentId, VolumeId = scope.VolumeId, FileId = scope.FileId, KeyEpoch = scope.KeyEpoch,
            Generation = 1, EncryptedMetadata = frozen.EncryptedMetadata, DekFormat = frozen.Dek.Format,
            EncodedDek = frozen.Dek.EncodedEnvelope, OwnerProofSignature = frozen.OwnerProof.Signature,
            InitialNameGeneration = 1, InitialNameSaveId = request.SaveId, InitialNameSha256 = initial.Sha256,
            ObjectManifest = V8SequentialMarker.EncodeNamedInitial(request.SaveId, receiptDigest, overlay.IsOverlay)
        });
        db.Add(new V8SaveOperationReceipt
        {
            DeploymentId = scope.DeploymentId, VolumeId = scope.VolumeId, FileId = scope.FileId, SaveId = request.SaveId,
            OwnerId = owner, KeyEpoch = scope.KeyEpoch, ExpectedGeneration = 0, CompletedGeneration = 1, IntentSha256 = receiptDigest
        });
        if (overlay.Draft is { } completedDraft)
            await V8InitialOverlayPublication.CompleteAsync(db, completedDraft, ct);
        await db.SaveChangesAsync(ct);
        if (await V8AtomicNamedCreate.InsertAsync(db, name, ct) != 1
            || await descriptors.OwnedCatalog(scope.DeploymentId, scope.VolumeId, owner).Where(r => r.KeyEpoch == scope.KeyEpoch
                && r.CatalogRevision < V8PairedSnapshotVerifier.MaxReceipts).ExecuteUpdateAsync(u => u.SetProperty(r => r.CatalogRevision, r => r.CatalogRevision + 1), ct) != 1)
            throw new InvalidDataException("The exact initial filename could not be committed with its data.");
        await tx.CommitAsync(ct);
        return new(request.SaveId, request.Target);
    }

    private async Task<V8SequentialCommitReceipt> PublishAsync(V8SequentialCommitIntent supplied, bool named,
        CancellationToken ct)
    {
        var frozen = V8SequentialCommitBinding.Snapshot(supplied);
        var request = frozen.Reservation;
        var scope = request.Target.File;
        if (request.PreviousGeneration < 1 || enableNamedInitialContinuation && (!named || request.PreviousGeneration != 1
                || enableSecondNamedReplacement || enableBoundedNamedHistory) || frozen.OwnerProof.OwnerId != owner
            || string.IsNullOrWhiteSpace(owner) || owner.Length > 256 || db.ChangeTracker.HasChanges()
            || db.Database.CurrentTransaction is not null || System.Transactions.Transaction.Current is not null)
            throw new InvalidDataException("A standalone authorized sequential replacement is required.");

        byte[] digest = V8SequentialCommitBinding.Digest(frozen);
        var descriptors = new V8FileDescriptorStore(db);
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        if (await descriptors.LockCatalogAuthorityAsync(scope.DeploymentId, scope.VolumeId, scope.KeyEpoch, owner, ct)
            != V8DescriptorWriteResult.Written || await V8RootUnlinkVisibility.ExistsAsync(db, scope, ct))
            throw new InvalidDataException("Sequential publication scope is not authorized.");
        var ready = await V8SequentialCommitBinding.FindAdmissionAsync(db, scope, request.SaveId, ct);
        if (!V8SequentialCommitBinding.Matches(ready, request, owner, digest))
            throw new InvalidDataException("No exact verified-ready receipt for this sequential save.");
        if (enableNamedInitialContinuation != await V8RetainedInitialStreamProof.ExistsAsync(db, scope, ct))
            throw new InvalidDataException("The named initial stream requires its own continuation publisher.");
        var receipts = db.Set<V8SaveOperationReceipt>().AsNoTracking().Where(r =>
            r.DeploymentId == scope.DeploymentId && r.VolumeId == scope.VolumeId && r.FileId == scope.FileId);
        var replay = await receipts.SingleOrDefaultAsync(r => r.SaveId == request.SaveId, ct);
        byte[] receiptDigest = digest;
        V8InitialNameLineage? initial = null;
        bool overlayContinuation = false;
        bool laterNamed = named && (enableSecondNamedReplacement && request.PreviousGeneration == 2
            || enableBoundedNamedHistory && request.PreviousGeneration is >= 3 and < V8SequentialNamedLineage.MaxNamedContentGeneration);
        if (named)
        {
            long generation = replay is null ? request.PreviousGeneration : request.Target.ContentGeneration;
            var row = await db.Set<V8FileDescriptorRecord>().AsNoTracking().SingleOrDefaultAsync(x =>
                x.DeploymentId == scope.DeploymentId && x.VolumeId == scope.VolumeId && x.FileId == scope.FileId
                && x.KeyEpoch == scope.KeyEpoch && x.Generation == generation, ct);
            var card = await V8SequentialNamedLineage.ReadOwnerCardAsync(db, scope.DeploymentId, owner, ct);
            if ((request.PreviousGeneration != 1 && !laterNamed) || row is null || card is null
                || !V8InitialNameLineage.TryRead(row, out initial) || initial is null
                || await V8SequentialNamedLineage.VerifyInitialAsync(db, scope, initial, card, ct, allowFirstRenameAtGeneration: generation) is null
                || laterNamed && !await V8SequentialNamedLineage.VerifyRetainedThroughAsync(db, scope, initial, owner, request.PreviousGeneration, ct)
                || enableNamedInitialContinuation && !await V8RetainedInitialStreamProof.VerifyIfExistsAsync(db, scope, initial, owner, ct))
                throw new InvalidDataException("The exact live initial signed name and completed receipt are required.");
            receiptDigest = V8SequentialNamedLineage.BindReceipt(digest, initial);
            if (enableNamedInitialContinuation)
            {
                var anchor = await V8RetainedInitialStreamProof.ReadOverlayAnchorAsync(db, scope, initial, new(owner, card.Fingerprint), card, ct);
                if (anchor is null || anchor.IsOverlay != (replay is null
                    ? V8SequentialMarker.IsOverlayInitial(row.ObjectManifest) : V8SequentialMarker.IsOverlayContinuation(row.ObjectManifest)))
                    throw new InvalidDataException("The exact historical overlay initial receipt is missing.");
                overlayContinuation = anchor.IsOverlay;
                if (anchor.Receipt is { } initialReceipt)
                    receiptDigest = V8InitialOverlayPublication.BindContinuationReceipt(receiptDigest, initialReceipt);
            }
            if (replay is not null && (!V8SequentialMarker.IsNamed(row.ObjectManifest)
                || V8SequentialMarker.IsNamedContinuation(row.ObjectManifest) != enableNamedInitialContinuation
                || !V8SequentialMarker.TryRead(row.ObjectManifest, out var markerSave, out long markerGeneration, out byte[] markerDigest)
                || markerSave != request.SaveId || markerGeneration != request.Target.ContentGeneration
                || !CryptographicOperations.FixedTimeEquals(receiptDigest, markerDigest)))
                throw new InvalidDataException("The named sequential receipt does not match the committed marker.");
        }
        if (replay is not null)
        {
            if (!V8SequentialCommitBinding.Matches(replay, request, owner, receiptDigest))
                throw new InvalidDataException("The save ID has a different committed result.");
            return new(request.SaveId, request.Target);
        }

        bool validCurrent;
        if (enableNamedInitialContinuation)
            validCurrent = initial is not null && await V8SequentialCommittedReadService.ReadNamedUnderSnapshotAsync(db,
                new(scope, 1), owner, ct) is { Reservation.InitialName: not null }
                && await V8RetainedInitialStreamProof.VerifyIfExistsAsync(db, scope, initial, owner, ct);
        else if (laterNamed)
            validCurrent = await V8SequentialCommittedReadService.ReadNamedUnderSnapshotAsync(
                db, new(scope, request.PreviousGeneration), owner, ct) is not null;
        else
        {
            var current = await descriptors.ReadCommittedOwnAsync(scope, owner, request.PreviousGeneration, ct);
            validCurrent = current is { HasAtomicOwnerProof: true } && current.Manifest?.HasAnyNameLineage == named;
        }
        if (!validCurrent || await receipts.AnyAsync(r => r.CompletedGeneration == null, ct)
            || await db.Set<V8UploadAdmissionRecord>().AsNoTracking().AnyAsync(a =>
                a.DeploymentId == scope.DeploymentId && a.VolumeId == scope.VolumeId && a.FileId == scope.FileId
                && !receipts.Any(r => r.SaveId == a.SaveId && r.OwnerId == a.OwnerId
                    && r.KeyEpoch == a.KeyEpoch && r.CompletedGeneration == a.ExpectedGeneration + 1), ct))
            throw new InvalidDataException("The exact original is unavailable or has a pending ordinary save.");

        byte[] marker = enableNamedInitialContinuation ? V8SequentialMarker.EncodeNamedContinuation(request.SaveId, receiptDigest, overlayContinuation)
            : V8SequentialMarker.Encode(request.SaveId, request.Target.ContentGeneration, receiptDigest, named);
        Guid? expectedNameSaveId = initial?.SaveId;
        // Atomic canonical pointer + exact generic receipt. The verified ready
        // reservation and immutable bound objects serve as additional layout state.
        if (await db.Set<V8FileDescriptorRecord>().Where(r => r.DeploymentId == scope.DeploymentId
                && r.VolumeId == scope.VolumeId && r.FileId == scope.FileId && r.KeyEpoch == scope.KeyEpoch
                && r.Generation == request.PreviousGeneration && r.InitialNameSaveId == expectedNameSaveId)
            .ExecuteUpdateAsync(u => u.SetProperty(r => r.Generation, request.Target.ContentGeneration)
                .SetProperty(r => r.EncryptedMetadata, frozen.EncryptedMetadata)
                .SetProperty(r => r.DekFormat, frozen.Dek.Format)
                .SetProperty(r => r.EncodedDek, frozen.Dek.EncodedEnvelope)
                .SetProperty(r => r.OwnerProofSignature, frozen.OwnerProof.Signature)
                .SetProperty(r => r.ObjectManifest, marker), ct) != 1
            || await descriptors.OwnedCatalog(scope.DeploymentId, scope.VolumeId, owner)
                .Where(r => r.KeyEpoch == scope.KeyEpoch && r.CatalogRevision < V8PairedSnapshotVerifier.MaxReceipts)
                .ExecuteUpdateAsync(u => u.SetProperty(r => r.CatalogRevision, r => r.CatalogRevision + 1), ct) != 1)
            throw new InvalidDataException("The sequential generation could not advance exactly once.");
        db.Add(new V8SaveOperationReceipt
        {
            DeploymentId = scope.DeploymentId, VolumeId = scope.VolumeId, FileId = scope.FileId,
            SaveId = request.SaveId, OwnerId = owner, KeyEpoch = scope.KeyEpoch, ExpectedGeneration = request.PreviousGeneration,
            CompletedGeneration = request.Target.ContentGeneration, IntentSha256 = receiptDigest,
        });
        await db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);
        return new(request.SaveId, request.Target);
    }
}

internal static class V8SequentialCommitBinding
{
    internal static V8SequentialCommitIntent Snapshot(V8SequentialCommitIntent supplied)
    {
        ArgumentNullException.ThrowIfNull(supplied);
        if (supplied.Reservation?.Target is not { ContentGeneration: >= 1, File: { } file }
            || !supplied.Reservation.HasValidInitialNameShape || supplied.Reservation.PreviousGeneration == 0 && supplied.Reservation.InitialName is null
            || supplied.Reservation.SaveId == Guid.Empty || file.DeploymentId == Guid.Empty || file.VolumeId == Guid.Empty
            || file.FileId == Guid.Empty || file.KeyEpoch < 1 || supplied.Reservation.Length is < 0 or > V8SequentialSavePreparation.MaxSupportedPlainLength
            || supplied.Reservation.PlainChunkBytes != V8SequentialSavePreparation.PlainChunkLimit
            || supplied.Objects is not { Count: >= 1 and <= V8SequentialSavePreparation.MaxSupportedObjects }
            || supplied.EncryptedMetadata is not { Length: >= 1 and <= V8FileDescriptorStore.MaxEncryptedMetadataBytes }
            || supplied.OwnerProof is not { Signature.Length: 3309, EncryptedMetadataSha256.Length: 32 }
            || supplied.OwnerProof.Scope != supplied.Reservation.Target
            || supplied.Dek?.EncodedEnvelope is not { Length: >= 1 and <= 128 }
            || !V8FileDekRecords.MatchesForStorage(supplied.Dek, file))
            throw new InvalidDataException("Invalid bounded sequential committed intent.");
        var immutable = supplied.Objects.ToArray();
        var reservation = supplied.Reservation.FreezeInitialName();
        long count = Math.Max(1L, (reservation.Length + reservation.PlainChunkBytes - 1) / reservation.PlainChunkBytes);
        if (immutable.LongLength != count || immutable.Where((x, i) => x is null || x.Ordinal != i
            || x.CiphertextLength != Math.Min(reservation.PlainChunkBytes, reservation.Length - (long)i * reservation.PlainChunkBytes)
                + CistaNAS.Shared.Crypto.E2eeCrypto.ChunkOverhead + (i == 0 ? CistaNAS.Shared.Crypto.E2eeCrypto.SaltSize : 0)
            || x.CiphertextSha256 is not { Length: 64 } hash
            || !hash.All(c => c is >= '0' and <= '9' or >= 'A' and <= 'F')).Any())
            throw new InvalidDataException("Sequential commitment requires canonical uppercase contiguous objects.");
        return supplied with
        {
            Reservation = reservation, EncryptedMetadata = supplied.EncryptedMetadata.ToArray(),
            Dek = supplied.Dek with { EncodedEnvelope = supplied.Dek.EncodedEnvelope.ToArray() },
            OwnerProof = supplied.OwnerProof with { Signature = supplied.OwnerProof.Signature.ToArray(),
                EncryptedMetadataSha256 = supplied.OwnerProof.EncryptedMetadataSha256.ToArray() },
            Objects = immutable
        };
    }

    internal static byte[] Digest(V8SequentialCommitIntent intent)
        => V8SequentialIntentDigest.Compute(intent);

    internal static Task<V8SequentialAdmissionRecord?> FindAdmissionAsync(AppDbContext db, V8FileDekContext file,
        Guid save, CancellationToken ct)
        => db.Set<V8SequentialAdmissionRecord>().AsNoTracking().SingleOrDefaultAsync(r => r.DeploymentId == file.DeploymentId
            && r.VolumeId == file.VolumeId && r.FileId == file.FileId && r.SaveId == save, ct);

    internal static bool Matches(V8SequentialAdmissionRecord? row, V8SequentialReservation r, string owner, byte[] intent)
        => row is { FormatVersion: 1, ReadyCommitSha256.Length: 32, AbandonedCatalogRevision: null, AbandonedPriorRevision: null }
            && r.Length is >= 0 and <= V8SequentialSavePreparation.MaxSupportedPlainLength
            && r.PlainChunkBytes == V8SequentialSavePreparation.PlainChunkLimit
            && row.ReservedCiphertextBytes == CistaNAS.Shared.Crypto.E2eeCrypto.ComputeEncryptedLength(r.Length, r.PlainChunkBytes)
            && row.OwnerId == owner && row.KeyEpoch == r.Target.File.KeyEpoch
            && row.ExpectedGeneration == r.PreviousGeneration && row.ExpectedPlaintextLength == r.Length
            && V8SequentialInitialNameBinding.Matches(row, r)
            && CryptographicOperations.FixedTimeEquals(row.ReadyCommitSha256, intent);

    internal static bool Matches(V8SaveOperationReceipt? row, V8SequentialReservation r, string owner, byte[] intent)
        => row is { IntentSha256.Length: 32 }
            && row.SaveId == r.SaveId && row.OwnerId == owner && row.KeyEpoch == r.Target.File.KeyEpoch
            && row.ExpectedGeneration == r.PreviousGeneration && row.CompletedGeneration == r.Target.ContentGeneration
            && CryptographicOperations.FixedTimeEquals(row.IntentSha256, intent);
}
