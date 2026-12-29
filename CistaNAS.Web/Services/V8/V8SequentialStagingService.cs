using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

// This policy is supplied by the trusted private host, not the request or
// a descriptor. It changes admission only; retained historical coordinates
// remain readable and an exact already-charged reservation stays resumable.
internal sealed record V8SequentialWriteLimits
{
    internal long MaxPlainLength { get; }
    internal long MaxRetainedCiphertextBytes { get; }
    internal int MaxInitialNamedRoots { get; }
    internal int MaxStreamedInitialRoots { get; }
    // Namespace entries and retained sequential admissions are different
    // quantities. A streamed file can keep its G1 and G2 admissions, so the
    // explicit root ceiling must not be halved by counting both histories.
    // The earlier inline-root ceiling remains unchanged.
    internal const int MaxSupportedInitialNamedRoots = V8NamespaceProjection.MaxEntries;
    internal const int MaxSupportedStreamedInitialRoots = V8NamespaceProjection.MaxEntries;
    internal const int MaxSupportedRetainedSequentialAdmissions = 2 * MaxSupportedStreamedInitialRoots;
    internal const long MaxSupportedRetainedCiphertextBytes = 4 * V8SequentialSavePreparation.MaxSupportedReservedBytes;
    internal static V8SequentialWriteLimits Default { get; } = new(V8SequentialSavePreparation.MaxPlainLength,
        V8SequentialStagingService.MaxReservedBytesPerVolume);
    internal V8SequentialWriteLimits(long maxPlainLength, long maxRetainedCiphertextBytes, int maxInitialNamedRoots = 2, int maxStreamedInitialRoots = 1)
    {
        if (maxPlainLength is <= 0 or > V8SequentialSavePreparation.MaxSupportedPlainLength
            || maxRetainedCiphertextBytes < E2eeCrypto.ComputeEncryptedLength(maxPlainLength, V8SequentialSavePreparation.PlainChunkLimit)
            || maxRetainedCiphertextBytes > MaxSupportedRetainedCiphertextBytes
            || maxInitialNamedRoots is < 2 or > MaxSupportedInitialNamedRoots
            || maxStreamedInitialRoots is < 1 or > MaxSupportedStreamedInitialRoots
            || maxStreamedInitialRoots > 1 && maxInitialNamedRoots != 2)
            throw new ArgumentOutOfRangeException(nameof(maxPlainLength), "Invalid explicit sequential admission limits.");
        MaxPlainLength = maxPlainLength;
        MaxRetainedCiphertextBytes = maxRetainedCiphertextBytes;
        MaxInitialNamedRoots = maxInitialNamedRoots;
        MaxStreamedInitialRoots = maxStreamedInitialRoots;
    }
}

/// <summary>Private v1 durable sequential readiness proof. No HTTP registration,
/// file descriptor switch, legacy writer change, reclamation, or general read route.</summary>
internal sealed class V8SequentialStagingService(AppDbContext db, IStorageProvider storage, string owner,
    bool enableSecondNamedReplacement = false, bool enableBoundedNamedHistory = false, V8SequentialWriteLimits? limits = null,
    bool enableNamedInitial = false, bool enableNamedInitialContinuation = false)
{
    private const int MaxReservationsPerVolume = 2;
    internal const long MaxReservedBytesPerVolume = 2L * (V8SequentialSavePreparation.MaxPlainLength
        + V8SequentialSavePreparation.MaxObjects * E2eeCrypto.ChunkOverhead + E2eeCrypto.SaltSize);
    private const int MaxIntentBytes = 128 * 1024;
    private V8SequentialWriteLimits Policy => limits ?? V8SequentialWriteLimits.Default;

    internal Task CreateAsync(V8SequentialReservation request, CancellationToken ct = default)
        => CreateCoreAsync(request, null, ct);

    private sealed record StoppedCreditUse(V8ExpectedSnapshot Cut, V8SequentialReservation Credited,
        V8OfflineSequentialAbandonment.AdmissionOnlyCreditAssessment Review);

    /// <summary>One bounded stopped admission after independently restoring the
    /// durable credit marker. Not registered in any runtime route. Every normal
    /// CreateAsync still charges every retained reservation.</summary>
    internal async Task CreateAfterStoppedAdmissionOnlyCreditAsync(V8SequentialReservation request,
        V8SequentialReservation credited, AppDbContext independentlyRestoredPrior, IStorageProvider priorObjects,
        V8ExpectedSnapshot prior, AppDbContext independentlyRestoredCurrent, IStorageProvider restoredObjects,
        V8ExpectedSnapshot current, V8SlotSignerPin pin, bool operatorConfirmedAllWritersStoppedAndProviderDrained,
        bool operatorConfirmedBothBackupPairsRetained, CancellationToken ct = default)
    {
        var file = Shape(request).File;
        if (pin.UserId != owner || file.DeploymentId != current.DeploymentId || file.VolumeId != current.VolumeId
            || file.KeyEpoch != current.KeyEpoch || request.SaveId == credited.SaveId)
            throw new InvalidDataException("The stopped credit admission is out of scope.");
        var review = await V8OfflineSequentialAbandonment.ReviewAdmissionOnlyCreditAsync(db, storage,
            independentlyRestoredPrior, priorObjects, prior, independentlyRestoredCurrent, restoredObjects,
            current, pin, credited, operatorConfirmedAllWritersStoppedAndProviderDrained,
            operatorConfirmedBothBackupPairsRetained, ct);
        if (review is null) throw new InvalidDataException("The independently restored stopped credit does not match.");
        await CreateCoreAsync(request, new(current, credited, review), ct);
    }

    private async Task CreateCoreAsync(V8SequentialReservation request, StoppedCreditUse? credit, CancellationToken ct)
    {
        var bounded = Shape(request);
        request = request.FreezeInitialName();
        RequireStandalone();
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        await LockCurrentAsync(request, ct);
        var earlier = await Reservations(request).SingleOrDefaultAsync(ct);
        if (earlier is not null)
        {
            Match(request, earlier);
            return;
        }
        if (request.Length > Policy.MaxPlainLength || bounded.Reserved > Policy.MaxRetainedCiphertextBytes
            || credit is not null && Policy != V8SequentialWriteLimits.Default)
            throw new InvalidDataException("The scoped sequential admission limit does not admit this reservation.");
        var byVolume = db.Set<V8SequentialAdmissionRecord>().AsNoTracking()
            .Where(r => r.DeploymentId == bounded.File.DeploymentId && r.VolumeId == bounded.File.VolumeId);
        var chargedRows = await byVolume.Take(V8SequentialWriteLimits.MaxSupportedRetainedSequentialAdmissions + 1).ToArrayAsync(ct);
        if (chargedRows.Length > V8SequentialWriteLimits.MaxSupportedRetainedSequentialAdmissions
            || chargedRows.Any(r => r.FormatVersion != 1 || r.ExpectedPlaintextLength is < 0 or > V8SequentialSavePreparation.MaxSupportedPlainLength
                || r.ReservedCiphertextBytes != E2eeCrypto.ComputeEncryptedLength(r.ExpectedPlaintextLength, V8SequentialSavePreparation.PlainChunkLimit)))
            throw new InvalidDataException("The retained sequential charge is inconsistent with durable geometry.");
        int charged = chargedRows.Length;
        long chargedBytes = chargedRows.Sum(r => r.ReservedCiphertextBytes);
        // The explicit streamed-root policy is separate from the older inline
        // bootstrap quota. Only completed authenticated roots may coexist.
        // While any signed initial name is pending, other starts remain fenced.
        if (request.InitialName is { } initialName)
        {
            if (!enableNamedInitial || enableNamedInitialContinuation || enableSecondNamedReplacement || enableBoundedNamedHistory
                || Policy.MaxInitialNamedRoots != MaxReservationsPerVolume || credit is not null
                || await V8InitialOverlayStore.HasOpenDraftAsync(db, bounded.File.DeploymentId, bounded.File.VolumeId, ct)
                || chargedRows.Any(r => r.FileId == bounded.File.FileId)
                || chargedRows.Select(r => r.FileId).Distinct().Count() >= Policy.MaxStreamedInitialRoots
                || !await V8RetainedInitialStreamProof.VerifyCompletedStreamedRootsAsync(db, bounded.File, owner, chargedRows, ct)
                || await V8SequentialInitialNameBinding.HasPendingOrdinaryAsync(db, bounded.File.DeploymentId, bounded.File.VolumeId, ct)
                || await db.Set<V8SaveOperationReceipt>().AsNoTracking().AnyAsync(r =>
                    r.DeploymentId == bounded.File.DeploymentId && r.VolumeId == bounded.File.VolumeId && r.CompletedGeneration == null, ct)
                || await V8AtomicNamedCreate.CheckExactInitialStreamNameAsync(db, initialName, owner, ct)
                    != V8DescriptorWriteResult.Written)
                throw new InvalidDataException("The signed initial sequential reservation is not permitted in this exact volume.");
        }
        else if (chargedRows.Any(r => r.InitialAuthenticatedName != null))
        {
            if (!enableNamedInitialContinuation || enableNamedInitial || enableSecondNamedReplacement || enableBoundedNamedHistory
                || Policy.MaxInitialNamedRoots != MaxReservationsPerVolume || credit is not null || request.PreviousGeneration != 1
                || chargedRows.Count(r => r.FileId == bounded.File.FileId) != 1
                || !chargedRows.Any(r => r.FileId == bounded.File.FileId && r.ExpectedGeneration == 0 && r.InitialAuthenticatedName != null)
                || chargedRows.Select(r => r.FileId).Distinct().Count() > Policy.MaxStreamedInitialRoots
                || !await V8RetainedInitialStreamProof.VerifyCompletedStreamedRootsAsync(db, bounded.File, owner, chargedRows, ct)
                || await V8SequentialCommittedReadService.ReadNamedUnderSnapshotAsync(db, new(bounded.File, 1), owner, ct)
                    is not { Reservation.InitialName: not null } initial)
                throw new InvalidDataException("The initial-stream lineage requires the exact explicitly enabled G2 continuation.");
            // Preserve the full compact G1 proof under this same fence before
            // a G2 admission can ever switch the one canonical descriptor.
            await V8RetainedInitialStreamProof.PreserveAsync(db, initial, ct);
        }
        else if (enableNamedInitialContinuation)
            throw new InvalidDataException("The initial-stream continuation requires its committed G1 anchor.");
        // Default still charges every retained row. The isolated stopped path
        // permits only one additional admission while retaining the tombstone.
        if (credit is not null)
        {
            var cut = credit.Cut;
            var target = credit.Credited.Target.File;
            var review = credit.Review;
            var marker = await byVolume.SingleOrDefaultAsync(a => a.FileId == target.FileId
                && a.SaveId == credit.Credited.SaveId, ct);
            if (charged != MaxReservationsPerVolume || charged != review.RetainedReservations
                || chargedBytes != review.RetainedCiphertextBytes
                || !await db.V8VolumeAuthorities.AsNoTracking().AnyAsync(v => v.DeploymentId == cut.DeploymentId
                    && v.VolumeId == cut.VolumeId && v.KeyEpoch == cut.KeyEpoch && v.OwnerId == owner
                    && !v.IsRetired && v.CatalogRevision == cut.CatalogRevision, ct)
                || marker is null || marker.OwnerId != owner || marker.KeyEpoch != cut.KeyEpoch
                || !V8OfflineSequentialAbandonment.HasValidAdmissionOnlyCredit(marker, cut)
                || marker.AdmissionOnlyCreditCatalogRevision != cut.CatalogRevision
                || marker.AbandonedPriorRevision != review.PriorRevision || marker.SaveId != review.SaveId
                || marker.ExpectedGeneration != credit.Credited.PreviousGeneration
                || marker.ExpectedPlaintextLength != credit.Credited.Length
                || marker.ReservedCiphertextBytes != review.CandidateCiphertextBytes
                || !CryptographicOperations.FixedTimeEquals(marker.AdmissionOnlyCreditPriorSetSha256!,
                    Convert.FromHexString(review.VerifiedPriorReferenceSetSha256))
                || !CryptographicOperations.FixedTimeEquals(marker.AbsenceObservedReferenceSetSha256!,
                    Convert.FromHexString(review.VerifiedCurrentReferenceSetSha256))
                || await byVolume.AnyAsync(a => (a.FileId != marker.FileId || a.SaveId != marker.SaveId)
                    && (a.AdmissionOnlyCreditCatalogRevision != null || a.AdmissionOnlyCreditPriorSetSha256 != null), ct)
                || await db.Set<V8SequentialOrdinalRecord>().AnyAsync(a => a.DeploymentId == marker.DeploymentId
                    && a.VolumeId == marker.VolumeId && a.FileId == marker.FileId && a.SaveId == marker.SaveId, ct)
                || await db.Set<V8SaveOperationReceipt>().AnyAsync(a => a.DeploymentId == marker.DeploymentId
                    && a.VolumeId == marker.VolumeId && a.FileId == marker.FileId && a.SaveId == marker.SaveId, ct))
                throw new InvalidDataException("The stopped admission-only credit marker does not authorize this reservation.");
            charged = review.ProjectedCountAfterCredit;
            chargedBytes = review.ProjectedBytesAfterCredit;
        }
        if (credit is not null)
        {
            // The stopped admission-only credit and named history allowances are
            // separate. Never combine credit with extended retained history.
            if (charged >= MaxReservationsPerVolume || chargedBytes > Policy.MaxRetainedCiphertextBytes - bounded.Reserved)
                throw new InvalidDataException("The retained sequential reservation quota is exhausted.");
        }
        else if (request.InitialName is not null || enableNamedInitialContinuation)
        {
            if (charged >= 2 * Policy.MaxStreamedInitialRoots
                || chargedBytes > Policy.MaxRetainedCiphertextBytes - bounded.Reserved)
                throw new InvalidDataException("The retained streamed initial-root quota is exhausted.");
        }
        else if (Policy.MaxInitialNamedRoots > MaxReservationsPerVolume)
        {
            // This independently configured allowance is for distinct signed
            // first replacements only. It never combines with credit or the
            // old same-file sequential history mode, and never releases bytes.
            if (enableSecondNamedReplacement || enableBoundedNamedHistory || request.PreviousGeneration != 1
                || charged >= Policy.MaxInitialNamedRoots || chargedRows.Any(r => r.FileId == bounded.File.FileId)
                || chargedBytes > Policy.MaxRetainedCiphertextBytes - bounded.Reserved
                || !await V8SequentialNamedLineage.VerifyCompletedInitialRootAnchorsAsync(db, bounded.File,
                    owner, chargedRows, ct))
                throw new InvalidDataException("The retained initial named root quota or exact completed roots do not permit this reservation.");
            var predecessor = await new V8FileDescriptorStore(db).ReadCommittedOwnAsync(bounded.File, owner, 1, ct);
            if (predecessor is not { HasAtomicOwnerProof: true } || predecessor.Manifest?.HasAnyNameLineage != true)
                throw new InvalidDataException("A scoped initial named replacement requires its exact signed predecessor.");
        }
        else
        {
            // Ordinary admission charges all retained bytes, including tombstones.
            if (charged >= V8SequentialNamedLineage.MaxNamedContentGeneration
                || charged >= MaxReservationsPerVolume && (Policy != V8SequentialWriteLimits.Default || !enableBoundedNamedHistory
                    || request.PreviousGeneration is < 3 or >= V8SequentialNamedLineage.MaxNamedContentGeneration
                    || charged != request.PreviousGeneration - 1))
                throw new InvalidDataException("The retained sequential reservation quota is exhausted.");
            if (chargedBytes > Policy.MaxRetainedCiphertextBytes - bounded.Reserved)
                throw new InvalidDataException("The retained sequential byte quota is exhausted.");
            if (charged >= MaxReservationsPerVolume)
            {
                var history = await byVolume.OrderBy(r => r.ExpectedGeneration)
                    .Take(V8SequentialNamedLineage.MaxNamedContentGeneration).ToArrayAsync(ct);
                if (history.Length != charged || history.Where((r, i) => r.FileId != bounded.File.FileId
                    || r.OwnerId != owner || r.KeyEpoch != bounded.File.KeyEpoch || r.ExpectedGeneration != i + 1L
                    || r.ReadyCommitSha256 is not { Length: 32 } || r.AbandonedCatalogRevision is not null
                    || r.AbandonedPriorRevision is not null || r.AbsenceObservedCatalogRevision is not null
                    || r.AbsenceObservedReferenceSetSha256 is not null || r.AdmissionOnlyCreditCatalogRevision is not null
                    || r.AdmissionOnlyCreditPriorSetSha256 is not null).Any())
                    throw new InvalidDataException("Only the exact retained completed named lineage may use this bounded history.");
                // LockCurrentAsync already verifies the live named predecessor
                // and historical receipts under the same authority transaction.
            }
        }
        db.Add(new V8SequentialAdmissionRecord
        {
            DeploymentId = bounded.File.DeploymentId, VolumeId = bounded.File.VolumeId, FileId = bounded.File.FileId,
            SaveId = request.SaveId, OwnerId = owner, FormatVersion = 1, KeyEpoch = bounded.File.KeyEpoch,
            ExpectedGeneration = request.PreviousGeneration, ExpectedPlaintextLength = request.Length,
            ReservedCiphertextBytes = bounded.Reserved, InitialAuthenticatedName = V8SequentialInitialNameBinding.Encode(request)
        });
        await db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);
    }

    internal async Task<V8SequentialStageReceipt> StageAsync(V8SequentialReservation request, V8SequentialObject item,
        ReadOnlyMemory<byte> ciphertext, CancellationToken ct = default)
    {
        var bounded = Shape(request);
        request = request.FreezeInitialName();
        var digest = ObjectDigest(request, item);
        if (ciphertext.Length != item.CiphertextLength) throw new InvalidDataException("Wrong sequential object length.");
        byte[] owned = ciphertext.ToArray();
        try
        {
            if (!CryptographicOperations.FixedTimeEquals(digest, SHA256.HashData(owned)))
                throw new InvalidDataException("Wrong sequential ciphertext digest.");
            RequireStandalone();
            await using (var tx = await db.Database.BeginTransactionAsync(ct))
            {
                await LockCurrentAsync(request, ct);
                var admission = await Reservations(request).SingleOrDefaultAsync(ct);
                Match(request, admission);
                var prior = await Ordinals(request).SingleOrDefaultAsync(r => r.Ordinal == item.Ordinal, ct);
                if (prior is not null)
                {
                    if (!EqualsObject(prior, item, digest))
                        throw new InvalidDataException("The immutable sequential ordinal has a different body.");
                }
                else
                {
                    if (admission!.ReadyCommitSha256 is not null)
                        throw new InvalidDataException("A ready sequential reservation cannot add objects.");
                    db.Add(new V8SequentialOrdinalRecord
                    {
                        DeploymentId = bounded.File.DeploymentId, VolumeId = bounded.File.VolumeId,
                        FileId = bounded.File.FileId, SaveId = request.SaveId,
                        Ordinal = item.Ordinal, CiphertextLength = item.CiphertextLength, CiphertextSha256 = digest
                    });
                    await db.SaveChangesAsync(ct);
                }
                await tx.CommitAsync(ct);
            }
            // Never hold a catalog lock during object storage. An interrupted first write
            // leaves the exact bound ordinal resumable, not ready or visible.
            string key = ObjectKey(request, item.Ordinal);
            using var input = new MemoryStream(owned, writable: false);
            if (!await storage.TryCreateImmutableAsync(key, input, ct))
                await VerifyObjectAsync(request, item, digest, ct);
            return new(request.SaveId, item);
        }
        finally { CryptographicOperations.ZeroMemory(owned); }
    }

    internal async Task<V8SequentialCommitIntent> ReconstructCompactAsync(V8SequentialCompactFinal supplied, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(supplied);
        var bounds = Shape(supplied.Reservation);
        var request = supplied.Reservation.FreezeInitialName();
        if (supplied.IntentSha256 is not { Length: 32 } || supplied.OwnerProof?.OwnerId != owner)
            throw new InvalidDataException("The compact sequential final is not bound to the owner and exact intent.");
        byte[] expected = supplied.IntentSha256.ToArray();
        RequireStandalone();
        // No provider I/O or publication here. The append-only durable
        // declarations must reconstruct precisely the client's original intent.
        // VerifyAndMarkReadyAsync and PublishAsync recheck the catalog fence.
        var admission = await Reservations(request).SingleOrDefaultAsync(ct);
        Match(request, admission);
        var rows = await Ordinals(request).OrderBy(r => r.Ordinal).Take(bounds.Count + 1).ToArrayAsync(ct);
        if (rows.Length != bounds.Count || rows.Where((r, i) => r.Ordinal != i || r.CiphertextSha256 is not { Length: 32 }).Any())
            throw new InvalidDataException("The compact sequential final is incomplete or invalid.");
        var objects = rows.Select(r => new V8SequentialObject(r.Ordinal, r.CiphertextLength,
            Convert.ToHexString(r.CiphertextSha256))).ToArray();
        var intent = V8SequentialCommitBinding.Snapshot(new(request, supplied.Dek, supplied.EncryptedMetadata,
            supplied.OwnerProof, objects));
        for (int i = 0; i < objects.Length; i++) _ = ObjectDigest(request, objects[i]);
        if (!CryptographicOperations.FixedTimeEquals(expected, V8SequentialCommitBinding.Digest(intent))
            || admission!.ReadyCommitSha256 is { } prior && !CryptographicOperations.FixedTimeEquals(prior, expected))
            throw new InvalidDataException("The compact sequential final does not match the exact durable intent.");
        return intent;
    }

    internal async Task VerifyAndMarkReadyAsync(V8SequentialCommitIntent supplied, CancellationToken ct = default, bool compact = false)
    {
        ArgumentNullException.ThrowIfNull(supplied);
        var bounds = Shape(supplied.Reservation);
        if (supplied.Objects is null || supplied.Objects.Count != bounds.Count
            || supplied.EncryptedMetadata is not { Length: >= 1 and <= V8FileDescriptorStore.MaxEncryptedMetadataBytes }
            || supplied.OwnerProof is not { Signature.Length: 3309, EncryptedMetadataSha256.Length: 32 }
            || supplied.Dek?.EncodedEnvelope is not { Length: >= 1 and <= 128 })
            throw new InvalidDataException("The sequential ready intent is not bounded.");
        var request = supplied.Reservation.FreezeInitialName();
        var objects = supplied.Objects.ToArray();
        var proof = supplied.OwnerProof with
        {
            Signature = supplied.OwnerProof.Signature.ToArray(),
            EncryptedMetadataSha256 = supplied.OwnerProof.EncryptedMetadataSha256.ToArray()
        };
        var stable = supplied with
        {
            Reservation = request, Objects = objects, OwnerProof = proof, EncryptedMetadata = supplied.EncryptedMetadata.ToArray(),
            Dek = supplied.Dek with { EncodedEnvelope = supplied.Dek.EncodedEnvelope.ToArray() }
        };
        if (!V8FileDekRecords.MatchesForStorage(stable.Dek, bounds.File) || proof.Scope != request.Target
            || proof.OwnerId != owner) throw new InvalidDataException("The sequential ready intent is out of scope.");
        var digests = new byte[objects.Length][];
        for (int i = 0; i < objects.Length; i++)
        {
            if (objects[i]?.Ordinal != i) throw new InvalidDataException("Sequential objects must be contiguous.");
            digests[i] = ObjectDigest(request, objects[i]);
        }
        byte[] intent;
        if (compact) intent = V8SequentialIntentDigest.Compute(stable);
        else
        {
            byte[] wire = JsonSerializer.SerializeToUtf8Bytes(stable);
            if (wire.Length > MaxIntentBytes) throw new InvalidDataException("Sequential ready intent exceeds its wire bound.");
            intent = SHA256.HashData(wire);
        }

        RequireStandalone();
        await using (var guard = await db.Database.BeginTransactionAsync(ct))
        {
            await LockCurrentAsync(request, ct);
            var snapshot = await Reservations(request).SingleOrDefaultAsync(ct);
            Match(request, snapshot);
            if (snapshot!.ReadyCommitSha256 is { } exact)
            {
                if (!CryptographicOperations.FixedTimeEquals(exact, intent))
                    throw new InvalidDataException("The sequential operation is already sealed differently.");
                return;
            }
        }
        await CheckOrdinalsAsync(request, objects, digests, ct);
        for (int i = 0; i < objects.Length; i++)
            await VerifyObjectAsync(request, objects[i], digests[i], ct);

        // The objects are immutable within the protected fixture namespace. Recheck
        // generation, owner enrollment and durable coordinates in one short DB commit.
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        await LockCurrentAsync(request, ct);
        var row = await Reservations(request).SingleOrDefaultAsync(ct);
        Match(request, row);
        if (row!.ReadyCommitSha256 is { } existing)
        {
            if (!CryptographicOperations.FixedTimeEquals(existing, intent))
                throw new InvalidDataException("The sequential operation is already sealed differently.");
            return;
        }
        var enrolled = await db.V8SigningIdentities.AsNoTracking().SingleOrDefaultAsync(
            r => r.DeploymentId == bounds.File.DeploymentId && r.UserId == owner, ct);
        if (enrolled is null) throw new InvalidDataException("Sequential owner enrollment is missing.");
        var card = new V8ContactIdentityCard(enrolled.DeploymentId, enrolled.UserId, enrolled.SigningPublicKey, enrolled.Fingerprint);
        if (!V8IdentityEnrollmentProof.Verify(new(card, enrolled.DerivationVersion, enrolled.Salt,
                enrolled.EnrollmentSignature), bounds.File.DeploymentId, owner)
            || V8ConferredFileVerification.VerifyMetadata(request.Target, new(owner, card.Fingerprint),
                card, stable.OwnerProof, stable.EncryptedMetadata) is null)
            throw new InvalidDataException("Sequential ready metadata has no valid owner proof.");
        await CheckOrdinalsAsync(request, objects, digests, ct);
        if (await Reservations(request).Where(r => r.ReadyCommitSha256 == null && r.AbandonedCatalogRevision == null && r.AbandonedPriorRevision == null)
            .ExecuteUpdateAsync(u => u.SetProperty(r => r.ReadyCommitSha256, intent), ct) != 1)
            throw new InvalidDataException("The sequential ready state changed unexpectedly.");
        await tx.CommitAsync(ct);
    }

    private async Task CheckOrdinalsAsync(V8SequentialReservation request, IReadOnlyList<V8SequentialObject> objects,
        IReadOnlyList<byte[]> digests, CancellationToken ct)
    {
        var bound = await Ordinals(request).OrderBy(r => r.Ordinal)
            .Take(objects.Count + 1).ToArrayAsync(ct);
        if (bound.Length != objects.Count || bound.Where((r, i) => !EqualsObject(r, objects[i], digests[i])).Any())
            throw new InvalidDataException("The sequential ready intent lacks a complete exact set of durable ordinals.");
    }

    private async Task VerifyObjectAsync(V8SequentialReservation request, V8SequentialObject item, byte[] digest,
        CancellationToken ct)
    {
        byte[] buffer = new byte[item.CiphertextLength];
        try
        {
            using var target = new MemoryStream(buffer, writable: true);
            target.SetLength(0);
            if (!await storage.CopyToAsync(ObjectKey(request, item.Ordinal), target, ct)
                || target.Length != item.CiphertextLength
                || !CryptographicOperations.FixedTimeEquals(digest, SHA256.HashData(buffer)))
                throw new InvalidDataException("An immutable sequential object differs from its exact binding.");
        }
        finally { CryptographicOperations.ZeroMemory(buffer); }
    }

    private async Task LockCurrentAsync(V8SequentialReservation request, CancellationToken ct)
    {
        var file = request.Target.File;
        if (request.InitialName is not null && (!enableNamedInitial || enableSecondNamedReplacement || enableBoundedNamedHistory
                || Policy.MaxInitialNamedRoots != MaxReservationsPerVolume || request.InitialName.OwnerId != owner))
            throw new InvalidDataException("The named initial sequential writer is not enabled.");
        var descriptors = new V8FileDescriptorStore(db);
        if (await descriptors.LockCatalogAuthorityAsync(file.DeploymentId, file.VolumeId, file.KeyEpoch, owner, ct)
            != V8DescriptorWriteResult.Written || await V8RootUnlinkVisibility.ExistsAsync(db, file, ct)
            || await V8DeltaCommittedStore.UncompletedOverlay(db, file).AnyAsync(ct)
            || await V8DeltaCommittedStore.RetainedDrafts(db, file).AnyAsync(ct)
            || await V8DeltaCommittedStore.RetainedAdmissions(db, file).AnyAsync(r => !r.Committed, ct))
            throw new InvalidDataException("The current private V8 file authority does not permit staging.");
        if (request.PreviousGeneration == 0)
        {
            if (request.InitialName is null && await V8SequentialInitialNameBinding.HasPendingAsync(db, file.DeploymentId, file.VolumeId, ct))
                throw new InvalidDataException("A signed initial sequential name is pending in this volume.");
            if (await db.Set<V8FileDescriptorRecord>().AsNoTracking().AnyAsync(r =>
                    r.DeploymentId == file.DeploymentId && r.VolumeId == file.VolumeId && r.FileId == file.FileId, ct))
                throw new InvalidDataException("The target already exists.");
        }
        else if (enableNamedInitialContinuation)
        {
            if (enableNamedInitial || enableSecondNamedReplacement || enableBoundedNamedHistory || request.PreviousGeneration != 1
                || await V8SequentialCommittedReadService.ReadNamedUnderSnapshotAsync(db, new(file, 1), owner, ct)
                    is not { Reservation.InitialName: not null } initial)
                throw new InvalidDataException("The exact current named initial stream is required for G2.");
            if (await Reservations(request).AnyAsync(ct))
            {
                var anchor = new V8InitialNameLineage(initial.Reservation.SaveId, 1, V8AtomicNamedCreate.Digest(initial.Reservation.InitialName!));
                if (!await V8RetainedInitialStreamProof.VerifyIfExistsAsync(db, file, anchor, owner, ct))
                    throw new InvalidDataException("The initial stream's historical proof was lost or altered.");
            }
        }
        else if (enableBoundedNamedHistory && request.PreviousGeneration is >= 3 and < V8SequentialNamedLineage.MaxNamedContentGeneration)
        {
            if (await V8SequentialCommittedReadService.ReadNamedUnderSnapshotAsync(
                    db, new(file, request.PreviousGeneration), owner, ct) is null)
                throw new InvalidDataException("The bounded named predecessor is not the exact signed committed generation.");
        }
        else if (await descriptors.ReadCommittedOwnAsync(file, owner, request.PreviousGeneration, ct) is null)
        {
            if (!enableSecondNamedReplacement || request.PreviousGeneration != 2
                || await V8SequentialCommittedReadService.ReadNamedUnderSnapshotAsync(
                    db, new(file, 2), owner, ct) is null)
                throw new InvalidDataException("The expected old generation is no longer current.");
        }
    }

    private void RequireStandalone()
    {
        if (!storage.SupportsImmutableCreate || string.IsNullOrWhiteSpace(owner) || owner.Length > 256
            || db.ChangeTracker.HasChanges() || db.Database.CurrentTransaction is not null
            || System.Transactions.Transaction.Current is not null)
            throw new InvalidOperationException("A separate trusted immutable store, owner and DB context are required.");
    }

    private IQueryable<V8SequentialAdmissionRecord> Reservations(V8SequentialReservation r)
        => db.Set<V8SequentialAdmissionRecord>().AsNoTracking().Where(x => x.DeploymentId == r.Target.File.DeploymentId
            && x.VolumeId == r.Target.File.VolumeId && x.FileId == r.Target.File.FileId && x.SaveId == r.SaveId);

    private IQueryable<V8SequentialOrdinalRecord> Ordinals(V8SequentialReservation r)
        => db.Set<V8SequentialOrdinalRecord>().AsNoTracking().Where(x => x.DeploymentId == r.Target.File.DeploymentId
            && x.VolumeId == r.Target.File.VolumeId && x.FileId == r.Target.File.FileId && x.SaveId == r.SaveId);

    private void Match(V8SequentialReservation request, V8SequentialAdmissionRecord? row)
    {
        var bounds = Shape(request);
        if (row is null || row.AbandonedCatalogRevision is not null || row.AbandonedPriorRevision is not null || row.OwnerId != owner || row.FormatVersion != 1 || row.KeyEpoch != bounds.File.KeyEpoch
            || row.ExpectedGeneration != request.PreviousGeneration || row.ExpectedPlaintextLength != request.Length
            || row.ReservedCiphertextBytes != bounds.Reserved || !V8SequentialInitialNameBinding.Matches(row, request))
            throw new InvalidDataException("The exact immutable sequential reservation does not match.");
    }

    private static bool EqualsObject(V8SequentialOrdinalRecord row, V8SequentialObject item, byte[] digest)
        => row.Ordinal == item.Ordinal && row.CiphertextLength == item.CiphertextLength
            && CryptographicOperations.FixedTimeEquals(row.CiphertextSha256, digest);

    private static (V8FileDekContext File, int Count, long Reserved) Shape(V8SequentialReservation? r)
    {
        if (r is not { Target: { ContentGeneration: > 0, File: { } file } } || file.DeploymentId == Guid.Empty
            || file.VolumeId == Guid.Empty || file.FileId == Guid.Empty || file.KeyEpoch < 1 || r.SaveId == Guid.Empty
            || r.Length is < 0 or > V8SequentialSavePreparation.MaxSupportedPlainLength
            || r.PlainChunkBytes != V8SequentialSavePreparation.PlainChunkLimit || !r.HasValidInitialNameShape)
            throw new InvalidDataException("Invalid private sequential reservation.");
        int count = (int)Math.Max(1, (r.Length + r.PlainChunkBytes - 1) / r.PlainChunkBytes);
        return (file, count, r.Length + count * E2eeCrypto.ChunkOverhead + E2eeCrypto.SaltSize);
    }

    private static byte[] ObjectDigest(V8SequentialReservation r, V8SequentialObject? item)
    {
        var shape = Shape(r);
        if (item is null || item.Ordinal < 0 || item.Ordinal >= shape.Count
            || item.CiphertextSha256 is not { Length: 64 } hex || !hex.All(Uri.IsHexDigit))
            throw new InvalidDataException("Invalid bounded sequential ordinal.");
        long offset = (long)item.Ordinal * r.PlainChunkBytes;
        long plain = Math.Min(r.PlainChunkBytes, r.Length - offset);
        if (item.CiphertextLength != plain + E2eeCrypto.ChunkOverhead + (item.Ordinal == 0 ? E2eeCrypto.SaltSize : 0))
            throw new InvalidDataException("Sequential ordinal does not match the exact reserved length.");
        return Convert.FromHexString(hex);
    }

    internal static string ObjectKey(V8SequentialReservation request, int ordinal)
    {
        var shape = Shape(request);
        if (ordinal < 0 || ordinal >= shape.Count) throw new ArgumentOutOfRangeException(nameof(ordinal));
        var file = shape.File;
        return FormattableString.Invariant($"v8/sequential-objects/{file.DeploymentId:N}/{file.VolumeId:N}/{file.FileId:N}/{file.KeyEpoch}/{request.SaveId:N}/{ordinal}");
    }
}
