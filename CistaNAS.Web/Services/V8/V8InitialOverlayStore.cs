using System.Security.Cryptography;
using CistaNAS.Shared.Crypto;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

// Explicit host policy. Include maximum canonical ciphertext and all allowed
// candidate bodies in the retained reservation before accepting provider IO.
internal sealed record V8InitialOverlayWriteLimits
{
    internal long MaxPlainLength { get; }
    internal int MaxCandidates { get; }
    internal long MaxRetainedBytes { get; }
    internal int MaxDrafts { get; }

    internal V8InitialOverlayWriteLimits(long maxPlainLength, int maxCandidates, long maxRetainedBytes, int maxDrafts = 1)
    {
        if (maxPlainLength is <= 0 or > V8SequentialSavePreparation.MaxSupportedPlainLength
            || maxCandidates is < 1 or > V8InitialOverlayPage.MaxRetainedCandidates
            || maxDrafts is < 1 or > V8SequentialWriteLimits.MaxSupportedStreamedInitialRoots
            || maxRetainedBytes < Charge(maxPlainLength, maxCandidates))
            throw new ArgumentOutOfRangeException(nameof(maxPlainLength));
        (MaxPlainLength, MaxCandidates, MaxRetainedBytes, MaxDrafts) = (maxPlainLength, maxCandidates, maxRetainedBytes, maxDrafts);
    }

    internal static long Charge(long maxLength, int candidates)
        => checked(E2eeCrypto.ComputeEncryptedLength(maxLength, V8SequentialSavePreparation.PlainChunkLimit)
            + (long)candidates * V8InitialOverlayPage.CiphertextBytes);
}

// Isolated initial-draft primitive. Freeze reserves the exact canonical stream
// without creating a visible file. No ordinary runtime registration.
internal sealed class V8InitialOverlayStore(AppDbContext db, IStorageProvider storage,
    V8SlotSignerPin pin, V8InitialOverlayWriteLimits policy, V8SequentialWriteLimits? mixedSequentialLimits = null)
{
    private string Owner => pin.UserId;

    internal static IQueryable<V8InitialOverlayDraftRecord> Drafts(AppDbContext db, Guid deployment, Guid volume)
        => db.Set<V8InitialOverlayDraftRecord>().AsNoTracking().Where(r => r.DeploymentId == deployment && r.VolumeId == volume);

    internal static Task<bool> HasOpenDraftAsync(AppDbContext db, Guid deployment, Guid volume, CancellationToken ct)
        => Drafts(db, deployment, volume).AnyAsync(r => !r.Completed, ct);

    internal async Task<V8InitialOverlayReservation?> ResolveAsync(V8PinnedReadScope target, Guid draftId, Guid saveId, CancellationToken ct)
    {
        // Only authenticated private endpoint code calls this. Every stage,
        // read and freeze subsequently rechecks the exact row under authority.
        if (target is not { ContentGeneration: 1, File: { } file } || draftId == Guid.Empty || saveId == Guid.Empty) return null;
        var row = await Drafts(db, file.DeploymentId, file.VolumeId).SingleOrDefaultAsync(r => r.FileId == file.FileId, ct);
        if (row is null || !ValidRow(row) || row.KeyEpoch != file.KeyEpoch || row.DraftId != draftId || row.SaveId != saveId
            || row.OwnerId != Owner || row.OwnerFingerprint != pin.Fingerprint.ToUpperInvariant()
            || V8SequentialInitialNameBinding.Decode(row.InitialAuthenticatedName) is not { } name) return null;
        var request = new V8InitialOverlayReservation(target, draftId, saveId, row.MaxPlainLength, name);
        return request.HasValidShape ? request : null;
    }

    internal async Task BeginAsync(V8InitialOverlayReservation request, CancellationToken ct = default)
    {
        RequireStandalone();
        request = Snapshot(request);
        var file = request.Target.File;
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        await LockAsync(file, ct);
        var retained = Drafts(db, file.DeploymentId, file.VolumeId);
        var existing = await retained.SingleOrDefaultAsync(r => r.FileId == file.FileId, ct);
        if (existing is not null)
        {
            if (!Matches(existing, request) || existing.Completed)
                throw new InvalidDataException("The initial draft identity or exact name is already charged differently.");
            await tx.CommitAsync(ct);
            return;
        }
        var rows = await retained.Take(V8SequentialWriteLimits.MaxSupportedStreamedInitialRoots + 1).ToArrayAsync(ct);
        long charge = V8InitialOverlayWriteLimits.Charge(request.MaxPlainLength, policy.MaxCandidates);
        if (request.MaxPlainLength > policy.MaxPlainLength || rows.Length >= policy.MaxDrafts
            || rows.Any(r => !ValidRow(r) || !r.Completed)
            || rows.Sum(r => r.ReservedCiphertextBytes) > policy.MaxRetainedBytes - charge
            || await V8SequentialInitialNameBinding.HasPendingAsync(db, file.DeploymentId, file.VolumeId, ct)
            || await V8SequentialInitialNameBinding.HasPendingOrdinaryAsync(db, file.DeploymentId, file.VolumeId, ct)
            // Normal mixed roots retain their own exact signed G1/G2 proofs.
            // Private overlay-only profiles retain their original admission rule.
            || !await VerifyPriorCompletedOverlaysAsync(file, rows, ct, request.MaxPlainLength)
            || await db.Set<V8FileDescriptorRecord>().AsNoTracking().AnyAsync(r => r.DeploymentId == file.DeploymentId
                && r.VolumeId == file.VolumeId && r.FileId == file.FileId, ct)
            || await db.Set<V8SaveOperationReceipt>().AsNoTracking().AnyAsync(r => r.DeploymentId == file.DeploymentId
                && r.VolumeId == file.VolumeId && (r.CompletedGeneration == null || r.FileId == file.FileId), ct)
            || await V8AtomicNamedCreate.CheckExactInitialStreamNameAsync(db, request.InitialName, Owner, ct)
                != V8DescriptorWriteResult.Written)
            throw new InvalidDataException("The bounded initial draft or its exact signed new name is not admitted.");
        db.Add(new V8InitialOverlayDraftRecord
        {
            DeploymentId = file.DeploymentId, VolumeId = file.VolumeId, FileId = file.FileId,
            DraftId = request.DraftId, SaveId = request.SaveId, FormatVersion = 1, KeyEpoch = file.KeyEpoch,
            MaxPlainLength = request.MaxPlainLength, MaxCandidates = policy.MaxCandidates, ReservedCiphertextBytes = charge,
            OwnerId = Owner, OwnerFingerprint = pin.Fingerprint.ToUpperInvariant(),
            InitialAuthenticatedName = V8SequentialInitialNameBinding.Encode(request.Freeze(0))!
        });
        await db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);
        db.ChangeTracker.Clear();
    }

    // A conservative snapshot of new-root admission capacity. This does not
    // reserve anything, advance authority, release history, or promise that
    // a later name/signature/provider write will be accepted.
    internal async Task<int> ReadAvailableInitialRootsAsync(V8FileDekContext scope,
        V8SequentialWriteLimits sequential, CancellationToken ct)
    {
        RequireStandalone();
        if (scope.FileId != Guid.Empty || scope.DeploymentId == Guid.Empty || scope.VolumeId == Guid.Empty
            || scope.KeyEpoch < 1 || policy.MaxPlainLength > sequential.MaxPlainLength
            || policy.MaxDrafts > sequential.MaxStreamedInitialRoots)
            throw new InvalidDataException("The exact current owner-volume admission scope is required.");
        // Use a short consistent read transaction; unlike Begin/Freeze there
        // is no authority lock, DB write, staged object, or credit.
        await using var snapshot = await db.Database.BeginTransactionAsync(System.Data.IsolationLevel.Serializable, ct);
        var card = await V8SequentialNamedLineage.ReadOwnerCardAsync(db, scope.DeploymentId, Owner, ct);
        if (card is null || !V8ContactIdentity.TryConfirmPin(card, scope.DeploymentId, Owner, pin.Fingerprint, out _)
            || !await new V8FileDescriptorStore(db).OwnedCatalog(scope.DeploymentId, scope.VolumeId, Owner)
                .AnyAsync(v => v.KeyEpoch == scope.KeyEpoch, ct))
            throw new InvalidDataException("The exact live owner authority is unavailable.");
        var rows = await Drafts(db, scope.DeploymentId, scope.VolumeId)
            .Take(V8SequentialWriteLimits.MaxSupportedStreamedInitialRoots + 1).ToArrayAsync(ct);
        if (rows.Length >= policy.MaxDrafts || rows.Any(r => !ValidRow(r) || !r.Completed)
            || await V8SequentialInitialNameBinding.HasPendingAsync(db, scope.DeploymentId, scope.VolumeId, ct)
            || await V8SequentialInitialNameBinding.HasPendingOrdinaryAsync(db, scope.DeploymentId, scope.VolumeId, ct)
            || await db.Set<V8SaveOperationReceipt>().AsNoTracking().AnyAsync(r =>
                r.DeploymentId == scope.DeploymentId && r.VolumeId == scope.VolumeId && r.CompletedGeneration == null, ct)
            || !await VerifyPriorCompletedOverlaysAsync(scope, rows, ct))
            return 0;
        var admissions = await db.Set<V8SequentialAdmissionRecord>().AsNoTracking()
            .Where(r => r.DeploymentId == scope.DeploymentId && r.VolumeId == scope.VolumeId)
            .Take(V8SequentialWriteLimits.MaxSupportedRetainedSequentialAdmissions + 1).ToArrayAsync(ct);
        if (admissions.Length > V8SequentialWriteLimits.MaxSupportedRetainedSequentialAdmissions
            || admissions.Any(r => r.FormatVersion != 1 || r.ExpectedPlaintextLength < 0
                || r.ExpectedPlaintextLength > V8SequentialSavePreparation.MaxSupportedPlainLength
                || r.ReservedCiphertextBytes != E2eeCrypto.ComputeEncryptedLength(r.ExpectedPlaintextLength,
                    V8SequentialSavePreparation.PlainChunkLimit)))
            return 0;
        long overlayCharge = V8InitialOverlayWriteLimits.Charge(policy.MaxPlainLength, policy.MaxCandidates);
        long canonicalCharge = E2eeCrypto.ComputeEncryptedLength(policy.MaxPlainLength,
            V8SequentialSavePreparation.PlainChunkLimit);
        long overlayRemaining = Math.Max(0, policy.MaxRetainedBytes - rows.Sum(r => r.ReservedCiphertextBytes));
        long sequentialRemaining = Math.Max(0, sequential.MaxRetainedCiphertextBytes - admissions.Sum(r => r.ReservedCiphertextBytes));
        long available = Math.Min(policy.MaxDrafts - rows.Length,
            sequential.MaxStreamedInitialRoots - admissions.Select(r => r.FileId).Distinct().Count());
        available = Math.Min(available, Math.Max(0, 2 * sequential.MaxStreamedInitialRoots - admissions.Length));
        available = Math.Min(available, overlayRemaining / overlayCharge);
        available = Math.Min(available, sequentialRemaining / canonicalCharge);
        return (int)Math.Max(0, available);
    }

    private async Task<bool> VerifyPriorCompletedOverlaysAsync(V8FileDekContext file,
        IReadOnlyList<V8InitialOverlayDraftRecord> priorDrafts, CancellationToken ct, long? newLength = null)
    {
        var admissions = await db.Set<V8SequentialAdmissionRecord>().AsNoTracking()
            .Where(r => r.DeploymentId == file.DeploymentId && r.VolumeId == file.VolumeId)
            .Take(V8SequentialWriteLimits.MaxSupportedRetainedSequentialAdmissions + 1).ToArrayAsync(ct);
        if (admissions.Length > V8SequentialWriteLimits.MaxSupportedRetainedSequentialAdmissions
            || priorDrafts.Any(r => !ValidRow(r) || !r.Completed || r.FileId == file.FileId
                || r.KeyEpoch != file.KeyEpoch || r.OwnerId != Owner || r.OwnerFingerprint != pin.Fingerprint.ToUpperInvariant())
            || admissions.Any(a => !priorDrafts.Any(r => r.FileId == a.FileId)
                && (mixedSequentialLimits is null || a.InitialOverlayDraftId is not null))
            || priorDrafts.Select(r => r.FileId).Distinct().Count() != priorDrafts.Count)
            return false;
        // A direct known-length root is distinct from an overlay root, never a
        // substitute for a missing overlay record. Both consume the same
        // retained sequential root/row/byte ceilings. A new overlay may not
        // reserve against an already full direct-stream set.
        if (mixedSequentialLimits is { } sequential)
        {
            if (policy.MaxDrafts > sequential.MaxStreamedInitialRoots || policy.MaxPlainLength > sequential.MaxPlainLength
                || admissions.Any(r => r.FormatVersion != 1 || r.ExpectedPlaintextLength < 0
                    || r.ExpectedPlaintextLength > V8SequentialSavePreparation.MaxSupportedPlainLength
                    || r.ReservedCiphertextBytes != E2eeCrypto.ComputeEncryptedLength(r.ExpectedPlaintextLength,
                        V8SequentialSavePreparation.PlainChunkLimit)
                    || r.ExpectedGeneration != 0 && r.InitialOverlayDraftId is not null))
                return false;
            var draftFiles = priorDrafts.Select(r => r.FileId).ToArray();
            if (await db.Set<V8InitialOverlayCandidateRecord>().AsNoTracking().AnyAsync(r =>
                r.DeploymentId == file.DeploymentId && r.VolumeId == file.VolumeId
                && r.FileId != file.FileId && !draftFiles.Contains(r.FileId), ct)) return false;
            int roots = admissions.Select(r => r.FileId).Distinct().Count();
            long bytes = admissions.Sum(r => r.ReservedCiphertextBytes);
            if (roots > sequential.MaxStreamedInitialRoots || admissions.Length > 2 * sequential.MaxStreamedInitialRoots
                || bytes > sequential.MaxRetainedCiphertextBytes) return false;
            if (newLength is long length && (length < 0 || length > sequential.MaxPlainLength
                || roots >= sequential.MaxStreamedInitialRoots || admissions.Length >= 2 * sequential.MaxStreamedInitialRoots
                || bytes > sequential.MaxRetainedCiphertextBytes - E2eeCrypto.ComputeEncryptedLength(length,
                    V8SequentialSavePreparation.PlainChunkLimit))) return false;
        }
        foreach (var draft in priorDrafts)
        {
            var initial = admissions.Where(a => a.FileId == draft.FileId && a.ExpectedGeneration == 0).Take(2).ToArray();
            if (initial.Length != 1 || initial[0].SaveId != draft.SaveId
                || initial[0].InitialOverlayDraftId != draft.DraftId
                || initial[0].ExpectedPlaintextLength != draft.FrozenPlaintextLength
                || initial[0].InitialAuthenticatedName is not { } name
                || !name.AsSpan().SequenceEqual(draft.InitialAuthenticatedName))
                return false;
        }
        return await V8RetainedInitialStreamProof.VerifyCompletedStreamedRootsAsync(db, file, Owner, admissions, ct);
    }

    internal async Task StageAsync(V8InitialOverlayReservation request, V8InitialOverlayDeclaration declaration,
        Stream source, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        RequireStandalone();
        request = Snapshot(request);
        if (!V8InitialOverlayPage.Valid(declaration) || !V8InitialOverlayPage.Matches(request, declaration.Coordinate))
            throw new InvalidDataException("The initial draft candidate is out of scope.");
        var c = declaration.Coordinate;
        var file = c.Target.File;
        byte[] hash = Convert.FromHexString(declaration.CiphertextSha256);
        await using (var tx = await db.Database.BeginTransactionAsync(ct))
        {
            await LockAsync(file, ct);
            var row = await RequireDraftAsync(request, ct);
            if (row.Completed || row.FrozenPlaintextLength is not null)
                throw new InvalidDataException("The initial draft is frozen.");
            var candidates = Candidates(file);
            var existing = await candidates.SingleOrDefaultAsync(r => r.CandidateId == c.CandidateId, ct);
            if (existing is not null)
            {
                if (!MatchesCandidate(existing, declaration))
                    throw new InvalidDataException("The initial candidate identity already binds different bytes.");
            }
            else
            {
                if (await candidates.CountAsync(ct) >= row.MaxCandidates)
                    throw new InvalidDataException("The retained initial candidate quota is exhausted.");
                db.Add(new V8InitialOverlayCandidateRecord
                {
                    DeploymentId = file.DeploymentId, VolumeId = file.VolumeId, FileId = file.FileId,
                    DraftId = c.DraftId, SaveId = c.SaveId, CandidateId = c.CandidateId,
                    Ordinal = c.Ordinal, CiphertextLength = V8InitialOverlayPage.CiphertextBytes, CiphertextSha256 = hash
                });
                await db.SaveChangesAsync(ct);
                db.ChangeTracker.Clear();
            }
            await tx.CommitAsync(ct);
        }
        // Admission precedes immutable IO. An uncertain ack never changes the
        // charged candidate identity or permits different ciphertext.
        byte[] body = new byte[V8InitialOverlayPage.CiphertextBytes], extra = new byte[1];
        try
        {
            await source.ReadExactlyAsync(body.AsMemory(), ct);
            if (await source.ReadAsync(extra.AsMemory(), ct) != 0
                || !CryptographicOperations.FixedTimeEquals(hash, SHA256.HashData(body)))
                throw new InvalidDataException("The initial draft body differs from its exact reserved hash.");
            using var input = new MemoryStream(body, writable: false);
            try { _ = await storage.TryCreateImmutableAsync(ObjectKey(c), input, ct); }
            catch (Exception ex) when (!ct.IsCancellationRequested &&
                ex is IOException or HttpRequestException or Amazon.S3.AmazonS3Exception) { }
            byte[] verified = await ReadBodyAsync(declaration, ct);
            CryptographicOperations.ZeroMemory(verified);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(body);
            CryptographicOperations.ZeroMemory(extra);
        }
    }

    internal async Task<byte[]> ReadAsync(V8InitialOverlayReservation request, V8InitialOverlayDeclaration declaration,
        CancellationToken ct = default)
    {
        RequireStandalone();
        request = Snapshot(request);
        if (!V8InitialOverlayPage.Valid(declaration) || !V8InitialOverlayPage.Matches(request, declaration.Coordinate))
            throw new InvalidDataException("The initial draft candidate is out of scope.");
        var c = declaration.Coordinate;
        await using (var tx = await db.Database.BeginTransactionAsync(ct))
        {
            await LockAsync(c.Target.File, ct);
            var draft = await RequireDraftAsync(request, ct);
            var candidate = await Candidates(c.Target.File).SingleOrDefaultAsync(r => r.CandidateId == c.CandidateId, ct);
            if (draft.Completed || candidate is null || !MatchesCandidate(candidate, declaration))
                throw new InvalidDataException("The exact retained initial candidate does not exist.");
            await tx.CommitAsync(ct);
        }
        // Exact owner-only candidate read, including after freeze for the
        // eventual streaming final. Never a published namespace read.
        return await ReadBodyAsync(declaration, ct);
    }

    internal async Task<V8SequentialReservation> FreezeAsync(V8InitialOverlayReservation request, long exactLength,
        CancellationToken ct = default)
    {
        RequireStandalone();
        request = Snapshot(request);
        var exact = request.Freeze(exactLength);
        var file = request.Target.File;
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        await LockAsync(file, ct);
        var row = await RequireDraftAsync(request, ct);
        if (row.Completed || row.FrozenPlaintextLength is long prior && prior != exactLength)
            throw new InvalidDataException("A different exact initial length was already frozen.");
        var admissions = db.Set<V8SequentialAdmissionRecord>().AsNoTracking().Where(r => r.DeploymentId == file.DeploymentId
            && r.VolumeId == file.VolumeId && r.FileId == file.FileId);
        if (row.FrozenPlaintextLength is null)
        {
            var priorDrafts = await Drafts(db, file.DeploymentId, file.VolumeId).Where(r => r.FileId != file.FileId)
                .Take(V8SequentialWriteLimits.MaxSupportedStreamedInitialRoots + 1).ToArrayAsync(ct);
            if (priorDrafts.Length >= V8SequentialWriteLimits.MaxSupportedStreamedInitialRoots
                || !await VerifyPriorCompletedOverlaysAsync(file, priorDrafts, ct, exactLength)
                || await admissions.AnyAsync(ct) || await V8AtomicNamedCreate.CheckExactInitialStreamNameAsync(db, request.InitialName, Owner, ct) != V8DescriptorWriteResult.Written
                || await db.Set<V8InitialOverlayDraftRecord>().Where(r => r.DeploymentId == file.DeploymentId && r.VolumeId == file.VolumeId
                    && r.FileId == file.FileId && r.DraftId == request.DraftId && !r.Completed && r.FrozenPlaintextLength == null)
                    .ExecuteUpdateAsync(u => u.SetProperty(r => r.FrozenPlaintextLength, exactLength), ct) != 1)
                throw new InvalidDataException("The initial draft could not be frozen.");
            // Keep the original maximum charge; this new exact admission
            // provides the ordinary canonical stream's strict geometry.
            db.Add(new V8SequentialAdmissionRecord
            {
                DeploymentId = file.DeploymentId, VolumeId = file.VolumeId, FileId = file.FileId,
                SaveId = exact.SaveId, OwnerId = Owner, FormatVersion = 1, KeyEpoch = file.KeyEpoch,
                ExpectedGeneration = 0, ExpectedPlaintextLength = exactLength,
                ReservedCiphertextBytes = E2eeCrypto.ComputeEncryptedLength(exactLength, exact.PlainChunkBytes),
                InitialAuthenticatedName = V8SequentialInitialNameBinding.Encode(exact), InitialOverlayDraftId = request.DraftId
            });
            await db.SaveChangesAsync(ct);
            db.ChangeTracker.Clear();
        }
        else
        {
            var admission = await admissions.SingleOrDefaultAsync(ct);
            if (admission is null || admission.SaveId != request.SaveId || admission.OwnerId != Owner
                || admission.KeyEpoch != file.KeyEpoch || admission.InitialOverlayDraftId != request.DraftId || admission.ExpectedGeneration != 0 || admission.ExpectedPlaintextLength != exactLength
                || admission.ReservedCiphertextBytes != E2eeCrypto.ComputeEncryptedLength(exactLength, exact.PlainChunkBytes)
                || !V8SequentialInitialNameBinding.Matches(admission, exact))
                throw new InvalidDataException("The frozen exact canonical admission is missing or altered.");
        }
        await tx.CommitAsync(ct);
        return exact;
    }

    private V8InitialOverlayReservation Snapshot(V8InitialOverlayReservation request)
    {
        if (request is null || !request.HasValidShape || request.InitialName.OwnerId != Owner)
            throw new InvalidDataException("An exact enrolled owner's signed initial draft name is required.");
        return request with { InitialName = request.Freeze(0).FreezeInitialName().InitialName! };
    }

    private async Task LockAsync(V8FileDekContext file, CancellationToken ct)
    {
        var card = await V8SequentialNamedLineage.ReadOwnerCardAsync(db, file.DeploymentId, Owner, ct);
        if (card is null || !V8ContactIdentity.TryConfirmPin(card, file.DeploymentId, Owner, pin.Fingerprint, out _)
            || await new V8FileDescriptorStore(db).LockCatalogAuthorityAsync(file.DeploymentId, file.VolumeId, file.KeyEpoch, Owner, ct)
                != V8DescriptorWriteResult.Written || await V8RootUnlinkVisibility.ExistsAsync(db, file, ct))
            throw new InvalidDataException("The exact current pinned owner and file authority are required.");
    }

    private async Task<V8InitialOverlayDraftRecord> RequireDraftAsync(V8InitialOverlayReservation request, CancellationToken ct)
    {
        var file = request.Target.File;
        var row = await Drafts(db, file.DeploymentId, file.VolumeId).SingleOrDefaultAsync(r => r.FileId == file.FileId, ct);
        return row is not null && Matches(row, request) ? row
            : throw new InvalidDataException("The exact signed and charged initial draft is missing.");
    }

    private static bool ValidRow(V8InitialOverlayDraftRecord r)
        => r.FormatVersion == 1 && r.KeyEpoch > 0 && r.FileId != Guid.Empty && r.DraftId != Guid.Empty && r.SaveId != Guid.Empty
            && r.DraftId != r.SaveId && r.OwnerId.Length is > 0 and <= 256 && r.OwnerFingerprint.Length == 64
            && r.MaxPlainLength is > 0 and <= V8SequentialSavePreparation.MaxSupportedPlainLength
            && r.MaxCandidates is >= 1 and <= V8InitialOverlayPage.MaxRetainedCandidates
            && r.ReservedCiphertextBytes == V8InitialOverlayWriteLimits.Charge(r.MaxPlainLength, r.MaxCandidates)
            && (!r.Completed || r.FrozenPlaintextLength is not null)
            && (r.FrozenPlaintextLength is null || r.FrozenPlaintextLength >= 0 && r.FrozenPlaintextLength <= r.MaxPlainLength)
            && V8SequentialInitialNameBinding.Decode(r.InitialAuthenticatedName) is not null;

    private bool Matches(V8InitialOverlayDraftRecord row, V8InitialOverlayReservation request)
        => ValidRow(row) && row.KeyEpoch == request.Target.File.KeyEpoch && row.DraftId == request.DraftId
            && row.SaveId == request.SaveId && row.MaxPlainLength == request.MaxPlainLength && row.OwnerId == Owner
            && row.OwnerFingerprint == pin.Fingerprint.ToUpperInvariant()
            && row.InitialAuthenticatedName.AsSpan().SequenceEqual(V8SequentialInitialNameBinding.Encode(request.Freeze(0)));

    private IQueryable<V8InitialOverlayCandidateRecord> Candidates(V8FileDekContext file)
        => db.Set<V8InitialOverlayCandidateRecord>().AsNoTracking().Where(r => r.DeploymentId == file.DeploymentId
            && r.VolumeId == file.VolumeId && r.FileId == file.FileId);

    private static bool MatchesCandidate(V8InitialOverlayCandidateRecord row, V8InitialOverlayDeclaration d)
        => row.DraftId == d.Coordinate.DraftId && row.SaveId == d.Coordinate.SaveId && row.CandidateId == d.Coordinate.CandidateId
            && row.Ordinal == d.Coordinate.Ordinal && row.CiphertextLength == V8InitialOverlayPage.CiphertextBytes
            && row.CiphertextSha256 is { Length: 32 }
            && CryptographicOperations.FixedTimeEquals(row.CiphertextSha256, Convert.FromHexString(d.CiphertextSha256));

    internal static string ObjectKey(V8InitialOverlayCoordinate c)
        => FormattableString.Invariant($"v8/initial-overlay-objects/{c.Target.File.DeploymentId:N}/{c.Target.File.VolumeId:N}/{c.Target.File.FileId:N}/{c.Target.File.KeyEpoch}/{c.DraftId:N}/{c.SaveId:N}/{c.CandidateId:N}/{c.Ordinal}");

    private Task<byte[]> ReadBodyAsync(V8InitialOverlayDeclaration d, CancellationToken ct)
        => V8EncryptedObjectStaging.ReadVerifiedChunkAsync(storage, ObjectKey(d.Coordinate),
            new(d.Coordinate.Ordinal, V8InitialOverlayPage.CiphertextBytes, Convert.FromHexString(d.CiphertextSha256)), ct);

    private void RequireStandalone()
    {
        if (!storage.SupportsImmutableCreate || db.Database.CurrentTransaction is not null || db.ChangeTracker.HasChanges()
            || System.Transactions.Transaction.Current is not null || string.IsNullOrWhiteSpace(Owner) || Owner.Length > 256)
            throw new InvalidOperationException("A standalone owner-pinned immutable initial-draft service is required.");
    }
}
