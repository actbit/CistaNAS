using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

internal sealed partial class V8DeltaCommittedStore
{
    internal async Task BeginDraftAsync(V8DeltaDraftPlan supplied, CancellationToken ct = default)
    {
        if (!DraftImmutableCreate) throw new NotSupportedException("Immutable staging is required.");
        if (supplied?.Target is not { File: { } file } || supplied.ChangedOrdinals is null
            || supplied.ChangedOrdinals.Count > V8DeltaSavePreparation.MaxSupportedChangedChunks || supplied.Target.ContentGeneration is < 3 or > V8DeltaSavePreparation.MaxGeneration
            || file.DeploymentId == Guid.Empty || file.VolumeId == Guid.Empty || file.FileId == Guid.Empty || file.KeyEpoch < 1)
            throw new InvalidDataException("Invalid differential draft scope.");
        var changed = supplied.ChangedOrdinals.ToArray();
        RequireStandalone();
        await using var tx = await DraftDb.Database.BeginTransactionAsync(ct);
        _ = await LockAsync(file, ct);
        await RequireDraftOwnerAsync(file, ct);
        var baseline = await RequireCurrentBaselineAsync(supplied.Target, supplied.BaselineSaveId, null, ct);
        // Only the same exact overlay save can freeze the candidate set.
        await RequireExactOverlayAsync(supplied.Target, supplied.BaselineSaveId, supplied.SaveId, ct);
        var plan = V8DeltaSavePreparation.CreateDraftPlan(supplied.Target, supplied.BaselineSaveId, supplied.SaveId,
            baseline.Length, supplied.Length, changed, V8DeltaSavePreparation.MaxSupportedLength, V8DeltaSavePreparation.MaxSupportedChangedChunks);
        if (supplied.ChunkBytes != plan.ChunkBytes || supplied.ReservedCiphertextBytes != plan.ReservedCiphertextBytes)
            throw new InvalidDataException("Draft geometry and reservation bytes do not match.");
        var digest = DraftDigest(plan);
        var existing = await Drafts(file).AsNoTracking().SingleOrDefaultAsync(ct);
        if (existing is not null)
        {
            var (bound, _) = await ValidateDraftAsync(existing, baseline, plan.Target, plan.SaveId, ct);
            if (!CryptographicOperations.FixedTimeEquals(DraftDigest(bound), digest))
                throw new InvalidDataException("A differential draft already has a different plan.");
            await tx.CommitAsync(ct);
            return;
        }
        if (await Admissions(file).AnyAsync(r => !r.Committed || r.SaveId == plan.SaveId
                || r.ExpectedGeneration == plan.Target.ContentGeneration - 1, ct)
            || await DraftDb.Set<V8SaveOperationReceipt>().AsNoTracking().AnyAsync(r =>
                r.DeploymentId == file.DeploymentId && r.VolumeId == file.VolumeId && r.FileId == file.FileId
                && r.SaveId == plan.SaveId, ct))
            throw new InvalidDataException("Another operation already reserved this file or save ID.");
        RequireNewGeometry(baseline.Length, plan.Length, plan.ChangedOrdinals.Count);
        await CheckDraftAndAdmissionBudgetAsync(file, plan.ReservedCiphertextBytes, V8DeltaSavePreparation.ChunkCount(plan.Length), ct);
        DraftDb.Add(new V8DeltaDraftRecord
        {
            DeploymentId = file.DeploymentId, VolumeId = file.VolumeId, FileId = file.FileId, SaveId = plan.SaveId,
            FormatVersion = 1, KeyEpoch = file.KeyEpoch, OwnerId = Owner, OwnerFingerprint = DraftPin.Fingerprint.ToUpperInvariant(),
            ExpectedGeneration = plan.Target.ContentGeneration - 1, BaselineSaveId = plan.BaselineSaveId,
            PlaintextLength = plan.Length, ChunkBytes = plan.ChunkBytes,
            ReservedCiphertextBytes = plan.ReservedCiphertextBytes, PlanSha256 = digest
        });
        foreach (int ordinal in plan.ChangedOrdinals)
            DraftDb.Add(new V8DeltaDraftChunkRecord
            {
                DeploymentId = file.DeploymentId, VolumeId = file.VolumeId, FileId = file.FileId, SaveId = plan.SaveId,
                Ordinal = ordinal, Revision = V8DeltaSavePreparation.RevisionForChange(plan.Target.ContentGeneration,
                    ordinal < baseline.Objects.Length),
                CiphertextLength = V8DeltaSavePreparation.BodyLength(plan.Length, ordinal)
            });
        await DraftDb.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);
        DraftDb.ChangeTracker.Clear();
    }

    // Bind the exact declaration in a short authority transaction, then immutable
    // create and verified readback outside the transaction. Only identical
    // ciphertext may retry following an uncertain response.
    internal async Task StageDraftChunkAsync(V8PinnedReadScope target, Guid saveId, V8DeltaChunk declaration,
        Stream source, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        if (!DraftImmutableCreate) throw new NotSupportedException("Immutable staging is required.");
        if (target is not { File: { } file } || target.ContentGeneration is < 3 or > V8DeltaSavePreparation.MaxGeneration
            || file.DeploymentId == Guid.Empty || file.VolumeId == Guid.Empty || file.FileId == Guid.Empty || file.KeyEpoch < 1
            || saveId == Guid.Empty || declaration is not { Changed: true, CiphertextSha256.Length: 64 }
            || !declaration.CiphertextSha256.All(c => c is >= '0' and <= '9' or >= 'A' and <= 'F'))
            throw new InvalidDataException("Invalid differential draft declaration.");
        var hash = Convert.FromHexString(declaration.CiphertextSha256);
        Baseline baseline;
        V8DeltaObject item;
        RequireStandalone();
        await using (var tx = await DraftDb.Database.BeginTransactionAsync(ct))
        {
            _ = await LockAsync(file, ct);
            await RequireDraftOwnerAsync(file, ct);
            var draft = await Drafts(file).AsNoTracking().SingleOrDefaultAsync(ct)
                ?? throw new InvalidDataException("The differential draft was not reserved.");
            baseline = await RequireCurrentBaselineAsync(target, draft.BaselineSaveId, null, ct);
            var (_, rows) = await ValidateDraftAsync(draft, baseline, target, saveId, ct);
            var declared = rows.SingleOrDefault(r => r.Ordinal == declaration.Ordinal)
                ?? throw new InvalidDataException("The ordinal is not a reserved changed draft chunk.");
            if (declared.Revision != declaration.Revision || declared.CiphertextLength != declaration.CiphertextLength)
                throw new InvalidDataException("The declaration changed reserved ordinal geometry.");
            if (declared.CiphertextSha256 is null)
            {
                if (await DraftChunks(file, saveId).Where(r => r.Ordinal == declaration.Ordinal && r.CiphertextSha256 == null)
                    .ExecuteUpdateAsync(u => u.SetProperty(r => r.CiphertextSha256, hash), ct) != 1)
                    throw new InvalidDataException("The exact draft declaration was not applied.");
            }
            else if (!CryptographicOperations.FixedTimeEquals(declared.CiphertextSha256, hash))
                throw new InvalidDataException("A draft ordinal was already bound to different ciphertext.");
            item = new(declaration.Ordinal, declaration.Revision, declaration.CiphertextLength, declaration.CiphertextSha256,
                ChangedKey(file, saveId, declaration.Ordinal), 2, saveId);
            await tx.CommitAsync(ct);
        }
        byte[] body = new byte[item.Length], extra = new byte[1];
        try
        {
            await source.ReadExactlyAsync(body.AsMemory(), ct);
            if (await source.ReadAsync(extra.AsMemory(), ct) != 0 || !MatchesHash(body, item.Sha256))
                throw new InvalidDataException("The draft body does not match the bound declaration.");
            await StageVerifiedBodyAsync(baseline, item, body, ct);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(body);
            CryptographicOperations.ZeroMemory(extra);
        }
    }

    internal async Task<V8PinnedReadScope> FinalizeDraftAsync(V8DeltaIntent supplied, CancellationToken ct = default)
    {
        if (!DraftImmutableCreate) throw new NotSupportedException("Immutable staging is required.");
        var intent = Snapshot(supplied);
        var digest = Digest(intent);
        var admitted = await ReserveAsync(intent, digest, ct, requireDraftOrExisting: true);
        if (!admitted.Committed) await VerifyAllAndPublishAsync(intent, digest, admitted, ct);
        return intent.Target;
    }

    internal async Task<V8PinnedReadScope> FinalizeCompactDraftAsync(V8DeltaDraftFinalHeader header,
        CancellationToken ct = default)
    {
        if (!DraftImmutableCreate) throw new NotSupportedException("Immutable staging is required.");
        RequireStandalone();
        if (header?.Target is not { File: { } file } || header.Target.ContentGeneration is < 3 or > V8DeltaSavePreparation.MaxGeneration
            || file.DeploymentId == Guid.Empty || file.VolumeId == Guid.Empty || file.FileId == Guid.Empty || file.KeyEpoch < 1
            || header.SaveId == Guid.Empty || header.BaselineSaveId == Guid.Empty || header.SaveId == header.BaselineSaveId
            || header.Length is < 0 or > V8DeltaSavePreparation.MaxSupportedLength
            || header.IntentSha256 is not null and not { Length: 32 } || header.ChunkBytes != V8DeltaSavePreparation.ChunkBytes
            || !V8FileDekRecords.MatchesForStorage(header.Dek, file)
            || header.EncryptedMetadata is not { Length: >= 1 and <= V8ConferredFileVerification.MaxEncryptedMetadataBytes }
            || header.OwnerProof is not { Signature.Length: 3309, EncryptedMetadataSha256.Length: 32 }
            || header.OwnerProof.Scope != header.Target || header.OwnerProof.OwnerId != Owner)
            throw new InvalidDataException("Invalid compact differential final statement.");

        // Freeze caller-owned arrays before crossing an await. The eventual
        // authority transaction still independently validates the exact intent.
        header = header with
        {
            IntentSha256 = header.IntentSha256?.ToArray(),
            Dek = header.Dek with { EncodedEnvelope = header.Dek.EncodedEnvelope.ToArray() },
            EncryptedMetadata = header.EncryptedMetadata.ToArray(),
            OwnerProof = header.OwnerProof with { Signature = header.OwnerProof.Signature.ToArray(),
                EncryptedMetadataSha256 = header.OwnerProof.EncryptedMetadataSha256.ToArray() }
        };
        var intent = await InReadSnapshotAsync(DraftDb, async () =>
        {
            await RequireDraftOwnerAsync(file, ct);
            // Conversion may already have happened before the response was lost.
            // Reconstruct the original admitted intent and accept only the exact
            // same compact statement; never choose a newer predecessor.
            if (await LoadBoundIntentAsync(header.Target, header.SaveId, ct) is { } admitted)
            {
                if (!MatchesCompactHeader(header, admitted)
                    || header.IntentSha256 is null && await RetainedPredecessorRequiresDigestAsync(admitted, ct))
                    throw new InvalidDataException("The compact differential operation already has a different statement.");
                return admitted;
            }
            var draft = await Drafts(file).AsNoTracking().SingleOrDefaultAsync(ct)
                ?? throw new InvalidDataException("The differential draft was not reserved.");
            var baseline = await RequireCurrentBaselineAsync(header.Target, header.BaselineSaveId, header.Dek, ct);
            var (plan, declarations) = await ValidateDraftAsync(draft, baseline, header.Target, header.SaveId, ct);
            if ((baseline.Length > V8DeltaSavePreparation.MaxLength || header.Length > V8DeltaSavePreparation.MaxLength)
                && header.IntentSha256 is null)
                throw new InvalidDataException("Extended differential geometry requires an exact intent digest.");
            if (plan.Length != header.Length || plan.ChunkBytes != header.ChunkBytes
                || declarations.Any(d => d.CiphertextSha256 is not { Length: 32 }))
                throw new InvalidDataException("The compact differential draft is incomplete or changed geometry.");
            var changed = declarations.ToDictionary(r => r.Ordinal);
            var chunks = new V8DeltaChunk[V8DeltaSavePreparation.ChunkCount(header.Length)];
            for (int i = 0; i < chunks.Length; i++)
            {
                if (changed.TryGetValue(i, out var row))
                    chunks[i] = new(i, row.Revision, row.CiphertextLength, Convert.ToHexString(row.CiphertextSha256!), true);
                else
                {
                    var prior = baseline.Objects[i];
                    chunks[i] = new(i, prior.Revision, prior.Length, prior.Sha256, false);
                }
            }

            // Same v1 signed admission digest and origin binding as the full
            // intent protocol, with no client-supplied unchanged references.
            var exact = Snapshot(new(header.Target, header.SaveId, header.BaselineSaveId, header.Length,
                header.ChunkBytes, header.Dek, header.EncryptedMetadata, header.OwnerProof, chunks));
            if (header.IntentSha256 is not null && !CryptographicOperations.FixedTimeEquals(header.IntentSha256, Digest(exact)))
                throw new InvalidDataException("The reconstructed differential intent digest does not match.");
            return exact;
        }, ct);

        // No write or object I/O in the preceding read snapshot. Reserve again
        // under the existing catalog fence: exact declaration/receipt, generation,
        // owner proof and refs are all checked anew before conversion/publication.
        return await FinalizeDraftAsync(intent, ct);
    }

    private async Task<bool> RetainedPredecessorRequiresDigestAsync(V8DeltaIntent admitted, CancellationToken ct)
    {
        var file = admitted.Target.File;
        long? length = admitted.Target.ContentGeneration == 3
            ? await DraftDb.Set<V8SequentialAdmissionRecord>().AsNoTracking().Where(r => r.DeploymentId == file.DeploymentId
                && r.VolumeId == file.VolumeId && r.FileId == file.FileId && r.SaveId == admitted.BaselineSaveId)
                .Select(r => (long?)r.ExpectedPlaintextLength).SingleOrDefaultAsync(ct)
            : await Admissions(file).AsNoTracking().Where(r => r.SaveId == admitted.BaselineSaveId)
                .Select(r => (long?)r.PlaintextLength).SingleOrDefaultAsync(ct);
        return length is null || length > V8DeltaSavePreparation.MaxLength;
    }

    private static bool MatchesCompactHeader(V8DeltaDraftFinalHeader header, V8DeltaIntent admitted)
        => header.Target == admitted.Target && header.SaveId == admitted.SaveId && header.BaselineSaveId == admitted.BaselineSaveId
            && header.Length == admitted.Length && header.ChunkBytes == admitted.ChunkBytes
            && (header.IntentSha256 is null ? admitted.Length <= V8DeltaSavePreparation.MaxLength
                : CryptographicOperations.FixedTimeEquals(header.IntentSha256, Digest(admitted)))
            && header.Dek.Format == admitted.Dek.Format
            && CryptographicOperations.FixedTimeEquals(header.Dek.EncodedEnvelope, admitted.Dek.EncodedEnvelope)
            && CryptographicOperations.FixedTimeEquals(header.EncryptedMetadata, admitted.EncryptedMetadata)
            && header.OwnerProof.Scope == admitted.OwnerProof.Scope && header.OwnerProof.OwnerId == admitted.OwnerProof.OwnerId
            && CryptographicOperations.FixedTimeEquals(header.OwnerProof.EncryptedMetadataSha256, admitted.OwnerProof.EncryptedMetadataSha256)
            && CryptographicOperations.FixedTimeEquals(header.OwnerProof.Signature, admitted.OwnerProof.Signature);

    private async Task RequireDraftOwnerAsync(V8FileDekContext file, CancellationToken ct)
    {
        var card = await V8SequentialNamedLineage.ReadOwnerCardAsync(DraftDb, file.DeploymentId, Owner, ct);
        if (card is null || !V8ContactIdentity.TryConfirmPin(card, file.DeploymentId, Owner, DraftPin.Fingerprint, out _))
            throw new InvalidDataException("The differential draft owner pin does not match.");
    }

    private async Task<(V8DeltaDraftPlan Plan, V8DeltaDraftChunkRecord[] Rows)> ValidateDraftAsync(
        V8DeltaDraftRecord row, Baseline baseline, V8PinnedReadScope target, Guid saveId, CancellationToken ct)
    {
        var file = target.File;
        if (row.FormatVersion != 1 || row.DeploymentId != file.DeploymentId || row.VolumeId != file.VolumeId
            || row.FileId != file.FileId || row.KeyEpoch != file.KeyEpoch || row.OwnerId != Owner
            || !string.Equals(row.OwnerFingerprint, DraftPin.Fingerprint, StringComparison.OrdinalIgnoreCase)
            || row.ExpectedGeneration != target.ContentGeneration - 1 || row.SaveId != saveId
            || row.BaselineSaveId != baseline.SaveId || baseline.Generation != row.ExpectedGeneration)
            throw new InvalidDataException("The differential draft is not bound to this predecessor and owner.");
        var rows = await DraftChunks(file, saveId).AsNoTracking().OrderBy(r => r.Ordinal).Take(V8DeltaSavePreparation.MaxSupportedChangedChunks + 1).ToArrayAsync(ct);
        var plan = V8DeltaSavePreparation.CreateDraftPlan(target, row.BaselineSaveId, saveId, baseline.Length,
            row.PlaintextLength, rows.Select(r => r.Ordinal).ToArray(), V8DeltaSavePreparation.MaxSupportedLength, V8DeltaSavePreparation.MaxSupportedChangedChunks);
        if (row.ChunkBytes != plan.ChunkBytes || row.ReservedCiphertextBytes != plan.ReservedCiphertextBytes
            || row.PlanSha256 is not { Length: 32 }
            || !CryptographicOperations.FixedTimeEquals(row.PlanSha256, DraftDigest(plan))
            || rows.Any(r => r.Revision != V8DeltaSavePreparation.RevisionForChange(target.ContentGeneration,
                r.Ordinal < baseline.Objects.Length)
                || r.CiphertextLength != V8DeltaSavePreparation.BodyLength(plan.Length, r.Ordinal)
                || r.CiphertextSha256 is not null and not { Length: 32 }))
            throw new InvalidDataException("The durable differential draft geometry changed.");
        return (plan, rows);
    }

    // Conversion inserts the existing exact signed admission in the same
    // transaction, retaining the charge and all immutable storage objects.
    private async Task ConvertExactDraftAsync(V8DeltaIntent intent, Baseline baseline,
        V8DeltaDraftRecord draft, CancellationToken ct)
    {
        var (plan, rows) = await ValidateDraftAsync(draft, baseline, intent.Target, intent.SaveId, ct);
        var changed = intent.Chunks.Where(c => c.Changed).ToArray();
        if (plan.Length != intent.Length || plan.ChunkBytes != intent.ChunkBytes
            || changed.Length != rows.Length || rows.Where((r, i) => r.Ordinal != changed[i].Ordinal
                || r.Revision != changed[i].Revision || r.CiphertextLength != changed[i].CiphertextLength
                || r.CiphertextSha256 is not { Length: 32 }
                || Convert.ToHexString(r.CiphertextSha256) != changed[i].CiphertextSha256).Any())
            throw new InvalidDataException("The final signed differential does not match every durable declaration.");
        DraftDb.RemoveRange(rows);
        DraftDb.Remove(draft);
    }

    private void RequireNewGeometry(long baselineLength, long targetLength, int changedCount)
    {
        if (baselineLength > Policy.MaxPlainLength || targetLength > Policy.MaxPlainLength)
            throw new InvalidDataException("The trusted differential logical capacity is exceeded.");
        if (changedCount > Policy.MaxChangedChunks)
            throw new InvalidDataException("The trusted differential changed-ordinal capacity is exceeded.");
    }

    private async Task CheckDraftAndAdmissionBudgetAsync(V8FileDekContext file, long bytes, int manifestRows, CancellationToken ct)
    {
        var admissions = DraftDb.Set<V8DeltaAdmissionRecord>().Where(r => r.DeploymentId == file.DeploymentId
            && r.VolumeId == file.VolumeId);
        var drafts = DraftDb.Set<V8DeltaDraftRecord>().Where(r => r.DeploymentId == file.DeploymentId && r.VolumeId == file.VolumeId);
        long count = (long)await admissions.CountAsync(ct) + await drafts.CountAsync(ct);
        long used = checked(await admissions.SumAsync(r => r.ReservedCiphertextBytes, ct)
            + await drafts.SumAsync(r => r.ReservedCiphertextBytes, ct));
        if (count >= Policy.RetainedAdmissions || used > Policy.RetainedChangedBytes - bytes)
            throw new InvalidDataException("The retained private differential byte budget is exhausted.");
        var lengths = await admissions.Select(r => r.PlaintextLength).ToArrayAsync(ct);
        var pending = await drafts.Select(r => r.PlaintextLength).ToArrayAsync(ct);
        if (!V8DeltaSavePreparation.ValidRetainedGeometry(lengths.Concat(pending), Policy.RetainedManifestRows - manifestRows)
            || manifestRows > Policy.RetainedManifestRows)
            throw new InvalidDataException("The retained private differential manifest row budget is exhausted.");
    }

    private IQueryable<V8DeltaDraftRecord> Drafts(V8FileDekContext file)
        => DraftDb.Set<V8DeltaDraftRecord>().Where(r => r.DeploymentId == file.DeploymentId
            && r.VolumeId == file.VolumeId && r.FileId == file.FileId && r.AbandonedCatalogRevision == null);

    internal static IQueryable<V8DeltaDraftRecord> RetainedDrafts(AppDbContext db, V8FileDekContext file)
        => db.Set<V8DeltaDraftRecord>().Where(r => r.DeploymentId == file.DeploymentId
            && r.VolumeId == file.VolumeId && r.FileId == file.FileId);

    private IQueryable<V8DeltaDraftChunkRecord> DraftChunks(V8FileDekContext file, Guid saveId)
        => DraftDb.Set<V8DeltaDraftChunkRecord>().Where(r => r.DeploymentId == file.DeploymentId
            && r.VolumeId == file.VolumeId && r.FileId == file.FileId && r.SaveId == saveId);

    internal static byte[] DraftDigest(V8DeltaDraftPlan plan) => SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(plan));
}
