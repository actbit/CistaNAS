using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text.Json;
using Amazon.S3;
using CistaNAS.Shared.Crypto;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;
using Microsoft.Data.Sqlite;
using System.Data;

namespace CistaNAS.Web.Services.V8;

internal static class V8DeltaMarker
{
    private const int Size = 5 + 16 + 8 + 32;
    internal static byte[] Encode(Guid save, long generation, byte[] digest)
    {
        var bytes = new byte[Size];
        "C8D\x01\x00"u8.CopyTo(bytes);
        save.TryWriteBytes(bytes.AsSpan(5, 16), true, out _);
        BinaryPrimitives.WriteInt64BigEndian(bytes.AsSpan(21, 8), generation);
        digest.CopyTo(bytes, 29);
        return bytes;
    }

    internal static bool TryRead(byte[]? bytes, out Guid save, out long generation, out byte[] digest)
    {
        save = Guid.Empty; generation = 0; digest = [];
        if (bytes is not { Length: Size } || !bytes.AsSpan().StartsWith("C8D\x01\x00"u8)) return false;
        save = new Guid(bytes.AsSpan(5, 16), true);
        generation = BinaryPrimitives.ReadInt64BigEndian(bytes.AsSpan(21, 8));
        digest = bytes.AsSpan(29, 32).ToArray();
        return save != Guid.Empty && generation == 3;
    }
}

// Private server result; the storage address is derived exclusively from durable
// authenticated scope and origin rows and is not accepted from a client.
internal sealed record V8DeltaObject(int Ordinal, int Revision, int Length, string Sha256, string Key);
internal sealed record V8DeltaCommitted(V8DeltaIntent Intent, IReadOnlyList<V8DeltaObject> Objects);

/// <summary>Scoped first named G2 -> G3 differential publisher. Actual immutable
/// storage and DB CAS, exact stable operation receipt, separately verified old
/// anchor, no ordinary runtime registration or reclamation.</summary>
internal sealed class V8DeltaCommittedStore(AppDbContext db, IStorageProvider storage, V8SlotSignerPin pin)
{
    private const int MaxAdmissionsPerVolume = 2;
    private const long MaxRetainedChangedBytes = 2 * V8DeltaSavePreparation.MaxChangedCiphertextBytes;
    private string Owner => pin.UserId;

    internal async Task<V8PinnedReadScope> StageAndPublishAsync(V8DeltaPreparedSave supplied, CancellationToken ct = default)
    {
        if (!storage.SupportsImmutableCreate) throw new NotSupportedException("Immutable staging is required.");
        var intent = Snapshot(supplied.Intent);
        var changed = intent.Chunks.Where(c => c.Changed).ToArray();
        if (supplied.ChangedCiphertext.Count != changed.Length
            || changed.Any(c => !supplied.ChangedCiphertext.TryGetValue(c.Ordinal, out var body)
                || body.Length != c.CiphertextLength || !MatchesHash(body, c.CiphertextSha256)))
            throw new InvalidDataException("The exact changed ciphertext set is required.");
        var digest = Digest(intent);
        var admitted = await ReserveAsync(intent, digest, ct);
        if (admitted.Committed) return intent.Target;

        // Legacy bounded in-process caller stays compatible. The same immutable
        // staging and publication primitives also support individual chunk requests.
        foreach (var plan in changed)
        {
            ct.ThrowIfCancellationRequested();
            byte[] body = supplied.ChangedCiphertext[plan.Ordinal].ToArray();
            try { await StageVerifiedBodyAsync(admitted, plan.Ordinal, body, ct); }
            finally { CryptographicOperations.ZeroMemory(body); }
        }

        await VerifyAllAndPublishAsync(intent, digest, admitted, ct);
        return intent.Target;
    }

    /// <summary>Durably binds the signed intent before any external object I/O.
    /// A process restart needs only the same intent and operation ID.</summary>
    internal async Task BeginAsync(V8DeltaIntent supplied, CancellationToken ct = default)
    {
        if (!storage.SupportsImmutableCreate) throw new NotSupportedException("Immutable staging is required.");
        var intent = Snapshot(supplied);
        _ = await ReserveAsync(intent, Digest(intent), ct);
    }

    /// <summary>Accepts precisely one reserved changed ciphertext body. The
    /// caller owns the stream; the store holds at most one bounded chunk plus
    /// bounded verification readback, never the complete upload.</summary>
    internal async Task StageChunkAsync(V8DeltaIntent supplied, int ordinal, Stream source,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        if (!storage.SupportsImmutableCreate) throw new NotSupportedException("Immutable staging is required.");
        var intent = Snapshot(supplied);
        if (ordinal < 0 || ordinal >= intent.Chunks.Count || !intent.Chunks[ordinal].Changed)
            throw new InvalidDataException("The ordinal is not a reserved changed chunk.");
        // Reserve also validates the current authority and exact intent before
        // reading a potentially slow source. No SQL transaction spans this read.
        var admitted = await ReserveAsync(intent, Digest(intent), ct);
        var plan = intent.Chunks[ordinal];
        byte[] body = new byte[plan.CiphertextLength];
        byte[] extra = new byte[1];
        try
        {
            await source.ReadExactlyAsync(body.AsMemory(), ct);
            if (await source.ReadAsync(extra.AsMemory(), ct) != 0 || !MatchesHash(body, plan.CiphertextSha256))
                throw new InvalidDataException("The streamed body does not match the reserved length and hash.");
            if (!admitted.Committed) await StageVerifiedBodyAsync(admitted, ordinal, body, ct);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(body);
            CryptographicOperations.ZeroMemory(extra);
        }
    }

    /// <summary>Verify every exact immutable object, including reused chunks,
    /// before short publication. A missing chunk never publishes a descriptor.</summary>
    internal async Task<V8PinnedReadScope> FinalizeAsync(V8DeltaIntent supplied, CancellationToken ct = default)
    {
        if (!storage.SupportsImmutableCreate) throw new NotSupportedException("Immutable staging is required.");
        var intent = Snapshot(supplied);
        var digest = Digest(intent);
        var admitted = await ReserveAsync(intent, digest, ct);
        if (!admitted.Committed) await VerifyAllAndPublishAsync(intent, digest, admitted, ct);
        return intent.Target;
    }

    private async Task StageVerifiedBodyAsync(Reserved admitted, int ordinal, byte[] body, CancellationToken ct)
    {
        var row = admitted.Objects[ordinal];
        if (body.Length != row.Length || !MatchesHash(body, row.Sha256))
            throw new InvalidDataException("Changed ciphertext did not match its reserved bytes.");
        if (ordinal == 0) await VerifyPreservedSaltAsync(admitted, body, ct);
        using var source = new MemoryStream(body, writable: false);
        try { _ = await storage.TryCreateImmutableAsync(row.Key, source, ct); }
        catch (Exception ex) when (!ct.IsCancellationRequested && ex is IOException or HttpRequestException or AmazonS3Exception)
        {
            // Exact immutable readback is the only acknowledgement after an
            // uncertain provider write.
        }
        byte[] readback = await ReadVerifiedAsync(row, ct);
        CryptographicOperations.ZeroMemory(readback);
    }

    private async Task VerifyPreservedSaltAsync(Reserved admitted, byte[] body, CancellationToken ct)
    {
        var before = admitted.Baseline.Objects[0];
        byte[] oldFirst = await ReadVerifiedAsync(
            new(0, 0, before.CiphertextLength, before.CiphertextSha256,
                V8SequentialStagingService.ObjectKey(admitted.Baseline.Reservation, 0)), ct);
        try
        {
            if (!CryptographicOperations.FixedTimeEquals(oldFirst.AsSpan(0, E2eeCrypto.SaltSize),
                    body.AsSpan(0, E2eeCrypto.SaltSize)))
                throw new InvalidDataException("A differential replacement must preserve the baseline file salt.");
        }
        finally { CryptographicOperations.ZeroMemory(oldFirst); }
    }

    private async Task VerifyAllAndPublishAsync(V8DeltaIntent intent, byte[] digest, Reserved admitted, CancellationToken ct)
    {
        foreach (var row in admitted.Objects)
        {
            ct.ThrowIfCancellationRequested();
            byte[] verified = await ReadVerifiedAsync(row, ct);
            try
            {
                if (row.Ordinal == 0 && intent.Chunks[0].Changed)
                    await VerifyPreservedSaltAsync(admitted, verified, ct);
            }
            finally { CryptographicOperations.ZeroMemory(verified); }
        }
        await PublishAsync(intent, digest, ct);
    }

    private sealed record Reserved(bool Committed, V8SequentialCommitIntent Baseline, V8DeltaObject[] Objects);

    private async Task<Reserved> ReserveAsync(V8DeltaIntent intent, byte[] digest, CancellationToken ct)
    {
        RequireStandalone();
        var file = intent.Target.File;
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        _ = await LockAsync(file, ct);
        var existing = await Admissions(file).AsNoTracking().SingleOrDefaultAsync(r => r.SaveId == intent.SaveId, ct);
        if (existing is not null && !Matches(existing, intent, digest, Owner))
            throw new InvalidDataException("A differential save ID already has a different intent.");
        if (existing is { Committed: true })
        {
            var current = await ReadCanonicalAsync(file, 3, ct);
            var validated = await ValidateCommittedAsync(db, current, intent.Target, pin, ct);
            if (validated is null || validated.Intent.SaveId != intent.SaveId
                || !CryptographicOperations.FixedTimeEquals(Digest(validated.Intent), digest))
                throw new InvalidDataException("A committed differential receipt did not match its exact intent.");
            // Replay is metadata-only. The baseline is not consulted by the
            // caller in this branch.
            await tx.CommitAsync(ct);
            return new(true, null!, []);
        }
        var baseline = await RequireCurrentBaselineAsync(intent, ct);
        var references = BindObjects(intent, baseline);
        var card = await V8SequentialNamedLineage.ReadOwnerCardAsync(db, file.DeploymentId, Owner, ct);
        if (card is null || V8ConferredFileVerification.VerifyMetadata(intent.Target, pin, card,
                intent.OwnerProof, intent.EncryptedMetadata) is null)
            throw new InvalidDataException("The differential target lacks its independently pinned owner proof.");

        if (existing is null)
        {
            if (await Admissions(file).AnyAsync(ct))
                throw new InvalidDataException("The private target already has another retained differential reservation.");
            var all = db.Set<V8DeltaAdmissionRecord>().Where(r => r.DeploymentId == file.DeploymentId
                && r.VolumeId == file.VolumeId);
            long changedBytes = intent.Chunks.Where(c => c.Changed).Sum(c => (long)c.CiphertextLength);
            if (await all.CountAsync(ct) >= MaxAdmissionsPerVolume
                || await all.SumAsync(r => r.ReservedCiphertextBytes, ct) > MaxRetainedChangedBytes - changedBytes)
                throw new InvalidDataException("The retained private differential byte budget is exhausted.");
            // The original admission and its bytes remain retained. This is an
            // additional bounded budget, not a credit or reclamation mechanism.
            db.Add(new V8DeltaAdmissionRecord
            {
                DeploymentId = file.DeploymentId, VolumeId = file.VolumeId, FileId = file.FileId,
                SaveId = intent.SaveId, OwnerId = Owner, FormatVersion = 1, KeyEpoch = file.KeyEpoch,
                ExpectedGeneration = 2, PlaintextLength = intent.Length, ChunkBytes = intent.ChunkBytes,
                ReservedCiphertextBytes = changedBytes, BaselineSaveId = intent.BaselineSaveId,
                BaselineEncryptedMetadata = baseline.EncryptedMetadata.ToArray(),
                BaselineOwnerProofSignature = baseline.OwnerProof.Signature.ToArray(),
                DekFormat = intent.Dek.Format, EncodedDek = intent.Dek.EncodedEnvelope.ToArray(),
                EncryptedMetadata = intent.EncryptedMetadata.ToArray(),
                OwnerProofSignature = intent.OwnerProof.Signature.ToArray(), IntentSha256 = digest.ToArray(),
                Committed = false
            });
            foreach (var reference in references)
                db.Add(new V8DeltaChunkRecord
                {
                    DeploymentId = file.DeploymentId, VolumeId = file.VolumeId, FileId = file.FileId,
                    SaveId = intent.SaveId, Ordinal = reference.Ordinal, Revision = reference.Revision,
                    OriginKind = intent.Chunks[reference.Ordinal].Changed ? 2 : 1,
                    OriginSaveId = intent.Chunks[reference.Ordinal].Changed ? intent.SaveId : intent.BaselineSaveId,
                    CiphertextLength = reference.Length, CiphertextSha256 = Convert.FromHexString(reference.Sha256)
                });
            await db.SaveChangesAsync(ct);
            db.ChangeTracker.Clear();
        }
        else await CheckRowsAsync(db, intent, baseline, existing, ct);
        await tx.CommitAsync(ct);
        return new(false, baseline, references);
    }

    private async Task PublishAsync(V8DeltaIntent intent, byte[] digest, CancellationToken ct)
    {
        RequireStandalone();
        var file = intent.Target.File;
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        var descriptors = await LockAsync(file, ct);
        var admission = await Admissions(file).AsNoTracking().SingleOrDefaultAsync(r => r.SaveId == intent.SaveId, ct);
        if (admission is null || !Matches(admission, intent, digest, Owner))
            throw new InvalidDataException("The exact reserved differential intent was lost.");
        if (admission.Committed)
        {
            var row = await ReadCanonicalAsync(file, 3, ct);
            if (await ValidateCommittedAsync(db, row, intent.Target, pin, ct) is not { } same
                || same.Intent.SaveId != intent.SaveId || !CryptographicOperations.FixedTimeEquals(Digest(same.Intent), digest))
                throw new InvalidDataException("The committed differential result changed.");
            await tx.CommitAsync(ct);
            return;
        }
        var baseline = await RequireCurrentBaselineAsync(intent, ct);
        await CheckRowsAsync(db, intent, baseline, admission, ct);
        var card = await V8SequentialNamedLineage.ReadOwnerCardAsync(db, file.DeploymentId, Owner, ct);
        if (card is null || V8ConferredFileVerification.VerifyMetadata(intent.Target, pin, card,
                intent.OwnerProof, intent.EncryptedMetadata) is null)
            throw new InvalidDataException("The differential target owner proof no longer matches.");
        var previous = await ReadCanonicalAsync(file, 2, ct);
        if (!V8InitialNameLineage.TryRead(previous, out var initial) || initial is null)
            throw new InvalidDataException("The exact initial name anchor is missing.");
        byte[] receiptDigest = BindReceipt(digest, initial);
        byte[] marker = V8DeltaMarker.Encode(intent.SaveId, 3, receiptDigest);
        // One short transaction publishes the canonical pointer and receipt.
        // The exact immutable origin rows and baseline metadata already exist.
        if (await db.Set<V8FileDescriptorRecord>().Where(r =>
                r.DeploymentId == file.DeploymentId && r.VolumeId == file.VolumeId && r.FileId == file.FileId
                && r.KeyEpoch == file.KeyEpoch && r.Generation == 2 && r.InitialNameSaveId == initial.SaveId)
            .ExecuteUpdateAsync(u => u.SetProperty(r => r.Generation, 3)
                .SetProperty(r => r.EncryptedMetadata, intent.EncryptedMetadata)
                .SetProperty(r => r.OwnerProofSignature, intent.OwnerProof.Signature)
                .SetProperty(r => r.ObjectManifest, marker), ct) != 1
            || await Admissions(file).Where(r => r.SaveId == intent.SaveId && !r.Committed)
                .ExecuteUpdateAsync(u => u.SetProperty(r => r.Committed, true), ct) != 1
            || await descriptors.OwnedCatalog(file.DeploymentId, file.VolumeId, Owner)
                .Where(r => r.KeyEpoch == file.KeyEpoch && r.CatalogRevision < long.MaxValue)
                .ExecuteUpdateAsync(u => u.SetProperty(r => r.CatalogRevision, r => r.CatalogRevision + 1), ct) != 1)
            throw new InvalidDataException("The exact differential publication was not applied.");
        db.Add(new V8SaveOperationReceipt
        {
            DeploymentId = file.DeploymentId, VolumeId = file.VolumeId, FileId = file.FileId,
            SaveId = intent.SaveId, OwnerId = Owner, KeyEpoch = file.KeyEpoch, ExpectedGeneration = 2,
            CompletedGeneration = 3, IntentSha256 = receiptDigest
        });
        await db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);
        db.ChangeTracker.Clear();
    }

    internal Task<V8DeltaCommitted?> DescribeOwnAsync(V8PinnedReadScope expected, CancellationToken ct = default)
        => InReadSnapshotAsync<V8DeltaCommitted?>(db, async () =>
        {
            var card = await V8SequentialNamedLineage.ReadOwnerCardAsync(db, expected.File.DeploymentId, Owner, ct);
            if (card is null || !V8ContactIdentity.TryConfirmPin(card, expected.File.DeploymentId,
                    Owner, pin.Fingerprint, out _)) return null;
            return await ReadNamedOwnInSnapshotAsync(db, expected, Owner, ct);
        }, ct);

    internal static Task<V8DeltaCommitted?> DescribeNamedOwnForAccountAsync(AppDbContext db,
        V8PinnedReadScope expected, string account, CancellationToken ct)
        => InReadSnapshotAsync(db, () => ReadNamedOwnInSnapshotAsync(db, expected, account, ct), ct);

    internal static async Task<T> InReadSnapshotAsync<T>(AppDbContext db, Func<Task<T>> read, CancellationToken ct)
    {
        if (db.Database.CurrentTransaction is not null) return await read();
        if (db.ChangeTracker.HasChanges()) throw new InvalidOperationException("A clean read snapshot is required.");
        if (db.Database.IsSqlite() && db.Database.GetDbConnection() is SqliteConnection sqlite)
        {
            await db.Database.OpenConnectionAsync(ct);
            try
            {
                await using var transaction = sqlite.BeginTransaction(IsolationLevel.Serializable, deferred: true);
                await using var enlisted = await db.Database.UseTransactionAsync(transaction, ct)
                    ?? throw new InvalidOperationException("Could not enlist differential read snapshot.");
                var response = await read();
                await enlisted.CommitAsync(ct);
                return response;
            }
            finally { await db.Database.CloseConnectionAsync(); }
        }
        await using var tx = await db.Database.BeginTransactionAsync(IsolationLevel.RepeatableRead, ct);
        var result = await read();
        await tx.CommitAsync(ct);
        return result;
    }

    internal static async Task<V8DeltaCommitted?> ReadNamedOwnInSnapshotAsync(AppDbContext db,
        V8PinnedReadScope expected, string account, CancellationToken ct)
    {
        if (db.Database.CurrentTransaction is null || expected is not { ContentGeneration: 3, File: { } file }
            || string.IsNullOrWhiteSpace(account) || account.Length > 256) return null;
        var row = await db.Set<V8FileDescriptorRecord>().AsNoTracking().SingleOrDefaultAsync(f =>
            f.DeploymentId == file.DeploymentId && f.VolumeId == file.VolumeId && f.FileId == file.FileId
            && f.KeyEpoch == file.KeyEpoch && f.Generation == expected.ContentGeneration
            && db.V8VolumeAuthorities.Any(v => v.DeploymentId == file.DeploymentId && v.VolumeId == file.VolumeId
                && v.OwnerId == account && v.KeyEpoch == file.KeyEpoch && !v.IsRetired
                && v.ProtocolVersion == V8VolumeBootstrap.ProtocolVersion && v.CatalogRevision.HasValue
                && v.OwnerPasswordWrappedGroupKey != null)
            && !db.Set<V8NamespaceFileTombstoneRecord>().Any(t => t.DeploymentId == file.DeploymentId
                && t.VolumeId == file.VolumeId && t.FileId == file.FileId), ct);
        if (row is null || !V8DeltaMarker.TryRead(row.ObjectManifest, out _, out _, out _)) return null;
        var card = await V8SequentialNamedLineage.ReadOwnerCardAsync(db, file.DeploymentId, account, ct);
        return card is null ? null : await ValidateCommittedAsync(db, row, expected,
            new(account, card.Fingerprint), ct);
    }

    internal async Task<byte[]?> ReadOwnChunkAsync(V8PinnedReadScope expected, int ordinal, int revision, CancellationToken ct = default)
    {
        var current = await DescribeOwnAsync(expected, ct);
        if (current is null || ordinal < 0 || ordinal >= current.Objects.Count
            || current.Objects[ordinal].Revision != revision) return null;
        return await ReadVerifiedAsync(current.Objects[ordinal], ct);
    }

    // Called only in the already authorized current snapshot, or by the offline
    // signed paired verifier at an independently established stopped cut.
    internal static async Task<V8DeltaCommitted?> ValidateCommittedAsync(AppDbContext db,
        V8FileDescriptorRecord? row, V8PinnedReadScope expected, V8SlotSignerPin pin, CancellationToken ct)
    {
        if (row is null || expected.ContentGeneration != 3
            || row.DeploymentId != expected.File.DeploymentId || row.VolumeId != expected.File.VolumeId
            || row.FileId != expected.File.FileId || row.KeyEpoch != expected.File.KeyEpoch || row.Generation != 3
            || !V8DeltaMarker.TryRead(row.ObjectManifest, out var save, out var generation, out var receiptDigest)
            || generation != expected.ContentGeneration
            || !V8InitialNameLineage.TryRead(row, out var initial) || initial is null)
            return null;
        var file = expected.File;
        var card = await V8SequentialNamedLineage.ReadOwnerCardAsync(db, file.DeploymentId, pin.UserId, ct);
        if (card is null || !V8ContactIdentity.TryConfirmPin(card, file.DeploymentId, pin.UserId, pin.Fingerprint, out _)
            || await V8SequentialNamedLineage.VerifyInitialAsync(db, file, initial, card, ct) is null
            || !await V8SequentialNamedLineage.VerifyRetainedThroughAsync(db, file, initial, pin.UserId, 2, ct))
            return null;
        var admission = await db.Set<V8DeltaAdmissionRecord>().AsNoTracking().SingleOrDefaultAsync(r =>
            r.DeploymentId == file.DeploymentId && r.VolumeId == file.VolumeId && r.FileId == file.FileId && r.SaveId == save, ct);
        if (admission is not { Committed: true, FormatVersion: 1, ExpectedGeneration: 2, IntentSha256.Length: 32 }
            || admission.KeyEpoch != file.KeyEpoch || admission.OwnerId != pin.UserId
            || row.DekFormat != admission.DekFormat || !row.EncodedDek.AsSpan().SequenceEqual(admission.EncodedDek)
            || !row.EncryptedMetadata.AsSpan().SequenceEqual(admission.EncryptedMetadata)
            || row.OwnerProofSignature is null || !row.OwnerProofSignature.AsSpan().SequenceEqual(admission.OwnerProofSignature))
            return null;
        var deltaRows = await db.Set<V8DeltaChunkRecord>().AsNoTracking().Where(r => r.DeploymentId == file.DeploymentId
            && r.VolumeId == file.VolumeId && r.FileId == file.FileId && r.SaveId == save)
            .OrderBy(r => r.Ordinal).Take(V8DeltaSavePreparation.MaxChunks + 1).ToArrayAsync(ct);
        try
        {
            var dek = new V8FileDekRecord(row.DekFormat, file.DeploymentId, file.VolumeId, file.FileId, file.KeyEpoch, row.EncodedDek);
            var exact = Snapshot(new(expected, save, admission.BaselineSaveId, admission.PlaintextLength, admission.ChunkBytes,
                dek, row.EncryptedMetadata, new(expected, pin.UserId, SHA256.HashData(row.EncryptedMetadata), row.OwnerProofSignature),
                deltaRows.Select(r => new V8DeltaChunk(r.Ordinal, r.Revision, r.CiphertextLength,
                    Convert.ToHexString(r.CiphertextSha256), r.OriginKind == 2)).ToArray()));
            var digest = Digest(exact);
            if (!Matches(admission, exact, digest, pin.UserId)
                || !CryptographicOperations.FixedTimeEquals(receiptDigest, BindReceipt(digest, initial))
                || V8ConferredFileVerification.VerifyMetadata(expected, pin, card, exact.OwnerProof, exact.EncryptedMetadata) is null)
                return null;
            var receipt = await db.Set<V8SaveOperationReceipt>().AsNoTracking().SingleOrDefaultAsync(r =>
                r.DeploymentId == file.DeploymentId && r.VolumeId == file.VolumeId && r.FileId == file.FileId && r.SaveId == save, ct);
            if (receipt is not { ExpectedGeneration: 2, CompletedGeneration: 3, IntentSha256.Length: 32 }
                || receipt.OwnerId != pin.UserId || receipt.KeyEpoch != file.KeyEpoch
                || !CryptographicOperations.FixedTimeEquals(receipt.IntentSha256, receiptDigest))
                return null;
            // Reconstruct the independently authenticated prior G2 descriptor
            // from its retained metadata/signature, sequential admission/ordinals,
            // and its completed ready receipt. No untrusted origin coordinates.
            var baseline = await ReadRetainedBaselineAsync(db, exact, admission, pin, card, initial, ct);
            if (baseline is null) return null;
            var refs = BindObjects(exact, baseline);
            CheckRows(exact, baseline, admission, deltaRows);
            return new(exact, Array.AsReadOnly(refs));
        }
        catch (InvalidDataException) { return null; }
        catch (ArgumentException) { return null; }
    }

    private static async Task<V8SequentialCommitIntent?> ReadRetainedBaselineAsync(AppDbContext db,
        V8DeltaIntent exact, V8DeltaAdmissionRecord admission, V8SlotSignerPin pin, V8ContactIdentityCard card,
        V8InitialNameLineage initial, CancellationToken ct)
    {
        var file = exact.Target.File;
        var prior = await V8SequentialCommitBinding.FindAdmissionAsync(db, file, exact.BaselineSaveId, ct);
        if (prior is not { ExpectedGeneration: 1, ReadyCommitSha256.Length: 32 }) return null;
        var reservation = new V8SequentialReservation(new(file, 2), prior.SaveId, prior.ExpectedPlaintextLength, V8DeltaSavePreparation.ChunkBytes);
        var ordinals = await db.Set<V8SequentialOrdinalRecord>().AsNoTracking().Where(r =>
            r.DeploymentId == file.DeploymentId && r.VolumeId == file.VolumeId && r.FileId == file.FileId && r.SaveId == prior.SaveId)
            .OrderBy(r => r.Ordinal).Take(V8SequentialSavePreparation.MaxObjects + 1).ToArrayAsync(ct);
        var proof = new V8ConferredFileProof(reservation.Target, pin.UserId,
            SHA256.HashData(admission.BaselineEncryptedMetadata), admission.BaselineOwnerProofSignature);
        if (V8ConferredFileVerification.VerifyMetadata(reservation.Target, pin, card, proof, admission.BaselineEncryptedMetadata) is null)
            return null;
        var reconstructed = V8SequentialCommitBinding.Snapshot(new(reservation, exact.Dek,
            admission.BaselineEncryptedMetadata, proof,
            ordinals.Select(r => new V8SequentialObject(r.Ordinal, r.CiphertextLength,
                Convert.ToHexString(r.CiphertextSha256))).ToArray()));
        byte[] digest = V8SequentialCommitBinding.Digest(reconstructed);
        var receipt = await db.Set<V8SaveOperationReceipt>().AsNoTracking().SingleOrDefaultAsync(r =>
            r.DeploymentId == file.DeploymentId && r.VolumeId == file.VolumeId && r.FileId == file.FileId && r.SaveId == prior.SaveId, ct);
        return V8SequentialCommitBinding.Matches(prior, reservation, pin.UserId, digest)
            && V8SequentialCommitBinding.Matches(receipt, reservation, pin.UserId,
                V8SequentialNamedLineage.BindReceipt(digest, initial)) ? reconstructed : null;
    }

    private async Task<V8SequentialCommitIntent> RequireCurrentBaselineAsync(V8DeltaIntent intent, CancellationToken ct)
    {
        var file = intent.Target.File;
        var baseline = await V8SequentialCommittedReadService.ReadNamedUnderSnapshotAsync(db, new(file, 2), Owner, ct);
        if (baseline is null || baseline.Reservation.SaveId != intent.BaselineSaveId
            || baseline.Dek.Format != intent.Dek.Format
            || !CryptographicOperations.FixedTimeEquals(baseline.Dek.EncodedEnvelope, intent.Dek.EncodedEnvelope))
            throw new InvalidDataException("The differential target must use the exact current G2 file key and receipt.");
        // Do not race another format's incomplete operation on this file.
        var receipts = db.Set<V8SaveOperationReceipt>().AsNoTracking().Where(r => r.DeploymentId == file.DeploymentId
            && r.VolumeId == file.VolumeId && r.FileId == file.FileId);
        if (await receipts.AnyAsync(r => r.CompletedGeneration == null, ct)
            || await db.Set<V8UploadAdmissionRecord>().AsNoTracking().AnyAsync(a => a.DeploymentId == file.DeploymentId
                && a.VolumeId == file.VolumeId && a.FileId == file.FileId && !receipts.Any(r => r.SaveId == a.SaveId
                    && r.OwnerId == a.OwnerId && r.KeyEpoch == a.KeyEpoch && r.CompletedGeneration == a.ExpectedGeneration + 1), ct)
            || await db.Set<V8SequentialAdmissionRecord>().AsNoTracking().AnyAsync(a => a.DeploymentId == file.DeploymentId
                && a.VolumeId == file.VolumeId && a.FileId == file.FileId && a.SaveId != intent.BaselineSaveId, ct))
            throw new InvalidDataException("Another retained operation prevents the private differential replacement.");
        return baseline;
    }

    private static V8DeltaObject[] BindObjects(V8DeltaIntent exact, V8SequentialCommitIntent baseline)
    {
        if (baseline.Reservation.Target != new V8PinnedReadScope(exact.Target.File, 2)
            || baseline.Reservation.SaveId != exact.BaselineSaveId
            || baseline.Reservation.PlainChunkBytes != exact.ChunkBytes
            || baseline.Objects.Count != V8DeltaSavePreparation.ChunkCount(baseline.Reservation.Length))
            throw new InvalidDataException("The differential baseline geometry changed.");
        if (exact.Length == baseline.Reservation.Length && !exact.Chunks.Any(c => c.Changed))
            throw new InvalidDataException("An unchanged file does not create a differential generation.");
        var result = new V8DeltaObject[exact.Chunks.Count];
        foreach (var c in exact.Chunks)
        {
            bool existing = c.Ordinal < baseline.Objects.Count;
            if (c.Changed)
            {
                if (c.Revision != (existing ? 1 : 0)) throw new InvalidDataException("Invalid changed ordinal revision.");
                result[c.Ordinal] = new(c.Ordinal, c.Revision, c.CiphertextLength, c.CiphertextSha256,
                    ChangedKey(exact.Target.File, exact.SaveId, c.Ordinal));
            }
            else
            {
                if (!existing || c.Revision != 0 || baseline.Objects[c.Ordinal] is not { } old
                    || old.Ordinal != c.Ordinal || old.CiphertextLength != c.CiphertextLength
                    || old.CiphertextSha256 != c.CiphertextSha256)
                    throw new InvalidDataException("An unchanged ordinal must exactly reference the committed baseline object.");
                result[c.Ordinal] = new(c.Ordinal, 0, c.CiphertextLength, c.CiphertextSha256,
                    V8SequentialStagingService.ObjectKey(baseline.Reservation, c.Ordinal));
            }
        }
        return result;
    }

    private async Task CheckRowsAsync(AppDbContext db, V8DeltaIntent intent, V8SequentialCommitIntent baseline,
        V8DeltaAdmissionRecord anchor, CancellationToken ct)
    {
        var file = intent.Target.File;
        var rows = await db.Set<V8DeltaChunkRecord>().AsNoTracking().Where(r => r.DeploymentId == file.DeploymentId
            && r.VolumeId == file.VolumeId && r.FileId == file.FileId && r.SaveId == intent.SaveId)
            .OrderBy(r => r.Ordinal).Take(V8DeltaSavePreparation.MaxChunks + 1).ToArrayAsync(ct);
        CheckRows(intent, baseline, anchor, rows);
    }

    private static void CheckRows(V8DeltaIntent intent, V8SequentialCommitIntent baseline,
        V8DeltaAdmissionRecord anchor, V8DeltaChunkRecord[] rows)
    {
        _ = BindObjects(intent, baseline);
        if (rows.Length != intent.Chunks.Count || anchor.ReservedCiphertextBytes != intent.Chunks.Where(c => c.Changed).Sum(c => (long)c.CiphertextLength)
            || !anchor.BaselineEncryptedMetadata.AsSpan().SequenceEqual(baseline.EncryptedMetadata)
            || !anchor.BaselineOwnerProofSignature.AsSpan().SequenceEqual(baseline.OwnerProof.Signature))
            throw new InvalidDataException("The durable differential baseline or ordinal set does not match.");
        for (int i = 0; i < rows.Length; i++)
        {
            var row = rows[i];
            var c = intent.Chunks[i];
            if (row.Ordinal != i || row.Revision != c.Revision || row.CiphertextLength != c.CiphertextLength
                || row.OriginKind != (c.Changed ? 2 : 1)
                || row.OriginSaveId != (c.Changed ? intent.SaveId : intent.BaselineSaveId)
                || row.CiphertextSha256 is not { Length: 32 }
                || Convert.ToHexString(row.CiphertextSha256) != c.CiphertextSha256)
                throw new InvalidDataException("The durable differential ordinal does not match its reserved origin.");
        }
    }

    private static V8DeltaIntent Snapshot(V8DeltaIntent supplied)
    {
        if (supplied?.Target is not { ContentGeneration: 3, File: { } file }
            || file.DeploymentId == Guid.Empty || file.VolumeId == Guid.Empty || file.FileId == Guid.Empty || file.KeyEpoch < 1
            || supplied.SaveId == Guid.Empty || supplied.BaselineSaveId == Guid.Empty || supplied.SaveId == supplied.BaselineSaveId
            || supplied.Length is < 0 or > V8DeltaSavePreparation.MaxLength
            || supplied.ChunkBytes != V8DeltaSavePreparation.ChunkBytes
            || supplied.Chunks is null || supplied.Chunks.Count != V8DeltaSavePreparation.ChunkCount(supplied.Length)
            || !V8FileDekRecords.MatchesForStorage(supplied.Dek, file)
            || supplied.EncryptedMetadata is not { Length: >= 1 and <= V8ConferredFileVerification.MaxEncryptedMetadataBytes }
            || supplied.OwnerProof is not { Signature.Length: 3309, EncryptedMetadataSha256.Length: 32 }
            || supplied.OwnerProof.Scope != supplied.Target)
            throw new InvalidDataException("Invalid bounded v1 differential intent.");
        var chunks = supplied.Chunks.ToArray();
        if (chunks.Where((r, i) => r is null || r.Ordinal != i || r.Revision is < 0 or > 1
            || r.CiphertextLength != V8DeltaSavePreparation.BodyLength(supplied.Length, i)
            || r.CiphertextSha256 is not { Length: 64 } hash || !hash.All(c => c is >= '0' and <= '9' or >= 'A' and <= 'F')).Any()
            || chunks.Count(c => c.Changed) > 16
            || chunks.Where(c => c.Changed).Sum(c => (long)c.CiphertextLength) > V8DeltaSavePreparation.MaxChangedCiphertextBytes)
            throw new InvalidDataException("Invalid differential ordinal geometry or changed byte bound.");
        return supplied with { Chunks = Array.AsReadOnly(chunks),
            Dek = supplied.Dek with { EncodedEnvelope = supplied.Dek.EncodedEnvelope.ToArray() },
            EncryptedMetadata = supplied.EncryptedMetadata.ToArray(),
            OwnerProof = supplied.OwnerProof with { Signature = supplied.OwnerProof.Signature.ToArray(),
                EncryptedMetadataSha256 = supplied.OwnerProof.EncryptedMetadataSha256.ToArray() } };
    }

    private static byte[] Digest(V8DeltaIntent intent) => SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(intent));

    private static byte[] BindReceipt(byte[] digest, V8InitialNameLineage initial)
    {
        Span<byte> input = stackalloc byte[7 + 32 + 16 + 8 + 32];
        "C8NDLT1"u8.CopyTo(input);
        digest.CopyTo(input[7..39]);
        initial.SaveId.TryWriteBytes(input[39..55], true, out _);
        BinaryPrimitives.WriteInt64BigEndian(input[55..63], initial.Generation);
        initial.Sha256.CopyTo(input[63..]);
        return SHA256.HashData(input);
    }

    private static bool Matches(V8DeltaAdmissionRecord row, V8DeltaIntent intent, byte[] digest, string owner)
        => row.FormatVersion == 1 && row.ExpectedGeneration == 2 && row.KeyEpoch == intent.Target.File.KeyEpoch
            && row.OwnerId == owner && row.SaveId == intent.SaveId && row.BaselineSaveId == intent.BaselineSaveId
            && row.PlaintextLength == intent.Length && row.ChunkBytes == intent.ChunkBytes
            && row.DekFormat == intent.Dek.Format && row.EncodedDek.AsSpan().SequenceEqual(intent.Dek.EncodedEnvelope)
            && row.EncryptedMetadata.AsSpan().SequenceEqual(intent.EncryptedMetadata)
            && row.OwnerProofSignature.AsSpan().SequenceEqual(intent.OwnerProof.Signature)
            && row.IntentSha256 is { Length: 32 } && CryptographicOperations.FixedTimeEquals(row.IntentSha256, digest);

    private static string ChangedKey(V8FileDekContext scope, Guid save, int ordinal)
        => FormattableString.Invariant($"v8/delta-objects/{scope.DeploymentId:N}/{scope.VolumeId:N}/{scope.FileId:N}/{scope.KeyEpoch}/{save:N}/{ordinal}");

    private async Task<byte[]> ReadVerifiedAsync(V8DeltaObject item, CancellationToken ct)
        => await V8EncryptedObjectStaging.ReadVerifiedChunkAsync(storage, item.Key,
            new(item.Ordinal, item.Length, Convert.FromHexString(item.Sha256)), ct);

    private static bool MatchesHash(byte[] bytes, string sha)
        => CryptographicOperations.FixedTimeEquals(SHA256.HashData(bytes), Convert.FromHexString(sha));

    private IQueryable<V8DeltaAdmissionRecord> Admissions(V8FileDekContext file)
        => db.Set<V8DeltaAdmissionRecord>().Where(r => r.DeploymentId == file.DeploymentId
            && r.VolumeId == file.VolumeId && r.FileId == file.FileId);

    private Task<V8FileDescriptorRecord?> ReadCanonicalAsync(V8FileDekContext file, long generation, CancellationToken ct)
        => db.Set<V8FileDescriptorRecord>().AsNoTracking().SingleOrDefaultAsync(r => r.DeploymentId == file.DeploymentId
            && r.VolumeId == file.VolumeId && r.FileId == file.FileId && r.KeyEpoch == file.KeyEpoch && r.Generation == generation, ct);

    private async Task<V8FileDescriptorStore> LockAsync(V8FileDekContext file, CancellationToken ct)
    {
        var store = new V8FileDescriptorStore(db);
        if (string.IsNullOrWhiteSpace(Owner) || Owner.Length > 256
            || await store.LockCatalogAuthorityAsync(file.DeploymentId, file.VolumeId, file.KeyEpoch, Owner, ct)
                != V8DescriptorWriteResult.Written || await V8RootUnlinkVisibility.ExistsAsync(db, file, ct))
            throw new InvalidDataException("The differential file scope is not authorized.");
        return store;
    }

    private void RequireStandalone()
    {
        if (db.Database.CurrentTransaction is not null || db.ChangeTracker.HasChanges()
            || System.Transactions.Transaction.Current is not null)
            throw new InvalidOperationException("A standalone clean unit of work is required.");
    }
}
