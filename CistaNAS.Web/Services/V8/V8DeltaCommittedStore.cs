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
    internal static byte[] Encode(Guid save, long generation, byte[] digest, bool retainedInitial = false, bool overlayInitial = false)
    {
        var bytes = new byte[Size];
        if (overlayInitial && !retainedInitial) throw new ArgumentException("An overlay must retain its streamed initial proof.");
        (overlayInitial ? "C8D\x03\x00"u8 : retainedInitial ? "C8D\x02\x00"u8 : "C8D\x01\x00"u8).CopyTo(bytes);
        save.TryWriteBytes(bytes.AsSpan(5, 16), true, out _);
        BinaryPrimitives.WriteInt64BigEndian(bytes.AsSpan(21, 8), generation);
        digest.CopyTo(bytes, 29);
        return bytes;
    }

    internal static bool HasRetainedInitial(byte[]? bytes)
        => bytes is { Length: Size } && (bytes.AsSpan().StartsWith("C8D\x02\x00"u8) || HasOverlayInitial(bytes));

    internal static bool HasOverlayInitial(byte[]? bytes)
        => bytes is { Length: Size } && bytes.AsSpan().StartsWith("C8D\x03\x00"u8);

    internal static bool TryRead(byte[]? bytes, out Guid save, out long generation, out byte[] digest)
    {
        save = Guid.Empty; generation = 0; digest = [];
        if (bytes is not { Length: Size } || (!bytes.AsSpan().StartsWith("C8D\x01\x00"u8) && !HasRetainedInitial(bytes))) return false;
        save = new Guid(bytes.AsSpan(5, 16), true);
        generation = BinaryPrimitives.ReadInt64BigEndian(bytes.AsSpan(21, 8));
        digest = bytes.AsSpan(29, 32).ToArray();
        return save != Guid.Empty && generation is >= 3 and <= V8DeltaSavePreparation.MaxGeneration;
    }
}

// Private server result; the storage address is derived exclusively from durable
// authenticated scope and origin rows and is not accepted from a client.
internal sealed record V8DeltaObject(int Ordinal, int Revision, int Length, string Sha256, string Key, int OriginKind, Guid OriginSaveId);
internal sealed record V8DeltaHistoryAnchor(V8PinnedReadScope Target, Guid SaveId, Guid BaselineSaveId, byte[] Digest);
internal sealed record V8DeltaCommitted(V8DeltaIntent Intent, IReadOnlyList<V8DeltaObject> Objects, IReadOnlyList<V8DeltaHistoryAnchor> History);

// Explicit trusted host policy, not request metadata. Retained changed body
// budget and ordinal history budget are independent of logical file size.
internal sealed record V8DeltaWriteLimits
{
    internal long MaxPlainLength { get; }
    internal int RetainedManifestRows { get; }
    internal int MaxOverlayCandidates { get; }
    internal int MaxChangedChunks { get; }
    internal long RetainedChangedBytes { get; }
    internal int RetainedAdmissions { get; }
    internal static V8DeltaWriteLimits Default { get; } =
        new(V8DeltaSavePreparation.MaxLength, V8DeltaSavePreparation.DefaultRetainedManifestRows);
    internal V8DeltaWriteLimits(long maxPlainLength, int retainedManifestRows, int maxOverlayCandidates = 0,
        int maxChangedChunks = V8DeltaSavePreparation.DefaultChangedChunks,
        long retainedChangedBytes = V8DeltaSavePreparation.DefaultRetainedChangedBytes,
        int retainedAdmissions = V8DeltaSavePreparation.DefaultRetainedAdmissions)
    {
        if (maxPlainLength is <= 0 or > V8DeltaSavePreparation.MaxSupportedLength
            || retainedManifestRows < V8DeltaSavePreparation.ChunkCount(maxPlainLength)
            || retainedManifestRows > V8DeltaSavePreparation.MaxRetainedManifestRows
            || maxOverlayCandidates is < 0 or > V8DeltaOverlayPage.MaxRetainedCandidates
            || maxChangedChunks is < 1 or > V8DeltaSavePreparation.MaxSupportedChangedChunks
            || retainedChangedBytes < (long)maxChangedChunks * (V8DeltaSavePreparation.ChunkBytes + E2eeCrypto.ChunkOverhead) + E2eeCrypto.SaltSize
            || retainedChangedBytes > V8DeltaSavePreparation.MaxRetainedChangedBytes
            || retainedAdmissions is < 1 or > V8DeltaSavePreparation.MaxRetainedAdmissions)
            throw new ArgumentOutOfRangeException(nameof(maxPlainLength));
        (MaxPlainLength, RetainedManifestRows, MaxOverlayCandidates, MaxChangedChunks, RetainedChangedBytes, RetainedAdmissions) =
            (maxPlainLength, retainedManifestRows, maxOverlayCandidates, maxChangedChunks, retainedChangedBytes, retainedAdmissions);
    }
}

/// <summary>Scoped bounded consecutive named differential publisher. Actual immutable
/// storage and DB CAS, exact stable operation receipt, separately verified predecessor
/// chain, no ordinary runtime registration or reclamation.</summary>
internal sealed partial class V8DeltaCommittedStore(AppDbContext db, IStorageProvider storage, V8SlotSignerPin pin, V8DeltaWriteLimits? limits = null)
{
    private const int MaxAdmissionsPerVolume = V8DeltaSavePreparation.MaxRetainedAdmissions;
    private V8DeltaWriteLimits Policy => limits ?? V8DeltaWriteLimits.Default;
    private string Owner => pin.UserId;
    private AppDbContext DraftDb => db;
    private V8SlotSignerPin DraftPin => pin;
    private bool DraftImmutableCreate => storage.SupportsImmutableCreate;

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

    // The private HTTP stage obtains the exact durable intent using only
    // the already bound file, generation and save ID. The subsequent Stage
    // revalidates authority, receipt and reference rows in its own transaction.
    internal Task<V8DeltaIntent?> LoadBoundIntentAsync(V8PinnedReadScope target, Guid save, CancellationToken ct = default)
        => InReadSnapshotAsync<V8DeltaIntent?>(db, async () =>
        {
            var file = target.File;
            var row = await Admissions(file).AsNoTracking().SingleOrDefaultAsync(r => r.SaveId == save, ct);
            if (row is null || row.OwnerId != Owner || row.KeyEpoch != file.KeyEpoch
                || row.ExpectedGeneration != target.ContentGeneration - 1
                || row.PlaintextLength is < 0 or > V8DeltaSavePreparation.MaxSupportedLength) return null;
            var chunks = await db.Set<V8DeltaChunkRecord>().AsNoTracking().Where(r =>
                r.DeploymentId == file.DeploymentId && r.VolumeId == file.VolumeId && r.FileId == file.FileId && r.SaveId == save)
                .OrderBy(r => r.Ordinal).Take(V8DeltaSavePreparation.ChunkCount(row.PlaintextLength) + 1).ToArrayAsync(ct);
            try
            {
                var intent = Snapshot(new(target, save, row.BaselineSaveId, row.PlaintextLength, row.ChunkBytes,
                    new(row.DekFormat, file.DeploymentId, file.VolumeId, file.FileId, file.KeyEpoch, row.EncodedDek),
                    row.EncryptedMetadata, new(target, Owner, SHA256.HashData(row.EncryptedMetadata), row.OwnerProofSignature),
                    chunks.Select(r => new V8DeltaChunk(r.Ordinal, r.Revision, r.CiphertextLength,
                        Convert.ToHexString(r.CiphertextSha256), r.OriginKind == 2)).ToArray()));
                return Matches(row, intent, Digest(intent), Owner) ? intent : null;
            }
            catch (InvalidDataException) { return null; }
            catch (ArgumentException) { return null; }
        }, ct);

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

    private Task StageVerifiedBodyAsync(Reserved admitted, int ordinal, byte[] body, CancellationToken ct)
        => StageVerifiedBodyAsync(admitted.Baseline, admitted.Objects[ordinal], body, ct);

    private async Task StageVerifiedBodyAsync(Baseline baseline, V8DeltaObject row, byte[] body, CancellationToken ct)
    {
        if (body.Length != row.Length || !MatchesHash(body, row.Sha256))
            throw new InvalidDataException("Changed ciphertext did not match its reserved bytes.");
        if (row.Ordinal == 0) await VerifyPreservedSaltAsync(baseline, body, ct);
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

    private async Task VerifyPreservedSaltAsync(Baseline baseline, byte[] body, CancellationToken ct)
    {
        byte[] oldFirst = await ReadVerifiedAsync(baseline.Objects[0], ct);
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
                    await VerifyPreservedSaltAsync(admitted.Baseline, verified, ct);
            }
            finally { CryptographicOperations.ZeroMemory(verified); }
        }
        await PublishAsync(intent, digest, ct);
    }

    private sealed record Baseline(Guid SaveId, Guid RootSaveId, long Generation, long Length,
        V8FileDekRecord Dek, byte[] EncryptedMetadata, V8ConferredFileProof OwnerProof, V8DeltaObject[] Objects);
    private sealed record Reserved(bool Committed, Baseline Baseline, V8DeltaObject[] Objects);

    private async Task<Reserved> ReserveAsync(V8DeltaIntent intent, byte[] digest, CancellationToken ct,
        bool requireDraftOrExisting = false)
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
            if (!await VerifyReplayAsync(intent, digest, ct))
                throw new InvalidDataException("A committed differential receipt did not match its exact intent.");
            // Replay is metadata-only. The baseline is not consulted by the
            // caller in this branch.
            await tx.CommitAsync(ct);
            return new(true, null!, []);
        }
        var baseline = await RequireCurrentBaselineAsync(intent, ct);
        bool overlay = await RequireExactOverlayAsync(intent.Target, intent.BaselineSaveId, intent.SaveId, ct);
        if (overlay && existing is null && !await Drafts(file).AnyAsync(r => r.SaveId == intent.SaveId, ct))
            throw new InvalidDataException("An overlay may publish only through its exact frozen differential draft.");
        var references = BindObjects(intent, baseline);
        var card = await V8SequentialNamedLineage.ReadOwnerCardAsync(db, file.DeploymentId, Owner, ct);
        if (card is null || V8ConferredFileVerification.VerifyMetadata(intent.Target, pin, card,
                intent.OwnerProof, intent.EncryptedMetadata) is null)
            throw new InvalidDataException("The differential target lacks its independently pinned owner proof.");

        if (existing is null)
        {
            if (await Admissions(file).AnyAsync(r => !r.Committed || r.ExpectedGeneration == intent.Target.ContentGeneration - 1, ct))
                throw new InvalidDataException("The private target already has another pending or same-generation reservation.");
            long changedBytes = intent.Chunks.Where(c => c.Changed).Sum(c => (long)c.CiphertextLength);
            var draft = await Drafts(file).SingleOrDefaultAsync(ct);
            if (draft is null)
            {
                if (requireDraftOrExisting) throw new InvalidDataException("The differential draft was not reserved.");
                RequireNewGeometry(baseline.Length, intent.Length, intent.Chunks.Count(c => c.Changed));
                await CheckDraftAndAdmissionBudgetAsync(file, changedBytes, intent.Chunks.Count, ct);
            }
            else
                await ConvertExactDraftAsync(intent, baseline, draft, ct);
            // The original admission and its bytes remain retained. This is an
            // additional bounded budget, not a credit or reclamation mechanism.
            db.Add(new V8DeltaAdmissionRecord
            {
                DeploymentId = file.DeploymentId, VolumeId = file.VolumeId, FileId = file.FileId,
                SaveId = intent.SaveId, OwnerId = Owner, FormatVersion = 1, KeyEpoch = file.KeyEpoch,
                ExpectedGeneration = intent.Target.ContentGeneration - 1, PlaintextLength = intent.Length, ChunkBytes = intent.ChunkBytes,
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
                    OriginKind = reference.OriginKind, OriginSaveId = reference.OriginSaveId,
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
            if (!await VerifyReplayAsync(intent, digest, ct))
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
        long generation = intent.Target.ContentGeneration;
        var previous = await ReadCanonicalAsync(file, generation - 1, ct);
        if (!V8InitialNameLineage.TryRead(previous, out var initial) || initial is null)
            throw new InvalidDataException("The exact initial name anchor is missing.");
        bool retainedInitial = await V8RetainedInitialStreamProof.ExistsAsync(db, file, ct);
        byte[]? initialProof = null;
        if (retainedInitial)
        {
            var historical = await V8RetainedInitialStreamProof.ReadAsync(db, file, initial, pin, card, ct)
                ?? throw new InvalidDataException("The retained streamed initial proof is missing.");
            initialProof = V8SequentialCommitBinding.Digest(historical);
        }
        var overlayAnchor = await V8RetainedInitialStreamProof.ReadOverlayAnchorAsync(db, file, initial, pin, card, ct)
            ?? throw new InvalidDataException("The retained initial overlay lineage is inconsistent.");
        bool overlayInitial = overlayAnchor.IsOverlay;
        if (overlayInitial != (generation == 3 ? V8SequentialMarker.IsOverlayContinuation(previous!.ObjectManifest)
            : V8DeltaMarker.HasOverlayInitial(previous!.ObjectManifest)))
            throw new InvalidDataException("The canonical overlay predecessor does not match its retained proof.");
        byte[] receiptDigest = BindReceipt(digest, initial, initialProof, overlayAnchor.Receipt);
        byte[] marker = V8DeltaMarker.Encode(intent.SaveId, generation, receiptDigest, retainedInitial, overlayInitial);
        // One short transaction publishes the canonical pointer and receipt.
        // The exact immutable origin rows and baseline metadata already exist.
        if (await db.Set<V8FileDescriptorRecord>().Where(r =>
                r.DeploymentId == file.DeploymentId && r.VolumeId == file.VolumeId && r.FileId == file.FileId
                && r.KeyEpoch == file.KeyEpoch && r.Generation == generation - 1 && r.InitialNameSaveId == initial.SaveId)
            .ExecuteUpdateAsync(u => u.SetProperty(r => r.Generation, generation)
                .SetProperty(r => r.EncryptedMetadata, intent.EncryptedMetadata)
                .SetProperty(r => r.OwnerProofSignature, intent.OwnerProof.Signature)
                .SetProperty(r => r.ObjectManifest, marker), ct) != 1
            || await Admissions(file).Where(r => r.SaveId == intent.SaveId && !r.Committed)
                .ExecuteUpdateAsync(u => u.SetProperty(r => r.Committed, true), ct) != 1
            || await descriptors.OwnedCatalog(file.DeploymentId, file.VolumeId, Owner)
                .Where(r => r.KeyEpoch == file.KeyEpoch && r.CatalogRevision < V8PairedSnapshotVerifier.MaxReceipts)
                .ExecuteUpdateAsync(u => u.SetProperty(r => r.CatalogRevision, r => r.CatalogRevision + 1), ct) != 1)
            throw new InvalidDataException("The exact differential publication was not applied.");
        // Candidate rows remain charged. Mark them terminal in the same
        // authority transaction as the exact canonical receipt, never earlier.
        if (await RequireExactOverlayAsync(intent.Target, intent.BaselineSaveId, intent.SaveId, ct))
            await PendingOverlay(file).ExecuteUpdateAsync(u => u.SetProperty(r => r.Completed, true), ct);
        db.Add(new V8SaveOperationReceipt
        {
            DeploymentId = file.DeploymentId, VolumeId = file.VolumeId, FileId = file.FileId,
            SaveId = intent.SaveId, OwnerId = Owner, KeyEpoch = file.KeyEpoch, ExpectedGeneration = generation - 1,
            CompletedGeneration = generation, IntentSha256 = receiptDigest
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
        if (db.Database.CurrentTransaction is null || expected is not { File: { } file }
            || expected.ContentGeneration is < 3 or > V8DeltaSavePreparation.MaxGeneration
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
        V8FileDescriptorRecord? row, V8PinnedReadScope expected, V8SlotSignerPin pin, CancellationToken ct,
        bool allowTerminalUnlinkedForPair = false, long captureGeneration = 0, Action<V8DeltaIntent, V8DeltaObject[]>? capture = null,
        Action<IReadOnlyList<V8DeltaObject>>? captureRetainedReferences = null)
    {
        if (row is null || expected.ContentGeneration is < 3 or > V8DeltaSavePreparation.MaxGeneration
            || row.DeploymentId != expected.File.DeploymentId || row.VolumeId != expected.File.VolumeId
            || row.FileId != expected.File.FileId || row.KeyEpoch != expected.File.KeyEpoch
            || row.Generation != expected.ContentGeneration
            || !V8DeltaMarker.TryRead(row.ObjectManifest, out var save, out var generation, out var receiptDigest)
            || generation != expected.ContentGeneration
            || !V8InitialNameLineage.TryRead(row, out var initial) || initial is null)
            return null;
        var file = expected.File;
        var card = await V8SequentialNamedLineage.ReadOwnerCardAsync(db, file.DeploymentId, pin.UserId, ct);
        if (card is null || !V8ContactIdentity.TryConfirmPin(card, file.DeploymentId, pin.UserId, pin.Fingerprint, out _)
            || await V8SequentialNamedLineage.VerifyInitialAsync(db, file, initial, card, ct, allowFirstRenameAtGeneration: generation,
                allowTerminalUnlinkAtGeneration: allowTerminalUnlinkedForPair ? generation : null) is null
            || !await V8SequentialNamedLineage.VerifyRetainedThroughAsync(db, file, initial, pin.UserId, 2, ct))
            return null;
        bool retainedInitial = V8DeltaMarker.HasRetainedInitial(row.ObjectManifest);
        if (retainedInitial != await V8RetainedInitialStreamProof.ExistsAsync(db, file, ct)) return null;
        byte[]? initialProof = null;
        if (retainedInitial)
        {
            var historical = await V8RetainedInitialStreamProof.ReadAsync(db, file, initial, pin, card, ct);
            if (historical is null) return null;
            initialProof = V8SequentialCommitBinding.Digest(historical);
        }
        var overlayAnchor = await V8RetainedInitialStreamProof.ReadOverlayAnchorAsync(db, file, initial, pin, card, ct);
        if (overlayAnchor is null || overlayAnchor.IsOverlay != V8DeltaMarker.HasOverlayInitial(row.ObjectManifest)) return null;
        // Reconstruct and verify each committed step, not merely the last
        // reference row. A pending successor is invisible to current readers.
        var anchors = await db.Set<V8DeltaAdmissionRecord>().AsNoTracking().Where(r =>
            r.DeploymentId == file.DeploymentId && r.VolumeId == file.VolumeId && r.FileId == file.FileId && r.Committed)
            .OrderBy(r => r.ExpectedGeneration).Take(MaxAdmissionsPerVolume + 1).ToArrayAsync(ct);
        if (anchors.Length != generation - 2 || anchors[^1].SaveId != save
            || !V8DeltaSavePreparation.ValidRetainedGeometry(anchors.Select(a => a.PlaintextLength))) return null;
        var history = new List<V8DeltaHistoryAnchor>(anchors.Length);
        V8DeltaIntent? latest = null;
        Baseline? baseline = null;
        try
        {
            // Geometry was checked above. Read only the exact committed save
            // IDs in this file and snapshot, with a single bounded transfer of
            // manifest rows and receipts. No metadata is trusted or cached:
            // each individual frame, receipt and object origin is still verified
            // below. An extra or missing row is a rejection, not truncation.
            int rowBudget = anchors.Sum(a => V8DeltaSavePreparation.ChunkCount(a.PlaintextLength));
            Guid[] saveIds = anchors.Select(a => a.SaveId).ToArray();
            if (saveIds.Any(id => id == Guid.Empty) || saveIds.Distinct().Count() != anchors.Length)
                return null;
            var historyRows = await db.Set<V8DeltaChunkRecord>().AsNoTracking().TagWith("V8 committed history chunks")
                .Where(r => r.DeploymentId == file.DeploymentId && r.VolumeId == file.VolumeId
                    && r.FileId == file.FileId && saveIds.Contains(r.SaveId))
                .OrderBy(r => r.SaveId).ThenBy(r => r.Ordinal).Take(rowBudget + 1).ToArrayAsync(ct);
            if (historyRows.Length != rowBudget) return null;
            var bySave = historyRows.GroupBy(r => r.SaveId).ToDictionary(g => g.Key, g => g.ToArray());
            var historyReceipts = await db.Set<V8SaveOperationReceipt>().AsNoTracking().TagWith("V8 committed history receipts")
                .Where(r => r.DeploymentId == file.DeploymentId && r.VolumeId == file.VolumeId
                    && r.FileId == file.FileId && saveIds.Contains(r.SaveId))
                .Take(anchors.Length + 1).ToArrayAsync(ct);
            if (historyReceipts.Length != anchors.Length) return null;
            var receiptsBySave = historyReceipts.ToDictionary(r => r.SaveId);
            foreach (var admission in anchors)
            {
                ct.ThrowIfCancellationRequested();
                long targetGeneration = history.Count + 3L;
                if (admission.FormatVersion != 1 || admission.ExpectedGeneration != targetGeneration - 1
                    || admission.KeyEpoch != file.KeyEpoch || admission.OwnerId != pin.UserId) return null;
                var target = new V8PinnedReadScope(file, targetGeneration);
                if (!bySave.TryGetValue(admission.SaveId, out var rows)
                    || rows.Length != V8DeltaSavePreparation.ChunkCount(admission.PlaintextLength)) return null;
                var dek = new V8FileDekRecord(admission.DekFormat, file.DeploymentId, file.VolumeId, file.FileId,
                    file.KeyEpoch, admission.EncodedDek);
                var exact = Snapshot(new(target, admission.SaveId, admission.BaselineSaveId, admission.PlaintextLength,
                    admission.ChunkBytes, dek, admission.EncryptedMetadata,
                    new(target, pin.UserId, SHA256.HashData(admission.EncryptedMetadata), admission.OwnerProofSignature),
                    rows.Select(r => new V8DeltaChunk(r.Ordinal, r.Revision, r.CiphertextLength,
                        Convert.ToHexString(r.CiphertextSha256), r.OriginKind == 2)).ToArray()));
                var digest = Digest(exact);
                var bound = BindReceipt(digest, initial, initialProof, overlayAnchor.Receipt);
                if (!Matches(admission, exact, digest, pin.UserId)
                    || V8ConferredFileVerification.VerifyMetadata(target, pin, card, exact.OwnerProof, exact.EncryptedMetadata) is null)
                    return null;
                if (!receiptsBySave.TryGetValue(admission.SaveId, out var receipt)
                    || receipt.ExpectedGeneration != targetGeneration - 1
                    || receipt.CompletedGeneration != targetGeneration || receipt.OwnerId != pin.UserId
                    || receipt.KeyEpoch != file.KeyEpoch || receipt.IntentSha256 is not { Length: 32 }
                    || !CryptographicOperations.FixedTimeEquals(receipt.IntentSha256, bound)) return null;
                if (baseline is null)
                {
                    var sequential = await ReadRetainedBaselineAsync(db, exact, admission, pin, card, initial, overlayAnchor.Receipt, ct);
                    if (sequential is null) return null;
                    baseline = FromSequential(sequential);
                    captureRetainedReferences?.Invoke(baseline.Objects);
                }
                var refs = BindObjects(exact, baseline);
                CheckRows(exact, baseline, admission, rows);
                baseline = FromDelta(exact, refs, baseline.RootSaveId);
                history.Add(new(exact.Target, exact.SaveId, exact.BaselineSaveId, digest));
                latest = exact;
                if (targetGeneration == captureGeneration) capture?.Invoke(exact, refs);
                captureRetainedReferences?.Invoke(refs);
                if (targetGeneration == generation &&
                    (!CryptographicOperations.FixedTimeEquals(receiptDigest, bound)
                    || row.DekFormat != exact.Dek.Format || !row.EncodedDek.AsSpan().SequenceEqual(exact.Dek.EncodedEnvelope)
                    || !row.EncryptedMetadata.AsSpan().SequenceEqual(exact.EncryptedMetadata)
                    || row.OwnerProofSignature is null || !row.OwnerProofSignature.AsSpan().SequenceEqual(exact.OwnerProof.Signature)))
                    return null;
            }
            return baseline is null || latest is null ? null : new(latest, Array.AsReadOnly(baseline.Objects), history.AsReadOnly());
        }
        catch (InvalidDataException) { return null; }
        catch (ArgumentException) { return null; }
    }

    private async Task<bool> VerifyReplayAsync(V8DeltaIntent intent, byte[] digest, CancellationToken ct)
    {
        var file = intent.Target.File;
        var current = await db.Set<V8FileDescriptorRecord>().AsNoTracking().SingleOrDefaultAsync(r =>
            r.DeploymentId == file.DeploymentId && r.VolumeId == file.VolumeId && r.FileId == file.FileId
            && r.KeyEpoch == file.KeyEpoch, ct);
        if (current is null || current.Generation < intent.Target.ContentGeneration) return false;
        var verified = await ValidateCommittedAsync(db, current, new(file, current.Generation), pin, ct);
        return verified?.History.SingleOrDefault(h => h.SaveId == intent.SaveId) is { } exact
            && exact.Target == intent.Target && CryptographicOperations.FixedTimeEquals(exact.Digest, digest);
    }

    private static async Task<V8SequentialCommitIntent?> ReadRetainedBaselineAsync(AppDbContext db,
        V8DeltaIntent exact, V8DeltaAdmissionRecord admission, V8SlotSignerPin pin, V8ContactIdentityCard card,
        V8InitialNameLineage initial, byte[]? overlayInitialReceipt, CancellationToken ct)
    {
        var file = exact.Target.File;
        var prior = await V8SequentialCommitBinding.FindAdmissionAsync(db, file, exact.BaselineSaveId, ct);
        if (prior is not { ExpectedGeneration: 1, ReadyCommitSha256.Length: 32, ExpectedPlaintextLength: >= 0 and <= V8DeltaSavePreparation.MaxSupportedLength }) return null;
        var reservation = new V8SequentialReservation(new(file, 2), prior.SaveId, prior.ExpectedPlaintextLength, V8DeltaSavePreparation.ChunkBytes);
        var ordinals = await db.Set<V8SequentialOrdinalRecord>().AsNoTracking().Where(r =>
            r.DeploymentId == file.DeploymentId && r.VolumeId == file.VolumeId && r.FileId == file.FileId && r.SaveId == prior.SaveId)
            .OrderBy(r => r.Ordinal).Take(V8DeltaSavePreparation.ChunkCount(prior.ExpectedPlaintextLength) + 1).ToArrayAsync(ct);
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
        byte[] expectedReceipt = V8SequentialNamedLineage.BindReceipt(digest, initial);
        if (overlayInitialReceipt is not null)
            expectedReceipt = V8InitialOverlayPublication.BindContinuationReceipt(expectedReceipt, overlayInitialReceipt);
        return V8SequentialCommitBinding.Matches(prior, reservation, pin.UserId, digest)
            && V8SequentialCommitBinding.Matches(receipt, reservation, pin.UserId, expectedReceipt) ? reconstructed : null;
    }

    private static Baseline FromSequential(V8SequentialCommitIntent prior)
        => new(prior.Reservation.SaveId, prior.Reservation.SaveId, prior.Reservation.Target.ContentGeneration,
            prior.Reservation.Length, prior.Dek, prior.EncryptedMetadata, prior.OwnerProof,
            prior.Objects.Select(c => new V8DeltaObject(c.Ordinal, 0, c.CiphertextLength, c.CiphertextSha256,
                V8SequentialStagingService.ObjectKey(prior.Reservation, c.Ordinal), 1, prior.Reservation.SaveId)).ToArray());

    private static Baseline FromDelta(V8DeltaIntent prior, V8DeltaObject[] refs, Guid rootSaveId)
        => new(prior.SaveId, rootSaveId, prior.Target.ContentGeneration, prior.Length, prior.Dek,
            prior.EncryptedMetadata, prior.OwnerProof, refs);

    private Task<Baseline> RequireCurrentBaselineAsync(V8DeltaIntent intent, CancellationToken ct)
        => RequireCurrentBaselineAsync(intent.Target, intent.BaselineSaveId, intent.Dek, ct);

    private async Task<Baseline> RequireCurrentBaselineAsync(V8PinnedReadScope target, Guid baselineSave,
        V8FileDekRecord? dek, CancellationToken ct)
    {
        var file = target.File;
        long generation = target.ContentGeneration - 1;
        Baseline? baseline;
        if (generation == 2)
        {
            var sequential = await V8SequentialCommittedReadService.ReadNamedUnderSnapshotAsync(db, new(file, 2), Owner, ct);
            baseline = sequential is null ? null : FromSequential(sequential);
        }
        else
        {
            var row = await ReadCanonicalAsync(file, generation, ct);
            var previous = await ValidateCommittedAsync(db, row, new(file, generation), pin, ct);
            baseline = previous is null ? null : FromDelta(previous.Intent, previous.Objects.ToArray(), previous.History[0].BaselineSaveId);
        }
        if (baseline is null || baseline.SaveId != baselineSave
            || dek is not null && (baseline.Dek.Format != dek.Format
                || !CryptographicOperations.FixedTimeEquals(baseline.Dek.EncodedEnvelope, dek.EncodedEnvelope)))
            throw new InvalidDataException("The differential target must use the exact current file key and receipt.");
        var receipts = db.Set<V8SaveOperationReceipt>().AsNoTracking().Where(r => r.DeploymentId == file.DeploymentId
            && r.VolumeId == file.VolumeId && r.FileId == file.FileId);
        // The only additional sequential admission permitted is the exact G1
        // authenticated streamed anchor already verified by the current reader.
        var streamedInitial = V8RetainedInitialStreamProof.InitialRows(db, file);
        if (await receipts.AnyAsync(r => r.CompletedGeneration == null, ct)
            || await db.Set<V8UploadAdmissionRecord>().AsNoTracking().AnyAsync(a => a.DeploymentId == file.DeploymentId
                && a.VolumeId == file.VolumeId && a.FileId == file.FileId && !receipts.Any(r => r.SaveId == a.SaveId
                    && r.OwnerId == a.OwnerId && r.KeyEpoch == a.KeyEpoch && r.CompletedGeneration == a.ExpectedGeneration + 1), ct)
            || await db.Set<V8SequentialAdmissionRecord>().AsNoTracking().AnyAsync(a => a.DeploymentId == file.DeploymentId
                && a.VolumeId == file.VolumeId && a.FileId == file.FileId && a.SaveId != baseline.RootSaveId
                    && !streamedInitial.Any(i => i.SaveId == a.SaveId && i.ExpectedGeneration == 0), ct))
            throw new InvalidDataException("Another retained operation prevents the private differential replacement.");
        return baseline;
    }

    private static V8DeltaObject[] BindObjects(V8DeltaIntent exact, Baseline baseline)
    {
        if (baseline.Generation != exact.Target.ContentGeneration - 1 || baseline.SaveId != exact.BaselineSaveId
            || baseline.Objects.Length != V8DeltaSavePreparation.ChunkCount(baseline.Length)
            || baseline.Dek.Format != exact.Dek.Format
            || !CryptographicOperations.FixedTimeEquals(baseline.Dek.EncodedEnvelope, exact.Dek.EncodedEnvelope))
            throw new InvalidDataException("The differential baseline geometry or key changed.");
        if (exact.Length == baseline.Length && !exact.Chunks.Any(c => c.Changed))
            throw new InvalidDataException("An unchanged file does not create a differential generation.");
        var result = new V8DeltaObject[exact.Chunks.Count];
        foreach (var c in exact.Chunks)
        {
            bool existing = c.Ordinal < baseline.Objects.Length;
            if (c.Changed)
            {
                if (c.Revision != V8DeltaSavePreparation.RevisionForChange(exact.Target.ContentGeneration, existing))
                    throw new InvalidDataException("Invalid changed ordinal revision.");
                result[c.Ordinal] = new(c.Ordinal, c.Revision, c.CiphertextLength, c.CiphertextSha256,
                    ChangedKey(exact.Target.File, exact.SaveId, c.Ordinal), 2, exact.SaveId);
            }
            else
            {
                if (!existing || baseline.Objects[c.Ordinal] is not { } old
                    || old.Revision != c.Revision || old.Ordinal != c.Ordinal || old.Length != c.CiphertextLength
                    || old.Sha256 != c.CiphertextSha256)
                    throw new InvalidDataException("An unchanged ordinal must exactly reference the committed baseline object.");
                result[c.Ordinal] = old with { OriginKind = old.OriginKind == 1 ? 1 : 3 };
            }
        }
        return result;
    }

    private async Task CheckRowsAsync(AppDbContext db, V8DeltaIntent intent, Baseline baseline,
        V8DeltaAdmissionRecord anchor, CancellationToken ct)
    {
        var file = intent.Target.File;
        var rows = await db.Set<V8DeltaChunkRecord>().AsNoTracking().Where(r => r.DeploymentId == file.DeploymentId
            && r.VolumeId == file.VolumeId && r.FileId == file.FileId && r.SaveId == intent.SaveId)
            .OrderBy(r => r.Ordinal).Take(intent.Chunks.Count + 1).ToArrayAsync(ct);
        CheckRows(intent, baseline, anchor, rows);
    }

    private static void CheckRows(V8DeltaIntent intent, Baseline baseline,
        V8DeltaAdmissionRecord anchor, V8DeltaChunkRecord[] rows)
    {
        var refs = BindObjects(intent, baseline);
        if (rows.Length != intent.Chunks.Count || anchor.ReservedCiphertextBytes != intent.Chunks.Where(c => c.Changed).Sum(c => (long)c.CiphertextLength)
            || !anchor.BaselineEncryptedMetadata.AsSpan().SequenceEqual(baseline.EncryptedMetadata)
            || !anchor.BaselineOwnerProofSignature.AsSpan().SequenceEqual(baseline.OwnerProof.Signature))
            throw new InvalidDataException("The durable differential baseline or ordinal set does not match.");
        for (int i = 0; i < rows.Length; i++)
        {
            var row = rows[i];
            var c = intent.Chunks[i];
            if (row.Ordinal != i || row.Revision != c.Revision || row.CiphertextLength != c.CiphertextLength
                || row.OriginKind != refs[i].OriginKind
                || row.OriginSaveId != refs[i].OriginSaveId
                || row.CiphertextSha256 is not { Length: 32 }
                || Convert.ToHexString(row.CiphertextSha256) != c.CiphertextSha256)
                throw new InvalidDataException("The durable differential ordinal does not match its reserved origin.");
        }
    }

    private static V8DeltaIntent Snapshot(V8DeltaIntent supplied)
    {
        if (supplied?.Target is not { File: { } file }
            || supplied.Target.ContentGeneration is < 3 or > V8DeltaSavePreparation.MaxGeneration
            || file.DeploymentId == Guid.Empty || file.VolumeId == Guid.Empty || file.FileId == Guid.Empty || file.KeyEpoch < 1
            || supplied.SaveId == Guid.Empty || supplied.BaselineSaveId == Guid.Empty || supplied.SaveId == supplied.BaselineSaveId
            || supplied.Length is < 0 or > V8DeltaSavePreparation.MaxSupportedLength
            || supplied.ChunkBytes != V8DeltaSavePreparation.ChunkBytes
            || supplied.Chunks is null || supplied.Chunks.Count != V8DeltaSavePreparation.ChunkCount(supplied.Length)
            || !V8FileDekRecords.MatchesForStorage(supplied.Dek, file)
            || supplied.EncryptedMetadata is not { Length: >= 1 and <= V8ConferredFileVerification.MaxEncryptedMetadataBytes }
            || supplied.OwnerProof is not { Signature.Length: 3309, EncryptedMetadataSha256.Length: 32 }
            || supplied.OwnerProof.Scope != supplied.Target)
            throw new InvalidDataException("Invalid bounded v1 differential intent.");
        var chunks = supplied.Chunks.ToArray();
        if (chunks.Where((r, i) => r is null || r.Ordinal != i || r.Revision < 0 || r.Revision > supplied.Target.ContentGeneration - 2
            || r.CiphertextLength != V8DeltaSavePreparation.BodyLength(supplied.Length, i)
            || r.CiphertextSha256 is not { Length: 64 } hash || !hash.All(c => c is >= '0' and <= '9' or >= 'A' and <= 'F')).Any()
            || chunks.Count(c => c.Changed) > V8DeltaSavePreparation.MaxSupportedChangedChunks
            || chunks.Where(c => c.Changed).Sum(c => (long)c.CiphertextLength) > V8DeltaSavePreparation.MaxSupportedChangedCiphertextBytes)
            throw new InvalidDataException("Invalid differential ordinal geometry or changed byte bound.");
        return supplied with { Chunks = Array.AsReadOnly(chunks),
            Dek = supplied.Dek with { EncodedEnvelope = supplied.Dek.EncodedEnvelope.ToArray() },
            EncryptedMetadata = supplied.EncryptedMetadata.ToArray(),
            OwnerProof = supplied.OwnerProof with { Signature = supplied.OwnerProof.Signature.ToArray(),
                EncryptedMetadataSha256 = supplied.OwnerProof.EncryptedMetadataSha256.ToArray() } };
    }

    private static byte[] Digest(V8DeltaIntent intent) => V8DeltaIntentDigest.Compute(intent);

    private static byte[] BindReceipt(byte[] digest, V8InitialNameLineage initial, byte[]? initialProof = null, byte[]? overlayInitialReceipt = null)
    {
        Span<byte> input = stackalloc byte[7 + 32 + 16 + 8 + 32];
        "C8NDLT1"u8.CopyTo(input);
        digest.CopyTo(input[7..39]);
        initial.SaveId.TryWriteBytes(input[39..55], true, out _);
        BinaryPrimitives.WriteInt64BigEndian(input[55..63], initial.Generation);
        initial.Sha256.CopyTo(input[63..]);
        if (overlayInitialReceipt is not null)
        {
            if (initialProof is not { Length: 32 } || overlayInitialReceipt.Length != 32)
                throw new InvalidDataException("An overlay differential receipt requires its signed G1 and overlay proof.");
            Span<byte> overlay = stackalloc byte[7 + 32 + 32 + 32];
            "C8IDLT2"u8.CopyTo(overlay);
            SHA256.HashData(input).CopyTo(overlay[7..39]);
            initialProof.CopyTo(overlay[39..71]);
            overlayInitialReceipt.CopyTo(overlay[71..]);
            return SHA256.HashData(overlay);
        }
        if (initialProof is null) return SHA256.HashData(input);
        // A separate receipt domain commits the differential intent to the
        // verified historical G1 ready digest. Old C8D v1 receipts are unchanged.
        Span<byte> bound = stackalloc byte[7 + 32 + 32];
        "C8IDLT1"u8.CopyTo(bound);
        SHA256.HashData(input).CopyTo(bound[7..39]);
        initialProof.CopyTo(bound[39..]);
        return SHA256.HashData(bound);
    }

    private static bool Matches(V8DeltaAdmissionRecord row, V8DeltaIntent intent, byte[] digest, string owner)
        => row.FormatVersion == 1 && row.ExpectedGeneration == intent.Target.ContentGeneration - 1 && row.KeyEpoch == intent.Target.File.KeyEpoch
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
            && r.VolumeId == file.VolumeId && r.FileId == file.FileId && r.AbandonedCatalogRevision == null);

    internal static IQueryable<V8DeltaAdmissionRecord> RetainedAdmissions(AppDbContext db, V8FileDekContext file)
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
