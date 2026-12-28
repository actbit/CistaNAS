using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

internal sealed record V8AdmissionPlan(V8FileDekContext Scope, Guid SaveId, long ExpectedGeneration,
    IReadOnlyList<int> CiphertextLengths, byte[] EncryptedMetadata, V8FileDekRecord Dek, V8ConferredFileProof? OwnerProof = null,
    V8AuthenticatedNamespaceRecord? NamespaceRecord = null, int? NameParentDepth = null);
internal sealed record V8AdmissionOrdinal(V8FileDekContext Scope, Guid SaveId, int Ordinal, int Length, byte[] Sha256);
internal enum V8AdmissionResult { Bound, AlreadyBound, Invalid, Denied, StaleGeneration, Conflict, Expired, Capacity }
internal sealed record V8AdmissionLimits(int ActiveCount, long ActiveBytes, int RetainedCount, long RetainedBytes)
{
    internal static V8AdmissionLimits Default { get; } = new(4, 16 * 1024 * 1024, 16, 64 * 1024 * 1024);
    internal const int MaxRetainedCount = 256;
    internal const long MaxRetainedBytes = 1024L * 1024 * 1024;
    internal void Validate()
    {
        if (ActiveCount is < 1 or > 64 || RetainedCount < ActiveCount
            || RetainedCount > MaxRetainedCount || ActiveBytes <= 0
            || RetainedBytes < ActiveBytes || RetainedBytes > MaxRetainedBytes)
            throw new ArgumentOutOfRangeException(nameof(V8AdmissionLimits));
    }
}

/// <summary>Internal database-only admission. Callers supply canonical owner from authentication.
/// No storage, publication, verification acknowledgement, deletion, capacity release, or expiry cleanup.</summary>
internal sealed class V8DurableUploadAdmission
{
    private readonly AppDbContext _db;
    private readonly V8AdmissionLimits _limits;
    private readonly TimeProvider _clock;
    private readonly TimeSpan _lifetime;

    internal V8DurableUploadAdmission(AppDbContext db, V8AdmissionLimits? limits = null,
        TimeProvider? clock = null, TimeSpan? lifetime = null)
    {
        _db = db;
        _limits = limits ?? V8AdmissionLimits.Default;
        _clock = clock ?? TimeProvider.System;
        _lifetime = lifetime ?? TimeSpan.FromMinutes(5);
        _limits.Validate();
        if (_lifetime < TimeSpan.FromMilliseconds(1) || _lifetime > TimeSpan.FromMinutes(30))
            throw new ArgumentOutOfRangeException(nameof(lifetime));
    }

    internal async Task<V8AdmissionResult> BeginAsync(V8AdmissionPlan plan, string owner, CancellationToken ct = default)
    {
        if (plan is null || !Valid(plan.Scope, plan.SaveId, owner) || plan.ExpectedGeneration is < 0 or long.MaxValue
            || plan.EncryptedMetadata is not { Length: >= 1 and <= V8FileDescriptorStore.MaxEncryptedMetadataBytes }
            || !V8FileDekRecords.MatchesForStorage(plan.Dek, plan.Scope)
            || plan.CiphertextLengths is null || plan.CiphertextLengths.Count is < 1 or > V8StagedObjectManifest.MaxChunks)
            return V8AdmissionResult.Invalid;

        if (plan.OwnerProof is { } proof)
        {
            if (!V8AtomicOwnerProof.IsBound(plan, owner)) return V8AdmissionResult.Invalid;
            plan = plan with { OwnerProof = V8AtomicOwnerProof.Copy(proof), EncryptedMetadata = plan.EncryptedMetadata.ToArray() };
        }
        if (plan.NamespaceRecord is { } name)
        {
            if (!V8AtomicNamedCreate.IsBound(plan, owner)) return V8AdmissionResult.Invalid;
            plan = plan with { NamespaceRecord = V8AtomicNamedCreate.Copy(name) };
        }
        int count = plan.CiphertextLengths.Count;
        byte[] layout = new byte[count * sizeof(int)];
        long bytes = 0;
        for (int i = 0; i < count; i++)
        {
            int length = plan.CiphertextLengths[i];
            if (length is < 1 or > V8StagedObjectManifest.MaxChunkBytes) return V8AdmissionResult.Invalid;
            BinaryPrimitives.WriteInt32LittleEndian(layout.AsSpan(i * sizeof(int)), length);
            bytes += length;
        }

        byte[] digest = IntentDigest(plan);
        RequireStandalone();
        await using var transaction = await _db.Database.BeginTransactionAsync(ct);
        if (!await LockCanonicalAuthorityAsync(plan.Scope, owner, ct)) return V8AdmissionResult.Denied;
        if (plan.ExpectedGeneration == 0 && await V8SequentialInitialNameBinding.HasPendingAsync(_db, plan.Scope.DeploymentId, plan.Scope.VolumeId, ct))
            return V8AdmissionResult.Conflict;
        if (plan.OwnerProof is not null && !await V8AtomicOwnerProof.VerifyAsync(_db, plan, owner, ct))
            return V8AdmissionResult.Invalid;
        if (plan.NamespaceRecord is not null)
        {
            var namespaceStatus = await V8AtomicNamedCreate.CheckAsync(_db, plan, owner, ct);
            if (namespaceStatus != V8DescriptorWriteResult.Written)
                return namespaceStatus == V8DescriptorWriteResult.Invalid ? V8AdmissionResult.Invalid : V8AdmissionResult.Conflict;
        }
        long now = _clock.GetUtcNow().ToUnixTimeMilliseconds();
        if (!await IsCurrentGenerationAsync(plan.Scope, plan.ExpectedGeneration, ct)) return V8AdmissionResult.StaleGeneration;
        if (plan.ExpectedGeneration > 0)
        {
            var prior = await new V8FileDescriptorStore(_db).ReadCommittedOwnAsync(plan.Scope, owner,
                plan.ExpectedGeneration, ct);
            if (prior is null || (prior.HasAtomicOwnerProof && plan.OwnerProof is null))
                return V8AdmissionResult.Conflict;
        }

        var all = Volume(plan.Scope);
        int tombstones = await all.Where(x => !x.IsExpired && x.ExpiresAtUnixMilliseconds <= now)
            .ExecuteUpdateAsync(u => u.SetProperty(x => x.IsExpired, true), ct);
        async Task<V8AdmissionResult> FinishAsync(V8AdmissionResult result)
        {
            if (tombstones > 0) await transaction.CommitAsync(ct);
            return result;
        }

        var existing = await Find(plan.Scope, plan.SaveId).SingleOrDefaultAsync(ct);
        if (existing is not null)
        {
            if (existing.OwnerId != owner || existing.KeyEpoch != plan.Scope.KeyEpoch
                || existing.ExpectedGeneration != plan.ExpectedGeneration || existing.ChunkCount != count
                || existing.ReservedBytes != bytes || !existing.ChunkLayout.AsSpan().SequenceEqual(layout)
                || !CryptographicOperations.FixedTimeEquals(existing.IntentSha256, digest))
                return await FinishAsync(V8AdmissionResult.Conflict);
            return await FinishAsync(existing.IsExpired ? V8AdmissionResult.Expired : V8AdmissionResult.AlreadyBound);
        }

        if (await _db.Set<V8SaveOperationReceipt>().AnyAsync(x =>
            x.DeploymentId == plan.Scope.DeploymentId && x.VolumeId == plan.Scope.VolumeId
            && x.FileId == plan.Scope.FileId && x.SaveId == plan.SaveId, ct))
            return await FinishAsync(V8AdmissionResult.Conflict);

        // Count retained independently of active status. Expiry is not evidence that a late
        // immutable PUT cannot finish, so it must not release the retained charge.
        // The authority lock also serializes receipt publication. An admitted
        // receipt is inserted only with its verified descriptor publication;
        // the alternate reservation/publish path cannot share an admission key.
        // A completed save is not in flight, but its anchor and objects remain
        // retained (including any delayed identical immutable creates).
        var receipts = _db.Set<V8SaveOperationReceipt>();
        var active = all.Where(x => !x.IsExpired && !receipts.Any(r =>
            r.DeploymentId == x.DeploymentId && r.VolumeId == x.VolumeId
            && r.FileId == x.FileId && r.SaveId == x.SaveId
            && r.OwnerId == x.OwnerId && r.KeyEpoch == x.KeyEpoch
            && r.ExpectedGeneration == x.ExpectedGeneration
            && r.CompletedGeneration == x.ExpectedGeneration + 1));
        if (await all.CountAsync(ct) >= _limits.RetainedCount
            || bytes > _limits.RetainedBytes - await all.SumAsync(x => x.ReservedBytes, ct)
            || await active.CountAsync(ct) >= _limits.ActiveCount
            || bytes > _limits.ActiveBytes - await active.SumAsync(x => x.ReservedBytes, ct))
            return await FinishAsync(V8AdmissionResult.Capacity);
        var row = new V8UploadAdmissionRecord
        {
            DeploymentId = plan.Scope.DeploymentId, VolumeId = plan.Scope.VolumeId, FileId = plan.Scope.FileId,
            SaveId = plan.SaveId, OwnerId = owner, KeyEpoch = plan.Scope.KeyEpoch, ExpectedGeneration = plan.ExpectedGeneration,
            ChunkCount = count, ReservedBytes = bytes, ChunkLayout = layout, IntentSha256 = digest,
            ExpiresAtUnixMilliseconds = checked(now + (long)_lifetime.TotalMilliseconds),
        };
        _db.Add(row);
        try
        {
            await _db.SaveChangesAsync(ct);
            await transaction.CommitAsync(ct);
        }
        finally { _db.Entry(row).State = EntityState.Detached; }
        return V8AdmissionResult.Bound;
    }

    internal async Task<V8AdmissionResult> BindOrdinalAsync(V8AdmissionOrdinal request, string owner, CancellationToken ct = default)
    {
        if (request is null || !Valid(request.Scope, request.SaveId, owner)
            || request.Ordinal is < 0 or >= V8StagedObjectManifest.MaxChunks
            || request.Length is < 1 or > V8StagedObjectManifest.MaxChunkBytes || request.Sha256 is not { Length: 32 })
            return V8AdmissionResult.Invalid;

        byte[] hash = request.Sha256.ToArray();
        RequireStandalone();
        await using var transaction = await _db.Database.BeginTransactionAsync(ct);
        if (!await LockCanonicalAuthorityAsync(request.Scope, owner, ct)) return V8AdmissionResult.Denied;
        var anchor = await Find(request.Scope, request.SaveId).SingleOrDefaultAsync(ct);
        if (anchor is null || anchor.OwnerId != owner || anchor.KeyEpoch != request.Scope.KeyEpoch)
            return V8AdmissionResult.Conflict;
        if (anchor.IsExpired) return V8AdmissionResult.Expired;
        if (anchor.ExpiresAtUnixMilliseconds <= _clock.GetUtcNow().ToUnixTimeMilliseconds())
        {
            await Find(request.Scope, request.SaveId).ExecuteUpdateAsync(u => u.SetProperty(x => x.IsExpired, true), ct);
            await transaction.CommitAsync(ct);
            return V8AdmissionResult.Expired;
        }
        if (!await IsCurrentGenerationAsync(request.Scope, anchor.ExpectedGeneration, ct))
            return V8AdmissionResult.StaleGeneration;
        if (request.Ordinal >= anchor.ChunkCount || anchor.ChunkLayout.Length != anchor.ChunkCount * sizeof(int)
            || BinaryPrimitives.ReadInt32LittleEndian(anchor.ChunkLayout.AsSpan(request.Ordinal * sizeof(int))) != request.Length)
            return V8AdmissionResult.Conflict;

        var existing = await _db.Set<V8UploadOrdinalRecord>().AsNoTracking().SingleOrDefaultAsync(
            x => x.DeploymentId == request.Scope.DeploymentId && x.VolumeId == request.Scope.VolumeId
                && x.FileId == request.Scope.FileId && x.SaveId == request.SaveId && x.Ordinal == request.Ordinal, ct);
        if (existing is not null)
            return existing.Length == request.Length && CryptographicOperations.FixedTimeEquals(existing.CiphertextSha256, hash)
                ? V8AdmissionResult.AlreadyBound : V8AdmissionResult.Conflict;

        var row = new V8UploadOrdinalRecord
        {
            DeploymentId = request.Scope.DeploymentId, VolumeId = request.Scope.VolumeId, FileId = request.Scope.FileId,
            SaveId = request.SaveId, Ordinal = request.Ordinal, Length = request.Length, CiphertextSha256 = hash,
        };
        _db.Add(row);
        try
        {
            await _db.SaveChangesAsync(ct);
            await transaction.CommitAsync(ct);
        }
        finally { _db.Entry(row).State = EntityState.Detached; }
        return V8AdmissionResult.Bound;
    }

    // Called only by the descriptor store after its first-operation canonical authority lock,
    // sharing the actual committing context, never by the storage provider.
    internal async Task<V8AdmissionResult> CheckPublicationLockedAsync(AppDbContext db, V8AdmissionPlan plan,
        string owner, V8StagedObjectManifest manifest, bool completed, CancellationToken ct)
    {
        if (!ReferenceEquals(db, _db) || db.Database.CurrentTransaction is null)
            throw new InvalidOperationException("Publication requires the admission database and authority transaction.");
        var lookup = Find(plan.Scope, plan.SaveId);
        var anchor = await lookup.SingleOrDefaultAsync(ct);
        if (anchor is null || anchor.OwnerId != owner || anchor.KeyEpoch != plan.Scope.KeyEpoch
            || anchor.ExpectedGeneration != plan.ExpectedGeneration || anchor.ChunkCount != manifest.Chunks.Length
            || anchor.ChunkCount != plan.CiphertextLengths.Count
            || anchor.ChunkLayout.Length != anchor.ChunkCount * sizeof(int)
            || !CryptographicOperations.FixedTimeEquals(anchor.IntentSha256, IntentDigest(plan)))
            return V8AdmissionResult.Conflict;

        var rows = await db.Set<V8UploadOrdinalRecord>().AsNoTracking().Where(x =>
            x.DeploymentId == anchor.DeploymentId && x.VolumeId == anchor.VolumeId
            && x.FileId == anchor.FileId && x.SaveId == anchor.SaveId).OrderBy(x => x.Ordinal)
            .Take(V8StagedObjectManifest.MaxChunks + 1).ToListAsync(ct);
        if (rows.Count != anchor.ChunkCount) return V8AdmissionResult.Conflict;
        long total = 0;
        for (int i = 0; i < rows.Count; i++)
        {
            var actual = rows[i];
            var expected = manifest.Chunks[i];
            if (actual.Ordinal != i || actual.Length != expected.Length || actual.Length != plan.CiphertextLengths[i]
                || actual.Length != BinaryPrimitives.ReadInt32LittleEndian(anchor.ChunkLayout.AsSpan(i * sizeof(int)))
                || !CryptographicOperations.FixedTimeEquals(actual.CiphertextSha256, expected.Sha256))
                return V8AdmissionResult.Conflict;
            total += actual.Length;
        }
        if (total != anchor.ReservedBytes) return V8AdmissionResult.Conflict;
        if (!completed && (anchor.IsExpired || anchor.ExpiresAtUnixMilliseconds <= _clock.GetUtcNow().ToUnixTimeMilliseconds()))
        {
            if (!anchor.IsExpired)
                await lookup.ExecuteUpdateAsync(u => u.SetProperty(x => x.IsExpired, true), ct);
            return V8AdmissionResult.Expired;
        }
        return V8AdmissionResult.Bound;
    }

    internal static Task<bool> ExistsAsync(AppDbContext db, V8SaveOperationIntent intent, CancellationToken ct)
        => db.Set<V8UploadAdmissionRecord>().AnyAsync(x => x.DeploymentId == intent.Scope.DeploymentId
            && x.VolumeId == intent.Scope.VolumeId && x.FileId == intent.Scope.FileId && x.SaveId == intent.SaveId, ct);

    private static byte[] IntentDigest(V8AdmissionPlan plan)
    {
        var dek = plan.Dek with { EncodedEnvelope = plan.Dek.EncodedEnvelope.ToArray() };
        if (plan.NamespaceRecord is { } named)
            return SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(new SignedNamedIntent(
                "cista-v8-upload-admission/3", plan.EncryptedMetadata.ToArray(), dek, plan.OwnerProof!,
                V8AtomicNamedCreate.Digest(named))));
        return SHA256.HashData(plan.OwnerProof is { } proof
            ? JsonSerializer.SerializeToUtf8Bytes(new SignedIntent(
                "cista-v8-upload-admission/2", plan.EncryptedMetadata.ToArray(), dek, proof))
            : JsonSerializer.SerializeToUtf8Bytes(new Intent(
                "cista-v8-upload-admission/1", plan.EncryptedMetadata.ToArray(), dek)));
    }

    private sealed record SignedNamedIntent(string Format, byte[] EncryptedMetadata, V8FileDekRecord Dek,
        V8ConferredFileProof OwnerProof, byte[] NamespaceDigest);

    private sealed record SignedIntent(string Format, byte[] EncryptedMetadata, V8FileDekRecord Dek,
        V8ConferredFileProof OwnerProof);

    // First statement in the transaction: same canonical authority row fence as descriptor
    // publication. Never put any S3/local provider operation inside this transaction.
    private async Task<bool> LockCanonicalAuthorityAsync(V8FileDekContext s, string owner, CancellationToken ct)
        => await _db.V8VolumeAuthorities.Where(x => x.DeploymentId == s.DeploymentId && x.VolumeId == s.VolumeId
            && x.OwnerId == owner && x.KeyEpoch == s.KeyEpoch && !x.IsRetired
            && x.ProtocolVersion == V8VolumeBootstrap.ProtocolVersion && x.CatalogRevision.HasValue
            && x.OwnerPasswordWrappedGroupKey != null)
            .ExecuteUpdateAsync(u => u.SetProperty(x => x.CatalogRevision, x => x.CatalogRevision), ct) == 1
            && !await V8RootUnlinkVisibility.ExistsAsync(_db, s, ct)
            && !await V8DeltaCommittedStore.UncompletedOverlay(_db, s).AnyAsync(ct)
            && !await V8DeltaCommittedStore.RetainedDrafts(_db, s).AnyAsync(ct)
            && !await V8DeltaCommittedStore.RetainedAdmissions(_db, s).AnyAsync(r => !r.Committed, ct);

    private async Task<bool> IsCurrentGenerationAsync(V8FileDekContext scope, long generation, CancellationToken ct)
    {
        var result = await _db.Set<V8FileDescriptorRecord>().AsNoTracking()
            .Where(x => x.DeploymentId == scope.DeploymentId && x.VolumeId == scope.VolumeId && x.FileId == scope.FileId)
            .Select(x => new { x.Generation, x.KeyEpoch, Staged = x.ObjectManifest != null }).SingleOrDefaultAsync(ct);
        return result is null ? generation == 0 : result.KeyEpoch == scope.KeyEpoch
            && result.Generation == generation && result.Staged;
    }

    private IQueryable<V8UploadAdmissionRecord> Volume(V8FileDekContext s)
        => _db.Set<V8UploadAdmissionRecord>().AsNoTracking()
            .Where(x => x.DeploymentId == s.DeploymentId && x.VolumeId == s.VolumeId);

    private IQueryable<V8UploadAdmissionRecord> Find(V8FileDekContext s, Guid save)
        => Volume(s).Where(x => x.FileId == s.FileId && x.SaveId == save);

    private void RequireStandalone()
    {
        if (_db.ChangeTracker.HasChanges() || _db.Database.CurrentTransaction is not null
            || System.Transactions.Transaction.Current is not null)
            throw new InvalidOperationException("V8 upload admission needs a clean standalone unit of work.");
    }

    private static bool Valid(V8FileDekContext? scope, Guid save, string? owner)
        => scope is not null && scope.DeploymentId != Guid.Empty && scope.VolumeId != Guid.Empty
            && scope.FileId != Guid.Empty && scope.KeyEpoch > 0 && save != Guid.Empty
            && owner is { Length: <= 256 } && !string.IsNullOrWhiteSpace(owner);

    private sealed record Intent(string Format, byte[] EncryptedMetadata, V8FileDekRecord Dek);
}
