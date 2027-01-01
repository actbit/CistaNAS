using System.Text.Json;
using System.Text.Json.Serialization;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Data.Sqlite;
using Npgsql;

namespace CistaNAS.Web.Services.V8;

internal enum V8BootstrapResult { Created, AlreadyCreated, Conflict, Invalid }

/// <summary>Dormant V8 bootstrap. Deployment and stable owner identity must come from trusted server context.</summary>
internal sealed class V8VolumeBootstrap(AppDbContext db)
{
    internal const int ProtocolVersion = V8OwnerPasswordBootstrap.ProtocolVersion;
    internal const long EmptyCatalogRevision = 0;

    internal async Task<V8BootstrapResult> CreateAsync(Guid deploymentId, string authenticatedOwnerId,
        Guid volumeId, V8OwnerPasswordWrap? wrap, CancellationToken ct = default)
    {
        if (deploymentId == Guid.Empty || volumeId == Guid.Empty || string.IsNullOrWhiteSpace(authenticatedOwnerId)
            || authenticatedOwnerId.Length > 256 || !V8OwnerPasswordBootstrap.HasSupportedWrap(wrap))
            return V8BootstrapResult.Invalid;

        if (db.ChangeTracker.HasChanges() || db.Database.CurrentTransaction is not null
            || System.Transactions.Transaction.Current is not null)
            throw new InvalidOperationException("V8 bootstrap requires a clean, standalone database unit of work.");

        // This DTO exclusively contains validated, bounded opaque metadata. Snapshot it before I/O.
        byte[] encoded = JsonSerializer.SerializeToUtf8Bytes(wrap);
        // A single parameterized INSERT is atomic on both providers. It neither flushes
        // unrelated tracked state nor conflicts with an already tracked authority instance.
        try
        {
            await db.Database.ExecuteSqlInterpolatedAsync($"""
                INSERT INTO "V8VolumeAuthorities"
                    ("DeploymentId", "VolumeId", "OwnerId", "ProtocolVersion", "KeyEpoch", "CatalogRevision",
                     "OwnerPasswordWrappedGroupKey", "IsRetired")
                VALUES ({deploymentId}, {volumeId}, {authenticatedOwnerId}, {ProtocolVersion}, {V8OwnerPasswordBootstrap.InitialKeyEpoch},
                        {EmptyCatalogRevision}, {encoded}, {false})
                """, ct);
            return V8BootstrapResult.Created;
        }
        catch (Exception ex) when (ex is SqliteException { SqliteExtendedErrorCode: 1555 }
            or PostgresException { SqlState: PostgresErrorCodes.UniqueViolation })
        {
            var existing = await db.V8VolumeAuthorities.AsNoTracking()
                .SingleOrDefaultAsync(v => v.DeploymentId == deploymentId && v.VolumeId == volumeId, ct);
            if (existing is null) throw;
            if (await db.Set<V8OwnerVolumeCreationProofRecord>().AsNoTracking().AnyAsync(p => p.DeploymentId == deploymentId && p.VolumeId == volumeId, ct))
                return V8BootstrapResult.Conflict; // signed creation can be replayed only with the exact proof
            return existing is { IsRetired: false, ProtocolVersion: ProtocolVersion,
                       OwnerPasswordWrappedGroupKey: { } persisted }
                   && string.Equals(existing.OwnerId, authenticatedOwnerId, StringComparison.Ordinal)
                   && persisted.AsSpan().SequenceEqual(encoded)
                ? V8BootstrapResult.AlreadyCreated : V8BootstrapResult.Conflict;
        }
    }

    private static readonly JsonSerializerOptions StrictProof = new()
    { AllowDuplicateProperties = false, UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, MaxDepth = 8 };

    /// <summary>Not an HTTP activation. Atomically publish the exact initial authority
    /// and signed statement; only a separately independently pinned owner may sign.</summary>
    internal Task<V8BootstrapResult> CreateSignedAsync(Guid deploymentId, string authenticatedOwnerId,
        Guid volumeId, V8SlotSignerPin independentlyPinnedOwner, V8SignedOwnerVolumeBootstrap? request, CancellationToken ct = default)
        => CreateSignedCoreAsync(deploymentId, authenticatedOwnerId, volumeId, independentlyPinnedOwner, request, null, ct);

    // In the live prepared PostgreSQL profile, the exact active claim and the
    // independently pinned prior owner set constrain every new authority.
    // The claim-row lock and the volume-count check share the insert transaction.
    internal Task<V8BootstrapResult> CreateSignedUnderActiveClaimAsync(V8PostgreSqlWriterAdmission.State active,
        IReadOnlyList<V8QuiescedLocalPair.VolumeCut> claimPins, string authenticatedOwnerId, Guid volumeId,
        V8SlotSignerPin independentlyPinnedOwner, V8SignedOwnerVolumeBootstrap? request, CancellationToken ct = default)
    {
        if (!db.Database.IsNpgsql() || active.WriterId is null || active.DeploymentId == Guid.Empty
            || V8PostgreSqlWriterAdmission.OwnerSetDigest(claimPins) != active.VerifiedOwnerSetSha256
            || !claimPins.Any(c => c.Expected.DeploymentId == active.DeploymentId && c.IndependentlyPinnedOwner == independentlyPinnedOwner)
            || authenticatedOwnerId != independentlyPinnedOwner.UserId) return Task.FromResult(V8BootstrapResult.Invalid);
        return CreateSignedCoreAsync(active.DeploymentId, authenticatedOwnerId, volumeId, independentlyPinnedOwner, request, active, ct);
    }

    /// <summary>Offline commissioning of the first independently pinned owner.
    /// Only an empty, unclaimed PostgreSQL deployment (or its one exact replay).
    /// The caller separately establishes stopped writers and an unmarked provider.</summary>
    internal Task<V8BootstrapResult> CreateFirstSignedAsync(Guid deploymentId, string expectedOwnerId, Guid volumeId,
        V8SlotSignerPin independentPin, V8SignedOwnerVolumeBootstrap? request, CancellationToken ct)
        => !db.Database.IsNpgsql() ? Task.FromResult(V8BootstrapResult.Invalid)
            : CreateSignedCoreAsync(deploymentId, expectedOwnerId, volumeId, independentPin, request, null, ct, firstOnly: true);

    internal async Task<V8BootstrapResult> CreateFirstSignedUnderStandardLocalClaimAsync(
        V8StandardLocalEmptyLifecycle.FirstOwnerContext local, string authenticatedOwnerId, Guid volumeId,
        V8SlotSignerPin independentPin, V8SignedOwnerVolumeBootstrap? request, CancellationToken ct = default)
    {
        if (!db.Database.IsSqlite() || authenticatedOwnerId != independentPin.UserId)
            return V8BootstrapResult.Invalid;
        using var lease = local.Claim.Drain.TryEnter();
        if (lease is null || !await V8StandardLocalEmptyLifecycle.CheckFirstOwnerContextAsync(local, db, ct))
            return V8BootstrapResult.Conflict;
        return await CreateSignedCoreAsync(local.Claim.Active.DeploymentId, authenticatedOwnerId, volumeId,
            independentPin, request, null, ct, localFirst: local);
    }

    // A fresh setup submits only public enrollment and a signed encrypted wrap.
    // Do not persist an enrollment alone: it would prevent the ordinary empty
    // claim from closing after an interrupted first-volume setup.
    internal async Task<V8BootstrapResult> CreateFirstSignedWithEnrollmentUnderStandardLocalClaimAsync(
        V8StandardLocalEmptyLifecycle.FirstOwnerContext local, string authenticatedOwnerId, Guid volumeId,
        V8SlotSignerPin independentPin, V8IdentityEnrollment? enrollment, V8SignedOwnerVolumeBootstrap? request,
        CancellationToken ct = default)
    {
        if (!db.Database.IsSqlite() || authenticatedOwnerId != independentPin.UserId
            || enrollment?.Card is null || enrollment.Salt?.Length != 32
            || enrollment.Card.SigningPublicKey?.Length != 1952 || enrollment.Signature?.Length != 3309)
            return V8BootstrapResult.Invalid;
        var snapshot = enrollment with
        {
            Card = enrollment.Card with { SigningPublicKey = enrollment.Card.SigningPublicKey.ToArray() },
            Salt = enrollment.Salt.ToArray(),
            Signature = enrollment.Signature.ToArray(),
        };
        Guid deployment = local.Claim.Active.DeploymentId;
        if (!V8IdentityEnrollmentProof.Verify(snapshot, deployment, authenticatedOwnerId)
            || !V8ContactIdentity.TryConfirmPin(snapshot.Card, deployment, authenticatedOwnerId, independentPin.Fingerprint, out _))
            return V8BootstrapResult.Invalid;
        using var lease = local.Claim.Drain.TryEnter();
        if (lease is null || !await V8StandardLocalEmptyLifecycle.CheckFirstOwnerContextAsync(local, db, ct))
            return V8BootstrapResult.Conflict;
        return await CreateSignedCoreAsync(deployment, authenticatedOwnerId, volumeId, independentPin, request,
            null, ct, localFirst: local, firstEnrollment: snapshot);
    }

    private static bool ExactEnrollment(V8IdentityEnrollment current, V8IdentityEnrollment proposed) =>
        current.DerivationVersion == proposed.DerivationVersion
        && current.Card.DeploymentId == proposed.Card.DeploymentId && current.Card.UserId == proposed.Card.UserId
        && string.Equals(current.Card.Fingerprint, proposed.Card.Fingerprint, StringComparison.OrdinalIgnoreCase)
        && current.Card.SigningPublicKey.AsSpan().SequenceEqual(proposed.Card.SigningPublicKey)
        && current.Salt.AsSpan().SequenceEqual(proposed.Salt) && current.Signature.AsSpan().SequenceEqual(proposed.Signature);

    internal async Task<V8BootstrapResult> CreateSignedUnderStandardLocalActiveClaimAsync(
        V8StandardLocalVerifiedLifecycle.ActiveOwnerContext local, string authenticatedOwnerId, Guid volumeId,
        V8SlotSignerPin independentPin, V8SignedOwnerVolumeBootstrap? request, CancellationToken ct = default)
    {
        if (!db.Database.IsSqlite() || authenticatedOwnerId != independentPin.UserId
            || local.Claim.Active.WriterId is null || local.Claim.Active.DeploymentId == Guid.Empty)
            return V8BootstrapResult.Invalid;
        using var lease = local.Claim.Drain.TryEnter();
        if (lease is null) return V8BootstrapResult.Conflict;
        string location = await V8StandardLocalEmptyLifecycle.RequireContextAsync(local.Layout, local.Legacy, local.Objects, db, ct);
        if (location != local.Claim.Active.StorageIdentitySha256
            || V8StandardLocalVerifiedLifecycle.OwnerSetDigest(local.PriorCuts, local.Claim.Active.DeploymentId)
                != local.Claim.Active.VerifiedOwnerSetSha256)
            return V8BootstrapResult.Conflict;
        return await CreateSignedCoreAsync(local.Claim.Active.DeploymentId, authenticatedOwnerId, volumeId,
            independentPin, request, null, ct, localActive: local);
    }

    private async Task<V8BootstrapResult> CreateSignedCoreAsync(Guid deploymentId, string authenticatedOwnerId,
        Guid volumeId, V8SlotSignerPin independentlyPinnedOwner, V8SignedOwnerVolumeBootstrap? request,
        V8PostgreSqlWriterAdmission.State? active, CancellationToken ct, bool firstOnly = false,
        V8StandardLocalEmptyLifecycle.FirstOwnerContext? localFirst = null,
        V8StandardLocalVerifiedLifecycle.ActiveOwnerContext? localActive = null, V8IdentityEnrollment? firstEnrollment = null)
    {
        if (deploymentId == Guid.Empty || volumeId == Guid.Empty || string.IsNullOrWhiteSpace(authenticatedOwnerId)
            || authenticatedOwnerId.Length > 256 || independentlyPinnedOwner.UserId != authenticatedOwnerId
            || request?.Proof is not { } proof || proof.WrapSha256 is not { Length: 32 } || proof.Signature is not { Length: V8SlotSignatures.SignatureLength }
            || !V8OwnerPasswordBootstrap.HasSupportedWrap(request.PasswordWrap)) return V8BootstrapResult.Invalid;
        if (db.ChangeTracker.HasChanges() || db.Database.CurrentTransaction is not null || System.Transactions.Transaction.Current is not null)
            throw new InvalidOperationException("Signed V8 bootstrap requires a clean standalone database unit of work.");
        var snapshot = new V8SignedOwnerVolumeBootstrap(V8OwnerVolumeCreationVerification.SnapshotWrap(request.PasswordWrap),
            proof with { WrapSha256 = proof.WrapSha256.ToArray(), Signature = proof.Signature.ToArray() });
        var expected = new V8OwnerBootstrapScope(deploymentId, volumeId, authenticatedOwnerId, ProtocolVersion, 1);
        var registry = new V8SigningIdentityRegistry(db);
        var enrollment = firstEnrollment ?? await registry.ReadOwnAsync(deploymentId, authenticatedOwnerId, ct);
        if (enrollment is null || !V8OwnerVolumeCreationVerification.Verify(snapshot, expected, independentlyPinnedOwner, enrollment.Card))
            return V8BootstrapResult.Invalid;
        byte[] encoded = JsonSerializer.SerializeToUtf8Bytes(snapshot.PasswordWrap);
        byte[] encodedProof = JsonSerializer.SerializeToUtf8Bytes(snapshot.Proof);
        if (encoded.Length > 1024 || encodedProof.Length > 8192) return V8BootstrapResult.Invalid;
        await using (var tx = await db.Database.BeginTransactionAsync(ct))
        {
            try
            {
                if (firstOnly || localFirst is not null)
                {
                    // Serialize with all authority and durable admission writes. No
                    // writer claim is created or reset by commissioning.
                    if (firstOnly)
                    {
                        await db.Database.ExecuteSqlRawAsync("""LOCK TABLE "ServerVolumeCanonicalDeployments", "V8LocalWriterAdmissions", "V8OwnerVolumeCreationProofs", "V8VolumeAuthorities" IN SHARE ROW EXCLUSIVE MODE""", ct);
                        if (await db.Set<V8LocalWriterAdmissionRecord>().AsNoTracking().AnyAsync(ct)) return V8BootstrapResult.Conflict;
                    }
                    else if (!await V8StandardLocalEmptyLifecycle.ConfirmFirstOwnerClaimInTransactionAsync(localFirst!, db,
                        authenticatedOwnerId, ct, allowUnenrolled: firstEnrollment is not null)) return V8BootstrapResult.Conflict;
                    if (await db.Set<ServerVolumeCanonicalDeploymentRecord>().AsNoTracking().AnyAsync(ct)
                        || !await db.Users.AsNoTracking().AnyAsync(u => u.Id == authenticatedOwnerId, ct))
                        return V8BootstrapResult.Conflict;
                    int count = await db.V8VolumeAuthorities.AsNoTracking().Take(2).CountAsync(ct);
                    // A combined first-owner transaction accepts either a demonstrably
                    // empty set or the exact complete replay. It never repairs an
                    // enrollment-only or authority-only partial state on its own.
                    if (firstEnrollment is not null)
                    {
                        var priorEnrollment = await registry.ReadOwnAsync(deploymentId, authenticatedOwnerId, ct);
                        if ((count == 0 && priorEnrollment is not null) || (count != 0
                            && (priorEnrollment is null || !ExactEnrollment(priorEnrollment, firstEnrollment))))
                            return V8BootstrapResult.Conflict;
                    }
                    if (count != 0)
                    {
                        if (count != 1 || !await db.V8VolumeAuthorities.AsNoTracking().AnyAsync(v => v.DeploymentId == deploymentId
                            && v.VolumeId == volumeId && v.CatalogRevision == EmptyCatalogRevision, ct)
                            || await db.Set<V8OwnerVolumeCreationProofRecord>().AsNoTracking().Take(2).CountAsync(ct) != 1)
                            return V8BootstrapResult.Conflict;
                        return await SignedReplayAsync(deploymentId, volumeId, authenticatedOwnerId, encoded, encodedProof, ct);
                    }
                    if (await db.Set<V8OwnerVolumeCreationProofRecord>().AsNoTracking().AnyAsync(ct))
                        return V8BootstrapResult.Conflict;
                    if (firstEnrollment is not null)
                    {
                        // Same transaction as both authority rows below. No
                        // EF-tracked enrollment can escape a rollback.
                        var identity = firstEnrollment.Card;
                        string fingerprint = V8SlotSignatures.GetFingerprint(identity.SigningPublicKey);
                        await db.Database.ExecuteSqlInterpolatedAsync($"""
                            INSERT INTO "V8SigningIdentities"
                                ("DeploymentId", "UserId", "DerivationVersion", "Salt", "SigningPublicKey", "Fingerprint", "EnrollmentSignature")
                            VALUES ({deploymentId}, {authenticatedOwnerId}, {firstEnrollment.DerivationVersion}, {firstEnrollment.Salt},
                                {identity.SigningPublicKey}, {fingerprint}, {firstEnrollment.Signature})
                            """, ct);
                    }
                }
                if (localActive is not null)
                {
                    if (!await V8StandardLocalVerifiedLifecycle.ConfirmActiveOwnerClaimInTransactionAsync(localActive, db, independentlyPinnedOwner, ct))
                        return V8BootstrapResult.Conflict;
                    if (await db.V8VolumeAuthorities.AsNoTracking().AnyAsync(v => v.DeploymentId == deploymentId && v.VolumeId == volumeId, ct))
                        return await SignedReplayAsync(deploymentId, volumeId, authenticatedOwnerId, encoded, encodedProof, ct);
                    if (await db.V8VolumeAuthorities.AsNoTracking().CountAsync(ct) >= localActive.MaximumVolumes)
                        return V8BootstrapResult.Conflict;
                }
                if (active is not null)
                {
                    if (await V8PostgreSqlWriterAdmission.LockActiveDbAsync(db, active, ct) != 1) return V8BootstrapResult.Conflict;
                    if (await db.V8VolumeAuthorities.AsNoTracking().AnyAsync(v => v.DeploymentId == deploymentId && v.VolumeId == volumeId, ct))
                        return await SignedReplayAsync(deploymentId, volumeId, authenticatedOwnerId, encoded, encodedProof, ct);
                    if (await db.V8VolumeAuthorities.AsNoTracking().CountAsync(ct) >= V8QuiescedLocalPair.MaxPairedVolumes)
                        return V8BootstrapResult.Conflict;
                }
                await db.Database.ExecuteSqlInterpolatedAsync($"""
                    INSERT INTO "V8VolumeAuthorities"
                        ("DeploymentId", "VolumeId", "OwnerId", "ProtocolVersion", "KeyEpoch", "CatalogRevision",
                         "OwnerPasswordWrappedGroupKey", "IsRetired")
                    VALUES ({deploymentId}, {volumeId}, {authenticatedOwnerId}, {ProtocolVersion}, {V8OwnerPasswordBootstrap.InitialKeyEpoch},
                            {EmptyCatalogRevision}, {encoded}, {false})
                    """, ct);
                await db.Database.ExecuteSqlInterpolatedAsync($"""
                    INSERT INTO "V8OwnerVolumeCreationProofs" ("DeploymentId", "VolumeId", "Proof")
                    VALUES ({deploymentId}, {volumeId}, {encodedProof})
                    """, ct);
                await tx.CommitAsync(ct);
                return V8BootstrapResult.Created;
            }
            catch (Exception ex) when (ex is SqliteException { SqliteExtendedErrorCode: 1555 }
                or PostgresException { SqlState: PostgresErrorCodes.UniqueViolation })
            {
                await tx.RollbackAsync(ct);
                if (firstOnly || localFirst is not null || localActive is not null) return V8BootstrapResult.Conflict;
            }
        }
        return await SignedReplayAsync(deploymentId, volumeId, authenticatedOwnerId, encoded, encodedProof, ct);
    }

    private async Task<V8BootstrapResult> SignedReplayAsync(Guid deploymentId, Guid volumeId, string authenticatedOwnerId,
        byte[] encoded, byte[] encodedProof, CancellationToken ct)
    {
        var current = await db.V8VolumeAuthorities.AsNoTracking().SingleOrDefaultAsync(v => v.DeploymentId == deploymentId && v.VolumeId == volumeId, ct);
        var stored = await db.Set<V8OwnerVolumeCreationProofRecord>().AsNoTracking().SingleOrDefaultAsync(v => v.DeploymentId == deploymentId && v.VolumeId == volumeId, ct);
        return current is { IsRetired: false, ProtocolVersion: ProtocolVersion, KeyEpoch: 1, OwnerPasswordWrappedGroupKey: { } wrap }
            && current.OwnerId == authenticatedOwnerId && wrap.AsSpan().SequenceEqual(encoded)
            && stored is not null && stored.Proof.AsSpan().SequenceEqual(encodedProof)
            ? V8BootstrapResult.AlreadyCreated : V8BootstrapResult.Conflict;
    }

    internal async Task<bool> VerifyCreationProofAsync(Guid deploymentId, Guid volumeId, V8SlotSignerPin pin, CancellationToken ct)
        => await ReadVerifiedCreationAsync(deploymentId, volumeId, pin, ct) is not null;

    internal async Task<V8SignedOwnerVolumeBootstrap?> ReadVerifiedCreationAsync(Guid deploymentId, Guid volumeId, V8SlotSignerPin pin, CancellationToken ct)
    {
        var encoded = await db.Set<V8OwnerVolumeCreationProofRecord>().AsNoTracking().Where(v => v.DeploymentId == deploymentId && v.VolumeId == volumeId)
            .Select(v => v.Proof).SingleOrDefaultAsync(ct);
        if (encoded is not { Length: >= 1 and <= 8192 }) return null;
        V8OwnerVolumeCreationProof? proof;
        try { proof = JsonSerializer.Deserialize<V8OwnerVolumeCreationProof>(encoded, StrictProof); }
        catch (JsonException) { return null; }
        var wrap = await ReadOwnAsync(deploymentId, pin.UserId, volumeId, ct);
        var owner = await new V8SigningIdentityRegistry(db).ReadOwnAsync(deploymentId, pin.UserId, ct);
        if (proof is null || wrap is null || owner is null) return null;
        var signed = new V8SignedOwnerVolumeBootstrap(wrap, proof);
        return V8OwnerVolumeCreationVerification.Verify(signed, new(deploymentId, volumeId, pin.UserId, ProtocolVersion, 1), pin, owner.Card) ? signed : null;
    }

    internal const int OwnerPageLimit = 64;

    internal async Task<(Guid[] VolumeIds, Guid? NextAfter)> ListOwnAsync(Guid deploymentId,
        string authenticatedOwnerId, Guid? after, int limit, CancellationToken ct = default)
    {
        if (deploymentId == Guid.Empty || string.IsNullOrWhiteSpace(authenticatedOwnerId)
            || after == Guid.Empty || limit is < 1 or > OwnerPageLimit)
            throw new ArgumentException("Invalid V8 owner volume page scope.");
        var query = db.V8VolumeAuthorities.AsNoTracking()
            .Where(v => v.DeploymentId == deploymentId && v.OwnerId == authenticatedOwnerId
                && v.ProtocolVersion == ProtocolVersion && v.KeyEpoch == V8OwnerPasswordBootstrap.InitialKeyEpoch
                && v.CatalogRevision.HasValue && !v.IsRetired && v.OwnerPasswordWrappedGroupKey != null);
        if (after is Guid cursor)
            query = query.Where(v => v.VolumeId.CompareTo(cursor) > 0);
        var ids = await query.OrderBy(v => v.VolumeId).Select(v => v.VolumeId).Take(limit + 1).ToArrayAsync(ct);
        return ids.Length > limit ? (ids[..limit], ids[limit - 1]) : (ids, null);
    }

    internal async Task<V8OwnerPasswordWrap?> ReadOwnAsync(Guid deploymentId, string authenticatedOwnerId,
        Guid volumeId, CancellationToken ct = default)
    {
        var encoded = await db.V8VolumeAuthorities.AsNoTracking()
            .Where(v => v.DeploymentId == deploymentId && v.VolumeId == volumeId
                && v.OwnerId == authenticatedOwnerId && v.ProtocolVersion == ProtocolVersion
                && v.KeyEpoch == V8OwnerPasswordBootstrap.InitialKeyEpoch && v.CatalogRevision.HasValue && !v.IsRetired)
            .Select(v => v.OwnerPasswordWrappedGroupKey).SingleOrDefaultAsync(ct);
        return encoded is null ? null : JsonSerializer.Deserialize<V8OwnerPasswordWrap>(encoded);
    }

}
