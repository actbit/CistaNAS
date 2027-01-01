using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using CistaNAS.Shared.Crypto.V7;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

internal sealed record V8ReceivedVolumeHint(Guid VolumeId, string OwnerId, int KeyEpoch);
internal sealed record V8ReceivedVolumeHintPage(V8ReceivedVolumeHint[] Items, int? NextOffset);

internal sealed record V8ReceivedFileHint(Guid FileId, long ContentGeneration);
internal sealed record V8ReceivedFileHintPage(V8ReceivedFileHint[] Items, int? NextOffset);

internal enum V8AttachResult { Added, AlreadyAttached, Denied, LimitReached, Conflict }

/// <summary>Internal recipient slot registry. Does not expose HTTP routes.</summary>
internal sealed class V8VolumeSlotRegistry(AppDbContext db, V8StandardLocalControlPlane? standard = null)
{
    internal async Task<bool> DefineAsync(string authenticatedRecipientId, Guid expectedDeploymentId,
        V8SlotPolicy policy, byte[] policySignature, V8SlotSignerPin trustedRecipient,
        byte[] recipientSigningPublicKey, byte[] slotEncryptionPublicKey,
        IReadOnlyList<V8SignedUserSetEntry> entries, CancellationToken ct = default)
    {
        RequireIdentity(authenticatedRecipientId);
        if (!string.Equals(authenticatedRecipientId, policy.RecipientId, StringComparison.Ordinal)
            || !V8SlotSignatures.VerifyPolicy(policy, policySignature, trustedRecipient, recipientSigningPublicKey,
                expectedDeploymentId, policy.SlotId, minimumPolicyGeneration: 1)
            || policy.Generation != 1 || !V8SlotSignatures.MatchesSlotEncryptionKey(policy, slotEncryptionPublicKey)
            || entries.Count != policy.Owners.Count
            || entries.Select(e => e.UserId).Distinct(StringComparer.Ordinal).Count() != entries.Count
            || entries.Any(e => !V8SlotSignatures.VerifyUserSetEntry(policy, e, trustedRecipient, recipientSigningPublicKey)))
            return false;
        ValidatePublicKey(slotEncryptionPublicKey);

        Guid slotId = policy.SlotId;
        var row = new V8VolumeSlotRecord
        {
            SlotId = slotId, DeploymentId = policy.DeploymentId, PolicyGeneration = policy.Generation,
            PolicySignature = (byte[])policySignature.Clone(),
            RecipientId = authenticatedRecipientId, DerivationVersion = policy.DerivationVersion,
            Salt = (byte[])policy.DerivationSalt.Clone(), PublicKey = (byte[])slotEncryptionPublicKey.Clone(),
            PublicKeyFingerprint = Convert.ToHexString(SHA256.HashData(slotEncryptionPublicKey)),
            MaxVolumes = policy.MaxVolumes,
            AllowedOwners = entries.Select(e => new V8SlotAllowedOwner
            {
                SlotId = slotId, OwnerId = e.UserId,
                SigningFingerprint = e.Fingerprint.ToUpperInvariant(), EntrySignature = (byte[])e.Signature.Clone()
            }).ToList(),
        };
        await using var registrationTx = standard is null ? null : await db.Database.BeginTransactionAsync(ct);
        if (standard is not null && !await standard.LockAsync(db, expectedDeploymentId, ct)) return false;
        if (await db.V8VolumeSlots.AnyAsync(s => s.SlotId == slotId, ct)) return false;
        if (standard is not null && await db.V8VolumeSlots.CountAsync(ct) >= V8StoppedControlPlaneVerifier.MaxSlots)
            return false;
        db.Add(row);
        try
        {
            await db.SaveChangesAsync(ct);
            if (registrationTx is not null) await registrationTx.CommitAsync(ct);
        }
        catch (DbUpdateException)
        {
            db.ChangeTracker.Clear();
            if (await db.V8VolumeSlots.AnyAsync(s => s.SlotId == slotId, ct)) return false;
            throw;
        }
        db.ChangeTracker.Clear();
        return true;
    }

    // Candidate: changes future policy while retaining the exact policy bound to
    // each existing live grant. All publication uses one admitted claim transaction.
    internal async Task<bool> UpdateUnusedOwnAsync(string recipientId, Guid deploymentId,
        Guid slotId, int expectedGeneration, byte[] expectedDigest, V8ReceiverSlotRegistration proposed,
        V8SlotSignerPin pin, byte[] signingPublicKey, CancellationToken ct)
    {
        RequireIdentity(recipientId);
        var policy = proposed.Policy;
        if (standard is null || expectedGeneration < 1 || expectedGeneration == int.MaxValue
            || expectedDigest.Length != 32 || policy.Generation != expectedGeneration + 1
            || policy.SlotId != slotId || policy.RecipientId != recipientId
            || !V8SlotSignatures.VerifyPolicy(policy, proposed.PolicySignature, pin, signingPublicKey,
                deploymentId, slotId, expectedGeneration + 1)
            || !V8SlotSignatures.MatchesSlotEncryptionKey(policy, proposed.SlotEncryptionPublicKey)
            || proposed.UserSet.Count != policy.Owners.Count
            || proposed.UserSet.Select(e => e.UserId).Distinct(StringComparer.Ordinal).Count() != proposed.UserSet.Count
            || proposed.UserSet.Any(e => !V8SlotSignatures.VerifyUserSetEntry(policy, e, pin, signingPublicKey)))
            return false;
        ValidatePublicKey(proposed.SlotEncryptionPublicKey);

        await using var tx = await db.Database.BeginTransactionAsync(ct);
        if (!await standard.LockAsync(db, deploymentId, ct)) return false;
        var row = db.V8VolumeSlots.Where(s => s.DeploymentId == deploymentId && s.SlotId == slotId
            && s.RecipientId == recipientId && s.PolicyGeneration == expectedGeneration);
        if (await row.ExecuteUpdateAsync(u => u.SetProperty(s => s.VolumeCount, s => s.VolumeCount), ct) != 1)
            return false;
        // Counter alone is not sufficient. Validate the exact link set, including
        // retained tombstones, before referencing any new history row.
        var slotCount = await row.Select(s => s.VolumeCount).SingleAsync(ct);
        var links = await db.Set<V8SlotVolume>().AsNoTracking().Where(v => v.SlotId == slotId)
            .Take(V8StoppedControlPlaneVerifier.MaxLinks + 1).ToArrayAsync(ct);
        if (links.Length > V8StoppedControlPlaneVerifier.MaxLinks
            || links.Count(v => !v.IsRevoked) != slotCount || slotCount > policy.MaxVolumes
            || links.Any(v => v.IsRevoked && v.SignedEnvelope != null)) return false;
        var current = await ReadOwnAsync(recipientId, deploymentId, slotId, ct);
        if (current is null
            || !V8SlotSignatures.VerifyPolicy(current.Policy, current.PolicySignature, pin, signingPublicKey,
                deploymentId, slotId, expectedGeneration)
            || current.Policy.Generation != expectedGeneration
            || !CryptographicOperations.FixedTimeEquals(V8SlotSignatures.GetPolicyDigest(current.Policy), expectedDigest)
            || !V8SlotSignatures.MatchesSlotEncryptionKey(current.Policy, current.SlotEncryptionPublicKey)
            || current.UserSet.Any(e => !V8SlotSignatures.VerifyUserSetEntry(current.Policy, e, pin, signingPublicKey))
            || current.Policy.DerivationVersion != policy.DerivationVersion
            || !current.Policy.DerivationSalt.AsSpan().SequenceEqual(policy.DerivationSalt)
            || !current.SlotEncryptionPublicKey.AsSpan().SequenceEqual(proposed.SlotEncryptionPublicKey))
            return false;
        if (!V8SlotPolicyHistoryCodec.VerifyRegistration(current, deploymentId, slotId, pin, signingPublicKey))
            return false;
        var history = db.Set<V8SlotPolicyHistoryRecord>();
        var historySizes = await history.AsNoTracking().Select(h => new { h.SlotId, h.PolicyGeneration,
            Bytes = h.Registration.Length, DigestBytes = h.PolicySha256.Length })
            .Take(V8SlotPolicyHistoryCodec.MaxHistoryRecords + 1).ToArrayAsync(ct);
        if (historySizes.Length > V8SlotPolicyHistoryCodec.MaxHistoryRecords
            || historySizes.Any(h => h.Bytes is < 1 or > V8SlotPolicyHistoryCodec.MaxRecordBytes || h.DigestBytes != 32)
            || historySizes.Sum(h => (long)h.Bytes) > V8SlotPolicyHistoryCodec.MaxTotalHistoryBytes
            || historySizes.Any(h => h.SlotId == slotId && h.PolicyGeneration >= expectedGeneration)) return false;
        var identities = new V8SigningIdentityRegistry(db);
        var boundCurrent = new List<Guid>();
        var historical = new Dictionary<int, V8ReceiverSlotRegistration>();
        foreach (var link in links.Where(v => !v.IsRevoked))
        {
            ct.ThrowIfCancellationRequested();
            if (link.SignedEnvelope is not { Length: >= 1 and <= 65536 }) return false;
            V8SignedOwnerAttachment? signed;
            try { signed = JsonSerializer.Deserialize<V8SignedOwnerAttachment>(link.SignedEnvelope, HistoryEnvelopeJson); }
            catch (JsonException) { return false; }
            if (signed?.Attachment is not { } attachment || attachment.OwnerId != link.OwnerId
                || attachment.RecipientId != recipientId || signed.Signature is not { Length: 3309 }
                || attachment.SlotPolicySha256 is not { Length: 32 }
                || !V8SlotGroupKeyEnvelope.HasSupportedShape(attachment.EncryptedKeyEnvelope)) return false;
            int generation = link.PolicyGeneration ?? expectedGeneration;
            if (generation < 1 || generation > expectedGeneration || attachment.PolicyGeneration != generation) return false;
            if (!await db.V8VolumeAuthorities.AsNoTracking().AnyAsync(v => v.DeploymentId == deploymentId
                    && v.VolumeId == link.VolumeId && v.OwnerId == link.OwnerId && !v.IsRetired
                    && v.KeyEpoch == link.Epoch && v.ProtocolVersion == V8VolumeBootstrap.ProtocolVersion
                    && v.CatalogRevision.HasValue && v.OwnerPasswordWrappedGroupKey != null, ct)) return false;
            var owner = (await identities.ReadOwnAsync(deploymentId, link.OwnerId, ct))?.Card;
            if (owner is null) return false;
            V8ReceiverSlotRegistration? bound = current;
            if (generation != expectedGeneration && !historical.TryGetValue(generation, out bound))
            {
                var previous = await history.AsNoTracking().SingleOrDefaultAsync(h => h.SlotId == slotId
                    && h.PolicyGeneration == generation, ct);
                if (previous is null) return false;
                bound = V8SlotPolicyHistoryCodec.DecodeVerified(previous, deploymentId, slotId, generation,
                    attachment.SlotPolicySha256, current, pin, signingPublicKey);
                if (bound is null) return false;
                historical.Add(generation, bound);
            }
            if (bound is null || !V8SlotSignatures.VerifyAttachment(bound.Policy, bound.PolicySignature, pin, signingPublicKey,
                    attachment, signed.Signature, owner.SigningPublicKey, bound.SlotEncryptionPublicKey,
                    deploymentId, slotId, link.VolumeId, link.Epoch, generation)) return false;
            if (generation == expectedGeneration) boundCurrent.Add(link.VolumeId);
        }
        V8SlotPolicyHistoryRecord? retained = null;
        if (boundCurrent.Count > 0)
        {
            retained = V8SlotPolicyHistoryCodec.EncodeVerified(current, deploymentId, slotId, pin, signingPublicKey);
            if (historySizes.Length >= V8SlotPolicyHistoryCodec.MaxHistoryRecords
                || historySizes.Sum(h => (long)h.Bytes) + retained.Registration.Length > V8SlotPolicyHistoryCodec.MaxTotalHistoryBytes)
                return false;
        }
        // All prior attachments were checked against their exact bound signed
        // policy. Only null legacy rows referring to the current generation are
        // updated, and all updates roll back if the policy CAS cannot commit.
        foreach (var volumeId in boundCurrent)
        {
            var live = db.Set<V8SlotVolume>().Where(v => v.SlotId == slotId && v.VolumeId == volumeId
                && !v.IsRevoked && v.SignedEnvelope != null
                && (v.PolicyGeneration == null || v.PolicyGeneration == expectedGeneration));
            if (await live.ExecuteUpdateAsync(u => u.SetProperty(v => v.PolicyGeneration, (int?)expectedGeneration), ct) != 1)
                return false;
        }
        if (await row.ExecuteUpdateAsync(u => u.SetProperty(s => s.PolicyGeneration, policy.Generation)
            .SetProperty(s => s.PolicySignature, proposed.PolicySignature)
            .SetProperty(s => s.MaxVolumes, policy.MaxVolumes), ct) != 1)
            return false;
        await db.Set<V8SlotAllowedOwner>().Where(o => o.SlotId == slotId).ExecuteDeleteAsync(ct);
        if (retained is not null) db.Add(retained);
        db.AddRange(proposed.UserSet.Select(e => new V8SlotAllowedOwner
        {
            SlotId = slotId, OwnerId = e.UserId,
            SigningFingerprint = e.Fingerprint.ToUpperInvariant(), EntrySignature = (byte[])e.Signature.Clone()
        }));
        try
        {
            await db.SaveChangesAsync(ct);
            await tx.CommitAsync(ct);
            return true;
        }
        finally { db.ChangeTracker.Clear(); }
    }

    private static readonly JsonSerializerOptions HistoryEnvelopeJson = new()
    { MaxDepth = 8, AllowDuplicateProperties = false, UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow };

    internal Task<bool> ExistsOwnAsync(string recipientId, Guid deploymentId, Guid slotId, CancellationToken ct) =>
        OwnSlots(recipientId, deploymentId).AnyAsync(s => s.SlotId == slotId, ct);

    internal Task<List<V8ReceiverSlotSummary>> ListOwnAsync(
        string recipientId, Guid deploymentId, int offset, int take, CancellationToken ct) =>
        OwnSlots(recipientId, deploymentId).OrderBy(s => s.SlotId).Skip(offset).Take(take)
            .Select(s => new V8ReceiverSlotSummary(s.SlotId, s.MaxVolumes, s.VolumeCount)).ToListAsync(ct);

    internal async Task<V8ReceiverSlotRegistration?> ReadOwnAsync(
        string recipientId, Guid deploymentId, Guid slotId, CancellationToken ct)
    {
        var slot = await OwnSlots(recipientId, deploymentId).Include(s => s.AllowedOwners)
            .SingleOrDefaultAsync(s => s.SlotId == slotId, ct);
        if (slot is null) return null;
        var entries = slot.AllowedOwners.OrderBy(o => o.OwnerId, StringComparer.Ordinal)
            .Select(o => new V8SignedUserSetEntry(o.OwnerId, o.SigningFingerprint, o.EntrySignature)).ToArray();
        var policy = new V8SlotPolicy(slot.DeploymentId, slot.SlotId, slot.RecipientId,
            Convert.FromHexString(slot.PublicKeyFingerprint), slot.Salt, slot.DerivationVersion, slot.MaxVolumes,
            slot.PolicyGeneration, entries.Select(e => new V8SlotSignerPin(e.UserId, e.Fingerprint)).ToArray());
        return new(policy, slot.PolicySignature, slot.PublicKey, entries);
    }

    private IQueryable<V8VolumeSlotRecord> OwnSlots(string recipientId, Guid deploymentId) =>
        db.V8VolumeSlots.AsNoTracking().Where(s => s.DeploymentId == deploymentId && s.RecipientId == recipientId);

    // The future caller must verify the owner/recipient statements and bind
    // signedEnvelope to this deployment/slot/volume/epoch before calling. The
    // canonical owner and epoch are independently enforced here, in the quota transaction.
    internal async Task<V8AttachResult> CommitVerifiedAttachmentAsync(Guid deploymentId, string authenticatedOwnerId,
        Guid volumeId, Guid slotId, string slotPublicFingerprint, string ownerSigningFingerprint,
        int policyGeneration, int epoch, byte[] signedEnvelope, CancellationToken ct = default)
    {
        RequireIdentity(authenticatedOwnerId);
        if (deploymentId == Guid.Empty || volumeId == Guid.Empty || slotId == Guid.Empty)
            return V8AttachResult.Denied;
        if (epoch < 1 || policyGeneration < 1 || signedEnvelope is not { Length: >= 1 and <= 65536 }
            || !IsHexFingerprint(slotPublicFingerprint) || !IsHexFingerprint(ownerSigningFingerprint))
            return V8AttachResult.Conflict;
        string slotFingerprint = slotPublicFingerprint.ToUpperInvariant();
        string ownerFingerprint = ownerSigningFingerprint.ToUpperInvariant();

        await using var tx = await db.Database.BeginTransactionAsync(ct);
        if (standard is not null && !await standard.LockAsync(db, deploymentId, ct)) return V8AttachResult.Denied;
        // A matched update holds the authoritative row until commit. It is the first
        // DB operation in the transaction (including SQLite). Epoch changes/retirement
        // update that same row, so they cannot interleave with quota publication.
        var owned = db.V8VolumeAuthorities.Where(v => v.DeploymentId == deploymentId
            && v.VolumeId == volumeId && v.OwnerId == authenticatedOwnerId && !v.IsRetired
            && v.ProtocolVersion == V8VolumeBootstrap.ProtocolVersion && v.CatalogRevision.HasValue
            && v.OwnerPasswordWrappedGroupKey != null);
        int locked = await owned.Where(v => v.KeyEpoch == epoch)
            .ExecuteUpdateAsync(u => u.SetProperty(v => v.KeyEpoch, v => v.KeyEpoch), ct);
        if (locked != 1)
            return await owned.AnyAsync(ct) ? V8AttachResult.Conflict : V8AttachResult.Denied;

        IQueryable<V8VolumeSlotRecord> permitted = db.V8VolumeSlots.Where(s =>
            s.DeploymentId == deploymentId && s.SlotId == slotId && s.PublicKeyFingerprint == slotFingerprint
            && s.PolicyGeneration == policyGeneration
            && s.AllowedOwners.Any(o => o.OwnerId == authenticatedOwnerId && o.SigningFingerprint == ownerFingerprint));
        if (!await permitted.AnyAsync(ct)) return V8AttachResult.Denied;

        IQueryable<V8SlotVolume> sameVolume = db.Set<V8SlotVolume>().AsNoTracking().Where(v =>
            v.SlotId == slotId && v.VolumeId == volumeId);
        var existing = await sameVolume.SingleOrDefaultAsync(ct);
        if (existing is not null) return Replay(existing, authenticatedOwnerId, epoch, signedEnvelope);

        // Retained revoked links also consume the stopped-verification bound.
        // Exact replay was resolved before checking this bound.
        if (standard is not null && await db.Set<V8SlotVolume>().CountAsync(ct) >= V8StoppedControlPlaneVerifier.MaxLinks)
            return V8AttachResult.LimitReached;
        // Every attach locks this slot's DB row before consuming capacity. The signed
        // envelope insert is in the same transaction; faults/duplicates roll it back.
        int reserved = await permitted.Where(s => s.VolumeCount < s.MaxVolumes)
            .ExecuteUpdateAsync(u => u.SetProperty(s => s.VolumeCount, s => s.VolumeCount + 1), ct);
        existing = await sameVolume.SingleOrDefaultAsync(ct);
        if (existing is not null) return Replay(existing, authenticatedOwnerId, epoch, signedEnvelope);
        if (reserved != 1)
            return await permitted.AnyAsync(ct) ? V8AttachResult.LimitReached : V8AttachResult.Denied;

        var link = new V8SlotVolume
        {
            SlotId = slotId, VolumeId = volumeId, OwnerId = authenticatedOwnerId,
            Epoch = epoch, PolicyGeneration = policyGeneration, SignedEnvelope = (byte[])signedEnvelope.Clone(),
        };
        db.Add(link);
        try
        {
            await db.SaveChangesAsync(ct);
            await tx.CommitAsync(ct);
            return V8AttachResult.Added;
        }
        finally { db.Entry(link).State = EntityState.Detached; }
    }

    internal Task<bool> RevokeOwnAttachmentAsync(Guid deploymentId, string authenticatedRecipientId, Guid slotId,
        Guid volumeId, CancellationToken ct = default)
        => RevokeOwnAttachmentCoreAsync(deploymentId, authenticatedRecipientId, slotId, volumeId, null, ct);

    // Only the recipient removes an attachment they own. The explicit epoch
    // makes stale requests fail closed, and an exact revoked retry returns true
    // without consuming a second quota slot.
    internal Task<bool> RevokeOwnAttachmentAsync(Guid deploymentId, string authenticatedRecipientId, Guid slotId,
        Guid volumeId, int expectedEpoch, CancellationToken ct = default)
        => expectedEpoch < 1 ? Task.FromResult(false)
            : RevokeOwnAttachmentCoreAsync(deploymentId, authenticatedRecipientId, slotId, volumeId, expectedEpoch, ct);

    private async Task<bool> RevokeOwnAttachmentCoreAsync(Guid deploymentId, string authenticatedRecipientId, Guid slotId,
        Guid volumeId, int? expectedEpoch, CancellationToken ct)
    {
        RequireIdentity(authenticatedRecipientId);
        if (deploymentId == Guid.Empty || slotId == Guid.Empty || volumeId == Guid.Empty) return false;
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        if (standard is not null && !await standard.LockAsync(db, deploymentId, ct)) return false;
        var slot = db.V8VolumeSlots.Where(s => s.DeploymentId == deploymentId && s.SlotId == slotId && s.RecipientId == authenticatedRecipientId);

        // Serialize with all attachment changes using the slot authority row,
        // before inspecting the grant. SQLite and PostgreSQL both hold the row
        // until commit. Do not free capacity or remove any content object.
        if (await slot.ExecuteUpdateAsync(u => u.SetProperty(s => s.VolumeCount, s => s.VolumeCount), ct) != 1)
            return false;
        var grants = db.Set<V8SlotVolume>().Where(v => v.SlotId == slotId && v.VolumeId == volumeId);
        if (expectedEpoch is int epoch) grants = grants.Where(v => v.Epoch == epoch);
        var grant = await grants.AsNoTracking().SingleOrDefaultAsync(ct);
        if (grant is null) return false;
        if (grant.IsRevoked) return expectedEpoch.HasValue && grant.SignedEnvelope is null;
        if (grant.SignedEnvelope is null) return false;
        if (await slot.Where(s => s.VolumeCount > 0)
            .ExecuteUpdateAsync(u => u.SetProperty(s => s.VolumeCount, s => s.VolumeCount - 1), ct) != 1)
            return false;
        int revoked = await grants.Where(v => !v.IsRevoked && v.SignedEnvelope != null)
            .ExecuteUpdateAsync(u => u.SetProperty(v => v.IsRevoked, true)
                .SetProperty(v => v.SignedEnvelope, (byte[]?)null), ct);
        if (revoked != 1) return false;
        await tx.CommitAsync(ct);
        return true;
    }

    internal async Task<V8ReceivedVolumeHintPage> ListReceivedHintsAsync(Guid deploymentId,
        string authenticatedRecipientId, Guid slotId, int offset, int limit, CancellationToken ct)
    {
        RequireIdentity(authenticatedRecipientId);
        if (deploymentId == Guid.Empty || slotId == Guid.Empty || offset is < 0 or > 1024 || limit is < 1 or > 64)
            throw new ArgumentException("Invalid V8 received-volume page.");
        var rows = await ReadableReceivedAttachments(deploymentId, authenticatedRecipientId, slotId)
            .OrderBy(v => v.VolumeId).Skip(offset).Take(limit + 1)
            .Select(v => new V8ReceivedVolumeHint(v.VolumeId, v.OwnerId, v.Epoch))
            .ToArrayAsync(ct);
        return new(rows.Take(limit).ToArray(), rows.Length > limit && offset + limit <= 1024 ? offset + limit : null);
    }

    internal const int MaxFileHintOffset = 65_536;

    /// <summary>One bounded page of coordinates, not authorization to read. Only current
    /// published file generations with a matching completion receipt are eligible;
    /// no calls to object storage and no path, metadata, or key data in the projection.</summary>
    internal async Task<V8ReceivedFileHintPage> ListReceivedFileHintsAsync(Guid deploymentId,
        string authenticatedRecipientId, Guid slotId, Guid volumeId, int expectedEpoch, int offset,
        int limit, CancellationToken ct)
    {
        RequireIdentity(authenticatedRecipientId);
        if (deploymentId == Guid.Empty || slotId == Guid.Empty || volumeId == Guid.Empty || expectedEpoch < 1
            || offset is < 0 or > MaxFileHintOffset || limit is < 1 or > 64)
            throw new ArgumentException("Invalid V8 received-file page.");

        // One database snapshot for the live slot, volume, receipt and current descriptor.
        // Another page can see a later snapshot; a hint never authorizes a descriptor or a chunk.
        var grants = ReadableReceivedAttachments(deploymentId, authenticatedRecipientId, slotId)
            .Where(g => g.VolumeId == volumeId && g.Epoch == expectedEpoch);
        var files = db.Set<V8FileDescriptorRecord>().AsNoTracking()
            .Where(f => f.DeploymentId == deploymentId && f.VolumeId == volumeId
                && f.KeyEpoch == expectedEpoch && f.Generation >= 1 && f.ObjectManifest != null
                && grants.Any(g => db.Set<V8SaveOperationReceipt>().Any(receipt =>
                    receipt.DeploymentId == f.DeploymentId && receipt.VolumeId == f.VolumeId
                    && receipt.FileId == f.FileId && receipt.KeyEpoch == f.KeyEpoch
                    && receipt.OwnerId == g.OwnerId && receipt.CompletedGeneration == f.Generation
                    && receipt.ExpectedGeneration == f.Generation - 1)));
        var rows = await files.OrderBy(f => f.FileId).Skip(offset).Take(limit + 1)
            .Select(f => new V8ReceivedFileHint(f.FileId, f.Generation)).ToArrayAsync(ct);
        return new(rows.Take(limit).ToArray(),
            rows.Length > limit && offset + limit <= MaxFileHintOffset ? offset + limit : null);
    }

    // Read only the signed policy actually bound to this live recipient grant.
    // The same snapshot includes authority, both enrolled identities, current
    // immutable slot key, envelope, and the exact historical policy (if any).
    internal Task<V8ReceiverSlotRegistration?> ReadBoundReceivedPolicyAsync(Guid deploymentId,
        string recipientId, Guid slotId, Guid volumeId, int expectedEpoch, CancellationToken ct)
        => V8DeltaCommittedStore.InReadSnapshotAsync<V8ReceiverSlotRegistration?>(db, async () =>
        {
            RequireIdentity(recipientId);
            if (deploymentId == Guid.Empty || slotId == Guid.Empty || volumeId == Guid.Empty || expectedEpoch < 1) return null;
            var grant = await ReadableReceivedAttachments(deploymentId, recipientId, slotId)
                .Where(v => v.VolumeId == volumeId && v.Epoch == expectedEpoch
                    && v.SignedEnvelope!.Length <= 65536).SingleOrDefaultAsync(ct);
            if (grant?.SignedEnvelope is not { Length: >= 1 and <= 65536 }) return null;
            var current = await ReadOwnAsync(recipientId, deploymentId, slotId, ct);
            var identities = new V8SigningIdentityRegistry(db);
            var recipient = (await identities.ReadOwnAsync(deploymentId, recipientId, ct))?.Card;
            var owner = (await identities.ReadOwnAsync(deploymentId, grant.OwnerId, ct))?.Card;
            if (recipient is null || owner is null || current is null) return null;
            var pin = new V8SlotSignerPin(recipient.UserId, recipient.Fingerprint);
            if (!V8SlotPolicyHistoryCodec.VerifyRegistration(current, deploymentId, slotId, pin, recipient.SigningPublicKey)) return null;
            V8SignedOwnerAttachment? signed;
            try { signed = JsonSerializer.Deserialize<V8SignedOwnerAttachment>(grant.SignedEnvelope, HistoryEnvelopeJson); }
            catch (JsonException) { return null; }
            if (signed?.Attachment is not { } attachment || attachment.OwnerId != grant.OwnerId
                || attachment.RecipientId != recipientId || signed.Signature is not { Length: 3309 }
                || attachment.SlotPolicySha256 is not { Length: 32 }
                || !V8SlotGroupKeyEnvelope.HasSupportedShape(attachment.EncryptedKeyEnvelope)) return null;
            int generation = grant.PolicyGeneration ?? current.Policy.Generation;
            if (generation < 1 || generation > current.Policy.Generation || generation != attachment.PolicyGeneration) return null;
            V8ReceiverSlotRegistration? bound = current;
            if (generation < current.Policy.Generation)
            {
                var history = await db.Set<V8SlotPolicyHistoryRecord>().AsNoTracking().Where(h => h.SlotId == slotId
                    && h.PolicyGeneration == generation && h.Registration.Length <= V8SlotPolicyHistoryCodec.MaxRecordBytes
                    && h.PolicySha256.Length == 32).SingleOrDefaultAsync(ct);
                if (history is null) return null;
                bound = V8SlotPolicyHistoryCodec.DecodeVerified(history, deploymentId, slotId, generation,
                    attachment.SlotPolicySha256, current, pin, recipient.SigningPublicKey);
            }
            if (bound is null || !V8SlotSignatures.VerifyAttachment(bound.Policy, bound.PolicySignature, pin, recipient.SigningPublicKey,
                    attachment, signed.Signature, owner.SigningPublicKey, bound.SlotEncryptionPublicKey,
                    deploymentId, slotId, volumeId, expectedEpoch, generation)) return null;
            return bound;
        }, ct);

    // An edit changes future admission, not the meaning of a completed
    // attachment. Historical retry is strictly a read-only, exact-match
    // observation of an already committed live grant. It can never reserve
    // quota, insert a row, reattach a revoked grant, or admit an old roster.
    internal Task<V8AttachResult> ReplayHistoricalAttachmentAsync(Guid deploymentId, string ownerId,
        string recipientId, Guid slotId, Guid volumeId, int epoch, int generation, byte[] exactEnvelope, CancellationToken ct)
    {
        if (standard is null || generation < 1 || epoch < 1 || exactEnvelope is not { Length: >= 1 and <= 65536 })
            return Task.FromResult(V8AttachResult.Denied);
        return V8DeltaCommittedStore.InReadSnapshotAsync(db, async () =>
        {
            var current = await ReadOwnAsync(recipientId, deploymentId, slotId, ct);
            if (current is null || generation >= current.Policy.Generation) return V8AttachResult.Denied;
            var grant = await ReadableReceivedAttachments(deploymentId, recipientId, slotId)
                .Where(v => v.VolumeId == volumeId && v.OwnerId == ownerId && v.Epoch == epoch
                    && v.PolicyGeneration == generation && v.SignedEnvelope!.Length <= 65536).SingleOrDefaultAsync(ct);
            if (grant?.SignedEnvelope is not { Length: >= 1 and <= 65536 }
                || !CryptographicOperations.FixedTimeEquals(grant.SignedEnvelope, exactEnvelope))
                return V8AttachResult.Denied;
            // Same consistent snapshot revalidates both identities, canonical
            // owner/epoch, retained signed policy, immutable KEM and envelope.
            var bound = await ReadBoundReceivedPolicyAsync(deploymentId, recipientId, slotId, volumeId, epoch, ct);
            return bound?.Policy.Generation == generation ? V8AttachResult.AlreadyAttached : V8AttachResult.Denied;
        }, ct);
    }

    internal async Task<byte[]?> ReadEnvelopeAsync(Guid deploymentId, string authenticatedRecipientId, Guid slotId,
        Guid volumeId, int expectedEpoch, CancellationToken ct = default)
    {
        RequireIdentity(authenticatedRecipientId);
        if (expectedEpoch < 1) return null;
        return await ReadableReceivedAttachments(deploymentId, authenticatedRecipientId, slotId)
            .Where(v => v.VolumeId == volumeId && v.Epoch == expectedEpoch)
            .Select(v => v.SignedEnvelope).SingleOrDefaultAsync(ct);
    }

    private IQueryable<V8SlotVolume> ReadableReceivedAttachments(Guid deploymentId, string recipient, Guid slotId)
        => from slot in db.V8VolumeSlots.AsNoTracking()
           from volume in slot.Volumes
           join authority in db.V8VolumeAuthorities
               on new { slot.DeploymentId, volume.VolumeId } equals new { authority.DeploymentId, authority.VolumeId }
           where slot.DeploymentId == deploymentId && slot.SlotId == slotId && slot.RecipientId == recipient
               && volume.Epoch >= 1 && !volume.IsRevoked && volume.SignedEnvelope != null
               && !authority.IsRetired && authority.KeyEpoch == volume.Epoch && authority.OwnerId == volume.OwnerId
               && authority.ProtocolVersion == V8VolumeBootstrap.ProtocolVersion && authority.CatalogRevision.HasValue
               && authority.OwnerPasswordWrappedGroupKey != null
           select volume;

    private static V8AttachResult Replay(V8SlotVolume row, string owner, int epoch, byte[] envelope)
        => !row.IsRevoked && row.OwnerId == owner && row.Epoch == epoch && row.SignedEnvelope.AsSpan().SequenceEqual(envelope)
            ? V8AttachResult.AlreadyAttached : V8AttachResult.Conflict;

    private static bool IsHexFingerprint(string? value) =>
        value is { Length: 64 } && value.All(Uri.IsHexDigit);

    private static void RequireIdentity(string id)
    {
        if (string.IsNullOrEmpty(id) || id.Length > 256)
            throw new UnauthorizedAccessException("An authenticated V8 slot account is required.");
    }

    private static void ValidatePublicKey(byte[] publicKey)
    {
        if (publicKey.Length != 22_696)
            throw new ArgumentException("Invalid slot public key length.", nameof(publicKey));
        try
        {
            var parsed = V7HybridKemProvider.DeserializePublicKey(publicKey);
            if (parsed.Sntrup761.Length != 1158 || parsed.FrodoKem1344Shake.Length != 21520 ||
                !V7HybridKemProvider.SerializePublicKey(parsed).AsSpan().SequenceEqual(publicKey))
                throw new ArgumentException("Invalid slot public key encoding.", nameof(publicKey));
        }
        catch (InvalidDataException e)
        {
            throw new ArgumentException("Invalid slot public key encoding.", nameof(publicKey), e);
        }
    }
}
