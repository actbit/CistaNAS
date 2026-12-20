using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V7;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

// These are trusted server authorization inputs, never client DTOs. The HTTP layer
// must resolve actor, canonical V8 volume, current owner and epoch from live server state.
internal sealed record V8AttachAuthority(string ActorId, Guid VolumeId, string OwnerId, bool IsV8, int CurrentEpoch);
internal enum V8AttachResult { Added, AlreadyAttached, Denied, LimitReached, Conflict }

/// <summary>Internal recipient slot registry. Does not expose HTTP routes.</summary>
internal sealed class V8VolumeSlotRegistry(AppDbContext db)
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
        if (await db.V8VolumeSlots.AnyAsync(s => s.SlotId == slotId, ct)) return false;
        db.Add(row);
        try { await db.SaveChangesAsync(ct); }
        catch (DbUpdateException)
        {
            db.ChangeTracker.Clear();
            if (await db.V8VolumeSlots.AnyAsync(s => s.SlotId == slotId, ct)) return false;
            throw;
        }
        db.ChangeTracker.Clear();
        return true;
    }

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

    // Caller must verify owner signature over the recipient, slot, volume, epoch,
    // fingerprint and envelope before calling this storage operation.
    internal async Task<V8AttachResult> AttachAsync(V8AttachAuthority authority, Guid slotId,
        string fingerprint, int epoch, byte[] signedEnvelope, CancellationToken ct = default)
    {
        RequireIdentity(authority.ActorId);
        if (!authority.IsV8 || authority.VolumeId == Guid.Empty || authority.ActorId != authority.OwnerId)
            return V8AttachResult.Denied;
        if (epoch < 1 || epoch != authority.CurrentEpoch || signedEnvelope.Length is < 1 or > 65536
            || fingerprint.Length != 64)
            return V8AttachResult.Conflict;

        await using var tx = await db.Database.BeginTransactionAsync(ct);
        IQueryable<V8VolumeSlotRecord> permitted = db.V8VolumeSlots.Where(s =>
            s.SlotId == slotId && s.PublicKeyFingerprint == fingerprint
            && s.AllowedOwners.Any(o => o.OwnerId == authority.ActorId));
        if (!await permitted.AnyAsync(ct)) return V8AttachResult.Denied;

        IQueryable<V8SlotVolume> sameVolume = db.Set<V8SlotVolume>().AsNoTracking().Where(v =>
            v.SlotId == slotId && v.VolumeId == authority.VolumeId);
        var existing = await sameVolume.SingleOrDefaultAsync(ct);
        if (existing is not null) return Replay(existing, authority.ActorId, epoch, signedEnvelope);

        // Every attach locks this slot's DB row before consuming capacity. The signed
        // envelope insert is in the same transaction; faults/duplicates roll it back.
        int reserved = await permitted.Where(s => s.VolumeCount < s.MaxVolumes)
            .ExecuteUpdateAsync(u => u.SetProperty(s => s.VolumeCount, s => s.VolumeCount + 1), ct);
        existing = await sameVolume.SingleOrDefaultAsync(ct);
        if (existing is not null) return Replay(existing, authority.ActorId, epoch, signedEnvelope);
        if (reserved != 1)
            return await permitted.AnyAsync(ct) ? V8AttachResult.LimitReached : V8AttachResult.Denied;

        var link = new V8SlotVolume
        {
            SlotId = slotId, VolumeId = authority.VolumeId, OwnerId = authority.ActorId,
            Epoch = epoch, SignedEnvelope = (byte[])signedEnvelope.Clone(),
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

    internal async Task<bool> RevokeOwnAttachmentAsync(string authenticatedRecipientId, Guid slotId,
        Guid volumeId, CancellationToken ct = default)
    {
        RequireIdentity(authenticatedRecipientId);
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        var slot = db.V8VolumeSlots.Where(s => s.SlotId == slotId && s.RecipientId == authenticatedRecipientId
            && s.VolumeCount > 0);
        if (await slot.ExecuteUpdateAsync(u => u.SetProperty(s => s.VolumeCount, s => s.VolumeCount - 1), ct) != 1)
            return false;

        int revoked = await db.Set<V8SlotVolume>()
            .Where(v => v.SlotId == slotId && v.VolumeId == volumeId && !v.IsRevoked)
            .ExecuteUpdateAsync(u => u.SetProperty(v => v.IsRevoked, true)
                .SetProperty(v => v.SignedEnvelope, (byte[]?)null), ct);
        if (revoked != 1) return false;
        await tx.CommitAsync(ct);
        return true;
    }

    internal async Task<byte[]?> ReadEnvelopeAsync(string authenticatedRecipientId, Guid slotId,
        Guid volumeId, int currentEpoch, CancellationToken ct = default)
    {
        RequireIdentity(authenticatedRecipientId);
        if (currentEpoch < 1) return null;
        return await (
            from slot in db.V8VolumeSlots
            from volume in slot.Volumes
            where slot.SlotId == slotId && slot.RecipientId == authenticatedRecipientId
                && volume.VolumeId == volumeId && volume.Epoch == currentEpoch && !volume.IsRevoked
            select volume.SignedEnvelope).SingleOrDefaultAsync(ct);
    }

    private static V8AttachResult Replay(V8SlotVolume row, string owner, int epoch, byte[] envelope)
        => !row.IsRevoked && row.OwnerId == owner && row.Epoch == epoch && row.SignedEnvelope.AsSpan().SequenceEqual(envelope)
            ? V8AttachResult.AlreadyAttached : V8AttachResult.Conflict;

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
