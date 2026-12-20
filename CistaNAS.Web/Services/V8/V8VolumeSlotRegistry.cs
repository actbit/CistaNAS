using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V7;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

// This is an internal server authorization snapshot, not a request DTO. A future endpoint
// must resolve it from the explicitly V8 volume, authenticated caller, and current membership.
internal sealed record V8SlotAccess(Guid VolumeId, string UserId, bool IsCurrentMember, bool IsOwner, int GroupKeyEpoch);
internal sealed record V8SlotStatus(Guid SlotId, string RecipientId, V8VolumeSlotState State, int? ApprovedEpoch);
internal enum V8SlotRegistration { Created, AlreadyRegistered, Conflict }

/// <summary>Server persistence and conditional transitions. No HTTP routes are enabled by this component.</summary>
internal sealed class V8VolumeSlotRegistry(AppDbContext db)
{
    internal async Task<V8SlotRegistration> RegisterAsync(V8SlotAccess access, Guid slotId,
        int version, byte[] salt, byte[] publicKey, CancellationToken ct = default)
    {
        RequireMember(access, slotId);
        if (version != V8SlotIdentity.DerivationVersion || salt.Length != V8SlotIdentity.SaltSize)
            throw new ArgumentException("Unsupported slot enrollment parameters.");
        // Bound allocation and enforce the canonical two-key wire shape before storage.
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

        var record = new V8VolumeSlotRecord
        {
            VolumeId = access.VolumeId,
            SlotId = slotId,
            RecipientId = access.UserId,
            DerivationVersion = version,
            Salt = (byte[])salt.Clone(),
            PublicKey = (byte[])publicKey.Clone(),
            PublicKeyFingerprint = Convert.ToHexString(SHA256.HashData(publicKey)),
            State = V8VolumeSlotState.Pending,
        };
        var existing = await Find(access, slotId).AsNoTracking().SingleOrDefaultAsync(ct);
        if (existing is not null) return CompareRegistration(existing, record);
        db.V8VolumeSlots.Add(record);
        try
        {
            await db.SaveChangesAsync(ct);
            db.Entry(record).State = EntityState.Detached;
            return V8SlotRegistration.Created;
        }
        catch (DbUpdateException)
        {
            // A concurrent registration can only win insertion, never replace a key.
            db.Entry(record).State = EntityState.Detached;
            existing = await Find(access, slotId).AsNoTracking().SingleOrDefaultAsync(ct);
            if (existing is null) throw;
            return CompareRegistration(existing, record);
        }
    }

    // The future endpoint must verify an owner signature binding volume/slot/recipient,
    // fingerprint, permissions and epoch (the signed blob is stored verbatim).
    internal async Task<bool> ApproveAsync(V8SlotAccess access, Guid slotId, string expectedFingerprint,
        int epoch, byte[] signedEnvelope, CancellationToken ct = default)
    {
        RequireOwner(access, slotId);
        if (epoch < 1 || epoch != access.GroupKeyEpoch || signedEnvelope.Length is < 1 or > 65536)
            return false;
        int updated = await Find(access, slotId)
            .Where(s => s.State == V8VolumeSlotState.Pending && s.PublicKeyFingerprint == expectedFingerprint)
            .ExecuteUpdateAsync(u => u
                .SetProperty(s => s.State, V8VolumeSlotState.Approved)
                .SetProperty(s => s.ApprovedEpoch, epoch)
                .SetProperty(s => s.SignedEnvelope, signedEnvelope), ct);
        return updated == 1;
    }

    internal async Task<V8SlotStatus?> ReadStatusAsync(V8SlotAccess access, Guid slotId, CancellationToken ct = default)
    {
        RequireMember(access, slotId);
        return await Find(access, slotId)
            .Where(s => access.IsOwner || s.RecipientId == access.UserId)
            .Select(s => new V8SlotStatus(s.SlotId, s.RecipientId, s.State, s.ApprovedEpoch))
            .SingleOrDefaultAsync(ct);
    }

    internal async Task<bool> RejectAsync(V8SlotAccess access, Guid slotId, CancellationToken ct = default)
    {
        RequireOwner(access, slotId);
        return await Find(access, slotId).Where(s => s.State == V8VolumeSlotState.Pending)
            .ExecuteUpdateAsync(u => u.SetProperty(s => s.State, V8VolumeSlotState.Rejected), ct) == 1;
    }

    internal async Task<bool> RevokeAsync(V8SlotAccess access, Guid slotId, CancellationToken ct = default)
    {
        RequireOwner(access, slotId);
        int updated = await Find(access, slotId)
            .Where(s => s.State == V8VolumeSlotState.Approved)
            .ExecuteUpdateAsync(u => u
                .SetProperty(s => s.State, V8VolumeSlotState.Revoked)
                .SetProperty(s => s.ApprovedEpoch, (int?)null)
                .SetProperty(s => s.SignedEnvelope, (byte[]?)null), ct);
        return updated == 1;
    }

    internal async Task<byte[]?> ReadApprovedAsync(V8SlotAccess access, Guid slotId, CancellationToken ct = default)
    {
        RequireMember(access, slotId);
        if (access.GroupKeyEpoch < 1) return null;
        return await Find(access, slotId)
            .Where(s => s.RecipientId == access.UserId && s.State == V8VolumeSlotState.Approved
                && s.ApprovedEpoch == access.GroupKeyEpoch)
            .Select(s => s.SignedEnvelope).SingleOrDefaultAsync(ct);
    }

    private IQueryable<V8VolumeSlotRecord> Find(V8SlotAccess access, Guid slotId)
        => db.V8VolumeSlots.Where(s => s.VolumeId == access.VolumeId && s.SlotId == slotId);

    private static V8SlotRegistration CompareRegistration(V8VolumeSlotRecord first, V8VolumeSlotRecord proposed)
        => first.RecipientId == proposed.RecipientId && first.DerivationVersion == proposed.DerivationVersion
            && first.Salt.AsSpan().SequenceEqual(proposed.Salt)
            && first.PublicKey.AsSpan().SequenceEqual(proposed.PublicKey)
            && first.State is V8VolumeSlotState.Pending or V8VolumeSlotState.Approved
            ? V8SlotRegistration.AlreadyRegistered : V8SlotRegistration.Conflict;

    private static void RequireMember(V8SlotAccess access, Guid slotId)
    {
        if (!access.IsCurrentMember || access.VolumeId == Guid.Empty || slotId == Guid.Empty
            || string.IsNullOrEmpty(access.UserId) || access.UserId.Length > 256)
            throw new UnauthorizedAccessException("Volume slot access is not available.");
    }

    private static void RequireOwner(V8SlotAccess access, Guid slotId)
    {
        RequireMember(access, slotId);
        if (!access.IsOwner) throw new UnauthorizedAccessException("Volume ownership is required.");
    }
}
