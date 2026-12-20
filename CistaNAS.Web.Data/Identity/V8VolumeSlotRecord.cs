using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Identity;

public enum V8VolumeSlotState { Pending = 0, Approved = 1, Revoked = 2, Rejected = 3 }

/// <summary>Stores public enrollment data and an opaque approved recipient envelope, never a private key.</summary>
public sealed class V8VolumeSlotRecord
{
    public Guid VolumeId { get; set; }
    public Guid SlotId { get; set; }
    public required string RecipientId { get; set; }
    public int DerivationVersion { get; set; }
    public required byte[] Salt { get; set; }
    public required byte[] PublicKey { get; set; }
    public required string PublicKeyFingerprint { get; set; }
    public V8VolumeSlotState State { get; set; }
    public int? ApprovedEpoch { get; set; }
    public byte[]? SignedEnvelope { get; set; }

    internal static void Configure(ModelBuilder builder)
    {
        builder.Entity<V8VolumeSlotRecord>(entity =>
        {
            entity.ToTable("V8VolumeSlots");
            entity.HasKey(slot => new { slot.VolumeId, slot.SlotId });
            entity.HasIndex(slot => new { slot.VolumeId, slot.RecipientId });
            entity.Property(slot => slot.RecipientId).HasMaxLength(256).IsRequired();
            entity.Property(slot => slot.Salt).HasMaxLength(32).IsRequired();
            entity.Property(slot => slot.PublicKey).HasMaxLength(32768).IsRequired();
            entity.Property(slot => slot.PublicKeyFingerprint).HasMaxLength(64).IsRequired();
            entity.Property(slot => slot.SignedEnvelope).HasMaxLength(65536);
        });
    }
}
