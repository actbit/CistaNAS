using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Identity;

/// <summary>A recipient-owned slot; registration does not grant access to any volume.</summary>
public sealed class V8VolumeSlotRecord
{
    public Guid SlotId { get; set; }
    public Guid DeploymentId { get; set; }
    public int PolicyGeneration { get; set; }
    public required byte[] PolicySignature { get; set; }
    public required string RecipientId { get; set; }
    public int DerivationVersion { get; set; }
    public required byte[] Salt { get; set; }
    public required byte[] PublicKey { get; set; }
    public required string PublicKeyFingerprint { get; set; }
    public int MaxVolumes { get; set; }
    public int VolumeCount { get; set; }
    public List<V8SlotAllowedOwner> AllowedOwners { get; set; } = [];
    public List<V8SlotVolume> Volumes { get; set; } = [];

    internal static void Configure(ModelBuilder builder)
    {
        builder.Entity<V8VolumeSlotRecord>(entity =>
        {
            entity.ToTable("V8ReceiverSlots");
            entity.HasKey(s => s.SlotId);
            entity.HasIndex(s => s.RecipientId);
            entity.Property(s => s.PolicySignature).HasMaxLength(3309).IsRequired();
            entity.Property(s => s.RecipientId).HasMaxLength(256).IsRequired();
            entity.Property(s => s.Salt).HasMaxLength(32).IsRequired();
            entity.Property(s => s.PublicKey).HasMaxLength(32768).IsRequired();
            entity.Property(s => s.PublicKeyFingerprint).HasMaxLength(64).IsRequired();
        });
        builder.Entity<V8SlotAllowedOwner>(entity =>
        {
            entity.ToTable("V8SlotAllowedOwners");
            entity.HasKey(o => new { o.SlotId, o.OwnerId });
            entity.Property(o => o.OwnerId).HasMaxLength(256).IsRequired();
            entity.Property(o => o.SigningFingerprint).HasMaxLength(64).IsRequired();
            entity.Property(o => o.EntrySignature).HasMaxLength(3309).IsRequired();
            entity.HasOne<V8VolumeSlotRecord>().WithMany(s => s.AllowedOwners)
                .HasForeignKey(o => o.SlotId).OnDelete(DeleteBehavior.Cascade);
        });
        builder.Entity<V8SlotPolicyHistoryRecord>(entity =>
        {
            entity.ToTable("V8SlotPolicyHistory");
            entity.HasKey(p => new { p.SlotId, p.PolicyGeneration });
            entity.Property(p => p.PolicySha256).HasMaxLength(32).IsRequired();
            entity.Property(p => p.Registration).HasMaxLength(384 * 1024).IsRequired();
            entity.HasOne<V8VolumeSlotRecord>().WithMany()
                .HasForeignKey(p => p.SlotId).OnDelete(DeleteBehavior.Restrict);
        });
        builder.Entity<V8SlotVolume>(entity =>
        {
            entity.ToTable("V8SlotVolumes");
            entity.HasKey(v => new { v.SlotId, v.VolumeId });
            entity.Property(v => v.OwnerId).HasMaxLength(256).IsRequired();
            entity.Property(v => v.SignedEnvelope).HasMaxLength(65536);
            entity.HasOne<V8VolumeSlotRecord>().WithMany(s => s.Volumes)
                .HasForeignKey(v => v.SlotId).OnDelete(DeleteBehavior.Cascade);
        });
    }
}

public sealed class V8SlotAllowedOwner
{
    public Guid SlotId { get; set; }
    public required string OwnerId { get; set; }
    public required string SigningFingerprint { get; set; }
    public required byte[] EntrySignature { get; set; }
}

public sealed class V8SlotVolume
{
    public Guid SlotId { get; set; }
    public Guid VolumeId { get; set; }
    public required string OwnerId { get; set; }
    public int Epoch { get; set; }
    public byte[]? SignedEnvelope { get; set; }
    public bool IsRevoked { get; set; }
    // Null identifies a pre-history grant. It may be promoted only under the
    // same claim lock, after verifying its signed envelope against the current policy.
    public int? PolicyGeneration { get; set; }
}


// Immutable public registration for an earlier policy used by retained grants.
// New delivery must never authorize against this table.
public sealed class V8SlotPolicyHistoryRecord
{
    public Guid SlotId { get; set; }
    public int PolicyGeneration { get; set; }
    public required byte[] PolicySha256 { get; set; }
    public required byte[] Registration { get; set; }
}
