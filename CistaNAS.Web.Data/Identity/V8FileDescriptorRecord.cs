using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Identity;

/// <summary>V8 catalog metadata only. No names, file bodies, or plaintext keys.</summary>
public sealed class V8FileDescriptorRecord
{
    public Guid DeploymentId { get; set; }
    public Guid VolumeId { get; set; }
    public Guid FileId { get; set; }
    public int KeyEpoch { get; set; }
    public long Generation { get; set; }
    public required byte[] EncryptedMetadata { get; set; }
    public required string DekFormat { get; set; }
    public required byte[] EncodedDek { get; set; }
    public byte[]? OwnerProofSignature { get; set; }
    public byte[]? ObjectManifest { get; set; }
    public V8VolumeAuthorityRecord Volume { get; set; } = null!;

    internal static void Configure(ModelBuilder builder)
    {
        builder.Entity<V8FileDescriptorRecord>(entity =>
        {
            entity.ToTable("V8FileDescriptors");
            entity.HasKey(v => new { v.DeploymentId, v.VolumeId, v.FileId });
            entity.HasOne(v => v.Volume).WithMany().HasForeignKey(v => new { v.DeploymentId, v.VolumeId })
                .OnDelete(DeleteBehavior.Restrict);
            entity.Property(v => v.EncryptedMetadata).HasMaxLength(65_536);
            entity.Property(v => v.DekFormat).HasMaxLength(32);
            entity.Property(v => v.EncodedDek).HasMaxLength(128);
            entity.Property(v => v.OwnerProofSignature).HasMaxLength(3309);
            entity.Property(v => v.ObjectManifest).HasMaxLength(1024);
        });
    }
}
