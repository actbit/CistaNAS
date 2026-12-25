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
    // Immutable once an initial signed name is committed. Content replacement never
    // reassigns or clears this lineage; a current name revision is a separate record.
    public Guid? InitialNameSaveId { get; set; }
    public long? InitialNameGeneration { get; set; }
    public byte[]? InitialNameSha256 { get; set; }
    public V8VolumeAuthorityRecord Volume { get; set; } = null!;

    internal static void Configure(ModelBuilder builder)
    {
        builder.Entity<V8FileDescriptorRecord>(entity =>
        {
            entity.ToTable("V8FileDescriptors", table => table.HasCheckConstraint(
                "CK_V8FileDescriptors_InitialNameLineage",
                """
                ("InitialNameSaveId" IS NULL AND "InitialNameGeneration" IS NULL AND "InitialNameSha256" IS NULL)
                OR ("InitialNameSaveId" IS NOT NULL AND "InitialNameSaveId" <> '00000000-0000-0000-0000-000000000000'
                    AND "InitialNameGeneration" IS NOT NULL AND "InitialNameGeneration" = 1
                    AND "InitialNameGeneration" <= "Generation" AND "InitialNameSha256" IS NOT NULL)
                """));
            entity.HasKey(v => new { v.DeploymentId, v.VolumeId, v.FileId });
            entity.HasOne(v => v.Volume).WithMany().HasForeignKey(v => new { v.DeploymentId, v.VolumeId })
                .OnDelete(DeleteBehavior.Restrict);
            entity.Property(v => v.EncryptedMetadata).HasMaxLength(65_536);
            entity.Property(v => v.DekFormat).HasMaxLength(32);
            entity.Property(v => v.EncodedDek).HasMaxLength(128);
            entity.Property(v => v.OwnerProofSignature).HasMaxLength(3309);
            entity.Property(v => v.InitialNameSha256).HasMaxLength(32);
            entity.Property(v => v.ObjectManifest).HasMaxLength(1024);
        });
    }
}
