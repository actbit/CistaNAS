using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Identity;

/// <summary>Unpublished differential reservation before the final owner-signed
/// manifest exists. An unfinished reservation consumes retained capacity and
/// prevents paired backup certification. It never becomes a descriptor.</summary>
public sealed class V8DeltaDraftRecord
{
    public Guid DeploymentId { get; set; }
    public Guid VolumeId { get; set; }
    public Guid FileId { get; set; }
    public Guid SaveId { get; set; }
    public int FormatVersion { get; set; }
    public int KeyEpoch { get; set; }
    public required string OwnerId { get; set; }
    public required string OwnerFingerprint { get; set; }
    public long ExpectedGeneration { get; set; }
    public Guid BaselineSaveId { get; set; }
    public long PlaintextLength { get; set; }
    public int ChunkBytes { get; set; }
    public long ReservedCiphertextBytes { get; set; }
    public required byte[] PlanSha256 { get; set; }
    public long? AbandonedCatalogRevision { get; set; }
    public byte[]? AbandonedInventorySha256 { get; set; }
    public byte[]? AbandonedReferenceSetSha256 { get; set; }
    public V8VolumeAuthorityRecord Volume { get; set; } = null!;

    internal static void Configure(ModelBuilder builder)
    {
        builder.Entity<V8DeltaDraftRecord>(row =>
        {
            row.ToTable("V8DeltaDrafts", table =>
            {
                table.HasCheckConstraint("CK_V8DeltaDrafts_V1",
                    "\"FormatVersion\" = 1 AND \"KeyEpoch\" >= 1 AND \"ExpectedGeneration\" BETWEEN 2 AND 257");
                table.HasCheckConstraint("CK_V8DeltaDrafts_Bounds",
                    "\"PlaintextLength\" BETWEEN 0 AND 68719476736 AND \"ChunkBytes\" = 1048576 AND \"ReservedCiphertextBytes\" BETWEEN 0 AND 134221328");
                table.HasCheckConstraint("CK_V8DeltaDrafts_Terminal",
                    """
                    ("AbandonedCatalogRevision" IS NULL AND "AbandonedInventorySha256" IS NULL AND "AbandonedReferenceSetSha256" IS NULL)
                    OR ("AbandonedCatalogRevision" IS NOT NULL AND "AbandonedCatalogRevision" >= "ExpectedGeneration"
                        AND "AbandonedInventorySha256" IS NOT NULL AND length("AbandonedInventorySha256") = 32
                        AND "AbandonedReferenceSetSha256" IS NOT NULL AND length("AbandonedReferenceSetSha256") = 32)
                    """);
                table.HasCheckConstraint("CK_V8DeltaDrafts_DigestLength",
                    "length(\"PlanSha256\") = 32 AND length(\"OwnerFingerprint\") = 64");
            });
            row.HasKey(r => new { r.DeploymentId, r.VolumeId, r.FileId, r.SaveId });
            row.HasIndex(r => new { r.DeploymentId, r.VolumeId, r.FileId }).IsUnique()
                .HasFilter("\"AbandonedCatalogRevision\" IS NULL");
            row.HasOne(r => r.Volume).WithMany().HasForeignKey(r => new { r.DeploymentId, r.VolumeId })
                .OnDelete(DeleteBehavior.Restrict);
            row.Property(r => r.OwnerId).IsRequired().HasMaxLength(256);
            row.Property(r => r.OwnerFingerprint).IsRequired().HasMaxLength(64);
            row.Property(r => r.AbandonedInventorySha256).HasMaxLength(32);
            row.Property(r => r.AbandonedReferenceSetSha256).HasMaxLength(32);
            row.Property(r => r.PlanSha256).IsRequired().HasMaxLength(32);
        });
        builder.Entity<V8DeltaDraftChunkRecord>(row =>
        {
            row.ToTable("V8DeltaDraftChunks", table =>
            {
                table.HasCheckConstraint("CK_V8DeltaDraftChunks_Bounds",
                    "\"Ordinal\" BETWEEN 0 AND 65535 AND \"Revision\" BETWEEN 0 AND 256 AND \"CiphertextLength\" BETWEEN 28 AND 1048620");
                table.HasCheckConstraint("CK_V8DeltaDraftChunks_Declaration",
                    "\"CiphertextSha256\" IS NULL OR length(\"CiphertextSha256\") = 32");
            });
            row.HasKey(r => new { r.DeploymentId, r.VolumeId, r.FileId, r.SaveId, r.Ordinal });
            row.HasOne(r => r.Draft).WithMany().HasForeignKey(r => new { r.DeploymentId, r.VolumeId, r.FileId, r.SaveId })
                .OnDelete(DeleteBehavior.Restrict);
            row.Property(r => r.CiphertextSha256).HasMaxLength(32);
        });
    }
}

/// <summary>Pre-reserved changed ordinal. Null hash means not yet declared;
/// once bound, only identical declarations may retry immutable creation.</summary>
public sealed class V8DeltaDraftChunkRecord
{
    public Guid DeploymentId { get; set; }
    public Guid VolumeId { get; set; }
    public Guid FileId { get; set; }
    public Guid SaveId { get; set; }
    public int Ordinal { get; set; }
    public int Revision { get; set; }
    public int CiphertextLength { get; set; }
    public byte[]? CiphertextSha256 { get; set; }
    public V8DeltaDraftRecord Draft { get; set; } = null!;
}
