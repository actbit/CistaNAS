using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Identity;

/// <summary>A server-authorized exact differential intent. Unpublished rows are not
/// file descriptors. Keep each prior signed generation anchor for independently
/// verifying references to its immutable objects after publication and restore.</summary>
public sealed class V8DeltaAdmissionRecord
{
    public Guid DeploymentId { get; set; }
    public Guid VolumeId { get; set; }
    public Guid FileId { get; set; }
    public Guid SaveId { get; set; }
    public required string OwnerId { get; set; }
    public int FormatVersion { get; set; }
    public int KeyEpoch { get; set; }
    public long ExpectedGeneration { get; set; }
    public long PlaintextLength { get; set; }
    public int ChunkBytes { get; set; }
    public long ReservedCiphertextBytes { get; set; }
    public Guid BaselineSaveId { get; set; }
    public required byte[] BaselineEncryptedMetadata { get; set; }
    public required byte[] BaselineOwnerProofSignature { get; set; }
    public required string DekFormat { get; set; }
    public required byte[] EncodedDek { get; set; }
    public required byte[] EncryptedMetadata { get; set; }
    public required byte[] OwnerProofSignature { get; set; }
    public required byte[] IntentSha256 { get; set; }
    public bool Committed { get; set; }
    public long? AbandonedCatalogRevision { get; set; }
    public byte[]? AbandonedInventorySha256 { get; set; }
    public byte[]? AbandonedReferenceSetSha256 { get; set; }
    public V8VolumeAuthorityRecord Volume { get; set; } = null!;

    internal static void Configure(ModelBuilder builder)
    {
        builder.Entity<V8DeltaAdmissionRecord>(row =>
        {
            row.ToTable("V8DeltaAdmissions", table =>
            {
                table.HasCheckConstraint("CK_V8DeltaAdmissions_V1",
                    "\"FormatVersion\" = 1 AND \"KeyEpoch\" >= 1 AND \"ExpectedGeneration\" BETWEEN 2 AND 257");
                table.HasCheckConstraint("CK_V8DeltaAdmissions_Bounds",
                    "\"PlaintextLength\" BETWEEN 0 AND 68719476736 AND \"ChunkBytes\" = 1048576 AND \"ReservedCiphertextBytes\" BETWEEN 0 AND 134221328");
                table.HasCheckConstraint("CK_V8DeltaAdmissions_Terminal",
                    """
                    ("AbandonedCatalogRevision" IS NULL AND "AbandonedInventorySha256" IS NULL AND "AbandonedReferenceSetSha256" IS NULL)
                    OR (NOT "Committed" AND "AbandonedCatalogRevision" IS NOT NULL AND "AbandonedCatalogRevision" >= "ExpectedGeneration"
                        AND "AbandonedInventorySha256" IS NOT NULL AND length("AbandonedInventorySha256") = 32
                        AND "AbandonedReferenceSetSha256" IS NOT NULL AND length("AbandonedReferenceSetSha256") = 32)
                    """);
                table.HasCheckConstraint("CK_V8DeltaAdmissions_DigestLength", "length(\"IntentSha256\") = 32");
            });
            row.HasKey(r => new { r.DeploymentId, r.VolumeId, r.FileId, r.SaveId });
            // Exactly one admission per predecessor generation; operation IDs
            // are never recycled across the bounded retained history.
            row.HasIndex(r => new { r.DeploymentId, r.VolumeId, r.FileId, r.ExpectedGeneration }).IsUnique()
                .HasFilter("\"AbandonedCatalogRevision\" IS NULL");
            row.HasOne(r => r.Volume).WithMany().HasForeignKey(r => new { r.DeploymentId, r.VolumeId })
                .OnDelete(DeleteBehavior.Restrict);
            row.Property(r => r.OwnerId).IsRequired().HasMaxLength(256);
            row.Property(r => r.BaselineEncryptedMetadata).IsRequired().HasMaxLength(4096);
            row.Property(r => r.BaselineOwnerProofSignature).IsRequired().HasMaxLength(3309);
            row.Property(r => r.DekFormat).IsRequired().HasMaxLength(32);
            row.Property(r => r.EncodedDek).IsRequired().HasMaxLength(128);
            row.Property(r => r.EncryptedMetadata).IsRequired().HasMaxLength(4096);
            row.Property(r => r.OwnerProofSignature).IsRequired().HasMaxLength(3309);
            row.Property(r => r.AbandonedInventorySha256).HasMaxLength(32);
            row.Property(r => r.AbandonedReferenceSetSha256).HasMaxLength(32);
            row.Property(r => r.IntentSha256).IsRequired().HasMaxLength(32);
        });
        builder.Entity<V8DeltaChunkRecord>(row =>
        {
            row.ToTable("V8DeltaChunks", table =>
            {
                table.HasCheckConstraint("CK_V8DeltaChunks_Bounds",
                    "\"Ordinal\" BETWEEN 0 AND 65535 AND \"Revision\" BETWEEN 0 AND 256 AND \"CiphertextLength\" BETWEEN 28 AND 1048620 AND length(\"CiphertextSha256\") = 32");
                table.HasCheckConstraint("CK_V8DeltaChunks_Origin",
                    "(\"OriginKind\" = 1 AND \"Revision\" = 0 AND \"OriginSaveId\" <> \"SaveId\") OR (\"OriginKind\" = 2 AND \"OriginSaveId\" = \"SaveId\") OR (\"OriginKind\" = 3 AND \"OriginSaveId\" <> \"SaveId\")");
            });
            row.HasKey(r => new { r.DeploymentId, r.VolumeId, r.FileId, r.SaveId, r.Ordinal });
            row.HasOne(r => r.Admission).WithMany().HasForeignKey(r => new { r.DeploymentId, r.VolumeId, r.FileId, r.SaveId })
                .OnDelete(DeleteBehavior.Restrict);
            row.Property(r => r.CiphertextSha256).IsRequired().HasMaxLength(32);
        });
    }
}

/// <summary>One immutable logical target-generation ordinal, including its
/// server-derived origin, revision, exact ciphertext length and hash. OriginKind
/// 1 is an existing committed sequential object, 2 a new differential object,
/// 3 a reference to a previously committed differential object.</summary>
public sealed class V8DeltaChunkRecord
{
    public Guid DeploymentId { get; set; }
    public Guid VolumeId { get; set; }
    public Guid FileId { get; set; }
    public Guid SaveId { get; set; }
    public int Ordinal { get; set; }
    public int Revision { get; set; }
    public int OriginKind { get; set; }
    public Guid OriginSaveId { get; set; }
    public int CiphertextLength { get; set; }
    public required byte[] CiphertextSha256 { get; set; }
    public V8DeltaAdmissionRecord Admission { get; set; } = null!;
}
