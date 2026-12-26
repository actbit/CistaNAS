using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Identity;

/// <summary>Charged private temporary ciphertext. A reservation exists before
/// provider IO. Completed means only that the matching canonical save
/// committed, not that this object is referenced or safe to delete.</summary>
public sealed class V8DeltaOverlayPageRecord
{
    public Guid DeploymentId { get; set; }
    public Guid VolumeId { get; set; }
    public Guid FileId { get; set; }
    public Guid CandidateId { get; set; }
    public Guid SaveId { get; set; }
    public Guid BaselineSaveId { get; set; }
    public int FormatVersion { get; set; }
    public int KeyEpoch { get; set; }
    public long ExpectedGeneration { get; set; }
    public int Ordinal { get; set; }
    public int CiphertextLength { get; set; }
    public required byte[] CiphertextSha256 { get; set; }
    public required string OwnerId { get; set; }
    public required string OwnerFingerprint { get; set; }
    public bool Completed { get; set; }
    public V8VolumeAuthorityRecord Volume { get; set; } = null!;

    internal static void Configure(ModelBuilder builder)
    {
        builder.Entity<V8DeltaOverlayPageRecord>(row =>
        {
            row.ToTable("V8DeltaOverlayPages", table =>
            {
                table.HasCheckConstraint("CK_V8DeltaOverlayPages_Geometry",
                    "\"FormatVersion\" = 1 AND \"KeyEpoch\" >= 1 AND \"ExpectedGeneration\" BETWEEN 2 AND 33 AND \"Ordinal\" BETWEEN 0 AND 65535 AND \"CiphertextLength\" = 1048604");
                table.HasCheckConstraint("CK_V8DeltaOverlayPages_Binding",
                    "length(\"CiphertextSha256\") = 32 AND length(\"OwnerFingerprint\") = 64 AND \"SaveId\" <> \"BaselineSaveId\" AND \"CandidateId\" <> \"SaveId\" AND \"CandidateId\" <> \"BaselineSaveId\"");
            });
            row.HasKey(r => new { r.DeploymentId, r.VolumeId, r.FileId, r.CandidateId });
            row.HasIndex(r => new { r.DeploymentId, r.VolumeId, r.FileId, r.Completed, r.SaveId });
            row.HasOne(r => r.Volume).WithMany().HasForeignKey(r => new { r.DeploymentId, r.VolumeId })
                .OnDelete(DeleteBehavior.Restrict);
            row.Property(r => r.CiphertextSha256).IsRequired().HasMaxLength(32);
            row.Property(r => r.OwnerId).IsRequired().HasMaxLength(256);
            row.Property(r => r.OwnerFingerprint).IsRequired().HasMaxLength(64);
        });
    }
}
