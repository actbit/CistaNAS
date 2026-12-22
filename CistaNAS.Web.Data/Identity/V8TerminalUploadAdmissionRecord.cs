using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Identity;

/// <summary>One monotonic offline certification marker; expiry alone is not a certification.</summary>
public sealed class V8TerminalUploadAdmissionRecord
{
    public Guid DeploymentId { get; set; }
    public Guid VolumeId { get; set; }
    public Guid FileId { get; set; }
    public Guid SaveId { get; set; }
    public required string OwnerId { get; set; }
    public int KeyEpoch { get; set; }
    public long ExpectedGeneration { get; set; }
    public required byte[] IntentSha256 { get; set; }
    public long SourceCatalogRevision { get; set; }
    public long VerifiedPriorCatalogRevision { get; set; }
    public int CertificateVersion { get; set; }
    public V8UploadAdmissionRecord Anchor { get; set; } = null!;

    internal static void Configure(ModelBuilder builder)
    {
        builder.Entity<V8TerminalUploadAdmissionRecord>(entity =>
        {
            entity.ToTable("V8TerminalUploadAdmissions", table =>
                table.HasCheckConstraint("CK_V8TerminalUploadAdmissions_Bounds",
                    "\"CertificateVersion\" = 1 AND \"KeyEpoch\" > 0 AND \"ExpectedGeneration\" >= 0 AND "
                    + "\"VerifiedPriorCatalogRevision\" >= 0 AND \"SourceCatalogRevision\" >= \"VerifiedPriorCatalogRevision\""));
            entity.HasKey(r => new { r.DeploymentId, r.VolumeId, r.FileId, r.SaveId });
            entity.Property(r => r.OwnerId).HasMaxLength(256);
            entity.Property(r => r.IntentSha256).HasMaxLength(32);
            entity.HasOne(r => r.Anchor).WithOne().HasForeignKey<V8TerminalUploadAdmissionRecord>(
                r => new { r.DeploymentId, r.VolumeId, r.FileId, r.SaveId }).OnDelete(DeleteBehavior.Restrict);
        });
    }
}
