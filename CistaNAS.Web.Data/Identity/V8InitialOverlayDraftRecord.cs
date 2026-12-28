using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Identity;

// Retained charged initial draft. The exact frozen length is not the maximum
// original charge; neither completion nor expiration implicitly frees capacity.
public sealed class V8InitialOverlayDraftRecord
{
    public Guid DeploymentId { get; set; }
    public Guid VolumeId { get; set; }
    public Guid FileId { get; set; }
    public Guid DraftId { get; set; }
    public Guid SaveId { get; set; }
    public int FormatVersion { get; set; }
    public int KeyEpoch { get; set; }
    public long MaxPlainLength { get; set; }
    public int MaxCandidates { get; set; }
    public long ReservedCiphertextBytes { get; set; }
    public long? FrozenPlaintextLength { get; set; }
    public bool Completed { get; set; }
    public required string OwnerId { get; set; }
    public required string OwnerFingerprint { get; set; }
    public required byte[] InitialAuthenticatedName { get; set; }
    public V8VolumeAuthorityRecord Volume { get; set; } = null!;

    internal static void Configure(ModelBuilder builder)
    {
        builder.Entity<V8InitialOverlayDraftRecord>(row =>
        {
            row.ToTable("V8InitialOverlayDrafts", table =>
            {
                table.HasCheckConstraint("CK_V8InitialOverlayDrafts_Geometry",
                    "\"FormatVersion\" = 1 AND \"KeyEpoch\" >= 1 AND \"MaxPlainLength\" BETWEEN 1 AND 68719476736 AND \"MaxCandidates\" BETWEEN 1 AND 8192 AND \"ReservedCiphertextBytes\" > 0");
                table.HasCheckConstraint("CK_V8InitialOverlayDrafts_Binding",
                    "\"DraftId\" <> \"SaveId\" AND length(\"OwnerFingerprint\") = 64 AND length(\"InitialAuthenticatedName\") BETWEEN 1 AND 8192");
                table.HasCheckConstraint("CK_V8InitialOverlayDrafts_Frozen",
                    "(\"FrozenPlaintextLength\" IS NULL AND NOT \"Completed\") OR (\"FrozenPlaintextLength\" IS NOT NULL AND \"FrozenPlaintextLength\" BETWEEN 0 AND \"MaxPlainLength\")");
            });
            row.HasKey(r => new { r.DeploymentId, r.VolumeId, r.FileId });
            row.HasIndex(r => new { r.DeploymentId, r.VolumeId, r.Completed });
            row.HasOne(r => r.Volume).WithMany().HasForeignKey(r => new { r.DeploymentId, r.VolumeId })
                .OnDelete(DeleteBehavior.Restrict);
            row.Property(r => r.OwnerId).IsRequired().HasMaxLength(256);
            row.Property(r => r.OwnerFingerprint).IsRequired().HasMaxLength(64);
            row.Property(r => r.InitialAuthenticatedName).IsRequired().HasMaxLength(8192);
        });
        builder.Entity<V8InitialOverlayCandidateRecord>(row =>
        {
            row.ToTable("V8InitialOverlayCandidates", table =>
            {
                table.HasCheckConstraint("CK_V8InitialOverlayCandidates_Geometry",
                    "\"Ordinal\" BETWEEN 0 AND 65535 AND \"CiphertextLength\" = 1048604 AND length(\"CiphertextSha256\") = 32");
                table.HasCheckConstraint("CK_V8InitialOverlayCandidates_Binding",
                    "\"CandidateId\" <> \"DraftId\" AND \"CandidateId\" <> \"SaveId\" AND \"DraftId\" <> \"SaveId\"");
            });
            row.HasKey(r => new { r.DeploymentId, r.VolumeId, r.FileId, r.CandidateId });
            row.HasOne(r => r.Draft).WithMany().HasForeignKey(r => new { r.DeploymentId, r.VolumeId, r.FileId })
                .OnDelete(DeleteBehavior.Restrict);
            row.Property(r => r.CiphertextSha256).IsRequired().HasMaxLength(32);
        });
    }
}

public sealed class V8InitialOverlayCandidateRecord
{
    public Guid DeploymentId { get; set; }
    public Guid VolumeId { get; set; }
    public Guid FileId { get; set; }
    public Guid DraftId { get; set; }
    public Guid SaveId { get; set; }
    public Guid CandidateId { get; set; }
    public int Ordinal { get; set; }
    public int CiphertextLength { get; set; }
    public required byte[] CiphertextSha256 { get; set; }
    public V8InitialOverlayDraftRecord Draft { get; set; } = null!;
}
