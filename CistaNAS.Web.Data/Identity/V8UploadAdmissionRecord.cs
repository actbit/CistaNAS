using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Identity;

/// <summary>Dormant one-pass reservation, not a publishing receipt or a reclamation signal.</summary>
public sealed class V8UploadAdmissionRecord
{
    public Guid DeploymentId { get; set; }
    public Guid VolumeId { get; set; }
    public Guid FileId { get; set; }
    public Guid SaveId { get; set; }
    public required string OwnerId { get; set; }
    public int KeyEpoch { get; set; }
    public long ExpectedGeneration { get; set; }
    public int ChunkCount { get; set; }
    public long ReservedBytes { get; set; }
    public long ExpiresAtUnixMilliseconds { get; set; }
    public bool IsExpired { get; set; }
    public required byte[] ChunkLayout { get; set; }
    public required byte[] IntentSha256 { get; set; }
    public V8VolumeAuthorityRecord Volume { get; set; } = null!;

    internal static void Configure(ModelBuilder builder)
    {
        builder.Entity<V8UploadAdmissionRecord>(entity =>
        {
            entity.ToTable("V8UploadAdmissions", table => table.HasCheckConstraint("CK_V8UploadAdmissions_Bounds",
                "\"ChunkCount\" BETWEEN 1 AND 4 AND \"ReservedBytes\" BETWEEN 1 AND 4194304 AND \"ExpectedGeneration\" >= 0"));
            entity.HasKey(r => new { r.DeploymentId, r.VolumeId, r.FileId, r.SaveId });
            entity.HasIndex(r => new { r.DeploymentId, r.VolumeId, r.IsExpired, r.ExpiresAtUnixMilliseconds });
            entity.Property(r => r.OwnerId).HasMaxLength(256);
            entity.Property(r => r.ChunkLayout).HasMaxLength(16);
            entity.Property(r => r.IntentSha256).HasMaxLength(32);
            entity.HasOne(r => r.Volume).WithMany().HasForeignKey(r => new { r.DeploymentId, r.VolumeId })
                .OnDelete(DeleteBehavior.Restrict);
        });

        builder.Entity<V8UploadOrdinalRecord>(entity =>
        {
            entity.ToTable("V8UploadOrdinals", table => table.HasCheckConstraint("CK_V8UploadOrdinals_Bounds",
                "\"Ordinal\" BETWEEN 0 AND 3 AND \"Length\" BETWEEN 1 AND 1048576"));
            entity.HasKey(r => new { r.DeploymentId, r.VolumeId, r.FileId, r.SaveId, r.Ordinal });
            entity.Property(r => r.CiphertextSha256).HasMaxLength(32);
            entity.HasOne(r => r.Anchor).WithMany().HasForeignKey(r => new { r.DeploymentId, r.VolumeId, r.FileId, r.SaveId })
                .OnDelete(DeleteBehavior.Restrict);
        });
    }
}

/// <summary>An immutable authorization to create exactly one set of encrypted bytes; not verified storage.</summary>
public sealed class V8UploadOrdinalRecord
{
    public Guid DeploymentId { get; set; }
    public Guid VolumeId { get; set; }
    public Guid FileId { get; set; }
    public Guid SaveId { get; set; }
    public int Ordinal { get; set; }
    public int Length { get; set; }
    public required byte[] CiphertextSha256 { get; set; }
    public V8UploadAdmissionRecord Anchor { get; set; } = null!;
}
