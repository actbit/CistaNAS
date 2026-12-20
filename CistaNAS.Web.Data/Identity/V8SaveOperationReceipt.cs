using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Identity;

/// <summary>Immutable save intent reservation, completed in the descriptor publication transaction.</summary>
public sealed class V8SaveOperationReceipt
{
    public Guid DeploymentId { get; set; }
    public Guid VolumeId { get; set; }
    public Guid FileId { get; set; }
    public Guid SaveId { get; set; }
    public required string OwnerId { get; set; }
    public int KeyEpoch { get; set; }
    public long ExpectedGeneration { get; set; }
    public required byte[] IntentSha256 { get; set; }
    public long? CompletedGeneration { get; set; }
    public V8VolumeAuthorityRecord Volume { get; set; } = null!;

    internal static void Configure(ModelBuilder builder)
    {
        builder.Entity<V8SaveOperationReceipt>(entity =>
        {
            entity.ToTable("V8SaveOperationReceipts");
            entity.HasKey(r => new { r.DeploymentId, r.VolumeId, r.FileId, r.SaveId });
            entity.HasOne(r => r.Volume).WithMany().HasForeignKey(r => new { r.DeploymentId, r.VolumeId })
                .OnDelete(DeleteBehavior.Restrict);
            entity.Property(r => r.OwnerId).HasMaxLength(256);
            entity.Property(r => r.IntentSha256).HasMaxLength(32);
        });
    }
}
