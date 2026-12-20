using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Identity;

/// <summary>Canonical V8 control-plane identity. A legacy volume header is not V8 authority.</summary>
public sealed class V8VolumeAuthorityRecord
{
    public Guid DeploymentId { get; set; }
    public Guid VolumeId { get; set; }
    public required string OwnerId { get; set; }
    public int KeyEpoch { get; set; }
    public bool IsRetired { get; set; }

    internal static void Configure(ModelBuilder builder)
    {
        builder.Entity<V8VolumeAuthorityRecord>(entity =>
        {
            entity.ToTable("V8VolumeAuthorities");
            entity.HasKey(v => new { v.DeploymentId, v.VolumeId });
            entity.Property(v => v.OwnerId).HasMaxLength(256).IsRequired();
        });
    }
}
