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
    // Null means a control-only legacy/test row, not a bootstrapped V8 volume.
    public int? ProtocolVersion { get; set; }
    public long? CatalogRevision { get; set; }
    public byte[]? OwnerPasswordWrappedGroupKey { get; set; }

    internal static void Configure(ModelBuilder builder)
    {
        builder.Entity<V8VolumeAuthorityRecord>(entity =>
        {
            entity.ToTable("V8VolumeAuthorities");
            entity.HasKey(v => new { v.DeploymentId, v.VolumeId });
            entity.Property(v => v.OwnerId).HasMaxLength(256).IsRequired();
            entity.Property(v => v.OwnerPasswordWrappedGroupKey).HasMaxLength(1024);
        });
    }
}
