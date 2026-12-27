using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Identity;

/// <summary>Immutable public signed initial V8 volume statement. Existing externally pinned
/// volumes may predate this record; new signed creation must publish both rows atomically.</summary>
public sealed class V8OwnerVolumeCreationProofRecord
{
    public Guid DeploymentId { get; set; }
    public Guid VolumeId { get; set; }
    public required byte[] Proof { get; set; }

    internal static void Configure(ModelBuilder builder)
    {
        builder.Entity<V8OwnerVolumeCreationProofRecord>(entity =>
        {
            entity.ToTable("V8OwnerVolumeCreationProofs");
            entity.HasKey(v => new { v.DeploymentId, v.VolumeId });
            entity.Property(v => v.Proof).HasMaxLength(8192).IsRequired();
        });
    }
}
