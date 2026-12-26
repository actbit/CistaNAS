using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Identity;

/// <summary>Receipt for a logical unlink of an unrenamed root file. The immutable
/// body descriptor and save receipts remain. There is no physical deletion policy here.</summary>
public sealed class V8NamespaceFileTombstoneRecord
{
    public Guid DeploymentId { get; set; }
    public Guid VolumeId { get; set; }
    public Guid FileId { get; set; }
    public int KeyEpoch { get; set; }
    public Guid NodeId { get; set; }
    public Guid OperationId { get; set; }
    public long ObservedContentGeneration { get; set; }
    public long CatalogRevision { get; set; }
    public required byte[] PreviousAuthenticatedName { get; set; }
    public required byte[] OwnerUnlinkSignature { get; set; }
    // Distinct signature domain links this terminal proof to the paired move.
    public Guid? ReplacementMoveOperationId { get; set; }
    public V8FileDescriptorRecord File { get; set; } = null!;

    internal static void Configure(ModelBuilder builder)
    {
        builder.Entity<V8NamespaceFileTombstoneRecord>(record =>
        {
            record.ToTable("V8NamespaceFileTombstones", table =>
            {
                table.HasCheckConstraint("CK_V8NamespaceFileTombstones_Coordinates",
                    "\"KeyEpoch\" >= 1 AND \"ObservedContentGeneration\" >= 1 AND \"CatalogRevision\" > \"ObservedContentGeneration\"");
                table.HasCheckConstraint("CK_V8NamespaceFileTombstones_Identities",
                    "\"OperationId\" <> '00000000-0000-0000-0000-000000000000' AND \"NodeId\" <> '00000000-0000-0000-0000-000000000000'");
            });
            // File identity is terminal even when a new file later uses the old portable name.
            record.HasKey(r => new { r.DeploymentId, r.VolumeId, r.FileId });
            record.HasOne(r => r.File).WithMany()
                .HasForeignKey(r => new { r.DeploymentId, r.VolumeId, r.FileId })
                .OnDelete(DeleteBehavior.Restrict);
            record.HasIndex(r => new { r.DeploymentId, r.VolumeId, r.KeyEpoch, r.OperationId }).IsUnique();
            record.HasIndex(r => new { r.DeploymentId, r.VolumeId, r.KeyEpoch, r.CatalogRevision }).IsUnique();
            record.Property(r => r.PreviousAuthenticatedName).HasMaxLength(8192).IsRequired();
            record.Property(r => r.OwnerUnlinkSignature).HasMaxLength(3309).IsRequired();
        });
    }
}
