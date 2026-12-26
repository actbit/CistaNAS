using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Identity;

/// <summary>Append-only receipt for the guarded no-replace rename, with the exact
/// old and new authenticated opaque-name frames. This model activates no writer.</summary>
public sealed class V8NamespaceRenameReceiptRecord
{
    public Guid DeploymentId { get; set; }
    public Guid VolumeId { get; set; }
    public int KeyEpoch { get; set; }
    public Guid OperationId { get; set; }
    public Guid NodeId { get; set; }
    public long NodeRevision { get; set; }
    public long ObservedContentGeneration { get; set; }
    public long CatalogRevision { get; set; }
    public required byte[] PreviousAuthenticatedName { get; set; }
    public required byte[] NewAuthenticatedName { get; set; }
    // Present only for a signed compound replacement.
    public byte[]? ReplacementSignature { get; set; }
    // Historical receipts outlive the live namespace entry. Retain the volume
    // authority FK rather than a live-node FK that prevents terminal unlink.
    public V8VolumeAuthorityRecord Volume { get; set; } = null!;

    internal static void Configure(ModelBuilder builder)
    {
        builder.Entity<V8NamespaceRenameReceiptRecord>(receipt =>
        {
            receipt.ToTable("V8NamespaceRenameReceipts", table =>
            {
                table.HasCheckConstraint("CK_V8NamespaceRenameReceipts_Coordinates",
                    "\"KeyEpoch\" >= 1 AND \"NodeRevision\" >= 2 AND \"ObservedContentGeneration\" >= 1 AND \"CatalogRevision\" >= 2");
                table.HasCheckConstraint("CK_V8NamespaceRenameReceipts_Operation",
                    "\"OperationId\" <> '00000000-0000-0000-0000-000000000000'");
            });
            receipt.HasKey(r => new { r.DeploymentId, r.VolumeId, r.KeyEpoch, r.OperationId });
            receipt.HasOne(r => r.Volume).WithMany()
                .HasForeignKey(r => new { r.DeploymentId, r.VolumeId })
                .OnDelete(DeleteBehavior.Restrict);
            receipt.HasIndex(r => new { r.DeploymentId, r.VolumeId, r.KeyEpoch, r.NodeId, r.NodeRevision }).IsUnique();
            receipt.HasIndex(r => new { r.DeploymentId, r.VolumeId, r.KeyEpoch, r.CatalogRevision }).IsUnique();
            receipt.Property(r => r.PreviousAuthenticatedName).HasMaxLength(8192).IsRequired();
            receipt.Property(r => r.NewAuthenticatedName).HasMaxLength(8192).IsRequired();
            receipt.Property(r => r.ReplacementSignature).HasMaxLength(3309);
        });
    }
}
