using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Identity;

/// <summary>Append-only signed directory move or empty-directory terminal receipt.
/// File content generations are not overloaded for directory history.</summary>
public sealed class V8DirectoryMutationReceiptRecord
{
    public Guid DeploymentId { get; set; }
    public Guid VolumeId { get; set; }
    public int KeyEpoch { get; set; }
    public Guid NodeId { get; set; }
    public Guid OperationId { get; set; }
    public long NodeRevision { get; set; }
    public long CatalogRevision { get; set; }
    public required byte[] PreviousAuthenticatedName { get; set; }
    public byte[]? NewAuthenticatedName { get; set; }
    public byte[]? TerminalSignature { get; set; }
    public V8VolumeAuthorityRecord Volume { get; set; } = null!;

    internal static void Configure(ModelBuilder builder)
    {
        builder.Entity<V8DirectoryMutationReceiptRecord>(r =>
        {
            r.ToTable("V8DirectoryMutationReceipts", table =>
            {
                table.HasCheckConstraint("CK_V8DirectoryMutationReceipts_Coordinates",
                    "\"KeyEpoch\" >= 1 AND \"NodeRevision\" >= 2 AND \"CatalogRevision\" >= 2");
                table.HasCheckConstraint("CK_V8DirectoryMutationReceipts_Operation",
                    "\"OperationId\" <> '00000000-0000-0000-0000-000000000000' AND \"NodeId\" <> '00000000-0000-0000-0000-000000000000'");
                table.HasCheckConstraint("CK_V8DirectoryMutationReceipts_OneProof",
                    "(\"NewAuthenticatedName\" IS NOT NULL AND \"TerminalSignature\" IS NULL) OR (\"NewAuthenticatedName\" IS NULL AND \"TerminalSignature\" IS NOT NULL)");
            });
            r.HasKey(x => new { x.DeploymentId, x.VolumeId, x.KeyEpoch, x.OperationId });
            r.HasIndex(x => new { x.DeploymentId, x.VolumeId, x.KeyEpoch, x.NodeId, x.NodeRevision }).IsUnique();
            r.HasIndex(x => new { x.DeploymentId, x.VolumeId, x.KeyEpoch, x.CatalogRevision }).IsUnique();
            r.HasOne(x => x.Volume).WithMany().HasForeignKey(x => new { x.DeploymentId, x.VolumeId })
                .OnDelete(DeleteBehavior.Restrict);
            r.Property(x => x.PreviousAuthenticatedName).HasMaxLength(8192).IsRequired();
            r.Property(x => x.NewAuthenticatedName).HasMaxLength(8192);
            r.Property(x => x.TerminalSignature).HasMaxLength(3309);
        });
    }
}
