using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Identity;

/// <summary>Dormant storage for a portable V8 namespace node. There is no plaintext
/// name or path. The authoritative writer must verify the authenticated name record
/// and canonical parent-scoped lookup value before writing a node.</summary>
public sealed class V8NamespaceNodeRecord
{
    public Guid DeploymentId { get; set; }
    public Guid VolumeId { get; set; }
    public Guid NodeId { get; set; }
    public Guid? ParentNodeId { get; set; }
    // The implicit root has null ParentNodeId. Use the matching nonnullable value
    // for uniqueness, including root-level names on SQLite and PostgreSQL.
    public Guid ParentCollisionKey { get; set; }
    // A null FileId denotes a directory. File nodes pair with a committed descriptor.
    public Guid? FileId { get; set; }
    public int KeyEpoch { get; set; }
    public long NodeRevision { get; set; }
    public required string NameLookupToken { get; set; }
    public required byte[] EncryptedName { get; set; }
    public required byte[] OwnerNameSignature { get; set; }
    public V8VolumeAuthorityRecord Volume { get; set; } = null!;
    public V8NamespaceNodeRecord? Parent { get; set; }
    public V8FileDescriptorRecord? File { get; set; }

    internal static void Configure(ModelBuilder builder)
    {
        builder.Entity<V8NamespaceNodeRecord>(node =>
        {
            node.ToTable("V8NamespaceNodes", table =>
            {
                table.HasCheckConstraint("CK_V8NamespaceNodes_ParentCollisionKey",
                    "\"ParentCollisionKey\" = COALESCE(\"ParentNodeId\", '00000000-0000-0000-0000-000000000000')");
                table.HasCheckConstraint("CK_V8NamespaceNodes_NodeRevision", "\"NodeRevision\" >= 1");
                table.HasCheckConstraint("CK_V8NamespaceNodes_KeyEpoch", "\"KeyEpoch\" >= 1");
                table.HasCheckConstraint("CK_V8NamespaceNodes_NonemptyNodeId",
                    "\"NodeId\" <> '00000000-0000-0000-0000-000000000000'");
                table.HasCheckConstraint("CK_V8NamespaceNodes_NotItsOwnParent",
                    "\"ParentNodeId\" IS NULL OR \"ParentNodeId\" <> \"NodeId\"");
            });
            node.HasKey(n => new { n.DeploymentId, n.VolumeId, n.NodeId });
            node.HasOne(n => n.Volume).WithMany().HasForeignKey(n => new { n.DeploymentId, n.VolumeId })
                .OnDelete(DeleteBehavior.Restrict);
            node.HasOne(n => n.Parent).WithMany().HasForeignKey(n => new { n.DeploymentId, n.VolumeId, n.ParentNodeId })
                .OnDelete(DeleteBehavior.Restrict);
            node.HasOne(n => n.File).WithMany().HasForeignKey(n => new { n.DeploymentId, n.VolumeId, n.FileId })
                .OnDelete(DeleteBehavior.Restrict);
            node.HasIndex(n => new { n.DeploymentId, n.VolumeId, n.ParentCollisionKey, n.NameLookupToken })
                .IsUnique();
            node.HasIndex(n => new { n.DeploymentId, n.VolumeId, n.FileId }).IsUnique();
            node.Property(n => n.NameLookupToken).IsRequired().HasMaxLength(64);
            node.Property(n => n.EncryptedName).IsRequired().HasMaxLength(1024);
            node.Property(n => n.OwnerNameSignature).IsRequired().HasMaxLength(3309);
        });
    }
}
