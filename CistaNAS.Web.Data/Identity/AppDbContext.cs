using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Identity;

public sealed class AppDbContext : IdentityDbContext<ApplicationUser, ApplicationRole, string>
{
    public AppDbContext(DbContextOptions<AppDbContext> options) : base(options) { }

    public DbSet<GroupEntity> Groups { get; set; } = null!;
    public DbSet<GroupMemberEntity> GroupMembers { get; set; } = null!;
    public DbSet<DataProtectionKeyRecord> DataProtectionKeys { get; set; } = null!;
    public DbSet<V8VolumeAuthorityRecord> V8VolumeAuthorities => Set<V8VolumeAuthorityRecord>();
    public DbSet<V8VolumeSlotRecord> V8VolumeSlots => Set<V8VolumeSlotRecord>();
    public DbSet<V8SigningIdentityRecord> V8SigningIdentities => Set<V8SigningIdentityRecord>();

    protected override void OnModelCreating(ModelBuilder builder)
    {
        base.OnModelCreating(builder);
        E2eeCatalogImport.Configure(builder);
        ServerVolumeCanonicalDeploymentRecord.Configure(builder);
        V8LocalWriterAdmissionRecord.Configure(builder);
        ServerVolumePasswordWrapRecord.Configure(builder);
        ServerVolumePasswordWrapImportMarker.Configure(builder);
        V8VolumeSlotRecord.Configure(builder);
        V8VolumeAuthorityRecord.Configure(builder);
        V8OwnerVolumeCreationProofRecord.Configure(builder);
        V8FileDescriptorRecord.Configure(builder);
        V8NamespaceNodeRecord.Configure(builder);
        V8NamespaceRenameReceiptRecord.Configure(builder);
        V8DirectoryMutationReceiptRecord.Configure(builder);
        V8NamespaceFileTombstoneRecord.Configure(builder);
        V8SaveOperationReceipt.Configure(builder);
        V8UploadAdmissionRecord.Configure(builder);
        V8SequentialAdmissionRecord.Configure(builder);
        V8DeltaAdmissionRecord.Configure(builder);
        V8DeltaDraftRecord.Configure(builder);
        V8DeltaOverlayPageRecord.Configure(builder);
        V8InitialOverlayDraftRecord.Configure(builder);
        V8SigningIdentityRecord.Configure(builder);
        V8PasswordVaultRecord.Configure(builder);
        V8PasswordVaultConsentRecord.Configure(builder);

        builder.Entity<DataProtectionKeyRecord>(entity =>
        {
            entity.ToTable("DataProtectionKeys");
            entity.HasKey(key => key.Id);
            entity.Property(key => key.Id).HasMaxLength(64);
            entity.Property(key => key.Xml).IsRequired();
        });

        builder.Entity<ApplicationUser>(e =>
        {
            e.ToTable("Users");
            // Base64 V7 public keys are 30,240 characters.
            e.Property(u => u.PublicKey).HasMaxLength(32768);
            e.Property(u => u.EcdhIdentitySalt).HasMaxLength(64);
        });
        builder.Entity<ApplicationRole>(e => e.ToTable("Roles"));
        builder.Entity<IdentityUserRole<string>>(e => e.ToTable("UserRoles"));
        builder.Entity<IdentityRoleClaim<string>>(e => e.ToTable("RoleClaims"));
        builder.Entity<IdentityUserClaim<string>>(e => e.ToTable("UserClaims"));
        builder.Entity<IdentityUserLogin<string>>(e => e.ToTable("UserLogins"));
        builder.Entity<IdentityUserToken<string>>(e => e.ToTable("UserTokens"));

        builder.Entity<GroupEntity>(e =>
        {
            e.ToTable("Groups");
            e.HasKey(g => g.Id);
            e.HasIndex(g => g.GroupName).IsUnique();
            e.Property(g => g.GroupName).HasMaxLength(64).IsRequired();
            e.Property(g => g.OwnerUser).HasMaxLength(128).IsRequired();
            e.HasMany(g => g.Members)
                .WithOne(m => m.Group)
                .HasForeignKey(m => m.GroupId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        builder.Entity<GroupMemberEntity>(e =>
        {
            e.ToTable("GroupMembers");
            e.HasKey(m => m.Id);
            e.Property(m => m.Username).HasMaxLength(128).IsRequired();
            e.HasIndex(m => new { m.GroupId, m.Username }).IsUnique();
        });
    }
}

public sealed class GroupEntity
{
    public int Id { get; set; }
    public required string GroupName { get; set; }
    public required string OwnerUser { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public List<GroupMemberEntity> Members { get; set; } = [];
}

public sealed class GroupMemberEntity
{
    public int Id { get; set; }
    public string Username { get; set; } = "";
    public int GroupId { get; set; }
    public GroupEntity Group { get; set; } = null!;
}
