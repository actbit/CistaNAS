using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Identity;

/// <summary>An initial V8 public signing identity, keyed to the stable account ID.</summary>
public sealed class V8SigningIdentityRecord
{
    public Guid DeploymentId { get; set; }
    public required string UserId { get; set; }
    public int DerivationVersion { get; set; }
    public required byte[] Salt { get; set; }
    public required byte[] SigningPublicKey { get; set; }
    public required string Fingerprint { get; set; }
    public required byte[] EnrollmentSignature { get; set; }

    internal static void Configure(ModelBuilder builder)
    {
        builder.Entity<V8SigningIdentityRecord>(entity =>
        {
            entity.ToTable("V8SigningIdentities");
            entity.HasKey(id => new { id.DeploymentId, id.UserId });
            entity.HasOne<ApplicationUser>().WithMany().HasForeignKey(id => id.UserId)
                .OnDelete(DeleteBehavior.Cascade);
            entity.Property(id => id.Salt).HasMaxLength(32).IsRequired();
            entity.Property(id => id.SigningPublicKey).HasMaxLength(1952).IsRequired();
            entity.Property(id => id.Fingerprint).HasMaxLength(64).IsRequired();
            entity.Property(id => id.EnrollmentSignature).HasMaxLength(3309).IsRequired();
        });
    }
}
