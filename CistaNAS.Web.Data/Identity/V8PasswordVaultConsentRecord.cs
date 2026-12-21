using Microsoft.EntityFrameworkCore;
namespace CistaNAS.Web.Identity;
public sealed class V8PasswordVaultConsentRecord
{
    public Guid DeploymentId { get; set; }
    public required string AccountId { get; set; }
    public long Revision { get; set; }
    public bool Enabled { get; set; }

    internal static void Configure(ModelBuilder builder)
    {
        var entity = builder.Entity<V8PasswordVaultConsentRecord>();
        entity.ToTable("V8PasswordVaultConsents");
        entity.HasKey(r => new { r.DeploymentId, r.AccountId });
        entity.Property(r => r.AccountId).HasMaxLength(256);
    }
}
