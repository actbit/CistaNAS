using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Identity;

/// <summary>Only an opaque client-owned envelope. Never contains an unlock or account password.</summary>
public sealed class V8PasswordVaultRecord
{
    public Guid DeploymentId { get; set; }
    public required string AccountId { get; set; }
    public long Revision { get; set; }
    public required byte[] Envelope { get; set; }

    internal static void Configure(ModelBuilder builder)
    {
        builder.Entity<V8PasswordVaultRecord>(entity =>
        {
            entity.ToTable("V8PasswordVaults");
            entity.HasKey(r => new { r.DeploymentId, r.AccountId });
            entity.Property(r => r.AccountId).HasMaxLength(256);
            entity.Property(r => r.Envelope).HasMaxLength(32 * 1024);
        });
    }
}
