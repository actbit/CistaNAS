using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Identity;

/// <summary>Verified stopped canonical candidate binding and durable database
/// writer admission. A crashed admission never expires automatically.</summary>
public sealed class ServerVolumeCanonicalDeploymentRecord
{
    public const string PrimaryKey = "primary";
    public string Key { get; init; } = PrimaryKey;
    public Guid DeploymentId { get; init; }
    public string StorageIdentitySha256 { get; init; } = "";
    public string VerifiedAuthoritySha256 { get; init; } = "";
    public string VerifiedObjectSetSha256 { get; init; } = "";
    public Guid? WriterId { get; set; }
    public Guid Revision { get; set; }

    internal static void Configure(ModelBuilder builder)
    {
        var entity = builder.Entity<ServerVolumeCanonicalDeploymentRecord>();
        entity.ToTable("ServerVolumeCanonicalDeployments");
        entity.HasKey(row => row.Key);
        entity.Property(row => row.Key).HasMaxLength(16);
        entity.Property(row => row.StorageIdentitySha256).IsRequired().HasMaxLength(64);
        entity.Property(row => row.VerifiedAuthoritySha256).IsRequired().HasMaxLength(64);
        entity.Property(row => row.VerifiedObjectSetSha256).IsRequired().HasMaxLength(64);
        entity.Property(row => row.Revision).IsConcurrencyToken();
    }
}
