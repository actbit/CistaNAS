using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Identity;

/// <summary>Stopped verified V8 local pair binding and durable non-expiring authority claim.
/// This is separate from legacy/canonical password-wrap deployment admission.</summary>
public sealed class V8LocalWriterAdmissionRecord
{
    public const string PrimaryKey = "primary";
    public string Key { get; init; } = PrimaryKey;
    public Guid DeploymentId { get; init; }
    public string StorageIdentitySha256 { get; init; } = "";
    public string VerifiedOwnerSetSha256 { get; init; } = "";
    public string VerifiedCutSha256 { get; set; } = "";
    public Guid? WriterId { get; set; }
    public Guid Revision { get; set; }

    internal static void Configure(ModelBuilder builder)
    {
        var entity = builder.Entity<V8LocalWriterAdmissionRecord>();
        entity.ToTable("V8LocalWriterAdmissions");
        entity.HasKey(row => row.Key);
        entity.Property(row => row.Key).HasMaxLength(16);
        entity.Property(row => row.StorageIdentitySha256).IsRequired().HasMaxLength(64);
        entity.Property(row => row.VerifiedOwnerSetSha256).IsRequired().HasMaxLength(64);
        entity.Property(row => row.VerifiedCutSha256).IsRequired().HasMaxLength(64);
        entity.Property(row => row.Revision).IsConcurrencyToken();
    }
}
