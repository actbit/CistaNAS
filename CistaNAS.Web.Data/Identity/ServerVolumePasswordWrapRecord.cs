using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Identity;

/// <summary>Versioned server-encrypted volume password-wrap material; not a login credential.</summary>
public sealed class ServerVolumePasswordWrapRecord
{
    public Guid VolumeId { get; init; }
    public required string AccountId { get; init; }
    public Guid Version { get; set; }
    public required byte[] EncodedWrap { get; set; }

    internal static void Configure(ModelBuilder builder)
    {
        var entity = builder.Entity<ServerVolumePasswordWrapRecord>();
        entity.ToTable("ServerVolumePasswordWraps");
        entity.HasKey(row => new { row.VolumeId, row.AccountId });
        entity.HasIndex(row => row.AccountId);
        entity.Property(row => row.AccountId).HasMaxLength(256);
        entity.Property(row => row.Version).IsConcurrencyToken();
        entity.Property(row => row.EncodedWrap).HasMaxLength(65536).IsRequired();
        entity.HasOne<ApplicationUser>().WithMany().HasForeignKey(row => row.AccountId)
            .OnDelete(DeleteBehavior.Restrict);
    }
}
