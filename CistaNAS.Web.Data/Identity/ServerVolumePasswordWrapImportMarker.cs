using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Identity;

/// <summary>One-time marker; keep it even when all imported wraps are retired.</summary>
public sealed class ServerVolumePasswordWrapImportMarker
{
    public Guid VolumeId { get; init; }
    public const string Unbound = "unbound";
    public const string Prepared = "prepared";
    public const string Active = "active";
    public const string Retiring = "retiring";
    public const string Retired = "retired";
    public string LifecycleState { get; set; } = Unbound;
    public string? VolumeName { get; set; }
    public string? OwnerAccountId { get; set; }
    public Guid Revision { get; set; }

    internal static void Configure(ModelBuilder builder)
    {
        var entity = builder.Entity<ServerVolumePasswordWrapImportMarker>();
        entity.ToTable("ServerVolumePasswordWrapImportMarkers");
        entity.HasKey(row => row.VolumeId);
        entity.Property(row => row.LifecycleState).IsRequired().HasMaxLength(24);
        entity.Property(row => row.VolumeName).HasMaxLength(128);
        entity.Property(row => row.OwnerAccountId).HasMaxLength(256);
        entity.Property(row => row.Revision).IsConcurrencyToken();
    }
}
