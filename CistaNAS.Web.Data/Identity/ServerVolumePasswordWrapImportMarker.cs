using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Identity;

/// <summary>One-time marker; keep it even when all imported wraps are retired.</summary>
public sealed class ServerVolumePasswordWrapImportMarker
{
    public Guid VolumeId { get; init; }

    internal static void Configure(ModelBuilder builder)
    {
        var entity = builder.Entity<ServerVolumePasswordWrapImportMarker>();
        entity.ToTable("ServerVolumePasswordWrapImportMarkers");
        entity.HasKey(row => row.VolumeId);
    }
}
