using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

// The first opt-in streaming G1 scope is deliberately exclusive while its
// durable signed name is pending. An older ordinary begin stores only the
// signed intent digest, not searchable names, so it cannot safely share this
// initial-name reservation. No expiry releases a pending reservation.
internal static class V8SequentialInitialNameBinding
{
    internal static byte[]? Encode(V8SequentialReservation reservation)
    {
        if (!reservation.HasValidInitialNameShape) throw new InvalidDataException("Invalid signed sequential initial name shape.");
        if (reservation.InitialName is null) return null;
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(reservation.InitialName);
        return bytes.Length <= 8192 ? bytes : throw new InvalidDataException("The signed initial name is too large.");
    }

    internal static V8AuthenticatedNamespaceRecord? Decode(byte[]? bytes)
    {
        if (bytes is not { Length: > 0 and <= 8192 }) return null;
        try
        {
            var record = JsonSerializer.Deserialize<V8AuthenticatedNamespaceRecord>(bytes);
            return record is not null && JsonSerializer.SerializeToUtf8Bytes(record).AsSpan().SequenceEqual(bytes) ? record : null;
        }
        catch (JsonException) { return null; }
    }

    internal static bool Matches(V8SequentialAdmissionRecord row, V8SequentialReservation reservation)
    {
        byte[]? expected = Encode(reservation);
        return expected is null ? row.InitialAuthenticatedName is null
            : row.InitialAuthenticatedName is not null && row.InitialAuthenticatedName.AsSpan().SequenceEqual(expected);
    }

    internal static async Task<bool> HasPendingAsync(AppDbContext db, Guid deployment, Guid volume, CancellationToken ct)
    {
        if (await V8InitialOverlayStore.HasOpenDraftAsync(db, deployment, volume, ct)) return true;
        var pending = await db.Set<V8SequentialAdmissionRecord>().AsNoTracking().Where(a => a.DeploymentId == deployment
            && a.VolumeId == volume && a.InitialAuthenticatedName != null
            && (!db.Set<V8SaveOperationReceipt>().Any(r => r.DeploymentId == a.DeploymentId && r.VolumeId == a.VolumeId
                && r.FileId == a.FileId && r.SaveId == a.SaveId && r.OwnerId == a.OwnerId && r.KeyEpoch == a.KeyEpoch
                && r.ExpectedGeneration == 0 && r.CompletedGeneration == 1)
                || !db.Set<V8FileDescriptorRecord>().Any(f => f.DeploymentId == a.DeploymentId && f.VolumeId == a.VolumeId
                    && f.FileId == a.FileId && f.KeyEpoch == a.KeyEpoch && f.InitialNameSaveId == a.SaveId
                    && f.InitialNameGeneration == 1 && f.InitialNameSha256 != null))).Take(2).ToArrayAsync(ct);
        if (pending.Length == 0) return false;
        return pending.Length != 1 || !await V8OfflineNamedInitialRecoveryInspection.IsVerifiedRuntimeTerminalAsync(db, pending[0], ct);
    }

    internal static Task<bool> HasPendingOrdinaryAsync(AppDbContext db, Guid deployment, Guid volume, CancellationToken ct)
        => db.Set<V8UploadAdmissionRecord>().AsNoTracking().AnyAsync(a => a.DeploymentId == deployment && a.VolumeId == volume
            && a.ExpectedGeneration == 0 && !db.Set<V8SaveOperationReceipt>().Any(r => r.DeploymentId == a.DeploymentId
                && r.VolumeId == a.VolumeId && r.FileId == a.FileId && r.SaveId == a.SaveId && r.OwnerId == a.OwnerId
                && r.KeyEpoch == a.KeyEpoch && r.ExpectedGeneration == 0 && r.CompletedGeneration == 1), ct);
}
