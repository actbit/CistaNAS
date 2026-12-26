using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace CistaNAS.Shared.Crypto.V8;

/// <summary>Explicit isolated owner writer wire constants; no normal route is
/// enabled by referencing this type.</summary>
internal sealed record V8PrivateDifferentialVolumeCapability(string Protocol, V8OwnerBootstrapScope Scope);
internal sealed record V8PrivateDifferentialBaseline(V8PinnedReadScope Scope, Guid SaveId);
internal sealed record V8PrivateDifferentialCapability(string Protocol, V8PinnedReadScope Target, long MaxPlainLength,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] int MaxOverlayCandidates = 0,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] int MaxChangedChunks = 0);

internal static class V8DeltaIntentDigest
{
    // Streaming canonical JSON preserves the exact v1 durable digest.
    internal static byte[] Compute(V8DeltaIntent intent)
    {
        using var sha = SHA256.Create();
        using var sink = new CryptoStream(Stream.Null, sha, CryptoStreamMode.Write, leaveOpen: true);
        JsonSerializer.Serialize(sink, intent);
        sink.FlushFinalBlock();
        return sha.Hash ?? throw new InvalidDataException("Missing differential intent digest.");
    }
}

/// <summary>Compact final statement; all ordinal references are reconstructed
/// from the durable plan, declarations and predecessor. No chunk array crosses
/// the final wire request, even though the signed layout binds every ordinal.</summary>
internal sealed record V8DeltaDraftFinalHeader(V8PinnedReadScope Target, Guid SaveId, Guid BaselineSaveId,
    long Length, int ChunkBytes, V8FileDekRecord Dek, byte[] EncryptedMetadata, V8ConferredFileProof OwnerProof,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] byte[]? IntentSha256 = null)
{
    internal static V8DeltaDraftFinalHeader FromIntent(V8DeltaIntent intent, bool bindDigest = false)
        => new(intent.Target, intent.SaveId, intent.BaselineSaveId, intent.Length, intent.ChunkBytes,
            intent.Dek, intent.EncryptedMetadata, intent.OwnerProof, bindDigest ? V8DeltaIntentDigest.Compute(intent) : null);
}

internal static class V8PrivateDifferentialHttp
{
    internal const string CapabilityVersion = "private-differential-geometry-v2";
    internal const string ChangedCapabilityVersion = "private-differential-geometry-v3";
    internal const string VolumeCapabilityVersion = "private-differential-volume-v1";
    internal static string FilePath(Guid fileId) => $"/files/{fileId:D}";
    internal const string Route = "/api/v8/private/differential-v1";
    internal const string ResolvedRoute = "/api/v8/private/resolved-differential-v1";
    internal const string NormalResolvedRoute = "/api/v8/owner/resolved-differential-v1";
    internal const string NormalResolvedVolumeCapabilityVersion = "owner-resolved-differential-volume-v1";
    internal const string NormalResolvedChangedCapabilityVersion = "owner-resolved-differential-geometry-v3";
    internal const string ResolvedVolumeCapabilityVersion = "private-resolved-differential-volume-v1";
    internal const string ResolvedChangedCapabilityVersion = "private-resolved-differential-geometry-v3";
    internal static string ResolvedFilePrefix(V8FileDekContext file)
        => V8SequentialReplacementHttp.ResolvedVolumePath(file) + FilePath(file.FileId);
    internal const string HashHeader = "X-CistaNAS-Ciphertext-SHA256";
    internal const int MaxIntentBytes = 32 * 1024;
    internal const int MaxChunkBody = V8DeltaSavePreparation.ChunkBytes + 44;
}
