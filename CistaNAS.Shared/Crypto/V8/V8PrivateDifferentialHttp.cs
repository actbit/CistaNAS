namespace CistaNAS.Shared.Crypto.V8;

/// <summary>Explicit isolated owner writer wire constants; no normal route is
/// enabled by referencing this type.</summary>
internal sealed record V8PrivateDifferentialBaseline(V8PinnedReadScope Scope, Guid SaveId);

/// <summary>Compact final statement; all ordinal references are reconstructed
/// from the durable plan, declarations and predecessor. No chunk array crosses
/// the final wire request, even though the signed layout binds every ordinal.</summary>
internal sealed record V8DeltaDraftFinalHeader(V8PinnedReadScope Target, Guid SaveId, Guid BaselineSaveId,
    long Length, int ChunkBytes, V8FileDekRecord Dek, byte[] EncryptedMetadata, V8ConferredFileProof OwnerProof)
{
    internal static V8DeltaDraftFinalHeader FromIntent(V8DeltaIntent intent)
        => new(intent.Target, intent.SaveId, intent.BaselineSaveId, intent.Length, intent.ChunkBytes,
            intent.Dek, intent.EncryptedMetadata, intent.OwnerProof);
}

internal static class V8PrivateDifferentialHttp
{
    internal const string Route = "/api/v8/private/differential-v1";
    internal const string HashHeader = "X-CistaNAS-Ciphertext-SHA256";
    internal const int MaxIntentBytes = 32 * 1024;
    internal const int MaxChunkBody = V8DeltaSavePreparation.ChunkBytes + 44;
}
