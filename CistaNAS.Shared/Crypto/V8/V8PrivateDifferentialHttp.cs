namespace CistaNAS.Shared.Crypto.V8;

/// <summary>Explicit isolated owner writer wire constants; no normal route is
/// enabled by referencing this type.</summary>
internal sealed record V8PrivateDifferentialBaseline(V8PinnedReadScope Scope, Guid SaveId);

internal static class V8PrivateDifferentialHttp
{
    internal const string Route = "/api/v8/private/differential-v1";
    internal const string HashHeader = "X-CistaNAS-Ciphertext-SHA256";
    internal const int MaxIntentBytes = 32 * 1024;
    internal const int MaxChunkBody = V8DeltaSavePreparation.ChunkBytes + 44;
}
