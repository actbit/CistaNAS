namespace CistaNAS.Shared.Crypto.V4;

public static class V4AssociatedData
{
    public static byte[] BuildVolumeKeyWrapAad(
        string layer, string instanceId, string userId, string volumeId,
        int keyEpoch, string algorithm)
        => V4BinaryEncoding.EncodeDomain($"CistaNAS/v4/{layer}",
            V4ContextField.String("instanceId", instanceId),
            V4ContextField.String("userId", userId),
            V4ContextField.String("volumeId", volumeId),
            V4ContextField.Int32("keyEpoch", keyEpoch),
            V4ContextField.String("algorithm", algorithm),
            V4ContextField.Int32("formatVersion", V4Constants.CryptoFormatVersion));

    public static byte[] BuildFileKeyWrapAad(
        string instanceId, string userId, string volumeId, string fileId,
        int e2eeKeyEpoch, int fileKeyGeneration, string algorithm)
        => V4BinaryEncoding.EncodeDomain("CistaNAS/v4/client-file-wrap",
            V4ContextField.String("instanceId", instanceId),
            V4ContextField.String("userId", userId),
            V4ContextField.String("volumeId", volumeId),
            V4ContextField.String("fileId", fileId),
            V4ContextField.Int32("keyEpoch", e2eeKeyEpoch),
            V4ContextField.Int32("fileKeyGeneration", fileKeyGeneration),
            V4ContextField.String("algorithm", algorithm),
            V4ContextField.Int32("formatVersion", V4Constants.CryptoFormatVersion));

    public static byte[] BuildIdentityKeyWrapAad(
        string instanceId, string userId, string keyId, int keyGeneration, string algorithm)
        => V4BinaryEncoding.EncodeDomain("CistaNAS/v4/identity-key-wrap",
            V4ContextField.String("instanceId", instanceId),
            V4ContextField.String("userId", userId),
            V4ContextField.String("keyId", keyId),
            V4ContextField.Int32("keyGeneration", keyGeneration),
            V4ContextField.String("algorithm", algorithm),
            V4ContextField.Int32("formatVersion", V4Constants.CryptoFormatVersion));

    public static byte[] BuildChunkAad(in V4ChunkContext context, string layer)
        => V4BinaryEncoding.EncodeDomain($"CistaNAS/v4/chunk/{layer}",
            V4ContextField.String("instanceId", context.InstanceId),
            V4ContextField.String("volumeId", context.VolumeId),
            V4ContextField.String("fileId", context.FileId),
            V4ContextField.String("fileName", context.FileName),
            V4ContextField.Int64("fileLength", context.FileLength),
            V4ContextField.Int32("chunkIndex", context.ChunkIndex),
            V4ContextField.Int32("revision", context.Revision),
            V4ContextField.Int32("e2eeKeyEpoch", context.E2eeKeyEpoch),
            V4ContextField.Int32("serverKeyEpoch", context.ServerKeyEpoch),
            V4ContextField.Int32("fileKeyGeneration", context.FileKeyGeneration),
            V4ContextField.Int32("payloadLength", context.PayloadLength),
            V4ContextField.String("cipherSuiteId", context.CipherSuiteId),
            V4ContextField.Int32("formatVersion", V4Constants.CryptoFormatVersion));
}
