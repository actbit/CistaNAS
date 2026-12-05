namespace CistaNAS.Shared.Crypto.V3;

public static class V3AssociatedData
{
    public static byte[] BuildVolumeKeyWrapAad(
        string layer, string instanceId, string userId, string volumeId,
        int keyEpoch, string algorithm)
        => V3BinaryEncoding.EncodeDomain($"CistaNAS/v3/{layer}",
            V3ContextField.String("instanceId", instanceId),
            V3ContextField.String("userId", userId),
            V3ContextField.String("volumeId", volumeId),
            V3ContextField.Int32("keyEpoch", keyEpoch),
            V3ContextField.String("algorithm", algorithm),
            V3ContextField.Int32("formatVersion", V3Constants.CryptoFormatVersion));

    public static byte[] BuildFileKeyWrapAad(
        string instanceId, string userId, string volumeId, string fileId,
        int e2eeKeyEpoch, int fileKeyGeneration, string algorithm)
        => V3BinaryEncoding.EncodeDomain("CistaNAS/v3/client-file-wrap",
            V3ContextField.String("instanceId", instanceId),
            V3ContextField.String("userId", userId),
            V3ContextField.String("volumeId", volumeId),
            V3ContextField.String("fileId", fileId),
            V3ContextField.Int32("keyEpoch", e2eeKeyEpoch),
            V3ContextField.Int32("fileKeyGeneration", fileKeyGeneration),
            V3ContextField.String("algorithm", algorithm),
            V3ContextField.Int32("formatVersion", V3Constants.CryptoFormatVersion));

    public static byte[] BuildIdentityKeyWrapAad(
        string instanceId, string userId, string keyId, int keyGeneration, string algorithm)
        => V3BinaryEncoding.EncodeDomain("CistaNAS/v3/identity-key-wrap",
            V3ContextField.String("instanceId", instanceId),
            V3ContextField.String("userId", userId),
            V3ContextField.String("keyId", keyId),
            V3ContextField.Int32("keyGeneration", keyGeneration),
            V3ContextField.String("algorithm", algorithm),
            V3ContextField.Int32("formatVersion", V3Constants.CryptoFormatVersion));

    public static byte[] BuildChunkAad(in V3ChunkContext context, string layer)
        => V3BinaryEncoding.EncodeDomain($"CistaNAS/v3/chunk/{layer}",
            V3ContextField.String("instanceId", context.InstanceId),
            V3ContextField.String("volumeId", context.VolumeId),
            V3ContextField.String("fileId", context.FileId),
            V3ContextField.String("fileName", context.FileName),
            V3ContextField.Int64("fileLength", context.FileLength),
            V3ContextField.Int32("chunkIndex", context.ChunkIndex),
            V3ContextField.Int32("revision", context.Revision),
            V3ContextField.Int32("e2eeKeyEpoch", context.E2eeKeyEpoch),
            V3ContextField.Int32("serverKeyEpoch", context.ServerKeyEpoch),
            V3ContextField.Int32("fileKeyGeneration", context.FileKeyGeneration),
            V3ContextField.Int32("payloadLength", context.PayloadLength),
            V3ContextField.String("cipherSuiteId", context.CipherSuiteId),
            V3ContextField.Int32("formatVersion", V3Constants.CryptoFormatVersion));
}
