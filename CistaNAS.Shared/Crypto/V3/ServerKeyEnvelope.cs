using System.Security.Cryptography;

namespace CistaNAS.Shared.Crypto.V3;

public static class ServerKeyEnvelope
{
    public static byte[] GenerateServerUserSecret()
        => RandomNumberGenerator.GetBytes(V3Constants.KeySize);

    public static byte[] GenerateServerVolumeKey()
        => RandomNumberGenerator.GetBytes(V3Constants.KeySize);

    public static V3KeyEnvelope WrapServerVolumeKey(
        ReadOnlySpan<byte> serverVolumeKey, ReadOnlySpan<byte> serverUnlockKey,
        ReadOnlySpan<byte> serverUserSecret, string instanceId, string userId,
        string volumeId, int serverKeyEpoch)
    {
        V3Constants.ValidateKey(serverVolumeKey, nameof(serverVolumeKey));
        byte[] kek = DomainSeparatedKdf.DeriveServerUnlockKek(
            serverUnlockKey, serverUserSecret, instanceId, userId, volumeId, serverKeyEpoch);
        byte[] aad = V3AssociatedData.BuildVolumeKeyWrapAad(
            "server-volume-wrap", instanceId, userId, volumeId,
            serverKeyEpoch, V3Constants.KeyWrapCipherSuiteId);
        try
        {
            return V3Aead.EncryptChaCha(kek, serverVolumeKey, aad, serverKeyEpoch, 0);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
            CryptographicOperations.ZeroMemory(aad);
        }
    }

    public static byte[] UnwrapServerVolumeKey(
        V3KeyEnvelope envelope, ReadOnlySpan<byte> serverUnlockKey,
        ReadOnlySpan<byte> serverUserSecret, string instanceId, string userId,
        string volumeId, int serverKeyEpoch)
    {
        if (envelope.KeyEpoch != serverKeyEpoch)
            throw new CryptographicException("サーバーボリューム鍵の世代が一致しません。");
        byte[] kek = DomainSeparatedKdf.DeriveServerUnlockKek(
            serverUnlockKey, serverUserSecret, instanceId, userId, volumeId, serverKeyEpoch);
        byte[] aad = V3AssociatedData.BuildVolumeKeyWrapAad(
            "server-volume-wrap", instanceId, userId, volumeId,
            serverKeyEpoch, V3Constants.KeyWrapCipherSuiteId);
        try
        {
            byte[] key = V3Aead.DecryptChaCha(envelope, kek, aad);
            V3Constants.ValidateKey(key, "ServerVolumeKey");
            return key;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
            CryptographicOperations.ZeroMemory(aad);
        }
    }

    public static byte[] DeriveServerFileDek(
        ReadOnlySpan<byte> serverVolumeKey, string instanceId, string volumeId,
        string fileId, int serverKeyEpoch, int fileKeyGeneration)
        => DomainSeparatedKdf.DeriveServerFileDek(
            serverVolumeKey, instanceId, volumeId, fileId,
            serverKeyEpoch, fileKeyGeneration);
}
