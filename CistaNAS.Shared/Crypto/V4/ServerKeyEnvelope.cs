using System.Security.Cryptography;

namespace CistaNAS.Shared.Crypto.V4;

public static class ServerKeyEnvelope
{
    public static byte[] GenerateServerUserSecret()
        => RandomNumberGenerator.GetBytes(V4Constants.KeySize);

    public static byte[] GenerateServerVolumeKey()
        => RandomNumberGenerator.GetBytes(V4Constants.KeySize);

    public static V4KeyEnvelope WrapServerVolumeKey(
        ReadOnlySpan<byte> serverVolumeKey, ReadOnlySpan<byte> serverUnlockKey,
        ReadOnlySpan<byte> serverUserSecret, string instanceId, string userId,
        string volumeId, int serverKeyEpoch)
    {
        V4Constants.ValidateKey(serverVolumeKey, nameof(serverVolumeKey));
        byte[] kek = DomainSeparatedKdf.DeriveServerUnlockKek(
            serverUnlockKey, serverUserSecret, instanceId, userId, volumeId, serverKeyEpoch);
        byte[] aad = V4AssociatedData.BuildVolumeKeyWrapAad(
            "server-volume-wrap", instanceId, userId, volumeId,
            serverKeyEpoch, V4Constants.KeyWrapCipherSuiteId);
        try
        {
            return V4Aead.EncryptChaCha(kek, serverVolumeKey, aad, serverKeyEpoch, 0);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
            CryptographicOperations.ZeroMemory(aad);
        }
    }

    public static byte[] UnwrapServerVolumeKey(
        V4KeyEnvelope envelope, ReadOnlySpan<byte> serverUnlockKey,
        ReadOnlySpan<byte> serverUserSecret, string instanceId, string userId,
        string volumeId, int serverKeyEpoch)
    {
        if (envelope.KeyEpoch != serverKeyEpoch)
            throw new CryptographicException("サーバーボリューム鍵の世代が一致しません。");
        byte[] kek = DomainSeparatedKdf.DeriveServerUnlockKek(
            serverUnlockKey, serverUserSecret, instanceId, userId, volumeId, serverKeyEpoch);
        byte[] aad = V4AssociatedData.BuildVolumeKeyWrapAad(
            "server-volume-wrap", instanceId, userId, volumeId,
            serverKeyEpoch, V4Constants.KeyWrapCipherSuiteId);
        try
        {
            byte[] key = V4Aead.DecryptChaCha(envelope, kek, aad);
            V4Constants.ValidateKey(key, "ServerVolumeKey");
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
