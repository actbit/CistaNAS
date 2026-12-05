using System.Security.Cryptography;

namespace CistaNAS.Shared.Crypto.V3;

public static class ClientKeyEnvelope
{
    public static byte[] GenerateE2eeVolumeKey()
        => RandomNumberGenerator.GetBytes(V3Constants.KeySize);

    public static byte[] GenerateClientFileDek()
        => RandomNumberGenerator.GetBytes(V3Constants.KeySize);

    public static V3KeyEnvelope WrapE2eeVolumeKey(
        ReadOnlySpan<byte> clientUnlockKey, ReadOnlySpan<byte> e2eeVolumeKey,
        string instanceId, string userId, string volumeId, int e2eeKeyEpoch)
    {
        V3Constants.ValidateKey(clientUnlockKey, nameof(clientUnlockKey));
        V3Constants.ValidateKey(e2eeVolumeKey, nameof(e2eeVolumeKey));
        byte[] kek = DomainSeparatedKdf.DeriveClientVolumeKek(
            clientUnlockKey, instanceId, userId, volumeId, e2eeKeyEpoch);
        byte[] aad = V3AssociatedData.BuildVolumeKeyWrapAad(
            "client-volume-wrap", instanceId, userId, volumeId,
            e2eeKeyEpoch, V3Constants.KeyWrapCipherSuiteId);
        try
        {
            return V3Aead.EncryptChaCha(kek, e2eeVolumeKey, aad, e2eeKeyEpoch, 0);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
            CryptographicOperations.ZeroMemory(aad);
        }
    }

    public static byte[] UnwrapE2eeVolumeKey(
        V3KeyEnvelope envelope, ReadOnlySpan<byte> clientUnlockKey,
        string instanceId, string userId, string volumeId, int e2eeKeyEpoch)
    {
        if (envelope.KeyEpoch != e2eeKeyEpoch)
            throw new CryptographicException("E2EE ボリューム鍵の世代が一致しません。");
        byte[] kek = DomainSeparatedKdf.DeriveClientVolumeKek(
            clientUnlockKey, instanceId, userId, volumeId, e2eeKeyEpoch);
        byte[] aad = V3AssociatedData.BuildVolumeKeyWrapAad(
            "client-volume-wrap", instanceId, userId, volumeId,
            e2eeKeyEpoch, V3Constants.KeyWrapCipherSuiteId);
        try
        {
            byte[] key = V3Aead.DecryptChaCha(envelope, kek, aad);
            V3Constants.ValidateKey(key, "E2eeVolumeKey");
            return key;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
            CryptographicOperations.ZeroMemory(aad);
        }
    }

    public static V3KeyEnvelope WrapClientFileDek(
        ReadOnlySpan<byte> e2eeVolumeKey, ReadOnlySpan<byte> clientFileDek,
        string instanceId, string userId, string volumeId, string fileId,
        int e2eeKeyEpoch, int fileKeyGeneration)
    {
        V3Constants.ValidateKey(e2eeVolumeKey, nameof(e2eeVolumeKey));
        V3Constants.ValidateKey(clientFileDek, nameof(clientFileDek));
        byte[] kek = DomainSeparatedKdf.DeriveClientFileWrapKek(
            e2eeVolumeKey, instanceId, userId, volumeId, fileId,
            e2eeKeyEpoch, fileKeyGeneration);
        byte[] aad = V3AssociatedData.BuildFileKeyWrapAad(
            instanceId, userId, volumeId, fileId, e2eeKeyEpoch,
            fileKeyGeneration, V3Constants.KeyWrapCipherSuiteId);
        try
        {
            return V3Aead.EncryptChaCha(kek, clientFileDek, aad,
                e2eeKeyEpoch, fileKeyGeneration);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
            CryptographicOperations.ZeroMemory(aad);
        }
    }

    public static byte[] UnwrapClientFileDek(
        V3KeyEnvelope envelope, ReadOnlySpan<byte> e2eeVolumeKey,
        string instanceId, string userId, string volumeId, string fileId,
        int e2eeKeyEpoch, int fileKeyGeneration)
    {
        if (envelope.KeyEpoch != e2eeKeyEpoch || envelope.KeyGeneration != fileKeyGeneration)
            throw new CryptographicException("ClientFileDEK の世代が一致しません。");
        byte[] kek = DomainSeparatedKdf.DeriveClientFileWrapKek(
            e2eeVolumeKey, instanceId, userId, volumeId, fileId,
            e2eeKeyEpoch, fileKeyGeneration);
        byte[] aad = V3AssociatedData.BuildFileKeyWrapAad(
            instanceId, userId, volumeId, fileId, e2eeKeyEpoch,
            fileKeyGeneration, V3Constants.KeyWrapCipherSuiteId);
        try
        {
            byte[] dek = V3Aead.DecryptChaCha(envelope, kek, aad);
            V3Constants.ValidateKey(dek, "ClientFileDEK");
            return dek;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
            CryptographicOperations.ZeroMemory(aad);
        }
    }

    public static V3KeyEnvelope WrapIdentityPrivateKey(
        ReadOnlySpan<byte> clientUnlockKey, ReadOnlySpan<byte> identityPrivateKey,
        string instanceId, string userId, string keyId, int keyGeneration)
    {
        byte[] kek = DomainSeparatedKdf.DeriveIdentityWrapKek(
            clientUnlockKey, instanceId, userId, keyId, keyGeneration);
        byte[] aad = V3AssociatedData.BuildIdentityKeyWrapAad(
            instanceId, userId, keyId, keyGeneration, V3Constants.KeyWrapCipherSuiteId);
        try
        {
            return V3Aead.EncryptChaCha(kek, identityPrivateKey, aad, 0, keyGeneration);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
            CryptographicOperations.ZeroMemory(aad);
        }
    }

    public static byte[] UnwrapIdentityPrivateKey(
        V3KeyEnvelope envelope, ReadOnlySpan<byte> clientUnlockKey,
        string instanceId, string userId, string keyId, int keyGeneration)
    {
        if (envelope.KeyGeneration != keyGeneration)
            throw new CryptographicException("Identity Key の世代が一致しません。");
        byte[] kek = DomainSeparatedKdf.DeriveIdentityWrapKek(
            clientUnlockKey, instanceId, userId, keyId, keyGeneration);
        byte[] aad = V3AssociatedData.BuildIdentityKeyWrapAad(
            instanceId, userId, keyId, keyGeneration, V3Constants.KeyWrapCipherSuiteId);
        try
        {
            return V3Aead.DecryptChaCha(envelope, kek, aad);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
            CryptographicOperations.ZeroMemory(aad);
        }
    }
}
