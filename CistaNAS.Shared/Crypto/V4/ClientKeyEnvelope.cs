using System.Security.Cryptography;

namespace CistaNAS.Shared.Crypto.V4;

public static class ClientKeyEnvelope
{
    public static byte[] GenerateE2eeVolumeKey()
        => RandomNumberGenerator.GetBytes(V4Constants.KeySize);

    public static byte[] GenerateClientFileDek()
        => RandomNumberGenerator.GetBytes(V4Constants.KeySize);

    public static V4KeyEnvelope WrapE2eeVolumeKey(
        ReadOnlySpan<byte> clientUnlockKey, ReadOnlySpan<byte> e2eeVolumeKey,
        string instanceId, string userId, string volumeId, int e2eeKeyEpoch)
    {
        V4Constants.ValidateKey(clientUnlockKey, nameof(clientUnlockKey));
        V4Constants.ValidateKey(e2eeVolumeKey, nameof(e2eeVolumeKey));
        byte[] kek = DomainSeparatedKdf.DeriveClientVolumeKek(
            clientUnlockKey, instanceId, userId, volumeId, e2eeKeyEpoch);
        byte[] aad = V4AssociatedData.BuildVolumeKeyWrapAad(
            "client-volume-wrap", instanceId, userId, volumeId,
            e2eeKeyEpoch, V4Constants.KeyWrapCipherSuiteId);
        try
        {
            return V4Aead.EncryptChaCha(kek, e2eeVolumeKey, aad, e2eeKeyEpoch, 0);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
            CryptographicOperations.ZeroMemory(aad);
        }
    }

    public static byte[] UnwrapE2eeVolumeKey(
        V4KeyEnvelope envelope, ReadOnlySpan<byte> clientUnlockKey,
        string instanceId, string userId, string volumeId, int e2eeKeyEpoch)
    {
        if (envelope.KeyEpoch != e2eeKeyEpoch)
            throw new CryptographicException("E2EE ボリューム鍵の世代が一致しません。");
        byte[] kek = DomainSeparatedKdf.DeriveClientVolumeKek(
            clientUnlockKey, instanceId, userId, volumeId, e2eeKeyEpoch);
        byte[] aad = V4AssociatedData.BuildVolumeKeyWrapAad(
            "client-volume-wrap", instanceId, userId, volumeId,
            e2eeKeyEpoch, V4Constants.KeyWrapCipherSuiteId);
        try
        {
            byte[] key = V4Aead.DecryptChaCha(envelope, kek, aad);
            V4Constants.ValidateKey(key, "E2eeVolumeKey");
            return key;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
            CryptographicOperations.ZeroMemory(aad);
        }
    }

    public static V4KeyEnvelope WrapClientFileDek(
        ReadOnlySpan<byte> e2eeVolumeKey, ReadOnlySpan<byte> clientFileDek,
        string instanceId, string userId, string volumeId, string fileId,
        int e2eeKeyEpoch, int fileKeyGeneration)
    {
        V4Constants.ValidateKey(e2eeVolumeKey, nameof(e2eeVolumeKey));
        V4Constants.ValidateKey(clientFileDek, nameof(clientFileDek));
        byte[] kek = DomainSeparatedKdf.DeriveClientFileWrapKek(
            e2eeVolumeKey, instanceId, userId, volumeId, fileId,
            e2eeKeyEpoch, fileKeyGeneration);
        byte[] aad = V4AssociatedData.BuildFileKeyWrapAad(
            instanceId, userId, volumeId, fileId, e2eeKeyEpoch,
            fileKeyGeneration, V4Constants.KeyWrapCipherSuiteId);
        try
        {
            return V4Aead.EncryptChaCha(kek, clientFileDek, aad,
                e2eeKeyEpoch, fileKeyGeneration);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
            CryptographicOperations.ZeroMemory(aad);
        }
    }

    public static byte[] UnwrapClientFileDek(
        V4KeyEnvelope envelope, ReadOnlySpan<byte> e2eeVolumeKey,
        string instanceId, string userId, string volumeId, string fileId,
        int e2eeKeyEpoch, int fileKeyGeneration)
    {
        if (envelope.KeyEpoch != e2eeKeyEpoch || envelope.KeyGeneration != fileKeyGeneration)
            throw new CryptographicException("ClientFileDEK の世代が一致しません。");
        byte[] kek = DomainSeparatedKdf.DeriveClientFileWrapKek(
            e2eeVolumeKey, instanceId, userId, volumeId, fileId,
            e2eeKeyEpoch, fileKeyGeneration);
        byte[] aad = V4AssociatedData.BuildFileKeyWrapAad(
            instanceId, userId, volumeId, fileId, e2eeKeyEpoch,
            fileKeyGeneration, V4Constants.KeyWrapCipherSuiteId);
        try
        {
            byte[] dek = V4Aead.DecryptChaCha(envelope, kek, aad);
            V4Constants.ValidateKey(dek, "ClientFileDEK");
            return dek;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
            CryptographicOperations.ZeroMemory(aad);
        }
    }

    public static V4KeyEnvelope WrapIdentityPrivateKey(
        ReadOnlySpan<byte> clientUnlockKey, ReadOnlySpan<byte> identityPrivateKey,
        string instanceId, string userId, string keyId, int keyGeneration)
    {
        byte[] kek = DomainSeparatedKdf.DeriveIdentityWrapKek(
            clientUnlockKey, instanceId, userId, keyId, keyGeneration);
        byte[] aad = V4AssociatedData.BuildIdentityKeyWrapAad(
            instanceId, userId, keyId, keyGeneration, V4Constants.KeyWrapCipherSuiteId);
        try
        {
            return V4Aead.EncryptChaCha(kek, identityPrivateKey, aad, 0, keyGeneration);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
            CryptographicOperations.ZeroMemory(aad);
        }
    }

    public static byte[] UnwrapIdentityPrivateKey(
        V4KeyEnvelope envelope, ReadOnlySpan<byte> clientUnlockKey,
        string instanceId, string userId, string keyId, int keyGeneration)
    {
        if (envelope.KeyGeneration != keyGeneration)
            throw new CryptographicException("Identity Key の世代が一致しません。");
        byte[] kek = DomainSeparatedKdf.DeriveIdentityWrapKek(
            clientUnlockKey, instanceId, userId, keyId, keyGeneration);
        byte[] aad = V4AssociatedData.BuildIdentityKeyWrapAad(
            instanceId, userId, keyId, keyGeneration, V4Constants.KeyWrapCipherSuiteId);
        try
        {
            return V4Aead.DecryptChaCha(envelope, kek, aad);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
            CryptographicOperations.ZeroMemory(aad);
        }
    }
}
