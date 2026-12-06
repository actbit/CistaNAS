using System.Security.Cryptography;

namespace CistaNAS.Shared.Crypto.V4;

/// <summary>
/// v4 Identity Key と Shared モードの KEM ラップをまとめたクライアント側ロジック。
/// 秘密鍵は ClientUnlockKey でラップした状態だけをサーバーへ保存する。
/// </summary>
public static class V4IdentityKeyService
{
    public static V4IdentityPublicKeyRecord BuildPublicRecord(
        string keyId, V4HybridKemPublicKey publicKey, int keyGeneration = 1)
    {
        ArgumentException.ThrowIfNullOrEmpty(keyId);
        if (keyGeneration < 1) throw new ArgumentOutOfRangeException(nameof(keyGeneration));
        byte[] encoded = HybridKemProvider.SerializePublicKey(publicKey);
        byte[] fingerprint = SHA256.HashData(encoded);
        return new V4IdentityPublicKeyRecord
        {
            KeyId = keyId,
            Algorithm = V4Constants.HybridKemSuiteId,
            PublicKey = encoded,
            FingerprintSha256 = Convert.ToHexString(fingerprint),
            KeyGeneration = keyGeneration,
        };
    }

    public static V4EncryptedIdentityPrivateKeyRecord ProtectPrivateKey(
        string keyId, V4HybridKemPrivateKey privateKey, ReadOnlySpan<byte> clientUnlockKey,
        string instanceId, string userId, int keyGeneration = 1)
    {
        byte[] encoded = HybridKemProvider.SerializePrivateKey(privateKey);
        try
        {
            return new V4EncryptedIdentityPrivateKeyRecord
            {
                KeyId = keyId,
                Envelope = ClientKeyEnvelope.WrapIdentityPrivateKey(
                    clientUnlockKey, encoded, instanceId, userId, keyId, keyGeneration),
            };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(encoded);
        }
    }

    public static V4HybridKemPrivateKey UnprotectPrivateKey(
        V4EncryptedIdentityPrivateKeyRecord record, ReadOnlySpan<byte> clientUnlockKey,
        string instanceId, string userId, int keyGeneration)
    {
        byte[] encoded = ClientKeyEnvelope.UnwrapIdentityPrivateKey(
            record.Envelope, clientUnlockKey, instanceId, userId, record.KeyId, keyGeneration);
        try
        {
            return HybridKemProvider.DeserializePrivateKey(encoded);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(encoded);
        }
    }

    public static V4HybridE2eeVolumeKeyEnvelope WrapVolumeKey(
        V4HybridKemPublicKey recipientPublicKey, string identityKeyId, string instanceId, string recipientUserId,
        string volumeId, int keyEpoch, ReadOnlySpan<byte> e2eeVolumeKey)
    {
        V4Constants.ValidateKey(e2eeVolumeKey, nameof(e2eeVolumeKey));
        V4HybridKemEncapsulation encapsulated = HybridKemProvider.Encapsulate(
            recipientPublicKey, recipientUserId, volumeId, keyEpoch);
        byte[] info = V4BinaryEncoding.EncodeDomain("CistaNAS/v4/hybrid-volume-wrap-kek",
            V4ContextField.String("recipientUserId", recipientUserId),
            V4ContextField.String("volumeId", volumeId),
            V4ContextField.Int32("keyEpoch", keyEpoch));
        byte[] kek = DomainSeparatedKdf.HkdfExpandSha512(
            encapsulated.SharedSecret, info, V4Constants.KeySize);
        byte[] aad = V4AssociatedData.BuildVolumeKeyWrapAad(
            "hybrid-kem-volume-wrap", instanceId, recipientUserId, volumeId,
            keyEpoch, V4Constants.HybridKemSuiteId);
        try
        {
            V4KeyEnvelope wrapped = V4Aead.EncryptChaCha(kek, e2eeVolumeKey, aad, keyEpoch, 0);
            wrapped.Algorithm = V4Constants.HybridKemSuiteId + "+chacha20-poly1305";
            return new V4HybridE2eeVolumeKeyEnvelope
            {
                IdentityKeyId = identityKeyId,
                RecipientUserId = recipientUserId,
                VolumeId = volumeId,
                KeyEpoch = keyEpoch,
                Sntrup761Ciphertext = encapsulated.Ciphertext.Sntrup761,
                FrodoKem1344ShakeCiphertext = encapsulated.Ciphertext.FrodoKem1344Shake,
                WrappedE2eeVolumeKey = wrapped,
            };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(encapsulated.SharedSecret);
            CryptographicOperations.ZeroMemory(info);
            CryptographicOperations.ZeroMemory(kek);
            CryptographicOperations.ZeroMemory(aad);
        }
    }

    public static byte[] UnwrapVolumeKey(
        V4HybridKemPrivateKey recipientPrivateKey, V4HybridKemPublicKey recipientPublicKey,
        V4HybridE2eeVolumeKeyEnvelope envelope, string identityKeyId, string instanceId, string recipientUserId,
        string volumeId, int keyEpoch)
    {
        if (!string.Equals(envelope.Algorithm, V4Constants.HybridKemSuiteId + "+chacha20-poly1305", StringComparison.Ordinal)
            || !string.Equals(envelope.IdentityKeyId, identityKeyId, StringComparison.Ordinal)
            || !string.Equals(envelope.RecipientUserId, recipientUserId, StringComparison.Ordinal)
            || !string.Equals(envelope.VolumeId, volumeId, StringComparison.Ordinal)
            || envelope.KeyEpoch != keyEpoch)
            throw new CryptographicException("v4 Shared の鍵ラップコンテキストが一致しません。");
        byte[] shared = HybridKemProvider.Decapsulate(recipientPrivateKey, recipientPublicKey,
            new V4HybridKemCiphertext(envelope.Sntrup761Ciphertext, envelope.FrodoKem1344ShakeCiphertext),
            recipientUserId, volumeId, keyEpoch);
        byte[] info = V4BinaryEncoding.EncodeDomain("CistaNAS/v4/hybrid-volume-wrap-kek",
            V4ContextField.String("recipientUserId", recipientUserId),
            V4ContextField.String("volumeId", volumeId),
            V4ContextField.Int32("keyEpoch", keyEpoch));
        byte[] kek = DomainSeparatedKdf.HkdfExpandSha512(shared, info, V4Constants.KeySize);
        byte[] aad = V4AssociatedData.BuildVolumeKeyWrapAad(
            "hybrid-kem-volume-wrap", instanceId, recipientUserId, volumeId,
            keyEpoch, V4Constants.HybridKemSuiteId);
        try
        {
            V4KeyEnvelope wrapped = envelope.WrappedE2eeVolumeKey;
            if (!string.Equals(wrapped.Algorithm, V4Constants.HybridKemSuiteId + "+chacha20-poly1305", StringComparison.Ordinal))
                throw new CryptographicException("v4 Shared の鍵ラップ方式が不正です。");
            var chachaEnvelope = new V4KeyEnvelope
            {
                Algorithm = V4Constants.KeyWrapCipherSuiteId,
                Nonce = wrapped.Nonce,
                Ciphertext = wrapped.Ciphertext,
                Tag = wrapped.Tag,
                KeyEpoch = wrapped.KeyEpoch,
                KeyGeneration = wrapped.KeyGeneration,
            };
            byte[] key = V4Aead.DecryptChaCha(chachaEnvelope, kek, aad);
            V4Constants.ValidateKey(key, "E2eeVolumeKey");
            return key;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(shared);
            CryptographicOperations.ZeroMemory(info);
            CryptographicOperations.ZeroMemory(kek);
            CryptographicOperations.ZeroMemory(aad);
        }
    }
}
