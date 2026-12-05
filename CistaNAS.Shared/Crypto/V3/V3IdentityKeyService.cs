using System.Security.Cryptography;

namespace CistaNAS.Shared.Crypto.V3;

/// <summary>
/// v3 Identity Key と Shared モードの KEM ラップをまとめたクライアント側ロジック。
/// 秘密鍵は ClientUnlockKey でラップした状態だけをサーバーへ保存する。
/// </summary>
public static class V3IdentityKeyService
{
    public static V3IdentityPublicKeyRecord BuildPublicRecord(
        string keyId, V3HybridKemPublicKey publicKey, int keyGeneration = 1)
    {
        ArgumentException.ThrowIfNullOrEmpty(keyId);
        if (keyGeneration < 1) throw new ArgumentOutOfRangeException(nameof(keyGeneration));
        byte[] encoded = HybridKemProvider.SerializePublicKey(publicKey);
        byte[] fingerprint = SHA256.HashData(encoded);
        return new V3IdentityPublicKeyRecord
        {
            KeyId = keyId,
            Algorithm = V3Constants.HybridKemSuiteId,
            PublicKey = encoded,
            FingerprintSha256 = Convert.ToHexString(fingerprint),
            KeyGeneration = keyGeneration,
        };
    }

    public static V3EncryptedIdentityPrivateKeyRecord ProtectPrivateKey(
        string keyId, V3HybridKemPrivateKey privateKey, ReadOnlySpan<byte> clientUnlockKey,
        string instanceId, string userId, int keyGeneration = 1)
    {
        byte[] encoded = HybridKemProvider.SerializePrivateKey(privateKey);
        try
        {
            return new V3EncryptedIdentityPrivateKeyRecord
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

    public static V3HybridKemPrivateKey UnprotectPrivateKey(
        V3EncryptedIdentityPrivateKeyRecord record, ReadOnlySpan<byte> clientUnlockKey,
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

    public static V3HybridE2eeVolumeKeyEnvelope WrapVolumeKey(
        V3HybridKemPublicKey recipientPublicKey, string identityKeyId, string instanceId, string recipientUserId,
        string volumeId, int keyEpoch, ReadOnlySpan<byte> e2eeVolumeKey)
    {
        V3Constants.ValidateKey(e2eeVolumeKey, nameof(e2eeVolumeKey));
        V3HybridKemEncapsulation encapsulated = HybridKemProvider.Encapsulate(
            recipientPublicKey, recipientUserId, volumeId, keyEpoch);
        byte[] info = V3BinaryEncoding.EncodeDomain("CistaNAS/v3/hybrid-volume-wrap-kek",
            V3ContextField.String("recipientUserId", recipientUserId),
            V3ContextField.String("volumeId", volumeId),
            V3ContextField.Int32("keyEpoch", keyEpoch));
        byte[] kek = DomainSeparatedKdf.HkdfExpandSha512(
            encapsulated.SharedSecret, info, V3Constants.KeySize);
        byte[] aad = V3AssociatedData.BuildVolumeKeyWrapAad(
            "hybrid-kem-volume-wrap", instanceId, recipientUserId, volumeId,
            keyEpoch, V3Constants.HybridKemSuiteId);
        try
        {
            V3KeyEnvelope wrapped = V3Aead.EncryptChaCha(kek, e2eeVolumeKey, aad, keyEpoch, 0);
            wrapped.Algorithm = V3Constants.HybridKemSuiteId + "+chacha20-poly1305";
            return new V3HybridE2eeVolumeKeyEnvelope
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
        V3HybridKemPrivateKey recipientPrivateKey, V3HybridKemPublicKey recipientPublicKey,
        V3HybridE2eeVolumeKeyEnvelope envelope, string identityKeyId, string instanceId, string recipientUserId,
        string volumeId, int keyEpoch)
    {
        if (!string.Equals(envelope.Algorithm, V3Constants.HybridKemSuiteId + "+chacha20-poly1305", StringComparison.Ordinal)
            || !string.Equals(envelope.IdentityKeyId, identityKeyId, StringComparison.Ordinal)
            || !string.Equals(envelope.RecipientUserId, recipientUserId, StringComparison.Ordinal)
            || !string.Equals(envelope.VolumeId, volumeId, StringComparison.Ordinal)
            || envelope.KeyEpoch != keyEpoch)
            throw new CryptographicException("v3 Shared の鍵ラップコンテキストが一致しません。");
        byte[] shared = HybridKemProvider.Decapsulate(recipientPrivateKey, recipientPublicKey,
            new V3HybridKemCiphertext(envelope.Sntrup761Ciphertext, envelope.FrodoKem1344ShakeCiphertext),
            recipientUserId, volumeId, keyEpoch);
        byte[] info = V3BinaryEncoding.EncodeDomain("CistaNAS/v3/hybrid-volume-wrap-kek",
            V3ContextField.String("recipientUserId", recipientUserId),
            V3ContextField.String("volumeId", volumeId),
            V3ContextField.Int32("keyEpoch", keyEpoch));
        byte[] kek = DomainSeparatedKdf.HkdfExpandSha512(shared, info, V3Constants.KeySize);
        byte[] aad = V3AssociatedData.BuildVolumeKeyWrapAad(
            "hybrid-kem-volume-wrap", instanceId, recipientUserId, volumeId,
            keyEpoch, V3Constants.HybridKemSuiteId);
        try
        {
            V3KeyEnvelope wrapped = envelope.WrappedE2eeVolumeKey;
            if (!string.Equals(wrapped.Algorithm, V3Constants.HybridKemSuiteId + "+chacha20-poly1305", StringComparison.Ordinal))
                throw new CryptographicException("v3 Shared の鍵ラップ方式が不正です。");
            var chachaEnvelope = new V3KeyEnvelope
            {
                Algorithm = V3Constants.KeyWrapCipherSuiteId,
                Nonce = wrapped.Nonce,
                Ciphertext = wrapped.Ciphertext,
                Tag = wrapped.Tag,
                KeyEpoch = wrapped.KeyEpoch,
                KeyGeneration = wrapped.KeyGeneration,
            };
            byte[] key = V3Aead.DecryptChaCha(chachaEnvelope, kek, aad);
            V3Constants.ValidateKey(key, "E2eeVolumeKey");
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
