using System.Security.Cryptography;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;

namespace CistaNAS.Shared.Crypto.V3;

/// <summary>v3 固定 AEAD。方式識別子を指定せず自動フォールバックしない。</summary>
public static class V3Aead
{
    public static V3KeyEnvelope EncryptChaCha(
        ReadOnlySpan<byte> key, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> aad,
        int keyEpoch = 0, int keyGeneration = 0)
    {
        V3Constants.ValidateKey(key);
        byte[] nonce = RandomNumberGenerator.GetBytes(V3Constants.NonceSize);
        var (_, ciphertext, tag) = ChaCha20Poly1305.Encrypt(
            plaintext.ToArray(), key.ToArray(), nonce, aad);
        return new V3KeyEnvelope
        {
            Algorithm = V3Constants.KeyWrapCipherSuiteId,
            Nonce = nonce,
            Ciphertext = ciphertext,
            Tag = tag,
            KeyEpoch = keyEpoch,
            KeyGeneration = keyGeneration,
        };
    }

    public static byte[] DecryptChaCha(
        V3KeyEnvelope envelope, ReadOnlySpan<byte> key, ReadOnlySpan<byte> aad)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        if (!string.Equals(envelope.Algorithm, V3Constants.KeyWrapCipherSuiteId, StringComparison.Ordinal))
            throw new CryptographicException($"v3 の鍵ラップ方式が不正です: {envelope.Algorithm}");
        V3Constants.ValidateKey(key);
        V3Constants.ValidateNonce(envelope.Nonce);
        V3Constants.ValidateTag(envelope.Tag);
        return ChaCha20Poly1305.DecryptStrict(
            envelope.Ciphertext, envelope.Tag, envelope.Nonce, key.ToArray(), aad);
    }

    public static V3KeyEnvelope EncryptCamelliaCcm(
        ReadOnlySpan<byte> key, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> aad,
        int keyEpoch = 0, int keyGeneration = 0)
    {
        V3Constants.ValidateKey(key);
        if (plaintext.Length > V3Constants.MaxCcmMessageLength)
            throw new ArgumentOutOfRangeException(nameof(plaintext), "CCM のメッセージ長上限を超えています。");

        byte[] nonce = RandomNumberGenerator.GetBytes(V3Constants.NonceSize);
        byte[] combined = ProcessCamelliaCcm(true, key, nonce, plaintext, aad);
        int cipherLength = combined.Length - V3Constants.TagSize;
        return new V3KeyEnvelope
        {
            Algorithm = V3Constants.ServerCipherSuiteId,
            Nonce = nonce,
            Ciphertext = combined[..cipherLength],
            Tag = combined[cipherLength..],
            KeyEpoch = keyEpoch,
            KeyGeneration = keyGeneration,
        };
    }

    public static byte[] DecryptCamelliaCcm(
        V3KeyEnvelope envelope, ReadOnlySpan<byte> key, ReadOnlySpan<byte> aad)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        if (!string.Equals(envelope.Algorithm, V3Constants.ServerCipherSuiteId, StringComparison.Ordinal))
            throw new CryptographicException($"v3 の外側暗号方式が不正です: {envelope.Algorithm}");
        V3Constants.ValidateKey(key);
        V3Constants.ValidateNonce(envelope.Nonce);
        V3Constants.ValidateTag(envelope.Tag);
        if (envelope.Ciphertext.Length > V3Constants.MaxCcmMessageLength)
            throw new CryptographicException("CCM のメッセージ長上限を超えています。");

        byte[] combined = new byte[checked(envelope.Ciphertext.Length + envelope.Tag.Length)];
        envelope.Ciphertext.CopyTo(combined, 0);
        envelope.Tag.CopyTo(combined, envelope.Ciphertext.Length);
        try
        {
            return ProcessCamelliaCcm(false, key, envelope.Nonce, combined, aad);
        }
        catch (InvalidCipherTextException ex)
        {
            throw new CryptographicException("Camellia-CCM タグ検証失敗。", ex);
        }
    }

    private static byte[] ProcessCamelliaCcm(
        bool encrypt, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> input, ReadOnlySpan<byte> aad)
    {
        var cipher = new CcmBlockCipher(new CamelliaEngine());
        var parameters = new AeadParameters(
            new KeyParameter(key.ToArray()), V3Constants.TagSize * 8,
            nonce.ToArray(), aad.ToArray());
        cipher.Init(encrypt, parameters);
        return cipher.ProcessPacket(input.ToArray(), 0, input.Length);
    }
}
