using System.Security.Cryptography;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;

namespace CistaNAS.Shared.Crypto.V4;

/// <summary>v4 固定 AEAD。方式識別子を指定せず自動フォールバックしない。</summary>
public static class V4Aead
{
    public static V4KeyEnvelope EncryptChaCha(
        ReadOnlySpan<byte> key, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> aad,
        int keyEpoch = 0, int keyGeneration = 0)
    {
        V4Constants.ValidateKey(key);
        byte[] nonce = RandomNumberGenerator.GetBytes(V4Constants.NonceSize);
        var (_, ciphertext, tag) = ChaCha20Poly1305.Encrypt(
            plaintext.ToArray(), key.ToArray(), nonce, aad);
        return new V4KeyEnvelope
        {
            Algorithm = V4Constants.KeyWrapCipherSuiteId,
            Nonce = nonce,
            Ciphertext = ciphertext,
            Tag = tag,
            KeyEpoch = keyEpoch,
            KeyGeneration = keyGeneration,
        };
    }

    public static byte[] DecryptChaCha(
        V4KeyEnvelope envelope, ReadOnlySpan<byte> key, ReadOnlySpan<byte> aad)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        if (!string.Equals(envelope.Algorithm, V4Constants.KeyWrapCipherSuiteId, StringComparison.Ordinal))
            throw new CryptographicException($"v4 の鍵ラップ方式が不正です: {envelope.Algorithm}");
        V4Constants.ValidateKey(key);
        V4Constants.ValidateNonce(envelope.Nonce);
        V4Constants.ValidateTag(envelope.Tag);
        return ChaCha20Poly1305.DecryptStrict(
            envelope.Ciphertext, envelope.Tag, envelope.Nonce, key.ToArray(), aad);
    }

    public static V4KeyEnvelope EncryptCamelliaCcm(
        ReadOnlySpan<byte> key, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> aad,
        int keyEpoch = 0, int keyGeneration = 0)
    {
        V4Constants.ValidateKey(key);
        if (plaintext.Length > V4Constants.MaxCcmMessageLength)
            throw new ArgumentOutOfRangeException(nameof(plaintext), "CCM のメッセージ長上限を超えています。");

        byte[] nonce = RandomNumberGenerator.GetBytes(V4Constants.NonceSize);
        byte[] combined = ProcessCamelliaCcm(true, key, nonce, plaintext, aad);
        int cipherLength = combined.Length - V4Constants.TagSize;
        return new V4KeyEnvelope
        {
            Algorithm = V4Constants.ServerCipherSuiteId,
            Nonce = nonce,
            Ciphertext = combined[..cipherLength],
            Tag = combined[cipherLength..],
            KeyEpoch = keyEpoch,
            KeyGeneration = keyGeneration,
        };
    }

    public static byte[] DecryptCamelliaCcm(
        V4KeyEnvelope envelope, ReadOnlySpan<byte> key, ReadOnlySpan<byte> aad)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        if (!string.Equals(envelope.Algorithm, V4Constants.ServerCipherSuiteId, StringComparison.Ordinal))
            throw new CryptographicException($"v4 の外側暗号方式が不正です: {envelope.Algorithm}");
        V4Constants.ValidateKey(key);
        V4Constants.ValidateNonce(envelope.Nonce);
        V4Constants.ValidateTag(envelope.Tag);
        if (envelope.Ciphertext.Length > V4Constants.MaxCcmMessageLength)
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
            new KeyParameter(key.ToArray()), V4Constants.TagSize * 8,
            nonce.ToArray(), aad.ToArray());
        cipher.Init(encrypt, parameters);
        return cipher.ProcessPacket(input.ToArray(), 0, input.Length);
    }
}
