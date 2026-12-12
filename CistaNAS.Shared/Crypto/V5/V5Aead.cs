using System.Security.Cryptography;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;

namespace CistaNAS.Shared.Crypto.V5;

public static class V5Aead
{
    public static (byte[] Nonce, byte[] Ciphertext, byte[] Tag) EncryptCamelliaCcm(
        ReadOnlySpan<byte> key, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> aad)
    {
        V5Constants.ValidateKey(key);
        if (plaintext.Length is < 1 or > V5Constants.MaxTransportMessageLength)
            throw new ArgumentOutOfRangeException(nameof(plaintext));

        byte[] nonce = RandomNumberGenerator.GetBytes(V5Constants.NonceSizeFor(plaintext.Length));
        byte[] combined = Process(true, key, nonce, plaintext, aad);
        int ciphertextLength = combined.Length - V5Constants.TagSize;
        return (nonce, combined[..ciphertextLength], combined[ciphertextLength..]);
    }

    public static byte[] DecryptCamelliaCcm(
        ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag, ReadOnlySpan<byte> aad)
    {
        V5Constants.ValidateKey(key);
        V5Constants.ValidateNonce(nonce, ciphertext.Length);
        V5Constants.ValidateTag(tag);
        if (ciphertext.Length is < 1 or > V5Constants.MaxTransportMessageLength)
            throw new ArgumentOutOfRangeException(nameof(ciphertext));

        byte[] combined = new byte[checked(ciphertext.Length + tag.Length)];
        ciphertext.CopyTo(combined);
        tag.CopyTo(combined.AsSpan(ciphertext.Length));
        try
        {
            return Process(false, key, nonce, combined, aad);
        }
        catch (InvalidCipherTextException ex)
        {
            throw new CryptographicException("v5 Camellia-CCM のタグ検証に失敗しました。", ex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(combined);
        }
    }

    private static byte[] Process(
        bool encrypt, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> input, ReadOnlySpan<byte> aad)
    {
        var cipher = new CcmBlockCipher(new CamelliaEngine());
        var parameters = new AeadParameters(
            new KeyParameter(key.ToArray()), V5Constants.TagSize * 8,
            nonce.ToArray(), aad.ToArray());
        cipher.Init(encrypt, parameters);
        return cipher.ProcessPacket(input.ToArray(), 0, input.Length);
    }
}
