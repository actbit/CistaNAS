using System.Security.Cryptography;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;

namespace CistaNAS.Shared.Crypto.V5;

public static class V5Aead
{
    internal static void Process(
        bool encrypt, ReadOnlySpan<byte> key, byte[] nonce,
        byte[] input, int inputOffset, int inputLength, byte[] aad,
        byte[] output, int outputOffset, int outputLength)
    {
        var cipher = new CcmBlockCipher(new CamelliaEngine());
        byte[] keyCopy = key.ToArray();

        try
        {
            var parameters = new AeadParameters(
                new KeyParameter(keyCopy), V5Constants.TagSize * 8,
                nonce, aad);
            cipher.Init(encrypt, parameters);
            if (cipher.ProcessPacket(input, inputOffset, inputLength, output, outputOffset) != outputLength)
                throw new CryptographicException("Unexpected CCM output size.");
        }
        catch (Exception ex)
        {
            CryptographicOperations.ZeroMemory(output.AsSpan(outputOffset, outputLength));
            if (ex is InvalidCipherTextException)
                throw new CryptographicException("v5 Camellia-CCM のタグ検証に失敗しました。", ex);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyCopy);
        }
    }
}
