using System.Security.Cryptography;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;

namespace CistaNAS.Shared.Crypto.V7;

public static class V7Aead
{
    internal static void Process(
        bool encrypt, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> input, ReadOnlySpan<byte> aad, Span<byte> output)
    {
        var cipher = new CcmBlockCipher(new CamelliaEngine());
        byte[] keyCopy = key.ToArray();
        byte[] nonceCopy = nonce.ToArray();
        byte[] aadCopy = aad.ToArray();

        try
        {
            var parameters = new AeadParameters(
                new KeyParameter(keyCopy), V7Constants.TagSize * 8,
                nonceCopy, aadCopy);
            cipher.Init(encrypt, parameters);
            if (cipher.ProcessPacket(input, output) != output.Length)
                throw new CryptographicException("Unexpected CCM output size.");
        }
        catch (Exception ex)
        {
            CryptographicOperations.ZeroMemory(output);
            if (ex is InvalidCipherTextException)
                throw new CryptographicException("v7 Camellia-CCM のタグ検証に失敗しました。", ex);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyCopy);
            CryptographicOperations.ZeroMemory(nonceCopy);
            CryptographicOperations.ZeroMemory(aadCopy);
        }
    }
}
