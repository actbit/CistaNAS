using System.Security.Cryptography;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;

namespace CistaNAS.Shared.Crypto.V6;

public static class V6Aead
{
    internal static void Process(
        bool encrypt, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> input, ReadOnlySpan<byte> aad, Span<byte> output)
    {
        var cipher = new CcmBlockCipher(new CamelliaEngine());
        var parameters = new AeadParameters(
            new KeyParameter(key), V6Constants.TagSize * 8,
            nonce.ToArray(), aad.ToArray());
        cipher.Init(encrypt, parameters);

        try
        {
            if (cipher.ProcessPacket(input, output) != output.Length)
                throw new CryptographicException("Unexpected CCM output size.");
        }
        catch (Exception ex)
        {
            CryptographicOperations.ZeroMemory(output);
            if (ex is InvalidCipherTextException)
                throw new CryptographicException("v6 Camellia-CCM のタグ検証に失敗しました。", ex);
            throw;
        }
    }
}

