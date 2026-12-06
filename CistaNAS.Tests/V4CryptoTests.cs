using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V4;

namespace CistaNAS.Tests;

public sealed class V4CryptoTests
{
    [Fact]
    public void V4_UsesCamelliaCcmAndHasAnIndependentFormatId()
    {
        Assert.Equal(4, V4Constants.CryptoFormatVersion);
        Assert.Equal("camellia-256-ccm", V4Constants.ServerCipherSuiteId);
        Assert.Contains("camellia-256-ccm", V4Constants.PrivateCipherSuiteId, StringComparison.Ordinal);
        Assert.DoesNotContain("gcm", V4Constants.ServerCipherSuiteId, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void CamelliaCcm_RoundTripsAndAuthenticatesAssociatedData()
    {
        byte[] key = RandomNumberGenerator.GetBytes(V4Constants.KeySize);
        byte[] plaintext = "v4 Camellia-CCM payload"u8.ToArray();
        byte[] aad = "v4 associated data"u8.ToArray();
        try
        {
            V4KeyEnvelope envelope = V4Aead.EncryptCamelliaCcm(key, plaintext, aad);
            Assert.Equal(V4Constants.ServerCipherSuiteId, envelope.Algorithm);
            Assert.Equal(plaintext, V4Aead.DecryptCamelliaCcm(envelope, key, aad));

            byte[] alteredAad = aad.ToArray();
            alteredAad[0] ^= 0x01;
            Assert.Throws<CryptographicException>(() =>
                V4Aead.DecryptCamelliaCcm(envelope, key, alteredAad));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(plaintext);
            CryptographicOperations.ZeroMemory(aad);
        }
    }

    [Fact]
    public void V4OuterChunk_UsesCamelliaCcmAndRejectsTampering()
    {
        byte[] clientKey = RandomNumberGenerator.GetBytes(V4Constants.KeySize);
        byte[] serverKey = RandomNumberGenerator.GetBytes(V4Constants.KeySize);
        byte[] plaintext = "v4 encrypted payload"u8.ToArray();
        var context = new V4ChunkContext(
            "instance", "volume", "file", "name.txt", plaintext.Length,
            0, 1, 1, 1, 1, plaintext.Length);
        try
        {
            byte[] encrypted = OuterChunkCrypto.Encrypt(context, clientKey, serverKey, plaintext);
            Assert.Equal(plaintext, OuterChunkCrypto.Decrypt(encrypted, clientKey, serverKey, context));

            encrypted[^1] ^= 0x01;
            Assert.Throws<CryptographicException>(() =>
                OuterChunkCrypto.Decrypt(encrypted, clientKey, serverKey, context));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(clientKey);
            CryptographicOperations.ZeroMemory(serverKey);
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }
}
