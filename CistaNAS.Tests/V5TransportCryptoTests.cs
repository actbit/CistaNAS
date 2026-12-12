using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V5;

namespace CistaNAS.Tests;

public sealed class V5TransportCryptoTests
{
    [Fact]
    public void CamelliaEnvelope_RoundTripsTheExactInnerE2eeChunk()
    {
        byte[] key = RandomNumberGenerator.GetBytes(V5Constants.KeySize);
        byte[] inner = RandomNumberGenerator.GetBytes(4096);
        var context = new V5TransportChunkContext(
            "engineering", "volume-01", "file-01", 2, 3, 7, 4, inner.Length);

        try
        {
            byte[] envelope = V5TransportChunkCrypto.Encrypt(context, key, inner);
            byte[] decrypted = V5TransportChunkCrypto.Decrypt(
                envelope, key, out V5TransportChunkContext decryptedContext);

            Assert.Equal(context, decryptedContext);
            Assert.Equal(inner, decrypted);

            CryptographicOperations.ZeroMemory(envelope);
            CryptographicOperations.ZeroMemory(decrypted);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(inner);
        }
    }

    [Fact]
    public void TamperingWithTheWireEnvelopeFailsAuthentication()
    {
        byte[] key = RandomNumberGenerator.GetBytes(V5Constants.KeySize);
        byte[] inner = RandomNumberGenerator.GetBytes(128);
        var context = new V5TransportChunkContext(
            "engineering", "volume-01", "file-01", 0, 0, 1, 1, inner.Length);
        byte[] envelope = V5TransportChunkCrypto.Encrypt(context, key, inner);

        try
        {
            envelope[^1] ^= 0x01;
            Assert.Throws<CryptographicException>(() =>
                V5TransportChunkCrypto.Decrypt(envelope, key, out _));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(inner);
            CryptographicOperations.ZeroMemory(envelope);
        }
    }

    [Fact]
    public void RotatingTheGroupKeyInvalidatesThePreviousTransportEnvelope()
    {
        byte[] oldKey = RandomNumberGenerator.GetBytes(V5Constants.KeySize);
        byte[] newKey = RandomNumberGenerator.GetBytes(V5Constants.KeySize);
        byte[] inner = RandomNumberGenerator.GetBytes(256);
        var oldContext = new V5TransportChunkContext(
            "engineering", "volume-01", "file-01", 0, 0, 1, 1, inner.Length);
        byte[] oldEnvelope = V5TransportChunkCrypto.Encrypt(oldContext, oldKey, inner);

        try
        {
            Assert.Throws<CryptographicException>(() =>
                V5TransportChunkCrypto.Decrypt(oldEnvelope, newKey, out _));

            var newContext = oldContext with { GroupKeyEpoch = 2 };
            byte[] newEnvelope = V5TransportChunkCrypto.Encrypt(newContext, newKey, inner);
            try
            {
                byte[] decrypted = V5TransportChunkCrypto.Decrypt(newEnvelope, newKey, out var context);
                Assert.Equal(newContext, context);
                Assert.Equal(inner, decrypted);
                CryptographicOperations.ZeroMemory(decrypted);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(newEnvelope);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(oldKey);
            CryptographicOperations.ZeroMemory(newKey);
            CryptographicOperations.ZeroMemory(inner);
            CryptographicOperations.ZeroMemory(oldEnvelope);
        }
    }

    [Theory]
    [InlineData(128, 12)]
    [InlineData(16 * 1024 * 1024, 11)]
    public void MultibyteGroupAndLargeChunkRoundTrip(int length, int nonceLength)
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var context = new V5TransportChunkContext(new string('あ', 64), "volume", "file", 0, 0, 0, 1, length);
        var data = new byte[length];
        var wire = V5TransportChunkCrypto.Encrypt(context, key, data);
        Assert.Equal(nonceLength, V5Constants.NonceSizeFor(length));
        var decoded = V5TransportChunkCrypto.Decrypt(wire, key, out var actual);
        Assert.Equal(context, actual);
        Assert.True(data.AsSpan().SequenceEqual(decoded));
    }
}
