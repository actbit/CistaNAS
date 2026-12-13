using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V6;

namespace CistaNAS.Tests;

[Collection("PQC crypto")]
public sealed class V6CryptoTests
{
    [Fact]
    public void V6UsesIndependentFormatAndHybridKemSuite()
    {
        Assert.Equal(6, V6Constants.CryptoFormatVersion);
        Assert.Equal("sntrup761+frodokem-1344-shake-hkdf-sha512-v1", V6Constants.KeyExchangeSuiteId);
        Assert.Equal("CSTV6TRN", System.Text.Encoding.ASCII.GetString(
            V6TransportChunkCrypto.Encrypt(
                new V6TransportChunkContext("team", "volume", "file", 0, 0, 1, 1, 1),
                new byte[V6Constants.KeySize], new byte[1])[..8]));
    }

    [Fact]
    public void HybridKemRoundTripsAndBindsContext()
    {
        var keyPair = V6HybridKemProvider.GenerateKeyPair();
        var encapsulated = V6HybridKemProvider.Encapsulate(
            keyPair.PublicKey, "recipient", "group-transport", 1);
        byte[] recovered = V6HybridKemProvider.Decapsulate(
            keyPair.PrivateKey, keyPair.PublicKey, encapsulated.Ciphertext,
            "recipient", "group-transport", 1);
        byte[] wrongContext = V6HybridKemProvider.Decapsulate(
            keyPair.PrivateKey, keyPair.PublicKey, encapsulated.Ciphertext,
            "recipient", "group-transport", 2);
        try
        {
            Assert.Equal(encapsulated.SharedSecret, recovered);
            Assert.NotEqual(encapsulated.SharedSecret, wrongContext);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(encapsulated.SharedSecret);
            CryptographicOperations.ZeroMemory(recovered);
            CryptographicOperations.ZeroMemory(wrongContext);
            CryptographicOperations.ZeroMemory(keyPair.PublicKey.Sntrup761);
            CryptographicOperations.ZeroMemory(keyPair.PublicKey.FrodoKem1344Shake);
            CryptographicOperations.ZeroMemory(keyPair.PrivateKey.Sntrup761);
            CryptographicOperations.ZeroMemory(keyPair.PrivateKey.FrodoKem1344Shake);
        }
    }

    [Fact]
    public void TransportKeyExchangeWrapsTheKeyWithTheHybridSecret()
    {
        var keyPair = V6HybridKemProvider.GenerateKeyPair();
        byte[] transportKey = RandomNumberGenerator.GetBytes(V6Constants.KeySize);
        var envelope = V6TransportKeyExchange.Encapsulate(
            keyPair.PublicKey, "team", 7, transportKey);
        byte[] recovered = V6TransportKeyExchange.Decapsulate(
            keyPair.PrivateKey, keyPair.PublicKey, envelope, "team", 7);
        try
        {
            Assert.Equal(transportKey, recovered);
            Assert.NotEqual(transportKey, envelope.Ciphertext);
            Assert.Equal(V6Constants.KeySize, envelope.Ciphertext.Length);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(transportKey);
            CryptographicOperations.ZeroMemory(recovered);
            CryptographicOperations.ZeroMemory(envelope.Nonce);
            CryptographicOperations.ZeroMemory(envelope.Ciphertext);
            CryptographicOperations.ZeroMemory(envelope.Tag);
            CryptographicOperations.ZeroMemory(keyPair.PublicKey.Sntrup761);
            CryptographicOperations.ZeroMemory(keyPair.PublicKey.FrodoKem1344Shake);
            CryptographicOperations.ZeroMemory(keyPair.PrivateKey.Sntrup761);
            CryptographicOperations.ZeroMemory(keyPair.PrivateKey.FrodoKem1344Shake);
        }
    }

    [Fact]
    public void TransportKeyExchangeRejectsChangedContext()
    {
        var keyPair = V6HybridKemProvider.GenerateKeyPair();
        var envelope = V6TransportKeyExchange.Encapsulate(
            keyPair.PublicKey, "team", 7, new byte[V6Constants.KeySize]);
        try
        {
            Assert.ThrowsAny<CryptographicException>(() => V6TransportKeyExchange.Decapsulate(
                keyPair.PrivateKey, keyPair.PublicKey, envelope, "other-team", 7));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(envelope.Nonce);
            CryptographicOperations.ZeroMemory(envelope.Ciphertext);
            CryptographicOperations.ZeroMemory(envelope.Tag);
            CryptographicOperations.ZeroMemory(keyPair.PublicKey.Sntrup761);
            CryptographicOperations.ZeroMemory(keyPair.PublicKey.FrodoKem1344Shake);
            CryptographicOperations.ZeroMemory(keyPair.PrivateKey.Sntrup761);
            CryptographicOperations.ZeroMemory(keyPair.PrivateKey.FrodoKem1344Shake);
        }
    }
}
