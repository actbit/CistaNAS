using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V5;

namespace CistaNAS.Tests;

public sealed class V5TransportCryptoTests
{
    [Theory]
    [InlineData(V5Direction.Upload, V5Direction.Download)]
    [InlineData(V5Direction.Download, V5Direction.Upload)]
    public void DirectionIsBoundToTheDerivedKey(V5Direction send, V5Direction receive)
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var context = new V5TransportChunkContext("group", "volume", "file", 0, 0, 0, 1, 64);
        var wire = V5TransportChunkCrypto.Encrypt(context, key, new byte[64], send);
        Assert.Throws<CryptographicException>(() => V5TransportChunkCrypto.Decrypt(wire, key, out _, receive));
        Assert.Equal(new byte[64], V5TransportChunkCrypto.Decrypt(wire, key, out _, send));
    }

    [Fact]
    public async Task RetryRequiresEpochSignalAndCurrentMembershipAndStopsAfterOneRefresh()
    {
        using var key = new CistaNAS.Web.Crypto.V5.V5GroupTransportKey("team", 1, new byte[32]);
        int sends = 0, refreshes = 0;
        Task<CistaNAS.Web.Crypto.V5.V5GroupTransportKey> Refresh()
        {
            refreshes++;
            return Task.FromResult(new CistaNAS.Web.Crypto.V5.V5GroupTransportKey("team", 2, new byte[32]));
        }
        Task<bool> Rejected(CistaNAS.Web.Crypto.V5.V5GroupTransportKey _)
        {
            sends++;
            throw new V5EpochChangedException();
        }
        await Assert.ThrowsAsync<CryptographicException>(() => V5TransferProtocol.OnceWithRefreshAsync(key,
            k => k.Epoch, Refresh, _ => Task.FromException<bool>(new CryptographicException())));
        Assert.Equal(0, refreshes);
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => V5TransferProtocol.OnceWithRefreshAsync(key,
            k => k.Epoch, () => throw new UnauthorizedAccessException(), Rejected));
        Assert.Equal(1, sends);
        await Assert.ThrowsAsync<V5EpochChangedException>(() => V5TransferProtocol.OnceWithRefreshAsync(key,
            k => k.Epoch, Refresh, Rejected));
        Assert.Equal(3, sends);
        Assert.Equal(1, refreshes);
    }

    [Fact]
    public async Task ReceiveLimitAppliesEvenIfTheCallerDoesNotSupplyOne()
    {
        using var content = new System.Net.Http.ByteArrayContent([1]);
        content.Headers.ContentLength = V5Constants.MaxEnvelopeLength + 1;
        await Assert.ThrowsAsync<InvalidDataException>(() => V5TransferBuffer.ReadAsync(content, null, default));
        await Assert.ThrowsAsync<InvalidDataException>(() => V5TransferBuffer.ReadAsync(content, int.MaxValue, default));
    }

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
