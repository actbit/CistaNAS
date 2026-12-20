using System.Security.Cryptography;
using CistaNAS.Shared.Crypto;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Shared.Crypto.V7;

namespace CistaNAS.Tests;

public sealed class V8FileKeyEnvelopeTests
{
    [Fact]
    public void ResultRoundTripsAndRepeatedWrapsAreDifferent()
    {
        byte[] dek = E2eeV2.GenerateFileKey();
        byte[] groupKey = E2eeV2.GenerateFileKey();
        byte[] first = V8FileKeyEnvelope.Wrap(dek, groupKey, "volume", "file", 1);
        byte[] second = V8FileKeyEnvelope.Wrap(dek, groupKey, "volume", "file", 1);

        Assert.False(first.SequenceEqual(second));
        Assert.Equal(dek, V8FileKeyEnvelope.Unwrap(first, groupKey, "volume", "file", 1));
        Assert.Equal(dek, V8FileKeyEnvelope.Unwrap(second, groupKey, "volume", "file", 1));
    }

    [Fact]
    public void StandardAeadReadsTheEnvelope()
    {
        if (!System.Security.Cryptography.ChaCha20Poly1305.IsSupported)
            return;

        byte[] dek = E2eeV2.GenerateFileKey();
        byte[] groupKey = E2eeV2.GenerateFileKey();
        byte[] envelope = V8FileKeyEnvelope.Wrap(dek, groupKey, "volume", "file", 1);

        byte[] associatedData = V7BinaryEncoding.EncodeDomain(
            "CistaNAS/v8/file-dek-wrap/chacha20-poly1305/envelope-1",
            V7ContextField.Bytes("volumeId", "volume"u8.ToArray()),
            V7ContextField.Bytes("fileId", "file"u8.ToArray()),
            V7ContextField.Int32("keyEpoch", 1));
        byte[] wrappingKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, groupKey, 32, envelope[4..36], associatedData);
        byte[] read = new byte[32];
        using var aead = new System.Security.Cryptography.ChaCha20Poly1305(wrappingKey);
        aead.Decrypt(envelope.AsSpan(36, 12), envelope.AsSpan(48, 32), envelope.AsSpan(80, 16), read, associatedData);
        Assert.Equal(dek, read);
    }

    [Theory]
    [InlineData(0)]   // Versioned header.
    [InlineData(4)]   // KDF salt.
    [InlineData(36)]  // Nonce.
    [InlineData(48)]  // Encrypted DEK.
    [InlineData(80)]  // Authentication tag.
    public void ModifiedEnvelopeDoesNotUnwrap(int offset)
    {
        byte[] key = E2eeV2.GenerateFileKey();
        byte[] wrapped = V8FileKeyEnvelope.Wrap(E2eeV2.GenerateFileKey(), key, "volume", "file", 1);
        wrapped[offset] ^= 1;
        Assert.ThrowsAny<CryptographicException>(() => V8FileKeyEnvelope.Unwrap(wrapped, key, "volume", "file", 1));
    }

    [Fact]
    public void WrongContextAndLegacyFormatDoNotUnwrap()
    {
        byte[] dek = E2eeV2.GenerateFileKey();
        byte[] groupKey = E2eeV2.GenerateFileKey();
        byte[] wrapped = V8FileKeyEnvelope.Wrap(dek, groupKey, "volume", "file", 1);
        Assert.ThrowsAny<CryptographicException>(() => V8FileKeyEnvelope.Unwrap(wrapped, groupKey, "other", "file", 1));
        Assert.ThrowsAny<CryptographicException>(() => V8FileKeyEnvelope.Unwrap(wrapped, groupKey, "volume", "other", 1));
        Assert.ThrowsAny<CryptographicException>(() => V8FileKeyEnvelope.Unwrap(wrapped, groupKey, "volume", "file", 2));
        Assert.ThrowsAny<CryptographicException>(() => V8FileKeyEnvelope.Unwrap(wrapped, E2eeV2.GenerateFileKey(), "volume", "file", 1));
        Assert.ThrowsAny<CryptographicException>(() => V8FileKeyEnvelope.Unwrap(wrapped[..^1], groupKey, "volume", "file", 1));

        var (n, c, t) = E2eeV2.WrapFileKey(dek, groupKey, "volume", "file", 1);
        Assert.ThrowsAny<CryptographicException>(() => V8FileKeyEnvelope.Unwrap([.. n, .. c, .. t], groupKey, "volume", "file", 1));
        Assert.Equal(dek, E2eeV2.UnwrapFileKey(n, c, t, groupKey, "volume", "file", 1));
    }
}
