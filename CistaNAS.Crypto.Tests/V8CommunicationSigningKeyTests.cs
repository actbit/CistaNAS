using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V8;
using Org.BouncyCastle.Crypto.Parameters;

namespace CistaNAS.Crypto.Tests;

public sealed class V8CommunicationSigningKeyTests
{
    [Fact]
    public void SelectedProviderMatchesExistingSeedAndVerificationAndDisposes()
    {
        string? required = Environment.GetEnvironmentVariable("CISTANAS_TEST_MLDSA_PROVIDER");
        if (required is "native") Assert.True(V8CommunicationSigningKey.NativeSupported);
        if (required is "managed") Assert.False(V8CommunicationSigningKey.NativeSupported);
        byte[] seed = Enumerable.Range(0, 32).Select(x => (byte)x).ToArray(); // synthetic, never an account key
        byte[] message = "synthetic V8 interoperability proof"u8.ToArray();
        var existing = MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_65, seed);
        using var operation = V8CommunicationSigningKey.FromSeed(seed);
        byte[] publicKey = existing.GetPublicKeyEncoded();
        Assert.Equal(publicKey, operation.GetPublicKeyEncoded());
        byte[] signature = operation.Sign(message);
        Assert.Equal(V8SlotSignatures.SignatureLength, signature.Length);
        Assert.True(V8SlotSignatures.Verify(message, signature, publicKey));
        message[0] ^= 1;
        Assert.False(V8SlotSignatures.Verify(message, signature, publicKey));
        Assert.Throws<ArgumentException>(() => V8CommunicationSigningKey.FromSeed(new byte[31]));
        operation.Dispose();
        operation.Dispose();
        Assert.Throws<ObjectDisposedException>(() => operation.GetPublicKeyEncoded());
        Assert.Throws<ObjectDisposedException>(() => operation.Sign(message));
    }
}
