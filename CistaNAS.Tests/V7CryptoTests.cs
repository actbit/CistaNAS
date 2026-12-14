using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V7;
using CistaNAS.Shared.Crypto;
using CistaNAS.FileSystem;
using CistaNAS.Wasm.Services;

namespace CistaNAS.Tests;

[Collection("PQC crypto")]
public sealed class V7CryptoTests
{
    [Fact]
    public async Task ConcurrentExchangesAcrossGroupsAgreeOnTheSameSecret()
    {
        // Use independent recipients. Different groups do not share a transport lock.
        var recipients = Enumerable.Range(0, 4).Select(_ => V7HybridKemProvider.GenerateKeyPair()).ToArray();
        await Task.WhenAll(recipients.Select((pair, i) => Task.Run(() =>
        {
            var group = $"team-{i}";
            var wrapped = V7HybridKemProvider.Encapsulate(pair.PublicKey, group, "volume", 1);
            var recovered = V7HybridKemProvider.Decapsulate(pair.PrivateKey, pair.PublicKey,
                wrapped.Ciphertext, group, "volume", 1);
            Assert.Equal(wrapped.SharedSecret, recovered);
        })));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    public async Task V7ChaChaChunksInteroperateWithDesktopAndRejectWrongCipher(int index)
    {
        var key = E2eeV2.GenerateFileKey();
        var salt = E2eeV2.GenerateFileSalt();
        var plain = RandomNumberGenerator.GetBytes(257);
        using var ring = new E2eeKeyRing("vol", new Dictionary<int, byte[]> { [1] = key })
            { UseChaCha20 = true };
        await using var wasm = new E2eeInterop(null!); // ChaCha v2 runs entirely in managed code.
        string key64 = Convert.ToBase64String(key), salt64 = Convert.ToBase64String(salt);
        byte[] encrypted = ring.EncryptChunk(plain, key, "id", index, 4, 1, salt, index == 0);
        Assert.Equal(plain, await wasm.DecryptChunkV2(Convert.ToBase64String(encrypted),
            key64, index, 4, 1, "vol", "id", salt64, useChaCha20: true));
        var ctx = new E2eeChunkContext("vol", "id", index, 4, 1);
        Assert.ThrowsAny<CryptographicException>(() => E2eeV2.DecryptChunk(encrypted, key, ctx, salt));
        byte[] fromBrowser = Convert.FromBase64String(await wasm.EncryptChunkV2(
            plain, key64, index, 4, 1, "vol", "id", salt64, index == 0, useChaCha20: true));
        Assert.Equal(plain, ring.DecryptChunk(fromBrowser, key, "id", index, 4, 1, salt));
        Assert.ThrowsAny<CryptographicException>(() =>
            E2eeV2.DecryptChunk(fromBrowser, key, ctx with { Revision = 5 }, salt, true));
        byte[] legacy = E2eeV2.EncryptChunk(plain, key, ctx, index == 0, salt);
        Assert.Equal(plain, E2eeV2.DecryptChunk(legacy, key, ctx, salt));
        Assert.ThrowsAny<CryptographicException>(() => E2eeV2.DecryptChunk(legacy, key, ctx, salt, true));

        byte[] ownerChunk = ring.EncryptChunk(plain, key, "id", index, 4, 0, salt, index == 0);
        Assert.Equal(plain, E2eeCrypto.DecryptChunk(ownerChunk, key, index, salt, 4, "chacha20-poly1305"));
    }

    [Fact]
    public void GroupKeyBindsBothKemCiphertextsRecipientVolumeAndEpoch()
    {
        var salt = new byte[32];
        var spec = KdfSpec.LegacyPbkdf2(1000);
        var pair = V7IdentityKey.DeriveKeyPair("Alice", "pw", salt, spec);
        var kek = KeyDerivation.DeriveKek("alice", "pw", salt, spec, 32);
        var browser = V7IdentityKey.DeriveKeyPairFromKek("alice", salt, kek);
        Assert.Equal(pair.PublicKey, browser.PublicKey);
        // Public identities must remain reproducible across provider upgrades.
        Assert.Equal("3348C57CCC3750A79B82A3A34A9E331D15A1493435F7B8E012CECC210727AC8D",
            Convert.ToHexString(SHA256.HashData(pair.PublicKey)));
        Assert.Equal(V7IdentityKey.PublicKeySize, pair.PublicKey.Length);
        byte[] key = RandomNumberGenerator.GetBytes(32);
        var w = E2eeV2.MlKemWrapGroupKey(key, pair.PublicKey, "volume", 2, "alice");
        byte[] Open(string volume = "volume", int epoch = 2, string user = "alice")
            => E2eeV2.MlKemUnwrapGroupKey(w.Nonce, w.Ciphertext, w.Tag, w.KemCiphertext,
                browser.PrivateSeed, volume, epoch, user);
        Assert.Equal(key, Open());
        Assert.ThrowsAny<CryptographicException>(() => Open(user: "bob"));
        Assert.ThrowsAny<CryptographicException>(() => Open(volume: "other"));
        Assert.ThrowsAny<CryptographicException>(() => Open(epoch: 3));
        foreach (int offset in new[] { 0, w.KemCiphertext.Length - 1 })
        {
            w.KemCiphertext[offset] ^= 1;
            Assert.ThrowsAny<CryptographicException>(() => Open());
            w.KemCiphertext[offset] ^= 1;
        }
        var master = E2eeCrypto.MlKemWrap(key, pair.PublicKey);
        Assert.Equal(key, E2eeCrypto.MlKemUnwrap(master.Nonce, master.Ciphertext, master.Tag,
            master.KemCiphertext, browser.PrivateSeed));
    }

    [Fact]
    public void V7UsesIndependentFormatAndHybridKemSuite()
    {
        Assert.Equal(7, V7Constants.CryptoFormatVersion);
        Assert.Equal("sntrup761+frodokem-1344-shake-hkdf-sha512-camellia-ccm-v7", V7Constants.KeyExchangeSuiteId);
        Assert.Equal("CSTV7TRN", System.Text.Encoding.ASCII.GetString(
            V7TransportChunkCrypto.Encrypt(
                new V7TransportChunkContext("team", "volume", "file", 0, 0, 1, 1, 1),
                new byte[V7Constants.KeySize], new byte[1])[..8]));
    }

    [Fact]
    public void HybridKemRoundTripsAndBindsContext()
    {
        var keyPair = V7HybridKemProvider.GenerateKeyPair();
        var encapsulated = V7HybridKemProvider.Encapsulate(
            keyPair.PublicKey, "recipient", "group-transport", 1);
        byte[] recovered = V7HybridKemProvider.Decapsulate(
            keyPair.PrivateKey, keyPair.PublicKey, encapsulated.Ciphertext,
            "recipient", "group-transport", 1);
        byte[] wrongContext = V7HybridKemProvider.Decapsulate(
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
        var keyPair = V7HybridKemProvider.GenerateKeyPair();
        byte[] transportKey = RandomNumberGenerator.GetBytes(V7Constants.KeySize);
        var envelope = V7TransportKeyExchange.Encapsulate(
            keyPair.PublicKey, "team", 7, transportKey);
        byte[] recovered = V7TransportKeyExchange.Decapsulate(
            keyPair.PrivateKey, keyPair.PublicKey, envelope, "team", 7);
        try
        {
            Assert.Equal(transportKey, recovered);
            Assert.NotEqual(transportKey, envelope.Ciphertext);
            Assert.Equal(V7Constants.KeySize, envelope.Ciphertext.Length);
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
        var keyPair = V7HybridKemProvider.GenerateKeyPair();
        var envelope = V7TransportKeyExchange.Encapsulate(
            keyPair.PublicKey, "team", 7, new byte[V7Constants.KeySize]);
        try
        {
            Assert.ThrowsAny<CryptographicException>(() => V7TransportKeyExchange.Decapsulate(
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
