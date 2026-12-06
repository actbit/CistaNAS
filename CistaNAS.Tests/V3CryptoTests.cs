using System.Security.Cryptography;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto;
using CistaNAS.Shared.Crypto.V3;

namespace CistaNAS.Tests;

[Collection("PQC crypto")]
public sealed class V3CryptoTests
{
    [Fact]
    public void DomainSeparatedKeys_AreDeterministicAndSeparated()
    {
        var spec = new V3PasswordKdfSpec(
            V3Constants.PasswordKdfAlgorithm, V3Constants.Argon2Version,
            1024, 1, 1, V3Constants.KeySize, V3Constants.DerivationVersion,
            Enumerable.Repeat((byte)0x42, V3Constants.PasswordSaltSize).ToArray());

        using var first = DomainSeparatedKdf.DerivePasswordKeys("correct horse battery staple",
            spec, "instance-a", "user-a");
        using var second = DomainSeparatedKdf.DerivePasswordKeys("correct horse battery staple",
            spec, "instance-a", "user-a");
        using var otherUser = DomainSeparatedKdf.DerivePasswordKeys("correct horse battery staple",
            spec, "instance-a", "user-b");

        Assert.Equal(first.AuthenticationKey, second.AuthenticationKey);
        Assert.Equal(first.ClientUnlockKey, second.ClientUnlockKey);
        Assert.Equal(first.ServerUnlockKey, second.ServerUnlockKey);
        Assert.NotEqual(first.AuthenticationKey, first.ClientUnlockKey);
        Assert.NotEqual(first.ClientUnlockKey, first.ServerUnlockKey);
        Assert.NotEqual(first.ServerUnlockKey, otherUser.ServerUnlockKey);
    }

    [Fact]
    public void AuthenticationVerifier_DoesNotStoreOrAcceptRawKey()
    {
        byte[] key = RandomNumberGenerator.GetBytes(V3Constants.KeySize);
        byte[] wrong = RandomNumberGenerator.GetBytes(V3Constants.KeySize);
        try
        {
            string verifier = V3AuthenticationVerifier.Hash(key, 1024, 1, 1);
            Assert.True(V3AuthenticationVerifier.Verify(key, verifier));
            Assert.False(V3AuthenticationVerifier.Verify(wrong, verifier));
            Assert.DoesNotContain(Convert.ToBase64String(key), verifier, StringComparison.Ordinal);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(wrong);
        }
    }

    [Fact]
    public void ClientAndServerKeyEnvelopes_RoundTripAndBindContext()
    {
        byte[] clientUnlock = RandomNumberGenerator.GetBytes(32);
        byte[] serverUnlock = RandomNumberGenerator.GetBytes(32);
        byte[] serverSecret = RandomNumberGenerator.GetBytes(32);
        byte[] e2ee = ClientKeyEnvelope.GenerateE2eeVolumeKey();
        byte[] serverVolume = ServerKeyEnvelope.GenerateServerVolumeKey();
        try
        {
            var clientWrap = ClientKeyEnvelope.WrapE2eeVolumeKey(
                clientUnlock, e2ee, "i", "u", "v", 1);
            var serverWrap = ServerKeyEnvelope.WrapServerVolumeKey(
                serverVolume, serverUnlock, serverSecret, "i", "u", "v", 1);

            Assert.Equal(e2ee, ClientKeyEnvelope.UnwrapE2eeVolumeKey(
                clientWrap, clientUnlock, "i", "u", "v", 1));
            Assert.Equal(serverVolume, ServerKeyEnvelope.UnwrapServerVolumeKey(
                serverWrap, serverUnlock, serverSecret, "i", "u", "v", 1));
            Assert.ThrowsAny<CryptographicException>(() => ClientKeyEnvelope.UnwrapE2eeVolumeKey(
                clientWrap, clientUnlock, "i", "other-volume", "v", 1));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(clientUnlock);
            CryptographicOperations.ZeroMemory(serverUnlock);
            CryptographicOperations.ZeroMemory(serverSecret);
            CryptographicOperations.ZeroMemory(e2ee);
            CryptographicOperations.ZeroMemory(serverVolume);
        }
    }

    [Fact]
    public void DoubleEncryption_UsesBothTagsAndRandomNonces()
    {
        byte[] clientKey = RandomNumberGenerator.GetBytes(32);
        byte[] serverKey = RandomNumberGenerator.GetBytes(32);
        byte[] plaintext = "v3 encrypted payload"u8.ToArray();
        var context = new V3ChunkContext("i", "v", "f", "name.txt", plaintext.Length,
            0, 1, 1, 1, 1, plaintext.Length);
        try
        {
            byte[] first = OuterChunkCrypto.Encrypt(context, clientKey, serverKey, plaintext);
            byte[] second = OuterChunkCrypto.Encrypt(context, clientKey, serverKey, plaintext);
            Assert.NotEqual(first, second);
            Assert.Equal(plaintext, OuterChunkCrypto.Decrypt(first, clientKey, serverKey, context));

            byte[] tampered = first.ToArray();
            tampered[^1] ^= 0x01;
            Assert.Throws<CryptographicException>(() => OuterChunkCrypto.Decrypt(
                tampered, clientKey, serverKey, context));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(clientKey);
            CryptographicOperations.ZeroMemory(serverKey);
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    [Fact]
    public void CryptoSuiteRegistry_DisablesUnreviewedModesWithoutFallback()
    {
        var disabled = new CryptoSuiteRegistry();
        Assert.Throws<CryptoSuiteDisabledException>(disabled.RequirePrivateSuite);
        Assert.Throws<CryptoSuiteDisabledException>(disabled.RequireSharedSuite);

        var enabled = new CryptoSuiteRegistry(camelliaCcmValidated: true, hybridKemValidated: false);
        enabled.RequirePrivateSuite();
        Assert.Throws<CryptoSuiteDisabledException>(enabled.RequireSharedSuite);
    }

    [Fact]
    public void HybridKem_CombinesBothSecretsWithoutXor()
    {
        var keyPair = HybridKemProvider.GenerateKeyPair();
        var encapsulated = HybridKemProvider.Encapsulate(
            keyPair.PublicKey, "recipient", "volume", 1);
        byte[] recovered = HybridKemProvider.Decapsulate(
            keyPair.PrivateKey, keyPair.PublicKey, encapsulated.Ciphertext,
            "recipient", "volume", 1);
        Assert.Equal(encapsulated.SharedSecret, recovered);

        byte[] wrongContext = HybridKemProvider.Decapsulate(
            keyPair.PrivateKey, keyPair.PublicKey, encapsulated.Ciphertext,
            "recipient", "other-volume", 1);
        Assert.NotEqual(encapsulated.SharedSecret, wrongContext);
        CryptographicOperations.ZeroMemory(encapsulated.SharedSecret);
        CryptographicOperations.ZeroMemory(recovered);
        CryptographicOperations.ZeroMemory(wrongContext);
    }

    [Fact]
    public void IdentityPublicKey_UsesExistingTofuPinning()
    {
        var keyPair = HybridKemProvider.GenerateKeyPair();
        V3IdentityPublicKeyRecord publicKey = V3IdentityKeyService.BuildPublicRecord(
            "identity", keyPair.PublicKey, 1);

        Assert.Equal(PinCheckStatus.FirstUse,
            PublicKeyPinning.Check(null, publicKey.PublicKey));
        TrustedPublicKeyPin pin = PublicKeyPinning.CreatePin("recipient", publicKey.PublicKey);
        Assert.Equal(PinCheckStatus.Match,
            PublicKeyPinning.Check(pin, publicKey.PublicKey));

        byte[] altered = publicKey.PublicKey.ToArray();
        altered[0] ^= 0x01;
        Assert.Equal(PinCheckStatus.Mismatch, PublicKeyPinning.Check(pin, altered));
        CryptographicOperations.ZeroMemory(altered);
        CryptographicOperations.ZeroMemory(keyPair.PrivateKey.Sntrup761);
        CryptographicOperations.ZeroMemory(keyPair.PrivateKey.FrodoKem1344Shake);
    }

    [Fact]
    public void IdentityKey_ProtectsPrivateMaterialAndWrapsSharedVolumeKey()
    {
        var keyPair = HybridKemProvider.GenerateKeyPair();
        byte[] clientUnlock = RandomNumberGenerator.GetBytes(V3Constants.KeySize);
        byte[] volumeKey = ClientKeyEnvelope.GenerateE2eeVolumeKey();
        try
        {
            var publicRecord = V3IdentityKeyService.BuildPublicRecord("identity-1", keyPair.PublicKey);
            Assert.Equal(V3Constants.HybridKemSuiteId, publicRecord.Algorithm);
            Assert.Equal(64, publicRecord.FingerprintSha256.Length);

            var privateRecord = V3IdentityKeyService.ProtectPrivateKey(
                "identity-1", keyPair.PrivateKey, clientUnlock, "instance", "recipient");
            var restoredPrivate = V3IdentityKeyService.UnprotectPrivateKey(
                privateRecord, clientUnlock, "instance", "recipient", 1);
            var wrapped = V3IdentityKeyService.WrapVolumeKey(
                keyPair.PublicKey, "identity-1", "instance", "recipient", "volume", 1, volumeKey);
            byte[] restoredVolume = V3IdentityKeyService.UnwrapVolumeKey(
                restoredPrivate, keyPair.PublicKey, wrapped, "identity-1", "instance", "recipient", "volume", 1);

            Assert.Equal(volumeKey, restoredVolume);
            CryptographicOperations.ZeroMemory(restoredVolume);
            CryptographicOperations.ZeroMemory(restoredPrivate.Sntrup761);
            CryptographicOperations.ZeroMemory(restoredPrivate.FrodoKem1344Shake);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(clientUnlock);
            CryptographicOperations.ZeroMemory(volumeKey);
            CryptographicOperations.ZeroMemory(keyPair.PrivateKey.Sntrup761);
            CryptographicOperations.ZeroMemory(keyPair.PrivateKey.FrodoKem1344Shake);
        }
    }

    [Fact]
    public void KeyUsageLedger_ReleaseRestoresReservedBudget()
    {
        var ledger = new V3KeyUsageLedger();
        ledger.Reserve("key", 123);
        Assert.Equal((1, 123), ledger.GetUsage("key"));

        ledger.Release("key", 123);

        Assert.Equal((0, 0), ledger.GetUsage("key"));
    }

    [Fact]
    public async Task DownloadV3Chunk_RejectsAResponseForAnotherChunk()
    {
        byte[] clientFileDek = RandomNumberGenerator.GetBytes(V3Constants.KeySize);
        byte[] e2eeVolumeKey = RandomNumberGenerator.GetBytes(V3Constants.KeySize);
        byte[] serverUnlockKey = RandomNumberGenerator.GetBytes(V3Constants.KeySize);
        using var volume = new V3ClientVolumeState(
            "instance", "user", "volume", 1, 1, e2eeVolumeKey, serverUnlockKey);
        using var file = new V3ClientFileState(
            volume, "file", "data.bin", V3Constants.StandardChunkSize + 2L, 1, clientFileDek);
        byte[] plaintext = [0x41, 0x42];
        byte[] inner = OuterChunkCrypto.EncryptInner(
            new V3ChunkContext("instance", "volume", "file", "data.bin", V3Constants.StandardChunkSize + 2L,
                1, 1, 1, 1, 1, 2), clientFileDek, plaintext);
        try
        {
            using var http = new HttpClient(new StaticResponseHandler(inner))
            {
                BaseAddress = new Uri("https://localhost")
            };
            var client = new CistaNasApiClient(http);

            await Assert.ThrowsAsync<InvalidDataException>(() =>
                client.DownloadV3ChunkAsync(file, "session", 0));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(inner);
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private sealed class StaticResponseHandler(byte[] body) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var response = new HttpResponseMessage(System.Net.HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(body),
            };
            response.Headers.Add("X-CistaNAS-V3-Revision", "1");
            return Task.FromResult(response);
        }
    }
}
