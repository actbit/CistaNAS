using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V4;

namespace CistaNAS.Tests;

/// <summary>
/// v1/v2 で有効だった暗号回帰テストを、v4 の鍵ラップ・KEM・チャンク形式へ移植したもの。
/// 旧形式との互換性ではなく、同じ安全性上の契約を v4 でも維持することを検証する。
/// </summary>
[Collection("PQC crypto")]
public sealed class V4LegacyCryptoPortTests
{
    [Fact]
    public void DomainSeparatedKeys_ChangeWhenPasswordOrInstanceChanges()
    {
        byte[] salt = Enumerable.Repeat((byte)0x5A, V4Constants.PasswordSaltSize).ToArray();
        var spec = new V4PasswordKdfSpec(
            V4Constants.PasswordKdfAlgorithm, V4Constants.Argon2Version,
            1024, 1, 1, V4Constants.KeySize, V4Constants.DerivationVersion, salt);
        using var baseline = DomainSeparatedKdf.DerivePasswordKeys(
            "password-a", spec, "instance-a", "user-a");
        using var sameInputs = DomainSeparatedKdf.DerivePasswordKeys(
            "password-a", spec, "instance-a", "user-a");
        using var otherPassword = DomainSeparatedKdf.DerivePasswordKeys(
            "password-b", spec, "instance-a", "user-a");
        using var otherInstance = DomainSeparatedKdf.DerivePasswordKeys(
            "password-a", spec, "instance-b", "user-a");

        try
        {
            Assert.Equal(baseline.AuthenticationKey, sameInputs.AuthenticationKey);
            Assert.Equal(baseline.ClientUnlockKey, sameInputs.ClientUnlockKey);
            Assert.Equal(baseline.ServerUnlockKey, sameInputs.ServerUnlockKey);
            Assert.NotEqual(baseline.AuthenticationKey, otherPassword.AuthenticationKey);
            Assert.NotEqual(baseline.ClientUnlockKey, otherInstance.ClientUnlockKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(salt);
        }
    }

    [Fact]
    public void KeyEnvelopes_RejectWrongUnlockMaterial()
    {
        byte[] clientUnlock = RandomNumberGenerator.GetBytes(V4Constants.KeySize);
        byte[] wrongClientUnlock = RandomNumberGenerator.GetBytes(V4Constants.KeySize);
        byte[] serverUnlock = RandomNumberGenerator.GetBytes(V4Constants.KeySize);
        byte[] wrongServerUnlock = RandomNumberGenerator.GetBytes(V4Constants.KeySize);
        byte[] serverSecret = RandomNumberGenerator.GetBytes(V4Constants.KeySize);
        byte[] wrongServerSecret = RandomNumberGenerator.GetBytes(V4Constants.KeySize);
        byte[] e2eeVolumeKey = ClientKeyEnvelope.GenerateE2eeVolumeKey();
        byte[] serverVolumeKey = ServerKeyEnvelope.GenerateServerVolumeKey();
        V4KeyEnvelope? clientEnvelope = null;
        V4KeyEnvelope? serverEnvelope = null;
        try
        {
            clientEnvelope = ClientKeyEnvelope.WrapE2eeVolumeKey(
                clientUnlock, e2eeVolumeKey, "instance", "user", "volume", 1);
            serverEnvelope = ServerKeyEnvelope.WrapServerVolumeKey(
                serverVolumeKey, serverUnlock, serverSecret, "instance", "user", "volume", 1);

            Assert.ThrowsAny<CryptographicException>(() => ClientKeyEnvelope.UnwrapE2eeVolumeKey(
                clientEnvelope, wrongClientUnlock, "instance", "user", "volume", 1));
            Assert.ThrowsAny<CryptographicException>(() => ServerKeyEnvelope.UnwrapServerVolumeKey(
                serverEnvelope, wrongServerUnlock, serverSecret, "instance", "user", "volume", 1));
            Assert.ThrowsAny<CryptographicException>(() => ServerKeyEnvelope.UnwrapServerVolumeKey(
                serverEnvelope, serverUnlock, wrongServerSecret, "instance", "user", "volume", 1));
        }
        finally
        {
            ClearEnvelope(clientEnvelope);
            ClearEnvelope(serverEnvelope);
            CryptographicOperations.ZeroMemory(clientUnlock);
            CryptographicOperations.ZeroMemory(wrongClientUnlock);
            CryptographicOperations.ZeroMemory(serverUnlock);
            CryptographicOperations.ZeroMemory(wrongServerUnlock);
            CryptographicOperations.ZeroMemory(serverSecret);
            CryptographicOperations.ZeroMemory(wrongServerSecret);
            CryptographicOperations.ZeroMemory(e2eeVolumeKey);
            CryptographicOperations.ZeroMemory(serverVolumeKey);
        }
    }

    [Fact]
    public void ClientFileDekWrap_IsIndependentPerFileAndBindsContext()
    {
        byte[] volumeKey = ClientKeyEnvelope.GenerateE2eeVolumeKey();
        byte[] dekA = ClientKeyEnvelope.GenerateClientFileDek();
        byte[] dekB = ClientKeyEnvelope.GenerateClientFileDek();
        const string instanceId = "instance";
        const string userId = "user";
        const string volumeId = "volume";
        const string fileA = "file-a";
        const string fileB = "file-b";
        V4KeyEnvelope? wrapA = null;
        V4KeyEnvelope? wrapB = null;
        try
        {
            Assert.NotEqual(dekA, dekB);
            wrapA = ClientKeyEnvelope.WrapClientFileDek(
                volumeKey, dekA, instanceId, userId, volumeId, fileA, 1, 1);
            wrapB = ClientKeyEnvelope.WrapClientFileDek(
                volumeKey, dekB, instanceId, userId, volumeId, fileB, 1, 1);

            Assert.Equal(dekA, ClientKeyEnvelope.UnwrapClientFileDek(
                wrapA, volumeKey, instanceId, userId, volumeId, fileA, 1, 1));
            Assert.Equal(dekB, ClientKeyEnvelope.UnwrapClientFileDek(
                wrapB, volumeKey, instanceId, userId, volumeId, fileB, 1, 1));
            Assert.ThrowsAny<CryptographicException>(() => ClientKeyEnvelope.UnwrapClientFileDek(
                wrapA, volumeKey, instanceId, userId, volumeId, fileB, 1, 1));
            Assert.ThrowsAny<CryptographicException>(() => ClientKeyEnvelope.UnwrapClientFileDek(
                wrapA, volumeKey, instanceId, userId, volumeId, fileA, 2, 1));
            Assert.ThrowsAny<CryptographicException>(() => ClientKeyEnvelope.UnwrapClientFileDek(
                wrapA, volumeKey, instanceId, userId, "other-volume", fileA, 1, 1));
        }
        finally
        {
            ClearEnvelope(wrapA);
            ClearEnvelope(wrapB);
            CryptographicOperations.ZeroMemory(volumeKey);
            CryptographicOperations.ZeroMemory(dekA);
            CryptographicOperations.ZeroMemory(dekB);
        }
    }

    [Theory]
    [InlineData(1)]
    [InlineData(100)]
    [InlineData(4096)]
    [InlineData(V4Constants.StandardChunkSize)]
    public void EncryptDecryptChunk_RoundtripsAcrossPayloadSizes(int payloadLength)
    {
        byte[] clientKey = RandomNumberGenerator.GetBytes(V4Constants.KeySize);
        byte[] serverKey = RandomNumberGenerator.GetBytes(V4Constants.KeySize);
        byte[] plaintext = RandomNumberGenerator.GetBytes(payloadLength);
        var context = new V4ChunkContext(
            "instance", "volume", "file", "data.bin", payloadLength,
            0, 1, 1, 1, 1, payloadLength);
        byte[] encrypted = OuterChunkCrypto.Encrypt(context, clientKey, serverKey, plaintext);
        try
        {
            Assert.Equal(plaintext, OuterChunkCrypto.Decrypt(
                encrypted, clientKey, serverKey, context));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(encrypted);
            CryptographicOperations.ZeroMemory(clientKey);
            CryptographicOperations.ZeroMemory(serverKey);
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    [Fact]
    public void EncryptDecryptChunk_MultipleChunksRoundtrip()
    {
        int fullChunk = V4Constants.StandardChunkSize;
        int[] lengths = [fullChunk, fullChunk, 500];
        long fileLength = (long)fullChunk * 2 + lengths[2];
        byte[] clientKey = RandomNumberGenerator.GetBytes(V4Constants.KeySize);
        byte[] serverKey = RandomNumberGenerator.GetBytes(V4Constants.KeySize);
        byte[][] plaintexts = lengths.Select(RandomNumberGenerator.GetBytes).ToArray();
        byte[][] encrypted = new byte[plaintexts.Length][];
        try
        {
            for (int index = 0; index < plaintexts.Length; index++)
            {
                var context = new V4ChunkContext(
                    "instance", "volume", "file", "data.bin", fileLength,
                    index, index + 1, 1, 1, 1, plaintexts[index].Length);
                encrypted[index] = OuterChunkCrypto.Encrypt(
                    context, clientKey, serverKey, plaintexts[index]);
                Assert.Equal(plaintexts[index], OuterChunkCrypto.Decrypt(
                    encrypted[index], clientKey, serverKey, context));
            }
        }
        finally
        {
            foreach (byte[]? value in encrypted)
            {
                if (value is not null) CryptographicOperations.ZeroMemory(value);
            }
            foreach (byte[] plaintext in plaintexts)
                CryptographicOperations.ZeroMemory(plaintext);
            CryptographicOperations.ZeroMemory(clientKey);
            CryptographicOperations.ZeroMemory(serverKey);
        }
    }

    [Fact]
    public void ChunkContext_BindsMetadataAndRejectsEveryChangedField()
    {
        byte[] clientKey = RandomNumberGenerator.GetBytes(V4Constants.KeySize);
        byte[] plaintext = RandomNumberGenerator.GetBytes(V4Constants.StandardChunkSize);
        var context = new V4ChunkContext(
            "instance", "volume", "file", "data.bin",
            (long)V4Constants.StandardChunkSize * 2,
            0, 1, 1, 1, 1, V4Constants.StandardChunkSize);
        byte[] encoded = OuterChunkCrypto.EncryptInner(context, clientKey, plaintext);
        V4ChunkContext[] alteredContexts =
        [
            context with { InstanceId = "other-instance" },
            context with { VolumeId = "other-volume" },
            context with { FileId = "other-file" },
            context with { FileName = "other.bin" },
            context with { FileLength = context.FileLength + 1 },
            context with { ChunkIndex = 1 },
            context with { Revision = 2 },
            context with { E2eeKeyEpoch = 2 },
            context with { ServerKeyEpoch = 2 },
            context with { FileKeyGeneration = 2 },
        ];
        try
        {
            foreach (V4ChunkContext altered in alteredContexts)
            {
                V4InnerChunkEnvelope inner = OuterChunkCrypto.ParseInner(encoded);
                try
                {
                    Assert.Throws<CryptographicException>(() =>
                        OuterChunkCrypto.DecryptClient(inner, clientKey, altered));
                }
                finally
                {
                    OuterChunkCrypto.Clear(inner);
                }
            }

            V4InnerChunkEnvelope invalidPayload = OuterChunkCrypto.ParseInner(encoded);
            try
            {
                Assert.Throws<ArgumentException>(() => OuterChunkCrypto.DecryptClient(
                    invalidPayload, clientKey, context with
                    {
                        PayloadLength = V4Constants.StandardChunkSize - 1,
                    }));
            }
            finally
            {
                OuterChunkCrypto.Clear(invalidPayload);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(encoded);
            CryptographicOperations.ZeroMemory(clientKey);
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    [Fact]
    public void HybridVolumeKeyWrap_BindsRecipientVolumeAndEpoch()
    {
        var keyPair = HybridKemProvider.GenerateKeyPair();
        byte[] volumeKey = ClientKeyEnvelope.GenerateE2eeVolumeKey();
        V4HybridE2eeVolumeKeyEnvelope? envelope = null;
        try
        {
            envelope = V4IdentityKeyService.WrapVolumeKey(
                keyPair.PublicKey, "identity", "instance", "recipient", "volume", 1, volumeKey);
            Assert.Equal(volumeKey, V4IdentityKeyService.UnwrapVolumeKey(
                keyPair.PrivateKey, keyPair.PublicKey, envelope,
                "identity", "instance", "recipient", "volume", 1));
            Assert.ThrowsAny<CryptographicException>(() => V4IdentityKeyService.UnwrapVolumeKey(
                keyPair.PrivateKey, keyPair.PublicKey, envelope,
                "identity", "instance", "recipient", "other-volume", 1));
            Assert.ThrowsAny<CryptographicException>(() => V4IdentityKeyService.UnwrapVolumeKey(
                keyPair.PrivateKey, keyPair.PublicKey, envelope,
                "identity", "instance", "recipient", "volume", 2));
            Assert.ThrowsAny<CryptographicException>(() => V4IdentityKeyService.UnwrapVolumeKey(
                keyPair.PrivateKey, keyPair.PublicKey, envelope,
                "identity", "instance", "other-recipient", "volume", 1));
        }
        finally
        {
            if (envelope is not null)
            {
                CryptographicOperations.ZeroMemory(envelope.Sntrup761Ciphertext);
                CryptographicOperations.ZeroMemory(envelope.FrodoKem1344ShakeCiphertext);
                ClearEnvelope(envelope.WrappedE2eeVolumeKey);
            }
            CryptographicOperations.ZeroMemory(volumeKey);
            CryptographicOperations.ZeroMemory(keyPair.PrivateKey.Sntrup761);
            CryptographicOperations.ZeroMemory(keyPair.PrivateKey.FrodoKem1344Shake);
        }
    }

    [Fact]
    public void RewrapClientFileDek_PreservesDekAcrossKeyEpochs()
    {
        byte[] oldVolumeKey = ClientKeyEnvelope.GenerateE2eeVolumeKey();
        byte[] newVolumeKey = ClientKeyEnvelope.GenerateE2eeVolumeKey();
        byte[] fileDek = ClientKeyEnvelope.GenerateClientFileDek();
        V4KeyEnvelope? oldEnvelope = null;
        V4KeyEnvelope? newEnvelope = null;
        try
        {
            oldEnvelope = ClientKeyEnvelope.WrapClientFileDek(
                oldVolumeKey, fileDek, "instance", "user", "volume", "file", 1, 1);
            newEnvelope = KeyRotationService.RewrapClientFileDek(
                oldEnvelope, oldVolumeKey, newVolumeKey,
                "instance", "user", "volume", "file", 1, 2, 1);

            Assert.Equal(fileDek, ClientKeyEnvelope.UnwrapClientFileDek(
                newEnvelope, newVolumeKey, "instance", "user", "volume", "file", 2, 1));
            Assert.ThrowsAny<CryptographicException>(() => ClientKeyEnvelope.UnwrapClientFileDek(
                oldEnvelope, newVolumeKey, "instance", "user", "volume", "file", 1, 1));
            Assert.ThrowsAny<CryptographicException>(() => ClientKeyEnvelope.UnwrapClientFileDek(
                newEnvelope, oldVolumeKey, "instance", "user", "volume", "file", 2, 1));
        }
        finally
        {
            ClearEnvelope(oldEnvelope);
            ClearEnvelope(newEnvelope);
            CryptographicOperations.ZeroMemory(oldVolumeKey);
            CryptographicOperations.ZeroMemory(newVolumeKey);
            CryptographicOperations.ZeroMemory(fileDek);
        }
    }

    [Fact]
    public void RevocationPlan_RotatesNormalMemberKeysAndExcludesRevokedMember()
    {
        const string instanceId = "instance";
        const string volumeId = "volume";
        const string owner = "owner";
        const string remainingMember = "member";
        const string revokedMember = "revoked";
        string[] members = [owner, remainingMember, revokedMember];
        byte[] oldE2eeKey = ClientKeyEnvelope.GenerateE2eeVolumeKey();
        byte[] oldServerKey = ServerKeyEnvelope.GenerateServerVolumeKey();
        var clientUnlockKeys = members.ToDictionary(
            userId => userId, _ => RandomNumberGenerator.GetBytes(V4Constants.KeySize),
            StringComparer.Ordinal);
        var serverInputs = members.ToDictionary(
            userId => userId,
            _ => (RandomNumberGenerator.GetBytes(V4Constants.KeySize),
                RandomNumberGenerator.GetBytes(V4Constants.KeySize)),
            StringComparer.Ordinal);
        var current = new V4VolumeCryptoRecord
        {
            InstanceId = instanceId,
            VolumeId = volumeId,
            OwnerUserId = owner,
            UserWrappedE2eeKeys = new(StringComparer.Ordinal),
            UserWrappedServerKeys = new(StringComparer.Ordinal),
        };
        V4RevocationPlan? plan = null;
        try
        {
            foreach (string userId in members)
            {
                current.UserWrappedE2eeKeys[userId] = ClientKeyEnvelope.WrapE2eeVolumeKey(
                    clientUnlockKeys[userId], oldE2eeKey, instanceId, userId, volumeId, 1);
                var (serverUnlockKey, serverUserSecret) = serverInputs[userId];
                current.UserWrappedServerKeys[userId] = ServerKeyEnvelope.WrapServerVolumeKey(
                    oldServerKey, serverUnlockKey, serverUserSecret,
                    instanceId, userId, volumeId, 1);
            }

            plan = KeyRotationService.BuildRevocationPlan(
                current, revokedMember, clientUnlockKeys, serverInputs);

            Assert.Equal(2, plan.Volume.E2eeKeyEpoch);
            Assert.Equal(2, plan.Volume.ServerKeyEpoch);
            Assert.True(plan.ExistingFilesRequireReencryption);
            Assert.DoesNotContain(revokedMember, plan.Volume.UserWrappedE2eeKeys.Keys);
            Assert.DoesNotContain(revokedMember, plan.Volume.UserWrappedServerKeys.Keys);
            foreach (string userId in new[] { owner, remainingMember })
            {
                Assert.Equal(plan.NewE2eeVolumeKey, ClientKeyEnvelope.UnwrapE2eeVolumeKey(
                    plan.Volume.UserWrappedE2eeKeys[userId], clientUnlockKeys[userId],
                    instanceId, userId, volumeId, 2));
                var (serverUnlockKey, serverUserSecret) = serverInputs[userId];
                Assert.Equal(plan.NewServerVolumeKey, ServerKeyEnvelope.UnwrapServerVolumeKey(
                    plan.Volume.UserWrappedServerKeys[userId], serverUnlockKey, serverUserSecret,
                    instanceId, userId, volumeId, 2));
            }

            Assert.Equal(1, current.E2eeKeyEpoch);
            Assert.Equal(1, current.ServerKeyEpoch);
            Assert.Contains(revokedMember, current.UserWrappedE2eeKeys.Keys);
        }
        finally
        {
            if (plan is not null)
            {
                CryptographicOperations.ZeroMemory(plan.NewE2eeVolumeKey);
                CryptographicOperations.ZeroMemory(plan.NewServerVolumeKey);
            }
            foreach (byte[] key in clientUnlockKeys.Values)
                CryptographicOperations.ZeroMemory(key);
            foreach (var (serverUnlockKey, serverUserSecret) in serverInputs.Values)
            {
                CryptographicOperations.ZeroMemory(serverUnlockKey);
                CryptographicOperations.ZeroMemory(serverUserSecret);
            }
            CryptographicOperations.ZeroMemory(oldE2eeKey);
            CryptographicOperations.ZeroMemory(oldServerKey);
        }
    }

    [Fact]
    public void IdentityFingerprint_IsUppercaseSha256OfEncodedPublicKey()
    {
        var keyPair = HybridKemProvider.GenerateKeyPair();
        try
        {
            V4IdentityPublicKeyRecord record = V4IdentityKeyService.BuildPublicRecord(
                "identity", keyPair.PublicKey);
            string expected = Convert.ToHexString(SHA256.HashData(record.PublicKey));

            Assert.Equal(expected, record.FingerprintSha256);
            Assert.Equal(64, record.FingerprintSha256.Length);
            Assert.Equal(record.FingerprintSha256, record.FingerprintSha256.ToUpperInvariant());
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyPair.PrivateKey.Sntrup761);
            CryptographicOperations.ZeroMemory(keyPair.PrivateKey.FrodoKem1344Shake);
        }
    }

    [Fact]
    public void ChunkContext_ValidatesEmptyFilesAndChunkBoundaries()
    {
        int chunkSize = V4Constants.StandardChunkSize;
        var firstChunk = new V4ChunkContext(
            "instance", "volume", "file", "data.bin", chunkSize + 1L,
            0, 1, 1, 1, 1, chunkSize);
        var lastChunk = firstChunk with { ChunkIndex = 1, PayloadLength = 1 };
        var emptyFile = firstChunk with { FileLength = 0, ChunkIndex = 0, PayloadLength = 0 };

        firstChunk.Validate();
        lastChunk.Validate();
        emptyFile.Validate();
        Assert.Throws<ArgumentException>(() => (firstChunk with { PayloadLength = chunkSize - 1 }).Validate());
        Assert.Throws<ArgumentException>(() => (firstChunk with { ChunkIndex = 2 }).Validate());
        Assert.Throws<ArgumentException>(() => (firstChunk with { FileLength = 0, PayloadLength = 1 }).Validate());
    }

    private static void ClearEnvelope(V4KeyEnvelope? envelope)
    {
        if (envelope is null) return;
        CryptographicOperations.ZeroMemory(envelope.Nonce);
        CryptographicOperations.ZeroMemory(envelope.Ciphertext);
        CryptographicOperations.ZeroMemory(envelope.Tag);
    }
}
