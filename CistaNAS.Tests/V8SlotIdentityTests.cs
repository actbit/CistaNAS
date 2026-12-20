using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Shared.Crypto.V7;

namespace CistaNAS.Tests;

public sealed class V8SlotIdentityTests
{
    private static readonly Guid Volume = Guid.Parse("641a876e-1087-4b5a-903d-455a56111e73");
    private static readonly Guid Slot = Guid.Parse("bd6a8d86-be24-462a-9e4b-84e691e167ad");
    private const string Recipient = "fixture-recipient";
    private const string Passphrase = "A V8 test fixture / 鍵";
    private static byte[] Salt() => Enumerable.Range(0, V8SlotIdentity.SaltSize).Select(n => (byte)n).ToArray();

    [Fact]
    public void SameSlotAndInputsRegenerateTheSamePublicKey()
    {
        byte[] first = V8SlotIdentity.DerivePublicKey(Passphrase, Salt(), 1, Volume, Slot, Recipient);
        byte[] second = V8SlotIdentity.DerivePublicKey(Passphrase, Salt(), 1, Volume, Slot, Recipient);
        Assert.Equal(first, second);
        var publicKey = CistaNAS.Shared.Crypto.V7.V7HybridKemProvider.DeserializePublicKey(first);
        Assert.Equal(1158, publicKey.Sntrup761.Length);
        Assert.Equal(21520, publicKey.FrodoKem1344Shake.Length);
    }

    [Fact]
    public void OtherSlotsAndPassphrasesDoNotShareAnIdentity()
    {
        byte[] key = V8SlotIdentity.DerivePublicKey(Passphrase, Salt(), 1, Volume, Slot, Recipient);
        byte[] other = V8SlotIdentity.DerivePublicKey(Passphrase, Salt(), 1, Volume,
            Guid.Parse("501321fd-0acd-4739-8eb4-efc16353b06d"), Recipient);
        byte[] wrong = V8SlotIdentity.DerivePublicKey(Passphrase + "!", Salt(), 1, Volume, Slot, Recipient);
        Assert.False(key.SequenceEqual(other));
        Assert.False(key.SequenceEqual(wrong));
        byte[] anotherVolume = V8SlotIdentity.DerivePublicKey(Passphrase, Salt(), 1, Slot, Slot, Recipient);
        byte[] anotherRecipient = V8SlotIdentity.DerivePublicKey(Passphrase, Salt(), 1, Volume, Slot, Recipient + "-2");
        Assert.False(key.SequenceEqual(anotherVolume));
        Assert.False(key.SequenceEqual(anotherRecipient));
    }

    [Fact]
    public void RegeneratedPrivateKeyCanOpenEncapsulationToRegisteredPublicKey()
    {
        byte[] registered = V8SlotIdentity.DerivePublicKey(Passphrase, Salt(), 1, Volume, Slot, Recipient);
        var publicKey = V7HybridKemProvider.DeserializePublicKey(registered);
        // Normal sender-side encapsulation uses only the previously registered public key.
        var sent = V7HybridKemProvider.Encapsulate(publicKey, Recipient, Volume.ToString("N"), 1);
        var received = V8SlotIdentity.DeriveKeyPair(Passphrase, Salt(), 1, Volume, Slot, Recipient);
        byte[]? secret = null;
        try
        {
            Assert.Equal(registered, V7HybridKemProvider.SerializePublicKey(received.PublicKey));
            secret = V7HybridKemProvider.Decapsulate(received.PrivateKey, received.PublicKey,
                sent.Ciphertext, Recipient, Volume.ToString("N"), 1);
            Assert.Equal(sent.SharedSecret, secret);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(sent.SharedSecret);
            if (secret is not null) CryptographicOperations.ZeroMemory(secret);
            V8SlotIdentity.ClearPrivateKey(received.PrivateKey);
        }
    }

    [Fact]
    public void UnknownVersionAndInvalidMetadataAreRejected()
    {
        Assert.Throws<CryptographicException>(() =>
            V8SlotIdentity.DerivePublicKey(Passphrase, Salt(), 2, Volume, Slot, Recipient));
        Assert.Throws<ArgumentException>(() =>
            V8SlotIdentity.DerivePublicKey(Passphrase, new byte[31], 1, Volume, Slot, Recipient));
        Assert.Throws<ArgumentException>(() =>
            V8SlotIdentity.DerivePublicKey(Passphrase, Salt(), 1, Volume, Guid.Empty, Recipient));
    }
}

