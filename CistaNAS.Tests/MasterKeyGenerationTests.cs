using System.Security.Cryptography;
using CistaNAS.Shared.Crypto;
using CistaNAS.Web.Volume;

namespace CistaNAS.Tests;

public class MasterKeyGenerationTests
{
    [Fact]
    public void ServerVolumeCreationAndUnlock_UseDistinctKeysWithTheSameCredentials()
    {
        const string user = "alice";
        const string password = "test-password-1234";
        var kdf = new KdfSpec(KdfSpec.Argon2idRaw, 0, 8192, 1, 2);
        var (first, firstKey) = VolumeHeader.Create("first", user, password, 4096, kdf);
        var (second, secondKey) = VolumeHeader.Create("second", user, password, 4096, kdf);
        Assert.NotNull(firstKey);
        Assert.NotNull(secondKey);
        byte[]? unlockedFirst = null, unlockedSecond = null;
        try
        {
            unlockedFirst = first.UnwrapMasterKey(user, password);
            unlockedSecond = second.UnwrapMasterKey(user, password);
            Assert.NotNull(unlockedFirst);
            Assert.NotNull(unlockedSecond);
            Assert.True(CryptographicOperations.FixedTimeEquals(firstKey, unlockedFirst));
            Assert.True(CryptographicOperations.FixedTimeEquals(secondKey, unlockedSecond));
            Assert.False(CryptographicOperations.FixedTimeEquals(firstKey, secondKey));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(firstKey);
            CryptographicOperations.ZeroMemory(secondKey);
            if (unlockedFirst is not null) CryptographicOperations.ZeroMemory(unlockedFirst);
            if (unlockedSecond is not null) CryptographicOperations.ZeroMemory(unlockedSecond);
        }
    }

    [Fact]
    public void NativeE2eeGenerator_SamplesFreshKeysAndTheSameKekCanUnwrapEither()
    {
        byte[] kek = RandomNumberGenerator.GetBytes(32);
        byte[] first = E2eeCrypto.GenerateMasterKey();
        byte[] second = E2eeCrypto.GenerateMasterKey();
        try
        {
            Assert.Equal(32, first.Length);
            Assert.Equal(32, second.Length);
            Assert.False(CryptographicOperations.FixedTimeEquals(first, second));
            foreach (var key in new[] { first, second })
            {
                var (nonce, ciphertext, tag) = E2eeCrypto.WrapMasterKey(key, kek);
                byte[] unwrapped = E2eeCrypto.UnwrapMasterKey(nonce, ciphertext, tag, kek);
                try { Assert.True(CryptographicOperations.FixedTimeEquals(key, unwrapped)); }
                finally { CryptographicOperations.ZeroMemory(unwrapped); }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
            CryptographicOperations.ZeroMemory(first);
            CryptographicOperations.ZeroMemory(second);
        }
    }
}
