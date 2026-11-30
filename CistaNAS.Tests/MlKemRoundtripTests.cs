using System.Security.Cryptography;
using CistaNAS.Shared.Crypto;

namespace CistaNAS.Tests;

public sealed class MlKemRoundtripTests
{
    [Fact]
    public void IdentityDerivationIsDeterministicAndUsesExpectedSizes()
    {
        byte[] salt = Enumerable.Range(0, MlKemIdentityKey.IdentitySaltSize).Select(i => (byte)i).ToArray();
        var first = MlKemIdentityKey.DeriveKeyPair(" Alice ", "test-key-password", salt, KdfSpec.LegacyPbkdf2(1_000));
        var second = MlKemIdentityKey.DeriveKeyPair("alice", "test-key-password", salt, KdfSpec.LegacyPbkdf2(1_000));

        Assert.Equal(MlKemIdentityKey.PublicKeySize, first.PublicKey.Length);
        Assert.Equal(MlKemIdentityKey.PrivateSeedSize, first.PrivateSeed.Length);
        Assert.Equal(first.PublicKey, second.PublicKey);
        Assert.Equal(first.PrivateSeed, second.PrivateSeed);
        CryptographicOperations.ZeroMemory(first.PrivateSeed);
        CryptographicOperations.ZeroMemory(second.PrivateSeed);
    }

    [Fact]
    public void PreDerivedKekIdentityDerivationMatchesPasswordDerivation()
    {
        byte[] salt = Enumerable.Range(0, MlKemIdentityKey.IdentitySaltSize).Select(i => (byte)i).ToArray();
        var spec = KdfSpec.LegacyPbkdf2(1_000);
        var direct = MlKemIdentityKey.DeriveKeyPair("alice", "test-key-password", salt, spec);
        byte[] kek = KeyDerivation.DeriveKek("alice", "test-key-password", salt, spec, 32);
        var fromKek = MlKemIdentityKey.DeriveKeyPairFromKek("alice", salt, kek);

        Assert.Equal(direct.PublicKey, fromKek.PublicKey);
        Assert.Equal(direct.PrivateSeed, fromKek.PrivateSeed);
        CryptographicOperations.ZeroMemory(kek);
        CryptographicOperations.ZeroMemory(direct.PrivateSeed);
        CryptographicOperations.ZeroMemory(fromKek.PrivateSeed);
    }

    [Fact]
    public void V1MasterKeyMlKemWrapRoundTrips()
    {
        byte[] salt = RandomNumberGenerator.GetBytes(MlKemIdentityKey.IdentitySaltSize);
        var (_, privateSeed) = MlKemIdentityKey.DeriveKeyPair("alice", "pw", salt, KdfSpec.LegacyPbkdf2(1_000));
        var (publicKey, _) = MlKemIdentityKey.DeriveKeyPair("alice", "pw", salt, KdfSpec.LegacyPbkdf2(1_000));
        byte[] masterKey = RandomNumberGenerator.GetBytes(32);
        var wrapped = E2eeCrypto.MlKemWrap(masterKey, publicKey);

        byte[] unwrapped = E2eeCrypto.MlKemUnwrap(
            wrapped.Nonce, wrapped.Ciphertext, wrapped.Tag, wrapped.KemCiphertext, privateSeed);
        Assert.Equal(masterKey, unwrapped);

        CryptographicOperations.ZeroMemory(privateSeed);
        CryptographicOperations.ZeroMemory(masterKey);
        CryptographicOperations.ZeroMemory(unwrapped);
    }

    [Fact]
    public void V2GroupKeyMlKemWrapBindsAad()
    {
        byte[] salt = RandomNumberGenerator.GetBytes(MlKemIdentityKey.IdentitySaltSize);
        var (publicKey, privateSeed) = MlKemIdentityKey.DeriveKeyPair("alice", "pw", salt, KdfSpec.LegacyPbkdf2(1_000));
        byte[] groupKey = E2eeV2.GenerateGroupKey();
        var wrapped = E2eeV2.MlKemWrapGroupKey(groupKey, publicKey, "volume-id", 3, "alice");

        byte[] unwrapped = E2eeV2.MlKemUnwrapGroupKey(
            wrapped.Nonce, wrapped.Ciphertext, wrapped.Tag, wrapped.KemCiphertext,
            privateSeed, "volume-id", 3, "alice");
        Assert.Equal(groupKey, unwrapped);
        Assert.Throws<CryptographicException>(() => E2eeV2.MlKemUnwrapGroupKey(
            wrapped.Nonce, wrapped.Ciphertext, wrapped.Tag, wrapped.KemCiphertext,
            privateSeed, "volume-id", 4, "alice"));

        CryptographicOperations.ZeroMemory(privateSeed);
        CryptographicOperations.ZeroMemory(groupKey);
        CryptographicOperations.ZeroMemory(unwrapped);
    }
}
