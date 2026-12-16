using System.Security.Cryptography;
using CistaNAS.FileSystem;
using CistaNAS.Shared.Crypto;

namespace CistaNAS.Tests;

public sealed class E2eeFileSystemLayerTests
{
    [Fact]
    public void V2KeyRing_FallsBackFromLegacyMasterToGroupKeyForCatalogNames()
    {
        byte[] master = RandomNumberGenerator.GetBytes(E2eeCrypto.MasterKeySize);
        byte[] group = RandomNumberGenerator.GetBytes(E2eeV2.GroupKeySize);
        using var ring = new E2eeKeyRing(master, "volume-id", new Dictionary<int, byte[]> { [1] = group });

        string encrypted = ring.EncryptName("folder");

        Assert.True(ring.TryDecryptName(encrypted, preferredEpoch: 0, out string? name));
        Assert.Equal("folder", name);
    }

    [Fact]
    public void ChunkLength_IsCanonicalForEmptyAndPartialFiles()
    {
        Assert.Equal(1, E2eeCrypto.ComputeChunkCount(0, 4096));
        Assert.Equal(E2eeCrypto.SaltSize + E2eeCrypto.ChunkOverhead,
            E2eeCrypto.ComputeEncryptedLength(0, 4096));
        Assert.Equal(123, E2eeCrypto.ComputePlainSize(
            E2eeCrypto.ComputeEncryptedLength(123, 4096), E2eeCrypto.ComputeChunkCount(123, 4096)));
    }
}
