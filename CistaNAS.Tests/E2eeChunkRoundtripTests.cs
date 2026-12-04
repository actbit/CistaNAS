using System.Security.Cryptography;
using CistaNAS.Shared.Crypto;

namespace CistaNAS.Tests;

/// <summary>
/// E2EE チャンク暗号化の fileSalt 一貫性テスト。
/// Critical-1（Dokan ReadFile の chunk>0 復号不能）の修正を検証:
/// fileSalt 引数版 DecryptChunk は chunk>0 でも共通 fileSalt で復元できること、
/// チャンク内に nonce を保存するため、out 版でも chunk>0 を復号できることを検証する。
/// </summary>
public class E2eeChunkRoundtripTests
{
    /// <summary>fileSalt 引数版で chunk>0 を含む全チャンクが正しく復号できること（修正後の経路）。</summary>
    [Fact]
    public void EncryptDecrypt_MultipleChunks_WithFileSalt_Roundtrip()
    {
        byte[] masterKey = RandomNumberGenerator.GetBytes(32);
        byte[] fileSalt = E2eeCrypto.GenerateFileSalt();
        byte[] fileKey = E2eeCrypto.DeriveFileKey(masterKey, fileSalt);

        byte[][] plains =
        [
            RandomNumberGenerator.GetBytes(100),
            RandomNumberGenerator.GetBytes(200),
            RandomNumberGenerator.GetBytes(50),
        ];

        for (int i = 0; i < plains.Length; i++)
        {
            byte[] enc = E2eeCrypto.EncryptChunk(plains[i], fileKey, i, fileSalt, isFirstChunk: i == 0);
            byte[] dec = E2eeCrypto.DecryptChunk(enc, fileKey, i, fileSalt);
            Assert.Equal(plains[i], dec);
        }
    }

    /// <summary>チャンク内保存 nonce により、salt を持たない out 版でも復号できる。</summary>
    [Fact]
    public void DecryptChunk_OutOverload_ChunkGreaterThanZero_Roundtrip()
    {
        byte[] masterKey = RandomNumberGenerator.GetBytes(32);
        byte[] fileSalt = E2eeCrypto.GenerateFileSalt();
        byte[] fileKey = E2eeCrypto.DeriveFileKey(masterKey, fileSalt);

        byte[] plain1 = RandomNumberGenerator.GetBytes(200);
        byte[] enc1 = E2eeCrypto.EncryptChunk(plain1, fileKey, 1, fileSalt, isFirstChunk: false);

        byte[] dec = E2eeCrypto.DecryptChunk(enc1, fileKey, 1, out _);
        Assert.Equal(plain1, dec);
    }
}
