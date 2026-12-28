using System.Security.Cryptography;
using CistaNAS.Shared.Crypto;
using CistaNAS.Web.Services;

namespace CistaNAS.Tests;

public class ChunkEncryptorTests
{
    private static byte[] MasterKey() => RandomNumberGenerator.GetBytes(KeyDerivation.MasterKeySize);

    [Fact]
    public void EncryptDecrypt_Roundtrip_SmallData()
    {
        byte[] key = MasterKey();
        byte[] plain = RandomNumberGenerator.GetBytes(123);
        const int sectorSize = 4096;
        const int chunkSize = 4194304;

        byte[] cipher = ChunkEncryptor.EncryptChunk(key, CipherAlgorithm.Aes256Xts, 0, sectorSize, chunkSize, plain);
        byte[] dec = ChunkEncryptor.DecryptChunk(key, CipherAlgorithm.Aes256Xts, 0, sectorSize, chunkSize, cipher, plain.Length);

        Assert.Equal(plain, dec);
    }

    [Fact]
    public void EncryptDecrypt_Roundtrip_LargeData()
    {
        byte[] key = MasterKey();
        const int sectorSize = 512;
        const int chunkSize = 65536;
        byte[] plain = RandomNumberGenerator.GetBytes(chunkSize - 100); // セクタ境界にまたぐサイズ

        byte[] cipher = ChunkEncryptor.EncryptChunk(key, CipherAlgorithm.Aes256Xts, 0, sectorSize, chunkSize, plain);
        byte[] dec = ChunkEncryptor.DecryptChunk(key, CipherAlgorithm.Aes256Xts, 0, sectorSize, chunkSize, cipher, plain.Length);

        Assert.Equal(plain, dec);
    }

    [Fact]
    public void EncryptDecrypt_MultipleChunks_Independent()
    {
        byte[] key = MasterKey();
        byte[] plain = RandomNumberGenerator.GetBytes(500);
        const int sectorSize = 4096;
        const int chunkSize = 4194304;

        byte[] cipher0 = ChunkEncryptor.EncryptChunk(key, CipherAlgorithm.Aes256Xts, 0, sectorSize, chunkSize, plain);
        byte[] cipher1 = ChunkEncryptor.EncryptChunk(key, CipherAlgorithm.Aes256Xts, 1, sectorSize, chunkSize, plain);

        // 異なるチャンクインデックス → 異なる暗号文
        Assert.NotEqual(cipher0, cipher1);

        // それぞれ正しく復号できること
        byte[] dec0 = ChunkEncryptor.DecryptChunk(key, CipherAlgorithm.Aes256Xts, 0, sectorSize, chunkSize, cipher0, plain.Length);
        byte[] dec1 = ChunkEncryptor.DecryptChunk(key, CipherAlgorithm.Aes256Xts, 1, sectorSize, chunkSize, cipher1, plain.Length);
        Assert.Equal(plain, dec0);
        Assert.Equal(plain, dec1);
    }

    [Fact]
    public void Decrypt_WithWrongKey_Fails()
    {
        byte[] key1 = MasterKey();
        byte[] key2 = MasterKey();
        byte[] plain = RandomNumberGenerator.GetBytes(256);
        const int sectorSize = 4096;
        const int chunkSize = 4194304;

        byte[] cipher = ChunkEncryptor.EncryptChunk(key1, CipherAlgorithm.Aes256Xts, 0, sectorSize, chunkSize, plain);
        byte[] dec = ChunkEncryptor.DecryptChunk(key2, CipherAlgorithm.Aes256Xts, 0, sectorSize, chunkSize, cipher, plain.Length);

        Assert.NotEqual(plain, dec);
    }

    [Fact]
    public void Decrypt_TamperedCiphertext_Fails()
    {
        byte[] key = MasterKey();
        byte[] plain = RandomNumberGenerator.GetBytes(500);
        const int sectorSize = 4096;
        const int chunkSize = 4194304;

        byte[] cipher = ChunkEncryptor.EncryptChunk(key, CipherAlgorithm.Aes256Xts, 0, sectorSize, chunkSize, plain);

        // 暗号文の1バイトを改ざん
        cipher[32] ^= 0xFF;

        byte[] dec = ChunkEncryptor.DecryptChunk(key, CipherAlgorithm.Aes256Xts, 0, sectorSize, chunkSize, cipher, plain.Length);
        Assert.NotEqual(plain, dec);
    }

    [Theory]
    [InlineData(0, 0)]
    [InlineData(1, 16)]
    [InlineData(15, 16)]
    [InlineData(16, 16)]
    [InlineData(17, 32)]
    [InlineData(100, 112)]
    [InlineData(4096, 4096)]
    public void PadToBlockSize_Correct(int input, int expected)
    {
        Assert.Equal(expected, ChunkEncryptor.PadToBlockSize(input));
    }

    [Theory]
    [InlineData(0, 4194304, 4096, 0)]
    [InlineData(1, 4194304, 4096, 1024)]
    [InlineData(2, 4194304, 4096, 2048)]
    [InlineData(0, 65536, 512, 0)]
    [InlineData(1, 65536, 512, 128)]
    public void GetFirstSectorIndex_Correct(int chunkIndex, int chunkSize, int sectorSize, long expectedSectors)
    {
        Assert.Equal(expectedSectors, ChunkEncryptor.GetFirstSectorIndex(chunkIndex, chunkSize, sectorSize));
    }

    [Fact]
    public void DifferentChunkIndex_DifferentCiphertext()
    {
        byte[] key = MasterKey();
        byte[] plain = new byte[4096]; // 全ゼロ
        const int sectorSize = 4096;
        const int chunkSize = 4194304;

        byte[] c0 = ChunkEncryptor.EncryptChunk(key, CipherAlgorithm.Aes256Xts, 0, sectorSize, chunkSize, plain);
        byte[] c1 = ChunkEncryptor.EncryptChunk(key, CipherAlgorithm.Aes256Xts, 1, sectorSize, chunkSize, plain);
        byte[] c2 = ChunkEncryptor.EncryptChunk(key, CipherAlgorithm.Aes256Xts, 2, sectorSize, chunkSize, plain);

        Assert.NotEqual(c0, c1);
        Assert.NotEqual(c1, c2);
        Assert.NotEqual(c0, c2);
    }

    // ---- ファイルスコープ鍵（fileSalt）の回帰防止 ----
    // chunkIndex はファイル相対のため、マスターキー直用だと別ファイルの同一位置
    // チャンクで XTS tweak が衝突し C⊕C = P⊕P が漏れる。

    [Fact]
    public void Xts_DifferentFileSalt_SameChunkIndex_DifferentCiphertext()
    {
        byte[] key = MasterKey();
        byte[] plain = new byte[4096]; // 全ゼロ
        const int sectorSize = 4096;
        const int chunkSize = 4194304;
        byte[] saltA = RandomNumberGenerator.GetBytes(16);
        byte[] saltB = RandomNumberGenerator.GetBytes(16);

        // 修正前: 同一 (key, chunkIndex) で別ファイルのチャンク 0 が同一暗号文になる
        byte[] cA = ChunkEncryptor.EncryptChunk(key, CipherAlgorithm.Aes256Xts, 0, sectorSize, chunkSize, plain, saltA);
        byte[] cB = ChunkEncryptor.EncryptChunk(key, CipherAlgorithm.Aes256Xts, 0, sectorSize, chunkSize, plain, saltB);

        Assert.NotEqual(cA, cB);
    }

    [Fact]
    public void Xts_WithFileSalt_Roundtrip()
    {
        byte[] key = MasterKey();
        byte[] plain = RandomNumberGenerator.GetBytes(1000);
        const int sectorSize = 4096;
        const int chunkSize = 4194304;
        byte[] fileSalt = RandomNumberGenerator.GetBytes(16);

        byte[] cipher = ChunkEncryptor.EncryptChunk(key, CipherAlgorithm.Aes256Xts, 3, sectorSize, chunkSize, plain, fileSalt);
        byte[] dec = ChunkEncryptor.DecryptChunk(key, CipherAlgorithm.Aes256Xts, 3, sectorSize, chunkSize, cipher, plain.Length, fileSalt);

        Assert.Equal(plain, dec);
    }

    [Fact]
    public void Xts_WrongFileSalt_DoesNotDecrypt()
    {
        byte[] key = MasterKey();
        byte[] plain = RandomNumberGenerator.GetBytes(1000);
        const int sectorSize = 4096;
        const int chunkSize = 4194304;

        byte[] cipher = ChunkEncryptor.EncryptChunk(key, CipherAlgorithm.Aes256Xts, 0, sectorSize, chunkSize, plain, RandomNumberGenerator.GetBytes(16));
        byte[] dec = ChunkEncryptor.DecryptChunk(key, CipherAlgorithm.Aes256Xts, 0, sectorSize, chunkSize, cipher, plain.Length, RandomNumberGenerator.GetBytes(16));

        Assert.NotEqual(plain, dec);
    }

    [Fact]
    public void Xts_NullSalt_LegacyPath_Roundtrip()
    {
        // 旧カタログ（KeySalt なし）はレガシーパス（マスターキー直接）で透過的に復号できること
        byte[] key = MasterKey();
        byte[] plain = RandomNumberGenerator.GetBytes(1000);
        const int sectorSize = 4096;
        const int chunkSize = 4194304;

        byte[] cipher = ChunkEncryptor.EncryptChunk(key, CipherAlgorithm.Aes256Xts, 0, sectorSize, chunkSize, plain);
        byte[] dec = ChunkEncryptor.DecryptChunk(key, CipherAlgorithm.Aes256Xts, 0, sectorSize, chunkSize, cipher, plain.Length);

        Assert.Equal(plain, dec);
    }

    // ---- ChaCha20 ノンス/カウンタ修正の回帰防止 (C-1) ----

    [Fact]
    public void ChaCha20_DifferentChunkIndex_DifferentCiphertext()
    {
        // 修正前: ノンスがマスター鍵から固定 → 全チャンク同一暗号文
        // 修正後: HKDF で sectorIndex からノンス派生 → 各チャンクで異なる暗号文
        // sectorSize=4096 のため、最低 1 セクタ (4096B) 以上の平文が必要。
        byte[] key = MasterKey();
        byte[] plain = RandomNumberGenerator.GetBytes(4096 * 2); // 2 セクタ分
        const int sectorSize = 4096;
        const int chunkSize = 4194304;

        byte[] c0 = ChunkEncryptor.EncryptChunk(key, CipherAlgorithm.ChaCha20, 0, sectorSize, chunkSize, plain);
        byte[] c1 = ChunkEncryptor.EncryptChunk(key, CipherAlgorithm.ChaCha20, 1, sectorSize, chunkSize, plain);

        Assert.NotEqual(c0, c1);
    }

    [Fact]
    public void ChaCha20_NonceIsUniquePerSector()
    {
        // 同じ平文・同じ鍵で sectorIndex のみ異なる → 暗号文が異なる（ECB 化していないこと）
        // sectorSize=4096 のため、最低 1 セクタ分の 4096 バイトの平文が必要。
        byte[] key = MasterKey();
        byte[] plain = RandomNumberGenerator.GetBytes(4096); // 1 セクタ
        const int sectorSize = 4096;
        const int chunkSize = 4194304;

        byte[] c0 = ChunkEncryptor.EncryptChunk(key, CipherAlgorithm.ChaCha20, 0, sectorSize, chunkSize, plain);
        byte[] c1 = ChunkEncryptor.EncryptChunk(key, CipherAlgorithm.ChaCha20, 0, sectorSize, chunkSize, plain);

        // 同じチャンクを書き直してもランダム nonce により暗号文は再利用されない。
        Assert.NotEqual(c0, c1);

        // sectorIndex を変えると暗号文も変わる
        byte[] c2 = ChunkEncryptor.EncryptChunk(key, CipherAlgorithm.ChaCha20, 1, sectorSize, chunkSize, plain);
        Assert.NotEqual(c0, c2);
    }

    [Fact]
    public void ChaCha20_DecryptRecoversPlaintext()
    {
        // 暗号化したものを復号して元に戻ることを確認
        byte[] key = MasterKey();
        byte[] plain = RandomNumberGenerator.GetBytes(64);
        const int sectorSize = 4096;
        const int chunkSize = 4194304;

        byte[] cipher = ChunkEncryptor.EncryptChunk(key, CipherAlgorithm.ChaCha20, 0, sectorSize, chunkSize, plain);
        byte[] dec = ChunkEncryptor.DecryptChunk(key, CipherAlgorithm.ChaCha20, 0, sectorSize, chunkSize, cipher, plain.Length);

        Assert.Equal(plain, dec);
        Assert.NotEqual(plain, cipher);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(64)]
    [InlineData(4095)]
    [InlineData(4097)]
    public void ChaCha20_PartialSector_IsEncryptedAndAuthenticated(int length)
    {
        byte[] key = MasterKey();
        byte[] plain = RandomNumberGenerator.GetBytes(length);

        byte[] cipher = ChunkEncryptor.EncryptChunk(
            key, CipherAlgorithm.ChaCha20, 0, 4096, 4194304, plain);
        byte[] dec = ChunkEncryptor.DecryptChunk(
            key, CipherAlgorithm.ChaCha20, 0, 4096, 4194304, cipher, plain.Length);

        Assert.Equal(plain, dec);
        // A stream cipher's first ciphertext byte can legitimately equal the
        // plaintext byte (probability 1/256). Verify the exact wire ciphertext
        // and authentication tag with an independent RFC 8439 implementation.
        int paddedLength = (length + 15) / 16 * 16;
        Assert.Equal(20 + paddedLength + 16, cipher.Length);
        Assert.Equal("CSTCH20\x02"u8.ToArray(), cipher.AsSpan(0, 8).ToArray());
        byte[] padded = new byte[paddedLength];
        plain.CopyTo(padded, 0);
        byte[] derived = new byte[32];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, key, derived, ReadOnlySpan<byte>.Empty,
            "cista-chacha20-chunk-key/v2"u8);
        try
        {
            var reference = new Org.BouncyCastle.Crypto.Modes.ChaCha20Poly1305();
            reference.Init(true, new Org.BouncyCastle.Crypto.Parameters.AeadParameters(
                new Org.BouncyCastle.Crypto.Parameters.KeyParameter(derived), 128,
                cipher.AsSpan(8, 12).ToArray()));
            byte[] expected = new byte[reference.GetOutputSize(paddedLength)];
            int written = reference.ProcessBytes(padded, 0, padded.Length, expected, 0);
            written += reference.DoFinal(expected, written);
            Assert.Equal(paddedLength + 16, written);
            Assert.Equal(expected, cipher.AsSpan(20).ToArray());
        }
        finally
        {
            CryptographicOperations.ZeroMemory(derived);
            CryptographicOperations.ZeroMemory(padded);
        }
        // Even the shortest partial sector must authenticate nonce, body and tag.
        foreach (int offset in new[] { 8, 20, cipher.Length - 1 })
        {
            byte[] tampered = cipher.ToArray();
            tampered[offset] ^= 0x80;
            Assert.Throws<CryptographicException>(() => ChunkEncryptor.DecryptChunk(
                key, CipherAlgorithm.ChaCha20, 0, 4096, 4194304, tampered, length));
        }
    }

    [Fact]
    public void ChaCha20_Rewrite_UsesFreshNonce()
    {
        byte[] key = MasterKey();
        byte[] plain = RandomNumberGenerator.GetBytes(4096);

        byte[] first = ChunkEncryptor.EncryptChunk(key, CipherAlgorithm.ChaCha20, 0, 4096, 4194304, plain);
        byte[] second = ChunkEncryptor.EncryptChunk(key, CipherAlgorithm.ChaCha20, 0, 4096, 4194304, plain);

        Assert.NotEqual(first, second);
    }

    [Fact]
    public void ChaCha20_TamperedCiphertext_IsRejected()
    {
        byte[] key = MasterKey();
        byte[] plain = RandomNumberGenerator.GetBytes(123);
        byte[] cipher = ChunkEncryptor.EncryptChunk(key, CipherAlgorithm.ChaCha20, 0, 4096, 4194304, plain);
        cipher[25] ^= 0x80;

        Assert.Throws<CryptographicException>(() => ChunkEncryptor.DecryptChunk(
            key, CipherAlgorithm.ChaCha20, 0, 4096, 4194304, cipher, plain.Length));
    }
}
