using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace CistaNAS.Shared.Crypto;

/// <summary>
/// E2EE チャンク暗号化。AES-256-GCM および ChaCha20-Poly1305 をサポート。
/// </summary>
public static class E2eeCrypto
{
    public static string ChunkAlgorithm(bool useChaCha20)
        => useChaCha20 ? "chacha20-poly1305" : "aes-256-gcm";

    /// <summary>AES-GCM ノンスサイズ（バイト）。</summary>
    public const int GcmNonceSize = 12;

    /// <summary>認証タグサイズ（バイト）。</summary>
    public const int GcmTagSize = 16;

    /// <summary>チャンクごとに保存する nonce のサイズ（バイト）。</summary>
    public const int ChunkNonceSize = GcmNonceSize;

    /// <summary>チャンクごとの暗号化オーバーヘッド（nonce + 認証タグ）。</summary>
    public const int ChunkOverhead = ChunkNonceSize + GcmTagSize;

    /// <summary>ファイル Salt サイズ（バイト）。</summary>
    public const int SaltSize = 16;

    /// <summary>マスターキーサイズ（バイト）。</summary>
    public const int MasterKeySize = 32;

    // ---- 鍵導出 ----

    /// <summary>レガシー PBKDF2-SHA256 による KEK 導出（既存 E2EE データの検証専用）。</summary>
    public static byte[] DeriveKek(string username, string password, byte[] salt, int iterations)
        => KeyDerivation.DeriveKek(username, password, salt, KdfSpec.LegacyPbkdf2(iterations));

    /// <summary>
    /// KDF スペックに応じた KEK 導出（Argon2id / レガシー PBKDF2）。
    /// ソルト規約は e2ee.js deriveKek と共通（SHA256(username) || salt）。
    /// </summary>
    public static byte[] DeriveKek(string username, string password, byte[] salt, KdfSpec kdf)
        => KeyDerivation.DeriveKek(username, password, salt, kdf);

    public static byte[] GenerateMasterKey() => RandomNumberGenerator.GetBytes(MasterKeySize);

    public static byte[] GenerateFileSalt() => RandomNumberGenerator.GetBytes(SaltSize);

    /// <summary>最大平文サイズ（1PB）。整数オーバーフロー防止。</summary>
    public const long MaxPlainSize = 1L << 50;

    /// <summary>
    /// E2EE 暗号化後のサイズを計算する canonical な pure 関数。
    /// 構造: [salt(16)] + [チャンクごと nonce(12) + 平文 + tag(16)]。
    /// 空ファイルでも salt + nonce + tag のみで構成される。
    /// 全クライアント（Web / Wasm / Mobile / Dokan）の CreateFile / FinalizeFile は
    /// この関数に統一すること（計算式の分岐はプロトコル不整合の原因になる）。
    /// </summary>
    public static long ComputeEncryptedLength(long plainSize, int chunkSize)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(plainSize);
        if (plainSize > MaxPlainSize)
            throw new ArgumentOutOfRangeException(nameof(plainSize), plainSize, "ファイルサイズは1PB以下である必要があります。");
        long chunks = ComputeChunkCount(plainSize, chunkSize);
        return SaltSize + plainSize + chunks * ChunkOverhead;
    }

    /// <summary>
    /// E2EE チャンク数を計算する canonical な pure 関数。
    /// 空ファイルでも 1（タグのみのチャンクが 1 つ生成されるため）。
    /// 全クライアント（Web / Wasm / Mobile / Dokan）の CreateFile / FinalizeFile は
    /// <see cref="ComputeEncryptedLength"/> と本関数のペアで計算すること。
    /// サーバーは両者の整合を検証するため、片方だけの手書き式はプロトコル不整合になる。
    /// </summary>
    public static int ComputeChunkCount(long plainSize, int chunkSize)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(plainSize);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(chunkSize, 0, nameof(chunkSize));
        return plainSize == 0 ? 1 : checked((int)((plainSize + chunkSize - 1) / chunkSize));
    }

    /// <summary>
    /// 暗号化後の長さとチャンク数から平文長を求める canonical な逆関数。
    /// 不正な負値は fail-closed のため 0 に丸める。
    /// </summary>
    public static long ComputePlainSize(long encryptedLength, int chunkCount)
    {
        if (encryptedLength < 0 || chunkCount < 0) return 0;
        long plain = encryptedLength - SaltSize - (long)chunkCount * ChunkOverhead;
        return Math.Max(0, plain);
    }

    // ---- マスターキー Wrap/Unwrap ----

    /// <summary>マスターキーをラップする。</summary>
    public static (byte[] Nonce, byte[] Ciphertext, byte[] Tag) WrapMasterKey(byte[] masterKey, byte[] kek, string algorithm = "aes-256-gcm")
    {
        byte[] nonce = RandomNumberGenerator.GetBytes(GcmNonceSize);

        switch (algorithm.ToLowerInvariant())
        {
            case "aes-256-gcm":
                return WrapMasterKeyAesGcm(masterKey, kek, nonce);

            case "chacha20-poly1305":
                return WrapMasterKeyChaCha20(masterKey, kek, nonce);

            default:
                throw new ArgumentException($"サポートされていないラップアルゴリズム: {algorithm}");
        }
    }

    /// <summary>AES-256-GCM でマスターキーをラップ。</summary>
    private static (byte[] Nonce, byte[] Ciphertext, byte[] Tag) WrapMasterKeyAesGcm(byte[] masterKey, byte[] kek, byte[] nonce)
    {
        byte[] ct = new byte[masterKey.Length];
        byte[] tag = new byte[GcmTagSize];
        using var gcm = new AesGcm(kek, GcmTagSize);
        gcm.Encrypt(nonce, masterKey, ct, tag);
        return (nonce, ct, tag);
    }

    /// <summary>ChaCha20-Poly1305 でマスターキーをラップ。</summary>
    private static (byte[] Nonce, byte[] Ciphertext, byte[] Tag) WrapMasterKeyChaCha20(byte[] masterKey, byte[] kek, byte[] nonce)
    {
        return ChaCha20Poly1305.Encrypt(masterKey, kek, nonce);
    }

    /// <summary>マスターキーをアンラップする。</summary>
    public static byte[] UnwrapMasterKey(byte[] nonce, byte[] ct, byte[] tag, byte[] kek, string algorithm = "aes-256-gcm")
    {
        switch (algorithm.ToLowerInvariant())
        {
            case "aes-256-gcm":
                return UnwrapMasterKeyAesGcm(nonce, ct, tag, kek);

            case "chacha20-poly1305":
                return UnwrapMasterKeyChaCha20(nonce, ct, tag, kek);

            default:
                throw new ArgumentException($"サポートされていないラップアルゴリズム: {algorithm}");
        }
    }

    /// <summary>AES-256-GCM でマスターキーをアンラップ。</summary>
    private static byte[] UnwrapMasterKeyAesGcm(byte[] nonce, byte[] ct, byte[] tag, byte[] kek)
    {
        byte[] master = new byte[ct.Length];
        using var gcm = new AesGcm(kek, GcmTagSize);
        gcm.Decrypt(nonce, ct, tag, master);
        return master;
    }

    /// <summary>ChaCha20-Poly1305 でマスターキーをアンラップ。</summary>
    private static byte[] UnwrapMasterKeyChaCha20(byte[] nonce, byte[] ct, byte[] tag, byte[] kek)
    {
        return ChaCha20Poly1305.Decrypt(ct, tag, nonce, kek);
    }

    // ---- ファイル鍵導出 ----

    public static byte[] DeriveFileKey(byte[] masterKey, byte[] fileSalt)
    {
        return HkdfSha256(masterKey, fileSalt, Encoding.UTF8.GetBytes("cista-file-key"), 32);
    }

    // ---- チャンク暗号化 ----

    /// <summary>チャンクを暗号化する。</summary>
    public static byte[] EncryptChunk(byte[] plaintext, byte[] fileKey, int chunkIndex, byte[] fileSalt, bool isFirstChunk, int revision = 0, string algorithm = "aes-256-gcm")
    {
        switch (algorithm.ToLowerInvariant())
        {
            case "aes-256-gcm":
                return EncryptChunkAesGcm(plaintext, fileKey, chunkIndex, fileSalt, isFirstChunk, revision);

            case "chacha20-poly1305":
                return EncryptChunkChaCha20(plaintext, fileKey, chunkIndex, fileSalt, isFirstChunk, revision);

            default:
                throw new ArgumentException($"サポートされていないチャンク暗号化アルゴリズム: {algorithm}");
        }
    }

    /// <summary>AES-256-GCM でチャンクを暗号化。</summary>
    private static byte[] EncryptChunkAesGcm(byte[] plaintext, byte[] fileKey, int chunkIndex, byte[] fileSalt, bool isFirstChunk, int revision)
    {
        byte[] nonce = RandomNumberGenerator.GetBytes(ChunkNonceSize);
        byte[] aad = BuildChunkAad(chunkIndex, revision);
        byte[] ct = new byte[plaintext.Length];
        byte[] tag = new byte[GcmTagSize];
        using var gcm = new AesGcm(fileKey, GcmTagSize);
        gcm.Encrypt(nonce, plaintext, ct, tag, aad);

        // フォーマット: [fileSalt (first chunk)] || [nonce] || [ciphertext] || [tag]
        int totalLen = (isFirstChunk ? SaltSize : 0) + nonce.Length + ct.Length + tag.Length;
        byte[] result = new byte[totalLen];
        int offset = 0;
        if (isFirstChunk)
        {
            Buffer.BlockCopy(fileSalt, 0, result, 0, SaltSize);
            offset = SaltSize;
        }
        Buffer.BlockCopy(nonce, 0, result, offset, nonce.Length);
        offset += nonce.Length;
        Buffer.BlockCopy(ct, 0, result, offset, ct.Length);
        Buffer.BlockCopy(tag, 0, result, offset + ct.Length, tag.Length);
        CryptographicOperations.ZeroMemory(nonce);
        return result;
    }

    /// <summary>ChaCha20-Poly1305 でチャンクを暗号化 (RFC 8439 AEAD、BCL 実装を優先使用)。</summary>
    private static byte[] EncryptChunkChaCha20(byte[] plaintext, byte[] fileKey, int chunkIndex, byte[] fileSalt, bool isFirstChunk, int revision)
    {
        byte[] nonce = RandomNumberGenerator.GetBytes(ChunkNonceSize);
        byte[] aad = BuildChunkAad(chunkIndex, revision);

        var (_, ciphertext, tag) = ChaCha20Poly1305.Encrypt(plaintext, fileKey, nonce, aad);

        // フォーマット: [fileSalt (first chunk)] || [nonce] || [ciphertext] || [tag]
        int totalLen = (isFirstChunk ? SaltSize : 0) + nonce.Length + ciphertext.Length + tag.Length;
        byte[] result = new byte[totalLen];
        int offset = 0;
        if (isFirstChunk)
        {
            Buffer.BlockCopy(fileSalt, 0, result, 0, SaltSize);
            offset = SaltSize;
        }
        Buffer.BlockCopy(nonce, 0, result, offset, nonce.Length);
        offset += nonce.Length;
        Buffer.BlockCopy(ciphertext, 0, result, offset, ciphertext.Length);
        Buffer.BlockCopy(tag, 0, result, offset + ciphertext.Length, tag.Length);
        CryptographicOperations.ZeroMemory(nonce);
        return result;
    }

    /// <summary>チャンクを復号する（fileSaltを指定）。</summary>
    public static byte[] DecryptChunk(byte[] encData, byte[] fileKey, int chunkIndex, byte[] fileSalt, int revision = 0, string algorithm = "aes-256-gcm")
    {
        int offset = chunkIndex == 0 && fileSalt.Length > 0 ? SaltSize : 0;

        switch (algorithm.ToLowerInvariant())
        {
            case "aes-256-gcm":
                return DecryptChunkAesGcm(encData, fileKey, chunkIndex, fileSalt, offset, revision);

            case "chacha20-poly1305":
                return DecryptChunkChaCha20(encData, fileKey, chunkIndex, offset, revision);

            default:
                throw new ArgumentException($"サポートされていないチャンク暗号化アルゴリズム: {algorithm}");
        }
    }

    /// <summary>チャンクを復号する。</summary>
    public static byte[] DecryptChunk(byte[] encData, byte[] fileKey, int chunkIndex, out byte[] fileSalt, int revision = 0, string algorithm = "aes-256-gcm")
    {
        fileSalt = [];
        int offset = 0;

        if (chunkIndex == 0 && encData.Length >= SaltSize + ChunkOverhead)
        {
            fileSalt = new byte[SaltSize];
            Buffer.BlockCopy(encData, 0, fileSalt, 0, SaltSize);
            offset = SaltSize;
        }

        switch (algorithm.ToLowerInvariant())
        {
            case "aes-256-gcm":
                return DecryptChunkAesGcm(encData, fileKey, chunkIndex, fileSalt, offset, revision);

            case "chacha20-poly1305":
                return DecryptChunkChaCha20(encData, fileKey, chunkIndex, offset, revision);

            default:
                throw new ArgumentException($"サポートされていないチャンク暗号化アルゴリズム: {algorithm}");
        }
    }

    /// <summary>AES-256-GCM でチャンクを復号。</summary>
    private static byte[] DecryptChunkAesGcm(byte[] encData, byte[] fileKey, int chunkIndex, byte[] fileSalt, int offset, int revision)
    {
        if (encData.Length < offset + ChunkOverhead)
            throw new CryptographicException("暗号化データが短すぎます。");
        byte[] nonce = new byte[ChunkNonceSize];
        Buffer.BlockCopy(encData, offset, nonce, 0, ChunkNonceSize);
        offset += ChunkNonceSize;
        int ctLen = encData.Length - offset - GcmTagSize;
        byte[] ct = new byte[ctLen];
        byte[] tag = new byte[GcmTagSize];
        Buffer.BlockCopy(encData, offset, ct, 0, ctLen);
        Buffer.BlockCopy(encData, offset + ctLen, tag, 0, GcmTagSize);

        byte[] aad = BuildChunkAad(chunkIndex, revision);
        byte[] plain = new byte[ctLen];
        try
        {
            using var gcm = new AesGcm(fileKey, GcmTagSize);
            gcm.Decrypt(nonce, ct, tag, plain, aad);
            return plain;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(plain);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(nonce);
            CryptographicOperations.ZeroMemory(ct);
            CryptographicOperations.ZeroMemory(tag);
            CryptographicOperations.ZeroMemory(aad);
        }
    }

    // V8's pinned reader shares the byte framing, never the legacy tag fallback.
    internal static byte[] DecryptStrictPinnedChunk(byte[] encData, byte[] fileKey, int chunkIndex, int revision)
        => DecryptChunkChaCha20(encData, fileKey, chunkIndex, chunkIndex == 0 ? SaltSize : 0, revision, strict: true);

    /// <summary>ChaCha20-Poly1305 でチャンクを復号 (RFC 8439 AEAD、BCL 実装を優先使用)。</summary>
    private static byte[] DecryptChunkChaCha20(byte[] encData, byte[] fileKey, int chunkIndex,
        int offset, int revision, bool strict = false)
    {
        if (encData.Length < offset + ChunkOverhead)
            throw new CryptographicException("暗号化データが短すぎます。");
        byte[] nonce = new byte[ChunkNonceSize];
        Buffer.BlockCopy(encData, offset, nonce, 0, ChunkNonceSize);
        offset += ChunkNonceSize;
        int ctLen = encData.Length - offset - GcmTagSize;
        byte[] ct = new byte[ctLen];
        byte[] tag = new byte[GcmTagSize];
        Buffer.BlockCopy(encData, offset, ct, 0, ctLen);
        Buffer.BlockCopy(encData, offset + ctLen, tag, 0, GcmTagSize);

        byte[] aad = BuildChunkAad(chunkIndex, revision);

        // タグ検証 + 復号を AEAD として一括実行
        try
        {
            return strict ? ChaCha20Poly1305.DecryptStrict(ct, tag, nonce, fileKey, aad)
                : ChaCha20Poly1305.Decrypt(ct, tag, nonce, fileKey, aad);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(nonce);
            CryptographicOperations.ZeroMemory(ct);
            CryptographicOperations.ZeroMemory(tag);
            CryptographicOperations.ZeroMemory(aad);
        }
    }

    // ---- ファイル名暗号化 ----

    public static string EncryptFilename(string plainName, byte[] masterKey, string algorithm = "aes-256-gcm")
    {
        byte[] nonce = RandomNumberGenerator.GetBytes(GcmNonceSize);
        byte[] plainBytes = Encoding.UTF8.GetBytes(plainName);

        byte[] ct, tag;

        switch (algorithm.ToLowerInvariant())
        {
            case "aes-256-gcm":
                ct = new byte[plainBytes.Length];
                tag = new byte[GcmTagSize];
                using (var gcm = new AesGcm(masterKey, GcmTagSize))
                {
                    gcm.Encrypt(nonce, plainBytes, ct, tag);
                }
                break;

            case "chacha20-poly1305":
                var (n, c, t) = ChaCha20Poly1305.Encrypt(plainBytes, masterKey, nonce);
                ct = c;
                tag = t;
                break;

            default:
                throw new ArgumentException($"サポートされていないファイル名暗号化アルゴリズム: {algorithm}");
        }

        byte[] result = new byte[GcmNonceSize + ct.Length + tag.Length];
        Buffer.BlockCopy(nonce, 0, result, 0, GcmNonceSize);
        Buffer.BlockCopy(ct, 0, result, GcmNonceSize, ct.Length);
        Buffer.BlockCopy(tag, 0, result, GcmNonceSize + ct.Length, tag.Length);
        return Convert.ToBase64String(result);
    }

    public static string DecryptFilename(string encBase64, byte[] masterKey, string algorithm = "aes-256-gcm")
    {
        byte[] raw = Convert.FromBase64String(encBase64);
        byte[] nonce = raw[..GcmNonceSize];
        byte[] ct = raw[GcmNonceSize..^GcmTagSize];
        byte[] tag = raw[^GcmTagSize..];

        byte[] plain;

        switch (algorithm.ToLowerInvariant())
        {
            case "aes-256-gcm":
                plain = new byte[ct.Length];
                using (var gcm = new AesGcm(masterKey, GcmTagSize))
                {
                    gcm.Decrypt(nonce, ct, tag, plain);
                }
                break;

            case "chacha20-poly1305":
                plain = ChaCha20Poly1305.Decrypt(ct, tag, nonce, masterKey);
                break;

            default:
                throw new ArgumentException($"サポートされていないファイル名暗号化アルゴリズム: {algorithm}");
        }

        return Encoding.UTF8.GetString(plain);
    }

    // ---- ECDH 鍵交換 (P-256) ----

    /// <summary>ECIES の HKDF info 文字列。WASM/Web の e2ee.js と統一。</summary>
    private const string EciesInfo = "CistaNAS-ECIES";

    /// <summary>ECDH P-256 鍵ペアを生成し、(publicKey, privateKey) を返す。
    /// 公開鍵は raw 非圧縮点（0x04 || X[32] || Y[32], 65 バイト）。ブラウザ exportKey("raw") と一致。
    /// 秘密鍵は SEC1（ExportECPrivateKey）。ローカル完結でサーバーへは送らない。</summary>
    public static (byte[] PublicKey, byte[] PrivateKey) GenerateEcdhKeyPair()
    {
        using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var pubKey = ExportRawPublicKey(ecdh.ExportParameters(false).Q);
        var privKey = ecdh.ExportECPrivateKey();
        return (pubKey, privKey);
    }

    /// <summary>ECIES ラップ: 相手の公開鍵でマスターキーを共有鍵暗号化する。
    /// WASM/Web の e2ee.js ecdhWrap とプロトコル互換
    /// （raw 公開鍵 + HKDF-SHA256(salt=空, info="CistaNAS-ECIES") + AES-256-GCM）。</summary>
    public static (byte[] EphemeralPublicKey, byte[] Nonce, byte[] Ciphertext, byte[] Tag) EcdhWrap(
        byte[] masterKey, byte[] recipientPublicKeyRaw)
    {
        // 一時鍵ペア生成
        using var ephemeral = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);

        // 相手の公開鍵を raw からインポート
        using var recipient = ImportPublicKeyFromRaw(recipientPublicKeyRaw);

        // 生の ECDH 共有秘密 Z（ブラウザ crypto.subtle.deriveBits("ECDH", 256) とバイト完全一致）
        byte[] sharedSecret = ephemeral.DeriveRawSecretAgreement(recipient.PublicKey);

        // HKDF-SHA256 でラップ鍵を導出（salt=空）
        byte[] wrappingKey = HkdfSha256(sharedSecret, Array.Empty<byte>(),
            Encoding.UTF8.GetBytes(EciesInfo), 32);
        CryptographicOperations.ZeroMemory(sharedSecret);

        // AES-256-GCM でマスターキーを暗号化
        var (nonce, ct, tag) = WrapMasterKey(masterKey, wrappingKey, "aes-256-gcm");
        CryptographicOperations.ZeroMemory(wrappingKey);

        // 一時公開鍵を raw でエクスポート
        byte[] ephemeralPubKey = ExportRawPublicKey(ephemeral.ExportParameters(false).Q);
        return (ephemeralPubKey, nonce, ct, tag);
    }

    /// <summary>ML-KEM-768 + HKDF-SHA256 + AES-256-GCM で v1 master key をラップする。</summary>
    public static (byte[] KemCiphertext, byte[] Nonce, byte[] Ciphertext, byte[] Tag) MlKemWrap(
        byte[] masterKey, byte[] recipientPublicKey)
    {
        if (recipientPublicKey.Length == V7IdentityKey.PublicKeySize)
            return V7IdentityKey.Wrap(masterKey, recipientPublicKey);
        var (kemCiphertext, sharedSecret) = MlKemIdentityKey.Encapsulate(recipientPublicKey);
        byte[] wrappingKey = HkdfSha256(sharedSecret, Array.Empty<byte>(),
            Encoding.UTF8.GetBytes("CistaNAS-ML-KEM-768-V1"), 32);
        CryptographicOperations.ZeroMemory(sharedSecret);
        try
        {
            byte[] nonce = RandomNumberGenerator.GetBytes(GcmNonceSize);
            byte[] ct = new byte[masterKey.Length];
            byte[] tag = new byte[GcmTagSize];
            using (var gcm = new AesGcm(wrappingKey, GcmTagSize))
                gcm.Encrypt(nonce, masterKey, ct, tag);
            return (kemCiphertext, nonce, ct, tag);
        }
        finally { CryptographicOperations.ZeroMemory(wrappingKey); }
    }

    /// <summary>ML-KEM-768 で v1 master key をアンラップする。</summary>
    public static byte[] MlKemUnwrap(byte[] nonce, byte[] ct, byte[] tag,
        byte[] kemCiphertext, byte[] privateSeed)
    {
        if (privateSeed.Length == 32)
            return V7IdentityKey.Unwrap(nonce, ct, tag, kemCiphertext, privateSeed);
        byte[] sharedSecret = MlKemIdentityKey.Decapsulate(kemCiphertext, privateSeed);
        byte[] wrappingKey = HkdfSha256(sharedSecret, Array.Empty<byte>(),
            Encoding.UTF8.GetBytes("CistaNAS-ML-KEM-768-V1"), 32);
        CryptographicOperations.ZeroMemory(sharedSecret);
        try
        {
            byte[] masterKey = new byte[ct.Length];
            try
            {
                using var gcm = new AesGcm(wrappingKey, GcmTagSize);
                gcm.Decrypt(nonce, ct, tag, masterKey);
                return masterKey;
            }
            catch (AuthenticationTagMismatchException)
            {
                throw new CryptographicException("ML-KEM ラップキーのアンラップに失敗しました。");
            }
        }
        finally { CryptographicOperations.ZeroMemory(wrappingKey); }
    }

    /// <summary>ECIES アンラップ: 自分の秘密鍵でマスターキーを復号する。
    /// WASM/Web の e2ee.js ecdhUnwrap とプロトコル互換。</summary>
    public static byte[] EcdhUnwrap(byte[] nonce, byte[] ct, byte[] tag,
        byte[] ephemeralPublicKeyRaw, byte[] myPrivateKeySec1)
    {
        // 自分の秘密鍵を SEC1 からインポート
        using var mine = ECDiffieHellman.Create();
        mine.ImportECPrivateKey(myPrivateKeySec1, out _);

        // 相手の一時公開鍵を raw からインポート
        using var ephemeral = ImportPublicKeyFromRaw(ephemeralPublicKeyRaw);

        // 生の ECDH 共有秘密 Z
        byte[] sharedSecret = mine.DeriveRawSecretAgreement(ephemeral.PublicKey);

        // HKDF-SHA256 でラップ鍵を導出
        byte[] wrappingKey = HkdfSha256(sharedSecret, Array.Empty<byte>(),
            Encoding.UTF8.GetBytes(EciesInfo), 32);
        CryptographicOperations.ZeroMemory(sharedSecret);

        try
        {
            return UnwrapMasterKey(nonce, ct, tag, wrappingKey, "aes-256-gcm");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(wrappingKey);
        }
    }

    /// <summary>raw 非圧縮点公開鍵（0x04 || X[32] || Y[32], 65 バイト）を ECPoint から構築。</summary>
    internal static byte[] ExportRawPublicKey(ECPoint q)
    {
        byte[] raw = new byte[65];
        raw[0] = 0x04;
        Buffer.BlockCopy(PadField(q.X), 0, raw, 1, 32);
        Buffer.BlockCopy(PadField(q.Y), 0, raw, 33, 32);
        return raw;
    }

    /// <summary>raw 非圧縮点公開鍵（65 バイト）から ECDiffieHellman を構築。</summary>
    internal static ECDiffieHellman ImportPublicKeyFromRaw(byte[] raw)
    {
        if (raw is null || raw.Length != 65 || raw[0] != 0x04)
            throw new ArgumentException("公開鍵は raw 非圧縮点 65 バイト（0x04 || X || Y）である必要があります。", nameof(raw));

        var ecp = new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint { X = raw[1..33], Y = raw[33..65] }
        };
        return ECDiffieHellman.Create(ecp);
    }

    /// <summary>P-256 フィールド要素を 32 バイトに左ゼロパディング（leading zero の strip 対策）。</summary>
    internal static byte[] PadField(byte[]? value)
    {
        if (value is null) return new byte[32];
        if (value.Length == 32) return value;
        if (value.Length > 32) throw new ArgumentException("フィールド要素が 32 バイトを超えています。");
        byte[] padded = new byte[32];
        Buffer.BlockCopy(value, 0, padded, 32 - value.Length, value.Length);
        return padded;
    }

    // ---- 内部ヘルパー ----

    /// <summary>
    private static byte[] BuildChunkAad(int chunkIndex, int revision)
    {
        byte[] aad = new byte[8];
        BinaryPrimitives.WriteInt32LittleEndian(aad, chunkIndex);
        BinaryPrimitives.WriteInt32LittleEndian(aad.AsSpan(4), revision);
        return aad;
    }

    internal static byte[] HkdfSha256(byte[] ikm, byte[] salt, byte[] info, int outputLength)
    {
        const int HashLength = 32; // SHA-256
        if (outputLength > 255 * HashLength)
            throw new ArgumentOutOfRangeException(nameof(outputLength),
                $"HKDF 出力長は {255 * HashLength} バイト以下である必要があります。");

        // HKDF-Extract
        byte[] prk = HMACSHA256.HashData(salt, ikm);

        // HKDF-Expand
        byte[] result = new byte[outputLength];
        byte[] t = [];
        int offset = 0;
        for (byte counter = 1; offset < outputLength; counter++)
        {
            byte[] input = new byte[t.Length + info.Length + 1];
            Buffer.BlockCopy(t, 0, input, 0, t.Length);
            Buffer.BlockCopy(info, 0, input, t.Length, info.Length);
            input[^1] = counter;
            t = HMACSHA256.HashData(prk, input);
            int copyLen = Math.Min(t.Length, outputLength - offset);
            Buffer.BlockCopy(t, 0, result, offset, copyLen);
            offset += copyLen;
        }
        return result;
    }

    /// <summary>
    /// Poly1305 タグ計算・検証は ChaCha20Poly1305 AEAD 実装 (RFC 8439 §2.8、BCL 優先) に統合済み。
    /// </summary>
}
