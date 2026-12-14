using System.Security.Cryptography;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Pqc.Crypto.Frodo;
using Org.BouncyCastle.Pqc.Crypto.NtruPrime;
using Org.BouncyCastle.Security;

namespace CistaNAS.Shared.Crypto.V3;

public sealed record V3HybridKemPublicKey(byte[] Sntrup761, byte[] FrodoKem1344Shake);
public sealed record V3HybridKemPrivateKey(byte[] Sntrup761, byte[] FrodoKem1344Shake);
public sealed record V3HybridKemKeyPair(V3HybridKemPublicKey PublicKey, V3HybridKemPrivateKey PrivateKey);
public sealed record V3HybridKemCiphertext(byte[] Sntrup761, byte[] FrodoKem1344Shake);
public sealed record V3HybridKemEncapsulation(V3HybridKemCiphertext Ciphertext, byte[] SharedSecret);

/// <summary>
/// sntrup761 + FrodoKEM-1344-SHAKE の実装プロバイダ。
/// 共有秘密は二方式の秘密を長さ付きで HKDF-SHA512 に通す combiner とし、XOR は使わない。
/// 方式自体の有効化は CryptoSuiteRegistry が制御する。
/// </summary>
public static class HybridKemProvider
{
    private static readonly SNtruPrimeParameters SntrupParameters = SNtruPrimeParameters.sntrup761;
    private static readonly FrodoParameters FrodoParameters = FrodoParameters.frodokem1344shake;

    public static bool IsAvailable => true;

    public static byte[] SerializePublicKey(V3HybridKemPublicKey key)
        => SerializePair(key.Sntrup761, key.FrodoKem1344Shake, "public");

    public static V3HybridKemPublicKey DeserializePublicKey(ReadOnlySpan<byte> encoded)
    {
        (byte[] first, byte[] second) = DeserializePair(encoded, "public");
        return new V3HybridKemPublicKey(first, second);
    }

    public static byte[] SerializePrivateKey(V3HybridKemPrivateKey key)
        => SerializePair(key.Sntrup761, key.FrodoKem1344Shake, "private");

    public static V3HybridKemPrivateKey DeserializePrivateKey(ReadOnlySpan<byte> encoded)
    {
        (byte[] first, byte[] second) = DeserializePair(encoded, "private");
        return new V3HybridKemPrivateKey(first, second);
    }

    public static V3HybridKemKeyPair GenerateKeyPair()
    {
        var random = new SecureRandom();

        var sntrupGenerator = new SNtruPrimeKeyPairGenerator();
        sntrupGenerator.Init(new SNtruPrimeKeyGenerationParameters(random, SntrupParameters));
        AsymmetricCipherKeyPair sntrupPair = sntrupGenerator.GenerateKeyPair();

        var frodoGenerator = new FrodoKeyPairGenerator();
        frodoGenerator.Init(new FrodoKeyGenerationParameters(random, FrodoParameters));
        AsymmetricCipherKeyPair frodoPair;
        lock (FrodoKemGate.Sync)
            frodoPair = frodoGenerator.GenerateKeyPair();

        return new V3HybridKemKeyPair(
            new V3HybridKemPublicKey(
                ((SNtruPrimePublicKeyParameters)sntrupPair.Public).GetEncoded(),
                ((FrodoPublicKeyParameters)frodoPair.Public).GetEncoded()),
            new V3HybridKemPrivateKey(
                ((SNtruPrimePrivateKeyParameters)sntrupPair.Private).GetEncoded(),
                ((FrodoPrivateKeyParameters)frodoPair.Private).GetEncoded()));
    }

    public static V3HybridKemEncapsulation Encapsulate(
        V3HybridKemPublicKey publicKey, string recipientId, string volumeId, int keyEpoch)
    {
        ArgumentNullException.ThrowIfNull(publicKey);
        var random = new SecureRandom();

        var sntrupPublic = new SNtruPrimePublicKeyParameters(SntrupParameters, publicKey.Sntrup761);
        var frodoPublic = new FrodoPublicKeyParameters(FrodoParameters, publicKey.FrodoKem1344Shake);

        ISecretWithEncapsulation sntrup = new SNtruPrimeKemGenerator(random).GenerateEncapsulated(sntrupPublic);
        ISecretWithEncapsulation frodo;
        lock (FrodoKemGate.Sync)
            frodo = new FrodoKEMGenerator(random).GenerateEncapsulated(frodoPublic);
        byte[] secretA = sntrup.GetSecret();
        byte[] secretB = frodo.GetSecret();
        byte[] ctA = sntrup.GetEncapsulation();
        byte[] ctB = frodo.GetEncapsulation();
        try
        {
            var ciphertext = new V3HybridKemCiphertext(ctA, ctB);
            byte[] combined = CombineSecrets(secretA, secretB, publicKey, ciphertext,
                recipientId, volumeId, keyEpoch);
            return new V3HybridKemEncapsulation(ciphertext, combined);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secretA);
            CryptographicOperations.ZeroMemory(secretB);
        }
    }

    public static byte[] Decapsulate(
        V3HybridKemPrivateKey privateKey,
        V3HybridKemPublicKey publicKey,
        V3HybridKemCiphertext ciphertext,
        string recipientId, string volumeId, int keyEpoch)
    {
        ArgumentNullException.ThrowIfNull(privateKey);
        ArgumentNullException.ThrowIfNull(publicKey);
        ArgumentNullException.ThrowIfNull(ciphertext);

        var sntrupPrivate = new SNtruPrimePrivateKeyParameters(SntrupParameters, privateKey.Sntrup761);
        var frodoPrivate = new FrodoPrivateKeyParameters(FrodoParameters, privateKey.FrodoKem1344Shake);

        byte[] secretA = new SNtruPrimeKemExtractor(sntrupPrivate).ExtractSecret(ciphertext.Sntrup761);
        byte[] secretB;
        lock (FrodoKemGate.Sync)
            secretB = new FrodoKEMExtractor(frodoPrivate).ExtractSecret(ciphertext.FrodoKem1344Shake);
        try
        {
            return CombineSecrets(secretA, secretB, publicKey, ciphertext,
                recipientId, volumeId, keyEpoch);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secretA);
            CryptographicOperations.ZeroMemory(secretB);
        }
    }

    private static byte[] CombineSecrets(
        ReadOnlySpan<byte> secretA, ReadOnlySpan<byte> secretB,
        V3HybridKemPublicKey publicKey, V3HybridKemCiphertext ciphertext,
        string recipientId, string volumeId, int keyEpoch)
    {
        byte[] context = V3BinaryEncoding.EncodeDomain("CistaNAS/v3/hybrid-kem-combiner",
            V3ContextField.String("kemA", "sntrup761"),
            V3ContextField.String("kemB", "frodokem-1344-shake"),
            V3ContextField.String("recipientId", recipientId),
            V3ContextField.String("volumeId", volumeId),
            V3ContextField.Int32("keyEpoch", keyEpoch),
            V3ContextField.Bytes("publicA", publicKey.Sntrup761),
            V3ContextField.Bytes("publicB", publicKey.FrodoKem1344Shake),
            V3ContextField.Bytes("ciphertextA", ciphertext.Sntrup761),
            V3ContextField.Bytes("ciphertextB", ciphertext.FrodoKem1344Shake));

        byte[] ikm = new byte[checked(4 + secretA.Length + 4 + secretB.Length)];
        int offset = 0;
        System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(ikm.AsSpan(offset, 4), secretA.Length);
        offset += 4;
        secretA.CopyTo(ikm.AsSpan(offset));
        offset += secretA.Length;
        System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(ikm.AsSpan(offset, 4), secretB.Length);
        offset += 4;
        secretB.CopyTo(ikm.AsSpan(offset));

        byte[] salt = SHA512.HashData(context);
        byte[] prk = DomainSeparatedKdf.HkdfExtractSha512(salt, ikm);
        try
        {
            return DomainSeparatedKdf.HkdfExpandSha512(prk,
                V3BinaryEncoding.EncodeDomain("CistaNAS/v3/hybrid-kem-shared-secret",
                    V3ContextField.Bytes("contextHash", salt)), V3Constants.KeySize);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(context);
            CryptographicOperations.ZeroMemory(ikm);
            CryptographicOperations.ZeroMemory(salt);
            CryptographicOperations.ZeroMemory(prk);
        }
    }

    private static byte[] SerializePair(byte[] first, byte[] second, string kind)
    {
        ArgumentNullException.ThrowIfNull(first);
        ArgumentNullException.ThrowIfNull(second);
        byte[] kindBytes = System.Text.Encoding.ASCII.GetBytes(kind);
        byte[] result = new byte[checked(4 + kindBytes.Length + 4 + first.Length + 4 + second.Length)];
        int offset = 0;
        System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(result.AsSpan(offset, 4), kindBytes.Length);
        offset += 4;
        kindBytes.CopyTo(result, offset);
        offset += kindBytes.Length;
        System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(result.AsSpan(offset, 4), first.Length);
        offset += 4;
        first.CopyTo(result, offset);
        offset += first.Length;
        System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(result.AsSpan(offset, 4), second.Length);
        offset += 4;
        second.CopyTo(result, offset);
        return result;
    }

    private static (byte[] First, byte[] Second) DeserializePair(ReadOnlySpan<byte> encoded, string expectedKind)
    {
        int offset = 0;
        int kindLength = ReadLength(encoded, ref offset, 32);
        string kind = System.Text.Encoding.ASCII.GetString(ReadFixed(encoded, ref offset, kindLength));
        if (!string.Equals(kind, expectedKind, StringComparison.Ordinal))
            throw new InvalidDataException("v3 Identity Key の種別が一致しません。");
        int firstLength = ReadLength(encoded, ref offset, 1_000_000);
        byte[] first = ReadFixed(encoded, ref offset, firstLength);
        int secondLength = ReadLength(encoded, ref offset, 1_000_000);
        byte[] second = ReadFixed(encoded, ref offset, secondLength);
        if (offset != encoded.Length) throw new InvalidDataException("v3 Identity Key に余分なデータがあります。");
        return (first, second);
    }

    private static int ReadLength(ReadOnlySpan<byte> encoded, ref int offset, int max)
    {
        if (encoded.Length - offset < 4) throw new InvalidDataException("v3 Identity Key が短すぎます。");
        int length = System.Buffers.Binary.BinaryPrimitives.ReadInt32LittleEndian(encoded.Slice(offset, 4));
        offset += 4;
        if (length < 0 || length > max) throw new InvalidDataException("v3 Identity Key の長さが不正です。");
        return length;
    }

    private static byte[] ReadFixed(ReadOnlySpan<byte> encoded, ref int offset, int length)
    {
        if (length > encoded.Length - offset) throw new InvalidDataException("v3 Identity Key が短すぎます。");
        byte[] result = encoded.Slice(offset, length).ToArray();
        offset += length;
        return result;
    }
}
