using System.Buffers.Binary;
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Pqc.Crypto.Frodo;
using Org.BouncyCastle.Pqc.Crypto.NtruPrime;
using Org.BouncyCastle.Security;

namespace CistaNAS.Shared.Crypto.V7;

public sealed record V7HybridKemPublicKey(byte[] Sntrup761, byte[] FrodoKem1344Shake);
public sealed record V7HybridKemPrivateKey(byte[] Sntrup761, byte[] FrodoKem1344Shake);
public sealed record V7HybridKemKeyPair(V7HybridKemPublicKey PublicKey, V7HybridKemPrivateKey PrivateKey);
public sealed record V7HybridKemCiphertext(byte[] Sntrup761, byte[] FrodoKem1344Shake);
public sealed record V7HybridKemEncapsulation(V7HybridKemCiphertext Ciphertext, byte[] SharedSecret);

/// <summary>v7 の sntrup761 + FrodoKEM-1344-SHAKE combiner。</summary>
public static class V7HybridKemProvider
{
    private static readonly SNtruPrimeParameters SntrupParameters = SNtruPrimeParameters.sntrup761;
    private static readonly FrodoParameters FrodoParameters = FrodoParameters.frodokem1344shake;

    public static bool IsAvailable => true;

    public static byte[] SerializePublicKey(V7HybridKemPublicKey key)
        => SerializePair(key.Sntrup761, key.FrodoKem1344Shake, "public");

    public static V7HybridKemPublicKey DeserializePublicKey(ReadOnlySpan<byte> encoded)
    {
        (byte[] first, byte[] second) = DeserializePair(encoded, "public");
        return new V7HybridKemPublicKey(first, second);
    }

    public static byte[] GeneratePublicKey(V7HybridKemPublicKey key) => SerializePublicKey(key);

    public static V7HybridKemKeyPair GenerateKeyPair()
    => GenerateKeyPair(new SecureRandom());

    internal static V7HybridKemKeyPair GenerateKeyPair(SecureRandom random)
    {
        var sntrupGenerator = new SNtruPrimeKeyPairGenerator();
        sntrupGenerator.Init(new SNtruPrimeKeyGenerationParameters(random, SntrupParameters));
        AsymmetricCipherKeyPair sntrupPair = sntrupGenerator.GenerateKeyPair();
        var frodoGenerator = new FrodoKeyPairGenerator();
        frodoGenerator.Init(new FrodoKeyGenerationParameters(random, FrodoParameters));
        AsymmetricCipherKeyPair frodoPair;
        lock (FrodoKemGate.Sync)
            frodoPair = frodoGenerator.GenerateKeyPair();
        return new V7HybridKemKeyPair(
            new V7HybridKemPublicKey(
                ((SNtruPrimePublicKeyParameters)sntrupPair.Public).GetEncoded(),
                ((FrodoPublicKeyParameters)frodoPair.Public).GetEncoded()),
            new V7HybridKemPrivateKey(
                ((SNtruPrimePrivateKeyParameters)sntrupPair.Private).GetEncoded(),
                ((FrodoPrivateKeyParameters)frodoPair.Private).GetEncoded()));
    }

    public static V7HybridKemEncapsulation Encapsulate(
        V7HybridKemPublicKey publicKey, string recipientId, string volumeId, int keyEpoch)
    {
        ArgumentNullException.ThrowIfNull(publicKey);
        var random = new SecureRandom();
        ValidatePublicKey(publicKey);
        var sntrupPublic = new SNtruPrimePublicKeyParameters(SntrupParameters, publicKey.Sntrup761);
        var frodoPublic = new FrodoPublicKeyParameters(FrodoParameters, publicKey.FrodoKem1344Shake);
        ISecretWithEncapsulation sntrup = new SNtruPrimeKemGenerator(random).GenerateEncapsulated(sntrupPublic);
        ISecretWithEncapsulation frodo;
        lock (FrodoKemGate.Sync)
            frodo = new FrodoKEMGenerator(random).GenerateEncapsulated(frodoPublic);
        byte[] secretA = sntrup.GetSecret();
        byte[] secretB = frodo.GetSecret();
        try
        {
            var ciphertext = new V7HybridKemCiphertext(sntrup.GetEncapsulation(), frodo.GetEncapsulation());
            return new V7HybridKemEncapsulation(ciphertext,
                CombineSecrets(secretA, secretB, publicKey, ciphertext, recipientId, volumeId, keyEpoch));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secretA);
            CryptographicOperations.ZeroMemory(secretB);
        }
    }

    public static byte[] Decapsulate(
        V7HybridKemPrivateKey privateKey, V7HybridKemPublicKey publicKey,
        V7HybridKemCiphertext ciphertext, string recipientId, string volumeId, int keyEpoch)
    {
        ArgumentNullException.ThrowIfNull(privateKey);
        ArgumentNullException.ThrowIfNull(publicKey);
        ArgumentNullException.ThrowIfNull(ciphertext);
        ValidatePublicKey(publicKey);
        if (ciphertext.Sntrup761.Length != 1039 || ciphertext.FrodoKem1344Shake.Length != 21632)
            throw new CryptographicException("Invalid V7 KEM ciphertext length.");
        var sntrupPrivate = new SNtruPrimePrivateKeyParameters(SntrupParameters, privateKey.Sntrup761);
        var frodoPrivate = new FrodoPrivateKeyParameters(FrodoParameters, privateKey.FrodoKem1344Shake);
        byte[] secretA = new SNtruPrimeKemExtractor(sntrupPrivate).ExtractSecret(ciphertext.Sntrup761);
        byte[] secretB;
        lock (FrodoKemGate.Sync)
            secretB = new FrodoKEMExtractor(frodoPrivate).ExtractSecret(ciphertext.FrodoKem1344Shake);
        try { return CombineSecrets(secretA, secretB, publicKey, ciphertext, recipientId, volumeId, keyEpoch); }
        finally
        {
            CryptographicOperations.ZeroMemory(secretA);
            CryptographicOperations.ZeroMemory(secretB);
        }
    }

    private static void ValidatePublicKey(V7HybridKemPublicKey key)
    {
        if (key.Sntrup761.Length != 1158 || key.FrodoKem1344Shake.Length != 21520)
            throw new CryptographicException("Invalid V7 KEM public key length.");
    }

    private static byte[] CombineSecrets(ReadOnlySpan<byte> secretA, ReadOnlySpan<byte> secretB,
        V7HybridKemPublicKey publicKey, V7HybridKemCiphertext ciphertext,
        string recipientId, string volumeId, int keyEpoch)
    {
        byte[] context = V7BinaryEncoding.EncodeDomain("CistaNAS/v7/hybrid-kem-combiner",
            V7ContextField.String("kemA", "sntrup761"),
            V7ContextField.String("kemB", "frodokem-1344-shake"),
            V7ContextField.String("recipientId", recipientId),
            V7ContextField.String("volumeId", volumeId),
            V7ContextField.Int32("keyEpoch", keyEpoch),
            V7ContextField.Bytes("publicA", publicKey.Sntrup761),
            V7ContextField.Bytes("publicB", publicKey.FrodoKem1344Shake),
            V7ContextField.Bytes("ciphertextA", ciphertext.Sntrup761),
            V7ContextField.Bytes("ciphertextB", ciphertext.FrodoKem1344Shake));
        byte[] ikm = new byte[checked(4 + secretA.Length + 4 + secretB.Length)];
        int offset = 0;
        BinaryPrimitives.WriteInt32LittleEndian(ikm.AsSpan(offset, 4), secretA.Length);
        offset += 4;
        secretA.CopyTo(ikm.AsSpan(offset));
        offset += secretA.Length;
        BinaryPrimitives.WriteInt32LittleEndian(ikm.AsSpan(offset, 4), secretB.Length);
        offset += 4;
        secretB.CopyTo(ikm.AsSpan(offset));
        byte[] salt = SHA512.HashData(context);
        byte[] prk = V7Kdf.HkdfExtractSha512(salt, ikm);
        try
        {
            return V7Kdf.HkdfExpandSha512(prk,
                V7BinaryEncoding.EncodeDomain("CistaNAS/v7/hybrid-kem-shared-secret",
                    V7ContextField.Bytes("contextHash", salt)), V7Constants.KeySize);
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
        BinaryPrimitives.WriteInt32LittleEndian(result.AsSpan(offset, 4), kindBytes.Length);
        offset += 4;
        kindBytes.CopyTo(result, offset);
        offset += kindBytes.Length;
        BinaryPrimitives.WriteInt32LittleEndian(result.AsSpan(offset, 4), first.Length);
        offset += 4;
        first.CopyTo(result, offset);
        offset += first.Length;
        BinaryPrimitives.WriteInt32LittleEndian(result.AsSpan(offset, 4), second.Length);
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
            throw new InvalidDataException("v7 Identity Key の種別が一致しません。");
        int firstLength = ReadLength(encoded, ref offset, 1_000_000);
        byte[] first = ReadFixed(encoded, ref offset, firstLength);
        int secondLength = ReadLength(encoded, ref offset, 1_000_000);
        byte[] second = ReadFixed(encoded, ref offset, secondLength);
        if (offset != encoded.Length) throw new InvalidDataException("v7 Identity Key に余分なデータがあります。");
        return (first, second);
    }

    private static int ReadLength(ReadOnlySpan<byte> encoded, ref int offset, int max)
    {
        if (encoded.Length - offset < 4) throw new InvalidDataException("v7 Identity Key が短すぎます。");
        int length = BinaryPrimitives.ReadInt32LittleEndian(encoded.Slice(offset, 4));
        offset += 4;
        if (length < 0 || length > max) throw new InvalidDataException("v7 Identity Key の長さが不正です。");
        return length;
    }

    private static byte[] ReadFixed(ReadOnlySpan<byte> encoded, ref int offset, int length)
    {
        if (length > encoded.Length - offset) throw new InvalidDataException("v7 Identity Key が短すぎます。");
        byte[] result = encoded.Slice(offset, length).ToArray();
        offset += length;
        return result;
    }
}
