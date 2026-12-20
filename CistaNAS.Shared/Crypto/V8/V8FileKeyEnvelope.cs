using System.Security.Cryptography;
using System.Text;
using CistaNAS.Shared.Crypto.V7;

namespace CistaNAS.Shared.Crypto.V8;

/// <summary>Strict V8 envelope for a file DEK. This is not a transport or slot envelope.</summary>
public static class V8FileKeyEnvelope
{
    private static ReadOnlySpan<byte> Header => "C8D\x01"u8;
    private const int KeySize = 32;
    private const int SaltSize = 32;
    private const int NonceSize = 12;
    private const int TagSize = 16;

    public static byte[] Wrap(byte[] fileKey, byte[] groupKey, string volumeId, string fileId, int keyEpoch)
    {
        ValidateKey(fileKey, nameof(fileKey));
        ValidateKey(groupKey, nameof(groupKey));
        byte[] aad = BuildAssociatedData(volumeId, fileId, keyEpoch);
        byte[] salt = RandomNumberGenerator.GetBytes(SaltSize);
        byte[] nonce = RandomNumberGenerator.GetBytes(NonceSize);
        byte[] wrappingKey = DeriveWrappingKey(groupKey, salt, aad);
        try
        {
            var (_, ciphertext, tag) = ChaCha20Poly1305.Encrypt(fileKey, wrappingKey, nonce, aad);
            return [.. Header, .. salt, .. nonce, .. ciphertext, .. tag];
        }
        finally
        {
            CryptographicOperations.ZeroMemory(wrappingKey);
        }
    }

    public static byte[] Unwrap(ReadOnlySpan<byte> envelope, byte[] groupKey, string volumeId, string fileId, int keyEpoch)
    {
        ValidateKey(groupKey, nameof(groupKey));
        if (!HasSupportedShape(envelope))
            throw new CryptographicException("Invalid V8 DEK envelope.");

        byte[] aad = BuildAssociatedData(volumeId, fileId, keyEpoch);
        int nonceOffset = Header.Length + SaltSize;
        int ciphertextOffset = nonceOffset + NonceSize;
        byte[] wrappingKey = DeriveWrappingKey(groupKey, envelope.Slice(Header.Length, SaltSize), aad);
        try
        {
            return ChaCha20Poly1305.DecryptStrict(
                envelope.Slice(ciphertextOffset, KeySize).ToArray(),
                envelope[^TagSize..].ToArray(),
                envelope.Slice(nonceOffset, NonceSize).ToArray(),
                wrappingKey,
                aad);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(wrappingKey);
        }
    }

    /// <summary>Public wire-shape check only, not an authentication check.</summary>
    public static bool HasSupportedShape(ReadOnlySpan<byte> envelope) =>
        envelope.Length == Header.Length + SaltSize + NonceSize + KeySize + TagSize
        && envelope.StartsWith(Header);

    private static byte[] DeriveWrappingKey(ReadOnlySpan<byte> groupKey, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> aad)
    {
        byte[] result = new byte[KeySize];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, groupKey, result, salt, aad);
        return result;
    }

    private static byte[] BuildAssociatedData(string volumeId, string fileId, int keyEpoch)
    {
        ArgumentException.ThrowIfNullOrEmpty(volumeId);
        ArgumentException.ThrowIfNullOrEmpty(fileId);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(keyEpoch);
        // Reject malformed UTF-16 instead of authenticating a replacement character.
        var utf8 = new UTF8Encoding(false, true);
        return V7BinaryEncoding.EncodeDomain("CistaNAS/v8/file-dek-wrap/chacha20-poly1305/envelope-1",
            V7ContextField.Bytes("volumeId", utf8.GetBytes(volumeId)),
            V7ContextField.Bytes("fileId", utf8.GetBytes(fileId)),
            V7ContextField.Int32("keyEpoch", keyEpoch));
    }

    private static void ValidateKey(byte[] key, string parameterName)
    {
        ArgumentNullException.ThrowIfNull(key, parameterName);
        if (key.Length != KeySize)
            throw new ArgumentException("A V8 DEK or GroupKey must be 32 bytes.", parameterName);
    }
}
