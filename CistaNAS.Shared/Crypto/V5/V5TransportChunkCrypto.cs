using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace CistaNAS.Shared.Crypto.V5;

/// <summary>
/// v5 の Camellia 通信ラッパー。
/// Encrypt は内側 E2EE チャンクを包むだけで、S3 に保存するバイト列を変更しない。
/// </summary>
public static class V5TransportChunkCrypto
{
    private static ReadOnlySpan<byte> Magic => "CSTV5TRN"u8;

    public static byte[] Encrypt(
        in V5TransportChunkContext context,
        ReadOnlySpan<byte> groupTransportKey,
        ReadOnlySpan<byte> innerE2eeChunk, V5Direction direction = V5Direction.Upload)
    {
        byte[] input = innerE2eeChunk.ToArray();
        try { return Encrypt(context, groupTransportKey, input, direction); }
        finally { CryptographicOperations.ZeroMemory(input); }
    }

    public static byte[] Encrypt(
        in V5TransportChunkContext context,
        ReadOnlySpan<byte> groupTransportKey,
        byte[] innerE2eeChunk, V5Direction direction = V5Direction.Upload)
        => Encrypt(context, groupTransportKey, innerE2eeChunk, 0, innerE2eeChunk.Length, direction);

    public static byte[] Encrypt(
        in V5TransportChunkContext context,
        ReadOnlySpan<byte> groupTransportKey,
        ReadOnlyMemory<byte> innerE2eeChunk, V5Direction direction = V5Direction.Upload)
    {
        if (MemoryMarshal.TryGetArray(innerE2eeChunk, out ArraySegment<byte> segment)
            && segment.Array is not null)
            return Encrypt(context, groupTransportKey, segment.Array, segment.Offset, segment.Count, direction);
        byte[] copy = innerE2eeChunk.ToArray();
        try { return Encrypt(context, groupTransportKey, copy, direction); }
        finally { CryptographicOperations.ZeroMemory(copy); }
    }

    private static byte[] Encrypt(
        in V5TransportChunkContext context,
        ReadOnlySpan<byte> groupTransportKey,
        byte[] innerE2eeChunk, int inputOffset, int inputLength, V5Direction direction)
    {
        context.Validate();
        V5Constants.ValidateKey(groupTransportKey, nameof(groupTransportKey));
        if (inputLength != context.PayloadLength)
            throw new ArgumentException("PayloadLength と内側 E2EE チャンク長が一致しません。", nameof(innerE2eeChunk));

        byte[] aad = V5AssociatedData.BuildTransportAad(context);
        Span<byte> key = stackalloc byte[V5Constants.KeySize];
        try
        {
            DeriveKey(groupTransportKey, aad, direction, key);
            byte[] nonce = RandomNumberGenerator.GetBytes(V5Constants.NonceSizeFor(inputLength));
            byte[]? wire = null;
            try
            {
                wire = AllocateEnvelope(context, nonce, out int offset);
                V5Aead.Process(true, key, nonce, innerE2eeChunk, inputOffset, inputLength,
                    aad, wire, offset, inputLength + V5Constants.TagSize);
                return wire;
            }
            catch
            {
                if (wire is not null) CryptographicOperations.ZeroMemory(wire);
                throw;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(nonce);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(aad);
        }
    }

    public static byte[] Decrypt(
        ReadOnlySpan<byte> serialized,
        ReadOnlySpan<byte> groupTransportKey,
        out V5TransportChunkContext context, V5Direction direction = V5Direction.Upload)
    {
        byte[] input = serialized.ToArray();
        try { return Decrypt(input, groupTransportKey, out context, direction); }
        finally { CryptographicOperations.ZeroMemory(input); }
    }

    public static byte[] Decrypt(
        byte[] serialized,
        ReadOnlySpan<byte> groupTransportKey,
        out V5TransportChunkContext context, V5Direction direction = V5Direction.Upload)
    {
        context = ReadHeader(serialized, out int offset);
        V5Constants.ValidateKey(groupTransportKey, nameof(groupTransportKey));
        byte[] aad = V5AssociatedData.BuildTransportAad(context);
        Span<byte> key = stackalloc byte[V5Constants.KeySize];
        int nonceLength = V5Constants.NonceSizeFor(context.PayloadLength);
        byte[] nonce = serialized.AsSpan(offset, nonceLength).ToArray();
        try
        {
            DeriveKey(groupTransportKey, aad, direction, key);
            byte[] inner = new byte[context.PayloadLength];
            V5Aead.Process(false, key, nonce, serialized, offset + nonceLength + 4,
                context.PayloadLength + V5Constants.TagSize, aad, inner, 0, inner.Length);
            return inner;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(nonce);
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(aad);
        }
    }

    private static void DeriveKey(ReadOnlySpan<byte> root, byte[] aad, V5Direction direction, Span<byte> key)
    {
        if (direction is not (V5Direction.Upload or V5Direction.Download))
            throw new ArgumentOutOfRangeException(nameof(direction));
        // Canonical AAD includes the protocol, suite, group, epoch and chunk identity.
        byte[] info = new byte[aad.Length + 1];
        try
        {
            aad.CopyTo(info, 0);
            info[^1] = (byte)direction;
            HKDF.DeriveKey(HashAlgorithmName.SHA256, root, key, "CistaNAS/v5/transport-key/v1"u8, info);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(info);
        }
    }

    public static int ReadUnverifiedEpoch(ReadOnlySpan<byte> bytes) => ReadHeader(bytes, out _).GroupKeyEpoch;

    private static V5TransportChunkContext ReadHeader(ReadOnlySpan<byte> bytes, out int offset)
    {
        offset = 0;
        RequireMagic(bytes, ref offset);
        string groupName = ReadString(bytes, ref offset, V5Constants.MaxGroupNameLength);
        string volumeId = ReadString(bytes, ref offset, V5Constants.MaxIdentifierLength);
        string fileId = ReadString(bytes, ref offset, V5Constants.MaxIdentifierLength);
        int chunkIndex = ReadInt32(bytes, ref offset);
        int revision = ReadInt32(bytes, ref offset);
        int e2eeKeyEpoch = ReadInt32(bytes, ref offset);
        int groupKeyEpoch = ReadInt32(bytes, ref offset);
        int payloadLength = ReadInt32(bytes, ref offset);
        string cipherSuiteId = ReadString(bytes, ref offset, V5Constants.MaxIdentifierLength);
        var context = new V5TransportChunkContext(
            groupName, volumeId, fileId, chunkIndex, revision,
            e2eeKeyEpoch, groupKeyEpoch, payloadLength, cipherSuiteId);
        context.Validate();

        int nonceLength = V5Constants.NonceSizeFor(payloadLength);
        int lengthOffset = offset + nonceLength;
        if (bytes.Length - offset != nonceLength + 4 + payloadLength + V5Constants.TagSize
            || ReadInt32(bytes, ref lengthOffset) != payloadLength)
            throw new InvalidDataException("v5 transport の暗号文長が不正です。");
        return context;
    }

    public static V5TransportEnvelope Parse(ReadOnlySpan<byte> bytes)
    {
        var context = ReadHeader(bytes, out int offset);
        int payloadLength = context.PayloadLength;
        byte[] nonce = ReadFixed(bytes, ref offset, V5Constants.NonceSizeFor(payloadLength));
        int ciphertextLength = ReadInt32(bytes, ref offset);
        if (ciphertextLength != payloadLength)
            throw new InvalidDataException("v5 transport の暗号文長がコンテキストと一致しません。");
        byte[] ciphertext = ReadFixed(bytes, ref offset, ciphertextLength);
        byte[] tag = ReadFixed(bytes, ref offset, V5Constants.TagSize);
        if (offset != bytes.Length)
            throw new InvalidDataException("v5 transport の末尾に余分なデータがあります。");

        return new V5TransportEnvelope
        {
            Context = context,
            Nonce = nonce,
            Ciphertext = ciphertext,
            Tag = tag,
        };
    }

    public static byte[] Serialize(V5TransportEnvelope envelope)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        envelope.Context.Validate();
        V5Constants.ValidateNonce(envelope.Nonce, envelope.Context.PayloadLength);
        V5Constants.ValidateTag(envelope.Tag);
        if (envelope.Ciphertext is null
            || envelope.Ciphertext.Length != envelope.Context.PayloadLength)
            throw new ArgumentException("v5 transport の暗号文長が不正です。", nameof(envelope));

        byte[] result = AllocateEnvelope(envelope.Context, envelope.Nonce, out int offset);
        envelope.Ciphertext.CopyTo(result, offset);
        envelope.Tag.CopyTo(result, offset + envelope.Ciphertext.Length);
        return result;
    }

    private static byte[] AllocateEnvelope(in V5TransportChunkContext context, byte[] nonce, out int offset)
    {
        byte[] groupName = Encoding.UTF8.GetBytes(context.GroupName);
        byte[] volumeId = Encoding.UTF8.GetBytes(context.VolumeId);
        byte[] fileId = Encoding.UTF8.GetBytes(context.FileId);
        byte[] suite = Encoding.UTF8.GetBytes(context.CipherSuiteId);
        int size = checked(Magic.Length
            + StringSize(groupName) + StringSize(volumeId) + StringSize(fileId)
            + (4 * 5) + StringSize(suite)
            + nonce.Length + 4 + context.PayloadLength + V5Constants.TagSize);
        byte[] result = new byte[size];
        offset = 0;
        Magic.CopyTo(result);
        offset += Magic.Length;
        WriteString(result, ref offset, groupName);
        WriteString(result, ref offset, volumeId);
        WriteString(result, ref offset, fileId);
        WriteInt32(result, ref offset, context.ChunkIndex);
        WriteInt32(result, ref offset, context.Revision);
        WriteInt32(result, ref offset, context.E2eeKeyEpoch);
        WriteInt32(result, ref offset, context.GroupKeyEpoch);
        WriteInt32(result, ref offset, context.PayloadLength);
        WriteString(result, ref offset, suite);
        nonce.CopyTo(result, offset);
        offset += nonce.Length;
        WriteInt32(result, ref offset, context.PayloadLength);
        return result;
    }

    public static void Clear(V5TransportEnvelope envelope)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        CryptographicOperations.ZeroMemory(envelope.Nonce);
        CryptographicOperations.ZeroMemory(envelope.Ciphertext);
        CryptographicOperations.ZeroMemory(envelope.Tag);
    }

    private static int StringSize(byte[] value) => checked(2 + value.Length);

    private static void WriteString(byte[] output, ref int offset, byte[] value)
    {
        if (value.Length > ushort.MaxValue)
            throw new ArgumentException("v5 transport メタデータが長すぎます。");
        BinaryPrimitives.WriteUInt16LittleEndian(output.AsSpan(offset, 2), (ushort)value.Length);
        offset += 2;
        value.CopyTo(output, offset);
        offset += value.Length;
    }

    private static string ReadString(ReadOnlySpan<byte> input, ref int offset, int maxLength)
    {
        int length = ReadUInt16(input, ref offset);
        if (length > 3 * maxLength)
            throw new InvalidDataException("v5 transport の文字列長が上限を超えています。");
        try
        {
            return new UTF8Encoding(false, true).GetString(ReadFixed(input, ref offset, length));
        }
        catch (DecoderFallbackException ex)
        {
            throw new InvalidDataException("Invalid UTF-8 metadata.", ex);
        }
    }

    private static void WriteInt32(byte[] output, ref int offset, int value)
    {
        BinaryPrimitives.WriteInt32LittleEndian(output.AsSpan(offset, 4), value);
        offset += 4;
    }

    private static int ReadInt32(ReadOnlySpan<byte> input, ref int offset)
    {
        if (input.Length - offset < 4)
            throw new InvalidDataException("v5 transport が短すぎます。");
        int value = BinaryPrimitives.ReadInt32LittleEndian(input.Slice(offset, 4));
        offset += 4;
        return value;
    }

    private static int ReadUInt16(ReadOnlySpan<byte> input, ref int offset)
    {
        if (input.Length - offset < 2)
            throw new InvalidDataException("v5 transport が短すぎます。");
        int value = BinaryPrimitives.ReadUInt16LittleEndian(input.Slice(offset, 2));
        offset += 2;
        return value;
    }

    private static byte[] ReadFixed(ReadOnlySpan<byte> input, ref int offset, int length)
    {
        if (length < 0 || length > input.Length - offset)
            throw new InvalidDataException("v5 transport の長さが不正です。");
        byte[] value = input.Slice(offset, length).ToArray();
        offset += length;
        return value;
    }

    private static void RequireMagic(ReadOnlySpan<byte> input, ref int offset)
    {
        if (input.Length < Magic.Length || !input[..Magic.Length].SequenceEqual(Magic))
            throw new InvalidDataException("v5 transport 形式の識別子が一致しません。");
        offset += Magic.Length;
    }
}

public enum V5Direction : byte { Upload = 1, Download = 2 }
