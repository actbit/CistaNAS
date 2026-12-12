using System.Buffers.Binary;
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
        ReadOnlySpan<byte> innerE2eeChunk)
    {
        context.Validate();
        V5Constants.ValidateKey(groupTransportKey, nameof(groupTransportKey));
        if (innerE2eeChunk.Length != context.PayloadLength)
            throw new ArgumentException("PayloadLength と内側 E2EE チャンク長が一致しません。", nameof(innerE2eeChunk));

        byte[] aad = V5AssociatedData.BuildTransportAad(context);
        try
        {
            var encrypted = V5Aead.EncryptCamelliaCcm(groupTransportKey, innerE2eeChunk, aad);
            return Serialize(new V5TransportEnvelope
            {
                Context = context,
                Nonce = encrypted.Nonce,
                Ciphertext = encrypted.Ciphertext,
                Tag = encrypted.Tag,
            });
        }
        finally
        {
            CryptographicOperations.ZeroMemory(aad);
        }
    }

    public static byte[] Decrypt(
        ReadOnlySpan<byte> serialized,
        ReadOnlySpan<byte> groupTransportKey,
        out V5TransportChunkContext context)
    {
        V5TransportEnvelope envelope = Parse(serialized);
        context = envelope.Context;
        V5Constants.ValidateKey(groupTransportKey, nameof(groupTransportKey));
        byte[] aad = V5AssociatedData.BuildTransportAad(envelope.Context);
        try
        {
            return V5Aead.DecryptCamelliaCcm(
                groupTransportKey, envelope.Nonce, envelope.Ciphertext, envelope.Tag, aad);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(aad);
            Clear(envelope);
        }
    }

    public static V5TransportEnvelope Parse(ReadOnlySpan<byte> bytes)
    {
        int offset = 0;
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

        byte[] groupName = Encoding.UTF8.GetBytes(envelope.Context.GroupName);
        byte[] volumeId = Encoding.UTF8.GetBytes(envelope.Context.VolumeId);
        byte[] fileId = Encoding.UTF8.GetBytes(envelope.Context.FileId);
        byte[] suite = Encoding.UTF8.GetBytes(envelope.Context.CipherSuiteId);
        int size = checked(Magic.Length
            + StringSize(groupName) + StringSize(volumeId) + StringSize(fileId)
            + (4 * 5) + StringSize(suite)
            + envelope.Nonce.Length + 4 + envelope.Ciphertext.Length + V5Constants.TagSize);
        byte[] result = new byte[size];
        int offset = 0;
        Magic.CopyTo(result);
        offset += Magic.Length;
        WriteString(result, ref offset, groupName);
        WriteString(result, ref offset, volumeId);
        WriteString(result, ref offset, fileId);
        WriteInt32(result, ref offset, envelope.Context.ChunkIndex);
        WriteInt32(result, ref offset, envelope.Context.Revision);
        WriteInt32(result, ref offset, envelope.Context.E2eeKeyEpoch);
        WriteInt32(result, ref offset, envelope.Context.GroupKeyEpoch);
        WriteInt32(result, ref offset, envelope.Context.PayloadLength);
        WriteString(result, ref offset, suite);
        envelope.Nonce.CopyTo(result, offset);
        offset += envelope.Nonce.Length;
        WriteInt32(result, ref offset, envelope.Ciphertext.Length);
        envelope.Ciphertext.CopyTo(result, offset);
        offset += envelope.Ciphertext.Length;
        envelope.Tag.CopyTo(result, offset);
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
