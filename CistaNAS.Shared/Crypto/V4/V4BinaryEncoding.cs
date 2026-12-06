using System.Buffers.Binary;
using System.Text;

namespace CistaNAS.Shared.Crypto.V4;

/// <summary>v4 の domain separation と AAD に使う、型・名前・長さ付き形式。</summary>
public readonly record struct V4ContextField(string Name, byte Type, ReadOnlyMemory<byte> Value)
{
    public static V4ContextField String(string name, string value)
        => new(name, 1, Encoding.UTF8.GetBytes(value ?? throw new ArgumentNullException(nameof(value))));

    public static V4ContextField Bytes(string name, ReadOnlyMemory<byte> value)
        => new(name, 2, value);

    public static V4ContextField Int32(string name, int value)
    {
        byte[] bytes = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(bytes, value);
        return new(name, 3, bytes);
    }

    public static V4ContextField Int64(string name, long value)
    {
        byte[] bytes = new byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(bytes, value);
        return new(name, 4, bytes);
    }

    public static V4ContextField UInt64(string name, ulong value)
    {
        byte[] bytes = new byte[8];
        BinaryPrimitives.WriteUInt64LittleEndian(bytes, value);
        return new(name, 5, bytes);
    }
}

public static class V4BinaryEncoding
{
    private static ReadOnlySpan<byte> Magic => "CistaNAS/v4/canonical-encoding\x01"u8;

    public static byte[] Encode(params V4ContextField[] fields)
    {
        ArgumentNullException.ThrowIfNull(fields);
        if (fields.Length > ushort.MaxValue)
            throw new ArgumentOutOfRangeException(nameof(fields));

        int total = Magic.Length + 2;
        var encoded = new (byte[] Name, byte Type, byte[] Value)[fields.Length];
        for (int i = 0; i < fields.Length; i++)
        {
            var field = fields[i];
            if (string.IsNullOrEmpty(field.Name))
                throw new ArgumentException("コンテキストフィールド名は空にできません。", nameof(fields));

            byte[] name = Encoding.UTF8.GetBytes(field.Name);
            byte[] value = field.Value.ToArray();
            if (name.Length > ushort.MaxValue)
                throw new ArgumentException("コンテキストフィールド名が長すぎます。", nameof(fields));
            if (value.Length > 16 * 1024 * 1024)
                throw new ArgumentException("コンテキストフィールド値が長すぎます。", nameof(fields));

            encoded[i] = (name, field.Type, value);
            total = checked(total + 2 + name.Length + 1 + 4 + value.Length);
        }

        byte[] result = new byte[total];
        int offset = 0;
        Magic.CopyTo(result);
        offset += Magic.Length;
        BinaryPrimitives.WriteUInt16LittleEndian(result.AsSpan(offset, 2), (ushort)fields.Length);
        offset += 2;

        foreach (var field in encoded)
        {
            BinaryPrimitives.WriteUInt16LittleEndian(result.AsSpan(offset, 2), (ushort)field.Name.Length);
            offset += 2;
            field.Name.CopyTo(result, offset);
            offset += field.Name.Length;
            result[offset++] = field.Type;
            BinaryPrimitives.WriteInt32LittleEndian(result.AsSpan(offset, 4), field.Value.Length);
            offset += 4;
            field.Value.CopyTo(result, offset);
            offset += field.Value.Length;
        }

        return result;
    }

    public static byte[] EncodeDomain(string domain, params V4ContextField[] fields)
    {
        ArgumentException.ThrowIfNullOrEmpty(domain);
        var all = new V4ContextField[fields.Length + 1];
        all[0] = V4ContextField.String("domain", domain);
        fields.CopyTo(all, 1);
        return Encode(all);
    }
}
