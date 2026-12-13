using System.Buffers.Binary;
using System.Text;

namespace CistaNAS.Shared.Crypto.V6;

/// <summary>v6 の domain separation に使う、型・名前・長さ付き形式。</summary>
public readonly record struct V6ContextField(string Name, byte Type, ReadOnlyMemory<byte> Value)
{
    public static V6ContextField String(string name, string value)
        => new(name, 1, Encoding.UTF8.GetBytes(value ?? throw new ArgumentNullException(nameof(value))));

    public static V6ContextField Bytes(string name, ReadOnlyMemory<byte> value)
        => new(name, 2, value);

    public static V6ContextField Int32(string name, int value)
    {
        byte[] bytes = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(bytes, value);
        return new(name, 3, bytes);
    }
}

public static class V6BinaryEncoding
{
    private static ReadOnlySpan<byte> Magic => "CistaNAS/v6/canonical-encoding\x01"u8;

    public static byte[] EncodeDomain(string domain, params V6ContextField[] fields)
    {
        ArgumentException.ThrowIfNullOrEmpty(domain);
        ArgumentNullException.ThrowIfNull(fields);
        var all = new V6ContextField[fields.Length + 1];
        all[0] = V6ContextField.String("domain", domain);
        fields.CopyTo(all, 1);
        if (all.Length > ushort.MaxValue) throw new ArgumentOutOfRangeException(nameof(fields));

        int total = Magic.Length + 2;
        var encoded = new (byte[] Name, byte Type, byte[] Value)[all.Length];
        for (int i = 0; i < all.Length; i++)
        {
            if (string.IsNullOrEmpty(all[i].Name))
                throw new ArgumentException("コンテキストフィールド名は空にできません。", nameof(fields));
            byte[] name = Encoding.UTF8.GetBytes(all[i].Name);
            byte[] value = all[i].Value.ToArray();
            if (name.Length > ushort.MaxValue || value.Length > 16 * 1024 * 1024)
                throw new ArgumentException("コンテキストフィールドが長すぎます。", nameof(fields));
            encoded[i] = (name, all[i].Type, value);
            total = checked(total + 2 + name.Length + 1 + 4 + value.Length);
        }

        byte[] result = new byte[total];
        int offset = 0;
        Magic.CopyTo(result);
        offset += Magic.Length;
        BinaryPrimitives.WriteUInt16LittleEndian(result.AsSpan(offset, 2), (ushort)encoded.Length);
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
}
