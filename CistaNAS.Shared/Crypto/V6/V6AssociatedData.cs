using System.Buffers.Binary;
using System.Text;

namespace CistaNAS.Shared.Crypto.V6;

public static class V6AssociatedData
{
    public static byte[] BuildTransportAad(in V6TransportChunkContext context)
    {
        context.Validate();
        byte[] prefix = "CistaNAS/v6/group-camellia-transport\x01"u8.ToArray();
        byte[][] strings =
        [
            Encoding.UTF8.GetBytes(context.GroupName),
            Encoding.UTF8.GetBytes(context.VolumeId),
            Encoding.UTF8.GetBytes(context.FileId),
            Encoding.UTF8.GetBytes(context.CipherSuiteId),
        ];

        int size = prefix.Length + strings.Sum(value => checked(4 + value.Length)) + (4 * 5);
        byte[] result = new byte[size];
        int offset = 0;
        prefix.CopyTo(result, offset);
        offset += prefix.Length;
        foreach (byte[] value in strings)
        {
            BinaryPrimitives.WriteInt32LittleEndian(result.AsSpan(offset, 4), value.Length);
            offset += 4;
            value.CopyTo(result, offset);
            offset += value.Length;
        }

        BinaryPrimitives.WriteInt32LittleEndian(result.AsSpan(offset, 4), context.ChunkIndex);
        offset += 4;
        BinaryPrimitives.WriteInt32LittleEndian(result.AsSpan(offset, 4), context.Revision);
        offset += 4;
        BinaryPrimitives.WriteInt32LittleEndian(result.AsSpan(offset, 4), context.E2eeKeyEpoch);
        offset += 4;
        BinaryPrimitives.WriteInt32LittleEndian(result.AsSpan(offset, 4), context.GroupKeyEpoch);
        offset += 4;
        BinaryPrimitives.WriteInt32LittleEndian(result.AsSpan(offset, 4), context.PayloadLength);
        return result;
    }
}

