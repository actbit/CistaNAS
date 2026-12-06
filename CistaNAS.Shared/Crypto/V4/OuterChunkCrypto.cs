using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace CistaNAS.Shared.Crypto.V4;

public sealed class V4InnerChunkEnvelope
{
    public required V4ChunkContext Context { get; init; }
    public required byte[] Nonce { get; init; }
    public required byte[] Ciphertext { get; init; }
    public required byte[] Tag { get; init; }
}

public sealed class V4OuterChunkEnvelope
{
    public required V4ChunkContext Context { get; init; }
    public required byte[] Nonce { get; init; }
    public required byte[] Ciphertext { get; init; }
    public required byte[] Tag { get; init; }
}

/// <summary>
/// v4 の二重暗号化。
/// Inner はクライアントの ChaCha20-Poly1305、Outer はサーバーの Camellia-256-CCM。
/// サーバー復号 API は InnerEnvelope を返すだけで、Inner の平文を扱わない。
/// </summary>
public static class OuterChunkCrypto
{
    private static ReadOnlySpan<byte> OuterMagic => "CSTV4OUT"u8;
    private static ReadOnlySpan<byte> InnerMagic => "CSTV4INR"u8;

    public static byte[] Encrypt(
        in V4ChunkContext context,
        ReadOnlySpan<byte> clientFileDek,
        ReadOnlySpan<byte> serverFileDek,
        ReadOnlySpan<byte> plaintext,
        V4KeyUsageLedger? usageLedger = null)
    {
        context.Validate();
        if (plaintext.Length != context.PayloadLength)
            throw new ArgumentException("PayloadLength と平文長が一致しません。", nameof(plaintext));
        V4Constants.ValidateKey(clientFileDek, nameof(clientFileDek));
        V4Constants.ValidateKey(serverFileDek, nameof(serverFileDek));

        string clientUsageKey = $"client:{context.VolumeId}:{context.FileId}:{context.E2eeKeyEpoch}:{context.FileKeyGeneration}";
        string serverUsageKey = $"server:{context.VolumeId}:{context.FileId}:{context.ServerKeyEpoch}:{context.FileKeyGeneration}";
        bool clientReserved = false;
        bool serverReserved = false;
        bool committed = false;
        try
        {
            if (usageLedger is not null)
            {
                usageLedger.Reserve(clientUsageKey, plaintext.Length);
                clientReserved = true;
                usageLedger.Reserve(serverUsageKey, plaintext.Length);
                serverReserved = true;
            }
        }
        catch
        {
            if (clientReserved) usageLedger?.Release(clientUsageKey, plaintext.Length);
            throw;
        }

        byte[]? inner = null;
        try
        {
            inner = EncryptInner(context, clientFileDek, plaintext);
            byte[] outer = EncryptOuter(context, serverFileDek, inner);
            committed = true;
            return outer;
        }
        finally
        {
            if (inner is not null) CryptographicOperations.ZeroMemory(inner);
            if (!committed && usageLedger is not null)
            {
                if (serverReserved) usageLedger.Release(serverUsageKey, plaintext.Length);
                if (clientReserved) usageLedger.Release(clientUsageKey, plaintext.Length);
            }
        }
    }

    /// <summary>
    /// サーバーが TLS で受け取った InnerEnvelope を外側だけ暗号化する。
    /// Inner の認証タグは検証せず、サーバーは E2EE 平文を扱わない。
    /// </summary>
    public static byte[] EncryptOuter(
        in V4ChunkContext context,
        ReadOnlySpan<byte> serverFileDek,
        ReadOnlySpan<byte> innerEnvelope)
    {
        context.Validate();
        V4Constants.ValidateKey(serverFileDek, nameof(serverFileDek));
        V4InnerChunkEnvelope parsed = ParseInner(innerEnvelope);
        try
        {
            EnsureContextEqual(parsed.Context, context);
            byte[] aad = V4AssociatedData.BuildChunkAad(context, "server");
            try
            {
                V4KeyEnvelope outer = V4Aead.EncryptCamelliaCcm(serverFileDek,
                    innerEnvelope, aad, context.ServerKeyEpoch, context.FileKeyGeneration);
                return SerializeOuter(new V4OuterChunkEnvelope
                {
                    Context = context,
                    Nonce = outer.Nonce,
                    Ciphertext = outer.Ciphertext,
                    Tag = outer.Tag,
                });
            }
            finally
            {
                CryptographicOperations.ZeroMemory(aad);
            }
        }
        finally
        {
            Clear(parsed);
        }
    }

    public static byte[] EncryptInner(
        in V4ChunkContext context,
        ReadOnlySpan<byte> clientFileDek,
        ReadOnlySpan<byte> plaintext)
    {
        context.Validate();
        V4Constants.ValidateKey(clientFileDek, nameof(clientFileDek));
        if (plaintext.Length != context.PayloadLength)
            throw new ArgumentException("PayloadLength と平文長が一致しません。", nameof(plaintext));

        byte[] aad = V4AssociatedData.BuildChunkAad(context, "client");
        try
        {
            V4KeyEnvelope encrypted = V4Aead.EncryptChaCha(
                clientFileDek, plaintext, aad, context.E2eeKeyEpoch, context.FileKeyGeneration);
            return SerializeInner(new V4InnerChunkEnvelope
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

    public static V4InnerChunkEnvelope DecryptServer(
        ReadOnlySpan<byte> storageCiphertext,
        ReadOnlySpan<byte> serverFileDek,
        in V4ChunkContext expectedContext)
    {
        expectedContext.Validate();
        V4Constants.ValidateKey(serverFileDek, nameof(serverFileDek));
        V4OuterChunkEnvelope outer = ParseOuter(storageCiphertext);
        try
        {
            EnsureContextEqual(outer.Context, expectedContext);
            byte[] aad = V4AssociatedData.BuildChunkAad(expectedContext, "server");
            try
            {
                var envelope = new V4KeyEnvelope
                {
                    Algorithm = V4Constants.ServerCipherSuiteId,
                    Nonce = outer.Nonce,
                    Ciphertext = outer.Ciphertext,
                    Tag = outer.Tag,
                    KeyEpoch = expectedContext.ServerKeyEpoch,
                    KeyGeneration = expectedContext.FileKeyGeneration,
                };
                byte[] innerBytes = V4Aead.DecryptCamelliaCcm(envelope, serverFileDek, aad);
                try
                {
                    V4InnerChunkEnvelope inner = ParseInner(innerBytes);
                    try
                    {
                        EnsureContextEqual(inner.Context, expectedContext);
                        return inner;
                    }
                    catch
                    {
                        Clear(inner);
                        throw;
                    }
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(innerBytes);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(aad);
            }
        }
        finally
        {
            Clear(outer);
        }
    }

    public static byte[] DecryptClient(
        V4InnerChunkEnvelope inner,
        ReadOnlySpan<byte> clientFileDek,
        in V4ChunkContext expectedContext)
    {
        ArgumentNullException.ThrowIfNull(inner);
        expectedContext.Validate();
        V4Constants.ValidateKey(clientFileDek, nameof(clientFileDek));
        EnsureContextEqual(inner.Context, expectedContext);
        if (inner.Ciphertext.Length != expectedContext.PayloadLength)
            throw new CryptographicException("InnerEnvelope の暗号文長がメタデータと一致しません。");

        byte[] aad = V4AssociatedData.BuildChunkAad(expectedContext, "client");
        try
        {
            return V4Aead.DecryptChaCha(new V4KeyEnvelope
            {
                Algorithm = V4Constants.ClientCipherSuiteId,
                Nonce = inner.Nonce,
                Ciphertext = inner.Ciphertext,
                Tag = inner.Tag,
                KeyEpoch = expectedContext.E2eeKeyEpoch,
                KeyGeneration = expectedContext.FileKeyGeneration,
            }, clientFileDek, aad);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(aad);
        }
    }

    public static byte[] Decrypt(
        ReadOnlySpan<byte> storageCiphertext,
        ReadOnlySpan<byte> clientFileDek,
        ReadOnlySpan<byte> serverFileDek,
        in V4ChunkContext expectedContext)
    {
        V4InnerChunkEnvelope inner = DecryptServer(storageCiphertext, serverFileDek, expectedContext);
        try
        {
            return DecryptClient(inner, clientFileDek, expectedContext);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(inner.Nonce);
            CryptographicOperations.ZeroMemory(inner.Ciphertext);
            CryptographicOperations.ZeroMemory(inner.Tag);
        }
    }

    public static void Clear(V4InnerChunkEnvelope envelope)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        CryptographicOperations.ZeroMemory(envelope.Nonce);
        CryptographicOperations.ZeroMemory(envelope.Ciphertext);
        CryptographicOperations.ZeroMemory(envelope.Tag);
    }

    public static void Clear(V4OuterChunkEnvelope envelope)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        CryptographicOperations.ZeroMemory(envelope.Nonce);
        CryptographicOperations.ZeroMemory(envelope.Ciphertext);
        CryptographicOperations.ZeroMemory(envelope.Tag);
    }

    public static byte[] SerializeOuter(V4OuterChunkEnvelope envelope)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        envelope.Context.Validate();
        ValidateEnvelopeParts(envelope.Nonce, envelope.Ciphertext, envelope.Tag);
        if (envelope.Ciphertext.Length > V4Constants.MaxCcmMessageLength)
            throw new ArgumentOutOfRangeException(nameof(envelope), "CCM のメッセージ長上限を超えています。");

        int size = HeaderSize(envelope.Context, OuterMagic.Length, envelope.Ciphertext.Length);
        byte[] result = new byte[size];
        int offset = 0;
        OuterMagic.CopyTo(result);
        offset += OuterMagic.Length;
        WriteContext(result, ref offset, envelope.Context);
        envelope.Nonce.CopyTo(result, offset); offset += V4Constants.NonceSize;
        BinaryPrimitives.WriteInt32LittleEndian(result.AsSpan(offset, 4), envelope.Ciphertext.Length); offset += 4;
        envelope.Ciphertext.CopyTo(result, offset); offset += envelope.Ciphertext.Length;
        envelope.Tag.CopyTo(result, offset);
        return result;
    }

    public static byte[] SerializeInner(V4InnerChunkEnvelope envelope)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        envelope.Context.Validate();
        ValidateEnvelopeParts(envelope.Nonce, envelope.Ciphertext, envelope.Tag);
        if (envelope.Ciphertext.Length != envelope.Context.PayloadLength)
            throw new ArgumentException("InnerEnvelope の暗号文長が PayloadLength と一致しません。", nameof(envelope));

        int size = HeaderSize(envelope.Context, InnerMagic.Length, envelope.Ciphertext.Length);
        byte[] result = new byte[size];
        int offset = 0;
        InnerMagic.CopyTo(result);
        offset += InnerMagic.Length;
        WriteContext(result, ref offset, envelope.Context);
        envelope.Nonce.CopyTo(result, offset); offset += V4Constants.NonceSize;
        BinaryPrimitives.WriteInt32LittleEndian(result.AsSpan(offset, 4), envelope.Ciphertext.Length); offset += 4;
        envelope.Ciphertext.CopyTo(result, offset); offset += envelope.Ciphertext.Length;
        envelope.Tag.CopyTo(result, offset);
        return result;
    }

    public static V4OuterChunkEnvelope ParseOuter(ReadOnlySpan<byte> bytes)
    {
        int offset = 0;
        RequireMagic(bytes, OuterMagic, ref offset);
        V4ChunkContext context = ReadContext(bytes, ref offset);
        byte[] nonce = ReadFixed(bytes, ref offset, V4Constants.NonceSize);
        int ciphertextLength = ReadLength(bytes, ref offset, V4Constants.MaxCcmMessageLength);
        byte[] ciphertext = ReadFixed(bytes, ref offset, ciphertextLength);
        byte[] tag = ReadFixed(bytes, ref offset, V4Constants.TagSize);
        if (offset != bytes.Length) throw new InvalidDataException("OuterChunk の末尾に余分なデータがあります。");
        return new V4OuterChunkEnvelope { Context = context, Nonce = nonce, Ciphertext = ciphertext, Tag = tag };
    }

    public static V4InnerChunkEnvelope ParseInner(ReadOnlySpan<byte> bytes)
    {
        int offset = 0;
        RequireMagic(bytes, InnerMagic, ref offset);
        V4ChunkContext context = ReadContext(bytes, ref offset);
        byte[] nonce = ReadFixed(bytes, ref offset, V4Constants.NonceSize);
        int ciphertextLength = ReadLength(bytes, ref offset, V4Constants.StandardChunkSize);
        byte[] ciphertext = ReadFixed(bytes, ref offset, ciphertextLength);
        byte[] tag = ReadFixed(bytes, ref offset, V4Constants.TagSize);
        if (offset != bytes.Length) throw new InvalidDataException("InnerEnvelope の末尾に余分なデータがあります。");
        if (ciphertextLength != context.PayloadLength)
            throw new InvalidDataException("InnerEnvelope の PayloadLength が不正です。");
        return new V4InnerChunkEnvelope { Context = context, Nonce = nonce, Ciphertext = ciphertext, Tag = tag };
    }

    private static int HeaderSize(V4ChunkContext context, int magicLength, int ciphertextLength)
        => checked(magicLength + ContextSize(context) + V4Constants.NonceSize + 4 + ciphertextLength + V4Constants.TagSize);

    private static int ContextSize(V4ChunkContext context)
        => checked(2 + Encoding.UTF8.GetByteCount(context.InstanceId)
            + 2 + Encoding.UTF8.GetByteCount(context.VolumeId)
            + 2 + Encoding.UTF8.GetByteCount(context.FileId)
            + 2 + Encoding.UTF8.GetByteCount(context.FileName)
            + 2 + Encoding.UTF8.GetByteCount(context.CipherSuiteId)
            + 4 + 4 + 4 + 4 + 4 + 8 + 4);

    private static void WriteContext(byte[] output, ref int offset, V4ChunkContext context)
    {
        WriteString(output, ref offset, context.InstanceId);
        WriteString(output, ref offset, context.VolumeId);
        WriteString(output, ref offset, context.FileId);
        WriteString(output, ref offset, context.FileName);
        WriteString(output, ref offset, context.CipherSuiteId);
        BinaryPrimitives.WriteInt32LittleEndian(output.AsSpan(offset, 4), context.E2eeKeyEpoch); offset += 4;
        BinaryPrimitives.WriteInt32LittleEndian(output.AsSpan(offset, 4), context.ServerKeyEpoch); offset += 4;
        BinaryPrimitives.WriteInt32LittleEndian(output.AsSpan(offset, 4), context.FileKeyGeneration); offset += 4;
        BinaryPrimitives.WriteInt32LittleEndian(output.AsSpan(offset, 4), context.ChunkIndex); offset += 4;
        BinaryPrimitives.WriteInt32LittleEndian(output.AsSpan(offset, 4), context.Revision); offset += 4;
        BinaryPrimitives.WriteInt64LittleEndian(output.AsSpan(offset, 8), context.FileLength); offset += 8;
        BinaryPrimitives.WriteInt32LittleEndian(output.AsSpan(offset, 4), context.PayloadLength); offset += 4;
    }

    private static V4ChunkContext ReadContext(ReadOnlySpan<byte> bytes, ref int offset)
    {
        string instanceId = ReadString(bytes, ref offset);
        string volumeId = ReadString(bytes, ref offset);
        string fileId = ReadString(bytes, ref offset);
        string fileName = ReadString(bytes, ref offset);
        string cipherSuiteId = ReadString(bytes, ref offset);
        int e2ee = ReadInt32(bytes, ref offset);
        int server = ReadInt32(bytes, ref offset);
        int generation = ReadInt32(bytes, ref offset);
        int chunk = ReadInt32(bytes, ref offset);
        int revision = ReadInt32(bytes, ref offset);
        long fileLength = ReadInt64(bytes, ref offset);
        int payload = ReadInt32(bytes, ref offset);
        var context = new V4ChunkContext(instanceId, volumeId, fileId, fileName,
            fileLength, chunk, revision, e2ee, server, generation, payload, cipherSuiteId);
        context.Validate();
        return context;
    }

    private static void EnsureContextEqual(in V4ChunkContext left, in V4ChunkContext right)
    {
        if (!left.Equals(right))
            throw new CryptographicException("チャンクの暗号化コンテキストが一致しません。");
    }

    private static void ValidateEnvelopeParts(byte[] nonce, byte[] ciphertext, byte[] tag)
    {
        V4Constants.ValidateNonce(nonce);
        V4Constants.ValidateTag(tag);
        ArgumentNullException.ThrowIfNull(ciphertext);
    }

    private static void RequireMagic(ReadOnlySpan<byte> bytes, ReadOnlySpan<byte> magic, ref int offset)
    {
        if (bytes.Length < magic.Length || !bytes[..magic.Length].SequenceEqual(magic))
            throw new InvalidDataException("v4 チャンク形式の識別子が一致しません。");
        offset += magic.Length;
    }

    private static void WriteString(byte[] output, ref int offset, string value)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(value);
        if (bytes.Length > ushort.MaxValue) throw new ArgumentException("チャンクメタデータが長すぎます。");
        BinaryPrimitives.WriteUInt16LittleEndian(output.AsSpan(offset, 2), (ushort)bytes.Length); offset += 2;
        bytes.CopyTo(output, offset); offset += bytes.Length;
    }

    private static string ReadString(ReadOnlySpan<byte> bytes, ref int offset)
    {
        int length = ReadUInt16(bytes, ref offset);
        byte[] value = ReadFixed(bytes, ref offset, length);
        return Encoding.UTF8.GetString(value);
    }

    private static byte[] ReadFixed(ReadOnlySpan<byte> bytes, ref int offset, int length)
    {
        if (length < 0 || length > bytes.Length - offset)
            throw new InvalidDataException("v4 チャンクの長さが不正です。");
        byte[] value = bytes.Slice(offset, length).ToArray();
        offset += length;
        return value;
    }

    private static int ReadLength(ReadOnlySpan<byte> bytes, ref int offset, int max)
    {
        int length = ReadInt32(bytes, ref offset);
        if (length < 0 || length > max) throw new InvalidDataException("v4 チャンクの長さ上限を超えています。");
        return length;
    }

    private static int ReadUInt16(ReadOnlySpan<byte> bytes, ref int offset)
    {
        if (bytes.Length - offset < 2) throw new InvalidDataException("v4 チャンクが短すぎます。");
        int value = BinaryPrimitives.ReadUInt16LittleEndian(bytes.Slice(offset, 2)); offset += 2; return value;
    }

    private static int ReadInt32(ReadOnlySpan<byte> bytes, ref int offset)
    {
        if (bytes.Length - offset < 4) throw new InvalidDataException("v4 チャンクが短すぎます。");
        int value = BinaryPrimitives.ReadInt32LittleEndian(bytes.Slice(offset, 4)); offset += 4; return value;
    }

    private static long ReadInt64(ReadOnlySpan<byte> bytes, ref int offset)
    {
        if (bytes.Length - offset < 8) throw new InvalidDataException("v4 チャンクが短すぎます。");
        long value = BinaryPrimitives.ReadInt64LittleEndian(bytes.Slice(offset, 8)); offset += 8; return value;
    }
}
