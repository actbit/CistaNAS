using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace CistaNAS.Shared.Crypto.V8;

/// <summary>Compact fields for inclusion inside independently authenticated file metadata.
/// This is not itself an authenticated wire response or a substitute for a scope pin.</summary>
public sealed record V8ReadLayoutCommitment(V8PinnedReadScope Scope, long PlaintextLength,
    int ChunkSize, string FileSaltHex, string OrderedChunksSha256);

/// <summary>Checks a full ordered manifest against one digest in authenticated metadata.
/// This avoids requiring every chunk hash to be stored inside the encrypted metadata blob.</summary>
public static class V8ReadManifestCommitment
{
    private const int Sha256Bytes = 32;
    private static ReadOnlySpan<byte> Domain => "CistaNAS/v8/read-manifest-sha256/v1\0"u8;

    private static readonly JsonSerializerOptions VerifiedLayoutJson = new()
    {
        MaxDepth = 8,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        AllowDuplicateProperties = false,
    };

    /// <summary>Opens a layout whose ciphertext was independently verified against the
    /// expected file generation. This is the bounded V8 full-save layout, not a general
    /// metadata decoder, login authority, or mount operation.</summary>
    public static V8AuthenticatedFileReadDescriptor OpenVerifiedLayout(V8PinnedReadScope expectedScope,
        byte[] authenticatedEncryptedLayout, V8FileDekRecord dek, byte[] groupKey,
        IReadOnlyList<V8PinnedChunkMetadata> manifest)
    {
        ArgumentNullException.ThrowIfNull(expectedScope);
        if (authenticatedEncryptedLayout is not { Length: > 0 and <= 4096 })
            throw new InvalidDataException("The verified V8 read layout is out of bounds.");
        byte[] key = V8FileDekRecords.Unwrap(dek, groupKey, expectedScope.File);
        try
        {
            // The existing full-save layout uses the metadata domain, distinct from file chunks.
            byte[] clear = E2eeCrypto.DecryptStrictPinnedChunk(authenticatedEncryptedLayout, key, int.MaxValue, 0);
            try
            {
                var layout = JsonSerializer.Deserialize<V8ReadLayoutCommitment>(clear, VerifiedLayoutJson)
                    ?? throw new InvalidDataException("The V8 read commitment is empty.");
                return Bind(expectedScope, layout, dek, manifest);
            }
            catch (JsonException ex) { throw new InvalidDataException("The V8 read commitment is malformed.", ex); }
            finally { CryptographicOperations.ZeroMemory(clear); }
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    /// <summary>Make a commitment for authenticated metadata using the exact uploaded chunk bytes' digests.
    /// The caller must authenticate the returned header and bind it to the authoritative generation.</summary>
    public static V8ReadLayoutCommitment Create(V8PinnedReadScope scope, long length, int chunkSize,
        string fileSaltHex, IReadOnlyList<V8PinnedChunkMetadata> manifest)
    {
        var snapshot = Snapshot(scope, length, chunkSize, manifest);
        var salt = Decode(fileSaltHex, E2eeCrypto.SaltSize);
        return new(scope, length, chunkSize, Convert.ToHexString(salt),
            Convert.ToHexString(Calculate(scope, length, chunkSize, salt, snapshot)));
    }

    /// <summary>Bind independently authenticated compact metadata to the expected scope and a fetched
    /// manifest before a pinned reader can consume it. The caller must already have authenticated the header.</summary>
    public static V8AuthenticatedFileReadDescriptor Bind(V8PinnedReadScope expectedScope,
        V8ReadLayoutCommitment authenticatedHeader, V8FileDekRecord dek,
        IReadOnlyList<V8PinnedChunkMetadata> manifest)
    {
        ArgumentNullException.ThrowIfNull(expectedScope);
        ArgumentNullException.ThrowIfNull(authenticatedHeader);
        if (authenticatedHeader.Scope != expectedScope || !V8FileDekRecords.MatchesForStorage(dek, expectedScope.File))
            throw new InvalidDataException("The V8 read commitment does not belong to the expected file generation.");
        var snapshot = Snapshot(expectedScope, authenticatedHeader.PlaintextLength, authenticatedHeader.ChunkSize, manifest);
        var salt = Decode(authenticatedHeader.FileSaltHex, E2eeCrypto.SaltSize);
        var expectedDigest = Decode(authenticatedHeader.OrderedChunksSha256, Sha256Bytes);
        var actual = Calculate(expectedScope, authenticatedHeader.PlaintextLength, authenticatedHeader.ChunkSize, salt, snapshot);
        if (!CryptographicOperations.FixedTimeEquals(expectedDigest, actual))
            throw new InvalidDataException("The fetched V8 manifest does not match its authenticated commitment.");
        return new(expectedScope, dek with { EncodedEnvelope = dek.EncodedEnvelope.ToArray() },
            authenticatedHeader.PlaintextLength, authenticatedHeader.ChunkSize, Convert.ToHexString(salt),
            Array.AsReadOnly(snapshot));
    }

    private static V8PinnedChunkMetadata[] Snapshot(V8PinnedReadScope scope, long length, int chunkSize,
        IReadOnlyList<V8PinnedChunkMetadata> manifest)
    {
        if (scope?.File is not { } file || file.DeploymentId == Guid.Empty || file.VolumeId == Guid.Empty
            || file.FileId == Guid.Empty || file.KeyEpoch < 1 || scope.ContentGeneration < 1
            || length is < 0 or > E2eeCrypto.MaxPlainSize
            || chunkSize is < V8PinnedFileReader.MinChunkBytes or > V8PinnedFileReader.MaxChunkBytes)
            throw new InvalidDataException("Invalid V8 manifest scope or geometry.");
        long count = Math.Max(1L, (length + chunkSize - 1) / chunkSize);
        if (manifest is null || count > V8PinnedFileReader.MaxManifestChunks || manifest.Count != count)
            throw new InvalidDataException("Invalid V8 manifest size.");
        var copied = new V8PinnedChunkMetadata[(int)count];
        for (int i = 0; i < copied.Length; i++)
        {
            if (manifest[i] is not { } row || row.Ordinal != i || row.Revision < 0)
                throw new InvalidDataException("Invalid V8 manifest entry.");
            copied[i] = row;
        }
        return copied;
    }

    private static byte[] Calculate(V8PinnedReadScope scope, long length, int chunkSize, byte[] salt,
        V8PinnedChunkMetadata[] chunks)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData(Domain);
        Span<byte> prefix = stackalloc byte[16 * 3 + 4 + 8 + 8 + 4 + 4];
        scope.File.DeploymentId.TryWriteBytes(prefix, bigEndian: true, out _);
        scope.File.VolumeId.TryWriteBytes(prefix[16..], bigEndian: true, out _);
        scope.File.FileId.TryWriteBytes(prefix[32..], bigEndian: true, out _);
        BinaryPrimitives.WriteInt32BigEndian(prefix[48..], scope.File.KeyEpoch);
        BinaryPrimitives.WriteInt64BigEndian(prefix[52..], scope.ContentGeneration);
        BinaryPrimitives.WriteInt64BigEndian(prefix[60..], length);
        BinaryPrimitives.WriteInt32BigEndian(prefix[68..], chunkSize);
        BinaryPrimitives.WriteInt32BigEndian(prefix[72..], chunks.Length);
        hash.AppendData(prefix);
        hash.AppendData(salt);
        Span<byte> index = stackalloc byte[8];
        foreach (var chunk in chunks)
        {
            BinaryPrimitives.WriteInt32BigEndian(index, chunk.Ordinal);
            BinaryPrimitives.WriteInt32BigEndian(index[4..], chunk.Revision);
            hash.AppendData(index);
            hash.AppendData(Decode(chunk.CiphertextSha256, Sha256Bytes));
        }
        return hash.GetHashAndReset();
    }

    private static byte[] Decode(string? hex, int bytes)
    {
        if (hex?.Length != bytes * 2) throw new InvalidDataException("Invalid V8 manifest hex length.");
        try { return Convert.FromHexString(hex); }
        catch (FormatException) { throw new InvalidDataException("Invalid V8 manifest hex."); }
    }
}
