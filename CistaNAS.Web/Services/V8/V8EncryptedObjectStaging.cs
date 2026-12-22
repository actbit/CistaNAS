using System.Security.Cryptography;
using System.Text.Json.Serialization;
using Amazon.S3;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Storage;

namespace CistaNAS.Web.Services.V8;

internal sealed record V8EncryptedChunk(byte[] Ciphertext, int Length, byte[] Sha256);
internal sealed record V8StagedObjectReference(int Ordinal, int Length, byte[] Sha256);
internal sealed record V8StagedObjectManifest(Guid SaveId, V8StagedObjectReference[] Chunks)
{
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public byte[]? NamedCreateSha256 { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public Guid? InitialNameSaveId { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? InitialNameGeneration { get; init; }

    internal bool HasAnyNameLineage =>
        NamedCreateSha256 is not null || InitialNameSaveId is not null || InitialNameGeneration is not null;

    internal const int MaxChunks = 4;
    internal const int MaxChunkBytes = 1024 * 1024;

    internal static bool IsValid(V8StagedObjectManifest? manifest)
    {
        if (manifest is not { SaveId: var saveId, Chunks.Length: >= 1 and <= MaxChunks } || saveId == Guid.Empty
            || (manifest.HasAnyNameLineage && (manifest.NamedCreateSha256 is not { Length: 32 }
                || manifest.InitialNameSaveId is null || manifest.InitialNameSaveId == Guid.Empty
                || manifest.InitialNameGeneration != 1)))
            return false;

        for (int i = 0; i < manifest.Chunks.Length; i++)
            if (manifest.Chunks[i] is not { Length: >= 1 and <= MaxChunkBytes, Sha256.Length: 32 } r || r.Ordinal != i)
                return false;
        return true;
    }

    internal string Key(V8FileDekContext scope, int index) => ObjectKey(scope, SaveId, index);

    internal static string ObjectKey(V8FileDekContext scope, Guid saveId, int index) =>
        FormattableString.Invariant($"v8/objects/{scope.DeploymentId:N}/{scope.VolumeId:N}/{scope.FileId:N}/{saveId:N}/{index:D2}");
}

internal sealed record V8StagedSaveResult(V8DescriptorWriteResult Status, long? OriginalGeneration);
internal sealed record V8StagedEncryptedFile(V8FileDescriptor Descriptor, IReadOnlyList<byte[]> Chunks);

/// <summary>Internal bounded ciphertext stage/publish with durable receipts. No object reclamation or HTTP.</summary>
internal sealed class V8EncryptedObjectStaging(V8FileDescriptorStore descriptors, IStorageProvider storage)
{
    internal async Task<V8StagedSaveResult> StageAndPublishAsync(V8FileDekContext scope, string authenticatedOwner,
        Guid saveId, long expectedGeneration, byte[] encryptedMetadata, V8FileDekRecord dek, IReadOnlyList<V8EncryptedChunk> chunks,
        CancellationToken ct = default)
    {
        if (!storage.SupportsImmutableCreate)
            throw new NotSupportedException("Immutable encrypted object staging is not enabled.");
        int count = chunks?.Count ?? 0;
        if (scope is null || saveId == Guid.Empty || string.IsNullOrWhiteSpace(authenticatedOwner)
            || authenticatedOwner.Length > 256 || dek?.EncodedEnvelope is not { Length: >= 1 and <= 128 }
            || encryptedMetadata is not { Length: >= 1 and <= V8FileDescriptorStore.MaxEncryptedMetadataBytes }
            || expectedGeneration is < 0 or long.MaxValue
            || chunks is null || count is < 1 or > V8StagedObjectManifest.MaxChunks)
            return new(V8DescriptorWriteResult.Invalid, null);

        encryptedMetadata = encryptedMetadata.ToArray();
        dek = dek with { EncodedEnvelope = dek.EncodedEnvelope.ToArray() };
        if (!V8FileDekRecords.MatchesForStorage(dek, scope)) return new(V8DescriptorWriteResult.Invalid, null);

        var inputs = new byte[count][];
        var refs = new V8StagedObjectReference[count];
        for (int i = 0; i < count; i++)
        {
            if (chunks[i] is not { Length: >= 1 and <= V8StagedObjectManifest.MaxChunkBytes,
                    Ciphertext: { } ciphertext, Sha256.Length: 32 } supplied || ciphertext.Length != supplied.Length)
                return new(V8DescriptorWriteResult.Invalid, null);
            inputs[i] = ciphertext.ToArray();
            var hash = supplied.Sha256.ToArray();
            if (!SHA256.HashData(inputs[i]).AsSpan().SequenceEqual(hash))
                return new(V8DescriptorWriteResult.Invalid, null);
            refs[i] = new(i, inputs[i].Length, hash);
        }

        var manifest = new V8StagedObjectManifest(saveId, refs);
        var intent = V8SaveOperationIntent.Create(scope, authenticatedOwner, expectedGeneration,
            encryptedMetadata, dek, manifest);
        // Bind the ID to this intent in a short transaction before deriving any storage key.
        // A matching completed receipt short-circuits with no storage operation.
        var eligible = await descriptors.ReserveAsync(intent, ct);
        if (eligible != V8DescriptorWriteResult.Written) return Result(eligible, expectedGeneration);
        foreach (var reference in refs)
        {
            string key = manifest.Key(scope, reference.Ordinal);
            using var source = new MemoryStream(inputs[reference.Ordinal], writable: false);
            Exception? uncertainWrite = null;
            try
            {
                // A conflict is not success until this exact immutable object is read back.
                _ = await storage.TryCreateImmutableAsync(key, source, ct);
            }
            catch (Exception ex) when (!ct.IsCancellationRequested
                && ex is IOException or HttpRequestException or AmazonS3Exception)
            {
                uncertainWrite = ex;
            }
            try { _ = await ReadVerifiedChunkAsync(storage, key, reference, ct); }
            catch (Exception ex) when (uncertainWrite is not null && ex is not OperationCanceledException)
            {
                throw new IOException("An uncertain V8 object write could not be reconciled.", new AggregateException(uncertainWrite, ex));
            }
        }

        // No cloud or filesystem I/O under the database lock. Failed CAS can leave unreferenced
        // ciphertext. Future cleanup must coordinate with all live saves and retained readers.
        return Result(await descriptors.PublishVerifiedAsync(scope, authenticatedOwner, expectedGeneration,
            encryptedMetadata, dek, manifest, ct), expectedGeneration);
    }

    private static V8StagedSaveResult Result(V8DescriptorWriteResult status, long expectedGeneration)
        => new(status, status is V8DescriptorWriteResult.Written or V8DescriptorWriteResult.AlreadyWritten
            ? expectedGeneration + 1 : null);

    internal async Task<V8StagedEncryptedFile?> ReadOwnAsync(V8FileDekContext scope, string authenticatedOwner,
        long expectedGeneration, CancellationToken ct = default)
    {
        var descriptor = await descriptors.ReadCommittedOwnAsync(scope, authenticatedOwner, expectedGeneration, ct);
        if (descriptor?.Manifest is not { } manifest) return null;
        var results = new byte[manifest.Chunks.Length][];
        foreach (var reference in manifest.Chunks)
            results[reference.Ordinal] = await ReadVerifiedChunkAsync(storage, manifest.Key(scope, reference.Ordinal), reference, ct);
        return new(descriptor, results);
    }

    internal static async Task<byte[]> ReadVerifiedChunkAsync(IStorageProvider storage, string key,
        V8StagedObjectReference reference, CancellationToken ct)
    {
        byte[] bytes = new byte[reference.Length];
        // The publicly visible MemoryStream is fixed-capacity, so a mis-sized object cannot
        // silently grow the readback allocation. Its logical length starts at zero.
        using var sink = new MemoryStream(bytes, writable: true);
        sink.SetLength(0);
        if (!await storage.CopyToAsync(key, sink, ct) || sink.Length != reference.Length
            || !SHA256.HashData(bytes).AsSpan().SequenceEqual(reference.Sha256))
            throw new IOException("A V8 staged object was missing or did not match its size and digest.");
        return bytes;
    }
}
