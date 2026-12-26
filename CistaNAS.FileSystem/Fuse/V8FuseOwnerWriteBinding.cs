using System.Security.Cryptography;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.FileSystem.Fuse;

/// <summary>Isolated owner-to-HTTPS bridge only. No CLI flags, named catalog, or FUSE
/// backend registration until generation discovery and ordinary path semantics exist.</summary>
internal static class V8FuseOwnerWriteBinding
{
    // The existing admitted whole-file wire permits four chunks.
    internal const int MaxPlaintextBytes = 4 * CistaNasV8SigningIdentityClient.OwnerFilePlainChunkLimit;

    internal static async Task<V8FuseWriteCoordinator> OpenIsolatedAsync(bool privateIsolatedDirectIoRequested,
        CistaNasV8SigningIdentityClient client, V8OwnerVolumesSession owner, V8OwnOwnerVolume volume,
        V8PinnedReadScope target, V8PinnedFileReader? verifiedBaseline,
        Func<CancellationToken, ValueTask<byte[]>> readOwnedPassphrase, CancellationToken loginLifetime,
        CancellationToken ct = default,
        Func<CancellationToken, ValueTask<byte[]>>? readOwnedCommunicationPassphrase = null,
        Action<long, int>? onCommitted = null, string? createRootName = null, Guid? createParentNodeId = null, bool createDeeper = false, bool createNested = false)
    {
        if (!privateIsolatedDirectIoRequested)
            throw new NotSupportedException("V8 FUSE writes are limited to an explicitly private direct-I/O fixture.");
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(owner);
        ArgumentNullException.ThrowIfNull(volume);
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(readOwnedPassphrase);
        if (!loginLifetime.CanBeCanceled || target.File is not { } file || file.FileId == Guid.Empty
            || target.ContentGeneration is < 0 or long.MaxValue
            || volume.Scope.DeploymentId != owner.DeploymentId || volume.Scope.OwnerId != owner.OwnerId
            || file.DeploymentId != owner.DeploymentId || file.VolumeId != volume.Scope.VolumeId
            || file.KeyEpoch != volume.Scope.KeyEpoch
            || (target.ContentGeneration == 0 ? verifiedBaseline is not null : verifiedBaseline?.Scope != target))
            throw new ArgumentException("A privately bound owner file and exact authenticated baseline are required.");
        using var acquisition = CancellationTokenSource.CreateLinkedTokenSource(ct, loginLifetime);
        acquisition.Token.ThrowIfCancellationRequested();
        bool signed = readOwnedCommunicationPassphrase is not null;
        if (createDeeper && createNested || (createDeeper || createNested) && createParentNodeId is null || createParentNodeId == Guid.Empty || createParentNodeId is not null && createRootName is null
            || createRootName is not null && (!signed || target.ContentGeneration != 0 || createRootName.Contains('/')))
            throw new ArgumentException("Named creation requires an explicit signed generation-one operation.");
        if (createRootName is not null && !(createParentNodeId is null
            ? await client.IsNamedOwnerRootSaveAvailableAsync(owner, acquisition.Token)
            : createNested ? await client.IsNamedOwnerNestedSaveAvailableAsync(owner, acquisition.Token)
            : createDeeper ? await client.IsNamedOwnerDeeperSaveAvailableAsync(owner, acquisition.Token)
            : await client.IsNamedOwnerChildSaveAvailableAsync(owner, acquisition.Token)))
            throw new NotSupportedException("The isolated root-create capability is not available.");
        if (!(signed
                ? await client.IsSignedOwnerFileSaveAvailableAsync(owner, acquisition.Token)
                : await client.IsOwnerFileSaveAvailableAsync(owner, acquisition.Token)))
            throw new NotSupportedException("The isolated V8 owner write capability is not available.");
        if (verifiedBaseline is { Length: > MaxPlaintextBytes })
            throw new V8FuseWriteLimitException();

        byte[] initial = new byte[(int)(verifiedBaseline?.Length ?? 0)];
        try
        {
            if (verifiedBaseline is { Length: 0 })
                await verifiedBaseline.ReadAsync(0, Memory<byte>.Empty, acquisition.Token);
            for (int offset = 0; offset < initial.Length;)
            {
                int count = Math.Min(V8PinnedFileReader.MaxReadBytes, initial.Length - offset);
                if (await verifiedBaseline!.ReadAsync(offset, initial.AsMemory(offset, count), acquisition.Token) != count)
                    throw new InvalidDataException("The authenticated V8 baseline ended early.");
                offset += count;
            }
            acquisition.Token.ThrowIfCancellationRequested();
            return new(MaxPlaintextBytes, initial, target.ContentGeneration, loginLifetime, FreezeAsync);
        }
        finally { CryptographicOperations.ZeroMemory(initial); }

        async Task<Func<CancellationToken, Task<long>>> FreezeAsync(ReadOnlyMemory<byte> image,
            long expected, Guid saveId, CancellationToken stop)
        {
            // The bridge gets the same owned array from the coordinator's private RAM buffer.
            // Read it through a nonwritable view (the coordinator holds its serialization gate).
            if (!System.Runtime.InteropServices.MemoryMarshal.TryGetArray(image, out ArraySegment<byte> segment))
                throw new InvalidOperationException("A private volatile staging image is required.");
            byte[] secret = await readOwnedPassphrase(stop);
            byte[]? signingSecret = null;
            CistaNasV8SigningIdentityClient.OwnerFileSaveDraft draft;
            try
            {
                using var plaintext = new MemoryStream(segment.Array!, segment.Offset, segment.Count, writable: false);
                if (readOwnedCommunicationPassphrase is not null)
                    signingSecret = await readOwnedCommunicationPassphrase(stop);
                if (createRootName is not null && expected == 0)
                    draft = createParentNodeId is { } parent
                        ? await client.PrepareNamedOwnerChildFileAsync(owner, volume, file, saveId, parent, createRootName,
                            plaintext, segment.Count, secret, signingSecret!, loginLifetime, stop, deeper: createDeeper, nested: createNested)
                        : await client.PrepareNamedOwnerRootFileAsync(owner, volume, file, saveId, createRootName,
                            plaintext, segment.Count, secret, signingSecret!, loginLifetime, stop);
                else
                {
                    draft = await client.PrepareOwnerFileFromStreamAsync(owner, volume, file, saveId,
                        expected, plaintext, segment.Count, secret, loginLifetime, stop);
                    if (signingSecret is not null)
                        draft = client.SignPreparedOwnerFileSave(owner, draft, signingSecret, loginLifetime);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(secret);
                if (signingSecret is not null) CryptographicOperations.ZeroMemory(signingSecret);
            }

            bool admitted = false;
            int nextChunk = 0;
            return async token =>
            {
                if (!admitted)
                {
                    await client.BeginOwnerFileSaveAsync(owner, draft, loginLifetime, token);
                    admitted = true;
                }
                while (nextChunk < draft.ChunkCount)
                {
                    await client.StageOwnerFileChunkAsync(owner, draft, nextChunk, loginLifetime, token);
                    nextChunk++;
                }
                long generation = (await client.CommitOwnerFileSaveAsync(owner, draft, loginLifetime, token)).Generation;
                if (generation == expected + 1) onCommitted?.Invoke(generation, segment.Count);
                return generation;
            };
        }
    }
}
