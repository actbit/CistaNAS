using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Client.Api;

public sealed partial class CistaNasV8SigningIdentityClient
{
    // A first chunk includes its salt as well as the ordinary nonce and tag.
    internal const int OwnerFilePlainChunkLimit =
        MaxOwnerSaveChunkBytes - E2eeCrypto.ChunkOverhead - E2eeCrypto.SaltSize;

    /// <summary>Prepares a bounded full replacement locally from a stable caller-owned stream.
    /// The caller owns stream disposal and may clear the passphrase as soon as this call returns.
    /// No network request, plaintext file, or clear keys are retained by the resulting draft.</summary>
    internal Task<OwnerFileSaveDraft> PrepareOwnerFileFromStreamAsync(V8OwnerVolumesSession login,
        V8OwnOwnerVolume volume, V8FileDekContext file, Guid saveId, long expectedGeneration,
        Stream plaintext, long length, ReadOnlySpan<byte> volumePassphraseUtf8,
        CancellationToken loginLifetime, CancellationToken ct = default,
        int chunkSize = OwnerFilePlainChunkLimit)
        => PrepareOwnerFileCore(login, volume, file, saveId, expectedGeneration, plaintext, length,
            volumePassphraseUtf8, loginLifetime, ct, chunkSize);

    /// <summary>Prepares a first-generation named file at the locally chosen volume root.
    /// No server-provided parent, plaintext name or signed operation is reused across logins.</summary>
    internal Task<OwnerFileSaveDraft> PrepareNamedOwnerRootFileAsync(V8OwnerVolumesSession login,
        V8OwnOwnerVolume volume, string displayName, Stream plaintext, long length,
        ReadOnlySpan<byte> volumePassphraseUtf8, ReadOnlySpan<byte> communicationPassphraseUtf8,
        CancellationToken loginLifetime, CancellationToken ct = default, int chunkSize = OwnerFilePlainChunkLimit)
    {
        ArgumentNullException.ThrowIfNull(volume);
        var scope = volume.Scope;
        return PrepareNamedOwnerRootFileAsync(login, volume,
            new(scope.DeploymentId, scope.VolumeId, Guid.NewGuid(), scope.KeyEpoch), Guid.NewGuid(),
            displayName, plaintext, length, volumePassphraseUtf8, communicationPassphraseUtf8, loginLifetime, ct, chunkSize);
    }

    // The filesystem has already allocated the file identity and the one freeze operation.
    // Replays reuse the complete sealed draft, not this constructor.
    internal Task<OwnerFileSaveDraft> PrepareNamedOwnerRootFileAsync(V8OwnerVolumesSession login,
        V8OwnOwnerVolume volume, V8FileDekContext file, Guid saveId, string displayName, Stream plaintext, long length,
        ReadOnlySpan<byte> volumePassphraseUtf8, ReadOnlySpan<byte> communicationPassphraseUtf8,
        CancellationToken loginLifetime, CancellationToken ct = default, int chunkSize = OwnerFilePlainChunkLimit)
    {
        ArgumentNullException.ThrowIfNull(displayName);
        return PrepareOwnerFileCore(login, volume, file, saveId, 0, plaintext, length,
            volumePassphraseUtf8, loginLifetime, ct, chunkSize, displayName, communicationPassphraseUtf8);
    }

    /// <summary>New file under the independently verified stable root-directory node ID.</summary>
    internal Task<OwnerFileSaveDraft> PrepareNamedOwnerChildFileAsync(V8OwnerVolumesSession login,
        V8OwnOwnerVolume volume, V8FileDekContext file, Guid saveId, Guid verifiedParent, string leaf, Stream plaintext,
        long length, ReadOnlySpan<byte> volumePassphraseUtf8, ReadOnlySpan<byte> communicationPassphraseUtf8,
        CancellationToken loginLifetime, CancellationToken ct = default, int chunkSize = OwnerFilePlainChunkLimit,
        bool deeper = false, bool nested = false)
    {
        ArgumentNullException.ThrowIfNull(leaf);
        if (verifiedParent == Guid.Empty) throw new ArgumentException("The verified root directory identity is required.");
        return PrepareOwnerFileCore(login, volume, file, saveId, 0, plaintext, length,
            volumePassphraseUtf8, loginLifetime, ct, chunkSize, leaf, communicationPassphraseUtf8, verifiedParent, deeper, nested);
    }

    private Task<OwnerFileSaveDraft> PrepareOwnerFileCore(V8OwnerVolumesSession login,
        V8OwnOwnerVolume volume, V8FileDekContext file, Guid saveId, long expectedGeneration,
        Stream plaintext, long length, ReadOnlySpan<byte> volumePassphraseUtf8,
        CancellationToken loginLifetime, CancellationToken ct, int chunkSize,
        string? rootName = null, ReadOnlySpan<byte> communicationPassphrase = default, Guid? parentNodeId = null, bool deeper = false, bool nested = false)
    {
        ArgumentNullException.ThrowIfNull(volume);
        ArgumentNullException.ThrowIfNull(file);
        ArgumentNullException.ThrowIfNull(plaintext);
        var expected = GetExpectedOwnerScope(login, file.VolumeId);
        if (volume.Scope != expected || file.DeploymentId != expected.DeploymentId
            || file.KeyEpoch != expected.KeyEpoch || file.FileId == Guid.Empty || saveId == Guid.Empty
            || expectedGeneration is < 0 or long.MaxValue || !loginLifetime.CanBeCanceled)
            throw new ArgumentException("The input must match a bound V8 owner volume, file and login.");
        if (chunkSize is < V8PinnedFileReader.MinChunkBytes or > OwnerFilePlainChunkLimit
            || !plaintext.CanRead || length < 0 || length > (long)chunkSize * MaxOwnerSaveChunks)
            throw new ArgumentException("The source is outside the finite V8 save bounds.");
        ct.ThrowIfCancellationRequested();
        loginLifetime.ThrowIfCancellationRequested();

        using var unlocked = V8OwnerPasswordBootstrap.Open(expected, volume.PasswordWrap, volumePassphraseUtf8);
        byte[] groupKey = unlocked.Borrow().ToArray();
        byte[] fileKey = E2eeCrypto.GenerateMasterKey();
        V8FileDekRecord dek;
        V8AuthenticatedNamespaceRecord? nameRecord = null;
        byte[]? signingSecret = null;
        try
        {
            dek = V8FileDekRecords.Wrap(fileKey, groupKey, file);
            if (rootName is not null)
            {
                if (communicationPassphrase.Length is < 1 or > 4096)
                    throw new ArgumentException("An explicit bounded V8 communication password is required.");
                nameRecord = V8NamespaceRecords.Seal(rootName, groupKey,
                    new(file.DeploymentId, file.VolumeId, Guid.NewGuid(), parentNodeId, file.FileId,
                        file.KeyEpoch, 1, 1, saveId), login.Pin, communicationPassphrase, login.SigningSalt,
                    login.SigningDerivationVersion);
                signingSecret = communicationPassphrase.ToArray();
            }
        }
        catch
        {
            CryptographicOperations.ZeroMemory(fileKey);
            throw;
        }
        finally { CryptographicOperations.ZeroMemory(groupKey); }
        return PrepareAsync(login, file, saveId, expectedGeneration, plaintext, length, chunkSize,
            dek, fileKey, loginLifetime, ct, nameRecord, signingSecret, deeper, nested);
    }

    private async Task<OwnerFileSaveDraft> PrepareAsync(V8OwnerVolumesSession login, V8FileDekContext file,
        Guid saveId, long expectedGeneration, Stream plaintext, long length, int chunkSize,
        V8FileDekRecord dek, byte[] fileKey, CancellationToken loginLifetime, CancellationToken ct,
        V8AuthenticatedNamespaceRecord? nameRecord, byte[]? signingSecret, bool deeper, bool nested)
    {
        try
        {
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(loginLifetime, ct);
            var token = linked.Token;
            token.ThrowIfCancellationRequested();
            // Empty files still publish one authenticated ordinal with a salt, nonce and tag.
            int count = (int)Math.Max(1L, (length + chunkSize - 1) / chunkSize);
            var ciphertext = new byte[count][];
            var metadata = new V8PinnedChunkMetadata[count];
            byte[] salt = RandomNumberGenerator.GetBytes(E2eeCrypto.SaltSize);
            long bytesLeft = length;
            for (int ordinal = 0; ordinal < count; ordinal++)
            {
                int take = (int)Math.Min(bytesLeft, chunkSize);
                byte[] clear = new byte[take];
                try
                {
                    await plaintext.ReadExactlyAsync(clear, token).ConfigureAwait(false);
                    token.ThrowIfCancellationRequested();
                    ciphertext[ordinal] = E2eeCrypto.EncryptChunk(clear, fileKey, ordinal, salt,
                        isFirstChunk: ordinal == 0, algorithm: "chacha20-poly1305");
                }
                finally { CryptographicOperations.ZeroMemory(clear); }
                metadata[ordinal] = new(ordinal, 0, Convert.ToHexString(SHA256.HashData(ciphertext[ordinal])));
                bytesLeft -= take;
            }
            byte[] trailing = new byte[1];
            try
            {
                if (await plaintext.ReadAsync(trailing, token).ConfigureAwait(false) != 0)
                    throw new InvalidDataException("The V8 source is longer than the declared file length.");
            }
            finally { CryptographicOperations.ZeroMemory(trailing); }
            var layout = V8ReadManifestCommitment.Create(new(file, expectedGeneration + 1),
                length, chunkSize, Convert.ToHexString(salt), metadata);
            byte[] clearLayout = JsonSerializer.SerializeToUtf8Bytes(layout);
            try
            {
                byte[] opaque = E2eeCrypto.EncryptChunk(clearLayout, fileKey, int.MaxValue, [],
                    isFirstChunk: false, algorithm: "chacha20-poly1305");
                token.ThrowIfCancellationRequested();
                var draft = PrepareOwnerFileSave(login, file, saveId, expectedGeneration, opaque, dek, ciphertext);
                return nameRecord is null ? draft : draft.WithLocalSignature(signingSecret!, token, nameRecord, deeper, nested);
            }
            finally { CryptographicOperations.ZeroMemory(clearLayout); }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(fileKey);
            if (signingSecret is not null) CryptographicOperations.ZeroMemory(signingSecret);
        }
    }
}
