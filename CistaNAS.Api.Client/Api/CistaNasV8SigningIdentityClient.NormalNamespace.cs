using System.Security.Cryptography;
using System.Text;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Client.Api;

public sealed partial class CistaNasV8SigningIdentityClient
{
    internal enum NormalNamespaceAction { CreateDirectory, Move, Remove }
    internal sealed record NormalNamespaceSelection(string Path, Guid NodeId, long NodeRevision,
        V8PinnedReadScope? FileScope, long CatalogRevision);

    /// <summary>Exact locally prepared signed operation. It contains no volume or
    /// communication password, and a repeated confirmation sends the same proof.</summary>
    internal sealed class NormalNamespaceDraft(CistaNasV8SigningIdentityClient client, V8OwnerVolumesSession login,
        Guid volumeId, string description, CancellationToken lifetime, Func<CancellationToken, Task<bool>> send)
    {
        internal Guid VolumeId { get; } = volumeId;
        internal string Description { get; } = description;
        internal async Task<bool> ConfirmAsync(CancellationToken ct)
        {
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(lifetime, ct);
            var stop = linked.Token;
            await client.ConfirmNormalResolvedWriterModeAsync(login, stop).ConfigureAwait(false);
            return await send(stop).ConfigureAwait(false);
        }
    }

    internal Task<NormalNamespaceDraft> PrepareNormalNamespaceActionAsync(V8OwnerVolumesSession login,
        V8OwnOwnerVolume volume, V8ContactIdentityCard card, NormalNamespaceAction action,
        NormalNamespaceSelection? source, string? destination, ReadOnlyMemory<byte> volumePassword,
        ReadOnlyMemory<byte> communicationPassword, CancellationToken loginLifetime, CancellationToken ct)
        => PrepareNormalNamespaceCoreAsync(login, volume, card, action, source, destination, volumePassword,
            communicationPassword, default, null, loginLifetime, ct);

    internal Task<NormalNamespaceDraft> PrepareNormalNamespaceActionWithCryptoAsync(V8OwnerVolumesSession login,
        V8OwnOwnerVolume volume, V8ContactIdentityCard card, NormalNamespaceAction action,
        NormalNamespaceSelection? source, string? destination, ReadOnlyMemory<byte> unlockedGroupKey,
        V8CommunicationIdentity.ScopedSigner signer, CancellationToken loginLifetime, CancellationToken ct)
        => PrepareNormalNamespaceCoreAsync(login, volume, card, action, source, destination, default, default,
            unlockedGroupKey, signer ?? throw new ArgumentNullException(nameof(signer)), loginLifetime, ct);

    private async Task<NormalNamespaceDraft> PrepareNormalNamespaceCoreAsync(V8OwnerVolumesSession login,
        V8OwnOwnerVolume volume, V8ContactIdentityCard card, NormalNamespaceAction action,
        NormalNamespaceSelection? source, string? destination, ReadOnlyMemory<byte> volumePassword,
        ReadOnlyMemory<byte> communicationPassword, ReadOnlyMemory<byte> unlockedGroupKey,
        V8CommunicationIdentity.ScopedSigner? signer, CancellationToken loginLifetime, CancellationToken ct)
    {
        RequireOwnerVolumesSession(login);
        if (!loginLifetime.CanBeCanceled || volume.Scope != GetExpectedOwnerScope(login, volume.Scope.VolumeId)
            || (signer is null ? communicationPassword.Length is < 1 or > 4096
                : unlockedGroupKey.Length != 32 || !signer.IsBoundTo(login.DeploymentId, login.Pin)) || !Enum.IsDefined(action)
            || (action == NormalNamespaceAction.CreateDirectory) != (source is null)
            || (action == NormalNamespaceAction.Remove) != (destination is null))
            throw new ArgumentException("An explicit exact normal owner namespace action is required.");
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(loginLifetime, ct);
        var stop = linked.Token;
        await ConfirmNormalResolvedWriterModeAsync(login, stop).ConfigureAwait(false);
        byte[] group = [], communication = communicationPassword.ToArray();
        try
        {
            if (signer is null)
            {
                using var unlocked = V8OwnerPasswordBootstrap.Open(volume.Scope, volume.PasswordWrap, volumePassword.Span);
                group = unlocked.Borrow().ToArray();
            }
            else group = unlockedGroupKey.ToArray();
            V8AuthenticatedNamespaceRecord Seal(string name, V8NamespaceMutation mutation)
                => signer is null ? V8NamespaceRecords.Seal(name, group, mutation, login.Pin, communication,
                    login.SigningSalt, login.SigningDerivationVersion)
                : V8NamespaceRecords.SealWithSigner(name, group, mutation, login.Pin, signer);
            var snapshot = await ListVerifiedOwnerNamespaceAsync(login, card, volume.Scope.VolumeId, volume.Scope.KeyEpoch,
                group, loginLifetime, source?.CatalogRevision ?? 0, stop).ConfigureAwait(false)
                ?? throw new InvalidDataException("A current verified namespace is required.");
            V8VerifiedNamespaceEntry? entry = null;
            if (source is not null)
            {
                entry = snapshot.Entries.SingleOrDefault(e => e.RelativePath == source.Path && e.FileScope == source.FileScope
                    && e.AuthenticatedName?.Mutation is { } m && m.NodeId == source.NodeId && m.NodeRevision == source.NodeRevision);
                if (entry?.AuthenticatedName is null)
                    throw new InvalidDataException("The authenticated source name or generation changed. Refresh the list.");
            }
            Guid? parentId = null;
            string? leaf = null;
            if (destination is not null)
            {
                string[] parts = destination.Split('/');
                if (parts.Length is < 1 or > V8NamespaceProjection.MaxDepth || Encoding.UTF8.GetByteCount(destination) > 1024
                    || parts.Any(p => p.Length == 0 || p is "." or ".." || p.Contains('\\') || p.Contains('\0')))
                    throw new ArgumentException("A full relative V8 path with existing parent directory is required.");
                leaf = parts[^1];
                string Fold(string s) => s.ToUpperInvariant().Normalize(NormalizationForm.FormC);
                if (snapshot.Entries.Any(e => e.RelativePath != source?.Path && Fold(e.RelativePath) == Fold(destination)))
                    throw new InvalidDataException("The destination already exists; no replacement or copy-delete is performed.");
                if (source?.Path == destination) throw new ArgumentException("The destination is unchanged.");
                if (parts.Length > 1)
                {
                    string parent = string.Join('/', parts[..^1]);
                    parentId = snapshot.Entries.SingleOrDefault(e => e.RelativePath == parent && e.FileScope is null)
                        ?.AuthenticatedName?.Mutation is { FileId: null, ContentGeneration: 0 } m
                        ? m.NodeId : throw new InvalidDataException("The destination parent is not a verified directory.");
                    if (entry is { FileScope: null } && (Fold(parent) == Fold(source!.Path)
                        || Fold(parent).StartsWith(Fold(source.Path) + "/", StringComparison.Ordinal)))
                        throw new InvalidDataException("A directory cannot be moved below itself.");
                }
                if (entry is { FileScope: null })
                {
                    string prefix = source!.Path + "/";
                    if (snapshot.Entries.Where(e => e.RelativePath.StartsWith(prefix, StringComparison.Ordinal))
                        .Any(e => (destination + e.RelativePath[source.Path.Length..]).Split('/').Length > V8NamespaceProjection.MaxDepth
                            || Encoding.UTF8.GetByteCount(destination + e.RelativePath[source.Path.Length..]) > 1024))
                        throw new InvalidDataException("The directory's descendants exceed the supported path bounds.");
                }
            }
            Guid operation = Guid.NewGuid();
            var id = volume.Scope.VolumeId;
            stop.ThrowIfCancellationRequested();
            if (action == NormalNamespaceAction.CreateDirectory)
            {
                if (snapshot.Entries.Count >= V8NamespaceProjection.MaxEntries
                    || !await IsNamedOwnerNestedDirectoryAvailableAsync(login, stop).ConfigureAwait(false))
                    throw new InvalidDataException("The directory capability or namespace capacity is unavailable.");
                var signed = Seal(leaf!, new(volume.Scope.DeploymentId, id, operation, parentId,
                    null, volume.Scope.KeyEpoch, 1, 0, operation));
                return new(this, login, id, $"フォルダー作成: {destination}", loginLifetime, token => parentId is null
                    ? CreateVerifiedOwnerRootDirectoryAsync(login, signed, loginLifetime, token)
                    : CreateVerifiedOwnerNestedDirectoryAsync(login, signed, loginLifetime, token));
            }
            var previous = entry!.AuthenticatedName!;
            if (action == NormalNamespaceAction.Move)
            {
                bool file = entry.FileScope is not null;
                if (!(file ? await IsOwnerFileMoveAvailableAsync(login, stop).ConfigureAwait(false)
                    : await IsOwnerDirectoryMutationAvailableAsync(login, stop).ConfigureAwait(false)))
                    throw new InvalidDataException("The exact move capability is unavailable.");
                var proposed = Seal(leaf!, previous.Mutation with
                {
                    ParentNodeId = parentId, NodeRevision = checked(previous.Mutation.NodeRevision + 1),
                    ContentGeneration = entry.FileScope?.ContentGeneration ?? 0, OperationId = operation,
                    PreviousNameSha256 = V8NamespaceRecords.PreviousNameDigest(previous), IsReplacement = false,
                });
                return new(this, login, id, $"移動・名前変更: {source!.Path} → {destination}", loginLifetime, token => file
                    ? MoveVerifiedOwnerFileAsync(login, previous, proposed, loginLifetime, token)
                    : MoveVerifiedOwnerDirectoryAsync(login, previous, proposed, loginLifetime, token));
            }
            if (entry.FileScope is { } current)
            {
                if (!await IsOwnerFileUnlinkAvailableAsync(login, stop).ConfigureAwait(false))
                    throw new InvalidDataException("The exact file removal capability is unavailable.");
                var proof = signer is null
                    ? V8NamespaceRecords.SealFileUnlink(previous, current.ContentGeneration, operation,
                        login.Pin, communication, login.SigningSalt, login.SigningDerivationVersion)
                    : V8NamespaceRecords.SealFileUnlinkWithSigner(previous, current.ContentGeneration, operation, login.Pin, signer);
                return new(this, login, id, $"ファイル削除: {source!.Path}（世代 {current.ContentGeneration}）", loginLifetime,
                    token => UnlinkVerifiedOwnerFileAsync(login, proof, loginLifetime, token));
            }
            if (snapshot.Entries.Any(e => e.RelativePath.StartsWith(source!.Path + "/", StringComparison.Ordinal)))
                throw new InvalidDataException("The directory must be empty. Recursive removal is not available.");
            if (!await IsOwnerDirectoryMutationAvailableAsync(login, stop).ConfigureAwait(false))
                throw new InvalidDataException("The exact directory removal capability is unavailable.");
            var unlink = signer is null
                ? V8NamespaceRecords.SealDirectoryUnlink(previous, operation, login.Pin,
                    communication, login.SigningSalt, login.SigningDerivationVersion)
                : V8NamespaceRecords.SealDirectoryUnlinkWithSigner(previous, operation, login.Pin, signer);
            return new(this, login, id, $"空フォルダー削除: {source!.Path}", loginLifetime,
                token => UnlinkVerifiedOwnerDirectoryAsync(login, unlink, loginLifetime, token));
        }
        finally { CryptographicOperations.ZeroMemory(group); CryptographicOperations.ZeroMemory(communication); }
    }
}
