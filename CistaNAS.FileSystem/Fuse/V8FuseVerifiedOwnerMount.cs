using System.Collections.Concurrent;
using System.Security.Cryptography;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.FileSystem.Fuse;

/// <summary>Explicit private Linux fixture only. Existing files, not a product mount switch.</summary>
internal sealed class V8FuseVerifiedOwnerMount(
    V8FuseNamedProjection projection, byte[] groupKey, CancellationTokenRegistration logout) : IAsyncDisposable
{
    internal V8FuseNamedProjection Projection { get; } = projection;

    internal static async Task<V8FuseVerifiedOwnerMount> OpenAsync(string mountPoint, bool confirmedPrivateDirectIo,
        CistaNasV8SigningIdentityClient client, V8OwnerVolumesSession owner, V8OwnOwnerVolume volume,
        V8ContactIdentityCard pinnedOwner,
        Func<CancellationToken, ValueTask<byte[]>> readOwnedVolumePassword,
        Func<CancellationToken, ValueTask<byte[]>> readOwnedCommunicationPassword,
        CancellationToken loginLifetime, CancellationToken ct = default, bool allowRootCreate = false, bool allowRootMkdir = false,
        bool allowRootRenameWithoutReplacement = false, bool allowRootUnlink = false, bool allowRootChildCreate = false,
        bool allowRootChildMkdir = false, bool allowDeeperFileCreate = false, bool readOnly = false,
        E2eeFusePlatform platform = E2eeFusePlatform.LinuxFuse3, V8PinnedReadScope? knownLengthTarget = null,
        Func<Guid>? allocateKnownLengthOperation = null, bool allowBoundedRandomReplacement = false,
        bool allowPrivateDifferentialReplacement = false, bool allowVolumeDifferentialReplacement = false,
        bool allowNestedFileCreate = false, bool allowNestedMkdir = false, bool allowFileMove = false, bool allowFileUnlink = false, bool allowDirectoryMutation = false, bool allowFileReplace = false, bool allowInitialOverlayCreate = false, bool resolvedStreams = false)
    {
        bool supported = platform == E2eeFusePlatform.LinuxFuse3 && OperatingSystem.IsLinux()
            || platform == E2eeFusePlatform.MacFuse && OperatingSystem.IsMacOS() && (readOnly
                || allowVolumeDifferentialReplacement && resolvedStreams
                    && (client.IsVerifiedNormalWriterSession || client.IsVerifiedNormalLocalWriterSession))
            || platform == E2eeFusePlatform.WindowsDokan && OperatingSystem.IsWindows() && !readOnly
                && allowVolumeDifferentialReplacement && resolvedStreams
                && (client.IsVerifiedNormalWriterSession || client.IsVerifiedNormalLocalWriterSession);
        if (!supported || !confirmedPrivateDirectIo || !Path.IsPathFullyQualified(mountPoint)
            || !loginLifetime.CanBeCanceled)
            throw new NotSupportedException("An explicitly qualified verified mount and live login are required.");
        // The legacy private capability pins a single exact file. The
        // explicit volume-scoped alternative negotiates each verified file at
        // open, never from an unchecked pathname or ordinary read capability.
        if (knownLengthTarget is not null && (readOnly || !client.IsNumericLoopbackSession
            || knownLengthTarget.ContentGeneration < 2 || knownLengthTarget.File.DeploymentId != owner.DeploymentId
            || knownLengthTarget.File.VolumeId != volume.Scope.VolumeId
            || knownLengthTarget.File.KeyEpoch != volume.Scope.KeyEpoch)
            || knownLengthTarget is null && !allowVolumeDifferentialReplacement && (allocateKnownLengthOperation is not null || allowBoundedRandomReplacement)
            || allowPrivateDifferentialReplacement && (!allowBoundedRandomReplacement || !allowVolumeDifferentialReplacement && knownLengthTarget?.ContentGeneration < 3)
            || allowVolumeDifferentialReplacement && (knownLengthTarget is not null || readOnly || !client.CanUseResolvedWriterTransport(resolvedStreams) || !allowPrivateDifferentialReplacement))
            throw new ArgumentException("The exact private loopback next generation is required.");
        if (client.IsVerifiedNormalReadOnlySession)
        {
            if (!readOnly) throw new NotSupportedException("The verified normal V8 profile does not permit writes.");
            await client.ConfirmNormalReadModeAsync(owner, ct);
        }
        if (client.IsVerifiedNormalWriterSession && !readOnly)
        {
            if (!resolvedStreams) throw new NotSupportedException("Normal V8 writes require the distinct resolved transport.");
            await client.ConfirmNormalResolvedWriterModeAsync(owner, ct);
        }
        var mount = new DirectoryInfo(mountPoint);
        if (!mount.Exists || mount.LinkTarget is not null || (mount.Attributes & FileAttributes.ReparsePoint) != 0
            || mount.EnumerateFileSystemInfos().Any()
            || platform != E2eeFusePlatform.WindowsDokan && (mount.UnixFileMode & (UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute
                | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute)) != 0)
            throw new ArgumentException("Mount point must be an empty private directory.", nameof(mountPoint));
        using var starting = CancellationTokenSource.CreateLinkedTokenSource(ct, loginLifetime);
        starting.Token.ThrowIfCancellationRequested();
        if (resolvedStreams && (readOnly || !allowVolumeDifferentialReplacement || !client.CanUseResolvedWriterTransport(resolvedStreams)))
            throw new ArgumentException("Resolved streams require the explicit mutable private volume.");
        if (allowInitialOverlayCreate && (readOnly || !client.CanUseResolvedWriterTransport(resolvedStreams)
            || !(allowRootCreate || allowRootChildCreate || allowDeeperFileCreate || allowNestedFileCreate)))
            throw new ArgumentException("The initial overlay writer requires explicit private file creation.");
        if (readOnly && (allowRootCreate || allowRootMkdir || allowRootRenameWithoutReplacement || allowRootUnlink
            || allowRootChildCreate || allowRootChildMkdir || allowDeeperFileCreate || allowNestedFileCreate || allowNestedMkdir || allowFileMove || allowFileUnlink || allowDirectoryMutation || allowFileReplace))
            throw new ArgumentException("A read-only mount cannot enable write capabilities.");
        if (allowVolumeDifferentialReplacement && !await client.IsPrivateVolumeDifferentialAvailableAsync(owner, volume.Scope.VolumeId, starting.Token, resolvedScope: resolvedStreams))
            throw new NotSupportedException("The explicitly configured private volume differential writer is unavailable.");
        if (!readOnly && !await client.IsSignedOwnerFileSaveAvailableAsync(owner, starting.Token))
            throw new NotSupportedException("The signed V8 writer is unavailable.");
        if (allowRootCreate && !await client.IsNamedOwnerRootSaveAvailableAsync(owner, starting.Token))
            throw new NotSupportedException("The private V8 named root-create capability is unavailable.");
        if (allowRootChildCreate && !await client.IsNamedOwnerChildSaveAvailableAsync(owner, starting.Token))
            throw new NotSupportedException("The private V8 named child-create capability is unavailable.");
        if (allowDeeperFileCreate && !await client.IsNamedOwnerDeeperSaveAvailableAsync(owner, starting.Token))
            throw new NotSupportedException("The private V8 nested directory file-create capability is unavailable.");
        if (allowNestedFileCreate && !await client.IsNamedOwnerNestedSaveAvailableAsync(owner, starting.Token))
            throw new NotSupportedException("The V8 nested file-create capability is unavailable.");
        if (allowNestedMkdir && !await client.IsNamedOwnerNestedDirectoryAvailableAsync(owner, starting.Token))
            throw new NotSupportedException("The V8 nested directory capability is unavailable.");
        if (allowFileMove && !await client.IsOwnerFileMoveAvailableAsync(owner, starting.Token))
            throw new NotSupportedException("The V8 file move capability is unavailable.");
        if (allowFileUnlink && !await client.IsOwnerFileUnlinkAvailableAsync(owner, starting.Token))
            throw new NotSupportedException("The V8 file unlink capability is unavailable.");
        if (allowFileReplace && (!allowVolumeDifferentialReplacement || !allowFileMove || !allowFileUnlink
            || !await client.IsOwnerFileReplaceAvailableAsync(owner, starting.Token)))
            throw new NotSupportedException("The V8 atomic file replacement capability is unavailable.");
        if (allowDirectoryMutation && !await client.IsOwnerDirectoryMutationAvailableAsync(owner, starting.Token))
            throw new NotSupportedException("The V8 directory mutation capability is unavailable.");
        byte[] password = await readOwnedVolumePassword(starting.Token);
        byte[] group;
        try
        {
            using var unlocked = V8OwnerPasswordBootstrap.Open(volume.Scope, volume.PasswordWrap, password);
            group = unlocked.Borrow().ToArray();
        }
        finally { CryptographicOperations.ZeroMemory(password); }

        var logout = loginLifetime.Register(() => CryptographicOperations.ZeroMemory(group));
        try
        {
            var scope = volume.Scope;
            var snapshot = await RequireSnapshot(0, starting.Token);
            var fileEntries = snapshot.Entries.Where(x => x.FileScope is not null).ToArray();
            var paths = new ConcurrentDictionary<Guid, string>(
                fileEntries.ToDictionary(x => x.FileScope!.File.FileId, x => x.RelativePath));
            var cache = new ConcurrentDictionary<Guid, V8FuseNamedProjection.VerifiedState>();
            long minimumRevision = snapshot.CatalogRevision;
            foreach (var entry in fileEntries)
            {
                using var verified = await ReadDescriptor(entry, starting.Token);
                cache[verified.Scope.File.FileId] = new(verified.Scope, verified.Length);
            }
            if (knownLengthTarget is not null && (!cache.TryGetValue(knownLengthTarget.File.FileId, out var prior)
                || prior.Scope.File != knownLengthTarget.File || prior.Scope.ContentGeneration != knownLengthTarget.ContentGeneration - 1))
                throw new InvalidDataException("The private sequential hint is not the next generation of a verified mounted file.");
            var bindings = fileEntries.Select(x => new V8FuseNamedProjection.Binding(x.RelativePath, x.FileScope!)).ToArray();
            return new(new V8FuseNamedProjection(mountPoint, true, bindings,
                b => cache.GetValueOrDefault(b.MinimumScope.File.FileId), OpenFileAsync, loginLifetime,
                allowRootCreate ? CreateRootAsync : null,
                snapshot.Entries.Where(x => x.FileScope is null).Select(x => x.RelativePath).ToArray(),
                allowRootMkdir ? MkdirRootAsync : null,
                allowRootRenameWithoutReplacement ? RenameRootAsync : null,
                allowRootUnlink ? UnlinkRootAsync : null,
                allowRootChildCreate ? CreateChildAsync : null,
                allowRootChildMkdir ? MkdirChildAsync : null,
                allowDeeperFileCreate ? CreateDeeperAsync : null,
                openRead: (prior, token) => OpenPinnedReadAsync(prior, token, allowAuthenticatedRamCache: true),
                readOnly: readOnly, platform: platform, knownLengthTarget: knownLengthTarget,
                openKnownLength: knownLengthTarget is null || allowPrivateDifferentialReplacement ? null : OpenKnownLengthAsync,
                openRandom: allowBoundedRandomReplacement ? OpenRandomAsync : null,
                allowConsecutiveDifferential: allowPrivateDifferentialReplacement,
                allowVolumeDifferential: allowVolumeDifferentialReplacement,
                allowVerifiedEmptyNamespace: snapshot.Entries.Count == 0,
                createNested: allowNestedFileCreate ? CreateNestedAsync : null,
                mkdirNested: allowNestedMkdir ? MkdirNestedAsync : null,
                moveFile: allowFileMove ? MoveFileAsync : null,
                unlinkFile: allowFileUnlink ? UnlinkFileAsync : null,
                moveDirectory: allowDirectoryMutation ? MoveDirectoryAsync : null,
                removeDirectory: allowDirectoryMutation ? RemoveDirectoryAsync : null,
                replaceFile: allowFileReplace ? ReplaceFileAsync : null), group, logout);

            async Task<V8VerifiedNamespace> RequireSnapshot(long minimum, CancellationToken token)
                => await client.ListVerifiedOwnerNamespaceAsync(owner, pinnedOwner, scope.VolumeId, scope.KeyEpoch,
                    group, loginLifetime, minimum, token)
                    ?? throw new InvalidDataException("The verified namespace is unavailable.");

            Task<V8PinnedFileReader> ReadDescriptor(V8VerifiedNamespaceEntry entry, CancellationToken token,
                bool allowAuthenticatedRamCache = false)
                => client.OpenVerifiedOwnerPinnedFileAsync(owner, entry.FileScope!, entry.VerifiedMetadata!,
                    group, loginLifetime, token, allowAuthenticatedRamCache);

            Task UnlinkRootAsync(V8FuseNamedProjection.Binding binding, CancellationToken token)
                => UnlinkFileCoreAsync(binding, token, general: false);

            Task UnlinkFileAsync(V8FuseNamedProjection.Binding binding, CancellationToken token)
                => UnlinkFileCoreAsync(binding, token, general: true);

            async Task UnlinkFileCoreAsync(V8FuseNamedProjection.Binding binding, CancellationToken token, bool general)
            {
                var latest = await RequireSnapshot(Volatile.Read(ref minimumRevision), token);
                Interlocked.Exchange(ref minimumRevision, latest.CatalogRevision);
                var entry = latest.Entries.SingleOrDefault(e => e.FileScope?.File == binding.MinimumScope.File
                    && e.RelativePath == binding.Path);
                if (entry?.FileScope is not { } current || current.ContentGeneration < binding.MinimumScope.ContentGeneration
                    || entry.AuthenticatedName is not { Mutation: { } m } old
                    || !general && (m.ParentNodeId is not null || m.NodeRevision is not (1 or 2)))
                    throw new E2eeConflictException("The authenticated root name changed.");
                byte[] communication = await readOwnedCommunicationPassword(token);
                V8RootFileUnlinkProof proof;
                try
                {
                    loginLifetime.ThrowIfCancellationRequested();
                    token.ThrowIfCancellationRequested();
                    Guid operation = Guid.NewGuid();
                    proof = general
                        ? V8NamespaceRecords.SealFileUnlink(old, current.ContentGeneration, operation,
                            owner.Pin, communication, owner.SigningSalt, owner.SigningDerivationVersion)
                        : V8NamespaceRecords.SealRootUnlink(old, current.ContentGeneration, operation,
                            owner.Pin, communication, owner.SigningSalt, owner.SigningDerivationVersion);
                }
                finally { CryptographicOperations.ZeroMemory(communication); }
                if (!(general ? await client.UnlinkVerifiedOwnerFileAsync(owner, proof, loginLifetime, token)
                    : await client.UnlinkVerifiedOwnerRootFileAsync(owner, proof, loginLifetime, token)))
                    throw new E2eeConflictException("The authenticated V8 root unlink conflicted.");
                paths.TryRemove(current.File.FileId, out _);
                cache.TryRemove(current.File.FileId, out _);
            }

            async Task RenameRootAsync(V8FuseNamedProjection.Binding binding, string name, CancellationToken token)
            {
                var latest = await RequireSnapshot(Volatile.Read(ref minimumRevision), token);
                Interlocked.Exchange(ref minimumRevision, latest.CatalogRevision);
                if (latest.Entries.Any(e => string.Equals(e.RelativePath, name, StringComparison.OrdinalIgnoreCase)))
                    throw new E2eeFileExistsException();
                var entry = latest.Entries.SingleOrDefault(e => e.FileScope?.File == binding.MinimumScope.File
                    && e.RelativePath == binding.Path);
                if (entry?.FileScope is not { } current || current.ContentGeneration < binding.MinimumScope.ContentGeneration
                    || entry.AuthenticatedName is not { Mutation: { NodeRevision: 1, ParentNodeId: null } old } verifiedName)
                    throw new E2eeConflictException("The authenticated root name changed or has already been renamed.");
                byte[] communication = await readOwnedCommunicationPassword(token);
                V8AuthenticatedNamespaceRecord proposed;
                try
                {
                    loginLifetime.ThrowIfCancellationRequested();
                    token.ThrowIfCancellationRequested();
                    proposed = V8NamespaceRecords.Seal(name, group, old with
                    {
                        NodeRevision = 2, ContentGeneration = current.ContentGeneration, OperationId = Guid.NewGuid(),
                    }, owner.Pin, communication, owner.SigningSalt, owner.SigningDerivationVersion);
                }
                finally { CryptographicOperations.ZeroMemory(communication); }
                if (!await client.RenameFirstVerifiedOwnerRootFileAsync(owner, verifiedName, proposed, loginLifetime, token))
                    throw new E2eeConflictException("The authenticated V8 rename conflicted.");
                paths[current.File.FileId] = name;
            }

            async Task MoveFileAsync(V8FuseNamedProjection.Binding binding, string path, CancellationToken token)
            {
                var latest = await RequireSnapshot(Volatile.Read(ref minimumRevision), token);
                Interlocked.Exchange(ref minimumRevision, latest.CatalogRevision);
                // The exact source node may keep its own case-folded
                // lookup token; no other path may claim the destination.
                if (latest.Entries.Any(e => e.RelativePath != binding.Path
                        && string.Equals(e.RelativePath, path, StringComparison.OrdinalIgnoreCase)))
                    throw new E2eeFileExistsException();
                var entry = latest.Entries.SingleOrDefault(e => e.FileScope?.File == binding.MinimumScope.File && e.RelativePath == binding.Path);
                if (entry?.FileScope is not { } current || current.ContentGeneration < binding.MinimumScope.ContentGeneration
                    || entry.AuthenticatedName is not { Mutation: { } old } verifiedName || old.NodeRevision == long.MaxValue)
                    throw new E2eeConflictException("The authenticated file path changed.");
                int slash = path.LastIndexOf('/');
                Guid? parentId = null;
                if (slash >= 0)
                {
                    var parent = latest.Entries.SingleOrDefault(e => e.RelativePath == path[..slash] && e.FileScope is null);
                    if (parent?.AuthenticatedName?.Mutation is not { FileId: null, ContentGeneration: 0 } directory
                        || !allowDirectoryMutation && (directory.NodeRevision != 1 || directory.NodeId != directory.OperationId))
                        throw new DirectoryNotFoundException("The authenticated destination directory is unavailable.");
                    parentId = directory.NodeId;
                }
                byte[] communication = await readOwnedCommunicationPassword(token);
                V8AuthenticatedNamespaceRecord proposed;
                try
                {
                    loginLifetime.ThrowIfCancellationRequested();
                    token.ThrowIfCancellationRequested();
                    proposed = V8NamespaceRecords.Seal(path[(slash + 1)..], group, old with
                    {
                        ParentNodeId = parentId, NodeRevision = old.NodeRevision + 1,
                        ContentGeneration = current.ContentGeneration, OperationId = Guid.NewGuid(),
                        PreviousNameSha256 = V8NamespaceRecords.PreviousNameDigest(verifiedName),
                        IsReplacement = false,
                    }, owner.Pin, communication, owner.SigningSalt, owner.SigningDerivationVersion);
                }
                finally { CryptographicOperations.ZeroMemory(communication); }
                if (!await client.MoveVerifiedOwnerFileAsync(owner, verifiedName, proposed, loginLifetime, token))
                    throw new E2eeConflictException("The authenticated V8 file move conflicted.");
                paths[current.File.FileId] = path;
            }

            async Task ReplaceFileAsync(V8FuseNamedProjection.Binding source, V8FuseNamedProjection.Binding destination,
                CancellationToken token)
            {
                var latest = await RequireSnapshot(Volatile.Read(ref minimumRevision), token);
                Interlocked.Exchange(ref minimumRevision, latest.CatalogRevision);
                var from = latest.Entries.SingleOrDefault(e => e.RelativePath == source.Path && e.FileScope?.File == source.MinimumScope.File);
                var to = latest.Entries.SingleOrDefault(e => e.RelativePath == destination.Path && e.FileScope?.File == destination.MinimumScope.File);
                if (from?.FileScope is not { } current || to?.FileScope is not { } occupied
                    || current.ContentGeneration < source.MinimumScope.ContentGeneration
                    || occupied.ContentGeneration < destination.MinimumScope.ContentGeneration
                    || from.AuthenticatedName is not { Mutation: { } old } fromName
                    || to.AuthenticatedName is not { Mutation: { } target } toName || old.NodeRevision == long.MaxValue)
                    throw new E2eeConflictException("The exact authenticated source or destination changed.");
                // Reject changes since the local mount's last verified state, rather than
                // silently overwriting a different generation newly visible at the path.
                if (!cache.TryGetValue(current.File.FileId, out var expectedSource) || expectedSource.Scope != current
                    || !cache.TryGetValue(occupied.File.FileId, out var expectedDestination) || expectedDestination.Scope != occupied)
                    throw new E2eeConflictException("Reopen the mount to confirm the current replacement generations.");
                string leaf = destination.Path[(destination.Path.LastIndexOf('/') + 1)..];
                byte[] communication = await readOwnedCommunicationPassword(token);
                V8FileReplaceProof proof;
                try
                {
                    loginLifetime.ThrowIfCancellationRequested();
                    token.ThrowIfCancellationRequested();
                    var proposed = V8NamespaceRecords.Seal(leaf, group, old with
                    {
                        ParentNodeId = target.ParentNodeId, NodeRevision = old.NodeRevision + 1,
                        ContentGeneration = current.ContentGeneration, OperationId = Guid.NewGuid(), IsReplacement = true,
                        PreviousNameSha256 = V8NamespaceRecords.PreviousNameDigest(fromName)
                    }, owner.Pin, communication, owner.SigningSalt, owner.SigningDerivationVersion);
                    var terminal = V8NamespaceRecords.SealFileReplacementUnlink(toName, occupied.ContentGeneration,
                        Guid.NewGuid(), proposed.Mutation.OperationId, owner.Pin, communication, owner.SigningSalt, owner.SigningDerivationVersion);
                    proof = V8NamespaceRecords.SealFileReplace(fromName, proposed, terminal, owner.Pin, communication,
                        owner.SigningSalt, owner.SigningDerivationVersion);
                }
                finally { CryptographicOperations.ZeroMemory(communication); }
                if (!await client.ReplaceVerifiedOwnerFileNameAsync(owner, proof, pinnedOwner, loginLifetime, token))
                    throw new E2eeConflictException("The authenticated V8 replacement conflicted.");
                paths.TryRemove(occupied.File.FileId, out _);
                cache.TryRemove(occupied.File.FileId, out _);
                paths[current.File.FileId] = destination.Path;
            }

            async Task MoveDirectoryAsync(string source, string dest, CancellationToken token)
            {
                var snapshot = await RequireSnapshot(Volatile.Read(ref minimumRevision), token);
                Interlocked.Exchange(ref minimumRevision, snapshot.CatalogRevision);
                var old = snapshot.Entries.SingleOrDefault(e => e.RelativePath == source && e.FileScope is null)?.AuthenticatedName
                    ?? throw new DirectoryNotFoundException();
                int slash = dest.LastIndexOf('/');
                Guid? parent = slash < 0 ? null : snapshot.Entries.SingleOrDefault(e =>
                    e.RelativePath == dest[..slash] && e.FileScope is null)?.AuthenticatedName?.Mutation.NodeId
                    ?? throw new DirectoryNotFoundException();
                byte[] phrase = await readOwnedCommunicationPassword(token);
                V8AuthenticatedNamespaceRecord proposed;
                try
                {
                    loginLifetime.ThrowIfCancellationRequested();
                    token.ThrowIfCancellationRequested();
                    proposed = V8NamespaceRecords.Seal(dest[(slash + 1)..], group, old.Mutation with
                    {
                        ParentNodeId = parent, NodeRevision = checked(old.Mutation.NodeRevision + 1), OperationId = Guid.NewGuid(),
                        PreviousNameSha256 = V8NamespaceRecords.PreviousNameDigest(old)
                    }, owner.Pin, phrase, owner.SigningSalt, owner.SigningDerivationVersion);
                }
                finally { CryptographicOperations.ZeroMemory(phrase); }
                if (!await client.MoveVerifiedOwnerDirectoryAsync(owner, old, proposed, loginLifetime, token))
                    throw new E2eeConflictException("The authenticated V8 directory move conflicted.");
                string prefix = source + "/";
                foreach (var path in paths.ToArray())
                    if (path.Value.StartsWith(prefix, StringComparison.Ordinal))
                        paths[path.Key] = dest + path.Value[source.Length..];
            }

            async Task RemoveDirectoryAsync(string path, CancellationToken token)
            {
                var snapshot = await RequireSnapshot(Volatile.Read(ref minimumRevision), token);
                Interlocked.Exchange(ref minimumRevision, snapshot.CatalogRevision);
                var old = snapshot.Entries.SingleOrDefault(e => e.RelativePath == path && e.FileScope is null)?.AuthenticatedName
                    ?? throw new DirectoryNotFoundException();
                if (snapshot.Entries.Any(e => e.RelativePath.StartsWith(path + "/", StringComparison.Ordinal)))
                    throw new E2eeDirectoryNotEmptyException();
                byte[] phrase = await readOwnedCommunicationPassword(token);
                V8DirectoryUnlinkProof proof;
                try
                {
                    loginLifetime.ThrowIfCancellationRequested();
                    token.ThrowIfCancellationRequested();
                    proof = V8NamespaceRecords.SealDirectoryUnlink(old, Guid.NewGuid(), owner.Pin, phrase,
                        owner.SigningSalt, owner.SigningDerivationVersion);
                }
                finally { CryptographicOperations.ZeroMemory(phrase); }
                if (!await client.UnlinkVerifiedOwnerDirectoryAsync(owner, proof, loginLifetime, token))
                    throw new E2eeConflictException("The authenticated V8 directory removal conflicted.");
            }

            Task MkdirRootAsync(string leaf, CancellationToken token)
                => MkdirNamedAsync(null, leaf, token, nested: false);

            Task MkdirChildAsync(string parent, string leaf, CancellationToken token)
                => MkdirNamedAsync(parent, leaf, token, nested: false);

            Task MkdirNestedAsync(string parent, string leaf, CancellationToken token)
                => MkdirNamedAsync(parent, leaf, token, nested: true);

            async Task MkdirNamedAsync(string? parent, string leaf, CancellationToken token, bool nested)
            {
                var latest = await RequireSnapshot(Volatile.Read(ref minimumRevision), token);
                Interlocked.Exchange(ref minimumRevision, latest.CatalogRevision);
                if (latest.Entries.Count >= V8NamespaceProjection.MaxEntries) throw new V8FuseWriteLimitException();
                string path = parent is null ? leaf : parent + "/" + leaf;
                if (latest.Entries.Any(x => string.Equals(x.RelativePath, path, StringComparison.OrdinalIgnoreCase)))
                    throw new E2eeFileExistsException();
                Guid? parentId = null;
                if (parent is not null)
                {
                    var resolved = latest.Entries.SingleOrDefault(x => x.RelativePath == parent && x.FileScope is null);
                    if (resolved?.AuthenticatedName?.Mutation is not { FileId: null,
                            ContentGeneration: 0 } found || found.NodeId == Guid.Empty
                        || (!nested || !allowDirectoryMutation) && (found.NodeRevision != 1 || found.NodeId != found.OperationId)
                        || !nested && found.ParentNodeId is not null)
                        throw new E2eeConflictException("The verified immutable parent directory is unavailable.");
                    parentId = found.NodeId;
                }
                byte[] communication = await readOwnedCommunicationPassword(token);
                V8AuthenticatedNamespaceRecord directory;
                try
                {
                    loginLifetime.ThrowIfCancellationRequested();
                    token.ThrowIfCancellationRequested();
                    Guid operation = Guid.NewGuid();
                    directory = V8NamespaceRecords.Seal(leaf, group, new(scope.DeploymentId, scope.VolumeId,
                        operation, parentId, null, scope.KeyEpoch, 1, 0, operation), owner.Pin, communication,
                        owner.SigningSalt, owner.SigningDerivationVersion);
                }
                finally { CryptographicOperations.ZeroMemory(communication); }
                bool written = parentId is null
                    ? await client.CreateVerifiedOwnerRootDirectoryAsync(owner, directory, loginLifetime, token)
                    : nested ? await client.CreateVerifiedOwnerNestedDirectoryAsync(owner, directory, loginLifetime, token)
                    : await client.CreateVerifiedOwnerRootChildDirectoryAsync(owner, directory, loginLifetime, token);
                if (!written) throw new E2eeConflictException("The authenticated V8 directory operation conflicted.");
            }

            Task<V8FuseNamedProjection.NewFile> CreateRootAsync(string leaf, CancellationToken token)
                => CreateNamedAsync(null, leaf, deeper: false, token);

            Task<V8FuseNamedProjection.NewFile> CreateChildAsync(string parent, string leaf, CancellationToken token)
                => CreateNamedAsync(parent, leaf, deeper: false, token);

            Task<V8FuseNamedProjection.NewFile> CreateDeeperAsync(string parent, string leaf, CancellationToken token)
                => CreateNamedAsync(parent, leaf, deeper: true, token);

            Task<V8FuseNamedProjection.NewFile> CreateNestedAsync(string parent, string leaf, CancellationToken token)
                => CreateNamedAsync(parent, leaf, deeper: false, token, nested: true);

            async Task<V8FuseNamedProjection.NewFile> CreateNamedAsync(string? parent, string leaf, bool deeper, CancellationToken token, bool nested = false)
            {
                var latest = await RequireSnapshot(Volatile.Read(ref minimumRevision), token);
                Interlocked.Exchange(ref minimumRevision, latest.CatalogRevision);
                if (latest.Entries.Count >= V8NamespaceProjection.MaxEntries) throw new V8FuseWriteLimitException();
                string path = parent is null ? leaf : parent + "/" + leaf;
                if (latest.Entries.Any(e => string.Equals(e.RelativePath, path, StringComparison.OrdinalIgnoreCase)))
                    throw new E2eeFileExistsException();
                Guid? parentId = null;
                if (parent is not null)
                {
                    var directory = latest.Entries.SingleOrDefault(e => e.RelativePath == parent && e.FileScope is null);
                    if (directory?.AuthenticatedName?.Mutation is not { FileId: null,
                            ContentGeneration: 0 } m || m.NodeId == Guid.Empty
                            || (!nested || !allowDirectoryMutation) && m.NodeRevision != 1)
                        throw new E2eeConflictException("The independently verified directory is unavailable.");
                    if (nested)
                    {
                        if (!allowDirectoryMutation && m.NodeId != m.OperationId) throw new E2eeConflictException("The verified parent identity is unavailable.");
                    }
                    else if (deeper)
                    {
                        int slash = parent.IndexOf('/');
                        if (slash <= 0 || slash != parent.LastIndexOf('/') || m.NodeId != m.OperationId
                            || latest.Entries.SingleOrDefault(e => e.RelativePath == parent[..slash] && e.FileScope is null)
                                ?.AuthenticatedName?.Mutation is not { FileId: null, ParentNodeId: null,
                                    NodeRevision: 1, ContentGeneration: 0 } root || root.NodeId != root.OperationId
                            || m.ParentNodeId != root.NodeId)
                            throw new E2eeConflictException("The independently verified root/child directory chain is unavailable.");
                    }
                    else if (m.ParentNodeId is not null)
                        throw new E2eeConflictException("Only a verified root directory is allowed by this capability.");
                    parentId = m.NodeId;
                }
                var file = new V8FileDekContext(scope.DeploymentId, scope.VolumeId, Guid.NewGuid(), scope.KeyEpoch);
                if (allowInitialOverlayCreate)
                {
                    byte[] communication = await readOwnedCommunicationPassword(token);
                    V8AuthenticatedNamespaceRecord signedName;
                    try
                    {
                        signedName = V8NamespaceRecords.Seal(leaf, group,
                            new(file.DeploymentId, file.VolumeId, Guid.NewGuid(), parentId, file.FileId,
                                file.KeyEpoch, 1, 1, Guid.NewGuid()),
                            owner.Pin, communication, owner.SigningSalt, owner.SigningDerivationVersion);
                    }
                    finally { CryptographicOperations.ZeroMemory(communication); }
                    var overlay = await client.OpenPrivateInitialOverlaySessionAsync(owner, volume, signedName,
                        pinnedOwner, loginLifetime, token, resolvedScope: resolvedStreams);
                    try
                    {
                        var initial = new V8FuseRandomWriteSession(new(file, 1), new(file, 0), 0,
                            (_, _, _) => throw new InvalidOperationException("An initial draft has no baseline body."),
                            () => { }, async (source, length, stop) =>
                            {
                                byte[] phrase = await readOwnedCommunicationPassword(stop);
                                try
                                {
                                    var confirmed = await client.PublishPrivateInitialOverlayAsync(owner, volume, overlay,
                                        pinnedOwner, length, source, group, phrase, loginLifetime, stop);
                                    paths[file.FileId] = path;
                                    cache[file.FileId] = new(confirmed, length);
                                    return confirmed;
                                }
                                finally { CryptographicOperations.ZeroMemory(phrase); }
                            }, loginLifetime, initialOverlay: overlay);
                        return new(file, null, initial);
                    }
                    catch { overlay.Dispose(); throw; }
                }
                var writer = await V8FuseOwnerWriteBinding.OpenIsolatedAsync(true, client, owner, volume,
                    new(file, 0), null, readOwnedVolumePassword, loginLifetime, token, readOwnedCommunicationPassword,
                    (generation, length) =>
                    {
                        paths[file.FileId] = path;
                        cache[file.FileId] = new(new(file, generation), length);
                    }, createRootName: leaf, createParentNodeId: parentId, createDeeper: deeper, createNested: nested);
                return new(file, writer);
            }

            async Task<(V8VerifiedNamespaceEntry Entry, V8PinnedReadScope Scope)> LatestEntryAsync(
                V8FuseNamedProjection.VerifiedState prior, CancellationToken token)
            {
                var latest = await RequireSnapshot(Volatile.Read(ref minimumRevision), token);
                Interlocked.Exchange(ref minimumRevision, latest.CatalogRevision);
                Guid fileId = prior.Scope.File.FileId;
                var entry = latest.Entries.SingleOrDefault(x => x.FileScope?.File == prior.Scope.File
                    && x.RelativePath == paths[fileId]);
                if (entry?.FileScope is not { } current || current.ContentGeneration < prior.Scope.ContentGeneration)
                    throw new E2eeConflictException("The authenticated name changed; unmount and reopen.");
                return (entry, current);
            }

            async Task<V8PinnedFileReader> OpenPinnedReadAsync(V8FuseNamedProjection.VerifiedState prior, CancellationToken token,
                bool allowAuthenticatedRamCache = false)
            {
                var (entry, current) = await LatestEntryAsync(prior, token);
                var reader = await ReadDescriptor(entry, token, allowAuthenticatedRamCache);
                try
                {
                    if (current == prior.Scope && reader.Length != prior.Length)
                        throw new InvalidDataException("An authenticated file generation changed length.");
                    cache[current.File.FileId] = new(current, reader.Length);
                    return reader;
                }
                catch { reader.Dispose(); throw; }
            }

            async Task<V8FuseKnownLengthWriteSession> OpenKnownLengthAsync(V8FuseNamedProjection.VerifiedState prior,
                CancellationToken token)
            {
                using var verified = await OpenPinnedReadAsync(prior, token);
                var current = verified.Scope;
                var target = knownLengthTarget ?? throw new InvalidOperationException("Missing private sequential target.");
                if (target.File != current.File || target.ContentGeneration - 1 != current.ContentGeneration)
                    throw new E2eeConflictException("The verified prior generation no longer matches the private sequential capability.");
                var capability = await client.ReadPrivateNamedSequentialWriteCapabilityAsync(owner, volume.Scope.VolumeId, token);
                if (capability?.Target != target)
                    throw new E2eeConflictException("The current private sequential capability no longer matches the verified target.");
                Guid operation = allocateKnownLengthOperation?.Invoke() ?? Guid.NewGuid();
                if (operation == Guid.Empty) throw new InvalidDataException("A stable save operation ID is required.");
                return new V8FuseKnownLengthWriteSession(target, async (body, length, stop) =>
                {
                    byte[] communication = await readOwnedCommunicationPassword(stop);
                    try
                    {
                        var published = await client.ReplacePrivateSequentialOwnerFileAsync(owner, target,
                            operation, length, body, group, communication, loginLifetime, stop);
                        if (published != target)
                            throw new InvalidDataException("The private sequential writer did not confirm the exact target.");
                        cache[current.File.FileId] = new(published, length);
                        return published;
                    }
                    finally { CryptographicOperations.ZeroMemory(communication); }
                }, loginLifetime, capability.MaxPlainLength);
            }

            async Task<V8FuseRandomWriteSession> OpenRandomAsync(V8FuseNamedProjection.VerifiedState prior,
                CancellationToken token)
            {
                var verified = await OpenPinnedReadAsync(prior, token);
                try
                {
                    var current = verified.Scope;
                    var bound = knownLengthTarget;
                    if (!allowVolumeDifferentialReplacement && bound is null) throw new InvalidOperationException("Missing private target.");
                    var target = allowPrivateDifferentialReplacement
                        ? new V8PinnedReadScope(current.File, checked(current.ContentGeneration + 1)) : bound!;
                    if (bound is not null && bound.File != current.File || current != prior.Scope
                        || target.ContentGeneration - 1 != current.ContentGeneration)
                        throw new E2eeConflictException("The verified prior generation no longer matches the private target.");
                    if (allowVolumeDifferentialReplacement && current.ContentGeneration == 1)
                    {
                        // First write of a signed ordinary file uses the exact
                        // scoped sequential G2 bootstrap. Full plaintext is
                        // streamed from the pinned source + bounded dirty pages;
                        // no publish occurs before explicit fsync.
                        var bootstrap = await client.ReadPrivateNamedSequentialWriteCapabilityAsync(owner, scope.VolumeId, token, current.File, initialContinuation: true, resolvedScope: resolvedStreams);
                        bool initialContinuation = bootstrap is not null;
                        if (!resolvedStreams)
                            bootstrap ??= await client.ReadPrivateNamedSequentialWriteCapabilityAsync(owner, scope.VolumeId, token, current.File);
                        if (bootstrap?.Target != target)
                            throw new E2eeConflictException("The scoped initial sequential capability is unavailable.");
                        if (verified.Length == 0) await verified.ReadAsync(0, Memory<byte>.Empty, token);
                        Guid bootstrapOperation = allocateKnownLengthOperation?.Invoke() ?? Guid.NewGuid();
                        if (bootstrapOperation == Guid.Empty) throw new InvalidDataException("A stable bootstrap operation ID is required.");
                        return new V8FuseRandomWriteSession(target, current, verified.Length,
                            (offset, bytes, ct) => client.ReadVerifiedOwnerWriterBaselineAsync(owner, current, verified, offset, bytes, ct), verified.Dispose,
                            async (body, length, stop) =>
                            {
                                byte[] communication = await readOwnedCommunicationPassword(stop);
                                try
                                {
                                    var published = await client.ReplacePrivateSequentialOwnerFileAsync(owner, target,
                                        bootstrapOperation, length, body, group, communication, loginLifetime, stop, fileScoped: true, initialContinuation: initialContinuation, resolvedScope: resolvedStreams);
                                    if (published != target) throw new InvalidDataException("Wrong confirmed scoped bootstrap generation.");
                                    cache[current.File.FileId] = new(published, length);
                                    return published;
                                }
                                finally { CryptographicOperations.ZeroMemory(communication); }
                            }, loginLifetime, maxScopedBootstrapLength: bootstrap.MaxPlainLength);
                    }
                    var differentialCapability = allowPrivateDifferentialReplacement
                        ? await client.ReadPrivateDifferentialWriteCapabilityAsync(owner, scope.VolumeId, token, allowVolumeDifferentialReplacement ? current.File : null, resolvedScope: resolvedStreams) : null;
                    if (allowPrivateDifferentialReplacement && differentialCapability?.Target != target)
                        throw new E2eeConflictException("The private differential capability changed.");
                    // Empty files still have one authenticated ciphertext object.
                    if (verified.Length == 0) await verified.ReadAsync(0, Memory<byte>.Empty, token);
                    Guid operation = allocateKnownLengthOperation?.Invoke() ?? Guid.NewGuid();
                    if (operation == Guid.Empty) throw new InvalidDataException("A stable save operation ID is required.");
                    if (allowPrivateDifferentialReplacement)
                    {
                        var (entry, confirmed) = await LatestEntryAsync(prior, token);
                        if (confirmed != current) throw new E2eeConflictException("The differential source changed.");
                        var overlay = differentialCapability!.MaxOverlayCandidates > 0
                            ? await client.OpenPrivateOverlaySessionAsync(owner, entry, differentialCapability, operation,
                                group, loginLifetime, token) : null;
                        try
                        {
                            return new V8FuseRandomWriteSession(target, current, verified.Length,
                                (offset, bytes, ct) => client.ReadVerifiedOwnerWriterBaselineAsync(owner, current, verified, offset, bytes, ct), verified.Dispose,
                                publish: null, login: loginLifetime, publishDifferential: async (length, changed, readChanged, stop) =>
                                {
                                    byte[] communication = await readOwnedCommunicationPassword(stop);
                                    try
                                    {
                                        var published = await client.ReplacePrivateDifferentialOwnerFileAsync(owner, entry, target,
                                            operation, length, changed, readChanged, group, communication, loginLifetime, stop, allowVolumeDifferentialReplacement, resolvedScope: resolvedStreams);
                                        if (published != target) throw new InvalidDataException("Wrong confirmed differential replacement.");
                                        cache[current.File.FileId] = new(published, length);
                                        return published;
                                    }
                                    finally { CryptographicOperations.ZeroMemory(communication); }
                                }, maxDifferentialLength: differentialCapability.MaxPlainLength, overlay: overlay, maxChangedChunks: differentialCapability.MaxChangedChunks,
                                confirmUnchangedBaseline: async stop =>
                                {
                                    var (latest, latestScope) = await LatestEntryAsync(prior, stop);
                                    if (latestScope != current || latest.VerifiedMetadata is null || entry.VerifiedMetadata is null
                                        || !CryptographicOperations.FixedTimeEquals(latest.VerifiedMetadata, entry.VerifiedMetadata))
                                        throw new E2eeConflictException("The exact unchanged-write predecessor changed.");
                                    using var exact = await ReadDescriptor(latest, stop);
                                    if (exact.Scope != current || exact.Length != verified.Length)
                                        throw new E2eeConflictException("The authenticated unchanged-write descriptor changed.");
                                });
                        }
                        catch { overlay?.Dispose(); throw; }
                    }
                    return new V8FuseRandomWriteSession(target, current, verified.Length,
                        (offset, bytes, ct) => client.ReadVerifiedOwnerWriterBaselineAsync(owner, current, verified, offset, bytes, ct), verified.Dispose,
                        async (body, length, stop) =>
                        {
                            byte[] communication = await readOwnedCommunicationPassword(stop);
                            try
                            {
                                var published = await client.ReplacePrivateSequentialOwnerFileAsync(owner, target,
                                    operation, length, body, group, communication, loginLifetime, stop);
                                if (published != target) throw new InvalidDataException("Wrong confirmed random replacement.");
                                cache[current.File.FileId] = new(published, length);
                                return published;
                            }
                            finally { CryptographicOperations.ZeroMemory(communication); }
                        }, loginLifetime);
                }
                catch { verified.Dispose(); throw; }
            }

            async Task<V8FuseWriteCoordinator> OpenFileAsync(V8FuseNamedProjection.VerifiedState prior, CancellationToken token)
            {
                using var verified = await OpenPinnedReadAsync(prior, token);
                var current = verified.Scope;
                if (verified.Length > V8FuseOwnerWriteBinding.MaxPlaintextBytes)
                    throw new V8FuseWriteLimitException();
                return await V8FuseOwnerWriteBinding.OpenIsolatedAsync(true, client, owner, volume, current, verified,
                    readOwnedVolumePassword, loginLifetime, token, readOwnedCommunicationPassword,
                    (generation, length) => cache[current.File.FileId] = new(new(current.File, generation), length));
            }
        }
        catch { logout.Dispose(); CryptographicOperations.ZeroMemory(group); throw; }
    }

    public async ValueTask DisposeAsync()
    {
        try { await Projection.DisposeAsync(); }
        finally { logout.Dispose(); CryptographicOperations.ZeroMemory(groupKey); }
    }

}
