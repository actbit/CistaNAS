using System.Net;
using System.Security.Cryptography;
using CistaNAS.Shared.Crypto;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Client.Api;

// Only raised during the read-only comparison, before any new save
// reservation or ciphertext write is requested.
internal sealed class V8SparseForwardChangeBudgetException()
    : IOException("The sparse forward replacement exceeds its bounded change budget. The previous file remains unchanged.");

// Only raised before reading the new-file body or beginning its reservation.
// Values came from the exact authenticated, scope-checked capacity response.
internal enum V8InitialCapacityFailure { NoReservationSlots, FileTooLarge }

internal sealed class V8InitialCapacityException(V8InitialCapacityFailure failure, V8OwnerWriterInitialCapacity capacity, long requestedBytes)
    : IOException("The verified new-file reservation budget cannot admit this source.")
{
    internal V8InitialCapacityFailure Failure { get; } = failure;
    internal int AvailableRoots { get; } = capacity.AvailableInitialRoots;
    internal int RootLimit { get; } = capacity.InitialRootLimit;
    internal long MaxBytes { get; } = capacity.MaxNewPlainLength;
    internal long RequestedBytes { get; } = requestedBytes;

    internal string UserMessage
    {
        get
        {
            string slots = $"残り {AvailableRoots}/{RootLimit} 件";
            string bytes = RequestedBytes.ToString("N0", System.Globalization.CultureInfo.InvariantCulture);
            string limit = MaxBytes.ToString("N0", System.Globalization.CultureInfo.InvariantCulture);
            return Failure == V8InitialCapacityFailure.NoReservationSlots
                ? $"新規ファイルの予約枠がありません（{slots}）。保持済みの初回予約も枠を使用します。物理ディスクの空き容量とは異なります。保存予約は開始していません。"
                : $"選択したファイルは {bytes} バイトですが、新規1ファイルの上限は {limit} バイトです（予約枠 {slots}）。保存予約は開始していません。";
        }
    }
}

public sealed partial class CistaNasV8SigningIdentityClient
{
    private static void RequireInitialCapacity(V8OwnerWriterInitialCapacity? capacity, long length)
    {
        // Unavailable/malformed responses must never be presented as a known quota.
        if (capacity is null) throw new InvalidDataException("The verified new-file reservation budget is unavailable.");
        if (capacity.AvailableInitialRoots < 1)
            throw new V8InitialCapacityException(V8InitialCapacityFailure.NoReservationSlots, capacity, length);
        if (length > capacity.MaxNewPlainLength)
            throw new V8InitialCapacityException(V8InitialCapacityFailure.FileTooLarge, capacity, length);
    }

    /// <summary>One explicitly selected normal V8 file transfer. Preparation
    /// reads authenticated metadata only; it never opens an upload reservation.
    /// On confirmation the source is streamed forward once. An uncertain final
    /// response can replay only the already signed final intent, not new bytes.</summary>
    internal Task<NormalOwnerStreamDraft> PrepareNormalOwnerStreamAsync(V8OwnerVolumesSession login,
        V8OwnOwnerVolume volume, V8ContactIdentityCard card, string sourceName, long length,
        string? replacementPath, V8PinnedReadScope? replacementScope, long minimumCatalogRevision,
        ReadOnlyMemory<byte> volumePassword, ReadOnlyMemory<byte> communicationPassword,
        CancellationToken loginLifetime, CancellationToken ct, NormalNamespaceSelection? destinationDirectory = null)
        => PrepareNormalOwnerStreamCoreAsync(login, volume, card, sourceName, length, replacementPath,
            replacementScope, minimumCatalogRevision, volumePassword, communicationPassword, default, null,
            loginLifetime, ct, destinationDirectory);

    // The caller transfers ownership of the scoped signer only when preparation succeeds.
    internal Task<NormalOwnerStreamDraft> PrepareNormalOwnerStreamWithCryptoAsync(V8OwnerVolumesSession login,
        V8OwnOwnerVolume volume, V8ContactIdentityCard card, string sourceName, long length,
        string? replacementPath, V8PinnedReadScope? replacementScope, long minimumCatalogRevision,
        ReadOnlyMemory<byte> unlockedGroupKey, V8CommunicationIdentity.ScopedSigner signer,
        CancellationToken loginLifetime, CancellationToken ct, NormalNamespaceSelection? destinationDirectory = null)
        => PrepareNormalOwnerStreamCoreAsync(login, volume, card, sourceName, length, replacementPath,
            replacementScope, minimumCatalogRevision, default, default, unlockedGroupKey,
            signer ?? throw new ArgumentNullException(nameof(signer)), loginLifetime, ct, destinationDirectory);

    private async Task<NormalOwnerStreamDraft> PrepareNormalOwnerStreamCoreAsync(V8OwnerVolumesSession login,
        V8OwnOwnerVolume volume, V8ContactIdentityCard card, string sourceName, long length,
        string? replacementPath, V8PinnedReadScope? replacementScope, long minimumCatalogRevision,
        ReadOnlyMemory<byte> volumePassword, ReadOnlyMemory<byte> communicationPassword,
        ReadOnlyMemory<byte> unlockedGroupKey, V8CommunicationIdentity.ScopedSigner? signer,
        CancellationToken loginLifetime, CancellationToken ct, NormalNamespaceSelection? destinationDirectory)
    {
        RequireOwnerVolumesSession(login);
        if (!loginLifetime.CanBeCanceled || volume.Scope != GetExpectedOwnerScope(login, volume.Scope.VolumeId)
            || length < 0 || length > V8SequentialReplacementHttp.MaxSupportedPlainLength
            || (replacementPath is null) != (replacementScope is null) || replacementScope is not null && destinationDirectory is not null
            || (signer is null ? communicationPassword.Length is < 1 or > 4096
                : unlockedGroupKey.Length != 32 || !signer.IsBoundTo(login.DeploymentId, login.Pin)))
            throw new ArgumentException("One exact live normal V8 owner source is required.");
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(loginLifetime, ct);
        var stop = linked.Token;
        await ConfirmNormalResolvedWriterModeAsync(login, stop).ConfigureAwait(false);
        byte[] communication = communicationPassword.ToArray();
        byte[] group = [];
        try
        {
            if (signer is null)
            {
                using var unlocked = V8OwnerPasswordBootstrap.Open(volume.Scope, volume.PasswordWrap, volumePassword.Span);
                group = unlocked.Borrow().ToArray();
                var publicKey = V8CommunicationIdentity.DerivePublicKey(communication, login.SigningSalt,
                    login.SigningDerivationVersion, login.DeploymentId, login.OwnerId);
                if (!string.Equals(V8SlotSignatures.GetFingerprint(publicKey), login.Pin.Fingerprint, StringComparison.OrdinalIgnoreCase))
                    throw new CryptographicException("The communication password does not match the pinned owner.");
            }
            else group = unlockedGroupKey.ToArray();
            var names = await ListVerifiedOwnerNamespaceAsync(login, card, volume.Scope.VolumeId, volume.Scope.KeyEpoch,
                group, loginLifetime, minimumCatalogRevision, stop).ConfigureAwait(false)
                ?? throw new InvalidDataException("A current verified owner namespace is required.");
            Guid operation = Guid.NewGuid();
            V8AuthenticatedNamespaceRecord? name = null;
            V8PinnedReadScope target;
            if (replacementScope is null)
            {
                var file = new V8FileDekContext(volume.Scope.DeploymentId, volume.Scope.VolumeId, Guid.NewGuid(), volume.Scope.KeyEpoch);
                target = new(file, 1);
                Guid? parentId = destinationDirectory is null ? null : RequireInitialDirectory(names, destinationDirectory, sourceName);
                var mutation = new V8NamespaceMutation(file.DeploymentId, file.VolumeId, Guid.NewGuid(), parentId,
                    file.FileId, file.KeyEpoch, 1, 1, operation);
                name = signer is null ? V8NamespaceRecords.Seal(sourceName, group, mutation,
                    login.Pin, communication, login.SigningSalt, login.SigningDerivationVersion)
                    : V8NamespaceRecords.SealWithSigner(sourceName, group, mutation, login.Pin, signer);
                // Preserve the explicit capacity failure at the shared namespace ceiling.
                // No body or mutation is attempted when the admission limit is exhausted.
                var capacity = await ReadNormalWriterInitialCapacityAsync(login, volume.Scope.VolumeId, stop).ConfigureAwait(false);
                RequireInitialCapacity(capacity, length);
                RequireFreeInitialName(names, name);
            }
            else
            {
                RequireExistingStreamTarget(names, replacementPath!, replacementScope);
                if (replacementScope.File.VolumeId != volume.Scope.VolumeId || replacementScope.ContentGeneration < 1
                    || replacementScope.ContentGeneration >= V8DeltaSavePreparation.MaxGeneration)
                    throw new InvalidDataException("The exact replacement does not belong to this owner volume.");
                target = new(replacementScope.File, checked(replacementScope.ContentGeneration + 1));
            }
            stop.ThrowIfCancellationRequested();
            var draft = new NormalOwnerStreamDraft(this, login, volume, card, group, communication, sourceName, length,
                replacementPath, replacementScope, target, operation, name, names.CatalogRevision, loginLifetime, destinationDirectory, signer);
            group = communication = [];
            return draft;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(group);
            CryptographicOperations.ZeroMemory(communication);
        }
    }

    private static void RequireFreeInitialName(V8VerifiedNamespace names, V8AuthenticatedNamespaceRecord proposed)
    {
        if (names.Entries.Count >= V8NamespaceProjection.MaxEntries || names.Entries.Any(e => e.AuthenticatedName is { } known
            && known.Mutation.ParentNodeId == proposed.Mutation.ParentNodeId
            && string.Equals(known.NameLookupToken, proposed.NameLookupToken, StringComparison.Ordinal)))
            throw new InvalidDataException("The selected sibling name already exists or the namespace is full.");
    }

    private static Guid RequireInitialDirectory(V8VerifiedNamespace names, NormalNamespaceSelection choice, string leaf)
    {
        if (choice.FileScope is not null || choice.NodeId == Guid.Empty || names.CatalogRevision < choice.CatalogRevision
            || choice.Path.Split('/').Length >= V8NamespaceProjection.MaxDepth
            || System.Text.Encoding.UTF8.GetByteCount(choice.Path + "/" + leaf) > 1024)
            throw new InvalidDataException("A verified destination folder within the namespace bounds is required.");
        var entry = names.Entries.SingleOrDefault(e => e.RelativePath == choice.Path && e.FileScope is null
            && e.AuthenticatedName?.Mutation is { FileId: null, ContentGeneration: 0 } m
            && m.NodeId == choice.NodeId && m.NodeRevision == choice.NodeRevision);
        return entry is not null ? choice.NodeId : throw new InvalidDataException("The selected destination folder changed. Refresh the list.");
    }

    private static V8VerifiedNamespaceEntry RequireExistingStreamTarget(V8VerifiedNamespace names,
        string path, V8PinnedReadScope prior)
        => names.Entries.SingleOrDefault(e => e.FileScope == prior && e.VerifiedMetadata is not null
            && e.AuthenticatedName is not null && string.Equals(e.RelativePath, path, StringComparison.Ordinal))
            ?? throw new InvalidDataException("The selected file or generation has changed. Refresh the verified list.");

    internal sealed class NormalOwnerStreamDraft : IDisposable
    {
        // Forward-only sparse comparison retains at most four MiB of changed
        // plaintext, one no-change sentinel and one transient input page.
        // Reserve the whole working set up front across concurrent saves.
        private const int SparseRetainedBytes = 4 * 1024 * 1024;
        private static readonly TransferMemoryBudget SparseCompareBudget = new(48);
        private readonly CistaNasV8SigningIdentityClient client;
        private readonly V8OwnerVolumesSession login;
        private readonly V8OwnOwnerVolume volume;
        private readonly V8ContactIdentityCard card;
        private readonly string? replacementPath;
        private readonly V8PinnedReadScope? prior;
        private readonly V8AuthenticatedNamespaceRecord? initialName;
        private readonly NormalNamespaceSelection? destinationDirectory;
        private readonly long revision;
        private readonly CancellationToken lifetime;
        private byte[]? group;
        private byte[]? communication;
        private V8CommunicationIdentity.ScopedSigner? signer;
        private V8SequentialCommitIntent? sequentialFinal;
        private V8DeltaIntent? differentialFinal;
        private int active, started, disposed;
        internal V8PinnedReadScope Target { get; }
        internal Guid Operation { get; }
        internal long Length { get; }
        internal string SourceName { get; }
        internal string DestinationPath => replacementPath ?? (destinationDirectory is null ? SourceName : destinationDirectory.Path + "/" + SourceName);
        internal bool CanConfirmFinal => Volatile.Read(ref sequentialFinal) is not null || Volatile.Read(ref differentialFinal) is not null;

        internal NormalOwnerStreamDraft(CistaNasV8SigningIdentityClient client, V8OwnerVolumesSession login,
            V8OwnOwnerVolume volume, V8ContactIdentityCard card, byte[] group, byte[] communication,
            string sourceName, long length, string? replacementPath, V8PinnedReadScope? prior, V8PinnedReadScope target,
            Guid operation, V8AuthenticatedNamespaceRecord? name, long revision, CancellationToken lifetime, NormalNamespaceSelection? directory,
            V8CommunicationIdentity.ScopedSigner? signer = null)
            => (this.client, this.login, this.volume, this.card, this.group, this.communication, SourceName, Length,
                this.replacementPath, this.prior, Target, Operation, initialName, this.revision, this.lifetime, destinationDirectory, this.signer)
                = (client, login, volume, card, group, communication, sourceName, length, replacementPath, prior,
                    target, operation, name, revision, lifetime, directory, signer);

        internal async Task<V8PinnedReadScope> SaveAsync(Stream? source, CancellationToken ct)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
            if (Interlocked.Exchange(ref active, 1) != 0) throw new InvalidOperationException("The same transfer is already active.");
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(lifetime, ct);
            var stop = linked.Token;
            try
            {
                await client.ConfirmNormalResolvedWriterModeAsync(login, stop).ConfigureAwait(false);
                if (Volatile.Read(ref sequentialFinal) is { } seq)
                    return await V8SequentialReplacementHttp.ReplayResolvedStreamFinalAsync(seq, SendSequential, stop).ConfigureAwait(false);
                if (Volatile.Read(ref differentialFinal) is { } delta)
                    return await client.ConfirmPrivateDifferentialAsync(login, delta,
                        V8PrivateDifferentialHttp.ResolvedFilePrefix(Target.File) + "/draft/final-compact", stop,
                        compact: true, bindDigest: true, resolvedScope: true).ConfigureAwait(false);
                if (Interlocked.Exchange(ref started, 1) != 0 || source is null || !source.CanRead)
                    throw new InvalidOperationException("The forward source was already consumed; only an exact prepared final can be retried.");
                byte[] key = Interlocked.Exchange(ref group, null) ?? throw new ObjectDisposedException(nameof(NormalOwnerStreamDraft));
                byte[] phrase = Interlocked.Exchange(ref communication, null) ?? [];
                using var scopedSigner = Interlocked.Exchange(ref signer, null);
                try
                {
                    stop.ThrowIfCancellationRequested();
                    var names = await client.ListVerifiedOwnerNamespaceAsync(login, card, volume.Scope.VolumeId,
                        volume.Scope.KeyEpoch, key, lifetime, revision, stop).ConfigureAwait(false)
                        ?? throw new InvalidDataException("The current verified owner namespace is unavailable.");
                    var entry = prior is null ? null : RequireExistingStreamTarget(names, replacementPath!, prior);
                    if (initialName is not null)
                    {
                        if (destinationDirectory is not null && RequireInitialDirectory(names, destinationDirectory, SourceName) != initialName.Mutation.ParentNodeId)
                            throw new InvalidDataException("The signed destination folder changed.");
                        RequireFreeInitialName(names, initialName);
                    }
                    if (Target.ContentGeneration <= 2)
                    {
                        long max;
                        if (initialName is not null)
                        {
                            var capacity = await client.ReadNormalWriterInitialCapacityAsync(login, Target.File.VolumeId, stop).ConfigureAwait(false);
                            RequireInitialCapacity(capacity, Length);
                            max = await client.ReadNormalInitialStreamLengthAsync(login, Target, stop).ConfigureAwait(false);
                        }
                        else
                        {
                            var cap = await client.ReadPrivateNamedSequentialWriteCapabilityAsync(login, Target.File.VolumeId,
                                stop, Target.File, initialContinuation: true, resolvedScope: true).ConfigureAwait(false);
                            if (cap?.Target != Target) throw new InvalidDataException("The initial continuation generation changed.");
                            max = cap.MaxPlainLength;
                        }
                        if (Length > max) throw new InvalidDataException("The source exceeds the scoped streaming length.");
                        var reservation = new V8SequentialReservation(Target, Operation, Length,
                            V8SequentialSavePreparation.PlainChunkLimit, initialName);
                        return await V8SequentialReplacementHttp.SaveResolvedStreamAsync(reservation, source, key, login.Pin,
                            phrase, login.SigningSalt, login.SigningDerivationVersion, SendSequential,
                            intent => { stop.ThrowIfCancellationRequested(); ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this); Volatile.Write(ref sequentialFinal, intent); }, stop, max, scopedSigner).ConfigureAwait(false);
                    }
                    int count = V8DeltaSavePreparation.ChunkCount(Length);
                    var capability = await client.ReadPrivateDifferentialWriteCapabilityAsync(login, Target.File.VolumeId, stop,
                        Target.File, resolvedScope: true).ConfigureAwait(false);
                    if (capability?.Target != Target || Length > capability.MaxPlainLength)
                        throw new InvalidDataException("The exact replacement exceeds the scoped length budget.");
                    if (count > capability.MaxChangedChunks)
                        return await SaveSparseForwardAsync(source, entry!, capability, key, phrase, scopedSigner, stop).ConfigureAwait(false);
                    int next = 0;
                    return await client.ReplacePrivateDifferentialOwnerFileAsync(login, entry!, Target, Operation, Length,
                        Enumerable.Range(0, count).ToArray(), async (ordinal, required, token) =>
                        {
                            if (ordinal != next++) throw new InvalidDataException("A sequential provider cannot be read out of order.");
                            var plain = new byte[required];
                            try
                            {
                                await source.ReadExactlyAsync(plain, token).ConfigureAwait(false);
                                if (next == count)
                                {
                                    byte[] end = new byte[1];
                                    try { if (await source.ReadAsync(end, token).ConfigureAwait(false) != 0)
                                        throw new InvalidDataException("The provider length changed during the transfer."); }
                                    finally { CryptographicOperations.ZeroMemory(end); }
                                }
                                return plain;
                            }
                            catch { CryptographicOperations.ZeroMemory(plain); throw; }
                        }, key, phrase, lifetime, stop, fileScoped: true, resolvedScope: true,
                        captureFinal: intent => { stop.ThrowIfCancellationRequested(); ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this); Volatile.Write(ref differentialFinal, intent); }, signer: scopedSigner).ConfigureAwait(false);
                }
                finally { CryptographicOperations.ZeroMemory(key); CryptographicOperations.ZeroMemory(phrase); }
            }
            finally { Volatile.Write(ref active, 0); }
        }

        // For a source larger than the changed-ordinal cap, scan it once
        // against the authenticated exact predecessor without opening a write
        // draft. Keep only a small bounded sparse change set in RAM. If it
        // cannot fit, fail before reserving or staging any new ciphertext.
        private async Task<V8PinnedReadScope> SaveSparseForwardAsync(Stream source,
            V8VerifiedNamespaceEntry entry, V8PrivateDifferentialWriteCapability capability,
            byte[] key, byte[] phrase, V8CommunicationIdentity.ScopedSigner? scopedSigner, CancellationToken stop)
        {
            using var budget = await SparseCompareBudget.ReserveAsync(6, stop).ConfigureAwait(false);
            var changed = new Dictionary<int, byte[]>();
            byte[]? unchangedFirst = null;
            int retained = 0;
            try
            {
                using (var baseline = await client.OpenVerifiedOwnerPinnedFileAsync(login, prior!,
                    entry.VerifiedMetadata!, key, lifetime, stop).ConfigureAwait(false))
                {
                    if (baseline.Scope != prior || baseline.Length > capability.MaxPlainLength)
                        throw new InvalidDataException("The exact verified replacement predecessor is unavailable.");
                    int oldCount = V8DeltaSavePreparation.ChunkCount(baseline.Length);
                    int count = V8DeltaSavePreparation.ChunkCount(Length);
                    for (int ordinal = 0; ordinal < count; ordinal++)
                    {
                        stop.ThrowIfCancellationRequested();
                        int required = V8DeltaSavePreparation.PlainLength(Length, ordinal);
                        byte[]? page = new byte[required];
                        try
                        {
                            await source.ReadExactlyAsync(page, stop).ConfigureAwait(false);
                            bool differs = ordinal >= oldCount
                                || required != V8DeltaSavePreparation.PlainLength(baseline.Length, ordinal)
                                || !await baseline.MatchesVerifiedChunkAsync(ordinal, page, stop).ConfigureAwait(false);
                            if (differs)
                            {
                                if (unchangedFirst is not null)
                                {
                                    CryptographicOperations.ZeroMemory(unchangedFirst);
                                    unchangedFirst = null;
                                }
                                if (changed.Count >= capability.MaxChangedChunks || retained > SparseRetainedBytes - required)
                                    throw new V8SparseForwardChangeBudgetException();
                                changed.Add(ordinal, page);
                                retained += required;
                                page = null;
                            }
                            else if (ordinal == 0 && baseline.Length == Length)
                            {
                                // An explicit identical replacement still records
                                // one fresh ordinal, matching the existing save
                                // contract rather than claiming a new generation
                                // without publishing it.
                                unchangedFirst = page;
                                page = null;
                            }
                        }
                        finally { if (page is not null) CryptographicOperations.ZeroMemory(page); }
                    }
                    byte[] end = new byte[1];
                    try
                    {
                        if (await source.ReadAsync(end, stop).ConfigureAwait(false) != 0)
                            throw new InvalidDataException("The provider length changed during the transfer.");
                    }
                    finally { CryptographicOperations.ZeroMemory(end); }
                    if (changed.Count == 0 && baseline.Length == Length)
                    {
                        changed.Add(0, unchangedFirst ?? throw new InvalidDataException("Missing verified first ordinal."));
                        unchangedFirst = null;
                    }
                }
                stop.ThrowIfCancellationRequested();
                return await client.ReplacePrivateDifferentialOwnerFileAsync(login, entry, Target, Operation, Length,
                    changed.Keys.Order().ToArray(), (ordinal, required, token) =>
                    {
                        token.ThrowIfCancellationRequested();
                        if (!changed.Remove(ordinal, out var page))
                            throw new InvalidDataException("The frozen sparse replacement ordinal is unavailable.");
                        if (page.Length != required)
                        {
                            CryptographicOperations.ZeroMemory(page);
                            throw new InvalidDataException("The frozen sparse replacement geometry changed.");
                        }
                        // The shared differential publisher owns and wipes the
                        // returned page exactly once, including on failure.
                        return ValueTask.FromResult(page);
                    }, key, phrase, lifetime, stop, fileScoped: true, resolvedScope: true,
                    captureFinal: intent => { stop.ThrowIfCancellationRequested(); ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this); Volatile.Write(ref differentialFinal, intent); }, signer: scopedSigner).ConfigureAwait(false);
            }
            finally
            {
                if (unchangedFirst is not null) CryptographicOperations.ZeroMemory(unchangedFirst);
                foreach (var page in changed.Values) CryptographicOperations.ZeroMemory(page);
            }
        }

        private async Task<HttpResponseMessage> SendSequential(HttpRequestMessage message, CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            client.RequireOwnerVolumesSession(login);
            string wire = initialName is null ? V8SequentialReplacementHttp.Route : V8SequentialReplacementHttp.InitialPath(Target.File);
            string endpoint = initialName is null ? client.ResolvedContinuationWriterPath(Target.File) : client.ResolvedInitialWriterPath(Target.File);
            Uri uri = message.RequestUri ?? throw new InvalidDataException("Missing sequential endpoint.");
            if (uri.IsAbsoluteUri || !uri.OriginalString.StartsWith(wire + "/", StringComparison.Ordinal))
                throw new InvalidDataException("The sequential transport cannot leave the exact owner file scope.");
            using var authorized = client.CreateRequest(message.Method, endpoint + uri.OriginalString[wire.Length..]);
            message.RequestUri = authorized.RequestUri;
            message.Headers.Authorization = authorized.Headers.Authorization;
            message.Headers.CacheControl = authorized.Headers.CacheControl;
            foreach (var format in authorized.Headers.Accept) message.Headers.Accept.Add(format);
            return await client._http.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref disposed, 1) != 0) return;
            if (Interlocked.Exchange(ref group, null) is { } key) CryptographicOperations.ZeroMemory(key);
            if (Interlocked.Exchange(ref communication, null) is { } phrase) CryptographicOperations.ZeroMemory(phrase);
            Interlocked.Exchange(ref signer, null)?.Dispose();
            Volatile.Write(ref sequentialFinal, null);
            Volatile.Write(ref differentialFinal, null);
        }
    }

    private async Task<long> ReadNormalInitialStreamLengthAsync(V8OwnerVolumesSession login,
        V8PinnedReadScope target, CancellationToken ct)
    {
        RequireOwnerVolumesSession(login);
        await ConfirmNormalResolvedWriterModeAsync(login, ct).ConfigureAwait(false);
        using var deadline = ReceiverDeadline(ct);
        using var request = CreateRequest(HttpMethod.Get, ResolvedInitialWriterPath(target.File) + $"/capability?volume={target.File.VolumeId:D}");
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.OK || response.Headers.CacheControl?.NoStore != true)
            throw new InvalidDataException("The exact named initial stream capability is unavailable.");
        var cap = await ReadReceiverJsonAsync<V8PrivateSequentialCapability>(response, 4096, deadline.Token).ConfigureAwait(false);
        if (cap.Protocol != ResolvedInitialWriterProtocol || cap.Target != target
            || cap.MaxPlainLength is <= 0 or > V8SequentialReplacementHttp.MaxSupportedPlainLength)
            throw new InvalidDataException("The initial capability does not match the selected file.");
        return cap.MaxPlainLength;
    }
}
