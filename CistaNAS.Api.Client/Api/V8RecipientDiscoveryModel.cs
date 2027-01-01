using CistaNAS.Shared.Crypto.V8;
using System.Security.Cryptography;
using static CistaNAS.Client.Api.CistaNasV8SigningIdentityClient;

namespace CistaNAS.Client.Api;

/// <summary>One page of discovery hints, not authorization or verified volume metadata.</summary>
public sealed record V8RecipientDiscoveryPage(
    Guid SlotId, IReadOnlyList<V8ReceivedVolumeHint> Hints, int? NextOffset);

/// <summary>Verified public attachment coordinates. No wrapped envelope, password or key is retained.</summary>
public sealed record V8CertifiedRecipientVolume(Guid SlotId, Guid VolumeId, string OwnerId, int KeyEpoch);

/// <summary>Platform-neutral model for an explicit, signed-slot recipient discovery screen.
/// The owning UI must cancel its required lifetime on logout or endpoint/account changes,
/// and clear rendered selections when that lifetime ends. No background polling, unlock, or mount.
/// </summary>
public sealed class V8RecipientDiscoveryModel : IDisposable
{
    private readonly object _gate = new();
    private readonly CistaNasV8SigningIdentityClient _client;
    private readonly V8ReceiverSlotsSession _scope;
    private readonly CancellationToken _login;
    private readonly CancellationTokenSource _closing = new();
    private readonly CancellationToken _closed;
    private readonly CancellationTokenRegistration _loginRegistration;
    private V8RecipientDiscoveryPage? _page;
    private long _revision;
    private bool _disposed;

    public V8RecipientDiscoveryModel(CistaNasV8SigningIdentityClient client, V8OwnSigningIdentity ownState,
        Guid expectedDeployment, V8SlotSignerPin independentlyVerifiedSelf, CancellationToken loginLifetime)
    {
        ArgumentNullException.ThrowIfNull(client);
        if (!loginLifetime.CanBeCanceled)
            throw new ArgumentException("A cancellable login lifetime is required.", nameof(loginLifetime));
        loginLifetime.ThrowIfCancellationRequested();
        _client = client;
        _scope = client.BindReceiverSlots(ownState, expectedDeployment, independentlyVerifiedSelf);
        _login = loginLifetime;
        _closed = _closing.Token;
        _loginRegistration = loginLifetime.Register(ClearPage);
    }

    public V8RecipientDiscoveryPage? CurrentPage
    {
        get
        {
            lock (_gate) return _disposed || _login.IsCancellationRequested ? null : _page;
        }
    }

    /// <summary>Fetch a verified, current slot first; never use a list row as proof of slot policy.
    /// An unavailable endpoint or slot leaves no rows. The latest explicit refresh wins.
    /// </summary>
    public async Task<V8RecipientDiscoveryPage?> RefreshAsync(Guid slotId, int offset = 0, int limit = 32,
        CancellationToken ct = default)
    {
        if (slotId == Guid.Empty) throw new ArgumentException("Choose a receiver slot.", nameof(slotId));
        if (offset is < 0 or > 1024) throw new ArgumentOutOfRangeException(nameof(offset));
        if (limit is < 1 or > 64) throw new ArgumentOutOfRangeException(nameof(limit));
        using var operation = BeginOperation(ct);
        var token = operation.Token;
        long revision;
        lock (_gate)
        {
            token.ThrowIfCancellationRequested();
            revision = ++_revision;
            _page = null;
        }

        var slot = await _client.ReadReceiverSlotAsync(_scope, slotId, token).ConfigureAwait(false);
        var remote = slot is null ? null
            : await _client.ListReceivedVolumeHintsAsync(_scope, slot, offset, limit, token).ConfigureAwait(false);
        var next = remote is null ? null : new V8RecipientDiscoveryPage(slotId,
            Array.AsReadOnly(remote.Items.ToArray()), remote.NextOffset);
        lock (_gate)
        {
            token.ThrowIfCancellationRequested();
            if (_disposed || revision != _revision) return null;
            _page = next;
            return next;
        }
    }

    /// <summary>Explicitly verify the selected attachment with a previously independently
    /// confirmed owner. An unsigned or stale choice is never treated as verified metadata.
    /// The wrapped key is deliberately not returned or cached by this model.
    /// </summary>
    public async Task<V8CertifiedRecipientVolume?> CertifyAsync(Guid volumeId, V8VerifiedSlotOwner trustedOwner,
        CancellationToken ct = default)
        => (await ReadVerifiedAttachmentAsync(volumeId, trustedOwner, ct).ConfigureAwait(false))?.Volume;

    /// <summary>True only in serving modes that explicitly permit existing-volume controls.</summary>
    public bool CanRevokeReceivedVolume => _client.CanWriteExistingVolumeControlPlane && !_login.IsCancellationRequested;

    /// <summary>Explicit user-confirmed removal of the current verified attachment; this
    /// does not delete the owner's file, erase received plaintext, or revoke other slots.
    /// Re-read the signed grant before sending; invalidate the discovery page even on an
    /// uncertain response so the UI must refresh rather than reusing stale access.</summary>
    public async Task<bool> RevokeCertifiedVolumeAsync(V8CertifiedRecipientVolume selected,
        V8VerifiedSlotOwner owner, CancellationToken ct = default)
    {
        using var op = BeginOperation(ct);
        if (!CanRevokeReceivedVolume) return false;
        var attachment = await ReadVerifiedAttachmentAsync(selected.VolumeId, owner, op.Token).ConfigureAwait(false);
        if (attachment is null || attachment.Volume != selected) return false;
        lock (_gate)
        {
            op.Token.ThrowIfCancellationRequested();
            if (_disposed || attachment.Revision != _revision) return false;
            ++_revision;
            _page = null;
        }
        return await _client.RevokeReceivedVolumeAsync(_scope, attachment.Key, _login, op.Token).ConfigureAwait(false);
    }

    /// <summary>Return untrusted file coordinates only. A fresh attachment verification must
    /// match the already certified recipient selection before making the list request.</summary>
    internal async Task<V8ReceivedFileHintPage?> ListCertifiedVolumeFilesAsync(
        V8CertifiedRecipientVolume selected, V8VerifiedSlotOwner owner, int offset, CancellationToken ct)
    {
        using var op = BeginOperation(ct);
        var attachment = await ReadVerifiedAttachmentAsync(selected.VolumeId, owner, op.Token).ConfigureAwait(false);
        if (attachment is null || attachment.Volume != selected) return null;
        lock (_gate)
        {
            op.Token.ThrowIfCancellationRequested();
            if (_disposed || attachment.Revision != _revision) return null;
        }
        var page = await _client.ListReceivedFileHintsAsync(_scope, attachment.Key, _login,
            offset: offset, ct: op.Token).ConfigureAwait(false);
        lock (_gate)
        {
            op.Token.ThrowIfCancellationRequested();
            return _disposed || attachment.Revision != _revision ? null : page;
        }
    }

    /// <summary>Open one explicitly selected generation under a fresh verified attachment and
    /// a statement signed by the independently pinned owner. The hint is not proof of freshness.</summary>
    internal async Task<V8PinnedFileReader?> OpenCertifiedVolumeFileAsync(
        V8CertifiedRecipientVolume selected, V8VerifiedSlotOwner owner, V8ReceivedFileHint hint,
        ReadOnlyMemory<byte> slotPassphrase, CancellationToken ct, bool allowAuthenticatedRamCache = false)
    {
        if (hint.FileId == Guid.Empty || hint.ContentGeneration < 1)
            throw new ArgumentException("Choose an exact file ID and generation.", nameof(hint));
        using var op = BeginOperation(ct);
        var attachment = await ReadVerifiedAttachmentAsync(selected.VolumeId, owner, op.Token).ConfigureAwait(false);
        if (attachment is null || attachment.Volume != selected) return null;
        var expected = new V8PinnedReadScope(
            new V8FileDekContext(_scope.DeploymentId, selected.VolumeId, hint.FileId, selected.KeyEpoch),
            hint.ContentGeneration);
        var reader = await _client.OpenDeliveredRecipientFileAsync(_scope, attachment.Key, hint, expected,
            slotPassphrase, _login, op.Token, allowAuthenticatedRamCache).ConfigureAwait(false);
        try
        {
            lock (_gate)
            {
                op.Token.ThrowIfCancellationRequested();
                if (!_disposed && attachment.Revision == _revision) return reader;
            }
        }
        catch { reader.Dispose(); throw; }
        reader.Dispose();
        return null;
    }

    // Filename labels are never taken from the hint endpoint. A fresh trusted attachment and
    // local slot unlock are required before exposing the signed namespace.
    internal async Task<V8VerifiedNamespace?> ListCertifiedVolumeNamesAsync(
        V8CertifiedRecipientVolume selected, V8VerifiedSlotOwner owner, ReadOnlyMemory<byte> slotPassphrase,
        long minimumCatalogRevision, CancellationToken ct)
    {
        using var op = BeginOperation(ct);
        var attachment = await ReadVerifiedAttachmentAsync(selected.VolumeId, owner, op.Token).ConfigureAwait(false);
        if (attachment is null || attachment.Volume != selected) return null;
        var names = await _client.ListVerifiedReceiverNamespaceAsync(_scope, attachment.Key,
            slotPassphrase.Span, _login, minimumCatalogRevision, op.Token).ConfigureAwait(false);
        lock (_gate)
        {
            op.Token.ThrowIfCancellationRequested();
            return _disposed || attachment.Revision != _revision ? null : names;
        }
    }

    internal async Task<V8PinnedFileReader?> OpenCertifiedNamedVolumeFileAsync(
        V8CertifiedRecipientVolume selected, V8VerifiedSlotOwner owner, V8VerifiedNamespaceEntry entry,
        long minimumCatalogRevision, ReadOnlyMemory<byte> slotPassphrase, CancellationToken ct)
    {
        if (entry.FileScope is not { } expected || entry.VerifiedMetadata is not { } metadata
            || expected.File.DeploymentId != _scope.DeploymentId || expected.File.VolumeId != selected.VolumeId
            || expected.File.KeyEpoch != selected.KeyEpoch)
            throw new ArgumentException("Choose a file from this verified namespace.", nameof(entry));
        using var op = BeginOperation(ct);
        var attachment = await ReadVerifiedAttachmentAsync(selected.VolumeId, owner, op.Token).ConfigureAwait(false);
        if (attachment is null || attachment.Volume != selected) return null;
        var names = await _client.ListVerifiedReceiverNamespaceAsync(_scope, attachment.Key,
            slotPassphrase.Span, _login, minimumCatalogRevision, op.Token).ConfigureAwait(false);
        var current = names?.Entries.SingleOrDefault(x => x.FileScope == expected
            && string.Equals(x.RelativePath, entry.RelativePath, StringComparison.Ordinal));
        if (current?.VerifiedMetadata is not { } confirmed || !confirmed.AsSpan().SequenceEqual(metadata))
            return null;
        var reader = await _client.OpenRecipientPinnedFileAsync(_scope, attachment.Key, expected,
            confirmed, slotPassphrase.Span, _login, op.Token).ConfigureAwait(false);
        try
        {
            lock (_gate)
            {
                op.Token.ThrowIfCancellationRequested();
                if (!_disposed && attachment.Revision == _revision) return reader;
            }
        }
        catch { reader.Dispose(); throw; }
        reader.Dispose();
        return null;
    }

    // Browser-only KDF bridge: the callback receives a freshly certified
    // attachment and returns an ephemeral unlocked key. All scope, pin,
    // namespace and stale operation checks remain here, not in the UI.
    internal async Task<V8VerifiedNamespace?> ListCertifiedVolumeNamesWithUnlockAsync(
        V8CertifiedRecipientVolume selected, V8VerifiedSlotOwner owner,
        Func<V8ReceiverSlotsSession, V8ReceivedKey, CancellationToken, Task<byte[]>> unlock,
        long minimumCatalogRevision, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(unlock);
        using var op = BeginOperation(ct);
        var attachment = await ReadVerifiedAttachmentAsync(selected.VolumeId, owner, op.Token).ConfigureAwait(false);
        if (attachment is null || attachment.Volume != selected) return null;
        byte[] key = await unlock(_scope, attachment.Key, op.Token).ConfigureAwait(false);
        try
        {
            var names = await _client.ListVerifiedReceiverNamespaceUsingGroupKeyAsync(_scope, attachment.Key,
                key, _login, minimumCatalogRevision, op.Token).ConfigureAwait(false);
            lock (_gate)
            {
                op.Token.ThrowIfCancellationRequested();
                return _disposed || attachment.Revision != _revision ? null : names;
            }
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    internal async Task<V8PinnedFileReader?> OpenCertifiedNamedVolumeFileWithUnlockAsync(
        V8CertifiedRecipientVolume selected, V8VerifiedSlotOwner owner, V8VerifiedNamespaceEntry entry,
        long minimumCatalogRevision, Func<V8ReceiverSlotsSession, V8ReceivedKey, CancellationToken, Task<byte[]>> unlock,
        CancellationToken ct, bool allowAuthenticatedRamCache = false)
    {
        ArgumentNullException.ThrowIfNull(unlock);
        if (entry.FileScope is not { } expected || entry.VerifiedMetadata is not { } metadata
            || expected.File.DeploymentId != _scope.DeploymentId || expected.File.VolumeId != selected.VolumeId
            || expected.File.KeyEpoch != selected.KeyEpoch)
            throw new ArgumentException("Choose a file from this verified namespace.", nameof(entry));
        using var op = BeginOperation(ct);
        var attachment = await ReadVerifiedAttachmentAsync(selected.VolumeId, owner, op.Token).ConfigureAwait(false);
        if (attachment is null || attachment.Volume != selected) return null;
        byte[] key = await unlock(_scope, attachment.Key, op.Token).ConfigureAwait(false);
        try
        {
            var names = await _client.ListVerifiedReceiverNamespaceUsingGroupKeyAsync(_scope, attachment.Key,
                key, _login, minimumCatalogRevision, op.Token).ConfigureAwait(false);
            var current = names?.Entries.SingleOrDefault(x => x.FileScope == expected
                && string.Equals(x.RelativePath, entry.RelativePath, StringComparison.Ordinal));
            if (current?.VerifiedMetadata is not { } confirmed || !confirmed.AsSpan().SequenceEqual(metadata))
                return null;
            var reader = await _client.OpenRecipientPinnedFileUsingGroupKeyAsync(_scope, attachment.Key, expected,
                confirmed, key, _login, op.Token, allowAuthenticatedRamCache).ConfigureAwait(false);
            try
            {
                lock (_gate)
                {
                    op.Token.ThrowIfCancellationRequested();
                    if (!_disposed && attachment.Revision == _revision) return reader;
                }
            }
            catch { reader.Dispose(); throw; }
            reader.Dispose();
            return null;
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    /// <summary>Recheck a still-selected open document without retaining any passphrase or key.
    /// Opening a different row still requires full name and file verification.</summary>
    internal async Task<bool> RevalidateOpenedNamedVolumeFileAsync(
        V8CertifiedRecipientVolume selected, V8VerifiedSlotOwner owner, V8VerifiedNamespaceEntry entry,
        CancellationToken ct)
    {
        if (entry.FileScope is not { } expected || entry.VerifiedMetadata is not { } metadata
            || expected.File.DeploymentId != _scope.DeploymentId || expected.File.VolumeId != selected.VolumeId
            || expected.File.KeyEpoch != selected.KeyEpoch)
            return false;
        using var op = BeginOperation(ct);
        var attachment = await ReadVerifiedAttachmentAsync(selected.VolumeId, owner, op.Token).ConfigureAwait(false);
        if (attachment is null || attachment.Volume != selected) return false;
        bool current = await _client.RevalidateRecipientPinnedDescriptorAsync(_scope, attachment.Key, expected,
            metadata, _login, op.Token).ConfigureAwait(false);
        lock (_gate)
        {
            op.Token.ThrowIfCancellationRequested();
            return current && !_disposed && attachment.Revision == _revision;
        }
    }

    private sealed record VerifiedAttachment(V8CertifiedRecipientVolume Volume, V8ReceivedKey Key, long Revision);

    private async Task<VerifiedAttachment?> ReadVerifiedAttachmentAsync(Guid volumeId, V8VerifiedSlotOwner trustedOwner,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(trustedOwner);
        using var operation = BeginOperation(ct);
        var token = operation.Token;
        V8RecipientDiscoveryPage page;
        V8ReceivedVolumeHint chosen;
        long revision;
        lock (_gate)
        {
            token.ThrowIfCancellationRequested();
            if (_disposed) return null;
            page = _page ?? throw new InvalidOperationException("Refresh and choose a received volume first.");
            chosen = page.Hints.FirstOrDefault(hint => hint.VolumeId == volumeId)
                ?? throw new ArgumentException("The volume is not on the current discovery page.", nameof(volumeId));
            revision = _revision;
        }

        if (trustedOwner.DeploymentId != _scope.DeploymentId
            || !string.Equals(trustedOwner.OwnerId, chosen.OwnerId, StringComparison.Ordinal))
            throw new ArgumentException("The independently confirmed owner must match the selected volume.", nameof(trustedOwner));

        // Re-read the signed slot in the current login; {volume, owner, epoch} from the hint
        // are expected coordinates, not proof. The typed attachment client verifies the pin
        // against the current signed policy before it sends the envelope request.
        var slot = await _client.ReadReceiverSlotAsync(_scope, page.SlotId, token).ConfigureAwait(false);
        if (slot is null) return null;
        lock (_gate)
        {
            token.ThrowIfCancellationRequested();
            if (_disposed || revision != _revision) return null;
        }
        // New servers return the exact policy for this live grant. Older servers
        // may omit this route: falling back to the already verified CURRENT slot
        // still requires the live key-envelope route and exact signed owner pin.
        var bound = await _client.ReadBoundReceivedPolicyAsync(_scope, chosen.VolumeId, chosen.KeyEpoch, slot, token)
            .ConfigureAwait(false) ?? slot;
        if (!bound.Policy.Owners.Any(p => p.UserId == trustedOwner.OwnerId
            && string.Equals(p.Fingerprint, trustedOwner.Pin.Fingerprint, StringComparison.OrdinalIgnoreCase))) return null;
        var expected = new V8SlotGroupKeyScope(_scope.DeploymentId, page.SlotId, chosen.VolumeId, chosen.OwnerId,
            chosen.KeyEpoch, bound.Policy.Generation, V8SlotSignatures.GetPolicyDigest(bound.Policy));
        var certified = await _client.ReadReceivedKeyAsync(_scope, expected, bound, trustedOwner.Pin, token)
            .ConfigureAwait(false);
        lock (_gate)
        {
            token.ThrowIfCancellationRequested();
            return _disposed || revision != _revision || certified is null ? null
                : new(new(page.SlotId, certified.VolumeId, chosen.OwnerId, certified.KeyEpoch), certified, revision);
        }
    }

    private CancellationTokenSource BeginOperation(CancellationToken ct)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            _login.ThrowIfCancellationRequested();
            ct.ThrowIfCancellationRequested();
            return CancellationTokenSource.CreateLinkedTokenSource(_login, _closed, ct);
        }
    }

    private void ClearPage()
    {
        lock (_gate)
        {
            ++_revision;
            _page = null;
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            ++_revision;
            _page = null;
        }
        // No callbacks/cancellation under the state lock.
        try { _closing.Cancel(); }
        finally
        {
            _loginRegistration.Dispose();
            _closing.Dispose();
        }
    }
}
