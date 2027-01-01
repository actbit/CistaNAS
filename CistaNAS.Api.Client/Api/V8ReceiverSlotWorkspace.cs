using System.Security.Cryptography;
using System.Text;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Client.Api;

/// <summary>An allowed volume owner whose account and signing fingerprint were confirmed outside
/// the server response. The server will still check actual ownership on a later attachment.</summary>
public sealed class V8VerifiedSlotOwner
{
    private V8VerifiedSlotOwner(Guid deploymentId, V8SlotSignerPin pin)
        => (DeploymentId, Pin) = (deploymentId, pin);

    public Guid DeploymentId { get; }
    public string OwnerId => Pin.UserId;
    public string SigningFingerprint => Pin.Fingerprint;
    internal V8SlotSignerPin Pin { get; }

    /// <summary>Accept only a contact card matching the independently authenticated account ID
    /// and full 64-digit signing fingerprint. Never enter values from the same card to itself.</summary>
    public static V8VerifiedSlotOwner Confirm(V8ContactIdentityCard? card, Guid expectedDeploymentId,
        string independentlyVerifiedOwnerId, string independentlyVerifiedFingerprint)
    {
        if (!V8ContactIdentity.TryConfirmPin(card, expectedDeploymentId, independentlyVerifiedOwnerId,
            independentlyVerifiedFingerprint, out var pin))
            throw new InvalidDataException("The V8 owner contact does not match the independently confirmed identity.");
        return new V8VerifiedSlotOwner(expectedDeploymentId, pin!);
    }
}

/// <summary>A public, already-signed slot draft. Keeping this draft for an explicit retry
/// does not retain either password; reuse it to preserve the same slot ID and signatures.</summary>
public sealed class V8PreparedReceiverSlot
{
    internal V8PreparedReceiverSlot(object workspace, V8ReceiverSlotRegistration registration,
        V8VaultConsentSnapshot? vaultConsent = null)
        => (Workspace, Registration, VaultConsent) = (workspace, registration, vaultConsent);

    internal V8VaultConsentSnapshot? VaultConsent { get; }
    internal object Workspace { get; }
    internal V8ReceiverSlotRegistration Registration { get; }
    public Guid SlotId => Registration.Policy.SlotId;
    public int MaxVolumes => Registration.Policy.MaxVolumes;
    public int AllowedOwnerCount => Registration.Policy.Owners.Count;
}

/// <summary>A separate public, signed edit bound to the verified old generation and digest.</summary>
public sealed class V8PreparedReceiverSlotUpdate
{
    internal V8PreparedReceiverSlotUpdate(object workspace, V8ReceiverSlotUpdate update)
        => (Workspace, Update) = (workspace, update);
    internal object Workspace { get; }
    internal V8ReceiverSlotUpdate Update { get; }
    public Guid SlotId => Update.Registration.Policy.SlotId;
    public int Generation => Update.Registration.Policy.Generation;

    /// <summary>Compare the exact previously prepared public proof to a verified readback.</summary>
    public bool Matches(V8ReceiverSlotRegistration? actual)
    {
        var expected = Update.Registration;
        return actual is not null
            && CryptographicOperations.FixedTimeEquals(V8SlotSignatures.GetPolicyDigest(expected.Policy), V8SlotSignatures.GetPolicyDigest(actual.Policy))
            && CryptographicOperations.FixedTimeEquals(expected.PolicySignature, actual.PolicySignature)
            && CryptographicOperations.FixedTimeEquals(expected.SlotEncryptionPublicKey, actual.SlotEncryptionPublicKey)
            && expected.UserSet.Count == actual.UserSet.Count && expected.UserSet.All(x => actual.UserSet.Any(y =>
                x.UserId == y.UserId && x.Fingerprint == y.Fingerprint
                && CryptographicOperations.FixedTimeEquals(x.Signature, y.Signature)));
    }
}

/// <summary>The selected vault entry or its current consent cannot be used to create this slot.</summary>
public sealed class V8SlotVaultUnavailableException : InvalidOperationException
{
    internal V8SlotVaultUnavailableException() : base("The scoped communication vault entry is unavailable.") { }
}

/// <summary>Platform-neutral receiver-slot workflow for a currently logged-in native client.
/// Does nothing automatically. The caller owns the HTTPS client and cancels the mandatory
/// login lifetime on logout, token change, or endpoint change.</summary>
public sealed class V8ReceiverSlotWorkspace : IDisposable
{
    private const int MaxOwners = 64;
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private readonly CistaNasV8SigningIdentityClient _client;
    private readonly V8ReceiverSlotsSession _scope;
    private readonly byte[] _signingSalt;
    private readonly int _signingDerivationVersion;
    private readonly object _workspace = new();
    private readonly CancellationToken _lifetime;
    private CancellationTokenSource? _stop;

    public V8ReceiverSlotWorkspace(CistaNasV8SigningIdentityClient client, V8OwnSigningIdentity ownState,
        Guid expectedDeploymentId, V8SlotSignerPin locallyTrustedSelf, CancellationToken loginLifetime)
    {
        ArgumentNullException.ThrowIfNull(client);
        if (!loginLifetime.CanBeCanceled)
            throw new ArgumentException("A cancellable V8 login lifetime is required.", nameof(loginLifetime));
        loginLifetime.ThrowIfCancellationRequested();

        _client = client;
        _scope = client.BindReceiverSlots(ownState, expectedDeploymentId, locallyTrustedSelf);
        var enrolled = ownState.Enrollment!;
        // Copy only public enrollment fields used for a later local signing operation.
        // Verify the saved salt belongs to the pinned identity as well as the public key.
        var captured = enrolled with
        {
            Salt = enrolled.Salt.ToArray(),
            Signature = enrolled.Signature.ToArray(),
            Card = enrolled.Card with { SigningPublicKey = enrolled.Card.SigningPublicKey.ToArray() },
        };
        if (!V8IdentityEnrollmentProof.Verify(captured, _scope.DeploymentId, _scope.RecipientId)
            || !V8ContactIdentity.TryConfirmPin(captured.Card, _scope.DeploymentId, _scope.RecipientId,
                _scope.TrustedPin.Fingerprint, out _))
            throw new InvalidDataException("The V8 signing identity enrollment changed.");

        _signingSalt = captured.Salt;
        _signingDerivationVersion = captured.DerivationVersion;
        _stop = CancellationTokenSource.CreateLinkedTokenSource(loginLifetime);
        _lifetime = _stop.Token;
    }

    /// <summary>Locally prepares one new slot. Performs memory-hard cryptography, so a UI should
    /// call off its main thread. The caller must zero both UTF-8 buffers in a finally block.
    /// No network request, passphrase retention, or extra password is involved.</summary>
    public V8PreparedReceiverSlot PrepareCreate(IReadOnlyList<V8VerifiedSlotOwner> allowedOwners, int maxVolumes,
        ReadOnlySpan<byte> slotPassphraseUtf8, ReadOnlySpan<byte> communicationPassphraseUtf8, CancellationToken ct = default)
    {
        using var operation = BeginOperation(ct);
        var cancellation = operation.Token;
        var pins = ValidateOwners(allowedOwners, maxVolumes);
        RequirePassphrase(slotPassphraseUtf8, nameof(slotPassphraseUtf8));
        RequirePassphrase(communicationPassphraseUtf8, nameof(communicationPassphraseUtf8));
        if (CryptographicOperations.FixedTimeEquals(slotPassphraseUtf8, communicationPassphraseUtf8))
            throw new ArgumentException("Choose a slot passphrase different from the communication passphrase.", nameof(slotPassphraseUtf8));

        cancellation.ThrowIfCancellationRequested();
        var id = Guid.NewGuid();
        byte[] salt = V8SlotIdentity.CreateSalt();
        byte[] encryptionKey = V8SlotIdentity.DerivePublicKey(slotPassphraseUtf8, salt,
            V8SlotIdentity.DerivationVersion, id, _scope.RecipientId);
        cancellation.ThrowIfCancellationRequested();
        var policy = new V8SlotPolicy(_scope.DeploymentId, id, _scope.RecipientId, SHA256.HashData(encryptionKey),
            salt, V8SlotIdentity.DerivationVersion, maxVolumes, Generation: 1, Owners: pins.ToArray());
        var signed = V8CommunicationIdentity.SignPolicy(communicationPassphraseUtf8, _signingSalt,
            _signingDerivationVersion, _scope.DeploymentId, _scope.TrustedPin, policy);
        cancellation.ThrowIfCancellationRequested();

        return new V8PreparedReceiverSlot(_workspace,
            new V8ReceiverSlotRegistration(policy, signed.Signature, encryptionKey, signed.UserSet));
    }

    // Browser memory-hard derivation uses only the fixed v1 Argon2id provider.
    // The workspace retains ownership of the exact slot ID, trusted pins,
    // salts, policy signatures and cancellation. No private key or passphrase
    // becomes part of the public draft.
    internal async Task<V8PreparedReceiverSlot> PrepareCreateWithArgonAsync(
        IReadOnlyList<V8VerifiedSlotOwner> allowedOwners, int maxVolumes,
        ReadOnlyMemory<byte> slotPassphrase, ReadOnlyMemory<byte> communicationPassphrase,
        Func<byte[], byte[], int, CancellationToken, Task<byte[]>> deriveArgonBase, CancellationToken ct)
    {
        using var operation = BeginOperation(ct);
        var token = operation.Token;
        if (!_client.CanWriteExistingVolumeControlPlane) throw new NotSupportedException("The V8 control plane is read-only.");
        ArgumentNullException.ThrowIfNull(deriveArgonBase);
        var pins = ValidateOwners(allowedOwners, maxVolumes);
        RequirePassphrase(slotPassphrase.Span, nameof(slotPassphrase));
        RequirePassphrase(communicationPassphrase.Span, nameof(communicationPassphrase));
        if (CryptographicOperations.FixedTimeEquals(slotPassphrase.Span, communicationPassphrase.Span))
            throw new ArgumentException("Choose a different slot passphrase.");
        byte[] slotBytes = slotPassphrase.ToArray(), commBytes = communicationPassphrase.ToArray();
        byte[] salt = V8SlotIdentity.CreateSalt(), slotBase = [], signingBase = [];
        try
        {
            var id = Guid.NewGuid();
            // Validate the enrolled communication key before computing the KEM key.
            signingBase = await deriveArgonBase(commBytes, _signingSalt.ToArray(), _signingDerivationVersion, token);
            token.ThrowIfCancellationRequested();
            using var signer = V8CommunicationIdentity.CreateScopedSignerFromArgonBase(signingBase, _signingSalt,
                _signingDerivationVersion, _scope.DeploymentId, _scope.TrustedPin);
            CryptographicOperations.ZeroMemory(signingBase);
            CryptographicOperations.ZeroMemory(commBytes);
            slotBase = await deriveArgonBase(slotBytes, salt.ToArray(), V8SlotIdentity.DerivationVersion, token);
            token.ThrowIfCancellationRequested();
            byte[] publicKey = V8SlotIdentity.DerivePublicKeyFromArgonBase(slotBase, salt,
                V8SlotIdentity.DerivationVersion, id, _scope.RecipientId);
            var policy = new V8SlotPolicy(_scope.DeploymentId, id, _scope.RecipientId, SHA256.HashData(publicKey),
                salt, V8SlotIdentity.DerivationVersion, maxVolumes, Generation: 1, Owners: pins.ToArray());
            var signed = signer.SignPolicy(_scope.DeploymentId, _scope.TrustedPin, policy);
            token.ThrowIfCancellationRequested();
            return new(_workspace, new(policy, signed.Signature, publicKey, signed.UserSet));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(slotBytes);
            CryptographicOperations.ZeroMemory(commBytes);
            CryptographicOperations.ZeroMemory(slotBase);
            CryptographicOperations.ZeroMemory(signingBase);
        }
    }

    private List<V8SlotSignerPin> ValidateOwners(IReadOnlyList<V8VerifiedSlotOwner> allowedOwners, int maxVolumes)
    {
        ArgumentNullException.ThrowIfNull(allowedOwners);
        if (maxVolumes is < 1 or > 1024)
            throw new ArgumentOutOfRangeException(nameof(maxVolumes), "A V8 receiver slot can hold 1 through 1024 volumes.");
        if (allowedOwners.Count is < 1 or > MaxOwners)
            throw new ArgumentException("A V8 receiver slot needs 1 through 64 confirmed owners.", nameof(allowedOwners));

        var pins = new List<V8SlotSignerPin>(allowedOwners.Count);
        var accounts = new HashSet<string>(StringComparer.Ordinal);
        foreach (var owner in allowedOwners)
        {
            if (owner is null || owner.DeploymentId != _scope.DeploymentId || pins.Count == MaxOwners
                || !accounts.Add(owner.OwnerId))
                throw new ArgumentException("Every V8 owner must be unique and independently confirmed for this deployment.", nameof(allowedOwners));
            pins.Add(owner.Pin);
        }
        if (pins.Count == 0)
            throw new ArgumentException("At least one confirmed owner is required.", nameof(allowedOwners));
        return pins;
    }

    /// <summary>Reads the current signed policy through this verified session.
    /// The caller must confirm the owner pins again and clear its communication
    /// passphrase buffer. No slot passphrase or key rotation is involved.</summary>
    public bool CanEditUnusedSlots => !_lifetime.IsCancellationRequested && _client.CanEditUnusedReceiverSlots;
    public bool CanEditActiveSlots => !_lifetime.IsCancellationRequested && _client.CanEditActiveReceiverSlots;
    /// <summary>UI capability only. The signed CAS and server-side attachment
    /// validation remain the authority; a summary never grants permission.</summary>
    public bool CanEditSlot(V8ReceiverSlotSummary slot) => CanEditUnusedSlots
        && slot is not null && slot.ActiveVolumes >= 0 && slot.ActiveVolumes <= slot.MaxVolumes
        && (slot.ActiveVolumes == 0 || CanEditActiveSlots);

    public Task<V8PreparedReceiverSlotUpdate> PrepareUpdateAsync(Guid slotId,
        IReadOnlyList<V8VerifiedSlotOwner> allowedOwners, int maxVolumes,
        ReadOnlyMemory<byte> communicationPassphraseUtf8, CancellationToken ct = default)
        => PrepareUpdateCoreAsync(slotId, allowedOwners, maxVolumes, communicationPassphraseUtf8, null, null, ct);

    /// <summary>UI edit is anchored to the exact signed generation the recipient reviewed.
    /// A changed policy is a conflict, never a silently rebased edit.</summary>
    public Task<V8PreparedReceiverSlotUpdate> PrepareReviewedUnusedUpdateAsync(Guid slotId,
        int expectedGeneration, ReadOnlyMemory<byte> expectedDigest,
        IReadOnlyList<V8VerifiedSlotOwner> allowedOwners, int maxVolumes,
        ReadOnlyMemory<byte> communicationPassphraseUtf8, CancellationToken ct = default)
    {
        if (!CanEditUnusedSlots) throw new NotSupportedException("Unused receiver-slot editing is not advertised.");
        if (expectedGeneration < 1 || expectedDigest.Length != 32) throw new ArgumentException("A reviewed signed policy is required.");
        return PrepareUpdateCoreAsync(slotId, allowedOwners, maxVolumes, communicationPassphraseUtf8,
            expectedGeneration, expectedDigest.ToArray(), ct);
    }

    private async Task<V8PreparedReceiverSlotUpdate> PrepareUpdateCoreAsync(Guid slotId,
        IReadOnlyList<V8VerifiedSlotOwner> allowedOwners, int maxVolumes,
        ReadOnlyMemory<byte> communicationPassphraseUtf8, int? reviewedGeneration, byte[]? reviewedDigest,
        CancellationToken ct)
    {
        using var operation = BeginOperation(ct);
        var token = operation.Token;
        if (!_client.CanWriteExistingVolumeControlPlane) throw new NotSupportedException("The V8 control plane is read-only.");
        var pins = ValidateOwners(allowedOwners, maxVolumes);
        RequirePassphrase(communicationPassphraseUtf8.Span, nameof(communicationPassphraseUtf8));
        var current = await _client.ReadReceiverSlotAsync(_scope, slotId, token).ConfigureAwait(false)
            ?? throw new InvalidDataException("The current verified receiver slot is unavailable.");
        var old = current.Policy;
        if (reviewedGeneration is int generation && (old.Generation != generation
            || reviewedDigest is null || !CryptographicOperations.FixedTimeEquals(reviewedDigest, V8SlotSignatures.GetPolicyDigest(old))))
            throw new InvalidDataException("The reviewed receiver slot changed; reload and confirm it again.");
        if (old.Generation == int.MaxValue) throw new InvalidOperationException("The receiver slot generation is exhausted.");
        var replacement = old with { Generation = checked(old.Generation + 1), MaxVolumes = maxVolumes,
            Owners = pins.ToArray() };
        token.ThrowIfCancellationRequested();
        var signed = await Task.Run(() => V8CommunicationIdentity.SignPolicy(communicationPassphraseUtf8.Span,
            _signingSalt, _signingDerivationVersion, _scope.DeploymentId, _scope.TrustedPin, replacement), token)
            .ConfigureAwait(false);
        token.ThrowIfCancellationRequested();
        return new V8PreparedReceiverSlotUpdate(_workspace, new V8ReceiverSlotUpdate(old.Generation,
            V8SlotSignatures.GetPolicyDigest(old), new V8ReceiverSlotRegistration(replacement, signed.Signature,
                current.SlotEncryptionPublicKey, signed.UserSet)));
    }

    // WASM uses the existing platform Argon implementation, never a different
    // KDF or a secret sent to the server. It obeys the same reviewed CAS.
    internal async Task<V8PreparedReceiverSlotUpdate> PrepareReviewedUnusedUpdateWithArgonAsync(Guid slotId,
        int expectedGeneration, ReadOnlyMemory<byte> expectedDigest, IReadOnlyList<V8VerifiedSlotOwner> allowedOwners,
        int maxVolumes, ReadOnlyMemory<byte> communicationPassphrase,
        Func<byte[], byte[], int, CancellationToken, Task<byte[]>> deriveArgonBase, CancellationToken ct)
    {
        using var operation = BeginOperation(ct);
        var token = operation.Token;
        if (!CanEditUnusedSlots) throw new NotSupportedException("Unused receiver-slot editing is not advertised.");
        ArgumentNullException.ThrowIfNull(deriveArgonBase);
        if (expectedGeneration < 1 || expectedDigest.Length != 32)
            throw new ArgumentException("A reviewed signed policy is required.");
        var reviewed = expectedDigest.ToArray();
        var pins = ValidateOwners(allowedOwners, maxVolumes);
        RequirePassphrase(communicationPassphrase.Span, nameof(communicationPassphrase));
        var current = await _client.ReadReceiverSlotAsync(_scope, slotId, token).ConfigureAwait(false)
            ?? throw new InvalidDataException("The current verified receiver slot is unavailable.");
        var old = current.Policy;
        if (old.Generation != expectedGeneration || old.Generation == int.MaxValue
            || !CryptographicOperations.FixedTimeEquals(reviewed, V8SlotSignatures.GetPolicyDigest(old)))
            throw new InvalidDataException("The reviewed receiver slot changed; reload and confirm it again.");
        byte[] password = communicationPassphrase.ToArray(), signingBase = [];
        try
        {
            signingBase = await deriveArgonBase(password, _signingSalt.ToArray(), _signingDerivationVersion, token);
            token.ThrowIfCancellationRequested();
            using var signer = V8CommunicationIdentity.CreateScopedSignerFromArgonBase(signingBase, _signingSalt,
                _signingDerivationVersion, _scope.DeploymentId, _scope.TrustedPin);
            var replacement = old with { Generation = checked(old.Generation + 1), MaxVolumes = maxVolumes, Owners = pins.ToArray() };
            var signed = signer.SignPolicy(_scope.DeploymentId, _scope.TrustedPin, replacement);
            token.ThrowIfCancellationRequested();
            return new(_workspace, new(old.Generation, reviewed,
                new(replacement, signed.Signature, current.SlotEncryptionPublicKey, signed.UserSet)));
        }
        finally { CryptographicOperations.ZeroMemory(password); CryptographicOperations.ZeroMemory(signingBase); }
    }

    /// <summary>One explicit submit; a conflict leaves the old registration in place.</summary>
    public async Task<bool> SubmitUpdateAsync(V8PreparedReceiverSlotUpdate prepared, CancellationToken ct = default)
    {
        using var operation = BeginOperation(ct);
        ArgumentNullException.ThrowIfNull(prepared);
        if (!ReferenceEquals(prepared.Workspace, _workspace))
            throw new ArgumentException("The prepared receiver slot update belongs to another workspace.", nameof(prepared));
        var result = await _client.UpdateUnusedReceiverSlotAsync(_scope, prepared.Update, operation.Token).ConfigureAwait(false);
        operation.Token.ThrowIfCancellationRequested();
        return result;
    }

    /// <summary>Explicitly uses only this recipient's communication entry to prepare one public slot draft.
    /// Callers own and clear the supplied UTF-8 buffers. No decrypted bytes leave this method.</summary>
    public async Task<V8PreparedReceiverSlot> PrepareCreateWithVaultAsync(IReadOnlyList<V8VerifiedSlotOwner> allowedOwners,
        int maxVolumes, ReadOnlyMemory<byte> slotPassphraseUtf8, ReadOnlyMemory<byte> vaultPassphraseUtf8,
        CancellationToken ct = default)
    {
        using var operation = BeginOperation(ct);
        var token = operation.Token;
        RequirePassphrase(slotPassphraseUtf8.Span, nameof(slotPassphraseUtf8));
        RequirePassphrase(vaultPassphraseUtf8.Span, nameof(vaultPassphraseUtf8));
        var consent = await _client.GetVaultConsentAsync(_scope.DeploymentId, _scope.RecipientId, token)
            .ConfigureAwait(false);
        if (consent is not { Enabled: true }) throw new V8SlotVaultUnavailableException();

        byte[]? communication;
        using (var unlocked = await _client.UnlockLocalVaultAsync(consent, vaultPassphraseUtf8, token)
            .ConfigureAwait(false))
            communication = unlocked?.CopySecret(V8VaultSecretKind.Communication, Guid.Empty);
        if (communication is null) throw new V8SlotVaultUnavailableException();

        try
        {
            var prepared = await Task.Run(() => PrepareCreate(allowedOwners, maxVolumes,
                slotPassphraseUtf8.Span, communication, token), token).ConfigureAwait(false);
            return new V8PreparedReceiverSlot(_workspace, prepared.Registration, consent);
        }
        finally { CryptographicOperations.ZeroMemory(communication); }
    }

    /// <summary>Sends only the public signed draft, under the same login and recipient scope.</summary>
    public async Task<V8ReceiverSlotCreation> SubmitAsync(V8PreparedReceiverSlot prepared, CancellationToken ct = default)
    {
        using var operation = BeginOperation(ct);
        ArgumentNullException.ThrowIfNull(prepared);
        if (!ReferenceEquals(prepared.Workspace, _workspace))
            throw new ArgumentException("The prepared V8 receiver slot belongs to another workspace.", nameof(prepared));

        if (prepared.VaultConsent is { } used)
        {
            var current = await _client.GetVaultConsentAsync(_scope.DeploymentId, _scope.RecipientId, operation.Token)
                .ConfigureAwait(false);
            if (current is not { Enabled: true } || current.Revision != used.Revision)
                throw new V8SlotVaultUnavailableException();
            operation.Token.ThrowIfCancellationRequested();
        }

        var result = await _client.CreateReceiverSlotAsync(_scope, prepared.Registration, operation.Token).ConfigureAwait(false);
        operation.Token.ThrowIfCancellationRequested();
        return result;
    }

    /// <summary>Explicitly lists a page of unsigned hints under the active login. No automatic polling.</summary>
    public async Task<V8ReceiverSlotPage?> ListAsync(int offset = 0, CancellationToken ct = default)
    {
        using var operation = BeginOperation(ct);
        var page = await _client.ListReceiverSlotsAsync(_scope, offset, operation.Token).ConfigureAwait(false);
        operation.Token.ThrowIfCancellationRequested();
        return page;
    }

    /// <summary>Returns the verified public slot details for this login, or null if unavailable.</summary>
    public async Task<V8ReceiverSlotRegistration?> ReadAsync(Guid slotId, CancellationToken ct = default)
    {
        using var operation = BeginOperation(ct);
        var registration = await _client.ReadReceiverSlotAsync(_scope, slotId, operation.Token).ConfigureAwait(false);
        operation.Token.ThrowIfCancellationRequested();
        return registration;
    }

    private CancellationTokenSource BeginOperation(CancellationToken ct)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _stop) is null, this);
        ct.ThrowIfCancellationRequested();
        _lifetime.ThrowIfCancellationRequested();
        return CancellationTokenSource.CreateLinkedTokenSource(_lifetime, ct);
    }

    private static void RequirePassphrase(ReadOnlySpan<byte> passwordUtf8, string name)
    {
        if (passwordUtf8.Length is < 1 or > 1024)
            throw new ArgumentException("Invalid V8 passphrase length.", name);
        try { StrictUtf8.GetCharCount(passwordUtf8); }
        catch (DecoderFallbackException)
        {
            throw new ArgumentException("The V8 passphrase is not valid UTF-8.", name);
        }
    }

    public void Dispose()
    {
        var stop = Interlocked.Exchange(ref _stop, null);
        if (stop is null) return;
        try { stop.Cancel(); }
        finally { stop.Dispose(); }
    }
}
