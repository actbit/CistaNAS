using CistaNAS.FileSystem.Fuse;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto.V8;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace CistaNAS.Client.ViewModels;

public partial class MainViewModel
{
    [ObservableProperty] private bool _canManageV8ReceiverSlots;
    [ObservableProperty] private bool _isV8NormalReadOnly;
    [ObservableProperty, NotifyPropertyChangedFor(nameof(LegacyCreationVisible)), NotifyPropertyChangedFor(nameof(IsV8ExistingVolumeHome)), NotifyPropertyChangedFor(nameof(V8CreationUnavailable))] private bool _isV8LimitedControlPlane;
    [ObservableProperty, NotifyPropertyChangedFor(nameof(LegacyCreationVisible)), NotifyPropertyChangedFor(nameof(V8CreationUnavailable))] private bool _isV8DefaultCreation;
    [ObservableProperty, NotifyPropertyChangedFor(nameof(LegacyCreationVisible))] private bool _showLegacyCreation;
    [ObservableProperty, NotifyPropertyChangedFor(nameof(LegacyCreationVisible)), NotifyPropertyChangedFor(nameof(V8CreationUnavailable))] private bool _v8CreationProfileResolved;
    // New creation defaults to V8 even when the connected server has not
    // been prepared. Legacy creation is always an explicit separate choice.
    public bool LegacyCreationVisible => V8CreationProfileResolved && !IsV8LimitedControlPlane && ShowLegacyCreation;
    public bool V8CreationUnavailable => V8CreationProfileResolved && !IsV8LimitedControlPlane && !IsV8DefaultCreation;
    [ObservableProperty] private bool _canWriteV8ExistingControls;
    [ObservableProperty] private bool _canManageV8OwnerVolumes;
    internal DesktopV8ReceiverSession? CurrentV8OwnerSession => CanManageV8OwnerVolumes ? _v8Session : null;
    [ObservableProperty] private bool _canEnrollV8Signer;
    [ObservableProperty, NotifyPropertyChangedFor(nameof(IsV8ExistingVolumeHome)), NotifyPropertyChangedFor(nameof(IsV8FirstSetupAlreadyEnrolled))] private bool _isV8FirstSetup;
    public bool IsV8ExistingVolumeHome => IsV8LimitedControlPlane && !IsV8FirstSetup;
    [ObservableProperty, NotifyPropertyChangedFor(nameof(IsV8FirstSetupAlreadyEnrolled))] private bool _canStartV8FirstSetup;
    public bool IsV8FirstSetupAlreadyEnrolled => IsV8FirstSetup && !CanStartV8FirstSetup;
    internal DesktopV8ReceiverSession? CurrentV8FirstSetupSession => CanStartV8FirstSetup ? _v8Session : null;
    [ObservableProperty] private bool _canOpenV8PasswordVault;
    internal DesktopV8VaultSession? CurrentV8VaultSession => CanOpenV8PasswordVault ? _v8VaultSession : null;
    private DesktopV8VaultSession? _v8VaultSession;
    internal DesktopV8ReceiverSession? CurrentV8ReceiverSession => CanManageV8ReceiverSlots ? _v8Session : null;
    internal DesktopV8ReceiverSession? CurrentV8EnrollmentSession => CanEnrollV8Signer ? _v8Session : null;
    private DesktopV8ReceiverSession? _v8Session;
    private CancellationTokenSource? _v8Probe;
    private readonly Func<Uri, string, CistaNasV8SigningIdentityClient>? _connectV8;

    partial void OnServerUrlChanged(string value) => EndV8ReceiverSession();

    private async Task ProbeV8ReceiverAsync(CistaNasApiClient session, string token)
    {
        if (!IsLoggedIn || !ReferenceEquals(_api, session) || _http?.BaseAddress is not { } origin
            || !Uri.TryCreate(ServerUrl.TrimEnd('/'), UriKind.Absolute, out var selected) || selected != origin)
            return;
        if (_connectV8 is null || origin.Scheme != Uri.UriSchemeHttps)
        {
            V8CreationProfileResolved = true;
            return;
        }
        V8CreationProfileResolved = false;
        var stop = new CancellationTokenSource();
        var lifetime = stop.Token;
        _v8Probe = stop;
        CistaNasV8SigningIdentityClient? client = null;
        try
        {
            // Only forward the current login token to its original HTTPS origin.
            client = _connectV8(origin, token);
            var vault = new DesktopV8VaultSession(client, origin, lifetime);
            _v8VaultSession = vault;
            client = null; // The vault login owns the client until logout or endpoint change.
            CanOpenV8PasswordVault = true;
            var state = await vault.Client.GetOwnAsync(lifetime);
            if (lifetime.IsCancellationRequested || !IsLoggedIn || !ReferenceEquals(_api, session)
                || !ReferenceEquals(_v8VaultSession, vault))
                return;
            if (state is null) { V8CreationProfileResolved = true; return; }
            var current = new DesktopV8ReceiverSession(vault.Client, state, lifetime, vault.Client.IsFirstOwnerCommissioningSession ? null : DesktopV8LinuxMount.TryBind(origin, token, lifetime, vault.Client.IsVerifiedNormalReadOnlySession,
                vault.Client.IsVerifiedNormalWriterSession || vault.Client.IsVerifiedNormalLocalWriterSession));
            _v8Session = current;
            IsV8NormalReadOnly = vault.Client.IsVerifiedNormalReadOnlySession;
            IsV8LimitedControlPlane = vault.Client.IsExclusiveV8VolumeHome;
            IsV8DefaultCreation = vault.Client.IsVerifiedMixedV8WriterSession;
            if (vault.Client.IsNormalControlPlaneReadOnly) CanOpenV8PasswordVault = vault.Client.CanUsePasswordVault;
            CanWriteV8ExistingControls = vault.Client.CanWriteExistingVolumeControlPlane;
            CanEnrollV8Signer = CanWriteV8ExistingControls && state.Enrollment is null;
            IsV8FirstSetup = vault.Client.IsStandardLocalFirstSetupSession;
            if (IsV8FirstSetup)
            {
                Password = SetupPassword = SetupConfirmPassword = "";
                CanOpenV8PasswordVault = false;
            }
            V8CreationProfileResolved = true;
            if (IsV8LimitedControlPlane)
            {
                IsAdmin = false;
                Volumes.Clear();
                SelectedVolume = null;
                SelectedTabIndex = 0;
                StatusMessage = IsV8FirstSetup ? "V8 初期設定専用で接続しました。" :
                    IsV8NormalReadOnly ? "V8 読み取り専用で接続しました。" : "V8 に接続しました。";
            }
            CanStartV8FirstSetup = IsV8FirstSetup && state.Enrollment is null;
            if (!IsV8FirstSetup && state.Enrollment is not null)
                await Task.WhenAll(ProbeV8ReceiverRouteAsync(current), ProbeV8OwnerRouteAsync(current));
        }
        catch (Exception e) when (IsV8SessionFailure(e))
        {
            // An optional V8 API cannot affect login or expose a V8 control on an unsupported server.
        }
        finally
        {
            client?.Dispose();
            if (ReferenceEquals(_v8Probe, stop) && _v8VaultSession is null)
            {
                _v8Probe = null;
                stop.Dispose();
            }
        }
    }

    [RelayCommand]
    private async Task RetryV8CreationProfileAsync()
    {
        if (V8CreationProfileResolved || !IsLoggedIn || _api is not { } session
            || _http?.DefaultRequestHeaders.Authorization is not { Scheme: "Bearer", Parameter: { Length: > 0 } token })
            return;
        EndV8ReceiverSession();
        await ProbeV8ReceiverAsync(session, token);
    }

    private async Task ProbeV8OwnerRouteAsync(DesktopV8ReceiverSession session)
    {
        try
        {
            bool available = await session.Client.IsOwnerVolumeManagementAvailableAsync(session.State, session.Lifetime);
            if (!session.Lifetime.IsCancellationRequested && ReferenceEquals(_v8Session, session) && IsLoggedIn)
                CanManageV8OwnerVolumes = available;
        }
        catch (Exception e) when (IsV8SessionFailure(e)) { }
    }

    private async Task ProbeV8ReceiverRouteAsync(DesktopV8ReceiverSession session)
    {
        try
        {
            bool available = await session.Client.IsReceiverSlotManagementAvailableAsync(session.State, session.Lifetime);
            if (!session.Lifetime.IsCancellationRequested && ReferenceEquals(_v8Session, session) && IsLoggedIn)
                CanManageV8ReceiverSlots = available;
        }
        catch (Exception e) when (IsV8SessionFailure(e))
        {
            // Enrollment and receiver maintenance are independently optional.
        }
    }

    /// <summary>Attempts only first enrollment. Success is shown only after a same-login,
    /// verified readback matches the public identity prepared on this device.</summary>
    internal async Task<V8ContactIdentityCard?> RegisterV8SignerAsync(DesktopV8ReceiverSession session,
        V8IdentityEnrollment prepared, CancellationToken ct)
    {
        using var operation = CancellationTokenSource.CreateLinkedTokenSource(session.Lifetime, ct);
        var token = operation.Token;
        EnsureEnrollSession(session, token);
        await session.Client.PutOwnAsync(session.State, prepared, token);
        EnsureEnrollSession(session, token);
        var state = await session.Client.GetOwnAsync(token);
        EnsureEnrollSession(session, token);
        if (state?.Enrollment is not { } stored
            || state.DeploymentId != session.State.DeploymentId
            || !string.Equals(state.UserId, session.State.UserId, StringComparison.Ordinal))
            throw new InvalidDataException("The V8 enrollment was not confirmed for this account.");

        bool same = stored.DerivationVersion == prepared.DerivationVersion
            && stored.Salt.AsSpan().SequenceEqual(prepared.Salt)
            && stored.Card.SigningPublicKey.AsSpan().SequenceEqual(prepared.Card.SigningPublicKey)
            && string.Equals(stored.Card.Fingerprint, prepared.Card.Fingerprint, StringComparison.OrdinalIgnoreCase);
        var current = session with { State = state };
        _v8Session = current;
        CanEnrollV8Signer = false;
        _ = Task.WhenAll(ProbeV8ReceiverRouteAsync(current), ProbeV8OwnerRouteAsync(current));
        return same ? prepared.Card : null; // Different valid enrollment: no replacement or trusted display.
    }

    // The setup dialog keeps its public draft in memory while the operator
    // restarts the same loopback host. Reauthenticate explicitly, never send
    // the previous login password or token automatically to another origin.
    internal async Task<DesktopV8FirstSetupConnection> ReauthenticateV8FirstSetupAsync(
        DesktopV8ReceiverSession prior, string username, string loginPassword, CancellationToken ct)
    {
        using var operation = CancellationTokenSource.CreateLinkedTokenSource(prior.Lifetime, ct);
        var token = operation.Token;
        void RequireCurrent()
        {
            token.ThrowIfCancellationRequested();
            if (!IsLoggedIn || !ReferenceEquals(CurrentV8FirstSetupSession, prior)
                || _v8VaultSession is not { } session || !ReferenceEquals(session.Client, prior.Client))
                throw new OperationCanceledException("The V8 first setup session is no longer current.", token);
        }
        RequireCurrent();
        Uri origin = _v8VaultSession!.Origin;
        if (origin.Scheme != Uri.UriSchemeHttps || !System.Net.IPAddress.TryParse(origin.DnsSafeHost, out var address)
            || !System.Net.IPAddress.IsLoopback(address) || _connectV8 is null
            || !string.Equals(username, Username, StringComparison.Ordinal))
            throw new InvalidDataException("The exact local setup origin and account are required.");
        using var http = _connectV8SetupLogin(origin);
        if (http.BaseAddress != origin) throw new InvalidDataException("The setup login transport changed its origin.");
        var api = new CistaNasApiClient(http);
        string bearer = await api.LoginAsync(username, loginPassword, token);
        RequireCurrent();
        var client = _connectV8(origin, bearer);
        try
        {
            var state = await client.GetOwnAsync(token);
            RequireCurrent();
            if (!client.IsStandardLocalFirstSetupSession || state is null || state.Enrollment is not null
                || state.DeploymentId != prior.State.DeploymentId || state.UserId != prior.State.UserId)
                throw new InvalidDataException("The restarted setup account or deployment differs.");
            return new(client, state, prior.Lifetime);
        }
        catch { client.Dispose(); throw; }
    }

    private void EnsureEnrollSession(DesktopV8ReceiverSession session, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        if (!IsLoggedIn || !ReferenceEquals(CurrentV8EnrollmentSession, session) || session.State.Enrollment is not null)
            throw new OperationCanceledException("The V8 enrollment session is no longer current.", ct);
    }

    internal static bool IsV8SessionFailure(Exception e) =>
        e is ArgumentException or InvalidOperationException or OperationCanceledException
            or System.Net.Http.HttpRequestException or System.IO.IOException or System.IO.InvalidDataException
            or System.Text.Json.JsonException or System.Security.Cryptography.CryptographicException;

    internal void EndV8ReceiverSession()
    {
        var stop = _v8Probe;
        var vault = _v8VaultSession;
        _v8Probe = null;
        _v8VaultSession = null;
        _v8Session = null;
        CanManageV8ReceiverSlots = false;
        IsV8NormalReadOnly = IsV8LimitedControlPlane = CanWriteV8ExistingControls = false;
        IsV8DefaultCreation = ShowLegacyCreation = V8CreationProfileResolved = false;
        CanManageV8OwnerVolumes = false;
        CanEnrollV8Signer = false;
        IsV8FirstSetup = CanStartV8FirstSetup = false;
        CanOpenV8PasswordVault = false;
        stop?.Cancel();
        vault?.Client.Dispose();
        stop?.Dispose();
    }
}

internal sealed record DesktopV8ReceiverSession(CistaNasV8SigningIdentityClient Client,
    V8OwnSigningIdentity State, CancellationToken Lifetime, DesktopV8LinuxMount? LinuxMount = null);

internal sealed record DesktopV8VaultSession(CistaNasV8SigningIdentityClient Client, Uri Origin, CancellationToken Lifetime);

internal sealed class DesktopV8FirstSetupConnection : IDisposable
{
    internal CistaNasV8SigningIdentityClient Client { get; }
    internal V8OwnSigningIdentity State { get; }
    private readonly CancellationTokenRegistration _loginEnd;
    private int _disposed;

    internal DesktopV8FirstSetupConnection(CistaNasV8SigningIdentityClient client, V8OwnSigningIdentity state, CancellationToken login)
    {
        Client = client; State = state;
        _loginEnd = login.Register(client.Dispose);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _loginEnd.Dispose(); Client.Dispose();
    }
}

internal sealed class DesktopV8LinuxMount
{
    private readonly Uri _origin;
    private readonly string _token;
    private readonly CancellationToken _login;
    private readonly bool _normalReadOnly;
    internal bool IsWritable { get; }

    private DesktopV8LinuxMount(Uri origin, string token, CancellationToken login, bool normalReadOnly, bool normalWritable)
        => (_origin, _token, _login, _normalReadOnly, IsWritable) = (origin, token, login, normalReadOnly, normalWritable);

    internal static DesktopV8LinuxMount? TryBind(Uri origin, string token, CancellationToken login, bool normalReadOnly = false,
        bool normalWritable = false)
    {
        if (normalReadOnly && normalWritable || !V8LinuxPackagedReadOnlySession.HasQualifiedPackagedBridge
            || normalWritable && !V8LinuxPackagedReadOnlySession.HasQualifiedPackagedWriterBridge
            || !login.CanBeCanceled || login.IsCancellationRequested) return null;
        try
        {
            if (normalReadOnly || normalWritable) V8LoopbackOwnerFuseMount.ValidateNormalReadOrigin(origin);
            else V8LoopbackOwnerFuseMount.ValidateOrigin(origin, useLoopbackHostname: true);
        }
        catch (ArgumentException) { return null; }
        return new(origin, token, login, normalReadOnly, normalWritable);
    }

    internal Task RunAsync(V8OwnerVolumesSession owner, Guid volume, string folder,
        Func<CancellationToken, ValueTask<byte[]>> password, Func<CancellationToken, Task> ready, CancellationToken stop,
        Func<CancellationToken, ValueTask<byte[]>>? communication = null)
    {
        if (IsWritable)
            return V8LinuxPackagedReadOnlySession.RunNormalWriterAsync(folder, _origin, _token, owner.DeploymentId,
                volume, owner.Pin, password, communication ?? throw new ArgumentException("Manual communication password required."),
                _login, ready, stop);
        if (communication is not null) throw new ArgumentException("Read-only mount has no communication password.");
        return V8LinuxPackagedReadOnlySession.RunAsync(folder, _origin, _token, owner.DeploymentId,
            volume, owner.Pin, password, _login, ready, stop, useNormalReadOnly: _normalReadOnly);
    }
}
