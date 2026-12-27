using System.Collections.ObjectModel;
using System.Security.Cryptography;
using System.Text;
using CistaNAS.Client.Api;
using CistaNAS.Mobile.Core.Services;
using CistaNAS.Shared.Crypto.V8;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace CistaNAS.Mobile.Core.ViewModels;

public sealed partial class V8OwnerVolumesViewModel : SessionViewModelBase
{
    private readonly AppServices _app;
    private readonly Func<V8EnrollmentSession?> _open;
    private V8EnrollmentSession? _scope;
    private V8OwnSigningIdentity? _identity;
    private V8OwnerVolumesSession? _owner;
    private V8OwnerVolumeDraft? _draft;
    private V8SignedOwnerVolumeDraft? _signedDraft;
    private CancellationTokenRegistration _ended;
    private Guid? _next;
    private static readonly UTF8Encoding Utf8 = new(false, true);

    public V8OwnerVolumesViewModel(AppServices app) : this(app, app.Session.OpenV8EnrollmentSession) { }
    internal V8OwnerVolumesViewModel(AppServices app, Func<V8EnrollmentSession?> open) => (_app, _open) = (app, open);

    public override string Title => "V8 所有ボリューム";
    public ObservableCollection<Guid> VolumeIds { get; } = [];
    [ObservableProperty] private bool _available;
    [ObservableProperty] private bool _isReadOnly;
    [ObservableProperty] private bool _isControlReadOnly;
    [ObservableProperty] private bool _isShareReadOnly;
    [ObservableProperty] private bool _usesSignedCreation;
    [ObservableProperty] private string _creationCommunicationPassword = "";
    [ObservableProperty] private bool _isBound;
    [ObservableProperty] private bool _hasDraft;
    [ObservableProperty] private bool _hasNextPage;
    [ObservableProperty] private Guid? _selectedId;
    [ObservableProperty] private string _deployment = "";
    [ObservableProperty] private string _fingerprint = "";
    [ObservableProperty] private string _password = "";
    [ObservableProperty] private string _confirmation = "";
    [ObservableProperty] private string _prepared = "";
    [ObservableProperty] private string _status = "";

    public override async void OnNavigatedTo()
    {
        base.OnNavigatedTo();
        await RunSessionBusyAsync(async () =>
        {
            using var op = BeginOperation(_app, CancellationToken.None);
            var scope = _open();
            if (scope is null) { Status = "HTTPSでログインしてください。"; return; }
            _scope = scope;
            var ui = SynchronizationContext.Current;
            _ended = scope.Cancellation.Register(() =>
            {
                void ResetIfCurrent() { if (ReferenceEquals(_scope, scope)) Reset(); }
                if (ui is null) ResetIfCurrent(); else ui.Post(_ => ResetIfCurrent(), null);
            });
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(op.Cancellation, scope.Cancellation);
            var identity = await scope.Client.GetOwnAsync(linked.Token);
            bool available = identity?.Enrollment is not null
                && await scope.Client.IsOwnerVolumeManagementAvailableAsync(identity, linked.Token);
            op.Commit(() =>
            {
                scope.EnsureCurrent();
                Available = available;
                IsReadOnly = scope.Client.IsVerifiedNormalReadOnlySession || scope.Client.IsFirstOwnerCommissioningSession;
                UsesSignedCreation = scope.Client.CanCreateSignedOwnerVolume;
                IsControlReadOnly = scope.Client.IsNormalControlPlaneReadOnly && !UsesSignedCreation;
                IsShareReadOnly = !scope.Client.CanWriteExistingVolumeControlPlane;
                IsNormalWriter = scope.Client.IsVerifiedNormalWriterSession || scope.Client.IsVerifiedNormalLocalWriterSession;
                _identity = available ? identity : null;
                if (!available) Status = "この接続先では所有ボリュームを操作できません。";
            });
        });
    }

    [RelayCommand]
    private Task ConfirmPinAsync(CancellationToken ct) => Operate(ct, async (scope, op, stop) =>
    {
        if (_identity is not { Enrollment: { } enrollment } identity || _owner is not null) return;
        if (!Guid.TryParseExact(Deployment.Trim(), "D", out var deployment) || deployment != identity.DeploymentId
            || !V8ContactIdentity.TryConfirmPin(enrollment.Card, deployment, identity.UserId, Fingerprint.Trim(), out var pin))
        {
            op.Commit(() => { scope.EnsureCurrent(); Status = "導入 ID または署名指紋が一致しません。"; });
            return;
        }
        var bound = scope.Client.BindOwnerVolumes(identity, deployment, pin!);
        op.Commit(() =>
        {
            scope.EnsureCurrent();
            _owner = bound;
            IsBound = true;
            Deployment = Fingerprint = "";
        });
        await LoadPageAsync(scope, op, stop, null);
    });

    [RelayCommand] private Task RefreshAsync(CancellationToken ct) =>
        Operate(ct, (scope, op, stop) => LoadPageAsync(scope, op, stop, null));
    [RelayCommand] private Task MoreAsync(CancellationToken ct) =>
        Operate(ct, (scope, op, stop) => _next.HasValue ? LoadPageAsync(scope, op, stop, _next) : Task.CompletedTask);

    private async Task LoadPageAsync(V8EnrollmentSession scope, ClientSessionOperation op, CancellationToken stop, Guid? after)
    {
        if (_owner is not { } owner) return;
        var page = await scope.Client.ListOwnerVolumesAsync(owner, after, ct: stop);
        op.Commit(() =>
        {
            scope.EnsureCurrent();
            SelectedId = null;
            VolumeIds.Clear();
            foreach (var id in page?.VolumeIds ?? []) VolumeIds.Add(id);
            _next = page?.NextAfter;
            HasNextPage = _next.HasValue;
            Status = page is null ? "一覧を取得できませんでした。" : "";
        });
    }

    [RelayCommand]
    private Task PrepareAsync(CancellationToken ct) => Operate(ct, async (scope, op, stop) =>
    {
        if (IsControlReadOnly || _owner is not { } owner || HasDraft) return;
        byte[] secret = [], confirmation = [], communication = [];
        try
        {
            string entered = Password, repeated = Confirmation, signing = CreationCommunicationPassword;
            bool signed = scope.Client.CanCreateSignedOwnerVolume;
            op.Commit(() => { scope.EnsureCurrent(); Password = Confirmation = CreationCommunicationPassword = ""; });
            secret = Utf8.GetBytes(entered);
            confirmation = Utf8.GetBytes(repeated);
            if (secret.Length == 0 || !CryptographicOperations.FixedTimeEquals(secret, confirmation))
            {
                op.Commit(() => { scope.EnsureCurrent(); Status = "パスワードを2回、同じ内容で入力してください。"; });
                return;
            }
            Guid id = Guid.NewGuid();
            V8OwnerVolumeDraft? draft = null;
            V8SignedOwnerVolumeDraft? signedDraft = null;
            if (signed)
            {
                communication = Utf8.GetBytes(signing);
                if (communication.Length == 0)
                {
                    op.Commit(() => { scope.EnsureCurrent(); Status = "V8 通信用パスワードを入力してください。"; });
                    return;
                }
                signedDraft = await Task.Run(() => scope.Client.PrepareSignedOwnerVolume(owner, id, secret, communication), stop);
            }
            else draft = await Task.Run(() => scope.Client.PrepareOwnerVolume(owner, id, secret), stop);
            op.Commit(() =>
            {
                scope.EnsureCurrent();
                _draft = draft;
                _signedDraft = signedDraft;
                HasDraft = true;
                Prepared = $"未作成のボリューム ID: {id:D}";
                Status = "まだサーバーに送信していません。";
            });
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
            CryptographicOperations.ZeroMemory(confirmation);
            CryptographicOperations.ZeroMemory(communication);
        }
    });

    [RelayCommand]
    private Task CreateAsync(CancellationToken ct) => Operate(ct, async (scope, op, stop) =>
    {
        if (IsControlReadOnly || _owner is not { } owner || !HasDraft) return;
        var draft = _draft;
        var signedDraft = _signedDraft;
        if ((draft is null) == (signedDraft is null)) throw new InvalidOperationException("An exact single V8 creation draft is required.");
        op.Commit(() => { scope.EnsureCurrent(); Status = "作成結果を確認しています。再試行は同じ ID と内容を送ります。"; });
        var result = signedDraft is not null ? await scope.Client.CreateSignedOwnerVolumeAsync(owner, signedDraft, stop)
            : await scope.Client.CreateOwnerVolumeAsync(owner, draft!, stop);
        if (result == V8OwnerVolumeCreation.Conflict)
        {
            op.Commit(() =>
            {
                scope.EnsureCurrent();
                _draft = null;
                _signedDraft = null;
                HasDraft = false;
                Prepared = "";
                Status = "作成が拒否されました。";
            });
            return;
        }
        var volume = signedDraft is not null ? await scope.Client.ConfirmCreatedSignedOwnerVolumeAsync(owner, signedDraft, stop)
            : await scope.Client.ConfirmCreatedOwnerVolumeAsync(owner, draft!, stop);
        op.Commit(() =>
        {
            scope.EnsureCurrent();
            _draft = null;
            _signedDraft = null;
            HasDraft = false;
            Prepared = "";
            if (!VolumeIds.Contains(volume.Scope.VolumeId)) VolumeIds.Insert(0, volume.Scope.VolumeId);
            SelectedId = volume.Scope.VolumeId;
            Status = "作成と読み戻しを確認しました。";
        });
    });

    [RelayCommand]
    private Task VerifySelectedAsync(CancellationToken ct) => Operate(ct, async (scope, op, stop) =>
    {
        if (_owner is not { } owner || SelectedId is not { } id || HasDraft) return;
        var volume = await scope.Client.ReadOwnOwnerVolumeAsync(owner, id, stop);
        op.Commit(() =>
        {
            scope.EnsureCurrent();
            if (SelectedId == id)
                Status = volume is null ? "このボリュームは利用できません。"
                    : $"選択: {id:D}（未解錠・未マウント）";
        });
    });

    private Task Operate(CancellationToken ct, Func<V8EnrollmentSession, ClientSessionOperation, CancellationToken, Task> body)
        => RunSessionBusyAsync(async () =>
        {
            if (_scope is not { IsCurrent: true } scope || !Available) return;
            using var op = BeginOperation(_app, ct);
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(op.Cancellation, scope.Cancellation);
            await body(scope, op, linked.Token);
        });

    public override void OnNavigatedFrom()
    {
        base.OnNavigatedFrom();
        var scope = _scope;
        _scope = null;
        _ended.Dispose();
        scope?.Dispose();
        Reset();
    }

    private void Reset()
    {
        ResetFileSave();
        ResetNamespaceDraft();
        IsNormalWriter = false;
        ResetShare();
        FilePassword = FileStatus = "";
        _identity = null;
        _owner = null;
        _next = null;
        _draft = null;
        _signedDraft = null;
        Available = IsBound = HasDraft = HasNextPage = IsReadOnly = IsControlReadOnly = IsShareReadOnly = UsesSignedCreation = false;
        SelectedId = null;
        VolumeIds.Clear();
        Deployment = Fingerprint = Password = Confirmation = CreationCommunicationPassword = Prepared = Status = "";
        Error = null;
    }
}
