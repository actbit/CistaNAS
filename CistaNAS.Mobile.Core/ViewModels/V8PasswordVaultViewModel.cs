using CistaNAS.Client.Api;
using CistaNAS.Mobile.Core.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace CistaNAS.Mobile.Core.ViewModels;

/// <summary>Explicit account-level vault consent; never accepts any password.</summary>
public sealed partial class V8PasswordVaultViewModel : SessionViewModelBase
{
    private readonly AppServices _app;
    private readonly Func<V8EnrollmentSession?> _openScope;
    private V8EnrollmentSession? _scope;
    private V8VaultConsentSnapshot? _consent;
    private CancellationTokenRegistration _ended;

    public V8PasswordVaultViewModel(AppServices app) : this(app, app.Session.OpenV8EnrollmentSession) { }

    internal V8PasswordVaultViewModel(AppServices app, Func<V8EnrollmentSession?> openScope)
        => (_app, _openScope) = (app, openScope);

    public override string Title => "V8 保管庫の利用設定";
    [ObservableProperty] private string _deployment = "";
    [ObservableProperty] private string _account = "";
    [ObservableProperty] private string _serverAddress = "";
    [ObservableProperty] private bool _canCheck;
    [ObservableProperty] private bool _canEnable;
    [ObservableProperty] private bool _canDisable;
    [ObservableProperty] private string _status = "";

    public override void OnNavigatedTo()
    {
        base.OnNavigatedTo();
        CloseScope();
        var scope = _openScope();
        if (scope is null || !scope.IsCurrent)
        {
            scope?.Dispose();
            Status = "この設定には HTTPS でのログインが必要です。";
            return;
        }
        _scope = scope;
        ServerAddress = scope.Origin.GetLeftPart(UriPartial.Authority);
        CanCheck = true;
        Status = "接続先とアカウントを照合してください。";
        var ui = SynchronizationContext.Current;
        _ended = scope.Cancellation.Register(() =>
        {
            void Reset()
            {
                if (!ReferenceEquals(_scope, scope)) return;
                ClearState();
                Status = "ログインまたは接続先が変わりました。";
            }
            if (ui is null) Reset(); else ui.Post(_ => Reset(), null);
        });
    }

    public override void OnNavigatedFrom()
    {
        base.OnNavigatedFrom();
        CloseScope();
        Status = "";
        Error = null;
    }

    partial void OnDeploymentChanged(string value) => InvalidateConsent();
    partial void OnAccountChanged(string value) => InvalidateConsent();

    [RelayCommand]
    private Task ReadConsentAsync(CancellationToken ct) => RunSessionBusyAsync(async () =>
    {
        if (_scope is not { IsCurrent: true } scope) return;
        InvalidateConsent();
        if (!Guid.TryParseExact(Deployment, "D", out var deployment) || deployment == Guid.Empty
            || string.IsNullOrWhiteSpace(Account) || Account.Length > 256)
        {
            Status = "確認済みの接続先 ID と自分のアカウント ID を入力してください。";
            return;
        }
        string account = Account;
        using var op = BeginOperation(_app, ct);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(op.Cancellation, scope.Cancellation);
        Status = "設定を確認中…";
        var state = await scope.Client.GetVaultConsentAsync(deployment, account, stop.Token);
        op.Commit(() =>
        {
            scope.EnsureCurrent();
            if (!SameInputs(deployment, account)) return;
            ShowConsent(state);
        });
    });

    [RelayCommand]
    private Task EnableAsync(CancellationToken ct) => SetConsentAsync(true, ct);

    [RelayCommand]
    private Task DisableAsync(CancellationToken ct) => SetConsentAsync(false, ct);

    private Task SetConsentAsync(bool enabled, CancellationToken ct) => RunSessionBusyAsync(async () =>
    {
        if (_scope is not { IsCurrent: true } scope || _consent is not { } current
            || current.Enabled == enabled || !SameInputs(current.DeploymentId, current.UserId))
            return;
        InvalidateConsent();
        using var op = BeginOperation(_app, ct);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(op.Cancellation, scope.Cancellation);
        scope.EnsureCurrent();
        Status = "設定を更新中…";
        var written = await scope.Client.PutVaultConsentAsync(current, enabled, stop.Token);
        V8VaultConsentSnapshot? verified = null;
        if (written == V8VaultConsentWrite.Written)
            verified = await scope.Client.GetVaultConsentAsync(current.DeploymentId, current.UserId, stop.Token);

        op.Commit(() =>
        {
            scope.EnsureCurrent();
            if (!SameInputs(current.DeploymentId, current.UserId)) return;
            if (verified is null || verified.Enabled != enabled || verified.Revision != current.Revision + 1)
                Status = "変更結果を確認できませんでした。設定を読み直してください。";
            else ShowConsent(verified);
        });
    });

    private bool SameInputs(Guid deployment, string account) =>
        Guid.TryParseExact(Deployment, "D", out var selected) && selected == deployment
        && string.Equals(Account, account, StringComparison.Ordinal);

    private void ShowConsent(V8VaultConsentSnapshot? state)
    {
        _consent = state;
        CanEnable = state is { Enabled: false };
        CanDisable = state is { Enabled: true };
        Status = state is null ? "このサーバーでは保管庫を利用できません。"
            : state.Enabled ? "このアカウントの保管庫はオンです。" : "このアカウントの保管庫はオフです。";
    }

    private void InvalidateConsent()
    {
        _consent = null;
        CanEnable = CanDisable = false;
        Status = "";
    }

    private void ClearState()
    {
        InvalidateConsent();
        CanCheck = false;
        Deployment = Account = ServerAddress = "";
    }

    private void CloseScope()
    {
        _ended.Dispose();
        _scope?.Dispose();
        _scope = null;
        ClearState();
    }

    protected override string FriendlyError(Exception ex)
    {
        Status = "設定を確認できません。接続先・ログイン・ID を確認して読み直してください。";
        return "保管庫の利用設定は未確認です。";
    }
}
