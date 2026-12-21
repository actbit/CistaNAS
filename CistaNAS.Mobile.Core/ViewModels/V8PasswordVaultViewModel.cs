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
    [ObservableProperty] private bool _canAccessEntries;
    [ObservableProperty] private string _vaultPassphrase = "";
    [ObservableProperty] private string _confirmation = "";
    [ObservableProperty] private string _entryValue = "";
    [ObservableProperty] private string _targetId = "";
    [ObservableProperty] private int _entryKind;
    [ObservableProperty] private bool _replaceEntry;
    [ObservableProperty] private string _entrySummary = "";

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
        var verified = await scope.Client.SetAndVerifyVaultConsentAsync(current, enabled, stop.Token);

        op.Commit(() =>
        {
            scope.EnsureCurrent();
            if (!SameInputs(current.DeploymentId, current.UserId)) return;
            if (verified is null)
                Status = "変更結果を確認できませんでした。設定を読み直してください。";
            else ShowConsent(verified);
        });
    });

    [RelayCommand]
    private Task SaveEntryAsync(CancellationToken ct) => RunSessionBusyAsync(async () =>
    {
        if (_scope is not { IsCurrent: true } scope || _consent is not { Enabled: true } current
            || !SameInputs(current.DeploymentId, current.UserId))
            return;
        string passphrase = VaultPassphrase, confirmation = Confirmation, value = EntryValue, target = TargetId;
        var kind = EntryKind;
        var replace = ReplaceEntry;
        ClearEntryInputs();
        using var op = BeginOperation(_app, ct);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(op.Cancellation, scope.Cancellation);
        var result = await V8VaultManualActions.SaveAsync(scope.Client, current, passphrase, confirmation,
            kind, target, value, replace, stop.Token);
        await ConfirmEntryOperationAsync(scope, current, op, stop.Token, () =>
        {
            Status = result == V8VaultEnvelopeWrite.Written
                ? "項目を暗号化して保存しました。"
                : "保存できませんでした。設定の変更、重複、または他の端末からの更新を確認してください。";
        });
    });

    [RelayCommand]
    private Task UnlockEntriesAsync(CancellationToken ct) => RunSessionBusyAsync(async () =>
    {
        if (_scope is not { IsCurrent: true } scope || _consent is not { Enabled: true } current
            || !SameInputs(current.DeploymentId, current.UserId))
            return;
        string passphrase = VaultPassphrase;
        ClearEntryInputs();
        using var op = BeginOperation(_app, ct);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(op.Cancellation, scope.Cancellation);
        var entries = await V8VaultManualActions.InspectAsync(scope.Client, current, passphrase, stop.Token);
        await ConfirmEntryOperationAsync(scope, current, op, stop.Token, () =>
        {
            Status = entries is null ? "保存済みの保管庫はありません。" : "解除を確認しました。パスワードは表示しません。";
            EntrySummary = entries is null ? "" : string.Join("\n", entries.Select(V8VaultManualActions.Describe));
        });
    });

    private async Task ConfirmEntryOperationAsync(V8EnrollmentSession scope, V8VaultConsentSnapshot current,
        ClientSessionOperation op, CancellationToken ct, Action apply)
    {
        var fresh = await scope.Client.GetVaultConsentAsync(current.DeploymentId, current.UserId, ct);
        op.Commit(() =>
        {
            scope.EnsureCurrent();
            if (!SameInputs(current.DeploymentId, current.UserId)) return;
            ShowConsent(fresh);
            if (fresh is { Enabled: true } && fresh.Revision == current.Revision) apply();
            else Status = "保管庫の設定が変更されました。最新の設定を確認してください。";
        });
    }

    private void ClearEntryInputs()
    {
        VaultPassphrase = Confirmation = EntryValue = TargetId = EntrySummary = "";
        ReplaceEntry = false;
    }

    private bool SameInputs(Guid deployment, string account) =>
        Guid.TryParseExact(Deployment, "D", out var selected) && selected == deployment
        && string.Equals(Account, account, StringComparison.Ordinal);

    private void ShowConsent(V8VaultConsentSnapshot? state)
    {
        _consent = state;
        CanEnable = state is { Enabled: false };
        CanDisable = state is { Enabled: true };
        CanAccessEntries = CanDisable;
        Status = state is null ? "このサーバーでは保管庫を利用できません。"
            : state.Enabled ? "このアカウントの保管庫はオンです。" : "このアカウントの保管庫はオフです。";
    }

    private void InvalidateConsent()
    {
        _consent = null;
        CanEnable = CanDisable = CanAccessEntries = false;
        ClearEntryInputs();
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
        InvalidateConsent();
        Status = ex is System.Security.Cryptography.CryptographicException
            ? "保管庫を解除できません。パスフレーズを確認して設定を読み直してください。"
            : "操作を確認できません。入力・ログイン・接続先を確認して設定を読み直してください。";
        return "保管庫の利用設定は未確認です。";
    }
}
