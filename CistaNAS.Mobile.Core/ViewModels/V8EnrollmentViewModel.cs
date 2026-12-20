using System.Security.Cryptography;
using System.Text;
using CistaNAS.Client.Api;
using CistaNAS.Mobile.Core.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace CistaNAS.Mobile.Core.ViewModels;

public sealed partial class V8EnrollmentViewModel(AppServices app) : SessionViewModelBase
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private V8EnrollmentSession? _scope;
    private V8OwnSigningIdentity? _state;
    private CancellationTokenRegistration _scopeEnded;

    [ObservableProperty] private string _passphrase = "";
    [ObservableProperty] private string _confirmPassphrase = "";
    [ObservableProperty] private string _fingerprint = "";
    [ObservableProperty] private bool _canEnroll;
    [ObservableProperty] private string _status = "";
    [ObservableProperty] private string _serverAddress = "";
    public override string Title => "V8 署名 ID";

    public override async void OnNavigatedTo()
    {
        base.OnNavigatedTo();
        await RunSessionBusyAsync(async () =>
        {
            using var operation = BeginOperation(app, CancellationToken.None);
            if (app.Session.OpenV8EnrollmentSession() is not { } scope)
            {
                Status = "V8 署名 ID は利用できません。";
                return;
            }

            _scope = scope;
            var uiContext = SynchronizationContext.Current;
            _scopeEnded = scope.Cancellation.Register(() =>
            {
                void ClearIfCurrent()
                {
                    if (!ReferenceEquals(_scope, scope)) return;
                    _state = null;
                    CanEnroll = false;
                    Passphrase = ConfirmPassphrase = Fingerprint = ServerAddress = "";
                    Status = "ログイン状態が変更されました。";
                }

                if (uiContext is not null) uiContext.Post(_ => ClearIfCurrent(), null);
                else ClearIfCurrent();
            });
            ServerAddress = scope.Origin.GetLeftPart(UriPartial.Authority);
            using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(operation.Cancellation, scope.Cancellation);
            var state = await scope.Client.GetOwnAsync(cancellation.Token);
            operation.Commit(() =>
            {
                scope.EnsureCurrent();
                _state = state;
                CanEnroll = state is not null && state.Enrollment is null;
                Fingerprint = state?.Enrollment?.Card.Fingerprint ?? "";
                if (state is null) Status = "V8 署名 ID は利用できません。";
            });
        });
    }

    [RelayCommand]
    private Task EnrollAsync(CancellationToken ct) => RunSessionBusyAsync(async () =>
    {
        if (_scope is not { } scope || _state is not { Enrollment: null } state || !CanEnroll) return;
        using var operation = BeginOperation(app, ct);
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(operation.Cancellation, scope.Cancellation);
        scope.EnsureCurrent();
        string password = Passphrase;
        bool matches = string.Equals(password, ConfirmPassphrase, StringComparison.Ordinal);
        Passphrase = ConfirmPassphrase = "";
        if (string.IsNullOrWhiteSpace(password) || !matches)
            throw new InvalidOperationException("同じ V8 通信用パスワードを2回入力してください。");

        var enrollment = await Task.Run(() =>
        {
            cancellation.Token.ThrowIfCancellationRequested();
            byte[] bytes = StrictUtf8.GetBytes(password);
            try { return scope.Client.PrepareEnrollment(state, bytes); }
            finally { CryptographicOperations.ZeroMemory(bytes); }
        });
        scope.EnsureCurrent();
        operation.EnsureCurrent();
        var result = await scope.Client.PutOwnAsync(state, enrollment, cancellation.Token);
        operation.Commit(() =>
        {
            scope.EnsureCurrent();
            CanEnroll = false;
            if (result == V8SigningIdentityRegistration.Conflict)
                Status = "別の署名 ID が登録されています。画面を開き直して確認してください。";
            else
                Fingerprint = enrollment.Card.Fingerprint;
        });
    });

    public override void OnNavigatedFrom()
    {
        base.OnNavigatedFrom();
        _scopeEnded.Dispose();
        _scope?.Dispose();
        _scope = null;
        _state = null;
        Passphrase = ConfirmPassphrase = Fingerprint = Status = ServerAddress = "";
        CanEnroll = false;
    }
}
