using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Threading;
using CistaNAS.Client.Api;
using CistaNAS.Client.ViewModels;

namespace CistaNAS.Client.Views;

public partial class V8PasswordVaultWindow : Window
{
    private readonly DesktopV8VaultSession? _session;
    private readonly CancellationTokenSource _lifetime = new();
    private readonly CancellationToken _closed;
    private readonly CancellationTokenRegistration _logout;
    private V8VaultConsentSnapshot? _state;
    private bool _busy;

    public V8PasswordVaultWindow()
    {
        _closed = _lifetime.Token;
        InitializeComponent();
    }

    internal V8PasswordVaultWindow(DesktopV8VaultSession session) : this()
    {
        _session = session;
        Origin.Text = session.Origin.GetLeftPart(UriPartial.Authority);
        _logout = session.Lifetime.Register(() => Dispatcher.UIThread.Post(() =>
        {
            if (!_closed.IsCancellationRequested) Close();
        }));
    }

    protected override void OnClosed(EventArgs e)
    {
        _lifetime.Cancel();
        _logout.Dispose();
        _lifetime.Dispose();
        _state = null;
        Deployment.Text = Account.Text = "";
        base.OnClosed(e);
    }

    private void ScopeChanged(object? sender, TextChangedEventArgs args)
    {
        _state = null;
        if (EnableVault is not null) EnableVault.IsEnabled = false;
        if (DisableVault is not null) DisableVault.IsEnabled = false;
        if (Result is not null) Result.Text = "";
    }

    private async void ReadClick(object? sender, RoutedEventArgs args) => await RunAsync(async (session, ct) =>
    {
        if (!Guid.TryParseExact(Deployment.Text, "D", out var deployment) || deployment == Guid.Empty
            || Account.Text is not { Length: > 0 and <= 256 } account || string.IsNullOrWhiteSpace(account))
        {
            Result.Text = "確認済みの接続先 ID と自分のアカウント ID を入力してください。";
            return;
        }
        var state = await session.Client.GetVaultConsentAsync(deployment, account, ct);
        ct.ThrowIfCancellationRequested();
        Display(state);
    });

    private async void EnableClick(object? sender, RoutedEventArgs args) => await WriteAsync(true);
    private async void DisableClick(object? sender, RoutedEventArgs args) => await WriteAsync(false);

    private Task WriteAsync(bool enabled)
    {
        if (_state is not { } state || enabled == state.Enabled) return Task.CompletedTask;
        return RunAsync(async (session, ct) =>
        {
            var verified = await session.Client.SetAndVerifyVaultConsentAsync(state, enabled, ct);
            ct.ThrowIfCancellationRequested();
            if (verified is null) Result.Text = "変更結果を確認できませんでした。設定を読み直してください。";
            else Display(verified);
        });
    }

    private void Display(V8VaultConsentSnapshot? state)
    {
        _state = state;
        EnableVault.IsEnabled = state is { Enabled: false };
        DisableVault.IsEnabled = state is { Enabled: true };
        Result.Text = state is null ? "このサーバーでは保管庫を利用できません。"
            : state.Enabled ? "このアカウントの保管庫はオンです。" : "このアカウントの保管庫はオフです。";
    }

    private async Task RunAsync(Func<DesktopV8VaultSession, CancellationToken, Task> action)
    {
        if (_busy || _closed.IsCancellationRequested || _session is not { Lifetime.IsCancellationRequested: false } session)
            return;
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(_closed, session.Lifetime);
        _busy = true;
        Controls.IsEnabled = false;
        _state = null;
        EnableVault.IsEnabled = DisableVault.IsEnabled = false;
        Result.Text = "設定を確認中…";
        try { await action(session, stop.Token); }
        catch (Exception e) when (MainViewModel.IsV8SessionFailure(e))
        {
            if (!stop.IsCancellationRequested)
                Result.Text = "設定を確認できません。接続先・ログイン・ID を確認して読み直してください。";
        }
        finally
        {
            Controls.IsEnabled = !_closed.IsCancellationRequested && !stop.IsCancellationRequested;
            _busy = false;
        }
    }
}
