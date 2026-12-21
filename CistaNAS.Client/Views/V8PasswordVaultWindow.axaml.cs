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
        ClearEntries();
        Deployment.Text = Account.Text = "";
        base.OnClosed(e);
    }

    private void ScopeChanged(object? sender, TextChangedEventArgs args)
    {
        _state = null;
        if (EnableVault is not null) EnableVault.IsEnabled = false;
        if (DisableVault is not null) DisableVault.IsEnabled = false;
        if (Result is not null) Result.Text = "";
        if (EntryPanel is not null) EntryPanel.IsVisible = false;
        if (VaultPassphrase is not null && EntrySummary is not null
            && PassphraseConfirmation is not null && EntryValue is not null && TargetId is not null
            && ReplaceEntry is not null)
            ClearEntries();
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

    private async void SaveEntryClick(object? sender, RoutedEventArgs args)
    {
        if (_state is not { Enabled: true } state) return;
        string passphrase = VaultPassphrase.Text ?? "", confirmation = PassphraseConfirmation.Text ?? "",
            value = EntryValue.Text ?? "", target = TargetId.Text ?? "";
        var kind = EntryKind.SelectedIndex;
        var replace = ReplaceEntry.IsChecked == true;
        await RunAsync(async (session, ct) =>
        {
            var result = await V8VaultManualActions.SaveAsync(session.Client, state, passphrase, confirmation,
                kind, target, value, replace, ct);
            if (await ConfirmEntriesAsync(session, state, ct))
                Result.Text = result == V8VaultEnvelopeWrite.Written
                    ? "項目を暗号化して保存しました。"
                    : "保存できませんでした。設定の変更、重複、または他の端末からの更新を確認してください。";
        });
    }

    private async void UnlockEntriesClick(object? sender, RoutedEventArgs args)
    {
        if (_state is not { Enabled: true } state) return;
        string passphrase = VaultPassphrase.Text ?? "";
        await RunAsync(async (session, ct) =>
        {
            var entries = await V8VaultManualActions.InspectAsync(session.Client, state, passphrase, ct);
            if (!await ConfirmEntriesAsync(session, state, ct)) return;
            Result.Text = entries is null ? "保存済みの保管庫はありません。" : "解除を確認しました。パスワードは表示しません。";
            EntrySummary.Text = entries is null ? "" : string.Join("\n", entries.Select(V8VaultManualActions.Describe));
        });
    }

    private async Task<bool> ConfirmEntriesAsync(DesktopV8VaultSession session, V8VaultConsentSnapshot state, CancellationToken ct)
    {
        var fresh = await session.Client.GetVaultConsentAsync(state.DeploymentId, state.UserId, ct);
        ct.ThrowIfCancellationRequested();
        Display(fresh);
        if (fresh is { Enabled: true } && fresh.Revision == state.Revision) return true;
        Result.Text = "保管庫の設定が変更されました。最新の設定を確認してください。";
        return false;
    }

    private void ClearEntries()
    {
        VaultPassphrase.Text = PassphraseConfirmation.Text = EntryValue.Text = TargetId.Text = EntrySummary.Text = "";
        ReplaceEntry.IsChecked = false;
    }

    private void Display(V8VaultConsentSnapshot? state)
    {
        _state = state;
        EnableVault.IsEnabled = state is { Enabled: false };
        DisableVault.IsEnabled = state is { Enabled: true };
        EntryPanel.IsVisible = DisableVault.IsEnabled;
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
        EntryPanel.IsVisible = false;
        ClearEntries();
        Result.Text = "操作を確認中…";
        try { await action(session, stop.Token); }
        catch (Exception e) when (MainViewModel.IsV8SessionFailure(e))
        {
            if (!stop.IsCancellationRequested)
                Result.Text = e is System.Security.Cryptography.CryptographicException
                    ? "保管庫を解除できません。パスフレーズを確認して設定を読み直してください。"
                    : "操作を確認できません。入力・ログイン・接続先を確認して設定を読み直してください。";
        }
        finally
        {
            Controls.IsEnabled = !_closed.IsCancellationRequested && !stop.IsCancellationRequested;
            _busy = false;
        }
    }
}
