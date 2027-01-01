using System.Security.Cryptography;
using System.Text;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Input.Platform;
using Avalonia.Threading;
using CistaNAS.Client.Api;
using CistaNAS.Client.ViewModels;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Client.Views;

public partial class V8FirstSetupWindow : Window
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private readonly MainViewModel? _model;
    private readonly DesktopV8ReceiverSession? _initial;
    private readonly string _loginName = "";
    private readonly CancellationTokenSource _dismissed = new();
    private readonly CancellationToken _cancel;
    private readonly CancellationTokenRegistration _logout;
    private readonly Guid _volumeId = Guid.NewGuid();
    private V8IdentityEnrollment? _publicDraft;
    private DesktopV8FirstSetupConnection? _continuation;
    private V8StandardFirstSetupDraft? _signedDraft;
    private bool _confirmed, _busy;

    public V8FirstSetupWindow()
    {
        InitializeComponent();
        _cancel = _dismissed.Token;
    }

    internal V8FirstSetupWindow(MainViewModel model, DesktopV8ReceiverSession session) : this()
    {
        _model = model;
        _initial = session;
        _loginName = model.Username;
        _logout = session.Lifetime.Register(() => Dispatcher.UIThread.Post(() =>
        {
            if (!_cancel.IsCancellationRequested) Close(false);
        }));
    }

    private bool IsCurrent => !_cancel.IsCancellationRequested
        && _initial is { Lifetime.IsCancellationRequested: false }
        && ReferenceEquals(_model?.CurrentV8FirstSetupSession, _initial);

    protected override void OnClosed(EventArgs e)
    {
        _dismissed.Cancel();
        ClearInputs();
        _publicDraft = null;
        _signedDraft = null;
        _continuation?.Dispose();
        _continuation = null;
        _logout.Dispose();
        _dismissed.Dispose();
        base.OnClosed(e);
    }

    private async void PrepareClick(object? sender, RoutedEventArgs args)
    {
        await RunAsync(async session =>
        {
            if (_publicDraft is not null) return;
            byte[] a = [], b = [];
            try
            {
                a = ReadSecret(Communication); b = ReadSecret(CommunicationRepeat);
                if (!CryptographicOperations.FixedTimeEquals(a, b))
                    throw new ArgumentException("同じパスワードを入力してください。");
                ClearInputs();
                using var stop = CancellationTokenSource.CreateLinkedTokenSource(_cancel, session.Lifetime);
                var prepared = await Task.Run(() => session.Client.PrepareStandardFirstSetupEnrollment(session.State, a), stop.Token);
                if (!IsCurrent) return;
                _publicDraft = prepared;
                Deployment.Text = prepared.Card.DeploymentId.ToString("D");
                Owner.Text = prepared.Card.UserId;
                Fingerprint.Text = prepared.Card.Fingerprint;
                VolumeId.Text = _volumeId.ToString("D");
                SetupConfiguration.Text =
                    "CistaNas__V8__StandardLocal__FirstSetup__Enabled=true\n" +
                    "CistaNas__V8__StandardLocal__FirstSetup__PreviousWritersStopped=true\n" +
                    "CistaNas__V8__StandardLocal__FirstSetup__ConfirmNewLocations=false\n" +
                    $"CistaNas__V8__DeploymentId={prepared.Card.DeploymentId:D}\n" +
                    $"CistaNas__V8__StandardLocal__FirstSetup__OwnerId={prepared.Card.UserId}\n" +
                    $"CistaNas__V8__StandardLocal__FirstSetup__OwnerFingerprint={prepared.Card.Fingerprint}";
                IdentityEntry.IsVisible = false;
                IndependentConfirmation.IsVisible = VolumeEntry.IsVisible = true;
                Result.Text = "公開 ID を RAM 内で準備しました。まだサーバーには登録していません。";
            }
            catch (ArgumentException) { if (IsCurrent) Result.Text = "有効な同じコミュニケーションパスワードを入力してください。"; }
            finally
            {
                ClearInputs();
                CryptographicOperations.ZeroMemory(a); CryptographicOperations.ZeroMemory(b);
            }
        });
    }

    private async void CreateClick(object? sender, RoutedEventArgs args)
    {
        await RunAsync(async session =>
        {
            if (_publicDraft is not { } prepared || _signedDraft is not null || _model is null) return;
            byte[] communication = [], volume = [], repeat = [];
            DesktopV8FirstSetupConnection? connection = null;
            try
            {
                string independent = (ConfirmedFingerprint.Text ?? "").Trim();
                if (!V8ContactIdentity.TryConfirmPin(prepared.Card, prepared.Card.DeploymentId, prepared.Card.UserId,
                    independent, out var pin) || pin is null)
                {
                    Result.Text = "管理者が独立確認した完全な指紋と一致しません。登録していません。";
                    return;
                }
                string loginPassword = LoginPassword.Text ?? "";
                if (loginPassword.Length == 0) throw new ArgumentException();
                communication = ReadSecret(SigningPassword); volume = ReadSecret(UnlockPassword); repeat = ReadSecret(UnlockRepeat);
                if (!CryptographicOperations.FixedTimeEquals(volume, repeat)) throw new ArgumentException();
                if (CryptographicOperations.FixedTimeEquals(volume, communication))
                {
                    Result.Text = "署名パスワードとは異なるボリュームパスワードを入力してください。";
                    return;
                }
                ClearInputs();
                // Password is entered explicitly again, for the exact same origin.
                connection = await _model.ReauthenticateV8FirstSetupAsync(session, _loginName, loginPassword, _cancel);
                loginPassword = "";
                if (!IsCurrent) return;
                using var stop = CancellationTokenSource.CreateLinkedTokenSource(_cancel, session.Lifetime);
                var draft = await Task.Run(() => connection.Client.PrepareStandardFirstSetupVolume(connection.State,
                    prepared.Card.DeploymentId, pin, prepared, _volumeId, volume, communication), stop.Token);
                if (!IsCurrent) return;
                _continuation = connection;
                connection = null;
                _signedDraft = draft;
                VolumeEntry.IsVisible = false;
                Retry.IsVisible = true;
            }
            catch (ArgumentException)
            {
                if (IsCurrent) Result.Text = "ログイン・コミュニケーション・同じボリュームパスワードを入力してください。";
                return;
            }
            finally
            {
                connection?.Dispose();
                ClearInputs();
                CryptographicOperations.ZeroMemory(communication); CryptographicOperations.ZeroMemory(volume);
                CryptographicOperations.ZeroMemory(repeat);
            }
            await SubmitAsync();
        });
    }

    private async void RetryClick(object? sender, RoutedEventArgs args) => await RunAsync(_ => SubmitAsync());

    private async Task SubmitAsync()
    {
        if (_continuation is not { } connection || _signedDraft is not { } draft || _publicDraft is not { } prepared) return;
        var result = await connection.Client.CreateStandardFirstSetupVolumeAsync(draft, _cancel);
        if (!IsCurrent) return;
        if (result == V8OwnerVolumeCreation.Conflict)
        {
            Result.Text = "初回作成が拒否されました。別のボリュームや署名 ID を上書きしていません。設定と独立確認を見直してください。";
            return;
        }
        _confirmed = true;
        _signedDraft = null;
        _continuation?.Dispose(); _continuation = null;
        Retry.IsVisible = false;
        IndependentConfirmation.IsVisible = false;
        Completed.IsVisible = true;
        SetupScroll.ScrollToHome();
        NormalConfiguration.Text =
            "CistaNas__V8__StandardLocal__FirstSetup__Enabled=false\n" +
            $"CistaNas__V8__DeploymentId={prepared.Card.DeploymentId:D}\n" +
            $"CistaNas__V8__StandardLocal__VolumePins__0__VolumeId={_volumeId:D}\n" +
            $"CistaNas__V8__StandardLocal__VolumePins__0__OwnerId={prepared.Card.UserId}\n" +
            $"CistaNas__V8__StandardLocal__VolumePins__0__OwnerFingerprint={prepared.Card.Fingerprint}";
        Result.Text = "初回 V8 ボリュームの署名・暗号化された作成情報の読み戻しが一致しました。通常起動はまだ行っていません。";
        _publicDraft = null;
    }

    private async void CopySetupClick(object? sender, RoutedEventArgs args)
        => await CopyPublicAsync(SetupConfiguration.Text);

    private async void CopyNormalClick(object? sender, RoutedEventArgs args)
        => await CopyPublicAsync(NormalConfiguration.Text);

    private async Task CopyPublicAsync(string? text)
    {
        if (!IsCurrent || string.IsNullOrWhiteSpace(text) || Clipboard is not { } clipboard) return;
        try
        {
            await clipboard.SetTextAsync(text);
            if (IsCurrent) Result.Text = "公開設定情報だけをコピーしました。秘密やパスワードは含みません。";
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.Runtime.InteropServices.ExternalException)
        { if (IsCurrent) Result.Text = "公開設定情報をコピーできませんでした。"; }
    }

    private void DoneClick(object? sender, RoutedEventArgs args) { if (_confirmed) Close(true); }

    private async Task RunAsync(Func<DesktopV8ReceiverSession, Task> action)
    {
        if (_busy || _confirmed || !IsCurrent || _initial is not { } initial) return;
        _busy = true;
        IdentityEntry.IsEnabled = VolumeEntry.IsEnabled = Retry.IsEnabled = false;
        try { await action(initial); }
        catch (Exception e) when (MainViewModel.IsV8SessionFailure(e))
        {
            if (IsCurrent) Result.Text = _signedDraft is null
                ? "準備・再認証に失敗しました。同じ接続先と初期設定の状態を確認してください。"
                : "結果を確認できません。同じ署名済み作成を再確認・再送してください。別の作成情報は生成しません。";
        }
        finally
        {
            _busy = false;
            if (IsCurrent) IdentityEntry.IsEnabled = VolumeEntry.IsEnabled = Retry.IsEnabled = true;
        }
    }

    private static byte[] ReadSecret(TextBox box)
    {
        string text = box.Text ?? "";
        if (text.Length is < 1 or > 1024) throw new ArgumentException();
        return StrictUtf8.GetBytes(text);
    }

    private void ClearInputs()
    {
        Communication.Text = CommunicationRepeat.Text = LoginPassword.Text = SigningPassword.Text = "";
        UnlockPassword.Text = UnlockRepeat.Text = "";
    }
}
