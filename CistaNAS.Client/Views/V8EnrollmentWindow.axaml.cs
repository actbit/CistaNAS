using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Input.Platform;
using Avalonia.Threading;
using CistaNAS.Client.Services;
using CistaNAS.Client.ViewModels;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Client.Views;

public partial class V8EnrollmentWindow : Window
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private static readonly JsonSerializerOptions PublicCardJson = new(JsonSerializerDefaults.Web);
    private readonly MainViewModel? _model;
    private readonly DesktopV8ReceiverSession? _session;
    private readonly CancellationTokenSource _dismissed = new();
    private readonly CancellationToken _cancel;
    private readonly CancellationTokenRegistration _logout;
    private V8IdentityEnrollment? _draft;
    private V8ContactIdentityCard? _published;
    private bool _busy;

    public V8EnrollmentWindow()
    {
        InitializeComponent();
        _cancel = _dismissed.Token;
    }

    internal V8EnrollmentWindow(MainViewModel model, DesktopV8ReceiverSession session) : this()
    {
        _model = model;
        _session = session;
        _logout = session.Lifetime.Register(() => Dispatcher.UIThread.Post(() =>
        {
            if (!_cancel.IsCancellationRequested) Close();
        }));
    }

    private bool IsCurrent => !_cancel.IsCancellationRequested && _session is { Lifetime.IsCancellationRequested: false };

    protected override void OnClosed(EventArgs e)
    {
        _dismissed.Cancel();
        ClearInput();
        _draft = null;
        _published = null;
        _logout.Dispose();
        _dismissed.Dispose();
        base.OnClosed(e);
    }

    private async void RegisterClick(object? sender, RoutedEventArgs args)
    {
        await RunAsync(async session =>
        {
            if (_draft is not null) return;
            byte[] first = [], second = [];
            try
            {
                first = ReadUtf8(Passphrase);
                second = ReadUtf8(Repeat);
                if (!CryptographicOperations.FixedTimeEquals(first, second)) throw new ArgumentException();
                CryptographicOperations.ZeroMemory(second);
                ClearInput();
                using var work = CancellationTokenSource.CreateLinkedTokenSource(session.Lifetime, _cancel);
                var cancellation = work.Token;
                var prepared = await Task.Run(() =>
                {
                    cancellation.ThrowIfCancellationRequested();
                    return session.Client.PrepareEnrollment(session.State, first);
                }, cancellation);
                if (!IsCurrent) return;
                _draft = prepared;
                Entry.IsVisible = false;
                Retry.IsVisible = true;
            }
            catch (ArgumentException)
            {
                if (IsCurrent) Result.Text = "有効な同じパスワードを 2 回入力してください。";
                return;
            }
            finally
            {
                ClearInput();
                CryptographicOperations.ZeroMemory(first);
                CryptographicOperations.ZeroMemory(second);
            }
            await SubmitAsync(session);
        });
    }

    private async void RetryClick(object? sender, RoutedEventArgs args) => await RunAsync(SubmitAsync);

    private async Task SubmitAsync(DesktopV8ReceiverSession session)
    {
        if (_draft is not { } prepared || _model is null) return;
        var contact = await _model.RegisterV8SignerAsync(session, prepared, _cancel);
        if (!IsCurrent) return;
        _draft = null;
        Retry.IsVisible = false;
        if (contact is null)
        {
            Result.Text = "このアカウントは別の署名 ID で登録済みでした。上書きしていません。";
            return;
        }
        _published = contact;
        DeploymentId.Text = contact.DeploymentId.ToString("D");
        StableUserId.Text = contact.UserId;
        Fingerprint.Text = contact.Fingerprint;
        IdentityDetails.IsVisible = true;
        Result.Text = "署名 ID を登録し、読み戻しを照合しました。";
    }

    private async void CopyCardClick(object? sender, RoutedEventArgs args)
    {
        if (!IsCurrent || _published is not { } card || Clipboard is not { } clipboard) return;
        try
        {
            await clipboard.SetTextAsync(JsonSerializer.Serialize(card, PublicCardJson));
            if (IsCurrent) Result.Text = "公開カードだけをコピーしました。";
        }
        catch (Exception e) when (e is InvalidOperationException or System.Runtime.InteropServices.ExternalException)
        {
            if (IsCurrent) Result.Text = "公開カードをコピーできませんでした。";
        }
    }

    private async void ExportQrClick(object? sender, RoutedEventArgs args)
    {
        if (_busy || !IsCurrent || _session is not { } session || _published is not { } card) return;
        _busy = true;
        IdentityDetails.IsEnabled = false;
        try
        {
            using var stop = CancellationTokenSource.CreateLinkedTokenSource(_cancel, session.Lifetime);
            if (await V8ContactQrFiles.ExportAsync(this, card, stop.Token) && IsCurrent)
                Result.Text = "署名指紋 QR を保存しました。";
        }
        catch (OperationCanceledException) when (!IsCurrent) { }
        catch (Exception e) when (MainViewModel.IsV8SessionFailure(e)
            || e is IOException or UnauthorizedAccessException or System.Runtime.InteropServices.ExternalException)
        {
            if (IsCurrent) Result.Text = "署名指紋 QR を保存できませんでした。";
        }
        finally
        {
            _busy = false;
            if (IsCurrent) IdentityDetails.IsEnabled = true;
        }
    }

    private async Task RunAsync(Func<DesktopV8ReceiverSession, Task> action)
    {
        if (_busy || !IsCurrent || _session is not { } session || _published is not null) return;
        _busy = true;
        Entry.IsEnabled = Retry.IsEnabled = false;
        try { await action(session); }
        catch (Exception e) when (MainViewModel.IsV8SessionFailure(e))
        {
            if (IsCurrent)
                Result.Text = _draft is null ? "署名 ID を作成できませんでした。"
                    : "登録結果を確認できません。同じ公開 ID の再試行を選んでください。";
        }
        finally
        {
            _busy = false;
            if (IsCurrent) Entry.IsEnabled = Retry.IsEnabled = true;
        }
    }

    private void ClearInput() => Passphrase.Text = Repeat.Text = "";

    private static byte[] ReadUtf8(TextBox box)
    {
        if (box.Text is not { Length: >= 1 and <= 1024 } value || StrictUtf8.GetByteCount(value) > 1024)
            throw new ArgumentException();
        return StrictUtf8.GetBytes(value);
    }
}
