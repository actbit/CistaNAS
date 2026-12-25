using System.Net;
using System.Security.Cryptography;
using System.Text;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Threading;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Client.Views;

/// <summary>Owner share dialog for an already authenticated, eligible V8 session.
/// A launcher may pin a previously verified owner and explicitly selected volume.</summary>
public partial class V8OwnerShareWindow : Window
{
    private static readonly UTF8Encoding Utf8 = new(false, true);
    private readonly CancellationTokenSource _closed = new();
    private readonly CancellationToken _closedToken;
    private readonly CancellationTokenSource? _sessionStop;
    private readonly CancellationToken _stop;
    private readonly CancellationTokenRegistration _logout;
    private readonly CistaNasV8SigningIdentityClient? _client;
    private readonly V8OwnSigningIdentity? _identity;
    private V8OwnerVolumesSession? _bound;
    private CistaNasV8SigningIdentityClient.V8OwnerDeliveryDraft? _draft;
    private long _revision;
    private bool _busy;

    public V8OwnerShareWindow()
    {
        InitializeComponent();
        _closedToken = _closed.Token;
        _stop = _closedToken;
        foreach (var field in new[] { Deployment, SelfId, SelfFingerprint, VolumeId, SlotId, RecipientId, RecipientFingerprint })
            field.PropertyChanged += (_, args) =>
            {
                if (args.Property != TextBox.TextProperty) return;
                ClearDraft();
                Status.Text = "";
            };
    }

    internal V8OwnerShareWindow(CistaNasV8SigningIdentityClient client, V8OwnSigningIdentity identity,
        CancellationToken loginLifetime) : this()
    {
        if (!loginLifetime.CanBeCanceled)
            throw new ArgumentException("A cancellable login is required.", nameof(loginLifetime));
        _client = client;
        _identity = identity;
        _sessionStop = CancellationTokenSource.CreateLinkedTokenSource(_closedToken, loginLifetime);
        _stop = _sessionStop.Token;
        _logout = loginLifetime.Register(() => Dispatcher.UIThread.Post(() =>
        {
            if (!_closedToken.IsCancellationRequested) Close();
        }));
    }

    internal V8OwnerShareWindow(CistaNasV8SigningIdentityClient client, V8OwnSigningIdentity identity,
        CancellationToken loginLifetime, V8OwnerVolumesSession verifiedOwner, Guid selectedVolume)
        : this(client, identity, loginLifetime)
    {
        loginLifetime.ThrowIfCancellationRequested();
        if (selectedVolume == Guid.Empty || verifiedOwner.DeploymentId != identity.DeploymentId
            || !string.Equals(verifiedOwner.OwnerId, identity.UserId, StringComparison.Ordinal))
            throw new ArgumentException("An independently pinned owned volume selection is required.");
        Deployment.Text = verifiedOwner.DeploymentId.ToString("D");
        SelfId.Text = verifiedOwner.OwnerId;
        SelfFingerprint.Text = verifiedOwner.Pin.Fingerprint;
        VolumeId.Text = selectedVolume.ToString("D");
        Deployment.IsReadOnly = SelfId.IsReadOnly = SelfFingerprint.IsReadOnly = VolumeId.IsReadOnly = true;
    }

    protected override void OnClosed(EventArgs e)
    {
        _closed.Cancel();
        ClearDraft();
        VolumePassword.Text = CommunicationPassword.Text = "";
        Status.Text = "";
        _logout.Dispose();
        _sessionStop?.Dispose();
        _closed.Dispose();
        base.OnClosed(e);
    }

    private void ClearDraft()
    {
        ++_revision;
        _draft = null;
        _bound = null;
        PreparedSummary.Text = "";
        Send.IsEnabled = Retry.IsEnabled = false;
    }

    private async void PrepareClick(object? sender, RoutedEventArgs e) => await RunAsync(async () =>
    {
        ClearDraft();
        Status.Text = "";
        long revision = _revision;
        byte[] volumePassword = [];
        byte[] communicationPassword = [];
        try
        {
            try
            {
                volumePassword = Utf8.GetBytes(VolumePassword.Text ?? "");
                communicationPassword = Utf8.GetBytes(CommunicationPassword.Text ?? "");
            }
            finally { VolumePassword.Text = CommunicationPassword.Text = ""; }

            if (_client is not { } client || _identity is not { } identity
                || !Guid.TryParseExact(Deployment.Text, "D", out var deployment) || deployment == Guid.Empty
                || !Guid.TryParseExact(VolumeId.Text, "D", out var volume) || volume == Guid.Empty
                || !Guid.TryParseExact(SlotId.Text, "D", out var slot) || slot == Guid.Empty
                || !V8ContactIdentity.TryConfirmPin(identity.Enrollment?.Card, deployment,
                    SelfId.Text, SelfFingerprint.Text, out var self)
                || RecipientId.Text is not { Length: > 0 } recipient
                || RecipientFingerprint.Text is not { Length: 64 } pin || !pin.All(Uri.IsHexDigit)
                || volumePassword.Length == 0 || communicationPassword.Length == 0)
            {
                Status.Text = "ID・完全な署名指紋・両方のパスワードを確認してください。";
                return;
            }

            var bound = client.BindOwnerVolumes(identity, deployment, self!);
            var target = await client.ReadShareTargetAsync(bound, slot, new(recipient, pin), _stop);
            if (!IsCurrent(revision)) return;
            if (target is null)
            {
                Status.Text = "この受信スロット、または共有機能を利用できません。";
                return;
            }
            var owned = await client.ReadOwnOwnerVolumeAsync(bound, volume, _stop);
            if (!IsCurrent(revision)) return;
            if (owned is null)
            {
                Status.Text = "このボリューム、または V8 所有者機能を利用できません。";
                return;
            }

            var draft = await Task.Run(() => client.PreparePasswordOwnerDelivery(bound, volume, owned, target,
                volumePassword, communicationPassword, _stop), _stop);
            if (!IsCurrent(revision)) return;
            _bound = bound;
            _draft = draft;
            PreparedSummary.Text = $"未送信\nボリューム ID: {volume:D}\n受信スロット ID: {slot:D}\n受信者 ID: {target.RecipientId}";
            Status.Text = "共有内容を確認し、送信を選んでください。";
            Send.IsEnabled = true;
        }
        catch (Exception ex) when (ex is ArgumentException or CryptographicException or InvalidDataException
            or HttpRequestException or IOException or OperationCanceledException or InvalidOperationException)
        {
            if (IsCurrent(revision)) Status.Text = "準備に失敗しました。署名指紋、パスワード、接続先を確認してください。";
        }
        finally
        {
            CryptographicOperations.ZeroMemory(volumePassword);
            CryptographicOperations.ZeroMemory(communicationPassword);
        }
    });

    private async void SendClick(object? sender, RoutedEventArgs e) => await RunAsync(async () =>
    {
        if (_client is not { } client || _bound is not { } bound || _draft is not { } draft) return;
        long revision = _revision;
        Send.IsEnabled = Retry.IsEnabled = false;
        Status.Text = "共有を送信中です。";
        try
        {
            var result = await client.SendOwnerDeliveryAsync(bound, draft, _stop);
            if (!IsCurrent(revision)) return;
            ClearDraft();
            Status.Text = result switch
            {
                V8OwnerDeliveryResult.Shared => "共有を送信しました。",
                V8OwnerDeliveryResult.AlreadyShared => "同じ共有はすでに送信済みです。",
                V8OwnerDeliveryResult.LimitReached => "受信スロットの上限に達しました。",
                V8OwnerDeliveryResult.Conflict => "別の共有が登録されています。上書きしません。",
                _ => "この共有は利用できません。",
            };
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or OperationCanceledException)
        {
            if (!IsCurrent(revision)) return;
            var code = (ex as HttpRequestException)?.StatusCode;
            if (code is null || (int)code.Value >= 500
                || code is HttpStatusCode.RequestTimeout or HttpStatusCode.TooManyRequests)
            {
                PreparedSummary.Text = PreparedSummary.Text?.Replace("未送信", "送信結果未確認", StringComparison.Ordinal);
                Status.Text = "送信結果を確認できません。同じ共有だけを明示的に再送できます。";
                Retry.IsEnabled = true;
            }
            else
            {
                ClearDraft();
                Status.Text = "共有を送信できませんでした。接続と権限を確認してください。";
            }
        }
        catch (Exception ex) when (ex is InvalidDataException or InvalidOperationException or ArgumentException)
        {
            if (!IsCurrent(revision)) return;
            ClearDraft();
            Status.Text = "共有の結果を確認できませんでした。接続先を確認してください。";
        }
    });

    private bool IsCurrent(long revision) => !_stop.IsCancellationRequested && revision == _revision;

    private async Task RunAsync(Func<Task> action)
    {
        if (_busy || _stop.IsCancellationRequested || _client is null) return;
        _busy = true;
        SharePanel.IsEnabled = false;
        try { await action(); }
        finally
        {
            _busy = false;
            if (!_stop.IsCancellationRequested) SharePanel.IsEnabled = true;
        }
    }
}
