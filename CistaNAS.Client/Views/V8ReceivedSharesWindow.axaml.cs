using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Threading;
using CistaNAS.Client.Api;
using CistaNAS.Client.ViewModels;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Client.Views;

public partial class V8ReceivedSharesWindow : Window
{
    private static readonly JsonSerializerOptions CardJson = new(JsonSerializerDefaults.Web)
    {
        MaxDepth = 4,
        PropertyNameCaseInsensitive = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    };

    private readonly DesktopV8ReceiverSession? _session;
    private readonly CancellationTokenSource _dismissed = new();
    private readonly CancellationToken _stop;
    private readonly CancellationTokenRegistration _logout;
    private V8RecipientDiscoveryModel? _model;
    private Guid _slotId;
    private Guid _deployment;
    private bool _busy;
    private V8CertifiedRecipientVolume? _pendingRevoke;

    public V8ReceivedSharesWindow()
    {
        InitializeComponent();
        PreviewVideo.VerifiedMp4Only = true;
        PreviewVideo.PlaybackError += _ =>
        {
            if (!Current || _previewVideo is null) return;
            ClearPreview();
            PreviewStatus.Text = "動画を再生できません。形式と接続を確認してください。";
        };
        _stop = _dismissed.Token;
        foreach (var field in new[] { Deployment, SelfId, SelfFingerprint, SlotId })
            field.PropertyChanged += (_, args) =>
            {
                // Property change is synchronous; invalidate even with an operation in flight.
                if (args.Property == TextBox.TextProperty) InvalidateScope();
            };
        foreach (var field in new[] { OwnerId, OwnerFingerprint, OwnerCard })
            field.PropertyChanged += (_, args) =>
            {
                if (args.Property == TextBox.TextProperty) InvalidateCertifiedFiles();
            };
    }

    internal V8ReceivedSharesWindow(DesktopV8ReceiverSession session) : this()
    {
        _session = session;
        _logout = session.Lifetime.Register(() => Dispatcher.UIThread.Post(() =>
        {
            if (!_stop.IsCancellationRequested) Close();
        }));
    }

    private bool Current => !_stop.IsCancellationRequested && _session is { Lifetime.IsCancellationRequested: false };

    protected override void OnClosed(EventArgs e)
    {
        _dismissed.Cancel();
        InvalidateScope();
        OwnerId.Text = OwnerFingerprint.Text = OwnerCard.Text = "";
        _logout.Dispose();
        _dismissed.Dispose();
        base.OnClosed(e);
    }

    private void InvalidateScope()
    {
        _model?.Dispose();
        _model = null;
        _slotId = _deployment = Guid.Empty;
        ClearRows();
        Status.Text = "";
    }

    private void ClearRows()
    {
        VolumeRows.ItemsSource = null;
        NextPage.IsEnabled = Certify.IsEnabled = false;
        InvalidateCertifiedFiles();
    }

    private async void RefreshClick(object? sender, RoutedEventArgs e) => await RunAsync(async () =>
    {
        InvalidateScope();
        if (_session is not { } session || !Guid.TryParseExact(Deployment.Text, "D", out var deployment)
            || !Guid.TryParseExact(SlotId.Text, "D", out var slot) || slot == Guid.Empty
            || !V8ContactIdentity.TryConfirmPin(session.State.Enrollment?.Card, deployment,
                SelfId.Text, SelfFingerprint.Text, out var self))
        {
            Status.Text = "導入 ID・自分の ID・署名指紋・受信スロット ID を確認してください。";
            return;
        }

        var model = new V8RecipientDiscoveryModel(session.Client, session.State, deployment, self!, session.Lifetime);
        _model = model;
        _deployment = deployment;
        _slotId = slot;
        await LoadAsync(model, slot, 0);
    });

    private async void NextClick(object? sender, RoutedEventArgs e) => await RunAsync(async () =>
    {
        if (_model is { CurrentPage.NextOffset: int next } model) await LoadAsync(model, _slotId, next);
    });

    private async Task LoadAsync(V8RecipientDiscoveryModel model, Guid slot, int offset)
    {
        ClearRows();
        var page = await model.RefreshAsync(slot, offset, ct: _stop);
        if (!Current || !ReferenceEquals(_model, model)) return;
        if (page is null)
        {
            Status.Text = "この受信スロット、またはサーバーの受信候補機能を利用できません。";
            return;
        }

        VolumeRows.ItemsSource = page.Hints.Select(x => new DisplayRow(x.VolumeId, x.OwnerId, x.KeyEpoch)).ToArray();
        NextPage.IsEnabled = page.NextOffset.HasValue;
        Status.Text = page.Hints.Count == 0 ? "受信候補はありません。" : "未照合の候補です。行を選んで署名を照合してください。";
    }

    private void SelectionChanged(object? sender, SelectionChangedEventArgs e)
    {
        InvalidateCertifiedFiles();
        Certify.IsEnabled = VolumeRows.SelectedItem is DisplayRow;
    }

    private async void CertifyClick(object? sender, RoutedEventArgs e) => await RunAsync(async () =>
    {
        InvalidateCertifiedFiles();
        if (_model is not { } model || VolumeRows.SelectedItem is not DisplayRow selected) return;
        V8VerifiedSlotOwner trusted;
        try
        {
            if (OwnerCard.Text is not { Length: > 0 and <= 16_384 } json) throw new InvalidDataException();
            trusted = V8VerifiedSlotOwner.Confirm(JsonSerializer.Deserialize<V8ContactIdentityCard>(json, CardJson),
                _deployment, OwnerId.Text ?? "", OwnerFingerprint.Text ?? "");
            if (!string.Equals(trusted.OwnerId, selected.OwnerId, StringComparison.Ordinal)) throw new InvalidDataException();
        }
        catch (Exception error) when (error is ArgumentException or JsonException or InvalidDataException)
        {
            Status.Text = "候補の所有者 ID・別経路の署名指紋・公開カードが一致しません。";
            return;
        }

        long certificationRevision = _fileRevision;
        string? pinText = OwnerFingerprint.Text, idText = OwnerId.Text, cardText = OwnerCard.Text;
        var verified = await model.CertifyAsync(selected.Id, trusted, _stop);
        if (!Current || !ReferenceEquals(_model, model) || !ReferenceEquals(VolumeRows.SelectedItem, selected)
            || certificationRevision != _fileRevision || pinText != OwnerFingerprint.Text || idText != OwnerId.Text || cardText != OwnerCard.Text) return;
        if (verified is null)
        {
            Status.Text = "共有情報を確認できません。受信候補を更新してください。";
            return;
        }

        _certifiedVolume = verified;
        _certifiedOwner = trusted;
        FilePanel.IsVisible = true;
        PrepareRevoke.IsVisible = model.CanRevokeReceivedVolume;
        Status.Text = "共有情報の署名を照合しました。";
        VerifiedSummary.Text = $"署名照合済み（未解錠）\nボリューム ID: {verified.VolumeId:D}\n所有者 ID: {verified.OwnerId}\n鍵の世代: {verified.KeyEpoch}";
    });

    private void PrepareRevokeClick(object? sender, RoutedEventArgs e)
    {
        if (_busy || !Current || _model?.CanRevokeReceivedVolume != true || _certifiedVolume is not { } volume) return;
        _pendingRevoke = volume;
        RevokeConfirmText.Text = $"受領ボリューム {volume.VolumeId:D}（所有者: {volume.OwnerId}）をこのスロットから解除します。所有者のファイルや他の共有先は削除されません。再取得には新しい共有が必要です。";
        RevokeConfirmPanel.IsVisible = true;
    }

    private void CancelRevokeClick(object? sender, RoutedEventArgs e) => ClearRevoke();

    private void ClearRevoke()
    {
        _pendingRevoke = null;
        RevokeConfirmPanel.IsVisible = false;
        RevokeConfirmText.Text = "";
    }

    private async void ConfirmRevokeClick(object? sender, RoutedEventArgs e) => await RunAsync(async () =>
    {
        if (_model is not { } model || _certifiedVolume is not { } volume || _certifiedOwner is not { } owner
            || _pendingRevoke != volume || !model.CanRevokeReceivedVolume) return;
        ClearRevoke();
        // Stop video, previews and transient keys before sending a removal.
        InvalidateCertifiedFiles();
        bool removed = await model.RevokeCertifiedVolumeAsync(volume, owner, _stop);
        if (!Current || !ReferenceEquals(_model, model)) return;
        await LoadAsync(model, volume.SlotId, 0);
        if (!Current || !ReferenceEquals(_model, model)) return;
        Status.Text = removed ? "受領共有を解除しました。所有者のファイルは削除されていません。"
            : "解除を確認できませんでした。受信候補を更新して確認してください。";
    });

    private async Task RunAsync(Func<Task> action)
    {
        if (_busy || !Current) return;
        _busy = true;
        ReceivedPanel.IsEnabled = false;
        try { await action(); }
        catch (Exception error) when (error is HttpRequestException or IOException or InvalidDataException
            or CryptographicException or JsonException or OperationCanceledException or ArgumentException or InvalidOperationException)
        {
            if (Current)
            {
                InvalidateCertifiedFiles();
                Status.Text = "受信候補または共有情報を確認できません。スロットと接続を確認して更新してください。";
            }
        }
        finally
        {
            _busy = false;
            if (Current) ReceivedPanel.IsEnabled = true;
        }
    }

    private sealed record DisplayRow(Guid Id, string OwnerId, int KeyEpoch)
    {
        public override string ToString() => $"{Id:D}  ·  {OwnerId}  ·  鍵の世代 {KeyEpoch}";
    }
}
