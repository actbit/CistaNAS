using System.Collections.ObjectModel;
using System.Text.Json;
using CistaNAS.Client.Api;
using CistaNAS.Mobile.Core.Services;
using CistaNAS.Shared.Crypto.V8;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace CistaNAS.Mobile.Core.ViewModels;

public sealed partial class V8ReceiverSlotsViewModel
{
    private V8RecipientDiscoveryModel? _discovery;
    private long _receivedInputRevision;
    public ObservableCollection<V8ReceivedVolumeRow> ReceivedVolumes { get; } = [];
    [ObservableProperty] private V8ReceivedVolumeRow? _selectedReceivedVolume;
    [ObservableProperty] private bool _hasSelectedReceivedVolume;
    [ObservableProperty] private bool _hasNextReceivedPage;
    [ObservableProperty] private string _receivedOwnerCard = "";
    [ObservableProperty] private string _receivedOwnerAccount = "";
    [ObservableProperty] private string _receivedOwnerFingerprint = "";
    [ObservableProperty] private string _receivedStatus = "";
    [ObservableProperty] private string _certifiedReceivedVolume = "";

    partial void OnSelectedReceivedVolumeChanged(V8ReceivedVolumeRow? value)
    {
        HasSelectedReceivedVolume = value is not null;
        InvalidateReceivedCertification();
    }

    partial void OnReceivedOwnerCardChanged(string value) => InvalidateReceivedCertification();
    partial void OnReceivedOwnerAccountChanged(string value) => InvalidateReceivedCertification();
    partial void OnReceivedOwnerFingerprintChanged(string value) => InvalidateReceivedCertification();

    private void InvalidateReceivedCertification()
    {
        ++_receivedInputRevision;
        if (CertifiedReceivedVolume.Length != 0) ReceivedStatus = "";
        CertifiedReceivedVolume = "";
    }

    private void ClearReceivedPage()
    {
        ReceivedVolumes.Clear();
        SelectedReceivedVolume = null;
        HasNextReceivedPage = false;
        ReceivedOwnerCard = ReceivedOwnerAccount = ReceivedOwnerFingerprint = ReceivedStatus = "";
        InvalidateReceivedCertification();
    }

    [RelayCommand]
    private Task ShowReceivedVolumesAsync(V8ReceiverSlotSummary? slot, CancellationToken ct) => RunSessionBusyAsync(() =>
        slot is not null && Slots.Contains(slot) ? LoadReceivedPageAsync(slot.SlotId, 0, ct) : Task.CompletedTask);

    [RelayCommand]
    private Task NextReceivedPageAsync(CancellationToken ct) => RunSessionBusyAsync(() =>
        HasNextReceivedPage && _discovery?.CurrentPage is { NextOffset: int next } page
            ? LoadReceivedPageAsync(page.SlotId, next, ct) : Task.CompletedTask);

    private async Task LoadReceivedPageAsync(Guid slotId, int offset, CancellationToken ct)
    {
        if (_scope is not { } scope || _discovery is not { } discovery || !IsBound) return;
        using var operation = BeginOperation(app, ct);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(operation.Cancellation, scope.Cancellation);
        operation.Commit(() => { scope.EnsureCurrent(); ClearReceivedPage(); });
        var page = await discovery.RefreshAsync(slotId, offset, ct: stop.Token);
        operation.Commit(() =>
        {
            scope.EnsureCurrent();
            if (!ReferenceEquals(_discovery, discovery)) return;
            if (page is null)
            {
                ReceivedStatus = "このスロットの受信候補を取得できません。";
                return;
            }

            foreach (var hint in page.Hints) ReceivedVolumes.Add(new(hint.VolumeId, hint.OwnerId, hint.KeyEpoch));
            HasNextReceivedPage = page.NextOffset.HasValue;
            ReceivedStatus = page.Hints.Count == 0 ? "受信候補はありません。"
                : "未照合の候補です。ボリュームを選び、所有者の署名を照合してください。";
        });
    }

    [RelayCommand]
    private Task CertifyReceivedVolumeAsync(CancellationToken ct) => RunSessionBusyAsync(async () =>
    {
        if (_scope is not { } scope || _discovery is not { } discovery || _identity is not { } identity
            || SelectedReceivedVolume is not { } selected || !ReceivedVolumes.Contains(selected))
            return;
        using var operation = BeginOperation(app, ct);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(operation.Cancellation, scope.Cancellation);
        scope.EnsureCurrent();
        InvalidateReceivedCertification();
        long revision = _receivedInputRevision;
        V8VerifiedSlotOwner owner;
        try
        {
            if (ReceivedOwnerCard.Length is 0 or > 16000) throw new InvalidDataException();
            var card = JsonSerializer.Deserialize<V8ContactIdentityCard>(ReceivedOwnerCard, ContactJson);
            owner = V8VerifiedSlotOwner.Confirm(card, identity.DeploymentId, ReceivedOwnerAccount.Trim(),
                ReceivedOwnerFingerprint.Trim());
            if (!string.Equals(owner.OwnerId, selected.OwnerId, StringComparison.Ordinal)) throw new InvalidDataException();
        }
        catch (Exception ex) when (ex is ArgumentException or JsonException or InvalidDataException)
        {
            operation.Commit(() =>
            {
                scope.EnsureCurrent();
                ReceivedStatus = "候補の所有者 ID・別経路の完全な署名指紋・公開カードが一致しません。";
            });
            return;
        }

        var verified = await discovery.CertifyAsync(selected.VolumeId, owner, stop.Token);
        operation.Commit(() =>
        {
            scope.EnsureCurrent();
            if (!ReferenceEquals(_discovery, discovery) || revision != _receivedInputRevision) return;
            ReceivedStatus = verified is null ? "共有情報を確認できません。受信候補を更新してください。"
                : "共有情報の署名を照合しました。";
            if (verified is not null)
                CertifiedReceivedVolume = $"署名照合済み（未解錠）\nボリューム ID: {verified.VolumeId:D}\n所有者 ID: {verified.OwnerId}\n鍵の世代: {verified.KeyEpoch}";
        });
    });
}

public sealed record V8ReceivedVolumeRow(Guid VolumeId, string OwnerId, int KeyEpoch);
