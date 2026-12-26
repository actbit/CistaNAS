using System.Net;
using System.Security.Cryptography;
using CistaNAS.Client.Api;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace CistaNAS.Mobile.Core.ViewModels;

public sealed partial class V8OwnerVolumesViewModel
{
    private CistaNasV8SigningIdentityClient.V8VerifiedShareTarget? _shareTarget;
    private CistaNasV8SigningIdentityClient.V8OwnerDeliveryDraft? _shareDraft;
    private Guid? _shareVolume;
    private long _shareRevision;
    [ObservableProperty] private string _shareSlot = "";
    [ObservableProperty] private string _shareRecipient = "";
    [ObservableProperty] private string _shareFingerprint = "";
    [ObservableProperty] private string _sharePassword = "";
    [ObservableProperty] private string _shareSigningPassword = "";
    [ObservableProperty] private string _sharePrepared = "";
    [ObservableProperty] private string _shareStatus = "";
    [ObservableProperty] private bool _canPrepareShare;
    [ObservableProperty] private bool _canSendShare;
    [ObservableProperty] private bool _canRetryShare;

    partial void OnSelectedIdChanged(Guid? value) { ClearShare(); ClearExistingFiles(); }
    partial void OnShareSlotChanged(string value) => ClearShare();
    partial void OnShareRecipientChanged(string value) => ClearShare();
    partial void OnShareFingerprintChanged(string value) => ClearShare();

    private void ClearShare()
    {
        ++_shareRevision;
        _shareTarget = null;
        _shareDraft = null;
        _shareVolume = null;
        CanPrepareShare = CanSendShare = CanRetryShare = false;
        SharePassword = ShareSigningPassword = SharePrepared = ShareStatus = "";
    }

    private void ResetShare()
    {
        ShareSlot = ShareRecipient = ShareFingerprint = "";
        ClearShare();
    }

    [RelayCommand]
    private Task VerifyShareAsync(CancellationToken ct) => Operate(ct, async (scope, op, stop) =>
    {
        ClearShare();
        if (IsControlReadOnly) return;
        long revision = _shareRevision;
        if (_owner is not { } owner || SelectedId is not { } volume
            || !Guid.TryParseExact(ShareSlot.Trim(), "D", out var slot) || slot == Guid.Empty
            || ShareRecipient.Trim() is not { Length: > 0 and <= 256 } recipient
            || ShareFingerprint.Trim() is not { Length: 64 } pin || !pin.All(Uri.IsHexDigit))
        {
            ShareStatus = "ボリューム、受信スロット、受信者 ID と完全な署名指紋を確認してください。";
            return;
        }
        try
        {
            var target = await scope.Client.ReadShareTargetAsync(owner, slot, new(recipient, pin), stop);
            var owned = target is null ? null : await scope.Client.ReadOwnOwnerVolumeAsync(owner, volume, stop);
            op.Commit(() =>
            {
                scope.EnsureCurrent();
                if (revision != _shareRevision || SelectedId != volume) return;
                if (target is null || owned is null)
                {
                    ShareStatus = "この接続先または受信スロットでは共有できません。";
                    return;
                }
                _shareTarget = target;
                _shareVolume = volume;
                CanPrepareShare = true;
                ShareStatus = "受信スロットを照合しました。二つのパスワードで共有を準備してください。";
            });
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or InvalidDataException
            or InvalidOperationException or ArgumentException or CryptographicException or OperationCanceledException)
        {
            if (!stop.IsCancellationRequested && revision == _shareRevision)
                op.Commit(() => ShareStatus = "照合できませんでした。接続先と受信者の指紋を確認してください。");
        }
    });

    [RelayCommand]
    private Task PrepareShareAsync(CancellationToken ct) => Operate(ct, async (scope, op, stop) =>
    {
        if (_owner is not { } owner || _shareTarget is not { } target
            || _shareVolume is not { } volume || SelectedId != volume || !CanPrepareShare) return;
        long revision = _shareRevision;
        byte[] secret = [], signing = [];
        string entered = SharePassword, communication = ShareSigningPassword;
        SharePassword = ShareSigningPassword = "";
        try
        {
            secret = Utf8.GetBytes(entered);
            signing = Utf8.GetBytes(communication);
            entered = communication = "";
            if (secret.Length == 0 || signing.Length == 0)
            {
                ShareStatus = "両方のパスワードを入力してください。";
                return;
            }
            var owned = await scope.Client.ReadOwnOwnerVolumeAsync(owner, volume, stop);
            if (owned is null) throw new InvalidOperationException();
            var draft = await Task.Run(() => scope.Client.PreparePasswordOwnerDelivery(owner, volume, owned,
                target, secret, signing, stop), stop);
            op.Commit(() =>
            {
                scope.EnsureCurrent();
                if (revision != _shareRevision || SelectedId != volume) return;
                _shareDraft = draft;
                CanPrepareShare = false;
                CanSendShare = true;
                SharePrepared = $"未送信\nボリューム ID: {volume:D}\n受信スロット ID: {target.SlotId:D}\n受信者 ID: {target.RecipientId}";
                ShareStatus = "共有内容を確認して送信してください。";
            });
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or InvalidDataException
            or InvalidOperationException or ArgumentException or CryptographicException or OperationCanceledException)
        {
            if (!stop.IsCancellationRequested && revision == _shareRevision)
                op.Commit(() => ShareStatus = "準備できませんでした。接続先とパスワードを確認してください。");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
            CryptographicOperations.ZeroMemory(signing);
        }
    });

    [RelayCommand]
    private Task SendShareAsync(CancellationToken ct) => Operate(ct, async (scope, op, stop) =>
    {
        if (_owner is not { } owner || _shareDraft is not { } draft
            || SelectedId != draft.VolumeId || (!CanSendShare && !CanRetryShare)) return;
        long revision = _shareRevision;
        CanSendShare = CanRetryShare = false;
        try
        {
            var result = await scope.Client.SendOwnerDeliveryAsync(owner, draft, stop);
            op.Commit(() =>
            {
                scope.EnsureCurrent();
                if (revision != _shareRevision) return;
                ClearShare();
                ShareStatus = result switch
                {
                    V8OwnerDeliveryResult.Shared => "共有を送信しました。",
                    V8OwnerDeliveryResult.AlreadyShared => "同じ共有はすでに送信済みです。",
                    V8OwnerDeliveryResult.LimitReached => "受信スロットの上限に達しました。",
                    V8OwnerDeliveryResult.Conflict => "別の共有が登録されています。上書きしません。",
                    _ => "この共有は利用できません。",
                };
            });
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or OperationCanceledException
            or InvalidDataException or InvalidOperationException or ArgumentException)
        {
            if (stop.IsCancellationRequested || revision != _shareRevision) return;
            op.Commit(() =>
            {
                scope.EnsureCurrent();
                var code = (ex as HttpRequestException)?.StatusCode;
                if ((ex is HttpRequestException or IOException or OperationCanceledException)
                    && (code is null || (int)code.Value >= 500
                        || code is HttpStatusCode.RequestTimeout or HttpStatusCode.TooManyRequests))
                {
                    SharePrepared = SharePrepared.Replace("未送信", "送信結果未確認", StringComparison.Ordinal);
                    CanRetryShare = true;
                    ShareStatus = "送信結果を確認できません。同じ共有だけを明示的に再送できます。";
                }
                else
                {
                    ClearShare();
                    ShareStatus = "共有の結果を確認できませんでした。接続先を確認してください。";
                }
            });
        }
    });
}
