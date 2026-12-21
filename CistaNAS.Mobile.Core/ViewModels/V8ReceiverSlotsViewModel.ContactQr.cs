using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto.V8;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace CistaNAS.Mobile.Core.ViewModels;

public sealed partial class V8ReceiverSlotsViewModel
{
    private V8ContactQr.Candidate? _ownerQr;
    [ObservableProperty] private bool _hasOwnerQr;
    [ObservableProperty] private string _ownerQrSummary = "";

    public Task ShareOwnPublicCardAsync(Func<V8ContactIdentityCard, CancellationToken, Task<bool>> share, string message)
        => RunSessionBusyAsync(async () =>
        {
            if (_scope is not { } scope || _identity?.Enrollment?.Card is not { } card || !IsBound) return;
            using var operation = BeginOperation(app, CancellationToken.None);
            using var stop = CancellationTokenSource.CreateLinkedTokenSource(operation.Cancellation, scope.Cancellation);
            scope.EnsureCurrent();
            if (!await share(card, stop.Token)) return;
            operation.Commit(() =>
            {
                scope.EnsureCurrent();
                Status = message;
            });
        });

    public Task ImportOwnerQrAsync(Func<CancellationToken, Task<V8ContactQr.Candidate?>> read)
        => RunSessionBusyAsync(async () =>
        {
            if (_scope is not { } scope || _identity is not { } identity || !IsBound || HasDraft) return;
            using var operation = BeginOperation(app, CancellationToken.None);
            using var stop = CancellationTokenSource.CreateLinkedTokenSource(operation.Cancellation, scope.Cancellation);
            scope.EnsureCurrent();
            ClearOwnerQr();
            V8ContactQr.Candidate? qr;
            try { qr = await read(stop.Token); }
            catch (Exception e) when (e is IOException or InvalidDataException or InvalidOperationException)
            {
                operation.Commit(() =>
                {
                    scope.EnsureCurrent();
                    Status = "この導入 ID の V8 署名指紋 QR が入った PNG/JPEG（4 MiB、長辺 2048 以下）を選んでください。";
                });
                return;
            }
            if (qr is null) return;
            operation.Commit(() =>
            {
                scope.EnsureCurrent();
                if (qr.DeploymentId != identity.DeploymentId)
                {
                    Status = "別の導入 ID の QR です。現在の接続先は変更していません。";
                    return;
                }
                _ownerQr = qr;
                HasOwnerQr = true;
                OwnerQrSummary = $"未照合の QR\n導入 ID: {qr.DeploymentId:D}\n所有者 ID: {qr.AccountId}\n署名指紋: {qr.Fingerprint}";
                Status = "本人から直接受け取った QR であることを確認し、別に受け取った公開カードを貼り付けてください。";
            });
        });

    [RelayCommand]
    private void ClearOwnerQr()
    {
        _ownerQr = null;
        HasOwnerQr = false;
        OwnerQrSummary = "";
    }
}
