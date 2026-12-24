using System.Security.Cryptography;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto.V8;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace CistaNAS.Mobile.Core.ViewModels;

public sealed partial class V8OwnerVolumesViewModel
{
    private CancellationTokenSource? _ownerPreviewStop;
    [ObservableProperty] private string _ownerPreviewPassword = "";
    [ObservableProperty] private bool _hasOwnerPreview;
    [ObservableProperty] private string _ownerPreview = "";
    [ObservableProperty] private string _ownerPreviewStatus = "";

    partial void OnSelectedExistingFileChanged(ExistingFileChoice? value) => ClearOwnerPreview();

    [RelayCommand]
    private void ClearOwnerPreview()
    {
        _ownerPreviewStop?.Cancel();
        _ownerPreviewStop = null;
        OwnerPreviewPassword = OwnerPreview = OwnerPreviewStatus = "";
        HasOwnerPreview = false;
    }

    [RelayCommand]
    private Task OpenOwnerPreviewAsync(CancellationToken ct) => Operate(ct, async (scope, op, token) =>
    {
        if (_owner is not { } owner || _identity?.Enrollment?.Card is not { } card
            || SelectedId is not { } volumeId || SelectedExistingFile is not { } selected
            || selected.Scope.File.VolumeId != volumeId || !ExistingFiles.Contains(selected)
            || _fileDraft is not null) return;

        using var stop = CancellationTokenSource.CreateLinkedTokenSource(token, scope.Cancellation);
        byte[] password = [], group = [];
        try
        {
            try { password = Utf8.GetBytes(OwnerPreviewPassword); }
            finally { ClearOwnerPreview(); }
            _ownerPreviewStop = stop;
            if (password.Length == 0)
            {
                Publish(() => OwnerPreviewStatus = "ボリュームパスワードを入力してください。");
                return;
            }
            var volume = await scope.Client.ReadOwnOwnerVolumeAsync(owner, volumeId, stop.Token)
                ?? throw new InvalidDataException();
            if (volume.Scope.KeyEpoch != selected.Scope.File.KeyEpoch) throw new InvalidDataException();
            group = await Task.Run(() =>
            {
                using var key = V8OwnerPasswordBootstrap.Open(volume.Scope, volume.PasswordWrap, password);
                return key.Borrow().ToArray();
            }, stop.Token);
            CryptographicOperations.ZeroMemory(password);
            // Obtain a fresh authenticated name at least as recent as the list
            // the user actually selected. Never follow a changed generation.
            var names = await scope.Client.ListVerifiedOwnerNamespaceAsync(owner, card,
                volumeId, volume.Scope.KeyEpoch, group, scope.Cancellation, selected.CatalogRevision, stop.Token);
            var entry = names?.Entries.SingleOrDefault(e => e.FileScope == selected.Scope
                && string.Equals(e.RelativePath, selected.Path, StringComparison.Ordinal));
            if (entry?.VerifiedMetadata is not { } metadata)
            {
                Publish(() => OwnerPreviewStatus = "ファイルが変更されたか、確認できません。一覧を再取得してください。");
                return;
            }
            if (!IsCurrent()) return;
            using var reader = await scope.Client.OpenVerifiedOwnerPinnedFileAsync(owner, selected.Scope, metadata,
                group, scope.Cancellation, stop.Token);
            CryptographicOperations.ZeroMemory(group);
            if (reader.Length > V8ReceiverSlotsViewModel.ReceivedPreviewLimit)
            {
                Publish(() => OwnerPreviewStatus = "テキストプレビューの上限は 64 KiB です。");
                return;
            }
            byte[] bytes = new byte[checked((int)reader.Length)];
            try
            {
                for (int offset = 0; offset < bytes.Length;)
                {
                    int count = await reader.ReadAsync(offset, bytes.AsMemory(offset), stop.Token);
                    if (count <= 0) throw new InvalidDataException();
                    offset += count;
                }
                string text = V8ReceiverSlotsViewModel.DecodeReceivedPreview(bytes);
                Publish(() =>
                {
                    OwnerPreview = text;
                    HasOwnerPreview = true;
                    OwnerPreviewStatus = "署名・世代を照合済み: " + selected.Path;
                });
            }
            finally { CryptographicOperations.ZeroMemory(bytes); }
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) when (ex is HttpRequestException or IOException or InvalidDataException
            or ArgumentException or InvalidOperationException or CryptographicException)
        {
            Publish(() => OwnerPreviewStatus = "開けませんでした。署名・世代・パスワード・テキスト形式を確認してください。");
        }
        finally
        {
            if (ReferenceEquals(_ownerPreviewStop, stop)) _ownerPreviewStop = null;
            CryptographicOperations.ZeroMemory(password);
            CryptographicOperations.ZeroMemory(group);
        }

        bool IsCurrent() => !stop.IsCancellationRequested && scope.IsCurrent
            && ReferenceEquals(_ownerPreviewStop, stop) && ReferenceEquals(_owner, owner)
            && SelectedId == volumeId && ReferenceEquals(SelectedExistingFile, selected);

        void Publish(Action update) => op.Commit(() =>
        {
            if (IsCurrent()) update();
        });
    });
}
