using CistaNAS.Shared.Media;
using System.Security.Cryptography;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto.V8;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace CistaNAS.Mobile.Core.ViewModels;

public sealed partial class V8OwnerVolumesViewModel
{

    private CancellationTokenSource? _ownerPreviewStop;
    private BufferedPreviewBudget.Lease? _ownerPreviewReservation;
    public BufferedPreviewBudget PreviewBudget => _app.PreviewBudget;
    [ObservableProperty] private string _ownerPreviewPassword = "";
    [ObservableProperty] private bool _hasOwnerPreview;
    [ObservableProperty] private bool _hasOwnerImage;
    [ObservableProperty] private bool _hasNamedOwnerImage;
    [ObservableProperty] private string _ownerPreview = "";
    [ObservableProperty] private string _ownerPreviewStatus = "";

    partial void OnSelectedExistingFileChanged(ExistingFileChoice? value)
    {
        HasNamedOwnerImage = value is not null && IsImageName(value.Path);
        ClearOwnerPreview();
    }

    private static bool IsImageName(string name) => Path.GetExtension(name).ToLowerInvariant() is ".png" or ".jpg" or ".jpeg";

    [RelayCommand]
    private void ClearOwnerPreview()
    {
        _ownerPreviewStop?.Cancel();
        _ownerPreviewStop = null;
        OwnerPreviewPassword = OwnerPreview = OwnerPreviewStatus = "";
        HasOwnerPreview = HasOwnerImage = false;
        Interlocked.Exchange(ref _ownerPreviewReservation, null)?.Dispose();
    }

    [RelayCommand]
    private Task OpenOwnerPreviewAsync(CancellationToken ct) => OpenOwnerPreviewCoreAsync(null, null, ct);

    public Task OpenOwnerImagePreviewAsync(Func<byte[], IDisposable> decode, Action<IDisposable> show,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(decode);
        ArgumentNullException.ThrowIfNull(show);
        return OpenOwnerPreviewCoreAsync(decode, show, ct);
    }

    private Task OpenOwnerPreviewCoreAsync(Func<byte[], IDisposable>? decode, Action<IDisposable>? show,
        CancellationToken ct) => Operate(ct, async (scope, op, token) =>
    {
        if (_owner is not { } owner || _identity?.Enrollment?.Card is not { } card
            || SelectedId is not { } volumeId || SelectedExistingFile is not { } selected
            || selected.Scope.File.VolumeId != volumeId || !ExistingFiles.Contains(selected)
            || _fileDraft is not null || decode is not null && !IsImageName(selected.Path)) return;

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
            BufferedPreviewBudget.Lease? fileReservation = PreviewBudget.ReserveFile(reader.Length, decode is not null, v8: true);
            byte[] bytes = [];
            try
            {
                bytes = new byte[checked((int)reader.Length)];
                for (int offset = 0; offset < bytes.Length;)
                {
                    int count = await reader.ReadAsync(offset, bytes.AsMemory(offset), stop.Token);
                    if (count <= 0) throw new InvalidDataException();
                    offset += count;
                }
                if (decode is not null)
                {
                    IDisposable? image = await Task.Run(() => decode(bytes), stop.Token);
                    try
                    {
                        Publish(() =>
                        {
                            show!(image!);
                            image = null; // The attached view now owns the decoded image.
                            HasOwnerImage = true;
                            OwnerPreviewStatus = "署名・世代を照合済み: " + selected.Path;
                        });
                    }
                    finally { image?.Dispose(); }
                }
                else
                {
                    string text = V8ReceiverSlotsViewModel.DecodeReceivedPreview(bytes, bytes.Length);
                    Publish(() =>
                    {
                        _ownerPreviewReservation = fileReservation;
                        fileReservation = null;
                        OwnerPreview = text;
                        HasOwnerPreview = true;
                        OwnerPreviewStatus = "署名・世代を照合済み: " + selected.Path;
                    });
                }
            }
            finally { CryptographicOperations.ZeroMemory(bytes); fileReservation?.Dispose(); }
        }
        catch (OperationCanceledException) { }
        catch (BufferedPreviewLimitException ex) { Publish(() => OwnerPreviewStatus = ex.Message); }
        catch (Exception ex) when (ex is HttpRequestException or IOException or InvalidDataException
            or ArgumentException or InvalidOperationException or CryptographicException or NotSupportedException)
        {
            Publish(() => OwnerPreviewStatus = decode is null
                ? "開けませんでした。署名・世代・パスワード・テキスト形式を確認してください。"
                : "開けませんでした。署名・世代・パスワード・PNG/JPEG形式を確認してください。");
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
