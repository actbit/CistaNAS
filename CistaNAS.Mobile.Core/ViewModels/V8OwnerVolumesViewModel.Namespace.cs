using System.Collections.ObjectModel;
using System.Security.Cryptography;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto.V8;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace CistaNAS.Mobile.Core.ViewModels;

public sealed partial class V8OwnerVolumesViewModel
{
    public sealed record NamespaceChoice(string Path, Guid NodeId, long NodeRevision, V8PinnedReadScope? FileScope, long CatalogRevision)
    {
        public override string ToString() => FileScope is null ? $"[フォルダー] {Path}" : $"[ファイル] {Path}（世代 {FileScope.ContentGeneration}）";
    }
    public ObservableCollection<NamespaceChoice> NamespaceEntries { get; } = [];
    [ObservableProperty, NotifyPropertyChangedFor(nameof(CanPrepareFileInFolder))] private NamespaceChoice? _selectedNamespaceEntry;
    [ObservableProperty, NotifyPropertyChangedFor(nameof(CanPrepareFileInFolder))] private bool _isNormalWriter;
    [ObservableProperty] private string _namespaceDestination = "";
    [ObservableProperty] private string _namespacePrepared = "";
    [ObservableProperty, NotifyPropertyChangedFor(nameof(CanPrepareFile)), NotifyPropertyChangedFor(nameof(CanPrepareFileInFolder)), NotifyPropertyChangedFor(nameof(CanCancelNamespace))]
    private bool _hasNamespaceDraft;
    [ObservableProperty, NotifyPropertyChangedFor(nameof(CanCancelNamespace))] private bool _namespaceSent;
    public bool CanCancelNamespace => HasNamespaceDraft && !NamespaceSent;
    private CistaNasV8SigningIdentityClient.NormalNamespaceDraft? _namespaceDraft;

    [RelayCommand] private Task PrepareDirectoryAsync(CancellationToken ct)
        => PrepareNamespaceActionAsync(CistaNasV8SigningIdentityClient.NormalNamespaceAction.CreateDirectory, ct);
    [RelayCommand] private Task PrepareMoveAsync(CancellationToken ct)
        => PrepareNamespaceActionAsync(CistaNasV8SigningIdentityClient.NormalNamespaceAction.Move, ct);
    [RelayCommand] private Task PrepareRemoveAsync(CancellationToken ct)
        => PrepareNamespaceActionAsync(CistaNasV8SigningIdentityClient.NormalNamespaceAction.Remove, ct);

    private Task PrepareNamespaceActionAsync(CistaNasV8SigningIdentityClient.NormalNamespaceAction action, CancellationToken ct)
        => Operate(ct, async (scope, op, stop) =>
        {
            if (!IsNormalWriter || !CanPrepareFile || _owner is not { } owner || SelectedId is not { } volumeId
                || _identity?.Enrollment?.Card is not { } card) return;
            var chosen = action == CistaNasV8SigningIdentityClient.NormalNamespaceAction.CreateDirectory ? null : SelectedNamespaceEntry;
            if (chosen is null && action != CistaNasV8SigningIdentityClient.NormalNamespaceAction.CreateDirectory)
            { op.Commit(() => FileStatus = "署名を照合したファイルまたはフォルダーを選択してください。"); return; }
            string? destination = action == CistaNasV8SigningIdentityClient.NormalNamespaceAction.Remove ? null : NamespaceDestination;
            byte[] password = Utf8.GetBytes(FilePassword), phrase = Utf8.GetBytes(FileSigningPassword);
            try
            {
                op.Commit(() => { FilePassword = FileSigningPassword = ""; FileStatus = "操作の確認情報を準備しています。"; });
                if (password.Length == 0 || phrase.Length == 0)
                { op.Commit(() => FileStatus = "ボリュームと署名用のパスワードを入力してください。"); return; }
                var volume = await scope.Client.ReadOwnOwnerVolumeAsync(owner, volumeId, stop) ?? throw new InvalidOperationException();
                var source = chosen is null ? null : new CistaNasV8SigningIdentityClient.NormalNamespaceSelection(chosen.Path,
                    chosen.NodeId, chosen.NodeRevision, chosen.FileScope, chosen.CatalogRevision);
                var draft = await scope.Client.PrepareNormalNamespaceActionAsync(owner, volume, card, action, source,
                    destination, password, phrase, scope.Cancellation, stop);
                op.Commit(() =>
                {
                    scope.EnsureCurrent();
                    if (SelectedId != volumeId || stop.IsCancellationRequested || !CanPrepareFile) return;
                    _namespaceDraft = draft;
                    NamespaceSent = false;
                    HasNamespaceDraft = true;
                    NamespacePrepared = draft.Description;
                    ClearOwnerPreview();
                    FileStatus = "操作対象を確認してください。まだ変更していません。";
                });
            }
            catch (Exception ex) when (ex is ArgumentException or IOException or InvalidDataException or InvalidOperationException or CryptographicException or HttpRequestException or OverflowException)
            {
                if (!stop.IsCancellationRequested)
                    op.Commit(() => FileStatus = "操作を準備できませんでした。署名付き一覧、パス、パスワード、空フォルダーの条件を確認してください。" );
            }
            finally { CryptographicOperations.ZeroMemory(password); CryptographicOperations.ZeroMemory(phrase); }
        });

    [RelayCommand]
    private Task ConfirmNamespaceAsync(CancellationToken ct) => Operate(ct, async (scope, op, stop) =>
    {
        if (_namespaceDraft is not { } draft || !HasNamespaceDraft || _owner is null || !IsNormalWriter) return;
        if (SelectedId != draft.VolumeId)
        { op.Commit(() => FileStatus = "準備した操作の対象ボリュームを選んでください。"); return; }
        op.Commit(() => { NamespaceSent = true; FileStatus = "署名付き操作の結果を確認中です。"; });
        try
        {
            bool confirmed = await draft.ConfirmAsync(stop);
            op.Commit(() =>
            {
                scope.EnsureCurrent();
                if (!ReferenceEquals(_namespaceDraft, draft)) return;
                ResetNamespaceDraft(); ClearExistingFiles();
                FileStatus = confirmed ? "操作を確認しました。署名付き一覧を再取得してください。"
                    : "対象の変更または競合により操作できませんでした。署名付き一覧を再取得してください。";
            });
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or HttpRequestException or OperationCanceledException or InvalidOperationException or ArgumentException)
        { if (!stop.IsCancellationRequested) op.Commit(() => FileStatus = "結果を確認できません。同じ署名付き操作だけを再確認できます。" ); }
    });

    [RelayCommand]
    private void CancelNamespace()
    {
        if (!CanCancelNamespace || IsBusy) return;
        ResetNamespaceDraft(); FileStatus = "未送信の操作を取り消しました。";
    }

    private void ResetNamespaceDraft()
    {
        _namespaceDraft = null;
        HasNamespaceDraft = NamespaceSent = false;
        NamespacePrepared = NamespaceDestination = "";
    }
}
