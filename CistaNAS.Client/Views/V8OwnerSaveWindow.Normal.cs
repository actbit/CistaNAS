using System.Net;
using System.Security.Cryptography;
using Avalonia.Controls;
using Avalonia.Interactivity;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto.V8;
using ActionKind = CistaNAS.Client.Api.CistaNasV8SigningIdentityClient.NormalNamespaceAction;

namespace CistaNAS.Client.Views;

public partial class V8OwnerSaveWindow
{
    private bool _normal;
    private CistaNasV8SigningIdentityClient.NormalOwnerStreamDraft? _normalDraft;
    private Source? _normalSource;
    private CistaNasV8SigningIdentityClient.NormalNamespaceDraft? _namespaceDraft;
    private bool _namespaceSent;
    private bool HasPending => _draft is not null || _normalDraft is not null || _namespaceDraft is not null;
    private sealed record NormalChoice(CistaNasV8SigningIdentityClient.NormalNamespaceSelection Selection)
    {
        public override string ToString() => Selection.FileScope is null ? $"[フォルダー] {Selection.Path}"
            : $"[ファイル] {Selection.Path}（世代 {Selection.FileScope.ContentGeneration}）";
    }

    private void NormalSelectionChanged(object? sender, SelectionChangedEventArgs e) => SetNormalControls();

    private void SetNormalControls()
    {
        if (!_normal) return;
        bool enabled = !HasPending;
        NormalActions.IsEnabled = enabled;
        Pick.IsEnabled = ListExisting.IsEnabled = VolumePassword.IsEnabled = SigningPassword.IsEnabled = enabled;
        var selection = (NormalNamespaceList.SelectedItem as NormalChoice)?.Selection;
        PickInFolder.IsEnabled = enabled && selection is { FileScope: null };
        PickNormalReplacement.IsEnabled = enabled && selection?.FileScope is not null;
        PrepareDirectory.IsEnabled = enabled;
        PrepareMove.IsEnabled = PrepareRemove.IsEnabled = enabled && selection is not null;
        CancelNormal.IsVisible = CancelNormal.IsEnabled = _normalSource is not null || _namespaceDraft is not null && !_namespaceSent;
        ConfirmNamespace.IsVisible = ConfirmNamespace.IsEnabled = _namespaceDraft is not null;
    }

    private async void PickInFolderClick(object? sender, RoutedEventArgs e)
    {
        if (_normal && NormalNamespaceList.SelectedItem is NormalChoice { Selection.FileScope: null } choice)
            await PrepareAsync(null, choice.Selection);
    }

    private async void PickNormalReplacementClick(object? sender, RoutedEventArgs e)
    {
        if (_normal && NormalNamespaceList.SelectedItem is NormalChoice { Selection.FileScope: { } scope } choice)
            await PrepareAsync(new TargetFile(choice.Selection.Path, scope, choice.Selection.CatalogRevision));
    }

    private async Task PrepareNormalFileAsync(CistaNasV8SigningIdentityClient client, V8OwnerVolumesSession login,
        V8OwnOwnerVolume volume, TargetFile? target, CistaNasV8SigningIdentityClient.NormalNamespaceSelection? folder,
        byte[] secret, byte[] signing)
    {
        Source? source = await _pick(_stop);
        if (source is null) { Status.Text = "ファイル選択を取り消しました。"; return; }
        CistaNasV8SigningIdentityClient.NormalOwnerStreamDraft? draft = null;
        try
        {
            _stop.ThrowIfCancellationRequested();
            var chosen = source;
            var state = await client.GetOwnAsync(_stop);
            if (state?.Enrollment?.Card is not { } card) throw new InvalidDataException("Missing verified owner identity.");
            draft = await Task.Run(() => client.PrepareNormalOwnerStreamAsync(login, volume, card, chosen.DisplayName,
                chosen.Length, target?.Path, target?.Scope, target?.CatalogRevision ?? folder?.CatalogRevision ?? 0,
                secret, signing, _stop, _stop, folder), _stop);
            _stop.ThrowIfCancellationRequested();
            _normalDraft = draft;
            _normalSource = chosen;
            _replacement = target;
            Prepared.Text = target is null
                ? $"未送信: {chosen.DisplayName}（{chosen.Length:N0} バイト）\n保存先: {draft.DestinationPath}、ファイル ID: {draft.Target.File.FileId:D}"
                : $"未送信: {target.Path}（世代 {target.Scope.ContentGeneration}）の内容を置換\n入力: {chosen.DisplayName}（{chosen.Length:N0} バイト）";
            Status.Text = "保存先を確認してください。確認後に選択ファイルを順次読み込み、暗号化して保存します。";
            Send.IsEnabled = true;
            Retry.IsEnabled = false;
            SetNormalControls();
            source = null;
            draft = null;
        }
        finally { draft?.Dispose(); source?.Dispose(); }
    }

    private async Task SendNormalFileAsync()
    {
        if (_normalDraft is not { } draft) return;
        var replacement = _replacement;
        using var source = _normalSource;
        _normalSource = null;
        Send.IsEnabled = Retry.IsEnabled = false;
        SetNormalControls();
        Status.Text = draft.CanConfirmFinal ? "同じ確定要求の結果を確認中です。" : "ファイルを暗号化しながら保存中です。";
        try
        {
            var actual = await Task.Run(() => draft.SaveAsync(source?.Stream, _stop), _stop);
            if (actual != draft.Target) throw new InvalidDataException("Wrong confirmed owner file generation.");
            if (_stop.IsCancellationRequested) return;
            ResetDraft(); ClearExisting();
            Status.Text = replacement is null
                ? $"ファイル名、内容、共有用署名の保存を確認しました。ファイル ID: {actual.File.FileId:D}、世代: {actual.ContentGeneration}"
                : $"名前を変えずに置換しました。{replacement.Path}、世代: {actual.ContentGeneration}";
        }
        catch (Exception ex) when (ex is IOException or HttpRequestException or OperationCanceledException
            or CryptographicException or InvalidDataException or InvalidOperationException or ArgumentException or NotSupportedException)
        {
            if (_stop.IsCancellationRequested) return;
            if (ex is HttpRequestException { StatusCode: HttpStatusCode.Conflict })
            {
                ResetDraft(); ClearExisting();
                Status.Text = "保存先または世代が変更されたため保存できませんでした。一覧を再取得してください。";
            }
            else if (ex is V8InitialCapacityException capacity)
            {
                ResetDraft(); ClearExisting();
                Status.Text = capacity.UserMessage;
            }
            else if (ex is V8SparseForwardChangeBudgetException)
            {
                ResetDraft(); ClearExisting();
                Status.Text = "変更量が一時RAM上限（4MiB）またはサーバーの差分上限を超えました。保存予約を開始しておらず、元のファイルは変更されていません。マウント先での範囲編集、または別名保存を選べます。";
            }
            else if (draft.CanConfirmFinal)
            {
                Status.Text = "保存結果を確認できません。同じ確定要求だけを再確認できます。ファイルは再送しません。";
                Retry.IsEnabled = true;
            }
            else
            {
                ResetDraft(); ClearExisting();
                Status.Text = "確定前に中断しました。確保済みの予約枠は保持されます。一覧を再取得し、接続・容量を確認してください。";
            }
        }
    }

    private async void PrepareDirectoryClick(object? sender, RoutedEventArgs e) => await PrepareNamespaceAsync(ActionKind.CreateDirectory);
    private async void PrepareMoveClick(object? sender, RoutedEventArgs e) => await PrepareNamespaceAsync(ActionKind.Move);
    private async void PrepareRemoveClick(object? sender, RoutedEventArgs e) => await PrepareNamespaceAsync(ActionKind.Remove);

    private Task PrepareNamespaceAsync(ActionKind action) => RunAsync(async () =>
    {
        if (!_normal || HasPending || _client is not { } client || _login is not { } login || _volume is not { } volume) return;
        var selected = (NormalNamespaceList.SelectedItem as NormalChoice)?.Selection;
        if (action != ActionKind.CreateDirectory && selected is null)
        { Status.Text = "署名を照合したファイルまたはフォルダーを選択してください。"; return; }
        string? destination = action == ActionKind.Remove ? null : NamespaceDestination.Text ?? "";
        byte[] secret = [], signing = [];
        try
        {
            try { secret = Utf8.GetBytes(VolumePassword.Text ?? ""); signing = Utf8.GetBytes(SigningPassword.Text ?? ""); }
            finally { VolumePassword.Text = SigningPassword.Text = ""; }
            if (secret.Length == 0 || signing.Length == 0)
            { Status.Text = "ボリュームと署名用のパスワードを入力してください。"; return; }
            var state = await client.GetOwnAsync(_stop);
            if (state?.Enrollment?.Card is not { } card) throw new InvalidDataException("Missing verified owner identity.");
            var draft = await Task.Run(() => client.PrepareNormalNamespaceActionAsync(login, volume, card, action,
                action == ActionKind.CreateDirectory ? null : selected, destination, secret, signing, _stop, _stop), _stop);
            _stop.ThrowIfCancellationRequested();
            _namespaceDraft = draft;
            _namespaceSent = false;
            Prepared.Text = draft.Description;
            Status.Text = "操作対象を確認してください。まだ変更していません。";
            SetNormalControls();
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or InvalidDataException or InvalidOperationException
            or CryptographicException or HttpRequestException or OverflowException or OperationCanceledException)
        {
            if (!_stop.IsCancellationRequested)
                Status.Text = "操作を準備できませんでした。署名付き一覧、パス、パスワード、空フォルダーの条件を確認してください。";
        }
        finally { CryptographicOperations.ZeroMemory(secret); CryptographicOperations.ZeroMemory(signing); }
    });

    private async void ConfirmNamespaceClick(object? sender, RoutedEventArgs e) => await RunAsync(async () =>
    {
        if (_namespaceDraft is not { } draft || !_normal) return;
        _namespaceSent = true;
        SetNormalControls();
        Status.Text = "署名付き操作の結果を確認中です。";
        try
        {
            bool confirmed = await draft.ConfirmAsync(_stop);
            if (_stop.IsCancellationRequested) return;
            ResetDraft(); ClearExisting();
            Status.Text = confirmed ? "操作を確認しました。署名付き一覧を再取得してください。"
                : "対象の変更または競合により操作できませんでした。署名付き一覧を再取得してください。";
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or HttpRequestException
            or OperationCanceledException or InvalidOperationException or ArgumentException)
        {
            if (!_stop.IsCancellationRequested) Status.Text = "結果を確認できません。同じ署名付き操作だけを再確認できます。";
        }
    });

    private void CancelNormalClick(object? sender, RoutedEventArgs e)
    {
        if (!_normal || _busy || (_normalSource is null && (_namespaceDraft is null || _namespaceSent))) return;
        ResetDraft();
        Status.Text = "未送信の操作を取り消しました。";
    }

    private void ResetNormalDraft()
    {
        _normalSource?.Dispose(); _normalSource = null;
        _normalDraft?.Dispose(); _normalDraft = null;
        _namespaceDraft = null; _namespaceSent = false;
        NamespaceDestination.Text = "";
    }
}
