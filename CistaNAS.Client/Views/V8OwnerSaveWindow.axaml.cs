using System.Net;
using System.Security.Cryptography;
using System.Text;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using Avalonia.Threading;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Client.Views;

/// <summary>Explicit new-file save for a verified owner context. No launcher while V8 saves are dormant.</summary>
public partial class V8OwnerSaveWindow : Window
{
    internal sealed record Source(Stream Stream, long Length, string DisplayName, IDisposable? Handle = null) : IDisposable
    {
        public void Dispose()
        {
            try { Stream.Dispose(); }
            finally { Handle?.Dispose(); }
        }
    }

    private static readonly UTF8Encoding Utf8 = new(false, true);
    private readonly CancellationTokenSource _closed = new();
    private readonly CancellationTokenSource? _sessionStop;
    private readonly CancellationToken _stop;
    private readonly CancellationTokenRegistration _logout;
    private readonly CistaNasV8SigningIdentityClient? _client;
    private readonly V8OwnerVolumesSession? _login;
    private readonly V8OwnOwnerVolume? _volume;
    private readonly Func<CancellationToken, Task<Source?>> _pick;
    private readonly int _chunkSize;
    private CistaNasV8SigningIdentityClient.OwnerFileSaveDraft? _draft;
    private bool _admitted;
    private TargetFile? _replacement;
    private sealed record TargetFile(string Path, V8PinnedReadScope Scope, long CatalogRevision = 0)
    {
        public override string ToString() => $"{Path}（世代 {Scope.ContentGeneration}）";
    }
    private bool _commitAttempted;
    private int _nextChunk;
    private bool _busy;

    public V8OwnerSaveWindow()
    {
        InitializeComponent();
        _stop = _closed.Token;
        _pick = SelectSourceAsync;
        _chunkSize = CistaNasV8SigningIdentityClient.OwnerFilePlainChunkLimit;
    }

    internal V8OwnerSaveWindow(CistaNasV8SigningIdentityClient client, V8OwnerVolumesSession login,
        V8OwnOwnerVolume volume, CancellationToken loginLifetime, Func<CancellationToken, Task<Source?>>? select = null,
        int chunkSize = CistaNasV8SigningIdentityClient.OwnerFilePlainChunkLimit) : this()
    {
        loginLifetime.ThrowIfCancellationRequested();
        if (!loginLifetime.CanBeCanceled || login.DeploymentId != volume.Scope.DeploymentId || login.OwnerId != volume.Scope.OwnerId)
            throw new ArgumentException("A live pinned owner volume is required.");
        if (chunkSize is < V8PinnedFileReader.MinChunkBytes or > CistaNasV8SigningIdentityClient.OwnerFilePlainChunkLimit)
            throw new ArgumentOutOfRangeException(nameof(chunkSize));
        _client = client;
        _login = login;
        _volume = volume;
        _pick = select ?? SelectSourceAsync;
        _chunkSize = chunkSize;
        _sessionStop = CancellationTokenSource.CreateLinkedTokenSource(_closed.Token, loginLifetime);
        _stop = _sessionStop.Token;
        _logout = loginLifetime.Register(() => Dispatcher.UIThread.Post(() =>
        {
            if (!_stop.IsCancellationRequested || IsVisible) Close();
        }));
        Target.Text = $"保存先ボリューム ID: {volume.Scope.VolumeId:D}";
        _normal = client.IsVerifiedNormalWriterSession || client.IsVerifiedNormalLocalWriterSession;
        if (_normal)
        {
            ModeDescription.Text = "ルートまたは署名を照合したフォルダーへの追加・置換、名前操作ができます。ファイルは確認後に順次読み込み、暗号化して保存します。";
            NormalActions.IsVisible = true;
            Pick.Content = "ルートにファイルを追加（未送信）";
            SetNormalControls();
        }
    }

    protected override void OnClosed(EventArgs e)
    {
        _closed.Cancel();
        ResetDraft();
        ClearExisting();
        VolumePassword.Text = "";
        Status.Text = "";
        _logout.Dispose();
        _sessionStop?.Dispose();
        _closed.Dispose();
        base.OnClosed(e);
    }

    private async Task<Source?> SelectSourceAsync(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        if (!StorageProvider.CanOpen) throw new NotSupportedException();
        var files = await StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = "追加するファイルを選択", AllowMultiple = false,
        });
        if (files.Count != 1 || ct.IsCancellationRequested)
        {
            foreach (var item in files) item.Dispose();
            ct.ThrowIfCancellationRequested();
            return null;
        }
        var file = files[0];
        Stream? stream = null;
        try
        {
            stream = await file.OpenReadAsync();
            ct.ThrowIfCancellationRequested();
            if (stream.CanSeek) return new Source(stream, stream.Length, file.Name, file);
            if (!_normal) throw new NotSupportedException();
            var properties = await file.GetBasicPropertiesAsync();
            ct.ThrowIfCancellationRequested();
            if (properties.Size is not { } size || size > long.MaxValue) throw new NotSupportedException("Known provider length required.");
            return new Source(stream, checked((long)size), file.Name, file);
        }
        catch
        {
            stream?.Dispose();
            file.Dispose();
            throw;
        }
    }


    private void ClearExisting()
    {
        ExistingFiles.ItemsSource = null;
        ExistingFiles.IsVisible = PickReplacement.IsVisible = false;
        NormalNamespaceList.ItemsSource = null;
        SetNormalControls();
    }

    private async Task<V8VerifiedNamespace?> ReadNamesAsync(byte[] password)
    {
        if (_client is not { } client || _login is not { } login || _volume is not { } volume) return null;
        var own = await client.GetOwnAsync(_stop);
        if (own?.Enrollment?.Card is not { } card) return null;
        byte[] key = await Task.Run(() =>
        {
            using var group = V8OwnerPasswordBootstrap.Open(volume.Scope, volume.PasswordWrap, password);
            return group.Borrow().ToArray();
        }, _stop);
        try
        {
            return await client.ListVerifiedOwnerNamespaceAsync(login, card, volume.Scope.VolumeId,
                volume.Scope.KeyEpoch, key, _stop, ct: _stop);
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    private async void ListExistingClick(object? sender, RoutedEventArgs e) => await RunAsync(async () =>
    {
        if (_client is not { } client || _login is not { } login || HasPending) return;
        ClearExisting();
        byte[] password = [];
        try
        {
            try { password = Utf8.GetBytes(VolumePassword.Text ?? ""); }
            finally { VolumePassword.Text = SigningPassword.Text = ""; }
            if (password.Length == 0) { Status.Text = "ボリュームパスワードを入力してください。"; return; }
            if (_normal) await client.ConfirmNormalResolvedWriterModeAsync(login, _stop);
            else if (!await client.IsSignedOwnerFileSaveAvailableAsync(login, _stop))
            { Status.Text = "この接続先では署名付き置換を利用できません。"; return; }
            var names = await ReadNamesAsync(password);
            if (_stop.IsCancellationRequested) return;
            if (_normal)
            {
                if (names is null) { Status.Text = "署名付き一覧を照合できませんでした。"; return; }
                NormalNamespaceList.ItemsSource = names.Entries.Where(e => e.AuthenticatedName is not null)
                    .Select(e => new NormalChoice(new(e.RelativePath, e.AuthenticatedName!.Mutation.NodeId,
                        e.AuthenticatedName.Mutation.NodeRevision, e.FileScope, names.CatalogRevision))).ToArray();
                SetNormalControls();
                Status.Text = "署名付き一覧を照合しました。操作対象を選択してください。";
                return;
            }
            var files = names?.Entries
                .Where(entry => entry.FileScope is not null && entry.VerifiedMetadata is not null)
                .Select(entry => new TargetFile(entry.RelativePath, entry.FileScope!)).ToArray();
            if (files is not { Length: > 0 }) { Status.Text = "照合できるファイルはありません。"; return; }
            ExistingFiles.ItemsSource = files;
            ExistingFiles.IsVisible = PickReplacement.IsVisible = true;
            Status.Text = "置換するファイルを選び、ボリュームと署名用のパスワードを入力してください。";
        }
        catch (Exception ex) when (ex is HttpRequestException or ArgumentException or IOException
            or CryptographicException or InvalidDataException or NotSupportedException
            or OperationCanceledException or InvalidOperationException)
        { if (!_stop.IsCancellationRequested) Status.Text = "一覧を照合できませんでした。"; }
        finally { CryptographicOperations.ZeroMemory(password); }
    });

    private async void PickReplacementClick(object? sender, RoutedEventArgs e)
    {
        if (ExistingFiles.SelectedItem is not TargetFile target)
        { Status.Text = "置換先のファイルを選んでください。"; return; }
        await PrepareAsync(target);
    }

    private async void PickClick(object? sender, RoutedEventArgs e) => await PrepareAsync(null);

    private Task PrepareAsync(TargetFile? target, CistaNasV8SigningIdentityClient.NormalNamespaceSelection? folder = null) => RunAsync(async () =>
    {
        if (_client is not { } client || _login is not { } login || _volume is not { } volume || HasPending) return;
        Status.Text = "";
        byte[] secret = [], signing = [];
        try
        {
            try
            {
                secret = Utf8.GetBytes(VolumePassword.Text ?? "");
                signing = Utf8.GetBytes(SigningPassword.Text ?? "");
            }
            finally { VolumePassword.Text = SigningPassword.Text = ""; }
            if (secret.Length == 0 || signing.Length == 0)
            {
                Status.Text = "ボリュームと署名用のパスワードを入力してください。";
                return;
            }

            if (_normal)
            {
                await PrepareNormalFileAsync(client, login, volume, target, folder, secret, signing);
                return;
            }
            if (!(target is null ? await client.IsNamedOwnerRootSaveAvailableAsync(login, _stop)
                : await client.IsSignedOwnerFileSaveAvailableAsync(login, _stop)))
            {
                if (!_stop.IsCancellationRequested) Status.Text = "この接続先では署名付きV8保存を利用できません。";
                return;
            }
            if (target is not null)
            {
                var names = await ReadNamesAsync(secret);
                if (_stop.IsCancellationRequested) return;
                if (names?.Entries.Any(e => e.FileScope == target.Scope && e.VerifiedMetadata is not null
                    && string.Equals(e.RelativePath, target.Path, StringComparison.Ordinal)) != true)
                {
                    ClearExisting();
                    Status.Text = "選択したファイルが変更されました。一覧を再取得してください。";
                    return;
                }
            }
            using var source = await _pick(_stop);
            if (_stop.IsCancellationRequested) return;
            if (source is null)
            {
                Status.Text = "ファイル選択を取り消しました。";
                return;
            }

            var draft = await Task.Run(async () =>
            {
                if (target is null)
                    return await client.PrepareNamedOwnerRootFileAsync(login, volume,
                        source.DisplayName, source.Stream, source.Length, secret, signing, _stop, chunkSize: _chunkSize);
                var frozen = await client.PrepareOwnerFileFromStreamAsync(login, volume, target.Scope.File,
                    Guid.NewGuid(), target.Scope.ContentGeneration, source.Stream, source.Length, secret,
                    _stop, _stop, chunkSize: _chunkSize);
                return client.SignPreparedOwnerFileSave(login, frozen, signing, _stop);
            }, _stop);
            if (_stop.IsCancellationRequested) return;
            _draft = draft;
            _replacement = target;
            Prepared.Text = $"未送信: {source.DisplayName} ({source.Length:N0} バイト)\nファイル ID: {draft.File.FileId:D}";
            if (target is not null)
                Prepared.Text = $"未送信: {target.Path}（世代 {target.Scope.ContentGeneration}）の内容を置換\n入力: {source.DisplayName} ({source.Length:N0} バイト)\n保存先の名前は変わりません。";
            Status.Text = "内容を確認して、保存を選んでください。";
            Send.IsEnabled = true;
            Pick.IsEnabled = ListExisting.IsEnabled = PickReplacement.IsEnabled =
                ExistingFiles.IsEnabled = VolumePassword.IsEnabled = SigningPassword.IsEnabled = false;
        }
        catch (HttpRequestException)
        {
            if (!_stop.IsCancellationRequested)
                Status.Text = "署名付き保存を確認できません。接続を確認して再試行してください。";
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or InvalidDataException or CryptographicException
            or NotSupportedException or OperationCanceledException or InvalidOperationException)
        {
            if (!_stop.IsCancellationRequested)
                Status.Text = ex is V8InitialCapacityException capacity
                    ? capacity.UserMessage
                    : "準備に失敗しました。パスワード、ファイル名とサイズを確認してください。";
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
            CryptographicOperations.ZeroMemory(signing);
        }
    });

    private async void SendClick(object? sender, RoutedEventArgs e) => await RunAsync(async () =>
    {
        if (_normalDraft is not null) { await SendNormalFileAsync(); return; }
        if (_client is not { } client || _login is not { } login || _draft is not { } draft) return;
        var replacement = _replacement;
        if (!draft.IsAtomicSigned || (replacement is null ? !draft.IsNamed :
            draft.IsNamed || draft.File != replacement.Scope.File || draft.ExpectedGeneration != replacement.Scope.ContentGeneration)) return;

        Send.IsEnabled = Retry.IsEnabled = false;
        Pick.IsEnabled = false;
        Status.Text = "ファイルを保存中です。";
        try
        {
            if (!_admitted)
            {
                await client.BeginOwnerFileSaveAsync(login, draft, _stop);
                _admitted = true;
            }
            while (_nextChunk < draft.ChunkCount)
            {
                await client.StageOwnerFileChunkAsync(login, draft, _nextChunk, _stop);
                _nextChunk++;
            }
            _commitAttempted = true;
            var receipt = await client.CommitOwnerFileSaveAsync(login, draft, _stop);
            if (_stop.IsCancellationRequested) return;
            ResetDraft();
            if (replacement is not null)
            {
                ClearExisting();
                Status.Text = $"名前を変えずに置換しました。{replacement.Path}、世代: {receipt.Generation}";
                return;
            }
            Status.Text = $"ファイル名、内容、共有用署名の保存を確認しました。ファイル ID: {draft.File.FileId:D}、世代: {receipt.Generation}";
        }
        catch (Exception ex) when (ex is IOException or HttpRequestException or OperationCanceledException
            or InvalidDataException)
        {
            if (_stop.IsCancellationRequested) return;
            var code = (ex as HttpRequestException)?.StatusCode;
            if (replacement is not null && code == HttpStatusCode.Conflict)
            {
                ResetDraft();
                ClearExisting();
                Status.Text = "置換先が変更されたため保存しませんでした。一覧を再取得してください。";
            }
            else if (_commitAttempted || code is null || (int)code.Value >= 500
                || code is HttpStatusCode.RequestTimeout or HttpStatusCode.TooManyRequests)
            {
                Status.Text = "保存結果を確認できません。同じファイルの保存だけを再試行できます。";
                Retry.IsEnabled = true;
            }
            else
            {
                ResetDraft();
                Status.Text = "保存が拒否されました。容量、接続先、権限を確認してください。";
            }
        }
        catch (Exception ex) when (ex is InvalidOperationException or ArgumentException)
        {
            // Logout can dispose the transport while an awaited send is in flight.
            // A locally invalid scope or disposed transport cannot authorize another save.
            if (_stop.IsCancellationRequested) return;
            ResetDraft();
            Status.Text = "保存を続けられません。接続とログインを確認してください。";
        }
    });

    private void ResetDraft()
    {
        SigningPassword.Text = "";
        ResetNormalDraft();
        _draft = null;
        _replacement = null;
        _admitted = false;
        _commitAttempted = false;
        _nextChunk = 0;
        Prepared.Text = "";
        Send.IsEnabled = Retry.IsEnabled = false;
        Pick.IsEnabled = ListExisting.IsEnabled = PickReplacement.IsEnabled =
            ExistingFiles.IsEnabled = VolumePassword.IsEnabled = SigningPassword.IsEnabled = true;
        SetNormalControls();
    }

    private async Task RunAsync(Func<Task> action)
    {
        if (_busy || _stop.IsCancellationRequested || _client is null) return;
        _busy = true;
        SavePanel.IsEnabled = false;
        try { await action(); }
        finally
        {
            _busy = false;
            if (!_stop.IsCancellationRequested) SavePanel.IsEnabled = true;
        }
    }
}
