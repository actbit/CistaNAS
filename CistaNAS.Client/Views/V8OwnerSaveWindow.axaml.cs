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
    private bool _commitAttempted;
    private CistaNasV8SigningIdentityClient.ConfirmedOwnerFileSave? _awaitingProof;
    private CistaNasV8SigningIdentityClient.SignedOwnerFileMetadata? _pendingProof;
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
    }

    protected override void OnClosed(EventArgs e)
    {
        _closed.Cancel();
        ResetDraft();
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
            if (!stream.CanSeek) throw new NotSupportedException();
            return new Source(stream, stream.Length, file.Name, file);
        }
        catch
        {
            stream?.Dispose();
            file.Dispose();
            throw;
        }
    }

    private async void PickClick(object? sender, RoutedEventArgs e) => await RunAsync(async () =>
    {
        if (_client is not { } client || _login is not { } login || _volume is not { } volume || _awaitingProof is not null) return;
        ResetDraft();
        Status.Text = "";
        byte[] secret = [];
        try
        {
            try { secret = Utf8.GetBytes(VolumePassword.Text ?? ""); }
            finally { VolumePassword.Text = ""; }
            if (secret.Length == 0)
            {
                Status.Text = "ボリュームパスワードを入力してください。";
                return;
            }

            using var source = await _pick(_stop);
            if (_stop.IsCancellationRequested) return;
            if (source is null)
            {
                Status.Text = "ファイル選択を取り消しました。";
                return;
            }
            var scope = new V8FileDekContext(volume.Scope.DeploymentId, volume.Scope.VolumeId,
                Guid.NewGuid(), volume.Scope.KeyEpoch);
            var draft = await Task.Run(() => client.PrepareOwnerFileFromStreamAsync(login, volume,
                scope, Guid.NewGuid(), 0, source.Stream, source.Length, secret, _stop, chunkSize: _chunkSize), _stop);
            if (_stop.IsCancellationRequested) return;
            _draft = draft;
            // The name is a local confirmation only; the current wire stores by ID.
            Prepared.Text = $"未送信: {source.DisplayName} ({source.Length:N0} バイト)\nファイル ID: {scope.FileId:D}";
            Status.Text = "内容を確認して、保存を選んでください。";
            Send.IsEnabled = true;
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or CryptographicException
            or NotSupportedException or OperationCanceledException or InvalidOperationException)
        {
            if (!_stop.IsCancellationRequested)
                Status.Text = "準備に失敗しました。パスワード、ファイルの種類とサイズを確認してください。";
        }
        finally { CryptographicOperations.ZeroMemory(secret); }
    });

    private async void SendClick(object? sender, RoutedEventArgs e) => await RunAsync(async () =>
    {
        if (_client is not { } client || _login is not { } login || _draft is not { } draft) return;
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
            var confirmed = await client.ConfirmOwnerFileSaveAsync(login, draft, _stop);
            if (_stop.IsCancellationRequested) return;
            ResetDraft();
            _awaitingProof = confirmed;
            Pick.IsEnabled = false;
            ProofPanel.IsVisible = SigningPassword.IsVisible = true;
            Status.Text = $"データは保存済みです。共有用の署名は未確認です。ファイル ID: {draft.File.FileId:D}、世代: {confirmed.Receipt.Generation}";
        }
        catch (Exception ex) when (ex is IOException or HttpRequestException or OperationCanceledException
            or InvalidDataException)
        {
            if (_stop.IsCancellationRequested) return;
            var code = (ex as HttpRequestException)?.StatusCode;
            if (_commitAttempted || code is null || (int)code.Value >= 500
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

    private async void PublishProofClick(object? sender, RoutedEventArgs e) => await RunAsync(async () =>
    {
        if (_client is not { } client || _login is not { } login || _awaitingProof is not { } confirmed) return;
        try
        {
            string entered = SigningPassword.Text ?? "";
            SigningPassword.Text = "";
            if (_pendingProof is null)
            {
                if (entered.Length is < 1 or > 1024)
                {
                    Status.Text = "データは保存済みです。署名用パスワードを入力してください。";
                    return;
                }
                byte[] secret = Utf8.GetBytes(entered);
                try
                {
                    var signed = await Task.Run(() => client.SignConfirmedOwnerFileMetadata(login,
                        confirmed, secret, _stop), _stop);
                    if (_stop.IsCancellationRequested) return;
                    _pendingProof = signed;
                    SigningPassword.IsVisible = false;
                }
                finally { CryptographicOperations.ZeroMemory(secret); }
            }
            if (_pendingProof is not { } proof) return;
            await client.PublishConfirmedOwnerFileProofAsync(login, confirmed, proof, _stop);
            if (_stop.IsCancellationRequested) return;
            ClearProof();
            Status.Text = $"データと共有用署名の保存を確認しました。ファイル ID: {confirmed.Draft.File.FileId:D}、世代: {confirmed.Receipt.Generation}";
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or HttpRequestException
            or CryptographicException or InvalidDataException or InvalidOperationException or OperationCanceledException)
        {
            if (!_stop.IsCancellationRequested)
                Status.Text = _pendingProof is null
                    ? "データは保存済みです。署名用パスワードを確認してください。"
                    : "データは保存済みです。共有用署名を確認できません。同じ署名だけを再試行できます。";
        }
    });

    private void StopProofClick(object? sender, RoutedEventArgs e)
    {
        if (_busy || _stop.IsCancellationRequested || _awaitingProof is null) return;
        ClearProof();
        Status.Text = "データは保存済みです。共有用署名は確認せずに終了しました。";
    }

    private void ClearProof()
    {
        _awaitingProof = null;
        _pendingProof = null;
        SigningPassword.Text = "";
        ProofPanel.IsVisible = false;
        Pick.IsEnabled = true;
    }

    private void ResetDraft()
    {
        ClearProof();
        _draft = null;
        _admitted = false;
        _commitAttempted = false;
        _nextChunk = 0;
        Prepared.Text = "";
        Send.IsEnabled = Retry.IsEnabled = false;
        Pick.IsEnabled = true;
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
