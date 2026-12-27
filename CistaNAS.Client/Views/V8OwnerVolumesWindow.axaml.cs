using System.Net;
using System.Security.Cryptography;
using System.Text;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using Avalonia.Threading;
using CistaNAS.Client.Api;
using CistaNAS.Client.Services;
using CistaNAS.Client.ViewModels;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Client.Views;

public partial class V8OwnerVolumesWindow : Window
{
    private static readonly UTF8Encoding Utf8 = new(false, true);
    private readonly DesktopV8ReceiverSession? _session;
    private readonly CancellationTokenSource _closed = new();
    private readonly CancellationTokenSource? _linked;
    private readonly CancellationTokenRegistration _logout;
    private readonly CancellationToken _stop;
    private V8OwnerVolumesSession? _owner;
    private V8OwnerVolumeDraft? _pending;
    private V8SignedOwnerVolumeDraft? _pendingSigned;
    private bool HasPending => _pending is not null || _pendingSigned is not null;
    private Guid? _cursor;
    private bool _initialPageEmpty;
    private bool CanExportCommission => _owner is not null && _initialPageEmpty && !HasPending
        && _session is { Client.IsNormalControlPlaneReadOnly: false, Client.CanCreateSignedOwnerVolume: false };
    private bool _busy;
    private readonly MountService _v8Drives = new();
    private string? _mountedV8Key;
    private V8DriveObservation? _driveObservation;
    private bool _driveClosing;
    private CancellationTokenSource? _linuxStop;

    public V8OwnerVolumesWindow()
    {
        InitializeComponent();
        _stop = _closed.Token;
    }

    internal V8OwnerVolumesWindow(DesktopV8ReceiverSession session) : this()
    {
        session.Lifetime.ThrowIfCancellationRequested();
        _session = session;
        NewCommunicationPassword.IsVisible = session.Client.CanCreateSignedOwnerVolume;
        LinuxMountActions.IsVisible = session.LinuxMount is not null;
        if (session.LinuxMount is { IsWritable: true })
        {
            LinuxMountModeDescription.Text = "Linux V8: 検証済みHTTPS・読み書き（明示的にマウントした所有ボリュームのみ）";
            LinuxMountCommunication.IsVisible = true;
            MountLinux.Content = "読み書きでマウント";
        }
        bool writableDrive = session.Client.IsVerifiedNormalWriterSession || session.Client.IsVerifiedNormalLocalWriterSession;
        DriveActions.IsVisible = MountService.SupportsDriveMount && (writableDrive || session.Client.IsNumericLoopbackSession
            || session.Client.IsVerifiedNormalReadOnlySession);
        if (DriveActions.IsVisible && writableDrive)
        {
            DriveModeDescription.Text = "検証済みV8の読み書きドライブです。表示容量は新規ファイル予約枠の目安で、物理ディスク空き容量ではありません。解除前に開いているファイルを閉じてください。ログアウト時の未確定編集は公開しません。";
            DriveCommunicationPassword.IsVisible = true;
            MountDrive.Content = "読み書きドライブを開く";
        }
        _linked = CancellationTokenSource.CreateLinkedTokenSource(_stop, session.Lifetime);
        _stop = _linked.Token;
        _logout = session.Lifetime.Register(() => Dispatcher.UIThread.Post(() => { if (IsVisible) Close(); }));
    }

    protected override void OnClosing(WindowClosingEventArgs e)
    {
        // Explicit window close waits for a clean writable detach. Logout
        // cancels the session and forces discard of unconfirmed drafts instead.
        if (_driveObservation is not null && _mountedV8Key is not null && !_stop.IsCancellationRequested)
        {
            e.Cancel = true;
            if (!_driveClosing && !_busy) _ = CloseAfterWritableDriveAsync();
        }
        base.OnClosing(e);
    }

    private async Task CloseAfterWritableDriveAsync()
    {
        _driveClosing = true;
        try
        {
            await Run(async () =>
            {
                if (await UnmountSelectedDriveAsync()) Close();
            });
        }
        finally { _driveClosing = false; }
    }

    protected override void OnClosed(EventArgs e)
    {
        _closed.Cancel();
        _pending = null;
        _pendingSigned = null;
        _owner = null;
        _cursor = null;
        ClearPasswords();
        DriveVolumePassword.Text = "";
        DriveCommunicationPassword.Text = "";
        LinuxMountPassword.Text = "";
        LinuxMountCommunication.Text = "";
        _ = UnmountOnCloseAsync();
        VolumeIds.ItemsSource = null;
        Fingerprint.Text = Deployment.Text = Prepared.Text = Status.Text = "";
        _logout.Dispose();
        _linked?.Dispose();
        _closed.Dispose();
        base.OnClosed(e);
    }

    private async void CheckPin(object? sender, RoutedEventArgs e) => await Run(async () =>
    {
        if (_session is not { } session || session.State.Enrollment is not { } enrollment) return;
        if (!Guid.TryParseExact(Deployment.Text?.Trim(), "D", out Guid id)
            || id != session.State.DeploymentId
            || !V8ContactIdentity.TryConfirmPin(enrollment.Card, id, session.State.UserId,
                Fingerprint.Text?.Trim() ?? "", out var pin))
        {
            Status.Text = "導入 ID または署名指紋が一致しません。";
            return;
        }
        _owner = session.Client.BindOwnerVolumes(session.State, id, pin!);
        Fingerprint.Text = Deployment.Text = "";
        TrustFields.IsVisible = false;
        OwnerActions.IsVisible = true;
        await LoadPage(null);
    });

    private async void Reload(object? sender, RoutedEventArgs e) => await Run(() => LoadPage(null));
    private async void More(object? sender, RoutedEventArgs e) => await Run(() =>
        _cursor is { } after ? LoadPage(after) : Task.CompletedTask);

    private async Task LoadPage(Guid? after, Guid? include = null)
    {
        if (_session is not { } session || _owner is not { } owner) return;
        _initialPageEmpty = false;
        SetDraftState();
        // Keep the user's selected volume only if it is still in the refreshed page.
        Guid? selected = include ?? (VolumeIds.SelectedItem is Guid current ? current : null);
        var page = await session.Client.ListOwnerVolumesAsync(owner, after, ct: _stop);
        _stop.ThrowIfCancellationRequested();
        var ids = page?.VolumeIds.ToList() ?? [];
        if (include is { } id && !ids.Contains(id)) ids.Insert(0, id);
        VolumeIds.ItemsSource = ids;
        VolumeIds.SelectedItem = selected is { } retained && ids.Contains(retained) ? retained : null;
        _cursor = page?.NextAfter;
        _initialPageEmpty = page is { VolumeIds.Count: 0, NextAfter: null } && after is null && include is null;
        SetDraftState();
        Next.IsEnabled = _cursor.HasValue;
        Status.Text = page is null ? "一覧を取得できませんでした。"
            : ids.Count == 0 ? "所有ボリュームはありません。" : "";
    }

    // This exports only the locally signed public encrypted wrap. The server-side
    // offline command still independently checks the owner's pin, empty deployment,
    // stopped writers and exact scope. No HTTP creation is performed here.
    private async void ExportCommissionClick(object? sender, RoutedEventArgs e) => await Run(async () =>
    {
        if (!CanExportCommission || _session is not { } session || _owner is not { } owner) return;
        byte[] secret = [], check = [], communication = [], json = [];
        try
        {
            secret = Utf8.GetBytes(NewPassword.Text ?? "");
            check = Utf8.GetBytes(ConfirmPassword.Text ?? "");
            communication = Utf8.GetBytes(NewCommunicationPassword.Text ?? "");
            ClearPasswords();
            if (secret.Length == 0 || !CryptographicOperations.FixedTimeEquals(secret, check) || communication.Length == 0)
            {
                Status.Text = "ボリュームパスワードを2回、通信署名パスワードを入力してください。";
                return;
            }
            if (StorageProvider is not { CanSave: true } storage)
                throw new InvalidOperationException("Local save is not available.");
            Guid id = Guid.NewGuid();
            using var file = await storage.SaveFilePickerAsync(new()
            {
                Title = "初回導入用の署名済みJSONを保存",
                SuggestedFileName = $"cistanas-v8-first-owner-{id:D}.json",
                DefaultExtension = "json",
                FileTypeChoices = [new FilePickerFileType("JSON") { Patterns = ["*.json"], MimeTypes = ["application/json"] }],
                ShowOverwritePrompt = true,
            });
            _stop.ThrowIfCancellationRequested();
            if (file is null) { Status.Text = "保存を中止しました。サーバーには送信していません。"; return; }
            json = await Task.Run(() => session.Client.PrepareFirstOwnerCommissionJson(owner, id, secret, communication), _stop);
            _stop.ThrowIfCancellationRequested();
            await using (var output = await file.OpenWriteAsync())
            {
                if (output.CanSeek) output.SetLength(0);
                await output.WriteAsync(json, _stop);
                await output.FlushAsync(_stop);
            }
            _stop.ThrowIfCancellationRequested();
            Status.Text = $"初回導入用JSONを保存しました（未作成 ID: {id:D}）。独立確認した署名指紋を運用者へ別経路で伝えてください。サーバーには送信していません。";
        }
        finally
        {
            if (!_stop.IsCancellationRequested) ClearPasswords();
            CryptographicOperations.ZeroMemory(secret);
            CryptographicOperations.ZeroMemory(check);
            CryptographicOperations.ZeroMemory(communication);
            CryptographicOperations.ZeroMemory(json);
        }
    });

    private async void PrepareClick(object? sender, RoutedEventArgs e) => await Run(async () =>
    {
        if (_session is not { } session || _owner is not { } owner || HasPending
            || session.Client.IsNormalControlPlaneReadOnly && !session.Client.CanCreateSignedOwnerVolume) return;
        byte[] secret = [], check = [], communication = [];
        try
        {
            secret = Utf8.GetBytes(NewPassword.Text ?? "");
            check = Utf8.GetBytes(ConfirmPassword.Text ?? "");
            communication = Utf8.GetBytes(NewCommunicationPassword.Text ?? "");
            ClearPasswords();
            if (secret.Length == 0 || !CryptographicOperations.FixedTimeEquals(secret, check))
            {
                Status.Text = "パスワードを2回、同じ内容で入力してください。";
                return;
            }
            Guid id = Guid.NewGuid();
            if (session.Client.CanCreateSignedOwnerVolume)
            {
                if (communication.Length == 0) { Status.Text = "V8 通信用パスワードを入力してください。"; return; }
                var signedDraft = await Task.Run(() => session.Client.PrepareSignedOwnerVolume(owner, id, secret, communication), _stop);
                _stop.ThrowIfCancellationRequested();
                _pendingSigned = signedDraft;
            }
            else
            {
                var draft = await Task.Run(() => session.Client.PrepareOwnerVolume(owner, id, secret), _stop);
                _stop.ThrowIfCancellationRequested();
                _pending = draft;
            }
            Prepared.Text = $"未作成のボリューム ID: {id:D}";
            Commit.Content = "確認して作成";
            Status.Text = "この時点ではサーバーに送信していません。";
            SetDraftState();
        }
        finally
        {
            if (!_stop.IsCancellationRequested) ClearPasswords();
            CryptographicOperations.ZeroMemory(secret);
            CryptographicOperations.ZeroMemory(check);
            CryptographicOperations.ZeroMemory(communication);
        }
    });

    private async void CommitClick(object? sender, RoutedEventArgs e) => await Run(async () =>
    {
        if (_session is not { } session || _owner is not { } owner || !HasPending) return;
        var draft = _pending;
        var signed = _pendingSigned;
        if ((draft is null) == (signed is null)) throw new InvalidOperationException("An exact single V8 creation draft is required.");
        Guid id = signed?.VolumeId ?? draft!.VolumeId;
        var result = signed is not null ? await session.Client.CreateSignedOwnerVolumeAsync(owner, signed, _stop)
            : await session.Client.CreateOwnerVolumeAsync(owner, draft!, _stop);
        _stop.ThrowIfCancellationRequested();
        if (result == V8OwnerVolumeCreation.Conflict)
        {
            _pending = null;
            _pendingSigned = null;
            Prepared.Text = "";
            Status.Text = "作成が拒否されました。アカウントと接続先を確認してください。";
            SetDraftState();
            return;
        }
        if (signed is not null) await session.Client.ConfirmCreatedSignedOwnerVolumeAsync(owner, signed, _stop);
        else await session.Client.ConfirmCreatedOwnerVolumeAsync(owner, draft!, _stop);
        _stop.ThrowIfCancellationRequested();
        _pending = null;
        _pendingSigned = null;
        Prepared.Text = $"作成済みボリューム ID: {id:D}";
        SetDraftState();
        try { await LoadPage(null, id); }
        catch (Exception e) when (MainViewModel.IsV8SessionFailure(e) && !_stop.IsCancellationRequested)
        {
            // Confirmed independently. Don't re-submit the create just to refresh discovery.
            VolumeIds.ItemsSource = new[] { id };
            VolumeIds.SelectedItem = id;
            _cursor = null;
            Next.IsEnabled = false;
        }
        _stop.ThrowIfCancellationRequested();
        Status.Text = "作成と読み戻しを確認しました。";
    });

    private void SelectedVolumeChanged(object? sender, SelectionChangedEventArgs e) => SetDraftState();

    private async void ShareSelected(object? sender, RoutedEventArgs e) => await Run(async () =>
    {
        if (_session is not { } session || _owner is not { } owner
            || VolumeIds.SelectedItem is not Guid id || HasPending || !session.Client.CanWriteExistingVolumeControlPlane) return;
        _stop.ThrowIfCancellationRequested();
        // Only carry the already confirmed public owner scope and explicitly chosen volume.
        // The share dialog still independently verifies the recipient and re-prompts both passwords.
        await new V8OwnerShareWindow(session.Client, session.State, _stop, owner, id).ShowDialog(this);
    });

    private async void OpenSelected(object? sender, RoutedEventArgs e) => await Run(async () =>
    {
        if (_session is not { } session || _owner is not { } owner
            || VolumeIds.SelectedItem is not Guid id || HasPending) return;
        var volume = await session.Client.ReadOwnOwnerVolumeAsync(owner, id, _stop);
        _stop.ThrowIfCancellationRequested();
        if (volume is null)
        {
            Status.Text = "利用できないボリュームです。一覧を更新してください。";
            return;
        }
        // The password is not carried between windows. Opening this dialog does not unlock the volume.
        await new V8OwnerSaveWindow(session.Client, owner, volume, _stop).ShowDialog(this);
    });

    private async void MountDriveClick(object? sender, RoutedEventArgs e) => await Run(async () =>
    {
        if (!DriveActions.IsVisible || _session is not { } session || _owner is not { } owner
            || session.State.Enrollment is not { } enrolled || VolumeIds.SelectedItem is not Guid id
            || HasPending || _mountedV8Key is not null) return;
        string letter = (DriveLetter.Text ?? "").Trim().ToUpperInvariant();
        bool writable = session.Client.IsVerifiedNormalWriterSession || session.Client.IsVerifiedNormalLocalWriterSession;
        byte[] password = Utf8.GetBytes(DriveVolumePassword.Text ?? "");
        byte[] communication = writable ? Utf8.GetBytes(DriveCommunicationPassword.Text ?? "") : [];
        DriveVolumePassword.Text = "";
        DriveCommunicationPassword.Text = "";
        string key = $"v8-owner/{owner.DeploymentId:D}/{id:D}";
        try
        {
            if (letter.Length != 2 || letter[0] is < 'A' or > 'Z' || letter[1] != ':' || password.Length == 0
                || writable && communication.Length == 0)
            {
                Status.Text = writable ? "空きドライブ文字とボリューム、通信署名パスワードを入力してください。"
                    : "空きドライブ文字（例: X:）とボリュームパスワードを入力してください。";
                return;
            }
            var volume = await session.Client.ReadOwnOwnerVolumeAsync(owner, id, _stop);
            if (volume is null) { Status.Text = "選んだボリュームを確認できません。"; return; }
            DriveMountStatus.Text = $"準備中: {letter}";
            V8DriveObservation? observation = null;
            if (writable)
                observation = await _v8Drives.MountV8OwnerWritableAsync(key, letter, session.Client, session.State,
                    owner, volume, enrolled.Card, password, communication, _stop);
            else
                await _v8Drives.MountV8OwnerReadOnlyAsync(key, letter, session.Client, owner, volume,
                    enrolled.Card, password, _stop);
            _stop.ThrowIfCancellationRequested();
            _mountedV8Key = key;
            _driveObservation = observation;
            string mode = writable ? "読み書き" : "読み取り専用";
            Status.Text = $"{letter} に{mode}でマウントしました。この画面を閉じると解除されます。";
            DriveMountStatus.Text = $"{mode}: {letter}\nボリューム: {id:D}";
            SetDraftState();
            if (observation is not null) _ = WatchWritableDriveAsync(observation);
        }
        catch (Exception) when (!_stop.IsCancellationRequested)
        {
            Status.Text = writable ? "読み書きドライブを開始できません。空きドライブ、Dokan、HTTPS接続、書き込み対応を確認してください。"
                : "読み取り専用ドライブを開始できません。空きドライブ文字、Dokan、ローカル接続を確認してください。";
            DriveMountStatus.Text = "ドライブの状態を確認できません。";
        }
        finally
        {
            CryptographicOperations.ZeroMemory(password);
            CryptographicOperations.ZeroMemory(communication);
        }
    });

    private async void UnmountDriveClick(object? sender, RoutedEventArgs e) => await Run(async () =>
    {
        await UnmountSelectedDriveAsync();
    });

    private async Task<bool> UnmountSelectedDriveAsync()
    {
        if (_mountedV8Key is not { } key) return true;
        var observation = _driveObservation;
        DriveMountStatus.Text = "解除中…";
        try { await _v8Drives.UnmountAsync(key); }
        catch (Exception) when (!_stop.IsCancellationRequested)
        {
            Status.Text = "ドライブの解除を確認できません。開いているファイルやフォルダを閉じて再試行してください。";
            DriveMountStatus.Text = "解除未確認";
            return false;
        }
        bool uncertain = observation is not null && await observation.Closed;
        if (_driveObservation == observation && _mountedV8Key == key)
        {
            _mountedV8Key = null;
            _driveObservation = null;
            SetDraftState();
        }
        Status.Text = uncertain ? "ドライブを解除しましたが、保存結果を確認できない操作があります。ファイルを再確認してください。"
            : "ドライブのマウントを解除しました。";
        DriveMountStatus.Text = uncertain ? "解除済み・保存結果未確認" : "解除処理を終了しました。";
        return !uncertain;
    }

    private async Task WatchWritableDriveAsync(V8DriveObservation observation)
    {
        try
        {
            if (await Task.WhenAny(observation.Closed, observation.CloseFailure).WaitAsync(_stop) == observation.CloseFailure
                && !observation.Closed.IsCompleted && _driveObservation == observation && !_stop.IsCancellationRequested)
            {
                Status.Text = "保存結果を確認できない操作があります。追加の書き込みを停止しました。ファイルを閉じて解除してください。";
                DriveMountStatus.Text = "保存結果未確認・解除待ち";
            }
            bool uncertain = await observation.Closed.WaitAsync(_stop);
            if (ReferenceEquals(_driveObservation, observation) && !_stop.IsCancellationRequested)
            {
                _mountedV8Key = null;
                _driveObservation = null;
                SetDraftState();
                Status.Text = uncertain ? "ドライブを解除しましたが、保存結果を確認できない操作があります。ファイルを再確認してください。"
                    : "ドライブのマウントを解除しました。";
                DriveMountStatus.Text = uncertain ? "解除済み・保存結果未確認" : "解除処理を終了しました。";
            }
        }
        catch (OperationCanceledException) when (_stop.IsCancellationRequested) { }
    }

    private async void PickLinuxMountFolderClick(object? sender, RoutedEventArgs e) => await Run(async () =>
    {
        if (!LinuxMountActions.IsVisible || _linuxStop is not null) return;
        try
        {
            if (!StorageProvider.CanPickFolder)
            {
                Status.Text = "フォルダ選択を利用できません。絶対パスを入力してください。";
                return;
            }
            var folders = await StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions
            {
                AllowMultiple = false, Title = "空の非公開マウント先フォルダを選択"
            });
            using var folder = folders.Count == 1 ? folders[0] : null;
            if (folder is null || _stop.IsCancellationRequested) return;
            var path = folder.TryGetLocalPath();
            if (string.IsNullOrWhiteSpace(path) || !Path.IsPathFullyQualified(path))
            {
                Status.Text = "ローカルフォルダを選択するか、絶対パスを入力してください。";
                return;
            }
            // Selecting a directory does not mount, create, or alter it.
            // The existing mount helper independently validates the selected directory.
            LinuxMountFolder.Text = path;
            Status.Text = "フォルダを選択しました。ボリュームパスワードを入力してマウントしてください。";
        }
        catch (Exception)
        {
            if (!_stop.IsCancellationRequested)
                Status.Text = "フォルダを選択できません。絶対パスを入力してください。";
        }
    });

    private async void MountLinuxClick(object? sender, RoutedEventArgs e)
    {
        if (_busy || _stop.IsCancellationRequested || _linuxStop is not null
            || _session?.LinuxMount is not { } helper || _owner is not { } owner
            || HasPending || VolumeIds.SelectedItem is not Guid volume) return;
        // Preserve the literal local path: trailing spaces are valid in Linux directory names.
        string folder = LinuxMountFolder.Text ?? "";
        bool writable = helper.IsWritable;
        string mode = writable ? "読み書き" : "読み取り専用";
        byte[]? secret = Utf8.GetBytes(LinuxMountPassword.Text ?? "");
        byte[]? communication = writable ? Utf8.GetBytes(LinuxMountCommunication.Text ?? "") : null;
        LinuxMountPassword.Text = "";
        LinuxMountCommunication.Text = "";
        if (!Path.IsPathFullyQualified(folder) || secret.Length == 0 || writable && communication is not { Length: > 0 })
        {
            CryptographicOperations.ZeroMemory(secret);
            if (communication is not null) CryptographicOperations.ZeroMemory(communication);
            Status.Text = writable
                ? "空の非公開フォルダ、ボリュームパスワードと通信署名パスワードを入力してください。"
                : "空の非公開フォルダの絶対パスとボリュームパスワードを入力してください。";
            return;
        }
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(_stop);
        _linuxStop = stop;
        SetDraftState();
        Status.Text = $"{mode}マウントを準備しています。";
        LinuxMountStatus.Text = $"準備中: {folder}";
        try
        {
            await helper.RunAsync(owner, volume, folder, ct =>
            {
                ct.ThrowIfCancellationRequested();
                return ValueTask.FromResult(Interlocked.Exchange(ref secret, null)
                    ?? throw new InvalidOperationException("One manual mount password is required."));
            }, async ct =>
            {
                await Dispatcher.UIThread.InvokeAsync(() =>
                {
                    if (!ct.IsCancellationRequested && !_stop.IsCancellationRequested)
                    {
                        Status.Text = $"{mode}でマウントしました。";
                        LinuxMountStatus.Text = $"{mode}: {folder}\nボリューム: {volume:D}";
                    }
                });
                await Task.Delay(Timeout.InfiniteTimeSpan, ct);
            }, stop.Token, writable ? ct =>
            {
                ct.ThrowIfCancellationRequested();
                return ValueTask.FromResult(Interlocked.Exchange(ref communication, null)
                    ?? throw new InvalidOperationException("One manual communication password is required."));
            } : null);
            if (!_stop.IsCancellationRequested) LinuxMountStatus.Text = "マウント処理を終了しました。";
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested)
        {
            if (!_stop.IsCancellationRequested)
            {
                Status.Text = $"{mode}マウントを解除しました。";
                LinuxMountStatus.Text = "マウント処理を終了しました。";
            }
        }
        catch (Exception failure)
        {
            // Fixture-only diagnostic, consistent with existing FUSE callback and rate-limit
            // markers: no exception messages, paths, response bodies or user credentials.
            if (Environment.GetEnvironmentVariable("CISTANAS_QA_V8_FUSE_DIAGNOSTICS") == "1")
            {
                for (Exception? currentFailure = failure; currentFailure is not null; currentFailure = currentFailure.InnerException)
                    Console.Error.WriteLine($"V8_QA_GUI_MOUNT_FAILURE TYPE={currentFailure.GetType().Name} HTTP={(currentFailure is HttpRequestException { StatusCode: { } status } ? (int)status : 0)} SITE={currentFailure.TargetSite?.DeclaringType?.Name ?? "unknown"}");
            }
            if (!_stop.IsCancellationRequested)
            {
                Status.Text = "マウントまたは解除を確認できません。フォルダ、HTTPS接続、FUSE を確認してください。";
                LinuxMountStatus.Text = $"状態を確認できません: {folder}";
            }
            else
                System.Diagnostics.Trace.TraceWarning("V8 Linux mount cleanup failed: {0}", failure.GetType().Name);
        }
        finally
        {
            if (Interlocked.Exchange(ref secret, null) is { } remaining)
                CryptographicOperations.ZeroMemory(remaining);
            if (Interlocked.Exchange(ref communication, null) is { } remainingCommunication)
                CryptographicOperations.ZeroMemory(remainingCommunication);
            _linuxStop = null;
            if (!_stop.IsCancellationRequested) SetDraftState();
        }
    }

    private void UnmountLinuxClick(object? sender, RoutedEventArgs e)
    {
        if (_linuxStop is not { } stop || stop.IsCancellationRequested) return;
        Status.Text = "マウントを解除しています。";
        LinuxMountStatus.Text = "解除中…";
        stop.Cancel();
    }

    private async Task UnmountOnCloseAsync()
    {
        try { await _v8Drives.UnmountAllAsync(); }
        catch (Exception e) { System.Diagnostics.Trace.TraceWarning("V8 drive cleanup failed: {0}", e.GetType().Name); }
    }

    private async Task Run(Func<Task> action)
    {
        if (_busy || _stop.IsCancellationRequested || _session is null) return;
        _busy = true;
        Panel.IsEnabled = false;
        try { await action(); }
        catch (Exception e) when (MainViewModel.IsV8SessionFailure(e))
        {
            if (!_stop.IsCancellationRequested)
            {
                if (HasPending)
                {
                    Commit.Content = "同じ作成を再試行";
                    Status.Text = "結果を確認できません。同じボリューム ID と内容だけを再送できます。";
                }
                else Status.Text = "操作を完了できませんでした。接続とログインを確認してください。";
            }
        }
        finally
        {
            _busy = false;
            if (!_stop.IsCancellationRequested) Panel.IsEnabled = true;
        }
    }

    private void ClearPasswords() => NewPassword.Text = ConfirmPassword.Text = NewCommunicationPassword.Text = "";

    private void SetDraftState()
    {
        bool readOnly = _session?.Client.IsVerifiedNormalReadOnlySession == true;
        bool controlReadOnly = _session?.Client.IsNormalControlPlaneReadOnly == true && _session.Client.CanCreateSignedOwnerVolume == false;
        bool canPrepare = !HasPending && !controlReadOnly;
        bool canSelect = _owner is not null && VolumeIds.SelectedItem is Guid && !HasPending;
        Prepare.IsEnabled = NewPassword.IsEnabled = ConfirmPassword.IsEnabled = NewCommunicationPassword.IsEnabled = canPrepare;
        ExportCommission.IsVisible = CommissionExplanation.IsVisible = CanExportCommission;
        ExportCommission.IsEnabled = CanExportCommission;
        NewCommunicationPassword.IsVisible = _session?.Client.CanCreateSignedOwnerVolume == true || CanExportCommission;
        OpenSave.IsEnabled = canSelect && !readOnly;
        OpenShare.IsEnabled = canSelect && _session?.Client.CanWriteExistingVolumeControlPlane == true;
        Commit.IsEnabled = HasPending && !controlReadOnly;
        MountDrive.IsEnabled = canSelect && _mountedV8Key is null;
        UnmountDrive.IsEnabled = _mountedV8Key is not null;
        DriveLetter.IsEnabled = DriveVolumePassword.IsEnabled = DriveCommunicationPassword.IsEnabled = _mountedV8Key is null;
        MountLinux.IsEnabled = canSelect && _linuxStop is null;
        UnmountLinux.IsEnabled = _linuxStop is not null;
        LinuxMountFolder.IsEnabled = LinuxMountPassword.IsEnabled = LinuxMountCommunication.IsEnabled = PickLinuxMountFolder.IsEnabled = _linuxStop is null;
    }
}
