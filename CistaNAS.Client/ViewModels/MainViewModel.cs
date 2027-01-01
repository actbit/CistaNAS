using CistaNAS.FileSystem;
using System.Collections.ObjectModel;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Client.Api;
using CistaNAS.Client.Security;
using CistaNAS.Client.Services;
using CistaNAS.Shared.Crypto;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace CistaNAS.Client.ViewModels;

public partial class MainViewModel : ObservableObject
{
    public event Action<string?>? ViewerClosing;
    internal event Action<string, RemoteFilePreviewService>? ViewerOpened;
    // ---- ログイン ----
    [ObservableProperty] private string _serverUrl = "https://localhost:5001";
    [ObservableProperty] private string _username = "";
    [ObservableProperty] private string _password = "";
    [ObservableProperty] private bool _isLoggedIn;
    [ObservableProperty] private string _statusMessage = "サーバーに接続してください。";
    [ObservableProperty] private bool _isBusy;
    [ObservableProperty] private bool _isAdmin;
    [ObservableProperty] private bool _hasUsers = true;
    [ObservableProperty] private int _selectedTabIndex;

    // ---- セットアップ ----
    [ObservableProperty] private string _setupUsername = "admin";
    [ObservableProperty] private string _setupPassword = "";
    [ObservableProperty] private string _setupConfirmPassword = "";

    // ---- ボリューム ----
    [ObservableProperty] private ObservableCollection<VolumeItem> _volumes = [];
    [ObservableProperty] private VolumeItem? _selectedVolume;
    [ObservableProperty] private string _createVolName = "";
    [ObservableProperty] private string _createVolPassword = "";
    [ObservableProperty] private bool _createVolEncrypted = true;
    public IReadOnlyList<string> EncryptionModes { get; } = ["server", "e2ee", "group-e2ee-v7"];
    [ObservableProperty] private string _createVolEncMode = "server";

    // マウント
    [ObservableProperty] private string _selectedDriveLetter = "Z:";
    [ObservableProperty] private string _volumePassword = "";
    [ObservableProperty] private bool _showMountDialog;
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(VolumeOpenLabel))]
    private bool _openingViewer;

    public bool CanMountDrives => MountService.SupportsDriveMount;
    public string VolumeOpenLabel => OpeningViewer ? "閲覧" : "マウント";

    // 共有
    [ObservableProperty] private bool _showShareDialog;
    [ObservableProperty] private string _grantUsername = "";
    [ObservableProperty] private string _grantPassword = "";
    [ObservableProperty] private string _grantGranterPassword = "";
    [ObservableProperty] private ObservableCollection<string> _authorizedUsers = [];
    [ObservableProperty] private ObservableCollection<string> _authorizedGroups = [];
    [ObservableProperty] private string _grantGroupName = "";

    // ECDH
    [ObservableProperty] private string _ecdhUsername = "";
    [ObservableProperty] private string _pinUsername = ""; // pin 更新（明示的な再信頼）対象ユーザー

    // ---- グループ ----
    [ObservableProperty] private ObservableCollection<GroupItem> _groups = [];
    [ObservableProperty] private GroupItem? _selectedGroup;
    [ObservableProperty] private string _newGroupName = "";
    [ObservableProperty] private string _addMemberName = "";

    // ---- ユーザー ----
    [ObservableProperty] private ObservableCollection<UserItem> _users = [];
    [ObservableProperty] private string _newUserUsername = "";
    [ObservableProperty] private string _newUserPassword = "";
    [ObservableProperty] private string _newUserRole = "user";

    // ---- 設定: パスワード変更 ----
    [ObservableProperty] private string _currentPw = "";
    [ObservableProperty] private string _newPw = "";
    [ObservableProperty] private string _confirmPw = "";

    // ---- 設定: 暗号化 ----
    [ObservableProperty] private EncryptionSettingsInfo? _encSettings;
    [ObservableProperty] private string _encDefaultMode = "server";
    [ObservableProperty] private int _encChunkSize = 1048576;
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsKdfComposite))]
    private string _encKdfAlgorithm = KdfSpec.Argon2id;
    [ObservableProperty] private int _encKdfIterations = 600_000;
    [ObservableProperty] private int _encKdfMemoryKiB = 65536;
    [ObservableProperty] private int _encKdfTimeCost = 4;
    [ObservableProperty] private int _encKdfParallelism = 4;
    [ObservableProperty] private int _encSectorSize = 4096;

    /// <summary>KDF 種別 ComboBox（SelectedIndex バインディング用）の選択肢。</summary>
    public static readonly string[] KdfAlgorithmValues = [KdfSpec.Argon2id, KdfSpec.Argon2idRaw];

    [ObservableProperty]
    private int _encKdfAlgorithmIndex = 0;

    /// <summary>Argon2id 単独（argon2id-raw）ではない（= 合成 KDF）とき true。PBKDF2 反復数入力の有効化に使用。</summary>
    public bool IsKdfComposite => !string.Equals(EncKdfAlgorithm, KdfSpec.Argon2idRaw, StringComparison.Ordinal);

    partial void OnEncKdfAlgorithmChanged(string value)
    {
        // ComboBox 側の SelectedIndex を同期（未登録の値は合成に寄せる）
        _encKdfAlgorithmIndex = Math.Max(0, Array.IndexOf(KdfAlgorithmValues, value ?? KdfAlgorithmValues[0]));
    }

    partial void OnEncKdfAlgorithmIndexChanged(int value)
    {
        string alg = KdfAlgorithmValues[Math.Clamp(value, 0, KdfAlgorithmValues.Length - 1)];
        if (!string.Equals(EncKdfAlgorithm, alg, StringComparison.Ordinal))
            EncKdfAlgorithm = alg; // OnEncKdfAlgorithmChanged で index が再同期される（収束）
    }

    // ---- 設定: E2EE 鍵ペア ----
    [ObservableProperty] private bool _hasPublicKey;
    [ObservableProperty] private string _keyPairPassword = "";

    /// <summary>E2EE 共有パスワード（ECDH identity 導出用。ログインパスワードとは別概念）。
    /// RAM 上のみで保持し、ログアウト時に破棄する。永続化ストレージへは書き込まない。</summary>
    [ObservableProperty] private string _e2eePassword = "";

    /// <summary>旧バージョンが残した ECDH 秘密鍵ファイル（DPAPI 保護）の検出状況。
    /// 新方式では秘密鍵を永続化しないため、検出時に警告を表示し cleanup を促す。</summary>
    [ObservableProperty] private bool _hasLegacyKeyFiles;
    [ObservableProperty] private int _legacyKeyFileCount;

    // ---- 招待 ----
    [ObservableProperty] private string _inviteTargetUsername = "";
    [ObservableProperty] private ObservableCollection<InvitationItem> _invitations = [];
    [ObservableProperty] private string _invitationResult = "";

    public ObservableCollection<string> AvailableDrives { get; } = [];
    public ObservableCollection<GroupInfo> AvailableGroups { get; } = [];

    private CistaNasApiClient? _api;
    private HttpClient? _http;
    private HttpClient? _e2eeWriteHttp;
    private readonly MountService _mountService = new();
    private readonly SemaphoreSlim _driveOperations = new(1, 1);
    private readonly Func<Uri, HttpClient> _connect;
    private readonly Func<Uri, HttpClient>? _connectE2eeWrites;
    private readonly Func<Uri, HttpClient> _connectV8SetupLogin;
    private readonly Func<Task> _unmountAll;
    private bool _signingOut;

    public MainViewModel() : this(
        uri => new HttpClient { BaseAddress = uri, Timeout = TimeSpan.FromSeconds(10) },
        connectE2eeWrites: uri => new HttpClient { BaseAddress = uri, Timeout = TimeSpan.FromSeconds(30) },
        connectV8: (origin, token) => new(origin, token)) { }

    internal MainViewModel(Func<Uri, HttpClient> connect, Func<Task>? unmountAll = null,
        Func<Uri, HttpClient>? connectE2eeWrites = null,
        Func<Uri, string, CistaNasV8SigningIdentityClient>? connectV8 = null,
        Func<Uri, HttpClient>? connectV8SetupLogin = null)
    {
        _connect = connect;
        _connectV8SetupLogin = connectV8SetupLogin ?? (uri => new HttpClient(
            new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false })
            { BaseAddress = uri, Timeout = TimeSpan.FromSeconds(30) });
        _connectE2eeWrites = connectE2eeWrites;
        _connectV8 = connectV8;
        _unmountAll = unmountAll ?? _mountService.UnmountAllAsync;
        for (char c = 'D'; c <= 'Z'; c++)
            AvailableDrives.Add($"{c}:");
    }

    private CistaNasApiClient ConnectSession()
    {
        EndV8ReceiverSession();
        var server = new Uri(ServerUrl.TrimEnd('/'));
        var client = _connect(server);
        HttpClient? writes = null;
        CistaNasApiClient api;
        try
        {
            writes = _connectE2eeWrites?.Invoke(server);
            api = new CistaNasApiClient(client, writes);
        }
        catch
        {
            CloseTransport(client);
            if (!ReferenceEquals(client, writes)) CloseTransport(writes);
            throw;
        }

        CloseTransport(_http);
        if (!ReferenceEquals(_http, _e2eeWriteHttp)) CloseTransport(_e2eeWriteHttp);
        _http = client;
        _e2eeWriteHttp = writes;
        return _api = api;
    }

    private void EnsureCurrentSession(CistaNasApiClient api)
    {
        if (!ReferenceEquals(_api, api)) throw new OperationCanceledException("ログインセッションが終了しました。");
    }

    private static void CloseTransport(HttpClient? http)
    {
        if (http is null) return;
        http.Dispose(); // Cancel outstanding I/O; no previous session may reuse this transport.
        http.DefaultRequestHeaders.Authorization = null;
    }

    // ================================================================
    // 初期化
    // ================================================================

    [RelayCommand]
    private async Task InitializeAsync()
    {
        if (_signingOut || IsLoggedIn || IsBusy) return;
        CistaNasApiClient? api = null;
        try
        {
            api = ConnectSession();
            bool hasUsers = await api.HasAnyUsersAsync();
            if (ReferenceEquals(_api, api)) HasUsers = hasUsers;
        }
        catch
        {
            if (ReferenceEquals(_api, api))
                HasUsers = true; // エラー時はセットアップ済みとみなす
        }
    }

    // ================================================================
    // セットアップ
    // ================================================================

    [RelayCommand]
    private async Task SetupAsync()
    {
        if (_signingOut || IsLoggedIn || IsBusy) return;
        if (string.IsNullOrWhiteSpace(SetupUsername) || string.IsNullOrWhiteSpace(SetupPassword))
        {
            StatusMessage = "ユーザー名とパスワードは必須です。";
            return;
        }
        if (SetupPassword != SetupConfirmPassword)
        {
            StatusMessage = "パスワードが一致しません。";
            return;
        }

        string setupUsername = SetupUsername, setupPassword = SetupPassword;
        SetupPassword = SetupConfirmPassword = "";
        IsBusy = true;
        StatusMessage = "セットアップ中...";
        CistaNasApiClient? api = null;
        try
        {
            api = ConnectSession();
            var ok = await api.SetupAsync(setupUsername, setupPassword);
            if (!ReferenceEquals(_api, api)) return;
            if (!ok)
            {
                StatusMessage = "既にセットアップ済みです。";
                return;
            }

            // 自動ログイン
            var token = await api.LoginAsync(setupUsername, setupPassword);
            if (!ReferenceEquals(_api, api)) return;
            api.SetToken(token);
            Username = setupUsername;
            IsLoggedIn = true;
            IsAdmin = true;
            HasUsers = true;
            StatusMessage = $"{setupUsername} としてセットアップ完了。";
            _ = ProbeV8ReceiverAsync(api, token);
            await RefreshVolumesAsync();
        }
        catch (Exception ex)
        {
            if (ReferenceEquals(_api, api) || (api is null && !_signingOut))
                StatusMessage = $"セットアップ失敗: {ex.Message}";
        }
        finally
        {
            setupPassword = "";
            if (ReferenceEquals(_api, api) || (api is null && !_signingOut))
            { SetupPassword = SetupConfirmPassword = ""; IsBusy = false; }
        }
    }

    // ================================================================
    // ログイン
    // ================================================================

    [RelayCommand]
    private async Task LoginAsync()
    {
        if (_signingOut || IsLoggedIn || IsBusy) return;
        IsBusy = true;
        StatusMessage = "ログイン中...";
        CistaNasApiClient? api = null;
        try
        {
            api = ConnectSession();
            string token = await api.LoginAsync(Username, Password);
            if (!ReferenceEquals(_api, api)) return;
            api.SetToken(token);
            IsLoggedIn = true;
            StatusMessage = $"{Username} としてログインしました。";

            // admin 判定（JWT クレームから）
            try
            {
                var payload = token.Split('.')[1];
                var padding = new string('=', (4 - payload.Length % 4) % 4);
                var json = JsonSerializer.Deserialize<JsonElement>(
                    System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(payload + padding)));
                IsAdmin = json.TryGetProperty("role", out var role) && role.GetString() == "admin";
            }
            catch { IsAdmin = false; }

            _ = ProbeV8ReceiverAsync(api, token);
            await RefreshVolumesAsync();
        }
        catch (Exception ex)
        {
            if (ReferenceEquals(_api, api) || (api is null && !_signingOut))
                StatusMessage = $"ログイン失敗: {ex.Message}";
        }
        finally { if (ReferenceEquals(_api, api) || (api is null && !_signingOut)) IsBusy = false; }
    }

    [RelayCommand]
    private async Task LogoutAsync()
    {
        if (_signingOut) return;
        EndV8ReceiverSession();
        _signingOut = true;
        IsBusy = true;
        var http = _http;
        var writes = _e2eeWriteHttp;
        _e2eeWriteHttp = null;
        _http = null;
        _api = null;
        IsLoggedIn = false;
        IsAdmin = false;
        StatusMessage = "ログアウト中...";
        CloseTransport(http);
        if (!ReferenceEquals(http, writes)) CloseTransport(writes);

        Password = SetupPassword = SetupConfirmPassword = VolumePassword = CreateVolPassword = "";
        E2eePassword = KeyPairPassword = GrantPassword = GrantGranterPassword = NewUserPassword = "";
        CurrentPw = NewPw = ConfirmPw = "";
        ShowMountDialog = ShowShareDialog = OpeningViewer = false;
        SelectedVolume = null;
        Volumes.Clear();

        var failures = new List<Exception>();
        foreach (Delegate handler in ViewerClosing?.GetInvocationList() ?? [])
        {
            try { ((Action<string?>)handler)(null); }
            catch (Exception ex) { failures.Add(ex); }
        }

        // A native mount might already be starting. It cannot be registered after
        // cleanup because mounting and unmounting use the same gate.
        await _driveOperations.WaitAsync();
        try { await _unmountAll(); }
        catch (Exception ex) { failures.Add(ex); }
        finally
        {
            _driveOperations.Release();
            _signingOut = false;
            IsBusy = false;
        }
        StatusMessage = failures.Count == 0 ? "ログアウトしました。"
            : $"ログアウトしましたが、閲覧またはドライブの終了処理でエラーが発生しました: {failures[0].Message}";
    }

    // ================================================================
    // ボリューム
    // ================================================================

    [RelayCommand]
    private async Task RefreshVolumesAsync()
    {
        var api = _api;
        if (api is null || IsV8LimitedControlPlane) return;
        try
        {
            var vols = await api.ListVolumesDetailAsync();
            if (!ReferenceEquals(_api, api) || IsV8LimitedControlPlane) return;
            Volumes = new ObservableCollection<VolumeItem>(
                vols.Select(v => new VolumeItem
                {
                    Name = v.Name,
                    EncryptionMode = v.EncryptionMode,
                    Encrypted = v.Encrypted,
                    IsMounted = _mountService.IsMounted(v.Name),
                    MountPoint = _mountService.GetMountPoint(v.Name) ?? "",
                    OwnerUser = v.OwnerUser,
                    IsHome = v.IsHome,
                    AuthorizedUsers = v.AuthorizedUsers,
                    AuthorizedGroups = v.AuthorizedGroups,
                }));
        }
        catch (Exception ex)
        {
            if (ReferenceEquals(_api, api) && !IsV8LimitedControlPlane) StatusMessage = $"一覧取得失敗: {ex.Message}";
        }
    }

    [RelayCommand]
    private async Task CreateVolumeAsync()
    {
        var api = _api;
        if (api is null || !LegacyCreationVisible || string.IsNullOrWhiteSpace(CreateVolName)) return;
        IsBusy = true;
        StatusMessage = "ボリューム作成中...";
        try
        {
            if (CreateVolEncrypted && CreateVolEncMode == "e2ee")
            {
                await CreateE2eeVolumeAsync(api);
            }
            else if (CreateVolEncrypted && CreateVolEncMode == "group-e2ee-v7")
            {
                await CreateGroupE2eeVolumeAsync(api);
            }
            else
            {
                await CistaNasApiClientVolumes.CreateVolumeAsync(api,
                    CreateVolName, Username,
                    CreateVolEncrypted ? CreateVolPassword : null,
                    CreateVolEncrypted);
            }

            CreateVolName = "";
            CreateVolPassword = "";
            StatusMessage = "ボリュームを作成しました。";
            await RefreshVolumesAsync();
        }
        catch (Exception ex) { if (ReferenceEquals(_api, api)) StatusMessage = $"作成失敗: {ex.Message}"; }
        finally { if (ReferenceEquals(_api, api)) IsBusy = false; }
    }

    /// <summary>
    /// 新規 E2EE ボリュームの KEK 導出に使う KDF スペックをサーバー設定から取得する
    /// （Argon2id+PBKDF2 合成 or Argon2id 単独）。取得失敗時は現行標準にフォールバック。
    /// </summary>
    private async Task<KdfSpec> GetCreationKdfAsync(CistaNasApiClient api)
    {
        try
        {
            var settings = await CistaNasApiClientSettings.GetEncryptionSettingsAsync(api);
            return ToKdfSpec(settings);
        }
        catch
        {
            return KdfSpec.DefaultArgon2id;
        }
    }

    private static KdfSpec ToKdfSpec(EncryptionSettingsInfo s) =>
        string.Equals(s.KdfAlgorithm, KdfSpec.Argon2idRaw, StringComparison.Ordinal)
            ? new KdfSpec(KdfSpec.Argon2idRaw, 0, s.KdfMemoryKiB, s.KdfParallelism, s.KdfTimeCost)
            : new KdfSpec(KdfSpec.Argon2id, s.KdfIterations, s.KdfMemoryKiB, s.KdfParallelism, s.KdfTimeCost);

    private static KdfInfo ToKdfInfo(KdfSpec spec) =>
        new(spec.Algorithm, spec.Iterations, spec.MemoryKiB, spec.TimeCost, spec.Parallelism);

    private async Task CreateE2eeVolumeAsync(CistaNasApiClient api)
    {
        // サーバー設定の KDF 種別に従う（既定: Argon2id+PBKDF2 合成）
        KdfSpec spec = await GetCreationKdfAsync(api);
        EnsureCurrentSession(api);
        byte[] salt = RandomNumberGenerator.GetBytes(16);
        using var kekBuf = new SecureBuffer(E2eeCrypto.DeriveKek(Username!, CreateVolPassword, salt, spec));
        using var mkBuf = new SecureBuffer(E2eeCrypto.GenerateMasterKey());
        var (nonce, ct, tag) = E2eeCrypto.WrapMasterKey(mkBuf.Buffer, kekBuf.Buffer);

        await api.CreateVolumeAsync(CreateVolName, Username!, nonce, ct, tag, salt, ToKdfInfo(spec));
    }

    private async Task CreateGroupE2eeVolumeAsync(CistaNasApiClient api)
    {
        // サーバー設定の KDF 種別に従う（既定: Argon2id+PBKDF2 合成）
        KdfSpec spec = await GetCreationKdfAsync(api);
        EnsureCurrentSession(api);
        byte[] salt = RandomNumberGenerator.GetBytes(16);
        using var kekBuf = new SecureBuffer(E2eeCrypto.DeriveKek(Username!, CreateVolPassword, salt, spec));
        using var mkBuf = new SecureBuffer(E2eeCrypto.GenerateMasterKey());
        var (nonce, ct, tag) = E2eeCrypto.WrapMasterKey(mkBuf.Buffer, kekBuf.Buffer);

        await api.CreateV7GroupVolumeAsync(CreateVolName, nonce, ct, tag, salt, ToKdfInfo(spec));
    }

    [RelayCommand]
    private async Task DeleteVolumeAsync()
    {
        var api = _api;
        if (api is null || SelectedVolume is null) return;
        IsBusy = true;
        try
        {
            await CistaNasApiClientVolumes.DeleteVolumeAsync(api, SelectedVolume.Name);
            StatusMessage = $"{SelectedVolume.Name} を削除しました。";
            await RefreshVolumesAsync();
        }
        catch (Exception ex) { if (ReferenceEquals(_api, api)) StatusMessage = $"削除失敗: {ex.Message}"; }
        finally { if (ReferenceEquals(_api, api)) IsBusy = false; }
    }

    [RelayCommand]
    private void ShowMount()
    {
        if (!CanMountDrives || SelectedVolume is null) return;
        OpeningViewer = false;
        VolumePassword = "";
        ShowMountDialog = true;
    }

    internal void ShowViewer()
    {
        if (SelectedVolume is null || !IsLoggedIn) return;
        OpeningViewer = true;
        VolumePassword = "";
        ShowMountDialog = true;
    }

    private async Task OpenViewerAsync(VolumeItem volume, CistaNasApiClient api)
    {
        E2eeFileSystem? fs = null;
        if (volume.IsE2ee)
            fs = await MountService.OpenE2eeFileSystemAsync(volume.Name, api, Username, VolumePassword, E2eePassword);
        else if (!volume.IsMounted)
        {
            try
            {
                await CistaNasApiClientVolumes.MountVolumeAsync(api, volume.Name, VolumePassword);
            }
            catch (HttpRequestException ex) when (!volume.Encrypted && ex.StatusCode == System.Net.HttpStatusCode.BadRequest)
            {
                // IsMounted on VolumeItem is local drive state. Another client can already
                // have mounted an ordinary unencrypted volume on the server. Confirm via
                // the authorized list; never suppress key/password or authorization failures.
                var current = (await api.ListVolumesDetailAsync()).FirstOrDefault(v =>
                    string.Equals(v.Name, volume.Name, StringComparison.Ordinal));
                if (current is not { IsMounted: true, Encrypted: false, RequiresV5GroupTransport: false, RequiresV7GroupTransport: false }
                    || current.EncryptionMode is "e2ee" or "group-e2ee" or "group-e2ee-v7")
                    throw;
            }
        }

        var source = new RemoteFilePreviewService(api, volume.Name, fs);
        var open = ViewerOpened;
        if (!IsLoggedIn || _api != api || !ShowMountDialog || open is null)
        {
            source.Dispose();
            return;
        }
        try
        {
            VolumePassword = "";
            ShowMountDialog = false;
            open(volume.Name, source);
        }
        catch { source.Dispose(); throw; }
    }

    [RelayCommand]
    private async Task MountAsync()
    {
        var api = _api;
        var volume = SelectedVolume;
        if (_signingOut || !IsLoggedIn || api is null || volume is null || (!OpeningViewer && !CanMountDrives)) return;
        IsBusy = true;
        bool preview = OpeningViewer;
        string drive = SelectedDriveLetter;
        StatusMessage = preview ? "閲覧の準備中..." : "マウント中...";
        await _driveOperations.WaitAsync();
        try
        {
            if (!ReferenceEquals(_api, api)) return;
            if (preview)
            {
                await OpenViewerAsync(volume, api);
                if (ReferenceEquals(_api, api)) StatusMessage = "アプリ内の閲覧を開きました。";
                return;
            }
            if (volume.IsE2ee)
                await _mountService.MountE2eeAsync(volume.Name, drive, api, Username, VolumePassword, E2eePassword);
            else if (volume.EncryptionMode == "server")
                await _mountService.MountServerAsync(volume.Name, drive, api, Username, VolumePassword);
            else
                await _mountService.MountPlainAsync(volume.Name, drive, api);

            if (!ReferenceEquals(_api, api)) return;
            StatusMessage = $"{volume.Name} を {drive} にマウントしました。";
            ShowMountDialog = false;
            await RefreshVolumesAsync();
        }
        catch (Exception ex)
        {
            if (ReferenceEquals(_api, api)) StatusMessage = $"{(preview ? "閲覧" : "マウント")}失敗: {ex.Message}";
        }
        finally
        {
            _driveOperations.Release();
            if (ReferenceEquals(_api, api)) IsBusy = false;
        }
    }

    [RelayCommand]
    private async Task UnmountAsync()
    {
        var api = _api;
        var volume = SelectedVolume;
        if (_signingOut || api is null || !CanMountDrives || volume is null) return;
        ViewerClosing?.Invoke(volume.Name);
        IsBusy = true;
        StatusMessage = "アンマウント中...";
        await _driveOperations.WaitAsync();
        try
        {
            if (!ReferenceEquals(_api, api)) return;
            await _mountService.UnmountAsync(volume.Name);
            if (!ReferenceEquals(_api, api)) return;
            try { await CistaNasApiClientVolumes.LockVolumeAsync(api, volume.Name); } catch { }
            if (!ReferenceEquals(_api, api)) return;
            StatusMessage = $"{volume.Name} をアンマウントしました。";
            await RefreshVolumesAsync();
        }
        catch (Exception ex)
        {
            if (ReferenceEquals(_api, api)) StatusMessage = $"アンマウント失敗: {ex.Message}";
        }
        finally
        {
            _driveOperations.Release();
            if (ReferenceEquals(_api, api)) IsBusy = false;
        }
    }

    // ---- 共有 ----

    [RelayCommand]
    private async Task ShowShare()
    {
        var api = _api;
        if (SelectedVolume is null || api is null) return;
        AuthorizedUsers = new ObservableCollection<string>(SelectedVolume.AuthorizedUsers);
        AuthorizedGroups = new ObservableCollection<string>(SelectedVolume.AuthorizedGroups);
        GrantUsername = "";
        GrantPassword = "";
        GrantGranterPassword = "";
        EcdhUsername = "";
        GrantGroupName = "";

        // グループ一覧を取得
        AvailableGroups.Clear();
        try
        {
            var groups = await CistaNasApiClientGroups.ListGroupsAsync(api);
            foreach (var g in groups)
                AvailableGroups.Add(g);
        }
        catch { }

        ShowShareDialog = true;
    }

    [RelayCommand]
    private async Task GrantAccess()
    {
        var api = _api;
        if (api is null || SelectedVolume is null || string.IsNullOrWhiteSpace(GrantUsername)) return;
        try
        {
            await CistaNasApiClientVolumes.GrantAccessAsync(api, SelectedVolume.Name, GrantGranterPassword, GrantUsername.Trim(), GrantPassword);
            StatusMessage = $"{GrantUsername} にアクセス権を付与しました。";
            GrantUsername = "";
            GrantPassword = "";
            GrantGranterPassword = "";
            await RefreshVolumesAsync();
            // 再表示
            if (SelectedVolume is not null)
                AuthorizedUsers = new ObservableCollection<string>(SelectedVolume.AuthorizedUsers);
        }
        catch (Exception ex) { if (ReferenceEquals(_api, api)) StatusMessage = $"アクセス権付与失敗: {ex.Message}"; }
    }

    [RelayCommand]
    private async Task RevokeAccess(string targetUser)
    {
        var api = _api;
        if (api is null || SelectedVolume is null) return;
        try
        {
            // 共有 v2 の E2EE オーナーによる剥奪は GroupKey ローテーションで行う:
            // 新 epoch の GroupKey は remaining members（削除対象を除く）宛てのみ生成され、
            // 削除対象の鍵はサーバーからも除去される（rotate-group-key が ACL 剥奪込みで処理）。
            // revoke 前のデータを削除対象が回収済みの可能性は防げない点に注意。
            string volumeName = SelectedVolume.Name;
            bool revokedByRotation = false;
            if (SelectedVolume.IsE2ee
                && string.Equals(SelectedVolume.OwnerUser, Username, StringComparison.Ordinal))
            {
                var gki = await api.GetGroupKeyInfoAsync(SelectedVolume.Name);
                if (!ReferenceEquals(_api, api)) return;
                if (gki is not null && gki.KeyEpoch >= 1)
                {
                    await RotateGroupKeyV2Async(api, SelectedVolume.Name, gki, targetUser);
                    revokedByRotation = true;
                    StatusMessage = $"{targetUser} のアクセス権を剥奪し、GroupKey をローテーションしました（epoch {gki.KeyEpoch + 1}）。";
                }
            }

            if (!revokedByRotation)
            {
                await CistaNasApiClientVolumes.RevokeAccessAsync(api, SelectedVolume.Name, targetUser);
                StatusMessage = $"{targetUser} のアクセス権を剥奪しました。";
            }
            await RefreshVolumesAsync();
            var refreshed = Volumes.FirstOrDefault(v => v.Name == volumeName);
            if (refreshed is not null)
                AuthorizedUsers = new ObservableCollection<string>(refreshed.AuthorizedUsers);
        }
        catch (Exception ex) { if (ReferenceEquals(_api, api)) StatusMessage = $"アクセス権剥奪失敗: {ex.Message}"; }
    }

    /// <summary>
    /// 共有 v2: 新 GroupKey を生成して remaining members（targetUser を除く全メンバー）の公開鍵で
    /// ECIES ラップし、rotate-group-key で epoch を進める（targetUser の鍵エントリと ACL はサーバー側で
    /// 全削除される）。共有解除前のファイルは旧 epoch のまま読み取り専用で保持する。
    /// pin 不一致時は例外で中断（鍵の削除も行わない）。
    /// </summary>
    private async Task RotateGroupKeyV2Async(CistaNasApiClient api, string volumeName, E2eeGroupKeyInfo gki, string targetUser)
    {
        int currentEpoch = gki.KeyEpoch;
        int newEpoch = currentEpoch + 1;
        string volumeId = gki.VolumeId;

        // 現行 epoch の GroupKey を ECDH identity 秘密鍵（E2EE 共有パスワードから導出）で
        // アンラップして共有パスワードを確認する。秘密鍵は RAM 上のみ。
        var myWrap = gki.MyGroupKeys.FirstOrDefault(k => k.Epoch == currentEpoch)
            ?? throw new InvalidOperationException("自分宛ての現行 epoch GroupKey がありません。");
        bool myMlKem = CistaNAS.Shared.Crypto.V7IdentityKey.IsKem(myWrap.WrapType);
        byte[] privateKey = myMlKem ? Array.Empty<byte>() : await DeriveEcdhPrivateKeyAsync(api);
        byte[] privateSeed = myMlKem ? await DeriveMlKemPrivateSeedAsync(api) : Array.Empty<byte>();
        try
        {
            byte[] oldGroupKey = myMlKem
                ? E2eeV2.MlKemUnwrapGroupKey(myWrap.Nonce, myWrap.Ciphertext, myWrap.Tag,
                    myWrap.KemCiphertext!, privateSeed, volumeId, currentEpoch, Username!)
                : E2eeV2.EcdhUnwrapGroupKey(myWrap.Nonce, myWrap.Ciphertext, myWrap.Tag,
                    myWrap.EphemeralPublicKey!, privateKey, volumeId, currentEpoch, Username!);
            using var oldGroupKeyBuf = new SecureBuffer(oldGroupKey);

            // remaining members（削除対象を除く）の公開鍵を取得して pin 検証 → wrap 生成
            var members = (await api.GetMemberPublicKeysAsync(volumeName))
                .Where(m => !string.Equals(m.Username, targetUser, StringComparison.Ordinal))
                .ToList();
            if (members.Count == 0)
                throw new InvalidOperationException("remaining members がいません（自分宛ての wrap が少なくとも 1 つ必要です）。");

            byte[] newGroupKey = E2eeV2.GenerateGroupKey();
            try
            {
                var wraps = new Dictionary<string, GroupKeyWrapPayload>();
                foreach (var m in members)
                {
                    if (m.PublicKeyBase64 is null)
                        throw new InvalidOperationException($"ユーザー '{m.Username}' の公開鍵が未登録のため GroupKey をローテーションできません。");
                    byte[] pubRaw = Convert.FromBase64String(m.PublicKeyBase64);
                    if (CistaNasApiClient.IsGroupVolume(volumeName))
                        V7IdentityKey.RequireRecipient(m.Algorithm, pubRaw);
                    if (!VerifyOrCreatePin(m.Username, pubRaw))
                        throw new InvalidOperationException(
                            $"{m.Username} の暗号化公開鍵が以前確認したものから変更されています。サーバー侵害または鍵更新の可能性があります。操作を中断しました。");
                    if (CistaNAS.Shared.Crypto.V7IdentityKey.IsKem(m.Algorithm))
                    {
                        var w = E2eeV2.MlKemWrapGroupKey(newGroupKey, pubRaw, volumeId, newEpoch, m.Username);
                        wraps[m.Username] = new GroupKeyWrapPayload(m.Algorithm!,
                            w.Nonce, w.Ciphertext, w.Tag, KemCiphertext: w.KemCiphertext);
                    }
                    else
                    {
                        var w = E2eeV2.EcdhWrapGroupKey(newGroupKey, pubRaw, volumeId, newEpoch, m.Username);
                        wraps[m.Username] = new GroupKeyWrapPayload("ecdh",
                            w.Nonce, w.Ciphertext, w.Tag, EphemeralPublicKey: w.EphemeralPublicKey);
                    }
                }
                if (wraps.ContainsKey(targetUser))
                    throw new InvalidOperationException("削除対象ユーザー宛ての wrap が含まれています。");
                if (!wraps.ContainsKey(Username!))
                    throw new InvalidOperationException("自分宛ての wrap が含まれていません（オーナーは remaining members に含まれる必要があります）。");

                await api.RotateGroupKeyMixedAsync(volumeName, newEpoch, wraps, removedUsername: targetUser);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(newGroupKey);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privateKey);
            CryptographicOperations.ZeroMemory(privateSeed);
        }
    }

    [RelayCommand]
    private async Task GrantGroup()
    {
        var api = _api;
        if (api is null || SelectedVolume is null || string.IsNullOrWhiteSpace(GrantGroupName)) return;
        try
        {
            await CistaNasApiClientVolumes.GrantGroupAccessAsync(api, SelectedVolume.Name, GrantGroupName);
            StatusMessage = $"グループ {GrantGroupName} にアクセス権を付与しました。";
            GrantGroupName = "";
            await RefreshVolumesAsync();
            if (SelectedVolume is not null)
                AuthorizedGroups = new ObservableCollection<string>(SelectedVolume.AuthorizedGroups);
        }
        catch (Exception ex) { if (ReferenceEquals(_api, api)) StatusMessage = $"グループアクセス付与失敗: {ex.Message}"; }
    }

    [RelayCommand]
    private async Task RevokeGroup(string groupName)
    {
        var api = _api;
        if (api is null || SelectedVolume is null) return;
        try
        {
            await CistaNasApiClientVolumes.RevokeGroupAccessAsync(api, SelectedVolume.Name, groupName);
            StatusMessage = $"グループ {groupName} のアクセス権を剥奪しました。";
            await RefreshVolumesAsync();
            if (SelectedVolume is not null)
                AuthorizedGroups = new ObservableCollection<string>(SelectedVolume.AuthorizedGroups);
        }
        catch (Exception ex) { if (ReferenceEquals(_api, api)) StatusMessage = $"グループアクセス剥奪失敗: {ex.Message}"; }
    }

    [RelayCommand]
    private async Task EcdhGrant()
    {
        var api = _api;
        if (api is null || SelectedVolume is null || string.IsNullOrWhiteSpace(EcdhUsername)) return;
        IsBusy = true;
        try
        {
            string targetUser = EcdhUsername.Trim();

            // 相手の公開鍵を取得
            var recipientKey = await CistaNasApiClientE2eeExtensions.GetPublicKeyInfoAsync(api, targetUser);
            if (!ReferenceEquals(_api, api)) return;
            string? recipientPubKeyB64 = recipientKey?.PublicKey;
            if (recipientPubKeyB64 is null)
            {
                StatusMessage = "相手の公開鍵が登録されていません。";
                return;
            }
            byte[] recipientPubKeyRaw = Convert.FromBase64String(recipientPubKeyB64);
            if (CistaNasApiClient.IsGroupVolume(SelectedVolume.Name))
                V7IdentityKey.RequireRecipient(recipientKey?.Algorithm, recipientPubKeyRaw);

            // TOFU pin 検証: pin 未登録なら記録、不一致なら中断（自動的には新しい鍵を信頼しない）。
            if (!VerifyOrCreatePin(targetUser, recipientPubKeyRaw))
                return;

            // 共有 v2（GroupKey epoch 運用）: masterKey の代わりに現行 epoch GroupKey を
            // 新メンバーの公開鍵でラップする（rotation はしない — 追加メンバーは現行 epoch
            // 以降のデータのみ読める）。GroupKey の復号は ECDH 秘密鍵（DPAPI 保護）で行うため
            // パスワード不要。
            var gki = await api.GetGroupKeyInfoAsync(SelectedVolume.Name);
            if (!ReferenceEquals(_api, api)) return;
            if (gki is not null && gki.KeyEpoch >= 1)
            {
                var myWrap = gki.MyGroupKeys.FirstOrDefault(k => k.Epoch == gki.KeyEpoch)
                    ?? throw new InvalidOperationException("自分宛ての現行 epoch GroupKey がありません。");
                bool myMlKem = CistaNAS.Shared.Crypto.V7IdentityKey.IsKem(myWrap.WrapType);
                byte[] privateKey = myMlKem ? Array.Empty<byte>() : await DeriveEcdhPrivateKeyAsync(api);
                byte[] privateSeed = myMlKem ? await DeriveMlKemPrivateSeedAsync(api) : Array.Empty<byte>();
                try
                {
                    byte[] groupKey = myMlKem
                        ? E2eeV2.MlKemUnwrapGroupKey(myWrap.Nonce, myWrap.Ciphertext, myWrap.Tag,
                            myWrap.KemCiphertext!, privateSeed, gki.VolumeId, gki.KeyEpoch, Username!)
                        : E2eeV2.EcdhUnwrapGroupKey(myWrap.Nonce, myWrap.Ciphertext, myWrap.Tag,
                            myWrap.EphemeralPublicKey!, privateKey, gki.VolumeId, gki.KeyEpoch, Username!);
                    using var groupKeyBuf = new SecureBuffer(groupKey);
                    if (CistaNAS.Shared.Crypto.V7IdentityKey.IsKem(recipientKey?.Algorithm))
                    {
                        var (kem, nonce, ct, tag) = E2eeV2.MlKemWrapGroupKey(
                            groupKeyBuf.Buffer, recipientPubKeyRaw, gki.VolumeId, gki.KeyEpoch, targetUser);
                        await CistaNasApiClientE2eeExtensions.AddMlKemWrappedKeyAsync(api, SelectedVolume.Name, targetUser, nonce, ct, tag, kem, gki?.KeyEpoch ?? 0);
                    }
                    else
                    {
                        var (ephPubKey, nonce, ct, tag) = E2eeV2.EcdhWrapGroupKey(
                            groupKeyBuf.Buffer, recipientPubKeyRaw, gki.VolumeId, gki.KeyEpoch, targetUser);
                        await CistaNasApiClientE2eeExtensions.AddWrappedKeyAsync(api, SelectedVolume.Name, targetUser, nonce, ct, tag, ephPubKey, gki?.KeyEpoch ?? 0);
                    }
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(privateKey);
                    CryptographicOperations.ZeroMemory(privateSeed);
                }

                StatusMessage = $"{targetUser} に耐量子鍵交換で共有しました（共有 v2）。";
                EcdhUsername = "";
                await RefreshVolumesAsync();
                return;
            }

            // v1: 自分の wrapped key を取得してアンラップ（従来フロー）
            var wkInfo = await api.GetWrappedKeyAsync(SelectedVolume.Name, Username!);
            if (!ReferenceEquals(_api, api)) return;
            using var kekBuf = new SecureBuffer(E2eeCrypto.DeriveKek(Username!, GrantGranterPassword, wkInfo.KdfSalt, new KdfSpec(
                wkInfo.KdfAlgorithm, wkInfo.KdfIterations, wkInfo.KdfMemoryKiB, wkInfo.KdfParallelism, wkInfo.KdfTimeCost)));
            using var mkBuf = new SecureBuffer(E2eeCrypto.UnwrapMasterKey(wkInfo.WrappedNonce, wkInfo.WrappedCiphertext, wkInfo.WrappedTag, kekBuf.Buffer));

            if (CistaNAS.Shared.Crypto.V7IdentityKey.IsKem(recipientKey?.Algorithm))
            {
                var (kem, nonce, ct, tag) = E2eeCrypto.MlKemWrap(mkBuf.Buffer, recipientPubKeyRaw);
                await CistaNasApiClientE2eeExtensions.AddMlKemWrappedKeyAsync(api, SelectedVolume.Name, targetUser, nonce, ct, tag, kem, gki?.KeyEpoch ?? 0);
                StatusMessage = $"{targetUser} に耐量子鍵交換で共有しました。";
            }
            else
            {
                var (ephPubKeyV1, nonceV1, ctV1, tagV1) = E2eeCrypto.EcdhWrap(mkBuf.Buffer, recipientPubKeyRaw);
                await CistaNasApiClientE2eeExtensions.AddWrappedKeyAsync(api, SelectedVolume.Name, targetUser, nonceV1, ctV1, tagV1, ephPubKeyV1, gki?.KeyEpoch ?? 0);
                StatusMessage = $"{targetUser} に ECDH 共有しました。";
            }
            EcdhUsername = "";
            GrantGranterPassword = "";
            await RefreshVolumesAsync();
        }
        catch (Exception ex) { if (ReferenceEquals(_api, api)) StatusMessage = $"ECDH 共有失敗: {ex.Message}"; }
        finally { if (ReferenceEquals(_api, api)) IsBusy = false; }
    }

    /// <summary>
    /// TOFU pin 検証。pin 未登録なら fingerprint を記録して保存（初回使用）。
    /// 登録済みで fingerprint が一致しない場合は操作を中断して false を返す
    /// （自動的には新しい鍵を信頼しない。pin 更新は TrustNewKey コマンド = ユーザーの明示操作のみ）。
    /// pin はローカル（%APPDATA%）にのみ保存され、サーバーには送信されない。
    /// </summary>
    private bool VerifyOrCreatePin(string targetUser, byte[] recipientPubKeyRaw)
    {
        string fingerprint = E2eeV2.ComputeFingerprint(recipientPubKeyRaw);
        string? pinned = PublicKeyPinStore.GetPin(Username!, targetUser);
        if (pinned is null)
        {
            PublicKeyPinStore.SetPin(Username!, targetUser, fingerprint);
            return true;
        }
        if (!string.Equals(pinned, fingerprint, StringComparison.Ordinal))
        {
            StatusMessage = $"{targetUser} の暗号化公開鍵が以前確認したものから変更されています。" +
                "サーバー侵害または鍵更新の可能性があります。操作を中断しました。" +
                "本人確認のうえ「pin 更新」で明示的に再信頼してください。";
            return false;
        }
        return true;
    }

    /// <summary>pin 不一致検知後の明示的な pin 更新（新しい鍵を信頼する）。
    /// サーバーが現在公開している鍵を pin し直すのみで、中断した共有操作は自動再実行しない。</summary>
    [RelayCommand]
    private async Task TrustNewKey()
    {
        var api = _api;
        if (api is null || string.IsNullOrWhiteSpace(PinUsername)) return;
        try
        {
            string targetUser = PinUsername.Trim();
            string? pubKeyB64 = await CistaNasApiClientE2eeExtensions.GetPublicKeyAsync(api, targetUser);
            if (pubKeyB64 is null)
            {
                StatusMessage = $"{targetUser} の公開鍵が登録されていません。";
                return;
            }
            byte[] pubRaw = Convert.FromBase64String(pubKeyB64);
            PublicKeyPinStore.SetPin(Username!, targetUser, E2eeV2.ComputeFingerprint(pubRaw));
            StatusMessage = $"{targetUser} の公開鍵を再信頼しました（pin 更新）。";
            PinUsername = "";
        }
        catch (Exception ex) { if (ReferenceEquals(_api, api)) StatusMessage = $"pin 更新失敗: {ex.Message}"; }
    }

    // ================================================================
    // グループ
    // ================================================================

    [RelayCommand]
    private async Task RefreshGroupsAsync()
    {
        if (_api is null) return;
        try
        {
            var groups = await CistaNasApiClientGroups.ListGroupsAsync(_api);
            Groups = new ObservableCollection<GroupItem>(
                groups.Select(g => new GroupItem
                {
                    GroupName = g.GroupName,
                    Owner = g.OwnerUsername,
                    Members = g.Members,
                }));
        }
        catch (Exception ex) { StatusMessage = $"グループ取得失敗: {ex.Message}"; }
    }

    [RelayCommand]
    private async Task CreateGroup()
    {
        var api = _api;
        if (api is null || string.IsNullOrWhiteSpace(NewGroupName)) return;
        try
        {
            await CistaNasApiClientGroups.CreateGroupAsync(api, NewGroupName.Trim());
            NewGroupName = "";
            StatusMessage = "グループを作成しました。";
            await RefreshGroupsAsync();
        }
        catch (Exception ex) { if (ReferenceEquals(_api, api)) StatusMessage = $"グループ作成失敗: {ex.Message}"; }
    }

    [RelayCommand]
    private async Task DeleteGroup(string groupName)
    {
        var api = _api;
        if (api is null) return;
        try
        {
            await CistaNasApiClientGroups.DeleteGroupAsync(api, groupName);
            StatusMessage = $"グループ {groupName} を削除しました。";
            if (SelectedGroup?.GroupName == groupName) SelectedGroup = null;
            await RefreshGroupsAsync();
        }
        catch (Exception ex) { if (ReferenceEquals(_api, api)) StatusMessage = $"グループ削除失敗: {ex.Message}"; }
    }

    [RelayCommand]
    private async Task AddMember()
    {
        var api = _api;
        if (api is null || SelectedGroup is null || string.IsNullOrWhiteSpace(AddMemberName)) return;
        try
        {
            await CistaNasApiClientGroups.AddGroupMemberAsync(api, SelectedGroup.GroupName, AddMemberName.Trim());
            AddMemberName = "";
            await RefreshGroupsAsync();
            // 再選択
            var g = Groups.FirstOrDefault(g => g.GroupName == SelectedGroup.GroupName);
            if (g is not null) SelectedGroup = g;
        }
        catch (Exception ex) { if (ReferenceEquals(_api, api)) StatusMessage = $"メンバー追加失敗: {ex.Message}"; }
    }

    [RelayCommand]
    private async Task RemoveMember(string username)
    {
        var api = _api;
        if (api is null || SelectedGroup is null) return;
        try
        {
            await CistaNasApiClientGroups.RemoveGroupMemberAsync(api, SelectedGroup.GroupName, username);
            await RefreshGroupsAsync();
            var g = Groups.FirstOrDefault(g => g.GroupName == SelectedGroup?.GroupName);
            if (g is not null) SelectedGroup = g;
        }
        catch (Exception ex) { if (ReferenceEquals(_api, api)) StatusMessage = $"メンバー削除失敗: {ex.Message}"; }
    }

    // ================================================================
    // ユーザー管理 (admin)
    // ================================================================

    [RelayCommand]
    private async Task RefreshUsersAsync()
    {
        if (_api is null || !IsAdmin) return;
        try
        {
            var users = await CistaNasApiClientAccount.ListUsersAsync(_api);
            Users = new ObservableCollection<UserItem>(
                users.Select(u => new UserItem
                {
                    UserName = u.UserName,
                    Roles = u.Roles,
                }));
        }
        catch (Exception ex) { StatusMessage = $"ユーザー一覧取得失敗: {ex.Message}"; }
    }

    [RelayCommand]
    private async Task CreateUser()
    {
        var api = _api;
        if (api is null) return;
        try
        {
            await CistaNasApiClientAccount.CreateUserAsync(api, NewUserUsername.Trim(), NewUserPassword, NewUserRole);
            NewUserUsername = "";
            NewUserPassword = "";
            NewUserRole = "user";
            StatusMessage = "ユーザーを作成しました。";
            await RefreshUsersAsync();
        }
        catch (Exception ex) { if (ReferenceEquals(_api, api)) StatusMessage = $"ユーザー作成失敗: {ex.Message}"; }
    }

    [RelayCommand]
    private async Task DeleteUser(string username)
    {
        var api = _api;
        if (api is null) return;
        try
        {
            await CistaNasApiClientAccount.DeleteUserAsync(api, username);
            StatusMessage = $"ユーザー {username} を削除しました。";
            await RefreshUsersAsync();
        }
        catch (Exception ex) { if (ReferenceEquals(_api, api)) StatusMessage = $"ユーザー削除失敗: {ex.Message}"; }
    }

    // ================================================================
    // 設定
    // ================================================================

    [RelayCommand]
    private async Task ChangePassword()
    {
        var api = _api;
        if (api is null) return;
        if (NewPw != ConfirmPw)
        {
            StatusMessage = "新しいパスワードが一致しません。";
            return;
        }
        try
        {
            await CistaNasApiClientAuth.ChangePasswordAsync(api, CurrentPw, NewPw);
            StatusMessage = "パスワードを変更しました。";
            CurrentPw = "";
            NewPw = "";
            ConfirmPw = "";
        }
        catch (Exception ex) { if (ReferenceEquals(_api, api)) StatusMessage = $"パスワード変更失敗: {ex.Message}"; }
    }

    [RelayCommand]
    private async Task LoadEncryptionSettings()
    {
        if (_api is null) return;
        try
        {
            var settings = await CistaNasApiClientSettings.GetEncryptionSettingsAsync(_api);
            EncDefaultMode = settings.DefaultEncryptionMode;
            EncChunkSize = settings.E2eeChunkSize;
            EncKdfAlgorithm = settings.KdfAlgorithm;
            EncKdfIterations = settings.KdfIterations;
            EncKdfMemoryKiB = settings.KdfMemoryKiB;
            EncKdfTimeCost = settings.KdfTimeCost;
            EncKdfParallelism = settings.KdfParallelism;
            EncSectorSize = settings.SectorSize;
        }
        catch { }
    }

    [RelayCommand]
    private async Task SaveEncryptionSettings()
    {
        var api = _api;
        if (api is null) return;
        try
        {
            var settings = new EncryptionSettingsInfo
            {
                DefaultEncryptionMode = EncDefaultMode,
                E2eeChunkSize = EncChunkSize,
                KdfAlgorithm = EncKdfAlgorithm,
                KdfIterations = EncKdfIterations,
                KdfMemoryKiB = EncKdfMemoryKiB,
                KdfTimeCost = EncKdfTimeCost,
                KdfParallelism = EncKdfParallelism,
                SectorSize = EncSectorSize,
            };
            await CistaNasApiClientSettings.SaveEncryptionSettingsAsync(api, settings);
            StatusMessage = "暗号化設定を保存しました。";
        }
        catch (Exception ex) { if (ReferenceEquals(_api, api)) StatusMessage = $"設定保存失敗: {ex.Message}"; }
    }

    [RelayCommand]
    private async Task GenerateKeyPair()
    {
        var api = _api;
        if (api is null || string.IsNullOrWhiteSpace(Username)) return;
        IsBusy = true;
        try
        {
            // identity salt / KDF スペックをサーバーから取得（salt は非秘密）。
            // 共有機能が無効なアカウントでは ECDH セットアップ自体が不要。
            var setup = await api.GetIdentitySetupAsync();
            if (!ReferenceEquals(_api, api)) return;
            if (setup is null)
            {
                StatusMessage = "このアカウントでは共有機能が無効です。E2EE 共有のセットアップは不要です。";
                HasPublicKey = false;
                return;
            }

            if (string.IsNullOrEmpty(E2eePassword))
            {
                StatusMessage = "E2EE 共有パスワードを入力してください。";
                return;
            }
            byte[] publicKey;
            if (CistaNAS.Shared.Crypto.V7IdentityKey.IsKem(setup.Algorithm))
            {
                var pq = MlKemIdentityUnlock.DeriveVerified(Username!, E2eePassword, setup);
                publicKey = pq.PublicKey;
                CryptographicOperations.ZeroMemory(pq.PrivateSeed);
            }
            else
            {
                var ecdh = EcdhIdentityUnlock.DeriveVerified(Username!, E2eePassword, setup);
                publicKey = ecdh.PublicKey;
                CryptographicOperations.ZeroMemory(ecdh.PrivateKeySec1);
            }

            if (setup.PublicKey is null)
            {
                // 初回セットアップ: 公開鍵のみサーバーに登録（private key は送らない）
                await CistaNasApiClientE2eeExtensions.SetMyPublicKeyAsync(api, publicKey);
                StatusMessage = CistaNAS.Shared.Crypto.V7IdentityKey.IsKem(setup.Algorithm)
                    ? "耐量子 KEM による E2EE 共有をセットアップしました。"
                    : "E2EE 共有をセットアップしました。";
            }
            else
            {
                // DeriveVerified が既存公開鍵との一致を確認済み → 同一 identity が復元できている
                StatusMessage = "E2EE 共有パスワードを確認しました。同一 identity を再導出できています。";
            }

            HasPublicKey = true;
            CheckLegacyKeyFiles();
        }
        catch (Exception ex) { if (ReferenceEquals(_api, api)) StatusMessage = $"E2EE 共有セットアップ失敗: {ex.Message}"; }
        finally { if (ReferenceEquals(_api, api)) IsBusy = false; }
    }

    /// <summary>旧バージョンが残した ECDH 秘密鍵ファイル（DPAPI 保護）を検出して警告を立てる。</summary>
    private void CheckLegacyKeyFiles()
    {
        var files = LegacyEcdhKeyCleanup.DetectLegacyKeyFiles();
        LegacyKeyFileCount = files.Length;
        HasLegacyKeyFiles = files.Length > 0;
        if (HasLegacyKeyFiles)
        {
            StatusMessage =
                "E2EE 共有鍵の保存方式が変更されました。旧バージョンの秘密鍵ファイルが残っています。「旧鍵ファイルを削除」で cleanup してください。";
        }
    }

    [RelayCommand]
    private void CleanupLegacyKeys()
    {
        int deleted = LegacyEcdhKeyCleanup.DeleteLegacyKeyFiles();
        CheckLegacyKeyFiles();
        StatusMessage = deleted > 0
            ? $"旧 ECDH 秘密鍵ファイルを {deleted} 件削除しました。"
            : "削除対象の旧 ECDH 秘密鍵ファイルはありません。";
    }

    /// <summary>
    /// E2EE 共有パスワードから決定論的に ECDH identity 秘密鍵（SEC1）を導出する。
    /// サーバー登録済み公開鍵と照合し、不一致（パスワード誤り）時は例外で中止する。
    /// 戻り値は秘密情報のため、呼び出し側は使用後に zeroize すること（永続化しない）。
    /// </summary>
    private async Task<byte[]> DeriveEcdhPrivateKeyAsync(CistaNasApiClient api)
    {
        EnsureCurrentSession(api);
        if (string.IsNullOrEmpty(E2eePassword))
            throw new InvalidOperationException("E2EE 共有パスワードを入力してください（設定タブで入力できます）。");
        var setup = await api.GetIdentitySetupAsync()
            ?? throw new InvalidOperationException("このアカウントでは共有機能が無効です。");
        EnsureCurrentSession(api);
        var (_, privateKey) = EcdhIdentityUnlock.DeriveVerified(Username!, E2eePassword, setup);
        return privateKey;
    }

    private async Task<byte[]> DeriveMlKemPrivateSeedAsync(CistaNasApiClient api)
    {
        EnsureCurrentSession(api);
        if (string.IsNullOrEmpty(E2eePassword))
            throw new InvalidOperationException("E2EE 共有パスワードを入力してください。");
        var setup = await api.GetIdentitySetupAsync()
            ?? throw new InvalidOperationException("このアカウントでは共有機能が無効です。");
        EnsureCurrentSession(api);
        return MlKemIdentityUnlock.DeriveVerified(Username!, E2eePassword, setup).PrivateSeed;
    }

    [RelayCommand]
    private async Task CheckPublicKey()
    {
        if (_api is null) return;
        try
        {
            var pubKey = await CistaNasApiClientE2eeExtensions.GetPublicKeyAsync(_api, Username!);
            HasPublicKey = pubKey is not null;
        }
        catch { HasPublicKey = false; }
    }

    // ================================================================
    // 招待
    // ================================================================

    [RelayCommand]
    private async Task CreateInvitation()
    {
        var api = _api;
        if (api is null || string.IsNullOrWhiteSpace(InviteTargetUsername)) return;
        try
        {
            var invitationId = await CistaNasApiClientInvitations.CreateInvitationAsync(api, InviteTargetUsername.Trim());
            InvitationResult = $"招待 ID: {invitationId}";
            StatusMessage = "招待を作成しました。";
            InviteTargetUsername = "";
        }
        catch (Exception ex) { if (ReferenceEquals(_api, api)) StatusMessage = $"招待作成失敗: {ex.Message}"; }
    }

    // ================================================================
    // タブ切替時のデータロード
    // ================================================================

    partial void OnSelectedTabIndexChanged(int value)
    {
        if (!IsLoggedIn || _api is null) return;
        _ = LoadTabDataAsync(value);
    }

    private async Task LoadTabDataAsync(int tabIndex)
    {
        try
        {
            switch (tabIndex)
            {
                case 0: await RefreshVolumesAsync(); break;
                case 1: await RefreshGroupsAsync(); break;
                case 2: await RefreshUsersAsync(); break;
                case 3:
                    await LoadEncryptionSettings();
                    await CheckPublicKey();
                    break;
            }
        }
        catch { }
    }
}

// ---- UI 用データクラス ----

public class GroupItem
{
    public required string GroupName { get; init; }
    public required string Owner { get; init; }
    public List<string> Members { get; set; } = [];
    public bool IsOwner(string username) => Owner == username;
}

public class UserItem
{
    public required string UserName { get; init; }
    public List<string> Roles { get; set; } = [];
    public string RoleText => Roles.FirstOrDefault() ?? "user";
}

public class InvitationItem
{
    public required string InvitationId { get; init; }
    public required string InviterUsername { get; init; }
    public required string TargetUsername { get; init; }
    public DateTimeOffset CreatedAt { get; init; }
}
