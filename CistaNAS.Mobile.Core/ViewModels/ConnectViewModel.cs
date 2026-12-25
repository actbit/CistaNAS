using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using CistaNAS.Client.Api;
using CistaNAS.Mobile.Core.Services;

namespace CistaNAS.Mobile.Core.ViewModels;

/// <summary>名前付きの接続先を管理し、対象サーバーの認証画面を開く。</summary>
public sealed partial class ConnectViewModel : SessionViewModelBase
{
    private readonly AppServices _app;
    private readonly ServerProfiles _profiles;
    public ObservableCollection<ServerProfile> Profiles { get; } = [];

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasSelectedProfile))]
    private ServerProfile? _selectedProfile;

    [ObservableProperty]
    private string _profileName = "";

    [ObservableProperty]
    private string _serverUrl = "";

    public bool HasSelectedProfile => SelectedProfile is not null;
    public override string Title => "サーバーに接続";

    public ConnectViewModel(AppServices app)
    {
        _app = app;
        _profiles = new(app.Settings);
        ReloadProfiles(_profiles.SelectedUrl);
    }

    partial void OnSelectedProfileChanged(ServerProfile? value)
    {
        ProfileName = value?.Name ?? "";
        ServerUrl = value?.Url ?? "";
        Error = null;
    }

    [RelayCommand]
    private void NewProfile()
    {
        if (IsBusy) return;
        SelectedProfile = null;
        ProfileName = ServerUrl = "";
        Error = null;
    }

    [RelayCommand]
    private void SaveProfile()
    {
        if (IsBusy) return;
        Error = null;
        try
        {
            string url = ValidateUrl();
            var profile = _profiles.Put(ProfileName, url, SelectedProfile?.Url);
            _profiles.Select(profile.Url);
            _profiles.Save();
            ReloadProfiles(profile.Url);
        }
        catch (ArgumentException ex) { Error = ex.Message; }
    }

    [RelayCommand]
    private void RemoveProfile()
    {
        if (IsBusy || SelectedProfile is not { } selected) return;
        _profiles.Remove(selected.Url);
        ReloadProfiles(_profiles.SelectedUrl);
    }

    [RelayCommand]
    private Task ConnectAsync(CancellationToken ct) => RunSessionBusyAsync(async () =>
    {
        string server = ValidateUrl(), name = ProfileName;
        string? originalUrl = SelectedProfile?.Url;
        _app.ClearSession();
        _app.Session.ConfigureServer(server);
        using var operation = BeginOperation(_app, ct);
        bool hasUsers = await _app.Session.Api.HasUsersAsync(operation.Cancellation);
        operation.Commit(() =>
        {
            var profile = _profiles.Put(name, server, originalUrl);
            _profiles.Select(profile.Url);
            _profiles.Save();
            ReloadProfiles(profile.Url);
            _app.Navigation.NavigateTo(hasUsers ? new LoginViewModel(_app) : new SetupViewModel(_app));
        });
    });

    [RelayCommand]
    private void OpenPreviewSettings() => _app.Navigation.NavigateTo(new PreviewSettingsViewModel(_app));

    private string ValidateUrl() => ServerProfiles.TryNormalize(ServerUrl, out string url)
        ? url : throw new ArgumentException("http:// または https:// で始まるサーバーのアドレスを入力してください。パスや認証情報は指定できません。");

    private void ReloadProfiles(string? selectedUrl)
    {
        SelectedProfile = null;
        Profiles.Clear();
        foreach (var profile in _profiles.Items) Profiles.Add(profile);
        SelectedProfile = Profiles.FirstOrDefault(p => p.Url == selectedUrl);
    }

    protected override string FriendlyError(Exception ex) =>
        ex is HttpRequestException ? "サーバーに接続できません。URL とネットワークを確認してください。" : ex.Message;
}
