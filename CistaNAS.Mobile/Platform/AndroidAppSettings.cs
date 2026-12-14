using Android.Content;
using CistaNAS.Mobile.Core.Abstractions;

namespace CistaNAS.Mobile.Platform;

/// <summary>SharedPreferences には接続先の名前とURLだけを保存する。</summary>
public sealed class AndroidAppSettings : IAppSettings
{
    private const string PrefsName = "cistanas_settings";

    private static ISharedPreferences Prefs =>
        Application.Context.GetSharedPreferences(PrefsName, FileCreationMode.Private)!;

    public AndroidAppSettings()
    {
        if (Prefs.Contains("username")) Apply("username", null);
    }

    public string? ServerUrl => Prefs.GetString("server_url", null);

    public string? ServerProfilesJson
    {
        get => Prefs.GetString("server_profiles_v1", null);
        set => Apply("server_profiles_v1", value);
    }

    public string? Username { get; set; }

    private static void Apply(string key, string? value)
    {
        using ISharedPreferencesEditor editor = Prefs.Edit()!;
        if (value is null) editor.Remove(key);
        else editor.PutString(key, value);
        editor.Apply();
    }

    public void Save() { /* 各 setter が即時保存するため no-op */ }
}
