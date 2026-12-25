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
        // An already migrated installation no longer needs the legacy value.
        if (Prefs.Contains("server_profiles_v1") && Prefs.Contains("server_url"))
            Apply("server_url", null);
    }

    public string? ServerUrl => Prefs.GetString("server_url", null);

    public string? ServerProfilesJson
    {
        get => Prefs.GetString("server_profiles_v1", null);
        set
        {
            if (value is null)
            {
                Apply("server_profiles_v1", null);
                return;
            }

            using ISharedPreferencesEditor editor = Prefs.Edit()!;
            editor.PutString("server_profiles_v1", value);
            editor.Remove("server_url");
            editor.Apply();
        }
    }

    public string? PreviewLimitsJson
    {
        get => Prefs.GetString("preview_limits_v1", null);
        set
        {
            using var editor = Prefs.Edit()!;
            editor.PutString("preview_limits_v1", value);
            if (!editor.Commit()) throw new IOException("設定を保存できませんでした。");
        }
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
