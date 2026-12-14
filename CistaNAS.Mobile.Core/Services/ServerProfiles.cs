using System.Text.Json;
using System.Text.Json.Serialization;
using CistaNAS.Mobile.Core.Abstractions;

namespace CistaNAS.Mobile.Core.Services;

public sealed record ServerProfile(string Name, string Url);

/// <summary>Only profile labels and canonical origins are persisted, never account details.</summary>
internal sealed partial class ServerProfiles
{
    internal sealed record Snapshot(ServerProfile[] Profiles, string? SelectedUrl);

    [JsonSerializable(typeof(Snapshot))]
    internal sealed partial class SnapshotJson : JsonSerializerContext;
    private readonly IAppSettings _settings;
    private readonly List<ServerProfile> _profiles;
    public IReadOnlyList<ServerProfile> Items => _profiles;
    public string? SelectedUrl { get; private set; }

    public ServerProfiles(IAppSettings settings)
    {
        _settings = settings;
        _profiles = [];
        if (settings.ServerProfilesJson is not { } json)
        {
            var legacy = settings.ServerUrl;
            if (TryNormalize(legacy, out var legacyUrl))
            {
                _profiles.Add(new("以前の接続先", legacyUrl));
                SelectedUrl = legacyUrl;
            }
            // Consume the legacy slot even when it contains an unsupported URL.
            // Only sanitized profiles (or an empty list) may survive migration.
            if (legacy is not null)
                Save();

            return;
        }

        Snapshot? snapshot;
        try { snapshot = JsonSerializer.Deserialize(json, SnapshotJson.Default.Snapshot); }
        catch (JsonException) { return; }
        if (snapshot?.Profiles is null) return;
        foreach (var item in snapshot.Profiles)
        {
            if (item is not null && !string.IsNullOrWhiteSpace(item.Name) && TryNormalize(item.Url, out var url)
                && !_profiles.Exists(p => p.Url == url))
                _profiles.Add(new(item.Name, url));
        }

        SelectedUrl = _profiles.Exists(p => p.Url == snapshot.SelectedUrl) ? snapshot.SelectedUrl : null;
    }

    public ServerProfile Put(string name, string url, string? originalUrl)
    {
        name = name.Trim();
        if (name.Length == 0) name = new Uri(url).Authority;
        if (name.Length > 80) throw new ArgumentException("接続先の名前は80文字以内にしてください。");

        int index = _profiles.FindIndex(p => p.Url == originalUrl);
        int duplicate = _profiles.FindIndex(p => p.Url == url);
        if (duplicate >= 0 && index >= 0 && duplicate != index)
            throw new ArgumentException("そのアドレスはすでに別の接続先として保存されています。");

        if (index < 0 && duplicate >= 0)
            throw new ArgumentException("そのアドレスはすでに保存されています。保存済みの一覧から選んでください。");
        var profile = new ServerProfile(name, url);
        if (index < 0) _profiles.Add(profile);
        else _profiles[index] = profile;
        if (originalUrl is not null && SelectedUrl == originalUrl) SelectedUrl = url;
        return profile;
    }

    public void Select(string url) => SelectedUrl = url;

    public void Remove(string url)
    {
        _profiles.RemoveAll(p => p.Url == url);
        if (SelectedUrl == url) SelectedUrl = null;
        Save();
    }

    public void Save()
    {
        _settings.ServerProfilesJson = JsonSerializer.Serialize(new Snapshot(_profiles.ToArray(), SelectedUrl), SnapshotJson.Default.Snapshot);
        _settings.Save();
    }

    internal static bool TryNormalize(string? input, out string url)
    {
        url = "";
        if (string.IsNullOrWhiteSpace(input)) return false;
        string value = input.Trim();
        int schemeEnd = value.IndexOf("://", StringComparison.Ordinal);
        if (schemeEnd < 0 || value.Any(c => char.IsWhiteSpace(c) || char.IsControl(c))) return false;
        string authority = value[(schemeEnd + 3)..];
        if (authority.EndsWith('/')) authority = authority[..^1];
        // Check the original authority before Uri can normalize path segments such as "/./".
        if (authority.Length == 0 || authority.IndexOfAny(['/', '\\', '?', '#', '@', '%']) >= 0) return false;
        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri)
            || (uri.Scheme != "http" && uri.Scheme != "https") || string.IsNullOrEmpty(uri.Host))
            return false;

        var builder = new UriBuilder(uri.Scheme, uri.IdnHost, uri.IsDefaultPort ? -1 : uri.Port);
        url = builder.Uri.GetLeftPart(UriPartial.Authority);
        return true;
    }
}
