using System.Collections.Concurrent;

namespace CistaNAS.Wasm.Services;

/// <summary>一覧・作成・マウント応答からグループ通信方式を共有する SPA 内レジストリ。</summary>
internal static class GroupTransportRegistry
{
    private const string Prefix = "group__";
    private static readonly ConcurrentDictionary<string, bool> Versions = new(StringComparer.Ordinal);

    public static bool IsGroupVolume(string volumeName)
        => volumeName.StartsWith(Prefix, StringComparison.Ordinal)
            && volumeName.Length > Prefix.Length;

    public static bool IsV6(string volumeName)
        => IsGroupVolume(volumeName)
            && Versions.TryGetValue(volumeName, out bool isV6) && isV6;

    public static bool IsV5(string volumeName)
        => IsGroupVolume(volumeName) && !IsV6(volumeName);

    public static void Clear() => Versions.Clear();

    public static string GetGroupName(string volumeName)
        => IsGroupVolume(volumeName)
            ? volumeName[Prefix.Length..]
            : throw new ArgumentException("グループボリューム名が必要です。", nameof(volumeName));

    public static void Register(string volumeName, bool isV6)
    {
        if (IsGroupVolume(volumeName)) Versions[volumeName] = isV6;
    }

    public static string GroupRoute(string volumeName, string groupOperation, string legacyOperation)
    {
        if (!IsGroupVolume(volumeName))
            return $"/api/v1/e2ee/{Uri.EscapeDataString(volumeName)}/{legacyOperation}";
        string version = IsV6(volumeName) ? "v6" : "v5";
        return $"/api/{version}/groups/{Uri.EscapeDataString(GetGroupName(volumeName))}/{groupOperation}";
    }
}
