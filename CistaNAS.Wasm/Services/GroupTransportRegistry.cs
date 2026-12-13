namespace CistaNAS.Wasm.Services;

/// <summary>グループボリュームの通信は V7 に限定する。</summary>
internal static class GroupTransportRegistry
{
    private const string Prefix = "group__";

    public static bool IsGroupVolume(string volumeName)
        => volumeName.StartsWith(Prefix, StringComparison.Ordinal)
            && volumeName.Length > Prefix.Length;

    public static bool IsV7(string volumeName)
        => IsGroupVolume(volumeName);

    public static string GetGroupName(string volumeName)
        => IsGroupVolume(volumeName)
            ? volumeName[Prefix.Length..]
            : throw new ArgumentException("グループボリューム名が必要です。", nameof(volumeName));

    public static string GroupRoute(string volumeName, string groupOperation, string legacyOperation)
    {
        if (!IsGroupVolume(volumeName))
            return $"/api/v1/e2ee/{Uri.EscapeDataString(volumeName)}/{legacyOperation}";
        return $"/api/v7/groups/{Uri.EscapeDataString(GetGroupName(volumeName))}/{groupOperation}";
    }
}
