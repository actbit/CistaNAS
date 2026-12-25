using CistaNAS.Shared.Media;

namespace CistaNAS.Client.Services;

/// <summary>Only non-secret local RAM settings are persisted, separately from account settings.</summary>
public sealed class DesktopPreviewSettings
{
    private readonly string _path;
    private readonly object _gate = new();
    public static DesktopPreviewSettings Default { get; } = new(Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "CistaNAS", "preview-limits.json"));
    public static BufferedPreviewBudget Budget => Default.MemoryBudget;
    public BufferedPreviewBudget MemoryBudget { get; }

    public DesktopPreviewSettings(string path)
    {
        _path = Path.GetFullPath(path);
        MemoryBudget = new(Load());
    }

    private BufferedPreviewLimits Load()
    {
        try { return BufferedPreviewLimits.Load(File.ReadAllText(_path), BufferedPreviewLimits.DesktopDefault); }
        catch (IOException) { return BufferedPreviewLimits.DesktopDefault; }
        catch (UnauthorizedAccessException) { return BufferedPreviewLimits.DesktopDefault; }
    }

    public void Save(BufferedPreviewLimits limits)
    {
        string json = limits.Serialize();
        lock (_gate)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
            string temp = _path + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                File.WriteAllText(temp, json);
                File.Move(temp, _path, overwrite: true);
                MemoryBudget.SetLimits(limits);
            }
            finally { if (File.Exists(temp)) File.Delete(temp); }
        }
    }
}
