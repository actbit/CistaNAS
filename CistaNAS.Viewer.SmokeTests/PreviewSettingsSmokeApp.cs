using Avalonia;
using Avalonia.Automation.Peers;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Themes.Fluent;
using Avalonia.VisualTree;
using CistaNAS.Client.Services;
using CistaNAS.Client.Views;
using CistaNAS.Shared.Media;

namespace CistaNAS.Viewer.SmokeTests;

public sealed class PreviewSettingsSmokeApp : Application
{
    public static int Run() => AppBuilder.Configure<PreviewSettingsSmokeApp>().UsePlatformDetect()
        .StartWithClassicDesktopLifetime([]);
    public override void Initialize() => Styles.Add(new FluentTheme());
    public override void OnFrameworkInitializationCompleted()
    {
        var desktop = (IClassicDesktopStyleApplicationLifetime)ApplicationLifetime!;
        desktop.ShutdownMode = ShutdownMode.OnExplicitShutdown;
        string dir = Path.Combine(Path.GetTempPath(), "cistanas-preview-smoke-" + Guid.NewGuid());
        string path = Path.Combine(dir, "settings.json");
        var settings = new DesktopPreviewSettings(path);
        var window = new PreviewSettingsWindow(settings);
        desktop.MainWindow = window;
        window.Opened += async (_, _) =>
        {
            int code = 1;
            try
            {
                await Task.Delay(100);
                if (window.TryGetPlatformHandle()?.Handle is not { } handle || handle == IntPtr.Zero) throw new InvalidOperationException("native window");
                var boxes = window.GetVisualDescendants().OfType<TextBox>().ToArray();
                if (boxes.Length != 4) throw new InvalidOperationException("settings inputs");
                void Click(string label)
                {
                    var button = window.GetVisualDescendants().OfType<Button>().Single(b => Equals(b.Content, label));
                    new ButtonAutomationPeer(button).Invoke();
                }
                boxes[0].Text = "18"; boxes[1].Text = "64"; boxes[2].Text = "512"; boxes[3].Text = "128";
                Click("保存");
                await Task.Delay(100);
                var expected = new BufferedPreviewLimits(18, 64, 512, 128);
                if (settings.MemoryBudget.Limits != expected || new DesktopPreviewSettings(path).MemoryBudget.Limits != expected)
                    throw new InvalidOperationException("save");
                boxes[3].Text = "-1";
                Click("保存");
                await Task.Delay(100);
                if (new DesktopPreviewSettings(path).MemoryBudget.Limits != expected)
                    throw new InvalidOperationException("invalid input changed settings");
                Click("既定値に戻す");
                await Task.Delay(100);
                if (new DesktopPreviewSettings(path).MemoryBudget.Limits != BufferedPreviewLimits.DesktopDefault)
                    throw new InvalidOperationException("reset");
                Console.WriteLine("DESKTOP_PREVIEW_SETTINGS_UI_SAVE_INVALID_RESET_PASS");
                code = 0;
            }
            catch (Exception ex) { Console.Error.WriteLine(ex); }
            finally
            {
                window.Close();
                if (Directory.Exists(dir)) Directory.Delete(dir, true);
                desktop.Shutdown(code);
            }
        };
        base.OnFrameworkInitializationCompleted();
    }
}
