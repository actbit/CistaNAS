using Avalonia;
using CistaNAS.Client.Services;

namespace CistaNAS.Client;

class Program
{
    [STAThread]
    static void Main(string[] args)
    {
        DesktopVideoRuntime.PrepareWindowing();
        BuildAvaloniaApp().StartWithClassicDesktopLifetime(args);
    }

    static AppBuilder BuildAvaloniaApp()
        => AppBuilder.Configure<App>()
            .UsePlatformDetect()
            .LogToTrace();
}
