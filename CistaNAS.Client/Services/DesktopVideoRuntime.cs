using System.Runtime.InteropServices;
using Avalonia.Platform;
using LibVLCSharp.Shared;

namespace CistaNAS.Client.Services;

internal static class DesktopVideoRuntime
{
    private const string MacLibraryDirectory = "/Applications/VLC.app/Contents/MacOS/lib";
    private const string MacPluginDirectory = "/Applications/VLC.app/Contents/MacOS/plugins";
    private static bool _x11Ready;

    // Xlib threading must be initialized before Avalonia or LibVLC opens a display.
    internal static void PrepareWindowing()
    {
        if (!OperatingSystem.IsLinux()) return;
        try { _x11Ready = XInitThreads() != 0; }
        catch (DllNotFoundException) { }
    }

    internal static LibVLC Create(params string[] extraOptions)
    {
        if (OperatingSystem.IsMacOS())
        {
            if (!File.Exists(Path.Combine(MacLibraryDirectory, "libvlc.dylib")))
                throw new InvalidOperationException("動画の再生には /Applications に VLC 3 が必要です。");
            if (string.IsNullOrEmpty(Environment.GetEnvironmentVariable("VLC_PLUGIN_PATH")))
                Environment.SetEnvironmentVariable("VLC_PLUGIN_PATH", MacPluginDirectory);
            Core.Initialize(MacLibraryDirectory);
        }
        else if (OperatingSystem.IsLinux())
        {
            try { Core.Initialize(); }
            catch (VLCException ex)
            {
                throw new InvalidOperationException("動画の再生には LibVLC 3 と VLC のデコーダーが必要です。", ex);
            }
        }
        else Core.Initialize();

        string[] options = ["--no-video-title-show", "--no-spu", "--no-plugins-cache",
            "--input-repeat=0", "--no-metadata-network-access", ..extraOptions];
        return new LibVLC(options);
    }

    internal static void AttachSurface(MediaPlayer player, IPlatformHandle surface)
    {
        if (OperatingSystem.IsWindows()) player.Hwnd = surface.Handle;
        else if (OperatingSystem.IsMacOS()) player.NsObject = surface.Handle;
        else if (OperatingSystem.IsLinux() && _x11Ready && surface.HandleDescriptor == "XID")
            player.XWindow = unchecked((uint)surface.Handle);
        else
            throw new PlatformNotSupportedException("Linux の動画表示には X11 または XWayland が必要です。");
    }

    // Keep the native view alive if the Avalonia host detaches while LibVLC unwinds.
    [DllImport("/usr/lib/libobjc.A.dylib", EntryPoint = "objc_retain")]
    internal static extern nint RetainMacView(nint view);
    [DllImport("/usr/lib/libobjc.A.dylib", EntryPoint = "objc_release")]
    internal static extern void ReleaseMacView(nint view);

    [DllImport("libX11.so.6")]
    private static extern int XInitThreads();
}
