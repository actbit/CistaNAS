using System.Security.Cryptography;
using System.Text;
using Avalonia;
using Avalonia.Automation.Peers;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Themes.Fluent;
using Avalonia.VisualTree;
using CistaNAS.Client.Security;
using CistaNAS.Client.Services;
using CistaNAS.Client.ViewModels;
using CistaNAS.Client.Views;
using CistaNAS.Shared.Crypto.V8;

internal sealed class GuiFixture(Func<Func<V8PinnedFileReader, byte[], string, Task>, Task> run) : Application
{
    internal static int Start(Func<Func<V8PinnedFileReader, byte[], string, Task>, Task> run)
        => AppBuilder.Configure(() => new GuiFixture(run)).UsePlatformDetect().StartWithClassicDesktopLifetime([]);
    public override void Initialize() => Styles.Add(new FluentTheme());
    public override void OnFrameworkInitializationCompleted()
    {
        var life = (IClassicDesktopStyleApplicationLifetime)ApplicationLifetime!;
        life.ShutdownMode=ShutdownMode.OnExplicitShutdown;
        var shell = new Window { Title="Isolated verified recipient fixture", Width=520, Height=320 };
        life.MainWindow = shell;
        shell.Opened += async (_,_) =>
        {
            int result=1;
            try { await run(Display); result=0; }
            catch (Exception e) { Console.Error.WriteLine(e); }
            finally { life.Shutdown(result); }
        };
        base.OnFrameworkInitializationCompleted();
    }
    private static void Check(bool ok,string why) { if (!ok) throw new InvalidOperationException(why); }
    private async Task Display(V8PinnedFileReader reader,byte[] expected,string verifiedName)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(35));
        var source = new Entry(RemoteFilePreviewService.OpenPinnedV8Preview(reader),expected, verifiedName);
        using var owned = source.Content;
        var model = new FilePreviewViewModel(source);
        var view = new FilePreviewWindow { DataContext=model };
        try
        {
            view.Show();
            await Await(() => view.IsVisible && view.TryGetPlatformHandle()?.Handle is { } h && h!=IntPtr.Zero
                && model.Items.Count==1,timeout.Token);
            Check(model.Items.Single().Name==verifiedName && source.OpenCount==0,"visible independently verified file name");
            view.GetVisualDescendants().OfType<ListBox>().Single().SelectedIndex=0;
            var open=view.GetVisualDescendants().OfType<Button>().Single(b=>b.Content is "開く");
            Check(open.IsEffectivelyVisible&&open.IsEffectivelyEnabled,"visible Open button");
            new ButtonAutomationPeer(open).Invoke();
            string text = Encoding.UTF8.GetString(expected);
            await Await(()=>view.GetVisualDescendants().OfType<TextBox>().Any(x=>x.IsEffectivelyVisible
                &&x.IsReadOnly&&x.Text==text),timeout.Token);
            Check(model.Text==text&&source.OpenCount==1&&source.ObservedSha!=null,"text and exact independent SHA");
            view.Close();
            Check(string.IsNullOrEmpty(model.Text)&&!source.Content.CanRead,"visible close clears the model and disposes the reader");
            Console.WriteLine($"NATIVE_V8_VERIFIED_GUI platform={(OperatingSystem.IsMacOS() ? "macOS" : "Linux-X11")} name={verifiedName} bytes={expected.Length} SHA256={source.ObservedSha} opened-visible-readonly-and-closed");
        }
        finally { if (view.IsVisible) view.Close(); }
    }
    private static async Task Await(Func<bool> condition,CancellationToken ct)
    { while(!condition()) await Task.Delay(25,ct); }
    private sealed class Entry(Stream content,byte[] expected,string name): IMountedFilePreviewService, IDisposable
    {
        internal Stream Content => content;
        public void Dispose() => Content.Dispose();
        internal int OpenCount { get; private set; }
        internal string? ObservedSha { get; private set; }
        public Task<PreviewEntry[]> ListAsync(string relative,CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested(); Check(relative.Length==0,"root only");
            return Task.FromResult<PreviewEntry[]>([new(name,name,false)]);
        }
        public async Task<SecureBuffer> ReadAsync(string relative,CancellationToken ct)
        {
            Check(relative==name&&++OpenCount==1&&Content.Length==expected.Length,"read exact selected file once");
            var bytes=new SecureBuffer(new byte[expected.Length]);
            try
            {
                await Content.ReadExactlyAsync(bytes.Buffer,ct);
                Check(SHA256.HashData(bytes.Buffer).SequenceEqual(SHA256.HashData(expected)),"independent complete SHA");
                Check(await Content.ReadAsync(new byte[1],ct)==0,"EOF");
                ObservedSha=Convert.ToHexString(SHA256.HashData(bytes.Buffer));
                return bytes;
            }
            catch { bytes.Dispose(); throw; }
        }
    }
}
