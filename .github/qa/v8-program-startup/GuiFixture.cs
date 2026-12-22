using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Avalonia;
using Avalonia.Automation.Peers;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Themes.Fluent;
using Avalonia.VisualTree;
using CistaNAS.Client.Api;
using CistaNAS.Client.ViewModels;
using CistaNAS.Client.Views;
using CistaNAS.Shared.Crypto.V8;

internal sealed class NormalReceivedGui(string rootPath) : Application
{
    static readonly Uri Origin=new("https://localhost:25443/");
    X509Certificate2? _ca;
    internal static int Start(string path)=>AppBuilder.Configure(()=>new NormalReceivedGui(path)).UsePlatformDetect().StartWithClassicDesktopLifetime([]);
    public override void Initialize()=>Styles.Add(new FluentTheme());
    private HttpClientHandler Handler()
{
    var handler = CistaNasV8SigningIdentityClient.CreateWireHandler();
    handler.ServerCertificateCustomValidationCallback = (request, leaf, _, status) =>
    {
        if (request.RequestUri?.GetLeftPart(UriPartial.Authority) != Origin.GetLeftPart(UriPartial.Authority)
            || leaf is null
            || (status & ~SslPolicyErrors.RemoteCertificateChainErrors) != SslPolicyErrors.None) return false;
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(_ca!);
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck; // fixture's one-day local CA only
        return chain.Build(leaf);
    };
    return handler;
}

    public override void OnFrameworkInitializationCompleted()
    {
        _ca=X509CertificateLoader.LoadCertificateFromFile(Path.Combine(rootPath,"ca.pem"));
        var life=(IClassicDesktopStyleApplicationLifetime)ApplicationLifetime!;
        life.ShutdownMode=ShutdownMode.OnExplicitShutdown;
        var vm=new MainViewModel(uri=>new HttpClient(Handler()) { BaseAddress=uri },
            () => Task.CompletedTask, connectV8:(uri,token)=>new(uri,token,Handler()));
        var main=new MainWindow { DataContext=vm };
        life.MainWindow=main;
        main.Opened+=async (_,_) =>
        {
            int code=1;
            try { await Exercise(main,vm,life); code=0; }
            catch(Exception e) { Console.Error.WriteLine(e); }
            finally { life.Shutdown(code); _ca.Dispose(); }
        };
        base.OnFrameworkInitializationCompleted();
    }
    async Task Exercise(MainWindow main, MainViewModel vm,IClassicDesktopStyleApplicationLifetime life)
    {
        static void Check(bool ok,string label) { if(!ok) throw new InvalidOperationException(label); }
        using var timer=new CancellationTokenSource(TimeSpan.FromSeconds(85));
        async Task Wait(Func<bool> condition,string label)
        {
            while(!condition()) { if(timer.IsCancellationRequested) throw new TimeoutException(label); await Task.Delay(25,timer.Token); }
        }
        static Button Button(Window w,string label)=>w.GetVisualDescendants().OfType<Button>().Single(x=>x.Content as string==label);
        static void Click(Window w,string label)
        {
            var b=Button(w,label); Check(b.IsEffectivelyEnabled&&b.IsEffectivelyVisible,label);
            new ButtonAutomationPeer(b).Invoke();
        }
        using var data=JsonDocument.Parse(File.ReadAllText(Path.Combine(rootPath,"public.json")));
        var js=new JsonSerializerOptions(JsonSerializerDefaults.Web);
        var root=data.RootElement;
        var self=root.GetProperty("receiverCard").Deserialize<V8ContactIdentityCard>(js)!;
        var owner=root.GetProperty("ownerCard").Deserialize<V8ContactIdentityCard>(js)!;
        string pass=Environment.GetEnvironmentVariable("QA_SLOT")!;
        vm.ServerUrl=Origin.AbsoluteUri; vm.Username="admin"; vm.Password=Environment.GetEnvironmentVariable("QA_ACCOUNT")!;
        Click(main,"接続確認");
        await Wait(()=>!vm.IsBusy&&Button(main,"ログイン").IsEffectivelyVisible,"login control");
        Click(main,"ログイン");
        await Wait(()=>vm.CanManageV8ReceiverSlots&&Button(main,"V8 受信ボリューム").IsEffectivelyVisible,"login capability");
        Click(main,"V8 受信ボリューム");
        await Wait(()=>life.Windows.OfType<V8ReceivedSharesWindow>().Any(),"normal dialog");
        var d=life.Windows.OfType<V8ReceivedSharesWindow>().Single();
        await Wait(()=>d.IsVisible&&d.TryGetPlatformHandle()?.Handle is { } h && h!=IntPtr.Zero,"visible native dialog");
        TextBox Field(string id)=>d.FindControl<TextBox>(id)!;
        var v=d.FindControl<ListBox>("VolumeRows")!; var f=d.FindControl<ListBox>("FileRows")!;
        var status=d.FindControl<TextBlock>("PreviewStatus")!; var t=d.FindControl<TextBlock>("PreviewText")!;
        Field("Deployment").Text=self.DeploymentId.ToString("D"); Field("SelfId").Text=self.UserId;
        Field("SelfFingerprint").Text=self.Fingerprint; Field("SlotId").Text=root.GetProperty("slotId").GetGuid().ToString("D");
        Click(d,"受信候補を更新");
        await Wait(()=>v.Items.Count==1&&v.IsEffectivelyEnabled,"received candidate");
        v.SelectedIndex=0; Field("OwnerId").Text=owner.UserId; Field("OwnerFingerprint").Text=owner.Fingerprint;
        Field("OwnerCard").Text=JsonSerializer.Serialize(owner,js);
        Click(d,"選んだ候補の署名を照合");
        const string names="署名済みのファイル名を表示", open="署名を照合してテキストを開く";
        await Wait(()=>Button(d,names).IsEffectivelyVisible&&Button(d,names).IsEffectivelyEnabled,"owner certification");
        Check(f.Items.Count==0,"nothing before manual unlock");
        Field("NamespacePassword").Text="wrong-generated-fixture-only";
        Click(d,names);
        await Wait(()=>status.Text?.Contains("名前を表示できません",StringComparison.Ordinal)==true&&Button(d,names).IsEffectivelyEnabled,"wrong manual unlock");
        Check(f.Items.Count==0&&string.IsNullOrEmpty(Field("NamespacePassword").Text),"clear rejected input");
        Field("NamespacePassword").Text=pass; Click(d,names);
        await Wait(()=>f.Items.Count==1&&f.IsEffectivelyEnabled,"verified names");
        Check(f.Items[0]?.ToString()=="verified-native-platform.txt"&&string.IsNullOrEmpty(Field("NamespacePassword").Text),"verified exact name");
        f.SelectedIndex=0; Check(string.IsNullOrEmpty(Field("PreviewPassword").Text),"password not remembered");
        Field("PreviewPassword").Text=pass; Click(d,open);
        await Wait(()=>t.IsEffectivelyVisible&&!string.IsNullOrEmpty(t.Text),"visible text");
        byte[] expect=Enumerable.Range(0,4133).Select(i=>(byte)(i%76==75?'\n':'A'+i%26)).ToArray();
        byte[] actual=Encoding.UTF8.GetBytes(t.Text!);
        Check(actual.Length==expect.Length&&SHA256.HashData(actual).SequenceEqual(SHA256.HashData(expect)),"visible full SHA");
        Check(string.IsNullOrEmpty(Field("PreviewPassword").Text),"preview password cleared");
        f.SelectedIndex=-1;
        Check(!t.IsEffectivelyVisible&&string.IsNullOrEmpty(t.Text),"selection cleared preview");
        f.SelectedIndex=0;
        var session=vm.CurrentV8ReceiverSession!;
        var scope=session.State;
        var vault=await session.Client.GetVaultConsentAsync(scope.DeploymentId,scope.UserId);
        Check(vault is { Enabled:false },"per-user default OFF preserved");
        var enabled=await session.Client.SetAndVerifyVaultConsentAsync(vault!,true);
        Check(enabled is { Enabled:true },"explicit fixture vault opt-in");
        byte[] master=Encoding.UTF8.GetBytes(Environment.GetEnvironmentVariable("QA_VAULT")!);
        byte[] saved=Encoding.UTF8.GetBytes(pass);
        var slot=root.GetProperty("slotId").GetGuid();
        const string useVault="保管庫を解錠してテキストを開く";
        try
        {
            Check(await session.Client.SaveVaultEntryAsync(enabled!,master,new(V8VaultSecretKind.Slot,Guid.NewGuid(),saved),false)
                ==V8VaultEnvelopeWrite.Written,"fixture unrelated slot entry saved");
            Field("NamedVaultPassphrase").Text=Encoding.UTF8.GetString(master); Click(d,useVault);
            await Wait(()=>status.Text?.Contains("保管庫から開けません",StringComparison.Ordinal)==true
                &&Button(d,useVault).IsEffectivelyEnabled,"unrelated saved slot does not unlock selection");
            Check(!t.IsEffectivelyVisible&&string.IsNullOrEmpty(Field("NamedVaultPassphrase").Text)
                &&string.IsNullOrEmpty(Field("PreviewPassword").Text),"wrong target clears both inputs and body");
            Check(await session.Client.SaveVaultEntryAsync(enabled!,master,new(V8VaultSecretKind.Slot,slot,saved),false)
                ==V8VaultEnvelopeWrite.Written,"fixture current exact slot saved");
            f.SelectedIndex=-1; f.SelectedIndex=0;
            Check(string.IsNullOrEmpty(status.Text),"previous refusal removed before different attempt");
            Field("NamedVaultPassphrase").Text="wrong-only-fixture-passphrase"; Click(d,useVault);
            await Wait(()=>status.Text?.Contains("保管庫から開けません",StringComparison.Ordinal)==true
                &&string.IsNullOrEmpty(Field("NamedVaultPassphrase").Text)
                &&Button(d,useVault).IsEffectivelyEnabled,"wrong manual vault password refuses exact slot");
            Check(!t.IsEffectivelyVisible,"wrong password rendered no plaintext");
            Field("NamedVaultPassphrase").Text=Encoding.UTF8.GetString(master); Click(d,useVault);
            await Wait(()=>t.IsEffectivelyVisible,"explicit exact saved slot text");
            Check(t.Text is { } content && SHA256.HashData(Encoding.UTF8.GetBytes(content)).SequenceEqual(SHA256.HashData(expect)),
                "vault opened exact full bytes");
            Check(string.IsNullOrEmpty(Field("NamedVaultPassphrase").Text)
                &&string.IsNullOrEmpty(Field("PreviewPassword").Text),"neither password retained/displayed");
        }
        finally { CryptographicOperations.ZeroMemory(master); CryptographicOperations.ZeroMemory(saved); }
        await vm.LogoutCommand.ExecuteAsync(null);
        await Wait(()=>!d.IsVisible&&!vm.IsLoggedIn,"logout closed modal");
        Check(string.IsNullOrEmpty(t.Text)&&f.Items.Count==0&&string.IsNullOrEmpty(Field("PreviewPassword").Text),"logout removed names and text");
        Console.WriteLine($"V8_MAIN_RECEIVED_VAULT_REAL_GUI platform={(OperatingSystem.IsWindows()?"Windows-Win32":OperatingSystem.IsMacOS()?"macOS":"Linux-X11")} bytes={actual.Length} sha={Convert.ToHexString(SHA256.HashData(actual))} manual-exact-saved-slot-default-off-wrong-target-wrong-password-selection-and-logout");
    }
}
