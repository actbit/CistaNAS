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

internal sealed class NormalReceivedGui(string rootPath, bool ownerPhase) : Application
{
    static readonly Uri Origin=new("https://localhost:25443/");
    X509Certificate2? _ca;
    internal static int Start(string path, bool ownerPhase)=>AppBuilder.Configure(()=>new NormalReceivedGui(path,ownerPhase)).UsePlatformDetect().StartWithClassicDesktopLifetime([]);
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
            try { if(ownerPhase) await Owner(main,vm,life); else await Exercise(main,vm,life); code=0; }
            catch(Exception e) { Console.Error.WriteLine(e); }
            finally { life.Shutdown(code); _ca.Dispose(); }
        };
        base.OnFrameworkInitializationCompleted();
    }
    async Task Owner(MainWindow main, MainViewModel vm,IClassicDesktopStyleApplicationLifetime life)
    {
        static void Check(bool ok,string label) { if(!ok) throw new InvalidOperationException(label); }
        using var timer=new CancellationTokenSource(TimeSpan.FromSeconds(100));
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
        static TextBox Field(Window w,string id)=>w.FindControl<TextBox>(id)!;
        using var data=JsonDocument.Parse(File.ReadAllText(Path.Combine(rootPath,"public.json")));
        var js=new JsonSerializerOptions(JsonSerializerDefaults.Web);
        var record=data.RootElement;
        var self=record.GetProperty("ownerCard").Deserialize<V8ContactIdentityCard>(js)!;
        var recipient=record.GetProperty("receiverCard").Deserialize<V8ContactIdentityCard>(js)!;
        var slot=record.GetProperty("slotId").GetGuid();
        string password=Environment.GetEnvironmentVariable("QA_VOLUME")!;
        string signing=Environment.GetEnvironmentVariable("QA_OWNER_COMM")!;
        vm.ServerUrl=Origin.AbsoluteUri; vm.Username="fixture-owner"; vm.Password=Environment.GetEnvironmentVariable("QA_OWNER_ACCOUNT")!;
        Click(main,"接続確認");
        await Wait(()=>!vm.IsBusy&&Button(main,"ログイン").IsEffectivelyVisible,"owner login control");
        Click(main,"ログイン");
        await Wait(()=>vm.CanManageV8OwnerVolumes&&Button(main,"V8 所有ボリューム").IsEffectivelyVisible,"owner capability");
        Click(main,"V8 所有ボリューム");
        await Wait(()=>life.Windows.OfType<V8OwnerVolumesWindow>().Any(),"normal owner dialog");
        var d=life.Windows.OfType<V8OwnerVolumesWindow>().Single();
        await Wait(()=>d.IsVisible&&d.TryGetPlatformHandle()?.Handle is { } h && h!=IntPtr.Zero,"native owner dialog");
        var v=d.FindControl<ListBox>("VolumeIds")!; var status=d.FindControl<TextBlock>("Status")!;
        Field(d,"Deployment").Text=self.DeploymentId.ToString("D"); Field(d,"Fingerprint").Text=self.Fingerprint;
        Click(d,"署名指紋を照合");
        await Wait(()=>d.FindControl<StackPanel>("OwnerActions")!.IsEffectivelyVisible
            &&Button(d,"新規作成を準備").IsEffectivelyEnabled,"independent self pin");
        Check(v.Items.Count==0,"no preexisting fixture owner volume");
        Field(d,"NewPassword").Text=password; Field(d,"ConfirmPassword").Text=password;
        Click(d,"新規作成を準備");
        await Wait(()=>Button(d,"確認して作成").IsEffectivelyEnabled,"prepared volume");
        Check(string.IsNullOrEmpty(Field(d,"NewPassword").Text),"creation input cleared");
        Click(d,"確認して作成");
        await Wait(()=>status.Text?.Contains("作成と読み戻しを確認",StringComparison.Ordinal)==true&&v.SelectedItem is Guid,"created volume observed");
        var created=(Guid)v.SelectedItem!;
        Click(d,"選択したボリュームにファイルを追加");
        await Wait(()=>life.Windows.OfType<V8OwnerSaveWindow>().Any(),"normal save dialog");
        var save=life.Windows.OfType<V8OwnerSaveWindow>().Single();
        await Wait(()=>save.IsVisible&&save.TryGetPlatformHandle()?.Handle is { } h&&h!=IntPtr.Zero,"native save dialog");
        Check(string.IsNullOrEmpty(Field(save,"VolumePassword").Text)&&string.IsNullOrEmpty(Field(save,"SigningPassword").Text),"save does not inherit a password");
        Field(save,"VolumePassword").Text=password; Field(save,"SigningPassword").Text=signing;
        Click(save,"ファイルを選択して準備（未送信）");
        File.WriteAllText(Path.Combine(rootPath,"picker-open"),"ready");
        var saveStatus=save.FindControl<TextBlock>("Status")!;
        await Wait(()=>Button(save,"確認してファイルを保存").IsEffectivelyEnabled
            || saveStatus.Text is { Length: > 0 } failure && (failure.Contains("失敗")||failure.Contains("取り消し")||failure.Contains("利用できません")),
            "selected native file and prepared locally");
        Check(Button(save,"確認してファイルを保存").IsEffectivelyEnabled,"native picker/save outcome: "+saveStatus.Text);
        Check(string.IsNullOrEmpty(Field(save,"VolumePassword").Text)&&string.IsNullOrEmpty(Field(save,"SigningPassword").Text),"save input cleared");
        Click(save,"確認してファイルを保存");
        await Wait(()=>save.FindControl<TextBlock>("Status")!.Text?.Contains("共有用署名の保存を確認",StringComparison.Ordinal)==true,"signed file committed");
        Field(save,"VolumePassword").Text=password;
        Click(save,"署名付きファイル一覧を表示");
        var files=save.FindControl<ListBox>("ExistingFiles")!;
        await Wait(()=>files.IsEffectivelyVisible&&files.Items.Count==1,"owner signed namespace listed");
        Check(files.Items[0]?.ToString()?.Contains("verified-native-platform.txt（世代 1）")==true,"stable path and prior generation");
        files.SelectedIndex=0;
        Field(save,"VolumePassword").Text="generated wrong password"; Field(save,"SigningPassword").Text=signing;
        Click(save,"選択した既存ファイルの置換を準備（未送信）");
        await Wait(()=>saveStatus.Text?.Contains("準備に失敗",StringComparison.Ordinal)==true,"failed local prepare");
        Check(!Button(save,"確認してファイルを保存").IsEffectivelyEnabled,"failed prepare cannot send");
        Field(save,"VolumePassword").Text=password; Field(save,"SigningPassword").Text=signing;
        Click(save,"選択した既存ファイルの置換を準備（未送信）");
        File.WriteAllText(Path.Combine(rootPath,"replace-picker-open"),"ready");
        await Wait(()=>Button(save,"確認してファイルを保存").IsEffectivelyEnabled,"actual replacement source picker");
        var summary=save.FindControl<SelectableTextBlock>("Prepared")!.Text!;
        Check(summary.Contains("verified-native-platform.txt",StringComparison.Ordinal)
            && summary.Contains("replacement-source.txt",StringComparison.Ordinal)
            && summary.Contains("名前は変わりません",StringComparison.Ordinal),"explicit path and source distinct");
        Click(save,"確認してファイルを保存");
        await Wait(()=>saveStatus.Text?.Contains("名前を変えずに置換しました。verified-native-platform.txt、世代: 2",StringComparison.Ordinal)==true,"replacement committed");
        Console.WriteLine("V8_REAL_DESKTOP_EXISTING_REPLACE_CONFIRMED_G2_SAME_NAME");
        save.Close();
        await Wait(()=>Button(d,"選択したボリュームを共有").IsEffectivelyEnabled,"selected owner share available");
        Click(d,"選択したボリュームを共有");
        await Wait(()=>life.Windows.OfType<V8OwnerShareWindow>().Any(),"normal mounted share dialog");
        var share=life.Windows.OfType<V8OwnerShareWindow>().Single();
        await Wait(()=>share.IsVisible&&share.TryGetPlatformHandle()?.Handle is { } h&&h!=IntPtr.Zero,"native share dialog");
        Check(Field(share,"VolumeId").IsReadOnly&&Field(share,"VolumeId").Text==created.ToString("D")
            &&Field(share,"SelfFingerprint").IsReadOnly&&Field(share,"SelfFingerprint").Text==self.Fingerprint,
            "share pins owner to exact already selected volume");
        Check(string.IsNullOrEmpty(Field(share,"VolumePassword").Text)&&string.IsNullOrEmpty(Field(share,"CommunicationPassword").Text),"share never inherits password");
        Field(share,"SlotId").Text=slot.ToString("D");
        Field(share,"RecipientId").Text=recipient.UserId;
        Field(share,"RecipientFingerprint").Text=recipient.Fingerprint;
        Field(share,"VolumePassword").Text=password; Field(share,"CommunicationPassword").Text=signing;
        Click(share,"共有を準備（未送信）");
        await Wait(()=>Button(share,"確認して共有を送信").IsEffectivelyEnabled,"offline slot and independent pin verified");
        Check(string.IsNullOrEmpty(Field(share,"VolumePassword").Text)&&string.IsNullOrEmpty(Field(share,"CommunicationPassword").Text),"share inputs clear after explicit prepare");
        Click(share,"確認して共有を送信");
        await Wait(()=>share.FindControl<TextBlock>("Status")!.Text?.Contains("共有を送信しました",StringComparison.Ordinal)==true,"ordinary signed share result");
        share.Close(); d.Close();
        await vm.LogoutCommand.ExecuteAsync(null);
        await Wait(()=>!vm.IsLoggedIn,"owner logged out before recipient");
        Console.WriteLine($"V8_MAIN_OWNER_STORAGE_SAVE_SHARE_REAL_GUI platform={(OperatingSystem.IsMacOS()?"macOS":"Linux-X11")} created-signed-save-native-picker-manual-passwords-offline-recipient");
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
        byte[] expect=Enumerable.Range(0,4133).Select(i=>(byte)(i%76==75?'\n':'A'+i%26)).Reverse().ToArray();
        byte[] actual=Encoding.UTF8.GetBytes(t.Text!);
        Check(actual.Length==expect.Length&&SHA256.HashData(actual).SequenceEqual(SHA256.HashData(expect)),"visible full SHA");
        Check(string.IsNullOrEmpty(Field("PreviewPassword").Text),"preview password cleared");
        f.SelectedIndex=-1;
        Check(!t.IsEffectivelyVisible&&string.IsNullOrEmpty(t.Text),"selection cleared preview");
        f.SelectedIndex=0; Field("PreviewPassword").Text=pass; Click(d,open);
        await Wait(()=>t.IsEffectivelyVisible,"second ordinary open");
        await vm.LogoutCommand.ExecuteAsync(null);
        await Wait(()=>!d.IsVisible&&!vm.IsLoggedIn,"logout closed modal");
        Check(string.IsNullOrEmpty(t.Text)&&f.Items.Count==0&&string.IsNullOrEmpty(Field("PreviewPassword").Text),"logout removed names and text");
        Console.WriteLine($"V8_MAIN_RETURNING_RECIPIENT_REAL_GUI platform={(OperatingSystem.IsMacOS()?"macOS":"Linux-X11")} bytes={actual.Length} sha={Convert.ToHexString(SHA256.HashData(actual))} manual-verified-name-open-selection-and-logout");
    }
}
