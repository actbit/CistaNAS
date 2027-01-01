using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.RegularExpressions;
using Avalonia;
using Avalonia.Automation.Peers;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Media.Imaging;
using Avalonia.Styling;
using Avalonia.Themes.Fluent;
using Avalonia.VisualTree;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Client.Api;
using CistaNAS.Client.ViewModels;
using CistaNAS.Client.Views;

namespace CistaNAS.Viewer.SmokeTests;

// Real native windows, actual Program child processes and synthetic fixtures.
// The file source is injected only in the direct save-dialog check; the normal
// home -> owner -> save route itself is exercised with its real namespace UI.
// No user certificate store, external endpoint, global settings or real data.
public sealed class NativeV8FirstSetupSmokeApp : Application
{
    private static string _run = "", _program = "", _hook = "";
    private const string Username = "qa-native-first-setup";
    private const string Login = "Synthetic-Native-Setup-91!";
    private const string Phrase = "synthetic native setup signing phrase";
    private const string Volume = "synthetic native independent volume phrase";
    private const string BodyName = "native-setup-fixture.bin";
    private const string DirectoryName = "native-setup-folder";

    internal static int Run(string dedicatedParent, string program, string hook)
    {
        if (!Path.IsPathFullyQualified(dedicatedParent) || !Directory.Exists(dedicatedParent)
            || !Path.IsPathFullyQualified(program) || !File.Exists(program) || Path.GetFileName(program) != "CistaNAS.Web.dll"
            || OperatingSystem.IsWindows() && (!Path.IsPathFullyQualified(hook) || !File.Exists(hook)
                || Path.GetFileName(hook) != "CistaNAS.StorageTests.dll"))
            throw new ArgumentException("Use the isolated test parent and exact built Program and fixture stop hook.");
        _run = Path.Combine(Path.GetFullPath(dedicatedParent), "native-v8-setup-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_run);
        _program = Path.GetFullPath(program); _hook = hook;
        Console.WriteLine("V8_NATIVE_FIRST_SETUP_RUN=" + _run);
        return AppBuilder.Configure<NativeV8FirstSetupSmokeApp>()
            .UsePlatformDetect().StartWithClassicDesktopLifetime([]);
    }

    public override void Initialize()
    {
        Styles.Add(new FluentTheme());
        RequestedThemeVariant = ThemeVariant.Light;
    }

    public override void OnFrameworkInitializationCompleted()
    {
        var desktop = (IClassicDesktopStyleApplicationLifetime)ApplicationLifetime!;
        desktop.ShutdownMode = ShutdownMode.OnExplicitShutdown;
        var owner = new Window { Title = "CistaNAS V8 setup native smoke", Width = 420, Height = 140 };
        desktop.MainWindow = owner;
        owner.Opened += async (_, _) =>
        {
            int exit = 1;
            try { await VerifyAsync(owner); exit = 0; }
            catch (Exception e) { Console.Error.WriteLine(e); }
            finally { owner.Close(); desktop.Shutdown(exit); }
        };
        base.OnFrameworkInitializationCompleted();
    }

    private static async Task VerifyAsync(Window smokeOwner)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(8));
        var ct = deadline.Token;
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=127.0.0.1", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder(); san.AddIpAddress(IPAddress.Loopback);
        req.CertificateExtensions.Add(san.Build());
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.1") }, true));
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-2), DateTimeOffset.UtcNow.AddHours(1));
        string certPath = Path.Combine(_run, "synthetic-server.pfx"), certPassword = Guid.NewGuid().ToString("N");
        File.WriteAllBytes(certPath, cert.Export(X509ContentType.Pfx, certPassword));
        byte[] certHash = SHA256.HashData(cert.RawData);
        int port;
        using (var listener = new TcpListener(IPAddress.Loopback, 0))
        { listener.Start(); port = ((IPEndPoint)listener.LocalEndpoint).Port; listener.Stop(); }
        var origin = new Uri($"https://127.0.0.1:{port}/");
        string data = Path.Combine(_run, "legacy"), backup = Path.Combine(_run, "pairs");
        string body = Path.Combine(_run, BodyName);
        byte[] pattern = Enumerable.Range(0, 1048589).Select(i => (byte)(i * 29 + 11)).ToArray();
        await File.WriteAllBytesAsync(body, pattern, ct);
        string expectedSha = Convert.ToHexString(SHA256.HashData(pattern));
        CryptographicOperations.ZeroMemory(pattern);
        HttpClientHandler Trust() => new()
        {
            AllowAutoRedirect = false, UseCookies = false,
            ServerCertificateCustomValidationCallback = (request, presented, _, errors) =>
                request.RequestUri is { } uri && uri.Scheme == origin.Scheme && uri.Host == origin.Host && uri.Port == origin.Port
                && presented is not null && (errors & SslPolicyErrors.RemoteCertificateNameMismatch) == 0
                && CryptographicOperations.FixedTimeEquals(SHA256.HashData(presented.RawData), certHash),
        };
        HttpClient Connect(Uri uri) => new(Trust()) { BaseAddress = uri, Timeout = TimeSpan.FromSeconds(30) };
        var vm = new MainViewModel(Connect, unmountAll: () => Task.CompletedTask,
            connectE2eeWrites: Connect, connectV8: (uri, token) => new(uri, token, Trust()), connectV8SetupLogin: Connect)
        { ServerUrl = origin.AbsoluteUri };
        var main = new MainWindow { DataContext = vm, Width = 1000, Height = 700 };
        ProgramChild? child = null;
        string deployment = "", stableOwner = "", pin = "", volumeId = "", fileId = "";
        try
        {
            child = await StartAsync("stage1", true, null);
            main.Show();
            await Until(() => main.IsVisible && main.TryGetPlatformHandle()?.Handle is { } h && h != IntPtr.Zero, "native main", ct);
            Click(main, "MainConnect");
            await Until(() => !vm.HasUsers && !vm.IsBusy, "fresh account setup", ct);
            Capture(main, "01-account-entry");
            Text(main, "MainSetupUsername", Username); Text(main, "MainSetupPassword", Login); Text(main, "MainSetupConfirmPassword", Login);
            Click(main, "MainSetup");
            await Until(() => vm.IsLoggedIn && vm.CanStartV8FirstSetup && !vm.IsBusy, "real account creation and setup entry", ct);
            Require(vm.SetupPassword == "" && vm.SetupConfirmPassword == "", "initial account password input cleared immediately");
            Require(!Find<TabItem>(main, "MainSettingsTab").IsVisible, "restricted first setup settings hidden");
            Require(!Find<Button>(main, "MainV8OwnerVolumes").IsVisible, "ordinary writes not exposed before setup");
            Capture(main, "02-first-setup-entry");
            Click(main, "MainV8FirstSetup");
            var dialog = await Owned<V8FirstSetupWindow>(main, ct);
            Capture(dialog, "03-signing-entry");
            Text(dialog, "Communication", Phrase); Text(dialog, "CommunicationRepeat", Phrase);
            Click(dialog, "Prepare");
            await Until(() => Find<StackPanel>(dialog, "IndependentConfirmation").IsVisible, "public signing draft", ct);
            Require(Read(dialog, "Communication") == "" && Read(dialog, "CommunicationRepeat") == "", "stage1 inputs cleared");
            deployment = Read(dialog, "Deployment"); stableOwner = Read(dialog, "Owner");
            pin = Read(dialog, "Fingerprint"); volumeId = Read(dialog, "VolumeId");
            Require(Guid.TryParse(deployment, out _) && Guid.TryParse(volumeId, out _) && pin.Length == 64 && stableOwner.Length > 0, "complete public setup identity");
            Capture(dialog, "04-public-fingerprint");
            Text(dialog, "ConfirmedFingerprint", pin == new string('A', 64) ? new string('B', 64) : new string('A', 64));
            Click(dialog, "Create");
            await Until(() => Find<TextBlock>(dialog, "Result").Text?.Contains("一致しません") == true, "wrong fingerprint refused", ct);
            var first = vm.CurrentV8FirstSetupSession ?? throw new InvalidDataException("setup session missing");
            Require((await first.Client.GetOwnAsync(ct)) is { Enrollment: null }, "no enrollment persisted before independent pin");
            Console.WriteLine("V8_NATIVE_FIRST_SETUP_WRONG_PIN_REFUSED_UNENROLLED");
            string setupConfig = Read(dialog, "SetupConfiguration");
            await child.StopAsync(ct); await child.DisposeAsync(); child = null;
            child = await StartAsync("stage2", false, setupConfig);
            // The actual setup dialog retains its RAM draft while the exact
            // same origin is restarted with the independently supplied pin.
            Text(dialog, "ConfirmedFingerprint", pin);
            Text(dialog, "LoginPassword", Login); Text(dialog, "SigningPassword", Phrase);
            Text(dialog, "UnlockPassword", Phrase); Text(dialog, "UnlockRepeat", Phrase);
            Click(dialog, "Create");
            await Until(() => Find<TextBlock>(dialog, "Result").Text?.Contains("異なるボリューム") == true, "equal signing and volume password refused", ct);
            Require((await first.Client.GetOwnAsync(ct)) is { Enrollment: null }, "equal password refusal leaves identity unenrolled");
            Console.WriteLine("V8_NATIVE_FIRST_SETUP_EQUAL_PASSPHRASE_REFUSED");
            Text(dialog, "LoginPassword", Login); Text(dialog, "SigningPassword", Phrase);
            Text(dialog, "UnlockPassword", Volume); Text(dialog, "UnlockRepeat", Volume);
            Click(dialog, "Create");
            await Until(() => Find<StackPanel>(dialog, "Completed").IsVisible, "real signed creation and readback", ct);
            Require(Read(dialog, "LoginPassword") == "" && Read(dialog, "SigningPassword") == ""
                && Read(dialog, "UnlockPassword") == "" && Read(dialog, "UnlockRepeat") == "", "stage2 inputs cleared");
            string normalConfig = Read(dialog, "NormalConfiguration");
            Require(normalConfig.Contains(volumeId, StringComparison.Ordinal) && normalConfig.Contains(pin, StringComparison.Ordinal), "ordinary configuration exact");
            Capture(dialog, "05-signed-readback");
            Click(dialog, "Done");
            await Until(() => !vm.IsLoggedIn && !vm.CanStartV8FirstSetup, "setup logout", ct);
            Require(vm.Password == "" && vm.SetupPassword == "" && vm.SetupConfirmPassword == "", "setup logout clears passwords");
            await child.StopAsync(ct); await child.DisposeAsync(); child = null;
            Require(Directory.GetDirectories(backup).Length == 1, "initial independent pair present");
            child = await StartAsync("normal", false, normalConfig);
            Text(main, "MainUsername", Username); Text(main, "MainPassword", Login);
            Click(main, "MainLogin");
            await Until(() => vm.IsLoggedIn && vm.CanManageV8OwnerVolumes && !vm.IsBusy, "ordinary login", ct);
            Require(!vm.CanStartV8FirstSetup && vm.IsV8DefaultCreation, "ordinary default V8, not setup mode");
            Capture(main, "06-ordinary-home");
            Click(main, "MainV8OwnerVolumes");
            var owners = await Owned<V8OwnerVolumesWindow>(main, ct);
            Text(owners, "Deployment", deployment); Text(owners, "Fingerprint", pin);
            Click(owners, "Verify");
            var ids = Find<ListBox>(owners, "VolumeIds");
            var id = Guid.Parse(volumeId);
            await Until(() => ids.Items.Cast<object>().Any(x => x is Guid g && g == id), "verified normal volume list", ct);
            ids.SelectedItem = id;
            await Until(() => Find<Button>(owners, "OpenSave").IsEnabled, "ordinary write entry is enabled", ct);
            Capture(owners, "07-ordinary-volume");
            Click(owners, "OpenSave");
            var actualSave = await Owned<V8OwnerSaveWindow>(owners, ct);
            Require(Find<StackPanel>(actualSave, "NormalActions").IsVisible, "ordinary writable namespace operations");
            Text(actualSave, "VolumePassword", Volume); Text(actualSave, "SigningPassword", Phrase);
            Text(actualSave, "NamespaceDestination", DirectoryName);
            Click(actualSave, "PrepareDirectory");
            await Until(() => Find<Button>(actualSave, "ConfirmNamespace").IsEnabled, "prepared native directory create", ct);
            Click(actualSave, "ConfirmNamespace");
            await Until(() => Find<TextBlock>(actualSave, "Status").Text?.Contains("操作を確認しました") == true, "native ordinary directory created", ct);
            Capture(actualSave, "08-native-directory-confirmed");
            actualSave.Close();
            // Exercise the same real native save dialog with a deterministic
            // source; this is not a claim about the OS file picker.
            var current = vm.CurrentV8OwnerSession ?? throw new InvalidDataException("normal session missing");
            var own = current.State;
            var login = current.Client.BindOwnerVolumes(own, Guid.Parse(deployment), new(stableOwner, pin));
            var selected = await current.Client.ReadOwnOwnerVolumeAsync(login, id, ct) ?? throw new InvalidDataException("ordinary owner volume missing");
            int selections = 0;
            var save = new V8OwnerSaveWindow(current.Client, login, selected, current.Lifetime, token =>
            {
                token.ThrowIfCancellationRequested(); selections++;
                var stream = new FileStream(body, FileMode.Open, FileAccess.Read, FileShare.Read, 4096, useAsync: true);
                return Task.FromResult<V8OwnerSaveWindow.Source?>(new(stream, stream.Length, BodyName));
            });
            var closeSave = save.ShowDialog(owners);
            await Until(() => save.IsVisible, "native source-backed save dialog", ct);
            Text(save, "VolumePassword", Volume); Text(save, "SigningPassword", Phrase);
            Click(save, "Pick");
            await Until(() => Find<Button>(save, "Send").IsEnabled, "signed file prepared", ct);
            Require(selections == 1, "one synthetic source selected");
            Capture(save, "09-file-prepared");
            Click(save, "Send");
            await Until(() => Find<TextBlock>(save, "Status").Text?.Contains("ファイル ID:") == true, "native normal write confirmed", ct);
            var status = Find<TextBlock>(save, "Status").Text!;
            var match = Regex.Match(status, "ファイル ID: ([0-9a-fA-F-]{36})、世代: 1");
            Require(match.Success && Guid.TryParse(match.Groups[1].Value, out _), "confirmed exact first file generation");
            fileId = match.Groups[1].Value;
            Capture(save, "10-file-saved");
            save.Close(); await closeSave.WaitAsync(ct);
            owners.Close();
            // Real StandardLocal receiver window, using the same normal login
            // and separately recorded synthetic self pin. No server mocks.
            await Until(() => vm.CanManageV8ReceiverSlots && vm.CanWriteV8ExistingControls, "ordinary receiver slot controls", ct);
            ClickLabel(main, "V8 受信スロット管理");
            var slotsWindow = await Owned<V8ReceiverSlotsWindow>(main, ct);
            var receiverState = vm.CurrentV8ReceiverSession ?? throw new InvalidDataException("ordinary receiver session missing");
            var receiverOwn = receiverState.State;
            var receiverPin = new V8SlotSignerPin(stableOwner, pin);
            Require(receiverOwn.Enrollment?.Card.Fingerprint == pin, "independent synthetic self pin");
            using var slotWorkspace = new V8ReceiverSlotWorkspace(receiverState.Client, receiverOwn, Guid.Parse(deployment), receiverPin, ct);
            Require((await slotWorkspace.ListAsync(ct:ct)) is { Slots.Count:0 } && slotWorkspace.CanEditUnusedSlots, "empty verified editable receiver workspace");
            Text(slotsWindow, "Deployment", deployment); Text(slotsWindow, "SelfId", stableOwner); Text(slotsWindow, "SelfFingerprint", pin);
            ClickLabel(slotsWindow, "照合して管理を開始");
            await Until(() => Find<StackPanel>(slotsWindow,"ManagementPanel").IsEffectivelyVisible && Find<StackPanel>(slotsWindow,"ManagementPanel").IsEnabled,"receiver slot trust",ct);
            void ConfirmOwner()
            {
                Text(slotsWindow,"OwnerCard",JsonSerializer.Serialize(receiverOwn.Enrollment!.Card,new JsonSerializerOptions(JsonSerializerDefaults.Web)));
                Text(slotsWindow,"OwnerId",stableOwner);Text(slotsWindow,"OwnerFingerprint",pin);
                ClickLabel(slotsWindow,"所有者を照合して追加");
            }
            ConfirmOwner();
            Text(slotsWindow,"MaxVolumes","2");Text(slotsWindow,"SlotPassword","synthetic independent slot password");Text(slotsWindow,"CommunicationPassword",Phrase);
            Click(slotsWindow,"CreateSlotButton");
            var slotList=Find<ListBox>(slotsWindow,"SlotRows");
            await Until(()=>slotList.Items.Count==1 && Find<StackPanel>(slotsWindow,"ManagementPanel").IsEnabled,"real native receiver slot creation",ct);
            var listedSlot=(await slotWorkspace.ListAsync(ct:ct))!.Slots.Single();
            var original=await slotWorkspace.ReadAsync(listedSlot.SlotId,ct) ?? throw new InvalidDataException("receiver slot missing");
            Require(original.Policy.Generation==1 && original.Policy.MaxVolumes==2,"original signed slot");
            slotList.SelectedIndex=0;Click(slotsWindow,"BeginSlotEdit");
            await Until(()=>Find<StackPanel>(slotsWindow,"EditPanel").IsVisible && Find<StackPanel>(slotsWindow,"ManagementPanel").IsEnabled,"native signed edit review",ct);
            Require(!Find<TextBox>(slotsWindow,"SlotPassword").IsVisible,"edit cannot rotate slot password");
            Capture(slotsWindow,"11-slot-reviewed");
            ConfirmOwner();Text(slotsWindow,"MaxVolumes","4");Text(slotsWindow,"CommunicationPassword",Phrase);
            Click(slotsWindow,"SubmitSlotEdit");
            await Until(()=>Find<TextBlock>(slotsWindow,"Result").Text?.Contains("署名済み内容を照合しました")==true && Find<StackPanel>(slotsWindow,"ManagementPanel").IsEnabled,"native signed slot edit readback",ct);
            var updated=await slotWorkspace.ReadAsync(listedSlot.SlotId,ct) ?? throw new InvalidDataException("edited slot missing");
            Require(updated.Policy.Generation==2 && updated.Policy.MaxVolumes==4
                && original.SlotEncryptionPublicKey.SequenceEqual(updated.SlotEncryptionPublicKey)
                && original.Policy.DerivationSalt.SequenceEqual(updated.Policy.DerivationSalt)
                && original.Policy.Owners.SequenceEqual(updated.Policy.Owners)
                && Read(slotsWindow,"CommunicationPassword")=="" && Read(slotsWindow,"SlotPassword")=="","exact native edit keeps KEM and clears passwords");
            Capture(slotsWindow,"12-slot-updated");
            Console.WriteLine("V8_NATIVE_STANDARD_LOCAL_UNUSED_SLOT_EDIT_SIGNED_READBACK_SAME_KEM");
            var oldPolicy = updated;
            var target = await current.Client.ReadShareTargetAsync(login,listedSlot.SlotId,receiverPin,ct) ?? throw new InvalidDataException("synthetic slot target missing");
            byte[] volumePhrase = System.Text.Encoding.UTF8.GetBytes(Volume), communicationPhrase = System.Text.Encoding.UTF8.GetBytes(Phrase),
                slotSecret = "synthetic independent slot password"u8.ToArray();
            try
            {
                var delivery = current.Client.PreparePasswordOwnerDelivery(login,id,selected,target,volumePhrase,communicationPhrase,ct);
                Require(await current.Client.SendOwnerDeliveryAsync(login,delivery,ct)==V8OwnerDeliveryResult.Shared,"actual synthetic volume attachment");
                var active = (await slotWorkspace.ListAsync(ct:ct))!.Slots.Single();
                Require(active.ActiveVolumes==1 && slotWorkspace.CanEditActiveSlots && slotWorkspace.CanEditSlot(active),"active edit capability");
                ClickLabel(slotsWindow,"一覧更新");
                await Until(()=>slotList.Items.Cast<object>().Any(item=>item.ToString()!.Contains("1/4")) && Find<StackPanel>(slotsWindow,"ManagementPanel").IsEnabled,"native active slot list",ct);
                slotList.SelectedIndex=0;Click(slotsWindow,"BeginSlotEdit");
                await Until(()=>Find<StackPanel>(slotsWindow,"EditPanel").IsVisible && Find<StackPanel>(slotsWindow,"ManagementPanel").IsEnabled,"native signed active edit review",ct);
                Capture(slotsWindow,"13-active-slot-reviewed");
                ConfirmOwner();Text(slotsWindow,"MaxVolumes","3");Text(slotsWindow,"CommunicationPassword",Phrase);
                Click(slotsWindow,"SubmitSlotEdit");
                await Until(()=>Find<TextBlock>(slotsWindow,"Result").Text?.Contains("署名済み内容を照合しました")==true && Find<StackPanel>(slotsWindow,"ManagementPanel").IsEnabled,"native signed active edit readback",ct);
                updated=await slotWorkspace.ReadAsync(listedSlot.SlotId,ct) ?? throw new InvalidDataException("active edited slot missing");
                Require(updated.Policy.Generation==3 && updated.Policy.MaxVolumes==3 && updated.SlotEncryptionPublicKey.SequenceEqual(oldPolicy.SlotEncryptionPublicKey),"exact active edit retains KEM");
                Require(await current.Client.SendOwnerDeliveryAsync(login,delivery,ct)==V8OwnerDeliveryResult.AlreadyShared,"exact historical delivery replay");
                var recipient=receiverState.Client.BindReceiverSlots(receiverOwn,Guid.Parse(deployment),receiverPin);
                var bound=await receiverState.Client.ReadBoundReceivedPolicyAsync(recipient,id,1,updated,ct) ?? throw new InvalidDataException("bound old policy missing");
                Require(bound.Policy.Generation==2 && bound.PolicySignature.SequenceEqual(oldPolicy.PolicySignature),"exact retained signed generation");
                var shareScope=new V8SlotGroupKeyScope(Guid.Parse(deployment),listedSlot.SlotId,id,stableOwner,1,bound.Policy.Generation,V8SlotSignatures.GetPolicyDigest(bound.Policy));
                var received=await receiverState.Client.ReadReceivedKeyAsync(recipient,shareScope,bound,receiverPin,ct) ?? throw new InvalidDataException("received key missing");
                var names=await receiverState.Client.ListVerifiedReceiverNamespaceAsync(recipient,received,slotSecret,ct) ?? throw new InvalidDataException("received namespace missing");
                var entry=names.Entries.Single(n=>n.RelativePath==BodyName);
                using var reader=await receiverState.Client.OpenRecipientPinnedFileAsync(recipient,received,entry.FileScope??throw new InvalidDataException("received file missing"),entry.VerifiedMetadata!,slotSecret,ct);
                using var hash=IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                byte[] buffer=new byte[64*1024];
                try
                {
                    for(long offset=0;offset<reader.Length;)
                    {
                        int count=await reader.ReadAsync(offset,buffer,ct);
                        Require(count>0,"read actual recipient bytes");hash.AppendData(buffer.AsSpan(0,count));offset+=count;
                    }
                    Require(Convert.ToHexString(hash.GetHashAndReset())==expectedSha,"entire recipient file preserved across active UI edit");
                }
                finally { CryptographicOperations.ZeroMemory(buffer); }
                Capture(slotsWindow,"14-active-slot-updated");
                Console.WriteLine("V8_NATIVE_STANDARD_LOCAL_ACTIVE_EDIT_RETAINED_POLICY_FULL_RECIPIENT_SHA "+expectedSha);
            }
            finally {CryptographicOperations.ZeroMemory(volumePhrase);CryptographicOperations.ZeroMemory(communicationPhrase);CryptographicOperations.ZeroMemory(slotSecret);}
            slotsWindow.Close();
            Click(main, "MainLogout");
            await Until(() => !vm.IsLoggedIn, "ordinary logout", ct);
            Require(vm.Password == "", "normal logout cleared password");
            await child.StopAsync(ct); await child.DisposeAsync(); child = null;
            var pairs = Directory.GetDirectories(backup);
            Require(pairs.Length == 2, "initial and normal independent pairs exist");
            // Identify the normal pair by the actual signed database content in
            // the independent StorageTests reader (not by timestamps).
            await File.WriteAllTextAsync(Path.Combine(_run, "native-proof.json"),
                JsonSerializer.Serialize(new { deployment, stableOwner, pin, volumeId, fileId,
                    expectedSha, bytes = new FileInfo(body).Length, directory = DirectoryName, source = BodyName,
                    slotId = updated.Policy.SlotId, slotGeneration = updated.Policy.Generation, slotMaxVolumes = updated.Policy.MaxVolumes,
                    slotPolicySha = Convert.ToHexString(V8SlotSignatures.GetPolicyDigest(updated.Policy)),
                    slotKeySha = Convert.ToHexString(SHA256.HashData(updated.SlotEncryptionPublicKey)),
                    slotSignatureSha = Convert.ToHexString(SHA256.HashData(updated.PolicySignature)),
                    activeBoundGeneration=oldPolicy.Policy.Generation, activeBoundPolicySha=Convert.ToHexString(V8SlotSignatures.GetPolicyDigest(oldPolicy.Policy)),
                    activeBoundSignatureSha=Convert.ToHexString(SHA256.HashData(oldPolicy.PolicySignature)) }), ct);
            Console.WriteLine($"V8_NATIVE_FIRST_SETUP_REAL_PROGRAM_UI_PASS SHA_ORACLE={expectedSha} FILE={fileId} PAIRS={pairs.Length} NEEDS_OFFLINE_RESTORE SYNTHETIC_FILE_SOURCE");
        }
        finally
        {
            if (vm.IsLoggedIn) await vm.LogoutCommand.ExecuteAsync(null);
            if (main.IsVisible) main.Close();
            if (child is not null) await child.DisposeAsync();
            CryptographicOperations.ZeroMemory(certHash);
        }

        async Task<ProgramChild> StartAsync(string stage, bool fresh, string? publicConfig)
        {
            var psi = new ProcessStartInfo("dotnet")
            {
                UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true,
                RedirectStandardInput = OperatingSystem.IsWindows(), CreateNoWindow = OperatingSystem.IsWindows(),
                WorkingDirectory = Path.GetDirectoryName(_program)!
            };
            foreach (string k in psi.Environment.Keys.Where(k => k.StartsWith("CistaNas__", StringComparison.OrdinalIgnoreCase)
                || k.StartsWith("ConnectionStrings__", StringComparison.OrdinalIgnoreCase)
                || k.StartsWith("Kestrel__", StringComparison.OrdinalIgnoreCase)
                || k.Equals("DOTNET_STARTUP_HOOKS", StringComparison.OrdinalIgnoreCase)).ToArray())
                psi.Environment.Remove(k);
            if (OperatingSystem.IsWindows()) psi.Environment["DOTNET_STARTUP_HOOKS"] = _hook;
            psi.ArgumentList.Add(_program);
            var env = psi.Environment;
            env["ASPNETCORE_ENVIRONMENT"] = env["DOTNET_ENVIRONMENT"] = "Production";
            env["ASPNETCORE_URLS"] = $"https://127.0.0.1:{port}";
            env["AllowedHosts"] = "127.0.0.1";
            env["CistaNas__Network__SchemeMode"] = "https-redirect";
            env["CistaNas__DataRoot"] = data;
            env["CistaNas__Database__Provider"] = "sqlite";
            env["CistaNas__Database__ConnectionString"] = Path.Combine(data, "cista.db");
            env["CistaNas__Storage__Provider"] = "local";
            env["CistaNas__Database__CanonicalServerPasswordWrapsEnabled"] = "false";
            env["CistaNas__Backup__Enabled"] = "false";
            env["CistaNas__Jwt__SigningKey"] = "synthetic-native-fixture-jwt-over-32-bytes";
            env["CistaNas__V8__StandardLocal__BackupRoot"] = backup;
            if (stage == "normal")
            {
                env["Kestrel__Certificates__Default__Path"] = certPath;
                env["Kestrel__Certificates__Default__Password"] = certPassword;
            }
            else
            {
                const string s = "CistaNas__V8__StandardLocal__FirstSetup__";
                env[s + "Enabled"] = "true"; env[s + "PreviousWritersStopped"] = "true";
                env[s + "ConfirmNewLocations"] = fresh ? "true" : "false";
                env[s + "LoopbackPort"] = port.ToString(System.Globalization.CultureInfo.InvariantCulture);
                env[s + "CertificatePath"] = certPath; env[s + "CertificatePassword"] = certPassword;
            }
            if (publicConfig is not null)
            {
                var allowed = (stage == "normal" ? new[] {
                    "CistaNas__V8__StandardLocal__FirstSetup__Enabled", "CistaNas__V8__DeploymentId",
                    "CistaNas__V8__StandardLocal__VolumePins__0__VolumeId", "CistaNas__V8__StandardLocal__VolumePins__0__OwnerId",
                    "CistaNas__V8__StandardLocal__VolumePins__0__OwnerFingerprint"
                } : new[] {
                    "CistaNas__V8__StandardLocal__FirstSetup__Enabled", "CistaNas__V8__StandardLocal__FirstSetup__PreviousWritersStopped",
                    "CistaNas__V8__StandardLocal__FirstSetup__ConfirmNewLocations", "CistaNas__V8__DeploymentId",
                    "CistaNas__V8__StandardLocal__FirstSetup__OwnerId", "CistaNas__V8__StandardLocal__FirstSetup__OwnerFingerprint"
                }).ToHashSet(StringComparer.Ordinal);
                var lines = publicConfig.Split('\n', StringSplitOptions.RemoveEmptyEntries);
                Require(lines.Length == allowed.Count, "exact public config field count");
                foreach (string line in lines)
                {
                    int equals = line.IndexOf('=');
                    Require(equals > 0 && allowed.Remove(line[..equals]), "exact allowed public config field");
                    env[line[..equals]] = line[(equals + 1)..].TrimEnd('\r');
                }
                Require(allowed.Count == 0, "complete public config");
            }
            return await ProgramChild.StartAsync(psi, origin, Path.Combine(_run, stage + ".log"), ct);
        }
    }

    private static void Require(bool condition, string detail) { if (!condition) throw new InvalidDataException(detail); }
    private static T Find<T>(Window window, string name) where T : Control =>
        window.FindControl<T>(name) ?? throw new InvalidDataException("Missing control: " + name);
    private static void Text(Window window, string name, string value) => Find<TextBox>(window, name).Text = value;
    private static string Read(Window window, string name) => Find<TextBox>(window, name).Text ?? "";
    private static void Click(Window window, string name) => new ButtonAutomationPeer(Find<Button>(window, name)).Invoke();
    private static void ClickLabel(Window window, string label)
    {
        var button = window.GetVisualDescendants().OfType<Button>().Single(b=>b.Content is string s && s==label);
        Require(button.IsEffectivelyVisible && button.IsEffectivelyEnabled,"native button available: "+label);
        button.BringIntoView();
        new ButtonAutomationPeer(button).Invoke();
    }
    private static async Task<T> Owned<T>(Window parent, CancellationToken ct) where T : Window
    {
        await Until(() => parent.OwnedWindows.OfType<T>().Any(w => w.IsVisible), typeof(T).Name + " open", ct);
        return parent.OwnedWindows.OfType<T>().Single(w => w.IsVisible);
    }
    private static async Task Until(Func<bool> done, string description, CancellationToken ct)
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
        stop.CancelAfter(TimeSpan.FromSeconds(65));
        try { while (!done()) await Task.Delay(40, stop.Token); }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { throw new TimeoutException(description); }
    }
    private static void Capture(Window window, string name)
    {
        Require(window.IsVisible && window.TryGetPlatformHandle()?.Handle is { } handle && handle != IntPtr.Zero, "real native window for " + name);
        var b = window.Bounds;
        Require(b.Width > 0 && b.Height > 0, "laid-out native content");
        // Render only this exact visible native application's visual; never
        // capture the user's full desktop or unrelated windows.
        using var bitmap = new RenderTargetBitmap(new PixelSize((int)Math.Ceiling(b.Width), (int)Math.Ceiling(b.Height)), new Vector(96, 96));
        bitmap.Render(window);
        bitmap.Save(Path.Combine(_run, name + ".png"));
        Console.WriteLine("V8_NATIVE_WINDOW_RENDERED " + name);
    }

    private sealed class ProgramChild(Process process, ConcurrentQueue<string> lines, string log) : IAsyncDisposable
    {
        private bool _stopped;
        internal static async Task<ProgramChild> StartAsync(ProcessStartInfo psi, Uri origin, string log, CancellationToken ct)
        {
            var proc = new Process { StartInfo = psi, EnableRaisingEvents = true };
            var lines = new ConcurrentQueue<string>();
            var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            void Receive(string? line)
            {
                if (line is null) return;
                lines.Enqueue(line);
                const string marker = "Now listening on: ";
                int i = line.IndexOf(marker, StringComparison.Ordinal);
                if (i >= 0 && Uri.TryCreate(line[(i + marker.Length)..].Trim(), UriKind.Absolute, out var actual)
                    && actual.Host == origin.Host && actual.Port == origin.Port && actual.Scheme == origin.Scheme)
                    ready.TrySetResult();
            }
            proc.OutputDataReceived += (_, e) => Receive(e.Data); proc.ErrorDataReceived += (_, e) => Receive(e.Data);
            proc.Exited += (_, _) => ready.TrySetException(new IOException("fixture Program exited before listening"));
            if (!proc.Start()) throw new IOException("fixture Program start failed");
            var result = new ProgramChild(proc, lines, log);
            try
            {
                proc.BeginOutputReadLine(); proc.BeginErrorReadLine();
                await ready.Task.WaitAsync(TimeSpan.FromSeconds(90), ct); return result;
            }
            catch { await result.DisposeAsync(); throw; }
        }
        internal async Task StopAsync(CancellationToken ct)
        {
            Require(!process.HasExited, "fixture Program unexpectedly stopped");
            if (OperatingSystem.IsWindows())
            {
                await process.StandardInput.WriteLineAsync("CISTANAS_FIXTURE_STOP");
                await process.StandardInput.FlushAsync(ct);
            }
            else
            {
                using var signal = Process.Start(new ProcessStartInfo("kill")
                    { ArgumentList = { "-TERM", process.Id.ToString(System.Globalization.CultureInfo.InvariantCulture) }, UseShellExecute = false })!;
                await signal.WaitForExitAsync(ct); Require(signal.ExitCode == 0, "fixture graceful signal");
            }
            await process.WaitForExitAsync(ct); process.WaitForExit();
            Require(process.ExitCode == 0, "graceful fixture exit");
            if (OperatingSystem.IsWindows()) Require(lines.Any(s => s == "V8_STANDARD_WINDOWS_FIXTURE_GRACEFUL_STOP_REQUESTED"), "exact fixture stop marker");
            _stopped = true;
            await File.WriteAllLinesAsync(log, lines, ct);
        }
        public async ValueTask DisposeAsync()
        {
            try
            {
                if (!_stopped && !process.HasExited) { process.Kill(entireProcessTree: true); await process.WaitForExitAsync(); }
                if (!_stopped) await File.WriteAllLinesAsync(log, lines);
            }
            finally { process.Dispose(); }
        }
    }
}
