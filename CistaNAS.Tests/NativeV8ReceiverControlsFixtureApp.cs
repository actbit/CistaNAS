using System.Reflection;
using System.Text.Json;
using Avalonia;
using Avalonia.Automation.Peers;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Platform.Storage;
using Avalonia.Themes.Fluent;
using Avalonia.VisualTree;
using CistaNAS.Client.Services;
using CistaNAS.Client.ViewModels;
using CistaNAS.Client.Views;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Tests;

// Native Windows regression. Only the fixture's explicit public QR picker choice is scripted.
// The receiver window, HTTPS endpoints, signatures, codec and platform streams are real.
internal sealed class NativeV8ReceiverControlsFixtureApp(
    DesktopV8ReceiverSession session, V8ContactIdentityCard owner, string slotPassword,
    string vaultPassword, string temporary) : Application
{
    private Exception? _failure;

    internal static async Task RunAsync(DesktopV8ReceiverSession session, V8ContactIdentityCard owner,
        string slotPassword, string vaultPassword)
    {
        Assert.True(OperatingSystem.IsWindows());
        var directory = Directory.CreateTempSubdirectory("cistanas-native-v8-controls-");
        var completion = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var thread = new Thread(() =>
        {
            try
            {
                var app = new NativeV8ReceiverControlsFixtureApp(session, owner, slotPassword, vaultPassword, directory.FullName);
                int exit = AppBuilder.Configure(() => app).UsePlatformDetect().StartWithClassicDesktopLifetime([]);
                if (app._failure is { } error) throw new InvalidOperationException("Native V8 receiver control smoke failed.", error);
                Assert.Equal(0, exit);
                completion.TrySetResult();
            }
            catch (Exception error) { completion.TrySetException(error); }
        }) { IsBackground = true, Name = "Native V8 receiver controls fixture" };
        thread.SetApartmentState(ApartmentState.STA);
        try
        {
            thread.Start();
            await completion.Task.WaitAsync(TimeSpan.FromSeconds(85));
        }
        finally
        {
            if (completion.Task.IsCompleted) directory.Delete(recursive: true);
        }
    }

    public override void Initialize() => Styles.Add(new FluentTheme());

    public override void OnFrameworkInitializationCompleted()
    {
        var desktop = (IClassicDesktopStyleApplicationLifetime)ApplicationLifetime!;
        desktop.ShutdownMode = ShutdownMode.OnExplicitShutdown;
        var window = new V8ReceiverSlotsWindow(session);
        desktop.MainWindow = window;
        window.Opened += async (_, _) =>
        {
            try { await ExerciseAsync(window); }
            catch (Exception error) { _failure = error; }
            finally
            {
                if (window.IsVisible) window.Close();
                desktop.Shutdown(_failure is null ? 0 : 1);
            }
        };
        base.OnFrameworkInitializationCompleted();
    }

    private async Task ExerciseAsync(V8ReceiverSlotsWindow window)
    {
        Assert.True(window.TryGetPlatformHandle()?.Handle is { } handle && handle != IntPtr.Zero);
        var own = Assert.IsType<V8IdentityEnrollment>(session.State.Enrollment).Card;
        string output = Path.Combine(temporary, "own.png");
        string ownerPath = Path.Combine(temporary, "owner.png");
        string oversized = Path.Combine(temporary, "oversized.png");
        File.WriteAllBytes(output, [1, 2, 3]);
        File.WriteAllBytes(ownerPath, V8ContactQrFiles.EncodePng(owner));
        using (var big = File.Create(oversized)) big.SetLength(4 * 1024 * 1024 + 1);
        var nativeStorage = window.StorageProvider;
        async Task<IStorageFile?> NativeFile(string path) =>
            Assert.IsAssignableFrom<IStorageFile>(await nativeStorage.TryGetFileFromPathAsync(new Uri(path)));
        // Avalonia caches the platform provider in TopLevel. Replace only that
        // isolated window's picker selection. Returned files still use Win32 storage.
        var storage = DispatchProxy.Create<IStorageProvider, NativeV8FixturePickerSelection>();
        var selection = (NativeV8FixturePickerSelection)(object)storage;
        selection.Save = () => NativeFile(output);
        var storageField = typeof(TopLevel).GetField("_storageProvider", BindingFlags.Instance | BindingFlags.NonPublic);
        Assert.NotNull(storageField);
        storageField.SetValue(window, storage);
        Assert.Same(storage, window.StorageProvider);

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(65));
        async Task UntilAsync(Func<bool> condition)
        {
            while (!condition()) await Task.Delay(30, timeout.Token);
        }

        T Find<T>(string name) where T : Control => Assert.IsType<T>(window.FindControl<T>(name));
        var management = Find<StackPanel>("ManagementPanel");
        var result = Find<TextBlock>("Result");
        var owners = Find<ItemsControl>("OwnerRows");
        var slots = Find<ListBox>("SlotRows");
        var qr = Find<SelectableTextBlock>("QrSummary");
        var ownerCard = Find<TextBox>("OwnerCard");
        void Click(string label)
        {
            var button = Assert.Single(window.GetVisualDescendants().OfType<Button>().Where(x => x.Content is string s && s == label));
            Assert.True(button.IsEffectivelyVisible && button.IsEffectivelyEnabled, label);
            button.BringIntoView();
            new ButtonAutomationPeer(button).Invoke();
        }
        Task IdleAsync() => UntilAsync(() => management.IsEnabled);
        void NoOwner() => Assert.Empty(owners.Items.Cast<object>());
        void NoSlot() => Assert.Empty(slots.Items.Cast<object>());
        void PasswordsCleared()
        {
            foreach (var name in new[] { "SlotPassword", "CommunicationPassword", "VaultPassphrase" })
                Assert.True(string.IsNullOrEmpty(Find<TextBox>(name).Text), name);
        }

        Assert.False(management.IsVisible);
        Find<TextBox>("Deployment").Text = own.DeploymentId.ToString("D");
        Find<TextBox>("SelfId").Text = own.UserId;
        Find<TextBox>("SelfFingerprint").Text = own.Fingerprint;
        Click("照合して管理を開始");
        await UntilAsync(() => management.IsEffectivelyVisible && management.IsEnabled);
        NoSlot();
        Assert.False(Find<Button>("BeginSlotEdit").IsVisible); // Legacy optional control route has no edit capability.

        Click("自分の署名指紋 QR を PNG 保存");
        await IdleAsync();
        Assert.Equal(new byte[] { 0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a }, File.ReadAllBytes(output)[..8]);
        var exported = V8ContactQrFiles.DecodeImage(File.ReadAllBytes(output));
        Assert.Equal(own.DeploymentId, exported.DeploymentId);
        Assert.Equal(own.UserId, exported.AccountId);
        Assert.Equal(own.Fingerprint, exported.Fingerprint);
        Assert.Equal(64, exported.Fingerprint.Length);

        selection.Open = async () => [(await NativeFile(oversized))!];
        Click("本人の署名指紋 QR 画像を選ぶ");
        await IdleAsync();
        Assert.Contains("4 MiB", result.Text!);
        Assert.True(string.IsNullOrEmpty(qr.Text));
        NoOwner();

        selection.Open = async () => [(await NativeFile(ownerPath))!];
        Click("本人の署名指紋 QR 画像を選ぶ");
        await IdleAsync();
        Assert.Contains("未照合", qr.Text!);
        Assert.Contains(owner.UserId, qr.Text!);
        Assert.Contains(owner.Fingerprint, qr.Text!);
        NoOwner();
        NoSlot();

        var json = new JsonSerializerOptions(JsonSerializerDefaults.Web);
        ownerCard.Text = JsonSerializer.Serialize(own, json);
        Click("所有者を照合して追加");
        NoOwner();
        Assert.Contains("確認", result.Text!);
        ownerCard.Text = JsonSerializer.Serialize(owner, json);
        Click("所有者を照合して追加");
        Assert.Contains(owner.Fingerprint, Assert.IsType<string>(Assert.Single(owners.Items)));
        Assert.True(string.IsNullOrEmpty(qr.Text));

        Find<TextBox>("SlotPassword").Text = slotPassword;
        Find<TextBox>("VaultPassphrase").Text = "Wrong isolated native vault passphrase";
        NoSlot();
        Click("保管庫の通信用項目を使って作成");
        await IdleAsync();
        Assert.Contains("保管庫", result.Text!);
        NoSlot();
        PasswordsCleared();

        Click("一覧更新");
        await IdleAsync();
        NoSlot(); // Server readback after the rejected passphrase, not just stale UI.
        Find<TextBox>("SlotPassword").Text = slotPassword;
        Find<TextBox>("VaultPassphrase").Text = vaultPassword;
        Assert.True(string.IsNullOrEmpty(Find<TextBox>("CommunicationPassword").Text));
        Click("保管庫の通信用項目を使って作成");
        await IdleAsync();
        Assert.Contains("作成しました", result.Text!);
        Assert.Single(slots.Items);
        PasswordsCleared();
        Assert.Equal(1, selection.Saves);
        Assert.Equal(2, selection.Opens);
        Console.WriteLine("V8_NATIVE_RECEIVER_QR_FULL_FINGERPRINT_MISMATCH_REFUSED_VAULT_WRONG_PASSWORD_NO_SLOT");
    }

}

public class NativeV8FixturePickerSelection : DispatchProxy
{
    internal Func<Task<IStorageFile?>> Save { get; set; } = null!;
    internal Func<Task<IReadOnlyList<IStorageFile>>> Open { get; set; } = null!;
    internal int Saves { get; private set; }
    internal int Opens { get; private set; }

    protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
    {
        switch (targetMethod?.Name)
        {
            case "get_CanOpen":
            case "get_CanSave": return true;
            case nameof(IStorageProvider.SaveFilePickerAsync):
                var save = Assert.IsType<FilePickerSaveOptions>(Assert.Single(args!));
                Assert.Equal("png", save.DefaultExtension);
                Saves++;
                return Save();
            case nameof(IStorageProvider.OpenFilePickerAsync):
                var open = Assert.IsType<FilePickerOpenOptions>(Assert.Single(args!));
                Assert.False(open.AllowMultiple);
                Assert.Equal(2, open.FileTypeFilter?.Count);
                Opens++;
                return Open();
            default: throw new InvalidOperationException("Unexpected fixture storage-provider call.");
        }
    }
}
