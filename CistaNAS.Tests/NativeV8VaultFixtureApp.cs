using System.Security.Cryptography;
using Avalonia;
using Avalonia.Automation.Peers;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Themes.Fluent;
using CistaNAS.Client.Api;
using CistaNAS.Client.ViewModels;
using CistaNAS.Client.Views;
using CistaNAS.Mobile.Core.Services;
using CistaNAS.Mobile.Core.ViewModels;

namespace CistaNAS.Tests;

public sealed class V8VaultNativeDesktopFactAttribute : FactAttribute
{
    public V8VaultNativeDesktopFactAttribute()
    {
        if (!OperatingSystem.IsWindows() || Environment.GetEnvironmentVariable("CISTANAS_QA_NATIVE_VAULT_WINDOWS") != "1")
            Skip = "Requires the isolated native Windows vault qualification.";
    }
}

/// <summary>Actual Win32/Avalonia window and separately logged-in mobile core
/// against the existing hosted fixture's HTTPS consent and envelope endpoints.</summary>
internal sealed class NativeV8VaultFixtureApp(Uri origin, Guid deployment, string account, string desktopToken,
    string mobileToken, string desktopRelogin, Func<HttpMessageHandler> handler) : Application
{
    private Exception? _failure;
    private const string VaultPhrase = "Synthetic-vault-UI-passphrase!";
    private const string VolumePhrase = "Synthetic-volume-entry!";
    private const string SlotPhrase = "Synthetic-slot-entry!";

    public static Task RunAsync(Uri origin, Guid deployment, string account, string desktopToken,
        string mobileToken, string desktopRelogin, Func<HttpMessageHandler> handler)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var thread = new Thread(() =>
        {
            try
            {
                var app = new NativeV8VaultFixtureApp(origin, deployment, account, desktopToken, mobileToken, desktopRelogin, handler);
                int result = AppBuilder.Configure(() => app).UsePlatformDetect().StartWithClassicDesktopLifetime([]);
                if (app._failure is { } error) throw new InvalidOperationException("Native vault qualification failed.", error);
                Assert.Equal(0, result);
                done.TrySetResult();
            }
            catch (Exception error) { done.TrySetException(error); }
        }) { IsBackground = true, Name = "Native V8 vault fixture" };
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        return done.Task.WaitAsync(TimeSpan.FromSeconds(100));
    }

    public override void Initialize() => Styles.Add(new FluentTheme());

    public override void OnFrameworkInitializationCompleted()
    {
        var desktop = (IClassicDesktopStyleApplicationLifetime)ApplicationLifetime!;
        desktop.ShutdownMode = ShutdownMode.OnExplicitShutdown;
        var firstLifetime = new CancellationTokenSource();
        var firstClient = new CistaNasV8SigningIdentityClient(origin, desktopToken, handler());
        var first = new V8PasswordVaultWindow(new DesktopV8VaultSession(firstClient, origin, firstLifetime.Token));
        desktop.MainWindow = first;
        first.Opened += async (_, _) =>
        {
            V8PasswordVaultWindow? second = null;
            try
            {
                using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(85));
                var stop = deadline.Token;
                Assert.True(first.TryGetPlatformHandle()?.Handle is { } native && native != IntPtr.Zero);
                SetScope(first);
                await Click(first, "ReadVaultConsent", () => Result(first).Contains("オフ", StringComparison.Ordinal), stop);
                Assert.False(Find<StackPanel>(first, "EntryPanel").IsVisible);
                Assert.True(Find<Button>(first, "EnableVault").IsEnabled);
                await Click(first, "EnableVault", () => Result(first).Contains("オン", StringComparison.Ordinal), stop);
                Assert.True(Find<StackPanel>(first, "EntryPanel").IsVisible);
                Guid volume = Guid.NewGuid(), slot = Guid.NewGuid();
                var phrase = Find<TextBox>(first, "VaultPassphrase");
                var confirmation = Find<TextBox>(first, "PassphraseConfirmation");
                var value = Find<TextBox>(first, "EntryValue");
                Assert.NotEqual(default, phrase.PasswordChar);
                Assert.NotEqual(default, confirmation.PasswordChar);
                Assert.NotEqual(default, value.PasswordChar);
                Assert.False(phrase.IsUndoEnabled);
                Assert.False(confirmation.IsUndoEnabled);
                Assert.False(value.IsUndoEnabled);
                Find<ComboBox>(first, "EntryKind").SelectedIndex = 2;
                Find<TextBox>(first, "TargetId").Text = volume.ToString("D");
                phrase.Text = confirmation.Text = VaultPhrase;
                value.Text = VolumePhrase;
                await Click(first, "SaveVaultEntry", () => Result(first).Contains("暗号化して保存しました", StringComparison.Ordinal), stop);
                AssertCleared(first);
                Console.WriteLine("V8_NATIVE_VAULT_WINDOWS_EXPLICIT_SAVE");

                // Independent mobile-core session and credential, using the real
                // HTTPS transport, not a mock. No claim about a physical Android UI.
                using var mobile = new AppServices(new MemorySecureKeyStore(), new MemoryAppSettings(), new RecordingFileViewer());
                mobile.Session.ConfigureServer(origin.AbsoluteUri);
                mobile.Session.SetToken(mobileToken);
                using var vm = new V8PasswordVaultViewModel(mobile, () => new V8EnrollmentSession(mobile.Session, origin,
                    mobile.Session.AuthenticationVersion, new CistaNasV8SigningIdentityClient(origin, mobileToken, handler())));
                vm.OnNavigatedTo();
                vm.Deployment = deployment.ToString("D");
                vm.Account = account;
                await vm.ReadConsentCommand.ExecuteAsync(null);
                Assert.True(vm.CanDisable);
                vm.VaultPassphrase = VaultPhrase;
                await vm.UnlockEntriesCommand.ExecuteAsync(null);
                Assert.Contains(volume.ToString("D"), vm.EntrySummary, StringComparison.Ordinal);
                Assert.DoesNotContain(VolumePhrase, vm.EntrySummary, StringComparison.Ordinal);
                Assert.Empty(vm.VaultPassphrase);
                vm.EntryKind = 1;
                vm.TargetId = slot.ToString("D");
                vm.VaultPassphrase = vm.Confirmation = VaultPhrase;
                vm.EntryValue = SlotPhrase;
                await vm.SaveEntryCommand.ExecuteAsync(null);
                Assert.Contains("暗号化して保存しました", vm.Status, StringComparison.Ordinal);
                Assert.Empty(vm.VaultPassphrase);
                Assert.Empty(vm.Confirmation);
                Assert.Empty(vm.EntryValue);
                Assert.Empty(vm.TargetId);
                Console.WriteLine("V8_NATIVE_VAULT_MOBILE_CORE_MANUAL_UNLOCK_AND_SAVE");

                firstLifetime.Cancel();
                await Wait(() => !first.IsVisible, stop);
                AssertCleared(first);
                Assert.Empty(Find<TextBox>(first, "Account").Text ?? "");
                firstClient.Dispose();

                // Fresh native desktop login verifies the mobile update and the
                // existing Windows entry in the same encrypted envelope.
                using var secondLifetime = new CancellationTokenSource();
                using var secondClient = new CistaNasV8SigningIdentityClient(origin, desktopRelogin, handler());
                second = new V8PasswordVaultWindow(new DesktopV8VaultSession(secondClient, origin, secondLifetime.Token));
                desktop.MainWindow = second;
                second.Show();
                await Wait(() => second.IsVisible && second.TryGetPlatformHandle()?.Handle is { } h && h != IntPtr.Zero, stop);
                SetScope(second);
                await Click(second, "ReadVaultConsent", () => Result(second).Contains("オン", StringComparison.Ordinal), stop);
                Find<TextBox>(second, "VaultPassphrase").Text = "Synthetic-wrong-vault-passphrase";
                await Click(second, "UnlockVaultEntries", () => Result(second).Contains("解除できません", StringComparison.Ordinal), stop);
                AssertCleared(second);
                await Click(second, "ReadVaultConsent", () => Result(second).Contains("オン", StringComparison.Ordinal), stop);
                Find<TextBox>(second, "VaultPassphrase").Text = VaultPhrase;
                await Click(second, "UnlockVaultEntries", () => Result(second).Contains("解除を確認しました", StringComparison.Ordinal), stop);
                string summary = Find<TextBlock>(second, "EntrySummary").Text ?? "";
                Assert.Contains(volume.ToString("D"), summary, StringComparison.Ordinal);
                Assert.Contains(slot.ToString("D"), summary, StringComparison.Ordinal);
                Assert.DoesNotContain(VolumePhrase, summary, StringComparison.Ordinal);
                Assert.DoesNotContain(SlotPhrase, summary, StringComparison.Ordinal);
                Assert.Empty(Find<TextBox>(second, "VaultPassphrase").Text ?? "");

                var consent = Assert.IsType<V8VaultConsentSnapshot>(await secondClient.GetVaultConsentAsync(deployment, account, stop));
                var envelope = Assert.IsType<V8VaultEnvelope>(await secondClient.GetVaultEnvelopeAsync(consent, stop));
                Assert.Equal(2, envelope.Revision);
                Assert.True(envelope.Bytes.AsSpan().IndexOf("Synthetic-volume-entry!"u8) < 0);
                Assert.True(envelope.Bytes.AsSpan().IndexOf("Synthetic-slot-entry!"u8) < 0);
                byte[] vaultSecret = System.Text.Encoding.UTF8.GetBytes(VaultPhrase);
                try
                {
                    using var opened = Assert.IsType<V8UnlockedPasswordVault>(
                        await secondClient.UnlockLocalVaultAsync(consent, vaultSecret, stop));
                    byte[] volumeBytes = Assert.IsType<byte[]>(opened.CopySecret(V8VaultSecretKind.Volume, volume));
                    byte[] slotBytes = Assert.IsType<byte[]>(opened.CopySecret(V8VaultSecretKind.Slot, slot));
                    try
                    {
                        Assert.True(CryptographicOperations.FixedTimeEquals("Synthetic-volume-entry!"u8, volumeBytes));
                        Assert.True(CryptographicOperations.FixedTimeEquals("Synthetic-slot-entry!"u8, slotBytes));
                    }
                    finally { CryptographicOperations.ZeroMemory(volumeBytes); CryptographicOperations.ZeroMemory(slotBytes); }
                }
                finally { CryptographicOperations.ZeroMemory(vaultSecret); }
                Console.WriteLine("V8_NATIVE_VAULT_WINDOWS_RELOGIN_BOTH_ENTRIES_VERIFIED");

                await vm.DisableCommand.ExecuteAsync(null);
                Assert.True(vm.CanEnable);
                await Click(second, "ReadVaultConsent", () => Result(second).Contains("オフ", StringComparison.Ordinal), stop);
                Assert.False(Find<StackPanel>(second, "EntryPanel").IsVisible);
                AssertCleared(second);
                vm.OnNavigatedFrom();
                Assert.Empty(vm.EntrySummary);
                Assert.Empty(vm.Account);
                secondLifetime.Cancel();
                await Wait(() => !second.IsVisible, stop);
                AssertCleared(second);
                Console.WriteLine("V8_NATIVE_VAULT_DISABLE_SYNC_AND_LOGOUT_CLEAR");
            }
            catch (Exception error) { _failure = error; }
            finally
            {
                if (first.IsVisible) first.Close();
                if (second?.IsVisible == true) second.Close();
                firstClient.Dispose();
                firstLifetime.Dispose();
                desktop.Shutdown(_failure is null ? 0 : 1);
            }
        };
        base.OnFrameworkInitializationCompleted();
    }

    private void SetScope(Window window)
    {
        Find<TextBox>(window, "Deployment").Text = deployment.ToString("D");
        Find<TextBox>(window, "Account").Text = account;
    }

    private static T Find<T>(Window window, string name) where T : Control =>
        Assert.IsType<T>(window.FindControl<T>(name));

    private static string Result(Window window) => Find<TextBlock>(window, "Result").Text ?? "";

    private static async Task Click(Window window, string name, Func<bool> completed, CancellationToken stop)
    {
        var button = Find<Button>(window, name);
        button.BringIntoView();
        Assert.True(button.IsEffectivelyVisible && button.IsEffectivelyEnabled);
        new ButtonAutomationPeer(button).Invoke();
        await Wait(() => Find<StackPanel>(window, "Controls").IsEnabled && completed(), stop);
    }

    private static async Task Wait(Func<bool> condition, CancellationToken stop)
    {
        while (!condition()) await Task.Delay(25, stop);
    }

    private static void AssertCleared(Window window)
    {
        foreach (string name in new[] { "VaultPassphrase", "PassphraseConfirmation", "EntryValue", "TargetId" })
            Assert.Empty(Find<TextBox>(window, name).Text ?? "");
        Assert.Empty(Find<TextBlock>(window, "EntrySummary").Text ?? "");
    }
}
