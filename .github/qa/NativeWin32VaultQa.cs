using Avalonia;
using Avalonia.Automation.Peers;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Themes.Fluent;
using Avalonia.VisualTree;
using CistaNAS.Client.ViewModels;
using CistaNAS.Client.Views;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Services;
using CistaNAS.Web.Models;
using Microsoft.AspNetCore.Http;
using Microsoft.Data.Sqlite;
using Org.BouncyCastle.Crypto.Parameters;
using System.Globalization;
using System.Text.Json;
using CistaNAS.Shared.Crypto;
using CistaNAS.Web.Storage;
using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.Security;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading.RateLimiting;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Api;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;

namespace CistaNAS.Tests;

public sealed partial class V8OwnerVolumeEndpointTests
{
    [Fact]
    public async Task RealHttpsWin32ManualV8VaultSaveSyncAndSlotUse()
    {
        const bool featureEnabled = true;
        using var cert = CreateLocalCertificate();
        var root = Directory.CreateTempSubdirectory("cista-v8-vault-consent-");
        string path = Path.Combine(root.FullName, "catalog.sqlite");
        Guid deployment = Guid.NewGuid();
        byte[] tokenBytes = RandomNumberGenerator.GetBytes(32);
        const string issuer = "vault-consent-fixture";
        const string audience = "vault-consent-fixture-client";
        const string password = "Synthetic-vault-Password-8!";
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { Args = [] });
        builder.Configuration["AllowedHosts"] = "127.0.0.1";
        builder.WebHost.ConfigureKestrel(o => o.Listen(IPAddress.Loopback, 0, l => l.UseHttps(cert)));
        var options = new CistaNasOptions
        {
            DataRoot = root.FullName,
            Database = new DatabaseOptions { Provider = "sqlite", ConnectionString = path },
        };
        Assert.False(options.V8.PasswordVaultEnabled);
        options.V8.PasswordVaultEnabled = featureEnabled;
        // The enabled fixture exercises the same combination of optional services as the
        // product slot wizard. Use product DI rather than wiring just the routes.
        options.V8.EnrollmentEnabled = featureEnabled;
        options.V8.ReceiverSlotManagementEnabled = featureEnabled;
        options.V8.DeploymentId = deployment;
        options.Jwt.Issuer = issuer;
        options.Jwt.Audience = audience;
        options.Jwt.AccessTokenMinutes = 5;
        builder.Services.AddSingleton(Microsoft.Extensions.Options.Options.Create(options));
        builder.Services.AddSingleton(new JwtSigningKey(tokenBytes));
        builder.Services.AddCistaNasServices(options);
        builder.Services.ConfigureDbContext<AppDbContext>(o => o.UseSqlite(
            new SqliteConnectionStringBuilder { DataSource = path, Pooling = false }.ToString(),
            sqlite => sqlite.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite")));
        builder.Services.AddDataProtection().UseEphemeralDataProtectionProvider();
        builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer(o =>
        {
            o.TokenValidationParameters = new TokenValidationParameters
            {
                ValidIssuer = issuer, ValidAudience = audience, IssuerSigningKey = new SymmetricSecurityKey(tokenBytes),
                ValidateIssuer = true, ValidateAudience = true, ValidateIssuerSigningKey = true,
                ValidateLifetime = true, NameClaimType = ClaimTypes.Name,
            };
        });
        builder.Services.AddAuthorization();
        builder.Services.AddRateLimiter(o =>
        {
            o.AddPolicy("api", _ => RateLimitPartition.GetNoLimiter("fixture"));
            o.AddPolicy("auth", _ => RateLimitPartition.GetNoLimiter("fixture-auth"));
        });
        await using var app = builder.Build();
        app.UseRouting();
        app.UseAuthentication();
        app.UseAuthorization();
        app.UseRateLimiter();
        app.MapCistaNasApi(app.MapGroup("/api/v1"));
        app.MapConfiguredV8PasswordVault(options.V8);
        if (featureEnabled)
        {
            app.MapV8SigningIdentity(deployment);
            app.MapV8ReceiverSlots(deployment);
        }
        try
        {
            string ownerId, otherId;
            await using (var setup = app.Services.CreateAsyncScope())
            {
                await setup.ServiceProvider.GetRequiredService<AppDbContext>().Database.MigrateAsync();
                var users = setup.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
                var owner = new ApplicationUser { UserName = "vault-owner-fixture" };
                var other = new ApplicationUser { UserName = "vault-other-fixture" };
                Assert.True((await users.CreateAsync(owner, password)).Succeeded);
                Assert.True((await users.CreateAsync(other, password)).Succeeded);
                (ownerId, otherId) = (owner.Id, other.Id);
            }
            await app.StartAsync();
            var origin = new Uri(Assert.Single(app.Services.GetRequiredService<IServer>().Features
                .Get<IServerAddressesFeature>()!.Addresses));
            HttpClientHandler TrustedHandler() => new()
            {
                AllowAutoRedirect = false, UseCookies = false, UseProxy = false,
                ServerCertificateCustomValidationCallback = (_, peer, _, errors) =>
                    peer is not null && (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) == SslPolicyErrors.None
                    && CryptographicOperations.FixedTimeEquals(
                        peer.GetCertHash(HashAlgorithmName.SHA256), cert.GetCertHash(HashAlgorithmName.SHA256)),
            };
            HttpClient Open(string? bearer = null)
            {
                var client = new HttpClient(TrustedHandler()) { BaseAddress = origin, Timeout = TimeSpan.FromSeconds(20) };
                if (bearer is not null) client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
                return client;
            }
            using var anonymous = Open();
            async Task<string> Login(string username)
            {
                using var response = await anonymous.PostAsJsonAsync("/api/v1/auth/login", new LoginRequest(username, password));
                response.EnsureSuccessStatusCode();
                return Assert.IsType<LoginResponse>(await response.Content.ReadFromJsonAsync<LoginResponse>()).AccessToken;
            }

            string firstToken = await Login("vault-owner-fixture");
            using var first = new CistaNasV8SigningIdentityClient(origin, firstToken, TrustedHandler());
            using var allowedOwner = new CistaNasV8SigningIdentityClient(origin, await Login("vault-other-fixture"), TrustedHandler());
            var vaultText = "QA-vault-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(21));
            var communication = "QA-communication-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(21));
            var allowedCommunication = RandomNumberGenerator.GetBytes(32);
            var communicationBytes = System.Text.Encoding.UTF8.GetBytes(communication);
            var vaultBytes = System.Text.Encoding.UTF8.GetBytes(vaultText);
            var slotPassword = "QA-slot-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(21));
            using var lifetime = new CancellationTokenSource(TimeSpan.FromSeconds(100));
            try
            {
                async Task<V8IdentityEnrollment> Enroll(CistaNasV8SigningIdentityClient client, byte[] key)
                {
                    var state = Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync());
                    var result = client.PrepareEnrollment(state, key);
                    Assert.Equal(V8SigningIdentityRegistration.Created, await client.PutOwnAsync(state, result));
                    return result;
                }
                var ownCard = (await Enroll(first, communicationBytes)).Card;
                // Use printable synthetic UTF-8; seed is never supplied to either window.
                var allowedBytes = System.Text.Encoding.UTF8.GetBytes(Convert.ToHexString(allowedCommunication));
                V8ContactIdentityCard allowedCard;
                try { allowedCard = (await Enroll(allowedOwner, allowedBytes)).Card; }
                finally { CryptographicOperations.ZeroMemory(allowedBytes); }
                await NativeWin32VaultQaApp.RunAsync(async owner =>
                {
                    T Find<T>(Window window, string name) where T : Control =>
                        Assert.IsType<T>(window.FindControl<T>(name));
                    async Task Wait(Func<bool> predicate)
                    {
                        while (!predicate()) await Task.Delay(30, lifetime.Token);
                    }
                    async Task Click(Window window, string label)
                    {
                        var button = window.GetVisualDescendants().OfType<Button>().Single(x => Equals(x.Content, label));
                        await Wait(() => button.IsEffectivelyVisible && button.IsEffectivelyEnabled);
                        button.BringIntoView();
                        new ButtonAutomationPeer(button).Invoke();
                    }
                    async Task CheckWindow(Window window)
                    {
                        await Wait(() => window.IsVisible && window.TryGetPlatformHandle()?.Handle is { } h && h != IntPtr.Zero);
                    }
                    string Result(Window window) => Find<TextBlock>(window, "Result").Text ?? "";
                    void SetScope(Window window)
                    {
                        Find<TextBox>(window,"Deployment").Text = deployment.ToString("D");
                        Find<TextBox>(window,"Account").Text = ownerId;
                    }
                    void AssertCleared(Window window)
                    {
                        foreach (var name in new[] { "VaultPassphrase", "PassphraseConfirmation", "EntryValue" })
                            Assert.True(string.IsNullOrEmpty(Find<TextBox>(window, name).Text));
                        Assert.False(window.GetVisualDescendants().OfType<TextBox>().Any(x =>
                            x.Text == vaultText || x.Text == communication || x.Text == slotPassword));
                    }

                    var save = new V8PasswordVaultWindow(new DesktopV8VaultSession(first, origin, lifetime.Token));
                    var saveClosed = save.ShowDialog(owner);
                    await CheckWindow(save);
                    Assert.False(Find<StackPanel>(save, "EntryPanel").IsVisible);
                    SetScope(save);
                    await Click(save, "利用設定を読み込む");
                    await Wait(() => Find<Button>(save,"EnableVault").IsEnabled);
                    Assert.Contains("オフ", Result(save));
                    await Click(save, "このアカウントで利用をオンにする");
                    await Wait(() => Find<StackPanel>(save, "EntryPanel").IsVisible);
                    Assert.Equal('●', Find<TextBox>(save,"VaultPassphrase").PasswordChar);
                    Assert.Equal('●', Find<TextBox>(save,"EntryValue").PasswordChar);
                    Find<TextBox>(save,"VaultPassphrase").Text = vaultText;
                    Find<TextBox>(save,"PassphraseConfirmation").Text = vaultText;
                    Find<TextBox>(save,"EntryValue").Text = communication;
                    Find<ComboBox>(save,"EntryKind").SelectedIndex = 0;
                    await Click(save, "暗号化して保存");
                    await Wait(() => Result(save).Contains("暗号化して保存しました",StringComparison.Ordinal));
                    AssertCleared(save);
                    Assert.True(string.IsNullOrEmpty(Find<TextBlock>(save,"EntrySummary").Text));
                    save.Close();
                    await saveClosed;
                    Console.WriteLine("QA_WIN32_VAULT_DEFAULT_OFF_EXPLICIT_ENABLE_MANUAL_SAVE");

                    // A separately issued auth session and a brand-new window must not inherit unlock state.
                    string secondToken = await Login("vault-owner-fixture");
                    Assert.False(string.Equals(firstToken, secondToken, StringComparison.Ordinal));
                    using var second = new CistaNasV8SigningIdentityClient(origin, secondToken, TrustedHandler());
                    var consent = Assert.IsType<V8VaultConsentSnapshot>(await second.GetVaultConsentAsync(deployment, ownerId));
                    Assert.True(consent.Enabled);
                    var sync = new V8PasswordVaultWindow(new DesktopV8VaultSession(second, origin, lifetime.Token));
                    var syncClosed = sync.ShowDialog(owner);
                    await CheckWindow(sync);
                    Assert.False(Find<StackPanel>(sync,"EntryPanel").IsVisible);
                    SetScope(sync);
                    await Click(sync, "利用設定を読み込む");
                    await Wait(() => Find<StackPanel>(sync,"EntryPanel").IsVisible);
                    AssertCleared(sync);
                    Assert.True(string.IsNullOrEmpty(Find<TextBlock>(sync,"EntrySummary").Text));
                    Find<TextBox>(sync,"VaultPassphrase").Text = vaultText;
                    await Click(sync, "手動で解除して項目を確認");
                    await Wait(() => Result(sync).Contains("解除を確認しました",StringComparison.Ordinal));
                    Assert.Equal("コミュニケーション用", Find<TextBlock>(sync,"EntrySummary").Text);
                    AssertCleared(sync);
                    sync.Close();
                    await syncClosed;
                    using (var readback = Assert.IsType<V8UnlockedPasswordVault>(await second.UnlockLocalVaultAsync(consent, vaultBytes)))
                    {
                        Assert.Equal(1, readback.Revision);
                        var result = Assert.IsType<byte[]>(readback.CopySecret(V8VaultSecretKind.Communication, Guid.Empty));
                        try { Assert.True(CryptographicOperations.FixedTimeEquals(result, communicationBytes)); }
                        finally { CryptographicOperations.ZeroMemory(result); }
                    }
                    Console.WriteLine("QA_WIN32_FRESH_HTTPS_SESSION_MANUAL_UNLOCK_EXACT_SECRET");

                    var current = Assert.IsType<V8OwnSigningIdentity>(await second.GetOwnAsync());
                    var slot = new V8ReceiverSlotsWindow(new DesktopV8ReceiverSession(second,current,lifetime.Token));
                    var slotClosed = slot.ShowDialog(owner);
                    await CheckWindow(slot);
                    Find<TextBox>(slot,"Deployment").Text = deployment.ToString("D");
                    Find<TextBox>(slot,"SelfId").Text = ownCard.UserId;
                    Find<TextBox>(slot,"SelfFingerprint").Text = ownCard.Fingerprint;
                    await Click(slot,"照合して管理を開始");
                    await Wait(() => Find<StackPanel>(slot,"ManagementPanel").IsVisible);
                    Find<TextBox>(slot,"OwnerCard").Text = JsonSerializer.Serialize(allowedCard,new JsonSerializerOptions(JsonSerializerDefaults.Web));
                    Find<TextBox>(slot,"OwnerId").Text = allowedCard.UserId;
                    Find<TextBox>(slot,"OwnerFingerprint").Text = allowedCard.Fingerprint;
                    await Click(slot,"所有者を照合して追加");
                    await Wait(() => Find<ItemsControl>(slot,"OwnerRows").Items.Count==1);
                    Find<TextBox>(slot,"SlotPassword").Text = slotPassword;
                    Find<TextBox>(slot,"VaultPassphrase").Text = vaultText;
                    Assert.True(string.IsNullOrEmpty(Find<TextBox>(slot,"CommunicationPassword").Text));
                    await Click(slot,"保管庫の通信用項目を使って作成");
                    await Wait(() => Result(slot).Contains("を作成しました",StringComparison.Ordinal));
                    foreach (var name in new[] { "SlotPassword", "VaultPassphrase", "CommunicationPassword" })
                        Assert.True(string.IsNullOrEmpty(Find<TextBox>(slot,name).Text));
                    slot.Close();
                    await slotClosed;

                    using var verify = new CistaNasV8SigningIdentityClient(origin,await Login("vault-owner-fixture"),TrustedHandler());
                    using var workspace = new V8ReceiverSlotWorkspace(verify,
                        Assert.IsType<V8OwnSigningIdentity>(await verify.GetOwnAsync()),deployment,
                        new(ownCard.UserId,ownCard.Fingerprint),lifetime.Token);
                    Assert.Single(Assert.IsType<V8ReceiverSlotPage>(await workspace.ListAsync()).Slots);
                    Console.WriteLine("QA_WIN32_SAVED_COMMUNICATION_ENTRY_CREATED_ONE_SLOT");
                });
            }
            finally
            {
                CryptographicOperations.ZeroMemory(allowedCommunication);
                CryptographicOperations.ZeroMemory(communicationBytes);
                CryptographicOperations.ZeroMemory(vaultBytes);
            }
        }
        finally
        {
            await app.StopAsync();
            root.Delete(true);
            CryptographicOperations.ZeroMemory(tokenBytes);
        }
    }
}

internal sealed class NativeWin32VaultQaApp(Func<Window, Task> exercise) : Application
{
    private Exception? _failure;

    public static Task RunAsync(Func<Window,Task> exercise)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        var completion = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var sta = new Thread(() =>
        {
            try
            {
                var app = new NativeWin32VaultQaApp(exercise);
                int result = AppBuilder.Configure(() => app).UsePlatformDetect().StartWithClassicDesktopLifetime([]);
                if (app._failure is { } error) throw new InvalidOperationException("Native V8 vault QA failed.", error);
                Assert.Equal(0, result);
                completion.TrySetResult();
            }
            catch (Exception error) { completion.TrySetException(error); }
        }) { IsBackground = true, Name = "Native V8 vault fixture" };
        sta.SetApartmentState(ApartmentState.STA);
        sta.Start();
        return completion.Task.WaitAsync(TimeSpan.FromSeconds(120));
    }

    public override void Initialize() => Styles.Add(new FluentTheme());

    public override void OnFrameworkInitializationCompleted()
    {
        var desktop = (IClassicDesktopStyleApplicationLifetime)ApplicationLifetime!;
        desktop.ShutdownMode = ShutdownMode.OnExplicitShutdown;
        var window = new Window { Title = "Isolated V8 vault QA", Width = 640, Height = 480 };
        desktop.MainWindow = window;
        window.Opened += async (_, _) =>
        {
            try { await exercise(window); }
            catch (Exception error) { _failure = error; }
            finally
            {
                if (window.IsVisible) window.Close();
                desktop.Shutdown(_failure is null ? 0 : 1);
            }
        };
        base.OnFrameworkInitializationCompleted();
    }
}
