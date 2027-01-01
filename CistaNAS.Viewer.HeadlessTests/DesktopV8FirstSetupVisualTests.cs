using System.Net;
using System.Net.Http.Json;
using System.Text;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Headless.XUnit;
using Avalonia.Interactivity;
using CistaNAS.Client.Api;
using CistaNAS.Client.ViewModels;
using CistaNAS.Client.Views;

[assembly: AvaloniaTestApplication(typeof(CistaNAS.Viewer.HeadlessTests.V8SetupTestApplication))]

namespace CistaNAS.Viewer.HeadlessTests;

// Uses the real application XAML and Skia renderer on a headless platform.
// This is a UI-path/rendering regression, not a native Windows/Linux display test.
public static class V8SetupTestApplication
{
    public static AppBuilder BuildAvaloniaApp() => AppBuilder.Configure<CistaNAS.Client.App>()
        .UseSkia().UseHeadless(new AvaloniaHeadlessPlatformOptions { UseHeadlessDrawing = false })
        .With(new Avalonia.Media.FontManagerOptions { DefaultFamilyName = OperatingSystem.IsWindows() ? "Yu Gothic UI" : "Noto Sans CJK JP" });
}

public sealed class DesktopV8FirstSetupVisualTests
{
    [AvaloniaFact]
    public async Task RealSetupWindowUsesDedicatedEntryAndIndependentConfirmationThenVerifiedReadback()
    {
        var origin = new Uri("https://127.0.0.1:41232/");
        var deployment = Guid.Parse("767d3199-49ab-4a13-bc93-2e081c4070b1");
        const string owner = "qa-stable-owner";
        const string username = "qa-admin";
        const string communication = "synthetic communication phrase";
        const string volumePass = "synthetic volume unlock";
        int auths = 0, submissions = 0, readbacks = 0, clientCount = 0;
        byte[]? submitted = null;

        var vm = new MainViewModel(uri => new HttpClient(new Wire((request, _) =>
            Task.FromResult(request.RequestUri!.AbsolutePath switch
            {
                "/api/v1/auth/login" => Json(new { accessToken = "initial-token" }),
                "/api/v1/volumes" => Json(Array.Empty<object>()),
                _ => new HttpResponseMessage(HttpStatusCode.NotFound),
            }))) { BaseAddress = uri }, unmountAll: () => Task.CompletedTask,
            connectV8: (uri, bearer) =>
            {
                int index = ++clientCount;
                Assert.Equal(origin, uri);
                return new CistaNasV8SigningIdentityClient(uri, bearer, new Wire(async (request, ct) =>
                {
                    Assert.Equal(index == 1 ? "initial-token" : "renewed-token", request.Headers.Authorization?.Parameter);
                    string path = request.RequestUri!.AbsolutePath;
                    if (path == "/api/v8/signing-identity")
                    {
                        Assert.Equal(HttpMethod.Get, request.Method);
                        return Mode(Json(new { deploymentId = deployment, userId = owner, enrollment = (object?)null }));
                    }
                    if (!path.EndsWith("/first-signed-creation", StringComparison.Ordinal))
                        throw new InvalidOperationException("Unexpected first setup request.");
                    Assert.Equal(2, index);
                    if (request.Method == HttpMethod.Put)
                    {
                        submitted = await request.Content!.ReadAsByteArrayAsync(ct);
                        string body = Encoding.UTF8.GetString(submitted);
                        Assert.DoesNotContain(communication, body);
                        Assert.DoesNotContain(volumePass, body);
                        submissions++;
                        var reply = new HttpResponseMessage(HttpStatusCode.Created);
                        reply.Headers.Location = new Uri(path, UriKind.Relative);
                        return reply;
                    }
                    Assert.Equal(HttpMethod.Get, request.Method);
                    readbacks++;
                    return Mode(new HttpResponseMessage(HttpStatusCode.OK)
                    { Content = new ByteArrayContent(submitted!) { Headers = { ContentType = new("application/json") } } });
                }));
            }, connectV8SetupLogin: uri => new HttpClient(new Wire((request, _) =>
            {
                Assert.Equal(origin, uri);
                Assert.Equal("/api/v1/auth/login", request.RequestUri!.AbsolutePath);
                auths++;
                return Task.FromResult(Json(new { accessToken = "renewed-token" }));
            })) { BaseAddress = uri })
        { ServerUrl = origin.AbsoluteUri, Username = username, Password = "synthetic login" };

        var main = new MainWindow { DataContext = vm, Width = 1150, Height = 760 };
        V8FirstSetupWindow? dialog = null;
        try
        {
            main.Show();
            await vm.LoginCommand.ExecuteAsync(null);
            await Until(() => vm.CanStartV8FirstSetup);
            var entry = main.FindControl<Button>("MainV8FirstSetup")!;
            Assert.True(entry.IsVisible);
            Assert.False(main.FindControl<TabItem>("MainSettingsTab")!.IsVisible);
            Capture(main, "setup-main-entry.png");
            entry.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            await Until(() => main.OwnedWindows.OfType<V8FirstSetupWindow>().Any());
            dialog = Assert.Single(main.OwnedWindows.OfType<V8FirstSetupWindow>());
            Capture(dialog, "setup-stage1.png");
            void Text(string name, string value) => dialog.FindControl<TextBox>(name)!.Text = value;
            string Read(string name) => dialog.FindControl<TextBox>(name)!.Text ?? "";
            void Click(string name) => dialog.FindControl<Button>(name)!.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Text("Communication", communication); Text("CommunicationRepeat", communication);
            Click("Prepare");
            await Until(() => dialog.FindControl<StackPanel>("IndependentConfirmation")!.IsVisible);
            Assert.Equal(0, submissions);
            Assert.Equal("", Read("Communication")); Assert.Equal("", Read("CommunicationRepeat"));
            string pin = Read("Fingerprint");
            Assert.Equal(64, pin.Length);
            Assert.Equal(deployment.ToString("D"), Read("Deployment"));
            Assert.Equal(owner, Read("Owner"));
            Capture(dialog, "setup-stage2-fingerprint.png");
            dialog.FindControl<ScrollViewer>("SetupScroll")!.ScrollToEnd();
            await Task.Delay(100);
            Capture(dialog, "setup-stage3-entry.png");
            Text("ConfirmedFingerprint", new string('A', 64));
            Click("Create");
            await Until(() => dialog.FindControl<TextBlock>("Result")!.Text!.Contains("一致しません"));
            Assert.Equal(0, auths); Assert.Equal(0, submissions);
            Text("ConfirmedFingerprint", pin);
            Text("LoginPassword", "synthetic fresh login");
            Text("SigningPassword", communication);
            Text("UnlockPassword", communication); Text("UnlockRepeat", communication);
            Click("Create");
            await Until(() => dialog.FindControl<TextBlock>("Result")!.Text!.Contains("異なるボリューム"));
            Assert.Equal(0, auths); Assert.Equal(0, submissions);
            Assert.Equal("", Read("SigningPassword")); Assert.Equal("", Read("UnlockPassword"));
            Text("LoginPassword", "synthetic fresh login");
            Text("SigningPassword", communication);
            Text("UnlockPassword", volumePass); Text("UnlockRepeat", volumePass);
            Click("Create");
            await Until(() => dialog.FindControl<StackPanel>("Completed")!.IsVisible);
            Assert.Equal(1, auths); Assert.Equal(1, submissions); Assert.Equal(1, readbacks);
            Assert.Equal("", Read("LoginPassword")); Assert.Equal("", Read("SigningPassword"));
            Assert.Equal("", Read("UnlockPassword")); Assert.Equal("", Read("UnlockRepeat"));
            Assert.Contains(Read("VolumeId"), Read("NormalConfiguration"));
            Assert.Contains(pin, Read("NormalConfiguration"));
            Assert.False(dialog.FindControl<StackPanel>("IndependentConfirmation")!.IsVisible);
            dialog.FindControl<ScrollViewer>("SetupScroll")!.ScrollToHome();
            await Task.Delay(100);
            Capture(dialog, "setup-stage4-confirmed.png");
            Click("Done");
            await Until(() => !vm.IsLoggedIn);
            Assert.False(vm.CanStartV8FirstSetup);
            Assert.Empty(vm.Password);
        }
        finally
        {
            if (dialog is { IsVisible: true }) dialog.Close(false);
            if (vm.IsLoggedIn) await vm.LogoutCommand.ExecuteAsync(null);
            main.Close();
        }
    }

    private static async Task Until(Func<bool> predicate)
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        while (!predicate()) await Task.Delay(25, limit.Token);
    }

    private static void Capture(Window window, string file)
    {
        using var frame = window.CaptureRenderedFrame();
        Assert.NotNull(frame);
        if (Environment.GetEnvironmentVariable("CISTANAS_QA_UI_CAPTURE_DIR") is { Length: > 0 } folder)
        {
            Assert.True(Path.IsPathFullyQualified(folder) && Directory.Exists(folder));
            frame.Save(Path.Combine(folder, file));
        }
    }

    private static HttpResponseMessage Json<T>(T value) => new(HttpStatusCode.OK) { Content = JsonContent.Create(value) };
    private static HttpResponseMessage Mode(HttpResponseMessage reply)
    {
        reply.Headers.CacheControl = new() { NoStore = true };
        reply.Headers.TryAddWithoutValidation("X-CistaNAS-V8-Owner-Mode", "verified-standard-local-first-setup-v1");
        return reply;
    }
    private sealed class Wire(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => send(request, cancellationToken);
    }
}
