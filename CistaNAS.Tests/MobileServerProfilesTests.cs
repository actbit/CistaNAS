using System.Net.Http.Json;
using CistaNAS.Mobile.Core.Services;
using CistaNAS.Mobile.Core.ViewModels;

namespace CistaNAS.Tests;

public sealed class MobileServerProfilesTests
{
    [Theory]
    [InlineData(" HTTPS://NAS.EXAMPLE:443/ ", "https://nas.example")]
    [InlineData("http://192.168.0.1:8080/", "http://192.168.0.1:8080")]
    [InlineData("http://[::1]:80/", "http://[::1]")]
    [InlineData("https://bücher.example/", "https://xn--bcher-kva.example")]
    [InlineData("https://nas.example/path", null)]
    [InlineData("https://nas.example/../", null)]
    [InlineData("https://nas.example/?", null)]
    [InlineData("https://nas.example/#", null)]
    [InlineData("https://user:secret@nas.example", null)]
    [InlineData(@"https://nas.example\evil", null)]
    [InlineData("https://nas.example%2f", null)]
    [InlineData("ftp://nas.example", null)]
    [InlineData("nas.example", null)]
    public void AcceptsOnlyCanonicalHttpOrigins(string input, string? expected)
    {
        bool success = ServerProfiles.TryNormalize(input, out string url);
        Assert.Equal(expected is not null, success);
        if (expected is not null) Assert.Equal(expected, url);
    }

    [Fact]
    public void MigratesLegacyAddressOnce_AndDeletedLastProfileIsNotResurrected()
    {
        var settings = new MemoryAppSettings { ServerUrl = " HTTPS://NAS.EXAMPLE:443/", Username = "legacy-admin" };
        using var app = new AppServices(new MemorySecureKeyStore(), settings, new RecordingFileViewer());
        var model = new ConnectViewModel(app);
        var profile = Assert.Single(model.Profiles);
        Assert.Equal("https://nas.example", profile.Url);
        Assert.Equal(profile, model.SelectedProfile);
        Assert.DoesNotContain("legacy-admin", settings.ServerProfilesJson);
        // A saved legacy alias is not read or deleted as part of profile management.
        model.RemoveProfileCommand.Execute(null);
        Assert.Empty(new ConnectViewModel(app).Profiles);
        Assert.Equal(" HTTPS://NAS.EXAMPLE:443/", settings.ServerUrl);
    }

    [Fact]
    public void RejectedLegacyOrigin_PersistsEmptyMigrationWithoutUserInfo()
    {
        var settings = new MemoryAppSettings { ServerUrl = "https://dummy:unused@nas.example" };
        Assert.Empty(new ServerProfiles(settings).Items);
        Assert.NotNull(settings.ServerProfilesJson);
        Assert.DoesNotContain("unused", settings.ServerProfilesJson);
        Assert.Empty(new ServerProfiles(settings).Items);
    }

    [Fact]
    public void AddRenameDelete_RejectsNormalizedDuplicatesAndKeepsSelectionAcrossReload()
    {
        var settings = new MemoryAppSettings();
        using var app = new AppServices(new MemorySecureKeyStore(), settings, new RecordingFileViewer());
        var model = new ConnectViewModel(app);
        model.ProfileName = "自宅";
        model.ServerUrl = "http://first:5000/";
        model.SaveProfileCommand.Execute(null);
        model.NewProfileCommand.Execute(null);
        model.ProfileName = "職場";
        model.ServerUrl = "https://second";
        model.SaveProfileCommand.Execute(null);
        Assert.Equal(2, model.Profiles.Count);
        model.ServerUrl = " http://FIRST:5000/ ";
        model.SaveProfileCommand.Execute(null);
        Assert.NotNull(model.Error);
        Assert.Equal(2, model.Profiles.Count);

        model = new ConnectViewModel(app);
        Assert.Equal("職場", model.SelectedProfile?.Name);
        model.ProfileName = "試験環境";
        model.ServerUrl = "https://staging/";
        model.SaveProfileCommand.Execute(null);
        model = new ConnectViewModel(app);
        Assert.Equal(new ServerProfile("試験環境", "https://staging"), model.SelectedProfile);
        model.RemoveProfileCommand.Execute(null);
        Assert.Equal("自宅", Assert.Single(new ConnectViewModel(app).Profiles).Name);
    }

    [Theory]
    [InlineData("http://first")]
    [InlineData("https://second")]
    public async Task SelectingAnyProfile_ClearsCredentialsAndKeysBeforeProbe_AndRequiresNewLogin(string target)
    {
        var requests = new List<(Uri Uri, string? Token)>();
        using var app = new AppServices(new MemorySecureKeyStore(), new MemoryAppSettings { Username = "alice" },
            new RecordingFileViewer(), new Handler((request, _) =>
            {
                requests.Add((request.RequestUri!, request.Headers.Authorization?.Parameter));
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                { Content = JsonContent.Create(new { hasUsers = true, accessToken = "token-new", volumes = Array.Empty<object>() }) });
            }));
        app.Session.ConfigureServer("http://first");
        app.Session.SetToken("token-old");
        app.E2ee.StoreKey("same-name", new byte[32], 4096);
        app.E2ee.StoreV2State("same-name", "volume-old", new Dictionary<int, byte[]> { [1] = new byte[32] }, 4096);
        app.KeyStore.Save("ecdh_priv_alice", [1, 2, 3]);
        var session = app.SessionCancellation;

        var connect = new ConnectViewModel(app) { ServerUrl = target };
        app.Navigation.NavigateToRoot(connect);
        await connect.ConnectCommand.ExecuteAsync(null);
        Assert.True(session.IsCancellationRequested);
        Assert.False(app.E2ee.HasKey("same-name"));
        Assert.False(app.E2ee.HasV2State("same-name"));
        Assert.Null(app.Settings.Username);
        Assert.Equal(new byte[] { 1, 2, 3 }, app.KeyStore.Load("ecdh_priv_alice"));
        var probe = Assert.Single(requests);
        Assert.Equal(target, probe.Uri.GetLeftPart(UriPartial.Authority));
        Assert.Null(probe.Token);

        var login = Assert.IsType<LoginViewModel>(app.Navigation.Current);
        Assert.Empty(login.Username);
        Assert.Empty(login.Password);
        login.Username = "alice";
        await login.LoginCommand.ExecuteAsync(null);
        Assert.Single(requests);
        Assert.Same(login, app.Navigation.Current);
        login.Password = "password";
        await login.LoginCommand.ExecuteAsync(null);
        Assert.IsType<VolumesViewModel>(app.Navigation.Current);
        Assert.Equal("alice", app.Settings.Username);
        Assert.All(requests, request => Assert.Equal(target, request.Uri.GetLeftPart(UriPartial.Authority)));
        Assert.DoesNotContain(requests, request => request.Token == "token-old");
        Assert.DoesNotContain("alice", app.Settings.ServerProfilesJson);
        Assert.DoesNotContain("password", app.Settings.ServerProfilesJson);
    }

    private sealed class Handler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) => send(request, ct);
    }
}
