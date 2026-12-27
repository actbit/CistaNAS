using CistaNAS.Wasm.Auth;
using Microsoft.JSInterop;

namespace CistaNAS.Tests;

public sealed class BrowserAuthenticationStorageTests
{
    [Fact]
    public async Task LegacyTokenIsDeletedWithoutReadingOrRestoringAndLoginNeverPersists()
    {
        var js = new Storage();
        js.SeedLegacy();
        using var auth = new WasmAuthStateProvider(js);
        await auth.InitializeRamSessionAsync();
        Assert.False(auth.IsLoggedIn);
        Assert.Null(js.Get("cista_jwt"));
        Assert.Null(js.Get("cista_jwt_expires"));
        await Login(auth, "alice");
        Assert.True(auth.IsLoggedIn);
        Assert.Equal(auth.Token, js.MediaToken);
        Assert.Empty(js.StorageReadsOrWrites);
        Assert.Null(js.Get("cista_jwt"));
        Assert.Null(js.Get("cista_jwt_expires"));
        using var reloaded = new WasmAuthStateProvider(new Storage());
        await reloaded.InitializeRamSessionAsync();
        Assert.False(reloaded.IsLoggedIn);
    }

    [Fact]
    public async Task Logout_NotifiesVisiblePageBeforePendingMediaUpdateCompletes()
    {
        var js = new Storage();
        using var auth = new WasmAuthStateProvider(js);
        await Login(auth, "alice");
        bool notified = false;
        auth.StateChanged += () => notified = !auth.IsLoggedIn;
        js.Pause("cistaMedia.setSession");
        Task logout = auth.LogoutAsync();
        try { Assert.True(notified); Assert.Null(auth.Token); }
        finally { js.Release.TrySetResult(); await logout.WaitAsync(TimeSpan.FromSeconds(5)); }
        Assert.Null(js.MediaToken);
        Assert.Empty(js.StorageReadsOrWrites);
    }

    [Fact]
    public async Task DelayedLoginMediaPublication_CannotRestoreTheLoggedOutToken()
    {
        var js = new Storage();
        using var auth = new WasmAuthStateProvider(js);
        js.Pause("cistaMedia.setSession");
        Task login = Login(auth, "alice");
        await js.Reached.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Task logout = auth.LogoutAsync();
        Assert.False(auth.IsLoggedIn);
        js.Release.SetResult();
        await Task.WhenAll(login, logout).WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Null(js.MediaToken);
        Assert.Null(auth.Token);
        Assert.Empty(js.StorageReadsOrWrites);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task OlderMediaPublication_CannotRemoveOrOverwriteANewerLogin(bool logout)
    {
        var js = new Storage();
        using var auth = new WasmAuthStateProvider(js);
        await Login(auth, "alice");
        js.Pause("cistaMedia.setSession");
        Task older = logout ? auth.LogoutAsync() : Login(auth, "older");
        await js.Reached.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Task newer = Login(auth, "bob");
        js.Release.SetResult();
        await Task.WhenAll(older, newer).WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal("bob", auth.CurrentUsername);
        Assert.Equal(auth.Token, js.MediaToken);
        Assert.Equal(auth.AuthenticationVersion, js.MediaVersion);
        Assert.Empty(js.StorageReadsOrWrites);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task DelayedLegacyRemoval_CannotOverwriteLogoutOrANewLogin(bool login)
    {
        var js = new Storage(); js.SeedLegacy();
        using var auth = new WasmAuthStateProvider(js);
        js.Pause("sessionStorage.removeItem");
        Task initialize = auth.InitializeRamSessionAsync();
        await js.Reached.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Task newer = login ? Login(auth, "bob") : auth.LogoutAsync();
        js.Release.SetResult();
        await Task.WhenAll(initialize, newer).WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(login, auth.IsLoggedIn);
        Assert.Equal(login ? "bob" : "", auth.CurrentUsername);
        Assert.Equal(auth.Token, js.MediaToken);
        Assert.Null(js.Get("cista_jwt"));
        Assert.Empty(js.StorageReadsOrWrites);
    }

    [Fact]
    public async Task SameJwtReloginStillAdvancesTheMediaGeneration()
    {
        var js = new Storage(); using var auth = new WasmAuthStateProvider(js);
        await Login(auth, "alice"); long before = js.MediaVersion; string? token = js.MediaToken;
        await Login(auth, "alice");
        Assert.Equal(token, js.MediaToken); Assert.True(js.MediaVersion > before);
    }

    private static Task Login(WasmAuthStateProvider auth, string username) => auth.SetTokenAsync(
        "header." + Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes($"{{\"sub\":\"{username}\"}}")) + ".signature",
        DateTimeOffset.UtcNow.AddMinutes(5));

    private sealed class Storage : IJSRuntime
    {
        private readonly Dictionary<string, string> _values = [];
        private string? _pause;
        public List<string> StorageReadsOrWrites { get; } = [];
        public string? MediaToken { get; private set; }
        public long MediaVersion { get; private set; }
        public TaskCompletionSource Reached { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public void SeedLegacy() { _values["cista_jwt"] = "old-legacy-token"; _values["cista_jwt_expires"] = "old-expiry"; }
        public void Pause(string identifier) => _pause = identifier;
        public string? Get(string key) => _values.GetValueOrDefault(key);
        public ValueTask<T> InvokeAsync<T>(string identifier, object?[]? args) => InvokeAsync<T>(identifier, default, args);
        public async ValueTask<T> InvokeAsync<T>(string identifier, CancellationToken ct, object?[]? args)
        {
            if (_pause == identifier)
            {
                _pause = null; Reached.TrySetResult(); await Release.Task.WaitAsync(ct);
            }
            if (identifier == "sessionStorage.removeItem") _values.Remove((string)args![0]!);
            else if (identifier == "cistaMedia.setSession")
            {
                long version = (long)args![0]!;
                if (version >= MediaVersion) { MediaVersion = version; MediaToken = (string?)args[1]; }
            }
            else if (identifier is "sessionStorage.getItem" or "sessionStorage.setItem") StorageReadsOrWrites.Add(identifier);
            else throw new InvalidOperationException(identifier);
            return default!;
        }
    }
}
