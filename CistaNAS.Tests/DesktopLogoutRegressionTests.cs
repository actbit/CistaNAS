using System.Net;
using System.Net.Http.Json;
using CistaNAS.Client.ViewModels;

namespace CistaNAS.Tests;

public sealed class DesktopLogoutRegressionTests
{
    [Fact]
    public async Task LogoutClosesViewersAndInvalidatesTransportBeforeWaitingForOwnedDrives()
    {
        var backend = new DesktopBackend("first-token");
        HttpClient? transport = null;
        var writeBackend = new DesktopBackend("write-transport-unused-login");
        HttpClient? writeTransport = null;
        var unmountStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var finishUnmount = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var vm = new MainViewModel(uri => transport = new HttpClient(backend) { BaseAddress = uri }, async () =>
        {
            unmountStarted.TrySetResult();
            await finishUnmount.Task;
        }, uri => writeTransport = new HttpClient(writeBackend) { BaseAddress = uri }) { Username = "first", Password = "test password", E2eePassword = "unlock" };
        int viewerCloses = 0;
        vm.ViewerClosing += volume => { Assert.Null(volume); viewerCloses++; };
        await vm.LoginCommand.ExecuteAsync(null);
        Assert.True(vm.IsLoggedIn);
        Assert.Equal("first-token", transport!.DefaultRequestHeaders.Authorization?.Parameter);
        Assert.Equal("first-token", writeTransport!.DefaultRequestHeaders.Authorization?.Parameter);

        Task logout = vm.LogoutCommand.ExecuteAsync(null);
        try
        {
            await unmountStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.False(logout.IsCompleted);
            Assert.True(backend.Disposed);
            Assert.True(writeBackend.Disposed);
            Assert.Null(writeTransport!.DefaultRequestHeaders.Authorization);
            Assert.Null(transport.DefaultRequestHeaders.Authorization);
            Assert.False(vm.IsLoggedIn);
            Assert.Empty(vm.Password);
            Assert.Empty(vm.E2eePassword);
            Assert.Equal(1, viewerCloses);

            // A new login cannot be established while the previous drives are being closed.
            await vm.LoginCommand.ExecuteAsync(null);
            Assert.False(vm.IsLoggedIn);
        }
        finally
        {
            finishUnmount.TrySetResult();
            await logout.WaitAsync(TimeSpan.FromSeconds(5));
        }
        Assert.Equal("ログアウトしました。", vm.StatusMessage);
        Assert.False(vm.IsBusy);
    }

    [Fact]
    public async Task DelayedLoginCannotRestoreAnInvalidatedSession()
    {
        var first = new DesktopBackend("first-token", delayLogin: true);
        var second = new DesktopBackend("second-token");
        var backends = new Queue<DesktopBackend>([first, second]);
        var vm = new MainViewModel(uri => new HttpClient(backends.Dequeue()) { BaseAddress = uri })
        {
            Username = "first",
            Password = "test password",
        };

        Task oldLogin = vm.LoginCommand.ExecuteAsync(null);
        try
        {
            await first.LoginStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
            await vm.LogoutCommand.ExecuteAsync(null);
            Assert.True(first.Disposed);
            Assert.False(vm.IsLoggedIn);
        }
        finally
        {
            first.FinishLogin.TrySetResult();
            await oldLogin.WaitAsync(TimeSpan.FromSeconds(5));
        }
        Assert.False(vm.IsLoggedIn);

        vm.Username = "second";
        vm.Password = "test password";
        await vm.LoginCommand.ExecuteAsync(null);
        Assert.True(vm.IsLoggedIn);
        Assert.Equal("second-token", second.BearerOnList);
        await vm.LogoutCommand.ExecuteAsync(null);
    }

    [Fact]
    public async Task LogoutDrainsAnInFlightViewerMountWithoutOpeningAWindow()
    {
        var backend = new DesktopBackend("test-token", delayMount: true);
        int unmounted = 0, opened = 0;
        var vm = new MainViewModel(uri => new HttpClient(backend) { BaseAddress = uri },
            () => { unmounted++; return Task.CompletedTask; })
        {
            Username = "viewer",
            Password = "test password",
        };
        vm.ViewerOpened += (_, source) => { opened++; source.Dispose(); };
        await vm.LoginCommand.ExecuteAsync(null);
        vm.SelectedVolume = new VolumeItem
        {
            Name = "sample", EncryptionMode = "server", IsMounted = false,
            MountPoint = "", OwnerUser = "viewer",
        };
        vm.ShowViewer();
        Task mounting = vm.MountCommand.ExecuteAsync(null);
        Task? logout = null;
        try
        {
            await backend.MountStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
            logout = vm.LogoutCommand.ExecuteAsync(null);
            Assert.False(vm.IsLoggedIn);
            Assert.Equal(0, unmounted);
        }
        finally
        {
            backend.FinishMount.TrySetResult();
            await mounting.WaitAsync(TimeSpan.FromSeconds(5));
            if (logout is not null) await logout.WaitAsync(TimeSpan.FromSeconds(5));
        }
        Assert.Equal(0, opened);
        Assert.Equal(1, unmounted);
    }

    [Theory]
    [InlineData(false, true, 400, true, 2)]
    [InlineData(false, false, 400, false, 2)]
    [InlineData(true, true, 400, false, 1)]
    [InlineData(false, true, 403, false, 1)]
    public async Task PreviewRecoversOnlyFromAnOrdinaryAlreadyMountedVolume(
        bool encrypted, bool serverMounted, int mountStatus, bool expectedOpened, int expectedLists)
    {
        using var handler = new MountedVolumeBackend(encrypted, serverMounted, (HttpStatusCode)mountStatus);
        var vm = new MainViewModel(uri => new HttpClient(handler) { BaseAddress = uri })
        {
            Username = "viewer",
            Password = "fixture",
        };
        bool opened = false;
        vm.ViewerOpened += (_, source) => { opened = true; source.Dispose(); };
        await vm.LoginCommand.ExecuteAsync(null);
        Assert.True(vm.IsLoggedIn);
        vm.SelectedVolume = Assert.Single(vm.Volumes);
        Assert.False(vm.SelectedVolume.IsMounted); // No local drive.
        vm.ShowViewer();
        await vm.MountCommand.ExecuteAsync(null);
        Assert.Equal(expectedOpened, opened);
        Assert.Equal(expectedLists, handler.ListCalls);
        Assert.Equal(1, handler.MountCalls);
        await vm.LogoutCommand.ExecuteAsync(null);
    }

    private sealed class MountedVolumeBackend(bool encrypted, bool mounted, HttpStatusCode mountStatus) : HttpMessageHandler
    {
        public int ListCalls { get; private set; }
        public int MountCalls { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            string path = request.RequestUri!.AbsolutePath.TrimEnd('/');
            HttpResponseMessage response;
            if (path == "/api/v1/auth/login")
                response = new(HttpStatusCode.OK) { Content = JsonContent.Create(new { accessToken = "fixture-token" }) };
            else if (path == "/api/v1/volumes")
            {
                Assert.Equal("fixture-token", request.Headers.Authorization?.Parameter);
                ListCalls++;
                response = new(HttpStatusCode.OK) { Content = JsonContent.Create(new[]
                {
                    new { name = "sample", encryptionMode = "server", encrypted, isMounted = mounted },
                }) };
            }
            else if (path == "/api/v1/volumes/sample/mount")
            {
                Assert.Equal("fixture-token", request.Headers.Authorization?.Parameter);
                MountCalls++;
                response = new(mountStatus);
            }
            else response = new(HttpStatusCode.NotFound);
            return Task.FromResult(response);
        }
    }

    private sealed class DesktopBackend(string token, bool delayLogin = false, bool delayMount = false) : HttpMessageHandler
    {
        public TaskCompletionSource LoginStarted { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource FinishLogin { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource MountStarted { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource FinishMount { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public bool Disposed { get; private set; }
        public string? BearerOnList { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            string path = request.RequestUri!.AbsolutePath.TrimEnd('/');
            if (path == "/api/v1/auth/login")
            {
                LoginStarted.TrySetResult();
                // Deliberately let an in-flight response complete even after cancellation.
                if (delayLogin) await FinishLogin.Task;
                return new(HttpStatusCode.OK) { Content = JsonContent.Create(new { accessToken = token }) };
            }
            if (path == "/api/v1/volumes")
            {
                BearerOnList = request.Headers.Authorization?.Parameter;
                return new(HttpStatusCode.OK) { Content = JsonContent.Create(Array.Empty<object>()) };
            }
            if (delayMount && path == "/api/v1/volumes/sample/mount")
            {
                MountStarted.TrySetResult();
                await FinishMount.Task;
                return new(HttpStatusCode.OK) { Content = JsonContent.Create(new { name = "sample", isMounted = true }) };
            }
            return new(HttpStatusCode.NotFound);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) Disposed = true;
            base.Dispose(disposing);
        }
    }
}
