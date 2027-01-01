using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using CistaNAS.Client.Api;
using CistaNAS.Mobile.Core.Services;
using CistaNAS.Mobile.Core.ViewModels;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Tests;

public sealed class MobileV8SignedOwnerCreateTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void UnknownProfileAndUnavailableV8CannotSilentlyNavigateToLegacyCreation(bool prepared)
    {
        using var app = new AppServices(new MemorySecureKeyStore(), new MemoryAppSettings(), new RecordingFileViewer());
        app.Session.ConfigureServer("https://mobile-signature.example/");
        app.Session.SetToken("synthetic-login");
        var volumes = new VolumesViewModel(app);
        var previous = app.Navigation.Current;
        volumes.CreateVolumeCommand.Execute(null);
        Assert.Same(previous, app.Navigation.Current);
        volumes.V8CreationProfileResolved = true;
        volumes.CreateVolumeCommand.Execute(null);
        Assert.Same(previous, app.Navigation.Current); // explicit legacy server: no implicit fallback
        Assert.NotNull(volumes.Error);
        volumes.IsV8DefaultCreation = prepared;
        volumes.CreateVolumeCommand.Execute(null);
        Assert.Same(previous, app.Navigation.Current);
        volumes.CreateLegacyVolumeCommand.Execute(null);
        Assert.IsType<CreateVolumeViewModel>(app.Navigation.Current);
    }

    [Theory]
    [InlineData("verified-normal-writer-existing-control-v1", false)]
    [InlineData("verified-normal-writer-signed-volume-control-v1", true)]
    public async Task ExistingShareAndSignedCreateAreSeparateAndExactDraftSurvivesReplyLoss(string mode, bool canCreate)
    {
        var origin = new Uri("https://mobile-signature.example/");
        Guid deployment = Guid.NewGuid();
        const string ownerId = "synthetic-owner";
        const string token = "synthetic-login";
        const string communication = "synthetic-communication-password";
        const string password = "synthetic-volume-password";
        var enrollment = V8CommunicationIdentity.CreateEnrollment(Encoding.UTF8.GetBytes(communication),
            new byte[V8CommunicationIdentity.SaltSize], 1, deployment, ownerId);
        var pin = new V8SlotSignerPin(ownerId, enrollment.Card.Fingerprint);
        var json = new JsonSerializerOptions(JsonSerializerDefaults.Web);
        V8SignedOwnerVolumeBootstrap? stored = null;
        string? exactBody = null;
        int writes = 0;
        HttpResponseMessage WithMode(HttpResponseMessage response)
        {
            response.Headers.CacheControl = new System.Net.Http.Headers.CacheControlHeaderValue { NoStore = true };
            response.Headers.Add("X-CistaNAS-V8-Owner-Mode", mode);
            return response;
        }
        using var wire = new Wire(async (request, ct) =>
        {
            Assert.Equal(origin.Host, request.RequestUri!.Host);
            Assert.Equal(token, request.Headers.Authorization?.Parameter);
            string path = request.RequestUri.AbsolutePath;
            if (path == "/api/v8/signing-identity")
            {
                Assert.Equal(HttpMethod.Get, request.Method);
                return WithMode(Json(new { deploymentId = deployment, userId = ownerId, enrollment }));
            }
            if (path == "/api/v8/owner/volumes/capability")
            {
                Assert.Equal(HttpMethod.Head, request.Method);
                var capability = WithMode(new HttpResponseMessage(HttpStatusCode.NoContent));
                capability.Headers.Add("X-CistaNAS-V8-Owner-Capability", "owner-volumes-v1");
                return capability;
            }
            if (path == "/api/v8/owner/volumes")
            {
                Assert.Equal(HttpMethod.Get, request.Method);
                return Json(new { deploymentId = deployment, ownerId, volumeIds = Array.Empty<Guid>(), nextAfter = (Guid?)null });
            }
            Assert.True(canCreate);
            var parts = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
            Assert.Equal("volumes", parts[3]);
            Guid id = Guid.Parse(parts[4]);
            if (request.Method == HttpMethod.Put)
            {
                Assert.Equal(6, parts.Length);
                Assert.Equal("signed-creation", parts[5]);
                string body = await request.Content!.ReadAsStringAsync(ct);
                Assert.DoesNotContain(password, body);
                Assert.DoesNotContain(communication, body);
                var signed = Assert.IsType<V8SignedOwnerVolumeBootstrap>(JsonSerializer.Deserialize<V8SignedOwnerVolumeBootstrap>(body, json));
                Assert.True(V8OwnerVolumeCreationVerification.Verify(signed, new(deployment, id, ownerId, 8, 1), pin, enrollment.Card));
                writes++;
                if (writes == 1)
                {
                    stored = signed;
                    exactBody = body;
                    throw new HttpRequestException("Synthetic lost reply after server commit.");
                }
                Assert.Equal(exactBody, body);
                return new HttpResponseMessage(HttpStatusCode.NoContent);
            }
            Assert.Equal(HttpMethod.Get, request.Method);
            var persisted = Assert.IsType<V8SignedOwnerVolumeBootstrap>(stored);
            Assert.Equal(persisted.Proof.Scope.VolumeId, id);
            return parts.Length == 6 ? Json(persisted)
                : Json(new V8OwnOwnerVolume(persisted.Proof.Scope, persisted.PasswordWrap));
        });
        using var app = new AppServices(new MemorySecureKeyStore(), new MemoryAppSettings(), new RecordingFileViewer());
        app.Session.ConfigureServer(origin.AbsoluteUri);
        app.Session.SetToken(token);
        using var vm = new V8OwnerVolumesViewModel(app, () =>
            new V8EnrollmentSession(app.Session, origin, app.Session.AuthenticationVersion,
                new CistaNasV8SigningIdentityClient(origin, token, wire)));
        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        vm.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(vm.IsBusy) && !vm.IsBusy) ready.TrySetResult();
        };
        app.Navigation.NavigateToRoot(vm);
        await ready.Task.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.True(vm.Available, vm.Error);
        Assert.False(vm.IsShareReadOnly);
        Assert.Equal(!canCreate, vm.IsControlReadOnly);
        Assert.Equal(canCreate, vm.UsesSignedCreation);
        vm.Deployment = deployment.ToString("D"); vm.Fingerprint = pin.Fingerprint;
        await vm.ConfirmPinCommand.ExecuteAsync(null);
        Assert.True(vm.IsBound);
        if (!canCreate)
        {
            await vm.PrepareCommand.ExecuteAsync(null);
            Assert.False(vm.HasDraft);
            Assert.Equal(0, writes);
            return;
        }
        vm.Password = vm.Confirmation = password; vm.CreationCommunicationPassword = communication;
        await vm.PrepareCommand.ExecuteAsync(null);
        Assert.True(vm.HasDraft, vm.Error);
        Assert.Empty(vm.Password); Assert.Empty(vm.Confirmation); Assert.Empty(vm.CreationCommunicationPassword);
        Assert.Equal(0, writes);
        await vm.CreateCommand.ExecuteAsync(null);
        Assert.True(vm.HasDraft);
        Assert.Equal(1, writes);
        Assert.Empty(vm.VolumeIds);
        await vm.CreateCommand.ExecuteAsync(null);
        Assert.False(vm.HasDraft, vm.Error);
        Assert.Equal(2, writes);
        Guid created = Assert.IsType<V8SignedOwnerVolumeBootstrap>(stored).Proof.Scope.VolumeId;
        Assert.Equal(created, Assert.Single(vm.VolumeIds));
        Assert.Equal((Guid?)created, vm.SelectedId);
        Assert.Contains("読み戻し", vm.Status);
        vm.OnNavigatedFrom();
        Assert.Empty(vm.CreationCommunicationPassword);
        Assert.False(vm.UsesSignedCreation);
    }

    private static HttpResponseMessage Json<T>(T value) => new(HttpStatusCode.OK) { Content = JsonContent.Create(value) };
    private sealed class Wire(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) => send(request, cancellationToken);
    }
}
