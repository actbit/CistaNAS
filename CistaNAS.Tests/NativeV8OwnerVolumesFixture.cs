using System.Net;
using Avalonia.Automation.Peers;
using Avalonia.Controls;
using CistaNAS.Client.Api;
using CistaNAS.Client.ViewModels;
using CistaNAS.Client.Views;

namespace CistaNAS.Tests;

internal static class NativeV8OwnerVolumesFixture
{
    internal static async Task<Guid> RunAsync(Window parent, Uri origin, string bearer, Func<HttpMessageHandler> inner,
        Guid deployment, string ownerId, string fingerprint, string password)
    {
        using var drop = new DropCreatedReply(inner());
        using var client = new CistaNasV8SigningIdentityClient(origin, bearer, drop);
        var state = Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync());
        Assert.Equal(ownerId, state.UserId);
        Assert.True(await client.IsOwnerVolumeManagementAvailableAsync(state));
        using var lifetime = new CancellationTokenSource();
        var dialog = new V8OwnerVolumesWindow(new DesktopV8ReceiverSession(client, state, lifetime.Token));
        var done = new TaskCompletionSource<Guid>(TaskCreationOptions.RunContinuationsAsynchronously);
        dialog.Opened += async (_, _) =>
        {
            try
            {
                Assert.True(dialog.TryGetPlatformHandle()?.Handle is { } handle && handle != IntPtr.Zero);
                var panel = Find<StackPanel>("Panel");
                var status = Find<TextBlock>("Status");
                var trust = Find<StackPanel>("TrustFields");
                var actions = Find<StackPanel>("OwnerActions");
                var commit = Find<Button>("Commit");
                var secret = Find<TextBox>("NewPassword");
                var confirm = Find<TextBox>("ConfirmPassword");
                using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(18));
                async Task Click(string name, Func<bool> completed)
                {
                    var button = Find<Button>(name);
                    button.BringIntoView();
                    Assert.True(button.IsEffectivelyVisible && button.IsEffectivelyEnabled);
                    new ButtonAutomationPeer(button).Invoke();
                    while (!panel.IsEnabled || !completed()) await Task.Delay(20, deadline.Token);
                }

                Find<TextBox>("Deployment").Text = deployment.ToString("D");
                Find<TextBox>("Fingerprint").Text = (fingerprint[0] == '0' ? "1" : "0") + fingerprint[1..];
                await Click("Verify", () => status.Text?.Contains("一致しません", StringComparison.Ordinal) == true);
                Assert.False(actions.IsVisible);
                Assert.Equal(0, drop.Writes);
                Find<TextBox>("Fingerprint").Text = fingerprint;
                await Click("Verify", () => actions.IsVisible && !trust.IsVisible);
                Assert.False(commit.IsEnabled);
                secret.Text = password;
                confirm.Text = "different-fixture-password";
                await Click("Prepare", () => status.Text?.Contains("同じ内容", StringComparison.Ordinal) == true);
                Assert.False(commit.IsEnabled);
                Assert.Empty(secret.Text ?? "");
                secret.Text = confirm.Text = password;
                await Click("Prepare", () => commit.IsEnabled);
                Assert.Empty(secret.Text ?? "");
                Assert.Empty(confirm.Text ?? "");
                Assert.Equal(0, drop.Writes);
                await Click("Commit", () => Equals(commit.Content, "同じ作成を再試行"));
                Assert.Equal(1, drop.Writes);
                await Click("Commit", () => status.Text?.Contains("読み戻しを確認", StringComparison.Ordinal) == true);
                Assert.Equal(2, drop.Writes);
                var id = Assert.IsType<Guid>(Find<ListBox>("VolumeIds").SelectedItem);
                Assert.Equal(drop.VolumeId, (Guid?)id);
                lifetime.Cancel();
                done.SetResult(id);
            }
            catch (Exception e)
            {
                done.TrySetException(e);
                dialog.Close();
            }
        };
        var shown = dialog.ShowDialog(parent);
        try
        {
            Guid id = await done.Task.WaitAsync(TimeSpan.FromSeconds(21));
            await shown.WaitAsync(TimeSpan.FromSeconds(3));
            Assert.Null(Find<ListBox>("VolumeIds").ItemsSource);
            return id;
        }
        finally { if (dialog.IsVisible) dialog.Close(); }

        T Find<T>(string name) where T : Control => Assert.IsType<T>(dialog.FindControl<T>(name));
    }

    private sealed class DropCreatedReply(HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        private int _writes;
        private byte[]? _first;
        public int Writes => Volatile.Read(ref _writes);
        public Guid? VolumeId { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            string? path = request.RequestUri?.AbsolutePath;
            if (request.Method != HttpMethod.Put || path?.StartsWith("/api/v8/owner/volumes/", StringComparison.Ordinal) != true)
                return await base.SendAsync(request, ct);
            var id = Guid.Parse(path.Split('/')[^1]);
            var body = await request.Content!.ReadAsByteArrayAsync(ct);
            int attempt = Interlocked.Increment(ref _writes);
            var response = await base.SendAsync(request, ct);
            if (attempt == 1)
            {
                using (response) Assert.Equal(HttpStatusCode.Created, response.StatusCode);
                _first = body;
                VolumeId = id;
                throw new HttpRequestException("Synthetic loss of a successful create response.");
            }
            Assert.Equal((Guid?)id, VolumeId);
            Assert.Equal(_first, body);
            Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
            return response;
        }
    }
}
