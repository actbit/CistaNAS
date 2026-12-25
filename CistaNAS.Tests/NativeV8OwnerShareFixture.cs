using System.Net;
using System.Security.Cryptography;
using Avalonia.Automation.Peers;
using Avalonia.Controls;
using CistaNAS.Client.Api;
using CistaNAS.Client.Views;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Tests;

internal static class NativeV8OwnerShareFixture
{
    public static async Task RunAsync(Window owner, Uri origin, string ownerToken, Func<HttpMessageHandler> newHandler,
        V8ContactIdentityCard self, V8ContactIdentityCard recipient, Guid volumeId, Guid slotId,
        string volumePassword, string communicationPassword)
    {
        using var handler = new LostFirstShareReply(newHandler(), volumeId, slotId);
        using var client = new CistaNasV8SigningIdentityClient(origin, ownerToken, handler);
        var identity = Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync());
        using var lifetime = new CancellationTokenSource();
        var dialog = new V8OwnerShareWindow(client, identity, lifetime.Token);
        var completion = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        dialog.Opened += async (_, _) =>
        {
            try
            {
                await CheckAsync();
                lifetime.Cancel();
                completion.TrySetResult();
            }
            catch (Exception error)
            {
                completion.TrySetException(error);
                dialog.Close();
            }
        };
        var closed = dialog.ShowDialog(owner);
        try
        {
            await completion.Task.WaitAsync(TimeSpan.FromSeconds(24));
            await closed.WaitAsync(TimeSpan.FromSeconds(3));
            Assert.False(dialog.IsVisible);
            Assert.Empty(Find<SelectableTextBlock>("PreparedSummary").Text ?? "");
            ClearFieldsAssert();
        }
        finally { if (dialog.IsVisible) dialog.Close(); }

        T Find<T>(string name) where T : Control => Assert.IsType<T>(dialog.FindControl<T>(name));
        void ClearFieldsAssert()
        {
            Assert.Empty(Find<TextBox>("VolumePassword").Text ?? "");
            Assert.Empty(Find<TextBox>("CommunicationPassword").Text ?? "");
        }

        async Task CheckAsync()
        {
            Assert.True(dialog.TryGetPlatformHandle()?.Handle is { } handle && handle != IntPtr.Zero);
            var panel = Find<StackPanel>("SharePanel");
            var status = Find<TextBlock>("Status");
            var prepare = Find<Button>("Prepare");
            var send = Find<Button>("Send");
            var retry = Find<Button>("Retry");
            var summary = Find<SelectableTextBlock>("PreparedSummary");
            void FillPasswords(string ownerPassword)
            {
                Find<TextBox>("VolumePassword").Text = ownerPassword;
                Find<TextBox>("CommunicationPassword").Text = communicationPassword;
            }

            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            async Task ClickAsync(Button button)
            {
                Assert.True(button.IsEffectivelyEnabled && button.IsEffectivelyVisible);
                button.BringIntoView();
                new ButtonAutomationPeer(button).Invoke();
                while (!panel.IsEnabled) await Task.Delay(25, deadline.Token);
            }

            Assert.False(send.IsEnabled);
            Assert.False(retry.IsEnabled);
            Assert.Equal('*', Find<TextBox>("VolumePassword").PasswordChar);
            Assert.Equal('*', Find<TextBox>("CommunicationPassword").PasswordChar);
            Find<TextBox>("Deployment").Text = self.DeploymentId.ToString("D");
            Find<TextBox>("SelfId").Text = self.UserId;
            Find<TextBox>("SelfFingerprint").Text = self.Fingerprint;
            Find<TextBox>("VolumeId").Text = volumeId.ToString("D");
            Find<TextBox>("SlotId").Text = slotId.ToString("D");
            Find<TextBox>("RecipientId").Text = recipient.UserId;
            Find<TextBox>("RecipientFingerprint").Text =
                (recipient.Fingerprint[0] == '0' ? "1" : "0") + recipient.Fingerprint[1..];
            FillPasswords(volumePassword);
            await ClickAsync(prepare);
            Assert.Contains("準備に失敗", status.Text!);
            Assert.False(send.IsEnabled);
            ClearFieldsAssert();

            Find<TextBox>("RecipientFingerprint").Text = recipient.Fingerprint;
            FillPasswords("synthetic-incorrect-volume-password");
            await ClickAsync(prepare);
            Assert.Contains("準備に失敗", status.Text!);
            Assert.False(send.IsEnabled);
            ClearFieldsAssert();

            FillPasswords(volumePassword);
            await ClickAsync(prepare);
            Assert.Contains("未送信", summary.Text!);
            Assert.Contains(recipient.UserId, summary.Text!);
            Assert.Equal(0, handler.PutCount);
            ClearFieldsAssert();

            await ClickAsync(send);
            Assert.Equal(1, handler.PutCount);
            Assert.False(send.IsEnabled);
            Assert.True(retry.IsEnabled);
            Assert.Contains("送信結果未確認", summary.Text!);
            await ClickAsync(retry);
            Assert.Equal(2, handler.PutCount);
            Assert.Equal(handler.FirstDigest, handler.RetryDigest);
            Assert.Contains("送信済み", status.Text!);
            Assert.False(send.IsEnabled);
            Assert.False(retry.IsEnabled);
            Assert.Empty(summary.Text ?? "");
            ClearFieldsAssert();
            Console.WriteLine("V8 owner native window: independent pin and password checks, explicit send and exact retry after lost response.");
        }
    }

    private sealed class LostFirstShareReply(HttpMessageHandler inner, Guid volumeId, Guid slotId) : DelegatingHandler(inner)
    {
        private int _puts;
        public int PutCount => Volatile.Read(ref _puts);
        public string? FirstDigest { get; private set; }
        public string? RetryDigest { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (request.Method != HttpMethod.Put ||
                request.RequestUri?.AbsolutePath != $"/api/v8/owner/volumes/{volumeId:D}/recipients/{slotId:D}")
                return await base.SendAsync(request, ct);

            var attempt = Interlocked.Increment(ref _puts);
            var digest = Convert.ToHexString(SHA256.HashData(await request.Content!.ReadAsByteArrayAsync(ct)));
            var response = await base.SendAsync(request, ct);
            if (attempt == 1)
            {
                using (response) Assert.Equal(HttpStatusCode.Created, response.StatusCode);
                FirstDigest = digest;
                throw new HttpRequestException("Synthetic receipt loss after successful commit.");
            }

            RetryDigest = digest;
            Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
            return response;
        }
    }
}
