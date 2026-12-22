using System.Net;
using Avalonia.Automation.Peers;
using Avalonia.Controls;
using CistaNAS.Client.Api;
using CistaNAS.Client.Views;

namespace CistaNAS.Tests;

internal static class NativeV8OwnerSaveFixture
{
    public static async Task<Guid> RunAsync(Window owner, Uri origin, string ownerToken, Func<HttpMessageHandler> newHandler,
        Func<CistaNasV8SigningIdentityClient, Task<(V8OwnerVolumesSession Login, V8OwnOwnerVolume Volume)>> prepare,
        string sourcePath, string volumePassword, string communicationPassword)
    {
        using var handler = new LoseCommitReply(newHandler());
        using var client = new CistaNasV8SigningIdentityClient(origin, ownerToken, handler);
        var (login, volume) = await prepare(client);
        using var lifetime = new CancellationTokenSource();
        int picks = 0;
        var dialog = new V8OwnerSaveWindow(client, login, volume, lifetime.Token, ct =>
        {
            ct.ThrowIfCancellationRequested();
            picks++;
            var stream = new FileStream(sourcePath, FileMode.Open, FileAccess.Read, FileShare.Read, 4096, useAsync: true);
            return Task.FromResult<V8OwnerSaveWindow.Source?>(new(stream, stream.Length, Path.GetFileName(sourcePath)));
        }, chunkSize: 4096);
        var result = new TaskCompletionSource<Guid>(TaskCreationOptions.RunContinuationsAsynchronously);
        dialog.Opened += async (_, _) =>
        {
            try
            {
                var file = await CheckAsync();
                lifetime.Cancel();
                result.TrySetResult(file);
            }
            catch (Exception ex)
            {
                result.TrySetException(ex);
                dialog.Close();
            }
        };
        var closed = dialog.ShowDialog(owner);
        try
        {
            var file = await result.Task.WaitAsync(TimeSpan.FromSeconds(40));
            await closed.WaitAsync(TimeSpan.FromSeconds(3));
            Assert.False(dialog.IsVisible);
            Assert.Empty(Find<SelectableTextBlock>("Prepared").Text ?? "");
            Assert.Empty(Find<TextBox>("VolumePassword").Text ?? "");
            Assert.Empty(Find<TextBox>("SigningPassword").Text ?? "");
            return file;
        }
        finally { if (dialog.IsVisible) dialog.Close(); }

        T Find<T>(string name) where T : Control => Assert.IsType<T>(dialog.FindControl<T>(name));

        async Task<Guid> CheckAsync()
        {
            Assert.True(dialog.TryGetPlatformHandle()?.Handle is { } handle && handle != IntPtr.Zero);
            var password = Find<TextBox>("VolumePassword");
            var pick = Find<Button>("Pick");
            var send = Find<Button>("Send");
            var retry = Find<Button>("Retry");
            var panel = Find<StackPanel>("SavePanel");
            var status = Find<TextBlock>("Status");
            var prepared = Find<SelectableTextBlock>("Prepared");
            Assert.Equal('*', password.PasswordChar);
            Assert.False(send.IsEnabled);
            using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(35));
            async Task Click(Button button, Func<bool> finished)
            {
                button.BringIntoView();
                Assert.True(button.IsEffectivelyVisible && button.IsEffectivelyEnabled);
                new ButtonAutomationPeer(button).Invoke();
                while (!panel.IsEnabled || !finished()) await Task.Delay(20, stop.Token);
            }

            var signer = Find<TextBox>("SigningPassword");
            Assert.Equal('*', signer.PasswordChar);
            password.Text = "incorrect-local-owner-password";
            signer.Text = communicationPassword;
            await Click(pick, () => status.Text?.Contains("準備に失敗", StringComparison.Ordinal) == true);
            Assert.Empty(password.Text ?? "");
            Assert.Empty(signer.Text ?? "");
            Assert.Equal(0, handler.WriteRequests);
            Assert.False(send.IsEnabled);

            password.Text = volumePassword;
            signer.Text = "incorrect-communication-password";
            await Click(pick, () => status.Text?.Contains("準備に失敗", StringComparison.Ordinal) == true);
            Assert.Empty(password.Text ?? "");
            Assert.Empty(signer.Text ?? "");
            Assert.Equal(0, handler.WriteRequests);
            Assert.False(send.IsEnabled);

            password.Text = volumePassword;
            signer.Text = communicationPassword;
            await Click(pick, () => send.IsEnabled);
            Assert.Empty(password.Text ?? "");
            Assert.Empty(signer.Text ?? "");
            Assert.Equal(0, handler.WriteRequests);
            Assert.Contains("未送信", prepared.Text!);
            Assert.Contains(Path.GetFileName(sourcePath), prepared.Text!);
            Assert.Equal(3, picks);
            File.Delete(sourcePath);
            await Click(send, () => retry.IsEnabled);
            Assert.False(signer.IsEffectivelyEnabled);
            Assert.Empty(signer.Text ?? "");
            Assert.Equal(1, handler.Commits);
            Assert.Equal(1, handler.Admissions);
            Assert.Equal(2, handler.Chunks);
            Assert.False(pick.IsEnabled);
            await Click(retry, () => status.Text?.Contains("共有用署名の保存を確認", StringComparison.Ordinal) == true);
            Assert.Equal(2, handler.Commits);
            Assert.Equal(1, handler.Admissions);
            Assert.Equal(2, handler.Chunks);
            Assert.Equal(3, picks);
            Assert.Empty(prepared.Text ?? "");
            Assert.False(retry.IsEnabled);
            return handler.FileId ?? throw new InvalidDataException("No saved file ID.");
        }
    }

    private sealed class LoseCommitReply(HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        private int _admissions, _chunks, _commits;
        public int Admissions => Volatile.Read(ref _admissions);
        public int Chunks => Volatile.Read(ref _chunks);
        public int Commits => Volatile.Read(ref _commits);
        public int WriteRequests => Admissions + Chunks + Commits;
        public Guid? FileId { get; private set; }
        private byte[]? _firstCommit;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            string? path = request.RequestUri?.AbsolutePath;
            if (path?.EndsWith("/owner-proof", StringComparison.Ordinal) == true)
                throw new InvalidOperationException("Atomic save may not make a separate proof request.");
            if (path?.Contains("/named-saves/", StringComparison.Ordinal) != true) return await base.SendAsync(request, ct);
            if (path.EndsWith("/admission", StringComparison.Ordinal)) Interlocked.Increment(ref _admissions);
            if (path.Contains("/chunks/", StringComparison.Ordinal)) Interlocked.Increment(ref _chunks);
            if (!path.EndsWith("/commit", StringComparison.Ordinal)) return await base.SendAsync(request, ct);
            var attempt = Interlocked.Increment(ref _commits);
            var body = await request.Content!.ReadAsByteArrayAsync(ct);
            var response = await base.SendAsync(request, ct);
            if (attempt == 1)
            {
                using (response) Assert.Equal(HttpStatusCode.OK, response.StatusCode);
                FileId = Guid.Parse(path.Split('/', StringSplitOptions.RemoveEmptyEntries)[6]);
                _firstCommit = body;
                throw new HttpRequestException("Synthetic reply loss after a real successful V8 save.");
            }
            Assert.Equal(_firstCommit, body);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            return response;
        }
    }
}
