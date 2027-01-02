using System.Text.Json;
using Avalonia.Automation.Peers;
using Avalonia.Controls;
using Avalonia.VisualTree;
using CistaNAS.Client.ViewModels;
using CistaNAS.Client.Views;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Tests;

internal static class NativeV8ReceivedSharesFixture
{
    public static async Task RunAsync(Window owner, DesktopV8ReceiverSession session, Guid slotId, Guid volume,
        V8ContactIdentityCard ownerCard, Guid fileId, string password, string exactText, Func<int[]> chunkRequests, Guid imageFileId, Guid? videoFileId, Guid? silentVideoFileId)
    {
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(session.Lifetime);
        var dialog = new V8ReceivedSharesWindow(session with { Lifetime = lifetime.Token });
        var checkedDialog = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        dialog.Opened += async (_, _) =>
        {
            try
            {
                await CheckAsync(dialog, session.State.Enrollment!.Card, slotId, volume, ownerCard, fileId, password, exactText, chunkRequests, imageFileId, videoFileId, silentVideoFileId);
                lifetime.Cancel();
                checkedDialog.TrySetResult();
            }
            catch (Exception error)
            {
                checkedDialog.TrySetException(error);
                dialog.Close();
            }
        };
        var closed = dialog.ShowDialog(owner);
        try
        {
            await checkedDialog.Task.WaitAsync(TimeSpan.FromSeconds(silentVideoFileId.HasValue ? 100 : 55));
            await closed.WaitAsync(TimeSpan.FromSeconds(3));
            Assert.False(dialog.IsVisible);
            Assert.Empty(dialog.FindControl<ListBox>("VolumeRows")!.Items);
            Assert.Empty(dialog.FindControl<SelectableTextBlock>("VerifiedSummary")!.Text ?? "");
            Assert.Empty(dialog.FindControl<TextBlock>("PreviewText")!.Text ?? "");
            Assert.Empty(dialog.FindControl<TextBox>("PreviewPassword")!.Text ?? "");
            Assert.Null(dialog.FindControl<Image>("PreviewImage")!.Source);
            Assert.Null(dialog.FindControl<VideoPreview>("PreviewVideo")!.Input);
            Console.WriteLine("V8_DESKTOP_SIGNED_INLINE_LOGOUT_CLEARED");
        }
        finally { if (dialog.IsVisible) dialog.Close(); }
    }

    // Exercise the real native window with a second, disposable received slot.
    // The original slot remains available to the existing Viewer and later read tests.
    public static async Task RunRevokeAsync(Window owner, DesktopV8ReceiverSession session,
        Guid slotId, Guid volume, V8ContactIdentityCard ownerCard, Guid fileId, string password,
        string exactText, Func<int[]> deleteStatuses)
    {
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(session.Lifetime);
        var dialog = new V8ReceivedSharesWindow(session with { Lifetime = lifetime.Token });
        var checkedDialog = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        dialog.Opened += async (_, _) =>
        {
            try
            {
                Assert.True(dialog.TryGetPlatformHandle()?.Handle is { } handle && handle != IntPtr.Zero);
                T Find<T>(string name) where T : Control => Assert.IsType<T>(dialog.FindControl<T>(name));
                void Click(string label)
                {
                    var button = Assert.Single(dialog.GetVisualDescendants().OfType<Button>()
                        .Where(x => x.Content is string s && s == label));
                    Assert.True(button.IsEffectivelyEnabled && button.IsEffectivelyVisible, label);
                    button.BringIntoView();
                    new ButtonAutomationPeer(button).Invoke();
                }
                using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(28));
                async Task IdleAsync()
                {
                    while (!Find<StackPanel>("ReceivedPanel").IsEnabled) await Task.Delay(25, deadline.Token);
                }
                var self = session.State.Enrollment!.Card;
                Find<TextBox>("Deployment").Text = self.DeploymentId.ToString("D");
                Find<TextBox>("SelfId").Text = self.UserId;
                Find<TextBox>("SelfFingerprint").Text = self.Fingerprint;
                Find<TextBox>("SlotId").Text = slotId.ToString("D");
                Click("受信候補を更新");
                await IdleAsync();
                var rows = Find<ListBox>("VolumeRows");
                Assert.Contains(volume.ToString("D"), Assert.Single(rows.Items)!.ToString()!);
                rows.SelectedIndex = 0;
                Find<TextBox>("OwnerId").Text = ownerCard.UserId;
                Find<TextBox>("OwnerFingerprint").Text = ownerCard.Fingerprint;
                Find<TextBox>("OwnerCard").Text = JsonSerializer.Serialize(ownerCard, new JsonSerializerOptions(JsonSerializerDefaults.Web));
                Click("選んだ候補の署名を照合");
                await IdleAsync();
                Assert.Contains("署名を照合しました", Find<TextBlock>("Status").Text!);
                Click("共有ファイル候補を表示");
                await IdleAsync();
                var files = Find<ListBox>("FileRows");
                files.SelectedItem = Assert.Single(files.Items, r => r!.ToString()!.Contains(fileId.ToString("D"), StringComparison.Ordinal));
                Find<TextBox>("PreviewPassword").Text = password;
                Click("署名を照合してテキストを開く");
                await IdleAsync();
                Assert.Equal(exactText, Find<TextBlock>("PreviewText").Text);
                Assert.True(Find<TextBlock>("PreviewText").IsEffectivelyVisible);

                Assert.Empty(deleteStatuses());
                Click("この受領共有を解除…");
                Assert.True(Find<StackPanel>("RevokeConfirmPanel").IsEffectivelyVisible);
                Assert.Contains(volume.ToString("D"), Find<TextBlock>("RevokeConfirmText").Text!);
                Click("キャンセル");
                Assert.False(Find<StackPanel>("RevokeConfirmPanel").IsVisible);
                Assert.Equal(exactText, Find<TextBlock>("PreviewText").Text);
                Assert.Empty(deleteStatuses());
                Click("この受領共有を解除…");
                Click("受領共有の解除を確定");
                await IdleAsync();
                Assert.Equal(new[] { 204 }, deleteStatuses());
                Assert.Contains("受領共有を解除しました", Find<TextBlock>("Status").Text!);
                Assert.Empty(rows.Items);
                Assert.Empty(files.Items);
                Assert.Empty(Find<SelectableTextBlock>("VerifiedSummary").Text ?? "");
                Assert.Empty(Find<TextBlock>("PreviewText").Text ?? "");
                Assert.Empty(Find<TextBox>("PreviewPassword").Text ?? "");
                Assert.Null(Find<Image>("PreviewImage").Source);
                Assert.Null(Find<VideoPreview>("PreviewVideo").Input);
                Assert.False(Find<StackPanel>("RevokeConfirmPanel").IsVisible);
                Console.WriteLine("V8_RISK_RECIPIENT_REVOKE_WIN32 CONFIRM_CANCEL_NO_DELETE CONFIRM_HTTP204 EXACT_ONE_DELETE PREVIEW_AND_NAMESPACE_CLEARED");
                lifetime.Cancel();
                checkedDialog.TrySetResult();
            }
            catch (Exception error)
            {
                checkedDialog.TrySetException(error);
                dialog.Close();
            }
        };
        var closed = dialog.ShowDialog(owner);
        try
        {
            await checkedDialog.Task.WaitAsync(TimeSpan.FromSeconds(35));
            await closed.WaitAsync(TimeSpan.FromSeconds(3));
        }
        finally { if (dialog.IsVisible) dialog.Close(); }
    }

    private static async Task CheckAsync(V8ReceivedSharesWindow dialog, V8ContactIdentityCard self,
        Guid slotId, Guid volume, V8ContactIdentityCard owner, Guid fileId, string password, string exactText, Func<int[]> chunkRequests, Guid imageFileId, Guid? videoFileId, Guid? silentVideoFileId)
    {
        Assert.True(dialog.TryGetPlatformHandle()?.Handle is { } handle && handle != IntPtr.Zero);
        T Find<T>(string name) where T : Control => Assert.IsType<T>(dialog.FindControl<T>(name));
        var panel = Find<StackPanel>("ReceivedPanel");
        var status = Find<TextBlock>("Status");
        var summary = Find<SelectableTextBlock>("VerifiedSummary");
        var rows = Find<ListBox>("VolumeRows");
        void Click(string label)
        {
            var button = Assert.Single(dialog.GetVisualDescendants().OfType<Button>().Where(x => x.Content is string s && s == label));
            Assert.True(button.IsEffectivelyEnabled && button.IsEffectivelyVisible, label);
            button.BringIntoView();
            new ButtonAutomationPeer(button).Invoke();
        }

        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(silentVideoFileId.HasValue ? 90 : 48));
        async Task IdleAsync()
        {
            while (!panel.IsEnabled) await Task.Delay(25, deadline.Token);
        }

        Assert.Empty(rows.Items);
        Assert.False(Find<Button>("Certify").IsEnabled);
        Find<TextBox>("Deployment").Text = self.DeploymentId.ToString("D");
        Find<TextBox>("SelfId").Text = self.UserId;
        Find<TextBox>("SelfFingerprint").Text = self.Fingerprint;
        Find<TextBox>("SlotId").Text = Guid.NewGuid().ToString("D");
        Click("受信候補を更新");
        await IdleAsync();
        Assert.Contains("利用できません", status.Text!);
        Assert.Empty(rows.Items);

        Find<TextBox>("SlotId").Text = slotId.ToString("D");
        Click("受信候補を更新");
        await IdleAsync();
        Assert.Contains("未照合", status.Text!);
        Assert.Contains(volume.ToString("D"), Assert.Single(rows.Items)!.ToString()!);
        Assert.Empty(summary.Text ?? "");
        rows.SelectedIndex = 0;
        Find<TextBox>("OwnerId").Text = owner.UserId;
        Find<TextBox>("OwnerFingerprint").Text = new string('A', 64);
        Find<TextBox>("OwnerCard").Text = JsonSerializer.Serialize(owner, new JsonSerializerOptions(JsonSerializerDefaults.Web));
        Click("選んだ候補の署名を照合");
        await IdleAsync();
        Assert.Contains("一致しません", status.Text!);
        Assert.Empty(summary.Text ?? "");

        Find<TextBox>("OwnerFingerprint").Text = owner.Fingerprint;
        Click("選んだ候補の署名を照合");
        await IdleAsync();
        Assert.Contains("署名を照合しました", status.Text!);
        Assert.Contains("未解錠", summary.Text!);
        Assert.Contains(volume.ToString("D"), summary.Text!);
        Assert.Contains(owner.UserId, summary.Text!);

        Click("共有ファイル候補を表示");
        await IdleAsync();
        var files = Find<ListBox>("FileRows");
        var fileRow = Assert.Single(files.Items, x => x!.ToString()!.Contains(fileId.ToString("D"), StringComparison.Ordinal));
        Assert.Contains("世代 2", fileRow!.ToString());
        files.SelectedItem = fileRow;
        var passwordBox = Find<TextBox>("PreviewPassword");
        var text = Find<TextBlock>("PreviewText");
        var scroll = Find<ScrollViewer>("PreviewScroll");
        Assert.False(passwordBox.IsUndoEnabled);
        Assert.Equal('●', passwordBox.PasswordChar);

        Assert.Empty(chunkRequests());
        async Task OpenAsync(string attempted, bool expectRead)
        {
            int before = chunkRequests().Length;
            passwordBox.Text = attempted;
            Click("署名を照合してテキストを開く");
            await IdleAsync();
            Assert.Empty(passwordBox.Text ?? "");
            Assert.Equal(expectRead ? new[] { 0, 1 } : Array.Empty<int>(), chunkRequests().Skip(before));
        }
        void Cleared()
        {
            Assert.Empty(text.Text ?? "");
            Assert.False(scroll.IsVisible);
            Assert.False(text.IsVisible);
            Assert.False(text.IsEffectivelyVisible);
            Assert.Empty(passwordBox.Text ?? "");
        }
        await OpenAsync(password + "!", expectRead: false);
        Cleared();
        Assert.Contains("開けませんでした", Find<TextBlock>("PreviewStatus").Text);
        await OpenAsync(password, expectRead: true);
        Assert.Equal(exactText, text.Text);
        Assert.True(scroll.IsEffectivelyVisible);
        Assert.True(text.IsEffectivelyVisible);
        Assert.Contains("署名を照合済み", Find<TextBlock>("PreviewStatus").Text);

        Click("表示を消す");
        Cleared();
        await OpenAsync(password, expectRead: true);
        Assert.Equal(exactText, text.Text);
        files.SelectedIndex = -1;
        Cleared();
        files.SelectedItem = fileRow;
        await OpenAsync(password, expectRead: true);
        Assert.Equal(exactText, text.Text);
        var image = Find<Image>("PreviewImage");
        files.SelectedItem = Assert.Single(files.Items, x => x!.ToString()!.Contains(imageFileId.ToString("D"), StringComparison.Ordinal));
        Cleared();
        passwordBox.Text = password;
        Click("署名を照合して画像を開く");
        await IdleAsync();
        var bitmap = Assert.IsAssignableFrom<Avalonia.Media.Imaging.Bitmap>(image.Source);
        Assert.Equal(new Avalonia.PixelSize(13, 7), bitmap.PixelSize);
        Assert.True(image.IsEffectivelyVisible);
        Assert.Empty(text.Text ?? "");
        Assert.Empty(passwordBox.Text ?? "");
        Console.WriteLine("V8_DESKTOP_SIGNED_IMAGE_WIN32: authenticated PNG visible, 13 x 7.");
        Assert.Equal(new[] { 0, 1, 0, 1, 0, 1, 0 }, chunkRequests());

        if (videoFileId is Guid videoId)
        {
            var video = Find<VideoPreview>("PreviewVideo");
            video.ConfigureSmokePlayback = player => player.Mute = true;
            var imageRow = files.SelectedItem;
            files.SelectedItem = Assert.Single(files.Items, row => row!.ToString()!.Contains(videoId.ToString("D"), StringComparison.Ordinal));
            Assert.Null(image.Source);
            passwordBox.Text = password;
            Click("MP4を開く");
            await IdleAsync();
            Assert.True(video.Input is not null, Find<TextBlock>("PreviewStatus").Text ?? "No playback status");
            Stream stream = Assert.IsAssignableFrom<Stream>(video.Input);
            while (video.ObservePlayback() is not { HasNativeSurface: true, IsSeekable: true, DisplayedPictures: > 0, Position: > 0 })
                await Task.Delay(50, deadline.Token);
            Assert.Empty(passwordBox.Text ?? "");
            Assert.True(chunkRequests().Length > 7);
            Click("再生 / 一時停止");
            while (video.ObservePlayback() is not { State: LibVLCSharp.Shared.VLCState.Paused })
                await Task.Delay(50, deadline.Token);
            long before = video.ObservePlayback()!.Value.Position;
            Click("10秒進む");
            Click("再生 / 一時停止");
            while (video.ObservePlayback() is not { Position: var position } || position < before + 6_000)
                await Task.Delay(50, deadline.Token);
            Click("表示を消す");
            await video.NativePlaybackStopped.WaitAsync(deadline.Token);
            Assert.Null(video.Input);
            Assert.Null(video.ObservePlayback());
            Assert.False(stream.CanRead);
            int stopped = chunkRequests().Length;
            files.SelectedItem = imageRow;
            passwordBox.Text = password;
            Click("署名を照合して画像を開く");
            await IdleAsync();
            Assert.IsAssignableFrom<Avalonia.Media.Imaging.Bitmap>(image.Source);
            Assert.Equal(new[] { 0 }, chunkRequests().Skip(stopped));
            Console.WriteLine("V8_DESKTOP_SIGNED_MP4_WIN32: authenticated upload and playback, native frames, pause, seek, stop.");
        }
        if (silentVideoFileId is Guid silentId)
        {
            var video=Find<VideoPreview>("PreviewVideo");
            video.ConfigureSmokePlayback=player=>player.Mute=true;
            files.SelectedItem=Assert.Single(files.Items,row=>row!.ToString()!.Contains(silentId.ToString("D"),StringComparison.Ordinal));
            Assert.Null(image.Source);
            passwordBox.Text=password; Click("MP4を開く"); await IdleAsync();
            Stream stream=Assert.IsAssignableFrom<Stream>(video.Input);
            async Task WaitForAsync(Func<bool> ready,string stage)
            {
                var timer=System.Diagnostics.Stopwatch.StartNew();
                while(!ready())
                {
                    if(timer.Elapsed>=TimeSpan.FromSeconds(8))
                    {
                        var o=video.ObservePlayback();
                        throw new TimeoutException($"Silent actual V8 {stage}: state={o?.State} position={o?.Position} fraction={o?.Fraction} duration={o?.Duration} displayed={o?.DisplayedPictures} pending={video.IsSeekPending}");
                    }
                    await Task.Delay(40,deadline.Token);
                }
            }
            await WaitForAsync(()=>video.ObservePlayback() is {HasNativeSurface:true,IsSeekable:true,State:LibVLCSharp.Shared.VLCState.Playing,DisplayedPictures:>0,Position:>100},"startup");
            Assert.Equal(0,video.ObservePlayback()!.Value.DecodedAudio);
            Assert.Empty(passwordBox.Text??"");
            for(int i=0;i<6;i++)
            {
                var before=video.ObservePlayback()!.Value;
                bool forward=before.Position<6000;
                long target=Math.Max(0,before.Position+(forward?10000:-10000));
                Console.WriteLine($"V8_SILENT_SEEK_BEFORE step={i+1} time={before.Position} fraction={before.Fraction} duration={before.Duration} frames={before.DisplayedPictures} stream={stream.Position}/{stream.Length}");
                try
                {
                    Click(forward?"10秒進む":"10秒戻る");
                    await WaitForAsync(()=>video.ObservePlayback() is {State:LibVLCSharp.Shared.VLCState.Playing} o
                        && Math.Abs(o.Position-target)<=1800,$"seek {i+1} target {target}");
                    var landed=video.ObservePlayback()!.Value;
                    Console.WriteLine($"V8_SILENT_SEEK_LANDED step={i+1} time={landed.Position} fraction={landed.Fraction} duration={landed.Duration} frames={landed.DisplayedPictures} stream={stream.Position}/{stream.Length}");
                    await WaitForAsync(()=>video.ObservePlayback() is {State:LibVLCSharp.Shared.VLCState.Playing} o
                        && o.Position>=landed.Position+100&&o.DisplayedPictures>landed.DisplayedPictures&&!video.IsSeekPending,$"seek {i+1} decoded motion");
                }
                catch (TimeoutException original)
                {
                    // This is a diagnostic, not a passing fallback. Reopen the same
                    // authenticated silent fixture from a fresh native player, then
                    // compare the existing audio test's pause/seek/resume sequence.
                    // Always rethrow the original direct-seek failure.
                    Console.WriteLine($"V8_SILENT_DIRECT_SEEK_FAILED {original.Message} stream={stream.Position}/{stream.Length}");
                    try
                    {
                        Click("表示を消す");
                        await video.NativePlaybackStopped.WaitAsync(deadline.Token);
                        Assert.False(stream.CanRead);
                        passwordBox.Text=password; Click("MP4を開く"); await IdleAsync();
                        Stream diagnosticStream=Assert.IsAssignableFrom<Stream>(video.Input);
                        await WaitForAsync(()=>video.ObservePlayback() is {HasNativeSurface:true,IsSeekable:true,State:LibVLCSharp.Shared.VLCState.Playing,DisplayedPictures:>0,Position:>100},"diagnostic fresh startup");
                        Click("再生 / 一時停止");
                        await WaitForAsync(()=>video.ObservePlayback() is {State:LibVLCSharp.Shared.VLCState.Paused},"diagnostic paused");
                        var paused=video.ObservePlayback()!.Value;
                        Click("10秒進む");
                        Click("再生 / 一時停止");
                        await WaitForAsync(()=>video.ObservePlayback() is {State:LibVLCSharp.Shared.VLCState.Playing} o
                            && Math.Abs(o.Position-(paused.Position+10000))<=1800,"diagnostic pause-seek target");
                        var diagnosticLanded=video.ObservePlayback()!.Value;
                        await WaitForAsync(()=>video.ObservePlayback() is {State:LibVLCSharp.Shared.VLCState.Playing} o
                            && o.Position>=diagnosticLanded.Position+100&&o.DisplayedPictures>diagnosticLanded.DisplayedPictures&&!video.IsSeekPending,"diagnostic pause-seek decoded motion");
                        var recovered=video.ObservePlayback()!.Value;
                        Assert.Equal(0,recovered.DecodedAudio);
                        Console.WriteLine($"V8_SILENT_PAUSE_SEEK_DIAGNOSTIC_MOTION time={recovered.Position} frames={recovered.DisplayedPictures} stream={diagnosticStream.Position}/{diagnosticStream.Length}");
                        Click("表示を消す");
                        await video.NativePlaybackStopped.WaitAsync(deadline.Token);
                        Assert.False(diagnosticStream.CanRead);
                    }
                    catch (Exception diagnostic) { Console.WriteLine($"V8_SILENT_PAUSE_SEEK_DIAGNOSTIC_FAILED {diagnostic.GetType().Name}: {diagnostic.Message}"); }
                    throw;
                }
                var after=video.ObservePlayback()!.Value;
                Assert.Equal(0,after.DecodedAudio);
                Console.WriteLine($"V8_SIGNED_SILENT_SEEK_REAL_UI step={i+1} target={target} position={after.Position} frames={after.DisplayedPictures} decodedAudio={after.DecodedAudio}");
            }
            Click("表示を消す");
            await video.NativePlaybackStopped.WaitAsync(deadline.Token);
            Assert.Null(video.Input); Assert.Null(video.ObservePlayback()); Assert.False(stream.CanRead);
            Assert.False(video.IsSeekPending); Assert.Empty(passwordBox.Text??"");
            Console.WriteLine("V8_DESKTOP_SIGNED_SILENT_MP4_WIN32: six actual seeks, sustained decoded motion, no audio, native close released.");
        }
        // The caller now cancels the real session and ensures that the dialog and content clear.
        Console.WriteLine("V8_DESKTOP_SIGNED_INLINE_WIN32: exact text visible; wrong password, close and selection cleared.");
    }
}
