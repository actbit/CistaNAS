using System.Net.Http.Json;
using CistaNAS.Mobile.Core.Services;
using CistaNAS.Mobile.Core.ViewModels;

namespace CistaNAS.Tests;

public sealed class MobileProviderUploadLifecycleTests
{

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task E2E211ProviderStopsReadingAfterSuccessfulSelection(bool providerCancellation, bool callerCancellation)
    {
        const string origin="https://127.0.0.1:25443", vol="qa-volume", pending="file-new-pending";
        using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var traffic=new System.Collections.Concurrent.ConcurrentQueue<(string path,HttpMethod method)>();
        byte[] key=new byte[32];
        byte[] oldBytes=System.Text.Encoding.UTF8.GetBytes("independent generated old bytes");
        var objects=new Dictionary<string,byte[]> { ["file-old"]=oldBytes.ToArray() };
        string OldHash()=>Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(objects["file-old"]));
        string expectedHash=OldHash();
        using var caller = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token);
        var source = new InterruptedProviderStream(providerCancellation, callerCancellation ? caller : null);
        var encryptedOld=CistaNAS.Shared.Crypto.E2eeCrypto.EncryptFilename("old.txt",key);
        using var app=new AppServices(new MemorySecureKeyStore(),new MemoryAppSettings(),new RecordingFileViewer(),new Handler((r,_)=>
        {
            var p=r.RequestUri!.AbsolutePath;
            traffic.Enqueue((p,r.Method));
            object body;
            if(r.Method==HttpMethod.Get)
                body=new { files=new [] { new { fileId="file-old", encryptedName=encryptedOld } },directories=Array.Empty<object>(),revision=0 };
            else if(p.EndsWith("/create-file",StringComparison.Ordinal))
            {
                objects.Add(pending,[]);
                body=new { fileId=pending,writeLeaseToken="lease-synthetic",uploadPending=true };
            }
            else if(r.Method==HttpMethod.Delete && p.EndsWith("/files/"+pending,StringComparison.Ordinal))
            {
                objects.Remove(pending);
                body=new { ok=true };
            }
            else if(r.Method==HttpMethod.Delete && p.EndsWith("/write-lease",StringComparison.Ordinal))
                body=new { ok=true };
            else
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.BadRequest));
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content=JsonContent.Create(body) });
        }));
        app.Session.ConfigureServer(origin);
        app.Session.SetToken("synthetic-token");
        app.E2ee.StoreKey(vol,key,4096);
        var vm=new FileBrowserViewModel(app,new CistaNAS.Client.Api.VolumeListItem {Name=vol,EncryptionMode="e2ee"});
        bool selected=false;
        await vm.PickAndUploadAsync(() =>
        {
            selected=true;
            return Task.FromResult<FileBrowserViewModel.UploadSource?>(new("new.txt",32,()=>source));
        }, caller.Token).WaitAsync(deadline.Token);
        Assert.True(selected);
        Assert.Equal(1,source.Attempts);
        Assert.False(source.CallerWasCancelled);
        Assert.False(source.CanRead);
        Assert.False(vm.IsBusy);
        if (!callerCancellation)
            Assert.Contains(traffic, x => x.path.EndsWith("/files/" + pending, StringComparison.Ordinal) && x.method == HttpMethod.Delete);
        Assert.DoesNotContain(traffic,x=>x.path.Contains("upload-chunk",StringComparison.Ordinal)
            || x.path.Contains("finalize",StringComparison.Ordinal)
            || (x.path.Contains("file-old",StringComparison.Ordinal) && x.method!=HttpMethod.Get));
        if (!callerCancellation) Assert.False(objects.ContainsKey(pending));
        Assert.Equal(expectedHash, OldHash());
        if (callerCancellation) Assert.Null(vm.Error);
        else if (providerCancellation) Assert.Contains("ファイルの読み取りが提供元で取り消された", vm.Error);
        else Assert.Equal("Synthetic provider read ended.", vm.Error);
    }

    private sealed class InterruptedProviderStream(bool providerCancellation, CancellationTokenSource? caller) : MemoryStream
    {
        private readonly CancellationTokenSource provider = new();
        public int Attempts { get; private set; }
        public bool CallerWasCancelled { get; private set; }
        public override ValueTask<int> ReadAsync(Memory<byte> buffer,CancellationToken cancellationToken=default)
        {
            Attempts++;
            CallerWasCancelled=cancellationToken.IsCancellationRequested;
            if (caller is not null)
            {
                caller.Cancel();
                return ValueTask.FromCanceled<int>(cancellationToken);
            }
            if (!providerCancellation) return ValueTask.FromException<int>(new IOException("Synthetic provider read ended."));
            provider.Cancel();
            return ValueTask.FromCanceled<int>(provider.Token);
        }
        protected override void Dispose(bool disposing)
        {
            if(disposing)provider.Dispose();
            base.Dispose(disposing);
        }
    }

    private sealed class Handler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) => send(request, ct);
    }
}
