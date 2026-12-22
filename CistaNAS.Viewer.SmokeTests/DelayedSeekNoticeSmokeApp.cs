using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using Avalonia;
using Avalonia.Automation.Peers;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Themes.Fluent;
using Avalonia.VisualTree;
using CistaNAS.Client.Api;
using CistaNAS.Client.Services;
using CistaNAS.Client.ViewModels;
using CistaNAS.Client.Views;
using LibVLCSharp.Shared;
namespace CistaNAS.Viewer.SmokeTests;
public sealed class DelayedSeekNoticeSmokeApp : Application
{
    private static Dictionary<string,byte[]> _data=null!;
    private static string _mode="";
    public static int Run(string[] args)
    {
        if(args.Length!=2||!OperatingSystem.IsLinux()||args[1] is not ("single" or "burst" or "paused" or "close-pending"))return 2;
        _mode=args[1];
        _data=new(){["seek.mp4"]=File.ReadAllBytes(args[0])};
        DesktopVideoRuntime.PrepareWindowing();
        return AppBuilder.Configure<DelayedSeekNoticeSmokeApp>().UsePlatformDetect().StartWithClassicDesktopLifetime([]);
    }
    public override void Initialize()=>Styles.Add(new FluentTheme());
    public override void OnFrameworkInitializationCompleted()
    {
        var desktop=(IClassicDesktopStyleApplicationLifetime)ApplicationLifetime!;
        desktop.ShutdownMode=ShutdownMode.OnExplicitShutdown;
        var handler=new PreviewBackend();var http=new HttpClient(handler){BaseAddress=new Uri("https://fixture.invalid")};
        var model=new FilePreviewViewModel(new RemoteFilePreviewService(new CistaNasApiClient(http),"smoke",null));
        var window=new FilePreviewWindow{DataContext=model,Width=760,Height=520};
        desktop.MainWindow=window;
        window.Opened+=async(_,_)=>
        {
            int status=1;string stage="open";
            try
            {
                using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(50));var ct=deadline.Token;
                async Task Wait(Func<bool> f,int ms=12000){var sw=System.Diagnostics.Stopwatch.StartNew();while(!f()){if(sw.ElapsedMilliseconds>=ms)throw new TimeoutException(stage);await Task.Delay(40,ct);}}
                void Require(bool v,string what){if(!v)throw new InvalidOperationException(what);}
                await Wait(()=>model.Items.Count==1);
                Require(window.TryGetPlatformHandle()?.Handle is { } handle&&handle!=IntPtr.Zero,"native handle");
                var list=window.GetVisualDescendants().OfType<ListBox>().Single();
                var video=window.GetVisualDescendants().OfType<VideoPreview>().Single();
                var notice=window.FindControl<TextBlock>("VideoSeekNotice")!;
                void Button(string label)
                {
                    var b=window.GetVisualDescendants().OfType<Button>().Single(x=>Equals(x.Content,label));
                    Require(b.IsEffectivelyEnabled&&b.IsEffectivelyVisible,"button "+label);
                    new ButtonAutomationPeer(b).Invoke();
                }
                stage="startup";
                list.SelectedItem=model.Items.Single();Button("開く");
                await Wait(()=>video.ObservePlayback() is {HasNativeSurface:true,IsSeekable:true,DisplayedPictures:>2,Position:>100});
                Require(!video.IsSeekPending&&!notice.IsVisible,"startup notice");
                var stream=model.Video??throw new InvalidOperationException("missing actual managed preview stream");
                Console.WriteLine($"NOTICE_START mode={_mode} pos={video.ObservePlayback()!.Value.Position} frames={video.ObservePlayback()!.Value.DisplayedPictures}");
                bool closing=false,clearedByMotion=false;long finalTarget=0;int finalFrames=0;
                bool falseClear=false;
                video.SeekPendingChanged+=msg=>
                {
                    var o=video.ObservePlayback();
                    Console.WriteLine($"NOTICE_EVENT mode={_mode} label={(msg??"hidden")} pos={o?.Position} frames={o?.DisplayedPictures} state={o?.State} closing={closing}");
                    if(msg is null&&!closing)
                    {
                        clearedByMotion=o is {State:VLCState.Playing} v&&v.Position>=finalTarget+100&&v.DisplayedPictures>finalFrames;
                        if(!clearedByMotion)falseClear=true;
                    }
                };
                stage="seek";
                if(_mode=="paused")
                {
                    Button("再生 / 一時停止");
                    await Wait(()=>video.ObservePlayback() is {State:VLCState.Paused});
                }
                else await Wait(()=>handler.InFlight>0);
                long initial=video.ObservePlayback()!.Value.Position;
                if(_mode=="burst")
                {
                    Button("+10秒");await Wait(()=>video.ObservePlayback()!.Value.Position>=initial+8500);
                    Require(video.IsSeekPending&&notice.IsVisible,"first pending");
                    long second=video.ObservePlayback()!.Value.Position;
                    Button("+10秒");await Wait(()=>video.ObservePlayback()!.Value.Position>=second+8500);
                    Require(video.IsSeekPending&&notice.IsVisible,"second pending");
                }
                var before=video.ObservePlayback()!.Value;
                finalTarget=before.Position+(_mode=="burst"?-10000:10000);finalFrames=before.DisplayedPictures;
                var sw=System.Diagnostics.Stopwatch.StartNew();
                Button(_mode=="burst"?"−10秒":"+10秒");
                Require(video.IsSeekPending&&notice.IsVisible,"final pending");
                Console.WriteLine($"NOTICE_CLICK mode={_mode} target={finalTarget} frame={finalFrames} label={notice.Text}");
                if(_mode=="close-pending")
                {
                    stage="close while pending";
                    Require(video.IsSeekPending&&notice.IsVisible&&video.ObservePlayback() is { } o
                        && o.DisplayedPictures==finalFrames,"notice must remain pending before motion");
                    closing=true;window.Close();await video.NativePlaybackStopped.WaitAsync(ct);
                    Require(!stream.CanRead&&!video.IsSeekPending&&!notice.IsVisible&&!window.IsVisible&&video.Input is null
                        &&video.ObservePlayback() is null&&handler.InFlight==0,"close pending cleanup");
                    Console.WriteLine("NOTICE_CLOSE_PENDING sourceDisposed=True pending=False active=0");
                    status=0;return;
                }
                if(_mode=="paused")
                {
                    stage="paused notice";
                    await Wait(()=>notice.Text?.Contains("一時停止中")==true);
                    await Task.Delay(600,ct);
                    Require(video.IsSeekPending&&notice.IsVisible&&video.ObservePlayback() is {State:VLCState.Paused},"paused still waiting");
                    Console.WriteLine("NOTICE_PAUSED_STILL_WAITING");
                    Button("再生 / 一時停止");
                    await Wait(()=>video.ObservePlayback() is {State:VLCState.Playing});
                }
                stage="motion wait";
                bool stalledObserved=false;
                long next=0;
                while(sw.ElapsedMilliseconds<12000&&video.IsSeekPending)
                {
                    await Task.Delay(50,ct);
                    var o=video.ObservePlayback()??throw new InvalidOperationException("player missing");
                    if(o.Position>=finalTarget-500&&o.Position<=finalTarget+100&&o.DisplayedPictures==finalFrames&&sw.ElapsedMilliseconds>200)
                    {
                        stalledObserved=true;Require(notice.IsVisible&&video.IsSeekPending,"hidden while stalled");
                    }
                    if(sw.ElapsedMilliseconds>=next){Console.WriteLine($"NOTICE_SAMPLE mode={_mode} ms={sw.ElapsedMilliseconds} pending={video.IsSeekPending} visible={notice.IsVisible} pos={o.Position} frames={o.DisplayedPictures} state={o.State}");next+=500;}
                }
                Require(!falseClear,"premature clear");
                Require(video.IsSeekPending==notice.IsVisible,"indicator binding");
                Console.WriteLine($"NOTICE_RESULT mode={_mode} stalled={stalledObserved} clearedByMotion={clearedByMotion} pendingAtClose={video.IsSeekPending} wallMs={sw.ElapsedMilliseconds} ranges={handler.Ranges}");
                stage="close";
                closing=true;window.Close();await video.NativePlaybackStopped.WaitAsync(ct);
                Require(!stream.CanRead&&!video.IsSeekPending&&!notice.IsVisible&&!window.IsVisible&&video.Input is null&&video.ObservePlayback() is null&&handler.InFlight==0,"close cleanup");
                Console.WriteLine($"NOTICE_CLOSED mode={_mode}");
                status=0;
            }
            catch(Exception ex){Console.WriteLine($"NOTICE_FAIL mode={_mode} stage={stage} type={ex.GetType().Name} message={ex.Message}");}
            finally{if(window.IsVisible)window.Close();http.Dispose();desktop.Shutdown(status);}
        };
        base.OnFrameworkInitializationCompleted();
    }
    private sealed class PreviewBackend : HttpMessageHandler
    {
        private int _ranges, _active;
        private long _requestedBytes,_completedBytes;
        public long RequestedBytes=>Interlocked.Read(ref _requestedBytes);
        public long CompletedBytes=>Interlocked.Read(ref _completedBytes);
        public int InFlight=>Volatile.Read(ref _active);
        public int Ranges=>Volatile.Read(ref _ranges);
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            string? path=request.RequestUri?.AbsolutePath;
            if(request.Method!=HttpMethod.Get) throw new InvalidOperationException("Unexpected fixture method");
            if(path=="/api/v1/files/smoke/")
                return new HttpResponseMessage(HttpStatusCode.OK){Content=JsonContent.Create(
                    new {files=_data.Select(x=>new {name=x.Key,length=x.Value.Length,createdAt=DateTimeOffset.UnixEpoch,modifiedAt=DateTimeOffset.UnixEpoch}).ToArray()})};
            var range=request.Headers.Range?.Ranges.SingleOrDefault();
            const string prefix="/api/v1/files/smoke/";
            if(path is null || !path.StartsWith(prefix,StringComparison.Ordinal)||!_data.TryGetValue(path[prefix.Length..],out var bytes)
                ||range?.From is not long from||range.To is not long to||from<0||to<from||to>=bytes.Length)
                throw new InvalidOperationException("Unexpected fixture range");
            int id=Interlocked.Increment(ref _ranges);
            Interlocked.Add(ref _requestedBytes,to-from+1);
            Interlocked.Increment(ref _active);
            Console.WriteLine($"SEEK_DIAG_RANGE_BEGIN id={id} offset={from} end={to} length={to-from+1}");
            try
            {
                await Task.Delay(600,ct);
                Interlocked.Add(ref _completedBytes,to-from+1);
                Console.WriteLine($"SEEK_DIAG_RANGE_COMPLETE id={id} offset={from} end={to}");
            }
            catch(OperationCanceledException)
            {
                Console.WriteLine($"SEEK_DIAG_RANGE_CANCEL id={id} offset={from} end={to}");
                throw;
            }
            finally { Interlocked.Decrement(ref _active); }
            var content=new ByteArrayContent(bytes,(int)from,(int)(to-from+1));
            content.Headers.ContentRange=new ContentRangeHeaderValue(from,to,bytes.Length);
            var response=new HttpResponseMessage(HttpStatusCode.PartialContent){Content=content};
            content.Headers.ContentType=new MediaTypeHeaderValue("video/mp4");
            response.Headers.ETag=new EntityTagHeaderValue("\"viewer-fixture\"");
            return response;
        }
    }
}
