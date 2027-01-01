using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using CistaNAS.Shared.Crypto.V8;
using Xunit;
namespace CistaNAS.StorageTests;

public sealed class V8StandardLocalAndroidSlotEditFactAttribute : FactAttribute
{
    public V8StandardLocalAndroidSlotEditFactAttribute()
    {
        if(string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("CISTANAS_QA_V8_PAIR_PROGRAM_DLL"))
           ||string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("CISTANAS_QA_ANDROID_SLOT_EDIT_ADB"))
           ||string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("CISTANAS_QA_ANDROID_SLOT_EDIT_SERIAL")))
            Skip="Requires an explicitly selected isolated Android emulator and preinstalled Debug smoke APK.";
    }
}

internal static class V8StandardLocalAndroidSlotEditQualification
{
    private const string Package="com.cistanas.mobile.smoke";
    internal static async Task RunAsync(Uri origin,byte[] certificate,Guid deployment,Guid volume,V8SlotSignerPin recipient,
        V8ContactIdentityCard owner,Guid slot,string expectedKeySha,string fixtureRoot,CancellationToken ct,bool active=false)
    {
        string adb=Environment.GetEnvironmentVariable("CISTANAS_QA_ANDROID_SLOT_EDIT_ADB")!,serial=Environment.GetEnvironmentVariable("CISTANAS_QA_ANDROID_SLOT_EDIT_SERIAL")!;
        Assert.True(Path.IsPathFullyQualified(adb)&&File.Exists(adb));Assert.Matches("^emulator-[0-9]+$",serial);
        Assert.True(origin.Scheme=="https"&&origin.Host=="127.0.0.1"&&origin.Port>1024&&origin.AbsolutePath=="/"&&origin.UserInfo.Length==0);
        Assert.Equal("qa-unpinned-standard-account",recipient.UserId);Assert.Equal(active?recipient.UserId:"qa-standard-program-owner",owner.UserId);
        if(active)Assert.Equal(recipient.Fingerprint,owner.Fingerprint);
        string phase=active?"ACTIVE":"UNUSED";
        string edited=$"ANDROID_STANDARD_LOCAL_{phase}_SLOT_EDIT_SIGNED_READBACK_SAME_KEM", passed=$"ANDROID_STANDARD_LOCAL_{phase}_SLOT_EDIT_UI_PASS_LOGOUT";
        Assert.Equal(deployment,owner.DeploymentId);Assert.NotEqual(Guid.Empty,slot);Assert.Matches("^[0-9A-F]{64}$",expectedKeySha);
        string evidenceRoot=Environment.GetEnvironmentVariable("CISTANAS_QA_ANDROID_SLOT_EDIT_EVIDENCE_DIR")??fixtureRoot;
        Assert.True(Path.IsPathFullyQualified(evidenceRoot));Directory.CreateDirectory(evidenceRoot);
        string output=Path.Combine(evidenceRoot,"standardlocal-android-"+phase.ToLowerInvariant()+"-slot-edit-"+Guid.NewGuid().ToString("N"));Assert.False(Directory.Exists(output));Directory.CreateDirectory(output);
        string mapping="tcp:"+origin.Port;bool mapped=false,configured=false;
        using var deadline=CancellationTokenSource.CreateLinkedTokenSource(ct);deadline.CancelAfter(TimeSpan.FromMinutes(3));var stop=deadline.Token;
        async Task<byte[]> Exec(CancellationToken token,byte[]? input,bool targeted,params string[] args)
        {
            using var bounded=CancellationTokenSource.CreateLinkedTokenSource(token);bounded.CancelAfter(TimeSpan.FromSeconds(40));
            var spec=new ProcessStartInfo(adb){UseShellExecute=false,RedirectStandardOutput=true,RedirectStandardError=true,RedirectStandardInput=input is not null,CreateNoWindow=OperatingSystem.IsWindows()};
            if(targeted){spec.ArgumentList.Add("-s");spec.ArgumentList.Add(serial);}foreach(string arg in args)spec.ArgumentList.Add(arg);
            using var process=Process.Start(spec)??throw new IOException("ADB fixture command did not start.");using var outputBytes=new MemoryStream();
            var read=process.StandardOutput.BaseStream.CopyToAsync(outputBytes,bounded.Token);var err=process.StandardError.ReadToEndAsync(bounded.Token);
            try
            {
                if(input is not null){await process.StandardInput.BaseStream.WriteAsync(input,bounded.Token);process.StandardInput.Close();}
                await Task.WhenAll(read,err,process.WaitForExitAsync(bounded.Token));
                if(process.ExitCode!=0)throw new IOException("Isolated Android fixture command failed: "+args[0]);
                return outputBytes.ToArray();
            }
            finally{if(!process.HasExited){process.Kill(entireProcessTree:true);await process.WaitForExitAsync();}}
        }
        async Task<string> Text(CancellationToken token,bool targeted,params string[] args)=>Encoding.UTF8.GetString(await Exec(token,null,targeted,args));
        try
        {
            string[] devices=(await Text(stop,false,"devices")).Split('\n',StringSplitOptions.RemoveEmptyEntries).Select(x=>x.Trim()).Where(x=>!x.StartsWith("List of devices",StringComparison.Ordinal)).ToArray();Assert.Equal(new[]{serial+"\tdevice"},devices);
            Assert.Equal("1",(await Text(stop,true,"shell","getprop","ro.kernel.qemu")).Trim());
            Assert.Equal("1",(await Text(stop,true,"shell","getprop","sys.boot_completed")).Trim());
            Assert.Contains("package:",await Text(stop,true,"shell","pm","path",Package),StringComparison.Ordinal);
            string component=(await Text(stop,true,"shell","cmd","package","resolve-activity","--brief","-a","android.intent.action.MAIN","-c","android.intent.category.LAUNCHER",Package)).Split('\n',StringSplitOptions.RemoveEmptyEntries).Last().Trim();Assert.StartsWith(Package+"/",component);
            Assert.DoesNotContain(mapping,await Text(stop,true,"reverse","--list"),StringComparison.Ordinal);
            await Text(stop,true,"shell","run-as "+Package+" sh -c 'test ! -e files/android-ui-ready.json'");
            await Text(stop,true,"reverse",mapping,mapping);mapped=true;
            byte[] config=JsonSerializer.SerializeToUtf8Bytes(new{Origin=origin.AbsoluteUri,Certificate=Convert.ToBase64String(certificate),CertificateSha256=Convert.ToHexString(SHA256.HashData(certificate)),
                Deployment=deployment,RecipientAccount=recipient.UserId,RecipientFingerprint=recipient.Fingerprint,OwnerAccount=owner.UserId,OwnerFingerprint=owner.Fingerprint,
                OwnerCard=JsonSerializer.Serialize(owner,new JsonSerializerOptions(JsonSerializerDefaults.Web)),SlotId=slot,VolumeId=volume,VideoFileId=Guid.Empty,
                Username=recipient.UserId,LoginPassword="synthetic-other-login9!",SlotPassword="",ExpectedSha=expectedKeySha,
                Mode=active?"normal-standardlocal-active-slot-edit":"normal-standardlocal-unused-slot-edit",CommunicationPassword="synthetic standard recipient communication"});
            try{configured=true;await Exec(stop,config,true,"shell","-T","run-as "+Package+" sh -c 'mkdir -p files && cat > files/android-ui-ready.json'");}
            finally{CryptographicOperations.ZeroMemory(config);}
            await Text(stop,true,"shell","am","start","-W","-S","-n",component);
            // Observe only this newly launched synthetic app process; do not
            // clear the emulator's shared log buffers or read other apps.
            string appPid=(await Text(stop,true,"shell","pidof",Package)).Trim();
            Assert.True(int.TryParse(appPid,System.Globalization.NumberStyles.None,System.Globalization.CultureInfo.InvariantCulture,out int pid)&&pid>0);
            bool screenshot=false;
            while(true)
            {
                string log=await Text(stop,true,"logcat","-d","--pid="+appPid,"-s","CistaNASAndroidUi:I","AndroidRuntime:E");
                await File.WriteAllTextAsync(Path.Combine(output,"android-ui.log"),log,stop);
                if(log.Contains("FAIL",StringComparison.Ordinal)||log.Contains("FATAL EXCEPTION",StringComparison.Ordinal))throw new InvalidDataException("Android native fixture failed; inspect isolated log.");
                if(log.Contains(edited,StringComparison.Ordinal)&&!screenshot)
                {
                    byte[] png=await Exec(stop,null,true,"exec-out","screencap","-p");Assert.True(png.AsSpan().StartsWith(new byte[]{137,80,78,71,13,10,26,10}));
                    await File.WriteAllBytesAsync(Path.Combine(output,"edited-slot.png"),png,stop);screenshot=true;
                }
                if(log.Contains(passed,StringComparison.Ordinal)){Assert.True(screenshot);break;}
                await Task.Delay(250,stop);
            }
            Console.WriteLine($"V8_STANDARD_LOCAL_ACTUAL_ANDROID_{phase}_SLOT_EDIT_SIGNED_READBACK_SAME_KEM_LOGOUT");
        }
        finally
        {
            using var cleanup=new CancellationTokenSource(TimeSpan.FromSeconds(25));
            if(configured)try{await Text(cleanup.Token,true,"shell","am","force-stop",Package);await Text(cleanup.Token,true,"shell","run-as "+Package+" sh -c 'rm -f files/android-ui-ready.json'");}catch(IOException){}
            if(mapped)try{await Text(cleanup.Token,true,"reverse","--remove",mapping);}catch(IOException){}
        }
    }
}
