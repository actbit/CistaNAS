using System.Net;
using System.Net.Http.Json;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CistaNAS.Client.Api;
using CistaNAS.Client.Services;
using CistaNAS.Shared.Crypto.V8;

if (args[0] == "tls")
{
    CreateTls(args[1]);
}
else if (args[0] == "native")
{
    var result=new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
    var sta=new Thread(() =>
    {
        try
        {
            DesktopVideoRuntime.PrepareWindowing();
            result.SetResult(NormalReceivedGui.Start(args[1]));
        }
        catch(Exception error) { result.SetException(error); }
    }) { IsBackground=true };
    sta.SetApartmentState(ApartmentState.STA);
    sta.Start();
    Environment.ExitCode = await result.Task.WaitAsync(TimeSpan.FromSeconds(100));
}
else await Run(args);
static void CreateTls(string path)
{
    using var rootKey=RSA.Create(2048);
    using var tlsKey=RSA.Create(2048);
    var start=DateTimeOffset.UtcNow.AddMinutes(-5);
    var end=start.AddHours(12);
    var caReq=new CertificateRequest("CN=CistaNAS disposable hosted Windows CA",rootKey,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
    caReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true,false,0,true));
    caReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign|X509KeyUsageFlags.CrlSign,true));
    caReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(caReq.PublicKey,false));
    using var ca=caReq.CreateSelfSigned(start,end);
    var leafReq=new CertificateRequest("CN=localhost",tlsKey,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
    leafReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false,false,0,true));
    leafReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature|X509KeyUsageFlags.KeyEncipherment,true));
    leafReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.1") },true));
    var san=new SubjectAlternativeNameBuilder();
    san.AddDnsName("localhost"); san.AddIpAddress(System.Net.IPAddress.Loopback);
    leafReq.CertificateExtensions.Add(san.Build());
    using var bare=leafReq.Create(ca,start.AddMinutes(1),end.AddMinutes(-1),RandomNumberGenerator.GetBytes(16));
    using var tls=bare.CopyWithPrivateKey(tlsKey);
    File.WriteAllText(Path.Combine(path,"ca.pem"),PemEncoding.WriteString("CERTIFICATE",ca.RawData));
    File.WriteAllBytes(Path.Combine(path,"cert.pfx"),tls.Export(X509ContentType.Pfx,Environment.GetEnvironmentVariable("QA_PFX")));
}

static async Task Run(string[] args, Func<V8PinnedFileReader, byte[], string, Task>? display = null)
{
static void Check(bool ok, string stage) { if (!ok) throw new InvalidOperationException(stage); }
string Env(string key) => Environment.GetEnvironmentVariable(key) ?? throw new InvalidOperationException("fixture input");
var origin = new Uri("https://localhost:25443/");
var path = Path.Combine(args[1],"public.json");
var output = new JsonSerializerOptions(JsonSerializerDefaults.Web);
using var trustedCa = X509CertificateLoader.LoadCertificateFromFile(Path.Combine(args[1],"ca.pem"));
HttpClientHandler Handler()
{
    var handler = CistaNasV8SigningIdentityClient.CreateWireHandler();
    handler.ServerCertificateCustomValidationCallback = (request, leaf, _, status) =>
    {
        if (request.RequestUri?.GetLeftPart(UriPartial.Authority) != origin.GetLeftPart(UriPartial.Authority)
            || leaf is null
            || (status & ~SslPolicyErrors.RemoteCertificateChainErrors) != SslPolicyErrors.None)
        { if(args[0]=="health") Console.Error.WriteLine($"QA_WIN_TLS_POLICY:{status}"); return false; }
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(trustedCa);
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck; // fixture's one-day local CA only
        bool valid=chain.Build(leaf);
        if(!valid&&args[0]=="health") Console.Error.WriteLine("QA_WIN_TLS_CHAIN:"+string.Join(',',chain.ChainStatus.Select(s=>s.Status)));
        return valid;
    };
    return handler;
}
CistaNasV8SigningIdentityClient Client(string token) => new(origin,token,Handler());
using var wire = new HttpClient(Handler()) { BaseAddress=origin };
if(args[0]=="health")
{
    using var healthTimeout=new CancellationTokenSource(TimeSpan.FromSeconds(2));
    try { using var checkHealth=await wire.GetAsync("/health",healthTimeout.Token); Console.WriteLine($"QA_WIN_HEALTH_HTTP:{(int)checkHealth.StatusCode}"); Environment.ExitCode=checkHealth.IsSuccessStatusCode?0:1; }
    catch (Exception e) when(e is HttpRequestException or OperationCanceledException) { Console.Error.WriteLine($"QA_WIN_HEALTH_EXCEPTION:{e.GetType().Name}:{e.InnerException?.GetType().Name}:{e.InnerException?.Message}"); Environment.ExitCode=1; }
    return;
}
using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(100));
var ct=timeout.Token;
async Task<string> Login(string user, string password)
{
    using var auth=await wire.PostAsJsonAsync("/api/v1/auth/login",new {username=user,password},ct);
    Check(auth.IsSuccessStatusCode,"login rejected");
    using var doc=JsonDocument.Parse(await auth.Content.ReadAsByteArrayAsync(ct));
    return doc.RootElement.GetProperty("accessToken").GetString()!;
}
async Task<V8ContactIdentityCard> Enroll(CistaNasV8SigningIdentityClient client,byte[] password)
{
    var state=(await client.GetOwnAsync(ct))!;
    var enrollment=client.PrepareEnrollment(state,password);
    Check(await client.PutOwnAsync(state,enrollment,ct)==V8SigningIdentityRegistration.Created,"identity enrollment");
    return enrollment.Card;
}
var admin=Env("QA_ACCOUNT");
var ownerLogin=Env("QA_OWNER_ACCOUNT");
byte[] receiverComm=Encoding.UTF8.GetBytes(Env("QA_COMM")), ownerComm=Encoding.UTF8.GetBytes(Env("QA_OWNER_COMM"));
byte[] slotPass=Encoding.UTF8.GetBytes(Env("QA_SLOT")), volumePass=Encoding.UTF8.GetBytes(Env("QA_VOLUME"));
const string selectedName="verified-native-platform.txt";
byte[] payload=Enumerable.Range(0,4133).Select(i=>(byte)(i%76==75?'\n':'A'+i%26)).ToArray();
try
{
    if (args[0]=="seed")
    {
        using var setup=await wire.PostAsJsonAsync("/api/v1/auth/setup",new {username="admin",password=admin},ct);
        Check(setup.IsSuccessStatusCode || setup.StatusCode==HttpStatusCode.Conflict,"initial account setup");
        var receiverBearer=await Login("admin",admin);
        using var create=new HttpRequestMessage(HttpMethod.Post,"/api/v1/account/users") {
            Content=JsonContent.Create(new { username="fixture-owner",password=ownerLogin,role="user" })
        };
        create.Headers.Authorization=new("Bearer",receiverBearer);
        using var result=await wire.SendAsync(create,ct);
        Check(result.IsSuccessStatusCode,"owner login creation");
        using var owner=Client(await Login("fixture-owner",ownerLogin));
        var ownerCard=await Enroll(owner,ownerComm);
        V8ContactIdentityCard receiverCard;
        Guid slotId;
        using (var receiver=Client(receiverBearer))
        {
            receiverCard=await Enroll(receiver,receiverComm);
            using var workspace=new V8ReceiverSlotWorkspace(receiver,(await receiver.GetOwnAsync(ct))!,
                receiverCard.DeploymentId,new(receiverCard.UserId,receiverCard.Fingerprint),ct);
            var allowed=V8VerifiedSlotOwner.Confirm(ownerCard,ownerCard.DeploymentId,ownerCard.UserId,ownerCard.Fingerprint);
            var prepared=workspace.PrepareCreate([allowed],1,slotPass,receiverComm);
            Check(await workspace.SubmitAsync(prepared,ct)==V8ReceiverSlotCreation.Created,"receiver slot");
            slotId=prepared.SlotId;
        }
        var scope=owner.BindOwnerVolumes((await owner.GetOwnAsync(ct))!,ownerCard.DeploymentId,
            new(ownerCard.UserId,ownerCard.Fingerprint));
        Check(await owner.IsNamedOwnerRootSaveAvailableAsync(scope,ct),"explicit seed capability absent");
        Guid volumeId=Guid.NewGuid();
        var volumeDraft=owner.PrepareOwnerVolume(scope,volumeId,volumePass);
        Check(await owner.CreateOwnerVolumeAsync(scope,volumeDraft,ct)==V8OwnerVolumeCreation.Created,"owner volume");
        var volume=(await owner.ReadOwnOwnerVolumeAsync(scope,volumeId,ct))!;
        using var plaintext=new MemoryStream(payload,writable:false);
        var save=await owner.PrepareNamedOwnerRootFileAsync(scope,volume,selectedName,plaintext,plaintext.Length,
            volumePass,ownerComm,ct,chunkSize:4096);
        await owner.BeginOwnerFileSaveAsync(scope,save,ct);
        for(int i=0;i<save.ChunkCount;i++)await owner.StageOwnerFileChunkAsync(scope,save,i,ct);
        Check((await owner.CommitOwnerFileSaveAsync(scope,save,ct)).Generation==1,"signed seed commit");
        File.WriteAllText(path,JsonSerializer.Serialize(new {ownerCard,receiverCard,slotId,volumeId,fileId=save.File.FileId},output));
        Console.WriteLine("STARTUP_FIXTURE_OWNER_VOLUME_AND_SIGNED_NAMED_SEED_COMMITTED");
        return;
    }
    using var data=JsonDocument.Parse(File.ReadAllText(path));
    var info=data.RootElement;
    var ownerPublic=info.GetProperty("ownerCard").Deserialize<V8ContactIdentityCard>(output)!;
    var receiverPublic=info.GetProperty("receiverCard").Deserialize<V8ContactIdentityCard>(output)!;
    var ownerPin=new V8SlotSignerPin(ownerPublic.UserId,ownerPublic.Fingerprint);
    var receiverPin=new V8SlotSignerPin(receiverPublic.UserId,receiverPublic.Fingerprint);
    var id=info.GetProperty("volumeId").GetGuid();
    var slot=info.GetProperty("slotId").GetGuid();
    if (args[0] is "off" or "share")
    {
        using var owner=Client(await Login("fixture-owner",ownerLogin));
        var state=(await owner.GetOwnAsync(ct))!;
        var scope=owner.BindOwnerVolumes(state,ownerPublic.DeploymentId,ownerPin);
        Check(!await owner.IsNamedOwnerRootSaveAvailableAsync(scope,ct),"seed writer still available");
        if (args[0]=="off")
        {
            Check(!await owner.IsOwnerVolumeManagementAvailableAsync(state,ct),"default-off owner routes available");
            Console.WriteLine("STARTUP_FIXTURE_DEFAULT_OFF_NO_OWNER_OR_WRITER_CAPABILITY");
            return;
        }
        Check(await owner.IsOwnerVolumeManagementAvailableAsync(state,ct),"owner management");
        var current=(await owner.ReadOwnOwnerVolumeAsync(scope,id,ct))!;
        var target=(await owner.ReadShareTargetAsync(scope,slot,receiverPin,ct))!;
        var share=owner.PreparePasswordOwnerDelivery(scope,id,current,target,volumePass,ownerComm,ct);
        Check(await owner.SendOwnerDeliveryAsync(scope,share,ct)==V8OwnerDeliveryResult.Shared,"owner share");
        Console.WriteLine("STARTUP_FIXTURE_RESTART_SEED_OFF_OWNER_SHARE_RECIPIENT_OFFLINE");
        return;
    }
    Check(args[0]=="receive","fixture phase");
    using (var client=Client(await Login("admin",admin)))
    {
        var login=client.BindReceiverSlots((await client.GetOwnAsync(ct))!,receiverPublic.DeploymentId,receiverPin);
        var registered=(await client.ReadReceiverSlotAsync(login,slot,ct))!;
        var exact=new V8SlotGroupKeyScope(ownerPublic.DeploymentId,slot,id,ownerPublic.UserId,1,1,
            V8SlotSignatures.GetPolicyDigest(registered.Policy));
        var received=(await client.ReadReceivedKeyAsync(login,exact,registered,ownerPin,ct))!;
        var ns=(await client.ListVerifiedReceiverNamespaceAsync(login,received,slotPass,ct))!;
        var row=ns.Entries.Single(r=>r.RelativePath==selectedName);
        var pinned=row.FileScope!;
        Check(pinned.File.FileId==info.GetProperty("fileId").GetGuid()&&pinned.ContentGeneration==1,"verified name and descriptor");
        using var reader=await client.OpenDeliveredRecipientFileAsync(login,received,
            new(pinned.File.FileId,pinned.ContentGeneration),pinned,slotPass,ct);
        if (display is not null) { await display(reader,payload,row.RelativePath); return; }
        byte[] copy=new byte[payload.Length];
        Check(reader.Length==copy.Length&&await reader.ReadAsync(0,copy)==copy.Length,"full read size");
        Check(await reader.ReadAsync(copy.Length,new byte[1])==0,"EOF");
        var sha=SHA256.HashData(copy);
        Check(sha.SequenceEqual(SHA256.HashData(payload)),"full SHA");
        Console.WriteLine($"PASS actual Program startup offline recipient return signed namespace bytes={copy.Length} SHA256={Convert.ToHexString(sha)}");
    }
}
finally
{
    CryptographicOperations.ZeroMemory(ownerComm); CryptographicOperations.ZeroMemory(receiverComm);
    CryptographicOperations.ZeroMemory(slotPass); CryptographicOperations.ZeroMemory(volumePass);
}

}
