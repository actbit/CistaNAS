using System.Net;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Services.V8;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto.V8;

static void Check(bool ok, string stage) { if (!ok) throw new InvalidOperationException(stage); }
string Env(string key) => Environment.GetEnvironmentVariable(key) ?? throw new InvalidOperationException("fixture input");
if(args[0] is "capture" or "restore")
{
    await Offline(args);
    return;
}
var origin = new Uri("https://localhost:25443/");
var path = Path.Combine(args[1],"public.json");
var output = new JsonSerializerOptions(JsonSerializerDefaults.Web);
using var wire = new HttpClient { BaseAddress=origin };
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
const string selectedName="sample-startup-pair.bin";
byte[] payload=Enumerable.Range(0,4133).Select(i=>(byte)((i*29+11)%251)).ToArray();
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
        using var owner=new CistaNasV8SigningIdentityClient(origin,await Login("fixture-owner",ownerLogin));
        var ownerCard=await Enroll(owner,ownerComm);
        V8ContactIdentityCard receiverCard;
        Guid slotId;
        using (var receiver=new CistaNasV8SigningIdentityClient(origin,receiverBearer))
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
    if (args[0]=="extend")
    {
        using var owner=new CistaNasV8SigningIdentityClient(origin,await Login("fixture-owner",ownerLogin));
        var state=(await owner.GetOwnAsync(ct))!;
        var scope=owner.BindOwnerVolumes(state,ownerPublic.DeploymentId,ownerPin);
        var volume=(await owner.ReadOwnOwnerVolumeAsync(scope,id,ct))!;
        byte[] next=Enumerable.Range(0,7919).Select(i=>(byte)((i*37+5)%251)).ToArray();
        using var plaintext=new MemoryStream(next,writable:false);
        var save=await owner.PrepareNamedOwnerRootFileAsync(scope,volume,"newer-pair.bin",plaintext,plaintext.Length,
            volumePass,ownerComm,ct,chunkSize:4096);
        await owner.BeginOwnerFileSaveAsync(scope,save,ct);
        for(int i=0;i<save.ChunkCount;i++)await owner.StageOwnerFileChunkAsync(scope,save,i,ct);
        Check((await owner.CommitOwnerFileSaveAsync(scope,save,ct)).Generation==1,"second signed file");
        Console.WriteLine("QA_RECOVERY_CURRENT_CUT_HAS_SECOND_ACTUAL_OWNER_SAVE");
        return;
    }
    if (args[0] is "off" or "share")
    {
        using var owner=new CistaNasV8SigningIdentityClient(origin,await Login("fixture-owner",ownerLogin));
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
    Check(args[0] is "receive" or "receive-both","fixture phase");
    using (var client=new CistaNasV8SigningIdentityClient(origin,await Login("admin",admin)))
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
        byte[] copy=new byte[payload.Length];
        Check(reader.Length==copy.Length&&await reader.ReadAsync(0,copy)==copy.Length,"full read size");
        Check(await reader.ReadAsync(copy.Length,new byte[1])==0,"EOF");
        var sha=SHA256.HashData(copy);
        Check(sha.SequenceEqual(SHA256.HashData(payload)),"full SHA");
        Console.WriteLine($"QA_RECOVERY_OLDER_FILE_ACTUAL_READ bytes={copy.Length} SHA256={Convert.ToHexString(sha)}");
        if (args[0]=="receive-both")
        {
            var next=ns.Entries.Single(r=>r.RelativePath=="newer-pair.bin").FileScope!;
            byte[] expected=Enumerable.Range(0,7919).Select(i=>(byte)((i*37+5)%251)).ToArray();
            using var newer=await client.OpenDeliveredRecipientFileAsync(login,received,new(next.File.FileId,next.ContentGeneration),next,slotPass,ct);
            byte[] current=new byte[expected.Length];
            Check(newer.Length==current.Length&&await newer.ReadAsync(0,current)==current.Length,"current restored file size");
            Check(await newer.ReadAsync(current.Length,new byte[1])==0,"current EOF");
            Check(SHA256.HashData(current).SequenceEqual(SHA256.HashData(expected)),"current restored SHA");
            Console.WriteLine($"QA_RECOVERY_CURRENT_FILE_ACTUAL_READ bytes={current.Length} SHA256={Convert.ToHexString(SHA256.HashData(current))}");
        }
    }
}
finally
{
    CryptographicOperations.ZeroMemory(ownerComm); CryptographicOperations.ZeroMemory(receiverComm);
    CryptographicOperations.ZeroMemory(slotPass); CryptographicOperations.ZeroMemory(volumePass);
}

static async Task Offline(string[] argv)
{
    string phase=argv[0], state=argv[1], source=argv[2], dest=argv[3];
    long revision=long.Parse(argv[4],System.Globalization.CultureInfo.InvariantCulture);
    string selectedBoot=argv.Length>5?argv[5]:"";
    var js=new JsonSerializerOptions(JsonSerializerDefaults.Web);
    using var json=JsonDocument.Parse(File.ReadAllText(Path.Combine(state,"public.json")));
    var data=json.RootElement;
    var card=data.GetProperty("ownerCard").Deserialize<V8ContactIdentityCard>(js)!;
    Guid volume=data.GetProperty("volumeId").GetGuid();
    var scope=new V8ExpectedSnapshot(card.DeploymentId,volume,1,revision);
    var signer=new V8SlotSignerPin(card.UserId,card.Fingerprint);
    if (phase=="capture")
    {
        using var exclusive=V8PrivateLocalFence.Acquire(source);
        var r=await V8QuiescedLocalPair.CopyAsync(Path.Combine(source,"fixture.db"),
            Path.Combine(source,"v8-startup-fixture-objects"),dest,scope,signer);
        Console.WriteLine($"QA_RECOVERY_STOPPED_CAPTURE_UNDER_SHARED_FENCE revision={r.CatalogRevision} objects={r.Objects}");
    }
    else
    {
        var r=await V8QuiescedLocalPair.CopyAsync(Path.Combine(source,V8QuiescedLocalPair.DatabaseFile),
            Path.Combine(source,V8QuiescedLocalPair.ObjectsDirectory),dest,scope,signer);
        File.WriteAllText(Path.Combine(dest,".v8-private-process-fence"),"");
        File.WriteAllText(Path.Combine(dest,".isolated-v8-startup-fixture"),"");
        string digest=await V8PrivateRecoveryProof.FileHash(Path.Combine(dest,V8QuiescedLocalPair.DatabaseFile));
        File.WriteAllText(Path.Combine(dest,V8PrivateRecoveryProof.SealFile),JsonSerializer.Serialize(
            new V8PrivateRecoveryProof.Seal(selectedBoot,card.DeploymentId,volume,revision,digest)));
        string expectedFile=Path.Combine(state,Path.GetFileName(dest)+".expected.json");
        File.WriteAllText(expectedFile,JsonSerializer.Serialize(
            new V8PrivateRecoveryProof.Expected(card.DeploymentId,volume,revision,selectedBoot,card.UserId,card.Fingerprint)));
        Console.WriteLine($"QA_RECOVERY_INDEPENDENT_RESTORE revision={r.CatalogRevision} objects={r.Objects}");
    }
}
