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

if (args[0] is "native" or "owner-native")
{
    DesktopVideoRuntime.PrepareWindowing();
    var native = NormalReceivedGui.Start(args[1], args[0] == "owner-native");
    Environment.ExitCode = native;
}
else await Run(args);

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
            || (status & ~SslPolicyErrors.RemoteCertificateChainErrors) != SslPolicyErrors.None) return false;
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(trustedCa);
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck; // fixture's one-day local CA only
        return chain.Build(leaf);
    };
    return handler;
}
CistaNasV8SigningIdentityClient Client(string token) => new(origin,token,Handler());
using var wire = new HttpClient(Handler()) { BaseAddress=origin };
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
const string selectedName="verified-native-platform.pdf";
string first="0.1 0.4 0.8 rg\n10 10 100 60 re f\n";
string last="0.9 0.2 0.1 rg\n10 10 60 100 re f\n";
string[] pdfObjects=[
    "<< /Type /Catalog /Pages 2 0 R >>",
    "<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>",
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 120 80] /Resources << >> /Contents 5 0 R >>",
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 80 120] /Resources << >> /Contents 6 0 R >>",
    $"<< /Length {first.Length} >>\nstream\n{first}endstream",
    $"<< /Length {last.Length} >>\nstream\n{last}endstream"
];
var pdf=new StringBuilder("%PDF-1.4\n");
List<int> offsets=[];
for(int k=0;k<pdfObjects.Length;k++)
{
    offsets.Add(pdf.Length);
    pdf.Append(FormattableString.Invariant($"{k+1} 0 obj\n{pdfObjects[k]}\nendobj\n"));
}
int xref=pdf.Length;
pdf.Append("xref\n0 7\n0000000000 65535 f \n");
foreach(int offset in offsets) pdf.Append(FormattableString.Invariant($"{offset:0000000000} 00000 n \n"));
pdf.Append(FormattableString.Invariant($"trailer\n<< /Size 7 /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n"));
byte[] payload=Encoding.ASCII.GetBytes(pdf.ToString());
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
        File.WriteAllText(path,JsonSerializer.Serialize(new {ownerCard,receiverCard,slotId},output));
        Directory.CreateDirectory(Path.Combine(args[1],"input"));
        File.WriteAllBytes(Path.Combine(args[1],"input",selectedName),payload);
        Console.WriteLine("OWNER_FLOW_SETUP_RECEIVER_SLOT_ONLY_NO_VOLUME_OR_FILE");
        return;
    }
    throw new InvalidOperationException("unexpected fixture phase");
}

finally
{
    CryptographicOperations.ZeroMemory(ownerComm); CryptographicOperations.ZeroMemory(receiverComm);
    CryptographicOperations.ZeroMemory(slotPass); CryptographicOperations.ZeroMemory(volumePass);
}

}
