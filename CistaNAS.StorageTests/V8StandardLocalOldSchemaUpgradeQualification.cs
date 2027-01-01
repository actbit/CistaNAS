using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;
using Xunit;

namespace CistaNAS.StorageTests;

// Local-only fixture: exact previous product binary created this synthetic
// closed pair, using real HTTPS and an independently verified active grant.
public sealed class OldStandardLocalUpgradeFactAttribute : FactAttribute
{
    public OldStandardLocalUpgradeFactAttribute()
    {
        if (string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("CISTANAS_QA_OLD_SCHEMA_ROOT"))
            || string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("CISTANAS_QA_V8_PAIR_PROGRAM_DLL"))
            || !OperatingSystem.IsLinux())
            Skip = "Requires the explicitly isolated true old Linux StandardLocal fixture and built Program.";
    }
}
public sealed class V8StandardLocalOldSchemaUpgradeQualification
{
    [OldStandardLocalUpgradeFact]
    public async Task ExplicitStoppedUpgradeReopensOrdinaryHostAndPreservesActiveRecipient()
    {
        string root = Environment.GetEnvironmentVariable("CISTANAS_QA_OLD_SCHEMA_ROOT")!;
        string program = Environment.GetEnvironmentVariable("CISTANAS_QA_V8_PAIR_PROGRAM_DLL")!;
        Assert.StartsWith("qa-v8-ordinary-standard-host-", Path.GetFileName(root));
        Assert.True(Path.IsPathFullyQualified(root) && Directory.Exists(root) && File.Exists(program));
        using var document = JsonDocument.Parse(await File.ReadAllBytesAsync(Path.Combine(root,"old-schema-proof.json")));
        var p = document.RootElement;
        Assert.Equal("old-exact-8cab78c1dbc2053f55e1aeadd4efc57ed69a4078",p.GetProperty("schema").GetString());
        string liveDb = p.GetProperty("liveDb").GetString()!, retained = p.GetProperty("pair").GetString()!;
        string backups = Path.Combine(root,"standard-pairs"), legacy = Path.Combine(root,"legacy");
        Assert.Equal(Path.Combine(legacy,"cista.db"),liveDb);
        Assert.Equal(backups,Path.GetDirectoryName(retained));
        string oldLogical = p.GetProperty("logical").GetString()!;
        Guid deployment = p.GetProperty("deployment").GetGuid(), volume = p.GetProperty("volume").GetGuid(), slot = p.GetProperty("slot").GetGuid();
        string owner = p.GetProperty("owner").GetString()!, recipient = p.GetProperty("recipient").GetString()!;
        var pin = new V8SlotSignerPin(owner,p.GetProperty("fingerprint").GetString()!);
        var recipientPin = new V8SlotSignerPin(recipient,p.GetProperty("recipientFingerprint").GetString()!);
        string oldSha = p.GetProperty("expectedSha").GetString()!;
        byte[] phrase = "synthetic standard program communication"u8.ToArray(), password = "synthetic standard program volume key"u8.ToArray(),
            slotSecret = "synthetic standard recipient separate slot"u8.ToArray();
        string[] Inventory(string path) => Directory.EnumerateFiles(path,"*",SearchOption.AllDirectories).Order(StringComparer.Ordinal)
            .Select(x=>Path.GetRelativePath(path,x)+":"+Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(x)))).ToArray();
        string[] archiveBefore = Inventory(retained);
        using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(5));
        var ct = deadline.Token;
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=127.0.0.1",rsa,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder(); san.AddIpAddress(IPAddress.Loopback); req.CertificateExtensions.Add(san.Build());
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection {new("1.3.6.1.5.5.7.3.1")},true));
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-2),DateTimeOffset.UtcNow.AddHours(1));
        string certPath = Path.Combine(root,"upgrade-fixture.pfx"), certPassword = Guid.NewGuid().ToString("N");
        File.WriteAllBytes(certPath,cert.Export(X509ContentType.Pfx,certPassword));
        byte[] certHash=SHA256.HashData(cert.RawData);
        HttpClientHandler Trust()=>new(){AllowAutoRedirect=false,ServerCertificateCustomValidationCallback=(_,presented,_,errors)=>
            presented is not null && (errors & SslPolicyErrors.RemoteCertificateNameMismatch)==0 &&
            CryptographicOperations.FixedTimeEquals(SHA256.HashData(presented.RawData),certHash)};
        async Task<byte[]> ExactClaim()
        {
            await using var db = V8LocalWriterAdmission.OpenDatabase(liveDb,readOnly:true);
            var claim = await db.Set<V8LocalWriterAdmissionRecord>().AsNoTracking().SingleAsync(ct);
            Assert.Null(claim.WriterId);
            byte[] bytes = V8StandardLocalBindingGate.Encode(claim);
            Assert.True(await V8StandardLocalEmptyLifecycle.MarkersMatchAsync(new LocalStorageProvider(legacy,true),new LocalStorageProvider(legacy+".v8",true),bytes,ct));
            return bytes;
        }
        byte[] oldClaim = await ExactClaim(); Assert.Equal(oldLogical,await V8LocalWriterAdmission.LogicalMixedRowsDigestForDatabaseAsync(liveDb,ct));
        string? resumeIntent=null;
        ProcessStartInfo Config(string? retainedPath)
        {
            var start=new ProcessStartInfo("dotnet"){UseShellExecute=false,RedirectStandardOutput=true,RedirectStandardError=true,
                WorkingDirectory=Path.GetDirectoryName(program)!};
            foreach(var k in start.Environment.Keys.Where(x=>x.StartsWith("CistaNas__",StringComparison.OrdinalIgnoreCase)||x.StartsWith("ConnectionStrings__",StringComparison.OrdinalIgnoreCase)||x.StartsWith("Kestrel__",StringComparison.OrdinalIgnoreCase)||x=="DOTNET_STARTUP_HOOKS").ToArray())start.Environment.Remove(k);
            start.ArgumentList.Add(program); var env=start.Environment;
            env["ASPNETCORE_ENVIRONMENT"]=env["DOTNET_ENVIRONMENT"]="Production";
            env["ASPNETCORE_URLS"]="https://127.0.0.1:0";env["AllowedHosts"]="127.0.0.1";
            env["Kestrel__Certificates__Default__Path"]=certPath;env["Kestrel__Certificates__Default__Password"]=certPassword;
            env["CistaNas__Network__SchemeMode"]="https-redirect";env["CistaNas__DataRoot"]=legacy;
            env["CistaNas__Database__Provider"]="sqlite";env["CistaNas__Database__ConnectionString"]=liveDb;env["CistaNas__Storage__Provider"]="local";
            env["CistaNas__Database__CanonicalServerPasswordWrapsEnabled"]="false";env["CistaNas__Backup__Enabled"]="false";
            env["CistaNas__Jwt__SigningKey"]="synthetic-standard-program-jwt-fixture-over-32-bytes";
            env["CistaNas__V8__StandardLocal__VolumePins__0__VolumeId"]=volume.ToString("D");
            env["CistaNas__V8__StandardLocal__VolumePins__0__OwnerId"]=owner;
            env["CistaNas__V8__StandardLocal__VolumePins__0__OwnerFingerprint"]=pin.Fingerprint;
            env["CistaNas__V8__StandardLocal__BackupRoot"]=backups;
            if(retainedPath is not null)
            {env["CistaNas__V8__StandardLocal__SlotHistoryUpgradeRetainedPair"]=retainedPath;env["CistaNas__V8__StandardLocal__SlotHistoryUpgradeConfirmStopped"]="true";
             if(resumeIntent is not null)env["CistaNas__V8__StandardLocal__SlotHistoryUpgradeResumeIntent"]=resumeIntent;}
            return start;
        }
        async Task Refused(string? path,bool unchangedOld=true)
        {
            using var child=Process.Start(Config(path))!;
            try
            {
                var output=child.StandardOutput.ReadToEndAsync(ct);var error=child.StandardError.ReadToEndAsync(ct);
                using var limited=CancellationTokenSource.CreateLinkedTokenSource(ct);limited.CancelAfter(TimeSpan.FromSeconds(30));
                await child.WaitForExitAsync(limited.Token);
                Assert.NotEqual(0,child.ExitCode);
                Assert.DoesNotContain("Now listening on:",await output);
                // Logs are only synthetic diagnostics; avoid printing credentials.
                Assert.NotEmpty((await output)+(await error));
            }
            finally{if(!child.HasExited){child.Kill(entireProcessTree:true);await child.WaitForExitAsync();}}
            if(unchangedOld){Assert.Equal(oldClaim,await ExactClaim());
            Assert.Equal(oldLogical,await V8LocalWriterAdmission.LogicalMixedRowsDigestForDatabaseAsync(liveDb,ct));}
            Assert.Equal(archiveBefore,Inventory(retained));
        }
        await Refused(null);
        string wrong=Assert.Single(Directory.GetDirectories(backups,"pair-*").Where(x=>x!=retained));
        await Refused(wrong);
        Console.WriteLine("V8_STANDARD_OLD_SCHEMA_NO_OPTIN_AND_WRONG_PAIR_REFUSED_BEFORE_LISTEN_SOURCE_UNCHANGED");
        // Fault injection is strictly in-process in this opt-in disposable
        // qualification. The production Program has no fault-control setting.
        string? fault=Environment.GetEnvironmentVariable("CISTANAS_QA_OLD_SCHEMA_FAULT_POINT");
        if(fault is not null)
        {
            Assert.True(Enum.TryParse<V8SlotHistoryTransitionPoint>(fault,out var point));
            var layout=new V8StandardLocalStorageLayout(legacy,legacy+".v8",liveDb);
            var legacyStore=new LocalStorageProvider(layout.LegacyRoot,true);var objects=new LocalStorageProvider(layout.V8Root,true);
            var cuts=new[]{new V8QuiescedLocalPair.VolumeCut(new(deployment,volume,1,p.GetProperty("catalog").GetInt64()),pin)};
            await using(var db=V8LocalWriterAdmission.OpenDatabase(liveDb,readOnly:false))
            {
                var interruption=await Assert.ThrowsAsync<IOException>(()=>V8StandardLocalVerifiedLifecycle.UpgradeSlotHistoryClosedAsync(layout,legacyStore,objects,db,cuts,
                    retained,backups,true,V8PairVerificationBudget.Default,ct,observeTransition:observed=>{if(observed==point)throw new IOException("synthetic stopped transition interruption");}));
                Assert.Equal("synthetic stopped transition interruption",interruption.Message);
            }
            string intent=Assert.Single(Directory.GetFiles(backups,"intent.json",SearchOption.AllDirectories));
            async Task<string> Snapshot()
            {
                await using var check=V8LocalWriterAdmission.OpenDatabase(liveDb,readOnly:true);
                var row=await check.Set<V8LocalWriterAdmissionRecord>().AsNoTracking().SingleAsync(ct);
                return Convert.ToHexString(V8StandardLocalBindingGate.Encode(row))+":"+Convert.ToHexString((await V8WriterStorageAdmission.ReadAsync(legacyStore,ct))!)+":"+
                    Convert.ToHexString((await V8WriterStorageAdmission.ReadAsync(objects,ct))!)+":"+await V8LocalWriterAdmission.LogicalMixedRowsDigestForDatabaseAsync(liveDb,ct);
            }
            string before=await Snapshot();
            if(point!=V8SlotHistoryTransitionPoint.ClosedSecondMarker)
            {await Refused(null,false);Assert.Equal(before,await Snapshot());}
            var altered=System.Text.Json.Nodes.JsonNode.Parse(await File.ReadAllTextAsync(intent,ct))!.AsObject();
            altered["desired"]!.AsObject()["revision"]=Guid.NewGuid().ToString("D");
            string wrongIntent=Path.Combine(Path.GetDirectoryName(intent)!,"wrong-intent.json");
            await File.WriteAllTextAsync(wrongIntent,altered.ToJsonString(),ct);
            resumeIntent=wrongIntent;await Refused(retained,false);Assert.Equal(before,await Snapshot());
            resumeIntent=intent;Assert.Equal(archiveBefore,Inventory(retained));
            Console.WriteLine("V8_STANDARD_SCHEMA_UPGRADE_INTERRUPTED_EXACT_NOOPTIN_WRONG_INTENT_REFUSED "+point);
        }


        byte[] nextBytes=Enumerable.Range(0,1048613).Select(i=>(byte)(i*7+37)).ToArray();
        string nextSha=Convert.ToHexString(SHA256.HashData(nextBytes)); V8PinnedReadScope? last=null;
        async Task Live(string expectedSha,bool save,string? retainedPath)
        {
            using var child=new Process{StartInfo=Config(retainedPath),EnableRaisingEvents=true};
            var lines=new System.Collections.Concurrent.ConcurrentQueue<string>();
            var ready=new TaskCompletionSource<Uri>(TaskCreationOptions.RunContinuationsAsynchronously);
            void Receive(string? line){if(line is null)return;lines.Enqueue(line);const string prefix="Now listening on: ";int i=line.IndexOf(prefix,StringComparison.Ordinal);
                if(i>=0&&Uri.TryCreate(line[(i+prefix.Length)..],UriKind.Absolute,out var uri)&&uri.Scheme=="https"&&uri.Host=="127.0.0.1")ready.TrySetResult(uri);}
            child.OutputDataReceived+=(_,e)=>Receive(e.Data);child.ErrorDataReceived+=(_,e)=>Receive(e.Data);
            child.Exited+=(_,_)=>ready.TrySetException(new InvalidOperationException("Ordinary host exited before listen: "+string.Join("\n",lines.TakeLast(15))));
            Assert.True(child.Start());
            try
            {
                child.BeginOutputReadLine();child.BeginErrorReadLine();Uri origin=await ready.Task.WaitAsync(TimeSpan.FromSeconds(90),ct);
                if(retainedPath is not null)Assert.Contains(lines,x=>x.Contains("V8_STANDARD_SLOT_HISTORY_SCHEMA_UPGRADE_VERIFIED_CLOSED"));
                using var ownerHttp=new HttpClient(Trust()){BaseAddress=origin};var ownerApi=new CistaNasApiClient(ownerHttp);
                string token=await ownerApi.LoginAsync("qa-standard-program-owner","synthetic-normal-login9!",ct);
                using var client=new CistaNasV8SigningIdentityClient(origin,token,Trust());
                var own=Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync(ct));
                Assert.Equal(pin.Fingerprint,own.Enrollment!.Card.Fingerprint);
                Assert.True(client.IsVerifiedNormalWriterSession&&client.IsVerifiedMixedV8WriterSession);
                var session=client.BindOwnerVolumes(own,deployment,pin);
                var ownerVolume=Assert.IsType<V8OwnOwnerVolume>(await client.ReadOwnOwnerVolumeAsync(session,volume,ct));
                using var unlocked=V8OwnerPasswordBootstrap.Open(ownerVolume.Scope,ownerVolume.PasswordWrap,password);
                byte[] group=unlocked.Borrow().ToArray();
                try
                {
                    var names=Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(session,own.Enrollment.Card,volume,1,group,ct));
                    var entry=Assert.Single(names.Entries,e=>e.RelativePath=="standard.bin");
                    using(var reader=await client.OpenVerifiedOwnerPinnedFileAsync(session,entry.FileScope!,entry.VerifiedMetadata!,group,ct))
                        Assert.Equal(expectedSha,await Hash(reader,ct));
                    async Task Recipient(string sha)
                    {
                        using var receiverHttp=new HttpClient(Trust()){BaseAddress=origin};var api=new CistaNasApiClient(receiverHttp);
                        string receiverToken=await api.LoginAsync(recipient,"synthetic-other-login9!",ct);
                        using var receiver=new CistaNasV8SigningIdentityClient(origin,receiverToken,Trust());
                        var state=Assert.IsType<V8OwnSigningIdentity>(await receiver.GetOwnAsync(ct));
                        Assert.Equal(recipientPin.Fingerprint,state.Enrollment!.Card.Fingerprint);
                        var rs=receiver.BindReceiverSlots(state,deployment,recipientPin);
                        var registered=Assert.IsType<V8ReceiverSlotRegistration>(await receiver.ReadReceiverSlotAsync(rs,slot,ct));
                        var bound=Assert.IsType<V8ReceiverSlotRegistration>(await receiver.ReadBoundReceivedPolicyAsync(rs,volume,1,registered,ct));
                        Assert.Equal(2,bound.Policy.Generation);
                        var scope=new V8SlotGroupKeyScope(deployment,slot,volume,owner,1,bound.Policy.Generation,V8SlotSignatures.GetPolicyDigest(bound.Policy));
                        var received=Assert.IsType<CistaNasV8SigningIdentityClient.V8ReceivedKey>(await receiver.ReadReceivedKeyAsync(rs,scope,bound,pin,ct));
                        var listing=Assert.IsType<V8VerifiedNamespace>(await receiver.ListVerifiedReceiverNamespaceAsync(rs,received,slotSecret,ct));
                        var item=Assert.Single(listing.Entries,e=>e.RelativePath=="standard.bin");
                        using var reader=await receiver.OpenRecipientPinnedFileAsync(rs,received,item.FileScope!,item.VerifiedMetadata!,slotSecret,ct);
                        Assert.Equal(sha,await Hash(reader,ct));
                    }
                    await Recipient(expectedSha);
                    if(save)
                    {
                        using var draft=await client.PrepareNormalOwnerStreamAsync(session,ownerVolume,own.Enrollment.Card,"standard.bin",nextBytes.Length,"standard.bin",entry.FileScope,names.CatalogRevision,password,phrase,ct,ct);
                        using var body=new MemoryStream(nextBytes,writable:false);last=await draft.SaveAsync(body,ct);
                        Assert.Equal(3,last.ContentGeneration);
                        Assert.Equal(entry.FileScope!.File,last.File);
                        await Recipient(nextSha);
                        Console.WriteLine("V8_STANDARD_SCHEMA_UPGRADE_ORDINARY_HTTPS_G3_OWNER_WRITE_ACTIVE_RECIPIENT_SHA "+nextSha);
                    }
                    else Console.WriteLine("V8_STANDARD_SCHEMA_UPGRADE_ORDINARY_RESTART_ACTIVE_RECIPIENT_SHA "+expectedSha);
                }
                finally{CryptographicOperations.ZeroMemory(group);}
                using var signal=Process.Start(new ProcessStartInfo("kill"){ArgumentList={"-TERM",child.Id.ToString()},UseShellExecute=false})!;
                await signal.WaitForExitAsync(ct);Assert.Equal(0,signal.ExitCode);await child.WaitForExitAsync(ct);child.WaitForExit();Assert.Equal(0,child.ExitCode);
            }
            finally{if(!child.HasExited){child.Kill(entireProcessTree:true);await child.WaitForExitAsync();}}
        }
        try
        {
            var existing=Directory.GetDirectories(backups,"pair-*").ToHashSet(StringComparer.Ordinal);
            await Live(oldSha,true,retained);
            Assert.NotNull(last);
            string newPair=Assert.Single(Directory.GetDirectories(backups,"pair-*").Where(x=>!existing.Contains(x)));
            Assert.NotEqual(oldClaim,await ExactClaim());Assert.Equal(archiveBefore,Inventory(retained));
            var cuts=new[]{new V8QuiescedLocalPair.VolumeCut(new(deployment,volume,1,3),pin)};
            await using (var restored=V8LocalWriterAdmission.Open(newPair,readOnly:true))
            {
                var obj=new LocalStorageProvider(Path.Combine(newPair,V8QuiescedLocalPair.ObjectsDirectory),true);
                var history=new LocalStorageProvider(Path.Combine(newPair,V8RetainedDeltaHistorySupplement.ObjectsDirectory),true);
                _=await V8RetainedDeltaHistorySupplement.VerifyAsync(restored,obj,history,cuts,V8PairVerificationBudget.Default,ct);
                Assert.Equal(new V8StoppedControlPlaneVerifier.Report(2,1,1,0),await V8StoppedControlPlaneVerifier.VerifyAsync(restored,cuts,TimeSpan.FromMinutes(1),ct,true));
                var row=await restored.Set<V8FileDescriptorRecord>().AsNoTracking().SingleAsync(r=>r.FileId==last.File.FileId,ct);
                var receipt=await restored.Set<V8SaveOperationReceipt>().AsNoTracking().SingleAsync(r=>r.FileId==last.File.FileId&&r.CompletedGeneration==3,ct);
                Assert.Equal(3,receipt.CompletedGeneration);
                var card=Assert.IsType<V8IdentityEnrollment>(await new V8SigningIdentityRegistry(restored).ReadOwnAsync(deployment,owner,ct)).Card;
                var bootstrap=Assert.IsType<V8SignedOwnerVolumeBootstrap>(await new V8VolumeBootstrap(restored).ReadVerifiedCreationAsync(deployment,volume,pin,ct));
                using var key=V8OwnerPasswordBootstrap.Open(bootstrap.Proof.Scope,bootstrap.PasswordWrap,password);
                byte[] group=key.Borrow().ToArray();
                try
                {
                    var saved=Assert.IsType<V8DeltaCommitted>(await V8DeltaCommittedStore.ValidateCommittedAsync(restored,row,last,pin,ct));
                    byte[] metadata=Assert.IsType<byte[]>(V8ConferredFileVerification.VerifyMetadata(last,pin,card,saved.Intent.OwnerProof,saved.Intent.EncryptedMetadata));
                    var descriptor=V8ReadManifestCommitment.OpenVerifiedLayout(last,metadata,saved.Intent.Dek,group,
                        saved.Objects.Select(o=>new V8PinnedChunkMetadata(o.Ordinal,o.Revision,o.Sha256)).ToArray());
                    using var reader=V8PinnedFileReader.Open(last,descriptor,group,async(chunk,buffer,token)=>{
                        byte[] ciphertext=Assert.IsType<byte[]>(await obj.ReadAsync(saved.Objects[chunk.Ordinal].Key,token));
                        ciphertext.AsSpan().CopyTo(buffer.Span);return new(chunk,ciphertext.Length);},ct);
                    Assert.Equal(nextSha,await Hash(reader,ct));
                    Console.WriteLine("V8_STANDARD_SCHEMA_UPGRADE_G3_INDEPENDENT_PLAINTEXT_SHA "+nextSha);
                }
                finally{CryptographicOperations.ZeroMemory(group);}
            }
            await Live(nextSha,false,null);
            Assert.Equal(archiveBefore,Inventory(retained)); await ExactClaim();
        }
        finally{CryptographicOperations.ZeroMemory(phrase);CryptographicOperations.ZeroMemory(password);CryptographicOperations.ZeroMemory(slotSecret);}
    }
    static async Task<string> Hash(V8PinnedFileReader reader,CancellationToken ct)
    {
        using var hash=IncrementalHash.CreateHash(HashAlgorithmName.SHA256);byte[] buffer=new byte[65536];
        try{for(long offset=0;offset<reader.Length;){int n=await reader.ReadAsync(offset,buffer,ct);Assert.True(n>0);hash.AppendData(buffer,0,n);offset+=n;}return Convert.ToHexString(hash.GetHashAndReset());}
        finally{CryptographicOperations.ZeroMemory(buffer);}
    }
}
