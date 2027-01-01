using System.Text.Json;
using System.Security.Cryptography;
using CistaNAS.Shared.Crypto;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Storage;
using CistaNAS.Web.Volume;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using Xunit;
namespace CistaNAS.StorageTests;
public sealed class PgSlotHistoryOrdinaryResumeFactAttribute : FactAttribute
{
    public PgSlotHistoryOrdinaryResumeFactAttribute(){if(string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("CISTANAS_QA_PG_MIXED_RESUME"))) Skip="Explicit disposable native old-schema mixed cutover fixture required.";}
}
public sealed class V8PgSlotHistoryOrdinaryResumeQualification
{
    private sealed record Manifest(string SourceDatabase,string V8Bucket,string LegacyBucket,string Prefix,V8PostgreSqlWriterAdmission.State Claim,V8QuiescedLocalPair.VolumeCut[] Cuts,Guid NewVolume,string PlainSha);
    [PgSlotHistoryOrdinaryResumeFact]
    public async Task SamePhysicalStoppedSchemaUpgradeResumesOrdinaryHttpsG4()
    {
        string root=Environment.GetEnvironmentVariable("CISTANAS_QA_PG_MIXED_RESUME")!;
        Assert.True(Path.IsPathFullyQualified(root));
        var m=Assert.IsType<Manifest>(JsonSerializer.Deserialize<Manifest>(await File.ReadAllTextAsync(Path.Combine(root,"manifest.json"))));
        Assert.Equal("backup_mixed_candidate",m.SourceDatabase);
        var cs=new NpgsqlConnectionStringBuilder(Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_PG")!){Database=m.SourceDatabase};
        Assert.Equal("127.0.0.1",cs.Host);Assert.Equal("fixture",cs.Username);Assert.False(cs.Pooling);Assert.InRange(cs.Port,49152,65535);
        string native=Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_PG_NATIVE_DATADIR")!;
        await using(var cnn=new NpgsqlConnection(cs.ConnectionString)){await cnn.OpenAsync();await using var cmd=new NpgsqlCommand("SHOW data_directory",cnn);Assert.Equal(Path.GetFullPath(native),await cmd.ExecuteScalarAsync());}
        var options=new DbContextOptionsBuilder<AppDbContext>().UseNpgsql(cs.ConnectionString,b=>b.MigrationsAssembly("CistaNAS.Web.Migrations.PostgreSql")).Options;
        await using var db=new AppDbContext(options);
        Assert.Empty(await db.Database.GetPendingMigrationsAsync());
        string program=Environment.GetEnvironmentVariable("CISTANAS_QA_V8_PAIR_PROGRAM_DLL")!;
        string runtime=Path.Combine(root,"ordinary-https-resume-"+Guid.NewGuid().ToString("N")); Assert.False(Directory.Exists(runtime));
        using var protocol=new V8MixedStockProtocolQualification(program,runtime,db,m.Claim.DeploymentId,m.Prefix,m.LegacyBucket,m.V8Bucket,"qa-snapshot-owner","synthetic-PG-login9!");
        string? receipt=null;
        await protocol.VerifyAfterSlotHistoryUpgradeAsync(m.Cuts,m.NewVolume,m.PlainSha,(scope,sha)=>receipt=JsonSerializer.Serialize(new{scope,sha}),true);
        Assert.NotNull(receipt); await File.WriteAllTextAsync(Path.Combine(root,"ordinary-resume-g4.json"),receipt);
    }
    private sealed record G4Receipt(V8PinnedReadScope Scope,string Sha);
    [PgSlotHistoryOrdinaryResumeFact]
    public async Task IndependentlyRestoredG4AndUnchangedV7FullPlaintext()
    {
        string root=Environment.GetEnvironmentVariable("CISTANAS_QA_PG_MIXED_RESUME")!;
        Assert.True(Path.IsPathFullyQualified(root));
        var m=Assert.IsType<Manifest>(JsonSerializer.Deserialize<Manifest>(await File.ReadAllTextAsync(Path.Combine(root,"manifest.json"))));
        var receipt=Assert.IsType<G4Receipt>(JsonSerializer.Deserialize<G4Receipt>(await File.ReadAllTextAsync(Path.Combine(root,"ordinary-resume-g4.json")),new JsonSerializerOptions{PropertyNameCaseInsensitive=true}));
        Assert.Equal(4,receipt.Scope.ContentGeneration);
        var cs=new NpgsqlConnectionStringBuilder(Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_PG")!){Database="backup_slot_upgrade_g4"};
        Assert.Equal("127.0.0.1",cs.Host);Assert.Equal("fixture",cs.Username);Assert.False(cs.Pooling);Assert.InRange(cs.Port,49152,65535);
        string native=Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_PG_NATIVE_DATADIR")!;
        await using(var cnn=new NpgsqlConnection(cs.ConnectionString)){await cnn.OpenAsync();await using var cmd=new NpgsqlCommand("SHOW data_directory",cnn);Assert.Equal(Path.GetFullPath(native),await cmd.ExecuteScalarAsync());}
        var options=new DbContextOptionsBuilder<AppDbContext>().UseNpgsql(cs.ConnectionString,b=>b.MigrationsAssembly("CistaNAS.Web.Migrations.PostgreSql")).Options;
        await using var db=new AppDbContext(options); Assert.Empty(await db.Database.GetPendingMigrationsAsync());
        string pair=Path.Combine(root,"g4-pair"); var objects=new LocalStorageProvider(Path.Combine(pair,V8QuiescedLocalPair.ObjectsDirectory));
        var legacy=new LocalStorageProvider(Path.Combine(pair,"legacy-objects"));
        using var timeout=new CancellationTokenSource(TimeSpan.FromMinutes(2));var ct=timeout.Token;
        var pin=Assert.Single(m.Cuts,c=>c.Expected.VolumeId==m.NewVolume).IndependentlyPinnedOwner;
        var card=Assert.IsType<V8IdentityEnrollment>(await new V8SigningIdentityRegistry(db).ReadOwnAsync(m.Claim.DeploymentId,pin.UserId,ct)).Card;
        var bootstrap=Assert.IsType<V8SignedOwnerVolumeBootstrap>(await new V8VolumeBootstrap(db).ReadVerifiedCreationAsync(m.Claim.DeploymentId,m.NewVolume,pin,ct));
        byte[] password="synthetic PG volume password"u8.ToArray();
        using var unlocked=V8OwnerPasswordBootstrap.Open(bootstrap.Proof.Scope,bootstrap.PasswordWrap,password);
        byte[] group=unlocked.Borrow().ToArray();
        try
        {
            var delta=Assert.IsType<V8DeltaCommitted>(await V8DeltaCommittedStore.DescribeNamedOwnForAccountAsync(db,receipt.Scope,pin.UserId,ct));
            byte[] metadata=Assert.IsType<byte[]>(V8ConferredFileVerification.VerifyMetadata(receipt.Scope,pin,card,delta.Intent.OwnerProof,delta.Intent.EncryptedMetadata));
            var layout=V8ReadManifestCommitment.OpenVerifiedLayout(receipt.Scope,metadata,delta.Intent.Dek,group,delta.Objects.Select(c=>new V8PinnedChunkMetadata(c.Ordinal,c.Revision,c.Sha256)).ToArray());
            using var reader=V8PinnedFileReader.Open(receipt.Scope,layout,group,async(request,target,token)=>{byte[] bytes=Assert.IsType<byte[]>(await objects.ReadAsync(delta.Objects[request.Ordinal].Key,token));bytes.AsSpan().CopyTo(target.Span);return new(request,bytes.Length);},ct);
            using var digest=IncrementalHash.CreateHash(HashAlgorithmName.SHA256); byte[] buffer=new byte[65536];
            for(long offset=0;offset<reader.Length;){int n=await reader.ReadAsync(offset,buffer,ct);Assert.True(n>0);digest.AppendData(buffer,0,n);offset+=n;}
            Assert.Equal(receipt.Sha,Convert.ToHexString(digest.GetHashAndReset()));
            Console.WriteLine("V8_PG_SCHEMA_UPGRADE_INDEPENDENT_G4_SHA="+receipt.Sha);
        }
        finally{CryptographicOperations.ZeroMemory(password);CryptographicOperations.ZeroMemory(group);}
        const string name="group__qa-old-v7-mixed";
        var header=Assert.IsType<VolumeHeader>(await new VolumeMetadataStore(legacy).LoadAsync(name));
        byte[] master=Assert.IsType<byte[]>(header.UnwrapMasterKey("qa-snapshot-owner","synthetic-old-v7-volume-pass"));
        try
        {
            var catalog=Assert.IsType<CistaNAS.Web.Models.E2eeCatalog>(JsonSerializer.Deserialize<CistaNAS.Web.Models.E2eeCatalog>(Assert.IsType<byte[]>(await legacy.ReadAsync(name+"/catalog-e2ee.json",ct)),new JsonSerializerOptions{PropertyNameCaseInsensitive=true}));
            using var total=IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            foreach(string fileName in new[]{"old-before-v8.bin","old-after-v8.bin"})
            {
                var item=Assert.Single(catalog.Files,p=>E2eeCrypto.DecryptFilename(p.Value.EncryptedName,master)==fileName);Assert.False(item.Value.UploadPending);
                byte[]? salt=null,key=null;try{for(int i=0;i<item.Value.ChunkCount;i++)
                {
                    string id=item.Value.ChunkObjectIds.Count>i&&!string.IsNullOrEmpty(item.Value.ChunkObjectIds[i])?item.Value.ChunkObjectIds[i]:item.Key;
                    byte[] chunk=Assert.IsType<byte[]>(await new S3ChunkStore(legacy).ReadChunkAsync(name,id,i));
                    if(i==0){salt=chunk.AsSpan(0,16).ToArray();key=E2eeCrypto.DeriveFileKey(master,salt);}
                    byte[] plain=E2eeCrypto.DecryptChunk(chunk,key!,i,salt!,item.Value.ChunkRevisions.Count>i?item.Value.ChunkRevisions[i]:0,E2eeCrypto.ChunkAlgorithm(true));total.AppendData(plain);CryptographicOperations.ZeroMemory(plain);
                }}finally{if(key is not null)CryptographicOperations.ZeroMemory(key);}
            }
            string sha=Convert.ToHexString(total.GetHashAndReset()); Assert.Equal("B05EB4D596F5AF8C6AE554EA88C855CA7BC68A743F5BF06C8D331A8748ABA689",sha);
            Console.WriteLine("V8_PG_SCHEMA_UPGRADE_INDEPENDENT_V7_SHA="+sha);
        }
        finally{CryptographicOperations.ZeroMemory(master);}
    }
}
