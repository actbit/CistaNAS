using System.Text.Json;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using Xunit;

namespace CistaNAS.StorageTests;
public sealed class V8PgSlotHistoryInterruptedQualification
{
    private sealed record Manifest(string SourceDatabase,string RetainedDatabase,string V8Bucket,string LegacyBucket,string Prefix,V8PostgreSqlWriterAdmission.State Claim,V8QuiescedLocalPair.VolumeCut[] Cuts);
    [PgSlotHistoryOrdinaryResumeFact]
    public async Task RealStoppedMixedUpgradeInterruptedBeforeClosedAndOrdinaryWriterRefused()
    {
        string root=Environment.GetEnvironmentVariable("CISTANAS_QA_PG_MIXED_RESUME")!;
        Assert.True(Path.IsPathFullyQualified(root));
        var m=Assert.IsType<Manifest>(JsonSerializer.Deserialize<Manifest>(await File.ReadAllTextAsync(Path.Combine(root,"manifest.json"))));
        Assert.Equal("backup_mixed_candidate",m.SourceDatabase);Assert.Equal("backup_slot_upgrade_retained",m.RetainedDatabase);
        Assert.StartsWith("qa-mixed-v8-",m.V8Bucket);Assert.StartsWith("qa-mixed-v7-",m.LegacyBucket);
        string connection=Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_PG")!;
        var cs=new NpgsqlConnectionStringBuilder(connection);Assert.Equal("127.0.0.1",cs.Host);Assert.Equal("fixture",cs.Username);Assert.False(cs.Pooling);Assert.InRange(cs.Port,49152,65535);
        await using(var cnn=new NpgsqlConnection(cs.ConnectionString)){await cnn.OpenAsync();await using var cmd=new NpgsqlCommand("SHOW data_directory",cnn);Assert.Equal(Path.GetFullPath(Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_PG_NATIVE_DATADIR")!),await cmd.ExecuteScalarAsync());}
        AppDbContext Open(string name)=>new(new DbContextOptionsBuilder<AppDbContext>().UseNpgsql(new NpgsqlConnectionStringBuilder(connection){Database=name}.ConnectionString,b=>b.MigrationsAssembly("CistaNAS.Web.Migrations.PostgreSql")).Options);
        await using var db=Open(m.SourceDatabase);await using var retainedDb=Open(m.RetainedDatabase);await using var next=Open("pg_slot_upgrade_candidate");await using var projection=Open("pg_slot_upgrade_projection");
        var endpoint=new Uri(Environment.GetEnvironmentVariable("CISTANAS_QA_PAIRED_SEAWEED")!);Assert.True(endpoint.IsLoopback&&endpoint.Scheme=="http"&&endpoint.Port>1024);
        await using var live=new S3StorageProvider(m.V8Bucket,"us-east-1",endpoint.AbsoluteUri,m.Prefix,new S3ConditionalRequestOptions(),true);
        await using var legacy=new S3StorageProvider(m.LegacyBucket,"us-east-1",endpoint.AbsoluteUri,m.Prefix,new S3ConditionalRequestOptions(),true);
        string pair=Path.Combine(root,"closed-pair"),intent=Path.Combine(root,"upgrade-intent.json");Assert.False(File.Exists(intent));
        var retained=new LocalStorageProvider(Path.Combine(pair,V8QuiescedLocalPair.ObjectsDirectory));
        var history=new LocalStorageProvider(Path.Combine(pair,V8RetainedDeltaHistorySupplement.ObjectsDirectory));
        var legacyCopy=new LocalStorageProvider(Path.Combine(pair,"legacy-objects"));
        var budget=new V8PairVerificationBudget(268435456,TimeSpan.FromSeconds(120));
        var mixed=new V8MixedLegacyStorageSet(legacy,legacyCopy,new(67108864,TimeSpan.FromSeconds(120)));
        using var deadline=new CancellationTokenSource(TimeSpan.FromMinutes(4));var ct=deadline.Token;
        var before=await V8PostgreSqlWriterAdmission.InspectStoppedAsync(db,live,ct,mixed);Assert.True(before.HasValue&&before.Value.Matches);Assert.Equal(m.Claim,before!.Value.State);
        var fault=Enum.Parse<V8SlotHistoryTransitionPoint>(Environment.GetEnvironmentVariable("CISTANAS_QA_PG_SLOT_HISTORY_FAULT")??"MaintenanceFirstMarker");
        Assert.Contains(fault,new[]{V8SlotHistoryTransitionPoint.MaintenanceDb,V8SlotHistoryTransitionPoint.MaintenanceFirstMarker,V8SlotHistoryTransitionPoint.SchemaMigrated,V8SlotHistoryTransitionPoint.ClosedDb,V8SlotHistoryTransitionPoint.ClosedFirstMarker});
        bool schemaCurrent=fault is V8SlotHistoryTransitionPoint.SchemaMigrated or V8SlotHistoryTransitionPoint.ClosedDb or V8SlotHistoryTransitionPoint.ClosedFirstMarker;
        bool closedDb=fault is V8SlotHistoryTransitionPoint.ClosedDb or V8SlotHistoryTransitionPoint.ClosedFirstMarker;
        bool sameMarkers=fault is V8SlotHistoryTransitionPoint.MaintenanceDb or V8SlotHistoryTransitionPoint.SchemaMigrated or V8SlotHistoryTransitionPoint.ClosedDb;
        Task<string> Digest()=>schemaCurrent?V8PostgreSqlLogicalCut.ComputeAsync(db,ct):V8PostgreSqlLogicalCut.ComputePreviousSlotHistoryAsync(db,ct);
        var failure=await Assert.ThrowsAsync<IOException>(()=>V8PostgreSqlWriterAdmission.UpgradeSlotHistoryClosedAsync(db,live,retainedDb,next,projection,retained,history,m.Cuts,intent,true,budget,true,mixed,ct,
            observeTransition:phase=>{if(phase==fault)throw new IOException("synthetic interrupted mixed marker CAS");}));
        Assert.Equal("synthetic interrupted mixed marker CAS",failure.Message);Assert.True(File.Exists(intent));
        var partial=await V8PostgreSqlWriterAdmission.InspectStoppedAsync(db,live,ct,mixed);Assert.True(partial.HasValue);Assert.Equal(fault==V8SlotHistoryTransitionPoint.SchemaMigrated,partial!.Value.Matches);if(closedDb)Assert.Null(partial.Value.State.WriterId);else Assert.True(V8SlotHistoryMaintenance.IsWriter(partial.Value.State.WriterId));
        byte[] one=Assert.IsType<byte[]>(await V8WriterStorageAdmission.ReadAsync(live,ct)),two=Assert.IsType<byte[]>(await V8WriterStorageAdmission.ReadAsync(legacy,ct));Assert.Equal(sameMarkers,one.SequenceEqual(two));
        string logical=await Digest();
        using var protocol=new V8MixedStockProtocolQualification(Environment.GetEnvironmentVariable("CISTANAS_QA_V8_PAIR_PROGRAM_DLL")!,Path.Combine(root,"refused-mixed-startup"),db,m.Claim.DeploymentId,m.Prefix,m.LegacyBucket,m.V8Bucket,"qa-snapshot-owner","synthetic-PG-login9!");
        await protocol.VerifyRestoredClaimRefusesBeforeListenAsync(m.Cuts);
        Assert.Equal(partial,await V8PostgreSqlWriterAdmission.InspectStoppedAsync(db,live,ct,mixed));Assert.Equal(one,await V8WriterStorageAdmission.ReadAsync(live,ct));Assert.Equal(two,await V8WriterStorageAdmission.ReadAsync(legacy,ct));Assert.Equal(logical,await Digest());
        Console.WriteLine($"V8_PG_SLOT_HISTORY_{fault}_INTERRUPTED_NORMAL_HTTPS_REFUSED_EXACT_SOURCE_UNCHANGED");
    }
}
