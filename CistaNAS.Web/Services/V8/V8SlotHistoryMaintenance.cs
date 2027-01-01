using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using CistaNAS.Web.Storage;

namespace CistaNAS.Web.Services.V8;

// Maintenance IDs occupy an explicitly reserved RFC 9562 version-8 space;
// ordinary writer acquisition creates version-4 IDs. Never resume or close a
// maintenance transition through the ordinary external writer-close path.
internal enum V8SlotHistoryTransitionPoint { IntentDurable, MaintenanceDb, MaintenanceFirstMarker, MaintenanceSecondMarker, SchemaMigrated, ClosedDb, ClosedFirstMarker, ClosedSecondMarker }

internal static class V8SlotHistoryMaintenance
{
    internal static Guid NewWriterId()
    {
        char[] text=Guid.NewGuid().ToString("N").ToCharArray(); text[12]='8';
        return Guid.ParseExact(new string(text),"N");
    }
    internal static bool IsWriter(Guid? id)=>id is { } value && value.ToString("N")[12]=='8';
    internal static string Digest<T>(string domain,T payload)=>Convert.ToHexString(SHA256.HashData(
        JsonSerializer.SerializeToUtf8Bytes(new{Format="CistaNAS/v8/slot-history-maintenance/v2",Domain=domain,Payload=payload})));
    internal static readonly JsonSerializerOptions IntentJson = new(JsonSerializerDefaults.Web)
    { UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow };
    internal static async Task<T> ReadIntentAsync<T>(string path,CancellationToken ct) where T:class
    {
        if(!Path.IsPathFullyQualified(path))throw new InvalidDataException("An absolute independent upgrade intent is required.");
        path=Path.GetFullPath(path); _=V8NormalReadAdmission.RequireDirectory(Path.GetDirectoryName(path)!);
        V8NormalReadAdmission.RejectLink(path);
        await using var input=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read,4096,FileOptions.Asynchronous);
        if(input.Length is <=0 or >1048576)throw new InvalidDataException("The durable upgrade intent exceeds its bound.");
        return await JsonSerializer.DeserializeAsync<T>(input,IntentJson,ct)??throw new InvalidDataException("The durable upgrade intent is missing.");
    }
    // The database is the first durable transition. The marker order is fixed.
    // No missing, foreign or reverse-order marker is repaired. Even a lost
    // successful CAS response can only be retried after exact readback.
    internal static bool IsOrderedTransition(byte[]? first,byte[]? second,byte[] previous,byte[] next,bool hasSecond)
    {
        bool aOld=Equal(first,previous),aNew=Equal(first,next);
        if(!hasSecond)return aOld||aNew;
        bool bOld=Equal(second,previous),bNew=Equal(second,next);
        return (aOld&&bOld)||(aNew&&(bOld||bNew));
    }
    internal static bool Equal(byte[]? a,byte[] b)=>a is not null&&a.AsSpan().SequenceEqual(b);
    internal static async Task<bool> ConvergeMarkersAsync(IStorageProvider first,IStorageProvider? second,
        byte[] previous,byte[] next,Func<CancellationToken,Task<bool>> databaseMatches,CancellationToken ct,Action<int>? afterMarkerWrite=null)
    {
        async Task<bool> Ordered()=>IsOrderedTransition(await V8WriterStorageAdmission.ReadAsync(first,ct),
            second is null?null:await V8WriterStorageAdmission.ReadAsync(second,ct),previous,next,second is not null);
        if(!await databaseMatches(ct)||!await Ordered())return false;
        int index=0;
        foreach(var store in new[]{first,second}.OfType<IStorageProvider>())
        {
            if(!await databaseMatches(ct)||!await Ordered())return false;
            byte[]? actual=await V8WriterStorageAdmission.ReadAsync(store,ct);
            index++;
            if(Equal(actual,next))continue;
            if(!Equal(actual,previous)||!await V8WriterStorageAdmission.CompareExchangeAsync(store,previous,next,ct))return false;
            afterMarkerWrite?.Invoke(index);
        }
        return await databaseMatches(ct)&&Equal(await V8WriterStorageAdmission.ReadAsync(first,ct),next)
            && (second is null||Equal(await V8WriterStorageAdmission.ReadAsync(second,ct),next));
    }
}
