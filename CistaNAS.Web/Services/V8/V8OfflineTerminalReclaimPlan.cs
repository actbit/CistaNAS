using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

/// <summary>Private, destructive-operation-free local rehearsal. This output is not a deletion or quota authority.</summary>
internal static class V8OfflineTerminalReclaimPlan
{
    internal sealed record Pair(AppDbContext Database, string PrivateLocalRoot, V8ExpectedSnapshot Expected);
    internal sealed record ObjectCandidate(int Ordinal, string ExactKey, int Length, string Sha256);
    internal sealed record Plan(Guid FileId, Guid SaveId, long RetainedBytes,
        IReadOnlyList<ObjectCandidate> PresentAndMatched, IReadOnlyList<string> AbsentAtInspection);

    internal static async Task<Plan?> InspectAsync(Pair source, Pair independentPrior, Pair independentlyRestoredCurrent,
        V8SlotSignerPin owner, Guid fileId, Guid saveId, bool operatorConfirmedStoppedAndDrained,
        CancellationToken ct = default)
    {
        if (!operatorConfirmedStoppedAndDrained || fileId == Guid.Empty || saveId == Guid.Empty
            || source.Expected != independentlyRestoredCurrent.Expected
            || (source.Expected with { CatalogRevision = independentPrior.Expected.CatalogRevision }) != independentPrior.Expected
            || independentPrior.Expected.CatalogRevision > source.Expected.CatalogRevision)
            return null;
        var roots = new[] { source.PrivateLocalRoot, independentPrior.PrivateLocalRoot, independentlyRestoredCurrent.PrivateLocalRoot };
        var scopedRoots = roots.Select(RequirePrivateRoot).ToArray();
        for (int i=0;i<scopedRoots.Length;i++)
        for (int j=i+1;j<scopedRoots.Length;j++)
            if (Overlaps(scopedRoots[i],scopedRoots[j])) return null;

        // Physical ownership/separate media and drained backends are operator prerequisites,
        // not properties inferred from a path. Require independently owned DB identities, too.
        var dbs = new[] { DatabaseIdentity(source), DatabaseIdentity(independentPrior), DatabaseIdentity(independentlyRestoredCurrent) };
        if (dbs.Distinct(PathComparer).Count()!=3) return null;
        var live = await Verify(source,scopedRoots[0],owner,ct);
        _ = await Verify(independentPrior,scopedRoots[1],owner,ct);
        var fresh = await Verify(independentlyRestoredCurrent,scopedRoots[2],owner,ct);
        if (live != fresh || live.TerminalAdmissions == 0) return null;
        var liveObjects = await Published(source, ct);
        var freshObjects = await Published(independentlyRestoredCurrent, ct);
        var previousObjects = await Published(independentPrior, ct);
        if (liveObjects.Count!=freshObjects.Count || liveObjects.Any(x =>
            !freshObjects.TryGetValue(x.Key,out var rhs) || rhs!=x.Value)) return null;

        var before = await LoadPlanAnchor(source, fileId, saveId, ct);
        var after = await LoadPlanAnchor(independentlyRestoredCurrent, fileId, saveId, ct);
        if (before is null || after is null || !before.SequenceEqual(after)) return null;
        var anchor = await source.Database.Set<V8UploadAdmissionRecord>().AsNoTracking().SingleAsync(a =>
            a.DeploymentId==source.Expected.DeploymentId&&a.VolumeId==source.Expected.VolumeId&&a.FileId==fileId&&a.SaveId==saveId,ct);
        var bindings = await source.Database.Set<V8UploadOrdinalRecord>().AsNoTracking()
            .Where(x=>x.DeploymentId==anchor.DeploymentId&&x.VolumeId==anchor.VolumeId&&x.FileId==fileId&&x.SaveId==saveId)
            .Take(5).ToDictionaryAsync(x=>x.Ordinal,ct);
        if (bindings.Keys.Any(i=>i<0||i>=anchor.ChunkCount)) return null;
        var exactScope = new V8FileDekContext(anchor.DeploymentId,anchor.VolumeId,anchor.FileId,anchor.KeyEpoch);
        var present = new List<ObjectCandidate>();
        var absent = new List<string>();
        for (int i=0;i<anchor.ChunkCount;i++)
        {
            ct.ThrowIfCancellationRequested();
            var key = V8StagedObjectManifest.ObjectKey(exactScope, saveId, i);
            if (liveObjects.ContainsKey(key)||freshObjects.ContainsKey(key)||previousObjects.ContainsKey(key)) return null;
            int requestedLength = System.Buffers.Binary.BinaryPrimitives.ReadInt32LittleEndian(anchor.ChunkLayout.AsSpan(i*4));
            if (requestedLength is <1 or >1024*1024) return null;
            bindings.TryGetValue(i,out var binding);
            if (binding is not null && (binding.Length!=requestedLength||binding.CiphertextSha256.Length!=32)) return null;
            var inspected=await ReadExactPrivateFileAsync(scopedRoots[0],key,requestedLength,ct);
            if (inspected is null) { absent.Add(key); continue; }
            if (binding is null || !CryptographicOperations.FixedTimeEquals(inspected,binding.CiphertextSha256)) return null;
            present.Add(new(i,key,requestedLength,Convert.ToHexString(inspected)));
        }
        return new(fileId,saveId,anchor.ReservedBytes,present.AsReadOnly(),absent.AsReadOnly());
    }

    private static Task<V8PairedSnapshotReport> Verify(Pair p,string root,V8SlotSignerPin pin,CancellationToken ct)
        => V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(p.Database,new LocalStorageProvider(root),p.Expected,pin,ct);

    private static async Task<Dictionary<string,(int Length,string Sha256)>> Published(Pair p,CancellationToken ct)
    {
        var e=p.Expected;
        var files=await p.Database.Set<V8FileDescriptorRecord>().AsNoTracking()
            .Where(f=>f.DeploymentId==e.DeploymentId&&f.VolumeId==e.VolumeId)
            .Take(V8PairedSnapshotVerifier.MaxFiles+1).ToListAsync(ct);
        if(files.Count>V8PairedSnapshotVerifier.MaxFiles) throw new InvalidDataException("Unsupported indexed file scope.");
        var map=new Dictionary<string,(int,string)>(StringComparer.Ordinal);
        foreach(var file in files)
        {
            // The signed paired verifier has already validated these exact committed manifests.
            var manifest=JsonSerializer.Deserialize<V8StagedObjectManifest>(file.ObjectManifest!);
            if(!V8StagedObjectManifest.IsValid(manifest)) throw new InvalidDataException("Unsupported indexed manifest.");
            var scope=new V8FileDekContext(e.DeploymentId,e.VolumeId,file.FileId,e.KeyEpoch);
            foreach(var item in manifest!.Chunks)
                map.Add(manifest.Key(scope,item.Ordinal),(item.Length,Convert.ToHexString(item.Sha256)));
        }
        return map;
    }

    private static async Task<byte[]?> LoadPlanAnchor(Pair p,Guid fileId,Guid saveId,CancellationToken ct)
    {
        var e=p.Expected;
        var marker=await p.Database.Set<V8TerminalUploadAdmissionRecord>().AsNoTracking().SingleOrDefaultAsync(x=>
            x.DeploymentId==e.DeploymentId&&x.VolumeId==e.VolumeId&&x.FileId==fileId&&x.SaveId==saveId,ct);
        var a=await p.Database.Set<V8UploadAdmissionRecord>().AsNoTracking().SingleOrDefaultAsync(x=>
            x.DeploymentId==e.DeploymentId&&x.VolumeId==e.VolumeId&&x.FileId==fileId&&x.SaveId==saveId,ct);
        if(marker is null||a is null||await p.Database.Set<V8SaveOperationReceipt>().AnyAsync(x=>
            x.DeploymentId==e.DeploymentId&&x.VolumeId==e.VolumeId&&x.FileId==fileId&&x.SaveId==saveId,ct)) return null;
        var ordinals=await p.Database.Set<V8UploadOrdinalRecord>().AsNoTracking()
            .Where(x=>x.DeploymentId==e.DeploymentId&&x.VolumeId==e.VolumeId&&x.FileId==fileId&&x.SaveId==saveId)
            .OrderBy(x=>x.Ordinal).Select(x=>new {x.Ordinal,x.Length,x.CiphertextSha256}).Take(5).ToListAsync(ct);
        return JsonSerializer.SerializeToUtf8Bytes(new
        {
            e.DeploymentId,e.VolumeId,fileId,saveId,marker.OwnerId,marker.KeyEpoch,marker.ExpectedGeneration,
            marker.IntentSha256,marker.SourceCatalogRevision,marker.VerifiedPriorCatalogRevision,marker.CertificateVersion,
            a.IsExpired,a.ChunkCount,a.ChunkLayout,a.ReservedBytes,ordinals
        });
    }

    private static StringComparer PathComparer => OperatingSystem.IsWindows()?StringComparer.OrdinalIgnoreCase:StringComparer.Ordinal;
    private static bool Overlaps(string a,string b)
    {
        var comparison=OperatingSystem.IsWindows()?StringComparison.OrdinalIgnoreCase:StringComparison.Ordinal;
        return PathComparer.Equals(a,b)||a.StartsWith(b+Path.DirectorySeparatorChar,comparison)||b.StartsWith(a+Path.DirectorySeparatorChar,comparison);
    }

    private static string RequirePrivateRoot(string root)
    {
        if(!Path.IsPathFullyQualified(root)) throw new ArgumentException("An explicit trusted local root is required.");
        root=Path.TrimEndingDirectorySeparator(Path.GetFullPath(root));
        for(DirectoryInfo? d=new(root);d is not null;d=d.Parent)
        {
            FileAttributes flags=File.GetAttributes(d.FullName);
            if((flags&(FileAttributes.Directory|FileAttributes.ReparsePoint))!=FileAttributes.Directory)
                throw new IOException("Private local backup roots cannot contain redirected paths.");
        }
        return root;
    }

    private static string DatabaseIdentity(Pair pair)
    {
        var db=pair.Database;
        var connection=db.Database.GetDbConnection();
        if(db.Database.IsSqlite()&&Path.IsPathFullyQualified(connection.DataSource))
            return "sqlite:"+Path.GetFullPath(connection.DataSource);
        if(db.Database.ProviderName=="Npgsql.EntityFrameworkCore.PostgreSQL"&&!string.IsNullOrWhiteSpace(connection.Database))
            return "pg:"+connection.Database;
        throw new NotSupportedException("Independent SQLite or PostgreSQL fixture databases are required.");
    }

    private static async Task<byte[]?> ReadExactPrivateFileAsync(string root,string key,int length,CancellationToken ct)
    {
        // No generic ExistsAsync: permission and unrelated errors must not masquerade as absence.
        string path=root;
        string[] parts=key.Split('/');
        for(int i=0;i<parts.Length;i++)
        {
            string part=parts[i];
            if(part.Length==0||part is "." or ".."||part.IndexOfAny(Path.GetInvalidFileNameChars())>=0)
                throw new InvalidDataException("Invalid deterministic local object key.");
            path=Path.Combine(path,part);
            FileAttributes flags;
            try { flags=File.GetAttributes(path); }
            catch(FileNotFoundException) { return null; }
            catch(DirectoryNotFoundException) { return null; }
            if((flags&FileAttributes.ReparsePoint)!=0||(flags.HasFlag(FileAttributes.Directory)!=(i<parts.Length-1)))
                throw new IOException("Unsupported local object path.");
        }
        // A race after stat/open is not classified as absence. No delete is performed at any point.
        using var input=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read,64*1024,FileOptions.Asynchronous|FileOptions.SequentialScan);
        if(input.Length!=length) throw new InvalidDataException("Exact local immutable object length does not match.");
        var hash=await SHA256.HashDataAsync(input,ct);
        if(input.Position!=length||input.Length!=length) throw new IOException("Local object changed during inspection.");
        return hash;
    }
}
