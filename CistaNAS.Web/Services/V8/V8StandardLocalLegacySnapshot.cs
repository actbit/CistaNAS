using System.Security.Cryptography;
using CistaNAS.Web.Storage;

namespace CistaNAS.Web.Services.V8;

/// <summary>Exact, bounded copy of the stopped standard legacy data root.
/// SQLite itself is copied by the quiesced DB backup, never as an object.
/// The original root is never modified or removed.</summary>
internal static class V8StandardLocalLegacySnapshot
{
    internal const string ObjectsDirectory = "legacy-objects";
    private const int MaxEntries = 1_000_000;
    private static readonly StringComparer PathComparer = OperatingSystem.IsWindows()
        ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
    internal sealed record Entry(string Key, bool Directory, long Bytes, string Sha256);

    internal static Task<Entry[]> InventoryAsync(V8StandardLocalStorageLayout layout,
        V8PairVerificationBudget budget, CancellationToken ct)
    {
        var omitted = new HashSet<string>(PathComparer)
        {
            Path.GetFullPath(layout.DatabasePath),
            Path.GetFullPath(layout.DatabasePath + "-wal"),
            Path.GetFullPath(layout.DatabasePath + "-shm"),
            Path.GetFullPath(layout.DatabasePath + "-journal"),
            Path.GetFullPath(Path.Combine(layout.LegacyRoot, V8WriterStorageAdmission.Key)),
            Path.GetFullPath(Path.Combine(layout.LegacyRoot, V8WriterStorageAdmission.Key + ".lock")),
        };
        return InventoryCoreAsync(layout.LegacyRoot, omitted, budget, ct);
    }

    internal static async Task CopyAsync(V8StandardLocalStorageLayout layout, string independentPair,
        Entry[] expected, V8PairVerificationBudget budget, CancellationToken ct)
    {
        // All operations run under the caller's stopped-writer and SQLite
        // authority fence. Recheck before and after copying independently.
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(budget.PerVerificationTimeout);
        var stop = deadline.Token;
        var original = await InventoryAsync(layout, budget, stop);
        if (!expected.SequenceEqual(original))
            throw new InvalidDataException("The stopped legacy source changed before copying.");
        string parent = V8NormalReadAdmission.RequireDirectory(independentPair);
        string target = Path.Combine(parent, ObjectsDirectory);
        V8NormalReadAdmission.RejectLink(target);
        if (File.Exists(target) || Directory.Exists(target)
            || new[] { layout.LegacyRoot, layout.V8Root, layout.DatabasePath }.Any(p =>
                V8NormalReadAdmission.Within(target, p) || V8NormalReadAdmission.Within(p, target)))
            throw new InvalidDataException("A new independent legacy object destination is required.");
        Directory.CreateDirectory(target);
        _ = V8NormalReadAdmission.RequireDirectory(target);
        foreach (var entry in expected)
        {
            stop.ThrowIfCancellationRequested();
            string from = Resolve(layout.LegacyRoot, entry.Key);
            string to = Resolve(target, entry.Key);
            V8NormalReadAdmission.RejectLink(from);
            V8NormalReadAdmission.RejectLink(to);
            if (entry.Directory)
            {
                _ = V8NormalReadAdmission.RequireDirectory(from);
                Directory.CreateDirectory(to);
                _ = V8NormalReadAdmission.RequireDirectory(to);
                continue;
            }
            _ = V8NormalReadAdmission.RequireDirectory(Path.GetDirectoryName(from)!);
            _ = V8NormalReadAdmission.RequireDirectory(Path.GetDirectoryName(to)!);
            await using var src = new FileStream(from, FileMode.Open, FileAccess.Read, FileShare.Read, 64 * 1024, FileOptions.Asynchronous);
            if (src.Length != entry.Bytes) throw new InvalidDataException("A stopped legacy object changed length.");
            await using var dst = new FileStream(to, FileMode.CreateNew, FileAccess.Write, FileShare.None, 64 * 1024, FileOptions.Asynchronous);
            await src.CopyToAsync(dst, 64 * 1024, stop);
            if (src.Position != entry.Bytes || src.Length != entry.Bytes || dst.Length != entry.Bytes)
                throw new InvalidDataException("Legacy object copy changed length.");
            await dst.FlushAsync(stop); dst.Flush(flushToDisk: true);
        }
        var copied = await InventoryCoreAsync(target, new HashSet<string>(PathComparer), budget, stop);
        var sourceAgain = await InventoryAsync(layout, budget, stop);
        if (!expected.SequenceEqual(copied) || !expected.SequenceEqual(sourceAgain))
            throw new InvalidDataException("Independent legacy object inventory differs.");
    }

    private static async Task<Entry[]> InventoryCoreAsync(string location, HashSet<string> omitted,
        V8PairVerificationBudget budget, CancellationToken ct)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(budget.PerVerificationTimeout);
        var stop = deadline.Token;
        string root = V8NormalReadAdmission.RequireDirectory(location);
        var pending = new Stack<string>(); pending.Push(root);
        var items = new List<Entry>();
        long total = 0; int count = 0;
        while (pending.TryPop(out string? dir))
        {
            _ = V8NormalReadAdmission.RequireDirectory(dir);
            foreach (string path in Directory.EnumerateFileSystemEntries(dir))
            {
                stop.ThrowIfCancellationRequested();
                if (++count > MaxEntries) throw new InvalidDataException("Legacy inventory exceeds the entry bound.");
                V8NormalReadAdmission.RejectLink(path);
                string absolute = Path.GetFullPath(path);
                if (omitted.Contains(absolute))
                {
                    if (Directory.Exists(absolute)) throw new InvalidDataException("An excluded database or marker path is a directory.");
                    continue;
                }
                string key = Path.GetRelativePath(root, absolute).Replace(Path.DirectorySeparatorChar, '/');
                if (Resolve(root, key) != absolute && !PathComparer.Equals(Resolve(root, key), absolute))
                    throw new InvalidDataException("Legacy path did not round trip.");
                if (Directory.Exists(absolute))
                {
                    items.Add(new(key, true, 0, ""));
                    pending.Push(absolute);
                    continue;
                }
                await using var stream = new FileStream(absolute, FileMode.Open, FileAccess.Read, FileShare.Read,
                    64 * 1024, FileOptions.Asynchronous | FileOptions.SequentialScan);
                long bytes = stream.Length;
                total = checked(total + bytes);
                if (total > budget.MaxCiphertextBytes) throw new InvalidDataException("Legacy inventory exceeds the byte budget.");
                string sha = Convert.ToHexString(await SHA256.HashDataAsync(stream, stop));
                if (bytes != stream.Length || stream.Position != bytes)
                    throw new InvalidDataException("A legacy object changed during verification.");
                items.Add(new(key, false, bytes, sha));
            }
        }
        var ordered = items.OrderBy(x => x.Key, StringComparer.Ordinal).ToArray();
        var objects = ordered.Where(x => !x.Directory).ToDictionary(x=>x.Key,
            x=>new V8LegacyE2eeReferenceVerifier.ObjectDigest(x.Bytes,x.Sha256),StringComparer.Ordinal);
        await V8LegacyE2eeReferenceVerifier.VerifyAsync(objects,async (key,length,token)=>
        {
            string path=Resolve(root,key);
            V8NormalReadAdmission.RejectLink(path);
            await using var input=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read,
                64*1024,FileOptions.Asynchronous|FileOptions.SequentialScan);
            if(input.Length!=length)throw new InvalidDataException("Legacy metadata length changed.");
            var bytes=new byte[length];
            await input.ReadExactlyAsync(bytes,token);
            if(input.ReadByte()!=-1)throw new InvalidDataException("Legacy metadata grew during verification.");
            return bytes;
        },stop);
        return ordered;
    }

    private static string Resolve(string root, string key)
    {
        if (string.IsNullOrEmpty(key) || key.Split('/').Any(segment => segment is "" or "." or ".."))
            throw new InvalidDataException("Invalid legacy relative path.");
        string full = Path.GetFullPath(Path.Combine(root, key.Replace('/', Path.DirectorySeparatorChar)));
        if (!V8NormalReadAdmission.Within(full, root) || PathComparer.Equals(full, root))
            throw new InvalidDataException("Legacy path escaped the exact root.");
        return full;
    }
}
