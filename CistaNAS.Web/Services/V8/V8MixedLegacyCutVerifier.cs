using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

/// <summary>Read-only exact legacy cut for a mixed V7/V8 authority. Does not
/// establish quiescence, create a backup, clear a claim, or permit serving.</summary>
internal static class V8MixedLegacyCutVerifier
{
    internal sealed record Cut(string DatabaseSha256, string ObjectsSha256, int Objects, long Bytes);
    internal sealed record ObjectsCut(string Sha256, int Objects, long Bytes);
    private const int MaxObjects = 1_000_000;
    private const string QualificationProbe = ".v8-writer-admission.probe";
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    internal static Task<Cut> ComputeAsync(AppDbContext db, IStorageProvider objects, bool allWritersStopped,
        V8PairVerificationBudget budget, CancellationToken ct = default)
        => ComputeCoreAsync(db,objects,allWritersStopped,budget,false,ct);

    // Only the stopped one-version schema transition may prove the preceding
    // physical schema. Normal mixed serving still requires the current schema.
    internal static Task<Cut> ComputePreviousSlotHistoryAsync(AppDbContext db,IStorageProvider objects,
        V8PairVerificationBudget budget,CancellationToken ct=default)
        => ComputeCoreAsync(db,objects,true,budget,true,ct);

    private static async Task<Cut> ComputeCoreAsync(AppDbContext db,IStorageProvider objects,bool allWritersStopped,
        V8PairVerificationBudget budget,bool priorSlotHistory,CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(db);
        if (!allWritersStopped) throw new InvalidOperationException("An externally stopped and drained legacy writer is required.");
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(budget.PerVerificationTimeout);
        var stop = deadline.Token;
        string? previous = priorSlotHistory ? await V8PostgreSqlLogicalCut.ComputePreviousSlotHistoryAsync(db,stop) : null;
        if (!priorSlotHistory && !(await db.Database.GetAppliedMigrationsAsync(stop)).SequenceEqual(db.Database.GetMigrations()))
            throw new InvalidDataException("Current shared PostgreSQL schema required.");
        // A separate canonical-writer deployment must never be silently
        // adopted as an ordinary legacy writer under a mixed claim.
        if (await db.Set<ServerVolumeCanonicalDeploymentRecord>().AsNoTracking().AnyAsync(stop)
            || await objects.ExistsAsync(CanonicalStorageAdmission.Key, stop))
            throw new InvalidDataException("An existing canonical writer claim requires separate verified migration.");
        string logical = await V8PostgreSqlLogicalCut.ComputeLegacyAsync(db, stop);
        var content = await ComputeObjectsAsync(objects, budget.MaxCiphertextBytes, stop);
        if (logical != await V8PostgreSqlLogicalCut.ComputeLegacyAsync(db, stop)
            || priorSlotHistory && previous != await V8PostgreSqlLogicalCut.ComputePreviousSlotHistoryAsync(db,stop))
            throw new InvalidDataException("The legacy database cut changed during stopped verification.");
        return new(logical, content.Sha256, content.Objects, content.Bytes);
    }

    // This is a generic exact digest, not an object reachability/GC algorithm.
    // The mixed writer's own storage claim is compared separately by admission.
    // No legacy data may be removed or credited on the basis of this digest.
    internal static async Task<ObjectsCut> ComputeObjectsAsync(IStorageProvider storage, long maxBytes,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(storage);
        if (storage is not (S3StorageProvider or LocalStorageProvider) || maxBytes <= 0 || maxBytes > (1L << 40))
            throw new ArgumentException("An explicitly bounded supported legacy storage provider is required.");
        var initial = await ReadKeysAsync(storage, ct);
        using var setHash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        AppendField(setHash, "CistaNAS/mixed/legacy-object-cut/v1"u8);
        long total = 0;
        var inventory=new Dictionary<string,V8LegacyE2eeReferenceVerifier.ObjectDigest>(StringComparer.Ordinal);
        foreach (string key in initial)
        {
            ct.ThrowIfCancellationRequested();
            using var sink = new HashSink(maxBytes - total);
            if (!await storage.CopyToAsync(key, sink, ct))
                throw new InvalidDataException("A listed legacy object disappeared during verification.");
            total = checked(total + sink.Length);
            AppendField(setHash, StrictUtf8.GetBytes(key));
            var size = new byte[8];
            BinaryPrimitives.WriteInt64BigEndian(size, sink.Length);
            AppendField(setHash, size);
            byte[] digest=sink.Finish();
            AppendField(setHash,digest);
            inventory.Add(key,new(sink.Length,Convert.ToHexString(digest)));
        }
        await V8LegacyE2eeReferenceVerifier.VerifyAsync(inventory,async (key,length,token)=>
        {
            using var bytes=new MemoryStream(length);
            using var bounded=new HashSink(length,bytes);
            if(!await storage.CopyToAsync(key,bounded,token)||bounded.Length!=length)
                throw new InvalidDataException("Legacy metadata changed during verification.");
            return bytes.ToArray();
        },ct);
        string[] final = await ReadKeysAsync(storage, ct);
        if (!initial.SequenceEqual(final, StringComparer.Ordinal))
            throw new InvalidDataException("The legacy object set changed during stopped verification.");
        return new(Convert.ToHexString(setHash.GetHashAndReset()), initial.Length, total);
    }

    // The caller owns an empty, private stage directory. This copies every
    // legacy object except the separately verified authority marker, never
    // modifies the source, and independently re-reads both inventories.
    internal static async Task<ObjectsCut> CopyStoppedObjectsAsync(IStorageProvider source,
        string newDirectory, V8PairVerificationBudget budget, CancellationToken ct = default)
    {
        if (Directory.Exists(newDirectory) || File.Exists(newDirectory))
            throw new InvalidDataException("An absent private legacy stage path is required.");
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(budget.PerVerificationTimeout);
        var stop = deadline.Token;
        var before = await ComputeObjectsAsync(source, budget.MaxCiphertextBytes, stop);
        if (OperatingSystem.IsWindows()) Directory.CreateDirectory(newDirectory);
        else Directory.CreateDirectory(newDirectory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        long copied = 0;
        foreach (string key in await ReadKeysAsync(source, stop))
        {
            string path = Path.GetFullPath(Path.Combine(newDirectory, key.Replace('/', Path.DirectorySeparatorChar)));
            if (!V8NormalReadAdmission.Within(path, newDirectory))
                throw new InvalidDataException("Legacy object escaped the stage.");
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            await using var file = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                64 * 1024, FileOptions.Asynchronous | FileOptions.SequentialScan);
            using var sink = new HashSink(budget.MaxCiphertextBytes - copied, file);
            if (!await source.CopyToAsync(key, sink, stop))
                throw new InvalidDataException("A legacy object disappeared while copying.");
            copied = checked(copied + sink.Length);
            await file.FlushAsync(stop);
            file.Flush(flushToDisk: true);
        }
        var retained = await ComputeObjectsAsync(new LocalStorageProvider(newDirectory), budget.MaxCiphertextBytes, stop);
        var after = await ComputeObjectsAsync(source, budget.MaxCiphertextBytes, stop);
        if (before != retained || before != after || copied != before.Bytes)
            throw new InvalidDataException("The copied legacy object cut differs.");
        return retained;
    }

    private static async Task<string[]> ReadKeysAsync(IStorageProvider storage, CancellationToken ct)
    {
        IReadOnlyList<string> keys;
        if (storage is LocalStorageProvider)
        {
            // Do not let the generic recursive enumerator follow a symlink in
            // an independently restored local object copy. Walk only actual
            // directories and reject reparse points before descending.
            var identity = JsonSerializer.Deserialize<string[]>(storage.RecoveryIdentity);
            if (identity is not ["local", var root]) throw new InvalidDataException("Invalid local legacy identity.");
            root = V8NormalReadAdmission.RequireDirectory(root);
            var files = new List<string>();
            var pending = new Stack<string>(); pending.Push(root);
            int entries = 0;
            while (pending.TryPop(out string? directory))
            {
                ct.ThrowIfCancellationRequested();
                foreach (string entry in Directory.EnumerateFileSystemEntries(directory))
                {
                    ct.ThrowIfCancellationRequested();
                    if (++entries > MaxObjects * 2) throw new InvalidDataException("Legacy local tree exceeds verification limit.");
                    V8NormalReadAdmission.RejectLink(entry);
                    if (Directory.Exists(entry)) pending.Push(entry);
                    else if (File.Exists(entry)) files.Add(Path.GetRelativePath(root, entry).Replace(Path.DirectorySeparatorChar, '/'));
                    else throw new InvalidDataException("Legacy local object disappeared.");
                }
            }
            keys = files;
        }
        else keys = await storage.ListAsync(null, ct);
        if (keys.Count > MaxObjects) throw new InvalidDataException("Legacy object inventory exceeds the verification limit.");
        // A claim object is intentionally not part of the content cut. The
        // caller must compare its exact state independently on all live stores
        // and require absence on independent retained copies.
        // The compatible-S3 CAS qualification probe is reserved writer
        // metadata, not a legacy object. Its random nonce changes at each
        // qualification, so only omit its exact name after bounded validation.
        // Detached retained copies must contain neither a probe nor a claim.
        if (keys.Contains(QualificationProbe, StringComparer.Ordinal))
        {
            if (storage is not S3StorageProvider)
                throw new InvalidDataException("A retained legacy copy contains a writer qualification probe.");
            using var bytes = new MemoryStream(20);
            using var bounded = new HashSink(20, bytes);
            if (!await storage.CopyToAsync(QualificationProbe, bounded, ct)
                || bytes.Length != 20 || !bytes.GetBuffer().AsSpan(0, 4).SequenceEqual("V8P1"u8)
                || new Guid(bytes.GetBuffer().AsSpan(4, 16)) == Guid.Empty)
                throw new InvalidDataException("Invalid legacy writer qualification probe.");
        }
        var ordered = keys.Where(k => !string.Equals(k, V8WriterStorageAdmission.Key, StringComparison.Ordinal)
                && !string.Equals(k, QualificationProbe, StringComparison.Ordinal))
            .Order(StringComparer.Ordinal).ToArray();
        if (keys.Distinct(StringComparer.Ordinal).Count() != keys.Count || ordered.Any(k => !IsSafeKey(k)))
            throw new InvalidDataException("Invalid or duplicate legacy object key.");
        return ordered;
    }

    private static bool IsSafeKey(string key)
        => !string.IsNullOrEmpty(key) && StrictUtf8.GetByteCount(key) <= 1024
            && !key.Contains('\\') && !key.Contains(':') && !key.Any(char.IsControl)
            && !key.Split('/').Any(s => s.Length == 0 || s is "." or "..")
            && !Path.IsPathRooted(key);

    private static void AppendField(IncrementalHash hash, ReadOnlySpan<byte> data)
    {
        Span<byte> length = stackalloc byte[4];
        BinaryPrimitives.WriteInt32BigEndian(length, data.Length);
        hash.AppendData(length); hash.AppendData(data);
    }

    private sealed class HashSink(long maxRemaining, Stream? destination = null) : Stream
    {
        private readonly IncrementalHash _hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        private long _length;
        private bool _finished;
        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => !_finished;
        public override long Length => _length;
        public override long Position { get => _length; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));
        public override void Write(ReadOnlySpan<byte> buffer)
        {
            if (_finished || buffer.Length > maxRemaining - _length)
                throw new InvalidDataException("Legacy object data exceeds the explicit verification budget.");
            destination?.Write(buffer);
            _hash.AppendData(buffer); _length = checked(_length + buffer.Length);
        }
        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (_finished || buffer.Length > maxRemaining - _length)
                throw new InvalidDataException("Legacy object data exceeds the explicit verification budget.");
            if (destination is not null) await destination.WriteAsync(buffer, cancellationToken);
            _hash.AppendData(buffer.Span); _length = checked(_length + buffer.Length);
        }
        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
            => WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
        internal byte[] Finish()
        {
            if (_finished) throw new InvalidOperationException("Digest already finalized.");
            _finished = true; return _hash.GetHashAndReset();
        }
        protected override void Dispose(bool disposing) { if (disposing) _hash.Dispose(); base.Dispose(disposing); }
    }
}
