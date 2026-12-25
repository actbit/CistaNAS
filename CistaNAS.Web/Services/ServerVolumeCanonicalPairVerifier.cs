using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Web.Storage;
using CistaNAS.Web.Volume;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Identity;

/// <summary>Bounded offline verification of the legacy/canonical server-volume
/// password authority and all objects under those volume names. The caller
/// keeps every writer/provider operation stopped and provides an independent
/// database and independent storage copy. Not a live backup or V8 verifier.</summary>
internal static class ServerVolumeCanonicalPairVerifier
{
    private const int MaxVolumes = 1024, MaxRows = 4096, MaxObjects = 65_536, MaxHeaderBytes = 4 * 1024 * 1024;
    private const long MaxTotalBytes = 1L << 40;
    internal sealed record Report(int Volumes, int Objects, long Bytes, string AuthoritySha256, string ObjectSetSha256);

    internal static Task<Report> VerifyAsync(AppDbContext sourceDb, IStorageProvider source,
        AppDbContext restoredDb, IStorageProvider restored, bool operatorConfirmedStoppedAndDrained,
        CancellationToken ct = default)
        => VerifyCoreAsync(sourceDb, source, restoredDb, restored, operatorConfirmedStoppedAndDrained, null, null, ct);

    internal sealed record CrashedClaim(Guid DeploymentId, Guid WriterId, Guid Revision);

    internal static Task<Report> VerifyCrashedPairAsync(AppDbContext sourceDb, IStorageProvider source,
        AppDbContext candidateDb, IStorageProvider candidate, CrashedClaim claim, bool stoppedAndRetained, CancellationToken ct)
        => VerifyCoreAsync(sourceDb, source, candidateDb, candidate, stoppedAndRetained, null, claim, ct);

    private sealed record RebindCheck(Report Prior, Guid PreviousDeployment,
        ServerVolumeCanonicalDatabaseAdmission.Binding Next);

    // The only non-identical pair shape accepted is the exact closed
    // deployment-binding replacement on an independent stopped candidate.
    internal static Task<Report> VerifyReboundPairAsync(AppDbContext sourceDb, IStorageProvider source,
        AppDbContext candidateDb, IStorageProvider candidate, Report prior, Guid previousDeployment,
        ServerVolumeCanonicalDatabaseAdmission.Binding next, bool stoppedAndRetained, CancellationToken ct)
        => VerifyCoreAsync(sourceDb, source, candidateDb, candidate, stoppedAndRetained,
            new RebindCheck(prior, previousDeployment, next), null, ct);

    internal static Task<Report> VerifyRecoveredPairAsync(AppDbContext sourceDb, IStorageProvider source,
        AppDbContext candidateDb, IStorageProvider candidate, Report prior, CrashedClaim claim,
        ServerVolumeCanonicalDatabaseAdmission.Binding next, bool stoppedAndRetained, CancellationToken ct)
        => VerifyCoreAsync(sourceDb, source, candidateDb, candidate, stoppedAndRetained,
            new RebindCheck(prior, claim.DeploymentId, next), claim, ct);

    private static async Task<Report> VerifyCoreAsync(AppDbContext sourceDb, IStorageProvider source,
        AppDbContext restoredDb, IStorageProvider restored, bool operatorConfirmedStoppedAndDrained,
        RebindCheck? rebind, CrashedClaim? crashed, CancellationToken ct)
    {
        if (!operatorConfirmedStoppedAndDrained || !DistinctDatabase(sourceDb, restoredDb)
            || ReferenceEquals(source, restored) || string.IsNullOrWhiteSpace(source.RecoveryIdentity)
            || string.IsNullOrWhiteSpace(restored.RecoveryIdentity)
            || string.Equals(source.RecoveryIdentity, restored.RecoveryIdentity, StringComparison.Ordinal))
            throw new InvalidDataException("A stopped, independently restored password authority pair is required.");

        if (crashed is not null && (crashed.DeploymentId == Guid.Empty || crashed.WriterId == Guid.Empty || crashed.Revision == Guid.Empty))
            throw new InvalidDataException("Explicit exact crashed claim identity is required.");
        CrashedClaim? restoredCrashed = rebind is null ? crashed : null;
        var a = await SnapshotAsync(sourceDb, ct, crashed);
        var b = await SnapshotAsync(restoredDb, ct, restoredCrashed);
        string authority = Digest(a), restoredAuthority = Digest(b);
        if (rebind is null)
        {
            if (authority != restoredAuthority)
                throw new InvalidDataException("The restored password authority differs from the stopped source.");
        }
        else
        {
            if (authority != rebind.Prior.AuthoritySha256 || a.Deployments.Length != 1 || b.Deployments.Length != 1
                || a.Deployments[0].DeploymentId != rebind.PreviousDeployment
                || rebind.Next.DeploymentId == rebind.PreviousDeployment
                || b.Deployments[0].DeploymentId != rebind.Next.DeploymentId
                || b.Deployments[0].StorageIdentitySha256 != rebind.Next.StorageIdentitySha256
                || b.Deployments[0].VerifiedAuthoritySha256 != rebind.Prior.AuthoritySha256
                || b.Deployments[0].VerifiedObjectSetSha256 != rebind.Prior.ObjectSetSha256
                || Digest(a with { Deployments = [] }) != Digest(b with { Deployments = [] }))
                throw new InvalidDataException("The rebound candidate differs outside its exact stopped deployment binding.");
        }
        var original = await ServerHeadersAsync(source, ct);
        var copy = await ServerHeadersAsync(restored, ct);
        if (!original.Keys.Order(StringComparer.Ordinal).SequenceEqual(copy.Keys.Order(StringComparer.Ordinal)))
            throw new InvalidDataException("The restored server-volume set differs.");
        ValidateAuthority(a, original);
        ValidateAuthority(b, copy);
        if (crashed is not null && (original.Values.Any(h => h.ServerPasswordWrapAuthority != VolumeHeader.CanonicalServerPasswordWraps)
            || copy.Values.Any(h => h.ServerPasswordWrapAuthority != VolumeHeader.CanonicalServerPasswordWraps)))
            throw new InvalidDataException("Recovery requires complete canonical active volumes, not a legacy or unfinished cut.");
        if (crashed is not null)
        {
            var sourceJournal = new CistaNAS.Web.Services.JournalService(source);
            var restoredJournal = new CistaNAS.Web.Services.JournalService(restored);
            foreach (string volume in original.Keys)
                if (await sourceJournal.HasPendingAsync(volume) || await restoredJournal.HasPendingAsync(volume))
                    throw new InvalidDataException("Crashed candidate recovery requires a committed cut with no pending volume journal.");
        }
        byte[]? sourceAdmission = await ValidateStorageAdmissionAsync(a, source, ct, crashed);
        byte[]? restoredAdmission = await ValidateStorageAdmissionAsync(b, restored, ct, restoredCrashed);
        if (rebind is null ? !SameAdmission(sourceAdmission, restoredAdmission)
            : sourceAdmission is null || restoredAdmission is null)
            throw new InvalidDataException("The restored canonical storage admission differs.");

        int objects = 0;
        long total = 0, restoredTotal = 0;
        using var setHash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var restoredSetHash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        if (sourceAdmission is not null && restoredAdmission is not null)
        {
            objects++;
            total = sourceAdmission.LongLength;
            restoredTotal = restoredAdmission.LongLength;
            AppendObject(setHash, CanonicalStorageAdmission.Key, sourceAdmission.LongLength, SHA256.HashData(sourceAdmission));
            AppendObject(restoredSetHash, CanonicalStorageAdmission.Key, restoredAdmission.LongLength, SHA256.HashData(restoredAdmission));
        }
        foreach (string name in original.Keys.Order(StringComparer.Ordinal))
        {
            var keys = await source.ListAsync(name + "/", ct);
            var targetKeys = await restored.ListAsync(name + "/", ct);
            var ordered = keys.Order(StringComparer.Ordinal).ToArray();
            if (ordered.Length != ordered.Distinct(StringComparer.Ordinal).Count()
                || !ordered.SequenceEqual(targetKeys.Order(StringComparer.Ordinal))
                || !ordered.Contains(name + "/volume.json", StringComparer.Ordinal)
                || !ordered.Contains(name + "/catalog.json", StringComparer.Ordinal))
                throw new InvalidDataException("The restored volume object set differs or is incomplete.");
            foreach (string key in ordered)
            {
                if (!key.StartsWith(name + "/", StringComparison.Ordinal) || key.Contains('\\')
                    || key.Split('/').Any(p => p is "" or "." or "..") || ++objects > MaxObjects)
                    throw new InvalidDataException("The scoped object set exceeds its verified shape.");
                using var left = new HashingSink(MaxTotalBytes - total);
                using var right = new HashingSink(MaxTotalBytes - restoredTotal);
                if (!await source.CopyToAsync(key, left, ct) || !await restored.CopyToAsync(key, right, ct)
                    || left.Length != right.Length)
                    throw new InvalidDataException("A required stored object is missing or has a different length.");
                var lDigest = left.Finish();
                var rDigest = right.Finish();
                if (!CryptographicOperations.FixedTimeEquals(lDigest, rDigest))
                    throw new InvalidDataException("A required stored object digest differs.");
                total = checked(total + left.Length);
                restoredTotal = checked(restoredTotal + right.Length);
                AppendObject(setHash, key, left.Length, lDigest);
                AppendObject(restoredSetHash, key, right.Length, rDigest);
            }
            if (!(await source.ListAsync(name + "/", ct)).Order(StringComparer.Ordinal).SequenceEqual(ordered)
                || !(await restored.ListAsync(name + "/", ct)).Order(StringComparer.Ordinal).SequenceEqual(ordered))
                throw new InvalidDataException("A scoped object set changed during verification.");
        }
        // A second listing catches changed sets within the operator-confirmed
        // stopped cut. This is still not a cross-process writer lease.
        var final = await ServerHeadersAsync(source, ct);
        if (!original.Keys.Order(StringComparer.Ordinal).SequenceEqual(final.Keys.Order(StringComparer.Ordinal)))
            throw new InvalidDataException("The source volume set changed during verification.");
        if (Digest(await SnapshotAsync(sourceDb, ct, crashed)) != authority || Digest(await SnapshotAsync(restoredDb, ct, restoredCrashed)) != restoredAuthority
            || !SameAdmission(sourceAdmission, await ValidateStorageAdmissionAsync(a, source, ct, crashed))
            || !SameAdmission(restoredAdmission, await ValidateStorageAdmissionAsync(b, restored, ct, restoredCrashed)))
            throw new InvalidDataException("The password authority changed during verification.");
        var sourceReport = new Report(original.Count, objects, total, authority, Convert.ToHexString(setHash.GetHashAndReset()));
        var restoredReport = new Report(copy.Count, objects, restoredTotal, restoredAuthority,
            Convert.ToHexString(restoredSetHash.GetHashAndReset()));
        if (rebind is null)
        {
            if (sourceReport != restoredReport) throw new InvalidDataException("The stopped pair digest differs.");
            return sourceReport;
        }
        if (sourceReport != rebind.Prior)
            throw new InvalidDataException("The retained original changed during candidate rebinding.");
        return restoredReport;
    }

    // Serving readiness is a separate, strict condition from pair equality:
    // a matching pair of legacy headers is a valid prior backup, never a
    // ready canonical authority. Caller must already hold the writer fence.
    internal static async Task<int> ValidateCanonicalServingStateAsync(AppDbContext db,
        IStorageProvider storage, CancellationToken ct)
    {
        var snapshot = await SnapshotAsync(db, ct);
        var headers = await ServerHeadersAsync(storage, ct);
        if (headers.Values.Any(h => h.ServerPasswordWrapAuthority != VolumeHeader.CanonicalServerPasswordWraps))
            throw new InvalidDataException("A legacy server password volume remains; canonical serving is refused.");
        ValidateAuthority(snapshot, headers);
        byte[]? admission = await ValidateStorageAdmissionAsync(snapshot, storage, ct);
        var current = await ServerHeadersAsync(storage, ct);
        if (!headers.Keys.Order(StringComparer.Ordinal).SequenceEqual(current.Keys.Order(StringComparer.Ordinal))
            || headers.Any(p => !JsonSerializer.SerializeToUtf8Bytes(p.Value)
                .AsSpan().SequenceEqual(JsonSerializer.SerializeToUtf8Bytes(current[p.Key])))
            || Digest(await SnapshotAsync(db, ct)) != Digest(snapshot)
            || !SameAdmission(admission, await ValidateStorageAdmissionAsync(snapshot, storage, ct)))
            throw new InvalidDataException("Canonical serving authority changed during the stopped readiness check.");
        return headers.Count;
    }

    internal sealed record CutoverReport(int Volumes, int DataObjects, long DataBytes,
        string OriginalAuthoritySha256, string CandidateAuthoritySha256, string UnchangedDataSha256);

    // After candidate-only import, prove the retained source still matches its
    // previously verified ready cut and all non-header data objects agree.
    // Only volume.json changes are allowed on the independent candidate.
    internal static async Task<CutoverReport> VerifyCandidateCutoverAsync(
        AppDbContext sourceDb, IStorageProvider source, AppDbContext candidateDb, IStorageProvider candidate,
        Report prior, bool operatorConfirmedStoppedAndRetainedPrior, CancellationToken ct)
    {
        if (!operatorConfirmedStoppedAndRetainedPrior || !DistinctDatabase(sourceDb, candidateDb)
            || ReferenceEquals(source, candidate) || source.RecoveryIdentity == candidate.RecoveryIdentity)
            throw new InvalidDataException("Cutover verification requires an independent candidate and retained stopped source.");
        var originalAuth = await SnapshotAsync(sourceDb, ct);
        var candidateAuth = await SnapshotAsync(candidateDb, ct);
        if (originalAuth.Deployments.Length != 0 || candidateAuth.Deployments.Length != 0
            || await ValidateStorageAdmissionAsync(originalAuth, source, ct) is not null
            || await ValidateStorageAdmissionAsync(candidateAuth, candidate, ct) is not null)
            throw new InvalidDataException("Legacy candidate cutover cannot modify an existing deployment admission.");
        string originalDigest = Digest(originalAuth);
        if (originalDigest != prior.AuthoritySha256)
            throw new InvalidDataException("The retained source authority differs from its verified prior cut.");
        var originals = await ServerHeadersAsync(source, ct);
        var candidates = await ServerHeadersAsync(candidate, ct);
        if (!originals.Keys.Order(StringComparer.Ordinal).SequenceEqual(candidates.Keys.Order(StringComparer.Ordinal))
            || originals.Count != prior.Volumes || candidates.Values.Any(h => h.ServerPasswordWrapAuthority is null))
            throw new InvalidDataException("The candidate canonical volume set is not complete.");
        ValidateAuthority(originalAuth, originals);
        ValidateAuthority(candidateAuth, candidates);
        int count = 0, dataCount = 0;
        long total = 0, dataBytes = 0;
        using var sourceSet = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var dataSet = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        foreach (string name in originals.Keys.Order(StringComparer.Ordinal))
        {
            var keys = (await source.ListAsync(name + "/", ct)).Order(StringComparer.Ordinal).ToArray();
            if (keys.Length != keys.Distinct(StringComparer.Ordinal).Count()
                || !keys.SequenceEqual((await candidate.ListAsync(name + "/", ct)).Order(StringComparer.Ordinal))
                || !keys.Contains(name + "/volume.json", StringComparer.Ordinal)
                || !keys.Contains(name + "/catalog.json", StringComparer.Ordinal))
                throw new InvalidDataException("The candidate storage object set differs from its retained source.");
            foreach (string key in keys)
            {
                if (!key.StartsWith(name + "/", StringComparison.Ordinal) || key.Contains('\\')
                    || key.Split('/').Any(seg => seg is "" or "." or "..") || ++count > MaxObjects)
                    throw new InvalidDataException("The candidate scoped object set is invalid.");
                using var left = new HashingSink(MaxTotalBytes - total);
                using var right = new HashingSink(MaxTotalBytes - dataBytes);
                if (!await source.CopyToAsync(key, left, ct) || !await candidate.CopyToAsync(key, right, ct))
                    throw new InvalidDataException("A cutover object disappeared.");
                byte[] l = left.Finish(), r = right.Finish();
                AppendObject(sourceSet, key, left.Length, l);
                total = checked(total + left.Length);
                if (key == name + "/volume.json") continue;
                if (left.Length != right.Length || !CryptographicOperations.FixedTimeEquals(l, r))
                    throw new InvalidDataException("A non-header object changed during canonical cutover.");
                dataCount++;
                dataBytes = checked(dataBytes + left.Length);
                AppendObject(dataSet, key, left.Length, l);
            }
        }
        if (count != prior.Objects || total != prior.Bytes
            || Convert.ToHexString(sourceSet.GetHashAndReset()) != prior.ObjectSetSha256
            || Digest(await SnapshotAsync(sourceDb, ct)) != originalDigest
            || Digest(await SnapshotAsync(candidateDb, ct)) != Digest(candidateAuth))
            throw new InvalidDataException("The retained prior or candidate authority changed during cutover verification.");
        return new(originals.Count, dataCount, dataBytes, originalDigest,
            Digest(candidateAuth), Convert.ToHexString(dataSet.GetHashAndReset()));
    }

    private static void AppendObject(IncrementalHash set, string key, long length, byte[] hash)
    {
        byte[] identity = JsonSerializer.SerializeToUtf8Bytes(new { key, length, sha = Convert.ToHexString(hash) });
        byte[] frameLength = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(frameLength, identity.Length);
        set.AppendData(frameLength);
        set.AppendData(identity);
        CryptographicOperations.ZeroMemory(identity);
    }

    private sealed record Account(string Id, string? Name, string? Stamp, string? PasswordHash);
    private sealed record Marker(Guid VolumeId, string State, string? Name, string? OwnerId, Guid Revision);
    private sealed record Wrap(Guid VolumeId, string AccountId, Guid Version, byte[] Encoded);
    private sealed record Deployment(string Key, Guid DeploymentId, string StorageIdentitySha256,
        string VerifiedAuthoritySha256, string VerifiedObjectSetSha256, Guid? WriterId, Guid Revision);
    private sealed record Authority(Account[] Accounts, Marker[] Markers, Wrap[] Wraps, Deployment[] Deployments);

    private static async Task<Authority> SnapshotAsync(AppDbContext db, CancellationToken ct, CrashedClaim? crashed = null)
    {
        // This is a stopped/drained source, including SQLite opened read-only.
        // VerifyAsync rechecks both complete authority digests after object reads.
        var accounts = await db.Users.AsNoTracking().OrderBy(u => u.Id).Take(MaxRows + 1)
            .Select(u => new Account(u.Id, u.UserName, u.SecurityStamp, u.PasswordHash)).ToArrayAsync(ct);
        var markers = await db.Set<ServerVolumePasswordWrapImportMarker>().AsNoTracking()
            .OrderBy(m => m.VolumeId).Take(MaxVolumes + 1)
            .Select(m => new Marker(m.VolumeId, m.LifecycleState, m.VolumeName, m.OwnerAccountId, m.Revision)).ToArrayAsync(ct);
        var wraps = await db.Set<ServerVolumePasswordWrapRecord>().AsNoTracking()
            .OrderBy(r => r.VolumeId).ThenBy(r => r.AccountId).Take(MaxRows + 1)
            .Select(r => new Wrap(r.VolumeId, r.AccountId, r.Version, r.EncodedWrap)).ToArrayAsync(ct);
        var deployments = await db.Set<ServerVolumeCanonicalDeploymentRecord>().AsNoTracking()
            .Take(2).Select(x => new Deployment(x.Key, x.DeploymentId, x.StorageIdentitySha256,
                x.VerifiedAuthoritySha256, x.VerifiedObjectSetSha256, x.WriterId, x.Revision)).ToArrayAsync(ct);
        if (deployments.Length > 1 || deployments.Any(x => x.Key != ServerVolumeCanonicalDeploymentRecord.PrimaryKey
            || x.DeploymentId == Guid.Empty || x.Revision == Guid.Empty
            || !ServerVolumeCanonicalDatabaseAdmission.IsDigest(x.StorageIdentitySha256)
            || !ServerVolumeCanonicalDatabaseAdmission.IsDigest(x.VerifiedAuthoritySha256)
            || !ServerVolumeCanonicalDatabaseAdmission.IsDigest(x.VerifiedObjectSetSha256)))
            throw new InvalidDataException("The canonical deployment authority is malformed.");
        if (crashed is null ? deployments.Any(x => x.WriterId is not null)
            : deployments.Length != 1 || deployments[0].DeploymentId != crashed.DeploymentId
                || deployments[0].WriterId != crashed.WriterId || deployments[0].Revision != crashed.Revision)
            throw new InvalidDataException("A stopped pair requires valid canonical deployment history and no admitted writer, except the exact separately confirmed recovery claim.");
        if (accounts.Length > MaxRows || markers.Length > MaxVolumes || wraps.Length > MaxRows)
            throw new InvalidDataException("The password authority exceeds the bounded pair verifier.");
        return new(accounts.OrderBy(a => a.Id, StringComparer.Ordinal).ToArray(),
            markers.OrderBy(m => m.VolumeId).ToArray(),
            wraps.OrderBy(w => w.VolumeId).ThenBy(w => w.AccountId, StringComparer.Ordinal).ToArray(),
            deployments);
    }

    private static async Task<byte[]?> ValidateStorageAdmissionAsync(Authority authority,
        IStorageProvider storage, CancellationToken ct, CrashedClaim? crashed = null)
    {
        var marker = await ServerVolumeCanonicalRuntimeAdmission.ReadAsync(storage, ct);
        if (authority.Deployments.Length == 0)
        {
            if (marker is not null) throw new InvalidDataException("Canonical storage admission has no matching DB deployment.");
            return null;
        }
        var db = authority.Deployments.Single();
        if (marker is null || marker.State.DeploymentId != db.DeploymentId
            || marker.State.StorageIdentitySha256 != db.StorageIdentitySha256
            || (crashed is null ? marker.State.WriterId is not null
                : marker.State.WriterId != crashed.WriterId || marker.State.Revision != crashed.Revision))
            throw new InvalidDataException("Canonical storage and database admissions do not match a stopped deployment.");
        return marker.Encoded;
    }

    private static bool SameAdmission(byte[]? a, byte[]? b) => a is null ? b is null
        : b is not null && a.AsSpan().SequenceEqual(b);

    private static string Digest(Authority authority)
    {
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(authority);
        try { return Convert.ToHexString(SHA256.HashData(bytes)); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    private static async Task<Dictionary<string, VolumeHeader>> ServerHeadersAsync(IStorageProvider storage, CancellationToken ct)
    {
        var names = await new VolumeMetadataStore(storage).ListVolumeNamesAsync(ct);
        if (names.Count > MaxVolumes || names.Distinct(StringComparer.Ordinal).Count() != names.Count)
            throw new InvalidDataException("The volume inventory is too large or ambiguous.");
        var result = new Dictionary<string, VolumeHeader>(StringComparer.Ordinal);
        foreach (string name in names)
        {
            if (string.IsNullOrWhiteSpace(name) || name is "." or ".." || name.Contains('\\') || name.Contains('/'))
                throw new InvalidDataException("Invalid volume inventory name.");
            using var headerBytes = new BoundedHeaderStream();
            if (!await storage.CopyToAsync(name + "/volume.json", headerBytes, ct))
                throw new InvalidDataException("A listed volume header disappeared.");
            headerBytes.Position = 0;
            var header = await JsonSerializer.DeserializeAsync<VolumeHeader>(headerBytes, cancellationToken: ct)
                ?? throw new InvalidDataException("Invalid volume header.");
            if (!header.Encrypted || header.IsE2ee)
            {
                if (header.ServerPasswordWrapAuthority is not null)
                    throw new InvalidDataException("Canonical authority is declared on an unsupported volume.");
                continue;
            }
            bool hasStableId = Guid.TryParse(header.VolumeId, out Guid id) && id != Guid.Empty;
            bool legacyMissingId = string.IsNullOrEmpty(header.VolumeId) && header.ServerPasswordWrapAuthority is null;
            if (header.Name != name || header.EncryptionMode != "server" || header.StorageMode != "chunk"
                || header.EffectiveCipherAlgorithm == CistaNAS.Shared.Crypto.CipherAlgorithm.Aes256Xts
                || !hasStableId && !legacyMissingId)
                throw new InvalidDataException("Unsupported legacy encrypted format or unverifiable server chunk identity.");
            result.Add(name, header);
        }
        return result;
    }

    private static void ValidateAuthority(Authority authority, Dictionary<string, VolumeHeader> headers)
    {
        var accounts = authority.Accounts.ToDictionary(a => a.Id, StringComparer.Ordinal);
        var names = new Dictionary<string, Account>(StringComparer.Ordinal);
        foreach (var account in authority.Accounts)
        {
            if (string.IsNullOrWhiteSpace(account.Name) || !names.TryAdd(account.Name, account))
                throw new InvalidDataException("The password account identity set is ambiguous.");
        }
        var markers = authority.Markers.ToDictionary(m => m.VolumeId);
        var seen = new HashSet<Guid>();
        foreach (var header in headers.Values)
        {
            bool hasStableId = Guid.TryParse(header.VolumeId, out Guid id) && id != Guid.Empty;
            if (hasStableId && !seen.Add(id) || !names.TryGetValue(header.OwnerUser, out var owner))
                throw new InvalidDataException("A volume has a duplicate ID or missing owner.");
            var rows = hasStableId ? authority.Wraps.Where(w => w.VolumeId == id).ToArray() : Array.Empty<Wrap>();
            if (header.ServerPasswordWrapAuthority is null)
            {
                if (hasStableId && markers.ContainsKey(id) || rows.Length != 0
                    || authority.Markers.Any(m => m.Name == header.Name && m.State != ServerVolumePasswordWrapImportMarker.Retired)
                    || !header.UserKeys.TryGetValue(header.OwnerUser, out var ownerWrap)
                    || ownerWrap.WrapType != "password")
                    throw new InvalidDataException("Legacy and canonical authority are mixed for one volume.");
                foreach (var (username, wrap) in header.UserKeys)
                {
                    if (wrap.WrapType == "ecdh") continue;
                    if (!names.ContainsKey(username) || wrap.WrapType != "password")
                        throw new InvalidDataException("A legacy password wrap has no exact account.");
                    byte[] encoded = JsonSerializer.SerializeToUtf8Bytes(wrap);
                    try { _ = ServerVolumePasswordWrapPreparation.ReadCurrent(encoded, username); }
                    finally { CryptographicOperations.ZeroMemory(encoded); }
                }
            }
            else
            {
                if (!hasStableId || header.ServerPasswordWrapAuthority != VolumeHeader.CanonicalServerPasswordWraps
                    || !markers.TryGetValue(id, out var marker) || marker.State != ServerVolumePasswordWrapImportMarker.Active
                    || marker.Revision == Guid.Empty || marker.Name != header.Name || marker.OwnerId != owner.Id
                    || header.UserKeys.Any(p => p.Value.WrapType != "ecdh")
                    || !rows.Any(r => r.AccountId == owner.Id))
                    throw new InvalidDataException("Canonical header and DB lifecycle identity differ.");
                foreach (var row in rows)
                {
                    if (row.Version == Guid.Empty || !accounts.TryGetValue(row.AccountId, out var account)
                        || account.Name is null || header.UserKeys.ContainsKey(account.Name))
                        throw new InvalidDataException("The canonical membership has an invalid account.");
                    _ = ServerVolumePasswordWrapPreparation.ReadCurrent(row.Encoded, account.Name);
                }
            }
        }
        foreach (var marker in authority.Markers)
        {
            if (seen.Contains(marker.VolumeId)) continue;
            if (marker.State != ServerVolumePasswordWrapImportMarker.Retired || marker.Revision == Guid.Empty
                || string.IsNullOrWhiteSpace(marker.Name) || string.IsNullOrWhiteSpace(marker.OwnerId)
                || authority.Wraps.Any(row => row.VolumeId == marker.VolumeId))
                throw new InvalidDataException("An incomplete or orphan canonical lifecycle is not a verified ready pair.");
        }
        if (authority.Wraps.Any(row => !seen.Contains(row.VolumeId)))
            throw new InvalidDataException("An orphan password wrap is not a verified ready pair.");
    }

    private static bool DistinctDatabase(AppDbContext a, AppDbContext b)
    {
        if (ReferenceEquals(a, b) || a.Database.ProviderName != b.Database.ProviderName
            || a.Database.CurrentTransaction is not null || b.Database.CurrentTransaction is not null
            || a.ChangeTracker.HasChanges() || b.ChangeTracker.HasChanges()
            || System.Transactions.Transaction.Current is not null) return false;
        var x = a.Database.GetDbConnection();
        var y = b.Database.GetDbConnection();
        if (ReferenceEquals(x, y)) return false;
        if (a.Database.IsSqlite())
        {
            string? xPath = SqliteFilePath(x.DataSource), yPath = SqliteFilePath(y.DataSource);
            if (xPath is null || yPath is null || !File.Exists(xPath) || !File.Exists(yPath)
                || new FileInfo(xPath).LinkTarget is not null || new FileInfo(yPath).LinkTarget is not null)
                return false;
            return !string.Equals(Path.GetFullPath(xPath), Path.GetFullPath(yPath),
                OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);
        }
        return a.Database.ProviderName == "Npgsql.EntityFrameworkCore.PostgreSQL"
            && !string.IsNullOrWhiteSpace(x.Database) && !string.IsNullOrWhiteSpace(y.Database)
            && !string.Equals(x.Database, y.Database, StringComparison.Ordinal);
    }

    private static string? SqliteFilePath(string value)
    {
        if (Path.IsPathFullyQualified(value)) return value;
        // The offline operator constructs only this immutable file URI from
        // an absolute verified path. Do not accept arbitrary query modes.
        return Uri.TryCreate(value, UriKind.Absolute, out var uri) && uri.IsFile
            && uri.Query == "?immutable=1" && string.IsNullOrEmpty(uri.Fragment)
            && Path.IsPathFullyQualified(uri.LocalPath) ? uri.LocalPath : null;
    }

    private sealed class BoundedHeaderStream : MemoryStream
    {
        private void Check(int count)
        {
            if (count < 0 || Position > MaxHeaderBytes - count)
                throw new InvalidDataException("The volume header exceeds the bounded verifier.");
        }
        public override void Write(byte[] buffer, int offset, int count) { Check(count); base.Write(buffer, offset, count); }
        public override void Write(ReadOnlySpan<byte> buffer) { Check(buffer.Length); base.Write(buffer); }
        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken ct)
        { Check(count); return base.WriteAsync(buffer, offset, count, ct); }
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default)
        { Check(buffer.Length); return base.WriteAsync(buffer, ct); }
    }

    private sealed class HashingSink(long limit) : Stream
    {
        private readonly IncrementalHash _hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        private long _length;
        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => _length;
        public override long Position { get => _length; set => throw new NotSupportedException(); }
        public byte[] Finish() => _hash.GetHashAndReset();
        public override void Write(ReadOnlySpan<byte> buffer)
        {
            if (buffer.Length > limit - _length) throw new InvalidDataException("The verified object byte budget is exhausted.");
            _hash.AppendData(buffer);
            _length += buffer.Length;
        }
        public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));
        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken ct)
        { ct.ThrowIfCancellationRequested(); Write(buffer, offset, count); return Task.CompletedTask; }
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default)
        { ct.ThrowIfCancellationRequested(); Write(buffer.Span); return ValueTask.CompletedTask; }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        protected override void Dispose(bool disposing)
        { if (disposing) _hash.Dispose(); base.Dispose(disposing); }
    }
}
