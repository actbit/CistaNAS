using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Hosting;

namespace CistaNAS.Web.Services.V8;

/// <summary>Ordinary startup for an existing, independently pinned and closed
/// standard local V8 deployment. No special HTTPS listener or private profile,
/// no migration or automatic recovery. Unbound legacy deployments are unchanged.
/// The ordinary host retains its original separate legacy provider and routes.
/// Signed new volumes require a previously independently pinned owner and
/// sufficient explicit stopped-backup verification headroom.</summary>
internal sealed class V8StandardLocalServing(V8StandardLocalStorageLayout layout, LocalStorageProvider legacy,
    LocalStorageProvider objects, V8StandardLocalEmptyLifecycle.Claim claim, V8StandardLocalOwnerPin[] pins,
    string backupRoot, V8PairVerificationBudget budget, string[] allowedHosts,
    IReadOnlyList<V8QuiescedLocalPair.VolumeCut> priorCuts, int maximumVolumes)
{
    internal const string OwnerMode = "verified-normal-writer-mixed-standard-existing-vault-control-v1";
    internal const string SignedCreationMode = "verified-normal-writer-mixed-standard-signed-volume-vault-control-v1";
    internal bool DynamicSignedVolumeCreation => maximumVolumes > priorCuts.Count;
    internal string OwnerModeForAccount(string ownerId) => !DynamicSignedVolumeCreation || FindPinnedOwner(ownerId) is null
        ? OwnerMode : SignedCreationMode;
    internal Task<V8BootstrapResult> CreateSignedVolumeAsync(V8VolumeBootstrap bootstrap, string ownerId, Guid volumeId,
        V8SignedOwnerVolumeBootstrap? request, CancellationToken ct)
    {
        var pin = FindPinnedOwner(ownerId);
        if (pin is null || !DynamicSignedVolumeCreation) return Task.FromResult(V8BootstrapResult.Invalid);
        return bootstrap.CreateSignedUnderStandardLocalActiveClaimAsync(
            new(claim, layout, legacy, objects, priorCuts, maximumVolumes), ownerId, volumeId, pin, request, ct);
    }
    internal V8SlotSignerPin? FindPinnedOwner(string ownerId)
    {
        var matches = pins.Where(p => p.OwnerId == ownerId).Select(p => p.OwnerFingerprint).Distinct(StringComparer.Ordinal).ToArray();
        return matches.Length == 1 ? new(ownerId, matches[0]) : null;
    }
    internal string DatabasePath => layout.DatabasePath;
    internal bool HostAllowed(string host) => allowedHosts.Contains(host, StringComparer.OrdinalIgnoreCase);
    internal Guid DeploymentId => claim.Active.DeploymentId;
    internal LocalStorageProvider Legacy => legacy;
    internal LocalStorageProvider Storage => objects;
    internal V8SequentialWriterDrain Drain => claim.Drain;
    internal V8NormalWriterAdmissionLimits AdmissionLimits => V8NormalWriterAdmissionLimits.Default;
    internal V8StandardLocalEmptyLifecycle.Claim Claim => claim;
    internal AppDbContext Open() => V8LocalWriterAdmission.OpenDatabase(layout.DatabasePath, readOnly: false);

    internal static async Task<V8StandardLocalServing?> TryPrepareBoundAsync(IConfiguration configuration, CistaNasOptions options,
        CancellationToken ct = default)
    {
        var mode = options.V8.StandardLocal;
        bool resumeUpgrade=mode.SlotHistoryUpgradeResumeIntent is not null;
        if (resumeUpgrade && (!mode.SlotHistoryUpgradeConfirmStopped || string.IsNullOrWhiteSpace(mode.SlotHistoryUpgradeRetainedPair) || !Path.IsPathFullyQualified(mode.SlotHistoryUpgradeResumeIntent!)))
            throw new InvalidDataException("Explicit stopped upgrade recovery requires the exact intent and independent retained pair.");
        if (!options.Database.Provider.Equals("sqlite", StringComparison.OrdinalIgnoreCase)
            || !options.Storage.Provider.Equals("local", StringComparison.OrdinalIgnoreCase))
        {
            if (mode.VolumePins.Count != 0 || resumeUpgrade) throw new InvalidDataException("Standard local V8 pins require SQLite/local storage.");
            return null;
        }
        // Never create or migrate merely by probing ordinary startup.
        string legacyPath = Path.TrimEndingDirectorySeparator(Path.GetFullPath(options.DataRoot));
        string? parent = Path.GetDirectoryName(legacyPath);
        if (parent is null)
        {
            if (mode.VolumePins.Count != 0) throw new InvalidDataException("A distinct named standard local data root is required.");
            return null;
        }
        string v8Path = Path.Combine(parent, Path.GetFileName(legacyPath) + ".v8");
        string oldMarker = Path.Combine(legacyPath, V8WriterStorageAdmission.Key);
        string newMarker = Path.Combine(v8Path, V8WriterStorageAdmission.Key);
        // A missing half of a claimed pair is a refusal, not legacy fallback.
        bool setupIntent = V8StandardLocalSetupIntent.Exists(legacyPath);
        if (mode.VolumePins.Count == 0 && !setupIntent && !File.Exists(oldMarker) && !File.Exists(newMarker) && !resumeUpgrade) return null;
        if (options.V8.NormalReadServing.Enabled || options.V8.NormalLocalWriteServing.Enabled || options.V8.NormalHttpsWriteServing.Enabled
            || options.V8.NormalPostgreSqlWriteServing.Enabled || options.V8.FirstOwnerCommissionServing.Enabled
            || options.V8.EnrollmentEnabled || options.V8.ReceiverSlotManagementEnabled || options.V8.PasswordVaultEnabled
            || options.Backup.Enabled || options.Database.CanonicalServerPasswordWrapsEnabled || options.Database.E2eeAuthoritativeVolumes.Count != 0
            || configuration.GetSection("PrivateV8OwnerPair").Exists() || configuration[ServerVolumeCanonicalOperatorCommand.CommandKey] is not null
            || configuration.AsEnumerable().Any(x => x.Key.StartsWith("e2ee-catalog-", StringComparison.OrdinalIgnoreCase) && x.Value is not null)
            || configuration.GetValue<bool>("v7-restore-keys") || options.Network.SchemeMode != "https-redirect" || options.TrustedProxies.Count != 0
            || System.Text.Encoding.UTF8.GetByteCount(options.Jwt.SigningKey ?? "") < 32)
            throw new InvalidDataException("Ordinary standard local V8 requires direct HTTPS, a current bound SQLite/local pair and no incompatible maintenance or backup profile.");
        var hosts = (configuration["AllowedHosts"] ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (hosts.Length is < 1 or > 16 || hosts.Any(h => Uri.CheckHostName(h) == UriHostNameType.Unknown))
            throw new InvalidDataException("An ordinary non-wildcard HTTPS host allowlist is required.");
        if (mode.VolumePins.Count is < 1 or > V8QuiescedLocalPair.MaxPairedVolumes
            || mode.VolumePins.Any(p => p.VolumeId == Guid.Empty || !V8ContactIdentity.IsUserId(p.OwnerId)
                || p.OwnerFingerprint is not { Length: 64 } || !p.OwnerFingerprint.All(Uri.IsHexDigit))
            || mode.VolumePins.Select(p => p.VolumeId).Distinct().Count() != mode.VolumePins.Count)
            throw new InvalidDataException("The complete independent standard local owner pin set is required.");
        var pins = mode.VolumePins.Select(p => new V8StandardLocalOwnerPin { VolumeId = p.VolumeId,
            OwnerId = p.OwnerId, OwnerFingerprint = p.OwnerFingerprint.ToUpperInvariant() }).ToArray();
        var layout = V8StandardLocalStorageLayout.Resolve(options);
        if (setupIntent) V8StandardLocalSetupIntent.RequireExact(layout);
        V8NormalReadAdmission.RequireDirectory(layout.LegacyRoot);
        V8NormalReadAdmission.RequireDirectory(layout.V8Root);
        V8NormalReadAdmission.RejectLink(layout.DatabasePath);
        if (!File.Exists(layout.DatabasePath)) throw new InvalidDataException("The bound SQLite database is missing.");
        foreach (string root in new[] { layout.LegacyRoot, layout.V8Root, Path.GetDirectoryName(layout.DatabasePath)! }.Distinct())
        {
            V8LocalWriterAdmission.RefuseWriterRootMarker(root);
            foreach (string name in new[] { V8NormalReadAdmission.Marker, V8QuiescedLocalPair.DedicatedWorkMarker })
            {
                string marker = Path.Combine(root, name);
                V8NormalReadAdmission.RejectLink(marker);
                if (File.Exists(marker)) throw new InvalidDataException("Conflicting prepared V8 role.");
            }
        }
        var legacy = new LocalStorageProvider(layout.LegacyRoot, true);
        var storage = new LocalStorageProvider(layout.V8Root, true);
        byte[]? old = await V8WriterStorageAdmission.ReadAsync(legacy, ct);
        byte[]? current = await V8WriterStorageAdmission.ReadAsync(storage, ct);
        if (old is null || current is null || !resumeUpgrade && !old.AsSpan().SequenceEqual(current))
            throw new InvalidDataException("Both standard local markers must first match.");
        await using var db = V8LocalWriterAdmission.OpenDatabase(layout.DatabasePath, readOnly: true);
        if (!resumeUpgrade && await V8StandardLocalBindingGate.InspectAsync(layout, legacy, storage, db, ct)
            != V8StandardLocalBindingGate.Observation.ClosedRequiresCutVerification)
            throw new InvalidDataException("Ordinary startup requires an existing, closed, standard V8 binding.");
        var prior = await V8StandardLocalEmptyLifecycle.Rows(db).SingleAsync(ct);
        if (options.V8.DeploymentId != Guid.Empty && options.V8.DeploymentId != prior.DeploymentId)
            throw new InvalidDataException("Configured V8 deployment ID differs from the standard binding.");
        if (!await db.Users.AnyAsync(ct)) throw new InvalidDataException("The existing account database is missing.");
        string backup = Path.GetFullPath(mode.BackupRoot ?? Path.Combine(parent, Path.GetFileName(legacyPath) + ".v8-pairs"));
        if (mode.BackupRoot is not null && !Path.IsPathFullyQualified(mode.BackupRoot))
            throw new InvalidDataException("Use an absolute independent standard V8 backup root.");
        if (new[] { layout.LegacyRoot, layout.V8Root, layout.DatabasePath }.Any(x =>
            V8NormalReadAdmission.Within(x, backup) || V8NormalReadAdmission.Within(backup, x)))
            throw new InvalidDataException("Standard V8 backup root overlaps live data.");
        V8NormalReadAdmission.RequireDirectory(Path.GetDirectoryName(backup)!);
        V8NormalReadAdmission.RejectLink(backup);
        if (File.Exists(backup)) throw new InvalidDataException("The backup root is not a directory.");
        // Until the initial inline predecessor has a self-contained retained
        // proof, do not advertise a normal writer that could commit an
        // overwrite which cannot subsequently produce a restorable cut.
        var descriptors = await db.Set<V8FileDescriptorRecord>().AsNoTracking()
            .Select(r => new { r.ObjectManifest }).Take(V8PairedSnapshotVerifier.MaxFiles * V8QuiescedLocalPair.MaxPairedVolumes + 1).ToArrayAsync(ct);
        if (descriptors.Length > V8PairedSnapshotVerifier.MaxFiles * V8QuiescedLocalPair.MaxPairedVolumes
            || descriptors.Any(r => !V8SequentialMarker.IsNamedInitial(r.ObjectManifest)
                && !V8SequentialMarker.IsNamedContinuation(r.ObjectManifest)
                && !V8DeltaMarker.HasRetainedInitial(r.ObjectManifest)))
            throw new InvalidDataException("Ordinary standard writing requires the retained streamed-initial history format; use the existing verified recovery path for inline predecessors.");
        var cuts = await ReadCutsAsync(db, prior.DeploymentId, pins, ct);
        // The normal default admission geometry is larger than the historical
        // standalone 64 MiB verifier ceiling. Keep an ordinary backup budget
        // that can verify a prior fully retained V8 cut plus another full
        // admitted ceiling, with the historical default as extra legacy room.
        // This is a verification ceiling, not preallocated storage, a RAM
        // admission, permission to delete, or a bound on later legacy writes.
        long perVolumeHeadroom = V8NormalWriterAdmissionLimits.Default.RequiredFutureCiphertextHeadroom(1);
        long requiredHeadroom = V8NormalWriterAdmissionLimits.Default.RequiredFutureCiphertextHeadroom(cuts.Length);
        long defaultBudget = checked(V8PairVerificationBudget.Default.MaxCiphertextBytes + 2L * requiredHeadroom);
        var budget = new V8PairVerificationBudget(mode.VerificationMaxCiphertextBytes ?? defaultBudget,
            TimeSpan.FromSeconds(mode.VerificationTimeoutSeconds));
        // A previously active or only partially closed binding cannot reach
        // this transition; the CAS below is exclusive, not a TTL/recovery.
        // The standard closed state is written only after the previous
        // supported host drained all request/background writers; active or
        // ambiguous claims never establish this condition.
        await using var writerDb = V8LocalWriterAdmission.OpenDatabase(layout.DatabasePath, readOnly: false);
        // Existing StandardLocal claims bind the full old physical schema. An
        // explicitly confirmed stopped one-version migration may advance the
        // closed cut only after a separate, independently verified preview.
        bool upgradeRequested = mode.SlotHistoryUpgradeRetainedPair is not null || mode.SlotHistoryUpgradeConfirmStopped || resumeUpgrade;
        if (upgradeRequested)
        {
            if (setupIntent || !mode.SlotHistoryUpgradeConfirmStopped
                || string.IsNullOrWhiteSpace(mode.SlotHistoryUpgradeRetainedPair))
                throw new InvalidDataException("A stopped standard slot-history upgrade requires an explicit independent retained pair.");
            if (resumeUpgrade || (await writerDb.Database.GetPendingMigrationsAsync(ct)).Any())
            {
                await V8StandardLocalVerifiedLifecycle.UpgradeSlotHistoryClosedAsync(layout, legacy, storage, writerDb,
                    cuts, mode.SlotHistoryUpgradeRetainedPair, backup, true, budget, ct, mode.SlotHistoryUpgradeResumeIntent);
                Console.WriteLine("V8_STANDARD_SLOT_HISTORY_SCHEMA_UPGRADE_VERIFIED_CLOSED");
            }
        }
        long verifiedBytes = 0;
        var claim = await V8StandardLocalVerifiedLifecycle.AcquireClosedAsync(layout, legacy, storage, writerDb,
            cuts, allPreviousWritersStopped: true, budget, ct, observeVerifiedBytes: bytes =>
            {
                verifiedBytes = bytes;
                // This callback follows exact stopped-cut verification and
                // precedes the active claim transaction/CAS and marker writes.
                // Refuse the writer before listening or accepting any save if
                // its bounded V8 admission could exceed the verification cut.
                if (budget.MaxCiphertextBytes - verifiedBytes < requiredHeadroom)
                    throw new InvalidDataException("Standard local V8 backup verification budget cannot cover the verified starting cut and retained writer admission ceilings; ordinary startup was not activated.");
            });
        // Additional authorities must also fit the explicit independently
        // trusted verification headroom; the default does not create new
        // authority pins. Closure still verifies the actual mixed cut.
        int maximumVolumes = mode.VerificationMaxCiphertextBytes is null ? cuts.Length :
            Math.Max(cuts.Length, (int)Math.Min(V8QuiescedLocalPair.MaxPairedVolumes,
                Math.Max(0, budget.MaxCiphertextBytes - verifiedBytes) / perVolumeHeadroom));
        return new(layout, legacy, storage, claim, pins, backup, budget, hosts, cuts, maximumVolumes);
    }

    private static Task<V8QuiescedLocalPair.VolumeCut[]> ReadCutsAsync(AppDbContext db, Guid deployment,
        V8StandardLocalOwnerPin[] pins, CancellationToken ct)
        => V8StandardLocalVerifiedLifecycle.ReadPinnedCutsAsync(db, deployment, pins.Select(p =>
            new V8QuiescedLocalPair.VolumeCut(new(deployment, p.VolumeId, 1, 0), new(p.OwnerId, p.OwnerFingerprint))).ToArray(), ct);

    internal async Task StopAfterHostAsync(WebApplication app, CancellationToken ct)
    {
        await Drain.StopAndDrainAsync(ct);
        foreach (var background in app.Services.GetServices<IHostedService>().OfType<BackgroundService>())
        {
            if (background.ExecuteTask is not { } task) continue;
            if (!task.IsCompleted)
            {
                try { await task.WaitAsync(ct); }
                catch (OperationCanceledException) when (task.IsCanceled && !ct.IsCancellationRequested) { }
            }
            if (!task.IsCompleted || task.IsFaulted) throw new InvalidOperationException("A legacy hosted writer has not stopped cleanly.");
        }
        await app.Services.GetRequiredService<VolumeService>().DisposeAsync().AsTask().WaitAsync(ct);
        V8NormalReadAdmission.RejectLink(backupRoot);
        Directory.CreateDirectory(backupRoot);
        V8NormalReadAdmission.RequireDirectory(backupRoot);
        await using var db = Open();
        var cuts = await V8StandardLocalVerifiedLifecycle.ReadPinnedCutsAsync(db, DeploymentId, priorCuts, ct);
        await V8StandardLocalVerifiedLifecycle.CloseAsync(claim, layout, legacy, objects, db, cuts,
            Path.Combine(backupRoot, "pair-" + Guid.NewGuid().ToString("N")), budget, ct, priorBoundCuts: priorCuts);
    }
}
