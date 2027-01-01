using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Http.Json;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using CistaNAS.Shared.Crypto;
using CistaNAS.Client.Api;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Configuration;
using Xunit;

namespace CistaNAS.StorageTests;

public sealed class V8StandardLocalOrdinaryProgramFactAttribute : FactAttribute
{
    public V8StandardLocalOrdinaryProgramFactAttribute()
    {
        if ((!OperatingSystem.IsLinux() && !OperatingSystem.IsWindows()) || string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("CISTANAS_QA_V8_PAIR_PROGRAM_DLL")))
            Skip = "Requires the real Program executable and isolated Linux or Windows graceful stop fixture.";
    }
}

public sealed class V8StandardLocalOrdinaryProgramTests
{
    [V8StandardLocalOrdinaryProgramFact]
    public Task OrdinaryProgramReopensSignedVolumeAndWritesThreeGenerationsWithIndependentBackups()
        => VerifyAsync(namespaceMutations: false);

    [V8StandardLocalOrdinaryProgramFact]
    public Task OrdinaryProgramMovesRenamesAndRemovesWithIndependentRetainedBackups()
        => VerifyAsync(namespaceMutations: true);

    [V8StandardLocalOrdinaryProgramFact]
    public Task FreshProgramSetupThroughHttpsThenOrdinaryWritesThreeGenerations()
        => VerifyAsync(namespaceMutations: false, actualFirstSetup: true);

    [V8StandardLocalOrdinaryProgramFact]
    public Task FreshProgramSetupThenCreatesSecondSignedVolumeDuringV7GroupWrites()
        => VerifyAsync(namespaceMutations: false, createSecondVolume: true, v7Group: true, actualFirstSetup: true);

    [V8StandardLocalOrdinaryProgramFact]
    public Task OrdinaryProgramCreatesSecondPinnedOwnerSignedV8VolumeWithIndependentBackups()
        => VerifyAsync(namespaceMutations: false, createSecondVolume: true);

    [V8StandardLocalOrdinaryProgramFact]
    public Task OrdinaryProgramPreservesV7GroupWritesDuringV8WritesAndIndependentRestarts()
        => VerifyAsync(namespaceMutations: false, v7Group: true);

    [V8StandardLocalOrdinaryProgramFact]
    public Task OrdinaryProgramCreatesSignedSecondVolumeDuringV7GroupWrites()
        => VerifyAsync(namespaceMutations: false, createSecondVolume: true, v7Group: true);

    [V8StandardLocalOrdinaryProgramFact]
    public Task OrdinaryProgramConcurrentSignedVolumeCreationAdmitsOnlyOneRemainingSlot()
        => VerifyAsync(namespaceMutations: false, createSecondVolume: true, raceCreation: true);

    [V8StandardLocalOrdinaryProgramFact]
    public Task InterruptedMixedBackupDoesNotPublishIncompletePairOrDamagePriorGeneration()
        => VerifyAsync(namespaceMutations: false, interruptMixedBackup: true);

    [V8StandardLocalOrdinaryProgramFact]
    public Task NewMixedBackupDestinationFailureKeepsPriorPairAndNoIncompleteFinal()
        => VerifyAsync(namespaceMutations: false, interruptMixedBackup: true, failLegacyDestination: true);

    [V8StandardLocalOrdinaryProgramFact]
    public Task RepeatingDedicatedRestoreCannotOverwriteOrDuplicateConfirmedFile()
        => VerifyAsync(namespaceMutations: false, doubleRestore: true);

    [V8StandardLocalOrdinaryProgramFact]
    public Task ExplicitLowBackupBudgetRefusesBeforeActiveClaimThenAdequateBudgetWritesAndRestores()
        => VerifyAsync(namespaceMutations: false, lowBudgetGuard: true);

    [V8StandardLocalOrdinaryProgramFact]
    public Task OrdinaryMixedAccountRotationPreservesV7V8AndRevokesOldSession()
        => VerifyAsync(namespaceMutations: false, v7Group: true, accountRotation: true);

    [V8StandardLocalOrdinaryProgramFact]
    public Task OrdinaryMixedLegacyWrapBlocksAccountRotationWithoutDataLoss()
        => VerifyAsync(namespaceMutations: false, v7Group: true, accountRotation: true, blockedRotation: true);

    [V8StandardLocalOrdinaryProgramFact]
    public Task OrdinaryMixedLogAuditKeepsSyntheticSecretsOutOfRealFailuresAndWriteLogs()
        => VerifyAsync(namespaceMutations: false, v7Group: true, logAudit: true);

    [V8StandardLocalOrdinaryProgramFact]
    public Task OrdinaryMixedV8StoreUnavailableDuringFinalDoesNotWriteLegacyAndCanRetryExactFinal()
        => VerifyAsync(namespaceMutations: false, v7Group: true, v8StoreOutage: true);

    private sealed class OutageFinalObserver(HttpMessageHandler inner,
        Func<Func<Task<HttpResponseMessage>>,CancellationToken,Task<HttpResponseMessage>> fault) : DelegatingHandler(inner)
    {
        internal int Stages,Finals; internal string? FinalSha;
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken ct)
        {
            Assert.True(request.RequestUri is {IsLoopback:true,Scheme:"https"});
            if (request.Method==HttpMethod.Post && request.RequestUri!.AbsolutePath.Contains("/stage/",StringComparison.Ordinal)) Stages++;
            if(request.Method==HttpMethod.Post && request.RequestUri!.AbsolutePath.EndsWith("/final-compact",StringComparison.Ordinal))
            {
                string digest=Convert.ToHexString(SHA256.HashData(await request.Content!.ReadAsByteArrayAsync(ct)));
                FinalSha ??= digest;Assert.Equal(FinalSha,digest);
                if(++Finals==1)return await fault(()=>base.SendAsync(request,ct),ct);
            }
            return await base.SendAsync(request,ct);
        }
    }

    [V8StandardLocalOrdinaryProgramFact]
    public Task OrdinarySecondStartupDuringStagedWriteRefusesWithoutPublishingBackup()
        => VerifyAsync(namespaceMutations: false, activeBackupGuard: true);

    [V8StandardLocalOrdinaryProgramFact]
    public Task OrdinaryMixedMissingReferencedLegacyObjectMustRefuseClosedBackup()
        => VerifyAsync(namespaceMutations: false, v7Group: true, legacyMissingChunk: true);

    [V8StandardLocalOrdinaryProgramFact]
    public Task OrdinaryMixedShortReferencedLegacyObjectMustRefuseClosedBackup()
        => VerifyAsync(namespaceMutations:false,v7Group:true,legacyMissingChunk:true,legacyCorruption:"short");

    [V8StandardLocalOrdinaryProgramFact]
    public Task OrdinaryMixedAlteredReferencedLegacyObjectMustRefuseClosedBackup()
        => VerifyAsync(namespaceMutations:false,v7Group:true,legacyMissingChunk:true,legacyCorruption:"sha");

    [V8StandardLocalOrdinaryProgramFact]
    public Task OrdinaryMixedMissingLegacyCatalogMustRefuseClosedBackup()
        => VerifyAsync(namespaceMutations:false,v7Group:true,legacyMissingChunk:true,legacyCorruption:"catalog");

    [V8StandardLocalOrdinaryProgramFact]
    public Task OrdinaryStandardRecipientControlSurvivesIndependentBackupsAndRestarts()
        => VerifyAsync(namespaceMutations: false, v7Group: true, recipientControl: true);

    [V8StandardLocalOrdinaryProgramFact]
    public Task OrdinaryReceiverSlotEditPreservesActiveGrantAcrossIndependentBackupsAndRestarts()
        => VerifyAsync(namespaceMutations: false, v7Group: true, recipientControl: true, slotEdit: true);

    [V8StandardLocalOrdinaryProgramFact]
    public Task OrdinaryHistoricalPolicyCannotAttachAnotherOwnedVolumeEvenWithSpareSlotCapacity()
        => VerifyAsync(namespaceMutations: false, createSecondVolume: true, v7Group: true, recipientControl: true, slotEdit: true);

    [V8StandardLocalOrdinaryProgramFact]
    public Task OrdinaryStandardVaultRequiresConsentAcrossIndependentBackupsAndRestarts()
        => VerifyAsync(namespaceMutations: false, v7Group: true, recipientControl: true, vaultControl: true);

    [V8StandardLocalAndroidSlotEditFact]
    public Task OrdinaryUnusedReceiverSlotEditThroughActualAndroidAndIndependentBackups()
        => VerifyAsync(namespaceMutations:false,v7Group:true,recipientControl:true,slotEdit:true,androidSlotEdit:true);

    private static async Task VerifyAsync(bool namespaceMutations, bool createSecondVolume = false, bool v7Group = false,
        bool raceCreation = false, bool actualFirstSetup = false, bool interruptMixedBackup = false,
        bool failLegacyDestination = false, bool doubleRestore = false, bool lowBudgetGuard = false, bool accountRotation = false, bool blockedRotation = false, bool logAudit = false, bool v8StoreOutage = false, bool legacyMissingChunk = false, string legacyCorruption = "missing", bool activeBackupGuard = false, bool recipientControl = false, bool vaultControl = false, bool slotEdit = false,bool androidSlotEdit=false)
    {
        string program = Environment.GetEnvironmentVariable("CISTANAS_QA_V8_PAIR_PROGRAM_DLL")!;
        Assert.True(Path.IsPathFullyQualified(program) && File.Exists(program));
        var root = Directory.CreateTempSubdirectory("qa-v8-ordinary-standard-host-");
        var options = new CistaNasOptions { DataRoot = Path.Combine(root.FullName, "legacy") };
        var layout = V8StandardLocalStorageLayout.Resolve(options);
        string backups = Path.Combine(root.FullName, "standard-pairs");
        const string interruptionObject = "qa-interruption-fixture.bin";
        const long interruptionBytes = 48L * 1024 * 1024;
        string interruptionPath = Path.Combine(layout.LegacyRoot, interruptionObject);
        string? interruptionSha = null;
        const string loginName = "qa-standard-program-owner", loginPassword = "synthetic-normal-login9!", name = "standard.bin";
        const string changedLoginPassword = "synthetic-rotated-login9!";
        const string plaintextMarker = "QA_PLAINTEXT_SENTINEL_20261231_CISTANAS_8";
        const string wrongLoginMarker = "QA_WRONG_LOGIN_SENTINEL_20261231!";
        string owner = loginName;
        const string legacyName = "standard-legacy", legacyPassword = "synthetic-legacy-unlock9!";
        byte[] phrase = "synthetic standard program communication"u8.ToArray();
        byte[] password = "synthetic standard program volume key"u8.ToArray();
        byte[]? group = null;
        byte[] oldLegacy = [2, 5, 4, 1, 7];
        Guid volume = Guid.NewGuid(), secondVolume = Guid.NewGuid();
        byte[] secondPassword = "synthetic second V8 volume password"u8.ToArray();
        byte[] secondOracle = Enumerable.Range(0, 1048589).Select(i => (byte)(i * 29 + 11)).ToArray();
        const string secondName = "new-signed-volume.bin", otherOwner = "qa-unpinned-standard-account",
            otherLogin = "synthetic-other-login9!";
        V8PinnedReadScope? secondFile = null;
        byte[] recipientPhrase = "synthetic standard recipient communication"u8.ToArray();
        byte[] slotSecret = "synthetic standard recipient separate slot"u8.ToArray();
        V8IdentityEnrollment? recipientEnrollment = null;
        Guid recipientSlot = Guid.Empty;
        byte[]? androidPolicySha=null, androidKeySha=null, androidSignatureSha=null;
        byte[]? androidActivePolicySha=null, androidActiveKeySha=null, androidActiveSignatureSha=null;
        byte[]? exactHistoricalDelivery = null;
        byte[] vaultPhrase = "synthetic standard separate vault passphrase"u8.ToArray();
        byte[]? vaultEnvelopeSha = null;

        const string v7GroupName = "qa-standard-v7-group", v7Volume = "group__" + v7GroupName,
            v7Password = "synthetic-v7-volume-password", v7Name = "retained-v7.bin";
        byte[] v7Master = v7Group ? E2eeCrypto.GenerateMasterKey() : [];
        byte[] v7Oracle = v7Group ? Enumerable.Range(0, 1048576 + 37).Select(i => (byte)(i * 13 + 11)).ToArray() : [];
        string? v7FileId = null;
        using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(8));
        var ct = deadline.Token;
        try
        {

            using var rsa = RSA.Create(2048);
            var request = new CertificateRequest("CN=127.0.0.1", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            var san = new SubjectAlternativeNameBuilder(); san.AddIpAddress(IPAddress.Loopback); request.CertificateExtensions.Add(san.Build());
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.1") }, true));
            using var tls = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
            string certPath = Path.Combine(root.FullName, "fixture.pfx"), certPassword = Guid.NewGuid().ToString("N");
            File.WriteAllBytes(certPath, tls.Export(X509ContentType.Pfx, certPassword));
            byte[] expectedCertHash = SHA256.HashData(tls.RawData);
            HttpClientHandler Trust() => new()
            {
                AllowAutoRedirect = false,
                // Exact fixture-generated certificate only, never a blanket TLS bypass.
                ServerCertificateCustomValidationCallback = (_, presented, _, errors) => presented is not null
                    && (errors & SslPolicyErrors.RemoteCertificateNameMismatch) == 0
                    && CryptographicOperations.FixedTimeEquals(SHA256.HashData(presented.RawData), expectedCertHash),
            };

            Guid deployment;
            V8IdentityEnrollment enrollment;
            V8SlotSignerPin pin;
            if (actualFirstSetup)
            {
                (deployment, owner, enrollment, pin, group) = await SetupByHttpsAsync(program, layout, backups,
                    loginName, loginPassword, volume, phrase, password, certPath, certPassword, Trust, ct, scopedBrowserPrimitives: createSecondVolume);
            }
            else
            {
                var legacy = new LocalStorageProvider(layout.LegacyRoot, true);
                var objects = new LocalStorageProvider(layout.V8Root, true);
                Directory.CreateDirectory(backups);
                await using var db = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>()
                .UseSqlite($"Data Source={layout.DatabasePath};Pooling=False", b => b.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite")).Options);
                await db.Database.MigrateAsync(ct);
                var claim = await V8StandardLocalEmptyLifecycle.CreateFreshAsync(layout, legacy, objects, db, true, ct);
                deployment = claim.Active.DeploymentId;
                var account = new ApplicationUser { Id = owner, UserName = owner, NormalizedUserName = owner.ToUpperInvariant(),
                    SecurityStamp = Guid.NewGuid().ToString("N") };
                account.PasswordHash = new Argon2PasswordHasher(Options.Create(options)).HashPassword(account, loginPassword);
                db.Users.Add(account);
                if (createSecondVolume || recipientControl)
                {
                    var other = new ApplicationUser { Id = otherOwner, UserName = otherOwner,
                        NormalizedUserName = otherOwner.ToUpperInvariant(), SecurityStamp = Guid.NewGuid().ToString("N") };
                    other.PasswordHash = new Argon2PasswordHasher(Options.Create(options)).HashPassword(other, otherLogin);
                    db.Users.Add(other);
                }
                await db.SaveChangesAsync(ct);
                enrollment = V8CommunicationIdentity.CreateEnrollment(phrase, V8CommunicationIdentity.CreateSalt(), 1, deployment, owner);
                pin = new(owner, enrollment.Card.Fingerprint);
                var scope = new V8OwnerBootstrapScope(deployment, volume, owner, 8, 1);
                using var material = V8OwnerPasswordBootstrap.Create(scope, password);
                group = material.GroupKey.Borrow().ToArray();
                var signed = V8CommunicationIdentity.SignOwnerVolumeCreation(phrase, enrollment.Salt, 1, scope, pin, material.PasswordWrap);
                var context = new V8StandardLocalEmptyLifecycle.FirstOwnerContext(claim, layout, legacy, objects);
                Assert.Equal(V8BootstrapResult.Created, await new V8VolumeBootstrap(db)
                    .CreateFirstSignedWithEnrollmentUnderStandardLocalClaimAsync(context, owner, volume, pin, enrollment, signed, ct));
                if (interruptMixedBackup)
                {
                    // A synthetic, separate stopped legacy object ensures a measurable
                    // independent-copy window. It is never a real user's file.
                    using (var large = new FileStream(interruptionPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                    {
                        large.SetLength(interruptionBytes); large.Flush(flushToDisk: true);
                    }
                    interruptionSha = FileSha(interruptionPath);
                }
                await V8StandardLocalVerifiedLifecycle.CloseAsync(claim, layout, legacy, objects, db,
                    [new(new(deployment, volume, 1, 0), pin)], Path.Combine(backups, "initial"),
                    V8PairVerificationBudget.Default, ct);
            }

            byte[] oracle = Enumerable.Range(0, 1048576 + 37).Select(i => (byte)(i * 19 + 7)).ToArray();
            if (logAudit) System.Text.Encoding.UTF8.GetBytes(plaintextMarker).CopyTo(oracle,123);
            V8PinnedReadScope? previous = null;
            long catalog = 0;
            string? retainedCiphertextSet = null;
            int retainedObjects = 0;
            for (int phase = 1; phase <= (namespaceMutations ? 5 : 3); phase++)
            {
                byte[]? priorOracle = v8StoreOutage && phase==2 ? oracle.ToArray() : null;
                if (phase is 2 or 3) oracle[^phase] ^= (byte)(0x20 + phase);
                var before = Directory.GetDirectories(backups).ToHashSet(StringComparer.Ordinal);
                bool interruptNow = interruptMixedBackup && phase == 2;
                bool missingNow=legacyMissingChunk && phase==2;
                string? removedLegacy=null, heldLegacy=null, removedSha=null, alteredSha=null;
                void RestoreLegacyFault()
                {
                    if(heldLegacy is null || !File.Exists(heldLegacy))return;
                    if(File.Exists(removedLegacy!))
                    {
                        if(alteredSha is null || FileSha(removedLegacy!)!=alteredSha)throw new IOException("Unexpected fixture object reappeared; do not overwrite it.");
                        File.Move(removedLegacy!,Path.Combine(root.FullName,"isolated-altered-v7-object-"+Guid.NewGuid().ToString("N")));
                    }
                    File.Move(heldLegacy,removedLegacy!);
                    Assert.Equal(removedSha,FileSha(removedLegacy!));
                }
                var priorBackupInventory = (interruptNow || missingNow) ? before.Order(StringComparer.Ordinal).ToDictionary(
                    path => path, PairInventory, StringComparer.Ordinal) : null;
                string? interruptedPath = null;
                bool exposedFinal = false;
                string? liveLogicalBefore = null;
                byte[]? claimBefore = null;
                var config = new ProcessStartInfo("dotnet") { UseShellExecute = false, RedirectStandardOutput = true,
                    RedirectStandardError = true, RedirectStandardInput = OperatingSystem.IsWindows(),
                    CreateNoWindow = OperatingSystem.IsWindows(), WorkingDirectory = Path.GetDirectoryName(program)! };
                // A test process must not inherit real server connection settings.
                foreach (string environmentKey in config.Environment.Keys.Where(candidate => candidate.StartsWith("CistaNas__", StringComparison.OrdinalIgnoreCase)
                    || candidate.StartsWith("ConnectionStrings__", StringComparison.OrdinalIgnoreCase)).ToArray())
                    config.Environment.Remove(environmentKey);
                // Windows needs an isolated graceful-stop signal: the test-only helper
                // observes the ordinary host lifetime and listens only on this child's
                // redirected stdin. No product endpoint, persistent setting or program
                // serving-profile override is introduced.
                if (OperatingSystem.IsWindows())
                    config.Environment["DOTNET_STARTUP_HOOKS"] = typeof(V8StandardLocalOrdinaryProgramTests).Assembly.Location;
                config.ArgumentList.Add(program);
                config.Environment["ASPNETCORE_ENVIRONMENT"] = "Production";
                config.Environment["DOTNET_ENVIRONMENT"] = "Production";
                config.Environment["ASPNETCORE_URLS"] = "https://127.0.0.1:0";
                config.Environment["AllowedHosts"] = "127.0.0.1";
                config.Environment["Kestrel__Certificates__Default__Path"] = certPath;
                config.Environment["Kestrel__Certificates__Default__Password"] = certPassword;
                config.Environment["CistaNas__Network__SchemeMode"] = "https-redirect";
                config.Environment["CistaNas__DataRoot"] = layout.LegacyRoot;
                config.Environment["CistaNas__Database__Provider"] = "sqlite";
                config.Environment["CistaNas__Database__ConnectionString"] = layout.DatabasePath;
                config.Environment["CistaNas__Storage__Provider"] = "local";
                config.Environment["CistaNas__Database__CanonicalServerPasswordWrapsEnabled"] = "false";
                config.Environment["CistaNas__Backup__Enabled"] = "false";
                // Keep the live legacy GC from creating an unrelated empty candidate ledger
                // while this isolated test compares the rejected second startup inventory.
                if (activeBackupGuard) config.Environment["CistaNas__Volume__ChunkGcEnabled"] = "false";
                config.Environment["CistaNas__Jwt__SigningKey"] = "synthetic-standard-program-jwt-fixture-over-32-bytes";
                if (logAudit && phase == 1) config.Environment["CistaNas__Auth__AuthRateLimitPerMinute"]="2";
                config.Environment["CistaNas__V8__StandardLocal__VolumePins__0__VolumeId"] = volume.ToString("D");
                config.Environment["CistaNas__V8__StandardLocal__VolumePins__0__OwnerId"] = owner;
                config.Environment["CistaNas__V8__StandardLocal__VolumePins__0__OwnerFingerprint"] = pin.Fingerprint;
                config.Environment["CistaNas__V8__StandardLocal__BackupRoot"] = backups;
                if (createSecondVolume)
                {
                    long perVolume = V8NormalWriterAdmissionLimits.Default.RequiredFutureCiphertextHeadroom(1);
                    config.Environment["CistaNas__V8__StandardLocal__VerificationMaxCiphertextBytes"] =
                        checked(2L * perVolume + Math.Min(perVolume / 4, 64L * 1024 * 1024)).ToString(System.Globalization.CultureInfo.InvariantCulture);
                }
                if (lowBudgetGuard)
                {
                    if (phase == 1)
                    {
                        var priorPairs = before.ToDictionary(path => path, PairInventory, StringComparer.Ordinal);
                        string logical = await V8LocalWriterAdmission.LogicalMixedRowsDigestForDatabaseAsync(layout.DatabasePath, ct);
                        byte[] binding;
                        await using (var closed = V8LocalWriterAdmission.OpenDatabase(layout.DatabasePath, readOnly: true))
                        {
                            var record = await closed.Set<V8LocalWriterAdmissionRecord>().AsNoTracking().SingleAsync(ct);
                            Assert.Null(record.WriterId);
                            binding = V8StandardLocalBindingGate.Encode(record);
                        }
                        config.Environment["CistaNas__V8__StandardLocal__VerificationMaxCiphertextBytes"] = "1048576";
                        var refusedLines = new ConcurrentQueue<string>();
                        var listened = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                        void RejectedOutput(string? line)
                        {
                            if (line is null) return;
                            refusedLines.Enqueue(line);
                            if (line.Contains("Now listening on: ", StringComparison.Ordinal)) listened.TrySetResult();
                        }
                        using (var refused = new Process { StartInfo = config, EnableRaisingEvents = true })
                        {
                            refused.OutputDataReceived += (_, e) => RejectedOutput(e.Data);
                            refused.ErrorDataReceived += (_, e) => RejectedOutput(e.Data);
                            Assert.True(refused.Start()); refused.BeginOutputReadLine(); refused.BeginErrorReadLine();
                            try
                            {
                                var exit = refused.WaitForExitAsync(ct);
                                var first = await Task.WhenAny(exit, listened.Task).WaitAsync(TimeSpan.FromSeconds(90), ct);
                                Assert.Same(exit, first);
                                await exit; refused.WaitForExit();
                                Assert.NotEqual(0, refused.ExitCode);
                                Assert.False(listened.Task.IsCompleted);
                                Assert.Contains(refusedLines, line => line.Contains("backup verification budget cannot cover the verified starting cut", StringComparison.Ordinal));
                            }
                            finally { if (!refused.HasExited) { refused.Kill(entireProcessTree: true); await refused.WaitForExitAsync(); } }
                        }
                        Assert.Equal(logical, await V8LocalWriterAdmission.LogicalMixedRowsDigestForDatabaseAsync(layout.DatabasePath, ct));
                        foreach (var oldPair in priorPairs) Assert.Equal(oldPair.Value, PairInventory(oldPair.Key));
                        Assert.Equal(before.Order(StringComparer.Ordinal), Directory.GetDirectories(backups).Order(StringComparer.Ordinal));
                        await using (var closed = V8LocalWriterAdmission.OpenDatabase(layout.DatabasePath, readOnly: true))
                        {
                            var record = await closed.Set<V8LocalWriterAdmissionRecord>().AsNoTracking().SingleAsync(ct);
                            Assert.Null(record.WriterId);
                            Assert.Equal(binding, V8StandardLocalBindingGate.Encode(record));
                            var stoppedLegacy = new LocalStorageProvider(layout.LegacyRoot, true);
                            var stoppedObjects = new LocalStorageProvider(layout.V8Root, true);
                            Assert.Equal(V8StandardLocalBindingGate.Observation.ClosedRequiresCutVerification,
                                await V8StandardLocalBindingGate.InspectAsync(layout, stoppedLegacy, stoppedObjects, closed, ct));
                        }
                        Console.WriteLine("V8_STANDARD_EXPLICIT_LOW_BACKUP_BUDGET_REFUSED_BEFORE_LISTEN_CLOSED_CLAIM_AND_PRIOR_PAIR_UNCHANGED");
                    }
                    long one = V8NormalWriterAdmissionLimits.Default.RequiredFutureCiphertextHeadroom(1);
                    config.Environment["CistaNas__V8__StandardLocal__VerificationMaxCiphertextBytes"] =
                        checked(one + Math.Min(one / 4, 64L * 1024 * 1024)).ToString(System.Globalization.CultureInfo.InvariantCulture);
                }
                using var child = new Process { StartInfo = config, EnableRaisingEvents = true };
                var lines = new ConcurrentQueue<string>();
                var auditMarkers = new List<string>();
                if(logAudit) auditMarkers.AddRange([loginPassword,legacyPassword,v7Password,plaintextMarker,wrongLoginMarker,
                    System.Text.Encoding.UTF8.GetString(phrase),System.Text.Encoding.UTF8.GetString(password),
                    "synthetic-standard-program-jwt-fixture-over-32-bytes",
                    Convert.ToBase64String(group!),Convert.ToHexString(group!),Convert.ToBase64String(v7Master),Convert.ToHexString(v7Master)]);
                var ready = new TaskCompletionSource<Uri>(TaskCreationOptions.RunContinuationsAsynchronously);
                void Receive(string? line)
                {
                    if (line is null) return;
                    lines.Enqueue(line);
                    const string prefix = "Now listening on: ";
                    int i = line.IndexOf(prefix, StringComparison.Ordinal);
                    if (i >= 0 && Uri.TryCreate(line[(i + prefix.Length)..].Trim(), UriKind.Absolute, out var origin)
                        && origin.Scheme == "https" && origin.Host == "127.0.0.1") ready.TrySetResult(origin);
                }
                child.OutputDataReceived += (_, e) => Receive(e.Data);
                child.ErrorDataReceived += (_, e) => Receive(e.Data);
                child.Exited += (_, _) => ready.TrySetException(new IOException("Ordinary standard Program exited before ready."));
                Assert.True(child.Start()); child.BeginOutputReadLine(); child.BeginErrorReadLine();
                try
                {
                    Uri origin = await ready.Task.WaitAsync(TimeSpan.FromSeconds(90), ct);
                    using var transport = new HttpClient(Trust()) { BaseAddress = origin, Timeout = TimeSpan.FromSeconds(30) };
                    using (var profile = await transport.GetAsync("/api/v8/browser-profile", ct))
                    {
                        Assert.Equal(HttpStatusCode.NoContent, profile.StatusCode);
                        Assert.True(profile.Headers.CacheControl?.NoStore == true);
                        Assert.Equal("standard-mixed-signed-create-control-v1", Assert.Single(profile.Headers.GetValues("X-CistaNAS-V8-Browser-Profile")));
                        Assert.Equal("existing-volume-control-v1", Assert.Single(profile.Headers.GetValues("X-CistaNAS-V8-Control-Plane")));
                    }
                    var api = new CistaNasApiClient(transport);
                    string token = await api.LoginAsync(loginName, accountRotation && !blockedRotation && phase > 1 ? changedLoginPassword : loginPassword, ct);
                    api.SetToken(token);
                    if(logAudit) auditMarkers.Add(token);
                    if (phase == 1)
                    {
                        if (actualFirstSetup && (createSecondVolume || recipientControl))
                            await api.CreateUserAsync(otherOwner, otherLogin);
                        await api.CreateVolumeAsync(legacyName, loginName, legacyPassword, encrypted: !accountRotation || blockedRotation, ct: ct);
                        await api.UploadFileAsync(legacyName, "preserved.bin", oldLegacy);
                    }
                    else await api.MountVolumeAsync(legacyName, legacyPassword, ct);
                    Assert.Contains(await api.ListVolumesAsync(ct), v => v.Name == legacyName);
                    Assert.Equal(oldLegacy, await api.DownloadFileAsync(legacyName, "preserved.bin"));
                    if (v7Group)
                    {
                        if (phase == 1)
                        {
                            await api.CreateGroupAsync(v7GroupName);
                            byte[] salt = RandomNumberGenerator.GetBytes(16);
                            byte[] kek = E2eeCrypto.DeriveKek(loginName, v7Password, salt, 600000);
                            (byte[] Nonce, byte[] Ciphertext, byte[] Tag) wrap;
                            try { wrap = E2eeCrypto.WrapMasterKey(v7Master, kek); }
                            finally { CryptographicOperations.ZeroMemory(kek); }
                            var v7 = await api.CreateV7GroupVolumeAsync(v7GroupName, wrap.Nonce, wrap.Ciphertext, wrap.Tag,
                                salt, KdfInfo.LegacyPbkdf2(600000), ct: ct);
                            Assert.Equal(v7Volume, v7.Name);
                            Assert.True(v7.RequiresV7GroupTransport && v7.UsesChaCha20Chunks);
                            await api.MountV7GroupAsync(v7GroupName, ct);
                            v7FileId = await WriteV7Async(api, v7Volume, v7Name, v7Master, v7Oracle, ct);
                        }
                        else
                        {
                            var v7 = Assert.Single(await api.ListVolumesAsync(ct), v => v.Name == v7Volume);
                            Assert.True(v7.RequiresV7GroupTransport && v7.UsesChaCha20Chunks);
                            await api.MountV7GroupAsync(v7GroupName, ct);
                        }
                        var wrapped = await api.GetV7GroupE2eeKeyAsync(v7GroupName, ct);
                        byte[] loginKek = E2eeCrypto.DeriveKek(loginName, v7Password, wrapped.KdfSalt, wrapped.KdfIterations);
                        try
                        {
                            byte[] unlocked = E2eeCrypto.UnwrapMasterKey(wrapped.WrappedNonce, wrapped.WrappedCiphertext,
                                wrapped.WrappedTag, loginKek);
                            try { Assert.Equal(v7Master, unlocked); }
                            finally { CryptographicOperations.ZeroMemory(unlocked); }
                        }
                        finally { CryptographicOperations.ZeroMemory(loginKek); }
                        Assert.NotNull(v7FileId);
                        await VerifyV7Async(api, v7Volume, v7FileId!, v7Name, v7Master, v7Oracle, ct);
                    }
                    int stagesBeforeRetry=0;
                    OutageFinalObserver? outage = null;
                    if(v8StoreOutage && phase==2)
                    {
                        outage=new(Trust(),async (send,stop)=>
                        {
                            Assert.NotNull(previous);Assert.NotNull(v7FileId);Assert.NotNull(priorOracle);
                            string fixture=Path.GetFullPath(root.FullName)+Path.DirectorySeparatorChar;
                            string live=Path.GetFullPath(layout.V8Root);
                            string held=Path.GetFullPath(Path.Combine(root.FullName,"v8-unavailable-exact-fixture"));
                            var comparison=OperatingSystem.IsWindows()?StringComparison.OrdinalIgnoreCase:StringComparison.Ordinal;
                            Assert.StartsWith(fixture,live,comparison);Assert.StartsWith(fixture,held,comparison);
                            Assert.False(Directory.Exists(held));Assert.False(File.Exists(held));
                            Assert.True(Directory.Exists(live));
                            string dbPath=Path.GetFullPath(layout.DatabasePath);
                            // This exact synthetic V7 catalog coordination file can be
                            // briefly held exclusively by the live product after a response.
                            // Observe it after release, never unlock, omit, or change it.
                            string catalogLock=Path.GetFullPath(Path.Combine(layout.LegacyRoot,"catalog-e2ee",Uri.EscapeDataString(v7Volume)));
                            async Task<string[]> LegacyObjectsAsync()
                            {
                                var rows=new List<string>();
                                foreach(string path in Directory.EnumerateFiles(layout.LegacyRoot,"*",SearchOption.AllDirectories)
                                    .Where(p=>!new[]{dbPath,dbPath+"-wal",dbPath+"-shm",dbPath+"-journal"}.Contains(Path.GetFullPath(p),OperatingSystem.IsWindows()?StringComparer.OrdinalIgnoreCase:StringComparer.Ordinal)))
                                {
                                    string digest;
                                    int attempts=0;
                                    while(true)
                                    {
                                        try { digest=FileSha(path);break; }
                                        catch(IOException) when(string.Equals(Path.GetFullPath(path),catalogLock,comparison) && attempts++<100)
                                        { await Task.Delay(50,stop); }
                                    }
                                    if(attempts>0)Console.WriteLine($"V8_R226_OBSERVER_WAITED_FOR_EXACT_CATALOG_LOCK RETRIES={attempts}");
                                    rows.Add($"{Path.GetRelativePath(layout.LegacyRoot,path)}:{new FileInfo(path).Length}:{digest}");
                                }
                                return rows.Order(StringComparer.Ordinal).ToArray();
                            }
                            string[] oldObjects=PairInventory(live);string[] oldLegacyObjects=await LegacyObjectsAsync();
                            string oldDb=await V8LocalWriterAdmission.LogicalMixedRowsDigestForDatabaseAsync(layout.DatabasePath,stop);
                            // Move only the dedicated synthetic V8 object root
                            // out of the product's configured path. No real or
                            // shared store, no deletion or security changes.
                            Directory.Move(live,held);
                            HttpResponseMessage? reply=null;
                            try
                            {
                                reply=await send();
                                Assert.Equal(HttpStatusCode.Conflict,reply.StatusCode);
                                Assert.False(Directory.Exists(live));Assert.False(File.Exists(live));
                                Assert.Equal(oldObjects,PairInventory(held));
                                Assert.Equal(oldLegacyObjects,await LegacyObjectsAsync());
                                Assert.Equal(oldDb,await V8LocalWriterAdmission.LogicalMixedRowsDigestForDatabaseAsync(layout.DatabasePath,stop));
                                await using(var check=V8LocalWriterAdmission.OpenDatabase(layout.DatabasePath,readOnly:true))
                                {
                                    Assert.False(await check.Set<V8SaveOperationReceipt>().AnyAsync(r=>r.FileId==previous!.File.FileId && r.CompletedGeneration==2,stop));
                                    var current=await check.Set<V8FileDescriptorRecord>().AsNoTracking().SingleAsync(r=>r.FileId==previous!.File.FileId,stop);
                                    Assert.Equal(1,current.Generation);
                                }
                                // V7 actual read while V8 store remains absent.
                                await VerifyV7Async(api,v7Volume,v7FileId!,v7Name,v7Master,v7Oracle,stop);
                                Assert.False(Directory.Exists(live));Assert.Equal(oldObjects,PairInventory(held));
                                Console.WriteLine($"V8_R226_REAL_LOCAL_STORE_ABSENT_FINAL_409 G1_CURRENT NO_G2_RECEIPT V7_STORE_NO_WRITE_AT_FINAL V7_FULL_SHA={Convert.ToHexString(SHA256.HashData(v7Oracle))}");
                                return reply;
                            }
                            catch{reply?.Dispose();throw;}
                            finally
                            {
                                // Preserve any unexpected newly-created fixture
                                // object separately, never overwrite it.
                                if(Directory.Exists(live))Directory.Move(live,Path.Combine(root.FullName,"unexpected-v8-root-"+Guid.NewGuid().ToString("N")));
                                if(File.Exists(live))File.Move(live,Path.Combine(root.FullName,"unexpected-v8-file-"+Guid.NewGuid().ToString("N")));
                                Directory.Move(held,live);
                            }
                        });
                    }
                    OutageFinalObserver? activeBackupProbe = null;
                    if (activeBackupGuard && phase == 2)
                    {
                        // A real final request has been prepared only after all
                        // earlier stages were acknowledged. Hold it before sending
                        // while another ordinary Program requests the same live fixture.
                        activeBackupProbe = new(Trust(), async (send, stop) =>
                        {
                            Assert.NotNull(previous);
                            Assert.True(activeBackupProbe!.Stages > 0);
                            Assert.False(child.HasExited);
                            string dbPath = Path.GetFullPath(layout.DatabasePath);
                            var comparison = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
                            string[] LegacyInventory() => Directory.EnumerateFiles(layout.LegacyRoot, "*", SearchOption.AllDirectories)
                                .Where(path => !new[] { dbPath, dbPath + "-wal", dbPath + "-shm", dbPath + "-journal" }
                                    .Contains(Path.GetFullPath(path), comparison))
                                .Select(path => $"{Path.GetRelativePath(layout.LegacyRoot,path)}:{new FileInfo(path).Length}:{FileSha(path)}")
                                .Order(StringComparer.Ordinal).ToArray();
                            var priorPairs = Directory.GetDirectories(backups)
                                .ToDictionary(path => path, PairInventory, StringComparer.Ordinal);
                            string[] oldLegacy = LegacyInventory();
                            string[] oldV8 = PairInventory(layout.V8Root);
                            string logical = await V8LocalWriterAdmission.LogicalMixedRowsDigestForDatabaseAsync(layout.DatabasePath, stop);
                            byte[] claim;
                            await using (var db = V8LocalWriterAdmission.OpenDatabase(layout.DatabasePath, readOnly: true))
                            {
                                var record = await db.Set<V8LocalWriterAdmissionRecord>().AsNoTracking().SingleAsync(stop);
                                Assert.NotNull(record.WriterId);
                                claim = V8StandardLocalBindingGate.Encode(record);
                                var current = await db.Set<V8FileDescriptorRecord>().AsNoTracking().SingleAsync(r => r.FileId == previous!.File.FileId, stop);
                                Assert.Equal(1L, current.Generation);
                                Assert.False(await db.Set<V8SaveOperationReceipt>().AnyAsync(r => r.FileId == previous!.File.FileId && r.CompletedGeneration == 2, stop));
                            }
                            var refusedLines = new ConcurrentQueue<string>();
                            var listened = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                            void RejectedOutput(string? line)
                            {
                                if (line is null) return;
                                refusedLines.Enqueue(line);
                                if (line.Contains("Now listening on: ", StringComparison.Ordinal)) listened.TrySetResult();
                            }
                            using (var refused = new Process { StartInfo = config, EnableRaisingEvents = true })
                            {
                                refused.OutputDataReceived += (_, e) => RejectedOutput(e.Data);
                                refused.ErrorDataReceived += (_, e) => RejectedOutput(e.Data);
                                Assert.True(refused.Start());
                                refused.BeginOutputReadLine(); refused.BeginErrorReadLine();
                                try
                                {
                                    var exit = refused.WaitForExitAsync(stop);
                                    var first = await Task.WhenAny(exit, listened.Task).WaitAsync(TimeSpan.FromSeconds(90), stop);
                                    Assert.Same(exit, first);
                                    await exit; refused.WaitForExit();
                                    Assert.NotEqual(0, refused.ExitCode);
                                    Assert.False(listened.Task.IsCompleted);
                                    Assert.Contains(refusedLines, line => line.Contains("Active standard local binding must not be automatically reopened.", StringComparison.Ordinal));
                                }
                                finally
                                {
                                    if (!refused.HasExited)
                                    {
                                        refused.Kill(entireProcessTree: true);
                                        await refused.WaitForExitAsync();
                                    }
                                }
                            }
                            Assert.False(child.HasExited);
                            Assert.Equal(logical, await V8LocalWriterAdmission.LogicalMixedRowsDigestForDatabaseAsync(layout.DatabasePath, stop));
                            Assert.Equal(oldLegacy, LegacyInventory());
                            Assert.Equal(oldV8, PairInventory(layout.V8Root));
                            Assert.Equal(priorPairs.Keys.Order(StringComparer.Ordinal), Directory.GetDirectories(backups).Order(StringComparer.Ordinal));
                            foreach (var pair in priorPairs) Assert.Equal(pair.Value, PairInventory(pair.Key));
                            await using (var db = V8LocalWriterAdmission.OpenDatabase(layout.DatabasePath, readOnly: true))
                                Assert.Equal(claim, V8StandardLocalBindingGate.Encode(await db.Set<V8LocalWriterAdmissionRecord>().AsNoTracking().SingleAsync(stop)));
                            Console.WriteLine("V8_R129_SQLITE_ORDINARY_SECOND_START_REFUSED STAGED_G2_FINAL_HELD G1_CURRENT NO_G2_RECEIPT DB_BOTH_LOCAL_STORES_CLAIM_PRIOR_PAIRS_UNCHANGED");
                            return await send();
                        });
                    }
                    using var client = new CistaNasV8SigningIdentityClient(origin, token, (HttpMessageHandler?)activeBackupProbe ?? (HttpMessageHandler?)outage ?? Trust());
                    var own = Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync(ct));
                    Assert.True(client.IsVerifiedNormalWriterSession && client.IsVerifiedMixedV8WriterSession && client.RequiresSignedOwnerVolumeProof);
                    Assert.False(client.IsExclusiveV8VolumeHome);
                    Assert.Equal(createSecondVolume && phase == 1, client.CanCreateSignedOwnerVolume);
                    Assert.True(client.CanWriteExistingVolumeControlPlane); Assert.True(client.CanUsePasswordVault);
                    if (createSecondVolume && phase == 1)
                        Assert.Equal(V8SigningIdentityRegistration.AlreadyRegistered, await client.PutOwnAsync(own, enrollment, ct));
                    var session = client.BindOwnerVolumes(own, deployment, pin);
                    var ownVolume = Assert.IsType<V8OwnOwnerVolume>(await client.ReadOwnOwnerVolumeAsync(session, volume, ct));
                    CistaNasV8SigningIdentityClient.V8VerifiedShareTarget? staleTargetForSecondVolume = null;
                    async Task<V8VerifiedNamespace> ListAsync()
                        => Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(session,
                            enrollment.Card, volume, 1, group!, ct));
                    CistaNasV8SigningIdentityClient.NormalNamespaceSelection Select(V8VerifiedNamespace listed, string path)
                    {
                        var node = Assert.Single(listed.Entries.Where(e => e.RelativePath == path));
                        var mutation = Assert.IsType<V8AuthenticatedNamespaceRecord>(node.AuthenticatedName).Mutation;
                        return new(path, mutation.NodeId, mutation.NodeRevision, node.FileScope, listed.CatalogRevision);
                    }
                    async Task ApplyAsync(CistaNasV8SigningIdentityClient.NormalNamespaceAction action,
                        V8VerifiedNamespace current, string? source, string? destination)
                    {
                        var selection = source is null ? null : Select(current, source);
                        var prepared = await client.PrepareNormalNamespaceActionAsync(session, ownVolume, enrollment.Card,
                            action, selection, destination, password, phrase, ct, ct);
                        Assert.True(await prepared.ConfirmAsync(ct));
                        catalog++;
                    }
                    if (phase <= 3)
                    {
                        using var draft = await client.PrepareNormalOwnerStreamAsync(session, ownVolume, enrollment.Card, name,
                            oracle.Length, previous is null ? null : name, previous, catalog, password, phrase, ct, ct);
                        using var contents = new MemoryStream(oracle, writable: false);
                        V8PinnedReadScope saved;
                        if(outage is not null)
                        {
                            var rejected=await Assert.ThrowsAsync<HttpRequestException>(()=>draft.SaveAsync(contents,ct));
                            Assert.Equal(HttpStatusCode.Conflict,rejected.StatusCode);
                            Assert.True(draft.CanConfirmFinal);Assert.Equal(1,outage.Finals);stagesBeforeRetry=outage.Stages;Assert.True(stagesBeforeRetry>0);
                            var current=await ListAsync();
                            var old=Assert.Single(current.Entries,e=>e.RelativePath==name);
                            Assert.Equal(previous,old.FileScope);
                            using(var r=await client.OpenVerifiedOwnerPinnedFileAsync(session,previous!,old.VerifiedMetadata!,group!,ct))
                                Assert.Equal(SHA256.HashData(priorOracle!),await HashAsync(r,ct));
                            saved=await draft.SaveAsync(null,ct);
                            Assert.Equal(2,outage.Finals);Assert.Equal(stagesBeforeRetry,outage.Stages);
                            await using var check=V8LocalWriterAdmission.OpenDatabase(layout.DatabasePath,readOnly:true);
                            Assert.Equal(1,await check.Set<V8SaveOperationReceipt>().CountAsync(r=>r.SaveId==draft.Operation && r.CompletedGeneration==2,ct));
                            Console.WriteLine($"V8_R226_RESTORED_EXACT_OBJECT_ROOT SAME_FINAL_SHA={outage.FinalSha} STAGES={outage.Stages} NO_RESTAGE G2_RECEIPT_ONE");
                        }
                        else saved = await draft.SaveAsync(contents, ct);
                        if (activeBackupProbe is not null)
                        {
                            Assert.True(activeBackupProbe.Stages > 0);
                            Assert.Equal(1, activeBackupProbe.Finals);
                        }
                        Assert.Equal(phase, saved.ContentGeneration);
                        if (previous is not null) Assert.Equal(previous.File, saved.File);
                        previous = saved;
                        catalog++;
                        var ns = await ListAsync();
                        Assert.Equal(catalog, ns.CatalogRevision);
                        var entry = Assert.Single(ns.Entries.Where(e => e.RelativePath == name));
                        Assert.Equal(saved, entry.FileScope);
                        using (var reader = await client.OpenVerifiedOwnerPinnedFileAsync(session, saved, entry.VerifiedMetadata!, group!, ct))
                            Assert.Equal(SHA256.HashData(oracle), await HashAsync(reader, ct));
                        if (recipientControl)
                        {
                            using var recipientHttp = new HttpClient(Trust()) { BaseAddress = origin };
                            var recipientApi = new CistaNasApiClient(recipientHttp);
                            string recipientToken = await recipientApi.LoginAsync(otherOwner, otherLogin, ct);
                            using var receiver = new CistaNasV8SigningIdentityClient(origin, recipientToken, Trust());
                            var recipientState = Assert.IsType<V8OwnSigningIdentity>(await receiver.GetOwnAsync(ct));
                            Assert.True(receiver.CanWriteExistingVolumeControlPlane && receiver.RequiresSignedOwnerVolumeProof);
                            Assert.False(receiver.CanCreateSignedOwnerVolume); Assert.True(receiver.CanUsePasswordVault);
                            if (phase == 1)
                            {
                                Assert.Null(recipientState.Enrollment);
                                recipientEnrollment = receiver.PrepareEnrollment(recipientState, recipientPhrase);
                                Assert.Equal(V8SigningIdentityRegistration.Created, await receiver.PutOwnAsync(recipientState, recipientEnrollment, ct));
                                Assert.Equal(V8SigningIdentityRegistration.AlreadyRegistered, await receiver.PutOwnAsync(recipientState, recipientEnrollment, ct));
                                recipientState = Assert.IsType<V8OwnSigningIdentity>(await receiver.GetOwnAsync(ct));
                            }
                            var recipientPin = new V8SlotSignerPin(otherOwner, recipientEnrollment!.Card.Fingerprint);
                            Assert.Equal(recipientEnrollment.Card.Fingerprint, recipientState.Enrollment!.Card.Fingerprint);
                            var recipientSession = receiver.BindReceiverSlots(recipientState, deployment, recipientPin);
                            if (phase == 1)
                            {
                                using var workspace = new V8ReceiverSlotWorkspace(receiver, recipientState, deployment, recipientPin, ct);
                                var verifiedOwner = V8VerifiedSlotOwner.Confirm(enrollment.Card, deployment, owner, pin.Fingerprint);
                                var draftSlot = workspace.PrepareCreate([verifiedOwner], 1, slotSecret, recipientPhrase, ct);
                                recipientSlot = draftSlot.SlotId;
                                Assert.Equal(V8ReceiverSlotCreation.Created, await workspace.SubmitAsync(draftSlot, ct));
                                if (slotEdit)
                                {
                                    var original = Assert.IsType<V8ReceiverSlotRegistration>(await workspace.ReadAsync(recipientSlot, ct));
                                    var prepared = await workspace.PrepareUpdateAsync(recipientSlot, [verifiedOwner], 2, recipientPhrase, ct);
                                    Assert.Equal(2, prepared.Generation);
                                    // Raw ordinary HTTPS checks deliberately do not rely on client-side signature checks.
                                    using var raw = new HttpClient(Trust()) { BaseAddress = origin };
                                    string updatePath = $"/api/v8/receiver-slots/{recipientSlot:D}";
                                    raw.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
                                    using (var foreignEdit = await raw.PutAsJsonAsync(updatePath, prepared.Update, ct))
                                        Assert.Equal(HttpStatusCode.BadRequest, foreignEdit.StatusCode);
                                    raw.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", recipientToken);
                                    var forged = prepared.Update.Registration.PolicySignature.ToArray();
                                    forged[0] ^= 1;
                                    using (var invalidSignature = await raw.PutAsJsonAsync(updatePath,
                                        prepared.Update with { Registration = prepared.Update.Registration with { PolicySignature = forged } }, ct))
                                        Assert.Equal(HttpStatusCode.Conflict, invalidSignature.StatusCode);
                                    var wrongDigest = prepared.Update.ExpectedPolicySha256.ToArray();
                                    wrongDigest[0] ^= 1;
                                    using (var invalidDigest = await raw.PutAsJsonAsync(updatePath,
                                        prepared.Update with { ExpectedPolicySha256 = wrongDigest }, ct))
                                        Assert.Equal(HttpStatusCode.Conflict, invalidDigest.StatusCode);
                                    var unchanged = Assert.IsType<V8ReceiverSlotRegistration>(await workspace.ReadAsync(recipientSlot, ct));
                                    Assert.Equal(original.PolicySignature, unchanged.PolicySignature);
                                    Assert.Equal(V8SlotSignatures.GetPolicyDigest(original.Policy), V8SlotSignatures.GetPolicyDigest(unchanged.Policy));
                                    if(androidSlotEdit)
                                    {
                                        await V8StandardLocalAndroidSlotEditQualification.RunAsync(origin,tls.RawData,deployment,volume,recipientPin,
                                            enrollment.Card,recipientSlot,Convert.ToHexString(SHA256.HashData(original.SlotEncryptionPublicKey)),root.FullName,ct);
                                    }
                                    else Assert.True(await workspace.SubmitUpdateAsync(prepared, ct));
                                    Assert.False(await workspace.SubmitUpdateAsync(prepared, ct)); // exact stale CAS
                                    var edited = Assert.IsType<V8ReceiverSlotRegistration>(await workspace.ReadAsync(recipientSlot, ct));
                                    Assert.Equal(2, edited.Policy.Generation);
                                    Assert.Equal(2, edited.Policy.MaxVolumes);
                                    Assert.Equal(original.SlotEncryptionPublicKey, edited.SlotEncryptionPublicKey);
                                    Assert.Equal(original.Policy.DerivationSalt, edited.Policy.DerivationSalt);
                                    Assert.Equal(original.Policy.DerivationVersion, edited.Policy.DerivationVersion);
                                    if(androidSlotEdit){androidPolicySha=V8SlotSignatures.GetPolicyDigest(edited.Policy);androidKeySha=SHA256.HashData(edited.SlotEncryptionPublicKey);androidSignatureSha=SHA256.HashData(edited.PolicySignature);}
                                    Console.WriteLine("V8_STANDARD_SLOT_EDIT_UNUSED CAS_STALE_REFUSED KEM_KEY_UNCHANGED");
                                }
                                var target = Assert.IsType<CistaNasV8SigningIdentityClient.V8VerifiedShareTarget>(
                                    await client.ReadShareTargetAsync(session, recipientSlot, recipientPin, ct));
                                var delivery = client.PreparePasswordOwnerDelivery(session, volume, ownVolume, target, password, phrase, ct);
                                Assert.Equal(V8OwnerDeliveryResult.Shared, await client.SendOwnerDeliveryAsync(session, delivery, ct));
                                Assert.Equal(V8OwnerDeliveryResult.AlreadyShared, await client.SendOwnerDeliveryAsync(session, delivery, ct));
                                if (slotEdit)
                                {
                                    var activePage = Assert.IsType<V8ReceiverSlotPage>(await workspace.ListAsync(ct: ct));
                                    var activeSummary = Assert.Single(activePage.Slots, s => s.SlotId == recipientSlot);
                                    Assert.Equal(1, activeSummary.ActiveVolumes);
                                    Assert.True(workspace.CanEditUnusedSlots && workspace.CanEditActiveSlots && workspace.CanEditSlot(activeSummary));
                                    var policyBeforeActiveEdit = Assert.IsType<V8ReceiverSlotRegistration>(await workspace.ReadAsync(recipientSlot, ct));
                                    var replacement = V8VerifiedSlotOwner.Confirm(recipientEnrollment!.Card, deployment, otherOwner, recipientPin.Fingerprint);
                                    var later = await workspace.PrepareReviewedUnusedUpdateAsync(recipientSlot, policyBeforeActiveEdit.Policy.Generation,
                                        V8SlotSignatures.GetPolicyDigest(policyBeforeActiveEdit.Policy), [replacement], createSecondVolume ? 2 : 1, recipientPhrase, ct);
                                    if(androidSlotEdit)
                                    {
                                        // Actual Android independently reviews and submits generation 3.
                                        // The host only seeds the attachment and verifies the result.
                                        await V8StandardLocalAndroidSlotEditQualification.RunAsync(origin,tls.RawData,deployment,volume,recipientPin,
                                            recipientEnrollment.Card,recipientSlot,Convert.ToHexString(SHA256.HashData(policyBeforeActiveEdit.SlotEncryptionPublicKey)),
                                            root.FullName,ct,active:true);
                                    }
                                    else Assert.True(await workspace.SubmitUpdateAsync(later, ct));
                                    Assert.False(await workspace.SubmitUpdateAsync(later, ct));
                                    var policyAfterActiveEdit = Assert.IsType<V8ReceiverSlotRegistration>(await workspace.ReadAsync(recipientSlot, ct));
                                    Assert.Equal(3, policyAfterActiveEdit.Policy.Generation);
                                    Assert.Equal(createSecondVolume ? 2 : 1, policyAfterActiveEdit.Policy.MaxVolumes);
                                    if(androidSlotEdit){androidActivePolicySha=V8SlotSignatures.GetPolicyDigest(policyAfterActiveEdit.Policy);androidActiveKeySha=SHA256.HashData(policyAfterActiveEdit.SlotEncryptionPublicKey);androidActiveSignatureSha=SHA256.HashData(policyAfterActiveEdit.PolicySignature);}
                                    if (createSecondVolume) staleTargetForSecondVolume = target;
                                    Assert.Equal(otherOwner, Assert.Single(policyAfterActiveEdit.Policy.Owners).UserId);
                                    Assert.Equal(policyBeforeActiveEdit.SlotEncryptionPublicKey, policyAfterActiveEdit.SlotEncryptionPublicKey);
                                    Assert.Equal(policyBeforeActiveEdit.Policy.DerivationSalt, policyAfterActiveEdit.Policy.DerivationSalt);
                                    Assert.Null(await client.ReadShareTargetAsync(session, recipientSlot, recipientPin, ct));
                                    Assert.Equal(V8OwnerDeliveryResult.AlreadyShared, await client.SendOwnerDeliveryAsync(session, delivery, ct));
                                    using (var wire = delivery.CreateContent())
                                        exactHistoricalDelivery = await wire.ReadAsByteArrayAsync(ct);
                                    // A freshly generated envelope under the old roster is
                                    // not the exact completed operation and must be denied.
                                    var regenerated = client.PreparePasswordOwnerDelivery(session, volume, ownVolume, target, password, phrase, ct);
                                    Assert.Equal(V8OwnerDeliveryResult.Unavailable, await client.SendOwnerDeliveryAsync(session, regenerated, ct));
                                    var historical = Assert.IsType<V8ReceiverSlotRegistration>(await receiver.ReadBoundReceivedPolicyAsync(
                                        recipientSession, volume, 1, policyAfterActiveEdit, ct));
                                    Assert.Equal(2, historical.Policy.Generation);
                                    Assert.Equal(policyBeforeActiveEdit.PolicySignature, historical.PolicySignature);
                                    Assert.Equal(V8SlotSignatures.GetPolicyDigest(policyBeforeActiveEdit.Policy), V8SlotSignatures.GetPolicyDigest(historical.Policy));
                                    Assert.Null(await receiver.ReadBoundReceivedPolicyAsync(recipientSession, volume, 2, policyAfterActiveEdit, ct));
                                    Console.WriteLine("V8_STANDARD_SLOT_EDIT_ACTIVE RETAINED_SIGNED_HISTORY EXACT_HISTORICAL_RETRY_ONLY REMOVED_OWNER_NEW_TARGET_REFUSED STALE_EPOCH_REFUSED");
                                }
                            }
                            var registered = Assert.IsType<V8ReceiverSlotRegistration>(await receiver.ReadReceiverSlotAsync(recipientSession, recipientSlot, ct));
                            Assert.Equal(slotEdit ? 3 : 1, registered.Policy.Generation);
                            var bound = Assert.IsType<V8ReceiverSlotRegistration>(await receiver.ReadBoundReceivedPolicyAsync(
                                recipientSession, volume, 1, registered, ct));
                            Assert.Equal(slotEdit ? 2 : 1, bound.Policy.Generation);
                            var shareScope = new V8SlotGroupKeyScope(deployment, recipientSlot, volume, owner, 1, bound.Policy.Generation,
                                V8SlotSignatures.GetPolicyDigest(bound.Policy));
                            var received = Assert.IsType<CistaNasV8SigningIdentityClient.V8ReceivedKey>(
                                await receiver.ReadReceivedKeyAsync(recipientSession, shareScope, bound, pin, ct));
                            var receivedNames = Assert.IsType<V8VerifiedNamespace>(await receiver.ListVerifiedReceiverNamespaceAsync(
                                recipientSession, received, slotSecret, ct));
                            var receivedEntry = Assert.Single(receivedNames.Entries, e => e.RelativePath == name);
                            Assert.Equal(saved, receivedEntry.FileScope);
                            using (var receivedReader = await receiver.OpenRecipientPinnedFileAsync(recipientSession, received, saved,
                                receivedEntry.VerifiedMetadata!, slotSecret, ct))
                                Assert.Equal(SHA256.HashData(oracle), await HashAsync(receivedReader, ct));
                            // The recipient gets no owner volume or creation authority.
                            Assert.Null(await receiver.ReadOwnOwnerVolumeAsync(
                                receiver.BindOwnerVolumes(recipientState, deployment, recipientPin), volume, ct));
                            if (vaultControl)
                            {
                                var ownerConsent = Assert.IsType<V8VaultConsentSnapshot>(await client.GetVaultConsentAsync(deployment, owner, ct));
                                Assert.False(ownerConsent.Enabled); Assert.Equal(0, ownerConsent.Revision);
                                var consent = Assert.IsType<V8VaultConsentSnapshot>(await receiver.GetVaultConsentAsync(deployment, otherOwner, ct));
                                await Assert.ThrowsAsync<InvalidDataException>(() => receiver.GetVaultConsentAsync(deployment, owner, ct));
                                if (phase == 1)
                                {
                                    Assert.False(consent.Enabled); Assert.Equal(0, consent.Revision);
                                    consent = Assert.IsType<V8VaultConsentSnapshot>(await receiver.SetAndVerifyVaultConsentAsync(consent, true, ct));
                                    Assert.Equal(1, consent.Revision);
                                    Assert.Equal(V8VaultEnvelopeWrite.Invalid, await receiver.PutVaultEnvelopeAsync(consent, 0, new byte[16], ct));
                                    Assert.Equal(V8VaultEnvelopeWrite.Written, await receiver.SaveLocalVaultAsync(consent, 0, vaultPhrase,
                                        [new(V8VaultSecretKind.Communication, Guid.Empty, recipientPhrase), new(V8VaultSecretKind.Slot, recipientSlot, slotSecret)], ct));
                                }
                                else if (phase == 3)
                                {
                                    Assert.False(consent.Enabled); Assert.Equal(2, consent.Revision);
                                    consent = Assert.IsType<V8VaultConsentSnapshot>(await receiver.SetAndVerifyVaultConsentAsync(consent, true, ct));
                                    Assert.Equal(3, consent.Revision);
                                }
                                var opaque = Assert.IsType<V8VaultEnvelope>(await receiver.GetVaultEnvelopeAsync(consent, ct));
                                Assert.Equal(1, opaque.Revision);
                                byte[] currentVaultSha = SHA256.HashData(opaque.Bytes);
                                if (vaultEnvelopeSha is null) vaultEnvelopeSha = currentVaultSha;
                                else Assert.Equal(vaultEnvelopeSha, currentVaultSha);
                                using (var unlocked = Assert.IsType<V8UnlockedPasswordVault>(await receiver.UnlockLocalVaultAsync(consent, vaultPhrase, ct)))
                                {
                                    Assert.Equal(1, unlocked.Revision);
                                    byte[] slot = Assert.IsType<byte[]>(unlocked.CopySecret(V8VaultSecretKind.Slot, recipientSlot));
                                    try { Assert.Equal(slotSecret, slot); } finally { CryptographicOperations.ZeroMemory(slot); }
                                }
                                if (phase == 2)
                                {
                                    var disabled = Assert.IsType<V8VaultConsentSnapshot>(await receiver.SetAndVerifyVaultConsentAsync(consent, false, ct));
                                    Assert.Equal(2, disabled.Revision);
                                    Assert.Null(await receiver.UnlockLocalVaultAsync(consent, vaultPhrase, ct));
                                    Assert.Equal(V8VaultEnvelopeWrite.Conflict, await receiver.SaveLocalVaultAsync(consent, 1, vaultPhrase,
                                        [new(V8VaultSecretKind.Communication, Guid.Empty, recipientPhrase)], ct));
                                    Console.WriteLine("V8_STANDARD_VAULT_DISABLED_STALE_CONSENT_REFUSED");
                                }
                                Console.WriteLine($"V8_STANDARD_VAULT_REAL_HTTPS G{phase} MANUAL_UNLOCK DEFAULT_OFF_OTHER_ACCOUNT");
                            }
                            if (phase == 3)
                            {
                                Assert.True(await receiver.RevokeReceivedVolumeAsync(recipientSession, received, ct, ct));
                                Assert.Null(await receiver.ReadReceivedKeyAsync(recipientSession, shareScope, bound, pin, ct));
                                if (slotEdit)
                                {
                                    using var replay = new HttpRequestMessage(HttpMethod.Put, $"/api/v8/owner/volumes/{volume:D}/recipients/{recipientSlot:D}")
                                    { Content = new ByteArrayContent(Assert.IsType<byte[]>(exactHistoricalDelivery)) };
                                    replay.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
                                    replay.Content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/json");
                                    using var replayHttp = new HttpClient(Trust()) { BaseAddress = origin };
                                    using var denied = await replayHttp.SendAsync(replay, ct);
                                    Assert.Equal(HttpStatusCode.NotFound, denied.StatusCode);
                                    Console.WriteLine("V8_STANDARD_REVOKED_HISTORICAL_EXACT_REPLAY_REFUSED");
                                }
                                using var afterRevoke = await client.OpenVerifiedOwnerPinnedFileAsync(session, saved, entry.VerifiedMetadata!, group!, ct);
                                Assert.Equal(SHA256.HashData(oracle), await HashAsync(afterRevoke, ct));
                            }
                            Console.WriteLine($"V8_STANDARD_RECIPIENT_CONTROL_REAL_HTTPS G{phase} FRESH_LOGIN FULL_SHA={Convert.ToHexString(SHA256.HashData(oracle))} REVOKED={phase == 3}");
                        }
                        if (namespaceMutations && phase == 3)
                        {
                            await ApplyAsync(CistaNasV8SigningIdentityClient.NormalNamespaceAction.CreateDirectory, ns, null, "folder");
                            ns = await ListAsync(); Assert.Equal(catalog, ns.CatalogRevision);
                            var dirBefore = Select(ns, "folder");
                            await ApplyAsync(CistaNasV8SigningIdentityClient.NormalNamespaceAction.Move, ns, name, "folder/" + name);
                            ns = await ListAsync(); Assert.Equal(catalog, ns.CatalogRevision);
                            Assert.DoesNotContain(ns.Entries, e => e.RelativePath == name);
                            Assert.Equal(saved, Select(ns, "folder/" + name).FileScope);
                            await ApplyAsync(CistaNasV8SigningIdentityClient.NormalNamespaceAction.Move, ns, "folder", "renamed");
                            ns = await ListAsync(); Assert.Equal(catalog, ns.CatalogRevision);
                            Assert.Equal(dirBefore.NodeId, Select(ns, "renamed").NodeId);
                            Assert.DoesNotContain(ns.Entries, e => e.RelativePath == "folder" || e.RelativePath.StartsWith("folder/"));
                            var moved = Assert.Single(ns.Entries.Where(e => e.RelativePath == "renamed/" + name));
                            Assert.Equal(saved, moved.FileScope);
                            using var movedReader = await client.OpenVerifiedOwnerPinnedFileAsync(session, saved, moved.VerifiedMetadata!, group!, ct);
                            Assert.Equal(SHA256.HashData(oracle), await HashAsync(movedReader, ct));
                            Console.WriteLine($"V8_STANDARD_ORDINARY_NAMESPACE_MOVE_FILE_AND_DIRECTORY CATALOG={catalog} GENERATION={saved.ContentGeneration} FULL_SHA={Convert.ToHexString(SHA256.HashData(oracle))}");
                        }
                    }
                    else
                    {
                        Assert.NotNull(previous);
                        var ns = await ListAsync(); Assert.Equal(catalog, ns.CatalogRevision);
                        if (phase == 4)
                        {
                            var moved = Assert.Single(ns.Entries.Where(e => e.RelativePath == "renamed/" + name));
                            Assert.Equal(previous, moved.FileScope);
                            using (var reopened = await client.OpenVerifiedOwnerPinnedFileAsync(session, previous!, moved.VerifiedMetadata!, group!, ct))
                                Assert.Equal(SHA256.HashData(oracle), await HashAsync(reopened, ct));
                            var nonempty = Select(ns, "renamed");
                            await Assert.ThrowsAsync<InvalidDataException>(() => client.PrepareNormalNamespaceActionAsync(session,
                                ownVolume, enrollment.Card, CistaNasV8SigningIdentityClient.NormalNamespaceAction.Remove,
                                nonempty, null, password, phrase, ct, ct));
                            ns = await ListAsync(); Assert.Equal(catalog, ns.CatalogRevision);
                            await ApplyAsync(CistaNasV8SigningIdentityClient.NormalNamespaceAction.Remove, ns, "renamed/" + name, null);
                            ns = await ListAsync(); Assert.Equal(catalog, ns.CatalogRevision);
                            Assert.Single(ns.Entries); Assert.Equal("renamed", ns.Entries[0].RelativePath);
                            await ApplyAsync(CistaNasV8SigningIdentityClient.NormalNamespaceAction.Remove, ns, "renamed", null);
                            ns = await ListAsync(); Assert.Equal(catalog, ns.CatalogRevision);
                            Console.WriteLine($"V8_STANDARD_ORDINARY_NAMESPACE_REMOVE_NONEMPTY_REFUSED_FILE_AND_EMPTY_DIRECTORY_REMOVED CATALOG={catalog}");
                        }
                        Assert.Empty(ns.Entries);
                    }
                    Assert.Equal(oldLegacy, await api.DownloadFileAsync(legacyName, "preserved.bin"));
                    if (createSecondVolume)
                    {
                        V8OwnOwnerVolume second;
                        if (phase == 1)
                        {
                            var creation = client.PrepareSignedOwnerVolume(session, secondVolume, secondPassword, phrase);
                            // A separately authenticated account is deliberately
                            // not independently pinned. It may not submit the
                            // valid signed owner statement through its login.
                            using (var foreignHttp = new HttpClient(Trust()) { BaseAddress = origin })
                            {
                                var foreign = new CistaNasApiClient(foreignHttp);
                                string foreignToken = await foreign.LoginAsync(otherOwner, otherLogin, ct);
                                using var denied = new HttpRequestMessage(HttpMethod.Put, $"/api/v8/owner/volumes/{secondVolume:D}/signed-creation")
                                { Content = creation.CreateContent() };
                                denied.Headers.Authorization = new("Bearer", foreignToken);
                                using var refusal = await foreignHttp.SendAsync(denied, ct);
                                Assert.Equal(HttpStatusCode.NotFound, refusal.StatusCode);
                            }
                            if (raceCreation)
                            {
                                Guid contenderId = Guid.NewGuid();
                                var contender = client.PrepareSignedOwnerVolume(session, contenderId, secondPassword, phrase);
                                var outcomes = await Task.WhenAll(client.CreateSignedOwnerVolumeAsync(session, creation, ct),
                                    client.CreateSignedOwnerVolumeAsync(session, contender, ct));
                                Assert.Equal(1, outcomes.Count(x => x == V8OwnerVolumeCreation.Created));
                                Assert.Equal(1, outcomes.Count(x => x == V8OwnerVolumeCreation.Conflict));
                                Guid loserId = contenderId;
                                if (outcomes[1] == V8OwnerVolumeCreation.Created)
                                {
                                    loserId = secondVolume; secondVolume = contenderId; creation = contender;
                                }
                                Assert.Null(await client.ReadOwnOwnerVolumeAsync(session, loserId, ct));
                                var racePage = Assert.IsType<V8OwnerVolumePage>(await client.ListOwnerVolumesAsync(session, ct: ct));
                                Assert.Equal(new[] { volume, secondVolume }.OrderBy(x => x), racePage.VolumeIds.OrderBy(x => x));
                                Console.WriteLine("V8_STANDARD_ORDINARY_SIGNED_VOLUME_CONCURRENT_LAST_SLOT_ONE_CREATED_ONE_REFUSED_LOSER_ABSENT");
                            }
                            else Assert.Equal(V8OwnerVolumeCreation.Created, await client.CreateSignedOwnerVolumeAsync(session, creation, ct));
                            Assert.Equal(V8OwnerVolumeCreation.AlreadyCreated, await client.CreateSignedOwnerVolumeAsync(session, creation, ct));
                            var different = client.PrepareSignedOwnerVolume(session, secondVolume, secondPassword, phrase);
                            Assert.Equal(V8OwnerVolumeCreation.Conflict, await client.CreateSignedOwnerVolumeAsync(session, different, ct));
                            second = await client.ConfirmCreatedSignedOwnerVolumeAsync(session, creation, ct);
                            if (slotEdit)
                            {
                                // The old roster was valid for the first delivery,
                                // and there is an unused second grant slot. A
                                // new signed delivery for a genuinely owned
                                // second volume must still never be admitted.
                                var stale = client.PreparePasswordOwnerDelivery(session, secondVolume, second,
                                    Assert.IsType<CistaNasV8SigningIdentityClient.V8VerifiedShareTarget>(staleTargetForSecondVolume),
                                    secondPassword, phrase, ct);
                                Assert.Equal(V8OwnerDeliveryResult.Unavailable,
                                    await client.SendOwnerDeliveryAsync(session, stale, ct));
                                Console.WriteLine("V8_STANDARD_HISTORICAL_NEW_OWNED_VOLUME_SPARE_SLOT_REFUSED");
                            }
                            var overCapacity = client.PrepareSignedOwnerVolume(session, Guid.NewGuid(), secondPassword, phrase);
                            Assert.Equal(V8OwnerVolumeCreation.Conflict, await client.CreateSignedOwnerVolumeAsync(session, overCapacity, ct));
                            Console.WriteLine("V8_STANDARD_ORDINARY_SIGNED_VOLUME_BACKUP_HEADROOM_THIRD_REFUSED");
                            using var secondStream = await client.PrepareNormalOwnerStreamAsync(session, second, enrollment.Card, secondName,
                                secondOracle.Length, null, null, 0, secondPassword, phrase, ct, ct);
                            using var bytes = new MemoryStream(secondOracle, writable: false);
                            secondFile = await secondStream.SaveAsync(bytes, ct);
                            Assert.Equal(1, secondFile.ContentGeneration);
                            Console.WriteLine("V8_STANDARD_ORDINARY_SIGNED_VOLUME_CREATED_EXACT_REPLAY_CONFLICT_UNPINNED_REFUSED");
                        }
                        else second = Assert.IsType<V8OwnOwnerVolume>(await client.ReadOwnOwnerVolumeAsync(session, secondVolume, ct));
                        var page = Assert.IsType<V8OwnerVolumePage>(await client.ListOwnerVolumesAsync(session, ct: ct));
                        Assert.Equal(new[] { volume, secondVolume }.OrderBy(x => x), page.VolumeIds.OrderBy(x => x));
                        using var unlock = V8OwnerPasswordBootstrap.Open(second.Scope, second.PasswordWrap, secondPassword);
                        byte[] secondGroup = unlock.Borrow().ToArray();
                        try
                        {
                            var listed = Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(session,
                                enrollment.Card, secondVolume, 1, secondGroup, ct));
                            Assert.Equal(1L, listed.CatalogRevision);
                            var item = Assert.Single(listed.Entries); Assert.Equal(secondName, item.RelativePath);
                            Assert.Equal(secondFile, item.FileScope);
                            using var read = await client.OpenVerifiedOwnerPinnedFileAsync(session, secondFile!, item.VerifiedMetadata!, secondGroup, ct);
                            Assert.Equal(SHA256.HashData(secondOracle), await HashAsync(read, ct));
                            Console.WriteLine($"V8_STANDARD_ORDINARY_SIGNED_VOLUME_LIVE PHASE={phase} FULL_SHA={Convert.ToHexString(SHA256.HashData(secondOracle))}");
                        }
                        finally { CryptographicOperations.ZeroMemory(secondGroup); }
                    }
                    if (v7Group)
                    {
                        await VerifyV7Async(api, v7Volume, v7FileId!, v7Name, v7Master, v7Oracle, ct);
                        if (phase == 2)
                        {
                            v7Oracle[123] ^= 0x39;
                            await ReplaceV7FirstChunkAsync(api, v7Volume, v7FileId!, v7Master, v7Oracle, ct);
                            await VerifyV7Async(api, v7Volume, v7FileId!, v7Name, v7Master, v7Oracle, ct);
                        }
                        Console.WriteLine($"V8_STANDARD_ORDINARY_V7_GROUP_LIVE PHASE={phase} FULL_SHA={Convert.ToHexString(SHA256.HashData(v7Oracle))}");
                    }
                    if (logAudit && phase == 1)
                    {
                        // Two-request configured normal auth budget: one valid
                        // login already occurred, now one ordinary failed login
                        // and one real server-side 429. Only test-owned loopback.
                        Assert.True(origin.IsLoopback);
                        using var rejectedHttp=new HttpClient(Trust()){BaseAddress=origin};
                        async Task CheckNoSecretResponse(HttpResponseMessage response)
                        {
                            string body=await response.Content.ReadAsStringAsync(ct);
                            Assert.False(auditMarkers.Any(secret=>body.Contains(secret,StringComparison.Ordinal)),"A synthetic secret marker appeared in a response.");
                            Assert.DoesNotContain("accessToken",body,StringComparison.OrdinalIgnoreCase);
                        }
                        using(var denied=await rejectedHttp.PostAsJsonAsync("/api/v1/auth/login",new{username=loginName,password=wrongLoginMarker},ct))
                        {
                            Assert.Equal(HttpStatusCode.Unauthorized,denied.StatusCode);
                            await CheckNoSecretResponse(denied);
                        }
                        string beforeLimit=await V8LocalWriterAdmission.LogicalMixedRowsDigestForDatabaseAsync(layout.DatabasePath,ct);
                        string[] objects=PairInventory(layout.V8Root);
                        using(var limited=await rejectedHttp.PostAsJsonAsync("/api/v1/auth/login",new{username=loginName,password=loginPassword},ct))
                        {
                            Assert.Equal(HttpStatusCode.TooManyRequests,limited.StatusCode);
                            Assert.NotNull(limited.Headers.RetryAfter);
                            await CheckNoSecretResponse(limited);
                        }
                        Assert.Equal(beforeLimit,await V8LocalWriterAdmission.LogicalMixedRowsDigestForDatabaseAsync(layout.DatabasePath,ct));
                        Assert.Equal(objects,PairInventory(layout.V8Root));
                        var verified=await ListAsync();
                        var entry=Assert.Single(verified.Entries,e=>e.RelativePath==name);
                        Assert.Equal(previous,entry.FileScope);
                        using var read=await client.OpenVerifiedOwnerPinnedFileAsync(session,previous!,entry.VerifiedMetadata!,group!,ct);
                        Assert.Equal(SHA256.HashData(oracle),await HashAsync(read,ct));
                        Console.WriteLine("V8_R345_ACTUAL_WRONG_LOGIN_401_REAL_RATE_LIMIT_429_NO_SECRET_IN_BODY_G1_UNCHANGED");
                    }
                    if (accountRotation && phase == 1)
                    {
                        Assert.True(v7Group);Assert.NotNull(previous);Assert.NotNull(v7FileId);
                        string beforeRotation = await V8LocalWriterAdmission.LogicalMixedRowsDigestForDatabaseAsync(layout.DatabasePath, ct);
                        string[] beforeV8Objects = PairInventory(layout.V8Root);
                        // The SQLite files are separately covered by the
                        // authoritative logical digest. Exclude precisely their
                        // known paths; retain every ordinary legacy object.
                        // Only this fixture's mounted plain volume has a persistent writer handle.
                        // Windows requires a read-only observer to share that existing write access.
                        // No production lock, backup gate, or other object hash is relaxed.
                        string mountedLegacyPath=Path.GetFullPath(Path.Combine(layout.LegacyRoot,legacyName,"volume.dat"));
                        string StableLegacySha(string p)
                        {
                            if (!string.Equals(Path.GetFullPath(p),mountedLegacyPath,OperatingSystem.IsWindows()?StringComparison.OrdinalIgnoreCase:StringComparison.Ordinal))
                                return FileSha(p);
                            var before=new FileInfo(p);
                            long length=before.Length;
                            var modified=before.LastWriteTimeUtc;
                            using var stream=new FileStream(p,FileMode.Open,FileAccess.Read,FileShare.ReadWrite);
                            Assert.Equal(length,stream.Length);
                            byte[] first=SHA256.HashData(stream);
                            Assert.Equal(length,stream.Position);
                            stream.Position=0;
                            byte[] second=SHA256.HashData(stream);
                            Assert.Equal(length,stream.Position);
                            Assert.Equal(first,second);
                            Assert.Equal(length,stream.Length);
                            before.Refresh();
                            Assert.Equal(length,before.Length);
                            Assert.Equal(modified,before.LastWriteTimeUtc);
                            return Convert.ToHexString(first);
                        }
                        string dbPath=Path.GetFullPath(layout.DatabasePath);
                        string[] LegacyObjects()=>Directory.EnumerateFiles(layout.LegacyRoot,"*",SearchOption.AllDirectories)
                            .Where(p=>!new[]{dbPath,dbPath+"-wal",dbPath+"-shm",dbPath+"-journal"}.Contains(Path.GetFullPath(p),OperatingSystem.IsWindows()?StringComparer.OrdinalIgnoreCase:StringComparer.Ordinal))
                            .Select(p=>$"{Path.GetRelativePath(layout.LegacyRoot,p)}:{new FileInfo(p).Length}:{StableLegacySha(p)}")
                            .Order(StringComparer.Ordinal).ToArray();
                        string[] beforeLegacyCipher=LegacyObjects();
                        using var staleHttp = new HttpClient(Trust()) { BaseAddress = origin };
                        staleHttp.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer",token);
                        using (var valid = await staleHttp.GetAsync("/api/v8/signing-identity",ct))
                            Assert.Equal(HttpStatusCode.OK,valid.StatusCode);
                        if (blockedRotation)
                        {
                            var denied = await Assert.ThrowsAsync<HttpRequestException>(()=>api.ChangePasswordAsync(loginPassword,changedLoginPassword));
                            Assert.Equal(HttpStatusCode.Conflict,denied.StatusCode);
                            Assert.Equal(beforeRotation,await V8LocalWriterAdmission.LogicalMixedRowsDigestForDatabaseAsync(layout.DatabasePath,ct));
                        }
                        else await api.ChangePasswordAsync(loginPassword,changedLoginPassword);
                        Assert.Equal(beforeV8Objects,PairInventory(layout.V8Root));
                        // Compare unchanged legacy objects before any fresh read or
                        // mount changes the valid V7 transport-accounting state.
                        Assert.Equal(beforeLegacyCipher,LegacyObjects());
                        using (var previousLogin = await staleHttp.GetAsync("/api/v8/signing-identity",ct))
                            Assert.Equal(blockedRotation ? HttpStatusCode.OK : HttpStatusCode.Unauthorized,previousLogin.StatusCode);
                        using var freshHttp=new HttpClient(Trust()){BaseAddress=origin};
                        var freshApi=new CistaNasApiClient(freshHttp);
                        var wrong=await Assert.ThrowsAsync<HttpRequestException>(()=>freshApi.LoginAsync(loginName,
                            blockedRotation ? changedLoginPassword : loginPassword,ct));
                        Assert.Equal(HttpStatusCode.Unauthorized,wrong.StatusCode);
                        string fresh=await freshApi.LoginAsync(loginName,blockedRotation ? loginPassword : changedLoginPassword,ct);
                        Assert.NotEqual(token,fresh);
                        freshApi.SetToken(fresh);
                        await freshApi.MountV7GroupAsync(v7GroupName,ct);
                        await VerifyV7Async(freshApi,v7Volume,v7FileId!,v7Name,v7Master,v7Oracle,ct);
                        using var freshClient=new CistaNasV8SigningIdentityClient(origin,fresh,Trust());
                        var freshOwn=Assert.IsType<V8OwnSigningIdentity>(await freshClient.GetOwnAsync(ct));
                        var freshScope=freshClient.BindOwnerVolumes(freshOwn,deployment,pin);
                        var freshVolume=Assert.IsType<V8OwnOwnerVolume>(await freshClient.ReadOwnOwnerVolumeAsync(freshScope,volume,ct));
                        using var unlock=V8OwnerPasswordBootstrap.Open(freshVolume.Scope,freshVolume.PasswordWrap,password);
                        byte[] freshGroup=unlock.Borrow().ToArray();
                        try
                        {
                            Assert.Equal(group,freshGroup);
                            var current=Assert.IsType<V8VerifiedNamespace>(await freshClient.ListVerifiedOwnerNamespaceAsync(freshScope,enrollment.Card,volume,1,freshGroup,ct));
                            var item=Assert.Single(current.Entries,e=>e.RelativePath==name);
                            Assert.Equal(previous,item.FileScope);
                            using var read=await freshClient.OpenVerifiedOwnerPinnedFileAsync(freshScope,previous!,item.VerifiedMetadata!,freshGroup,ct);
                            Assert.Equal(SHA256.HashData(oracle),await HashAsync(read,ct));
                        }
                        finally{CryptographicOperations.ZeroMemory(freshGroup);}
                        Console.WriteLine($"V8_R179_ORDINARY_ROTATION {(blockedRotation?"LEGACY_WRAP_409_OLD_CREDENTIALS_RETAINED":"ACCOUNT_ROTATED_OLD_TOKEN_AND_PASSWORD_401")} NEW_VALID_LOGIN V7_SHA={Convert.ToHexString(SHA256.HashData(v7Oracle))} V8_SHA={Convert.ToHexString(SHA256.HashData(oracle))} OBJECTS_UNCHANGED_AT_ROTATION");
                    }
                    if(missingNow)
                    {
                        Assert.NotNull(previous);Assert.NotNull(v7FileId);
                        // Read the actual current V7 catalogue and choose its
                        // referenced second chunk, not an orphan or arbitrary key.
                        var cp=Path.Combine(layout.LegacyRoot,v7Volume,"catalog-e2ee.json");
                        var cat=Assert.IsType<CistaNAS.Web.Models.E2eeCatalog>(JsonSerializer.Deserialize<CistaNAS.Web.Models.E2eeCatalog>(
                            await File.ReadAllBytesAsync(cp,ct),new JsonSerializerOptions{PropertyNameCaseInsensitive=true}));
                        var ent=cat.Files[v7FileId!];Assert.False(ent.UploadPending);Assert.True(ent.ChunkCount>=2);
                        string objectId=ent.ChunkObjectIds.Count>1 && !string.IsNullOrEmpty(ent.ChunkObjectIds[1])?ent.ChunkObjectIds[1]:v7FileId!;
                        string live=legacyCorruption=="catalog"?Path.GetFullPath(cp):Path.GetFullPath(Path.Combine(layout.LegacyRoot,v7Volume,"chunks",objectId,"00001"));
                        string hold=Path.GetFullPath(Path.Combine(root.FullName,"isolated-missing-v7-chunk"));
                        var comp=OperatingSystem.IsWindows()?StringComparison.OrdinalIgnoreCase:StringComparison.Ordinal;
                        Assert.StartsWith(Path.GetFullPath(root.FullName)+Path.DirectorySeparatorChar,live,comp);
                        Assert.StartsWith(Path.GetFullPath(root.FullName)+Path.DirectorySeparatorChar,hold,comp);
                        Assert.True(File.Exists(live));Assert.False(File.Exists(hold));
                        removedLegacy=live;heldLegacy=hold;removedSha=FileSha(live);
                        File.Move(live,hold);
                        if(legacyCorruption is "short" or "sha")
                        {
                            byte[] changed=await File.ReadAllBytesAsync(hold,ct);
                            Assert.True(changed.Length>1);
                            if(legacyCorruption=="short")changed=changed[..^1];
                            else changed[0]^=1;
                            try
                            {
                                alteredSha=Convert.ToHexString(SHA256.HashData(changed));
                                await using var output=new FileStream(live,FileMode.CreateNew,FileAccess.Write,FileShare.None);
                                await output.WriteAsync(changed,ct);output.Flush(flushToDisk:true);
                            }
                            finally{CryptographicOperations.ZeroMemory(changed);}
                        }
                        // Real existing V7 read should no longer produce its full
                        // plaintext SHA; the synthetic missing bytes are preserved.
                        var unavailable=await Record.ExceptionAsync(()=>VerifyV7Async(api,v7Volume,v7FileId!,v7Name,v7Master,v7Oracle,ct));
                        Assert.NotNull(unavailable);
                        Assert.Equal(removedSha,FileSha(hold));
                        var ns=await ListAsync();var entry=Assert.Single(ns.Entries,e=>e.RelativePath==name);
                        Assert.Equal(previous,entry.FileScope);
                        using var reader=await client.OpenVerifiedOwnerPinnedFileAsync(session,previous!,entry.VerifiedMetadata!,group!,ct);
                        Assert.Equal(SHA256.HashData(oracle),await HashAsync(reader,ct));
                        Console.WriteLine($"V8_R225_REAL_V7_REFERENCE_FAULT={legacyCorruption} V7_READ_FAILED V8_G2_FULL_SHA="+Convert.ToHexString(SHA256.HashData(oracle)));
                    }
                    if (interruptNow)
                    {
                        // All actual saves are acknowledged before asking the child
                        // to stop. Snapshot the exact authoritative logical state.
                        liveLogicalBefore = await V8LocalWriterAdmission.LogicalMixedRowsDigestForDatabaseAsync(layout.DatabasePath, ct);
                        await using var observer = V8LocalWriterAdmission.OpenDatabase(layout.DatabasePath, readOnly: true);
                        claimBefore = V8StandardLocalBindingGate.Encode(await observer.Set<V8LocalWriterAdmissionRecord>().AsNoTracking().SingleAsync(ct));
                    }
                    if (OperatingSystem.IsWindows())
                    {
                        await child.StandardInput.WriteLineAsync("CISTANAS_FIXTURE_STOP");
                        await child.StandardInput.FlushAsync(ct);
                    }
                    else
                    {
                        using var signal = Process.Start(new ProcessStartInfo("kill")
                            { ArgumentList = { "-TERM", child.Id.ToString(System.Globalization.CultureInfo.InvariantCulture) }, UseShellExecute = false })!;
                        await signal.WaitForExitAsync(ct); Assert.Equal(0, signal.ExitCode);
                    }
                    if (interruptNow)
                    {
                        // Interrupt only this synthetic child after its V8 receipt
                        // exists but before the legacy object is fully copied.
                        // Stock used a visible final directory; fixed code stages
                        // the entire mixed cut at a hidden sibling.
                        while (!child.HasExited && interruptedPath is null)
                        {
                            ct.ThrowIfCancellationRequested();
                            foreach (string dir in Directory.GetDirectories(backups).Where(p => !before.Contains(p)))
                            {
                                bool hidden = Path.GetFileName(dir).StartsWith(".v8-standard-pair-tmp-", StringComparison.Ordinal);
                                if (!hidden && Path.GetFileName(dir).StartsWith(".", StringComparison.Ordinal)) continue;
                                string candidate = hidden ? Path.Combine(dir, "pair") : dir;
                                if (!File.Exists(Path.Combine(candidate, V8QuiescedLocalPair.ReceiptFile))) continue;
                                string copied = Path.Combine(candidate, V8StandardLocalLegacySnapshot.ObjectsDirectory, interruptionObject);
                                if (File.Exists(copied) && new FileInfo(copied).Length >= interruptionBytes) continue;
                                if (failLegacyDestination)
                                {
                                    // A deterministic create-new destination conflict
                                    // inside only this incomplete synthetic backup.
                                    // Never overwrite an existing file or live object.
                                    string conflict = Path.Combine(candidate, V8StandardLocalLegacySnapshot.ObjectsDirectory);
                                    try
                                    {
                                        using var obstacle = new FileStream(conflict, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                                        obstacle.Write("synthetic backup destination conflict"u8);
                                        obstacle.Flush(flushToDisk: true);
                                    }
                                    catch (IOException) { continue; }
                                    catch (UnauthorizedAccessException) { continue; }
                                }
                                interruptedPath = candidate;
                                exposedFinal = !hidden;
                                break;
                            }
                            if (interruptedPath is null) await Task.Delay(1, ct);
                        }
                        Assert.NotNull(interruptedPath);
                        if (!failLegacyDestination)
                        {
                            Assert.False(child.HasExited, "the actual backup process must still be running at the selected boundary");
                            child.Kill(entireProcessTree: true);
                        }
                        await child.WaitForExitAsync(ct); child.WaitForExit();
                        Assert.NotEqual(0, child.ExitCode);
                        if (failLegacyDestination)
                            Console.WriteLine($"V8_STANDARD_MIXED_BACKUP_REAL_DESTINATION_FAILURE VISIBLE_FINAL={exposedFinal} LEGACY_COMPLETE=FALSE");
                        else
                            Console.WriteLine($"V8_STANDARD_MIXED_BACKUP_INTERRUPTED_REAL_PROCESS VISIBLE_FINAL={exposedFinal} LEGACY_COMPLETE=FALSE");
                    }
                    else
                    {
                        await child.WaitForExitAsync(ct); child.WaitForExit();
                        if(missingNow)
                        {
                            string[] fresh=Directory.GetDirectories(backups).Where(p=>!before.Contains(p)).ToArray();
                            foreach(var old in priorBackupInventory!) Assert.Equal(old.Value,PairInventory(old.Key));
                            await using var actualDb=V8LocalWriterAdmission.OpenDatabase(layout.DatabasePath,readOnly:true);
                            var claim=await actualDb.Set<V8LocalWriterAdmissionRecord>().AsNoTracking().SingleAsync(ct);
                            int incompletePublished=0;
                            foreach(string output in fresh)
                            {
                                string relative=Path.GetRelativePath(layout.LegacyRoot,removedLegacy!);
                                string copied=Path.Combine(output,V8StandardLocalLegacySnapshot.ObjectsDirectory,relative);
                                if(File.Exists(Path.Combine(output,V8QuiescedLocalPair.ReceiptFile))
                                    && (!File.Exists(copied) || FileSha(copied)!=removedSha))
                                    incompletePublished++;
                            }
                            Assert.Equal(removedSha,FileSha(heldLegacy!));
                            RestoreLegacyFault();
                            Console.WriteLine($"V8_R225_ACTUAL_STOP FAULT={legacyCorruption} EXIT={child.ExitCode} NEW_FINALS={fresh.Length} INCOMPLETE_PUBLISHED={incompletePublished} ACTIVE_WRITER={claim.WriterId.HasValue} PRIOR_PAIRS_UNCHANGED SOURCE_CHUNK_RESTORED");
                            Assert.True(child.ExitCode!=0 && fresh.Length==0 && claim.WriterId.HasValue,
                                "A missing referenced legacy chunk must not publish a closed verified mixed backup.");
                            return;
                        }
                        Assert.Equal(0, child.ExitCode);
                        if (OperatingSystem.IsWindows())
                            Assert.Contains(lines, line => line == "V8_STANDARD_WINDOWS_FIXTURE_GRACEFUL_STOP_REQUESTED");
                    }
                }
                finally
                {
                    if (!child.HasExited) { child.Kill(entireProcessTree: true); await child.WaitForExitAsync(); }
                    if(missingNow)RestoreLegacyFault();
                    if(logAudit)
                    {
                        child.WaitForExit();
                        Assert.All(auditMarkers, marker=>Assert.False(string.IsNullOrEmpty(marker)));
                        // Report only count and pass/fail, never print captured
                        // lines or markers even if the check fails.
                        var logLines=lines.ToArray();
                        Assert.NotEmpty(logLines);
                        Assert.False(logLines.Any(line=>auditMarkers.Any(secret=>line.Contains(secret,StringComparison.OrdinalIgnoreCase))),
                            "A synthetic secret marker appeared in server logs.");
                        Console.WriteLine($"V8_R345_SECRET_LOG_AUDIT PHASE={phase} LINES={logLines.Length} MARKERS={auditMarkers.Count} MATCHES=0");
                    }
                    else if (child.ExitCode != 0 || previous is null) Console.WriteLine(string.Join("\n", lines.TakeLast(30)));
                }
                if (interruptNow)
                {
                    // Prove the old completed pairs and current source state
                    // before asserting the publication invariant. On stock this
                    // final assertion fails without losing the earlier evidence.
                    Assert.NotNull(priorBackupInventory);
                    foreach (var prior in priorBackupInventory)
                        Assert.Equal(prior.Value, PairInventory(prior.Key));
                    Assert.Equal(interruptionSha, FileSha(interruptionPath));
                    Assert.Equal(liveLogicalBefore, await V8LocalWriterAdmission.LogicalMixedRowsDigestForDatabaseAsync(layout.DatabasePath, ct));
                    await using (var live = V8LocalWriterAdmission.OpenDatabase(layout.DatabasePath, readOnly: true))
                    {
                        var row = await live.Set<V8LocalWriterAdmissionRecord>().AsNoTracking().SingleAsync(ct);
                        Assert.NotNull(row.WriterId);
                        Assert.Equal(claimBefore, V8StandardLocalBindingGate.Encode(row));
                        Assert.True(Directory.Exists(layout.LegacyRoot) && Directory.Exists(layout.V8Root));
                        var stoppedLegacy = new LocalStorageProvider(layout.LegacyRoot, true);
                        var stoppedObjects = new LocalStorageProvider(layout.V8Root, true);
                        await Assert.ThrowsAsync<InvalidDataException>(() => V8StandardLocalBindingGate.InspectAsync(layout, stoppedLegacy, stoppedObjects, live, ct));
                    }
                    // Independently reconstruct current confirmed data from the
                    // now-stopped source without activating or releasing its fence.
                    string forensic = Path.Combine(root.FullName, "forensic-current-g2");
                    await V8QuiescedLocalPair.CopyAsync(layout.DatabasePath, layout.V8Root, forensic,
                        new(deployment, volume, 1, catalog), pin, ct);
                    await using var forensicDb = V8LocalWriterAdmission.Open(forensic, readOnly: true);
                    var forensicObjects = new LocalStorageProvider(Path.Combine(forensic, V8QuiescedLocalPair.ObjectsDirectory), true);
                    var row2 = await forensicDb.Set<V8FileDescriptorRecord>().AsNoTracking().SingleAsync(r => r.DeploymentId == deployment
                        && r.VolumeId == volume && r.FileId == previous!.File.FileId && r.KeyEpoch == 1 && r.Generation == 2, ct);
                    var receipt2 = await forensicDb.Set<V8SaveOperationReceipt>().AsNoTracking().SingleAsync(r => r.DeploymentId == deployment
                        && r.VolumeId == volume && r.FileId == previous!.File.FileId && r.CompletedGeneration == 2, ct);
                    var restored2 = Assert.IsType<V8SequentialCommitIntent>(await V8SequentialCommittedReadService.ValidateCommittedAsync(
                        forensicDb, row2, receipt2, previous!, pin, enrollment.Card, ct, allowNamed: true));
                    var metadata2 = Assert.IsType<byte[]>(V8ConferredFileVerification.VerifyMetadata(previous!, pin, enrollment.Card, restored2.OwnerProof, restored2.EncryptedMetadata));
                    var descriptor2 = V8ReadManifestCommitment.OpenVerifiedLayout(previous!, metadata2, restored2.Dek, group!,
                        restored2.Objects.Select(o => new V8PinnedChunkMetadata(o.Ordinal, 0, o.CiphertextSha256)).ToArray());
                    using var reader2 = V8PinnedFileReader.Open(previous!, descriptor2, group!, async (chunk, buffer, token) =>
                    {
                        byte[] body = Assert.IsType<byte[]>(await forensicObjects.ReadAsync(V8SequentialStagingService.ObjectKey(restored2.Reservation, chunk.Ordinal), token));
                        body.AsSpan().CopyTo(buffer.Span);
                        return new(chunk, body.Length);
                    }, ct);
                    byte[] actual2 = await HashAsync(reader2, ct);
                    Assert.Equal(SHA256.HashData(oracle), actual2);
                    int newFinals = Directory.GetDirectories(backups).Count(p => !before.Contains(p) && !Path.GetFileName(p).StartsWith(".", StringComparison.Ordinal));
                    Console.WriteLine($"V8_STANDARD_MIXED_BACKUP_INTERRUPTED_PRIOR_ALL_BYTES_UNCHANGED ACTIVE_REFUSED FORENSIC_G2_SHA={Convert.ToHexString(actual2)} INCOMPLETE_FINAL_PAIR_COUNT={newFinals}");
                    Assert.False(exposedFinal, "an incomplete mixed pair was visible at its final backup path");
                    Assert.Equal(0, newFinals);
                    return;
                }
                string pair = Assert.Single(Directory.GetDirectories(backups).Where(p => !before.Contains(p)));
                string copiedLegacy = Path.Combine(pair, V8StandardLocalLegacySnapshot.ObjectsDirectory);
                Assert.True(Directory.Exists(copiedLegacy));
                Assert.NotEmpty(Directory.EnumerateFiles(copiedLegacy, "*", SearchOption.AllDirectories));
                await using (var live = V8LocalWriterAdmission.OpenDatabase(layout.DatabasePath, readOnly: true))
                {
                    var row = await live.Set<V8LocalWriterAdmissionRecord>().AsNoTracking().SingleAsync(ct);
                    Assert.Null(row.WriterId); Assert.Equal(deployment, row.DeploymentId);
                }
                await using var restored = V8LocalWriterAdmission.Open(pair, readOnly: true);
                var copyStorage = new LocalStorageProvider(Path.Combine(pair, V8QuiescedLocalPair.ObjectsDirectory), true);
                if (v7Group)
                {
                    var copiedLegacyStore = new LocalStorageProvider(copiedLegacy, true);
                    // V7 group membership uses the legacy login name; V8 signatures
                    // use the distinct stable account ID of real initial setup.
                    Assert.True(await restored.Groups.AsNoTracking().AnyAsync(g => g.GroupName == v7GroupName && g.OwnerUser == loginName, ct));
                    var header = Assert.IsType<CistaNAS.Web.Volume.VolumeHeader>(await new VolumeMetadataStore(copiedLegacyStore).LoadAsync(v7Volume, ct));
                    Assert.True(header.RequiresV7GroupTransport && header.UsesChaCha20Chunks);
                    var catalogBytes = Assert.IsType<byte[]>(await copiedLegacyStore.ReadAsync(v7Volume + "/catalog-e2ee.json", ct));
                    var v7Catalog = Assert.IsType<CistaNAS.Web.Models.E2eeCatalog>(JsonSerializer.Deserialize<CistaNAS.Web.Models.E2eeCatalog>(
                        catalogBytes, new JsonSerializerOptions { PropertyNameCaseInsensitive = true }));
                    var v7Entry = v7Catalog.Files[v7FileId!];
                    Assert.False(v7Entry.UploadPending);
                    Assert.Equal(v7Name, E2eeCrypto.DecryptFilename(v7Entry.EncryptedName, v7Master));
                    await using var restoredV7 = new MemoryStream();
                    byte[]? v7Salt = null, v7Key = null;
                    try
                    {
                        for (int i = 0; i < v7Entry.ChunkCount; i++)
                        {
                            string objectId = v7Entry.ChunkObjectIds.Count > i && !string.IsNullOrEmpty(v7Entry.ChunkObjectIds[i])
                                ? v7Entry.ChunkObjectIds[i] : v7FileId!;
                            byte[] chunk = Assert.IsType<byte[]>(await new S3ChunkStore(copiedLegacyStore).ReadChunkAsync(v7Volume, objectId, i, ct));
                            if (i == 0) { v7Salt = chunk.AsSpan(0, 16).ToArray(); v7Key = E2eeCrypto.DeriveFileKey(v7Master, v7Salt); }
                            byte[] plain = E2eeCrypto.DecryptChunk(chunk, v7Key!, i, v7Salt!,
                                v7Entry.ChunkRevisions.Count > i ? v7Entry.ChunkRevisions[i] : 0, E2eeCrypto.ChunkAlgorithm(true));
                            await restoredV7.WriteAsync(plain, ct); CryptographicOperations.ZeroMemory(plain);
                        }
                        Assert.Equal(v7Oracle, restoredV7.ToArray());
                        Console.WriteLine($"V8_STANDARD_ORDINARY_V7_GROUP_INDEPENDENT PHASE={phase} FULL_SHA={Convert.ToHexString(SHA256.HashData(restoredV7.ToArray()))}");
                    }
                    finally { if (v7Key is not null) CryptographicOperations.ZeroMemory(v7Key); }
                }
                if (recipientControl)
                {
                    var recoveredIdentity = Assert.IsType<V8IdentityEnrollment>(
                        await new V8SigningIdentityRegistry(restored).ReadOwnAsync(deployment, otherOwner, ct));
                    Assert.Equal(recipientEnrollment!.Card.Fingerprint, recoveredIdentity.Card.Fingerprint);
                    var registry = new V8VolumeSlotRegistry(restored);
                    var registered = Assert.IsType<V8ReceiverSlotRegistration>(await registry.ReadOwnAsync(otherOwner, deployment, recipientSlot, ct));
                    Assert.Equal(slotEdit ? 3 : 1, registered.Policy.Generation);
                    byte[]? envelope = await registry.ReadEnvelopeAsync(deployment, otherOwner, recipientSlot, volume, 1, ct);
                    if (slotEdit)
                    {
                        var history = await restored.Set<V8SlotPolicyHistoryRecord>().AsNoTracking().SingleAsync(h => h.SlotId == recipientSlot, ct);
                        Assert.Equal(2, history.PolicyGeneration);
                    }
                    if (phase == 3)
                    {
                        Assert.Null(envelope);
                        Assert.Null(await registry.ReadBoundReceivedPolicyAsync(deployment, otherOwner, recipientSlot, volume, 1, ct));
                    }
                    else
                    {
                        var attachment = Assert.IsType<V8SignedOwnerAttachment>(JsonSerializer.Deserialize<V8SignedOwnerAttachment>(Assert.IsType<byte[]>(envelope)));
                        var bound = Assert.IsType<V8ReceiverSlotRegistration>(await registry.ReadBoundReceivedPolicyAsync(deployment,
                            otherOwner, recipientSlot, volume, 1, ct));
                        Assert.Equal(slotEdit ? 2 : 1, bound.Policy.Generation);
                        var shareScope = new V8SlotGroupKeyScope(deployment, recipientSlot, volume, owner, 1, bound.Policy.Generation,
                            V8SlotSignatures.GetPolicyDigest(bound.Policy));
                        byte[] recoveredGroup = V8SlotGroupKeyEnvelope.OpenForRecipient(slotSecret, shareScope, bound.Policy,
                            bound.PolicySignature, new(otherOwner, recoveredIdentity.Card.Fingerprint), recoveredIdentity.Card.SigningPublicKey,
                            bound.SlotEncryptionPublicKey, attachment.Attachment, attachment.Signature, enrollment.Card.SigningPublicKey);
                        try { Assert.Equal(group, recoveredGroup); }
                        finally { CryptographicOperations.ZeroMemory(recoveredGroup); }
                    }
                    var receiverCuts = new List<V8QuiescedLocalPair.VolumeCut> { new(new(deployment, volume, 1, catalog), pin) };
                    if (createSecondVolume)
                    {
                        receiverCuts.Add(new(new(deployment, secondVolume, 1, 1), pin));
                        Assert.Null(await registry.ReadEnvelopeAsync(deployment, otherOwner, recipientSlot, secondVolume, 1, ct));
                        Assert.False(await restored.Set<V8SlotVolume>().AnyAsync(v => v.SlotId == recipientSlot && v.VolumeId == secondVolume, ct));
                    }
                    Assert.Equal(new V8StoppedControlPlaneVerifier.Report(2, 1, phase == 3 ? 0 : 1, phase == 3 ? 1 : 0),
                        await V8StoppedControlPlaneVerifier.VerifyAsync(restored, receiverCuts,
                            TimeSpan.FromMinutes(1), ct, requireSignedVolumeCreationProofs: true));
                    if(androidSlotEdit)
                    {
                        Assert.NotNull(androidPolicySha);Assert.NotNull(androidKeySha);Assert.NotNull(androidSignatureSha);
                        // The Android edit is generation 2; the subsequent distinct
                        // active API edit creates generation 3 and retains generation 2.
                        // Inspect and independently verify the retained registration even
                        // after revocation, never use the historical record to grant access.
                        var historicalRecord = await restored.Set<V8SlotPolicyHistoryRecord>().AsNoTracking()
                            .SingleAsync(h => h.SlotId == recipientSlot && h.PolicyGeneration == 2, ct);
                        var androidRegistration = Assert.IsType<V8ReceiverSlotRegistration>(V8SlotPolicyHistoryCodec.DecodeVerified(
                            historicalRecord, deployment, recipientSlot, 2, androidPolicySha!, registered,
                            new(otherOwner,recoveredIdentity.Card.Fingerprint),recoveredIdentity.Card.SigningPublicKey));
                        Assert.Equal(3,registered.Policy.Generation);
                        Assert.Equal(2,androidRegistration.Policy.Generation);Assert.Equal(2,androidRegistration.Policy.MaxVolumes);
                        Assert.Equal(androidPolicySha,V8SlotSignatures.GetPolicyDigest(androidRegistration.Policy));
                        Assert.Equal(androidKeySha,SHA256.HashData(androidRegistration.SlotEncryptionPublicKey));
                        Assert.Equal(androidSignatureSha,SHA256.HashData(androidRegistration.PolicySignature));
                        Assert.True(V8SlotSignatures.VerifyPolicy(androidRegistration.Policy,androidRegistration.PolicySignature,new(otherOwner,recoveredIdentity.Card.Fingerprint),recoveredIdentity.Card.SigningPublicKey,deployment,recipientSlot,2));
                        Assert.NotNull(androidActivePolicySha);Assert.NotNull(androidActiveKeySha);Assert.NotNull(androidActiveSignatureSha);
                        Assert.Equal(1,registered.Policy.MaxVolumes);
                        Assert.Equal(androidActivePolicySha,V8SlotSignatures.GetPolicyDigest(registered.Policy));
                        Assert.Equal(androidActiveKeySha,SHA256.HashData(registered.SlotEncryptionPublicKey));
                        Assert.Equal(androidActiveSignatureSha,SHA256.HashData(registered.PolicySignature));
                        Assert.True(V8SlotSignatures.VerifyPolicy(registered.Policy,registered.PolicySignature,new(otherOwner,recoveredIdentity.Card.Fingerprint),recoveredIdentity.Card.SigningPublicKey,deployment,recipientSlot,3));
                        Console.WriteLine("V8_STANDARD_LOCAL_ANDROID_EDIT_INDEPENDENT_EXACT_SIGNED_POLICY");
                        Console.WriteLine("V8_STANDARD_LOCAL_ANDROID_ACTIVE_EDIT_INDEPENDENT_EXACT_CURRENT_AND_RETAINED_SIGNED_POLICIES");
                    }
                    Console.WriteLine($"V8_STANDARD_RECIPIENT_CONTROL_INDEPENDENT G{phase} SLOT_ENROLLMENT_VERIFIED REVOKED={phase == 3}");
                    if (vaultControl)
                    {
                        var report = await V8StoppedVaultVerifier.VerifyAsync(restored, deployment, ct);
                        Assert.Equal(new V8StoppedVaultVerifier.Report(1, phase == 2 ? 0 : 1, 1), report);
                        var savedVault = await restored.Set<V8PasswordVaultRecord>().AsNoTracking().SingleAsync(ct);
                        Assert.Equal(otherOwner, savedVault.AccountId); Assert.Equal(1, savedVault.Revision);
                        Assert.Equal(vaultEnvelopeSha, SHA256.HashData(savedVault.Envelope));
                        using var opened = V8PasswordVaultCodec.Open(deployment, otherOwner, savedVault.Revision, vaultPhrase, savedVault.Envelope);
                        byte[] slot = Assert.IsType<byte[]>(opened.CopySecret(V8VaultSecretKind.Slot, recipientSlot));
                        try { Assert.Equal(slotSecret, slot); } finally { CryptographicOperations.ZeroMemory(slot); }
                        Console.WriteLine($"V8_STANDARD_VAULT_INDEPENDENT G{phase} COMPLETE_ENVELOPE_SHA CONSENT_STATE_RETAINED MANUAL_UNLOCK");
                    }
                }
                var verifiedVolume = Assert.IsType<V8SignedOwnerVolumeBootstrap>(await new V8VolumeBootstrap(restored)
                    .ReadVerifiedCreationAsync(deployment, volume, pin, ct));
                using var localKey = V8OwnerPasswordBootstrap.Open(verifiedVolume.Proof.Scope, verifiedVolume.PasswordWrap, password);
                Assert.True(localKey.Borrow().SequenceEqual(group!));
                if (createSecondVolume)
                {
                    var secondProof = Assert.IsType<V8SignedOwnerVolumeBootstrap>(await new V8VolumeBootstrap(restored)
                        .ReadVerifiedCreationAsync(deployment, secondVolume, pin, ct));
                    using var secondKey = V8OwnerPasswordBootstrap.Open(secondProof.Proof.Scope, secondProof.PasswordWrap, secondPassword);
                    byte[] secondGroup = secondKey.Borrow().ToArray();
                    try
                    {
                        var secondReport = await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(restored, copyStorage,
                            new(deployment, secondVolume, 1, 1), pin, ct);
                        Assert.Equal(1, secondReport.CatalogRevision);
                        Assert.Equal(1, secondReport.Files);
                        var row = await restored.Set<V8FileDescriptorRecord>().AsNoTracking().SingleAsync(r =>
                            r.DeploymentId == deployment && r.VolumeId == secondVolume && r.FileId == secondFile!.File.FileId
                            && r.KeyEpoch == 1 && r.Generation == 1, ct);
                        var receipt = await restored.Set<V8SaveOperationReceipt>().AsNoTracking().SingleAsync(r =>
                            r.DeploymentId == deployment && r.VolumeId == secondVolume && r.FileId == secondFile!.File.FileId
                            && r.CompletedGeneration == 1, ct);
                        var saved = Assert.IsType<V8SequentialCommitIntent>(await V8SequentialCommittedReadService.ValidateCommittedAsync(
                            restored, row, receipt, secondFile!, pin, enrollment.Card, ct, allowNamed: true));
                        byte[] metadata = Assert.IsType<byte[]>(V8ConferredFileVerification.VerifyMetadata(secondFile!, pin,
                            enrollment.Card, saved.OwnerProof, saved.EncryptedMetadata));
                        var secondDescriptor = V8ReadManifestCommitment.OpenVerifiedLayout(secondFile!, metadata, saved.Dek, secondGroup,
                            saved.Objects.Select(o => new V8PinnedChunkMetadata(o.Ordinal, 0, o.CiphertextSha256)).ToArray());
                        using var restoredSecond = V8PinnedFileReader.Open(secondFile!, secondDescriptor, secondGroup, async (chunk, buffer, token) =>
                        {
                            byte[] body = Assert.IsType<byte[]>(await copyStorage.ReadAsync(V8SequentialStagingService.ObjectKey(saved.Reservation, chunk.Ordinal), token));
                            body.AsSpan().CopyTo(buffer.Span);
                            return new(chunk, body.Length);
                        }, ct);
                        Assert.Equal(SHA256.HashData(secondOracle), await HashAsync(restoredSecond, ct));
                        Console.WriteLine($"V8_STANDARD_ORDINARY_SIGNED_VOLUME_INDEPENDENT PHASE={phase} FULL_SHA={Convert.ToHexString(SHA256.HashData(secondOracle))}");
                    }
                    finally { CryptographicOperations.ZeroMemory(secondGroup); }
                }
                var restoredReport = await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(restored, copyStorage,
                    new(deployment, volume, 1, catalog), pin, ct);
                Assert.Equal(catalog, restoredReport.CatalogRevision);
                if (namespaceMutations && phase == 3)
                {
                    retainedCiphertextSet = restoredReport.ReferencedCiphertextSetSha256;
                    Assert.NotNull(retainedCiphertextSet);
                    retainedObjects = restoredReport.Objects;
                    Assert.True(retainedObjects > 0);
                }
                if (phase > 3)
                {
                    Assert.Empty(await restored.Set<V8NamespaceNodeRecord>().AsNoTracking().ToArrayAsync(ct));
                    Assert.Single(await restored.Set<V8NamespaceFileTombstoneRecord>().AsNoTracking().ToArrayAsync(ct));
                    Assert.Equal(retainedCiphertextSet, restoredReport.ReferencedCiphertextSetSha256);
                    Assert.Equal(retainedObjects, restoredReport.Objects);
                    Assert.Equal(new long?[] { 1, 2, 3 }, await restored.Set<V8SaveOperationReceipt>()
                        .AsNoTracking().Where(r => r.FileId == previous!.File.FileId).OrderBy(r => r.CompletedGeneration)
                        .Select(r => r.CompletedGeneration).ToArrayAsync(ct));
                    Console.WriteLine($"V8_STANDARD_ORDINARY_NAMESPACE_TERMINAL_INDEPENDENT_PAIR PHASE={phase} CATALOG={catalog} OBJECTS={retainedObjects} RETAINED_SET_SHA={retainedCiphertextSet} HIDDEN=1");
                    continue;
                }
                // The independently captured pair is opened read-only. The
                // ordinary live descriptor API takes a catalog writer fence,
                // so use the same exact offline validators used by paired
                // recovery rather than mutating a restored database.
                var restoredRow = await restored.Set<V8FileDescriptorRecord>().AsNoTracking().SingleAsync(r =>
                    r.DeploymentId == deployment && r.VolumeId == volume && r.FileId == previous!.File.FileId
                    && r.KeyEpoch == 1 && r.Generation == phase, ct);
                var restoredReceipt = await restored.Set<V8SaveOperationReceipt>().AsNoTracking().SingleAsync(r =>
                    r.DeploymentId == deployment && r.VolumeId == volume && r.FileId == previous!.File.FileId
                    && r.CompletedGeneration == phase, ct);
                V8AuthenticatedFileReadDescriptor descriptor;
                Func<int, string> key;
                if (phase < 3)
                {
                    var saved = Assert.IsType<V8SequentialCommitIntent>(await V8SequentialCommittedReadService.ValidateCommittedAsync(
                        restored, restoredRow, restoredReceipt, previous!, pin, enrollment.Card, ct, allowNamed: true));
                    byte[] metadata = Assert.IsType<byte[]>(V8ConferredFileVerification.VerifyMetadata(previous!, pin,
                        enrollment.Card, saved.OwnerProof, saved.EncryptedMetadata));
                    descriptor = V8ReadManifestCommitment.OpenVerifiedLayout(previous!, metadata, saved.Dek, group!,
                        saved.Objects.Select(o => new V8PinnedChunkMetadata(o.Ordinal, 0, o.CiphertextSha256)).ToArray());
                    key = i => V8SequentialStagingService.ObjectKey(saved.Reservation, i);
                }
                else
                {
                    var saved = Assert.IsType<V8DeltaCommitted>(await V8DeltaCommittedStore.ValidateCommittedAsync(restored, restoredRow, previous!, pin, ct));
                    byte[] metadata = Assert.IsType<byte[]>(V8ConferredFileVerification.VerifyMetadata(previous!, pin,
                        enrollment.Card, saved.Intent.OwnerProof, saved.Intent.EncryptedMetadata));
                    descriptor = V8ReadManifestCommitment.OpenVerifiedLayout(previous!, metadata, saved.Intent.Dek, group!,
                        saved.Objects.Select(o => new V8PinnedChunkMetadata(o.Ordinal, o.Revision, o.Sha256)).ToArray());
                    key = i => saved.Objects[i].Key;
                }
                using var restoredReader = V8PinnedFileReader.Open(previous!, descriptor, group!, async (chunk, buffer, token) =>
                {
                    byte[] body = Assert.IsType<byte[]>(await copyStorage.ReadAsync(key(chunk.Ordinal), token));
                    body.AsSpan().CopyTo(buffer.Span);
                    return new(chunk, body.Length);
                }, ct);
                byte[] actual = await HashAsync(restoredReader, ct);
                Assert.Equal(SHA256.HashData(oracle), actual);
                Assert.Equal(Enumerable.Range(1, phase).Select(n => (long?)n), await restored.Set<V8SaveOperationReceipt>()
                    .AsNoTracking().Where(r => r.FileId == previous!.File.FileId).OrderBy(r => r.CompletedGeneration)
                    .Select(r => r.CompletedGeneration).ToArrayAsync(ct));
                Console.WriteLine($"V8_STANDARD_ORDINARY_PROGRAM_INDEPENDENT_SHA GENERATION={phase} BYTES={oracle.Length} FULL_SHA={Convert.ToHexString(actual)}");
                if (doubleRestore && phase == 1)
                {
                    string[] originalInventory = PairInventory(pair);
                    var expectedCut = new V8ExpectedSnapshot(deployment, volume, 1, catalog);
                    string sourceDb = Path.Combine(pair, V8QuiescedLocalPair.DatabaseFile);
                    string sourceObjects = Path.Combine(pair, V8QuiescedLocalPair.ObjectsDirectory);
                    // Wrong deployment is never treated as an equivalent cut,
                    // and a missing ciphertext source is never a zero-byte file.
                    string wrongDeployment = Path.Combine(root.FullName, "restore-wrong-deployment");
                    await Assert.ThrowsAsync<InvalidDataException>(() => V8QuiescedLocalPair.CopyDedicatedWorkAsync(
                        sourceDb, sourceObjects, wrongDeployment, expectedCut with { DeploymentId = Guid.NewGuid() }, pin, ct));
                    Assert.False(Directory.Exists(wrongDeployment));
                    string emptySource = Path.Combine(root.FullName, "restore-empty-object-source");
                    Directory.CreateDirectory(emptySource);
                    string missingObjects = Path.Combine(root.FullName, "restore-missing-objects");
                    await Assert.ThrowsAsync<InvalidDataException>(() => V8QuiescedLocalPair.CopyDedicatedWorkAsync(
                        sourceDb, emptySource, missingObjects, expectedCut, pin, ct));
                    Assert.False(Directory.Exists(missingObjects));
                    Assert.Equal(originalInventory, PairInventory(pair));
                    Console.WriteLine("V8_STANDARD_RESTORE_WRONG_DEPLOYMENT_AND_MISSING_OBJECTS_REFUSED NO_FINAL_NO_SOURCE_CHANGE");
                    string destination1 = Path.Combine(root.FullName, "restore-work-first");
                    string destination2 = Path.Combine(root.FullName, "restore-work-second");
                    await V8QuiescedLocalPair.CopyDedicatedWorkAsync(sourceDb, sourceObjects, destination1, expectedCut, pin, ct);
                    string[] firstInventory = PairInventory(destination1);
                    await Assert.ThrowsAsync<ArgumentException>(() => V8QuiescedLocalPair.CopyDedicatedWorkAsync(
                        sourceDb, sourceObjects, destination1, expectedCut, pin, ct));
                    Assert.Equal(firstInventory, PairInventory(destination1));
                    await V8QuiescedLocalPair.CopyDedicatedWorkAsync(sourceDb, sourceObjects, destination2, expectedCut, pin, ct);
                    Assert.Equal(originalInventory, PairInventory(pair));
                    foreach (string destination in new[] { destination1, destination2 })
                    {
                        Assert.True(File.Exists(Path.Combine(destination, V8QuiescedLocalPair.DedicatedWorkMarker)));
                        await using var cloned = V8LocalWriterAdmission.Open(destination, readOnly: true);
                        var cloneObjects = new LocalStorageProvider(Path.Combine(destination, V8QuiescedLocalPair.ObjectsDirectory), true);
                        var c = await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(cloned, cloneObjects, expectedCut, pin, ct);
                        Assert.Equal(restoredReport.ReferencedCiphertextSetSha256, c.ReferencedCiphertextSetSha256);
                        Assert.Equal(1, c.Files); Assert.Equal(1, c.CatalogRevision);
                        Assert.Equal(previous!.File.FileId, (await cloned.Set<V8FileDescriptorRecord>().AsNoTracking().SingleAsync(ct)).FileId);
                        var cloneRow = await cloned.Set<V8FileDescriptorRecord>().AsNoTracking().SingleAsync(ct);
                        var cloneReceipt = await cloned.Set<V8SaveOperationReceipt>().AsNoTracking().SingleAsync(ct);
                        Assert.Equal(restoredReceipt.SaveId, cloneReceipt.SaveId);
                        var cloneCommit = Assert.IsType<V8SequentialCommitIntent>(await V8SequentialCommittedReadService.ValidateCommittedAsync(
                            cloned, cloneRow, cloneReceipt, previous, pin, enrollment.Card, ct, allowNamed: true));
                        byte[] cloneMetadata = Assert.IsType<byte[]>(V8ConferredFileVerification.VerifyMetadata(previous, pin,
                            enrollment.Card, cloneCommit.OwnerProof, cloneCommit.EncryptedMetadata));
                        var cloneDescriptor = V8ReadManifestCommitment.OpenVerifiedLayout(previous, cloneMetadata, cloneCommit.Dek, group!,
                            cloneCommit.Objects.Select(o => new V8PinnedChunkMetadata(o.Ordinal, 0, o.CiphertextSha256)).ToArray());
                        using var cloneReader = V8PinnedFileReader.Open(previous, cloneDescriptor, group!, async (chunk, buffer, token) =>
                        {
                            byte[] cloneBody = Assert.IsType<byte[]>(await cloneObjects.ReadAsync(V8SequentialStagingService.ObjectKey(cloneCommit.Reservation, chunk.Ordinal), token));
                            cloneBody.AsSpan().CopyTo(buffer.Span);
                            return new(chunk, cloneBody.Length);
                        }, ct);
                        Assert.Equal(SHA256.HashData(oracle), await HashAsync(cloneReader, ct));
                    }
                    Console.WriteLine($"V8_STANDARD_REPEAT_DEDICATED_RESTORE SAME_DESTINATION_REFUSED UNCHANGED TWO_INDEPENDENT_FULL_SHA={Convert.ToHexString(actual)} NO_DUPLICATE_ID");
                    return;
                }
            }
            Console.WriteLine(namespaceMutations
                ? "V8_STANDARD_ORDINARY_NAMESPACE_HTTPS_MOVE_RENAME_REMOVE_RESTART_INDEPENDENT_RETAINED_PAIR_LEGACY_FILE_PRESERVED"
                : raceCreation ? "V8_STANDARD_ORDINARY_SIGNED_VOLUME_CONCURRENT_WINNER_THREE_RESTARTS_INDEPENDENT_BOTH_VOLUMES"
                : createSecondVolume && v7Group ? "V8_STANDARD_ORDINARY_V7_GROUP_AND_SIGNED_SECOND_VOLUME_THREE_RESTARTS_INDEPENDENT_ALL_SHA"
                : createSecondVolume ? "V8_STANDARD_ORDINARY_SIGNED_SECOND_VOLUME_THREE_RESTARTS_INDEPENDENT_BOTH_VOLUMES"
                : v7Group ? "V8_STANDARD_ORDINARY_V7_GROUP_AND_V8_SAME_HTTPS_THREE_RESTARTS_INDEPENDENT_BOTH_SHA"
                : "V8_STANDARD_ORDINARY_PROGRAM_HTTPS_LOGIN_THREE_SAVES_THREE_RESTARTS_LEGACY_FILE_RETAINED");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(phrase); CryptographicOperations.ZeroMemory(password);
            CryptographicOperations.ZeroMemory(secondPassword);
            CryptographicOperations.ZeroMemory(recipientPhrase); CryptographicOperations.ZeroMemory(slotSecret); CryptographicOperations.ZeroMemory(vaultPhrase);
            if (group is not null) CryptographicOperations.ZeroMemory(group);
            CryptographicOperations.ZeroMemory(v7Master);
            root.Delete(recursive: true);
        }
    }

    private static async Task<(Guid Deployment, string Owner, V8IdentityEnrollment Enrollment, V8SlotSignerPin Pin, byte[] Group)>
        SetupByHttpsAsync(string program, V8StandardLocalStorageLayout layout, string backups, string login,
            string loginPassword, Guid volume, byte[] phrase, byte[] password, string certPath, string certPassword,
            Func<HttpClientHandler> trust, CancellationToken ct, bool scopedBrowserPrimitives)
    {
        Assert.False(Directory.Exists(layout.LegacyRoot));
        Assert.False(Directory.Exists(layout.V8Root));
        Assert.False(File.Exists(layout.DatabasePath));
        Guid deployment = Guid.Empty;
        string owner = "";
        V8IdentityEnrollment? enrollment = null;
        V8SlotSignerPin? pin = null;
        byte[]? group = null;
        for (int stage = 1; stage <= 2; stage++)
        {
            var portSelection = new TcpListener(IPAddress.Loopback, 0);
            portSelection.Start();
            int port = ((IPEndPoint)portSelection.LocalEndpoint).Port;
            portSelection.Stop();
            var config = new ProcessStartInfo("dotnet") { UseShellExecute = false, RedirectStandardOutput = true,
                RedirectStandardError = true, RedirectStandardInput = OperatingSystem.IsWindows(),
                CreateNoWindow = OperatingSystem.IsWindows(), WorkingDirectory = Path.GetDirectoryName(program)! };
            foreach (string environmentKey in config.Environment.Keys.Where(candidate => candidate.StartsWith("CistaNas__", StringComparison.OrdinalIgnoreCase)
                || candidate.StartsWith("ConnectionStrings__", StringComparison.OrdinalIgnoreCase)).ToArray())
                config.Environment.Remove(environmentKey);
            if (OperatingSystem.IsWindows())
                config.Environment["DOTNET_STARTUP_HOOKS"] = typeof(V8StandardLocalOrdinaryProgramTests).Assembly.Location;
            config.ArgumentList.Add(program);
            config.Environment["ASPNETCORE_ENVIRONMENT"] = "Production";
            config.Environment["DOTNET_ENVIRONMENT"] = "Production";
            config.Environment["ASPNETCORE_URLS"] = $"https://127.0.0.1:{port}";
            config.Environment["AllowedHosts"] = "127.0.0.1";
            config.Environment["CistaNas__Network__SchemeMode"] = "https-redirect";
            config.Environment["CistaNas__DataRoot"] = layout.LegacyRoot;
            config.Environment["CistaNas__Database__Provider"] = "sqlite";
            config.Environment["CistaNas__Database__ConnectionString"] = layout.DatabasePath;
            config.Environment["CistaNas__Storage__Provider"] = "local";
            config.Environment["CistaNas__Backup__Enabled"] = "false";
            config.Environment["CistaNas__Jwt__SigningKey"] = "synthetic-standard-program-jwt-fixture-over-32-bytes";
            config.Environment["CistaNas__V8__StandardLocal__BackupRoot"] = backups;
            const string prefix = "CistaNas__V8__StandardLocal__FirstSetup__";
            config.Environment[prefix + "Enabled"] = "true";
            config.Environment[prefix + "PreviousWritersStopped"] = "true";
            config.Environment[prefix + "ConfirmNewLocations"] = stage == 1 ? "true" : "false";
            config.Environment[prefix + "LoopbackPort"] = port.ToString(System.Globalization.CultureInfo.InvariantCulture);
            config.Environment[prefix + "CertificatePath"] = certPath;
            config.Environment[prefix + "CertificatePassword"] = certPassword;
            if (stage == 2)
            {
                config.Environment["CistaNas__V8__DeploymentId"] = deployment.ToString("D");
                config.Environment[prefix + "OwnerId"] = owner;
                config.Environment[prefix + "OwnerFingerprint"] = pin!.Fingerprint;
            }
            using var child = new Process { StartInfo = config, EnableRaisingEvents = true };
            var lines = new ConcurrentQueue<string>();
            var ready = new TaskCompletionSource<Uri>(TaskCreationOptions.RunContinuationsAsynchronously);
            void Receive(string? line)
            {
                if (line is null) return;
                lines.Enqueue(line);
                const string listening = "Now listening on: ";
                int i = line.IndexOf(listening, StringComparison.Ordinal);
                if (i >= 0 && Uri.TryCreate(line[(i + listening.Length)..].Trim(), UriKind.Absolute, out var origin)
                    && origin.Scheme == "https" && origin.Host == "127.0.0.1" && origin.Port == port)
                    ready.TrySetResult(origin);
            }
            child.OutputDataReceived += (_, e) => Receive(e.Data);
            child.ErrorDataReceived += (_, e) => Receive(e.Data);
            child.Exited += (_, _) => ready.TrySetException(new IOException("Setup Program exited before ready."));
            Assert.True(child.Start()); child.BeginOutputReadLine(); child.BeginErrorReadLine();
            try
            {
                Uri origin = await ready.Task.WaitAsync(TimeSpan.FromSeconds(90), ct);
                using var transport = new HttpClient(trust()) { BaseAddress = origin, Timeout = TimeSpan.FromSeconds(30) };
                using (var profile = await transport.GetAsync("/api/v8/browser-profile", ct))
                {
                    Assert.Equal(HttpStatusCode.NoContent, profile.StatusCode);
                    Assert.True(profile.Headers.CacheControl?.NoStore);
                    Assert.Equal("standard-local-first-setup-v1", Assert.Single(profile.Headers.GetValues("X-CistaNAS-V8-Browser-Profile")));
                    Assert.False(profile.Headers.Contains("X-CistaNAS-V8-Control-Plane"));
                }
                foreach (string excluded in new[] { "/volumes", "/v8-owner", "/v8-enrollment", "/settings", "/api/unknown", "/dav/unknown" })
                {
                    using var missing = await transport.GetAsync(excluded, ct);
                    Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);
                }
                if (stage == 1)
                {
                    using var setup = await transport.PostAsJsonAsync("/api/v1/auth/setup", new { username = login, password = loginPassword }, ct);
                    Assert.Equal(HttpStatusCode.OK, setup.StatusCode);
                }
                else
                {
                    using var setup = await transport.PostAsJsonAsync("/api/v1/auth/setup", new { username = login, password = loginPassword }, ct);
                    Assert.Contains(setup.StatusCode, new[] { HttpStatusCode.NotFound, HttpStatusCode.MethodNotAllowed });
                }
                var api = new CistaNasApiClient(transport);
                string token = await api.LoginAsync(login, loginPassword, ct);
                transport.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
                using var own = await transport.GetAsync("/api/v8/signing-identity", ct);
                Assert.Equal(HttpStatusCode.OK, own.StatusCode);
                Assert.Equal(V8StandardLocalFirstSetupServing.OwnerMode, Assert.Single(own.Headers.GetValues("X-CistaNAS-V8-Owner-Mode")));
                using var identityJson = JsonDocument.Parse(await own.Content.ReadAsByteArrayAsync(ct));
                Guid readDeployment = identityJson.RootElement.GetProperty("deploymentId").GetGuid();
                string readOwner = identityJson.RootElement.GetProperty("userId").GetString()!;
                Assert.Equal(JsonValueKind.Null, identityJson.RootElement.GetProperty("enrollment").ValueKind);
                using var setupClient = new CistaNasV8SigningIdentityClient(origin, token, trust());
                var setupState = Assert.IsType<V8OwnSigningIdentity>(await setupClient.GetOwnAsync(ct));
                Assert.True(setupClient.IsStandardLocalFirstSetupSession && setupClient.IsFirstOwnerCommissioningSession);
                Assert.False(setupClient.CanCreateSignedOwnerVolume); Assert.False(setupClient.CanUsePasswordVault);
                Assert.Equal(readDeployment, setupState.DeploymentId); Assert.Equal(readOwner, setupState.UserId);
                Assert.Null(setupState.Enrollment);
                using var standalone = await transport.PutAsJsonAsync("/api/v8/signing-identity", new { invalid = true }, ct);
                Assert.Contains(standalone.StatusCode, new[] { HttpStatusCode.NotFound, HttpStatusCode.MethodNotAllowed });
                using var legacyWrite = await transport.PostAsJsonAsync("/api/v1/volumes", new { name = "refused" }, ct);
                Assert.Contains(legacyWrite.StatusCode, new[] { HttpStatusCode.NotFound, HttpStatusCode.MethodNotAllowed });
                if (stage == 1)
                {
                    deployment = readDeployment; owner = readOwner;
                    Assert.NotEqual(Guid.Empty, deployment); Assert.False(string.IsNullOrWhiteSpace(owner));
                    // The authenticated client retains only its public draft and
                    // RAM-unlocked material while the operator confirms the pin.
                    if (scopedBrowserPrimitives)
                    {
                        byte[] salt = V8CommunicationIdentity.CreateSalt();
                        byte[] basis = Argon2idKdf.Derive(phrase, salt, timeCost: 4, memoryKiB: 65536, parallelism: 4, length: 32);
                        try { enrollment = setupClient.PrepareStandardFirstSetupEnrollmentFromArgonBase(setupState, basis, salt); }
                        finally { CryptographicOperations.ZeroMemory(basis); }
                    }
                    else enrollment = setupClient.PrepareStandardFirstSetupEnrollment(setupState, phrase);
                    pin = new(owner, enrollment.Card.Fingerprint);
                    await Assert.ThrowsAsync<NotSupportedException>(() => setupClient.PutOwnAsync(setupState, enrollment, ct));
                    using var denied = await transport.PutAsJsonAsync($"/api/v8/owner/volumes/{volume:D}/first-signed-creation", new { invalid = true }, ct);
                    Assert.Contains(denied.StatusCode, new[] { HttpStatusCode.NotFound, HttpStatusCode.MethodNotAllowed });
                }
                else
                {
                    Assert.Equal(deployment, readDeployment); Assert.Equal(owner, readOwner);
                    var scope = new V8OwnerBootstrapScope(deployment, volume, owner, 8, 1);
                    using var material = V8OwnerPasswordBootstrap.Create(scope, password);
                    var signed = V8CommunicationIdentity.SignOwnerVolumeCreation(phrase, enrollment!.Salt, 1, scope, pin!, material.PasswordWrap);
                    string route = $"/api/v8/owner/volumes/{volume:D}/first-signed-creation";
                    byte[] bad = signed.Proof.Signature.ToArray(); bad[0] ^= 1;
                    using var invalid = await transport.PutAsJsonAsync(route,
                        new { enrollment, volume = signed with { Proof = signed.Proof with { Signature = bad } } }, ct);
                    Assert.Equal(HttpStatusCode.BadRequest, invalid.StatusCode);
                    using (var observer = V8LocalWriterAdmission.OpenDatabase(layout.DatabasePath, readOnly: true))
                    {
                        Assert.Empty(await observer.V8SigningIdentities.AsNoTracking().ToArrayAsync(ct));
                        Assert.Empty(await observer.V8VolumeAuthorities.AsNoTracking().ToArrayAsync(ct));
                    }
                    Assert.Throws<InvalidDataException>(() => setupClient.PrepareStandardFirstSetupVolume(setupState,
                        deployment, new(owner, new string('A', 64)), enrollment, volume, password, phrase));
                    V8StandardFirstSetupDraft draft;
                    if (scopedBrowserPrimitives)
                    {
                        byte[] basis = Argon2idKdf.Derive(phrase, enrollment.Salt, timeCost: 4, memoryKiB: 65536, parallelism: 4, length: 32);
                        try
                        {
                            using var signer = V8CommunicationIdentity.CreateScopedSignerFromArgonBase(basis, enrollment.Salt,
                                enrollment.DerivationVersion, deployment, pin!);
                            Assert.Throws<InvalidDataException>(() => setupClient.PrepareStandardFirstSetupVolumeWithSigner(setupState,
                                deployment, new(owner, new string('A', 64)), enrollment, volume, material.PasswordWrap, signer));
                            draft = setupClient.PrepareStandardFirstSetupVolumeWithSigner(setupState, deployment, pin!,
                                enrollment, volume, material.PasswordWrap, signer);
                        }
                        finally { CryptographicOperations.ZeroMemory(basis); }
                    }
                    else draft = setupClient.PrepareStandardFirstSetupVolume(setupState, deployment, pin!, enrollment, volume, password, phrase);
                    Assert.Equal(V8OwnerVolumeCreation.Created, await setupClient.CreateStandardFirstSetupVolumeAsync(draft, ct));
                    Assert.Equal(V8OwnerVolumeCreation.AlreadyCreated, await setupClient.CreateStandardFirstSetupVolumeAsync(draft, ct));
                    using var readback = await transport.GetAsync(route, ct);
                    Assert.Equal(HttpStatusCode.OK, readback.StatusCode);
                    using var returned = JsonDocument.Parse(await readback.Content.ReadAsByteArrayAsync(ct));
                    var verified = Assert.IsType<V8SignedOwnerVolumeBootstrap>(returned.RootElement.GetProperty("volume")
                        .Deserialize<V8SignedOwnerVolumeBootstrap>(new JsonSerializerOptions(JsonSerializerDefaults.Web)));
                    using var opened = V8OwnerPasswordBootstrap.Open(scope, verified.PasswordWrap, password);
                    group = opened.Borrow().ToArray();
                    Console.WriteLine("V8_STANDARD_FIRST_SETUP_NATIVE_API_CLIENT_EXACT_SIGNED_READBACK_REPLAY_NO_STANDALONE_ENROLLMENT");
                }
                if (OperatingSystem.IsWindows())
                {
                    await child.StandardInput.WriteLineAsync("CISTANAS_FIXTURE_STOP");
                    await child.StandardInput.FlushAsync(ct);
                }
                else
                {
                    using var signal = Process.Start(new ProcessStartInfo("kill")
                        { ArgumentList = { "-TERM", child.Id.ToString(System.Globalization.CultureInfo.InvariantCulture) }, UseShellExecute = false })!;
                    await signal.WaitForExitAsync(ct); Assert.Equal(0, signal.ExitCode);
                }
                await child.WaitForExitAsync(ct); child.WaitForExit();
                Assert.Equal(0, child.ExitCode);
            }
            finally
            {
                if (!child.HasExited) { child.Kill(entireProcessTree: true); await child.WaitForExitAsync(); }
                if (child.ExitCode != 0) Console.WriteLine(string.Join("\n", lines.TakeLast(50)));
            }
            await using var stopped = V8LocalWriterAdmission.OpenDatabase(layout.DatabasePath, readOnly: true);
            var row = await stopped.Set<V8LocalWriterAdmissionRecord>().AsNoTracking().SingleAsync(ct);
            Assert.Null(row.WriterId); Assert.Equal(deployment, row.DeploymentId);
            Assert.True(V8StandardLocalSetupIntent.Exists(layout.LegacyRoot));
            if (stage == 1)
            {
                Assert.Empty(await stopped.V8SigningIdentities.AsNoTracking().ToArrayAsync(ct));
                Assert.Empty(await stopped.V8VolumeAuthorities.AsNoTracking().ToArrayAsync(ct));
                var preflightOptions = new CistaNasOptions { DataRoot = layout.LegacyRoot };
                preflightOptions.Jwt.SigningKey = "synthetic-standard-program-jwt-fixture-over-32-bytes";
                preflightOptions.Backup.Enabled = false;
                preflightOptions.Network.SchemeMode = "https-redirect";
                preflightOptions.V8.StandardLocal.BackupRoot = backups;
                var preflightConfig = new Microsoft.Extensions.Configuration.ConfigurationBuilder()
                    .AddInMemoryCollection(new Dictionary<string, string?> { ["AllowedHosts"] = "127.0.0.1" }).Build();
                await Assert.ThrowsAsync<InvalidDataException>(() => V8StandardLocalServing.TryPrepareBoundAsync(preflightConfig, preflightOptions, ct));
                var badPin = preflightOptions.V8.StandardLocal.FirstSetup;
                badPin.Enabled = true; badPin.PreviousWritersStopped = true; badPin.CertificatePath = certPath;
                badPin.CertificatePassword = certPassword; badPin.LoopbackPort = port;
                badPin.OwnerId = "not-the-created-account"; badPin.OwnerFingerprint = pin!.Fingerprint;
                var wrongOwner = await Assert.ThrowsAsync<InvalidDataException>(() => V8StandardLocalFirstSetupServing.TryPrepareAsync(preflightConfig, preflightOptions, ct));
                Assert.Contains("setup account or deployment differs", wrongOwner.Message, StringComparison.Ordinal);
                Assert.Equal(V8StandardLocalBindingGate.Encode(row), V8StandardLocalBindingGate.Encode(
                    await stopped.Set<V8LocalWriterAdmissionRecord>().AsNoTracking().SingleAsync(ct)));
                Console.WriteLine("V8_STANDARD_FIRST_SETUP_REAL_HTTPS_ACCOUNT_DRAFT_ONLY_CLOSED_EMPTY");
            }
        }
        string pair = Assert.Single(Directory.GetDirectories(backups));
        await using var restored = V8LocalWriterAdmission.Open(pair, readOnly: true);
        var original = Assert.IsType<V8SignedOwnerVolumeBootstrap>(await new V8VolumeBootstrap(restored).ReadVerifiedCreationAsync(deployment, volume, pin!, ct));
        using var unlocked = V8OwnerPasswordBootstrap.Open(original.Proof.Scope, original.PasswordWrap, password);
        Assert.True(unlocked.Borrow().SequenceEqual(group!));
        Console.WriteLine("V8_STANDARD_FIRST_SETUP_REAL_HTTPS_PINNED_ATOMIC_FIRST_VOLUME_REPLAY_INDEPENDENT_PAIR");
        return (deployment, owner, enrollment!, pin!, group!);
    }

    private static async Task<string> WriteV7Async(CistaNasApiClient api, string volume, string name,
        byte[] master, byte[] data, CancellationToken ct)
    {
        byte[] salt = RandomNumberGenerator.GetBytes(16), key = E2eeCrypto.DeriveFileKey(master, salt);
        const int chunkSize = 1048576;
        var chunks = new List<byte[]>();
        try
        {
            for (int ordinal = 0; ordinal < E2eeCrypto.ComputeChunkCount(data.Length, chunkSize); ordinal++)
            {
                int offset = ordinal * chunkSize;
                chunks.Add(E2eeCrypto.EncryptChunk(data.AsSpan(offset, Math.Min(chunkSize, data.Length - offset)).ToArray(),
                    key, ordinal, salt, ordinal == 0, algorithm: E2eeCrypto.ChunkAlgorithm(true)));
            }
        }
        finally { CryptographicOperations.ZeroMemory(key); }
        var (id, lease) = await api.CreateFileAsync(volume, E2eeCrypto.EncryptFilename(name, master),
            chunks.Sum(x => (long)x.Length), chunks.Count);
        try
        {
            foreach (var (chunk, index) in chunks.Select((b, i) => (b, i)))
                await api.UploadChunkAsync(volume, id, index, chunk, lease);
            var stage = await api.ListEntriesAsync(volume, ct);
            await api.FinalizeFileAsync(volume, id, chunks.Sum(x => (long)x.Length), lease, chunks.Count, stage.Revision);
            return id;
        }
        finally { await api.ReleaseWriteLeaseAsync(volume, id, lease); }
    }

    private static async Task ReplaceV7FirstChunkAsync(CistaNasApiClient api, string volume, string id,
        byte[] master, byte[] replacement, CancellationToken ct)
    {
        var before = Assert.Single((await api.ListEntriesAsync(volume, ct)).Files, x => x.FileId == id);
        var old = await api.DownloadChunkAsync(volume, id, 0, ct, contentGeneration: before.ContentGeneration);
        byte[] salt = old.Data.AsSpan(0, 16).ToArray(), key = E2eeCrypto.DeriveFileKey(master, salt);
        byte[] changed;
        try { changed = E2eeCrypto.EncryptChunk(replacement.AsSpan(0, 1048576).ToArray(), key, 0, salt, true,
            checked(old.Revision + 1), E2eeCrypto.ChunkAlgorithm(true)); }
        finally { CryptographicOperations.ZeroMemory(key); }
        Assert.Equal(old.Data.Length, changed.Length);
        string lease = await api.AcquireWriteLeaseAsync(volume, id);
        try
        {
            await api.UploadChunkAsync(volume, id, 0, changed, lease, replace: true, revision: old.Revision + 1);
            var stage = await api.ListEntriesAsync(volume, ct);
            await api.FinalizeFileAsync(volume, id, before.EncryptedLength, lease, before.ChunkCount, stage.Revision,
                expectedContentGeneration: before.ContentGeneration);
            var after = Assert.Single((await api.ListEntriesAsync(volume, ct)).Files, x => x.FileId == id);
            Assert.True(after.ContentGeneration > before.ContentGeneration);
        }
        finally { await api.ReleaseWriteLeaseAsync(volume, id, lease); }
    }

    private static async Task VerifyV7Async(CistaNasApiClient api, string volume, string id, string name,
        byte[] master, byte[] expected, CancellationToken ct)
    {
        var entry = Assert.Single((await api.ListEntriesAsync(volume, ct)).Files, x => x.FileId == id);
        Assert.Equal(name, E2eeCrypto.DecryptFilename(entry.EncryptedName, master));
        await using var output = new MemoryStream();
        byte[]? salt = null, key = null;
        try
        {
            for (int i = 0; i < entry.ChunkCount; i++)
            {
                var chunk = await api.DownloadChunkAsync(volume, id, i, ct, contentGeneration: entry.ContentGeneration);
                if (i == 0) { salt = chunk.Data.AsSpan(0, 16).ToArray(); key = E2eeCrypto.DeriveFileKey(master, salt); }
                byte[] plain = E2eeCrypto.DecryptChunk(chunk.Data, key!, i, salt!, chunk.Revision, E2eeCrypto.ChunkAlgorithm(true));
                await output.WriteAsync(plain, ct); CryptographicOperations.ZeroMemory(plain);
            }
            Assert.Equal(expected, output.ToArray());
        }
        finally { if (key is not null) CryptographicOperations.ZeroMemory(key); }

    }

    private static string FileSha(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        return Convert.ToHexString(SHA256.HashData(stream));
    }

    private static string[] PairInventory(string root)
        => Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories)
            .Where(p => !p.EndsWith("-shm", StringComparison.Ordinal) && !p.EndsWith("-wal", StringComparison.Ordinal))
            .Select(p => $"{Path.GetRelativePath(root, p)}:{new FileInfo(p).Length}:{FileSha(p)}")
            .Order(StringComparer.Ordinal).ToArray();

    private static async Task<byte[]> HashAsync(V8PinnedFileReader reader, CancellationToken ct)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] bytes = new byte[64 * 1024];
        try
        {
            for (long offset = 0; offset < reader.Length;)
            {
                int count = await reader.ReadAsync(offset, bytes, ct);
                Assert.True(count > 0); hash.AppendData(bytes.AsSpan(0, count)); offset += count;
            }
            return hash.GetHashAndReset();
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }
}
