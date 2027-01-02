using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore.Diagnostics;
using System.Data.Common;
using System.Data;
using Microsoft.Win32.SafeHandles;
using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;
using Xunit;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Services;
using CistaNAS.Web.Models;
using CistaNAS.Web.Api;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.Security;
using System.Security.Claims;
using System.Security.Cryptography.X509Certificates;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;

using CistaNAS.Client.Api;
using CistaNAS.FileSystem;
using CistaNAS.FileSystem.Fuse;

namespace CistaNAS.Tests;

public sealed class V8SameMountLinuxFactAttribute : FactAttribute
{
    public V8SameMountLinuxFactAttribute()
    {
        if (!OperatingSystem.IsLinux()) Skip = "Requires the Linux FUSE mount projection.";
    }
}

public sealed class V8NormalReadProgramFactAttribute : FactAttribute
{
    public V8NormalReadProgramFactAttribute()
    {
        if (!OperatingSystem.IsLinux() || string.IsNullOrEmpty(Environment.GetEnvironmentVariable("CISTANAS_QA_V8_PROGRAM_DLL")))
            Skip = "Requires stock Linux Program artifact for the independently restored normal read fixture.";
    }
}

public sealed partial class V8NamedSequentialOwnerReopenHttpsTests
{
    [Fact]
    public Task OwnerOrdinaryPinnedReopensNamedSequentialFileAfterRestart() => VerifyAsync(second: false);

    [Fact]
    public Task OwnerAndRecipientReopenLargeNamedSequentialFileAfterIndependentRestart()
        => VerifyAsync(second: false, largeSequential: true);

    [Fact] public Task OwnerAndRecipientReopenLargeDifferentialFileAfterIndependentRestart()
        => VerifyAsync(second: false, largeSequential: true, largeDifferential: true);
    [Fact] public Task OwnerAndRecipientReopenLargeOverlayFileAfterIndependentRestart()
        => VerifyAsync(second: false, largeSequential: true, largeDifferential: true, largeOverlay: true);
    [Fact] public Task OwnerAndRecipientReopenNestedHierarchyAfterIndependentRestart()
        => VerifyAsync(second: false, nestedHierarchy: true);

    [Fact] public Task AbandonedKnownLengthBeginRemainsChargedAndCannotSilentlyPublish()
        => VerifyAsync(second: false, abandonedSequential: true);

    [Fact] public Task OwnerAndRecipientReopenRepeatedFileMovesAfterIndependentRestart()
        => VerifyAsync(second: false, nestedHierarchy: true, hierarchyMoves: true);

    [Fact] public Task OwnerAndRecipientCannotReadNestedUnlinksAcrossGenerationsAfterIndependentRestart()
        => VerifyAsync(second: false, nestedHierarchy: true, hierarchyMoves: true, hierarchyUnlinks: true);

    [Fact] public Task OwnerAndRecipientReopenUnknownLengthInitialOverlayContinuationAfterIndependentRestart()
        => VerifyAsync(second: false, initialStream: true, initialOverlay: true, initialContinuation: true);

    [V8NormalReadProgramFact] public Task NormalProgramServesIndependentlyRestoredV8Pair()
        => VerifyAsync(second: false, initialStream: true, initialOverlay: true, initialSameMount: true, initialCloseOnly: true,
            resolvedStreams: true, normalReadProgram: true);

    [V8NormalReadProgramFact] public Task NormalHttpsWriterProgramEditsThenGracefullyReopensVerifiedG4()
        => VerifyAsync(second: false, initialStream: true, initialOverlay: true, initialSameMount: true, initialCloseOnly: true,
            resolvedStreams: true, normalHttpsWriterProgram: true, normalExpandedCapacity: true, nativeCrashReopen: true);

    [V8NormalReadProgramFact] public Task NormalLocalWriterProgramEditsThenGracefullyReopensVerifiedG4()
        => VerifyAsync(second: false, initialStream: true, initialOverlay: true, initialSameMount: true, initialCloseOnly: true,
            resolvedStreams: true, normalLocalWriterProgram: true);

    [V8SameMountLinuxFact] public Task StoppedV8LocalWriterAdmissionRequiresMatchingDurableClaimsAndDrain()
        => VerifyAsync(second: false, initialStream: true, initialOverlay: true, initialSameMount: true, initialCloseOnly: true,
            resolvedStreams: true, localWriterClaim: true);

    [V8SameMountLinuxFact] public Task NormalHttpsResolvedClientEditsG1G2G3WithoutPrivateFallback()
        => VerifyAsync(second: false, initialStream: true, initialOverlay: true, initialSameMount: true, initialCloseOnly: true,
            resolvedStreams: true, normalResolvedWire: true,
            sqliteReplayRisk: Environment.GetEnvironmentVariable("CISTANAS_QA_SQLITE_REPLAY") == "1");

    [V8SameMountLinuxFact] public Task OwnersResolveLiveInitialAndContinuationScopesThroughG3()
        => VerifyAsync(second: false, initialStream: true, initialOverlay: true, initialSameMount: true, initialCloseOnly: true, resolvedStreams: true);

    [V8SameMountLinuxFact] public Task OwnerAndRecipientReopenMultipleInitialOverlayFilesAfterIndependentRestart()
        => VerifyAsync(second: false, initialStream: true, initialOverlay: true, initialSameMount: true, initialCloseOnly: true, initialMultiOverlay: true);

    [V8SameMountLinuxFact] public Task OwnerAndRecipientReopenInitialOverlayCloseOnlyAfterIndependentRestart()
        => VerifyAsync(second: false, initialStream: true, initialOverlay: true, initialSameMount: true, initialCloseOnly: true);

    [V8SameMountLinuxFact] public Task OwnerAndRecipientReopenInitialOverlaySameHandleAfterIndependentRestart()
        => VerifyAsync(second: false, initialStream: true, initialOverlay: true, initialSameMount: true);

    [Fact] public Task OwnerAndRecipientReopenUnknownLengthInitialOverlayDeltaAfterIndependentRestart()
        => VerifyAsync(second: false, initialStream: true, initialOverlay: true, initialContinuation: true, initialDelta: true);

    [Fact] public Task OwnerAndRecipientReopenUnknownLengthInitialOverlayAfterIndependentRestart()
        => VerifyAsync(second: false, initialStream: true, initialOverlay: true);

    [Fact] public Task OwnerAndRecipientReopenTwoLargeInitialStreamsAfterIndependentRestart()
        => VerifyAsync(second: false, initialStream: true, multiInitial: true);

    [Fact] public Task OwnerAndRecipientReopenLargeInitialStreamDeltaAfterIndependentRestart()
        => VerifyAsync(second: false, initialStream: true, initialContinuation: true, initialDelta: true);

    [Fact] public Task OwnerAndRecipientReopenLargeInitialStreamContinuationAfterIndependentRestart()
        => VerifyAsync(second: false, initialStream: true, initialContinuation: true);

    [Fact] public Task OwnerAndRecipientReopenLargeNamedInitialStreamAfterIndependentRestart()
        => VerifyAsync(second: false, initialStream: true);

    [Fact] public Task OwnerAndRecipientReopenAtomicFileReplacementAfterIndependentRestart()
        => VerifyAsync(second: false, nestedHierarchy: true, hierarchyReplace: true);

    [Fact] public Task OwnerAndRecipientReopenMovedDirectoriesAndEmptyRemovalsAfterIndependentRestart()
        => VerifyAsync(second: false, nestedHierarchy: true, hierarchyDirectories: true);

    [Fact] public Task OwnerAndRecipientBootstrapFourNamedFilesAfterIndependentRestart()
        => VerifyAsync(second: false, bootstrapMulti: true);

    [Fact] public Task OwnerAndRecipientReopenTwoDifferentialFilesAfterIndependentRestart()
        => VerifyAsync(second: false, multiDifferential: true);

    [Fact] public Task OwnerAndRecipientReopenExpandedChangedFileAfterIndependentRestart()
        => VerifyAsync(second: false, largeSequential: true, largeDifferential: true, largeOverlay: true, expandedChanged: true);

    [Fact]
    public Task OwnerOrdinaryPinnedReopensSecondNamedSequentialFileAfterRestart() => VerifyAsync(second: true);

    [Fact]
    public Task OwnerOrdinaryPinnedReopensThirdNamedSequentialFileAfterRestart()
        => VerifyAsync(second: true, third: true);

    [Fact]
    public Task OwnerOrdinaryPinnedReopensBoundedRandomThirdFileAfterRestart()
        => VerifyAsync(second: true, randomSecond: true);

    [Fact]
    public Task OwnerAndRecipientPinnedReadDifferentialAfterIndependentRestart()
        => VerifyAsync(second: true, deltaSecond: true);

    [Fact]
    public Task OwnerAndRecipientCannotReadTerminalUnlinkedDifferentialAfterIndependentRestart()
        => VerifyAsync(second: true, deltaSecond: true, deltaUnlink: true);

    [Fact]
    public Task OwnerAndRecipientCannotReadRenamedThenUnlinkedDifferentialAfterIndependentRestart()
        => VerifyAsync(second: true, deltaSecond: true, deltaRename: true, deltaUnlink: true);

    [Fact]
    public Task OwnerAndRecipientReopenRenamedDifferentialAfterIndependentRestart()
        => VerifyAsync(second: true, deltaSecond: true, deltaRename: true);

    [Fact]
    public Task OwnerAndRecipientReopenDifferentialAppendAfterIndependentRestart()
        => VerifyAsync(second: true, deltaSecond: true, deltaAppend: true);

    [Fact]
    public async Task SequentialWriterDrainWaitsForEveryLeaseAndCannotReopen()
    {
        var gate = new V8SequentialWriterDrain();
        var first = Assert.IsAssignableFrom<IDisposable>(gate.TryEnter());
        var second = Assert.IsAssignableFrom<IDisposable>(gate.TryEnter());
        Task drained = gate.StopAndDrainAsync();
        Assert.False(drained.IsCompleted);
        Assert.Null(gate.TryEnter());
        using var cancelWait = new CancellationTokenSource();
        cancelWait.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => gate.StopAndDrainAsync(cancelWait.Token));
        Assert.Null(gate.TryEnter());
        first.Dispose();
        first.Dispose();
        Assert.False(drained.IsCompleted);
        second.Dispose();
        await drained.WaitAsync(TimeSpan.FromSeconds(5));
        await gate.StopAndDrainAsync();
        Assert.Null(gate.TryEnter());
    }

    [Fact]
    public Task ActiveProviderOperationFinishesBeforeStoppedWriterDrainCompletes()
        => VerifyAsync(second: false, drainPublication: true);

    [Fact]
    public Task StandaloneCliDiscoversNamedSequentialWriterAndReopensIndependentPair()
        => Environment.GetEnvironmentVariable("CISTANAS_QA_SEQ_CLI_DLL") is { Length: > 0 }
            ? VerifyAsync(second: false, standaloneCli: true) : Task.CompletedTask;

    private sealed record NormalGuiMountCase(Uri Origin, string UserName, string LoginPassword,
        V8OwnSigningIdentity Identity, Guid VolumeId, V8SlotSignerPin Pin, string RelativePath,
        byte[] VolumePassword, byte[] CommunicationPassword, byte[] Patch, int Offset, byte[] ExpectedSha,
        int Size, CancellationToken Stop);

    private sealed record NormalMobileStreamCase(Uri Origin, string Token, Guid Deployment, Guid Volume,
        V8SlotSignerPin Pin, byte[] VolumePassword, byte[] CommunicationPassword,
        Func<HttpMessageHandler> Transport, CancellationToken Stop);
    private sealed record NormalMobileStreamResult(string Name, V8PinnedReadScope Scope, byte[] Oracle);
    private sealed record NormalBrowserCase(Uri Origin, string UserName, string LoginPassword,
        Guid Deployment, Guid Volume, V8SlotSignerPin OwnerPin, byte[] VolumePassword, byte[] CommunicationPassword,
        string Name, byte[] Oracle, string ImageName, byte[] ImageOracle,
        string ReceiverName, V8SlotSignerPin ReceiverPin, Guid SlotId, byte[] SlotPassword, V8ContactIdentityCard OwnerCard,
        int Phase, CancellationToken Stop);

    private async Task VerifyAsync(bool second, bool drainPublication = false, bool third = false, bool standaloneCli = false, bool randomSecond = false, bool deltaSecond = false, bool deltaAppend = false, bool deltaRename = false, bool deltaUnlink = false, bool largeSequential = false, bool largeDifferential = false, bool largeOverlay = false, bool expandedChanged = false, bool multiDifferential = false, bool bootstrapMulti = false, bool nestedHierarchy = false, bool hierarchyMoves = false, bool abandonedSequential = false, bool hierarchyUnlinks = false, bool hierarchyDirectories = false, bool hierarchyReplace = false, bool initialStream = false, bool initialContinuation = false, bool initialDelta = false, bool multiInitial = false, bool initialOverlay = false, bool initialSameMount = false, bool initialCloseOnly = false, bool initialMultiOverlay = false, bool resolvedStreams = false, bool normalReadProgram = false, bool localWriterClaim = false, bool normalLocalWriterProgram = false, bool normalResolvedWire = false, bool normalHttpsWriterProgram = false, Func<NormalGuiMountCase, Task>? normalGui = null, Func<NormalMobileStreamCase, Task<NormalMobileStreamResult>>? normalMobile = null, bool normalExpandedCapacity = false, Func<NormalBrowserCase, Task>? normalBrowser = null, bool sqliteReplayRisk = false, bool nativeCrashReopen = false)
    {
        bool native = !drainPublication && !deltaSecond && Environment.GetEnvironmentVariable("CISTANAS_QA_SEQ_KERNEL") == "1";
        const string owner = "named-sequential-owner", receiver = "named-sequential-receiver", filename = "received-large.bin";
        const string fixturePassword = "Synthetic-seq-Pass-17!";
        const string browserImageName = "stock-normal-photo.png";
        const string browserMixedName = "native-after-browser-stream.bin";
        byte[] browserMixedOracle = normalBrowser is null ? [] : Enumerable.Range(0, 4099).Select(i => (byte)(i * 13 + 9)).ToArray();
        // Synthetic 601x601 still PNG, compressed to only a few KiB. Its
        // expanded RGBA exceeds 1 MiB, so the browser must refuse decode
        // at that configured cap before permitting it at 2 MiB.
        byte[] browserImage = normalBrowser is null ? [] : Convert.FromBase64String("iVBORw0KGgoAAAANSUhEUgAAAlkAAAJZCAIAAAAVmrcQAAAHL0lEQVR42u3VMQEAMAjAsDENCMO/CiSggotEQp9GZz0AOOxLAIAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAuCFEgDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQDghQB4oQQAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAeCEAXigBAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IAF4IgBdKAIAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAoAXAsCaAastBgZ5TCR5AAAAAElFTkSuQmCC");
        long length = largeSequential ? 96L * 1024 * 1024 + 37 : 5 * 1024 * 1024 + 19;
        const long nextLength = 5 * 1024 * 1024 + 37;
        var largeLimits = new V8SequentialWriteLimits(128L * 1024 * 1024, 160L * 1024 * 1024);
        string? finalByteMode = sqliteReplayRisk ? Environment.GetEnvironmentVariable("CISTANAS_QA_SQLITE_CAPACITY_LAST_BYTE") : null;
        V8SequentialWriteLimits? finalByteLimits = null;
        int spareCipherByte = 0;
        if (finalByteMode is not null)
        {
            Assert.True(OperatingSystem.IsLinux() && Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true"
                && Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted");
            Assert.True(finalByteMode is "0" or "1");
            spareCipherByte = int.Parse(finalByteMode, System.Globalization.CultureInfo.InvariantCulture);
            long cipher = E2eeCrypto.ComputeEncryptedLength(9L * 1024 * 1024 + 37, V8SequentialSavePreparation.PlainChunkLimit);
            finalByteLimits = new(V8SequentialSavePreparation.MaxPlainLength, checked(2 * cipher + spareCipherByte));
        }
        var backupBudget = largeSequential ? new V8PairVerificationBudget(128L * 1024 * 1024, TimeSpan.FromMinutes(5)) : null;
        long fourthLength = V8SequentialSavePreparation.MaxPlainLength;
        int overlayPages = expandedChanged ? 20 : 6;
        int changedTotal = largeOverlay ? overlayPages + 5 : 5;
        var largeDeltaLimits = new V8DeltaWriteLimits(100L * 1024 * 1024, 200, largeOverlay ? 24 : 0,
            expandedChanged ? 24 : V8DeltaSavePreparation.DefaultChangedChunks);
        long finalLength = largeDifferential ? length + 4 : deltaSecond ? 17L * 1024 * 1024 + 37 : third ? fourthLength : second ? nextLength : length;
        Guid deployment = Guid.NewGuid(), volume = Guid.NewGuid(), slot = Guid.NewGuid();
        var root = Directory.CreateTempSubdirectory("qa-named-sequential-receiver-");
        string? dbFullRoot = sqliteReplayRisk ? Environment.GetEnvironmentVariable("CISTANAS_QA_SQLITE_DB_FULL_ROOT") : null;
        var dbFullFault = dbFullRoot is null ? null : new SqliteDbFullFault(dbFullRoot);
        string sourceDatabasePath = dbFullFault is null ? Path.Combine(root.FullName, "src.sqlite") : dbFullFault.DatabasePath;
        bool sqlitePostCommitDisconnect = sqliteReplayRisk && Environment.GetEnvironmentVariable("CISTANAS_QA_SQLITE_DB_POSTCOMMIT") == "1";
        var sqliteCommitDisconnect = sqliteReplayRisk && (sqlitePostCommitDisconnect || Environment.GetEnvironmentVariable("CISTANAS_QA_SQLITE_DB_DISCONNECT") == "1")
            ? new SqliteCommitConnectionDisconnect(sqlitePostCommitDisconnect) : null;
        var sqliteReadOnlyFault = sqliteReplayRisk && Environment.GetEnvironmentVariable("CISTANAS_QA_SQLITE_DB_READ_ONLY") == "1"
            ? new SqliteReadOnlyFixture() : null;
        var sqliteLockFault = sqliteReplayRisk && Environment.GetEnvironmentVariable("CISTANAS_QA_SQLITE_DB_LOCK") == "1"
            ? new SqliteReadOnlyFixture() : null;
        string fixtureCa = Path.Combine(root.FullName, "private-cli-fixture-ca.pem");
        using var cert = normalGui is not null
            ? X509CertificateLoader.LoadPkcs12FromFile(Environment.GetEnvironmentVariable("CISTANAS_QA_V8_GUI_WRITER_TLS_PFX")
                ?? throw new InvalidOperationException("Missing isolated GUI writer fixture certificate."), "")
            : standaloneCli || ((normalReadProgram || normalLocalWriterProgram || normalHttpsWriterProgram) && native)
                ? CreateStandaloneCliCertificate(fixtureCa) : CreateHttpsCertificate();
        using var login = new CancellationTokenSource();
        byte[] jwtKey = RandomNumberGenerator.GetBytes(32), phrase = "synthetic sequential owner"u8.ToArray(),
            receiverPhrase = "synthetic sequential receiver"u8.ToArray(),
            slotPass = "synthetic slot unlock"u8.ToArray(), volumePass = "synthetic volume unlock"u8.ToArray();
        var storage = new LocalStorageProvider(Path.Combine(root.FullName, "objects"), enableImmutableCreate: true);
        var ownerEnrollment = V8CommunicationIdentity.CreateEnrollment(phrase, V8CommunicationIdentity.CreateSalt(), 1, deployment, owner);
        var receiverEnrollment = V8CommunicationIdentity.CreateEnrollment(receiverPhrase, V8CommunicationIdentity.CreateSalt(), 1, deployment, receiver);
        var ownerPin = new V8SlotSignerPin(owner, ownerEnrollment.Card.Fingerprint);
        var recipientPin = new V8SlotSignerPin(receiver, receiverEnrollment.Card.Fingerprint);
        var slotSalt = V8SlotIdentity.CreateSalt();
        byte[] slotKey = V8SlotIdentity.DerivePublicKey(slotPass, slotSalt, 1, slot, receiver);
        var policy = new V8SlotPolicy(deployment, slot, receiver, SHA256.HashData(slotKey), slotSalt, 1, 1, 1, [ownerPin]);
        var expectedKey = new V8SlotGroupKeyScope(deployment, slot, volume, owner, 1, 1, V8SlotSignatures.GetPolicyDigest(policy));
        var slotProof = V8CommunicationIdentity.SignPolicy(receiverPhrase, receiverEnrollment.Salt, 1,
            deployment, recipientPin, policy);
        var registration = new V8ReceiverSlotRegistration(policy, slotProof.Signature, slotKey, slotProof.UserSet);
        try
        {
            V8PinnedReadScope expected;
            var bootstrapNames = new Dictionary<string, (V8PinnedReadScope Scope, byte[] Data)>(StringComparer.Ordinal);
            string firstReceiverToken;
            V8NamespaceMutation originalName;
            V8NamespaceMutation? renamedName = null;
            string restoredFilename = filename;
            byte[]? unlinkedMetadata = null;
            long firstCut = 0, finalCut = 0;
            V8AuthenticatedNamespaceRecord? originalRenameProof = null, renamedProof = null;
            {
                await using var server = BuildHttps();
                await using (var setup = server.Services.CreateAsyncScope())
                {
                    var db = setup.ServiceProvider.GetRequiredService<AppDbContext>();
                    await db.Database.MigrateAsync();
                    var users = setup.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
                    Assert.True((await users.CreateAsync(new() { Id = owner, UserName = owner }, fixturePassword)).Succeeded);
                    Assert.True((await users.CreateAsync(new() { Id = receiver, UserName = receiver }, fixturePassword)).Succeeded);
                    var enroll = setup.ServiceProvider.GetRequiredService<V8SigningIdentityRegistry>();
                    Assert.Equal(V8EnrollmentResult.Created, await enroll.RegisterOwnAsync(deployment, owner, ownerEnrollment, default));
                    Assert.Equal(V8EnrollmentResult.Created, await enroll.RegisterOwnAsync(deployment, receiver, receiverEnrollment, default));
                }
                await server.StartAsync();
                firstReceiverToken = await LoginAsync(server, receiver);
                using (var installingClient = new CistaNasV8SigningIdentityClient(Origin(server), firstReceiverToken, TrustLoopback()))
                {
                    var scope = installingClient.BindReceiverSlots(Assert.IsType<V8OwnSigningIdentity>(await installingClient.GetOwnAsync()),
                        deployment, recipientPin);
                    Assert.Equal(V8ReceiverSlotCreation.Created, await installingClient.CreateReceiverSlotAsync(scope, registration));
                } // Receiver has no client running while owner creates, updates, and shares.
                using var ownerClient = new CistaNasV8SigningIdentityClient(Origin(server), await LoginAsync(server, owner), TrustLoopback());
                var ownerSession = ownerClient.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await ownerClient.GetOwnAsync()),
                    deployment, ownerPin);
                var create = ownerClient.PrepareOwnerVolume(ownerSession, volume, volumePass);
                Assert.Equal(V8OwnerVolumeCreation.Created, await ownerClient.CreateOwnerVolumeAsync(ownerSession, create));
                var state = Assert.IsType<V8OwnOwnerVolume>(await ownerClient.ReadOwnOwnerVolumeAsync(ownerSession, volume));
                using var groupKey = V8OwnerPasswordBootstrap.Open(state.Scope, state.PasswordWrap, volumePass);
                byte[] group = groupKey.Borrow().ToArray();
                try
                {
                    using var initial = new GeneratedBytes(4133);
                    var draft = await ownerClient.PrepareNamedOwnerRootFileAsync(ownerSession, state, filename,
                        initial, initial.Length, volumePass, phrase, login.Token, chunkSize: 4096);
                    await ownerClient.BeginOwnerFileSaveAsync(ownerSession, draft, login.Token);
                    for (int ordinal = 0; ordinal < draft.ChunkCount; ordinal++)
                        await ownerClient.StageOwnerFileChunkAsync(ownerSession, draft, ordinal, login.Token);
                    Assert.Equal(1, (await ownerClient.CommitOwnerFileSaveAsync(ownerSession, draft, login.Token)).Generation);
                    var initialListing = Assert.IsType<V8VerifiedNamespace>(await ownerClient.ListVerifiedOwnerNamespaceAsync(
                        ownerSession, ownerEnrollment.Card, volume, 1, group, login.Token));
                    originalName = Assert.IsType<V8AuthenticatedNamespaceRecord>(Assert.Single(initialListing.Entries).AuthenticatedName).Mutation;
                    expected = new(draft.File, 2);
                    if (bootstrapMulti)
                    {
                        bootstrapNames.Add(filename, (new(draft.File, 1), MakeBytes(4133)));
                        foreach (var (name, bytes) in new[] { ("boot-b.bin", 8193), ("boot-c.bin", 12289), ("boot-e.bin", 16385) })
                        {
                            byte[] data = MakeBytes(bytes);
                            using var input = new MemoryStream(data, writable: false);
                            var namedDraft = await ownerClient.PrepareNamedOwnerRootFileAsync(ownerSession, state, name,
                                input, bytes, volumePass, phrase, login.Token, chunkSize: 8192);
                            await ownerClient.BeginOwnerFileSaveAsync(ownerSession, namedDraft, login.Token);
                            for (int ordinal = 0; ordinal < namedDraft.ChunkCount; ordinal++)
                                await ownerClient.StageOwnerFileChunkAsync(ownerSession, namedDraft, ordinal, login.Token);
                            Assert.Equal(1, (await ownerClient.CommitOwnerFileSaveAsync(ownerSession, namedDraft, login.Token)).Generation);
                            bootstrapNames.Add(name, (new(namedDraft.File, 1), data));
                        }
                    }
                    if (bootstrapMulti || nestedHierarchy || initialStream)
                    {
                        var target = Assert.IsType<CistaNasV8SigningIdentityClient.V8VerifiedShareTarget>(
                            await ownerClient.ReadShareTargetAsync(ownerSession, slot, recipientPin));
                        var delivery = ownerClient.PreparePasswordOwnerDelivery(ownerSession, volume, state, target, volumePass, phrase, login.Token);
                        Assert.Equal(V8OwnerDeliveryResult.Shared, await ownerClient.SendOwnerDeliveryAsync(ownerSession, delivery));
                    }
                }
                finally { CryptographicOperations.ZeroMemory(group); }
            }
            if (initialStream)
            {
                await VerifyInitialStreamAsync(new(expected.File, 1));
                return;
            }
            if (abandonedSequential)
            {
                await VerifyAbandonedSequentialAsync(expected);
                return;
            }
            if (nestedHierarchy)
            {
                await VerifyHierarchyAsync(new(expected.File, 1));
                return;
            }
            if (bootstrapMulti)
            {
                await VerifyBootstrapAsync(bootstrapNames);
                return;
            }
            {
                // Only the exact named file and prior generation are configured;
                // the live owner client chooses save ID and length after listener startup.
                var writerDrain = new V8SequentialWriterDrain();
                var delayedProvider = drainPublication ? new DelayedFinalizeReadStorage(storage) : null;
                await using var writing = BuildHttps(expected, writerDrain: writerDrain, sequentialObjects: delayedProvider);
                await writing.StartAsync();
                using var wire = new LoseNamedFinalize(TrustLoopback(), dropAck: !drainPublication);
                using var ownerClient = new CistaNasV8SigningIdentityClient(Origin(writing), await LoginAsync(writing, owner), wire);
                var ownerSession = ownerClient.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await ownerClient.GetOwnAsync()),
                    deployment, ownerPin);
                var state = Assert.IsType<V8OwnOwnerVolume>(await ownerClient.ReadOwnOwnerVolumeAsync(ownerSession, volume));
                using var groupKey = V8OwnerPasswordBootstrap.Open(state.Scope, state.PasswordWrap, volumePass);
                byte[] group = groupKey.Borrow().ToArray();
                Guid operation = Guid.NewGuid();
                try
                {
                    // The provider-drain variant stops *all* V8 mutation
                    // bindings during finalize. Establish the recipient's share
                    // first so later readback uses that existing signed delivery.
                    if (drainPublication)
                    {
                        var beforeTarget = Assert.IsType<CistaNasV8SigningIdentityClient.V8VerifiedShareTarget>(
                            await ownerClient.ReadShareTargetAsync(ownerSession, slot, recipientPin));
                        var beforeDelivery = ownerClient.PreparePasswordOwnerDelivery(ownerSession, volume, state,
                            beforeTarget, volumePass, phrase, login.Token);
                        Assert.Equal(V8OwnerDeliveryResult.Shared, await ownerClient.SendOwnerDeliveryAsync(ownerSession, beforeDelivery));
                    }
                    if (largeSequential)
                    {
                        var capability = Assert.IsType<V8PrivateSequentialCapability>(await ownerClient.ReadPrivateNamedSequentialWriteCapabilityAsync(ownerSession, volume, login.Token));
                        Assert.Equal(expected, capability.Target);
                        Assert.Equal(largeLimits.MaxPlainLength, capability.MaxPlainLength);
                        await using var blocked = Open();
                        var defaultDenied = new V8SequentialReservation(expected, Guid.NewGuid(), length, V8SequentialSavePreparation.PlainChunkLimit);
                        await Assert.ThrowsAsync<InvalidDataException>(() => new V8SequentialStagingService(blocked, storage, owner).CreateAsync(defaultDenied, login.Token));
                        Assert.Empty(await blocked.Set<V8SequentialAdmissionRecord>().ToArrayAsync(login.Token));
                    }
                    if (standaloneCli)
                        await RunStandaloneCliMountAsync(Origin(writing), writable: true, length, write: true);
                    else if (native)
                        await NativeSequentialWriteAsync(ownerClient, ownerSession, state, ownerEnrollment.Card, filename,
                            expected, operation, volumePass, phrase, length, wire, login.Token);
                    else
                    {
                        using var next = new GeneratedBytes(length);
                        var pending = ownerClient.ReplacePrivateSequentialOwnerFileAsync(ownerSession, expected, operation,
                            length, next, group, phrase, login.Token);
                        if (delayedProvider is not null)
                        {
                            Task? draining = null;
                            try
                            {
                                await delayedProvider.Entered.WaitAsync(TimeSpan.FromSeconds(30), login.Token);
                                draining = writerDrain.StopAndDrainAsync(login.Token);
                                Assert.False(draining.IsCompleted);
                                Assert.False(pending.IsCompleted);
                                // The old generation is still authoritative while the
                                // real finalize waits on its deliberately delayed
                                // provider read. New mutations cannot enter.
                                using var http = new HttpClient(TrustLoopback()) { BaseAddress = Origin(writing) };
                                http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", await LoginAsync(writing, owner));
                                Guid declinedSave = Guid.NewGuid();
                                using var refused = await http.PostAsJsonAsync(V8SequentialReplacementHttp.Route + "/begin",
                                    new V8SequentialReservation(expected, declinedSave, length,
                                        V8SequentialSavePreparation.PlainChunkLimit), login.Token);
                                Assert.Equal(HttpStatusCode.ServiceUnavailable, refused.StatusCode);
                                using var capability = new HttpRequestMessage(HttpMethod.Head, "/api/v8/owner/volumes/named-file-save-capability");
                                using var capabilityResult = await http.SendAsync(capability, login.Token);
                                Assert.Equal(HttpStatusCode.ServiceUnavailable, capabilityResult.StatusCode);
                                using var ownerMutation = await http.PutAsJsonAsync($"/api/v8/owner/volumes/{Guid.NewGuid():D}",
                                    new V8OwnerVolumeEndpoints.CreateOwnerVolume(state.PasswordWrap), login.Token);
                                Assert.Equal(HttpStatusCode.ServiceUnavailable, ownerMutation.StatusCode);
                                await using var before = Open();
                                Assert.NotNull(await new V8FileDescriptorStore(before).ReadCommittedOwnAsync(
                                    expected.File, owner, 1, login.Token));
                                Assert.Equal(1, await before.Set<V8SaveOperationReceipt>().CountAsync());
                                Assert.False(await before.Set<V8SequentialAdmissionRecord>().AnyAsync(a => a.SaveId == declinedSave));
                                Assert.False(draining.IsCompleted);
                            }
                            finally { delayedProvider.Release(); }
                            Assert.Equal(expected, await pending);
                            await draining!.WaitAsync(TimeSpan.FromSeconds(30), login.Token);
                            Console.WriteLine("V8_SEQ_WRITER_DRAIN_ACTIVE_PROVIDER WAITED OLD_VISIBLE NEW_BEGIN=503 FINAL_COMMITTED");
                        }
                        else Assert.Equal(expected, await pending);
                    }
                    if (!standaloneCli)
                    {
                        Assert.Equal(largeSequential ? 97 : 6, wire.Stages);
                        Assert.Equal(drainPublication ? 1 : 2, wire.FinalSuccesses);
                        Assert.Equal(drainPublication ? 0 : 1, wire.Dropped);
                        Assert.InRange(wire.MaxStageBody, 1024 * 1024, 1024 * 1024 + 44);
                    }
                    var persisted = Assert.IsType<V8VerifiedNamespace>(await ownerClient.ListVerifiedOwnerNamespaceAsync(
                        ownerSession, ownerEnrollment.Card, volume, 1, group, login.Token));
                    firstCut = finalCut = persisted.CatalogRevision;
                    var item = Assert.Single(persisted.Entries);
                    Assert.Equal(expected, item.FileScope);
                    Assert.Equal(originalName, Assert.IsType<V8AuthenticatedNamespaceRecord>(item.AuthenticatedName).Mutation);
                    await using var durable = Open();
                    var receipts = await durable.Set<V8SaveOperationReceipt>().AsNoTracking().ToArrayAsync();
                    Assert.Equal(2, receipts.Length);
                    Assert.Equal(originalName.OperationId, Assert.Single(receipts.Where(r => r.CompletedGeneration == 1)).SaveId);
                    var committed = Assert.Single(receipts.Where(r => r.CompletedGeneration == 2));
                    if (standaloneCli) Assert.NotEqual(Guid.Empty, committed.SaveId);
                    else Assert.Equal(operation, committed.SaveId);
                    if (!drainPublication)
                    {
                        var target = Assert.IsType<CistaNasV8SigningIdentityClient.V8VerifiedShareTarget>(
                            await ownerClient.ReadShareTargetAsync(ownerSession, slot, recipientPin));
                        var delivery = ownerClient.PreparePasswordOwnerDelivery(ownerSession, volume, state, target,
                            volumePass, phrase, login.Token);
                        Assert.Equal(V8OwnerDeliveryResult.Shared, await ownerClient.SendOwnerDeliveryAsync(ownerSession, delivery));
                    }
                    await VerifyClosedWriterAsync(writing, writerDrain, expected, length, receipts.Length,
                        ownerClient, ownerSession, state, group);
                }
                finally { CryptographicOperations.ZeroMemory(group); }
            }
            if (multiDifferential)
            {
                await VerifyTwoFilesAsync(expected);
                return;
            }
            if (largeDifferential)
            {
                var g3 = new V8PinnedReadScope(expected.File, 3);
                var writerDrain = new V8SequentialWriterDrain();
                // The exact G2 source is independently saved before the new writer.
                var priorPair = Path.Combine(root.FullName, "verified-large-delta-g2");
                var priorReport = await CaptureStoppedPairAsync(priorPair, firstCut);
                Assert.Equal(97, priorReport.Objects);
                await using var writing = BuildHttps(g3, writerDrain: writerDrain);
                await writing.StartAsync();
                using var wire = new LoseNamedFinalize(TrustLoopback());
                using var ownerClient = new CistaNasV8SigningIdentityClient(Origin(writing), await LoginAsync(writing, owner), wire);
                var ownerSession = ownerClient.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await ownerClient.GetOwnAsync()), deployment, ownerPin);
                var state = Assert.IsType<V8OwnOwnerVolume>(await ownerClient.ReadOwnOwnerVolumeAsync(ownerSession, volume));
                using var groupKey = V8OwnerPasswordBootstrap.Open(state.Scope, state.PasswordWrap, volumePass);
                byte[] group = groupKey.Borrow().ToArray();
                try
                {
                    await using (var denied = Open())
                    {
                        var baseline = Assert.IsType<V8SequentialCommitIntent>(
                            await new V8SequentialCommittedReadService(denied).DescribeNamedOwnAsync(expected, ownerPin, login.Token));
                        var plan = V8DeltaSavePreparation.CreateDraftPlan(g3, baseline.Reservation.SaveId, Guid.NewGuid(),
                            length, length, [79, 80], V8DeltaSavePreparation.MaxSupportedLength);
                        Assert.Contains("logical capacity", (await Assert.ThrowsAsync<InvalidDataException>(() => new V8DeltaCommittedStore(denied, storage, ownerPin).BeginDraftAsync(plan, login.Token))).Message);
                        Assert.Empty(await denied.Set<V8DeltaDraftRecord>().ToArrayAsync());
                    }
                    if (expandedChanged)
                    {
                        wire.HideChangedCapability = true;
                        var legacy = Assert.IsType<V8PrivateDifferentialWriteCapability>(
                            await ownerClient.ReadPrivateDifferentialWriteCapabilityAsync(ownerSession, volume, login.Token));
                        Assert.Equal(V8PrivateDifferentialHttp.CapabilityVersion, legacy.Protocol);
                        Assert.Equal(16, legacy.MaxChangedChunks);
                        wire.HideChangedCapability = false;
                        var current = Assert.IsType<V8PrivateDifferentialWriteCapability>(
                            await ownerClient.ReadPrivateDifferentialWriteCapabilityAsync(ownerSession, volume, login.Token));
                        Assert.Equal(V8PrivateDifferentialHttp.ChangedCapabilityVersion, current.Protocol);
                        Assert.Equal(24, current.MaxChangedChunks);
                        Console.WriteLine("V8_DELTA_CHANGED_CAPABILITY_V2_FALLBACK16_V3_EXPLICIT24");
                    }
                    async Task CheckPendingOverlayAsync()
                    {
                        await using var check = Open();
                        var pending = await check.Set<V8DeltaOverlayPageRecord>().ToArrayAsync(login.Token);
                        Assert.True(pending.Length >= 3);
                        Assert.All(pending, p => Assert.False(p.Completed));
                        Assert.Equal(2L, (await check.V8VolumeAuthorities.AsNoTracking().SingleAsync()).CatalogRevision);
                        Assert.Empty(await check.Set<V8DeltaAdmissionRecord>().ToArrayAsync());
                        var denied = V8DeltaSavePreparation.CreateDraftPlan(g3, pending[0].BaselineSaveId, Guid.NewGuid(),
                            length, length, [0], largeDeltaLimits.MaxPlainLength);
                        Assert.Contains("Another overlay", (await Assert.ThrowsAsync<InvalidDataException>(() =>
                            new V8DeltaCommittedStore(check, storage, ownerPin, largeDeltaLimits).BeginDraftAsync(denied, login.Token))).Message);
                        await Assert.ThrowsAsync<InvalidDataException>(() => V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(check, storage,
                            new(deployment, volume, 1, firstCut), ownerPin, login.Token, backupBudget));
                        var ordinary = Assert.IsType<V8VerifiedNamespace>(await ownerClient.ListVerifiedOwnerNamespaceAsync(ownerSession,
                            ownerEnrollment.Card, volume, 1, group, login.Token));
                        var oldEntry = Assert.Single(ordinary.Entries);
                        Assert.Equal(expected, oldEntry.FileScope);
                        using (var original = await ownerClient.OpenVerifiedOwnerPinnedFileAsync(ownerSession, expected,
                            oldEntry.VerifiedMetadata!, group, login.Token))
                        {
                            byte[] observed = new byte[4];
                            Assert.Equal(4, await original.ReadAsync(OverlayRewriteOffset, observed, login.Token));
                            Assert.Equal(Enumerable.Range(0, 4).Select(i => unchecked((byte)((OverlayRewriteOffset + i) * 53 + 11))), observed);
                        }
                        var candidate = pending[0];
                        using var receiverHttp = new HttpClient(TrustLoopback()) { BaseAddress = Origin(writing) };
                        receiverHttp.DefaultRequestHeaders.Authorization = new("Bearer", await LoginAsync(writing, receiver));
                        using var unauth = new HttpRequestMessage(HttpMethod.Get, V8PrivateDifferentialHttp.Route
                            + $"/overlay/3/{candidate.BaselineSaveId:N}/{candidate.SaveId:N}/{candidate.CandidateId:N}/{candidate.Ordinal}");
                        unauth.Headers.Add(V8PrivateDifferentialHttp.HashHeader, Convert.ToHexString(candidate.CiphertextSha256));
                        using var refused = await receiverHttp.SendAsync(unauth, login.Token);
                        Assert.Equal(HttpStatusCode.NotFound, refused.StatusCode);
                        Console.WriteLine("V8_DELTA_OVERLAY_PENDING_G2_VISIBLE OTHER_SAVE_PAIR_DENIED RECEIVER_DENIED");
                    }
                    if (OperatingSystem.IsLinux())
                        await LargeDeltaRandomLifecycleAsync(ownerClient, ownerSession, state, ownerEnrollment.Card, filename,
                            g3, volumePass, phrase, length, finalLength, wire, login.Token, native, largeOverlay,
                            largeOverlay ? CheckPendingOverlayAsync : null, expandedChanged);
                    else
                    {
                        // Other platforms exercise the real streaming client and HTTPS;
                        // they do not claim a native FUSE driver.
                        long shortened = 96L * 1024 * 1024 - 17;
                        foreach (var step in new[] { (Target: g3, Length: shortened, Changed: largeOverlay ? Enumerable.Range(10, overlayPages).Concat(new[] { 79, 80, 95 }).ToArray() : new[] { 79, 80, 95 }),
                            (Target: new V8PinnedReadScope(g3.File, 4), Length: finalLength, Changed: new[] { 95, 96 }) })
                        {
                            var before = Assert.IsType<V8VerifiedNamespace>(await ownerClient.ListVerifiedOwnerNamespaceAsync(ownerSession,
                                ownerEnrollment.Card, volume, 1, group, login.Token));
                            var beforeEntry = Assert.Single(before.Entries);
                            Assert.Equal(step.Target.ContentGeneration - 1, beforeEntry.FileScope!.ContentGeneration);
                            Guid operation = Guid.NewGuid();
                            if (largeOverlay && step.Target == g3)
                            {
                                var capability = Assert.IsType<V8PrivateDifferentialWriteCapability>(
                                    await ownerClient.ReadPrivateDifferentialWriteCapabilityAsync(ownerSession, volume, login.Token));
                                using var overlay = await ownerClient.OpenPrivateOverlaySessionAsync(ownerSession, beforeEntry,
                                    capability, operation, group, login.Token, login.Token);
                                var staged = new Dictionary<int, V8PrivateOverlayPageHandle>();
                                for (int ordinal = 10; ordinal < 10 + overlayPages; ordinal++)
                                {
                                    byte[] page = new byte[1024 * 1024];
                                    Array.Fill(page, (byte)(0xA0 + ordinal));
                                    staged[ordinal] = await overlay.StageAsync(ordinal, page, login.Token);
                                }
                                byte[] oldPage = await overlay.ReadAsync(staged[10], login.Token);
                                OverlayRewrite.CopyTo(oldPage, 123);
                                staged[10] = await overlay.StageAsync(10, oldPage, login.Token);
                                CryptographicOperations.ZeroMemory(oldPage);
                                await CheckPendingOverlayAsync();
                                Assert.Equal(step.Target, await ownerClient.ReplacePrivateDifferentialOwnerFileAsync(ownerSession,
                                    beforeEntry, step.Target, operation, step.Length, step.Changed, async (ordinal, count, token) =>
                                    {
                                        if (staged.TryGetValue(ordinal, out var page))
                                        {
                                            Assert.Equal(1024 * 1024, count);
                                            return await overlay.ReadAsync(page, token);
                                        }
                                        return await GenerateLargeChunk(ordinal, count, token);
                                    }, group, phrase, login.Token, login.Token));
                            }
                            else Assert.Equal(step.Target, await ownerClient.ReplacePrivateDifferentialOwnerFileAsync(ownerSession,
                                beforeEntry, step.Target, operation, step.Length, step.Changed, GenerateLargeChunk, group, phrase,
                                login.Token, login.Token));
                        }
                        Assert.Equal(changedTotal + wire.DraftStageDropped, wire.DeltaStages);
                        Assert.Equal(2 + wire.DraftFinalDropped, wire.DeltaFinalSuccesses);
                    }
                    ValueTask<byte[]> GenerateLargeChunk(int ordinal, int count, CancellationToken token)
                    {
                        token.ThrowIfCancellationRequested();
                        var bytes = new byte[count];
                        long start = (long)ordinal * 1024 * 1024;
                        for (int i = 0; i < count; i++) bytes[i] = unchecked((byte)((start + i) * 53 + 11));
                        if (largeOverlay) ApplyOverlayFixturePattern(start, bytes, expandedChanged);
                        for (int i = 0; i < LargeDeltaPatch.Length; i++)
                            if (LargeDeltaPatchOffset + i >= start && LargeDeltaPatchOffset + i < start + count)
                                bytes[LargeDeltaPatchOffset + i - start] = LargeDeltaPatch[i];
                        return ValueTask.FromResult(bytes);
                    }
                    expected = new(expected.File, 4);
                    var listing = Assert.IsType<V8VerifiedNamespace>(await ownerClient.ListVerifiedOwnerNamespaceAsync(ownerSession,
                        ownerEnrollment.Card, volume, 1, group, login.Token));
                    var item = Assert.Single(listing.Entries);
                    Assert.Equal(expected, item.FileScope);
                    finalCut = listing.CatalogRevision;
                    Assert.Equal(4, finalCut);
                    await using var durable = Open();
                    var anchors = await durable.Set<V8DeltaAdmissionRecord>().OrderBy(a => a.ExpectedGeneration).ToArrayAsync();
                    Assert.Equal(2, anchors.Length);
                    Assert.All(anchors, a => Assert.True(a.Committed));
                    var rows = await durable.Set<V8DeltaChunkRecord>().ToArrayAsync();
                    Assert.Equal(193, rows.Length);
                    Assert.Equal(largeOverlay ? Enumerable.Range(10, overlayPages).Concat(new[] { 79, 80, 95 }).ToArray() : new[] { 79, 80, 95 }, rows.Where(a => a.SaveId == anchors[0].SaveId && a.OriginKind == 2).Select(a => a.Ordinal).Order());
                    Assert.Equal(new[] { 95, 96 }, rows.Where(a => a.SaveId == anchors[1].SaveId && a.OriginKind == 2).Select(a => a.Ordinal).Order());
                    long retainedBytes = anchors.Sum(a => a.ReservedCiphertextBytes);
                    var overRows = V8DeltaSavePreparation.CreateDraftPlan(new(expected.File, 5), anchors[1].SaveId, Guid.NewGuid(),
                        finalLength, finalLength, [0], V8DeltaSavePreparation.MaxSupportedLength);
                    Assert.Contains("manifest row budget", (await Assert.ThrowsAsync<InvalidDataException>(() => new V8DeltaCommittedStore(durable, storage, ownerPin, largeDeltaLimits).BeginDraftAsync(overRows, login.Token))).Message);
                    Assert.Empty(await durable.Set<V8DeltaDraftRecord>().ToArrayAsync());
                    Assert.Equal(retainedBytes, await durable.Set<V8DeltaAdmissionRecord>().SumAsync(a => a.ReservedCiphertextBytes));
                    await writerDrain.StopAndDrainAsync(login.Token);
                    await using var prior = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>()
                        .UseSqlite($"Data Source={Path.Combine(priorPair, V8QuiescedLocalPair.DatabaseFile)};Mode=ReadOnly;Pooling=False").Options);
                    var priorObjects = new LocalStorageProvider(Path.Combine(priorPair, V8QuiescedLocalPair.ObjectsDirectory));
                    Assert.Equal(priorReport, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(prior, priorObjects,
                        new(deployment, volume, 1, firstCut), ownerPin, login.Token, backupBudget));
                    if (largeOverlay)
                    {
                        var candidates = await durable.Set<V8DeltaOverlayPageRecord>().ToArrayAsync();
                        Assert.Equal(wire.OverlayStages - wire.OverlayStageDropped, candidates.Length);
                        Assert.True(candidates.Length >= 3);
                        Assert.All(candidates, c => { Assert.True(c.Completed); Assert.Equal(anchors[0].SaveId, c.SaveId); });
                        Assert.True(wire.OverlayExactStageRetry);
                        Console.WriteLine($"V8_DELTA_OVERLAY_RETAINED_CANDIDATES COUNT={candidates.Length} NO_CREDIT ROWS=193 CHANGED={changedTotal} PRIOR_G2_VERIFIED");
                    }
                    else Console.WriteLine("V8_DELTA_LARGE_G4_RETAINED_HISTORY ROWS=193 CHANGED=5 DEFAULT_AND_ROW_QUOTA_DENIED PRIOR_G2_VERIFIED");
                }
                finally { CryptographicOperations.ZeroMemory(group); }
            }
            string? previousPair = null;
            V8PairedSnapshotReport? previousReport = null;
            if (second)
            {
                // The first writer host is disposed and the shared writer
                // fence already drained. Retain a separate verified G2 pair
                // before reopening the original source for the next save.
                previousPair = Path.Combine(root.FullName, "verified-g2-pair");
                previousReport = await CaptureStoppedPairAsync(previousPair, firstCut);
                Console.WriteLine($"V8_SEQ_STOPPED_PAIRED_CAPTURE GENERATION=2 CUT={firstCut} OBJECTS={previousReport.Objects}");
                // A second fresh listener grants only the exact next named generation;
                // the offline recipient's existing delivery remains unchanged.
                var g3 = new V8PinnedReadScope(expected.File, 3);
                var writerDrain = new V8SequentialWriterDrain();
                await using var writing = BuildHttps(g3, enableSecondNamedReplacement: true, writerDrain: writerDrain);
                await writing.StartAsync();
                using var wire = new LoseNamedFinalize(TrustLoopback());
                using var ownerClient = new CistaNasV8SigningIdentityClient(Origin(writing), await LoginAsync(writing, owner), wire);
                var ownerSession = ownerClient.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await ownerClient.GetOwnAsync()),
                    deployment, ownerPin);
                var state = Assert.IsType<V8OwnOwnerVolume>(await ownerClient.ReadOwnOwnerVolumeAsync(ownerSession, volume));
                using var groupKey = V8OwnerPasswordBootstrap.Open(state.Scope, state.PasswordWrap, volumePass);
                byte[] group = groupKey.Borrow().ToArray();
                Guid operation = Guid.NewGuid();
                try
                {
                    if (deltaSecond)
                    {
                        var (layout, baselineId) = await ReadCurrentBaselineAsync(expected);
                        int[] changed = new[] { 1 }.Concat(Enumerable.Range(5, V8DeltaSavePreparation.ChunkCount(finalLength) - 5)).ToArray();
                        using var draft = await V8DeltaSavePreparation.PrepareAsync(layout, baselineId, operation,
                            finalLength, changed, Generate, group, ownerPin, phrase, ownerEnrollment.Salt, 1, login.Token);

                        var initialPlan = V8DeltaSavePreparation.CreateDraftPlan(draft.Intent.Target, baselineId, operation,
                            layout.PlaintextLength, finalLength, changed);
                        // An authenticated receiver and a different selected file
                        // cannot use the private owner binding. These are synthetic
                        // isolated fixture principals, not production accounts.
                        using (var receiverHttp = new HttpClient(TrustLoopback()) { BaseAddress = Origin(writing) })
                        {
                            receiverHttp.DefaultRequestHeaders.Authorization = new("Bearer", await LoginAsync(writing, receiver));
                            using var body = new ByteArrayContent(JsonSerializer.SerializeToUtf8Bytes(draft.Intent, new JsonSerializerOptions(JsonSerializerDefaults.Web)));
                            body.Headers.ContentType = new("application/json");
                            using var denied = await receiverHttp.PostAsync(V8PrivateDifferentialHttp.Route + "/begin", body, login.Token);
                            Assert.Equal(HttpStatusCode.NotFound, denied.StatusCode);
                            using var planBody = new ByteArrayContent(JsonSerializer.SerializeToUtf8Bytes(initialPlan,
                                new JsonSerializerOptions(JsonSerializerDefaults.Web)));
                            planBody.Headers.ContentType = new("application/json");
                            using var draftDenied = await receiverHttp.PostAsync(V8PrivateDifferentialHttp.Route + "/draft/begin",
                                planBody, login.Token);
                            Assert.Equal(HttpStatusCode.NotFound, draftDenied.StatusCode);
                        }
                        using (var otherHttp = new HttpClient(TrustLoopback()) { BaseAddress = Origin(writing) })
                        {
                            otherHttp.DefaultRequestHeaders.Authorization = new("Bearer", await LoginAsync(writing, owner));
                            var firstChunk = draft.Intent.Chunks.First(c => c.Changed);
                            using (var early = new ByteArrayContent(draft.ChangedCiphertext[firstChunk.Ordinal]))
                            {
                                early.Headers.ContentType = new("application/octet-stream");
                                using var unadmitted = await otherHttp.PostAsync(
                                    V8PrivateDifferentialHttp.Route + $"/stage/3/{draft.Intent.SaveId:N}/{firstChunk.Ordinal}", early, login.Token);
                                Assert.Equal(HttpStatusCode.NotFound, unadmitted.StatusCode);
                            }
                            using (var earlyDraft = new HttpRequestMessage(HttpMethod.Post,
                                V8PrivateDifferentialHttp.Route + $"/draft/stage/3/{draft.Intent.SaveId:N}/{firstChunk.Ordinal}/{firstChunk.Revision}"))
                            {
                                earlyDraft.Content = new ByteArrayContent(draft.ChangedCiphertext[firstChunk.Ordinal]);
                                earlyDraft.Content.Headers.ContentType = new("application/octet-stream");
                                earlyDraft.Headers.Add(V8PrivateDifferentialHttp.HashHeader, firstChunk.CiphertextSha256);
                                using var unadmitted = await otherHttp.SendAsync(earlyDraft, login.Token);
                                Assert.Equal(HttpStatusCode.Conflict, unadmitted.StatusCode);
                            }
                            using (var unreservedFinal = new ByteArrayContent(JsonSerializer.SerializeToUtf8Bytes(draft.Intent,
                                new JsonSerializerOptions(JsonSerializerDefaults.Web))))
                            {
                                unreservedFinal.Headers.ContentType = new("application/json");
                                using var conflict = await otherHttp.PostAsync(V8PrivateDifferentialHttp.Route + "/draft/final",
                                    unreservedFinal, login.Token);
                                Assert.Equal(HttpStatusCode.Conflict, conflict.StatusCode);
                            }
                            using (var unreservedCompact = new ByteArrayContent(JsonSerializer.SerializeToUtf8Bytes(
                                V8DeltaDraftFinalHeader.FromIntent(draft.Intent), new JsonSerializerOptions(JsonSerializerDefaults.Web))))
                            {
                                unreservedCompact.Headers.ContentType = new("application/json");
                                using var conflict = await otherHttp.PostAsync(V8PrivateDifferentialHttp.Route + "/draft/final-compact",
                                    unreservedCompact, login.Token);
                                Assert.Equal(HttpStatusCode.Conflict, conflict.StatusCode);
                            }
                            using (var duplicateProperty = new StringContent("{\"saveId\":\"00000000-0000-0000-0000-000000000000\",\"saveId\":\"00000000-0000-0000-0000-000000000000\"}",
                                    System.Text.Encoding.UTF8, "application/json"))
                            {
                                using var malformed = await otherHttp.PostAsync(V8PrivateDifferentialHttp.Route + "/begin", duplicateProperty, login.Token);
                                Assert.Equal(HttpStatusCode.Conflict, malformed.StatusCode);
                            }
                            var other = draft.Intent with { Target = new(draft.Intent.Target.File with { FileId = Guid.NewGuid() }, 3) };
                            using var body = new ByteArrayContent(JsonSerializer.SerializeToUtf8Bytes(other, new JsonSerializerOptions(JsonSerializerDefaults.Web)));
                            body.Headers.ContentType = new("application/json");
                            using var denied = await otherHttp.PostAsync(V8PrivateDifferentialHttp.Route + "/begin", body, login.Token);
                            Assert.Equal(HttpStatusCode.NotFound, denied.StatusCode);
                            using var planBody = new ByteArrayContent(JsonSerializer.SerializeToUtf8Bytes(initialPlan with
                            {
                                Target = other.Target
                            }, new JsonSerializerOptions(JsonSerializerDefaults.Web)));
                            planBody.Headers.ContentType = new("application/json");
                            using var draftDenied = await otherHttp.PostAsync(V8PrivateDifferentialHttp.Route + "/draft/begin",
                                planBody, login.Token);
                            Assert.Equal(HttpStatusCode.NotFound, draftDenied.StatusCode);
                        }
                        Console.WriteLine("V8_DELTA_DRAFT_HTTPS_SCOPE_RECEIVER_UNRESERVED_DENIED");
                        Assert.Equal(g3, await ownerClient.PublishPrivateDifferentialOwnerFileAsync(ownerSession, draft, login.Token));
                        Assert.Equal(15, wire.DeltaStages);
                        Assert.Equal(2, wire.DeltaFinalSuccesses);
                        Assert.Equal(1, wire.DeltaStageDropped);
                        Assert.Equal(1, wire.DeltaFinalDropped);
                        Console.WriteLine("V8_DELTA_SIGNED_HTTPS_PUBLISH REUSED=4 CHANGED=14");

                        // The real client reacquires each signed namespace and
                        // authenticated pinned descriptor through HTTPS; no database
                        // metadata or direct internal writer is used by the client.
                        var (g3Layout, g3Save) = await ReadCurrentBaselineAsync(g3);
                        Assert.Equal(draft.Intent.SaveId, g3Save);
                        using var smaller = await V8DeltaSavePreparation.PrepareAsync(g3Layout, g3Save, Guid.NewGuid(),
                            16L * 1024 * 1024, [], (_, _, _) => throw new InvalidOperationException(),
                            group, ownerPin, phrase, ownerEnrollment.Salt, 1, login.Token);
                        Assert.Equal(smaller.Intent.Target, await ownerClient.PublishPrivateDifferentialOwnerFileAsync(ownerSession, smaller, login.Token));
                        Assert.Equal(15, wire.DeltaStages);
                        var (g4Layout, g4Save) = await ReadCurrentBaselineAsync(smaller.Intent.Target);
                        Assert.Equal(smaller.Intent.SaveId, g4Save);
                        var next = new V8PinnedReadScope(smaller.Intent.Target.File, 5);
                        Guid growOperation = Guid.NewGuid();
                        if (OperatingSystem.IsLinux() && deltaAppend)
                            await DifferentialAppendAsync(ownerClient, ownerSession, state, ownerEnrollment.Card, filename,
                                next, growOperation, volumePass, phrase, g4Layout.PlaintextLength, finalLength, wire, login.Token,
                                native: Environment.GetEnvironmentVariable("CISTANAS_QA_SEQ_KERNEL") == "1");
                        else if (OperatingSystem.IsLinux())
                            await DifferentialRandomWriteAsync(ownerClient, ownerSession, state, ownerEnrollment.Card, filename,
                                next, growOperation, volumePass, phrase, g4Layout.PlaintextLength, finalLength, wire, login.Token,
                                native: Environment.GetEnvironmentVariable("CISTANAS_QA_SEQ_KERNEL") == "1");
                        else
                        {
                            if (deltaAppend)
                            {
                                using var firstAppend = await V8DeltaSavePreparation.PrepareAsync(g4Layout, g4Save, Guid.NewGuid(),
                                    17L * 1024 * 1024, [16], Generate, group, ownerPin, phrase, ownerEnrollment.Salt, 1, login.Token);
                                Assert.Equal(next, await ownerClient.PublishPrivateDifferentialOwnerFileAsync(ownerSession, firstAppend, login.Token));
                                var (middleLayout, middleSave) = await ReadCurrentBaselineAsync(next);
                                using var secondAppend = await V8DeltaSavePreparation.PrepareAsync(middleLayout, middleSave, growOperation,
                                    finalLength, [17], Generate, group, ownerPin, phrase, ownerEnrollment.Salt, 1, login.Token);
                                Assert.Equal(new V8PinnedReadScope(next.File, 6), await ownerClient.PublishPrivateDifferentialOwnerFileAsync(ownerSession, secondAppend, login.Token));
                            }
                            else
                            {
                                using var grown = await V8DeltaSavePreparation.PrepareAsync(g4Layout, g4Save, growOperation, finalLength,
                                    [0, 16, 17], Generate, group, ownerPin, phrase, ownerEnrollment.Salt, 1, login.Token);
                                Assert.All(grown.Intent.Chunks.Where(c => c.Changed), c => Assert.Equal(3, c.Revision));
                                Assert.Equal(next, await ownerClient.PublishPrivateDifferentialOwnerFileAsync(ownerSession, grown, login.Token));
                            }
                        }
                        expected = deltaAppend ? new V8PinnedReadScope(next.File, 6) : next;
                        var (verifiedG5, committedGrow) = await ReadCurrentBaselineAsync(expected);
                        Assert.Equal(growOperation, committedGrow);
                        if (deltaAppend)
                        {
                            Assert.Equal(0, verifiedG5.Chunks[0].Revision);
                            Assert.Equal(3, verifiedG5.Chunks[16].Revision);
                            Assert.Equal(4, verifiedG5.Chunks[17].Revision);
                        }
                        else Assert.All(new[] { 0, 16, 17 }, ordinal => Assert.Equal(3, verifiedG5.Chunks[ordinal].Revision));
                        Assert.Equal((deltaAppend ? 17 : 18) + wire.DraftStageDropped, wire.DeltaStages);
                        Assert.Equal((deltaAppend ? 5 : 4) + wire.DraftFinalDropped, wire.DeltaFinalSuccesses);
                        if (OperatingSystem.IsLinux())
                        {
                            Assert.Equal(deltaAppend ? 3 : 2, wire.DraftBegins);
                            Assert.Equal(deltaAppend ? 3 : 4, wire.DraftStages);
                            Assert.Equal(deltaAppend ? 3 : 2, wire.DraftFinals);
                            Assert.Equal(1, wire.DraftBeginDropped);
                            Assert.Equal(1, wire.DraftStageDropped);
                            Assert.Equal(1, wire.DraftFinalDropped);
                            Assert.True(wire.DraftExactStageRetry);
                            Assert.Equal(wire.DraftFinals, wire.DraftCompactFinalBodies.Count);
                            Assert.Equal(wire.DraftCompactFinalBodies[0], wire.DraftCompactFinalBodies[1]);
                            Assert.All(wire.DraftCompactFinalBodies, b => Assert.InRange(b.Length, 1, 8 * 1024));
                            Console.WriteLine($"V8_DELTA_COMPACT_FINAL_HEADER NO_CHUNK_ARRAY EXACT_RETRY MAX_BYTES={wire.DraftCompactFinalBodies.Max(b => b.Length)}");
                            Console.WriteLine("V8_DELTA_FINAL_TIMEOUT_EXACT_REPLAY");
                            Console.WriteLine($"V8_DELTA_STREAMING_HTTPS_PRE_ADMISSION BEGIN={wire.DraftBegins} STAGES={wire.DraftStages} FINAL={wire.DraftFinals} EXACT_STAGE_RETRY BEGIN_STAGE_FINAL_LOSS=1");
                        }
                        Assert.InRange(wire.MaxDeltaStageBody, 1024 * 1024, 1024 * 1024 + 44);
                        if (deltaRename)
                        {
                            var beforeRename = Assert.IsType<V8VerifiedNamespace>(await ownerClient.ListVerifiedOwnerNamespaceAsync(
                                ownerSession, ownerEnrollment.Card, volume, 1, group, login.Token));
                            var beforeEntry = Assert.Single(beforeRename.Entries);
                            Assert.Equal(expected, beforeEntry.FileScope);
                            var previous = Assert.IsType<V8AuthenticatedNamespaceRecord>(beforeEntry.AuthenticatedName);
                            restoredFilename = "renamed-differential.bin";
                            V8AuthenticatedNamespaceRecord proposed;
                            if (OperatingSystem.IsLinux())
                            {
                                await DifferentialRootRenameAsync(ownerClient, ownerSession, state, ownerEnrollment.Card, filename, restoredFilename,
                                    volumePass, phrase, finalLength, login.Token,
                                    native: Environment.GetEnvironmentVariable("CISTANAS_QA_SEQ_KERNEL") == "1");
                                var observed = Assert.IsType<V8VerifiedNamespace>(await ownerClient.ListVerifiedOwnerNamespaceAsync(
                                    ownerSession, ownerEnrollment.Card, volume, 1, group, login.Token));
                                proposed = Assert.IsType<V8AuthenticatedNamespaceRecord>(Assert.Single(observed.Entries).AuthenticatedName);
                                Assert.Equal(2, wire.RootRenameBodies.Count);
                                Assert.Equal(wire.RootRenameBodies[0], wire.RootRenameBodies[1]);
                            }
                            else
                            {
                                proposed = V8NamespaceRecords.Seal(restoredFilename, group, previous.Mutation with
                                {
                                    NodeRevision = 2, ContentGeneration = expected.ContentGeneration, OperationId = Guid.NewGuid()
                                }, ownerPin, phrase, ownerEnrollment.Salt, 1);
                                Assert.True(await ownerClient.RenameFirstVerifiedOwnerRootFileAsync(ownerSession, previous, proposed, login.Token));
                            }
                            Assert.True(await ownerClient.RenameFirstVerifiedOwnerRootFileAsync(ownerSession, previous, proposed, login.Token));
                            renamedName = proposed.Mutation;
                            originalRenameProof = previous;
                            renamedProof = proposed;
                            var afterRename = Assert.IsType<V8VerifiedNamespace>(await ownerClient.ListVerifiedOwnerNamespaceAsync(
                                ownerSession, ownerEnrollment.Card, volume, 1, group, login.Token));
                            Assert.Equal(beforeRename.CatalogRevision + 1, afterRename.CatalogRevision);
                            var renamedEntry = Assert.Single(afterRename.Entries);
                            Assert.Equal(restoredFilename, renamedEntry.RelativePath);
                            Assert.Equal(expected, renamedEntry.FileScope);
                            Assert.Equal(renamedName, renamedEntry.AuthenticatedName!.Mutation);
                            // A later exact differential write keeps the new signed name
                            // while still validating the original G1 lineage.
                            var (renamedLayout, renamedSave) = await ReadCurrentBaselineAsync(expected);
                            using var replacement = await V8DeltaSavePreparation.PrepareAsync(renamedLayout, renamedSave,
                                Guid.NewGuid(), finalLength, [0], Generate, group, ownerPin, phrase, ownerEnrollment.Salt, 1, login.Token);
                            expected = replacement.Intent.Target;
                            Assert.Equal(expected, await ownerClient.PublishPrivateDifferentialOwnerFileAsync(ownerSession, replacement, login.Token));
                            Assert.Equal(19 + wire.DraftStageDropped, wire.DeltaStages);
                            Assert.Equal(5 + wire.DraftFinalDropped, wire.DeltaFinalSuccesses);
                            Assert.True(await ownerClient.RenameFirstVerifiedOwnerRootFileAsync(ownerSession, previous, proposed, login.Token));
                            var finalRenamed = Assert.IsType<V8VerifiedNamespace>(await ownerClient.ListVerifiedOwnerNamespaceAsync(
                                ownerSession, ownerEnrollment.Card, volume, 1, group, login.Token));
                            Assert.Equal(afterRename.CatalogRevision + 1, finalRenamed.CatalogRevision);
                            Assert.Equal(restoredFilename, Assert.Single(finalRenamed.Entries).RelativePath);
                            Console.WriteLine("V8_DELTA_FIRST_ROOT_RENAME_HTTPS_REPLAY_WRITE_AFTER G6 NAME_REVISION=2");
                        }
                        if (deltaUnlink)
                        {
                            var before = Assert.IsType<V8VerifiedNamespace>(await ownerClient.ListVerifiedOwnerNamespaceAsync(
                                ownerSession, ownerEnrollment.Card, volume, 1, group, login.Token));
                            var entry = Assert.Single(before.Entries);
                            Assert.Equal(expected, entry.FileScope);
                            unlinkedMetadata = entry.VerifiedMetadata!.ToArray();
                            var keys = (await storage.ListAsync(null)).OrderBy(k => k, StringComparer.Ordinal).ToArray();
                            V8RootFileUnlinkProof proof;
                            if (OperatingSystem.IsLinux())
                            {
                                await DifferentialRootUnlinkAsync(ownerClient, ownerSession, state, ownerEnrollment.Card, restoredFilename,
                                    volumePass, phrase, login.Token,
                                    native: Environment.GetEnvironmentVariable("CISTANAS_QA_SEQ_KERNEL") == "1",
                                    generation: expected.ContentGeneration);
                                Assert.Equal(2, wire.RootUnlinkBodies.Count);
                                Assert.Equal(wire.RootUnlinkBodies[0], wire.RootUnlinkBodies[1]);
                                proof = Assert.IsType<V8RootFileUnlinkProof>(wire.LastUnlinkProof);
                            }
                            else
                            {
                                proof = V8NamespaceRecords.SealRootUnlink(entry.AuthenticatedName!, expected.ContentGeneration,
                                    Guid.NewGuid(), ownerPin, phrase, ownerEnrollment.Salt, 1);
                                Assert.True(await ownerClient.UnlinkVerifiedOwnerRootFileAsync(ownerSession, proof, login.Token));
                            }
                            Assert.True(await ownerClient.UnlinkVerifiedOwnerRootFileAsync(ownerSession, proof, login.Token));
                            if (deltaRename)
                                Assert.True(await ownerClient.RenameFirstVerifiedOwnerRootFileAsync(ownerSession,
                                    Assert.IsType<V8AuthenticatedNamespaceRecord>(originalRenameProof),
                                    Assert.IsType<V8AuthenticatedNamespaceRecord>(renamedProof), login.Token));
                            var after = Assert.IsType<V8VerifiedNamespace>(await ownerClient.ListVerifiedOwnerNamespaceAsync(
                                ownerSession, ownerEnrollment.Card, volume, 1, group, login.Token));
                            Assert.Empty(after.Entries);
                            Assert.Equal(before.CatalogRevision + 1, after.CatalogRevision);
                            Assert.Equal(keys, (await storage.ListAsync(null)).OrderBy(k => k, StringComparer.Ordinal));
                            Assert.Null(await ownerClient.ReadPrivateDifferentialCapabilityAsync(ownerSession, volume, login.Token));
                            Console.WriteLine(deltaRename
                                ? "V8_DELTA_RENAMED_TERMINAL_UNLINK_HTTPS_REPLAY G6 HIDDEN=1 NO_OBJECT_DELETION NAME_REVISION=2"
                                : "V8_DELTA_TERMINAL_UNLINK_HTTPS_REPLAY G5 HIDDEN=1 NO_OBJECT_DELETION");
                        }
                        await writerDrain.StopAndDrainAsync(login.Token);
                        var stopped = await Assert.ThrowsAsync<HttpRequestException>(() =>
                            ownerClient.PublishPrivateDifferentialOwnerFileAsync(ownerSession, draft, login.Token));
                        Assert.Equal(HttpStatusCode.ServiceUnavailable, stopped.StatusCode);
                        Console.WriteLine($"{(deltaAppend ? "V8_DELTA_PRIVATE_HTTPS_APPEND_G6_STAGE_FINAL_REPLAY" : deltaRename ? "V8_DELTA_PRIVATE_HTTPS_RENAME_G6_STAGE_FINAL_REPLAY" : "V8_DELTA_PRIVATE_HTTPS_G5_STAGE_FINAL_REPLAY")} STAGES={wire.DeltaStages} FINAL={wire.DeltaFinalSuccesses} STAGE_LOSS={wire.DeltaStageDropped} FINAL_LOSS={wire.DeltaFinalDropped} MAX_BODY={wire.MaxDeltaStageBody} RECEIVER_AND_SCOPE_DENIED DRAIN_STOPPED");

                        async Task<(V8AuthenticatedFileReadDescriptor, Guid)> ReadCurrentBaselineAsync(V8PinnedReadScope scope)
                        {
                            var prior = Assert.IsType<V8VerifiedNamespace>(await ownerClient.ListVerifiedOwnerNamespaceAsync(
                                ownerSession, ownerEnrollment.Card, volume, 1, group, login.Token));
                            var priorEntry = Assert.Single(prior.Entries);
                            Assert.Equal(scope, priorEntry.FileScope);
                            return await ownerClient.ReadPrivateDifferentialBaselineAsync(ownerSession, priorEntry, group, login.Token);
                        }
                        static ValueTask<byte[]> Generate(int ordinal, int size, CancellationToken ct)
                        {
                            ct.ThrowIfCancellationRequested();
                            byte[] bytes = new byte[size];
                            long start = (long)ordinal * V8DeltaSavePreparation.ChunkBytes;
                            for (int i = 0; i < size; i++) bytes[i] = unchecked((byte)((start + i) * 53 + 11));
                            return ValueTask.FromResult(bytes);
                        }
                    }
                    else if (native && randomSecond)
                        await NativeRandomWriteAsync(ownerClient, ownerSession, state, ownerEnrollment.Card, filename,
                            g3, operation, volumePass, phrase, length, nextLength, wire, login.Token);
                    else if (randomSecond && OperatingSystem.IsLinux())
                        await ManagedRandomWriteAsync(ownerClient, ownerSession, state, ownerEnrollment.Card, filename,
                            g3, operation, volumePass, phrase, length, nextLength, wire, login.Token);
                    else if (native)
                        await NativeSequentialWriteAsync(ownerClient, ownerSession, state, ownerEnrollment.Card, filename,
                            g3, operation, volumePass, phrase, nextLength, wire, login.Token,
                            previousLength: length);
                    else
                    {
                        using var next = new GeneratedBytes(nextLength);
                        Assert.Equal(g3, await ownerClient.ReplacePrivateSequentialOwnerFileAsync(ownerSession, g3, operation,
                            nextLength, next, group, phrase, login.Token));
                    }
                    if (!deltaSecond)
                    {
                        Assert.Equal(6, wire.Stages);
                        Assert.Equal(2, wire.FinalSuccesses);
                        Assert.Equal(1, wire.Dropped);
                        Assert.InRange(wire.MaxStageBody, 1024 * 1024, 1024 * 1024 + 44);
                    }
                    else Assert.Equal(0, wire.Stages);
                    var persisted = Assert.IsType<V8VerifiedNamespace>(await ownerClient.ListVerifiedOwnerNamespaceAsync(
                        ownerSession, ownerEnrollment.Card, volume, 1, group, login.Token));
                    finalCut = persisted.CatalogRevision;
                    if (deltaUnlink) Assert.Empty(persisted.Entries);
                    else
                    {
                        var item = Assert.Single(persisted.Entries);
                        Assert.Equal(deltaSecond ? expected : g3, item.FileScope);
                        Assert.Equal(renamedName ?? originalName, Assert.IsType<V8AuthenticatedNamespaceRecord>(item.AuthenticatedName).Mutation);
                    }
                    await using var durable = Open();
                    Assert.Equal(deltaSecond ? 1 : 2, await durable.Set<V8SequentialAdmissionRecord>().CountAsync());
                    if (deltaSecond) Assert.Equal(deltaAppend || deltaRename ? 4 : 3, await durable.Set<V8DeltaAdmissionRecord>().CountAsync());
                    if (deltaRename && deltaUnlink)
                    {
                        Assert.Single(await durable.Set<V8NamespaceRenameReceiptRecord>().ToArrayAsync());
                        Assert.Single(await durable.Set<V8NamespaceFileTombstoneRecord>().ToArrayAsync());
                        Assert.Empty(await durable.Set<V8NamespaceNodeRecord>().ToArrayAsync());
                    }
                    var receipts = await durable.Set<V8SaveOperationReceipt>().AsNoTracking().ToArrayAsync();
                    Assert.Equal(deltaAppend || deltaRename ? 6 : deltaSecond ? 5 : 3, receipts.Length);
                    Assert.Equal(originalName.OperationId, Assert.Single(receipts.Where(r => r.CompletedGeneration == 1)).SaveId);
                    Assert.Single(receipts.Where(r => r.CompletedGeneration == 2));
                    Assert.Equal(operation, Assert.Single(receipts.Where(r => r.CompletedGeneration == 3)).SaveId);
                    if (deltaSecond)
                    {
                        await writerDrain.StopAndDrainAsync(login.Token);
                        Assert.Null(writerDrain.TryEnter());
                    }
                    else await VerifyClosedWriterAsync(writing, writerDrain, g3, nextLength, receipts.Length,
                        ownerClient, ownerSession, state, group);
                    if (!deltaSecond) expected = g3;
                    if (!deltaSecond) Console.WriteLine("V8_SEQ_NAMED_G3_HTTPS_FINALIZE_REPLAY");
                }
                finally { CryptographicOperations.ZeroMemory(group); }
            }
            string? g3Pair = null;
            V8PairedSnapshotReport? g3Report = null;
            long g3Cut = finalCut;
            if (third)
            {
                // Both bounded predecessors are independently retained before
                // the explicitly named later generation on a new writer host.
                g3Pair = Path.Combine(root.FullName, "verified-g3-prior");
                g3Report = await CaptureStoppedPairAsync(g3Pair, g3Cut);
                Console.WriteLine($"V8_SEQ_STOPPED_PAIRED_CAPTURE GENERATION=3 CUT={g3Cut} OBJECTS={g3Report.Objects}");
                var g4 = new V8PinnedReadScope(expected.File, 4);
                var writerDrain = new V8SequentialWriterDrain();
                await using var writing = BuildHttps(g4, writerDrain: writerDrain, enableBoundedNamedHistory: true);
                await writing.StartAsync();
                using var wire = new LoseNamedFinalize(TrustLoopback());
                using var ownerClient = new CistaNasV8SigningIdentityClient(Origin(writing), await LoginAsync(writing, owner), wire);
                var ownerSession = ownerClient.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await ownerClient.GetOwnAsync()),
                    deployment, ownerPin);
                var state = Assert.IsType<V8OwnOwnerVolume>(await ownerClient.ReadOwnOwnerVolumeAsync(ownerSession, volume));
                using var groupKey = V8OwnerPasswordBootstrap.Open(state.Scope, state.PasswordWrap, volumePass);
                byte[] group = groupKey.Borrow().ToArray();
                Guid operation = Guid.NewGuid();
                try
                {
                    if (native)
                        await NativeSequentialWriteAsync(ownerClient, ownerSession, state, ownerEnrollment.Card, filename,
                            g4, operation, volumePass, phrase, fourthLength, wire, login.Token,
                            previousLength: nextLength);
                    else
                    {
                        using var next = new GeneratedBytes(fourthLength);
                        Assert.Equal(g4, await ownerClient.ReplacePrivateSequentialOwnerFileAsync(ownerSession, g4,
                            operation, fourthLength, next, group, phrase, login.Token));
                    }
                    Assert.Equal(V8SequentialSavePreparation.MaxObjects, wire.Stages);
                    Assert.Equal(2, wire.FinalSuccesses);
                    Assert.Equal(1, wire.Dropped);
                    Assert.InRange(wire.MaxStageBody, 1024 * 1024, 1024 * 1024 + 44);
                    var persisted = Assert.IsType<V8VerifiedNamespace>(await ownerClient.ListVerifiedOwnerNamespaceAsync(
                        ownerSession, ownerEnrollment.Card, volume, 1, group, login.Token));
                    finalCut = persisted.CatalogRevision;
                    var item = Assert.Single(persisted.Entries);
                    Assert.Equal(g4, item.FileScope);
                    Assert.Equal(originalName, Assert.IsType<V8AuthenticatedNamespaceRecord>(item.AuthenticatedName).Mutation);
                    await using var durable = Open();
                    Assert.Equal(3, await durable.Set<V8SequentialAdmissionRecord>().CountAsync());
                    var receipts = await durable.Set<V8SaveOperationReceipt>().AsNoTracking().ToArrayAsync();
                    Assert.Equal(4, receipts.Length);
                    Assert.Equal(originalName.OperationId, Assert.Single(receipts.Where(r => r.CompletedGeneration == 1)).SaveId);
                    Assert.Single(receipts.Where(r => r.CompletedGeneration == 2));
                    Assert.Single(receipts.Where(r => r.CompletedGeneration == 3));
                    Assert.Equal(operation, Assert.Single(receipts.Where(r => r.CompletedGeneration == 4)).SaveId);
                    Assert.Equal(V8SequentialSavePreparation.MaxObjects, await durable.Set<V8SequentialOrdinalRecord>()
                        .CountAsync(a => a.SaveId == operation));
                    await VerifyClosedWriterAsync(writing, writerDrain, g4, fourthLength, receipts.Length,
                        ownerClient, ownerSession, state, group);
                    expected = g4;
                    Console.WriteLine("V8_SEQ_NAMED_G4_HTTPS_FINALIZE_REPLAY");
                }
                finally { CryptographicOperations.ZeroMemory(group); }
            }
            string? restoredDatabase = null;
            IStorageProvider? restoredReadObjects = null;
            string? finalPair = null;
            if (second || standaloneCli || largeSequential)
            {
                // Real writer hosts have ended. The existing offline
                // primitive copies the exact committed SQLite + ciphertext
                // reference set, then verifies an independent working restore.
                finalPair = Path.Combine(root.FullName, standaloneCli ? "verified-cli-g2-pair" : third ? "verified-g4-pair" : deltaAppend ? "verified-append-g6-pair" : deltaSecond ? "verified-delta-g5-pair" : "verified-g3-pair");
                var report = await CaptureStoppedPairAsync(finalPair, finalCut);
                string work = Path.Combine(root.FullName, "independent-read-work");
                var restored = await V8QuiescedLocalPair.CopyAsync(
                    Path.Combine(finalPair, V8QuiescedLocalPair.DatabaseFile),
                    Path.Combine(finalPair, V8QuiescedLocalPair.ObjectsDirectory), work,
                    new(deployment, volume, 1, finalCut), ownerPin, login.Token, backupBudget);
                Assert.Equal(report, restored);
                restoredDatabase = Path.Combine(work, V8QuiescedLocalPair.DatabaseFile);
                // Existing read endpoint bindings require an immutable-capable
                // fixture provider. The isolated *working copy* supports it but
                // the restored host maps no file writer and its drain is closed.
                restoredReadObjects = new LocalStorageProvider(Path.Combine(work, V8QuiescedLocalPair.ObjectsDirectory),
                    enableImmutableCreate: true);
                Assert.NotEqual(storage.RecoveryIdentity, restoredReadObjects.RecoveryIdentity);
                Assert.NotEqual(sourceDatabasePath, restoredDatabase);
                if (second)
                {
                // Independently retained G2 remains verifiable after publishing G3.
                Assert.NotNull(previousPair);
                Assert.NotNull(previousReport);
                await using var old = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>()
                    .UseSqlite($"Data Source={Path.Combine(previousPair, V8QuiescedLocalPair.DatabaseFile)};Mode=ReadOnly;Pooling=False").Options);
                var oldObjects = new LocalStorageProvider(Path.Combine(previousPair, V8QuiescedLocalPair.ObjectsDirectory));
                Assert.Equal(previousReport, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(old, oldObjects,
                    new(deployment, volume, 1, firstCut), ownerPin, login.Token));
                if (third)
                {
                    Assert.NotNull(g3Pair);
                    Assert.NotNull(g3Report);
                    await using var priorG3 = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>()
                        .UseSqlite($"Data Source={Path.Combine(g3Pair, V8QuiescedLocalPair.DatabaseFile)};Mode=ReadOnly;Pooling=False").Options);
                    var priorG3Objects = new LocalStorageProvider(Path.Combine(g3Pair, V8QuiescedLocalPair.ObjectsDirectory));
                    Assert.Equal(g3Report, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(priorG3, priorG3Objects,
                        new(deployment, volume, 1, g3Cut), ownerPin, login.Token));
                    Console.WriteLine($"V8_SEQ_STOPPED_PAIRED_RESTORED GENERATION=4 CUT={finalCut} OBJECTS={report.Objects} PRIOR_G2_G3_VERIFIED");
                }
                else Console.WriteLine($"V8_SEQ_STOPPED_PAIRED_RESTORED GENERATION={expected.ContentGeneration} CUT={finalCut} OBJECTS={report.Objects} PRIOR_G2_VERIFIED");
                }
                else if (!largeSequential) Console.WriteLine($"V8_SEQ_CLI_STOPPED_PAIR_RESTORED CUT={finalCut} OBJECTS={report.Objects}");
                else if (largeDifferential)
                {
                    Assert.Equal(97, report.Objects);
                    Console.WriteLine($"V8_DELTA_LARGE_INDEPENDENT_PAIR CUT={finalCut} OBJECTS={report.Objects}");
                }
                else
                {
                    Assert.Equal(97, report.Objects);
                    await using var live = Open();
                    var newTarget = new V8PinnedReadScope(expected.File, 3);
                    var chargeBefore = await live.Set<V8SequentialAdmissionRecord>().SumAsync(a => a.ReservedCiphertextBytes);
                    await Assert.ThrowsAsync<InvalidDataException>(() => new V8SequentialStagingService(live, storage, owner,
                        enableSecondNamedReplacement: true, limits: largeLimits).CreateAsync(
                            new(newTarget, Guid.NewGuid(), length, V8SequentialSavePreparation.PlainChunkLimit), login.Token));
                    Assert.Equal(chargeBefore, await live.Set<V8SequentialAdmissionRecord>().SumAsync(a => a.ReservedCiphertextBytes));
                    Console.WriteLine($"V8_SEQ_LARGE_INDEPENDENT_PAIR CUT={finalCut} OBJECTS={report.Objects} RETAINED_OVER_BUDGET_DENIED");
                }
            }
            {
                await using var restarted = BuildHttps(restoredDatabase: restoredDatabase, restoredReadObjects: restoredReadObjects);
                await restarted.StartAsync();
                if (deltaSecond)
                {
                    using var restoredProbe = new HttpClient(TrustLoopback()) { BaseAddress = Origin(restarted) };
                    restoredProbe.DefaultRequestHeaders.Authorization = new("Bearer", await LoginAsync(restarted, owner));
                    using var absent = await restoredProbe.GetAsync(V8PrivateDifferentialHttp.Route + "/baseline/5", login.Token);
                    Assert.Equal(HttpStatusCode.NotFound, absent.StatusCode);
                }
                if (deltaUnlink)
                {
                    Assert.NotNull(unlinkedMetadata);
                    using var hiddenOwner = new CistaNasV8SigningIdentityClient(Origin(restarted), await LoginAsync(restarted, owner), TrustLoopback());
                    var hiddenOwnerScope = hiddenOwner.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await hiddenOwner.GetOwnAsync()), deployment, ownerPin);
                    var hiddenVolume = Assert.IsType<V8OwnOwnerVolume>(await hiddenOwner.ReadOwnOwnerVolumeAsync(hiddenOwnerScope, volume));
                    using var hiddenGroup = V8OwnerPasswordBootstrap.Open(hiddenVolume.Scope, hiddenVolume.PasswordWrap, volumePass);
                    byte[] hiddenKey = hiddenGroup.Borrow().ToArray();
                    try
                    {
                        var hidden = Assert.IsType<V8VerifiedNamespace>(await hiddenOwner.ListVerifiedOwnerNamespaceAsync(
                            hiddenOwnerScope, ownerEnrollment.Card, volume, 1, hiddenKey, login.Token));
                        Assert.Empty(hidden.Entries);
                        var missing = await Assert.ThrowsAsync<HttpRequestException>(() => hiddenOwner.OpenVerifiedOwnerPinnedFileAsync(
                            hiddenOwnerScope, expected, unlinkedMetadata, hiddenKey, login.Token));
                        Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);
                    }
                    finally { CryptographicOperations.ZeroMemory(hiddenKey); }
                    using var hiddenReceiver = new CistaNasV8SigningIdentityClient(Origin(restarted), await LoginAsync(restarted, receiver), TrustLoopback());
                    var hiddenReceiverScope = hiddenReceiver.BindReceiverSlots(Assert.IsType<V8OwnSigningIdentity>(await hiddenReceiver.GetOwnAsync()), deployment, recipientPin);
                    var hiddenRegistration = Assert.IsType<V8ReceiverSlotRegistration>(await hiddenReceiver.ReadReceiverSlotAsync(hiddenReceiverScope, slot));
                    var key = Assert.IsType<CistaNasV8SigningIdentityClient.V8ReceivedKey>(
                        await hiddenReceiver.ReadReceivedKeyAsync(hiddenReceiverScope, expectedKey, hiddenRegistration, ownerPin));
                    var hiddenShare = Assert.IsType<V8VerifiedNamespace>(await hiddenReceiver.ListVerifiedReceiverNamespaceAsync(
                        hiddenReceiverScope, key, slotPass, login.Token));
                    Assert.Empty(hiddenShare.Entries);
                    var missingShare = await Assert.ThrowsAsync<HttpRequestException>(() => hiddenReceiver.OpenRecipientPinnedFileAsync(
                        hiddenReceiverScope, key, expected, unlinkedMetadata, slotPass, login.Token));
                    Assert.Equal(HttpStatusCode.NotFound, missingShare.StatusCode);
                    Console.WriteLine(deltaRename
                        ? "V8_DELTA_RENAMED_TERMINAL_UNLINK_INDEPENDENT_RESTORE G6 OWNER_HIDDEN=1 RECEIVER_HIDDEN=1 PINNED_DENIED=2"
                        : "V8_DELTA_TERMINAL_UNLINK_INDEPENDENT_RESTORE OWNER_HIDDEN=1 RECEIVER_HIDDEN=1 PINNED_DENIED=2");
                    return;
                }
                // Neither prior writer client nor private writer routes exist here.
                using (var count = new CountOrdinaryOwnerBodyGets(TrustLoopback()))
                using (var freshOwner = new CistaNasV8SigningIdentityClient(Origin(restarted),
                    await LoginAsync(restarted, owner), count))
                {
                    var clientScope = freshOwner.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await freshOwner.GetOwnAsync()),
                        deployment, ownerPin);
                    var ownerVolume = Assert.IsType<V8OwnOwnerVolume>(await freshOwner.ReadOwnOwnerVolumeAsync(clientScope, volume));
                    using var groupKey = V8OwnerPasswordBootstrap.Open(ownerVolume.Scope, ownerVolume.PasswordWrap, volumePass);
                    byte[] group = groupKey.Borrow().ToArray();
                    try
                    {
                        if (standaloneCli)
                            await RunStandaloneCliMountAsync(Origin(restarted), writable: false, finalLength, write: false);
                        else if (native)
                        {
                            // Independently restored pairs deliberately expose no writer routes.
                            await NativeSequentialReadbackAsync(freshOwner, clientScope, ownerVolume,
                                ownerEnrollment.Card, filename, volumePass, finalLength, login.Token,
                                readOnly: second || largeSequential, patchOffset: largeDifferential ? LargeDeltaPatchOffset : -1,
                                patch: largeDifferential ? LargeDeltaPatch : null, overlay: largeOverlay, expandedChanged: expandedChanged);
                            if (largeSequential)
                                Console.WriteLine($"V8_{(largeDifferential ? "DELTA" : "SEQ")}_LARGE_NATIVE_INDEPENDENT_PAIR_RO_FULL_SHA BYTES={finalLength}");
                        }
                        if (second || standaloneCli || largeSequential)
                        {
                            Assert.False(await freshOwner.IsSignedOwnerFileSaveAvailableAsync(clientScope, login.Token));
                            Assert.Null(await freshOwner.ReadPrivateNamedSequentialCapabilityAsync(clientScope, volume, login.Token));
                        }
                        var ownerListing = Assert.IsType<V8VerifiedNamespace>(await freshOwner.ListVerifiedOwnerNamespaceAsync(
                            clientScope, ownerEnrollment.Card, volume, 1, group, login.Token));
                        var ownerEntry = Assert.Single(ownerListing.Entries);
                        Assert.Equal(expected, ownerEntry.FileScope);
                        Assert.Equal(renamedName ?? originalName, Assert.IsType<V8AuthenticatedNamespaceRecord>(ownerEntry.AuthenticatedName).Mutation);
                        Assert.Equal(restoredFilename, ownerEntry.RelativePath);
                        if (deltaSecond)
                        {
                            int priorBodyGets = count.Gets;
                            count.CorruptNextDescriptor = true;
                            await Assert.ThrowsAsync<InvalidDataException>(() => freshOwner.OpenVerifiedOwnerPinnedFileAsync(
                                clientScope, expected, ownerEntry.VerifiedMetadata!, group, login.Token));
                            Assert.False(count.CorruptNextDescriptor);
                            Assert.Equal(priorBodyGets, count.Gets);
                            Console.WriteLine("V8_COMPACT_PINNED_HTTPS_TAMPERED_DIGEST_DENIED BEFORE_CHUNK_GET");
                        }
                        using var ownerReader = await freshOwner.OpenVerifiedOwnerPinnedFileAsync(clientScope, expected,
                            ownerEntry.VerifiedMetadata!, group, login.Token, allowAuthenticatedRamCache: true);
                        Assert.Equal(finalLength, ownerReader.Length);
                        using var ownerSha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                        byte[] bytes = new byte[64 * 1024];
                        try
                        {
                            for (long at = 0; at < ownerReader.Length;)
                            {
                                int got = await ownerReader.ReadAsync(at, bytes);
                                Assert.True(got > 0);
                                ownerSha.AppendData(bytes.AsSpan(0, got));
                                at += got;
                            }
                            using var generated = new GeneratedBytes(finalLength, largeDifferential ? LargeDeltaPatchOffset : -1, largeDifferential ? LargeDeltaPatch : null, largeOverlay, expandedChanged);
                            byte[] observed = ownerSha.GetHashAndReset();
                            Assert.Equal(SHA256.HashData(generated), observed);
                            Assert.True(count.Gets >= 6);
                            Assert.True(count.CompactDescriptors > 0);
                            Console.WriteLine($"V8_SEQ_OWNER_ORDINARY_REOPEN_FULL_SHA {Convert.ToHexString(observed)} OWNER_GETS {count.Gets} G{expected.ContentGeneration}");
                            if (deltaSecond)
                            {
                                Console.WriteLine($"V8_DELTA_ORDINARY_OWNER_HTTPS_RESTORE_SHA {Convert.ToHexString(observed)} BYTES={finalLength}");
                                if (!deltaAppend && !deltaRename) Console.WriteLine($"V8_DELTA_G5_OWNER_HTTPS_RESTORE_SHA {Convert.ToHexString(observed)} BYTES={finalLength} GENERATION={expected.ContentGeneration}");
                                if (deltaAppend) Console.WriteLine($"V8_DELTA_APPEND_OWNER_RESTORE_SHA {Convert.ToHexString(observed)} BYTES={finalLength} GENERATION={expected.ContentGeneration}");
                                if (deltaRename) Console.WriteLine($"V8_DELTA_RENAME_OWNER_RESTORE_SHA {Convert.ToHexString(observed)} BYTES={finalLength} GENERATION={expected.ContentGeneration}");
                            }
                        }
                        finally { CryptographicOperations.ZeroMemory(bytes); }
                    }
                    finally { CryptographicOperations.ZeroMemory(group); }
                }
                string currentToken = await LoginAsync(restarted, receiver);
                Assert.NotEqual(firstReceiverToken, currentToken);
                using var recipientWire = new CountOrdinaryOwnerBodyGets(TrustLoopback());
                using var client = new CistaNasV8SigningIdentityClient(Origin(restarted), currentToken, recipientWire);
                var receiverScope = client.BindReceiverSlots(Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync()),
                    deployment, recipientPin);
                var registered = Assert.IsType<V8ReceiverSlotRegistration>(await client.ReadReceiverSlotAsync(receiverScope, slot));
                var received = Assert.IsType<CistaNasV8SigningIdentityClient.V8ReceivedKey>(
                    await client.ReadReceivedKeyAsync(receiverScope, expectedKey, registered, ownerPin));
                var listing = Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedReceiverNamespaceAsync(
                    receiverScope, received, slotPass, login.Token));
                var item = Assert.Single(listing.Entries);
                Assert.Equal(restoredFilename, item.RelativePath);
                Assert.Equal(expected, item.FileScope);
                Assert.Equal(renamedName ?? originalName, Assert.IsType<V8AuthenticatedNamespaceRecord>(item.AuthenticatedName).Mutation);
                using var reader = await client.OpenRecipientPinnedFileAsync(receiverScope, received,
                    expected, item.VerifiedMetadata!, slotPass, login.Token, allowAuthenticatedRamCache: largeSequential);
                Assert.Equal(finalLength, reader.Length);
                using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                byte[] window = new byte[64 * 1024];
                try
                {
                    for (long at = 0; at < reader.Length;)
                    {
                        int got = await reader.ReadAsync(at, window);
                        Assert.True(got > 0);
                        sha.AppendData(window.AsSpan(0, got));
                        at += got;
                    }
                    Assert.Equal(0, await reader.ReadAsync(finalLength, window));
                    using var source = new GeneratedBytes(finalLength, largeDifferential ? LargeDeltaPatchOffset : -1, largeDifferential ? LargeDeltaPatch : null, largeOverlay, expandedChanged);
                    byte[] observed = sha.GetHashAndReset();
                    Assert.Equal(SHA256.HashData(source), observed);
                    Assert.True(recipientWire.CompactDescriptors > 0);
                    Console.WriteLine("V8_COMPACT_PINNED_HTTPS_OWNER_RECIPIENT FULL_SHA EXACT_GENERATION");
                    Console.WriteLine($"V8_SEQ_NAMED_OWNER_TO_RECIPIENT_RESTART_FULL_SHA {Convert.ToHexString(observed)} G{expected.ContentGeneration}");
                    if (second)
                        Console.WriteLine($"V8_SEQ_INDEPENDENT_PAIRED_RESTORE_RECIPIENT_SHA {Convert.ToHexString(observed)} CUT={finalCut}");
                    if (largeSequential)
                        Console.WriteLine($"V8_{(largeDifferential ? "DELTA" : "SEQ")}_LARGE_OWNER_RECIPIENT_RESTORE_FULL_SHA {Convert.ToHexString(observed)} BYTES={finalLength} G{expected.ContentGeneration}");
                    if (expandedChanged)
                        Console.WriteLine($"V8_DELTA_EXPANDED_OWNER_RECIPIENT_RESTORE_FULL_SHA {Convert.ToHexString(observed)} BYTES={finalLength} G{expected.ContentGeneration} CHANGED={changedTotal}");
                    else if (largeOverlay)
                        Console.WriteLine($"V8_DELTA_OVERLAY_OWNER_RECIPIENT_RESTORE_FULL_SHA {Convert.ToHexString(observed)} BYTES={finalLength} G{expected.ContentGeneration}");
                    if (deltaSecond)
                    {
                        Console.WriteLine($"V8_DELTA_ORDINARY_RECIPIENT_HTTPS_RESTORE_SHA {Convert.ToHexString(observed)} BYTES={finalLength}");
                        if (!deltaAppend && !deltaRename) Console.WriteLine($"V8_DELTA_G5_RECIPIENT_HTTPS_RESTORE_SHA {Convert.ToHexString(observed)} BYTES={finalLength} GENERATION={expected.ContentGeneration}");
                        if (deltaAppend) Console.WriteLine($"V8_DELTA_APPEND_RECIPIENT_RESTORE_SHA {Convert.ToHexString(observed)} BYTES={finalLength} GENERATION={expected.ContentGeneration}");
                        if (deltaRename) Console.WriteLine($"V8_DELTA_RENAME_RECIPIENT_RESTORE_SHA {Convert.ToHexString(observed)} BYTES={finalLength} GENERATION={expected.ContentGeneration}");
                    }
                }
                finally { CryptographicOperations.ZeroMemory(window); }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(jwtKey);
            CryptographicOperations.ZeroMemory(phrase);
            CryptographicOperations.ZeroMemory(receiverPhrase);
            CryptographicOperations.ZeroMemory(slotPass);
            CryptographicOperations.ZeroMemory(volumePass);
            root.Delete(recursive: true);
        }

        static byte[] MakeBytes(int length)
        {
            byte[] data = new byte[length];
            using var stream = new GeneratedBytes(length);
            stream.ReadExactly(data);
            return data;
        }

        async Task VerifyAbandonedSequentialAsync(V8PinnedReadScope expected)
        {
            // Unlike the ordinary paired-restore fixtures, deliberately retain a
            // durably acknowledged admission from a write closed without fsync.
            // A fast cancel can win before the HTTP begin; wait for the durable
            // reservation so this case cannot mistakenly pass on timing alone.
            Guid abandoned = Guid.NewGuid(), saved = Guid.NewGuid();
            var prior = Path.Combine(root.FullName, "abandon-sequential-prior");
            var priorReport = await CaptureStoppedPairAsync(prior, 1);
            V8PinnedReadScope otherTarget;
            var drain = new V8SequentialWriterDrain();
            await using (var writing = BuildHttps(expected, writerDrain: drain))
            {
                await writing.StartAsync();
                using var wire = new LoseNamedFinalize(TrustLoopback(), dropAck: false);
                using var client = new CistaNasV8SigningIdentityClient(Origin(writing), await LoginAsync(writing, owner), wire);
                var session = client.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync()), deployment, ownerPin);
                var state = Assert.IsType<V8OwnOwnerVolume>(await client.ReadOwnOwnerVolumeAsync(session, volume));
                using var key = V8OwnerPasswordBootstrap.Open(state.Scope, state.PasswordWrap, volumePass);
                byte[] group = key.Borrow().ToArray();
                try
                {
                    async Task WaitAdmitted()
                    {
                        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(login.Token);
                        deadline.CancelAfter(TimeSpan.FromSeconds(20));
                        while (true)
                        {
                            await using var db = Open();
                            if (Volatile.Read(ref wire.SequentialBegins) == 1
                                && await db.Set<V8SequentialAdmissionRecord>().AsNoTracking().AnyAsync(r =>
                                    r.FileId == expected.File.FileId && r.SaveId == abandoned, deadline.Token)) return;
                            await Task.Delay(20, deadline.Token);
                        }
                    }
                    if (OperatingSystem.IsLinux())
                    {
                        await WithNativeMountAsync(client, session, state, ownerEnrollment.Card, filename, volumePass, login.Token,
                            async (projection, mount, path) =>
                            {
                                async Task Abandon()
                                {
                                    if (native)
                                    {
                                        using (var handle = File.OpenHandle(path, FileMode.Open, FileAccess.Write, FileShare.None))
                                        {
                                            Assert.Equal(0, NativeSequentialFtruncate(handle, length));
                                            RandomAccess.Write(handle, new byte[64 * 1024], 0);
                                            await WaitAdmitted();
                                        } // close without fsync after exact durable begin
                                    }
                                    else
                                    {
                                        ulong handle = await projection.OpenExistingAsync(filename, true, true, false, login.Token);
                                        try
                                        {
                                            await projection.TruncateAsync(handle, length, login.Token);
                                            await projection.WriteAsync(handle, new byte[64 * 1024], 0, login.Token);
                                            await WaitAdmitted();
                                        }
                                        finally { await projection.ReleaseAsync(handle); }
                                    }
                                    await WaitNoHandlesAsync(() => projection.HasActiveHandle);
                                    Assert.Equal(0, wire.FinalSuccesses);
                                    if (native)
                                    {
                                        using (var reader = File.OpenRead(path))
                                        using (var content = new GeneratedBytes(4133))
                                            Assert.Equal(SHA256.HashData(content), SHA256.HashData(reader));
                                        await WaitNoHandlesAsync(() => projection.HasActiveHandle);
                                        Console.WriteLine("V8_SEQ_NATIVE_ABANDON_ACK_BEFORE_CLOSE_G1_VISIBLE");
                                    }
                                }
                                if (native) await RunKernelAsync(mount, () => LinuxE2eeFuseMountHost.RunV8OwnerForeground(projection), Abandon);
                                else await Abandon();
                            }, knownLengthTarget: expected, knownLengthCommunication: phrase,
                            allocateKnownLengthOperation: () => abandoned, requireKernel: native);
                    }
                    else
                    {
                        using var http = new HttpClient(TrustLoopback()) { BaseAddress = Origin(writing) };
                        http.DefaultRequestHeaders.Authorization = new("Bearer", await LoginAsync(writing, owner));
                        using var body = new ByteArrayContent(JsonSerializer.SerializeToUtf8Bytes(
                            new V8SequentialReservation(expected, abandoned, length, V8SequentialSavePreparation.PlainChunkLimit),
                            new JsonSerializerOptions(JsonSerializerDefaults.Web)));
                        body.Headers.ContentType = new("application/json");
                        using var begin = await http.PostAsync(V8SequentialReplacementHttp.Route + "/begin", body, login.Token);
                        Assert.Equal(HttpStatusCode.NoContent, begin.StatusCode);
                    }
                    await using (var db = Open())
                    {
                        var retained = Assert.Single(await db.Set<V8SequentialAdmissionRecord>().AsNoTracking().ToArrayAsync());
                        Assert.Equal(abandoned, retained.SaveId);
                        Assert.Null(retained.ReadyCommitSha256);
                        Assert.Empty(await db.Set<V8SequentialOrdinalRecord>().AsNoTracking().ToArrayAsync());
                        Assert.Single(await db.Set<V8SaveOperationReceipt>().AsNoTracking().ToArrayAsync());
                        Assert.Equal(1, (await db.V8VolumeAuthorities.AsNoTracking().SingleAsync()).CatalogRevision);
                        Assert.NotNull(await new V8FileDescriptorStore(db).ReadCommittedOwnAsync(expected.File, owner, 1, login.Token));
                    }
                    using (var content = new GeneratedBytes(length))
                        Assert.Equal(expected, await client.ReplacePrivateSequentialOwnerFileAsync(session, expected,
                            saved, length, content, group, phrase, login.Token));
                    using (var stream = new GeneratedBytes(4133))
                    {
                        var draft = await client.PrepareNamedOwnerRootFileAsync(session, state, "second-after-abandon.bin",
                            stream, stream.Length, volumePass, phrase, login.Token, chunkSize: 4096);
                        await client.BeginOwnerFileSaveAsync(session, draft, login.Token);
                        for (int i = 0; i < draft.ChunkCount; i++) await client.StageOwnerFileChunkAsync(session, draft, i, login.Token);
                        Assert.Equal(1, (await client.CommitOwnerFileSaveAsync(session, draft, login.Token)).Generation);
                        otherTarget = new(draft.File, 2);
                    }
                    await drain.StopAndDrainAsync(login.Token);
                }
                finally { CryptographicOperations.ZeroMemory(group); }
            }
            var secondDrain = new V8SequentialWriterDrain();
            await using (var otherWriter = BuildHttps(otherTarget, writerDrain: secondDrain))
            {
                await otherWriter.StartAsync();
                using var http = new HttpClient(TrustLoopback()) { BaseAddress = Origin(otherWriter) };
                http.DefaultRequestHeaders.Authorization = new("Bearer", await LoginAsync(otherWriter, owner));
                using var body = new ByteArrayContent(JsonSerializer.SerializeToUtf8Bytes(
                    new V8SequentialReservation(otherTarget, Guid.NewGuid(), length - 123, V8SequentialSavePreparation.PlainChunkLimit),
                    new JsonSerializerOptions(JsonSerializerDefaults.Web)));
                body.Headers.ContentType = new("application/json");
                using var refused = await http.PostAsync(V8SequentialReplacementHttp.Route + "/begin", body, login.Token);
                Assert.Equal(HttpStatusCode.Conflict, refused.StatusCode);
                await secondDrain.StopAndDrainAsync(login.Token);
            }
            await using (var db = Open())
            {
                var rows = await db.Set<V8SequentialAdmissionRecord>().AsNoTracking().ToArrayAsync();
                Assert.Equal(2, rows.Length);
                Assert.Null(Assert.Single(rows, r => r.SaveId == abandoned).ReadyCommitSha256);
                Assert.NotNull(Assert.Single(rows, r => r.SaveId == saved).ReadyCommitSha256);
                Assert.Equal(3, (await db.V8VolumeAuthorities.AsNoTracking().SingleAsync()).CatalogRevision);
                Assert.Equal(3, await db.Set<V8SaveOperationReceipt>().CountAsync());
                Assert.NotNull(await new V8FileDescriptorStore(db).ReadCommittedOwnAsync(otherTarget.File, owner, 1, login.Token));
                await Assert.ThrowsAsync<InvalidDataException>(() => V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(
                    db, storage, new(deployment, volume, 1, 3), ownerPin, login.Token));
            }
            await using (var old = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>()
                .UseSqlite($"Data Source={Path.Combine(prior, V8QuiescedLocalPair.DatabaseFile)};Mode=ReadOnly;Pooling=False").Options))
                Assert.Equal(priorReport, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(old,
                    new LocalStorageProvider(Path.Combine(prior, V8QuiescedLocalPair.ObjectsDirectory)),
                    new(deployment, volume, 1, 1), ownerPin, login.Token));
            Console.WriteLine("V8_SEQ_ABANDON_RETAINED_ONE_COMPLETE_ONE_THIRD_409_PAIR_DENIED_NO_CREDIT");
        }

        async Task VerifyInitialStreamAsync(V8PinnedReadScope original)
        {
            const long streamLength = 9L * 1024 * 1024 + 37;
            const string streamPath = "stream-parent/large-initial.bin";
            byte[]? overlayOracle = initialOverlay ? new byte[streamLength] : null;
            byte[]? replayG1 = null, replayG2 = null;
            Guid replayG2Save = Guid.Empty;
            const string secondOverlayPath = "stream-parent/second-overlay.bin";
            const int secondOverlayLength = 2 * 1024 * 1024 + 13;
            byte[]? secondOverlayOracle = initialMultiOverlay ? new byte[secondOverlayLength] : null;
            V8PinnedReadScope? secondOverlayFinal = null;
            var target = new V8PinnedReadScope(new(deployment, volume, Guid.NewGuid(), 1), 1);
            Guid operation = Guid.NewGuid(), parent = Guid.NewGuid();
            var drain = new V8SequentialWriterDrain();
            Guid otherResolvedVolume = resolvedStreams ? Guid.NewGuid() : Guid.Empty;
            const string otherOwnerId = "resolved-second-stable-id", otherLogin = "resolved-second-login-name";
            byte[] otherPhrase = "synthetic resolved second owner"u8.ToArray();
            var otherEnrollment = resolvedStreams
                ? V8CommunicationIdentity.CreateEnrollment(otherPhrase, V8CommunicationIdentity.CreateSalt(), 1, deployment, otherOwnerId) : null;
            V8SlotSignerPin? otherPin = otherEnrollment is null ? null : new(otherOwnerId, otherEnrollment.Card.Fingerprint);
            string InitialPath(V8FileDekContext file) => normalResolvedWire ? V8SequentialReplacementHttp.NormalResolvedInitialPath(file)
                : resolvedStreams ? V8SequentialReplacementHttp.ResolvedInitialPath(file) : V8SequentialReplacementHttp.InitialPath(file);
            string ContinuationPath(V8FileDekContext file) => normalResolvedWire ? V8SequentialReplacementHttp.NormalResolvedContinuationPath(file)
                : resolvedStreams ? V8SequentialReplacementHttp.ResolvedContinuationPath(file) : V8SequentialReplacementHttp.InitialContinuationPath(file);
            string differentialRoute = normalResolvedWire ? V8PrivateDifferentialHttp.NormalResolvedRoute : V8PrivateDifferentialHttp.ResolvedRoute;
            await using (var writing = BuildHttps(writerDrain: drain, nestedHierarchy: true, namedInitialStream: !resolvedStreams,
                volumeDifferential: initialSameMount, volumeInitialContinuation: initialSameMount && !resolvedStreams, resolveStreams: resolvedStreams, normalResolvedWire: normalResolvedWire))
            {
                await writing.StartAsync();
                var replayObserver = sqliteReplayRisk ? new SqliteReplayRiskObserver(TrustLoopback(), Open, storage, Path.Combine(root.FullName, "objects"), sqliteCommitDisconnect, sqliteReadOnlyFault, sqliteLockFault, dbFullFault) : null;
                if (sqliteReplayRisk)
                    Assert.True(native && normalResolvedWire && initialSameMount && initialOverlay);
                var wire = new ObserveInitialStream(replayObserver is null ? TrustLoopback() : replayObserver, InitialPath(target.File), initialOverlay && OperatingSystem.IsLinux(), timeoutFinal: normalResolvedWire);
                Uri clientOrigin = normalResolvedWire ? new UriBuilder(Origin(writing)) { Host = "localhost" }.Uri : Origin(writing);
                async Task<string> LoginClientOriginAsync(string account)
                {
                    if (!normalResolvedWire) return await LoginAsync(writing, account);
                    using var transport = new HttpClient(TrustLoopback()) { BaseAddress = clientOrigin };
                    return await new CistaNasApiClient(transport).LoginAsync(account, fixturePassword, login.Token);
                }
                using var client = new CistaNasV8SigningIdentityClient(clientOrigin, await LoginClientOriginAsync(owner), wire);
                var session = client.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync()), deployment, ownerPin);
                if (normalResolvedWire)
                {
                    Assert.True(client.IsVerifiedNormalWriterSession);
                    Assert.False(client.IsNumericLoopbackSession);
                    Assert.False(await client.IsPrivateVolumeDifferentialAvailableAsync(session, volume, login.Token));
                    Assert.True(await client.IsPrivateVolumeDifferentialAvailableAsync(session, volume, login.Token, resolvedScope: true));
                }
                var state = Assert.IsType<V8OwnOwnerVolume>(await client.ReadOwnOwnerVolumeAsync(session, volume));
                using var key = V8OwnerPasswordBootstrap.Open(state.Scope, state.PasswordWrap, volumePass);
                byte[] group = key.Borrow().ToArray();
                try
                {
                    var dir = V8NamespaceRecords.Seal("stream-parent", group, new(deployment, volume, parent, null, null, 1, 1, 0, parent),
                        ownerPin, phrase, ownerEnrollment.Salt, 1);
                    Assert.True(await client.CreateVerifiedOwnerRootDirectoryAsync(session, dir, login.Token));
                    var signedName = V8NamespaceRecords.Seal("large-initial.bin", group,
                        new(deployment, volume, Guid.NewGuid(), parent, target.File.FileId, 1, 1, 1, operation),
                        ownerPin, phrase, ownerEnrollment.Salt, 1);
                    string path = InitialPath(target.File);
                    using (var http = new HttpClient(TrustLoopback()) { BaseAddress = Origin(writing) })
                    {
                        http.DefaultRequestHeaders.Authorization = new("Bearer", await LoginAsync(writing, receiver));
                        using var refused = await http.GetAsync(path + $"/capability?volume={volume:D}", login.Token);
                        Assert.Equal(HttpStatusCode.NotFound, refused.StatusCode);
                        http.DefaultRequestHeaders.Authorization = new("Bearer", await LoginAsync(writing, owner));
                        using var wrongVolume = await http.GetAsync(InitialPath(target.File with { VolumeId = Guid.NewGuid() })
                            + $"/capability?volume={volume:D}", login.Token);
                        Assert.Equal(HttpStatusCode.NotFound, wrongVolume.StatusCode);
                    }
                    if (resolvedStreams)
                    {
                        await using (var setup = writing.Services.CreateAsyncScope())
                        {
                            var accounts = setup.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
                            Assert.True((await accounts.CreateAsync(new() { Id = otherOwnerId, UserName = otherLogin }, fixturePassword)).Succeeded);
                            Assert.Equal(V8EnrollmentResult.Created, await setup.ServiceProvider.GetRequiredService<V8SigningIdentityRegistry>()
                                .RegisterOwnAsync(deployment, otherOwnerId, otherEnrollment!, login.Token));
                            if (normalResolvedWire)
                            {
                                // Test fixture provisions the already pinned second owner before exercising the limited normal writer.
                                using var material = V8OwnerPasswordBootstrap.Create(new(deployment, otherResolvedVolume, otherOwnerId, 8, 1), volumePass);
                                Assert.Equal(V8BootstrapResult.Created, await setup.ServiceProvider.GetRequiredService<V8VolumeBootstrap>()
                                    .CreateAsync(deployment, otherOwnerId, otherResolvedVolume, material.PasswordWrap, login.Token));
                            }
                        }
                        string staleToken = await LoginAsync(writing, otherLogin);
                        using var secondOwner = new CistaNasV8SigningIdentityClient(clientOrigin,
                            normalResolvedWire ? await LoginClientOriginAsync(otherLogin) : staleToken, TrustLoopback());
                        var secondSession = secondOwner.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await secondOwner.GetOwnAsync()), deployment, otherPin!);
                        if (!normalResolvedWire)
                            Assert.Equal(V8OwnerVolumeCreation.Created, await secondOwner.CreateOwnerVolumeAsync(secondSession,
                                secondOwner.PrepareOwnerVolume(secondSession, otherResolvedVolume, volumePass)));
                        var otherState = Assert.IsType<V8OwnOwnerVolume>(await secondOwner.ReadOwnOwnerVolumeAsync(secondSession, otherResolvedVolume));
                        using var otherKey = V8OwnerPasswordBootstrap.Open(otherState.Scope, otherState.PasswordWrap, volumePass);
                        byte[] otherGroup = otherKey.Borrow().ToArray();
                        try
                        {
                            var otherFile = new V8FileDekContext(deployment, otherResolvedVolume, Guid.NewGuid(), 1);
                            string otherPath = InitialPath(otherFile);
                            using var http = new HttpClient(TrustLoopback()) { BaseAddress = Origin(writing) };
                            http.DefaultRequestHeaders.Authorization = new("Bearer", staleToken);
                            using (var ownCapability = await http.GetAsync(otherPath + "/overlay-capability", login.Token))
                            {
                                Assert.Equal(HttpStatusCode.OK, ownCapability.StatusCode);
                                Assert.Equal(new V8PinnedReadScope(otherFile, 1),
                                    (await ownCapability.Content.ReadFromJsonAsync<V8PrivateInitialOverlayCapability>(login.Token))?.Target);
                            }
                            using (var volumeCap = await http.GetAsync(differentialRoute
                                + V8SequentialReplacementHttp.ResolvedVolumePath(otherFile) + $"/volume-capability?volume={otherResolvedVolume:D}", login.Token))
                            {
                                Assert.Equal(HttpStatusCode.OK, volumeCap.StatusCode);
                                var resolvedVolume = Assert.IsType<V8PrivateDifferentialVolumeCapability>(await volumeCap.Content.ReadFromJsonAsync<V8PrivateDifferentialVolumeCapability>(login.Token));
                                Assert.Equal(otherState.Scope, resolvedVolume.Scope);
                            }
                            if (normalResolvedWire)
                            {
                                using var privateDenied = await http.GetAsync(V8SequentialReplacementHttp.ResolvedInitialPath(otherFile) + "/overlay-capability", login.Token);
                                Assert.Equal(HttpStatusCode.NotFound, privateDenied.StatusCode);
                            }
                            string normalInitial = V8SequentialReplacementHttp.NormalResolvedInitialPath(otherFile);
                            string normalVolume = V8PrivateDifferentialHttp.NormalResolvedRoute + V8SequentialReplacementHttp.ResolvedVolumePath(otherFile);
                            using (var normalCap = await http.GetAsync(normalInitial + "/overlay-capability", login.Token))
                            {
                                Assert.Equal(HttpStatusCode.OK, normalCap.StatusCode);
                                Assert.True(normalCap.Headers.CacheControl?.NoStore);
                                var cap = Assert.IsType<V8PrivateInitialOverlayCapability>(await normalCap.Content.ReadFromJsonAsync<V8PrivateInitialOverlayCapability>(login.Token));
                                Assert.Equal(V8SequentialReplacementHttp.NormalResolvedInitialOverlayCapabilityVersion, cap.Protocol);
                                Assert.Equal(new V8PinnedReadScope(otherFile, 1), cap.Target);
                            }
                            using (var normalCap = await http.GetAsync(normalVolume + $"/volume-capability?volume={otherResolvedVolume:D}", login.Token))
                            {
                                Assert.Equal(HttpStatusCode.OK, normalCap.StatusCode);
                                var cap = Assert.IsType<V8PrivateDifferentialVolumeCapability>(await normalCap.Content.ReadFromJsonAsync<V8PrivateDifferentialVolumeCapability>(login.Token));
                                Assert.Equal(V8PrivateDifferentialHttp.NormalResolvedVolumeCapabilityVersion, cap.Protocol);
                                Assert.Equal(otherState.Scope, cap.Scope);
                            }
                            http.DefaultRequestHeaders.Authorization = null;
                            using (var anonymous = await http.GetAsync(normalInitial + "/overlay-capability", login.Token))
                                Assert.Equal(HttpStatusCode.Unauthorized, anonymous.StatusCode);
                            http.DefaultRequestHeaders.Authorization = new("Bearer", await LoginAsync(writing, receiver));
                            using (var receiverDenied = await http.GetAsync(normalInitial + "/overlay-capability", login.Token))
                                Assert.Equal(HttpStatusCode.NotFound, receiverDenied.StatusCode);
                            using (var receiverDenied = await http.GetAsync(normalVolume + $"/volume-capability?volume={otherResolvedVolume:D}", login.Token))
                                Assert.Equal(HttpStatusCode.NotFound, receiverDenied.StatusCode);
                            http.DefaultRequestHeaders.Authorization = new("Bearer", staleToken);
                            using (var wrong = await http.GetAsync(V8SequentialReplacementHttp.NormalResolvedInitialPath(otherFile with { DeploymentId = Guid.NewGuid() })
                                + "/overlay-capability", login.Token)) Assert.Equal(HttpStatusCode.NotFound, wrong.StatusCode);
                            using (var wrong = await http.GetAsync(V8SequentialReplacementHttp.NormalResolvedInitialPath(otherFile with { KeyEpoch = 2 })
                                + "/overlay-capability", login.Token)) Assert.Equal(HttpStatusCode.NotFound, wrong.StatusCode);
                            var otherSave = Guid.NewGuid();
                            var otherName = V8NamespaceRecords.Seal("not-created.bin", otherGroup,
                                new(deployment, otherResolvedVolume, Guid.NewGuid(), null, otherFile.FileId, 1, 1, 1, otherSave),
                                otherPin!, otherPhrase, otherEnrollment!.Salt, 1);
                            var body = new V8InitialOverlayReservation(new(otherFile, 1), Guid.NewGuid(), otherSave,
                                V8SequentialSavePreparation.MaxPlainLength, otherName);
                            using (var content = new ByteArrayContent(JsonSerializer.SerializeToUtf8Bytes(body, new JsonSerializerOptions(JsonSerializerDefaults.Web))))
                            {
                                content.Headers.ContentType = new("application/json");
                                using var crossBody = await http.PostAsync(InitialPath(otherFile with { FileId = Guid.NewGuid() }) + "/overlay-begin", content, login.Token);
                                Assert.Equal(HttpStatusCode.NotFound, crossBody.StatusCode);
                            }
                            using (var wrongEpoch = await http.GetAsync(InitialPath(otherFile with { KeyEpoch = 2 }) + "/overlay-capability", login.Token))
                                Assert.Equal(HttpStatusCode.NotFound, wrongEpoch.StatusCode);
                            using (var wrongDeployment = await http.GetAsync(InitialPath(otherFile with { DeploymentId = Guid.NewGuid() }) + "/overlay-capability", login.Token))
                                Assert.Equal(HttpStatusCode.NotFound, wrongDeployment.StatusCode);
                            http.DefaultRequestHeaders.Authorization = new("Bearer", await LoginAsync(writing, owner));
                            using (var foreign = await http.GetAsync(otherPath + "/overlay-capability", login.Token))
                                Assert.Equal(HttpStatusCode.NotFound, foreign.StatusCode);
                            using (var foreignVolume = await http.GetAsync(differentialRoute
                                + V8SequentialReplacementHttp.ResolvedVolumePath(otherFile) + $"/volume-capability?volume={otherResolvedVolume:D}", login.Token))
                                Assert.Equal(HttpStatusCode.NotFound, foreignVolume.StatusCode);
                            using (var own = await http.GetAsync(path + "/overlay-capability", login.Token))
                                Assert.Equal(HttpStatusCode.OK, own.StatusCode);
                            await using (var setup = writing.Services.CreateAsyncScope())
                            {
                                var users = setup.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
                                var account = Assert.IsType<ApplicationUser>(await users.FindByNameAsync(otherLogin));
                                Assert.True((await users.UpdateSecurityStampAsync(account)).Succeeded);
                            }
                            http.DefaultRequestHeaders.Authorization = new("Bearer", staleToken);
                            using (var stale = await http.GetAsync(otherPath + "/overlay-capability", login.Token))
                                Assert.Equal(HttpStatusCode.NotFound, stale.StatusCode);
                            using (var stale = await http.GetAsync(normalInitial + "/overlay-capability", login.Token))
                                Assert.Equal(HttpStatusCode.NotFound, stale.StatusCode);
                            http.DefaultRequestHeaders.Authorization = new("Bearer", await LoginAsync(writing, otherLogin));
                            using (var fresh = await http.GetAsync(otherPath + "/overlay-capability", login.Token))
                                Assert.Equal(HttpStatusCode.OK, fresh.StatusCode);
                            await using var checkedDb = Open();
                            Assert.Empty(await checkedDb.Set<V8InitialOverlayDraftRecord>().AsNoTracking().ToArrayAsync());
                            Console.WriteLine("V8_RESOLVED_OWNER_TWO_VOLUMES_CROSS_BODY_STALE_STAMP_DENIED");
                            Console.WriteLine("V8_NORMAL_RESOLVED_DISTINCT_CAPABILITIES_AUTHORITY_AND_STAMP_VERIFIED");
                            if (normalResolvedWire) Console.WriteLine("V8_NORMAL_CLIENT_DISTINCT_WIRE_NO_PRIVATE_FALLBACK");
                        }
                        finally { CryptographicOperations.ZeroMemory(otherGroup); }
                    }
                    wire.AfterBegin = async () =>
                    {
                        await using var db = Open();
                        var row = Assert.Single(await db.Set<V8SequentialAdmissionRecord>().AsNoTracking().ToArrayAsync());
                        if (initialOverlay && OperatingSystem.IsLinux())
                        {
                            // Real create allocates its own identities. Verify
                            // the actual signed record instead of injecting IDs.
                            target = new(new(row.DeploymentId, row.VolumeId, row.FileId, row.KeyEpoch), 1);
                            signedName = Assert.IsType<V8AuthenticatedNamespaceRecord>(V8SequentialInitialNameBinding.Decode(row.InitialAuthenticatedName));
                            Assert.True(V8NamespaceRecords.Verify(signedName.Mutation, ownerPin, ownerEnrollment.Card, signedName));
                            Assert.Equal(parent, signedName.Mutation.ParentNodeId);
                            Assert.Equal(target.File.FileId, signedName.Mutation.FileId);
                        }
                        Assert.Equal(JsonSerializer.SerializeToUtf8Bytes(signedName), row.InitialAuthenticatedName);
                        Assert.Null(row.ReadyCommitSha256);
                        Assert.Empty(await db.Set<V8SequentialOrdinalRecord>().AsNoTracking().ToArrayAsync());
                        Assert.False(await db.Set<V8FileDescriptorRecord>().AnyAsync(f => f.FileId == target.File.FileId));
                        Assert.False(await db.Set<V8NamespaceNodeRecord>().AnyAsync(f => f.FileId == target.File.FileId));
                        var visible = Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(session,
                            ownerEnrollment.Card, volume, 1, group, login.Token));
                        Assert.Equal(2, visible.CatalogRevision);
                        Assert.DoesNotContain(visible.Entries, e => e.RelativePath == streamPath);
                    };
                    if (initialOverlay)
                    {
                        using (var http = new HttpClient(TrustLoopback()) { BaseAddress = Origin(writing) })
                        {
                            http.DefaultRequestHeaders.Authorization = new("Bearer", await LoginAsync(writing, receiver));
                            using var refused = await http.GetAsync(path + "/overlay-capability", login.Token);
                            Assert.Equal(HttpStatusCode.NotFound, refused.StatusCode);
                        }
                        const int page = V8FuseRandomWriteSession.PageBytes;
                        byte[] editedBytes = [0x2D, 0x51, 0xC8, 0xF4];
                        editedBytes.CopyTo(overlayOracle!, 15);
                        editedBytes.AsSpan(0, 2).CopyTo(overlayOracle!.AsSpan(page + 15));
                        editedBytes.CopyTo(overlayOracle!, overlayOracle!.Length - editedBytes.Length);
                        async Task HiddenBeforePublication()
                        {
                            var before = Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(session,
                                ownerEnrollment.Card, volume, 1, group, login.Token));
                            Assert.DoesNotContain(before.Entries, e => e.RelativePath == streamPath);
                        }
                        const long nextOffset = 1234567;
                        byte[] nextG2 = [0x91, 0x52, 0xA7], nextG3 = [0xB5, 0x64, 0xD1];
                        async Task VerifySameMountGeneration(long generation)
                        {
                            var listing = Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(session,
                                ownerEnrollment.Card, volume, 1, group, login.Token));
                            Assert.Equal(generation + 2, listing.CatalogRevision);
                            Assert.Equal(new V8PinnedReadScope(target.File, generation),
                                Assert.Single(listing.Entries.Where(e => e.RelativePath == streamPath)).FileScope);
                            if (finalByteLimits is not null && generation == 1)
                            {
                                // A genuine authenticated normal HTTPS begin is
                                // exactly one ciphertext byte beyond retained quota,
                                // even though it remains well below the per-file cap.
                                var tooLong = new V8SequentialReservation(new(target.File, 2), Guid.NewGuid(),
                                    streamLength + spareCipherByte + 1, V8SequentialSavePreparation.PlainChunkLimit);
                                Assert.True(tooLong.Length < finalByteLimits.MaxPlainLength);
                                long charge = E2eeCrypto.ComputeEncryptedLength(streamLength, V8SequentialSavePreparation.PlainChunkLimit);
                                long deniedCharge = E2eeCrypto.ComputeEncryptedLength(tooLong.Length, V8SequentialSavePreparation.PlainChunkLimit);
                                Assert.Equal(finalByteLimits.MaxRetainedCiphertextBytes + 1, charge + deniedCharge);
                                string priorDb, priorObjects;
                                await using (var db = Open())
                                {
                                    Assert.Equal(charge, await db.Set<V8SequentialAdmissionRecord>().AsNoTracking()
                                        .Where(r => r.DeploymentId == deployment && r.VolumeId == volume).SumAsync(r => r.ReservedCiphertextBytes));
                                    priorDb = await V8StoppedNamedInitialLogicalCut.ComputeAsync(db, null, login.Token);
                                    priorObjects = await CapacityObjectsSha();
                                }
                                using (var capacityProbe = new HttpClient(TrustLoopback()) { BaseAddress = clientOrigin })
                                {
                                    capacityProbe.DefaultRequestHeaders.Authorization = new("Bearer", await LoginClientOriginAsync(owner));
                                    using var capacityBody = new ByteArrayContent(JsonSerializer.SerializeToUtf8Bytes(tooLong,
                                        new JsonSerializerOptions(JsonSerializerDefaults.Web)));
                                    capacityBody.Headers.ContentType = new("application/json");
                                    using var capacityDenied = await capacityProbe.PostAsync(ContinuationPath(target.File) + "/begin", capacityBody, login.Token);
                                    Assert.Equal(HttpStatusCode.Conflict, capacityDenied.StatusCode);
                                }
                                await using (var db = Open())
                                {
                                    Assert.Equal(priorDb, await V8StoppedNamedInitialLogicalCut.ComputeAsync(db, null, login.Token));
                                    Assert.Equal(priorObjects, await CapacityObjectsSha());
                                    Assert.False(await db.Set<V8SequentialAdmissionRecord>().AnyAsync(r => r.SaveId == tooLong.SaveId));
                                    Assert.False(await db.Set<V8SequentialOrdinalRecord>().AnyAsync(r => r.SaveId == tooLong.SaveId));
                                    Assert.False(await db.Set<V8SaveOperationReceipt>().AnyAsync(r => r.SaveId == tooLong.SaveId));
                                    Assert.Equal(1L, (await db.Set<V8FileDescriptorRecord>().AsNoTracking()
                                        .SingleAsync(r => r.DeploymentId == deployment && r.VolumeId == volume && r.FileId == target.File.FileId)).Generation);
                                }
                                Console.WriteLine($"V8_RISK_CAPACITY_LAST_BYTE_HTTPS ID=R-121 REMAINING={spareCipherByte} LIMIT={finalByteLimits.MaxRetainedCiphertextBytes} REQUIRED={charge + deniedCharge} HTTP409 G1_CURRENT DB_OBJECTS_EXACT");
                                async Task<string> CapacityObjectsSha()
                                {
                                    using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                                    foreach (string objectKey in (await storage.ListAsync(null, login.Token)).Order(StringComparer.Ordinal))
                                    {
                                        byte[] body = Assert.IsType<byte[]>(await storage.ReadAsync(objectKey, login.Token));
                                        try
                                        {
                                            hash.AppendData(System.Text.Encoding.UTF8.GetBytes(objectKey + "\n"));
                                            hash.AppendData(SHA256.HashData(body));
                                        }
                                        finally { CryptographicOperations.ZeroMemory(body); }
                                    }
                                    return Convert.ToHexString(hash.GetHashAndReset());
                                }
                            }
                            if (sqliteReplayRisk && generation == 1)
                            {
                                replayG1 = overlayOracle!.ToArray();
                                replayG2 = replayG1.ToArray();
                                nextG2.CopyTo(replayG2, checked((int)nextOffset));
                                replayObserver!.Arm(target.File);
                            }
                            if (sqliteReplayRisk && generation == 2)
                                replayG2Save = replayObserver!.Finish();
                            if (finalByteLimits is not null && generation == 2)
                            {
                                long charge = E2eeCrypto.ComputeEncryptedLength(streamLength, V8SequentialSavePreparation.PlainChunkLimit);
                                await using var db = Open();
                                var rows = await db.Set<V8SequentialAdmissionRecord>().AsNoTracking()
                                    .Where(r => r.DeploymentId == deployment && r.VolumeId == volume && r.FileId == target.File.FileId)
                                    .OrderBy(r => r.ExpectedGeneration).ToArrayAsync();
                                Assert.Equal(new long[] { 0, 1 }, rows.Select(r => r.ExpectedGeneration).ToArray());
                                Assert.All(rows, r => { Assert.Equal(charge, r.ReservedCiphertextBytes); Assert.NotNull(r.ReadyCommitSha256); });
                                Assert.Equal((long)spareCipherByte, finalByteLimits.MaxRetainedCiphertextBytes - rows.Sum(r => r.ReservedCiphertextBytes));
                                var receipts = await db.Set<V8SaveOperationReceipt>().AsNoTracking().Where(r =>
                                    r.DeploymentId == deployment && r.VolumeId == volume && r.FileId == target.File.FileId)
                                    .OrderBy(r => r.CompletedGeneration).Select(r => r.CompletedGeneration).ToArrayAsync();
                                Assert.Equal(new long?[] { 1, 2 }, receipts);
                                Console.WriteLine($"V8_RISK_CAPACITY_LAST_BYTE_HTTPS ID=R-121 NORMAL_FUSE_G2 EXACT_CIPHERTEXT={rows.Sum(r => r.ReservedCiphertextBytes)} REMAINING={spareCipherByte} EXACT_RECEIPTS");
                            }
                            if (generation == 2 && resolvedStreams)
                            {
                                var g3Cap = await client.ReadPrivateDifferentialWriteCapabilityAsync(session, volume, login.Token, target.File, resolvedScope: true);
                                Assert.Equal(new V8PinnedReadScope(target.File, 3), g3Cap?.Target);
                                string DifferentialPath(V8FileDekContext file) => differentialRoute
                                    + V8PrivateDifferentialHttp.ResolvedFilePrefix(file) + $"/capability-v3?volume={volume:D}";
                                using var probe = new HttpClient(TrustLoopback()) { BaseAddress = Origin(writing) };
                                probe.DefaultRequestHeaders.Authorization = new("Bearer", await LoginAsync(writing, receiver));
                                using (var wrongOwner = await probe.GetAsync(DifferentialPath(target.File), login.Token))
                                    Assert.Equal(HttpStatusCode.NotFound, wrongOwner.StatusCode);
                                probe.DefaultRequestHeaders.Authorization = new("Bearer", await LoginAsync(writing, owner));
                                foreach (var wrongFile in new[] { target.File with { VolumeId = Guid.NewGuid() },
                                    target.File with { KeyEpoch = 2 }, target.File with { FileId = Guid.NewGuid() } })
                                    using (var missing = await probe.GetAsync(DifferentialPath(wrongFile), login.Token))
                                        Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);
                                Console.WriteLine("V8_RESOLVED_DELTA_ROUTE_VOLUME_EPOCH_FILE_RECEIVER_DENIED");
                            }
                            if (generation != 1) return;
                            var capability = await client.ReadPrivateNamedSequentialWriteCapabilityAsync(session, volume, login.Token,
                                target.File, initialContinuation: true, resolvedScope: resolvedStreams);
                            Assert.Equal(new V8PinnedReadScope(target.File, 2), capability?.Target);
                            // Both the exact path volume and authenticated caller remain mandatory.
                            using var http = new HttpClient(TrustLoopback()) { BaseAddress = Origin(writing) };
                            string continuationPath = ContinuationPath(target.File);
                            http.DefaultRequestHeaders.Authorization = new("Bearer", await LoginAsync(writing, receiver));
                            using var denied = await http.GetAsync(continuationPath + $"/capability?volume={volume:D}", login.Token);
                            Assert.Equal(HttpStatusCode.NotFound, denied.StatusCode);
                            http.DefaultRequestHeaders.Authorization = new("Bearer", await LoginAsync(writing, owner));
                            using var wrong = await http.GetAsync(ContinuationPath(target.File with { VolumeId = Guid.NewGuid() })
                                + $"/capability?volume={volume:D}", login.Token);
                            Assert.Equal(HttpStatusCode.NotFound, wrong.StatusCode);
                            Console.WriteLine("V8_INITIAL_OVERLAY_SCOPED_G2_RECEIVER_WRONG_VOLUME_DENIED");
                        }
                        async Task VerifySecondOverlayGeneration(long generation)
                        {
                            var catalog = Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(session,
                                ownerEnrollment.Card, volume, 1, group, login.Token));
                            Assert.Equal(5 + generation, catalog.CatalogRevision);
                            Assert.Equal(new V8PinnedReadScope(target.File, 3),
                                Assert.Single(catalog.Entries.Where(e => e.RelativePath == streamPath)).FileScope);
                            var current = Assert.IsType<V8PinnedReadScope>(Assert.Single(catalog.Entries.Where(e => e.RelativePath == secondOverlayPath)).FileScope);
                            Assert.NotEqual(target.File, current.File);
                            Assert.Equal(generation, current.ContentGeneration);
                            if (generation == 2) secondOverlayFinal = current;
                        }
                        void SecondOracle()
                        {
                            editedBytes.CopyTo(secondOverlayOracle!, 15);
                            editedBytes.CopyTo(secondOverlayOracle!, secondOverlayLength - editedBytes.Length);
                            nextG2.CopyTo(secondOverlayOracle!, page + 7);
                        }
                        if (native)
                        {
                            await WithNativeMountAsync(client, session, state, ownerEnrollment.Card, streamPath, volumePass, login.Token,
                                async (projection, mount, pathName) => await RunKernelAsync(mount,
                                    () => LinuxE2eeFuseMountHost.RunV8OwnerForeground(projection), async () =>
                                    {
                                        using var file = File.OpenHandle(pathName, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.ReadWrite);
                                        for (int ordinal = 0; ordinal < 7; ordinal++)
                                        {
                                            RandomAccess.Write(file, editedBytes, (long)ordinal * page + 15);
                                            Assert.InRange(projection.RetainedDirtyPageBytes, 0, 4 * page);
                                        }
                                        RandomAccess.SetLength(file, page + 17);
                                        RandomAccess.SetLength(file, streamLength - editedBytes.Length);
                                        Assert.Equal(streamLength - editedBytes.Length, RandomAccess.GetLength(file));
                                        RandomAccess.Write(file, editedBytes, RandomAccess.GetLength(file));
                                        byte[] check = new byte[4];
                                        Assert.Equal(4, RandomAccess.Read(file, check, page + 15));
                                        Assert.Equal(new byte[] { 0x2D, 0x51, 0, 0 }, check);
                                        await HiddenBeforePublication();
                                        Assert.Equal(streamLength, RandomAccess.GetLength(file));
                                        if (initialCloseOnly)
                                        {
                                            // No explicit fsync anywhere in this branch. Closing
                                            // ordinary OS handles must invoke the publication flush.
                                            file.Dispose();
                                            await WaitNoHandlesAsync(() => projection.HasActiveHandle);
                                            await VerifySameMountGeneration(1);
                                            if (Environment.GetEnvironmentVariable("CISTANAS_QA_SQLITE_RECIPIENT_TWO_SESSIONS") == "1")
                                            {
                                                Assert.True(native && normalResolvedWire && sqliteReplayRisk);
                                                // Two actual authenticated clients, independent receiver key
                                                // unlock, HTTP transport, reader/cache and login lifetime.
                                                using var deviceALife = CancellationTokenSource.CreateLinkedTokenSource(login.Token);
                                                using var deviceBLife = CancellationTokenSource.CreateLinkedTokenSource(login.Token);
                                                using var deviceA = new CistaNasV8SigningIdentityClient(clientOrigin,
                                                    await LoginClientOriginAsync(receiver), TrustLoopback());
                                                using var deviceB = new CistaNasV8SigningIdentityClient(clientOrigin,
                                                    await LoginClientOriginAsync(receiver), TrustLoopback());
                                                async Task<V8PinnedFileReader> OpenDevice(CistaNasV8SigningIdentityClient device, CancellationToken life)
                                                {
                                                    var receiverSession = device.BindReceiverSlots(Assert.IsType<V8OwnSigningIdentity>(
                                                        await device.GetOwnAsync(life)), deployment, recipientPin);
                                                    var receiverSlot = Assert.IsType<V8ReceiverSlotRegistration>(
                                                        await device.ReadReceiverSlotAsync(receiverSession, slot, life));
                                                    var deviceKey = Assert.IsType<CistaNasV8SigningIdentityClient.V8ReceivedKey>(
                                                        await device.ReadReceivedKeyAsync(receiverSession, expectedKey, receiverSlot, ownerPin));
                                                    var deviceCatalog = Assert.IsType<V8VerifiedNamespace>(await device.ListVerifiedReceiverNamespaceAsync(
                                                        receiverSession, deviceKey, slotPass, life));
                                                    var deviceEntry = Assert.Single(deviceCatalog.Entries, e => e.RelativePath == streamPath);
                                                    Assert.Equal(new V8PinnedReadScope(target.File, 1), deviceEntry.FileScope);
                                                    return await device.OpenRecipientPinnedFileAsync(receiverSession, deviceKey, deviceEntry.FileScope!,
                                                        deviceEntry.VerifiedMetadata!, slotPass, life, allowAuthenticatedRamCache: true);
                                                }
                                                async Task<string> DeviceSha(V8PinnedFileReader deviceReader, CancellationToken life)
                                                {
                                                    using var deviceHash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                                                    byte[] deviceBuffer = new byte[V8PinnedFileReader.MaxReadBytes];
                                                    try
                                                    {
                                                        Assert.Equal(streamLength, deviceReader.Length);
                                                        for (long at = 0; at < deviceReader.Length;)
                                                        {
                                                            int count = await deviceReader.ReadAsync(at, deviceBuffer, life);
                                                            Assert.Equal((int)Math.Min(deviceBuffer.Length, deviceReader.Length - at), count);
                                                            deviceHash.AppendData(deviceBuffer.AsSpan(0, count)); at += count;
                                                        }
                                                        return Convert.ToHexString(deviceHash.GetHashAndReset());
                                                    }
                                                    finally { CryptographicOperations.ZeroMemory(deviceBuffer); }
                                                }
                                                using var deviceAReader = await OpenDevice(deviceA, deviceALife.Token);
                                                using var deviceBReader = await OpenDevice(deviceB, deviceBLife.Token);
                                                string expectedDeviceSha = Convert.ToHexString(SHA256.HashData(overlayOracle!));
                                                var simultaneous = await Task.WhenAll(DeviceSha(deviceAReader, deviceALife.Token),
                                                    DeviceSha(deviceBReader, deviceBLife.Token));
                                                Assert.All(simultaneous, actual => Assert.Equal(expectedDeviceSha, actual));
                                                // Same cancellation and client disposal contract as logout.
                                                // It invalidates only this login and its authenticated RAM.
                                                deviceALife.Cancel();
                                                Assert.True(deviceAReader.Cancellation.IsCancellationRequested);
                                                byte[] untouched = Enumerable.Repeat((byte)0xA6, 64).ToArray(), attempt = untouched.ToArray();
                                                Exception? stopped = await Record.ExceptionAsync(async () =>
                                                    { _ = await deviceAReader.ReadAsync(0, attempt, login.Token); });
                                                Assert.True(stopped is OperationCanceledException or ObjectDisposedException, stopped?.ToString());
                                                Assert.Equal(untouched, attempt);
                                                deviceA.Dispose();
                                                Assert.False(deviceBReader.Cancellation.IsCancellationRequested);
                                                Assert.Equal(expectedDeviceSha, await DeviceSha(deviceBReader, deviceBLife.Token));
                                                Console.WriteLine($"V8_RISK_RECIPIENT_TWO_SESSIONS ID=R-079 PARALLEL_AUTHENTICATED_G1 SHA={expectedDeviceSha} FIRST_LOGOUT_READER_DENIED_BUFFER_UNCHANGED SECOND_FULL_REREAD");
                                            }
                                            bool pinnedRisk = Environment.GetEnvironmentVariable("CISTANAS_QA_SQLITE_PINNED_READ") == "1";
                                            Assert.False(pinnedRisk && !normalResolvedWire);
                                            // Separate authenticated sessions, with the ordinary bounded
                                            // one-chunk RAM cache. Each full pass starts at zero
                                            // after the preceding pass ended on the last ordinal.
                                            // Every ordinal therefore requires a fresh server fetch.
                                            using var peerLife = CancellationTokenSource.CreateLinkedTokenSource(login.Token);
                                            using var peerOwner = pinnedRisk ? new CistaNasV8SigningIdentityClient(
                                                clientOrigin, await LoginClientOriginAsync(owner), TrustLoopback()) : null;
                                            using var peerReceiver = pinnedRisk ? new CistaNasV8SigningIdentityClient(
                                                clientOrigin, await LoginClientOriginAsync(receiver), TrustLoopback()) : null;
                                            V8OwnerVolumesSession? peerSession = null;
                                            V8ReceiverSlotsSession? peerReceiverSession = null;
                                            CistaNasV8SigningIdentityClient.V8ReceivedKey? peerKey = null;
                                            if (pinnedRisk)
                                            {
                                                Assert.True(native && normalResolvedWire && initialSameMount);
                                                peerSession = peerOwner!.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(
                                                    await peerOwner.GetOwnAsync()), deployment, ownerPin);
                                                peerReceiverSession = peerReceiver!.BindReceiverSlots(Assert.IsType<V8OwnSigningIdentity>(
                                                    await peerReceiver.GetOwnAsync()), deployment, recipientPin);
                                                var registration = Assert.IsType<V8ReceiverSlotRegistration>(await peerReceiver.ReadReceiverSlotAsync(peerReceiverSession, slot));
                                                peerKey = Assert.IsType<CistaNasV8SigningIdentityClient.V8ReceivedKey>(await peerReceiver.ReadReceivedKeyAsync(peerReceiverSession, expectedKey, registration, ownerPin));
                                            }
                                            async Task<V8PinnedFileReader> OpenPeerOwner(long generation)
                                            {
                                                var catalog = Assert.IsType<V8VerifiedNamespace>(await peerOwner!.ListVerifiedOwnerNamespaceAsync(
                                                    peerSession!, ownerEnrollment.Card, volume, 1, group, peerLife.Token));
                                                var entry = Assert.Single(catalog.Entries, e => e.RelativePath == streamPath);
                                                Assert.Equal(new V8PinnedReadScope(target.File, generation), entry.FileScope);
                                                return await peerOwner.OpenVerifiedOwnerPinnedFileAsync(peerSession!, entry.FileScope!,
                                                    entry.VerifiedMetadata!, group, peerLife.Token, allowAuthenticatedRamCache: true);
                                            }
                                            async Task<V8PinnedFileReader> OpenPeerReceiver(long generation)
                                            {
                                                var catalog = Assert.IsType<V8VerifiedNamespace>(await peerReceiver!.ListVerifiedReceiverNamespaceAsync(
                                                    peerReceiverSession!, peerKey!, slotPass, peerLife.Token));
                                                var entry = Assert.Single(catalog.Entries, e => e.RelativePath == streamPath);
                                                Assert.Equal(new V8PinnedReadScope(target.File, generation), entry.FileScope);
                                                return await peerReceiver.OpenRecipientPinnedFileAsync(peerReceiverSession!, peerKey!, entry.FileScope!,
                                                    entry.VerifiedMetadata!, slotPass, peerLife.Token, allowAuthenticatedRamCache: true);
                                            }
                                            async Task<string> FullPeerSha(V8PinnedFileReader reader)
                                            {
                                                using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                                                byte[] buffer = new byte[V8PinnedFileReader.MaxReadBytes];
                                                try
                                                {
                                                    Assert.Equal(streamLength, reader.Length);
                                                    for (long offset = 0; offset < reader.Length;)
                                                    {
                                                        int read = await reader.ReadAsync(offset, buffer, peerLife.Token);
                                                        Assert.Equal((int)Math.Min(buffer.Length, reader.Length - offset), read);
                                                        hash.AppendData(buffer.AsSpan(0, read)); offset += read;
                                                    }
                                                    return Convert.ToHexString(hash.GetHashAndReset());
                                                }
                                                finally { CryptographicOperations.ZeroMemory(buffer); }
                                            }
                                            async Task AssertRecipientOldDenied(V8PinnedFileReader reader)
                                            {
                                                byte[] sentinel = Enumerable.Repeat((byte)0xA6, 64).ToArray(), buffer = sentinel.ToArray();
                                                var denied = await Assert.ThrowsAsync<HttpRequestException>(async () =>
                                                {
                                                    _ = await reader.ReadAsync(1024 * 1024, buffer, peerLife.Token);
                                                });
                                                Assert.Equal(HttpStatusCode.NotFound, denied.StatusCode);
                                                Assert.Equal(sentinel, buffer);
                                            }
                                            using var oldPeerG1 = pinnedRisk ? await OpenPeerOwner(1) : null;
                                            using var oldReceiverG1 = pinnedRisk ? await OpenPeerReceiver(1) : null;
                                            string? g1Sha = pinnedRisk ? Convert.ToHexString(SHA256.HashData(overlayOracle!)) : null;
                                            if (pinnedRisk)
                                            {
                                                Assert.Equal(g1Sha, await FullPeerSha(oldPeerG1!));
                                                Assert.Equal(g1Sha, await FullPeerSha(oldReceiverG1!));
                                                Console.WriteLine($"V8_RISK_SQLITE_PINNED_BEFORE_G2 OWNER_RECIPIENT_G1={g1Sha}");
                                            }
                                            using (var g2 = File.OpenHandle(pathName, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite))
                                                RandomAccess.Write(g2, nextG2, nextOffset);
                                            await WaitNoHandlesAsync(() => projection.HasActiveHandle);
                                            await VerifySameMountGeneration(2);
                                            using var newPeerG2 = pinnedRisk ? await OpenPeerOwner(2) : null;
                                            using var newReceiverG2 = pinnedRisk ? await OpenPeerReceiver(2) : null;
                                            string? g2Sha = null;
                                            if (pinnedRisk)
                                            {
                                                byte[] expectedG2 = overlayOracle!.ToArray();
                                                try
                                                {
                                                    nextG2.CopyTo(expectedG2, checked((int)nextOffset));
                                                    g2Sha = Convert.ToHexString(SHA256.HashData(expectedG2));
                                                }
                                                finally { CryptographicOperations.ZeroMemory(expectedG2); }
                                                Assert.Equal(g1Sha, await FullPeerSha(oldPeerG1!));
                                                Assert.Equal(g2Sha, await FullPeerSha(newPeerG2!));
                                                await AssertRecipientOldDenied(oldReceiverG1!);
                                                Assert.Equal(g2Sha, await FullPeerSha(newReceiverG2!));
                                                Console.WriteLine($"V8_RISK_SQLITE_PINNED_AFTER_G2 HELD_OWNER_G1={g1Sha} NEW_OWNER_RECEIVER_G2={g2Sha} OLD_RECEIVER_HTTP404_UNCHANGED");
                                            }
                                            using (var g3 = File.OpenHandle(pathName, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite))
                                                RandomAccess.Write(g3, nextG3, nextOffset);
                                            await WaitNoHandlesAsync(() => projection.HasActiveHandle);
                                            await VerifySameMountGeneration(3);
                                            nextG3.CopyTo(overlayOracle!, checked((int)nextOffset));
                                            if (pinnedRisk)
                                            {
                                                Assert.Equal(g1Sha, await FullPeerSha(oldPeerG1!));
                                                Assert.Equal(g2Sha, await FullPeerSha(newPeerG2!));
                                                await AssertRecipientOldDenied(newReceiverG2!);
                                                using var newPeerG3 = await OpenPeerOwner(3);
                                                using var newReceiverG3 = await OpenPeerReceiver(3);
                                                string g3Sha = Convert.ToHexString(SHA256.HashData(overlayOracle!));
                                                Assert.Equal(g3Sha, await FullPeerSha(newPeerG3));
                                                Assert.Equal(g3Sha, await FullPeerSha(newReceiverG3));
                                                Console.WriteLine($"V8_RISK_SQLITE_PINNED_AFTER_G3 HELD_OWNER_G1={g1Sha} HELD_OWNER_G2={g2Sha} NEW_OWNER_RECEIVER_G3={g3Sha} OLD_RECEIVER_HTTP404_UNCHANGED");
                                            }
                                            Console.WriteLine("V8_INITIAL_OVERLAY_NATIVE_CLOSE_ONLY_G1_G2_G3");
                                            if (initialMultiOverlay)
                                            {
                                                string secondPath = Path.Combine(mount, secondOverlayPath);
                                                using (var secondFile = File.OpenHandle(secondPath, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.ReadWrite))
                                                {
                                                    RandomAccess.Write(secondFile, editedBytes, 15);
                                                    RandomAccess.Write(secondFile, editedBytes, secondOverlayLength - editedBytes.Length);
                                                }
                                                await WaitNoHandlesAsync(() => projection.HasActiveHandle);
                                                await VerifySecondOverlayGeneration(1);
                                                using (var secondFile = File.OpenHandle(secondPath, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite))
                                                    RandomAccess.Write(secondFile, nextG2, page + 7);
                                                await WaitNoHandlesAsync(() => projection.HasActiveHandle);
                                                await VerifySecondOverlayGeneration(2);
                                                Assert.ThrowsAny<IOException>(() => File.OpenHandle(Path.Combine(mount, "stream-parent/third-overlay.bin"),
                                                    FileMode.CreateNew, FileAccess.ReadWrite, FileShare.ReadWrite).Dispose());
                                                SecondOracle();
                                                Console.WriteLine("V8_MULTI_OVERLAY_NATIVE_TWO_FILES_G3_G2_THIRD_DENIED");
                                            }
                                            return;
                                        }
                                        Assert.Equal(0, NativeSequentialFsync(file));
                                        Assert.Equal(0, NativeSequentialFsync(file));
                                        Assert.InRange(projection.RetainedDirtyPageBytes, 0, 4 * page);
                                        Assert.True(File.Exists(pathName));
                                        if (initialSameMount)
                                        {
                                            await VerifySameMountGeneration(1);
                                            Assert.Equal(4, RandomAccess.Read(file, check, 15));
                                            Assert.Equal(editedBytes, check);
                                            RandomAccess.Write(file, nextG2, nextOffset);
                                            Assert.Equal(0, NativeSequentialFsync(file));
                                            await VerifySameMountGeneration(2);
                                            RandomAccess.Write(file, nextG3, nextOffset);
                                            Assert.Equal(0, NativeSequentialFsync(file));
                                            await VerifySameMountGeneration(3);
                                            nextG3.CopyTo(overlayOracle!, checked((int)nextOffset));
                                            Console.WriteLine("V8_INITIAL_OVERLAY_NATIVE_SAME_HANDLE_G1_G2_G3");
                                        }
                                        file.Dispose();
                                        await WaitNoHandlesAsync(() => projection.HasActiveHandle);
                                    }), knownLengthCommunication: phrase, allowNestedFileCreate: true, allowInitialOverlayCreate: true,
                                        allowBoundedRandomReplacement: initialSameMount, allowPrivateDifferentialReplacement: initialSameMount,
                                        allowVolumeDifferentialReplacement: initialSameMount, resolvedStreams: resolvedStreams);
                            if (!initialCloseOnly) Console.WriteLine("V8_INITIAL_OVERLAY_NATIVE_CREATE_RANDOM_SPARSE_TRUNCATE_APPEND_FSYNC");
                        }
                        else if (OperatingSystem.IsLinux())
                        {
                            // The same mount factory and projection as the kernel
                            // path, without asserting a native mount on this host.
                            await WithNativeMountAsync(client, session, state, ownerEnrollment.Card, streamPath, volumePass, login.Token,
                                async (projection, _, _) =>
                                {
                                    ulong file = await projection.OpenCreatedAsync(streamPath, false, true, false, login.Token);
                                    try
                                    {
                                        for (int ordinal = 0; ordinal < 7; ordinal++)
                                        {
                                            await projection.WriteAsync(file, editedBytes, (long)ordinal * page + 15, login.Token);
                                            Assert.InRange(projection.RetainedDirtyPageBytes, 0, 4 * page);
                                        }
                                        await projection.TruncateAsync(file, page + 17, login.Token);
                                        await projection.TruncateAsync(file, streamLength - editedBytes.Length, login.Token);
                                        Assert.Equal(streamLength - editedBytes.Length, projection.GetOpenFileAttr(file).Length);
                                        Assert.Equal(streamLength - editedBytes.Length, (await projection.GetAttrAsync(streamPath, login.Token)).Length);
                                        Assert.DoesNotContain(await projection.ReadDirAsync("stream-parent", login.Token), entry => entry.Name == "large-initial.bin");
                                        await projection.WriteAsync(file, editedBytes, streamLength - editedBytes.Length, login.Token);
                                        byte[] check = new byte[4];
                                        Assert.Equal(4, await projection.ReadAsync(file, check, page + 15, login.Token));
                                        Assert.Equal(new byte[] { 0x2D, 0x51, 0, 0 }, check);
                                        await HiddenBeforePublication();
                                        if (initialCloseOnly)
                                        {
                                            await projection.FlushAsync(file, login.Token);
                                            await projection.FlushAsync(file, login.Token);
                                            await VerifySameMountGeneration(1);
                                            await projection.WriteAsync(file, nextG2, nextOffset, login.Token);
                                            await projection.FlushAsync(file, login.Token);
                                            await projection.FlushAsync(file, login.Token);
                                            await VerifySameMountGeneration(2);
                                            await projection.WriteAsync(file, nextG3, nextOffset, login.Token);
                                            await projection.FlushAsync(file, login.Token);
                                            await projection.FlushAsync(file, login.Token);
                                            await VerifySameMountGeneration(3);
                                            nextG3.CopyTo(overlayOracle!, checked((int)nextOffset));
                                            Console.WriteLine("V8_INITIAL_OVERLAY_MANAGED_FLUSH_ONLY_G1_G2_G3_DUPLICATE_FLUSH");
                                            if (initialMultiOverlay)
                                            {
                                                ulong secondFile = await projection.OpenCreatedAsync(secondOverlayPath, false, true, false, login.Token);
                                                try
                                                {
                                                    await projection.WriteAsync(secondFile, editedBytes, 15, login.Token);
                                                    await projection.WriteAsync(secondFile, editedBytes, secondOverlayLength - editedBytes.Length, login.Token);
                                                    await projection.FlushAsync(secondFile, login.Token);
                                                    await VerifySecondOverlayGeneration(1);
                                                    await projection.WriteAsync(secondFile, nextG2, page + 7, login.Token);
                                                    await projection.FlushAsync(secondFile, login.Token);
                                                    await VerifySecondOverlayGeneration(2);
                                                }
                                                finally { await projection.ReleaseAsync(secondFile); }
                                                // Release one of the two live handles so this denial
                                                // must come from the server's root quota, not the local handle cap.
                                                await Assert.ThrowsAsync<InvalidDataException>(() => projection.OpenCreatedAsync("stream-parent/third-overlay.bin", false, true, false, login.Token));
                                                SecondOracle();
                                                Console.WriteLine("V8_MULTI_OVERLAY_MANAGED_TWO_FILES_G3_G2_THIRD_DENIED");
                                            }
                                            return;
                                        }
                                        await projection.FsyncAsync(file, login.Token);
                                        await projection.FsyncAsync(file, login.Token);
                                        Assert.Equal(streamLength, (await projection.GetAttrAsync(streamPath, login.Token)).Length);
                                        if (initialSameMount)
                                        {
                                            await VerifySameMountGeneration(1);
                                            Assert.Equal(4, await projection.ReadAsync(file, check, 15, login.Token));
                                            Assert.Equal(editedBytes, check);
                                            await projection.WriteAsync(file, nextG2, nextOffset, login.Token);
                                            await projection.FsyncAsync(file, login.Token);
                                            await VerifySameMountGeneration(2);
                                            await projection.WriteAsync(file, nextG3, nextOffset, login.Token);
                                            await projection.FsyncAsync(file, login.Token);
                                            await VerifySameMountGeneration(3);
                                            nextG3.CopyTo(overlayOracle!, checked((int)nextOffset));
                                            Console.WriteLine("V8_INITIAL_OVERLAY_MANAGED_SAME_HANDLE_G1_G2_G3");
                                        }
                                    }
                                    finally { await projection.ReleaseAsync(file); }
                                    await WaitNoHandlesAsync(() => projection.HasActiveHandle);
                                }, knownLengthCommunication: phrase, allowNestedFileCreate: true, allowInitialOverlayCreate: true, requireKernel: false,
                                    allowBoundedRandomReplacement: initialSameMount, allowPrivateDifferentialReplacement: initialSameMount,
                                    allowVolumeDifferentialReplacement: initialSameMount, resolvedStreams: resolvedStreams);
                            if (!initialCloseOnly) Console.WriteLine("V8_INITIAL_OVERLAY_MANAGED_MOUNT_CREATE_RANDOM_SPARSE_TRUNCATE_APPEND_FSYNC");
                        }
                        else
                        {
                            using var overlay = await client.OpenPrivateInitialOverlaySessionAsync(session, state, signedName,
                                ownerEnrollment.Card, login.Token);
                            await using var handle = new V8FuseRandomWriteSession(target, new(target.File, 0), 0,
                                (_, _, _) => throw new InvalidOperationException("Initial creation has no baseline."),
                                () => { }, (source, length, token) => client.PublishPrivateInitialOverlayAsync(session, state, overlay,
                                    ownerEnrollment.Card, length, source, group, phrase, login.Token, token),
                                login.Token, initialOverlay: overlay);
                            for (int ordinal = 0; ordinal < 7; ordinal++)
                            {
                                await handle.WriteAsync(editedBytes, (long)ordinal * page + 15, login.Token);
                                Assert.InRange(handle.RetainedDirtyBytes, 0, 4 * page);
                            }
                            await handle.SetLengthAsync(page + 17, login.Token);
                            await handle.SetLengthAsync(streamLength - editedBytes.Length, login.Token);
                            await handle.AppendAsync(editedBytes, login.Token);
                            byte[] check = new byte[4];
                            Assert.Equal(4, await handle.ReadAsync(check, page + 15, login.Token));
                            Assert.Equal(new byte[] { 0x2D, 0x51, 0, 0 }, check);
                            await HiddenBeforePublication();
                            Assert.Equal(streamLength, handle.Length);
                            Assert.Equal(target, await handle.FsyncAsync(login.Token));
                            Assert.Equal(target, await handle.FsyncAsync(login.Token));
                            Assert.Equal(0, handle.RetainedDirtyBytes);
                        }
                        Assert.True(wire.InitialOverlayExactRetry);
                        Assert.True(wire.InitialOverlayStages >= 4 && wire.InitialOverlayReads >= 2);
                        if (!initialCloseOnly) Console.WriteLine("V8_INITIAL_OVERLAY_HTTPS_RANDOM_SPARSE_TRUNCATE_APPEND_BOUNDED_FSYNC");
                    }
                    else
                    {
                        using var source = new GeneratedBytes(streamLength);
                        Assert.Equal(target, await client.CreatePrivateNamedSequentialInitialAsync(session, state, signedName,
                            ownerEnrollment.Card, streamLength, source, group, phrase, login.Token));
                    }
                    Assert.Equal(initialMultiOverlay ? 13 : 10, wire.Stages);
                    Assert.Equal(1, wire.DroppedFinal);
                    Assert.Equal(initialMultiOverlay ? 3 : 2, wire.FinalBodies.Count);
                    Assert.Equal(wire.FinalBodies[0], wire.FinalBodies[1]);
                    if (normalResolvedWire) Console.WriteLine("V8_SEQUENTIAL_FINAL_TIMEOUT_EXACT_REPLAY");
                    Assert.InRange(wire.MaxStageBytes, V8SequentialSavePreparation.PlainChunkLimit,
                        V8SequentialSavePreparation.PlainChunkLimit + 44);
                    var listing = Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(session,
                        ownerEnrollment.Card, volume, 1, group, login.Token));
                    Assert.Equal(initialMultiOverlay ? 7 : initialSameMount ? 5 : 3, listing.CatalogRevision);
                    var entry = Assert.Single(listing.Entries.Where(e => e.RelativePath == streamPath));
                    Assert.Equal(initialSameMount ? new V8PinnedReadScope(target.File, 3) : target, entry.FileScope);
                    Assert.Equal(V8AtomicNamedCreate.Digest(signedName), V8AtomicNamedCreate.Digest(entry.AuthenticatedName!));
                    await drain.StopAndDrainAsync(login.Token);
                    Console.WriteLine("V8_INITIAL_STREAM_HTTPS_NAME_BEFORE_STAGE_RECEIVER_WRONG_VOLUME_DENIED_LOST_FINAL_EXACT_RETRY");
                }
                finally { CryptographicOperations.ZeroMemory(group); }
            }
            long finalCut = initialMultiOverlay ? 7 : initialSameMount ? 5 : 3;
            var finalTarget = initialSameMount ? new V8PinnedReadScope(target.File, 3) : target;
            V8PinnedReadScope? extraStream = null;
            const string extraPath = "stream-parent/another-initial.bin";
            const long extraLength = 5L * 1024 * 1024 + 3;
            long editedOffset = 1234567;
            byte[] edited = [0x91, 0x52, 0xA7];
            if (multiInitial)
            {
                var extra = new V8PinnedReadScope(new(deployment, volume, Guid.NewGuid(), 1), 1);
                var multiDrain = new V8SequentialWriterDrain();
                await using (var writing = BuildHttps(writerDrain: multiDrain, namedInitialStream: true))
                {
                    await writing.StartAsync();
                    using var client = new CistaNasV8SigningIdentityClient(Origin(writing), await LoginAsync(writing, owner), TrustLoopback());
                    var multiSession = client.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync()), deployment, ownerPin);
                    var multiVolume = Assert.IsType<V8OwnOwnerVolume>(await client.ReadOwnOwnerVolumeAsync(multiSession, volume));
                    using var key = V8OwnerPasswordBootstrap.Open(multiVolume.Scope, multiVolume.PasswordWrap, volumePass);
                    byte[] group = key.Borrow().ToArray();
                    try
                    {
                        var extraName = V8NamespaceRecords.Seal("another-initial.bin", group,
                            new(deployment, volume, Guid.NewGuid(), parent, extra.File.FileId, 1, 1, 1, Guid.NewGuid()),
                            ownerPin, phrase, ownerEnrollment.Salt, 1);
                        using (var data = new GeneratedBytes(extraLength))
                            Assert.Equal(extra, await client.CreatePrivateNamedSequentialInitialAsync(multiSession, multiVolume, extraName,
                                ownerEnrollment.Card, extraLength, data, group, phrase, login.Token));
                        var list = Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(multiSession,
                            ownerEnrollment.Card, volume, 1, group, login.Token));
                        Assert.Equal(4, list.CatalogRevision);
                        Assert.Equal(target, Assert.Single(list.Entries.Where(e => e.RelativePath == streamPath)).FileScope);
                        Assert.Equal(extra, Assert.Single(list.Entries.Where(e => e.RelativePath == extraPath)).FileScope);
                    }
                    finally { CryptographicOperations.ZeroMemory(group); }
                    await multiDrain.StopAndDrainAsync(login.Token);
                }
                var pairG1 = Path.Combine(root.FullName, "multi-stream-g1");
                var firstPair = await CaptureStoppedPairAsync(pairG1, 4);
                finalTarget = new(target.File, 2);
                extraStream = new(extra.File, 2);
                foreach (var (next, name, bytes, cut) in new[] { (finalTarget, streamPath, streamLength, 5L), (extraStream!, extraPath, extraLength, 6L) })
                {
                    var nextDrain = new V8SequentialWriterDrain();
                    await using var writer = BuildHttps(next, writerDrain: nextDrain, namedInitialContinuation: true);
                    await writer.StartAsync();
                    using var client = new CistaNasV8SigningIdentityClient(Origin(writer), await LoginAsync(writer, owner), TrustLoopback());
                    var multiSession = client.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync()), deployment, ownerPin);
                    var multiVolume = Assert.IsType<V8OwnOwnerVolume>(await client.ReadOwnOwnerVolumeAsync(multiSession, volume));
                    using var key = V8OwnerPasswordBootstrap.Open(multiVolume.Scope, multiVolume.PasswordWrap, volumePass);
                    byte[] group = key.Borrow().ToArray();
                    try
                    {
                        if (OperatingSystem.IsLinux())
                            await WithNativeMountAsync(client, multiSession, multiVolume, ownerEnrollment.Card, name, volumePass, login.Token,
                                async (projection, mount, path) =>
                                {
                                    async Task Edit()
                                    {
                                        if (native)
                                        {
                                            using var handle = File.OpenHandle(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
                                            RandomAccess.Write(handle, edited, editedOffset);
                                            Assert.Equal(0, NativeSequentialFsync(handle));
                                        }
                                        else
                                        {
                                            ulong handle = await projection.OpenExistingAsync(name, true, false, false, login.Token);
                                            try { await projection.WriteAsync(handle, edited, editedOffset, login.Token); await projection.FsyncAsync(handle, login.Token); }
                                            finally { await projection.ReleaseAsync(handle); }
                                        }
                                        await WaitNoHandlesAsync(() => projection.HasActiveHandle);
                                    }
                                    if (native) await RunKernelAsync(mount, () => LinuxE2eeFuseMountHost.RunV8OwnerForeground(projection), Edit);
                                    else await Edit();
                                }, knownLengthTarget: next, knownLengthCommunication: phrase, allowBoundedRandomReplacement: true, requireKernel: native);
                        else
                        {
                            using var data = new GeneratedBytes(bytes, editedOffset, edited);
                            Assert.Equal(next, await client.ReplacePrivateSequentialOwnerFileAsync(multiSession, next,
                                Guid.NewGuid(), bytes, data, group, phrase, login.Token));
                        }
                        var list = Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(multiSession,
                            ownerEnrollment.Card, volume, 1, group, login.Token));
                        Assert.Equal(cut, list.CatalogRevision);
                        Assert.Equal(next, Assert.Single(list.Entries.Where(e => e.RelativePath == name)).FileScope);
                    }
                    finally { CryptographicOperations.ZeroMemory(group); }
                    await nextDrain.StopAndDrainAsync(login.Token);
                }
                await using var g1Db = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>().UseSqlite(
                    $"Data Source={Path.Combine(pairG1, V8QuiescedLocalPair.DatabaseFile)};Mode=ReadOnly;Pooling=False").Options);
                Assert.Equal(firstPair, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(g1Db,
                    new LocalStorageProvider(Path.Combine(pairG1, V8QuiescedLocalPair.ObjectsDirectory)), new(deployment, volume, 1, 4), ownerPin, login.Token));
                finalCut = 6;
                Console.WriteLine(native ? "V8_MULTI_INITIAL_NATIVE_TWO_ROOTS_G1_G2" : "V8_MULTI_INITIAL_HTTPS_TWO_ROOTS_G1_G2");
            }
            if (initialContinuation)
            {
                string beforePair = Path.Combine(root.FullName, "initial-stream-before-continuation");
                var beforeReport = await CaptureStoppedPairAsync(beforePair, 3);
                finalTarget = new(target.File, 2);
                var continuationDrain = new V8SequentialWriterDrain();
                await using (var writer = BuildHttps(finalTarget, writerDrain: continuationDrain, namedInitialContinuation: true))
                {
                    await writer.StartAsync();
                    using var client = new CistaNasV8SigningIdentityClient(Origin(writer), await LoginAsync(writer, owner), TrustLoopback());
                    var loginSession = client.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync()), deployment, ownerPin);
                    var continuationVolume = Assert.IsType<V8OwnOwnerVolume>(await client.ReadOwnOwnerVolumeAsync(loginSession, volume));
                    Assert.Equal(finalTarget, await client.ReadPrivateNamedSequentialCapabilityAsync(loginSession, volume, login.Token));
                    using var key = V8OwnerPasswordBootstrap.Open(continuationVolume.Scope, continuationVolume.PasswordWrap, volumePass);
                    byte[] group = key.Borrow().ToArray();
                    try
                    {
                        if (OperatingSystem.IsLinux())
                        {
                            await WithNativeMountAsync(client, loginSession, continuationVolume, ownerEnrollment.Card, streamPath, volumePass, login.Token,
                                async (projection, mount, path) =>
                                {
                                    async Task Edit()
                                    {
                                        if (native)
                                        {
                                            using var handle = File.OpenHandle(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
                                            RandomAccess.Write(handle, edited, editedOffset);
                                            Assert.Equal(0, NativeSequentialFsync(handle));
                                        }
                                        else
                                        {
                                            ulong handle = await projection.OpenExistingAsync(streamPath, true, false, false, login.Token);
                                            try { await projection.WriteAsync(handle, edited, editedOffset, login.Token); await projection.FsyncAsync(handle, login.Token); }
                                            finally { await projection.ReleaseAsync(handle); }
                                        }
                                        await WaitNoHandlesAsync(() => projection.HasActiveHandle);
                                        if (native) Console.WriteLine(initialOverlay ? "V8_INITIAL_OVERLAY_CONTINUATION_NATIVE_RANDOM_WRITE_G1_G2" : "V8_INITIAL_CONTINUATION_NATIVE_RANDOM_WRITE_G1_G2");
                                        else Console.WriteLine(initialOverlay ? "V8_INITIAL_OVERLAY_CONTINUATION_MANAGED_RANDOM_WRITE_G1_G2" : "V8_INITIAL_CONTINUATION_MANAGED_RANDOM_WRITE_G1_G2");
                                    }
                                    if (native) await RunKernelAsync(mount, () => LinuxE2eeFuseMountHost.RunV8OwnerForeground(projection), Edit);
                                    else await Edit();
                                }, knownLengthTarget: finalTarget, knownLengthCommunication: phrase, allowBoundedRandomReplacement: true, requireKernel: native);
                        }
                        else
                        {
                            if (initialOverlay) edited.CopyTo(overlayOracle!, checked((int)editedOffset));
                            using Stream data = initialOverlay ? new MemoryStream(overlayOracle!, writable: false) : new GeneratedBytes(streamLength, editedOffset, edited);
                            Assert.Equal(finalTarget, await client.ReplacePrivateSequentialOwnerFileAsync(loginSession, finalTarget,
                                Guid.NewGuid(), data.Length, data, group, phrase, login.Token));
                        }
                        var list = Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(loginSession,
                            ownerEnrollment.Card, volume, 1, group, login.Token));
                        Assert.Equal(4, list.CatalogRevision);
                        Assert.Equal(finalTarget, Assert.Single(list.Entries.Where(e => e.RelativePath == streamPath)).FileScope);
                    }
                    finally { CryptographicOperations.ZeroMemory(group); }
                    await continuationDrain.StopAndDrainAsync(login.Token);
                }
                await using var beforeDatabase = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>().UseSqlite(
                    $"Data Source={Path.Combine(beforePair, V8QuiescedLocalPair.DatabaseFile)};Mode=ReadOnly;Pooling=False").Options);
                Assert.Equal(beforeReport, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(beforeDatabase,
                    new LocalStorageProvider(Path.Combine(beforePair, V8QuiescedLocalPair.ObjectsDirectory)), new(deployment, volume, 1, 3), ownerPin, login.Token));
                if (initialOverlay) edited.CopyTo(overlayOracle!, checked((int)editedOffset));
                finalCut = 4;
            }
            if (initialDelta)
            {
                string g2Pair = Path.Combine(root.FullName, "initial-stream-g2-before-delta");
                var g2Report = await CaptureStoppedPairAsync(g2Pair, 4);
                var targetG3 = new V8PinnedReadScope(target.File, 3);
                edited = [0xB5, 0x64, 0xD1];
                if (initialOverlay) edited.CopyTo(overlayOracle!, checked((int)editedOffset));
                var deltaDrain = new V8SequentialWriterDrain();
                await using (var writing = BuildHttps(writerDrain: deltaDrain, volumeDifferential: true))
                {
                    await writing.StartAsync();
                    using var client = new CistaNasV8SigningIdentityClient(Origin(writing), await LoginAsync(writing, owner), TrustLoopback());
                    var session = client.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync()), deployment, ownerPin);
                    var state = Assert.IsType<V8OwnOwnerVolume>(await client.ReadOwnOwnerVolumeAsync(session, volume));
                    using var key = V8OwnerPasswordBootstrap.Open(state.Scope, state.PasswordWrap, volumePass);
                    byte[] group = key.Borrow().ToArray();
                    try
                    {
                        using (var forbidden = new HttpClient(TrustLoopback()) { BaseAddress = Origin(writing) })
                        {
                            forbidden.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", await LoginAsync(writing, receiver));
                            using var capability = await forbidden.GetAsync(V8PrivateDifferentialHttp.Route + V8PrivateDifferentialHttp.FilePath(target.File.FileId) + $"/capability-v3?volume={volume:D}", login.Token);
                            Assert.Equal(HttpStatusCode.NotFound, capability.StatusCode);
                        }
                        if (OperatingSystem.IsLinux())
                        {
                            await WithNativeMountAsync(client, session, state, ownerEnrollment.Card, streamPath, volumePass, login.Token,
                                async (projection, mount, path) =>
                                {
                                    async Task Save()
                                    {
                                        if (native)
                                        {
                                            using var handle = File.OpenHandle(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
                                            RandomAccess.Write(handle, edited, editedOffset);
                                            Assert.Equal(0, NativeSequentialFsync(handle));
                                        }
                                        else
                                        {
                                            ulong handle = await projection.OpenExistingAsync(streamPath, true, false, false, login.Token);
                                            try { await projection.WriteAsync(handle, edited, editedOffset, login.Token); await projection.FsyncAsync(handle, login.Token); }
                                            finally { await projection.ReleaseAsync(handle); }
                                        }
                                        await WaitNoHandlesAsync(() => projection.HasActiveHandle);
                                        Console.WriteLine(initialOverlay
                                            ? (native ? "V8_INITIAL_OVERLAY_DELTA_NATIVE_RANDOM_WRITE_G2_G3" : "V8_INITIAL_OVERLAY_DELTA_MANAGED_RANDOM_WRITE_G2_G3")
                                            : (native ? "V8_INITIAL_DELTA_NATIVE_RANDOM_WRITE_G2_G3" : "V8_INITIAL_DELTA_MANAGED_RANDOM_WRITE_G2_G3"));
                                    }
                                    if (native) await RunKernelAsync(mount, () => LinuxE2eeFuseMountHost.RunV8OwnerForeground(projection), Save);
                                    else await Save();
                                }, knownLengthCommunication: phrase, allowBoundedRandomReplacement: true,
                                allowPrivateDifferentialReplacement: true, allowVolumeDifferentialReplacement: true, requireKernel: native);
                        }
                        else
                        {
                            var current = Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(session,
                                ownerEnrollment.Card, volume, 1, group, login.Token));
                            var entry = Assert.Single(current.Entries.Where(e => e.RelativePath == streamPath));
                            byte[] expected = new byte[checked((int)streamLength)];
                            if (initialOverlay) overlayOracle!.CopyTo(expected, 0);
                            else using (var input = new GeneratedBytes(streamLength, editedOffset, edited)) input.ReadExactly(expected);
                            Assert.Equal(targetG3, await client.ReplacePrivateDifferentialOwnerFileAsync(session, entry,
                                targetG3, Guid.NewGuid(), streamLength, [1],
                                (ordinal, len, _) => ValueTask.FromResult(expected.AsSpan(ordinal * 1024 * 1024, len).ToArray()),
                                group, phrase, login.Token, login.Token, fileScoped: true));
                        }
                        var list = Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(session,
                            ownerEnrollment.Card, volume, 1, group, login.Token));
                        Assert.Equal(5, list.CatalogRevision);
                        Assert.Equal(targetG3, Assert.Single(list.Entries.Where(e => e.RelativePath == streamPath)).FileScope);
                    }
                    finally { CryptographicOperations.ZeroMemory(group); }
                    await deltaDrain.StopAndDrainAsync(login.Token);
                }
                await using var g2Database = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>().UseSqlite(
                    $"Data Source={Path.Combine(g2Pair, V8QuiescedLocalPair.DatabaseFile)};Mode=ReadOnly;Pooling=False").Options);
                Assert.Equal(g2Report, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(g2Database,
                    new LocalStorageProvider(Path.Combine(g2Pair, V8QuiescedLocalPair.ObjectsDirectory)),
                    new(deployment, volume, 1, 4), ownerPin, login.Token));
                finalTarget = targetG3;
                finalCut = 5;
            }
            string pair = Path.Combine(root.FullName, "initial-stream-pair"), work = Path.Combine(root.FullName, "initial-stream-work");
            if (resolvedStreams)
            {
                var cuts = new[] { new V8QuiescedLocalPair.VolumeCut(new(deployment, volume, 1, finalCut), ownerPin),
                    new V8QuiescedLocalPair.VolumeCut(new(deployment, otherResolvedVolume, 1, 0), otherPin!) };
                var reports = await V8QuiescedLocalPair.CopyManyAsync(sourceDatabasePath,
                    Path.Combine(root.FullName, "objects"), pair, cuts, login.Token, includeRetainedDeltaHistory: sqliteReplayRisk);
                Assert.Equal(reports, await V8QuiescedLocalPair.CopyManyAsync(Path.Combine(pair, V8QuiescedLocalPair.DatabaseFile),
                    Path.Combine(pair, V8QuiescedLocalPair.ObjectsDirectory), work, cuts, login.Token));
            }
            else
            {
                var report = await CaptureStoppedPairAsync(pair, finalCut);
                Assert.Equal(report, await V8QuiescedLocalPair.CopyAsync(Path.Combine(pair, V8QuiescedLocalPair.DatabaseFile),
                    Path.Combine(pair, V8QuiescedLocalPair.ObjectsDirectory), work, new(deployment, volume, 1, finalCut), ownerPin, login.Token));
            }
            if (normalReadProgram)
                await VerifyNormalProgramAsync(pair, work, finalTarget, finalCut, otherResolvedVolume, otherPin!, otherEnrollment!.Card,
                    otherLogin, overlayOracle!);
            if (localWriterClaim)
                await VerifyLocalWriterAdmissionAsync(pair, finalCut, otherResolvedVolume, otherPin!);
            if (normalLocalWriterProgram || normalHttpsWriterProgram)
                await VerifyNormalLocalWriterAsync(pair, finalTarget, finalCut, otherResolvedVolume, otherPin!, otherEnrollment!.Card, otherLogin, overlayOracle!);
            await using var restored = BuildHttps(restoredDatabase: Path.Combine(work, V8QuiescedLocalPair.DatabaseFile),
                restoredReadObjects: new LocalStorageProvider(Path.Combine(work, V8QuiescedLocalPair.ObjectsDirectory), enableImmutableCreate: true));
            await restored.StartAsync();
            if (resolvedStreams)
            {
                using var second = new CistaNasV8SigningIdentityClient(Origin(restored), await LoginAsync(restored, otherLogin), TrustLoopback());
                var secondSession = second.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await second.GetOwnAsync()), deployment, otherPin!);
                var otherState = Assert.IsType<V8OwnOwnerVolume>(await second.ReadOwnOwnerVolumeAsync(secondSession, otherResolvedVolume));
                using var otherKey = V8OwnerPasswordBootstrap.Open(otherState.Scope, otherState.PasswordWrap, volumePass);
                byte[] otherGroup = otherKey.Borrow().ToArray();
                try
                {
                    var empty = Assert.IsType<V8VerifiedNamespace>(await second.ListVerifiedOwnerNamespaceAsync(secondSession, otherEnrollment!.Card,
                        otherResolvedVolume, 1, otherGroup, login.Token));
                    Assert.Empty(empty.Entries);
                    Assert.Equal(0, empty.CatalogRevision);
                    Console.WriteLine("V8_RESOLVED_OWNER_MULTI_VOLUME_INDEPENDENT_PAIR");
                }
                finally { CryptographicOperations.ZeroMemory(otherGroup); }
            }
            using var owned = new CistaNasV8SigningIdentityClient(Origin(restored), await LoginAsync(restored, owner), TrustLoopback());
            var ownerSession = owned.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await owned.GetOwnAsync()), deployment, ownerPin);
            var volumeState = Assert.IsType<V8OwnOwnerVolume>(await owned.ReadOwnOwnerVolumeAsync(ownerSession, volume));
            using var ownerKey = V8OwnerPasswordBootstrap.Open(volumeState.Scope, volumeState.PasswordWrap, volumePass);
            byte[] ownerGroup = ownerKey.Borrow().ToArray();
            try
            {
                var ownerList = Assert.IsType<V8VerifiedNamespace>(await owned.ListVerifiedOwnerNamespaceAsync(ownerSession,
                    ownerEnrollment.Card, volume, 1, ownerGroup, login.Token));
                if (sqliteReplayRisk)
                {
                    Assert.NotEqual(Guid.Empty, replayG2Save);
                    var replayCuts = new[] { new V8QuiescedLocalPair.VolumeCut(new(deployment, volume, 1, finalCut), ownerPin),
                        new V8QuiescedLocalPair.VolumeCut(new(deployment, otherResolvedVolume, 1, 0), otherPin!) };
                    await using var replayDb = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>().UseSqlite(
                        $"Data Source={Path.Combine(work, V8QuiescedLocalPair.DatabaseFile)};Mode=ReadOnly;Pooling=False").Options);
                    var currentObjects = new LocalStorageProvider(Path.Combine(work, V8QuiescedLocalPair.ObjectsDirectory));
                    var historyObjects = new LocalStorageProvider(Path.Combine(pair, V8RetainedDeltaHistorySupplement.ObjectsDirectory));
                    var history = await V8RetainedDeltaHistorySupplement.VerifyAsync(replayDb, currentObjects, historyObjects,
                        replayCuts, V8PairVerificationBudget.Default, login.Token);
                    await VerifySqliteReplayHistoryAsync(replayDb, currentObjects, historyObjects, history.Keys, storage, finalTarget,
                        replayG2Save, ownerPin, ownerEnrollment.Card, ownerGroup, replayG1!, replayG2!, login.Token);
                }
                using var recipient = new CistaNasV8SigningIdentityClient(Origin(restored), await LoginAsync(restored, receiver), TrustLoopback());
                var recipientSession = recipient.BindReceiverSlots(Assert.IsType<V8OwnSigningIdentity>(await recipient.GetOwnAsync()), deployment, recipientPin);
                var registered = Assert.IsType<V8ReceiverSlotRegistration>(await recipient.ReadReceiverSlotAsync(recipientSession, slot));
                var received = Assert.IsType<CistaNasV8SigningIdentityClient.V8ReceivedKey>(await recipient.ReadReceivedKeyAsync(recipientSession, expectedKey, registered, ownerPin));
                var shared = Assert.IsType<V8VerifiedNamespace>(await recipient.ListVerifiedReceiverNamespaceAsync(recipientSession, received, slotPass, login.Token));
                var readTargets = new List<(V8PinnedReadScope Scope, string Path, long Bytes)> { (finalTarget, streamPath, streamLength), (original, filename, 4133L) };
                if (extraStream is not null) readTargets.Add((extraStream, extraPath, extraLength));
                if (secondOverlayFinal is not null) readTargets.Add((secondOverlayFinal, secondOverlayPath, secondOverlayLength));
                foreach (var (readScope, path, bytes) in readTargets)
                {
                    var a = Assert.Single(ownerList.Entries.Where(e => e.RelativePath == path));
                    var b = Assert.Single(shared.Entries.Where(e => e.RelativePath == path));
                    Assert.Equal(readScope, a.FileScope);
                    Assert.Equal(readScope, b.FileScope);
                    using var aReader = await owned.OpenVerifiedOwnerPinnedFileAsync(ownerSession, readScope, a.VerifiedMetadata!, ownerGroup, login.Token);
                    using var bReader = await recipient.OpenRecipientPinnedFileAsync(recipientSession, received, readScope, b.VerifiedMetadata!, slotPass, login.Token);
                    using Stream expectedData = readScope == secondOverlayFinal ? new MemoryStream(secondOverlayOracle!, writable: false)
                        : initialOverlay && (readScope == target || readScope == finalTarget) ? new MemoryStream(overlayOracle!, writable: false) : (readScope == finalTarget && (initialContinuation || multiInitial) || readScope == extraStream) ? new GeneratedBytes(bytes, editedOffset, edited) : new GeneratedBytes(bytes);
                    byte[] hash = SHA256.HashData(expectedData);
                    Assert.Equal(hash, await HashReader(aReader)); Assert.Equal(hash, await HashReader(bReader));
                    Console.WriteLine($"V8_{(initialMultiOverlay ? "MULTI_OVERLAY" : initialCloseOnly ? "INITIAL_OVERLAY_CLOSE_ONLY" : initialSameMount ? "INITIAL_OVERLAY_SAME_MOUNT" : initialOverlay && initialDelta ? "INITIAL_OVERLAY_DELTA" : initialOverlay && initialContinuation ? "INITIAL_OVERLAY_CONTINUATION" : initialOverlay ? "INITIAL_OVERLAY" : multiInitial ? "MULTI_INITIAL" : initialDelta ? "INITIAL_DELTA" : initialContinuation ? "INITIAL_CONTINUATION" : "INITIAL_STREAM")}_INDEPENDENT_OWNER_RECIPIENT_SHA {Convert.ToHexString(hash)} BYTES={bytes} G{readScope.ContentGeneration}");
                }
                if (native)
                    await WithNativeMountAsync(owned, ownerSession, volumeState, ownerEnrollment.Card, streamPath, volumePass, login.Token,
                        (projection, mount, _) => RunKernelAsync(mount, () => LinuxE2eeFuseMountHost.RunV8OwnerForeground(projection), async () =>
                        {
                            using (var data = File.OpenRead(Path.Combine(mount, streamPath)))
                            using (Stream input = initialOverlay ? new MemoryStream(overlayOracle!, writable: false) : initialContinuation || multiInitial ? new GeneratedBytes(streamLength, editedOffset, edited) : new GeneratedBytes(streamLength)) Assert.Equal(SHA256.HashData(input), SHA256.HashData(data));
                            await WaitNoHandlesAsync(() => projection.HasActiveHandle);
                            if (multiInitial)
                            {
                                using var extraData = File.OpenRead(Path.Combine(mount, extraPath));
                                using var expectedExtra = new GeneratedBytes(extraLength, editedOffset, edited);
                                Assert.Equal(SHA256.HashData(expectedExtra), SHA256.HashData(extraData));
                            }
                            if (secondOverlayFinal is not null)
                            {
                                using var secondData = File.OpenRead(Path.Combine(mount, secondOverlayPath));
                                Assert.Equal(SHA256.HashData(secondOverlayOracle!), SHA256.HashData(secondData));
                            }
                            await WaitNoHandlesAsync(() => projection.HasActiveHandle);
                            Console.WriteLine(initialMultiOverlay ? "V8_MULTI_OVERLAY_NATIVE_INDEPENDENT_READONLY_TWO_SHA" : initialCloseOnly ? "V8_INITIAL_OVERLAY_CLOSE_ONLY_NATIVE_INDEPENDENT_READONLY_FULL_SHA" : initialSameMount ? "V8_INITIAL_OVERLAY_SAME_MOUNT_NATIVE_INDEPENDENT_READONLY_FULL_SHA" : initialOverlay && initialDelta ? "V8_INITIAL_OVERLAY_DELTA_NATIVE_INDEPENDENT_READONLY_FULL_SHA" : initialOverlay && initialContinuation ? "V8_INITIAL_OVERLAY_CONTINUATION_NATIVE_INDEPENDENT_READONLY_FULL_SHA" : initialOverlay ? "V8_INITIAL_OVERLAY_NATIVE_INDEPENDENT_READONLY_FULL_SHA" : multiInitial ? "V8_MULTI_INITIAL_NATIVE_INDEPENDENT_READONLY_TWO_SHA" : initialDelta ? "V8_INITIAL_DELTA_NATIVE_INDEPENDENT_READONLY_FULL_SHA" : initialContinuation ? "V8_INITIAL_CONTINUATION_NATIVE_INDEPENDENT_READONLY_FULL_SHA" : "V8_INITIAL_STREAM_NATIVE_INDEPENDENT_READONLY_FULL_SHA");
                        }), readOnly: true);
            }
            finally { CryptographicOperations.ZeroMemory(ownerGroup); }
            async Task VerifyNormalLocalWriterAsync(string sourcePair, V8PinnedReadScope prior, long revision,
                Guid otherVolume, V8SlotSignerPin otherOwnerPin, V8ContactIdentityCard secondCard, string secondLogin, byte[] initial)
            {
                string web = Environment.GetEnvironmentVariable("CISTANAS_QA_V8_PROGRAM_DLL")!;
                Assert.True(Path.IsPathFullyQualified(web) && File.Exists(web));
                var cuts = new V8QuiescedLocalPair.VolumeCut[] { new(new(deployment, volume, 1, revision), ownerPin),
                    new(new(deployment, otherVolume, 1, 0), otherOwnerPin) };
                string working = Path.Combine(root.FullName, "stock-local-writer-pair");
                var budget = normalExpandedCapacity
                    ? new V8PairVerificationBudget(2L * 1024 * 1024 * 1024, TimeSpan.FromMinutes(2))
                    : V8PairVerificationBudget.Default;
                await V8QuiescedLocalPair.CopyManyAsync(Path.Combine(sourcePair, V8QuiescedLocalPair.DatabaseFile),
                    Path.Combine(sourcePair, V8QuiescedLocalPair.ObjectsDirectory), working, cuts, login.Token, budget);
                string cutsFile = Path.Combine(root.FullName, "stock-writer-cuts.json");
                await File.WriteAllBytesAsync(cutsFile, JsonSerializer.SerializeToUtf8Bytes(cuts.Select(c => new {
                    deploymentId = c.Expected.DeploymentId, volumeId = c.Expected.VolumeId, keyEpoch = c.Expected.KeyEpoch,
                    catalogRevision = c.Expected.CatalogRevision, ownerId = c.IndependentlyPinnedOwner.UserId,
                    ownerFingerprint = c.IndependentlyPinnedOwner.Fingerprint }).ToArray()), login.Token);
                var prep = new System.Diagnostics.ProcessStartInfo("dotnet")
                { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
                foreach (string argument in new[] { web, V8LocalWriterOperatorCommand.Prepare, "--retained-pair", sourcePair,
                    "--candidate-pair", working, "--cuts-json", cutsFile, "--confirm-all-writers-stopped", "--confirm-source-retained" }) prep.ArgumentList.Add(argument);
                using (var operatorChild = System.Diagnostics.Process.Start(prep)!)
                {
                    var output = operatorChild.StandardOutput.ReadToEndAsync(); var error = operatorChild.StandardError.ReadToEndAsync();
                    try
                    {
                        await operatorChild.WaitForExitAsync(login.Token).WaitAsync(TimeSpan.FromMinutes(2), login.Token);
                        Assert.True(operatorChild.ExitCode == 0, await error);
                        using var result = JsonDocument.Parse(await output);
                        Assert.True(result.RootElement.GetProperty("prepared").GetBoolean());
                        Assert.False(result.RootElement.GetProperty("ordinaryWriterStarted").GetBoolean());
                        Console.WriteLine("V8_LOCAL_WRITER_OPERATOR_STOCK_PREPARE_NO_LISTENER");
                    }
                    finally
                    {
                        if (!operatorChild.HasExited) { operatorChild.Kill(entireProcessTree: true); await operatorChild.WaitForExitAsync(); }
                    }
                }
                string tls = Path.Combine(root.FullName, "local-writer-fixture.pfx");
                const string tlsPassword = "synthetic-local-writer-fixture";
                File.WriteAllBytes(tls, cert!.Export(X509ContentType.Pkcs12, tlsPassword));
                byte[] changed = initial.ToArray();
                const int position = 2 * 1024 * 1024 + 19;
                byte[] patch = [0x6e, 0x24, 0x13, 0x67]; patch.CopyTo(changed, position);
                byte[] digest = SHA256.HashData(changed);
                var next = new V8PinnedReadScope(prior.File, prior.ContentGeneration + 1);
                const string sourceName = "stock-normal-replacement.tmp";
                string destinationName = normalBrowser is null ? "stock-normal-replacement.bin" : "stock-normal-replacement.txt";
                byte[] replacementOracle = normalBrowser is not null
                    ? System.Text.Encoding.UTF8.GetBytes("署名付き通常HTTPSブラウザの本文\n" + new string('x', 2048))
                    : Enumerable.Range(0, normalExpandedCapacity ? 17 * 1024 * 1024 + 123 : 8193).Select(i => (byte)(i * 29 + 17)).ToArray();
                V8PinnedReadScope? replacementScope = null, replacedOldScope = null;
                // Two initial publications and one atomic replacement with two
                // signed namespace revisions, in addition to the existing G4.
                NormalMobileStreamResult? mobileResult = null;
                int browserMutationRevisions = normalBrowser is null ? 0 : 9;
                long finalRevision = revision + (normalHttpsWriterProgram ? 5 : 1) + (normalMobile is null ? 0 : 3)
                    + (normalBrowser is null ? 0 : 1) + browserMutationRevisions;
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(login.Token);
                deadline.CancelAfter(TimeSpan.FromMinutes(normalBrowser is null ? 8 : 14));
                for (int phase = 0; phase < 2; phase++)
                {
                    var listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0); listener.Start();
                    int port = ((IPEndPoint)listener.LocalEndpoint).Port; listener.Stop();
                    var origin = new Uri($"https://{(normalHttpsWriterProgram ? "localhost" : "127.0.0.1")}:{port}/");
                    var spec = new System.Diagnostics.ProcessStartInfo("dotnet")
                    { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, WorkingDirectory = Path.GetDirectoryName(web)! };
                    spec.ArgumentList.Add(web);
                    spec.Environment["ASPNETCORE_ENVIRONMENT"] = "Production";
                    spec.Environment["Logging__LogLevel__Default"] = "Warning";
                    spec.Environment["Logging__LogLevel__Microsoft.Hosting.Lifetime"] = "Information";
                    spec.Environment["AllowedHosts"] = normalHttpsWriterProgram ? "localhost" : "127.0.0.1";
                    spec.Environment["CistaNas__Jwt__SigningKey"] = Convert.ToHexString(jwtKey);
                    spec.Environment["CistaNas__DataRoot"] = working;
                    spec.Environment["CistaNas__Database__Provider"] = "sqlite";
                    spec.Environment["CistaNas__Database__ConnectionString"] = Path.Combine(working, V8QuiescedLocalPair.DatabaseFile);
                    spec.Environment["CistaNas__Storage__Provider"] = "local";
                    spec.Environment["CistaNas__Storage__EnableImmutableCreate"] = "true";
                    spec.Environment["CistaNas__Backup__Enabled"] = "false";
                    spec.Environment["CistaNas__V8__DeploymentId"] = deployment.ToString("D");
                    string profile = normalHttpsWriterProgram ? "CistaNas__V8__NormalHttpsWriteServing__" : "CistaNas__V8__NormalLocalWriteServing__";
                    spec.Environment[profile + "Enabled"] = "true";
                    spec.Environment[profile + "PreviousWritersStopped"] = "true";
                    spec.Environment[profile + (normalHttpsWriterProgram ? "ListenPort" : "LoopbackPort")] = port.ToString(System.Globalization.CultureInfo.InvariantCulture);
                    if (normalHttpsWriterProgram)
                    {
                        spec.Environment[profile + "ListenAddress"] = "127.0.0.1";
                        // Stock build (not a published app directory) keeps the
                        // generated browser assets in the project web root.
                        string browserRoot = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(web)!, "..", "..", "..", "wwwroot"));
                        Assert.True(File.Exists(Path.Combine(browserRoot, "index.html")));
                        spec.Environment["ASPNETCORE_WEBROOT"] = browserRoot;
                    }
                    spec.Environment[profile + "CertificatePath"] = tls;
                    spec.Environment[profile + "CertificatePassword"] = tlsPassword;
                    if (normalExpandedCapacity)
                    {
                        Assert.True(normalHttpsWriterProgram);
                        spec.Environment[profile + "MaxRetainedInitialRoots"] = "6";
                        spec.Environment[profile + "MaxInitialFileBytes"] = "33554432";
                        spec.Environment[profile + "VerificationMaxCiphertextBytes"] = "2147483648";
                    }
                    for (int i = 0; i < cuts.Length; i++)
                    {
                        var c = cuts[i]; string prefix = profile + $"Volumes__{i}__";
                        spec.Environment[prefix + "VolumeId"] = c.Expected.VolumeId.ToString("D");
                        spec.Environment[prefix + "Epoch"] = c.Expected.KeyEpoch.ToString(System.Globalization.CultureInfo.InvariantCulture);
                        spec.Environment[prefix + "OwnerId"] = c.IndependentlyPinnedOwner.UserId;
                        spec.Environment[prefix + "OwnerFingerprint"] = c.IndependentlyPinnedOwner.Fingerprint;
                    }
                    using var child = System.Diagnostics.Process.Start(spec)!;
                    var stdout = child.StandardOutput.ReadToEndAsync(); var stderr = child.StandardError.ReadToEndAsync();
                    try
                    {
                        async Task<string> LoginStock(string account)
                        {
                            using var transport = new HttpClient(TrustLoopback()) { BaseAddress = origin, Timeout = TimeSpan.FromSeconds(10) };
                            var ordinary = new CistaNasApiClient(transport);
                            return await ordinary.LoginAsync(account, fixturePassword, deadline.Token);
                        }
                        string? token = null;
                        for (int i = 0; token is null && i < 100; i++)
                        {
                            if (child.HasExited) throw new InvalidOperationException("Stock local writer failed to start.");
                            try { token = await LoginStock(owner); }
                            catch (HttpRequestException ex) when (ex.HttpRequestError == HttpRequestError.ConnectionError) { await Task.Delay(200, deadline.Token); }
                        }
                        Assert.NotNull(token);
                        using var client = new CistaNasV8SigningIdentityClient(origin, token!, TrustLoopback());
                        var identity = Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync(deadline.Token));
                        Assert.True(normalHttpsWriterProgram ? client.IsVerifiedNormalWriterSession : client.IsVerifiedNormalLocalWriterSession);
                        if (normalHttpsWriterProgram)
                        {
                            Assert.False(client.IsNumericLoopbackSession);
                            using var boundary = new HttpClient(TrustLoopback()) { BaseAddress = origin };
                            boundary.DefaultRequestHeaders.Authorization = new("Bearer", token);
                            using (var profileResponse = await boundary.GetAsync("/api/v8/browser-profile", deadline.Token))
                            {
                                Assert.Equal(HttpStatusCode.NoContent, profileResponse.StatusCode);
                                Assert.True(profileResponse.Headers.CacheControl?.NoStore == true);
                                Assert.Equal("prepared-normal-v1", profileResponse.Headers.GetValues("X-CistaNAS-V8-Browser-Profile").Single());
                            }
                            using (var browserPage = await boundary.GetAsync("/v8-owner", deadline.Token))
                            {
                                Assert.Equal(HttpStatusCode.OK, browserPage.StatusCode);
                                Assert.Equal("text/html", browserPage.Content.Headers.ContentType?.MediaType);
                                Assert.True(browserPage.Headers.CacheControl?.NoStore == true);
                                Assert.True(browserPage.Headers.TryGetValues("Content-Security-Policy", out var csp)
                                    && csp.Single().Contains("connect-src 'self'", StringComparison.Ordinal));
                                Assert.Contains("blazor.webassembly", await browserPage.Content.ReadAsStringAsync(deadline.Token));
                            }
                            using (var script = await boundary.GetAsync("/js/e2ee.js", deadline.Token))
                            {
                                Assert.Equal(HttpStatusCode.OK, script.StatusCode);
                                Assert.Contains("openV8OwnerGroupKey", await script.Content.ReadAsStringAsync(deadline.Token));
                            }
                            using (var absent = await boundary.GetAsync("/api/v8/absent-browser-route", deadline.Token))
                                Assert.Equal(HttpStatusCode.NotFound, absent.StatusCode);
                            Console.WriteLine("V8_NORMAL_HTTPS_BROWSER_ASSETS_CSP_API_404");
                            // HttpClient derives TLS SNI from an overridden Host. Keep the
                            // authenticated TLS name fixed so this checks the HTTP host policy,
                            // rather than merely failing certificate name validation.
                            using (var wrongHostSocket = new System.Net.Sockets.TcpClient())
                            {
                                await wrongHostSocket.ConnectAsync(IPAddress.Loopback, port, deadline.Token);
                                using var ssl = new SslStream(wrongHostSocket.GetStream(), false,
                                    (_, peer, _, errors) => peer is not null
                                        && (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) == SslPolicyErrors.None
                                        && CryptographicOperations.FixedTimeEquals(
                                            peer.GetCertHash(HashAlgorithmName.SHA256), cert!.GetCertHash(HashAlgorithmName.SHA256)));
                                await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                                {
                                    TargetHost = origin.IdnHost
                                }, deadline.Token);
                                await ssl.WriteAsync(System.Text.Encoding.ASCII.GetBytes(
                                    "GET /api/v1/auth/has-users HTTP/1.1\r\nHost: wrong-host.example.test\r\nConnection: close\r\n\r\n"), deadline.Token);
                                await ssl.FlushAsync(deadline.Token);
                                using var response = new StreamReader(ssl, System.Text.Encoding.ASCII);
                                string? statusLine = await response.ReadLineAsync(deadline.Token);
                                Assert.True(statusLine?.StartsWith("HTTP/1.1 400 ", StringComparison.Ordinal) == true
                                    || statusLine?.StartsWith("HTTP/1.1 404 ", StringComparison.Ordinal) == true, statusLine);
                            }
                            using var privateRoute = await boundary.GetAsync(V8PrivateDifferentialHttp.ResolvedRoute
                                + V8SequentialReplacementHttp.ResolvedVolumePath(prior.File) + $"/volume-capability?volume={volume:D}", deadline.Token);
                            Assert.Equal(HttpStatusCode.NotFound, privateRoute.StatusCode);
                        }
                        Assert.True(await client.IsOwnerVolumeManagementAvailableAsync(identity, deadline.Token));
                        var session = client.BindOwnerVolumes(identity, deployment, ownerPin);
                        Assert.Null(await client.ReadOwnOwnerVolumeAsync(session, otherVolume, deadline.Token));
                        var state = Assert.IsType<V8OwnOwnerVolume>(await client.ReadOwnOwnerVolumeAsync(session, volume, deadline.Token));
                        var capacityBefore = Assert.IsType<V8OwnerWriterInitialCapacity>(
                            await client.ReadNormalWriterInitialCapacityAsync(session, volume, deadline.Token));
                        Assert.Equal(normalExpandedCapacity ? 6 : 4, capacityBefore.InitialRootLimit);
                        Assert.Equal(normalExpandedCapacity ? 32L * 1024 * 1024 : 16L * 1024 * 1024, capacityBefore.MaxNewPlainLength);
                        Assert.Equal((normalExpandedCapacity ? 2 : 0) + (phase == 1 && normalHttpsWriterProgram ? (normalMobile is null ? 1 : 0) : 3)
                            - (phase == 1 && normalBrowser is not null ? 2 : 0), capacityBefore.AvailableInitialRoots);
                        Assert.Null(await client.ReadNormalWriterInitialCapacityAsync(session, otherVolume, deadline.Token));
                        if (phase == 0 && normalGui is not null)
                            await normalGui(new(origin, owner, fixturePassword, identity, volume, ownerPin, streamPath,
                                volumePass, phrase, patch, position, digest, initial.Length, deadline.Token));
                        else if (phase == 0 && normalHttpsWriterProgram && native)
                            await RunStandaloneCliMountAsync(origin, writable: true, initial.Length, write: true, relativeFile: streamPath,
                                expectedSha: digest, normalResolvedWriter: true, randomPatch: patch, patchOffset: position,
                                priorSha: SHA256.HashData(initial));
                        else if (phase == 0)
                        {
                            await WithNativeMountAsync(client, session, state, ownerEnrollment.Card, streamPath, volumePass, deadline.Token,
                                async (projection, mount, path) =>
                                {
                                    if (native) await RunKernelAsync(mount, () => LinuxE2eeFuseMountHost.RunV8OwnerForeground(projection), async () =>
                                    {
                                        using (var handle = File.OpenHandle(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite))
                                        { RandomAccess.Write(handle, patch, position); Assert.Equal(0, NativeSequentialFsync(handle)); }
                                        await WaitNoHandlesAsync(() => projection.HasActiveHandle);
                                    });
                                    else
                                    {
                                        ulong handle = await projection.OpenExistingAsync(streamPath, true, false, false, deadline.Token);
                                        try { await projection.WriteAsync(handle, patch, position, deadline.Token); await projection.FsyncAsync(handle, deadline.Token); }
                                        finally { await projection.ReleaseAsync(handle); }
                                    }
                                }, knownLengthCommunication: phrase, requireKernel: native, allowBoundedRandomReplacement: true,
                                allowPrivateDifferentialReplacement: true, allowVolumeDifferentialReplacement: true, resolvedStreams: true);
                        }
                        if (phase == 0 && normalHttpsWriterProgram)
                        {
                            // Stock mode4 must support new ordinary files as well as
                            // editing an existing admitted file. Use its real HTTPS
                            // shared writer, not privately configured test routes.
                            Assert.True(await client.IsOwnerFileReplaceAvailableAsync(session, deadline.Token));
                            await WithNativeMountAsync(client, session, state, ownerEnrollment.Card, streamPath,
                                volumePass, deadline.Token, async (projection, mount, path) =>
                                {
                                    async Task CreateAsync(string name, byte[] body)
                                    {
                                        ulong handle = await projection.OpenCreatedAsync(name, truncate: true,
                                            exclusive: true, append: false, deadline.Token);
                                        try
                                        {
                                            for (int offset = 0; offset < body.Length; offset += 1024 * 1024)
                                                await projection.WriteAsync(handle, body.AsMemory(offset, Math.Min(1024 * 1024, body.Length - offset)),
                                                    offset, deadline.Token);
                                            await projection.FsyncAsync(handle, deadline.Token);
                                        }
                                        finally { await projection.ReleaseAsync(handle); }
                                    }
                                    await CreateAsync(destinationName, [0x42]);
                                    await CreateAsync(sourceName, replacementOracle);
                                    using var beforeKey = V8OwnerPasswordBootstrap.Open(state.Scope, state.PasswordWrap, volumePass);
                                    byte[] beforeGroup = beforeKey.Borrow().ToArray();
                                    try
                                    {
                                        var before = Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(
                                            session, ownerEnrollment.Card, volume, 1, beforeGroup, deadline.Token));
                                        replacementScope = Assert.Single(before.Entries.Where(x => x.RelativePath == sourceName)).FileScope;
                                        replacedOldScope = Assert.Single(before.Entries.Where(x => x.RelativePath == destinationName)).FileScope;
                                        Assert.NotNull(replacementScope);
                                        Assert.NotNull(replacedOldScope);
                                        Assert.NotEqual(replacementScope, replacedOldScope);
                                        Assert.Equal(1, replacementScope!.ContentGeneration);
                                        Assert.Equal(1, replacedOldScope!.ContentGeneration);
                                    }
                                    finally { CryptographicOperations.ZeroMemory(beforeGroup); }
                                    await projection.RenameAsync(sourceName, destinationName, replace: true, deadline.Token);
                                    if (normalBrowser is not null)
                                        await CreateAsync(browserImageName, browserImage);
                                }, knownLengthCommunication: phrase, requireKernel: false, allowBoundedRandomReplacement: true,
                                allowPrivateDifferentialReplacement: true, allowVolumeDifferentialReplacement: true,
                                allowRootCreate: true, allowFileMove: true, allowFileUnlink: true, allowFileReplace: true,
                                allowInitialOverlayCreate: true, resolvedStreams: true);
                        }
                        if (phase == 0 && normalMobile is not null)
                        {
                            Assert.True(normalHttpsWriterProgram);
                            mobileResult = await normalMobile(new(origin, token!, deployment, volume, ownerPin,
                                volumePass, phrase, TrustLoopback, deadline.Token));
                            Assert.Equal(3, mobileResult.Scope.ContentGeneration);
                        }
                        if (phase == 1 && normalBrowser is not null)
                        {
                            // A direct G1/G2 browser stream shares the same retained
                            // root budget with unknown-length native overlay creates.
                            // Consume the one remaining root through the normal mount.
                            await WithNativeMountAsync(client, session, state, ownerEnrollment.Card, streamPath,
                                volumePass, deadline.Token, async (projection, mount, path) =>
                                {
                                    ulong handle = await projection.OpenCreatedAsync(browserMixedName, truncate: true,
                                        exclusive: true, append: false, deadline.Token);
                                    try
                                    {
                                        await projection.WriteAsync(handle, browserMixedOracle.AsMemory(), 0, deadline.Token);
                                        await projection.FsyncAsync(handle, deadline.Token);
                                    }
                                    finally { await projection.ReleaseAsync(handle); }
                                }, knownLengthCommunication: phrase, requireKernel: false,
                                allowBoundedRandomReplacement: true, allowPrivateDifferentialReplacement: true,
                                allowVolumeDifferentialReplacement: true, allowRootCreate: true, allowInitialOverlayCreate: true,
                                resolvedStreams: true);
                        }
                        var capacityAfter = Assert.IsType<V8OwnerWriterInitialCapacity>(
                            await client.ReadNormalWriterInitialCapacityAsync(session, volume, deadline.Token));
                        Assert.Equal((normalExpandedCapacity ? 2 : 0) + (normalHttpsWriterProgram ? (normalMobile is null ? 1 : 0) : 3)
                            - (normalBrowser is null ? 0 : phase == 0 ? 1 : 3), capacityAfter.AvailableInitialRoots);
                        Assert.Equal(capacityBefore.InitialRootLimit, capacityAfter.InitialRootLimit);
                        Assert.Equal(capacityBefore.MaxNewPlainLength, capacityAfter.MaxNewPlainLength);
                        Console.WriteLine($"V8_NORMAL_WRITER_INITIAL_CAPACITY_RETAINED SLOTS={capacityAfter.AvailableInitialRoots} PHASE={phase} NORMAL={normalHttpsWriterProgram}");
                        using var key = V8OwnerPasswordBootstrap.Open(state.Scope, state.PasswordWrap, volumePass);
                        byte[] group = key.Borrow().ToArray();
                        try
                        {
                            var view = Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(session, ownerEnrollment.Card, volume, 1, group, deadline.Token));
                            Assert.Equal(finalRevision - (phase == 0 ? browserMutationRevisions : 0), view.CatalogRevision);
                            var entry = Assert.Single(view.Entries.Where(e => e.RelativePath == streamPath));
                            Assert.Equal(next, entry.FileScope);
                            using var reader = await client.OpenVerifiedOwnerPinnedFileAsync(session, next, entry.VerifiedMetadata!, group, deadline.Token);
                            Assert.Equal(digest, await HashReader(reader));
                            using var recipientClient = new CistaNasV8SigningIdentityClient(origin, await LoginStock(receiver), TrustLoopback());
                            var recipientSession = recipientClient.BindReceiverSlots(Assert.IsType<V8OwnSigningIdentity>(await recipientClient.GetOwnAsync()), deployment, recipientPin);
                            var registered = Assert.IsType<V8ReceiverSlotRegistration>(await recipientClient.ReadReceiverSlotAsync(recipientSession, slot));
                            var attachment = Assert.IsType<CistaNasV8SigningIdentityClient.V8ReceivedKey>(await recipientClient.ReadReceivedKeyAsync(recipientSession, expectedKey, registered, ownerPin));
                            var received = Assert.IsType<V8VerifiedNamespace>(await recipientClient.ListVerifiedReceiverNamespaceAsync(recipientSession, attachment, slotPass, deadline.Token));
                            using var recipientReader = await recipientClient.OpenRecipientPinnedFileAsync(recipientSession, attachment, next,
                                Assert.Single(received.Entries.Where(e => e.FileScope == next)).VerifiedMetadata!, slotPass, deadline.Token);
                            Assert.Equal(digest, await HashReader(recipientReader));
                            if (normalHttpsWriterProgram)
                            {
                                Assert.NotNull(replacementScope);
                                Assert.NotNull(replacedOldScope);
                                Assert.DoesNotContain(view.Entries, e => e.RelativePath == sourceName || e.FileScope == replacedOldScope);
                                Assert.DoesNotContain(received.Entries, e => e.RelativePath == sourceName || e.FileScope == replacedOldScope);
                                var freshOwner = Assert.Single(view.Entries.Where(e => e.RelativePath == destinationName));
                                var freshRecipient = Assert.Single(received.Entries.Where(e => e.RelativePath == destinationName));
                                Assert.Equal(replacementScope, freshOwner.FileScope);
                                Assert.Equal(replacementScope, freshRecipient.FileScope);
                                using var newOwnerReader = await client.OpenVerifiedOwnerPinnedFileAsync(session, replacementScope!,
                                    freshOwner.VerifiedMetadata!, group, deadline.Token);
                                using var newRecipientReader = await recipientClient.OpenRecipientPinnedFileAsync(recipientSession,
                                    attachment, replacementScope!, freshRecipient.VerifiedMetadata!, slotPass, deadline.Token);
                                byte[] replacementSha = SHA256.HashData(replacementOracle);
                                Assert.Equal(replacementSha, await HashReader(newOwnerReader));
                                Assert.Equal(replacementSha, await HashReader(newRecipientReader));
                                Console.WriteLine($"V8_NORMAL_HTTPS_STOCK_ATOMIC_REPLACE_SHA {Convert.ToHexString(replacementSha)} PHASE={phase} BYTES={replacementOracle.Length}");
                            }
                            if (normalBrowser is not null)
                            {
                                var imageEntry = Assert.Single(view.Entries.Where(e => e.RelativePath == browserImageName));
                                var shareEntry = Assert.Single(received.Entries.Where(e => e.RelativePath == browserImageName));
                                Assert.Equal(imageEntry.FileScope, shareEntry.FileScope);
                                using var a = await client.OpenVerifiedOwnerPinnedFileAsync(session, imageEntry.FileScope!,
                                    imageEntry.VerifiedMetadata!, group, deadline.Token);
                                using var b = await recipientClient.OpenRecipientPinnedFileAsync(recipientSession, attachment,
                                    shareEntry.FileScope!, shareEntry.VerifiedMetadata!, slotPass, deadline.Token);
                                var sha = SHA256.HashData(browserImage);
                                Assert.Equal(sha, await HashReader(a)); Assert.Equal(sha, await HashReader(b));
                                Console.WriteLine($"V8_NORMAL_BROWSER_PHOTO_STOCK_PAIR_SHA {Convert.ToHexString(sha)} PHASE={phase} BYTES={browserImage.Length}");
                                if (phase == 1)
                                {
                                    var mixedOwner = Assert.Single(view.Entries.Where(e => e.RelativePath == browserMixedName));
                                    var mixedRecipient = Assert.Single(received.Entries.Where(e => e.RelativePath == browserMixedName));
                                    Assert.Equal(mixedOwner.FileScope, mixedRecipient.FileScope);
                                    using var mixedA = await client.OpenVerifiedOwnerPinnedFileAsync(session, mixedOwner.FileScope!,
                                        mixedOwner.VerifiedMetadata!, group, deadline.Token);
                                    using var mixedB = await recipientClient.OpenRecipientPinnedFileAsync(recipientSession, attachment,
                                        mixedRecipient.FileScope!, mixedRecipient.VerifiedMetadata!, slotPass, deadline.Token);
                                    byte[] mixedSha = SHA256.HashData(browserMixedOracle);
                                    Assert.Equal(mixedSha, await HashReader(mixedA)); Assert.Equal(mixedSha, await HashReader(mixedB));
                                    Console.WriteLine($"V8_NORMAL_MIXED_ROOT_NATIVE_SHA {Convert.ToHexString(mixedSha)} PHASE=1 BYTES={browserMixedOracle.Length}");
                                }
                            }
                            if (mobileResult is { } savedMobile)
                            {
                                var aEntry = Assert.Single(view.Entries.Where(e => e.RelativePath == savedMobile.Name));
                                var bEntry = Assert.Single(received.Entries.Where(e => e.RelativePath == savedMobile.Name));
                                Assert.Equal(savedMobile.Scope, aEntry.FileScope);
                                Assert.Equal(savedMobile.Scope, bEntry.FileScope);
                                using var a = await client.OpenVerifiedOwnerPinnedFileAsync(session, savedMobile.Scope, aEntry.VerifiedMetadata!, group, deadline.Token);
                                using var b = await recipientClient.OpenRecipientPinnedFileAsync(recipientSession, attachment, savedMobile.Scope, bEntry.VerifiedMetadata!, slotPass, deadline.Token);
                                byte[] sha = SHA256.HashData(savedMobile.Oracle);
                                Assert.Equal(sha, await HashReader(a)); Assert.Equal(sha, await HashReader(b));
                                Console.WriteLine($"V8_NORMAL_MOBILE_STREAM_PHASE_SHA {Convert.ToHexString(sha)} PHASE={phase} BYTES={savedMobile.Oracle.Length}");
                            }
                        }
                        finally { CryptographicOperations.ZeroMemory(group); }
                        if (normalBrowser is not null)
                        {
                            Assert.True(normalHttpsWriterProgram);
                            await normalBrowser(new(origin, owner, fixturePassword, deployment, volume, ownerPin, volumePass, phrase,
                                destinationName, replacementOracle, browserImageName, browserImage,
                                receiver, recipientPin, slot, slotPass, ownerEnrollment.Card, phase, deadline.Token));
                        }
                        // SIGTERM to only the fixture-owned child requests graceful host stop and durable release.
                        using var terminate = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("kill")
                        { ArgumentList = { "-TERM", child.Id.ToString(System.Globalization.CultureInfo.InvariantCulture) }, UseShellExecute = false })!;
                        await terminate.WaitForExitAsync(deadline.Token); Assert.Equal(0, terminate.ExitCode);
                        await child.WaitForExitAsync(deadline.Token);
                        Assert.Equal(0, child.ExitCode);
                        Console.WriteLine($"V8_{(normalHttpsWriterProgram ? "NORMAL_HTTPS_WRITER" : "NORMAL_LOCAL_WRITER")}_{(native ? "NATIVE" : "HTTPS")}_G4_SHA {Convert.ToHexString(digest)} PHASE={phase} BYTES={changed.Length}");
                    }
                    finally
                    {
                        if (!child.HasExited) { child.Kill(entireProcessTree: true); await child.WaitForExitAsync(); }
                        var diagnostics = (await stdout) + (await stderr);
                        if (child.ExitCode != 0) Console.WriteLine(diagnostics[^Math.Min(diagnostics.Length, 8192)..]);
                    }
                }
                string independent = Path.Combine(root.FullName, "stock-writer-g4-independent");
                cuts[0] = cuts[0] with { Expected = cuts[0].Expected with { CatalogRevision = finalRevision } };
                await V8QuiescedLocalPair.CopyManyAsync(Path.Combine(working, V8QuiescedLocalPair.DatabaseFile),
                    Path.Combine(working, V8QuiescedLocalPair.ObjectsDirectory), independent, cuts, deadline.Token, budget);
                Console.WriteLine("V8_NORMAL_LOCAL_WRITER_GRACEFUL_RESTART_INDEPENDENT_G4_PAIR");
                string independentWork = Path.Combine(root.FullName, "stock-writer-g4-independent-read-work");
                await V8QuiescedLocalPair.CopyManyAsync(Path.Combine(independent, V8QuiescedLocalPair.DatabaseFile),
                    Path.Combine(independent, V8QuiescedLocalPair.ObjectsDirectory), independentWork, cuts, deadline.Token, budget);
                // A detached copy may retain the historical closed DB claim;
                // it must never activate an ordinary writer. Only the explicit
                // independently verified read profile can serve this copy.
                Assert.False(File.Exists(Path.Combine(independent, V8LocalWriterAdmission.RoleMarker)));
                Assert.False(File.Exists(Path.Combine(independentWork, V8LocalWriterAdmission.RoleMarker)));
                var wrongRead = new CistaNasOptions { DataRoot = independentWork,
                    Database = new DatabaseOptions { Provider = "sqlite", ConnectionString = Path.Combine(independentWork, V8QuiescedLocalPair.DatabaseFile) } };
                wrongRead.Storage.Provider = "local"; wrongRead.Storage.EnableImmutableCreate = true; wrongRead.Backup.Enabled = false;
                wrongRead.V8.DeploymentId = deployment; wrongRead.V8.NormalReadServing.Enabled = true;
                wrongRead.V8.NormalReadServing.SourcePairDirectory = working;
                foreach (var c in cuts) wrongRead.V8.NormalReadServing.Volumes.Add(new V8NormalReadVolumeCut
                { VolumeId = c.Expected.VolumeId, Epoch = c.Expected.KeyEpoch, CatalogRevision = c.Expected.CatalogRevision,
                    OwnerId = c.IndependentlyPinnedOwner.UserId, OwnerFingerprint = c.IndependentlyPinnedOwner.Fingerprint });
                await Assert.ThrowsAsync<InvalidOperationException>(() => V8NormalReadAdmission.TryPrepareAsync(
                    new Microsoft.Extensions.Configuration.ConfigurationBuilder().Build(), wrongRead, deadline.Token));
                Assert.False(File.Exists(Path.Combine(independentWork, V8NormalReadAdmission.Marker)));
                await VerifyNormalProgramAsync(independent, independentWork, next, finalRevision, otherVolume, otherOwnerPin,
                    secondCard, secondLogin, changed, replacementScope is null ? null
                        : (sourceName, destinationName, replacementScope, replacedOldScope!, replacementOracle), mobileResult);
                Console.WriteLine($"V8_{(normalHttpsWriterProgram ? "NORMAL_HTTPS_WRITER" : "NORMAL_LOCAL_WRITER")}_INDEPENDENT_STOCK_READ_G4_SHA {Convert.ToHexString(digest)} BYTES={changed.Length}");
            }

            async Task VerifyLocalWriterAdmissionAsync(string sourcePair, long revision, Guid otherVolume, V8SlotSignerPin secondPin)
            {
                var cuts = new V8QuiescedLocalPair.VolumeCut[]
                {
                    new(new(deployment, volume, 1, revision), ownerPin),
                    new(new(deployment, otherVolume, 1, 0), secondPin),
                };
                string candidate = Path.Combine(root.FullName, "writer-admission-candidate");
                var budget = V8PairVerificationBudget.Default;
                await V8QuiescedLocalPair.CopyManyAsync(Path.Combine(sourcePair, V8QuiescedLocalPair.DatabaseFile),
                    Path.Combine(sourcePair, V8QuiescedLocalPair.ObjectsDirectory), candidate, cuts, login.Token, budget);
                await Assert.ThrowsAsync<InvalidOperationException>(() => V8LocalWriterAdmission.PrepareStoppedAsync(sourcePair,
                    candidate, cuts, false, budget, login.Token));
                await V8LocalWriterAdmission.PrepareStoppedAsync(sourcePair, candidate, cuts, true, budget, login.Token);
                Assert.True(File.Exists(Path.Combine(candidate, V8LocalWriterAdmission.RoleMarker)));
                var ordinary = new CistaNasOptions { DataRoot = candidate };
                ordinary.Database.Provider = "sqlite";
                ordinary.Database.ConnectionString = Path.Combine(candidate, V8QuiescedLocalPair.DatabaseFile);
                Assert.Throws<InvalidOperationException>(() => V8LocalWriterAdmission.RefuseOrdinaryStartup(ordinary));
                Assert.Null(await V8LocalWriterAdmission.TryAcquireStoppedAsync(candidate, cuts, false, budget, login.Token));
                var claim = Assert.IsType<V8LocalWriterAdmission.Claim>(await V8LocalWriterAdmission.TryAcquireStoppedAsync(candidate, cuts, true, budget, login.Token));
                Assert.NotNull(claim.Active.WriterId);
                Assert.Null(await V8LocalWriterAdmission.TryAcquireStoppedAsync(candidate, cuts, true, budget, login.Token));
                var providerOperation = Assert.IsAssignableFrom<IDisposable>(claim.Drain.TryEnter());
                Task<bool> closing;
                try
                {
                    closing = V8LocalWriterAdmission.TryCloseAfterDrainingAsync(claim, cuts, budget, login.Token);
                    Assert.False(closing.IsCompleted);
                    Assert.Null(claim.Drain.TryEnter());
                }
                finally { providerOperation.Dispose(); }
                Assert.True(await closing);
                Assert.False(await V8LocalWriterAdmission.TryCloseAfterDrainingAsync(claim, cuts, budget, login.Token));
                var restarted = Assert.IsType<V8LocalWriterAdmission.Claim>(await V8LocalWriterAdmission.TryAcquireStoppedAsync(candidate, cuts, true, budget, login.Token));
                Assert.NotEqual(claim.Active.WriterId, restarted.Active.WriterId);
                Assert.NotEqual(claim.Active.Revision, restarted.Active.Revision);
                // Simulate interruption by intentionally leaving the new exact
                // claim durable. No timeout, disposal, or ordinary startup can clear it.
                Assert.Null(await V8LocalWriterAdmission.TryAcquireStoppedAsync(candidate, cuts, true, budget, login.Token));
                string copied = Path.Combine(root.FullName, "writer-claim-copied-database");
                await V8QuiescedLocalPair.CopyManyAsync(Path.Combine(candidate, V8QuiescedLocalPair.DatabaseFile),
                    Path.Combine(candidate, V8QuiescedLocalPair.ObjectsDirectory), copied, cuts, login.Token, budget);
                Assert.False(File.Exists(Path.Combine(copied, V8LocalWriterAdmission.RoleMarker)));
                ordinary.DataRoot = copied;
                ordinary.Database.ConnectionString = Path.Combine(copied, V8QuiescedLocalPair.DatabaseFile);
                Assert.Throws<InvalidOperationException>(() => V8LocalWriterAdmission.RefuseOrdinaryStartup(ordinary));
                Console.WriteLine("V8_LOCAL_WRITER_DUAL_CLAIM_DRAIN_RESTART_CRASH_COPY_REFUSED");
                var inspected = await V8LocalWriterAdmission.InspectStoppedAsync(candidate, true, login.Token);
                Assert.True(inspected.StorageMatches);
                Assert.Equal(restarted.Active, inspected.DatabaseAdmission);
                await Assert.ThrowsAsync<InvalidDataException>(() => V8LocalWriterAdmission.RebindStoppedCandidateAsync(candidate,
                    copied, cuts, restarted.Active.WriterId, Guid.NewGuid(), true, budget, login.Token));
                Assert.False(File.Exists(Path.Combine(copied, V8LocalWriterAdmission.RoleMarker)));
                string rebindCuts = Path.Combine(root.FullName, "operator-rebind-cuts.json");
                await File.WriteAllBytesAsync(rebindCuts, JsonSerializer.SerializeToUtf8Bytes(cuts.Select(c => new {
                    deploymentId = c.Expected.DeploymentId, volumeId = c.Expected.VolumeId, keyEpoch = c.Expected.KeyEpoch,
                    catalogRevision = c.Expected.CatalogRevision, ownerId = c.IndependentlyPinnedOwner.UserId,
                    ownerFingerprint = c.IndependentlyPinnedOwner.Fingerprint }).ToArray()), login.Token);
                Assert.Equal(0, await V8LocalWriterOperatorCommand.RunAsync([V8LocalWriterOperatorCommand.Rebind,
                    "--retained-pair", candidate, "--candidate-pair", copied, "--cuts-json", rebindCuts,
                    "--expected-writer-id", restarted.Active.WriterId!.Value.ToString("D"), "--expected-revision", restarted.Active.Revision.ToString("D"),
                    "--confirm-all-writers-stopped", "--confirm-source-retained"]));
                Assert.Equal(inspected, await V8LocalWriterAdmission.InspectStoppedAsync(candidate, true, login.Token));
                Assert.Null(await V8LocalWriterAdmission.TryAcquireStoppedAsync(candidate, cuts, true, budget, login.Token));
                var rebound = Assert.IsType<V8LocalWriterAdmission.Claim>(await V8LocalWriterAdmission.TryAcquireStoppedAsync(copied, cuts, true, budget, login.Token));
                Assert.NotEqual(restarted.Active.StorageIdentitySha256, rebound.Active.StorageIdentitySha256);
                Assert.NotEqual(restarted.Active.WriterId, rebound.Active.WriterId);
                Assert.True(await V8LocalWriterAdmission.TryCloseAfterDrainingAsync(rebound, cuts, budget, login.Token));
                Console.WriteLine("V8_LOCAL_WRITER_ACTIVE_SOURCE_RETAINED_AND_REBOUND_COPY_CLOSED");
                // Fault injection only in the generated disposable candidate:
                // lose one side of the durable release, without clearing the DB claim.
                // A closed-looking storage marker cannot authorize use or release.
                var markerStorage = new LocalStorageProvider(Path.Combine(candidate, V8QuiescedLocalPair.ObjectsDirectory), enableImmutableCreate: true);
                byte[] oldMarker = Assert.IsType<byte[]>(await markerStorage.ReadV8WriterAdmissionAsync(login.Token));
                var inconsistent = restarted.Active with { WriterId = null, Revision = Guid.NewGuid() };
                Assert.True(await markerStorage.CompareExchangeV8WriterAdmissionAsync(oldMarker,
                    JsonSerializer.SerializeToUtf8Bytes(inconsistent), login.Token));
                Assert.False(await V8LocalWriterAdmission.TryCloseAfterDrainingAsync(restarted, cuts, budget, login.Token));
                Assert.Null(await V8LocalWriterAdmission.TryAcquireStoppedAsync(candidate, cuts, true, budget, login.Token));
                Console.WriteLine("V8_LOCAL_WRITER_PARTIAL_RELEASE_MISMATCH_REFUSED");
            }

            async Task VerifyNormalProgramAsync(string sourcePair, string workPair, V8PinnedReadScope main,
                long revision, Guid otherVolume, V8SlotSignerPin secondPin, V8ContactIdentityCard secondCard,
                string secondLogin, byte[] oracle,
                (string Source, string Destination, V8PinnedReadScope Scope, V8PinnedReadScope OldScope, byte[] Oracle)? replacement = null,
                NormalMobileStreamResult? mobileResult = null)
            {
                string web = Environment.GetEnvironmentVariable("CISTANAS_QA_V8_PROGRAM_DLL")
                    ?? throw new InvalidOperationException("Stock Program artifact is required.");
                Assert.True(Path.IsPathFullyQualified(web) && File.Exists(web));
                string tls = Path.Combine(root.FullName, "normal-read-fixture.pfx");
                const string tlsPassword = "synthetic-normal-read-fixture";
                File.WriteAllBytes(tls, cert!.Export(X509ContentType.Pkcs12, tlsPassword));
                var listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
                listener.Start();
                int port = ((IPEndPoint)listener.LocalEndpoint).Port;
                listener.Stop();
                var origin = new Uri($"https://127.0.0.1:{port}/");
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(login.Token);
                deadline.CancelAfter(TimeSpan.FromMinutes(normalBrowser is null ? 4 : 8));

                (System.Diagnostics.Process Process, Task<string> StdOut, Task<string> StdErr) Launch(bool goodPin, bool enabled = true)
                {
                    var spec = new System.Diagnostics.ProcessStartInfo("dotnet")
                    {
                        UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true,
                        WorkingDirectory = Path.GetDirectoryName(web)!
                    };
                    spec.ArgumentList.Add(web);
                    spec.Environment["ASPNETCORE_ENVIRONMENT"] = "Production";
                    spec.Environment["Logging__LogLevel__Default"] = "Warning";
                    spec.Environment["Logging__LogLevel__Microsoft.Hosting.Lifetime"] = "Information";
                    spec.Environment["ASPNETCORE_URLS"] = origin.GetLeftPart(UriPartial.Authority);
                    spec.Environment["AllowedHosts"] = "127.0.0.1";
                    if (normalBrowser is not null)
                    {
                        string browserRoot = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(web)!, "..", "..", "..", "wwwroot"));
                        Assert.True(File.Exists(Path.Combine(browserRoot, "index.html")));
                        spec.Environment["ASPNETCORE_WEBROOT"] = browserRoot;
                    }
                    spec.Environment["Kestrel__Certificates__Default__Path"] = tls;
                    spec.Environment["Kestrel__Certificates__Default__Password"] = tlsPassword;
                    spec.Environment["CistaNas__Jwt__SigningKey"] = Convert.ToHexString(jwtKey);
                    spec.Environment["CistaNas__DataRoot"] = workPair;
                    spec.Environment["CistaNas__Database__Provider"] = "sqlite";
                    spec.Environment["CistaNas__Database__ConnectionString"] = Path.Combine(workPair, V8QuiescedLocalPair.DatabaseFile);
                    spec.Environment["CistaNas__Storage__Provider"] = "local";
                    spec.Environment["CistaNas__Storage__EnableImmutableCreate"] = "true";
                    spec.Environment["CistaNas__Backup__Enabled"] = "false";
                    spec.Environment["CistaNas__V8__DeploymentId"] = deployment.ToString("D");
                    string profile = "CistaNas__V8__NormalReadServing__";
                    spec.Environment[profile + "Enabled"] = enabled ? "true" : "false";
                    spec.Environment[profile + "SourcePairDirectory"] = sourcePair;
                    if (normalExpandedCapacity)
                        spec.Environment[profile + "VerificationMaxCiphertextBytes"] = "2147483648";
                    Cut(0, volume, revision, ownerPin, goodPin);
                    Cut(1, otherVolume, 0, secondPin, true);
                    void Cut(int index, Guid v, long cut, V8SlotSignerPin pin, bool correct)
                    {
                        string prefix = profile + $"Volumes__{index}__";
                        spec.Environment[prefix + "VolumeId"] = v.ToString("D");
                        spec.Environment[prefix + "Epoch"] = "1";
                        spec.Environment[prefix + "CatalogRevision"] = cut.ToString(System.Globalization.CultureInfo.InvariantCulture);
                        spec.Environment[prefix + "OwnerId"] = pin.UserId;
                        spec.Environment[prefix + "OwnerFingerprint"] = correct ? pin.Fingerprint : new string('0', 64);
                    }
                    var process = System.Diagnostics.Process.Start(spec)!;
                    return (process, process.StandardOutput.ReadToEndAsync(), process.StandardError.ReadToEndAsync());
                }
                async Task RefusedStartup(bool goodPin, bool enabled)
                {
                    var child = Launch(goodPin, enabled);
                    using var p = child.Process;
                    try
                    {
                        await p.WaitForExitAsync(deadline.Token).WaitAsync(TimeSpan.FromSeconds(45), deadline.Token);
                        Assert.NotEqual(0, p.ExitCode);
                        string evidence = (await child.StdOut) + (await child.StdErr);
                        Assert.DoesNotContain("Now listening on:", evidence);
                    }
                    finally { if (!p.HasExited) { p.Kill(entireProcessTree: true); await p.WaitForExitAsync(); } }
                }
                await RefusedStartup(goodPin: false, enabled: true);
                Assert.False(File.Exists(Path.Combine(workPair, V8NormalReadAdmission.Marker)));
                var normal = Launch(goodPin: true, enabled: true);
                using (var process = normal.Process)
                {
                    try
                    {
                        async Task<string> TokenAsync(string account)
                        {
                            using var http = new HttpClient(TrustLoopback()) { BaseAddress = origin, Timeout = TimeSpan.FromSeconds(10) };
                            using var reply = await http.PostAsJsonAsync("/api/v1/auth/login", new LoginRequest(account, fixturePassword), deadline.Token);
                            reply.EnsureSuccessStatusCode();
                            return Assert.IsType<LoginResponse>(await reply.Content.ReadFromJsonAsync<LoginResponse>(deadline.Token)).AccessToken;
                        }
                        string? ownerToken = null;
                        for (int attempt = 0; ownerToken is null && attempt < 100; attempt++)
                        {
                            if (process.HasExited) throw new InvalidOperationException($"Stock normal V8 read startup failed: {process.ExitCode}.");
                            try { ownerToken = await TokenAsync(owner); }
                            catch (HttpRequestException ex) when (ex.HttpRequestError == HttpRequestError.ConnectionError)
                            { await Task.Delay(200, deadline.Token); }
                        }
                        Assert.NotNull(ownerToken);
                        using (var ordinaryHttp = new HttpClient(TrustLoopback()) { BaseAddress = origin })
                        {
                            var ordinary = new CistaNasApiClient(ordinaryHttp);
                            Assert.True(await ordinary.HasUsersAsync(deadline.Token));
                            await Assert.ThrowsAsync<HttpRequestException>(() => ordinary.ListVolumesAsync(deadline.Token));
                            string userPathToken = await ordinary.LoginAsync(owner, fixturePassword, deadline.Token);
                            ordinary.SetToken(userPathToken);
                            Assert.Empty(await ordinary.ListVolumesAsync(deadline.Token));
                            Assert.Empty(await ordinary.ListVolumesDetailAsync(deadline.Token));
                            using var setup = await ordinaryHttp.PostAsJsonAsync("/api/v1/auth/setup", new { }, deadline.Token);
                            Assert.True(setup.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.MethodNotAllowed);
                            Console.WriteLine("V8_NORMAL_PROGRAM_ORDINARY_CONNECT_LOGIN_EMPTY_LEGACY_LIST");
                        }
                        using (var http = new HttpClient(TrustLoopback()) { BaseAddress = origin })
                        {
                            http.DefaultRequestHeaders.Authorization = new("Bearer", ownerToken);
                            using var capabilityRequest = new HttpRequestMessage(HttpMethod.Head, "/api/v8/owner/volumes/capability");
                            using var capability = await http.SendAsync(capabilityRequest, deadline.Token);
                            Assert.Equal(HttpStatusCode.NoContent, capability.StatusCode);
                            Assert.Equal(V8NormalReadAdmission.OwnerMode, Assert.Single(capability.Headers.GetValues("X-CistaNAS-V8-Owner-Mode")));
                            using var signing = await http.GetAsync("/api/v8/signing-identity", deadline.Token);
                            Assert.Equal(V8NormalReadAdmission.OwnerMode, Assert.Single(signing.Headers.GetValues("X-CistaNAS-V8-Owner-Mode")));
                            using var blocked = await http.PutAsJsonAsync($"/api/v8/owner/volumes/{Guid.NewGuid():D}", new { }, deadline.Token);
                            Assert.True(blocked.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.MethodNotAllowed);
                            using var blockedProof = await http.PutAsJsonAsync($"/api/v8/owner/volumes/{volume:D}/files/{main.File.FileId:D}/owner-proof?epoch=1&generation={main.ContentGeneration}", new { }, deadline.Token);
                            Assert.True(blockedProof.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.MethodNotAllowed);
                        }
                        using var normalOwner = new CistaNasV8SigningIdentityClient(origin, ownerToken!, TrustLoopback());
                        var ownerSession = normalOwner.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await normalOwner.GetOwnAsync()), deployment, ownerPin);
                        Assert.True(normalOwner.IsVerifiedNormalReadOnlySession);
                        await normalOwner.ConfirmNormalReadModeAsync(ownerSession, deadline.Token);
                        Assert.Throws<NotSupportedException>(() => normalOwner.PrepareOwnerVolume(ownerSession, Guid.NewGuid(), volumePass));
                        Assert.False(await normalOwner.IsOwnerFileReplaceAvailableAsync(ownerSession, deadline.Token));
                        Assert.Null(await normalOwner.ReadNormalWriterInitialCapacityAsync(ownerSession, volume, deadline.Token));
                        Assert.Null(await normalOwner.ReadOwnOwnerVolumeAsync(ownerSession, otherVolume));
                        var state = Assert.IsType<V8OwnOwnerVolume>(await normalOwner.ReadOwnOwnerVolumeAsync(ownerSession, volume));
                        using var key = V8OwnerPasswordBootstrap.Open(state.Scope, state.PasswordWrap, volumePass);
                        byte[] group = key.Borrow().ToArray();
                        try
                        {
                            var list = Assert.IsType<V8VerifiedNamespace>(await normalOwner.ListVerifiedOwnerNamespaceAsync(ownerSession,
                                ownerEnrollment.Card, volume, 1, group, deadline.Token));
                            var entry = Assert.Single(list.Entries.Where(e => e.FileScope == main));
                            using var ownerReader = await normalOwner.OpenVerifiedOwnerPinnedFileAsync(ownerSession, main, entry.VerifiedMetadata!, group, deadline.Token);
                            using var receiverClient = new CistaNasV8SigningIdentityClient(origin, await TokenAsync(receiver), TrustLoopback());
                            var receiverSession = receiverClient.BindReceiverSlots(Assert.IsType<V8OwnSigningIdentity>(await receiverClient.GetOwnAsync()), deployment, recipientPin);
                            var registered = Assert.IsType<V8ReceiverSlotRegistration>(await receiverClient.ReadReceiverSlotAsync(receiverSession, slot));
                            var received = Assert.IsType<CistaNasV8SigningIdentityClient.V8ReceivedKey>(await receiverClient.ReadReceivedKeyAsync(receiverSession, expectedKey, registered, ownerPin));
                            var shared = Assert.IsType<V8VerifiedNamespace>(await receiverClient.ListVerifiedReceiverNamespaceAsync(receiverSession, received, slotPass, deadline.Token));
                            var receivedEntry = Assert.Single(shared.Entries.Where(e => e.FileScope == main));
                            using var recipientReader = await receiverClient.OpenRecipientPinnedFileAsync(receiverSession, received, main, receivedEntry.VerifiedMetadata!, slotPass, deadline.Token);
                            var digest = SHA256.HashData(oracle);
                            Assert.Equal(digest, await HashReader(ownerReader));
                            Assert.Equal(digest, await HashReader(recipientReader));
                            if (replacement is { } saved)
                            {
                                Assert.DoesNotContain(list.Entries, e => e.RelativePath == saved.Source || e.FileScope == saved.OldScope);
                                Assert.DoesNotContain(shared.Entries, e => e.RelativePath == saved.Source || e.FileScope == saved.OldScope);
                                var newOwnerEntry = Assert.Single(list.Entries.Where(e => e.RelativePath == saved.Destination));
                                var newRecipientEntry = Assert.Single(shared.Entries.Where(e => e.RelativePath == saved.Destination));
                                Assert.Equal(saved.Scope, newOwnerEntry.FileScope);
                                Assert.Equal(saved.Scope, newRecipientEntry.FileScope);
                                using var a = await normalOwner.OpenVerifiedOwnerPinnedFileAsync(ownerSession, saved.Scope,
                                    newOwnerEntry.VerifiedMetadata!, group, deadline.Token);
                                using var b = await receiverClient.OpenRecipientPinnedFileAsync(receiverSession, received,
                                    saved.Scope, newRecipientEntry.VerifiedMetadata!, slotPass, deadline.Token);
                                byte[] replacementSha = SHA256.HashData(saved.Oracle);
                                Assert.Equal(replacementSha, await HashReader(a));
                                Assert.Equal(replacementSha, await HashReader(b));
                                Console.WriteLine($"V8_NORMAL_PROGRAM_ATOMIC_REPLACE_RESTORED_SHA {Convert.ToHexString(replacementSha)} BYTES={saved.Oracle.Length}");
                            }
                            if (normalBrowser is not null)
                            {
                                var imageEntry = Assert.Single(list.Entries.Where(e => e.RelativePath == browserImageName));
                                var shareEntry = Assert.Single(shared.Entries.Where(e => e.RelativePath == browserImageName));
                                Assert.Equal(imageEntry.FileScope, shareEntry.FileScope);
                                using var a = await normalOwner.OpenVerifiedOwnerPinnedFileAsync(ownerSession, imageEntry.FileScope!,
                                    imageEntry.VerifiedMetadata!, group, deadline.Token);
                                using var b = await receiverClient.OpenRecipientPinnedFileAsync(receiverSession, received,
                                    shareEntry.FileScope!, shareEntry.VerifiedMetadata!, slotPass, deadline.Token);
                                var sha = SHA256.HashData(browserImage);
                                Assert.Equal(sha, await HashReader(a)); Assert.Equal(sha, await HashReader(b));
                                Console.WriteLine($"V8_NORMAL_BROWSER_PHOTO_STOCK_PAIR_SHA {Convert.ToHexString(sha)} PHASE=2 BYTES={browserImage.Length}");
                                var mixedOwner = Assert.Single(list.Entries.Where(e => e.RelativePath == browserMixedName));
                                var mixedRecipient = Assert.Single(shared.Entries.Where(e => e.RelativePath == browserMixedName));
                                Assert.Equal(mixedOwner.FileScope, mixedRecipient.FileScope);
                                using var mixedA = await normalOwner.OpenVerifiedOwnerPinnedFileAsync(ownerSession, mixedOwner.FileScope!,
                                    mixedOwner.VerifiedMetadata!, group, deadline.Token);
                                using var mixedB = await receiverClient.OpenRecipientPinnedFileAsync(receiverSession, received,
                                    mixedRecipient.FileScope!, mixedRecipient.VerifiedMetadata!, slotPass, deadline.Token);
                                byte[] mixedSha = SHA256.HashData(browserMixedOracle);
                                Assert.Equal(mixedSha, await HashReader(mixedA)); Assert.Equal(mixedSha, await HashReader(mixedB));
                                Console.WriteLine($"V8_NORMAL_MIXED_ROOT_NATIVE_SHA {Convert.ToHexString(mixedSha)} PHASE=2 BYTES={browserMixedOracle.Length}");
                            }
                            if (mobileResult is { } savedMobile)
                            {
                                var aEntry = Assert.Single(list.Entries.Where(e => e.RelativePath == savedMobile.Name));
                                var bEntry = Assert.Single(shared.Entries.Where(e => e.RelativePath == savedMobile.Name));
                                Assert.Equal(savedMobile.Scope, aEntry.FileScope);
                                Assert.Equal(savedMobile.Scope, bEntry.FileScope);
                                using var a = await normalOwner.OpenVerifiedOwnerPinnedFileAsync(ownerSession, savedMobile.Scope, aEntry.VerifiedMetadata!, group, deadline.Token);
                                using var b = await receiverClient.OpenRecipientPinnedFileAsync(receiverSession, received, savedMobile.Scope, bEntry.VerifiedMetadata!, slotPass, deadline.Token);
                                byte[] sha = SHA256.HashData(savedMobile.Oracle);
                                Assert.Equal(sha, await HashReader(a)); Assert.Equal(sha, await HashReader(b));
                                Console.WriteLine($"V8_NORMAL_MOBILE_STREAM_INDEPENDENT_SHA {Convert.ToHexString(sha)} BYTES={savedMobile.Oracle.Length}");
                            }
                            Console.WriteLine($"V8_NORMAL_PROGRAM_OWNER_RECIPIENT_FULL_SHA {Convert.ToHexString(digest)} BYTES={oracle.Length} G{main.ContentGeneration}");
                            if (native)
                                await RunStandaloneCliMountAsync(origin, writable: false, oracle.Length, write: false,
                                    normalReadOnly: true, relativeFile: streamPath, expectedSha: digest);
                            using var second = new CistaNasV8SigningIdentityClient(origin, await TokenAsync(secondLogin), TrustLoopback());
                            var secondSession = second.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await second.GetOwnAsync()), deployment, secondPin);
                            Assert.Null(await second.ReadOwnOwnerVolumeAsync(secondSession, volume));
                            var other = Assert.IsType<V8OwnOwnerVolume>(await second.ReadOwnOwnerVolumeAsync(secondSession, otherVolume));
                            using var otherKey = V8OwnerPasswordBootstrap.Open(other.Scope, other.PasswordWrap, volumePass);
                            byte[] otherGroup = otherKey.Borrow().ToArray();
                            try
                            {
                                var empty = Assert.IsType<V8VerifiedNamespace>(await second.ListVerifiedOwnerNamespaceAsync(secondSession, secondCard,
                                    otherVolume, 1, otherGroup, deadline.Token));
                                Assert.Empty(empty.Entries);
                            }
                            finally { CryptographicOperations.ZeroMemory(otherGroup); }
                        }
                        finally { CryptographicOperations.ZeroMemory(group); }
                        if (normalBrowser is not null && replacement is { } browserSaved)
                            await normalBrowser(new(origin, owner, fixturePassword, deployment, volume, ownerPin, volumePass, phrase,
                                browserSaved.Destination, browserSaved.Oracle, browserImageName, browserImage,
                                receiver, recipientPin, slot, slotPass, ownerEnrollment.Card, 2, deadline.Token));
                    }
                    finally
                    {
                        if (!process.HasExited) { process.Kill(entireProcessTree: true); await process.WaitForExitAsync(); }
                        string diagnostics = (await normal.StdOut) + (await normal.StdErr);
                        if (diagnostics.Contains("Unhandled exception", StringComparison.OrdinalIgnoreCase))
                            Console.WriteLine(diagnostics[^Math.Min(diagnostics.Length, 8192)..]);
                    }
                }
                Assert.True(File.Exists(Path.Combine(workPair, V8NormalReadAdmission.Marker)));
                await RefusedStartup(goodPin: true, enabled: false);
                Console.WriteLine("V8_NORMAL_PROGRAM_TWO_AUTHORITIES_PIN_MISMATCH_AND_MUTATIONS_DENIED");
            }

            async Task<byte[]> HashReader(V8PinnedFileReader reader)
            {
                using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                byte[] buffer = new byte[64 * 1024];
                for (long offset = 0; offset < reader.Length;)
                {
                    int got = await reader.ReadAsync(offset, buffer, login.Token);
                    Assert.True(got > 0); hash.AppendData(buffer.AsSpan(0, got)); offset += got;
                }
                CryptographicOperations.ZeroMemory(buffer);
                return hash.GetHashAndReset();
            }
        }

        async Task VerifyHierarchyAsync(V8PinnedReadScope original)
        {
            string[] dirs = ["alpha", "alpha/beta", "alpha/beta/gamma", "alpha/beta/gamma/delta", "alpha/beta/gamma/side"];
            string[] files = [dirs[3] + "/deep.bin", dirs[4] + "/side.bin"];
            var expectedFiles = new Dictionary<string, (V8PinnedReadScope Scope, byte[] Data)>(StringComparer.Ordinal)
            {
                [filename] = (original, MakeBytes(4133)),
            };
            var deletedFiles = new List<(string Path, V8PinnedReadScope Scope, byte[] Metadata)>();
            var expectedDirectories = dirs.ToHashSet(StringComparer.Ordinal);
            var prior = Path.Combine(root.FullName, "hierarchy-prior");
            var before = await CaptureStoppedPairAsync(prior, 1);
            var drain = new V8SequentialWriterDrain();
            await using (var writing = BuildHttps(writerDrain: drain, volumeDifferential: true, volumeBootstrap: true, nestedHierarchy: true, fileMoves: hierarchyMoves || hierarchyReplace, fileUnlinks: hierarchyUnlinks || hierarchyReplace, directoryMutations: hierarchyDirectories, fileReplacements: hierarchyReplace))
            {
                await writing.StartAsync();
                using var client = new CistaNasV8SigningIdentityClient(Origin(writing), await LoginAsync(writing, owner), TrustLoopback());
                var session = client.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync()), deployment, ownerPin);
                var state = Assert.IsType<V8OwnOwnerVolume>(await client.ReadOwnOwnerVolumeAsync(session, volume));
                using var key = V8OwnerPasswordBootstrap.Open(state.Scope, state.PasswordWrap, volumePass);
                byte[] group = key.Borrow().ToArray();
                try
                {
                    Assert.True(await client.IsNamedOwnerNestedSaveAvailableAsync(session, login.Token));
                    Assert.True(await client.IsNamedOwnerNestedDirectoryAvailableAsync(session, login.Token));
                    async Task<V8VerifiedNamespace> Listing() => Assert.IsType<V8VerifiedNamespace>(
                        await client.ListVerifiedOwnerNamespaceAsync(session, ownerEnrollment.Card, volume, 1, group, login.Token));
                    async Task<Guid> Parent(string path)
                        => Assert.Single((await Listing()).Entries.Where(e => e.RelativePath == path && e.FileScope is null))
                            .AuthenticatedName!.Mutation.NodeId;
                    V8AuthenticatedNamespaceRecord DirectoryRecord(string leaf, Guid? parent, Guid? choice = null)
                    {
                        Guid id = choice ?? Guid.NewGuid();
                        return V8NamespaceRecords.Seal(leaf, group, new(deployment, volume, id, parent, null, 1, 1, 0, id),
                            ownerPin, phrase, ownerEnrollment.Salt, 1);
                    }
                    async Task NegativeDirectoriesAndLegacyDepth()
                    {
                        Guid deep = await Parent(dirs[3]), leafParent = await Parent(dirs[2]);
                        Assert.False(await client.CreateVerifiedOwnerNestedDirectoryAsync(session,
                            DirectoryRecord("missing", Guid.NewGuid()), login.Token));
                        Guid self = Guid.NewGuid();
                        Assert.Throws<ArgumentException>(() => { _ = DirectoryRecord("cycle", self, self); });
                        Assert.False(await client.CreateVerifiedOwnerNestedDirectoryAsync(session,
                            DirectoryRecord("DELTA", leafParent), login.Token)); // folded sibling alias
                        Assert.False(await client.CreateVerifiedOwnerRootChildDirectoryAsync(session,
                            DirectoryRecord("not-root-child", deep), login.Token));
                        using var content = new MemoryStream(new byte[] { 1, 2, 3 });
                        var legacy = await client.PrepareNamedOwnerChildFileAsync(session, state,
                            new(deployment, volume, Guid.NewGuid(), 1), Guid.NewGuid(), deep, "legacy-too-deep.bin",
                            content, content.Length, volumePass, phrase, login.Token, deeper: true);
                        using var http = new HttpClient(TrustLoopback()) { BaseAddress = Origin(writing) };
                        http.DefaultRequestHeaders.Authorization = new("Bearer", await LoginAsync(writing, owner));
                        using var refused = await http.PutAsync($"/api/v8/owner/volumes/{volume:D}/files/{legacy.File.FileId:D}/named-deeper-saves/{legacy.SaveId:D}/admission?epoch=1",
                            legacy.Admission(), login.Token);
                        Assert.Equal(HttpStatusCode.Conflict, refused.StatusCode);
                        Assert.Equal(6, (await Listing()).CatalogRevision); // five dirs and original
                        Console.WriteLine("V8_HIERARCHY_MISSING_SELF_CYCLE_ALIAS_LEGACY_DEPTH_DENIED");
                    }
                    async Task RecordCreated(string name, byte[] data)
                    {
                        var entry = Assert.Single((await Listing()).Entries.Where(e => e.RelativePath == name));
                        Assert.Equal(1, entry.FileScope!.ContentGeneration);
                        expectedFiles[name] = (entry.FileScope, data);
                    }
                    void Advance(string name, byte[] data)
                    {
                        var old = expectedFiles[name].Scope;
                        expectedFiles[name] = (new(old.File, old.ContentGeneration + 1), data);
                    }
                    async Task MoveScenarios(V8FuseNamedProjection? projection, string? mount)
                    {
                        V8AuthenticatedNamespaceRecord SignMove(V8AuthenticatedNamespaceRecord prior, string leaf, Guid? parent, long generation)
                            => V8NamespaceRecords.Seal(leaf, group, prior.Mutation with { ParentNodeId = parent,
                                NodeRevision = prior.Mutation.NodeRevision + 1, ContentGeneration = generation,
                                OperationId = Guid.NewGuid(), PreviousNameSha256 = V8NamespaceRecords.PreviousNameDigest(prior) },
                                ownerPin, phrase, ownerEnrollment.Salt, 1);
                        async Task Move(string source, string dest)
                        {
                            var beforeMove = Assert.Single((await Listing()).Entries.Where(e => e.RelativePath == source));
                            int split = dest.LastIndexOf('/');
                            if (projection is null)
                            {
                                var next = SignMove(beforeMove.AuthenticatedName!, dest[(split + 1)..],
                                    split < 0 ? null : await Parent(dest[..split]), beforeMove.FileScope!.ContentGeneration);
                                Assert.True(await client.MoveVerifiedOwnerFileAsync(session, beforeMove.AuthenticatedName!, next, login.Token));
                                Assert.True(await client.MoveVerifiedOwnerFileAsync(session, beforeMove.AuthenticatedName!, next, login.Token));
                            }
                            else if (native)
                            {
                                var unrelated = expectedFiles.First(x => x.Key != source && x.Key != dest &&
                                    !x.Key.StartsWith(source + "/", StringComparison.OrdinalIgnoreCase));
                                using var pinnedRead = File.OpenRead(Path.Combine(mount!, unrelated.Key));
                                Assert.Equal(SHA256.HashData(unrelated.Value.Data), SHA256.HashData(pinnedRead));
                                File.Move(Path.Combine(mount!, source), Path.Combine(mount!, dest));
                                pinnedRead.Position = 0;
                                Assert.Equal(SHA256.HashData(unrelated.Value.Data), SHA256.HashData(pinnedRead));
                                Console.WriteLine("V8_NAMESPACE_RISK_NATIVE_FILE_MOVE_WITH_UNRELATED_PINNED_READ");
                            }
                            else
                                await projection.RenameAsync(source, dest, replace: true, login.Token);
                            expectedFiles.Remove(source, out var expected);
                            expectedFiles.Add(dest, expected);
                            var verified = await Listing();
                            Assert.DoesNotContain(verified.Entries, e => e.RelativePath == source);
                            var moved = Assert.Single(verified.Entries.Where(e => e.RelativePath == dest));
                            Assert.Equal(beforeMove.FileScope, moved.FileScope);
                            Assert.Equal(beforeMove.AuthenticatedName!.Mutation.NodeRevision + 1, moved.AuthenticatedName!.Mutation.NodeRevision);
                        }
                        async Task Edit(string path, int index, byte value)
                        {
                            var current = expectedFiles[path];
                            current.Data[index] = value;
                            if (projection is not null)
                            {
                                if (native)
                                {
                                    using var handle = File.OpenHandle(Path.Combine(mount!, path), FileMode.Open, FileAccess.ReadWrite, FileShare.None);
                                    RandomAccess.Write(handle, new byte[] { value }, index);
                                    Assert.Equal(0, NativeSequentialFsync(handle));
                                }
                                else
                                {
                                    ulong handle = await projection.OpenExistingAsync(path, write: true, writeOnly: false, truncate: false, login.Token);
                                    try { await projection.WriteAsync(handle, new byte[] { value }, index, login.Token); await projection.FsyncAsync(handle, login.Token); }
                                    finally { await projection.ReleaseAsync(handle); }
                                }
                                await WaitNoHandlesAsync(() => projection.HasActiveHandle);
                            }
                            else if (current.Scope.ContentGeneration == 1)
                            {
                                using var stream = new MemoryStream(current.Data, writable: false);
                                Assert.Equal(new V8PinnedReadScope(current.Scope.File, 2), await client.ReplacePrivateSequentialOwnerFileAsync(session,
                                    new(current.Scope.File, 2), Guid.NewGuid(), current.Data.Length, stream, group, phrase, login.Token, fileScoped: true));
                            }
                            else
                            {
                                var entry = Assert.Single((await Listing()).Entries.Where(e => e.RelativePath == path));
                                Assert.Equal(new V8PinnedReadScope(current.Scope.File, current.Scope.ContentGeneration + 1),
                                    await client.ReplacePrivateDifferentialOwnerFileAsync(session, entry,
                                        new(current.Scope.File, current.Scope.ContentGeneration + 1), Guid.NewGuid(), current.Data.Length,
                                        [0], (_, len, _) => ValueTask.FromResult(current.Data.AsSpan(0, len).ToArray()),
                                        group, phrase, login.Token, login.Token, fileScoped: true));
                            }
                            Advance(path, current.Data);
                            Assert.Equal(expectedFiles[path].Scope, Assert.Single((await Listing()).Entries.Where(e => e.RelativePath == path)).FileScope);
                        }
                        string first = dirs[3] + "/first.bin", next = dirs[4] + "/first.bin";
                        await Move(filename, first); // G1 original -> nested, then bootstrap.
                        await Edit(first, 101, 0x32);
                        await Move(first, next); // G2 sequential -> sibling with same leaf.
                        await Edit(next, 203, 0x64);
                        await Move(next, filename); // G3 -> original name, no resurrection of initial revision.
                        string deepMoved = dirs[4] + "/moved.bin";
                        await Move(files[0], deepMoved);
                        await Move(deepMoved, "moved-again.bin");
                        var current = Assert.Single((await Listing()).Entries.Where(e => e.RelativePath == filename));
                        var old = current.AuthenticatedName!;
                        var occupied = SignMove(old, "side.bin", await Parent(dirs[4]), current.FileScope!.ContentGeneration);
                        var missing = SignMove(old, "missing.bin", Guid.NewGuid(), current.FileScope.ContentGeneration);
                        Assert.False(await client.MoveVerifiedOwnerFileAsync(session, old, occupied, login.Token));
                        var occupiedAlias = SignMove(old, "SIDE.BIN", await Parent(dirs[4]), current.FileScope.ContentGeneration);
                        Assert.False(await client.MoveVerifiedOwnerFileAsync(session, old, occupiedAlias, login.Token));
                        Assert.False(await client.MoveVerifiedOwnerFileAsync(session, old, missing, login.Token));
                        await using var check = Open();
                        var history = await check.Set<V8NamespaceRenameReceiptRecord>().AsNoTracking().Where(r =>
                            r.DeploymentId == deployment && r.VolumeId == volume && r.NodeId == old.Mutation.NodeId)
                            .OrderBy(r => r.NodeRevision).ToArrayAsync();
                        Assert.Equal(3, history.Length);
                        var last = history[^1];
                        var exactPrevious = JsonSerializer.Deserialize<V8AuthenticatedNamespaceRecord>(last.PreviousAuthenticatedName)!;
                        var exactProposed = JsonSerializer.Deserialize<V8AuthenticatedNamespaceRecord>(last.NewAuthenticatedName)!;
                        Assert.True(await client.MoveVerifiedOwnerFileAsync(session, exactPrevious, exactProposed, login.Token));
                        var stale = SignMove(exactPrevious, "stale.bin", null, current.FileScope.ContentGeneration);
                        Assert.False(await client.MoveVerifiedOwnerFileAsync(session, exactPrevious, stale, login.Token));
                        var permittedShape = SignMove(old, "unauthorized.bin", await Parent(dirs[3]), current.FileScope.ContentGeneration);
                        using (var http = new HttpClient(TrustLoopback()) { BaseAddress = Origin(writing) })
                        {
                            http.DefaultRequestHeaders.Authorization = new("Bearer", await LoginAsync(writing, receiver));
                            using var denied = await http.PostAsJsonAsync($"/api/v8/owner/volumes/{volume:D}/namespace/file-moves?epoch=1",
                                new { Previous = old, Proposed = permittedShape }, login.Token);
                            // The authenticated account must equal the signed owner; this
                            // malformed-for-receiver request is rejected before authority lookup.
                            Assert.Equal(HttpStatusCode.BadRequest, denied.StatusCode);
                            http.DefaultRequestHeaders.Authorization = new("Bearer", await LoginAsync(writing, owner));
                            using var legacyDenied = await http.PostAsJsonAsync($"/api/v8/owner/volumes/{volume:D}/namespace/root-renames?epoch=1",
                                new { Previous = old, Proposed = permittedShape }, login.Token);
                            Assert.Equal(HttpStatusCode.BadRequest, legacyDenied.StatusCode);
                            // A valid owner signature that links a different predecessor
                            // is not authority to commit against the supplied live frame.
                            var wrongLink = V8NamespaceRecords.Seal("wrong-link.bin", group,
                                permittedShape.Mutation with { OperationId = Guid.NewGuid(),
                                    PreviousNameSha256 = new string('A', 64) }, ownerPin, phrase, ownerEnrollment.Salt, 1);
                            using var linkedDenied = await http.PostAsJsonAsync($"/api/v8/owner/volumes/{volume:D}/namespace/file-moves?epoch=1",
                                new { Previous = old, Proposed = wrongLink }, login.Token);
                            Assert.Equal(HttpStatusCode.BadRequest, linkedDenied.StatusCode);
                        }
                        // The same signed node may change its own spelling
                        // without claiming any other sibling's lookup token.
                        string originalCase = files[1], upperCase = dirs[4] + "/SIDE.BIN";
                        var beforeCase = Assert.Single((await Listing()).Entries.Where(e => e.RelativePath == originalCase));
                        await Move(originalCase, upperCase);
                        var afterCase = Assert.Single((await Listing()).Entries.Where(e => e.RelativePath == upperCase));
                        Assert.Equal(beforeCase.AuthenticatedName!.NameLookupToken, afterCase.AuthenticatedName!.NameLookupToken);
                        Assert.Equal(beforeCase.FileScope, afterCase.FileScope);
                        await Move(upperCase, originalCase);
                        if (native) Console.WriteLine("V8_FILE_NATIVE_LINKED_CASE_RENAME_SAME_TOKEN_SAME_FILE");
                        Console.WriteLine("V8_FILE_LINKED_CASE_RENAME_SAME_TOKEN_SAME_FILE");
                        Assert.Equal(21, (await Listing()).CatalogRevision);
                        if (native) Console.WriteLine("V8_MOVES_NATIVE_G1_G2_G3_RENAME_REPEAT_CROSS_PARENT");
                        Console.WriteLine("V8_MOVES_COLLISION_MISSING_STALE_RECEIVER_LEGACY_LINK_DENIED_EXACT_REPLAY");
                    }
                    async Task UnlinkScenarios(V8FuseNamedProjection? projection, string? mount)
                    {
                        Assert.True(await client.IsOwnerFileUnlinkAvailableAsync(session, login.Token));
                        async Task Create(string path, byte[] data)
                        {
                            if (projection is not null)
                            {
                                if (native)
                                {
                                    using var h = File.OpenHandle(Path.Combine(mount!, path), FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);
                                    RandomAccess.Write(h, data, 0);
                                    Assert.Equal(0, NativeSequentialFsync(h));
                                }
                                else
                                {
                                    ulong h = await projection.OpenAsync(path, true, true, false, login.Token, exclusive: true);
                                    try { await projection.WriteAsync(h, data, 0, login.Token); await projection.FsyncAsync(h, login.Token); }
                                    finally { await projection.ReleaseAsync(h); }
                                }
                                await WaitNoHandlesAsync(() => projection.HasActiveHandle);
                            }
                            else
                            {
                                int i = path.LastIndexOf('/');
                                var file = new V8FileDekContext(deployment, volume, Guid.NewGuid(), 1);
                                using var input = new MemoryStream(data, writable: false);
                                var draft = await client.PrepareNamedOwnerChildFileAsync(session, state, file, Guid.NewGuid(),
                                    await Parent(path[..i]), path[(i + 1)..], input, input.Length, volumePass, phrase,
                                    login.Token, chunkSize: 4096, nested: true);
                                await client.BeginOwnerFileSaveAsync(session, draft, login.Token);
                                for (int n = 0; n < draft.ChunkCount; n++) await client.StageOwnerFileChunkAsync(session, draft, n, login.Token);
                                Assert.Equal(1, (await client.CommitOwnerFileSaveAsync(session, draft, login.Token)).Generation);
                            }
                            await RecordCreated(path, data);
                        }
                        string g1Path = dirs[3] + "/delete-g1.bin", g2Path = dirs[4] + "/delete-g2.bin";
                        await Create(g1Path, MakeBytes(4099));
                        await Create(g2Path, MakeBytes(8201));
                        var oldG2 = expectedFiles[g2Path];
                        oldG2.Data[171] = 0xB6;
                        if (projection is not null)
                        {
                            if (native)
                            {
                                using var h = File.OpenHandle(Path.Combine(mount!, g2Path), FileMode.Open, FileAccess.ReadWrite, FileShare.None);
                                RandomAccess.Write(h, new byte[] { 0xB6 }, 171);
                                Assert.Equal(0, NativeSequentialFsync(h));
                            }
                            else
                            {
                                ulong h = await projection.OpenExistingAsync(g2Path, true, false, false, login.Token);
                                try { await projection.WriteAsync(h, new byte[] { 0xB6 }, 171, login.Token); await projection.FsyncAsync(h, login.Token); }
                                finally { await projection.ReleaseAsync(h); }
                            }
                            await WaitNoHandlesAsync(() => projection.HasActiveHandle);
                        }
                        else
                        {
                            using var input = new MemoryStream(oldG2.Data, writable: false);
                            Assert.Equal(new V8PinnedReadScope(oldG2.Scope.File, 2), await client.ReplacePrivateSequentialOwnerFileAsync(
                                session, new(oldG2.Scope.File, 2), Guid.NewGuid(), input.Length, input, group, phrase, login.Token, fileScoped: true));
                        }
                        Advance(g2Path, oldG2.Data);
                        string source = "moved-again.bin", g3Path = dirs[3] + "/delete-moved.bin";
                        var moving = Assert.Single((await Listing()).Entries.Where(e => e.RelativePath == source));
                        var priorName = moving.AuthenticatedName!;
                        var newName = V8NamespaceRecords.Seal("delete-moved.bin", group, priorName.Mutation with
                        {
                            ParentNodeId = await Parent(dirs[3]), NodeRevision = priorName.Mutation.NodeRevision + 1,
                            ContentGeneration = moving.FileScope!.ContentGeneration, OperationId = Guid.NewGuid(),
                            PreviousNameSha256 = V8NamespaceRecords.PreviousNameDigest(priorName)
                        }, ownerPin, phrase, ownerEnrollment.Salt, 1);
                        var staleUnlink = V8NamespaceRecords.SealFileUnlink(priorName, moving.FileScope.ContentGeneration, Guid.NewGuid(),
                            ownerPin, phrase, ownerEnrollment.Salt, 1);
                        if (projection is null) Assert.True(await client.MoveVerifiedOwnerFileAsync(session, priorName, newName, login.Token));
                        else if (native) File.Move(Path.Combine(mount!, source), Path.Combine(mount!, g3Path));
                        else await projection.RenameAsync(source, g3Path, false, login.Token);
                        Assert.True(expectedFiles.Remove(source, out var moved));
                        expectedFiles.Add(g3Path, moved);
                        Assert.False(await client.UnlinkVerifiedOwnerFileAsync(session, staleUnlink, login.Token));
                        foreach (string path in new[] { g1Path, g2Path, g3Path })
                        {
                            var entry = Assert.Single((await Listing()).Entries.Where(e => e.RelativePath == path));
                            var old = entry.AuthenticatedName!;
                            var scope = entry.FileScope!;
                            deletedFiles.Add((path, scope, entry.VerifiedMetadata!));
                            var proof = V8NamespaceRecords.SealFileUnlink(old, scope.ContentGeneration, Guid.NewGuid(), ownerPin,
                                phrase, ownerEnrollment.Salt, 1);
                            using (var http = new HttpClient(TrustLoopback()) { BaseAddress = Origin(writing) })
                            {
                                http.DefaultRequestHeaders.Authorization = new("Bearer", await LoginAsync(writing, owner));
                                using var legacy = await http.PostAsJsonAsync($"/api/v8/owner/volumes/{volume:D}/namespace/root-unlinks?epoch=1", proof, login.Token);
                                Assert.Equal(HttpStatusCode.BadRequest, legacy.StatusCode);
                                http.DefaultRequestHeaders.Authorization = new("Bearer", await LoginAsync(writing, receiver));
                                using var unauthorized = await http.PostAsJsonAsync($"/api/v8/owner/volumes/{volume:D}/namespace/file-unlinks?epoch=1", proof, login.Token);
                                Assert.Equal(HttpStatusCode.BadRequest, unauthorized.StatusCode);
                            }
                            if (projection is null) Assert.True(await client.UnlinkVerifiedOwnerFileAsync(session, proof, login.Token));
                            else if (native)
                            {
                                string target = Path.Combine(mount!, path);
                                var unrelated = expectedFiles.First(x => x.Key != path);
                                using (var conflicting = File.OpenRead(target))
                                {
                                    Assert.Equal(-1, NativeDifferentialUnlink(target));
                                    Assert.Equal(SHA256.HashData(expectedFiles[path].Data), SHA256.HashData(conflicting));
                                }
                                using var pinnedRead = File.OpenRead(Path.Combine(mount!, unrelated.Key));
                                Assert.Equal(SHA256.HashData(unrelated.Value.Data), SHA256.HashData(pinnedRead));
                                File.Delete(target);
                                Assert.False(File.Exists(target));
                                pinnedRead.Position = 0;
                                Assert.Equal(SHA256.HashData(unrelated.Value.Data), SHA256.HashData(pinnedRead));
                                Console.WriteLine("V8_NAMESPACE_RISK_NATIVE_UNLINK_UNRELATED_READ_OK_TARGET_OPEN_REFUSED");
                            }
                            else await projection.UnlinkAsync(path, login.Token);
                            expectedFiles.Remove(path);
                            Assert.DoesNotContain((await Listing()).Entries, e => e.FileScope?.File == scope.File);
                            await using var db = Open();
                            var tombstone = await db.Set<V8NamespaceFileTombstoneRecord>().AsNoTracking().SingleAsync(t => t.FileId == scope.File.FileId);
                            var exactName = JsonSerializer.Deserialize<V8AuthenticatedNamespaceRecord>(tombstone.PreviousAuthenticatedName)!;
                            var exactProof = new V8RootFileUnlinkProof(exactName, tombstone.ObservedContentGeneration, tombstone.OperationId, tombstone.OwnerUnlinkSignature);
                            Assert.True(await client.UnlinkVerifiedOwnerFileAsync(session, exactProof, login.Token));
                            Assert.NotNull(await db.Set<V8FileDescriptorRecord>().AsNoTracking().SingleOrDefaultAsync(d => d.FileId == scope.File.FileId));
                        }
                        await Create(g1Path, MakeBytes(4103));
                        Assert.NotEqual(deletedFiles[0].Scope.File, expectedFiles[g1Path].Scope.File);
                        Assert.Equal(29, (await Listing()).CatalogRevision);
                        if (native) Console.WriteLine("V8_UNLINK_NATIVE_NESTED_G1_G2_G3_RECREATE_NEW_ID");
                        Console.WriteLine("V8_UNLINK_STALE_RECEIVER_LEGACY_DENIED_EXACT_REPLAY_RETAINED_3");
                    }
                    async Task ReplaceScenarios(V8FuseNamedProjection? projection, string? mount)
                    {
                        Assert.True(await client.IsOwnerFileReplaceAvailableAsync(session, login.Token));
                        string source = files[0], destination = files[1];
                        var before = await Listing();
                        var from = Assert.Single(before.Entries.Where(e => e.RelativePath == source));
                        var to = Assert.Single(before.Entries.Where(e => e.RelativePath == destination));
                        V8FileReplaceProof Proof(long sourceGeneration, long destinationGeneration)
                        {
                            var next = V8NamespaceRecords.Seal("side.bin", group, from.AuthenticatedName!.Mutation with
                            {
                                ParentNodeId = to.AuthenticatedName!.Mutation.ParentNodeId,
                                NodeRevision = from.AuthenticatedName.Mutation.NodeRevision + 1,
                                ContentGeneration = sourceGeneration, OperationId = Guid.NewGuid(), IsReplacement = true,
                                PreviousNameSha256 = V8NamespaceRecords.PreviousNameDigest(from.AuthenticatedName)
                            }, ownerPin, phrase, ownerEnrollment.Salt, 1);
                            var terminal = V8NamespaceRecords.SealFileReplacementUnlink(to.AuthenticatedName, destinationGeneration,
                                Guid.NewGuid(), next.Mutation.OperationId, ownerPin, phrase, ownerEnrollment.Salt, 1);
                            return V8NamespaceRecords.SealFileReplace(from.AuthenticatedName, next, terminal, ownerPin, phrase, ownerEnrollment.Salt, 1);
                        }
                        var exact = Proof(3, 3);
                        Assert.False(await client.ReplaceVerifiedOwnerFileNameAsync(session, Proof(4, 3), ownerEnrollment.Card, login.Token));
                        Assert.False(await client.ReplaceVerifiedOwnerFileNameAsync(session, Proof(3, 2), ownerEnrollment.Card, login.Token));
                        Assert.Equal(before.CatalogRevision, (await Listing()).CatalogRevision);
                        using (var http = new HttpClient(TrustLoopback()) { BaseAddress = Origin(writing) })
                        {
                            http.DefaultRequestHeaders.Authorization = new("Bearer", await LoginAsync(writing, owner));
                            using var deniedMove = await http.PostAsJsonAsync($"/api/v8/owner/volumes/{volume:D}/namespace/file-moves?epoch=1",
                                new { Previous = exact.Source, Proposed = exact.Proposed }, login.Token);
                            Assert.Equal(HttpStatusCode.BadRequest, deniedMove.StatusCode);
                            using var deniedUnlink = await http.PostAsJsonAsync($"/api/v8/owner/volumes/{volume:D}/namespace/file-unlinks?epoch=1",
                                exact.Destination, login.Token);
                            Assert.Equal(HttpStatusCode.BadRequest, deniedUnlink.StatusCode);
                            http.DefaultRequestHeaders.Authorization = new("Bearer", await LoginAsync(writing, receiver));
                            using var deniedReceiver = await http.PostAsJsonAsync($"/api/v8/owner/volumes/{volume:D}/namespace/file-replacements?epoch=1", exact, login.Token);
                            Assert.Equal(HttpStatusCode.BadRequest, deniedReceiver.StatusCode);
                        }
                        if (projection is null) Assert.True(await client.ReplaceVerifiedOwnerFileNameAsync(session, exact, ownerEnrollment.Card, login.Token));
                        else if (native)
                        {
                            Assert.Equal(-1, NativeDifferentialRenameAt2(-100, Path.Combine(mount!, source), -100, Path.Combine(mount!, destination), 1));
                            Assert.Equal(17, System.Runtime.InteropServices.Marshal.GetLastPInvokeError());
                            Assert.Equal(-1, NativeDifferentialRenameAt2(-100, Path.Combine(mount!, source), -100, Path.Combine(mount!, dirs[4], "SIDE.BIN"), 0));
                            Assert.Equal(17, System.Runtime.InteropServices.Marshal.GetLastPInvokeError());
                            using (var conflicting = File.OpenRead(Path.Combine(mount!, destination)))
                            {
                                Assert.Equal(-1, NativeDifferentialRenameAt2(-100, Path.Combine(mount!, source), -100, Path.Combine(mount!, destination), 0));
                                Assert.Equal(SHA256.HashData(expectedFiles[destination].Data), SHA256.HashData(conflicting));
                            }
                            var unrelated = expectedFiles.First(x => x.Key != source && x.Key != destination);
                            using var pinnedRead = File.OpenRead(Path.Combine(mount!, unrelated.Key));
                            Assert.Equal(SHA256.HashData(unrelated.Value.Data), SHA256.HashData(pinnedRead));
                            Assert.Equal(0, NativeDifferentialRenameAt2(-100, Path.Combine(mount!, source), -100, Path.Combine(mount!, destination), 0));
                            pinnedRead.Position = 0;
                            Assert.Equal(SHA256.HashData(unrelated.Value.Data), SHA256.HashData(pinnedRead));
                            Console.WriteLine("V8_NAMESPACE_RISK_NATIVE_ATOMIC_REPLACE_UNRELATED_READ_OK_TARGET_OPEN_REFUSED");
                        }
                        else
                        {
                            await Assert.ThrowsAsync<E2eeFileExistsException>(() => projection.RenameAsync(source, destination, false, login.Token));
                            await Assert.ThrowsAsync<E2eeFileExistsException>(() => projection.RenameAsync(source, dirs[4] + "/SIDE.BIN", true, login.Token));
                            await projection.RenameAsync(source, destination, true, login.Token);
                        }
                        var now = await Listing();
                        Assert.Equal(before.CatalogRevision + 2, now.CatalogRevision);
                        Assert.DoesNotContain(now.Entries, e => e.RelativePath == source || e.FileScope?.File == to.FileScope!.File);
                        var replaced = Assert.Single(now.Entries.Where(e => e.RelativePath == destination));
                        Assert.Equal(from.FileScope, replaced.FileScope);
                        Assert.True(replaced.AuthenticatedName!.Mutation.IsReplacement);
                        deletedFiles.Add((destination, to.FileScope!, to.VerifiedMetadata!));
                        expectedFiles[destination] = expectedFiles[source];
                        expectedFiles.Remove(source);
                        V8FileReplaceProof replay;
                        await using (var db = Open())
                        {
                            var row = await db.Set<V8NamespaceRenameReceiptRecord>().AsNoTracking().SingleAsync(r => r.ReplacementSignature != null);
                            var terminal = await db.Set<V8NamespaceFileTombstoneRecord>().AsNoTracking().SingleAsync(r => r.ReplacementMoveOperationId == row.OperationId);
                            replay = new V8FileReplaceProof(JsonSerializer.Deserialize<V8AuthenticatedNamespaceRecord>(row.PreviousAuthenticatedName)!,
                                JsonSerializer.Deserialize<V8AuthenticatedNamespaceRecord>(row.NewAuthenticatedName)!,
                                new(JsonSerializer.Deserialize<V8AuthenticatedNamespaceRecord>(terminal.PreviousAuthenticatedName)!, terminal.ObservedContentGeneration,
                                    terminal.OperationId, terminal.OwnerUnlinkSignature, terminal.ReplacementMoveOperationId), row.ReplacementSignature!);
                            Assert.True(await client.ReplaceVerifiedOwnerFileNameAsync(session, replay, ownerEnrollment.Card, login.Token));
                            Assert.Equal(before.CatalogRevision + 2, (await Listing()).CatalogRevision);
                        }
                        // A subsequent ordinary move must not inherit the special
                        // replacement domain or lose the historical paired proof.
                        const string final = "replaced.bin";
                        if (projection is null)
                        {
                            var prior = replaced.AuthenticatedName;
                            var next = V8NamespaceRecords.Seal(final, group, prior.Mutation with
                            {
                                ParentNodeId = null, NodeRevision = prior.Mutation.NodeRevision + 1,
                                OperationId = Guid.NewGuid(), IsReplacement = false,
                                PreviousNameSha256 = V8NamespaceRecords.PreviousNameDigest(prior)
                            }, ownerPin, phrase, ownerEnrollment.Salt, 1);
                            Assert.True(await client.MoveVerifiedOwnerFileAsync(session, prior, next, login.Token));
                        }
                        else if (native) File.Move(Path.Combine(mount!, destination), Path.Combine(mount!, final));
                        else await projection.RenameAsync(destination, final, false, login.Token);
                        expectedFiles[final] = expectedFiles[destination]; expectedFiles.Remove(destination);
                        Assert.True(await client.ReplaceVerifiedOwnerFileNameAsync(session, replay, ownerEnrollment.Card, login.Token));
                        var afterReplay = await Listing();
                        Assert.Equal(15, afterReplay.CatalogRevision);
                        Assert.DoesNotContain(afterReplay.Entries, e => e.RelativePath == destination || e.RelativePath == source);
                        Assert.Equal(from.FileScope, Assert.Single(afterReplay.Entries.Where(e => e.RelativePath == final)).FileScope);
                        if (native) Console.WriteLine("V8_REPLACE_NATIVE_ATOMIC_OVERWRITE_NO_REPLACE_STALE_ROLLBACK");
                        Console.WriteLine("V8_REPLACE_EXACT_REPLAY_RECEIVER_STANDALONE_REJECTED");

                        // Ordinary editor pattern: write and close a NEW G1 temp
                        // file and atomically replace an existing G1 destination.
                        string temp = dirs[3] + "/editor-temp.bin";
                        byte[] content = MakeBytes(4103);
                        if (projection is not null)
                        {
                            if (native)
                            {
                                using var h = File.OpenHandle(Path.Combine(mount!, temp), FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);
                                RandomAccess.Write(h, content, 0);
                                Assert.Equal(0, NativeSequentialFsync(h));
                            }
                            else
                            {
                                ulong h = await projection.OpenAsync(temp, true, true, false, login.Token, exclusive: true);
                                try { await projection.WriteAsync(h, content, 0, login.Token); await projection.FsyncAsync(h, login.Token); }
                                finally { await projection.ReleaseAsync(h); }
                            }
                            await WaitNoHandlesAsync(() => projection.HasActiveHandle);
                        }
                        else
                        {
                            var f = new V8FileDekContext(deployment, volume, Guid.NewGuid(), 1);
                            using var input = new MemoryStream(content, writable: false);
                            var draft = await client.PrepareNamedOwnerChildFileAsync(session, state, f, Guid.NewGuid(), await Parent(dirs[3]),
                                "editor-temp.bin", input, input.Length, volumePass, phrase, login.Token, chunkSize: 4096, nested: true);
                            await client.BeginOwnerFileSaveAsync(session, draft, login.Token);
                            for (int n = 0; n < draft.ChunkCount; n++) await client.StageOwnerFileChunkAsync(session, draft, n, login.Token);
                            Assert.Equal(1, (await client.CommitOwnerFileSaveAsync(session, draft, login.Token)).Generation);
                        }
                        await RecordCreated(temp, content);
                        var editorBefore = await Listing();
                        var tempEntry = Assert.Single(editorBefore.Entries.Where(e => e.RelativePath == temp));
                        var oldEntry = Assert.Single(editorBefore.Entries.Where(e => e.RelativePath == filename));
                        Assert.Equal(1, tempEntry.FileScope!.ContentGeneration);
                        Assert.Equal(1, oldEntry.FileScope!.ContentGeneration);
                        deletedFiles.Add((filename, oldEntry.FileScope, oldEntry.VerifiedMetadata!));
                        if (projection is null)
                        {
                            var a = tempEntry.AuthenticatedName!;
                            var b = oldEntry.AuthenticatedName!;
                            var proposed = V8NamespaceRecords.Seal(filename, group, a.Mutation with
                            {
                                ParentNodeId = null, NodeRevision = 2, OperationId = Guid.NewGuid(), IsReplacement = true,
                                PreviousNameSha256 = V8NamespaceRecords.PreviousNameDigest(a)
                            }, ownerPin, phrase, ownerEnrollment.Salt, 1);
                            var terminal = V8NamespaceRecords.SealFileReplacementUnlink(b, 1, Guid.NewGuid(), proposed.Mutation.OperationId,
                                ownerPin, phrase, ownerEnrollment.Salt, 1);
                            Assert.True(await client.ReplaceVerifiedOwnerFileNameAsync(session, V8NamespaceRecords.SealFileReplace(a, proposed,
                                terminal, ownerPin, phrase, ownerEnrollment.Salt, 1), ownerEnrollment.Card, login.Token));
                        }
                        else if (native) File.Move(Path.Combine(mount!, temp), Path.Combine(mount!, filename), overwrite: true);
                        else await projection.RenameAsync(temp, filename, true, login.Token);
                        expectedFiles[filename] = expectedFiles[temp]; expectedFiles.Remove(temp);
                        var editorAfter = await Listing();
                        Assert.Equal(18, editorAfter.CatalogRevision);
                        Assert.DoesNotContain(editorAfter.Entries, e => e.RelativePath == temp || e.FileScope?.File == oldEntry.FileScope.File);
                        var editorResult = Assert.Single(editorAfter.Entries.Where(e => e.RelativePath == filename));
                        Assert.Equal(tempEntry.FileScope, editorResult.FileScope);
                        Assert.True(editorResult.AuthenticatedName!.Mutation.IsReplacement);
                        await using (var db = Open())
                        {
                            var editorReceipt = await db.Set<V8NamespaceRenameReceiptRecord>().AsNoTracking().SingleAsync(r =>
                                r.OperationId == editorResult.AuthenticatedName.Mutation.OperationId);
                            var removedOriginal = await db.Set<V8NamespaceFileTombstoneRecord>().AsNoTracking().SingleAsync(r => r.FileId == oldEntry.FileScope.File.FileId);
                            Assert.NotNull(editorReceipt.ReplacementSignature);
                            Assert.Equal(editorReceipt.OperationId, removedOriginal.ReplacementMoveOperationId);
                            Assert.Equal(editorReceipt.CatalogRevision - 1, removedOriginal.CatalogRevision);
                        }
                        if (native) Console.WriteLine("V8_REPLACE_NATIVE_EDITOR_G1_TEMP_OVER_G1");
                        else Console.WriteLine("V8_REPLACE_MANAGED_EDITOR_G1_TEMP_OVER_G1");
                    }
                    async Task DirectoryScenarios(V8FuseNamedProjection? projection, string? mount)
                    {
                        Assert.True(await client.IsOwnerDirectoryMutationAvailableAsync(session, login.Token));
                        async Task<V8AuthenticatedNamespaceRecord> Dir(string path)
                            => Assert.Single((await Listing()).Entries.Where(e => e.RelativePath == path && e.FileScope is null)).AuthenticatedName!;
                        V8AuthenticatedNamespaceRecord Sign(V8AuthenticatedNamespaceRecord old, string leaf, Guid? parent)
                            => V8NamespaceRecords.Seal(leaf, group, old.Mutation with
                            {
                                ParentNodeId = parent, NodeRevision = old.Mutation.NodeRevision + 1, OperationId = Guid.NewGuid(),
                                PreviousNameSha256 = V8NamespaceRecords.PreviousNameDigest(old),
                            }, ownerPin, phrase, ownerEnrollment.Salt, 1);
                        async Task MoveDir(string source, string dest)
                        {
                            var old = await Dir(source);
                            int i = dest.LastIndexOf('/');
                            var proposed = Sign(old, dest[(i + 1)..], i < 0 ? null : await Parent(dest[..i]));
                            if (projection is null) Assert.True(await client.MoveVerifiedOwnerDirectoryAsync(session, old, proposed, login.Token));
                            else if (native)
                            {
                                var unrelated = expectedFiles.First(x => !x.Key.StartsWith(source + "/", StringComparison.OrdinalIgnoreCase)
                                    && !x.Key.StartsWith(dest + "/", StringComparison.OrdinalIgnoreCase));
                                using var pinnedRead = File.OpenRead(Path.Combine(mount!, unrelated.Key));
                                Assert.Equal(SHA256.HashData(unrelated.Value.Data), SHA256.HashData(pinnedRead));
                                Directory.Move(Path.Combine(mount!, source), Path.Combine(mount!, dest));
                                pinnedRead.Position = 0;
                                Assert.Equal(SHA256.HashData(unrelated.Value.Data), SHA256.HashData(pinnedRead));
                                Console.WriteLine("V8_NAMESPACE_RISK_NATIVE_DIRECTORY_MOVE_WITH_UNRELATED_PINNED_READ");
                            }
                            else await projection.RenameAsync(source, dest, true, login.Token);
                            string prefix = source + "/";
                            foreach (var dir in expectedDirectories.Where(d => d == source || d.StartsWith(prefix, StringComparison.Ordinal)).ToArray())
                            {
                                expectedDirectories.Remove(dir);
                                expectedDirectories.Add(dest + dir[source.Length..]);
                            }
                            foreach (var path in expectedFiles.Keys.Where(k => k.StartsWith(prefix, StringComparison.Ordinal)).ToArray())
                            {
                                var data = expectedFiles[path];
                                expectedFiles.Remove(path);
                                expectedFiles.Add(dest + path[source.Length..], data);
                            }
                            var latest = await Dir(dest);
                            Assert.Equal(old.Mutation.NodeId, latest.Mutation.NodeId);
                            Assert.Equal(old.Mutation.NodeRevision + 1, latest.Mutation.NodeRevision);
                            await using var db = Open();
                            var receipt = await db.Set<V8DirectoryMutationReceiptRecord>().AsNoTracking().SingleAsync(r =>
                                r.NodeId == latest.Mutation.NodeId && r.NodeRevision == latest.Mutation.NodeRevision);
                            var exactOld = JsonSerializer.Deserialize<V8AuthenticatedNamespaceRecord>(receipt.PreviousAuthenticatedName)!;
                            var exactNew = JsonSerializer.Deserialize<V8AuthenticatedNamespaceRecord>(receipt.NewAuthenticatedName!)!;
                            Assert.True(await client.MoveVerifiedOwnerDirectoryAsync(session, exactOld, exactNew, login.Token));
                        }
                        async Task<Guid> CreateDir(string path)
                        {
                            int i = path.LastIndexOf('/');
                            if (projection is null)
                            {
                                var record = DirectoryRecord(path[(i + 1)..], i < 0 ? null : await Parent(path[..i]));
                                Assert.True(i < 0 ? await client.CreateVerifiedOwnerRootDirectoryAsync(session, record, login.Token)
                                    : await client.CreateVerifiedOwnerNestedDirectoryAsync(session, record, login.Token));
                            }
                            else if (native) Directory.CreateDirectory(Path.Combine(mount!, path));
                            else await projection.MkdirAsync(path, login.Token);
                            expectedDirectories.Add(path);
                            return await Parent(path);
                        }
                        async Task RemoveDir(string path)
                        {
                            var prior = await Dir(path);
                            if (projection is null)
                            {
                                var proof = V8NamespaceRecords.SealDirectoryUnlink(prior, Guid.NewGuid(), ownerPin, phrase, ownerEnrollment.Salt, 1);
                                Assert.True(await client.UnlinkVerifiedOwnerDirectoryAsync(session, proof, login.Token));
                            }
                            else if (native)
                            {
                                var unrelated = expectedFiles.First(x => !x.Key.StartsWith(path + "/", StringComparison.OrdinalIgnoreCase));
                                using var pinnedRead = File.OpenRead(Path.Combine(mount!, unrelated.Key));
                                Assert.Equal(SHA256.HashData(unrelated.Value.Data), SHA256.HashData(pinnedRead));
                                Directory.Delete(Path.Combine(mount!, path), recursive: false);
                                pinnedRead.Position = 0;
                                Assert.Equal(SHA256.HashData(unrelated.Value.Data), SHA256.HashData(pinnedRead));
                                Console.WriteLine("V8_NAMESPACE_RISK_NATIVE_EMPTY_RMDIR_WITH_UNRELATED_PINNED_READ");
                            }
                            else await projection.RmdirAsync(path, login.Token);
                            expectedDirectories.Remove(path);
                            Assert.DoesNotContain((await Listing()).Entries, e => e.RelativePath == path);
                            await using var db = Open();
                            var terminal = await db.Set<V8DirectoryMutationReceiptRecord>().AsNoTracking()
                                .SingleAsync(r => r.NodeId == prior.Mutation.NodeId && r.TerminalSignature != null);
                            var signed = JsonSerializer.Deserialize<V8AuthenticatedNamespaceRecord>(terminal.PreviousAuthenticatedName)!;
                            Assert.True(await client.UnlinkVerifiedOwnerDirectoryAsync(session,
                                new(signed, terminal.OperationId, terminal.TerminalSignature!), login.Token));
                        }
                        var initialCase = await Dir(dirs[2]);
                        await MoveDir(dirs[2], "alpha/beta/GAMMA");
                        var caseDir = await Dir("alpha/beta/GAMMA");
                        Assert.Equal(initialCase.NameLookupToken, caseDir.NameLookupToken);
                        Assert.Equal(initialCase.Mutation.NodeId, caseDir.Mutation.NodeId);
                        Assert.Contains((await Listing()).Entries, e => e.RelativePath == "alpha/beta/GAMMA/delta/deep.bin");
                        await MoveDir("alpha/beta/GAMMA", dirs[2]);
                        if (native) Console.WriteLine("V8_DIRECTORY_NATIVE_LINKED_CASE_RENAME_SAME_TOKEN_SUBTREE");
                        Console.WriteLine("V8_DIRECTORY_LINKED_CASE_RENAME_SAME_TOKEN_SUBTREE");
                        var original = await Dir(dirs[2]);
                        await MoveDir(dirs[2], "alpha/gamma2");
                        await MoveDir("alpha/gamma2", "gamma-root");
                        var current = await Dir("gamma-root");
                        var cycle = Sign(current, "cycle", await Parent("gamma-root/side"));
                        Assert.False(await client.MoveVerifiedOwnerDirectoryAsync(session, current, cycle, login.Token));
                        var stale = Sign(original, "stale", null);
                        Assert.False(await client.MoveVerifiedOwnerDirectoryAsync(session, original, stale, login.Token));
                        var occupied = Sign(current, "alpha", null);
                        Assert.False(await client.MoveVerifiedOwnerDirectoryAsync(session, current, occupied, login.Token));
                        Assert.False(await client.MoveVerifiedOwnerDirectoryAsync(session, current, Sign(current, "ALPHA", null), login.Token));
                        using (var http = new HttpClient(TrustLoopback()) { BaseAddress = Origin(writing) })
                        {
                            http.DefaultRequestHeaders.Authorization = new("Bearer", await LoginAsync(writing, receiver));
                            using var denied = await http.PostAsJsonAsync($"/api/v8/owner/volumes/{volume:D}/namespace/directory-moves?epoch=1",
                                new { Previous = current, Proposed = Sign(current, "unauthorized", null) }, login.Token);
                            Assert.Equal(HttpStatusCode.BadRequest, denied.StatusCode);
                        }
                        var nonempty = V8NamespaceRecords.SealDirectoryUnlink(current, Guid.NewGuid(), ownerPin, phrase, ownerEnrollment.Salt, 1);
                        Assert.False(await client.UnlinkVerifiedOwnerDirectoryAsync(session, nonempty, login.Token));
                        if (projection is not null)
                        {
                            if (native) Assert.ThrowsAny<IOException>(() => Directory.Delete(Path.Combine(mount!, "gamma-root"), false));
                            else await Assert.ThrowsAsync<E2eeDirectoryNotEmptyException>(() => projection.RmdirAsync("gamma-root", login.Token));
                        }
                        Guid firstEmpty = await CreateDir("gamma-root/new-empty");
                        var firstName = await Dir("gamma-root/new-empty");
                        using (var http = new HttpClient(TrustLoopback()) { BaseAddress = Origin(writing) })
                        {
                            http.DefaultRequestHeaders.Authorization = new("Bearer", await LoginAsync(writing, receiver));
                            var unauthorized = V8NamespaceRecords.SealDirectoryUnlink(firstName, Guid.NewGuid(), ownerPin, phrase, ownerEnrollment.Salt, 1);
                            using var denied = await http.PostAsJsonAsync($"/api/v8/owner/volumes/{volume:D}/namespace/directory-unlinks?epoch=1",
                                unauthorized, login.Token);
                            Assert.Equal(HttpStatusCode.BadRequest, denied.StatusCode);
                        }
                        await RemoveDir("gamma-root/new-empty");
                        Guid secondEmpty = await CreateDir("gamma-root/new-empty");
                        Assert.NotEqual(firstEmpty, secondEmpty);
                        await using (var db = Open())
                        {
                            var tombstone = await db.Set<V8DirectoryMutationReceiptRecord>().AsNoTracking()
                                .SingleAsync(r => r.NodeId == firstEmpty && r.TerminalSignature != null);
                            var terminalName = JsonSerializer.Deserialize<V8AuthenticatedNamespaceRecord>(tombstone.PreviousAuthenticatedName)!;
                            Assert.True(await client.UnlinkVerifiedOwnerDirectoryAsync(session,
                                new(terminalName, tombstone.OperationId, tombstone.TerminalSignature!), login.Token));
                        }
                        Assert.Equal(secondEmpty, await Parent("gamma-root/new-empty"));
                        await MoveDir("gamma-root/new-empty", "alpha/beta/empty-moved");
                        await RemoveDir("alpha/beta/empty-moved");
                        await RemoveDir("alpha/beta");
                        await RemoveDir("alpha");
                        string newFile = "gamma-root/delta/postmove.bin", edited = "gamma-root/delta/deep.bin";
                        byte[] extra = MakeBytes(4099);
                        if (projection is not null)
                        {
                            if (native)
                            {
                                using var h = File.OpenHandle(Path.Combine(mount!, newFile), FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);
                                RandomAccess.Write(h, extra, 0);
                                Assert.Equal(0, NativeSequentialFsync(h));
                            }
                            else
                            {
                                ulong h = await projection.OpenAsync(newFile, true, true, false, login.Token, exclusive: true);
                                try { await projection.WriteAsync(h, extra, 0, login.Token); await projection.FsyncAsync(h, login.Token); }
                                finally { await projection.ReleaseAsync(h); }
                            }
                            await WaitNoHandlesAsync(() => projection.HasActiveHandle);
                        }
                        else
                        {
                            var f = new V8FileDekContext(deployment, volume, Guid.NewGuid(), 1);
                            using var input = new MemoryStream(extra, writable: false);
                            var draft = await client.PrepareNamedOwnerChildFileAsync(session, state, f, Guid.NewGuid(),
                                await Parent("gamma-root/delta"), "postmove.bin", input, input.Length, volumePass, phrase, login.Token, chunkSize: 4096, nested: true);
                            await client.BeginOwnerFileSaveAsync(session, draft, login.Token);
                            for (int n = 0; n < draft.ChunkCount; n++) await client.StageOwnerFileChunkAsync(session, draft, n, login.Token);
                            Assert.Equal(1, (await client.CommitOwnerFileSaveAsync(session, draft, login.Token)).Generation);
                        }
                        await RecordCreated(newFile, extra);
                        var prior = expectedFiles[edited];
                        prior.Data[304] = 0x32;
                        if (projection is not null)
                        {
                            if (native)
                            {
                                using var h = File.OpenHandle(Path.Combine(mount!, edited), FileMode.Open, FileAccess.ReadWrite, FileShare.None);
                                RandomAccess.Write(h, new byte[] { 0x32 }, 304);
                                Assert.Equal(0, NativeSequentialFsync(h));
                            }
                            else
                            {
                                ulong h = await projection.OpenExistingAsync(edited, true, false, false, login.Token);
                                try { await projection.WriteAsync(h, new byte[] { 0x32 }, 304, login.Token); await projection.FsyncAsync(h, login.Token); }
                                finally { await projection.ReleaseAsync(h); }
                            }
                            await WaitNoHandlesAsync(() => projection.HasActiveHandle);
                        }
                        else
                        {
                            var entry = Assert.Single((await Listing()).Entries.Where(e => e.RelativePath == edited));
                            Assert.Equal(new V8PinnedReadScope(prior.Scope.File, 4), await client.ReplacePrivateDifferentialOwnerFileAsync(session, entry,
                                new(prior.Scope.File, 4), Guid.NewGuid(), prior.Data.Length, [0],
                                (_, len, _) => ValueTask.FromResult(prior.Data.AsSpan(0, len).ToArray()),
                                group, phrase, login.Token, login.Token, fileScoped: true));
                        }
                        Advance(edited, prior.Data);
                        Assert.Equal(25, (await Listing()).CatalogRevision);
                        if (native) Console.WriteLine("V8_DIRECTORY_NATIVE_SUBTREE_MOVE_REPEAT_RMDIR_RECREATE_WRITE");
                        Console.WriteLine("V8_DIRECTORY_CYCLE_STALE_COLLISION_NONEMPTY_RECEIVER_DENIED_EXACT_REPLAY");
                    }
                    if (OperatingSystem.IsLinux())
                    {
                        await WithNativeMountAsync(client, session, state, ownerEnrollment.Card, filename, volumePass, login.Token,
                            async (projection, mount, _) =>
                            {
                                async Task Sequence()
                                {
                                    foreach (string dir in dirs)
                                    {
                                        if (native) Directory.CreateDirectory(Path.Combine(mount, dir));
                                        else await projection.MkdirAsync(dir, login.Token);
                                    }
                                    await NegativeDirectoriesAndLegacyDepth();
                                    if (hierarchyDirectories)
                                    {
                                        // Hold two not-yet-published G1 creates in different
                                        // directories. The first confirmation and its G2/G3
                                        // edits must not publish or change the other file.
                                        byte[][] initial = [MakeBytes(4097), MakeBytes(8193)];
                                        async Task Hidden(string name)
                                            => Assert.DoesNotContain((await Listing()).Entries, e => e.RelativePath == name);
                                        string alias = dirs[3] + "/DEEP.BIN";
                                        string third = dirs[3] + "/third-slot.bin";
                                        async Task CheckAfterFirst()
                                        {
                                            await Hidden(files[1]);
                                            var item = expectedFiles[files[0]];
                                            Assert.Equal(3, item.Scope.ContentGeneration);
                                            var visible = Assert.Single((await Listing()).Entries.Where(e => e.RelativePath == files[0]));
                                            using var reader = await client.OpenVerifiedOwnerPinnedFileAsync(session, item.Scope, visible.VerifiedMetadata!, group, login.Token);
                                            Assert.Equal(SHA256.HashData(item.Data), await HashReader(reader));
                                            Assert.InRange(projection.RetainedWritePlainCapacityBytes, 0, 8 * 1024 * 1024);
                                        }
                                        if (native)
                                        {
                                            using (var first = File.OpenHandle(Path.Combine(mount!, files[0]), FileMode.CreateNew, FileAccess.ReadWrite, FileShare.ReadWrite))
                                            {
                                                Assert.ThrowsAny<IOException>(() =>
                                                {
                                                    using var duplicate = File.OpenHandle(Path.Combine(mount!, alias), FileMode.CreateNew, FileAccess.ReadWrite, FileShare.ReadWrite);
                                                });
                                                using var second = File.OpenHandle(Path.Combine(mount!, files[1]), FileMode.CreateNew, FileAccess.ReadWrite, FileShare.ReadWrite);
                                                Assert.ThrowsAny<IOException>(() =>
                                                {
                                                    using var extra = File.OpenHandle(Path.Combine(mount!, third), FileMode.CreateNew, FileAccess.ReadWrite, FileShare.ReadWrite);
                                                });
                                                SafeFileHandle[] handles = [first, second];
                                                for (int i = 0; i < handles.Length; i++)
                                                {
                                                    RandomAccess.Write(handles[i], initial[i], 0);
                                                    var read = new byte[initial[i].Length];
                                                    Assert.Equal(read.Length, RandomAccess.Read(handles[i], read, 0));
                                                    Assert.Equal(initial[i], read);
                                                    await Hidden(files[i]);
                                                }
                                                Assert.Equal(2 * V8FuseOwnerWriteBinding.MaxPlaintextBytes, projection.RetainedInitialPlainCapacityBytes);
                                                Assert.InRange(projection.RetainedWritePlainCapacityBytes, 1, 8 * 1024 * 1024);
                                                for (int i = 0; i < handles.Length; i++)
                                                {
                                                    var data = initial[i];
                                                    if (i == 1)
                                                    {
                                                        var read = new byte[data.Length];
                                                        Assert.Equal(read.Length, RandomAccess.Read(handles[i], read, 0));
                                                        Assert.Equal(data, read);
                                                    }
                                                    Assert.Equal(0, NativeSequentialFsync(handles[i]));
                                                    await RecordCreated(files[i], data);
                                                    RandomAccess.Write(handles[i], new byte[] { 0xEF }, 101);
                                                    Assert.Equal(0, NativeSequentialFsync(handles[i]));
                                                    data[101] = 0xEF; Advance(files[i], data);
                                                    RandomAccess.Write(handles[i], new byte[] { 0xA8 }, 203);
                                                    Assert.Equal(0, NativeSequentialFsync(handles[i]));
                                                    data[203] = 0xA8; Advance(files[i], data);
                                                    if (i == 0) await CheckAfterFirst();
                                                }
                                            }
                                            Console.WriteLine("V8_DIRECTORY_NATIVE_TWO_PENDING_CREATES_ISOLATED_G1_G3_CAP8");
                                        }
                                        else
                                        {
                                            ulong first = await projection.OpenAsync(files[0], true, true, false, login.Token, exclusive: true);
                                            try
                                            {
                                                await Assert.ThrowsAsync<E2eeFileExistsException>(() => projection.OpenAsync(alias, true, true, false, login.Token, exclusive: true));
                                                // Direct managed release is not the kernel's
                                                // ordinary close/Flush. Discard one pending
                                                // image without releasing or publishing its peer.
                                                ulong abandoned = await projection.OpenAsync(third, true, true, false, login.Token, exclusive: true);
                                                await projection.WriteAsync(abandoned, new byte[] { 0xBC }, 0, login.Token);
                                                await projection.ReleaseAsync(abandoned);
                                                Assert.True(projection.HasActiveHandle);
                                                Assert.Equal(V8FuseOwnerWriteBinding.MaxPlaintextBytes, projection.RetainedInitialPlainCapacityBytes);
                                                await Hidden(third);
                                                ulong second = await projection.OpenAsync(files[1], true, true, false, login.Token, exclusive: true);
                                                try
                                                {
                                                    await Assert.ThrowsAsync<E2eeConflictException>(() => projection.OpenAsync(third, true, true, false, login.Token, exclusive: true));
                                                    ulong[] handles = [first, second];
                                                    for (int i = 0; i < handles.Length; i++)
                                                    {
                                                        await projection.WriteAsync(handles[i], initial[i], 0, login.Token);
                                                        var read = new byte[initial[i].Length];
                                                        Assert.Equal(read.Length, await projection.ReadAsync(handles[i], read, 0, login.Token));
                                                        Assert.Equal(initial[i], read);
                                                        await Hidden(files[i]);
                                                    }
                                                    Assert.Equal(2 * V8FuseOwnerWriteBinding.MaxPlaintextBytes, projection.RetainedInitialPlainCapacityBytes);
                                                    Assert.InRange(projection.RetainedWritePlainCapacityBytes, 1, 8 * 1024 * 1024);
                                                    for (int i = 0; i < handles.Length; i++)
                                                    {
                                                        var data = initial[i];
                                                        if (i == 1)
                                                        {
                                                            var read = new byte[data.Length];
                                                            Assert.Equal(read.Length, await projection.ReadAsync(handles[i], read, 0, login.Token));
                                                            Assert.Equal(data, read);
                                                        }
                                                        await projection.FsyncAsync(handles[i], login.Token);
                                                        await RecordCreated(files[i], data);
                                                        await projection.WriteAsync(handles[i], new byte[] { 0xEF }, 101, login.Token);
                                                        await projection.FsyncAsync(handles[i], login.Token);
                                                        data[101] = 0xEF; Advance(files[i], data);
                                                        await projection.WriteAsync(handles[i], new byte[] { 0xA8 }, 203, login.Token);
                                                        await projection.FsyncAsync(handles[i], login.Token);
                                                        data[203] = 0xA8; Advance(files[i], data);
                                                        if (i == 0) await CheckAfterFirst();
                                                    }
                                                }
                                                finally { await projection.ReleaseAsync(second); }
                                            }
                                            finally { await projection.ReleaseAsync(first); }
                                            Console.WriteLine("V8_DIRECTORY_MANAGED_TWO_PENDING_CREATES_ISOLATED_G1_G3_CAP8");
                                        }
                                        await WaitNoHandlesAsync(() => projection.HasActiveHandle);
                                        Assert.NotEqual(expectedFiles[files[0]].Scope.File.FileId, expectedFiles[files[1]].Scope.File.FileId);
                                        await Hidden(alias);
                                        await Hidden(third);
                                    }
                                    else foreach (string name in files)
                                    {
                                        byte[] data = MakeBytes(name == files[0] ? 4097 : 8193);
                                        byte[] edit = [0xEF], later = [0xA8];
                                        if (native)
                                        {
                                            using var handle = File.OpenHandle(Path.Combine(mount, name), FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);
                                            RandomAccess.Write(handle, data, 0);
                                            Assert.Equal(0, NativeSequentialFsync(handle));
                                            await RecordCreated(name, data);
                                            RandomAccess.Write(handle, edit, 101);
                                            Assert.Equal(0, NativeSequentialFsync(handle));
                                            data[101] = edit[0]; Advance(name, data);
                                            RandomAccess.Write(handle, later, 203);
                                            Assert.Equal(0, NativeSequentialFsync(handle));
                                            data[203] = later[0]; Advance(name, data);
                                        }
                                        else
                                        {
                                            ulong handle = await projection.OpenAsync(name, true, true, false, login.Token, exclusive: true);
                                            try
                                            {
                                                await projection.WriteAsync(handle, data, 0, login.Token);
                                                await projection.FsyncAsync(handle, login.Token);
                                                await RecordCreated(name, data);
                                                await projection.WriteAsync(handle, edit, 101, login.Token);
                                                await projection.FsyncAsync(handle, login.Token);
                                                data[101] = edit[0]; Advance(name, data);
                                                await projection.WriteAsync(handle, later, 203, login.Token);
                                                await projection.FsyncAsync(handle, login.Token);
                                                data[203] = later[0]; Advance(name, data);
                                            }
                                            finally { await projection.ReleaseAsync(handle); }
                                        }
                                        await WaitNoHandlesAsync(() => projection.HasActiveHandle);
                                    }
                                    if (hierarchyMoves) await MoveScenarios(projection, mount);
                                    if (hierarchyUnlinks) await UnlinkScenarios(projection, mount);
                                    if (hierarchyDirectories) await DirectoryScenarios(projection, mount);
                                    if (hierarchyReplace) await ReplaceScenarios(projection, mount);
                                    if (native)
                                    {
                                        if (!hierarchyDirectories)
                                            Assert.Equal(new[] { "delta", "side" }, Directory.GetDirectories(Path.Combine(mount, dirs[2])).Select(Path.GetFileName).Order().ToArray());
                                        foreach (var (name, expected) in expectedFiles)
                                        {
                                            using (var reader = File.OpenRead(Path.Combine(mount, name))) Assert.Equal(SHA256.HashData(expected.Data), SHA256.HashData(reader));
                                            await WaitNoHandlesAsync(() => projection.HasActiveHandle);
                                        }
                                        Console.WriteLine("V8_HIERARCHY_NATIVE_DEPTH4_CREATE_TWO_FILES_G3");
                                    }
                                }
                                if (native) await RunKernelAsync(mount, () => LinuxE2eeFuseMountHost.RunV8OwnerForeground(projection), Sequence);
                                else await Sequence();
                            }, knownLengthCommunication: phrase, allowBoundedRandomReplacement: true,
                            allowPrivateDifferentialReplacement: true, allowVolumeDifferentialReplacement: true,
                            allowRootMkdir: true, allowNestedMkdir: true, allowNestedFileCreate: true, requireKernel: native,
                            allowFileMove: hierarchyMoves || hierarchyReplace, allowFileUnlink: hierarchyUnlinks || hierarchyReplace, allowDirectoryMutation: hierarchyDirectories, allowFileReplace: hierarchyReplace);
                    }
                    else
                    {
                        foreach (string dir in dirs)
                        {
                            int split = dir.LastIndexOf('/');
                            var record = DirectoryRecord(split < 0 ? dir : dir[(split + 1)..], split < 0 ? null : await Parent(dir[..split]));
                            Assert.True(split < 0 ? await client.CreateVerifiedOwnerRootDirectoryAsync(session, record, login.Token)
                                : await client.CreateVerifiedOwnerNestedDirectoryAsync(session, record, login.Token));
                        }
                        await NegativeDirectoriesAndLegacyDepth();
                        foreach (string name in files)
                        {
                            byte[] data = MakeBytes(name == files[0] ? 4097 : 8193);
                            int split = name.LastIndexOf('/');
                            var file = new V8FileDekContext(deployment, volume, Guid.NewGuid(), 1);
                            using var input = new MemoryStream(data, writable: false);
                            var draft = await client.PrepareNamedOwnerChildFileAsync(session, state, file, Guid.NewGuid(),
                                await Parent(name[..split]), name[(split + 1)..], input, data.Length, volumePass, phrase, login.Token, chunkSize: 4096, nested: true);
                            await client.BeginOwnerFileSaveAsync(session, draft, login.Token);
                            for (int i = 0; i < draft.ChunkCount; i++) await client.StageOwnerFileChunkAsync(session, draft, i, login.Token);
                            Assert.Equal(1, (await client.CommitOwnerFileSaveAsync(session, draft, login.Token)).Generation);
                            await RecordCreated(name, data);
                            data[101] = 0xEF;
                            using (var stream = new MemoryStream(data, writable: false))
                                Assert.Equal(new V8PinnedReadScope(file, 2), await client.ReplacePrivateSequentialOwnerFileAsync(session,
                                    new(file, 2), Guid.NewGuid(), data.Length, stream, group, phrase, login.Token, fileScoped: true));
                            Advance(name, data);
                            var entry = Assert.Single((await Listing()).Entries.Where(e => e.RelativePath == name));
                            data[203] = 0xA8;
                            Assert.Equal(new V8PinnedReadScope(file, 3), await client.ReplacePrivateDifferentialOwnerFileAsync(session, entry,
                                new(file, 3), Guid.NewGuid(), data.Length, [0], (_, len, _) => ValueTask.FromResult(data.AsSpan(0, len).ToArray()),
                                group, phrase, login.Token, login.Token, fileScoped: true));
                            Advance(name, data);
                        }
                        if (hierarchyMoves) await MoveScenarios(null, null);
                        if (hierarchyUnlinks) await UnlinkScenarios(null, null);
                        if (hierarchyDirectories) await DirectoryScenarios(null, null);
                        if (hierarchyReplace) await ReplaceScenarios(null, null);
                    }
                    var final = await Listing();
                    Assert.Equal(hierarchyReplace ? 18 : hierarchyDirectories ? 25 : hierarchyUnlinks ? 29 : hierarchyMoves ? 21 : 12, final.CatalogRevision);
                    Assert.Equal(expectedDirectories.Order(), final.Entries.Where(e => e.FileScope is null).Select(e => e.RelativePath).Order());
                    foreach (var (name, expected) in expectedFiles)
                    {
                        var item = Assert.Single(final.Entries.Where(e => e.RelativePath == name));
                        Assert.Equal(expected.Scope, item.FileScope);
                        using var reader = await client.OpenVerifiedOwnerPinnedFileAsync(session, expected.Scope, item.VerifiedMetadata!, group, login.Token);
                        Assert.Equal(SHA256.HashData(expected.Data), await HashReader(reader));
                    }
                    await drain.StopAndDrainAsync(login.Token);
                    await Assert.ThrowsAsync<InvalidOperationException>(() => client.IsNamedOwnerNestedDirectoryAvailableAsync(session, login.Token));
                }
                finally { CryptographicOperations.ZeroMemory(group); }
            }
            string pair = Path.Combine(root.FullName, "hierarchy-final"), work = Path.Combine(root.FullName, "hierarchy-work");
            await using (var old = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>()
                .UseSqlite($"Data Source={Path.Combine(prior, V8QuiescedLocalPair.DatabaseFile)};Mode=ReadOnly;Pooling=False").Options))
                Assert.Equal(before, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(old,
                    new LocalStorageProvider(Path.Combine(prior, V8QuiescedLocalPair.ObjectsDirectory)), new(deployment, volume, 1, 1), ownerPin, login.Token));
            long finalCut = hierarchyReplace ? 18 : hierarchyDirectories ? 25 : hierarchyUnlinks ? 29 : hierarchyMoves ? 21 : 12;
            var report = await CaptureStoppedPairAsync(pair, finalCut);
            Assert.Equal(report, await V8QuiescedLocalPair.CopyAsync(Path.Combine(pair, V8QuiescedLocalPair.DatabaseFile),
                Path.Combine(pair, V8QuiescedLocalPair.ObjectsDirectory), work, new(deployment, volume, 1, finalCut), ownerPin, login.Token));
            await using var restored = BuildHttps(restoredDatabase: Path.Combine(work, V8QuiescedLocalPair.DatabaseFile),
                restoredReadObjects: new LocalStorageProvider(Path.Combine(work, V8QuiescedLocalPair.ObjectsDirectory), enableImmutableCreate: true));
            await restored.StartAsync();
            using var owned = new CistaNasV8SigningIdentityClient(Origin(restored), await LoginAsync(restored, owner), TrustLoopback());
            var ownerSession = owned.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await owned.GetOwnAsync()), deployment, ownerPin);
            var restoredVolume = Assert.IsType<V8OwnOwnerVolume>(await owned.ReadOwnOwnerVolumeAsync(ownerSession, volume));
            using var ownerKey = V8OwnerPasswordBootstrap.Open(restoredVolume.Scope, restoredVolume.PasswordWrap, volumePass);
            byte[] ownerGroup = ownerKey.Borrow().ToArray();
            try
            {
                var ownerNames = Assert.IsType<V8VerifiedNamespace>(await owned.ListVerifiedOwnerNamespaceAsync(ownerSession, ownerEnrollment.Card, volume, 1, ownerGroup, login.Token));
                using var recipient = new CistaNasV8SigningIdentityClient(Origin(restored), await LoginAsync(restored, receiver), TrustLoopback());
                var recipientSession = recipient.BindReceiverSlots(Assert.IsType<V8OwnSigningIdentity>(await recipient.GetOwnAsync()), deployment, recipientPin);
                var registered = Assert.IsType<V8ReceiverSlotRegistration>(await recipient.ReadReceiverSlotAsync(recipientSession, slot));
                var received = Assert.IsType<CistaNasV8SigningIdentityClient.V8ReceivedKey>(await recipient.ReadReceivedKeyAsync(recipientSession, expectedKey, registered, ownerPin));
                var sharedNames = Assert.IsType<V8VerifiedNamespace>(await recipient.ListVerifiedReceiverNamespaceAsync(recipientSession, received, slotPass, login.Token));
                Assert.Equal(expectedDirectories.Order(), ownerNames.Entries.Where(e => e.FileScope is null).Select(e => e.RelativePath).Order());
                Assert.Equal(expectedDirectories.Order(), sharedNames.Entries.Where(e => e.FileScope is null).Select(e => e.RelativePath).Order());
                foreach (var (name, expected) in expectedFiles)
                {
                    var a = Assert.Single(ownerNames.Entries.Where(e => e.RelativePath == name));
                    var b = Assert.Single(sharedNames.Entries.Where(e => e.RelativePath == name));
                    Assert.Equal(expected.Scope, a.FileScope);
                    Assert.Equal(expected.Scope, b.FileScope);
                    using var ar = await owned.OpenVerifiedOwnerPinnedFileAsync(ownerSession, expected.Scope, a.VerifiedMetadata!, ownerGroup, login.Token);
                    using var br = await recipient.OpenRecipientPinnedFileAsync(recipientSession, received, expected.Scope, b.VerifiedMetadata!, slotPass, login.Token);
                    byte[] hash = SHA256.HashData(expected.Data);
                    Assert.Equal(hash, await HashReader(ar));
                    Assert.Equal(hash, await HashReader(br));
                    Console.WriteLine($"V8_{(hierarchyReplace ? "REPLACE" : hierarchyDirectories ? "DIRECTORY" : hierarchyUnlinks ? "UNLINK" : hierarchyMoves ? "MOVES" : "HIERARCHY")}_INDEPENDENT_OWNER_RECIPIENT_SHA {Convert.ToHexString(hash)} BYTES={expected.Data.Length} G{expected.Scope.ContentGeneration}");
                }
                foreach (var deleted in deletedFiles)
                {
                    Assert.DoesNotContain(ownerNames.Entries, e => e.FileScope?.File == deleted.Scope.File);
                    Assert.DoesNotContain(sharedNames.Entries, e => e.FileScope?.File == deleted.Scope.File);
                    var ownerDenied = await Assert.ThrowsAsync<HttpRequestException>(() => owned.OpenVerifiedOwnerPinnedFileAsync(
                        ownerSession, deleted.Scope, deleted.Metadata, ownerGroup, login.Token));
                    Assert.Equal(HttpStatusCode.NotFound, ownerDenied.StatusCode);
                    var receiverDenied = await Assert.ThrowsAsync<HttpRequestException>(() => recipient.OpenRecipientPinnedFileAsync(
                        recipientSession, received, deleted.Scope, deleted.Metadata, slotPass, login.Token));
                    Assert.Equal(HttpStatusCode.NotFound, receiverDenied.StatusCode);
                }
                if (hierarchyUnlinks)
                    Console.WriteLine("V8_UNLINK_INDEPENDENT_OWNER_RECEIVER_HIDDEN_3_PINNED_DENIED_6");
                if (hierarchyReplace) Console.WriteLine("V8_REPLACE_INDEPENDENT_TWO_DESTINATIONS_HIDDEN_OWNER_RECEIVER_DENIED");
                if (native)
                    await WithNativeMountAsync(owned, ownerSession, restoredVolume, ownerEnrollment.Card, filename, volumePass, login.Token,
                        (projection, mount, _) => RunKernelAsync(mount, () => LinuxE2eeFuseMountHost.RunV8OwnerForeground(projection), async () =>
                        {
                            foreach (var (name, expected) in expectedFiles)
                            {
                                using (var reader = File.OpenRead(Path.Combine(mount, name))) Assert.Equal(SHA256.HashData(expected.Data), SHA256.HashData(reader));
                                await WaitNoHandlesAsync(() => projection.HasActiveHandle);
                            }
                            Console.WriteLine(hierarchyReplace ? "V8_REPLACE_NATIVE_INDEPENDENT_READONLY_TWO_SHA" : hierarchyDirectories ? "V8_DIRECTORY_NATIVE_INDEPENDENT_READONLY_FOUR_SHA" : hierarchyUnlinks ? "V8_UNLINK_NATIVE_INDEPENDENT_READONLY_THREE_SHA" : hierarchyMoves
                                ? "V8_MOVES_NATIVE_INDEPENDENT_READONLY_THREE_SHA" : "V8_HIERARCHY_NATIVE_INDEPENDENT_READONLY_THREE_SHA");
                        }), readOnly: true);
            }
            finally { CryptographicOperations.ZeroMemory(ownerGroup); }
            async Task<byte[]> HashReader(V8PinnedFileReader reader)
            {
                using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                byte[] buffer = new byte[64 * 1024];
                for (long at = 0; at < reader.Length;)
                {
                    int got = await reader.ReadAsync(at, buffer, login.Token);
                    Assert.True(got > 0);
                    hash.AppendData(buffer.AsSpan(0, got)); at += got;
                }
                return hash.GetHashAndReset();
            }
        }

        async Task VerifyBootstrapAsync(Dictionary<string, (V8PinnedReadScope Scope, byte[] Data)> entries)
        {
            const string bName = "boot-b.bin", cName = "boot-c.bin", dName = "boot-d.bin", eName = "boot-e.bin";
            var prior = Path.Combine(root.FullName, "bootstrap-prior");
            var before = await CaptureStoppedPairAsync(prior, 4);
            var drain = new V8SequentialWriterDrain();
            byte[] firstPatch = [0xE1, 0xE2], secondPatch = [0xC7];
            byte[] append = [0x91, 0x92, 0x93];
            await using (var writing = BuildHttps(writerDrain: drain, volumeDifferential: true, volumeBootstrap: true))
            {
                await writing.StartAsync();
                using var wire = new ScopedBootstrapProbe(TrustLoopback(), entries[filename].Scope.File.FileId, entries[eName].Scope.File.FileId);
                using var client = new CistaNasV8SigningIdentityClient(Origin(writing), await LoginAsync(writing, owner), wire);
                var session = client.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync()), deployment, ownerPin);
                var state = Assert.IsType<V8OwnOwnerVolume>(await client.ReadOwnOwnerVolumeAsync(session, volume));
                using var groupKey = V8OwnerPasswordBootstrap.Open(state.Scope, state.PasswordWrap, volumePass);
                byte[] group = groupKey.Borrow().ToArray();
                try
                {
                    async Task<V8VerifiedNamespace> Listing() => Assert.IsType<V8VerifiedNamespace>(await client.ListVerifiedOwnerNamespaceAsync(
                        session, ownerEnrollment.Card, volume, 1, group, login.Token));
                    async Task Check(string name)
                    {
                        var expected = entries[name];
                        var entry = Assert.Single((await Listing()).Entries.Where(e => e.RelativePath == name));
                        Assert.Equal(expected.Scope, entry.FileScope);
                        using var reader = await client.OpenVerifiedOwnerPinnedFileAsync(session, expected.Scope, entry.VerifiedMetadata!, group, login.Token);
                        Assert.Equal(SHA256.HashData(expected.Data), await HashReader(reader));
                    }
                    void Advance(string name, byte[] data)
                    {
                        var old = entries[name].Scope;
                        entries[name] = (new(old.File, old.ContentGeneration + 1), data);
                    }
                    async Task DefaultThirdDenied()
                    {
                        await using var db = Open();
                        var request = new V8SequentialReservation(new(entries[cName].Scope.File, 2), Guid.NewGuid(),
                            entries[cName].Data.Length, V8SequentialSavePreparation.PlainChunkLimit);
                        Assert.Equal(2, await db.Set<V8SequentialAdmissionRecord>().CountAsync());
                        Assert.Contains("quota", (await Assert.ThrowsAsync<InvalidDataException>(() => new V8SequentialStagingService(db, storage, owner).CreateAsync(request))).Message);
                        Assert.Equal(2, await db.Set<V8SequentialAdmissionRecord>().CountAsync());
                    }
                    async Task ScopedCap(string name)
                    {
                        var entry = entries[name];
                        var cap = Assert.IsType<V8PrivateSequentialCapability>(await client.ReadPrivateNamedSequentialWriteCapabilityAsync(session, volume, login.Token, entry.Scope.File));
                        Assert.Equal(new V8PinnedReadScope(entry.Scope.File, 2), cap.Target);
                    }
                    Assert.True(await client.IsPrivateVolumeDifferentialAvailableAsync(session, volume, login.Token));
                    foreach (var name in entries.Keys) await ScopedCap(name);
                    Assert.Null(await client.ReadPrivateNamedSequentialCapabilityAsync(session, volume, login.Token));
                    if (OperatingSystem.IsLinux())
                    {
                        await WithNativeMountAsync(client, session, state, ownerEnrollment.Card, filename, volumePass, login.Token,
                            async (projection, mount, path) =>
                            {
                                async Task Edit(string name, bool appendMode = false, bool create = false)
                                {
                                    if (native)
                                    {
                                        SafeFileHandle handle;
                                        if (appendMode)
                                        {
                                            int fd = NativeAppendOpen(Path.Combine(mount, name), 1 | 0x400);
                                            Assert.True(fd >= 0, $"append errno {System.Runtime.InteropServices.Marshal.GetLastPInvokeError()}");
                                            handle = new SafeFileHandle((IntPtr)fd, ownsHandle: true);
                                        }
                                        else handle = File.OpenHandle(Path.Combine(mount, name), create ? FileMode.CreateNew : FileMode.Open, FileAccess.ReadWrite, FileShare.None);
                                        using (handle)
                                        {
                                            if (create)
                                            {
                                                byte[] initial = MakeBytes(4097);
                                                RandomAccess.Write(handle, initial, 0);
                                                Assert.Equal(0, NativeSequentialFsync(handle));
                                                var item = Assert.Single((await Listing()).Entries.Where(e => e.RelativePath == name));
                                                Assert.Equal(1, item.FileScope!.ContentGeneration);
                                                entries[name] = (item.FileScope, initial);
                                            }
                                            await Check(name);
                                            var data = entries[name].Data.ToArray();
                                            if (appendMode)
                                            {
                                                RandomAccess.Write(handle, append, 0);
                                                data = data.Concat(append).ToArray();
                                            }
                                            else
                                            {
                                                if (name == cName)
                                                {
                                                    Assert.Equal(0, NativeSequentialFtruncate(handle, 100));
                                                    Assert.Equal(0, NativeSequentialFtruncate(handle, data.Length + 7));
                                                    Array.Resize(ref data, data.Length + 7);
                                                    Array.Clear(data, 100, data.Length - 100);
                                                }
                                                RandomAccess.Write(handle, firstPatch, 71);
                                                firstPatch.CopyTo(data, 71);
                                            }
                                            Assert.InRange(projection.RetainedDirtyPageBytes, 0, 4 * 1024 * 1024);
                                            await Check(name); // G1 remains readable before the first scoped fsync.
                                            Assert.Equal(0, NativeSequentialFsync(handle));
                                            Advance(name, data);
                                            await Check(name);
                                            Assert.Null(await client.ReadPrivateNamedSequentialWriteCapabilityAsync(session, volume, login.Token, entries[name].Scope.File));
                                            if (appendMode)
                                            {
                                                RandomAccess.Write(handle, secondPatch, 0);
                                                data = data.Concat(secondPatch).ToArray();
                                            }
                                            else
                                            {
                                                RandomAccess.Write(handle, secondPatch, 93);
                                                data[93] = secondPatch[0];
                                            }
                                            Assert.Equal(0, NativeSequentialFsync(handle));
                                            Advance(name, data);
                                        }
                                    }
                                    else
                                    {
                                        ulong handle = create ? await projection.OpenAsync(name, true, true, false, login.Token, exclusive: true)
                                            : await projection.OpenExistingAsync(name, true, appendMode, false, login.Token, append: appendMode);
                                        try
                                        {
                                            if (create)
                                            {
                                                byte[] initial = MakeBytes(4097);
                                                await projection.WriteAsync(handle, initial, 0, login.Token);
                                                await projection.FsyncAsync(handle, login.Token);
                                                var item = Assert.Single((await Listing()).Entries.Where(e => e.RelativePath == name));
                                                Assert.Equal(1, item.FileScope!.ContentGeneration);
                                                entries[name] = (item.FileScope, initial);
                                            }
                                            await Check(name);
                                            var data = entries[name].Data.ToArray();
                                            if (appendMode)
                                            {
                                                await projection.WriteAsync(handle, append, 0, login.Token);
                                                data = data.Concat(append).ToArray();
                                            }
                                            else
                                            {
                                                if (name == cName)
                                                {
                                                    await projection.TruncateAsync(handle, 100, login.Token);
                                                    await projection.TruncateAsync(handle, data.Length + 7, login.Token);
                                                    Array.Resize(ref data, data.Length + 7);
                                                    Array.Clear(data, 100, data.Length - 100);
                                                }
                                                await projection.WriteAsync(handle, firstPatch, 71, login.Token);
                                                firstPatch.CopyTo(data, 71);
                                            }
                                            Assert.InRange(projection.RetainedDirtyPageBytes, 0, 4 * 1024 * 1024);
                                            await Check(name);
                                            await projection.FsyncAsync(handle, login.Token);
                                            Advance(name, data);
                                            await Check(name);
                                            if (appendMode)
                                            {
                                                await projection.WriteAsync(handle, secondPatch, 0, login.Token);
                                                data = data.Concat(secondPatch).ToArray();
                                            }
                                            else
                                            {
                                                await projection.WriteAsync(handle, secondPatch, 93, login.Token);
                                                data[93] = secondPatch[0];
                                            }
                                            await projection.FsyncAsync(handle, login.Token);
                                            Advance(name, data);
                                        }
                                        finally { await projection.ReleaseAsync(handle); }
                                    }
                                    await WaitNoHandlesAsync(() => projection.HasActiveHandle);
                                    await Check(name);
                                }
                                async Task Sequence()
                                {
                                    await Edit(filename);
                                    await Edit(bName, appendMode: true);
                                    await DefaultThirdDenied();
                                    await Edit(cName);
                                    await Edit(dName, create: true);
                                    await Check(eName);
                                    if (native)
                                    {
                                        foreach (var (name, expected) in entries)
                                        {
                                            using (var read = File.OpenRead(Path.Combine(mount, name)))
                                                Assert.Equal(SHA256.HashData(expected.Data), SHA256.HashData(read));
                                            await WaitNoHandlesAsync(() => projection.HasActiveHandle);
                                        }
                                        Console.WriteLine("V8_BOOTSTRAP_NATIVE_SAME_MOUNT_FOUR_G1_G2_G3_CREATE_APPEND_TRUNCATE_CAP4");
                                    }
                                }
                                if (native) await RunKernelAsync(mount, () => LinuxE2eeFuseMountHost.RunV8OwnerForeground(projection), Sequence);
                                else await Sequence();
                            }, knownLengthCommunication: phrase, allowBoundedRandomReplacement: true,
                            allowPrivateDifferentialReplacement: true, allowVolumeDifferentialReplacement: true,
                            allowRootCreate: true, requireKernel: native);
                    }
                    else
                    {
                        // Windows exercises the exact scoped HTTPS transport;
                        // no native Windows filesystem claim.
                        foreach (string name in new[] { filename, bName, cName, dName })
                        {
                            if (name == cName) await DefaultThirdDenied();
                            if (name == dName)
                            {
                                byte[] data = MakeBytes(4097);
                                using var stream = new MemoryStream(data, writable: false);
                                var draft = await client.PrepareNamedOwnerRootFileAsync(session, state, name, stream,
                                    data.Length, volumePass, phrase, login.Token, chunkSize: 4096);
                                await client.BeginOwnerFileSaveAsync(session, draft, login.Token);
                                for (int i = 0; i < draft.ChunkCount; i++) await client.StageOwnerFileChunkAsync(session, draft, i, login.Token);
                                Assert.Equal(1, (await client.CommitOwnerFileSaveAsync(session, draft, login.Token)).Generation);
                                entries.Add(name, (new(draft.File, 1), data));
                            }
                            byte[] next = entries[name].Data.ToArray();
                            if (name == bName) next = next.Concat(append).ToArray();
                            else
                            {
                                if (name == cName) { Array.Resize(ref next, next.Length + 7); Array.Clear(next, 100, next.Length - 100); }
                                firstPatch.CopyTo(next, 71);
                            }
                            using (var stream = new MemoryStream(next, writable: false))
                                Assert.Equal(new V8PinnedReadScope(entries[name].Scope.File, 2), await client.ReplacePrivateSequentialOwnerFileAsync(session,
                                    new(entries[name].Scope.File, 2), Guid.NewGuid(), next.Length, stream, group, phrase, login.Token, fileScoped: true));
                            Advance(name, next);
                            var entry = Assert.Single((await Listing()).Entries.Where(e => e.RelativePath == name));
                            if (name == bName) next = next.Concat(secondPatch).ToArray();
                            else next[93] = secondPatch[0];
                            Assert.Equal(new V8PinnedReadScope(entries[name].Scope.File, 3), await client.ReplacePrivateDifferentialOwnerFileAsync(session,
                                entry, new(entries[name].Scope.File, 3), Guid.NewGuid(), next.Length, [0],
                                (_, len, _) => ValueTask.FromResult(next.AsSpan(0, len).ToArray()), group, phrase, login.Token, login.Token, fileScoped: true));
                            Advance(name, next);
                            await Check(name);
                        }
                    }
                    // A fifth root may not reserve, even when the user sends
                    // an otherwise exact G2 target to its scoped route.
                    using var http = new HttpClient(TrustLoopback()) { BaseAddress = Origin(writing) };
                    http.DefaultRequestHeaders.Authorization = new("Bearer", await LoginAsync(writing, owner));
                    var fifth = new V8SequentialReservation(new(entries[eName].Scope.File, 2), Guid.NewGuid(), entries[eName].Data.Length, V8SequentialSavePreparation.PlainChunkLimit);
                    using var fifthBody = new ByteArrayContent(JsonSerializer.SerializeToUtf8Bytes(fifth, new JsonSerializerOptions(JsonSerializerDefaults.Web)));
                    fifthBody.Headers.ContentType = new("application/json");
                    using var denied = await http.PostAsync(V8SequentialReplacementHttp.Route + V8PrivateDifferentialHttp.FilePath(fifth.Target.File.FileId) + "/begin", fifthBody, login.Token);
                    Assert.Equal(HttpStatusCode.Conflict, denied.StatusCode);
                    await using (var db = Open())
                    {
                        Assert.Equal(4, await db.Set<V8SequentialAdmissionRecord>().CountAsync());
                        Assert.Equal(4, await db.Set<V8DeltaAdmissionRecord>().CountAsync(r => r.Committed));
                        Assert.False(await db.Set<V8SequentialAdmissionRecord>().AnyAsync(r => r.SaveId == fifth.SaveId));
                    }
                    Assert.Equal(13, (await Listing()).CatalogRevision);
                    Assert.True(wire.BeginDenied && wire.StageDenied && wire.FinalDenied && wire.ExactStageReplay && wire.ExactFinalReplay);
                    await drain.StopAndDrainAsync(login.Token);
                    await Assert.ThrowsAsync<InvalidOperationException>(() => client.ReadPrivateNamedSequentialWriteCapabilityAsync(session, volume, login.Token, fifth.Target.File));
                    Console.WriteLine("V8_BOOTSTRAP_SCOPED_CROSS_FILE_DENIED EXACT_STAGE_FINAL_RETRY DRAIN_DENIED");
                    Console.WriteLine("V8_BOOTSTRAP_DEFAULT_THIRD_AND_TRUSTED_FIFTH_DENIED NO_CREDIT FOUR_ROOTS");
                }
                finally { CryptographicOperations.ZeroMemory(group); }
            }
            await using (var oldDb = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>()
                .UseSqlite($"Data Source={Path.Combine(prior, V8QuiescedLocalPair.DatabaseFile)};Mode=ReadOnly;Pooling=False").Options))
                Assert.Equal(before, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(oldDb,
                    new LocalStorageProvider(Path.Combine(prior, V8QuiescedLocalPair.ObjectsDirectory)), new(deployment, volume, 1, 4), ownerPin, login.Token));
            string pair = Path.Combine(root.FullName, "bootstrap-final"), work = Path.Combine(root.FullName, "bootstrap-restored");
            var report = await CaptureStoppedPairAsync(pair, 13);
            Assert.Equal(report, await V8QuiescedLocalPair.CopyAsync(Path.Combine(pair, V8QuiescedLocalPair.DatabaseFile),
                Path.Combine(pair, V8QuiescedLocalPair.ObjectsDirectory), work, new(deployment, volume, 1, 13), ownerPin, login.Token));
            await using var restored = BuildHttps(restoredDatabase: Path.Combine(work, V8QuiescedLocalPair.DatabaseFile),
                restoredReadObjects: new LocalStorageProvider(Path.Combine(work, V8QuiescedLocalPair.ObjectsDirectory), enableImmutableCreate: true));
            await restored.StartAsync();
            using var ownerClient = new CistaNasV8SigningIdentityClient(Origin(restored), await LoginAsync(restored, owner), TrustLoopback());
            var ownerSession = ownerClient.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await ownerClient.GetOwnAsync()), deployment, ownerPin);
            var restoredVolume = Assert.IsType<V8OwnOwnerVolume>(await ownerClient.ReadOwnOwnerVolumeAsync(ownerSession, volume));
            using var ownerKey = V8OwnerPasswordBootstrap.Open(restoredVolume.Scope, restoredVolume.PasswordWrap, volumePass);
            byte[] ownerGroup = ownerKey.Borrow().ToArray();
            try
            {
                var names = Assert.IsType<V8VerifiedNamespace>(await ownerClient.ListVerifiedOwnerNamespaceAsync(ownerSession, ownerEnrollment.Card, volume, 1, ownerGroup, login.Token));
                using var recipientClient = new CistaNasV8SigningIdentityClient(Origin(restored), await LoginAsync(restored, receiver), TrustLoopback());
                var recipient = recipientClient.BindReceiverSlots(Assert.IsType<V8OwnSigningIdentity>(await recipientClient.GetOwnAsync()), deployment, recipientPin);
                var registered = Assert.IsType<V8ReceiverSlotRegistration>(await recipientClient.ReadReceiverSlotAsync(recipient, slot));
                var received = Assert.IsType<CistaNasV8SigningIdentityClient.V8ReceivedKey>(await recipientClient.ReadReceivedKeyAsync(recipient, expectedKey, registered, ownerPin));
                var shared = Assert.IsType<V8VerifiedNamespace>(await recipientClient.ListVerifiedReceiverNamespaceAsync(recipient, received, slotPass, login.Token));
                Assert.Equal(5, names.Entries.Count);
                Assert.Equal(5, shared.Entries.Count);
                foreach (var (name, expected) in entries)
                {
                    var own = Assert.Single(names.Entries.Where(e => e.RelativePath == name));
                    var peer = Assert.Single(shared.Entries.Where(e => e.RelativePath == name));
                    Assert.Equal(expected.Scope, own.FileScope);
                    Assert.Equal(expected.Scope, peer.FileScope);
                    using var ownerReader = await ownerClient.OpenVerifiedOwnerPinnedFileAsync(ownerSession, expected.Scope, own.VerifiedMetadata!, ownerGroup, login.Token);
                    using var recipientReader = await recipientClient.OpenRecipientPinnedFileAsync(recipient, received, expected.Scope, peer.VerifiedMetadata!, slotPass, login.Token);
                    byte[] sha = SHA256.HashData(expected.Data);
                    Assert.Equal(sha, await HashReader(ownerReader));
                    Assert.Equal(sha, await HashReader(recipientReader));
                    Console.WriteLine($"V8_BOOTSTRAP_INDEPENDENT_OWNER_RECIPIENT_SHA {Convert.ToHexString(sha)} BYTES={expected.Data.Length} G{expected.Scope.ContentGeneration}");
                }
                if (native)
                    await WithNativeMountAsync(ownerClient, ownerSession, restoredVolume, ownerEnrollment.Card, filename, volumePass, login.Token,
                        (projection, mount, _) => RunKernelAsync(mount, () => LinuxE2eeFuseMountHost.RunV8OwnerForeground(projection), async () =>
                        {
                            foreach (var (name, expected) in entries)
                            {
                                using (var file = File.OpenRead(Path.Combine(mount, name)))
                                    Assert.Equal(SHA256.HashData(expected.Data), SHA256.HashData(file));
                                await WaitNoHandlesAsync(() => projection.HasActiveHandle);
                            }
                            Console.WriteLine("V8_BOOTSTRAP_NATIVE_INDEPENDENT_READONLY_FIVE_SHA");
                        }), readOnly: true);
            }
            finally { CryptographicOperations.ZeroMemory(ownerGroup); }
            async Task<byte[]> HashReader(V8PinnedFileReader reader)
            {
                using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                byte[] buffer = new byte[64 * 1024];
                for (long at = 0; at < reader.Length;)
                {
                    int got = await reader.ReadAsync(at, buffer, login.Token);
                    Assert.True(got > 0);
                    hash.AppendData(buffer.AsSpan(0, got));
                    at += got;
                }
                return hash.GetHashAndReset();
            }
        }

        async Task VerifyTwoFilesAsync(V8PinnedReadScope first)
        {
            const string secondName = "second-file.bin";
            long otherLength = length - 123;
            V8PinnedReadScope secondTarget;
            // Create the second signed name through ordinary owner APIs, then
            // establish its authenticated G2 baseline with the existing writer.
            await using (var creating = BuildHttps())
            {
                await creating.StartAsync();
                using var client = new CistaNasV8SigningIdentityClient(Origin(creating), await LoginAsync(creating, owner), TrustLoopback());
                var session = client.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync()), deployment, ownerPin);
                var state = Assert.IsType<V8OwnOwnerVolume>(await client.ReadOwnOwnerVolumeAsync(session, volume));
                using var input = new GeneratedBytes(4133);
                var draft = await client.PrepareNamedOwnerRootFileAsync(session, state, secondName, input, input.Length, volumePass, phrase, login.Token, chunkSize: 4096);
                await client.BeginOwnerFileSaveAsync(session, draft, login.Token);
                for (int i = 0; i < draft.ChunkCount; i++) await client.StageOwnerFileChunkAsync(session, draft, i, login.Token);
                Assert.Equal(1, (await client.CommitOwnerFileSaveAsync(session, draft, login.Token)).Generation);
                secondTarget = new(draft.File, 2);
            }
            await using (var writer = BuildHttps(secondTarget, writerDrain: new V8SequentialWriterDrain()))
            {
                await writer.StartAsync();
                using var client = new CistaNasV8SigningIdentityClient(Origin(writer), await LoginAsync(writer, owner), TrustLoopback());
                var session = client.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync()), deployment, ownerPin);
                var state = Assert.IsType<V8OwnOwnerVolume>(await client.ReadOwnOwnerVolumeAsync(session, volume));
                using var key = V8OwnerPasswordBootstrap.Open(state.Scope, state.PasswordWrap, volumePass);
                byte[] group = key.Borrow().ToArray();
                try
                {
                    using var input = new GeneratedBytes(otherLength);
                    Assert.Equal(secondTarget, await client.ReplacePrivateSequentialOwnerFileAsync(session, secondTarget,
                        Guid.NewGuid(), otherLength, input, group, phrase, login.Token));
                }
                finally { CryptographicOperations.ZeroMemory(group); }
            }
            await using (var clean = Open())
            {
                var retained = await clean.Set<V8SequentialAdmissionRecord>().AsNoTracking().ToArrayAsync();
                Assert.Equal(2, retained.Length);
                Assert.All(retained, r => Assert.NotNull(r.ReadyCommitSha256));
                Assert.Equal(2, retained.Select(r => r.FileId).Distinct().Count());
            }
            string prior = Path.Combine(root.FullName, "two-file-prior");
            var priorReport = await CaptureStoppedPairAsync(prior, 4);
            byte[] a = new byte[checked((int)length)], b = new byte[checked((int)otherLength)];
            using (var input = new GeneratedBytes(length)) input.ReadExactly(a);
            using (var input = new GeneratedBytes(otherLength)) input.ReadExactly(b);
            byte[] originalA = SHA256.HashData(a), originalB = SHA256.HashData(b);
            long[] offsets = Enumerable.Range(0, 5).Select(i => (long)i * 1024 * 1024 + 71).ToArray();
            byte[] one = [0xE3], two = [0xB1, 0xA7, 0x4D], three = [0xD2];
            var drain = new V8SequentialWriterDrain();
            await using (var writer = BuildHttps(writerDrain: drain, volumeDifferential: true))
            {
                await writer.StartAsync();
                using var wire = new ScopedDifferentialProbe(TrustLoopback(), first.File.FileId, secondTarget.File.FileId);
                using var client = new CistaNasV8SigningIdentityClient(Origin(writer), await LoginAsync(writer, owner), wire);
                var session = client.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await client.GetOwnAsync()), deployment, ownerPin);
                var state = Assert.IsType<V8OwnOwnerVolume>(await client.ReadOwnOwnerVolumeAsync(session, volume));
                using var groupKey = V8OwnerPasswordBootstrap.Open(state.Scope, state.PasswordWrap, volumePass);
                byte[] group = groupKey.Borrow().ToArray();
                try
                {
                    Assert.True(await client.IsPrivateVolumeDifferentialAvailableAsync(session, volume, login.Token));
                    Assert.Null(await client.ReadPrivateDifferentialCapabilityAsync(session, volume, login.Token));
                    var firstCap = Assert.IsType<V8PrivateDifferentialWriteCapability>(await client.ReadPrivateDifferentialWriteCapabilityAsync(session, volume, login.Token, first.File));
                    var secondCap = Assert.IsType<V8PrivateDifferentialWriteCapability>(await client.ReadPrivateDifferentialWriteCapabilityAsync(session, volume, login.Token, secondTarget.File));
                    Assert.True(firstCap.FileScoped && secondCap.FileScoped);
                    Assert.Equal(new V8PinnedReadScope(first.File, 3), firstCap.Target);
                    Assert.Equal(new V8PinnedReadScope(secondTarget.File, 3), secondCap.Target);
                    Assert.Null(await client.ReadPrivateDifferentialWriteCapabilityAsync(session, volume, login.Token, new(deployment, volume, Guid.NewGuid(), 1)));
                    using (var unauthorized = new HttpClient(TrustLoopback()) { BaseAddress = Origin(writer) })
                    {
                        unauthorized.DefaultRequestHeaders.Authorization = new("Bearer", await LoginAsync(writer, receiver));
                        using var v = await unauthorized.GetAsync(V8PrivateDifferentialHttp.Route + $"/volume-capability?volume={volume:D}", login.Token);
                        using var f = await unauthorized.GetAsync(V8PrivateDifferentialHttp.Route + V8PrivateDifferentialHttp.FilePath(first.File.FileId) + $"/capability-v3?volume={volume:D}", login.Token);
                        Assert.Equal(HttpStatusCode.NotFound, v.StatusCode);
                        Assert.Equal(HttpStatusCode.NotFound, f.StatusCode);
                    }
                    Console.WriteLine("V8_DELTA_MULTI_RECEIVER_CAPABILITIES_DENIED");
                    async Task<V8VerifiedNamespace> Listing() => Assert.IsType<V8VerifiedNamespace>(
                        await client.ListVerifiedOwnerNamespaceAsync(session, ownerEnrollment.Card, volume, 1, group, login.Token));
                    async Task CheckOwner(string name, V8PinnedReadScope scope, byte[] hash)
                    {
                        var entry = Assert.Single((await Listing()).Entries.Where(e => e.RelativePath == name));
                        Assert.Equal(scope, entry.FileScope);
                        using var reader = await client.OpenVerifiedOwnerPinnedFileAsync(session, scope, entry.VerifiedMetadata!, group, login.Token);
                        Assert.Equal(hash, await ReaderHash(reader));
                    }
                    async Task CheckBeforeFirst()
                    {
                        await CheckOwner(filename, first, originalA);
                        await CheckOwner(secondName, secondTarget, originalB);
                    }
                    if (OperatingSystem.IsLinux())
                    {
                        await WithNativeMountAsync(client, session, state, ownerEnrollment.Card, filename, volumePass, login.Token,
                            async (projection, mount, path) =>
                            {
                                async Task Edit(string name, (long Offset, byte[] Data)[] writes, Func<Task> before)
                                {
                                    if (native)
                                    {
                                        using var handle = File.OpenHandle(Path.Combine(mount, name), FileMode.Open, FileAccess.ReadWrite, FileShare.None);
                                        foreach (var w in writes) RandomAccess.Write(handle, w.Data, w.Offset);
                                        Assert.InRange(projection.RetainedDirtyPageBytes, 0, 4 * 1024 * 1024);
                                        await before();
                                        Assert.Equal(0, NativeSequentialFsync(handle));
                                    }
                                    else
                                    {
                                        ulong handle = await projection.OpenExistingAsync(name, true, false, false, login.Token);
                                        try
                                        {
                                            foreach (var w in writes) await projection.WriteAsync(handle, w.Data, w.Offset, login.Token);
                                            Assert.InRange(projection.RetainedDirtyPageBytes, 0, 4 * 1024 * 1024);
                                            await before();
                                            await projection.FsyncAsync(handle, login.Token);
                                        }
                                        finally { await projection.ReleaseAsync(handle); }
                                    }
                                    await WaitNoHandlesAsync(() => projection.HasActiveHandle);
                                }
                                async Task Sequence()
                                {
                                    // Both independent mutable descriptors remain open from before the
                                    // first edit until after both fsyncs. A dirty page in one is never
                                    // interpreted as the other, and A's commit cannot publish B.
                                    async Task AfterFirst()
                                    {
                                        foreach (long offset in offsets) a[(int)offset] = one[0];
                                        await CheckOwner(filename, new(first.File, 3), SHA256.HashData(a));
                                        await CheckOwner(secondName, secondTarget, originalB);
                                    }
                                    if (native)
                                    {
                                        using (var left = File.OpenHandle(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite))
                                        {
                                            Assert.ThrowsAny<IOException>(() =>
                                            {
                                                using var conflict = File.OpenHandle(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
                                            });
                                            using var right = File.OpenHandle(Path.Combine(mount, secondName), FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
                                            foreach (long offset in offsets) RandomAccess.Write(left, one, offset);
                                            RandomAccess.Write(right, two, 123);
                                            // Force encrypted eviction in both handles without
                                            // altering the independently expected B digest.
                                            foreach (long offset in offsets) RandomAccess.Write(right, b.AsSpan((int)offset, 1), offset);
                                            Assert.Equal(8 * 1024 * 1024, projection.RetainedDirtyPageBytes);
                                            byte[] leftView = new byte[1], rightView = new byte[two.Length];
                                            Assert.Equal(1, RandomAccess.Read(left, leftView, offsets[0]));
                                            Assert.Equal(two.Length, RandomAccess.Read(right, rightView, 123));
                                            Assert.Equal(one, leftView);
                                            Assert.Equal(two, rightView);
                                            await CheckBeforeFirst();
                                            Assert.Equal(0, NativeSequentialFsync(left));
                                            await AfterFirst();
                                            Assert.Equal(two.Length, RandomAccess.Read(right, rightView, 123));
                                            Assert.Equal(two, rightView);
                                            Assert.Equal(0, NativeSequentialFsync(right));
                                        }
                                        Console.WriteLine("V8_DELTA_MULTI_NATIVE_TWO_OPEN_ISOLATED_FSYNC_CAP8");
                                    }
                                    else
                                    {
                                        ulong left = await projection.OpenExistingAsync(filename, true, false, false, login.Token);
                                        try
                                        {
                                            await Assert.ThrowsAsync<E2eeConflictException>(() => projection.OpenExistingAsync(filename, true, false, false, login.Token));
                                            ulong right = await projection.OpenExistingAsync(secondName, true, false, false, login.Token);
                                            try
                                            {
                                                await Assert.ThrowsAsync<E2eeConflictException>(() => projection.OpenAsync("third-slot.bin", false, false, false, login.Token));
                                                foreach (long offset in offsets) await projection.WriteAsync(left, one, offset, login.Token);
                                                await projection.WriteAsync(right, two, 123, login.Token);
                                                foreach (long offset in offsets) await projection.WriteAsync(right, b.AsMemory((int)offset, 1), offset, login.Token);
                                                Assert.Equal(8 * 1024 * 1024, projection.RetainedDirtyPageBytes);
                                                byte[] leftView = new byte[1], rightView = new byte[two.Length];
                                                Assert.Equal(1, await projection.ReadAsync(left, leftView, offsets[0], login.Token));
                                                Assert.Equal(two.Length, await projection.ReadAsync(right, rightView, 123, login.Token));
                                                Assert.Equal(one, leftView);
                                                Assert.Equal(two, rightView);
                                                await CheckBeforeFirst();
                                                await projection.FsyncAsync(left, login.Token);
                                                await AfterFirst();
                                                Assert.Equal(two.Length, await projection.ReadAsync(right, rightView, 123, login.Token));
                                                Assert.Equal(two, rightView);
                                                await projection.FsyncAsync(right, login.Token);
                                            }
                                            finally { await projection.ReleaseAsync(right); }
                                        }
                                        finally { await projection.ReleaseAsync(left); }
                                        Console.WriteLine("V8_DELTA_MULTI_MANAGED_TWO_OPEN_ISOLATED_FSYNC_CAP8");
                                    }
                                    await WaitNoHandlesAsync(() => projection.HasActiveHandle);
                                    two.CopyTo(b, 123);
                                    await Edit(filename, [(93L, three)], async () =>
                                    {
                                        await CheckOwner(filename, new(first.File, 3), SHA256.HashData(a));
                                        await CheckOwner(secondName, new(secondTarget.File, 3), SHA256.HashData(b));
                                    });
                                    three.CopyTo(a, 93);
                                    if (native)
                                    {
                                        using (var left = File.OpenRead(path)) Assert.Equal(SHA256.HashData(a), SHA256.HashData(left));
                                        await WaitNoHandlesAsync(() => projection.HasActiveHandle);
                                        using (var right = File.OpenRead(Path.Combine(mount, secondName))) Assert.Equal(SHA256.HashData(b), SHA256.HashData(right));
                                        await WaitNoHandlesAsync(() => projection.HasActiveHandle);
                                        Console.WriteLine("V8_DELTA_MULTI_NATIVE_SAME_MOUNT_A_B_A_G4_G3 CAP4");
                                    }
                                }
                                if (native) await RunKernelAsync(mount, () => LinuxE2eeFuseMountHost.RunV8OwnerForeground(projection), Sequence);
                                else await Sequence();
                            }, knownLengthCommunication: phrase, allowBoundedRandomReplacement: true,
                            allowPrivateDifferentialReplacement: true, allowVolumeDifferentialReplacement: true, requireKernel: native);
                    }
                    else
                    {
                        // Actual Windows HTTPS route uses the same scoped client,
                        // not a claim of a native Windows mount.
                        foreach (var step in new[] { (Name: filename, Scope: first, Data: a, Ordinals: new[] { 0, 1, 2, 3, 4 }),
                            (Name: secondName, Scope: secondTarget, Data: b, Ordinals: new[] { 0 }),
                            (Name: filename, Scope: new V8PinnedReadScope(first.File, 3), Data: a, Ordinals: new[] { 0 }) })
                        {
                            var entry = Assert.Single((await Listing()).Entries.Where(e => e.RelativePath == step.Name));
                            Assert.Equal(step.Scope, entry.FileScope);
                            if (step.Scope == first) foreach (long offset in offsets) a[(int)offset] = one[0];
                            else if (step.Scope == secondTarget) two.CopyTo(b, 123);
                            else three.CopyTo(a, 93);
                            Assert.Equal(new V8PinnedReadScope(step.Scope.File, step.Scope.ContentGeneration + 1),
                                await client.ReplacePrivateDifferentialOwnerFileAsync(session, entry,
                                    new(step.Scope.File, step.Scope.ContentGeneration + 1), Guid.NewGuid(), step.Data.Length,
                                    step.Ordinals, (ordinal, len, _) => ValueTask.FromResult(step.Data.AsSpan(ordinal * 1024 * 1024, len).ToArray()),
                                    group, phrase, login.Token, login.Token, fileScoped: true));
                        }
                    }
                    await CheckOwner(filename, new(first.File, 4), SHA256.HashData(a));
                    await CheckOwner(secondName, new(secondTarget.File, 3), SHA256.HashData(b));
                    Assert.True(wire.BeginDenied && wire.StageDenied && wire.FinalDenied);
                    if (OperatingSystem.IsLinux()) Assert.True(wire.OverlayDenied && wire.OverlayReadDenied);
                    Assert.True(wire.ExactStageReplay);
                    var cut = await Listing();
                    Assert.Equal(7, cut.CatalogRevision);
                    await using var db = Open();
                    var committed = await db.Set<V8DeltaAdmissionRecord>().AsNoTracking().ToArrayAsync();
                    Assert.Equal(3, committed.Length);
                    Assert.All(committed, x => Assert.True(x.Committed));
                    Assert.Equal(2, committed.Count(x => x.FileId == first.File.FileId));
                    Assert.Single(committed.Where(x => x.FileId == secondTarget.File.FileId));
                    Assert.Empty(await db.Set<V8DeltaDraftRecord>().ToArrayAsync());
                    await drain.StopAndDrainAsync(login.Token);
                    await Assert.ThrowsAsync<InvalidOperationException>(() => client.IsPrivateVolumeDifferentialAvailableAsync(session, volume, login.Token));
                    await Assert.ThrowsAsync<InvalidOperationException>(() => client.ReadPrivateDifferentialWriteCapabilityAsync(session, volume, login.Token, first.File));
                    Console.WriteLine("V8_DELTA_MULTI_SCOPED_CROSS_FILE_BEGIN_STAGE_FINAL_DENIED EXACT_RETRY");
                }
                finally { CryptographicOperations.ZeroMemory(group); }
            }
            var priorObjects = new LocalStorageProvider(Path.Combine(prior, V8QuiescedLocalPair.ObjectsDirectory));
            await using (var old = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>()
                .UseSqlite($"Data Source={Path.Combine(prior, V8QuiescedLocalPair.DatabaseFile)};Mode=ReadOnly;Pooling=False").Options))
                Assert.Equal(priorReport, await V8PairedSnapshotVerifier.VerifySignedNamespaceAsync(old, priorObjects,
                    new(deployment, volume, 1, 4), ownerPin, login.Token));
            string pair = Path.Combine(root.FullName, "two-file-final"), work = Path.Combine(root.FullName, "two-file-restored");
            var report = await CaptureStoppedPairAsync(pair, 7);
            Assert.Equal(report, await V8QuiescedLocalPair.CopyAsync(Path.Combine(pair, V8QuiescedLocalPair.DatabaseFile),
                Path.Combine(pair, V8QuiescedLocalPair.ObjectsDirectory), work, new(deployment, volume, 1, 7), ownerPin, login.Token));
            var objects = new LocalStorageProvider(Path.Combine(work, V8QuiescedLocalPair.ObjectsDirectory), enableImmutableCreate: true);
            await using var restored = BuildHttps(restoredDatabase: Path.Combine(work, V8QuiescedLocalPair.DatabaseFile), restoredReadObjects: objects);
            await restored.StartAsync();
            using var ownerClient = new CistaNasV8SigningIdentityClient(Origin(restored), await LoginAsync(restored, owner), TrustLoopback());
            var ownerSession = ownerClient.BindOwnerVolumes(Assert.IsType<V8OwnSigningIdentity>(await ownerClient.GetOwnAsync()), deployment, ownerPin);
            var ownerVolume = Assert.IsType<V8OwnOwnerVolume>(await ownerClient.ReadOwnOwnerVolumeAsync(ownerSession, volume));
            Assert.False(await ownerClient.IsPrivateVolumeDifferentialAvailableAsync(ownerSession, volume, login.Token));
            using var restoredGroup = V8OwnerPasswordBootstrap.Open(ownerVolume.Scope, ownerVolume.PasswordWrap, volumePass);
            byte[] restoredKey = restoredGroup.Borrow().ToArray();
            try
            {
                var ownerNames = Assert.IsType<V8VerifiedNamespace>(await ownerClient.ListVerifiedOwnerNamespaceAsync(ownerSession,
                    ownerEnrollment.Card, volume, 1, restoredKey, login.Token));
                using var recipientClient = new CistaNasV8SigningIdentityClient(Origin(restored), await LoginAsync(restored, receiver), TrustLoopback());
                var recipient = recipientClient.BindReceiverSlots(Assert.IsType<V8OwnSigningIdentity>(await recipientClient.GetOwnAsync()), deployment, recipientPin);
                var registered = Assert.IsType<V8ReceiverSlotRegistration>(await recipientClient.ReadReceiverSlotAsync(recipient, slot));
                var received = Assert.IsType<CistaNasV8SigningIdentityClient.V8ReceivedKey>(await recipientClient.ReadReceivedKeyAsync(recipient, expectedKey, registered, ownerPin));
                var recipientNames = Assert.IsType<V8VerifiedNamespace>(await recipientClient.ListVerifiedReceiverNamespaceAsync(recipient, received, slotPass, login.Token));
                Assert.Equal(2, ownerNames.Entries.Count);
                Assert.Equal(2, recipientNames.Entries.Count);
                foreach (var item in new[] { (Name: filename, Scope: new V8PinnedReadScope(first.File, 4), Data: a),
                    (Name: secondName, Scope: new V8PinnedReadScope(secondTarget.File, 3), Data: b) })
                {
                    var owned = Assert.Single(ownerNames.Entries.Where(e => e.RelativePath == item.Name));
                    var shared = Assert.Single(recipientNames.Entries.Where(e => e.RelativePath == item.Name));
                    Assert.Equal(item.Scope, owned.FileScope);
                    Assert.Equal(item.Scope, shared.FileScope);
                    using var ownerReader = await ownerClient.OpenVerifiedOwnerPinnedFileAsync(ownerSession, item.Scope, owned.VerifiedMetadata!, restoredKey, login.Token);
                    using var recipientReader = await recipientClient.OpenRecipientPinnedFileAsync(recipient, received, item.Scope, shared.VerifiedMetadata!, slotPass, login.Token);
                    byte[] hash = SHA256.HashData(item.Data);
                    Assert.Equal(hash, await ReaderHash(ownerReader));
                    Assert.Equal(hash, await ReaderHash(recipientReader));
                    Console.WriteLine($"V8_DELTA_MULTI_INDEPENDENT_OWNER_RECIPIENT_SHA {Convert.ToHexString(hash)} BYTES={item.Data.Length} G{item.Scope.ContentGeneration}");
                }
                if (native)
                    await WithNativeMountAsync(ownerClient, ownerSession, ownerVolume, ownerEnrollment.Card, filename, volumePass, login.Token,
                        (projection, mount, path) => RunKernelAsync(mount, () => LinuxE2eeFuseMountHost.RunV8OwnerForeground(projection), async () =>
                        {
                            using (var left = File.OpenRead(path)) Assert.Equal(SHA256.HashData(a), SHA256.HashData(left));
                            await WaitNoHandlesAsync(() => projection.HasActiveHandle);
                            using (var right = File.OpenRead(Path.Combine(mount, secondName))) Assert.Equal(SHA256.HashData(b), SHA256.HashData(right));
                            await WaitNoHandlesAsync(() => projection.HasActiveHandle);
                            Console.WriteLine("V8_DELTA_MULTI_NATIVE_INDEPENDENT_READONLY_A_B_SHA");
                        }), readOnly: true);
            }
            finally { CryptographicOperations.ZeroMemory(restoredKey); }
            async Task<byte[]> ReaderHash(V8PinnedFileReader reader)
            {
                using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                byte[] buffer = new byte[64 * 1024];
                try
                {
                    for (long at = 0; at < reader.Length;)
                    {
                        int count = await reader.ReadAsync(at, buffer, login.Token);
                        Assert.True(count > 0);
                        hash.AppendData(buffer.AsSpan(0, count));
                        at += count;
                    }
                    return hash.GetHashAndReset();
                }
                finally { CryptographicOperations.ZeroMemory(buffer); }
            }
        }

        async Task RunStandaloneCliMountAsync(Uri origin, bool writable, long bytes, bool write,
            bool normalReadOnly = false, string? relativeFile = null, byte[]? expectedSha = null,
            bool normalResolvedWriter = false, byte[]? randomPatch = null, long patchOffset = 0, byte[]? priorSha = null,
            string? reopenMount = null, bool normalWritableRecoveryProbe = false, bool crashRecoveryProbe = false, bool pendingCrashProbe = false)
        {
            string dll = Environment.GetEnvironmentVariable("CISTANAS_QA_SEQ_CLI_DLL")!;
            Assert.True(OperatingSystem.IsLinux() && Path.IsPathFullyQualified(dll) && File.Exists(dll));
            string mount = reopenMount ?? root.CreateSubdirectory("standalone-cli-mount-" + Guid.NewGuid().ToString("N")).FullName;
            // Only an immediate random fixture directory may ever be reused or detached.
            Assert.Equal(root.FullName, Path.GetDirectoryName(mount));
            Assert.StartsWith("standalone-cli-mount-", Path.GetFileName(mount), StringComparison.Ordinal);
            Assert.True(Directory.Exists(mount));
            File.SetUnixFileMode(mount, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            string trust = root.CreateSubdirectory("standalone-cli-trust-" + Guid.NewGuid().ToString("N")).FullName;
            string path = Path.Combine(mount, relativeFile ?? filename);
            Assert.False(normalReadOnly && (writable || write || expectedSha is null || relativeFile is null));
            Assert.False(crashRecoveryProbe && !normalWritableRecoveryProbe);
            Assert.False(pendingCrashProbe && !crashRecoveryProbe);
            Assert.False(normalWritableRecoveryProbe && (!writable || write || normalReadOnly || normalResolvedWriter
                || expectedSha is null || relativeFile is null || reopenMount is null));
            Assert.False(normalResolvedWriter && (!writable || !write || normalReadOnly || randomPatch is null || priorSha is null || expectedSha is null || relativeFile is null));
            string[] argv = ["dotnet", dll, normalResolvedWriter || normalWritableRecoveryProbe ? "--v8-owner-normal-read-write" : normalReadOnly ? "--v8-owner-normal-read-only" : writable ? "--v8-owner-read-write" : "--v8-owner",
                origin.AbsoluteUri, owner, deployment.ToString("D"), volume.ToString("D"), ownerPin.Fingerprint, mount];
            var spec = new System.Diagnostics.ProcessStartInfo("script")
            {
                RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false
            };
            foreach (string argument in new[] { "-q", "-e", "-f", "-E", "never", "-c",
                string.Join(" ", argv.Select(Quote)), "/dev/null" }) spec.ArgumentList.Add(argument);
            // Only this synthetic CLI process uses the public generated fixture
            // CA. The OS/user trust stores and TLS validation remain unchanged.
            spec.Environment["SSL_CERT_FILE"] = fixtureCa;
            spec.Environment["SSL_CERT_DIR"] = trust;
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(login.Token);
            deadline.CancelAfter(TimeSpan.FromSeconds(120));
            using var child = System.Diagnostics.Process.Start(spec) ?? throw new IOException("Could not launch standalone CLI fixture.");
            try
            {
                await PromptAsync("Account password: ", fixturePassword);
                await PromptAsync("V8 volume password: ", System.Text.Encoding.UTF8.GetString(volumePass));
                while (await MountToolAsync("mountpoint", "-q", mount) != 0)
                {
                    if (child.HasExited) throw new IOException($"Standalone CLI exited before mounting ({child.ExitCode}).");
                    await Task.Delay(50, deadline.Token);
                }
                if (write)
                {
                    var operation = Task.Run(async () =>
                    {
                        await using (var old = File.OpenRead(path))
                        using (var expected = new GeneratedBytes(4133))
                            Assert.Equal(priorSha ?? SHA256.HashData(expected), await SHA256.HashDataAsync(old, deadline.Token));
                        SafeFileHandle? handle = null;
                        for (int attempt = 0; handle is null; attempt++)
                        {
                            deadline.Token.ThrowIfCancellationRequested();
                            try { handle = File.OpenHandle(path, FileMode.Open, FileAccess.Write, FileShare.None); }
                            catch (IOException) when (attempt < 39) { await Task.Delay(25, deadline.Token); }
                        }
                        using (handle)
                        using (var input = new GeneratedBytes(bytes))
                        {
                            if (normalResolvedWriter)
                            {
                                RandomAccess.Write(handle, randomPatch!, patchOffset);
                                Assert.Equal(0, NativeSequentialFsync(handle));
                                return;
                            }
                            Assert.Equal(0, NativeSequentialFtruncate(handle, bytes));
                            byte[] part = new byte[64 * 1024];
                            try
                            {
                                for (long offset = 0; offset < bytes;)
                                {
                                    int n = (int)Math.Min(part.Length, bytes - offset);
                                    input.ReadExactly(part.AsSpan(0, n));
                                    RandomAccess.Write(handle, part.AsSpan(0, n), offset);
                                    offset += n;
                                }
                                Assert.Equal(0, NativeSequentialFsync(handle));
                            }
                            finally { CryptographicOperations.ZeroMemory(part); }
                        }
                    }, deadline.Token);
                    // The ordinary CLI discovered the exact sequential target,
                    // retains its unlocked group for this mount, and prompts
                    // for the communication secret only for this explicit save.
                    Task prompt = PromptAsync("V8 communication password: ", System.Text.Encoding.UTF8.GetString(phrase));
                    await Task.WhenAny(operation, prompt);
                    if (operation.IsCompleted && !prompt.IsCompleted)
                    {
                        await operation;
                        throw new IOException("The exact sequential CLI save did not prompt as expected.");
                    }
                    await prompt;
                    await operation.WaitAsync(deadline.Token);
                    if (normalResolvedWriter)
                    {
                        await using var loaded = File.OpenRead(path);
                        byte[] actual = await SHA256.HashDataAsync(loaded, deadline.Token);
                        Assert.Equal(expectedSha, actual);
                        Console.WriteLine($"V8_NORMAL_HTTPS_WRITER_NATIVE_CLI_G4_SHA {Convert.ToHexString(actual)} BYTES={bytes}");
                    }
                    else Console.WriteLine($"V8_SEQ_STANDALONE_CLI_WRITE_FSYNC BYTES={bytes}");
                }
                else
                {
                    await using var file = File.OpenRead(path);
                    Assert.Equal(bytes, file.Length);
                    byte[] actual = await SHA256.HashDataAsync(file, deadline.Token);
                    using var expected = new GeneratedBytes(bytes);
                    Assert.Equal(expectedSha ?? SHA256.HashData(expected), actual);
                    if (normalReadOnly)
                    {
                        var error = Record.Exception(() => { using var handle = File.OpenHandle(path, FileMode.Open, FileAccess.Write); });
                        Assert.True(error is UnauthorizedAccessException or IOException, "The normal read-only mount must reject write opens.");
                        Console.WriteLine($"V8_NORMAL_PROGRAM_NATIVE_CLI_READONLY_SHA {Convert.ToHexString(actual)} BYTES={bytes}");
                    }
                    else Console.WriteLine($"V8_SEQ_STANDALONE_CLI_RESTORE_SHA {Convert.ToHexString(actual)} BYTES={bytes}");
                }
                if (crashRecoveryProbe)
                {
                    // The first synthetic writer committed and detached normally. This fresh
                    // writable probe reopened and verified that committed SHA in the same directory.
                    // The second, separate crash probe holds an unconfirmed dirty write open.
                    // Kill only the synthetic process tree created immediately above.
                    SafeFileHandle? pendingHandle = null;
                    byte[]? pending = null;
                    try
                    {
                        if (pendingCrashProbe)
                        {
                            Assert.True(bytes >= 64);
                            pendingHandle = File.OpenHandle(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
                            pending = new byte[64];
                            Assert.Equal(pending.Length, await RandomAccess.ReadAsync(pendingHandle, pending, 0, deadline.Token));
                            for (int i = 0; i < pending.Length; i++) pending[i] ^= 0xFF;
                            // No fsync, explicit save/confirmation or close before killing.
                            await RandomAccess.WriteAsync(pendingHandle, pending, 0, deadline.Token);
                            byte[] observed = new byte[pending.Length];
                            try
                            {
                                Assert.Equal(observed.Length, await RandomAccess.ReadAsync(pendingHandle, observed, 0, deadline.Token));
                                Assert.Equal(pending, observed);
                            }
                            finally { CryptographicOperations.ZeroMemory(observed); }
                        }
                        Assert.True(MountListed());
                        child.Kill(entireProcessTree: true);
                        await child.WaitForExitAsync(deadline.Token);
                        Assert.True(child.HasExited);
                    }
                    finally
                    {
                        pendingHandle?.Dispose();
                        if (pending is not null) CryptographicOperations.ZeroMemory(pending);
                    }
                    bool stale = MountListed();
                    if (stale)
                        Assert.Equal(0, await MountToolAsync("fusermount3", "-u", mount));
                    Assert.False(MountListed());
                    Assert.Empty(Directory.EnumerateFileSystemEntries(mount));
                    // The still-running ordinary writer advertises writer mode, not a separate
                    // read-only server. Reopen the exact directory using that same verified
                    // normal writer mode and perform only a read of the full committed bytes.
                    await RunStandaloneCliMountAsync(origin, writable: true, bytes, write: false,
                        relativeFile: relativeFile, expectedSha: expectedSha,
                        reopenMount: mount, normalWritableRecoveryProbe: true);
                    Assert.False(MountListed());
                    if (pendingCrashProbe)
                        Console.WriteLine($"V8_R265_DEDICATED_FUSE_CRASH_UNCONFIRMED_WRITE COMMITTED_SHA={Convert.ToHexString(expectedSha!)} PENDING_BYTES_VISIBLE_TO_HANDLE=64 NO_EXPLICIT_FSYNC SAME_DIRECTORY_REOPENED STALE_MOUNT={stale}");
                    else
                    {
                        Console.WriteLine($"V8_R265_DEDICATED_FUSE_CRASH_COMMITTED_SHA={Convert.ToHexString(expectedSha!)} STALE_MOUNT={stale} SAME_DIRECTORY_REOPENED");
                        // Keep the committed crash probe separate. A second login
                        // window makes the dirty-handle case independent, without
                        // altering any product authentication rate limits.
                        await Task.Delay(TimeSpan.FromSeconds(61), login.Token);
                        await RunStandaloneCliMountAsync(origin, writable: true, bytes, write: false,
                            relativeFile: relativeFile, expectedSha: expectedSha, reopenMount: mount,
                            normalWritableRecoveryProbe: true, crashRecoveryProbe: true, pendingCrashProbe: true);
                        Assert.False(MountListed());
                    }
                }
                else
                {
                    Assert.Equal(0, await MountToolAsync("fusermount3", "-u", mount));
                    await child.WaitForExitAsync(deadline.Token);
                    Assert.Equal(0, child.ExitCode);
                    if (normalResolvedWriter && nativeCrashReopen)
                    {
                        // This dedicated extra login cycle must not consume the previous
                        // operations' stock 60-second authentication limiter window.
                        // Do not increase limits, suppress rejection or resend credentials.
                        await Task.Delay(TimeSpan.FromSeconds(61), deadline.Token);
                        await RunStandaloneCliMountAsync(origin, writable: true, bytes, write: false,
                            relativeFile: relativeFile, expectedSha: expectedSha, reopenMount: mount,
                            normalWritableRecoveryProbe: true, crashRecoveryProbe: true);
                    }
                }
            }
            finally
            {
                deadline.Cancel();
                if ((normalResolvedWriter && nativeCrashReopen) || reopenMount is not null
                    ? MountListed() : await MountToolAsync("mountpoint", "-q", mount) == 0)
                    await MountToolAsync("fusermount3", "-u", mount);
                if (!child.HasExited) { child.Kill(entireProcessTree: true); await child.WaitForExitAsync(); }
            }

            bool MountListed()
            {
                // mountpoint(1) may report an endpoint as inaccessible when its FUSE process
                // is dead. Inspect only the exact generated path in the kernel's mount list.
                string encoded = mount.Replace("\\", "\\134", StringComparison.Ordinal)
                    .Replace(" ", "\\040", StringComparison.Ordinal).Replace("\t", "\\011", StringComparison.Ordinal)
                    .Replace("\n", "\\012", StringComparison.Ordinal);
                return File.ReadLines("/proc/self/mountinfo").Any(line =>
                {
                    string[] fields = line.Split(' ');
                    return fields.Length > 4 && StringComparer.Ordinal.Equals(fields[4], encoded);
                });
            }

            async Task PromptAsync(string label, string secret)
            {
                var tail = new System.Text.StringBuilder();
                char[] one = new char[1];
                while (true)
                {
                    if (await child.StandardOutput.ReadAsync(one.AsMemory(), deadline.Token) == 0)
                    {
                        string observed = tail.ToString();
                        string failure = observed.Contains("ログイン試行が多すぎます", StringComparison.Ordinal) ? "authentication rate limit"
                            : observed.Contains("Verified normal V8 read mode was not advertised", StringComparison.Ordinal) ? "read profile refused"
                            : observed.Contains("Verified normal V8 writer mode was not advertised", StringComparison.Ordinal) ? "writer profile refused"
                            : observed.Contains("exact V8 owner volume is unavailable", StringComparison.Ordinal) ? "owner volume unavailable"
                            : "unclassified";
                        throw new IOException("The standalone CLI closed before its expected prompt: " + failure + ".");
                    }
                    tail.Append(one[0]);
                    if (tail.Length > 512) tail.Remove(0, tail.Length - 512);
                    if (tail.ToString().EndsWith(label, StringComparison.Ordinal)) break;
                }
                await child.StandardInput.WriteLineAsync(secret.AsMemory(), deadline.Token);
                await child.StandardInput.FlushAsync(deadline.Token);
            }

            static string Quote(string value) => "'" + value.Replace("'", "'\\''", StringComparison.Ordinal) + "'";
        }

        static X509Certificate2 CreateStandaloneCliCertificate(string caPath)
        {
            using var caKey = RSA.Create(2048);
            var caRequest = new CertificateRequest("CN=CistaNAS standalone CLI fixture CA", caKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            caRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            caRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(caRequest.PublicKey, false));
            var now = DateTimeOffset.UtcNow;
            using var ca = caRequest.CreateSelfSigned(now.AddMinutes(-2), now.AddMinutes(30));
            File.WriteAllText(caPath, ca.ExportCertificatePem());
            using var key = RSA.Create(2048);
            var leaf = new CertificateRequest("CN=127.0.0.1", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            var names = new SubjectAlternativeNameBuilder();
            names.AddIpAddress(IPAddress.Loopback);
            names.AddDnsName("localhost");
            leaf.CertificateExtensions.Add(names.Build());
            leaf.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            leaf.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            leaf.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.1") }, false));
            using var publicLeaf = leaf.Create(ca, now.AddMinutes(-1), now.AddMinutes(20), RandomNumberGenerator.GetBytes(16));
            using var linked = publicLeaf.CopyWithPrivateKey(key);
            byte[] pfx = linked.Export(X509ContentType.Pkcs12);
            try { return X509CertificateLoader.LoadPkcs12(pfx, string.Empty); }
            finally { CryptographicOperations.ZeroMemory(pfx); }
        }

        Task<V8PairedSnapshotReport> CaptureStoppedPairAsync(string directory, long revision)
            => V8QuiescedLocalPair.CopyAsync(sourceDatabasePath, Path.Combine(root.FullName, "objects"),
                directory, new(deployment, volume, 1, revision), ownerPin, login.Token, backupBudget);

        async Task VerifyClosedWriterAsync(WebApplication host, V8SequentialWriterDrain drain,
            V8PinnedReadScope target, long length, int receiptCount,
            CistaNasV8SigningIdentityClient ownerClient, V8OwnerVolumesSession ownerSession,
            V8OwnOwnerVolume state, byte[] group)
        {
            await drain.StopAndDrainAsync(login.Token);
            Assert.Null(drain.TryEnter());
            await Assert.ThrowsAsync<InvalidOperationException>(() => ownerClient.ReadPrivateNamedSequentialCapabilityAsync(
                ownerSession, volume, login.Token));
            Console.WriteLine($"V8_SEQ_PRIVATE_CAPABILITY_STOPPED G{target.ContentGeneration}");
            using var http = new HttpClient(TrustLoopback()) { BaseAddress = Origin(host), Timeout = TimeSpan.FromSeconds(45) };
            http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", await LoginAsync(host, owner));
            // The exact authorized owner can still read this committed target.
            using var read = await http.GetAsync(V8SequentialReplacementHttp.Route + "/current", login.Token);
            Assert.Equal(HttpStatusCode.OK, read.StatusCode);
            // A closed writer cannot enter a new begin operation even before
            // provider I/O. Do not create a reservation on the closed host.
            Guid newSave = Guid.NewGuid();
            using var declined = await http.PostAsJsonAsync(V8SequentialReplacementHttp.Route + "/begin",
                new V8SequentialReservation(target, newSave, length, V8SequentialSavePreparation.PlainChunkLimit), login.Token);
            Assert.Equal(HttpStatusCode.ServiceUnavailable, declined.StatusCode);
            Assert.True(declined.Headers.CacheControl?.NoStore);
            await using var check = Open();
            Assert.False(await check.Set<V8SequentialAdmissionRecord>().AnyAsync(a => a.SaveId == newSave));
            Assert.Equal(receiptCount, await check.Set<V8SaveOperationReceipt>().CountAsync());
            var committedProof = Assert.IsType<V8SequentialCommitIntent>(
                await new V8SequentialCommittedReadService(check).DescribeNamedOwnAsync(target, ownerPin));
            using var proofWrite = await http.PutAsJsonAsync($"/api/v8/owner/volumes/{volume:D}/files/{target.File.FileId:D}/owner-proof?epoch=1&generation={target.ContentGeneration}",
                committedProof.OwnerProof, login.Token);
            Assert.Equal(HttpStatusCode.ServiceUnavailable, proofWrite.StatusCode);
            Console.WriteLine($"V8_OWNER_PROOF_DRAIN GENERATION={target.ContentGeneration} PROOF_PUT=503");

            // The same host drain also fences the ordinary bounded save and
            // namespace bindings, not just the private sequential endpoint.
            long? cut = (await check.V8VolumeAuthorities.AsNoTracking().SingleAsync()).CatalogRevision;
            int admissions = await check.Set<V8UploadAdmissionRecord>().CountAsync();
            int names = await check.Set<V8NamespaceNodeRecord>().CountAsync();
            int descriptors = await check.Set<V8FileDescriptorRecord>().CountAsync();
            int sequential = await check.Set<V8SequentialAdmissionRecord>().CountAsync();
            int volumes = await check.V8VolumeAuthorities.CountAsync();
            string volumeRoute = $"/api/v8/owner/volumes/{volume:D}";
            using var closedInput = new MemoryStream(new byte[] { 7, 13, 19 }, writable: false);
            var draft = await ownerClient.PrepareNamedOwnerRootFileAsync(ownerSession, state,
                "stopped-write.bin", closedInput, closedInput.Length, volumePass, phrase, login.Token, chunkSize: 4096);
            string[] variants = ["saves", "signed-saves", "named-saves", "named-child-saves", "named-deeper-saves"];
            string[] capabilities = ["file-save-capability", "signed-file-save-capability", "named-file-save-capability",
                "named-child-file-save-capability", "named-deeper-file-save-capability"];
            for (int i = 0; i < variants.Length; i++)
            {
                using var head = new HttpRequestMessage(HttpMethod.Head, "/api/v8/owner/volumes/" + capabilities[i]);
                using var capability = await http.SendAsync(head, login.Token);
                Assert.Equal(HttpStatusCode.ServiceUnavailable, capability.StatusCode);
                Assert.False(capability.Headers.Contains("X-CistaNAS-V8-Owner-Save-Capability"));
                // The named variant carries the exact locally prepared signed
                // save body. Other route forms exercise the common pre-handler
                // lifecycle filter using the same synthetic request.
                string saveRoute = $"{volumeRoute}/files/{draft.File.FileId:D}/{variants[i]}/{draft.SaveId:D}";
                using var admission = await http.PutAsync(saveRoute + "/admission?epoch=1", draft.Admission(), login.Token);
                Assert.Equal(HttpStatusCode.ServiceUnavailable, admission.StatusCode);
                using var chunk = await http.PutAsync(saveRoute + "/chunks/0?epoch=1&sha256=" + draft.Digest(0),
                    draft.Chunk(0), login.Token);
                Assert.Equal(HttpStatusCode.ServiceUnavailable, chunk.StatusCode);
                using var commit = await http.PostAsync(saveRoute + "/commit?epoch=1", draft.Commit(), login.Token);
                Assert.Equal(HttpStatusCode.ServiceUnavailable, commit.StatusCode);
            }
            Guid node = Guid.NewGuid();
            var directory = V8NamespaceRecords.Seal("stopped-directory", group,
                new(deployment, volume, node, null, null, 1, 1, 0, node), ownerPin, phrase, ownerEnrollment.Salt, 1);
            foreach (string op in new[] { "root-directories", "root-child-directories", "root-renames", "root-unlinks" })
            {
                using var request = await http.PostAsJsonAsync(volumeRoute + "/namespace/" + op + "?epoch=1",
                    directory, login.Token);
                Assert.Equal(HttpStatusCode.ServiceUnavailable, request.StatusCode);
            }
            using var createVolume = await http.PutAsJsonAsync($"/api/v8/owner/volumes/{Guid.NewGuid():D}",
                new V8OwnerVolumeEndpoints.CreateOwnerVolume(state.PasswordWrap), login.Token);
            Assert.Equal(HttpStatusCode.ServiceUnavailable, createVolume.StatusCode);
            using var readVolume = await http.GetAsync(volumeRoute, login.Token);
            Assert.Equal(HttpStatusCode.OK, readVolume.StatusCode);

            // The already enabled control-plane binding also shares this host's
            // stop. Read-back remains available and no new consent, enrollment,
            // slot or delivery can be committed.
            using var enrollmentWrite = await http.PutAsJsonAsync("/api/v8/signing-identity", ownerEnrollment, login.Token);
            Assert.Equal(HttpStatusCode.ServiceUnavailable, enrollmentWrite.StatusCode);
            var enrolled = Assert.IsType<V8OwnSigningIdentity>(await ownerClient.GetOwnAsync());
            Assert.Equal(ownerPin.Fingerprint, enrolled.Enrollment!.Card.Fingerprint);
            using (var receiverHttp = new HttpClient(TrustLoopback()) { BaseAddress = Origin(host) })
            {
                receiverHttp.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", await LoginAsync(host, receiver));
                using var slotWrite = await receiverHttp.PostAsJsonAsync("/api/v8/receiver-slots", registration, login.Token);
                Assert.Equal(HttpStatusCode.ServiceUnavailable, slotWrite.StatusCode);
                using var slotRead = await receiverHttp.GetAsync("/api/v8/receiver-slots", login.Token);
                Assert.Equal(HttpStatusCode.OK, slotRead.StatusCode);
            }
            var shareTarget = Assert.IsType<CistaNasV8SigningIdentityClient.V8VerifiedShareTarget>(
                await ownerClient.ReadShareTargetAsync(ownerSession, slot, recipientPin));
            var stoppedDelivery = ownerClient.PreparePasswordOwnerDelivery(ownerSession, volume, state, shareTarget,
                volumePass, phrase, login.Token);
            using var delivery = await http.PutAsync(volumeRoute + $"/recipients/{slot:D}", stoppedDelivery.CreateContent(), login.Token);
            Assert.Equal(HttpStatusCode.ServiceUnavailable, delivery.StatusCode);
            using var consentBefore = await http.GetAsync(V8PasswordVaultConsentEndpoints.Path, login.Token);
            Assert.Equal(HttpStatusCode.OK, consentBefore.StatusCode);
            var consent = Assert.IsType<V8PasswordVaultConsentEndpoints.ConsentResponse>(
                await consentBefore.Content.ReadFromJsonAsync<V8PasswordVaultConsentEndpoints.ConsentResponse>(login.Token));
            Assert.False(consent.Enabled);
            using var consentWrite = await http.PutAsJsonAsync(V8PasswordVaultConsentEndpoints.Path,
                new V8PasswordVaultConsentEndpoints.ConsentUpdate(consent.Revision, true), login.Token);
            Assert.Equal(HttpStatusCode.ServiceUnavailable, consentWrite.StatusCode);
            using var envelope = new HttpRequestMessage(HttpMethod.Put,
                V8PasswordVaultEnvelopeEndpoints.Path + "?consentRevision=1&expectedRevision=0")
            {
                Content = new ByteArrayContent(new byte[16])
            };
            envelope.Content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
            envelope.Headers.Add("X-CistaNAS-Vault-Deployment", deployment.ToString("D"));
            envelope.Headers.Add("X-CistaNAS-Vault-Account", Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(owner)));
            using var envelopeWrite = await http.SendAsync(envelope, login.Token);
            Assert.Equal(HttpStatusCode.ServiceUnavailable, envelopeWrite.StatusCode);
            using var consentAfter = await http.GetAsync(V8PasswordVaultConsentEndpoints.Path, login.Token);
            Assert.Equal(HttpStatusCode.OK, consentAfter.StatusCode);
            Assert.Equal(consent, await consentAfter.Content.ReadFromJsonAsync<V8PasswordVaultConsentEndpoints.ConsentResponse>(login.Token));
            Console.WriteLine($"V8_CONTROL_SHARED_DRAIN GENERATION={target.ContentGeneration} ENROLLMENT=503 SLOT=503 DELIVERY=503 VAULT_CONSENT=503 ENVELOPE=503 READS_OK DEFAULT_OFF");
            var listing = Assert.IsType<V8VerifiedNamespace>(await ownerClient.ListVerifiedOwnerNamespaceAsync(
                ownerSession, ownerEnrollment.Card, volume, 1, group, login.Token));
            Assert.Equal(target, Assert.Single(listing.Entries).FileScope);
            await using var after = Open();
            Assert.Equal(cut, (await after.V8VolumeAuthorities.AsNoTracking().SingleAsync()).CatalogRevision);
            Assert.Equal(admissions, await after.Set<V8UploadAdmissionRecord>().CountAsync());
            Assert.Equal(names, await after.Set<V8NamespaceNodeRecord>().CountAsync());
            Assert.Equal(descriptors, await after.Set<V8FileDescriptorRecord>().CountAsync());
            Assert.Equal(sequential, await after.Set<V8SequentialAdmissionRecord>().CountAsync());
            Assert.Equal(volumes, await after.V8VolumeAuthorities.CountAsync());
            Assert.Equal(receiptCount, await after.Set<V8SaveOperationReceipt>().CountAsync());
            Console.WriteLine($"V8_OWNER_SHARED_DRAIN GENERATION={target.ContentGeneration} CAPABILITIES=5 SAVE_ROUTES=15 NAMESPACE=4 BOOTSTRAP=1 READS_OK UNCHANGED_CUT");
            Console.WriteLine($"V8_SEQ_WRITER_DRAIN_HTTPS GENERATION={target.ContentGeneration} READ=200 NEW_BEGIN=503 RECEIPTS={receiptCount}");
        }

        WebApplication BuildHttps(V8PinnedReadScope? namedTarget = null, bool enableSecondNamedReplacement = false,
            V8SequentialWriterDrain? writerDrain = null, IStorageProvider? sequentialObjects = null,
            string? restoredDatabase = null, IStorageProvider? restoredReadObjects = null,
            bool enableBoundedNamedHistory = false, bool volumeDifferential = false, bool volumeBootstrap = false, bool nestedHierarchy = false, bool fileMoves = false, bool fileUnlinks = false, bool directoryMutations = false, bool fileReplacements = false, bool namedInitialStream = false, bool namedInitialContinuation = false, bool volumeInitialContinuation = false, bool resolveStreams = false, bool normalResolvedWire = false)
        {
            bool restoredReadOnly = restoredDatabase is not null;
            if (restoredReadOnly != (restoredReadObjects is not null) || restoredReadOnly && (namedTarget is not null || volumeDifferential || volumeBootstrap || nestedHierarchy || namedInitialStream || namedInitialContinuation || volumeInitialContinuation || resolveStreams))
                throw new ArgumentException("Use only the detached working restore in the restored read host.");
            const string issuer = "sequential-commit-fixture";
            const string audience = "sequential-commit-loopback-client";
            var builder = WebApplication.CreateBuilder(new WebApplicationOptions { Args = [] });
            builder.Configuration["AllowedHosts"] = normalResolvedWire ? "127.0.0.1;localhost" : "127.0.0.1";
            builder.WebHost.ConfigureKestrel(o =>
            {
                o.Limits.MaxRequestBodySize = 2L * 1024 * 1024;
                o.Listen(IPAddress.Loopback, 0, l => l.UseHttps(cert!));
            });
            string path = restoredDatabase ?? sourceDatabasePath;
            var options = new CistaNasOptions
            {
                DataRoot = root.FullName,
                Database = new DatabaseOptions { Provider = "sqlite", ConnectionString = path },
            };
            options.V8.DeploymentId = deployment;
            options.Jwt.Issuer = issuer;
            options.Jwt.Audience = audience;
            options.Jwt.AccessTokenMinutes = largeSequential ? 20 : 5;
            options.V8.EnrollmentEnabled = true;
            options.V8.ReceiverSlotManagementEnabled = true;
            options.V8.PasswordVaultEnabled = true;
            builder.Services.AddSingleton(Microsoft.Extensions.Options.Options.Create(options));
            builder.Services.AddSingleton(new JwtSigningKey(jwtKey));
            builder.Services.AddCistaNasServices(options);
            builder.Services.AddScoped<V8VolumeBootstrap>();
            builder.Services.AddScoped<V8SigningIdentityRegistry>();
            builder.Services.AddScoped<V8VolumeSlotRegistry>();
            builder.Services.AddScoped<V8SignedAttachmentService>();
            builder.Services.ConfigureDbContext<AppDbContext>(o =>
            {
                o.UseSqlite(new SqliteConnectionStringBuilder { DataSource = path, Pooling = false }.ToString(),
                    sqlite => sqlite.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite"));
                if (sqliteCommitDisconnect is not null && restoredDatabase is null)
                    o.AddInterceptors(sqliteCommitDisconnect);
                if (dbFullFault is not null && restoredDatabase is null)
                    o.AddInterceptors(dbFullFault, dbFullFault.TransactionObserver);
            });
            builder.Services.AddDataProtection().UseEphemeralDataProtectionProvider();
            builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer(o =>
            {
                o.TokenValidationParameters = new TokenValidationParameters
                {
                    ValidIssuer = issuer, ValidAudience = audience, IssuerSigningKey = new SymmetricSecurityKey(jwtKey),
                    ValidateIssuer = true, ValidateAudience = true, ValidateIssuerSigningKey = true,
                    ValidateLifetime = true, NameClaimType = ClaimTypes.Name,
                };
            });
            builder.Services.AddAuthorization();
            builder.Services.AddRateLimiter(o =>
            {
                o.AddPolicy("api", _ => RateLimitPartition.GetNoLimiter("fixture"));
                o.AddPolicy("auth", _ => RateLimitPartition.GetNoLimiter("fixture-auth"));
                o.AddPolicy("v8-transfer", context => RateLimitPartition.GetTokenBucketLimiter(
                    context.Connection.RemoteIpAddress?.ToString() ?? "fixture", _ => new TokenBucketRateLimiterOptions
                    { TokenLimit = 128, TokensPerPeriod = 32, ReplenishmentPeriod = TimeSpan.FromMilliseconds(250), AutoReplenishment = true, QueueLimit = 32 }));
            });
            var app = builder.Build();
            app.UseRouting();
            app.UseAuthentication();
            app.UseAuthorization();
            app.UseRateLimiter();
            if (restoredReadOnly) ApiEndpoints.MapLogin(app.MapGroup("/api/v1"));
            else app.MapCistaNasApi(app.MapGroup("/api/v1"));
            var sharedDrain = writerDrain ?? new V8SequentialWriterDrain();
            if (restoredReadOnly) sharedDrain.StopAccepting();
            app.MapV8SigningIdentity(deployment, readOnly: restoredReadOnly || normalResolvedWire, writerDrain: sharedDrain, normalResolvedWriter: normalResolvedWire);
            app.MapV8OwnerVolumes(deployment, readOnly: restoredReadOnly || normalResolvedWire, writerDrain: sharedDrain, normalResolvedWriter: normalResolvedWire);
            app.MapV8ReceiverSlots(deployment, sharedDrain, readOnly: normalResolvedWire);
            app.MapV8SlotDelivery(deployment, sharedDrain, readOnly: normalResolvedWire);
            if (!normalResolvedWire) app.MapConfiguredV8PasswordVault(options.V8, sharedDrain);
            app.MapV8NamespaceReads(deployment, restoredReadObjects ?? storage);
            app.MapV8PinnedFileReads(deployment, restoredReadObjects ?? storage, writerDrain: sharedDrain);
            if (!restoredReadOnly) app.MapV8NamedAdmittedFileWrites(deployment, storage, sharedDrain);
            if (!restoredReadOnly && (native || writerDrain is not null))
                app.MapV8SignedAdmittedFileWrites(deployment, storage, sharedDrain);
            if (writerDrain is not null)
            {
                // Explicit isolated mappings of all currently supported owner
                // save and namespace variants; normal Program remains untouched.
                app.MapV8AdmittedFileWrites(deployment, storage, sharedDrain);
                app.MapV8NamedChildAdmittedFileWrites(deployment, storage, sharedDrain);
                app.MapV8NamedDeeperAdmittedFileWrites(deployment, storage, sharedDrain);
                app.MapV8NamespaceDirectories(deployment, sharedDrain);
                app.MapV8NamespaceChildDirectories(deployment, sharedDrain);
                if (nestedHierarchy)
                {
                    app.MapV8NamespaceNestedDirectories(deployment, sharedDrain);
                    app.MapV8NamedNestedAdmittedFileWrites(deployment, storage, sharedDrain);
                }
                app.MapV8NamespaceRenames(deployment, sharedDrain);
                if (fileMoves) app.MapV8NamespaceFileMoves(deployment, sharedDrain);
                if (fileUnlinks) app.MapV8NamespaceFileUnlinks(deployment, sharedDrain);
                if (fileReplacements) app.MapV8NamespaceFileReplacements(deployment, sharedDrain);
                if (directoryMutations) app.MapV8DirectoryMutations(deployment, sharedDrain);
                app.MapV8NamespaceUnlinks(deployment, sharedDrain);
            }
            if (namedInitialStream)
                app.MapPrivateVolumeNamedSequentialInitial(new(deployment, volume, owner, 8, 1), ownerPin, Open,
                    sequentialObjects ?? storage, explicitlyEnabled: true, writerDrain: sharedDrain,
                    writeLimits: multiInitial || initialMultiOverlay ? new V8SequentialWriteLimits(V8SequentialSavePreparation.MaxPlainLength,
                        64L * 1024 * 1024, maxStreamedInitialRoots: 2) : null,
                    initialOverlayLimits: initialOverlay ? new V8InitialOverlayWriteLimits(
                        V8SequentialSavePreparation.MaxPlainLength, 16, initialMultiOverlay ? 128L * 1024 * 1024 : 64L * 1024 * 1024,
                        maxDrafts: initialMultiOverlay ? 2 : 1) : null);
            if (volumeBootstrap)
                app.MapPrivateVolumeNamedSequentialBootstrap(new(deployment, volume, owner, 8, 1), ownerPin, Open,
                    sequentialObjects ?? storage, explicitlyEnabled: true, writerDrain: sharedDrain,
                    writeLimits: new V8SequentialWriteLimits(V8SequentialSavePreparation.MaxPlainLength,
                        V8SequentialStagingService.MaxReservedBytesPerVolume, maxInitialNamedRoots: 4));
            if (resolveStreams)
            {
                if (!normalResolvedWire) app.MapPrivateResolvedSequentialStreams(deployment, Open, sequentialObjects ?? storage, explicitlyEnabled: true,
                    writerDrain: sharedDrain, initialOverlayLimits: new V8InitialOverlayWriteLimits(
                        V8SequentialSavePreparation.MaxPlainLength, 16, 64L * 1024 * 1024));
                app.MapNormalResolvedSequentialStreams(deployment, Open, sequentialObjects ?? storage, explicitlyEnabled: true,
                    writerDrain: sharedDrain, writeLimits: finalByteLimits, initialOverlayLimits: new V8InitialOverlayWriteLimits(
                        V8SequentialSavePreparation.MaxPlainLength, 16, 64L * 1024 * 1024));
            }
            if (volumeInitialContinuation)
                app.MapPrivateVolumeNamedInitialStreamContinuation(new(deployment, volume, owner, 8, 1), ownerPin, Open,
                    sequentialObjects ?? storage, explicitlyEnabled: true, writerDrain: sharedDrain,
                    writeLimits: initialMultiOverlay ? new V8SequentialWriteLimits(V8SequentialSavePreparation.MaxPlainLength,
                        64L * 1024 * 1024, maxStreamedInitialRoots: 2) : null);
            if (volumeDifferential && resolveStreams)
            {
                if (!normalResolvedWire) app.MapPrivateResolvedDifferentialReplacement(deployment, Open, sequentialObjects ?? storage,
                    explicitlyEnabled: true, writerDrain: sharedDrain,
                    writeLimits: new V8DeltaWriteLimits(V8DeltaSavePreparation.MaxLength, V8DeltaSavePreparation.DefaultRetainedManifestRows, 8));
                app.MapNormalResolvedDifferentialReplacement(deployment, Open, sequentialObjects ?? storage,
                    explicitlyEnabled: true, writerDrain: sharedDrain,
                    writeLimits: new V8DeltaWriteLimits(V8DeltaSavePreparation.MaxLength, V8DeltaSavePreparation.DefaultRetainedManifestRows, 8));
            }
            else if (volumeDifferential)
                app.MapPrivateVolumeDifferentialReplacement(new(deployment, volume, owner, 8, 1),
                    ownerPin, Open, sequentialObjects ?? storage, explicitlyEnabled: true, writerDrain: sharedDrain,
                    writeLimits: new V8DeltaWriteLimits(V8DeltaSavePreparation.MaxLength, V8DeltaSavePreparation.DefaultRetainedManifestRows, 8));
            else if ((deltaSecond || largeDifferential) && namedTarget is { ContentGeneration: >= 3 })
                app.MapPrivateNamedDifferentialReplacement(namedTarget.File, ownerPin, Open, sequentialObjects ?? storage,
                    explicitlyEnabled: true, writerDrain: sharedDrain, writeLimits: largeDifferential ? largeDeltaLimits : null);
            else if (namedInitialContinuation && namedTarget is not null)
                app.MapPrivateNamedInitialStreamContinuation(namedTarget, ownerPin, Open, sequentialObjects ?? storage, explicitlyEnabled: true, writerDrain: sharedDrain,
                    writeLimits: multiInitial || initialMultiOverlay ? new V8SequentialWriteLimits(V8SequentialSavePreparation.MaxPlainLength,
                        64L * 1024 * 1024, maxStreamedInitialRoots: 2) : null);
            else if (namedTarget is not null)
                app.MapPrivateNamedSequentialReplacement(namedTarget, ownerPin, Open, sequentialObjects ?? storage, explicitlyEnabled: true,
                    enableSecondNamedReplacement: enableSecondNamedReplacement, writerDrain: sharedDrain,
                    enableBoundedNamedHistory: enableBoundedNamedHistory, writeLimits: largeSequential ? largeLimits : null);
            return app;
        }

        HttpClientHandler TrustLoopback() => new()
        {
            AllowAutoRedirect = false, UseCookies = false, UseProxy = false,
            ServerCertificateCustomValidationCallback = (_, peer, _, errors) =>
                peer is not null && (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) == SslPolicyErrors.None
                && CryptographicOperations.FixedTimeEquals(
                    peer.GetCertHash(HashAlgorithmName.SHA256), cert!.GetCertHash(HashAlgorithmName.SHA256))
        };

        async Task<string> LoginAsync(WebApplication app, string username)
        {
            var origin = Origin(app);
            Assert.Equal("https", origin.Scheme);
            Assert.Equal("127.0.0.1", origin.Host);
            using var client = new HttpClient(TrustLoopback()) { BaseAddress = origin, Timeout = TimeSpan.FromSeconds(45) };
            using var response = await client.PostAsJsonAsync("/api/v1/auth/login", new LoginRequest(username, fixturePassword));
            response.EnsureSuccessStatusCode();
            return Assert.IsType<LoginResponse>(await response.Content.ReadFromJsonAsync<LoginResponse>()).AccessToken;
        }

        AppDbContext Open()
        {
            var sqliteConnection = new SqliteConnectionStringBuilder
            {
                DataSource = sourceDatabasePath, Pooling = false,
                Mode = sqliteReadOnlyFault?.Active == true ? SqliteOpenMode.ReadOnly : SqliteOpenMode.ReadWriteCreate,
                // Only the disposable lock-fault profile shortens the actual provider's busy timeout.
                DefaultTimeout = sqliteLockFault?.Active == true ? 1 : 30
            };
            var options = new DbContextOptionsBuilder<AppDbContext>()
                .UseSqlite(sqliteConnection.ToString(), sqlite => sqlite.MigrationsAssembly("CistaNAS.Web.Migrations.Sqlite"));
            // Normal resolved writer endpoints use this explicit database factory, not DI.
            if (sqliteCommitDisconnect is not null) options.AddInterceptors(sqliteCommitDisconnect);
            if (dbFullFault is not null) options.AddInterceptors(dbFullFault, dbFullFault.TransactionObserver);
            return new AppDbContext(options.Options);
        }

    }

    private static Uri Origin(WebApplication server) =>
        new(Assert.Single(server.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses));

    private static X509Certificate2 CreateHttpsCertificate()
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=127.0.0.1", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        names.AddIpAddress(IPAddress.Loopback);
        // Fixture-only hostname qualification; keep exact certificate pin and
        // normal hostname validation instead of accepting a name mismatch.
        names.AddDnsName("localhost");
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.1") }, false));
        using var generated = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(20));
        byte[] pfx = generated.Export(X509ContentType.Pkcs12);
        try
        {
            return X509CertificateLoader.LoadPkcs12(pfx, string.Empty, OperatingSystem.IsWindows()
                ? X509KeyStorageFlags.UserKeySet : X509KeyStorageFlags.DefaultKeySet);
        }
        finally { CryptographicOperations.ZeroMemory(pfx); }
    }


    private sealed class CountOrdinaryOwnerBodyGets(HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        internal int Gets, CompactDescriptors;
        internal bool CorruptNextDescriptor;
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (request.Method == HttpMethod.Get && request.RequestUri?.AbsolutePath.Contains("/chunks/", StringComparison.Ordinal) == true)
                Gets++;
            var response = await base.SendAsync(request, ct);
            if (request.Headers.Accept.Any(a => a.MediaType == V8CompactPinnedWire.MediaType) && response.IsSuccessStatusCode)
            {
                Assert.Equal(V8CompactPinnedWire.MediaType, response.Content.Headers.ContentType?.MediaType);
                Assert.True(response.Headers.CacheControl?.NoStore);
                Assert.InRange(response.Content.Headers.ContentLength!.Value, 1L, (long)V8CompactPinnedWire.MaxBytes);
                CompactDescriptors++;
                if (CorruptNextDescriptor)
                {
                    CorruptNextDescriptor = false;
                    var body = await response.Content.ReadAsByteArrayAsync(ct);
                    body[^1] ^= 1; // Valid frame, wrong ordered digest.
                    response.Content.Dispose();
                    response.Content = new ByteArrayContent(body);
                    response.Content.Headers.ContentType = new(V8CompactPinnedWire.MediaType);
                }
            }
            return response;
        }
    }

    private sealed class ScopedBootstrapProbe(HttpMessageHandler inner, Guid first, Guid wrongFile) : DelegatingHandler(inner)
    {
        internal bool BeginDenied, StageDenied, FinalDenied, ExactStageReplay, ExactFinalReplay;
        private (string Path, string Hash)? stageReplay, finalReplay;
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            string prefix = V8SequentialReplacementHttp.Route + V8PrivateDifferentialHttp.FilePath(first);
            string path = request.RequestUri!.AbsolutePath;
            if (request.Method != HttpMethod.Post || !path.StartsWith(prefix + "/", StringComparison.Ordinal))
                return await base.SendAsync(request, ct);
            string suffix = path[prefix.Length..];
            bool begin = suffix == "/begin" && !BeginDenied;
            bool stage = suffix.StartsWith("/stage/", StringComparison.Ordinal);
            bool final = suffix == "/final-compact";
            byte[] body = await request.Content!.ReadAsByteArrayAsync(ct);
            string hash = Convert.ToHexString(SHA256.HashData(body));
            if (begin || stage && !StageDenied || final && !FinalDenied)
            {
                var wrong = new UriBuilder(request.RequestUri) { Path = V8SequentialReplacementHttp.Route + V8PrivateDifferentialHttp.FilePath(wrongFile) + suffix };
                using var probe = new HttpRequestMessage(HttpMethod.Post, wrong.Uri);
                foreach (var h in request.Headers) probe.Headers.TryAddWithoutValidation(h.Key, h.Value);
                probe.Content = new ByteArrayContent(body);
                foreach (var h in request.Content.Headers) probe.Content.Headers.TryAddWithoutValidation(h.Key, h.Value);
                using var refused = await base.SendAsync(probe, ct);
                Assert.Equal(HttpStatusCode.NotFound, refused.StatusCode);
                Assert.True(refused.Headers.CacheControl?.NoStore);
                if (begin) BeginDenied = true;
                if (stage) StageDenied = true;
                if (final) FinalDenied = true;
            }
            var response = await base.SendAsync(request, ct);
            if (response.IsSuccessStatusCode && stage)
            {
                if (stageReplay is null)
                {
                    stageReplay = (path, hash);
                    response.Dispose();
                    throw new HttpRequestException(HttpRequestError.ResponseEnded, "Synthetic lost scoped bootstrap stage response.");
                }
                if (!ExactStageReplay) { Assert.Equal(stageReplay.Value, (path, hash)); ExactStageReplay = true; }
            }
            if (response.IsSuccessStatusCode && final)
            {
                if (finalReplay is null)
                {
                    finalReplay = (path, hash);
                    response.Dispose();
                    throw new HttpRequestException(HttpRequestError.ResponseEnded, "Synthetic lost scoped bootstrap final response.");
                }
                if (!ExactFinalReplay) { Assert.Equal(finalReplay.Value, (path, hash)); ExactFinalReplay = true; }
            }
            return response;
        }
    }

    private sealed class ScopedDifferentialProbe(HttpMessageHandler inner, Guid first, Guid second) : DelegatingHandler(inner)
    {
        internal bool BeginDenied, StageDenied, FinalDenied, OverlayDenied, OverlayReadDenied, ExactStageReplay;
        private (string Path, string Hash)? lostStage;
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            string prefix = V8PrivateDifferentialHttp.Route + V8PrivateDifferentialHttp.FilePath(first);
            string path = request.RequestUri!.AbsolutePath;
            if (request.Method != HttpMethod.Post || !path.StartsWith(prefix + "/", StringComparison.Ordinal))
                return await base.SendAsync(request, ct);
            string suffix = path[prefix.Length..];
            bool begin = suffix == "/draft/begin" && !BeginDenied;
            bool stage = suffix.StartsWith("/draft/stage/", StringComparison.Ordinal) && !StageDenied;
            bool final = suffix == "/draft/final-compact" && !FinalDenied;
            bool overlay = suffix.StartsWith("/overlay/", StringComparison.Ordinal) && !OverlayDenied;
            if (begin || stage || final || overlay)
            {
                byte[] payload = await request.Content!.ReadAsByteArrayAsync(ct);
                var wrong = new UriBuilder(request.RequestUri) { Path = V8PrivateDifferentialHttp.Route + V8PrivateDifferentialHttp.FilePath(second) + suffix };
                using var probe = new HttpRequestMessage(request.Method, wrong.Uri);
                foreach (var h in request.Headers) probe.Headers.TryAddWithoutValidation(h.Key, h.Value);
                probe.Content = new ByteArrayContent(payload);
                foreach (var h in request.Content.Headers) probe.Content.Headers.TryAddWithoutValidation(h.Key, h.Value);
                using var refused = await base.SendAsync(probe, ct);
                Assert.Equal(begin || final ? HttpStatusCode.NotFound : HttpStatusCode.Conflict, refused.StatusCode);
                Assert.True(refused.Headers.CacheControl?.NoStore);
                if (begin) BeginDenied = true;
                if (stage) StageDenied = true;
                if (final) FinalDenied = true;
                if (overlay) OverlayDenied = true;
            }
            var response = await base.SendAsync(request, ct);
            if (response.IsSuccessStatusCode && overlay)
            {
                var wrong = new UriBuilder(request.RequestUri) { Path = V8PrivateDifferentialHttp.Route + V8PrivateDifferentialHttp.FilePath(second) + suffix };
                using var probe = new HttpRequestMessage(HttpMethod.Get, wrong.Uri);
                foreach (var h in request.Headers) probe.Headers.TryAddWithoutValidation(h.Key, h.Value);
                using var refused = await base.SendAsync(probe, ct);
                Assert.Equal(HttpStatusCode.Conflict, refused.StatusCode);
                Assert.True(refused.Headers.CacheControl?.NoStore);
                OverlayReadDenied = true;
            }
            if (response.IsSuccessStatusCode && suffix.StartsWith("/draft/stage/", StringComparison.Ordinal))
            {
                string hash = Assert.Single(request.Headers.GetValues(V8PrivateDifferentialHttp.HashHeader));
                if (lostStage is null)
                {
                    lostStage = (path, hash);
                    response.Dispose();
                    throw new HttpRequestException(HttpRequestError.ResponseEnded, "Synthetic lost scoped stage response.");
                }
                if (!ExactStageReplay)
                {
                    Assert.Equal(lostStage.Value, (path, hash));
                    ExactStageReplay = true;
                }
            }
            return response;
        }
    }

    private static async Task VerifySqliteReplayHistoryAsync(AppDbContext db, IStorageProvider currentObjects,
        IStorageProvider historyObjects, IReadOnlySet<string> historyKeys, IStorageProvider live, V8PinnedReadScope scope,
        Guid save, V8SlotSignerPin pin, V8ContactIdentityCard card, byte[] group, byte[] expectedG1, byte[] expectedG2, CancellationToken ct)
    {
        Assert.Equal(3L, scope.ContentGeneration);
        var f = scope.File;
        var canonical = await db.Set<V8FileDescriptorRecord>().AsNoTracking()
            .SingleAsync(r => r.DeploymentId == f.DeploymentId && r.VolumeId == f.VolumeId && r.FileId == f.FileId, ct);
        Assert.True(V8InitialNameLineage.TryRead(canonical, out var initial));
        var g1 = Assert.IsType<V8SequentialCommitIntent>(await V8RetainedInitialStreamProof.ReadAsync(db, f, initial!, pin, card, ct));
        var delta = Assert.IsType<V8DeltaCommitted>(await V8DeltaCommittedStore.DescribeNamedOwnForAccountAsync(db, scope, pin.UserId, ct));
        var anchor = Assert.Single(await db.Set<V8DeltaAdmissionRecord>().AsNoTracking().Where(r =>
            r.DeploymentId == f.DeploymentId && r.VolumeId == f.VolumeId && r.FileId == f.FileId && r.Committed).ToArrayAsync(ct));
        Assert.Equal(save, anchor.BaselineSaveId);
        var prior = Assert.Single(await db.Set<V8SequentialAdmissionRecord>().AsNoTracking().Where(r =>
            r.DeploymentId == f.DeploymentId && r.VolumeId == f.VolumeId && r.FileId == f.FileId && r.SaveId == save).ToArrayAsync(ct));
        Assert.Equal(1L, prior.ExpectedGeneration);
        var rows = await db.Set<V8SequentialOrdinalRecord>().AsNoTracking().Where(r =>
            r.DeploymentId == f.DeploymentId && r.VolumeId == f.VolumeId && r.FileId == f.FileId && r.SaveId == save)
            .OrderBy(r => r.Ordinal).ToArrayAsync(ct);
        Assert.Equal(E2eeCrypto.ComputeChunkCount(expectedG2.LongLength, 1048576), rows.Length);
        var receipt = Assert.Single(await db.Set<V8SaveOperationReceipt>().AsNoTracking().Where(r =>
            r.DeploymentId == f.DeploymentId && r.VolumeId == f.VolumeId && r.FileId == f.FileId && r.SaveId == save).ToArrayAsync(ct));
        Assert.Equal(2L, receipt.CompletedGeneration);
        var g2 = new V8SequentialReservation(new(f, 2), prior.SaveId, prior.ExpectedPlaintextLength, 1048576);
        await Verify(g1.Reservation, g1.EncryptedMetadata, g1.Dek, g1.Objects, expectedG1, 1);
        await Verify(g2, anchor.BaselineEncryptedMetadata, delta.Intent.Dek,
            rows.Select(r => new V8SequentialObject(r.Ordinal, r.CiphertextLength, Convert.ToHexString(r.CiphertextSha256))).ToArray(), expectedG2, 2);
        string prefix = FormattableString.Invariant($"v8/sequential-objects/{f.DeploymentId:N}/{f.VolumeId:N}/{f.FileId:N}/{f.KeyEpoch}/{save:N}/");
        Assert.Equal(rows.Select(r => V8SequentialStagingService.ObjectKey(g2, r.Ordinal)).Order(StringComparer.Ordinal).ToArray(),
            (await live.ListAsync(null, ct)).Where(k => k.StartsWith(prefix, StringComparison.Ordinal)).Order(StringComparer.Ordinal).ToArray());
        Console.WriteLine($"V8_RISK_SQLITE_REPLAY_RESTORED EXACT_G2_RECEIPT=1 EXACT_G2_OBJECTS={rows.Length} RETAINED_G1_G2");
        async Task Verify(V8SequentialReservation reservation, byte[] metadata, V8FileDekRecord dek,
            IReadOnlyList<V8SequentialObject> objects, byte[] expected, int generation)
        {
            var layout = V8ReadManifestCommitment.OpenVerifiedLayout(reservation.Target, metadata, dek, group,
                objects.Select(c => new V8PinnedChunkMetadata(c.Ordinal, 0, c.CiphertextSha256)).ToArray());
            using var reader = V8PinnedFileReader.Open(reservation.Target, layout, group, async (request, destination, token) =>
            {
                string key = V8SequentialStagingService.ObjectKey(reservation, request.Ordinal);
                var provider = historyKeys.Contains(key) ? historyObjects : currentObjects;
                byte[] body = Assert.IsType<byte[]>(await provider.ReadAsync(key, token));
                body.AsSpan().CopyTo(destination.Span); return new(request, body.Length);
            }, ct);
            Assert.Equal(expected.LongLength, reader.Length);
            byte[] actual = new byte[expected.Length];
            for (int offset = 0; offset < actual.Length;)
            {
                int read = await reader.ReadAsync(offset, actual.AsMemory(offset), ct);
                Assert.InRange(read, 1, actual.Length - offset); offset += read;
            }
            Assert.Equal(expected, actual);
            Console.WriteLine($"V8_RISK_SQLITE_REPLAY_RESTORED_G{generation} BYTES={actual.Length} SHA={Convert.ToHexString(SHA256.HashData(actual))}");
        }
    }

    // Reuse the same real-request fault sequence as the hosted PG/Seaweed
    // qualification, with an independently opened SQLite context.
    // Actual isolated SQLite connection closure at the exact receipt-bearing
    // transaction's commit boundary. It is not a fake response or a commit skip.
    private sealed class SqliteCommitConnectionDisconnect(bool afterCommit) : DbTransactionInterceptor
    {
        private readonly object gate = new();
        private Guid target;
        private bool fired;
        internal void Arm(Guid save)
        {
            lock (gate) { Assert.Equal(Guid.Empty, target); Assert.False(fired); Assert.NotEqual(Guid.Empty, save); target = save; }
        }
        internal bool Fired { get { lock (gate) return fired; } }
        internal bool AfterCommit => afterCommit;
        private bool Take(DbContext? context)
        {
            lock (gate)
            {
                if (target == Guid.Empty || fired || context is not AppDbContext db
                    || !db.ChangeTracker.Entries<V8SaveOperationReceipt>().Any(r =>
                        r.Entity.SaveId == target && r.Entity.ExpectedGeneration == 1 && r.Entity.CompletedGeneration == 2)) return false;
                fired = true;
                return true;
            }
        }
        public override async ValueTask<InterceptionResult> TransactionCommittingAsync(DbTransaction transaction,
            TransactionEventData eventData, InterceptionResult result, CancellationToken cancellationToken = default)
        {
            if (!afterCommit && Take(eventData.Context))
            {
                var connection = Assert.IsType<SqliteConnection>(transaction.Connection);
                Assert.Equal(ConnectionState.Open, connection.State);
                await connection.CloseAsync();
                Assert.Equal(ConnectionState.Closed, connection.State);
                // The real transaction cannot now commit. Do not replace the result with success.
            }
            return result;
        }

        public override async Task TransactionCommittedAsync(DbTransaction transaction, TransactionEndEventData eventData,
            CancellationToken cancellationToken = default)
        {
            if (!afterCommit || !Take(eventData.Context)) return;
            // This callback occurs only after the SQLite provider actually
            // committed. Close the original connection before the application
            // can return the receipt, then signal transport failure.
            var db = Assert.IsType<AppDbContext>(eventData.Context);
            var connection = Assert.IsType<SqliteConnection>(db.Database.GetDbConnection());
            Assert.Equal(ConnectionState.Open, connection.State);
            await connection.CloseAsync();
            Assert.Equal(ConnectionState.Closed, connection.State);
            throw new IOException("Isolated fixture lost the DB connection after successful commit.");
        }
    }

    // Fill only the dedicated, hosted-only bounded SQLite filesystem. The
    // immutable ciphertext body provider remains on a separate filesystem.
    private sealed class SqliteDbFullFault : DbCommandInterceptor
    {
        private readonly string root;
        private readonly string filler;
        private int active, errors;
        internal string DatabasePath => Path.Combine(root, "src.sqlite");
        internal int Errors => Volatile.Read(ref errors);
        internal DbTransactionInterceptor TransactionObserver { get; }

        internal SqliteDbFullFault(string directory)
        {
            TransactionObserver = new ObserveTransactionFailure(this);
            Assert.True(OperatingSystem.IsLinux() && Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true"
                && Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted");
            string temp = Path.GetFullPath(Environment.GetEnvironmentVariable("RUNNER_TEMP")!);
            root = Path.GetFullPath(directory);
            Assert.StartsWith(temp.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar, root, StringComparison.Ordinal);
            Assert.StartsWith("cista-db-full-", Path.GetFileName(root), StringComparison.Ordinal);
            Assert.Empty(Directory.EnumerateFileSystemEntries(root));
            var mounted = Assert.Single(DriveInfo.GetDrives(), d => d.Name.TrimEnd(Path.DirectorySeparatorChar) == root.TrimEnd(Path.DirectorySeparatorChar));
            Assert.Equal("tmpfs", mounted.DriveFormat);
            Assert.InRange(mounted.TotalSize, 8L * 1024 * 1024, 64L * 1024 * 1024);
            filler = Path.Combine(root, "isolated-enospc-probe");
        }

        internal void Fill()
        {
            Assert.False(File.Exists(filler));
            Assert.True(File.Exists(DatabasePath));
            Assert.Equal(0, Interlocked.Exchange(ref active, 1));
            using var stream = new FileStream(filler, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1, FileOptions.WriteThrough);
            byte[] page = new byte[4096];
            var actual = Assert.ThrowsAny<IOException>(() =>
            {
                // The bounded 32MiB tmpfs cannot consume more than 64MiB.
                for (long n = 0; n < 64L * 1024 * 1024; n += page.Length) stream.Write(page);
                stream.Flush(flushToDisk: true);
            });
            Assert.True(actual.Message.Contains("space", StringComparison.OrdinalIgnoreCase)
                || (actual.HResult & 0xffff) is 28 or 112, "Expected actual isolated database filesystem ENOSPC.");
        }

        internal void Release()
        {
            Interlocked.Exchange(ref active, 0);
            if (File.Exists(filler)) File.Delete(filler);
        }

        private void Observe(Exception error)
        {
            if (Volatile.Read(ref active) == 0) return;
            for (Exception? current = error; current is not null; current = current.InnerException)
                if (current is SqliteException { SqliteErrorCode: 13 })
                { Interlocked.Increment(ref errors); return; }
        }

        public override void CommandFailed(DbCommand command, CommandErrorEventData eventData) => Observe(eventData.Exception);
        public override Task CommandFailedAsync(DbCommand command, CommandErrorEventData eventData, CancellationToken cancellationToken = default)
        { Observe(eventData.Exception); return Task.CompletedTask; }

        // SQLite's actual SQLITE_FULL was raised by provider CommitAsync in
        // the readiness transaction, not by an EF SQL command. Observe both
        // paths without altering the failing operation or its result.
        private sealed class ObserveTransactionFailure(SqliteDbFullFault owner) : DbTransactionInterceptor
        {
            public override void TransactionFailed(DbTransaction transaction, TransactionErrorEventData eventData)
                => owner.Observe(eventData.Exception);
            public override Task TransactionFailedAsync(DbTransaction transaction, TransactionErrorEventData eventData,
                CancellationToken cancellationToken = default)
            { owner.Observe(eventData.Exception); return Task.CompletedTask; }
        }
    }

    private sealed class SqliteReadOnlyFixture
    {
        private int active;
        internal bool Active { get => Volatile.Read(ref active) == 1; set => Volatile.Write(ref active, value ? 1 : 0); }
    }

    private sealed class SqliteReplayRiskObserver(HttpMessageHandler inner, Func<AppDbContext> open, IStorageProvider objects, string objectsRoot,
        SqliteCommitConnectionDisconnect? disconnect, SqliteReadOnlyFixture? readOnly,
        SqliteReadOnlyFixture? writeLock, SqliteDbFullFault? dbFull) : DelegatingHandler(inner)
    {
        private V8FileDekContext? replayFile;
        private Guid replaySave;
        private byte[]? stageReceipt, finalReceipt, finalWire, stageSha;
        private byte[]? heldOrdinalBytes;
        private HttpRequestMessage? heldOrdinal;
        private V8SequentialObject? heldObject;
        private bool sawOutOfOrder, rejectedMissing;
        private static bool DiskFullRisk => Environment.GetEnvironmentVariable("CISTANAS_QA_SQLITE_DISK_FULL") == "1";
        private static bool LocalFaultRisk => DiskFullRisk || Environment.GetEnvironmentVariable("CISTANAS_QA_SQLITE_LOCAL_FAULTS") == "1";
        private static bool OrdinalRisk => Environment.GetEnvironmentVariable("CISTANAS_QA_SQLITE_ORDINALS") == "1";
        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                heldOrdinal?.Dispose();
                if (heldOrdinalBytes is not null) CryptographicOperations.ZeroMemory(heldOrdinalBytes);
            }
            base.Dispose(disposing);
        }
        private int stageAttempts, finalAttempts, beginAttempts, lastStageAttempts;
        private static bool Interrupt => Environment.GetEnvironmentVariable("CISTANAS_QA_SQLITE_INTERRUPTION") == "1";
        private const int LastOrdinal = 9; // 9 MiB + 37 bytes at 1 MiB per ordinal.
        internal void Arm(V8FileDekContext file)
        {
            Assert.Null(replayFile);
            replayFile = file;
        }
        internal Guid Finish()
        {
            Assert.Equal(2, stageAttempts); Assert.Equal(2, finalAttempts);
            Assert.NotNull(stageReceipt); Assert.NotNull(finalReceipt);
            if (OrdinalRisk)
            {
                Assert.True(sawOutOfOrder && rejectedMissing);
                Assert.Null(heldOrdinal);
                Assert.Null(heldOrdinalBytes);
            }
            if (Interrupt) { Assert.Equal(2, beginAttempts); Assert.Equal(2, lastStageAttempts); }
            replayFile = null;
            Console.WriteLine("V8_RISK_SQLITE_REPLAY_NATIVE_CLIENT SAME_OPERATION_STAGE_AND_FINAL_RETRIES");
            return replaySave;
        }
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (replayFile is { } f && request.Method == HttpMethod.Post && request.RequestUri is { } uri
                && uri.IsLoopback && uri.Scheme == "https"
                && uri.AbsolutePath.StartsWith(V8SequentialReplacementHttp.NormalResolvedContinuationPath(f), StringComparison.Ordinal))
            {
                if (Interrupt && uri.AbsolutePath.EndsWith("/begin", StringComparison.Ordinal) && ++beginAttempts == 1)
                {
                    await AssertGenerationAsync(f, 1, ct);
                    await using var db = open();
                    Assert.False(await db.Set<V8SequentialAdmissionRecord>().AsNoTracking().AnyAsync(r =>
                        r.DeploymentId == f.DeploymentId && r.VolumeId == f.VolumeId && r.FileId == f.FileId && r.ExpectedGeneration == 1, ct));
                    Console.WriteLine("V8_RISK_SQLITE_INTERRUPTION ID=R-085 BEGIN_NOT_SENT NO_ADMISSION G1_CURRENT");
                    throw new HttpRequestException(HttpRequestError.ResponseEnded, "Synthetic disconnect before begin");
                }
                if (OrdinalRisk && uri.AbsolutePath.EndsWith($"/stage/{replaySave:N}/1", StringComparison.Ordinal))
                {
                    // Fault harness only: the genuine server has not seen
                    // ordinal 1. Hold its encrypted bytes, acknowledge locally
                    // so the stock writer produces the real exact signed final.
                    Assert.Null(heldOrdinal);
                    heldOrdinalBytes = await request.Content!.ReadAsByteArrayAsync(ct);
                    string sha = Convert.ToHexString(SHA256.HashData(heldOrdinalBytes));
                    Assert.Equal(sha, request.Headers.GetValues("X-Sequential-Cipher-Sha256").Single());
                    heldObject = new(1, heldOrdinalBytes.Length, sha);
                    heldOrdinal = Copy(request, heldOrdinalBytes);
                    await AssertGenerationAsync(f, 1, ct);
                    await AssertStagedCountAsync(f, 1, ct);
                    return new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = System.Net.Http.Json.JsonContent.Create(new V8SequentialStageReceipt(replaySave, heldObject)),
                    };
                }
                if (OrdinalRisk && uri.AbsolutePath.EndsWith($"/stage/{replaySave:N}/2", StringComparison.Ordinal))
                {
                    Assert.NotNull(heldOrdinal);
                    var accepted = await base.SendAsync(request, ct);
                    Assert.Equal(HttpStatusCode.OK, accepted.StatusCode);
                    await AssertExactOrdinalsAsync(f, new[] { 0, 2 }, ct);
                    await AssertGenerationAsync(f, 1, ct);
                    sawOutOfOrder = true;
                    Console.WriteLine("V8_RISK_SQLITE_ORDINAL ID=R-095 REAL_STAGE_0_2 ACCEPTED MISSING_1 G1_CURRENT");
                    return accepted;
                }
                if (Interrupt && uri.AbsolutePath.EndsWith($"/stage/{replaySave:N}/{LastOrdinal}", StringComparison.Ordinal) && ++lastStageAttempts == 1)
                {
                    await AssertGenerationAsync(f, 1, ct);
                    await AssertStagedCountAsync(f, LastOrdinal, ct);
                    Console.WriteLine("V8_RISK_SQLITE_INTERRUPTION ID=R-088 BEFORE_LAST_STAGE G1_CURRENT LAST_ORDINAL_ABSENT");
                    throw new HttpRequestException(HttpRequestError.ResponseEnded, "Synthetic disconnect before last stage");
                }
                if (uri.AbsolutePath.Contains("/stage/", StringComparison.Ordinal) && uri.AbsolutePath.EndsWith("/0", StringComparison.Ordinal))
                {
                    Assert.True(Guid.TryParse(uri.AbsolutePath.Split('/')[^2], out Guid save));
                    Assert.NotEqual(Guid.Empty, save);
                    if (replaySave == Guid.Empty) replaySave = save;
                    Assert.Equal(replaySave, save);
                    return await ReplayStageAsync(request, f, ct);
                }
                if (uri.AbsolutePath.EndsWith("/final-compact", StringComparison.Ordinal))
                    return await ReplayFinalAsync(request, f, ct);
            }
            return await base.SendAsync(request, ct);
        }

        private async Task<(string Db, string Objects)> CaptureOrdinalCutAsync(CancellationToken ct)
        {
            await using var db = open();
            string dbSha = await V8StoppedNamedInitialLogicalCut.ComputeAsync(db, null, ct);
            var provider = objects;
            var keys = (await provider.ListAsync(null, ct)).Order(StringComparer.Ordinal).ToArray();
            Assert.InRange(keys.Length, 1, 256);
            long total = 0;
            var manifest = new List<(string Key, long Bytes, string Sha)>(keys.Length);
            foreach (string key in keys)
            {
                byte[] bytes = Assert.IsType<byte[]>(await provider.ReadAsync(key, ct));
                try
                {
                    total = checked(total + bytes.LongLength);
                    Assert.InRange(total, 1, 128L * 1024 * 1024);
                    manifest.Add((key, bytes.LongLength, Convert.ToHexString(SHA256.HashData(bytes))));
                }
                finally { CryptographicOperations.ZeroMemory(bytes); }
            }
            // ValueTuple default serialization ignores fields, explicitly project properties.
            string objectsSha = Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(
                manifest.Select(x => new { x.Key, x.Bytes, x.Sha }).ToArray())));
            return (dbSha, objectsSha);
        }

        private async Task RejectActualLocalWritesAsync(HttpRequestMessage request, V8FileDekContext file,
            byte[] bytes, byte[] digest, CancellationToken ct)
        {
            Assert.True(OperatingSystem.IsLinux()
                && Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true"
                && Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted");
            var reservation = new V8SequentialReservation(new(file, 2), replaySave, 9L * 1024 * 1024 + 37, 1048576);
            string key = V8SequentialStagingService.ObjectKey(reservation, 0);
            string root = Path.GetFullPath(objectsRoot) + Path.DirectorySeparatorChar;
            string path = Path.GetFullPath(Path.Combine(root, key));
            Assert.StartsWith(root, path);
            string parent = Path.GetDirectoryName(path)!;
            Assert.False(await objects.ExistsAsync(key, ct));
            Directory.CreateDirectory(parent);
            Assert.Empty(Directory.EnumerateFileSystemEntries(parent));
            UnixFileMode originalMode = File.GetUnixFileMode(parent);
            string originalObjects = (await CaptureOrdinalCutAsync(ct)).Objects;

            async Task RejectStage(string risk, string fault)
            {
                int status = 0;
                try
                {
                    using var faulted = Copy(request, bytes);
                    using var response = await base.SendAsync(faulted, ct);
                    Assert.False(response.IsSuccessStatusCode);
                    status = (int)response.StatusCode;
                }
                catch (HttpRequestException) when (!ct.IsCancellationRequested) { }
                await AssertGenerationAsync(file, 1, ct);
                await AssertStagedCountAsync(file, 1, ct);
                await AssertOrdinalAsync(file, digest, ct);
                await using var db = open();
                var admission = await db.Set<V8SequentialAdmissionRecord>().AsNoTracking().SingleAsync(r => r.SaveId == replaySave, ct);
                Assert.Null(admission.ReadyCommitSha256);
                Assert.False(await db.Set<V8SaveOperationReceipt>().AnyAsync(r => r.SaveId == replaySave, ct));
                Console.WriteLine($"V8_RISK_SQLITE_LOCAL ID={risk} FAULT={fault} CLIENT_STATUS={status} G1_CURRENT ORDINAL_BOUND NO_READY_NO_RECEIPT");
            }

            if (DiskFullRisk)
            {
                // Mount a 64KiB memory filesystem ONLY on the newly-created empty
                // synthetic save parent. Never fill or alter the runner's root disk.
                async Task<string> Command(string executable, params string[] args)
                {
                    var spec = new System.Diagnostics.ProcessStartInfo(executable)
                    { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
                    foreach (string arg in args) spec.ArgumentList.Add(arg);
                    using var proc = System.Diagnostics.Process.Start(spec) ?? throw new IOException("Could not start isolated fixture command.");
                    Task<string> stdout = proc.StandardOutput.ReadToEndAsync();
                    Task<string> stderr = proc.StandardError.ReadToEndAsync();
                    using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(20));
                    await proc.WaitForExitAsync(limit.Token);
                    Assert.True(proc.ExitCode == 0, "Isolated fixture command failed: " + (await stderr).Trim());
                    return (await stdout).Trim();
                }
                string uid = await Command("id", "-u"), gid = await Command("id", "-g");
                Assert.True(int.TryParse(uid, out int userId) && userId > 0);
                Assert.True(int.TryParse(gid, out int groupId) && groupId > 0);
                bool mounted = false;
                try
                {
                    await Command("sudo", "-n", "mount", "-t", "tmpfs", "-o",
                        $"size=65536,mode=0700,uid={userId},gid={groupId},nosuid,nodev,noexec", "cistanas-qa-isolated", parent);
                    mounted = true;
                    string probe = Path.Combine(parent, "enospc-probe");
                    try
                    {
                        var failure = await Assert.ThrowsAnyAsync<IOException>(() => File.WriteAllBytesAsync(probe, new byte[128 * 1024], ct));
                        Assert.True(failure.Message.Contains("space", StringComparison.OrdinalIgnoreCase)
                            || (failure.HResult & 0xffff) is 28 or 112, "Expected actual ENOSPC from the test-only tmpfs.");
                    }
                    finally { if (File.Exists(probe)) File.Delete(probe); }
                    Assert.Empty(Directory.EnumerateFileSystemEntries(parent));
                    await RejectStage("R-118", "LOCAL_ACTUAL_ENOSPC");
                    Assert.False(await objects.ExistsAsync(key, ct));
                    Assert.Empty(Directory.EnumerateFileSystemEntries(parent));
                }
                finally
                {
                    if (mounted) await Command("sudo", "-n", "umount", parent);
                }
                Assert.Equal(originalMode, File.GetUnixFileMode(parent));
                Assert.Empty(Directory.EnumerateFileSystemEntries(parent));
                Assert.Equal(originalObjects, (await CaptureOrdinalCutAsync(ct)).Objects);
                Console.WriteLine($"V8_RISK_SQLITE_LOCAL EXACT_OBJECTS_SHA={originalObjects} SAME_CIPHERTEXT_RETRY");
                return;
            }

            // Restrict a new empty, exact per-save fixture directory only.
            // The non-root hosted server then encounters the actual OS denial.
            try
            {
                File.SetUnixFileMode(parent, UnixFileMode.UserRead | UnixFileMode.UserExecute);
                Assert.Throws<UnauthorizedAccessException>(() =>
                {
                    using var unexpected = new FileStream(Path.Combine(parent, "permission-probe"), FileMode.CreateNew, FileAccess.Write);
                });
                await RejectStage("R-104 R-119", "LOCAL_PERMISSION_DENIED");
            }
            finally { File.SetUnixFileMode(parent, originalMode); }
            Assert.False(await objects.ExistsAsync(key, ct));
            Assert.Equal(originalObjects, (await CaptureOrdinalCutAsync(ct)).Objects);
            Assert.Empty(Directory.EnumerateFileSystemEntries(parent));

            // A temporary path obstruction is a real local I/O failure, not
            // an artificial successful stage or a destructive disk-fill test.
            Directory.Delete(parent, recursive: false);
            try
            {
                await File.WriteAllTextAsync(parent, "isolated synthetic obstruction", ct);
                Assert.ThrowsAny<IOException>(() => Directory.CreateDirectory(parent));
                await RejectStage("R-105", "LOCAL_TEMPORARY_IO_FAILURE");
            }
            finally
            {
                if (File.Exists(parent)) File.Delete(parent);
                Directory.CreateDirectory(parent);
                File.SetUnixFileMode(parent, originalMode);
            }
            Assert.False(await objects.ExistsAsync(key, ct));
            Assert.Equal(originalObjects, (await CaptureOrdinalCutAsync(ct)).Objects);
            Console.WriteLine($"V8_RISK_SQLITE_LOCAL EXACT_OBJECTS_SHA={originalObjects} SAME_CIPHERTEXT_RETRY");
        }

        private async Task<HttpResponseMessage> ReplayStageAsync(HttpRequestMessage request, V8FileDekContext file, CancellationToken ct)
        {
            byte[] bytes = await request.Content!.ReadAsByteArrayAsync(ct);
            try
            {
                byte[] digest = SHA256.HashData(bytes);
                if (++stageAttempts == 1)
                {
                    stageSha = digest;
                    if (Interrupt)
                    {
                        // Real TLS upload with the original declared ciphertext
                        // length, but abort after half its bytes were written.
                        using var interrupted = Copy(request, bytes);
                        interrupted.Content!.Dispose();
                        using var shortBody = new InterruptedCipherContent(bytes);
                        interrupted.Content = shortBody;
                        bool failed = false;
                        try
                        {
                            using var denied = await base.SendAsync(interrupted, ct);
                            Assert.False(denied.IsSuccessStatusCode);
                            failed = true;
                        }
                        catch (HttpRequestException) when (!ct.IsCancellationRequested) { failed = true; }
                        catch (IOException) when (!ct.IsCancellationRequested) { failed = true; }
                        Assert.True(failed);
                        Assert.Equal(bytes.Length / 2, shortBody.WrittenBytes);
                        await AssertGenerationAsync(file, 1, ct);
                        await AssertStagedCountAsync(file, 0, ct);
                        Console.WriteLine($"V8_RISK_SQLITE_INTERRUPTION ID=R-087 DECLARED={bytes.Length} WRITTEN={shortBody.WrittenBytes} NO_ORDINAL G1_CURRENT");
                    }
                    if (LocalFaultRisk)
                        await RejectActualLocalWritesAsync(request, file, bytes, digest, ct);
                    using var acknowledged = await base.SendAsync(request, ct);
                    Assert.Equal(System.Net.HttpStatusCode.OK, acknowledged.StatusCode);
                    stageReceipt = await acknowledged.Content.ReadAsByteArrayAsync(ct);
                    await AssertGenerationAsync(file, 1, ct);
                    byte[] changed = bytes.ToArray(); changed[changed.Length / 2] ^= 1;
                    try
                    {
                        // Correct digest but different body at the bound ordinal.
                        var beforeDenied = OrdinalRisk ? await CaptureOrdinalCutAsync(ct) : default;
                        using var different = Copy(request, changed, sha: Convert.ToHexString(SHA256.HashData(changed)));
                        using var conflict = await base.SendAsync(different, ct);
                        Assert.Equal(System.Net.HttpStatusCode.Conflict, conflict.StatusCode);
                        Console.WriteLine("V8_RISK_SQLITE_REPLAY ID=R-093 HTTP=409 DIFFERENT_IMMUTABLE_ORDINAL_REJECTED");
                        if (OrdinalRisk)
                        {
                            Assert.Equal(beforeDenied, await CaptureOrdinalCutAsync(ct));
                            Console.WriteLine($"V8_RISK_SQLITE_ORDINAL ID=R-310 DB_AND_OBJECTS_EXACT DB_SHA={beforeDenied.Db} OBJECT_SHA={beforeDenied.Objects}");
                        }
                        // Body and original digest disagree.
                        using var wrongHash = Copy(request, changed, sha: Convert.ToHexString(digest));
                        using var mismatch = await base.SendAsync(wrongHash, ct);
                        Assert.Equal(System.Net.HttpStatusCode.Conflict, mismatch.StatusCode);
                        Console.WriteLine("V8_RISK_SQLITE_REPLAY ID=R-312 HTTP=409 WRONG_CIPHER_SHA_REJECTED");
                        // Exact body sent to an unreserved save ID cannot stage.
                        var wrongId = new Uri(request.RequestUri!.AbsoluteUri.Replace(replaySave.ToString("N"), Guid.NewGuid().ToString("N"), StringComparison.Ordinal));
                        Assert.NotEqual(request.RequestUri, wrongId);
                        using var wrongSave = Copy(request, bytes, wrongId, Convert.ToHexString(digest));
                        using var missing = await base.SendAsync(wrongSave, ct);
                        Assert.Equal(System.Net.HttpStatusCode.NotFound, missing.StatusCode);
                        Console.WriteLine("V8_RISK_SQLITE_REPLAY ID=R-094 HTTP=404 WRONG_SAVE_ID_REJECTED");
                    }
                    finally { CryptographicOperations.ZeroMemory(changed); }
                    await AssertGenerationAsync(file, 1, ct);
                    await AssertOrdinalAsync(file, digest, ct);
                    // Transport lost the acknowledgement after the real server wrote.
                    throw new HttpRequestException(HttpRequestError.ResponseEnded, "Synthetic lost stage acknowledgement");
                }
                Assert.Equal(2, stageAttempts); Assert.Equal(stageSha, digest);
                var response = await base.SendAsync(request, ct);
                Assert.Equal(System.Net.HttpStatusCode.OK, response.StatusCode);
                Assert.Equal(stageReceipt, await response.Content.ReadAsByteArrayAsync(ct));
                await AssertGenerationAsync(file, 1, ct);
                await AssertOrdinalAsync(file, digest, ct);
                Console.WriteLine("V8_RISK_SQLITE_REPLAY ID=R-092 SAME_CIPHER_SAME_RECEIPT ONE_ORDINAL");
                return response;
            }
            finally { CryptographicOperations.ZeroMemory(bytes); }
        }

        private async Task<HttpResponseMessage> ReplayFinalAsync(HttpRequestMessage request, V8FileDekContext file, CancellationToken ct)
        {
            byte[] bytes = await request.Content!.ReadAsByteArrayAsync(ct);
            var options = new JsonSerializerOptions(JsonSerializerDefaults.Web);
            var intent = Assert.IsType<V8SequentialCompactFinal>(JsonSerializer.Deserialize<V8SequentialCompactFinal>(bytes, options));
            Assert.Equal(replaySave, intent.Reservation.SaveId);
            Assert.Equal(2, intent.Reservation.Target.ContentGeneration);
            byte[] changed = intent.IntentSha256.ToArray(); changed[0] ^= 1;
            byte[] bad = JsonSerializer.SerializeToUtf8Bytes(intent with { IntentSha256 = changed }, options);
            if (++finalAttempts == 1)
            {
                finalWire = SHA256.HashData(bytes);
                if (Interrupt)
                {
                    await AssertGenerationAsync(file, 1, ct);
                    await AssertStagedCountAsync(file, LastOrdinal + 1, ct);
                    Console.WriteLine("V8_RISK_SQLITE_INTERRUPTION ID=R-089 LAST_STAGE_ACKNOWLEDGED FINAL_NOT_SENT G1_CURRENT");
                    throw new HttpRequestException(HttpRequestError.ResponseEnded, "Synthetic disconnect before final");
                }
                if (OrdinalRisk)
                {
                    Assert.True(sawOutOfOrder);
                    var missing = Enumerable.Range(0, LastOrdinal + 1).Where(i => i != 1).ToArray();
                    await AssertExactOrdinalsAsync(file, missing, ct);
                    var beforeIncomplete = await CaptureOrdinalCutAsync(ct);
                    using (var incomplete = Copy(request, bytes))
                    using (var denied = await base.SendAsync(incomplete, ct))
                        Assert.Equal(HttpStatusCode.Conflict, denied.StatusCode);
                    // AssertGenerationAsync also proves no G2 receipt.
                    await AssertGenerationAsync(file, 1, ct);
                    await AssertExactOrdinalsAsync(file, missing, ct);
                    await using (var db = open())
                    {
                        var admission = await db.Set<V8SequentialAdmissionRecord>().AsNoTracking().SingleAsync(r => r.SaveId == replaySave, ct);
                        Assert.Null(admission.ReadyCommitSha256);
                    }
                    Assert.Equal(beforeIncomplete, await CaptureOrdinalCutAsync(ct));
                    Console.WriteLine($"V8_RISK_SQLITE_ORDINAL ID=R-311 DB_AND_OBJECTS_EXACT DB_SHA={beforeIncomplete.Db} OBJECT_SHA={beforeIncomplete.Objects}");
                    rejectedMissing = true;
                    Console.WriteLine("V8_RISK_SQLITE_ORDINAL ID=R-311 GENUINE_FINAL_HTTP409 MISSING_1 G1_CURRENT NO_READY_NO_RECEIPT");
                    using (var released = await base.SendAsync(heldOrdinal!, ct))
                    {
                        Assert.Equal(HttpStatusCode.OK, released.StatusCode);
                        var receipt = JsonSerializer.Deserialize<V8SequentialStageReceipt>(await released.Content.ReadAsByteArrayAsync(ct), options);
                        Assert.Equal(new V8SequentialStageReceipt(replaySave, heldObject!), receipt);
                    }
                    heldOrdinal!.Dispose(); heldOrdinal = null;
                    CryptographicOperations.ZeroMemory(heldOrdinalBytes!); heldOrdinalBytes = null;
                    await AssertStagedCountAsync(file, LastOrdinal + 1, ct);
                    await AssertGenerationAsync(file, 1, ct);
                    Console.WriteLine("V8_RISK_SQLITE_ORDINAL ID=R-095 EXACT_MISSING_1_LATE_ACK ALL_ORDINALS G1_CURRENT");
                }
                using (var mismatch = Copy(request, bad))
                using (var denied = await base.SendAsync(mismatch, ct))
                    Assert.Equal(System.Net.HttpStatusCode.Conflict, denied.StatusCode);
                await AssertGenerationAsync(file, 1, ct);
                if (disconnect is not null)
                {
                    Assert.True(OperatingSystem.IsLinux() && Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true"
                        && Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted");
                    await AssertStagedCountAsync(file, LastOrdinal + 1, ct);
                    var beforeDisconnect = await CaptureOrdinalCutAsync(ct);
                    disconnect.Arm(replaySave);
                    int status = 0;
                    try
                    {
                        using var faulted = Copy(request, bytes);
                        using var denied = await base.SendAsync(faulted, ct);
                        Assert.False(denied.IsSuccessStatusCode);
                        status = (int)denied.StatusCode;
                    }
                    catch (HttpRequestException) when (!ct.IsCancellationRequested) { }
                    Assert.True(disconnect.Fired);
                    await AssertGenerationAsync(file, disconnect.AfterCommit ? 2 : 1, ct);
                    await AssertStagedCountAsync(file, LastOrdinal + 1, ct);
                    Assert.Equal(beforeDisconnect.Objects, (await CaptureOrdinalCutAsync(ct)).Objects);
                    if (disconnect.AfterCommit)
                        Console.WriteLine($"V8_RISK_SQLITE_POSTCOMMIT ID=R-113 ACTUAL_CONNECTION_CLOSED_AFTER_COMMIT CLIENT_STATUS={status} G2_CURRENT ONE_RECEIPT STAGED={LastOrdinal + 1} OBJECTS_SHA={beforeDisconnect.Objects}");
                    else
                        Console.WriteLine($"V8_RISK_SQLITE_DB_DISCONNECT ID=R-112 ACTUAL_CONNECTION_CLOSED_BEFORE_COMMIT CLIENT_STATUS={status} G1_CURRENT NO_RECEIPT STAGED={LastOrdinal + 1} OBJECTS_SHA={beforeDisconnect.Objects}");
                }
                if (readOnly is not null)
                {
                    Assert.True(OperatingSystem.IsLinux() && Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true"
                        && Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted");
                    Assert.False(readOnly.Active);
                    await AssertStagedCountAsync(file, LastOrdinal + 1, ct);
                    var beforeReadOnly = await CaptureOrdinalCutAsync(ct);
                    int status = 0;
                    try
                    {
                        readOnly.Active = true;
                        // Probe the same explicit writer context factory, against
                        // the real source DB opened SQLite READONLY, not a fake result.
                        await using (var probe = open())
                        {
                            await probe.Database.OpenConnectionAsync(ct);
                            var connection = Assert.IsType<SqliteConnection>(probe.Database.GetDbConnection());
                            Assert.Equal(SqliteOpenMode.ReadOnly, new SqliteConnectionStringBuilder(connection.ConnectionString).Mode);
                            var error = await Assert.ThrowsAsync<SqliteException>(async () =>
                            {
                                await using var tx = connection.BeginTransaction(deferred: true);
                                await using var command = connection.CreateCommand();
                                command.Transaction = tx;
                                command.CommandText = "UPDATE \"V8SequentialAdmissions\" SET \"KeyEpoch\"=\"KeyEpoch\" WHERE \"SaveId\"=$save";
                                command.Parameters.AddWithValue("$save", replaySave);
                                await command.ExecuteNonQueryAsync(ct);
                                await tx.RollbackAsync(ct);
                            });
                            Assert.Equal(8, error.SqliteErrorCode); // SQLITE_READONLY
                        }
                        using var faulted = Copy(request, bytes);
                        using var denied = await base.SendAsync(faulted, ct);
                        Assert.False(denied.IsSuccessStatusCode);
                        status = (int)denied.StatusCode;
                        await AssertGenerationAsync(file, 1, ct);
                        await AssertStagedCountAsync(file, LastOrdinal + 1, ct);
                    }
                    finally { readOnly.Active = false; }
                    Assert.Equal(beforeReadOnly, await CaptureOrdinalCutAsync(ct));
                    Console.WriteLine($"V8_RISK_SQLITE_READ_ONLY ID=R-114 ACTUAL_SQLITE_READONLY HTTP={status} G1_CURRENT NO_RECEIPT STAGED={LastOrdinal + 1} OBJECTS_SHA={beforeReadOnly.Objects}");
                }
                if (writeLock is not null)
                {
                    Assert.True(OperatingSystem.IsLinux() && Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true"
                        && Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted");
                    Assert.False(writeLock.Active);
                    await AssertStagedCountAsync(file, LastOrdinal + 1, ct);
                    var beforeLock = await CaptureOrdinalCutAsync(ct);
                    int status = 0;
                    var source = new SqliteConnectionStringBuilder
                    {
                        DataSource = Path.Combine(Path.GetDirectoryName(objectsRoot)!, "src.sqlite"),
                        Mode = SqliteOpenMode.ReadWrite, Pooling = false, DefaultTimeout = 1
                    };
                    await using var blocker = new SqliteConnection(source.ToString());
                    await blocker.OpenAsync(ct);
                    await using var held = blocker.BeginTransaction(deferred: false); // actual BEGIN IMMEDIATE
                    try
                    {
                        writeLock.Active = true;
                        // A separate real connection must actually receive SQLITE_BUSY/LOCKED.
                        await using (var probe = open())
                        {
                            await probe.Database.OpenConnectionAsync(ct);
                            var connection = Assert.IsType<SqliteConnection>(probe.Database.GetDbConnection());
                            var failure = Assert.Throws<SqliteException>(() => { using var impossible = connection.BeginTransaction(deferred: false); });
                            Assert.True(failure.SqliteErrorCode is 5 or 6);
                        }
                        using var faulted = Copy(request, bytes);
                        using var denied = await base.SendAsync(faulted, ct);
                        Assert.False(denied.IsSuccessStatusCode);
                        status = (int)denied.StatusCode;
                        await AssertGenerationAsync(file, 1, ct);
                    }
                    finally
                    {
                        writeLock.Active = false;
                        await held.RollbackAsync(CancellationToken.None);
                    }
                    await AssertStagedCountAsync(file, LastOrdinal + 1, ct);
                    Assert.Equal(beforeLock, await CaptureOrdinalCutAsync(ct));
                    Console.WriteLine($"V8_RISK_SQLITE_LOCK ID=R-116 ACTUAL_BEGIN_IMMEDIATE_BUSY HTTP={status} G1_CURRENT NO_RECEIPT STAGED={LastOrdinal + 1} DB_AND_OBJECTS_EXACT_SHA={beforeLock.Db}:{beforeLock.Objects}");
                }
                if (dbFull is not null)
                {
                    await AssertStagedCountAsync(file, LastOrdinal + 1, ct);
                    var oldCut = await CaptureOrdinalCutAsync(ct);
                    int status = 0;
                    try
                    {
                        dbFull.Fill();
                        using var faulted = Copy(request, bytes);
                        using var refused = await base.SendAsync(faulted, ct);
                        Assert.False(refused.IsSuccessStatusCode);
                        status = (int)refused.StatusCode;
                        Assert.True(dbFull.Errors >= 1, "The real SQLite command must encounter SQLITE_FULL, not only an HTTP failure.");
                    }
                    finally { dbFull.Release(); }
                    await AssertGenerationAsync(file, 1, ct);
                    await AssertStagedCountAsync(file, LastOrdinal + 1, ct);
                    Assert.Equal(oldCut, await CaptureOrdinalCutAsync(ct));
                    Console.WriteLine($"V8_RISK_SQLITE_DB_FULL ID=R-115 ACTUAL_DB_TMPFS_ENOSPC SQLITE_ERROR13 HTTP={status} G1_CURRENT NO_RECEIPT DB_AND_OBJECTS_EXACT {oldCut.Db}:{oldCut.Objects}");
                }
                using var acknowledged = await base.SendAsync(request, ct);
                Assert.Equal(System.Net.HttpStatusCode.OK, acknowledged.StatusCode);
                finalReceipt = await acknowledged.Content.ReadAsByteArrayAsync(ct);
                if (dbFull is not null) Console.WriteLine("V8_RISK_SQLITE_DB_FULL ID=R-115 EXACT_FINAL_RETRY HTTP200");
                if (disconnect is not null) Console.WriteLine(disconnect.AfterCommit
                    ? "V8_RISK_SQLITE_POSTCOMMIT EXACT_FINAL_RETRY HTTP200 SAME_RECEIPT"
                    : "V8_RISK_SQLITE_DB_DISCONNECT EXACT_FINAL_RETRY HTTP200");
                if (writeLock is not null) Console.WriteLine("V8_RISK_SQLITE_LOCK EXACT_FINAL_RETRY HTTP200");
                if (readOnly is not null) Console.WriteLine("V8_RISK_SQLITE_READ_ONLY EXACT_FINAL_RETRY HTTP200");
                await AssertGenerationAsync(file, 2, ct);
                // Exact real commit has happened; only caller's acknowledgement is lost.
                throw new HttpRequestException(HttpRequestError.ResponseEnded, "Synthetic lost commit acknowledgement");
            }
            Assert.Equal(2, finalAttempts); Assert.Equal(finalWire, SHA256.HashData(bytes));
            var response = await base.SendAsync(request, ct);
            Assert.Equal(System.Net.HttpStatusCode.OK, response.StatusCode);
            if (Interrupt)
            {
                finalReceipt = await response.Content.ReadAsByteArrayAsync(ct);
                using var duplicate = Copy(request, bytes);
                using var duplicateResponse = await base.SendAsync(duplicate, ct);
                Assert.Equal(System.Net.HttpStatusCode.OK, duplicateResponse.StatusCode);
                Assert.Equal(finalReceipt, await duplicateResponse.Content.ReadAsByteArrayAsync(ct));
            }
            else Assert.Equal(finalReceipt, await response.Content.ReadAsByteArrayAsync(ct));
            using (var mismatch = Copy(request, bad))
            using (var denied = await base.SendAsync(mismatch, ct))
                Assert.Equal(System.Net.HttpStatusCode.Conflict, denied.StatusCode);
            await AssertGenerationAsync(file, 2, ct);
            if (!Interrupt) Console.WriteLine("V8_RISK_SQLITE_REPLAY ID=R-090 RESPONSE_LOST_G2_ONCE SAME_EXACT_RECEIPT");
            Console.WriteLine("V8_RISK_SQLITE_REPLAY ID=R-096 DUPLICATE_FINAL_SAME_RECEIPT");
            if (!Interrupt) Console.WriteLine("V8_RISK_SQLITE_REPLAY ID=R-097 MISMATCH_BEFORE_AND_AFTER_HTTP409 EXACT_RECEIPT_RETAINED");
            return response;
        }

        private static HttpRequestMessage Copy(HttpRequestMessage original, byte[] bytes, Uri? uri = null, string? sha = null)
        {
            var copy = new HttpRequestMessage(original.Method, uri ?? original.RequestUri)
            { Version = original.Version, VersionPolicy = original.VersionPolicy, Content = new ByteArrayContent(bytes) };
            foreach (var header in original.Headers) copy.Headers.TryAddWithoutValidation(header.Key, header.Value);
            foreach (var header in original.Content!.Headers)
                if (!header.Key.Equals("Content-Length", StringComparison.OrdinalIgnoreCase))
                    copy.Content.Headers.TryAddWithoutValidation(header.Key, header.Value);
            if (sha is not null)
            {
                copy.Headers.Remove("X-Sequential-Cipher-Sha256");
                copy.Headers.Add("X-Sequential-Cipher-Sha256", sha);
            }
            return copy;
        }
        private async Task AssertGenerationAsync(V8FileDekContext f, long expected, CancellationToken ct)
        {
            await using var db = open();
            var row = await db.Set<V8FileDescriptorRecord>().AsNoTracking()
                .SingleAsync(r => r.DeploymentId == f.DeploymentId && r.VolumeId == f.VolumeId && r.FileId == f.FileId, ct);
            Assert.Equal(expected, row.Generation);
            var receipts = await db.Set<V8SaveOperationReceipt>().AsNoTracking()
                .Where(r => r.DeploymentId == f.DeploymentId && r.VolumeId == f.VolumeId && r.FileId == f.FileId && r.SaveId == replaySave).ToArrayAsync(ct);
            if (expected == 1) Assert.Empty(receipts);
            else Assert.Equal(2L, Assert.Single(receipts).CompletedGeneration);
        }
        private sealed class InterruptedCipherContent : HttpContent
        {
            private readonly byte[] bytes;
            internal int WrittenBytes;
            internal InterruptedCipherContent(byte[] bytes)
            {
                this.bytes = bytes;
                Headers.ContentType = new("application/octet-stream");
            }
            protected override bool TryComputeLength(out long length) { length = bytes.Length; return true; }
            protected override Task SerializeToStreamAsync(Stream stream, System.Net.TransportContext? context)
                => WriteHalfAsync(stream, CancellationToken.None);
            protected override Task SerializeToStreamAsync(Stream stream, System.Net.TransportContext? context, CancellationToken cancellationToken)
                => WriteHalfAsync(stream, cancellationToken);
            private async Task WriteHalfAsync(Stream stream, CancellationToken token)
            {
                int count = bytes.Length / 2;
                await stream.WriteAsync(bytes.AsMemory(0, count), token);
                await stream.FlushAsync(token);
                WrittenBytes = count;
                throw new IOException("Synthetic interruption halfway through encrypted request.");
            }
        }
        private Task AssertStagedCountAsync(V8FileDekContext f, int count, CancellationToken ct)
            => AssertExactOrdinalsAsync(f, Enumerable.Range(0, count).ToArray(), ct);
        private async Task AssertExactOrdinalsAsync(V8FileDekContext f, int[] expected, CancellationToken ct)
        {
            await using var db = open();
            var rows = await db.Set<V8SequentialOrdinalRecord>().AsNoTracking().Where(r =>
                r.DeploymentId == f.DeploymentId && r.VolumeId == f.VolumeId && r.FileId == f.FileId && r.SaveId == replaySave)
                .OrderBy(r => r.Ordinal).Select(r => r.Ordinal).ToArrayAsync(ct);
            Assert.Equal(expected, rows);
        }
        private async Task AssertOrdinalAsync(V8FileDekContext f, byte[] digest, CancellationToken ct)
        {
            await using var db = open();
            var ordinal = Assert.Single(await db.Set<V8SequentialOrdinalRecord>().AsNoTracking()
                .Where(r => r.DeploymentId == f.DeploymentId && r.VolumeId == f.VolumeId && r.FileId == f.FileId && r.SaveId == replaySave && r.Ordinal == 0).ToArrayAsync(ct));
            Assert.Equal(digest, ordinal.CiphertextSha256);
        }
    }

    private sealed class ObserveInitialStream(HttpMessageHandler inner, string initialPrefix, bool observeOverlayCreate = false, bool timeoutFinal = false) : DelegatingHandler(inner)
    {
        private string prefix = initialPrefix;
        internal Func<Task>? AfterBegin;
        internal int Stages, MaxStageBytes, DroppedFinal;
        internal int InitialOverlayStages, InitialOverlayReads;
        internal bool InitialOverlayExactRetry;
        private (string Path, string Hash)? lostOverlay;
        internal List<string> FinalBodies { get; } = [];
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            string? path = request.RequestUri?.AbsolutePath;
            // A new file allocated through the real mount negotiates a fresh
            // exact scoped target; observe that route, never inject its IDs.
            if (observeOverlayCreate && request.Method == HttpMethod.Get &&
                path?.EndsWith("/overlay-capability", StringComparison.Ordinal) == true)
                prefix = path[..^"/overlay-capability".Length];
            bool final = request.Method == HttpMethod.Post && path == prefix + "/final-compact";
            if (final)
            {
                byte[] bytes = await request.Content!.ReadAsByteArrayAsync(ct);
                using var json = JsonDocument.Parse(bytes);
                Assert.False(json.RootElement.TryGetProperty("objects", out _));
                Assert.True(json.RootElement.GetProperty("reservation").TryGetProperty("initialName", out _));
                FinalBodies.Add(Convert.ToHexString(SHA256.HashData(bytes)));
            }
            var response = await base.SendAsync(request, ct);
            if (!response.IsSuccessStatusCode) return response;
            if (request.Method == HttpMethod.Post && path == prefix + "/begin" && AfterBegin is { } after)
            {
                AfterBegin = null;
                await after();
            }
            if (request.Method == HttpMethod.Post && path?.StartsWith(prefix + "/stage/", StringComparison.Ordinal) == true)
            {
                Stages++;
                MaxStageBytes = Math.Max(MaxStageBytes, checked((int)request.Content!.Headers.ContentLength!.Value));
            }
            if (path?.StartsWith(prefix + "/overlay/", StringComparison.Ordinal) == true)
            {
                if (request.Method == HttpMethod.Get) InitialOverlayReads++;
                if (request.Method == HttpMethod.Put)
                {
                    InitialOverlayStages++;
                    string hash = Assert.Single(request.Headers.GetValues(V8InitialOverlayHttp.HashHeader));
                    Assert.Equal(V8InitialOverlayPage.CiphertextBytes, request.Content!.Headers.ContentLength);
                    if (lostOverlay is null)
                    {
                        lostOverlay = (path, hash);
                        response.Dispose();
                        throw new HttpRequestException(HttpRequestError.ResponseEnded, "Synthetic lost initial candidate response.");
                    }
                    if (lostOverlay == (path, hash)) InitialOverlayExactRetry = true;
                }
            }
            if (final && DroppedFinal == 0)
            {
                DroppedFinal++;
                response.Dispose();
                if (timeoutFinal)
                    throw new TaskCanceledException("Synthetic final response timeout after server commit.", new TimeoutException());
                throw new HttpRequestException(HttpRequestError.ResponseEnded, "Synthetic lost initial-stream final response.");
            }
            return response;
        }
    }

    private sealed class LoseNamedFinalize(HttpMessageHandler inner, bool dropAck = true) : DelegatingHandler(inner)
    {
        internal int Stages;
        internal int SequentialBegins;
        internal int FinalSuccesses;
        internal List<(string Sha, int Length)> SequentialCompactBodies { get; } = [];
        internal int Dropped;
        internal int MaxStageBody;
        internal int DeltaStages;
        internal int DeltaFinalSuccesses;
        internal int DeltaStageDropped;
        internal int DeltaFinalDropped;
        internal int MaxDeltaStageBody;
        internal int DraftBegins, DraftStages, DraftFinals, DraftBeginDropped, DraftStageDropped, DraftFinalDropped;
        internal bool DraftExactStageRetry;
        internal int OverlayStages, OverlayReads, OverlayStageDropped;
        internal bool OverlayExactStageRetry;
        internal bool HideChangedCapability;
        private (string Path, string Hash)? lostOverlay;
        internal List<(string Hash, int Length)> DraftCompactFinalBodies { get; } = [];
        private (string Path, string Hash, long Length)? lostDraftStage;
        internal List<string> RootRenameBodies { get; } = [];
        internal List<string> RootUnlinkBodies { get; } = [];
        internal V8RootFileUnlinkProof? LastUnlinkProof { get; private set; }
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            string? route = request.RequestUri?.AbsolutePath;
            if (HideChangedCapability && request.Method == HttpMethod.Get && route?.EndsWith("/capability-v3", StringComparison.Ordinal) == true)
                return new HttpResponseMessage(HttpStatusCode.NotFound);
            bool rename = request.Method == HttpMethod.Post && route?.EndsWith("/namespace/root-renames", StringComparison.Ordinal) == true;
            bool unlink = request.Method == HttpMethod.Post && route?.EndsWith("/namespace/root-unlinks", StringComparison.Ordinal) == true;
            if (rename || unlink)
            {
                byte[] body = await request.Content!.ReadAsByteArrayAsync(ct);
                string digest = Convert.ToHexString(SHA256.HashData(body));
                if (rename) RootRenameBodies.Add(digest);
                else
                {
                    RootUnlinkBodies.Add(digest);
                    LastUnlinkProof = JsonSerializer.Deserialize<V8RootFileUnlinkProof>(body, new JsonSerializerOptions(JsonSerializerDefaults.Web));
                }
            }
            if (request.Method == HttpMethod.Post && route == V8SequentialReplacementHttp.Route + "/final-compact")
            {
                byte[] body = await request.Content!.ReadAsByteArrayAsync(ct);
                using var json = JsonDocument.Parse(body);
                Assert.False(json.RootElement.TryGetProperty("objects", out _));
                Assert.True(json.RootElement.TryGetProperty("intentSha256", out _));
                Assert.InRange(body.Length, 1, 8192);
                SequentialCompactBodies.Add((Convert.ToHexString(SHA256.HashData(body)), body.Length));
            }
            if (request.Method == HttpMethod.Post && route == V8PrivateDifferentialHttp.Route + "/draft/final-compact")
            {
                byte[] body = await request.Content!.ReadAsByteArrayAsync(ct);
                using var json = JsonDocument.Parse(body);
                Assert.False(json.RootElement.TryGetProperty("chunks", out _));
                Assert.True(json.RootElement.TryGetProperty("ownerProof", out _));
                Assert.True(json.RootElement.TryGetProperty("encryptedMetadata", out _));
                DraftCompactFinalBodies.Add((Convert.ToHexString(SHA256.HashData(body)), body.Length));
            }
            var response = await base.SendAsync(request, ct);
            if (response.IsSuccessStatusCode && request.Method == HttpMethod.Post
                && route == V8SequentialReplacementHttp.Route + "/begin")
                Interlocked.Increment(ref SequentialBegins);
            if (response.IsSuccessStatusCode && dropAck && (rename && RootRenameBodies.Count == 1 || unlink && RootUnlinkBodies.Count == 1))
            {
                response.Dispose();
                throw new HttpRequestException(HttpRequestError.ResponseEnded, "Synthetic lost root mutation response.");
            }
            if (!response.IsSuccessStatusCode) return response;
            string? path = request.RequestUri?.AbsolutePath;
            if (path?.StartsWith(V8SequentialReplacementHttp.Route + "/stage/", StringComparison.Ordinal) == true)
            {
                Stages++;
                MaxStageBody = Math.Max(MaxStageBody, checked((int)request.Content!.Headers.ContentLength!.Value));
            }
            if (path?.StartsWith(V8PrivateDifferentialHttp.Route + "/overlay/", StringComparison.Ordinal) == true)
            {
                if (request.Method == HttpMethod.Get) OverlayReads++;
                else
                {
                    OverlayStages++;
                    byte[] body = await request.Content!.ReadAsByteArrayAsync(ct);
                    string digest = Convert.ToHexString(SHA256.HashData(body));
                    Assert.Equal(V8DeltaOverlayPage.CiphertextBytes, body.Length);
                    Assert.Equal(digest, Assert.Single(request.Headers.GetValues(V8PrivateDifferentialHttp.HashHeader)));
                    if (dropAck && OverlayStageDropped == 0)
                    {
                        OverlayStageDropped++;
                        lostOverlay = (path, digest);
                        response.Dispose();
                        throw new HttpRequestException(HttpRequestError.ResponseEnded, "Synthetic lost overlay stage response.");
                    }
                    if (lostOverlay is { } expectedOverlay && !OverlayExactStageRetry)
                    {
                        Assert.Equal(expectedOverlay, (path, digest));
                        OverlayExactStageRetry = true;
                    }
                }
            }
            if (path == V8PrivateDifferentialHttp.Route + "/draft/begin")
            {
                DraftBegins++;
                if (dropAck && DraftBeginDropped == 0)
                {
                    DraftBeginDropped++;
                    response.Dispose();
                    throw new HttpRequestException(HttpRequestError.ResponseEnded, "Synthetic lost draft reservation response.");
                }
            }
            if (path?.StartsWith(V8PrivateDifferentialHttp.Route + "/draft/stage/", StringComparison.Ordinal) == true)
            {
                DraftStages++;
                DeltaStages++;
                long length = request.Content!.Headers.ContentLength!.Value;
                MaxDeltaStageBody = Math.Max(MaxDeltaStageBody, checked((int)length));
                string hash = Assert.Single(request.Headers.GetValues(V8PrivateDifferentialHttp.HashHeader));
                if (dropAck && DraftStageDropped == 0)
                {
                    DraftStageDropped++;
                    lostDraftStage = (path, hash, length);
                    response.Dispose();
                    throw new HttpRequestException(HttpRequestError.ResponseEnded, "Synthetic lost draft stage response.");
                }
                if (lostDraftStage is { } expected && !DraftExactStageRetry)
                {
                    Assert.Equal(expected, (path, hash, length));
                    DraftExactStageRetry = true;
                }
            }
            if (path == V8PrivateDifferentialHttp.Route + "/draft/final-compact")
            {
                DraftFinals++;
                DeltaFinalSuccesses++;
                if (dropAck && DraftFinalDropped == 0)
                {
                    DraftFinalDropped++;
                    response.Dispose();
                    throw new TaskCanceledException("Synthetic compact differential final response timeout.", new TimeoutException());
                }
            }
            if (path?.StartsWith(V8PrivateDifferentialHttp.Route + "/stage/", StringComparison.Ordinal) == true)
            {
                DeltaStages++;
                MaxDeltaStageBody = Math.Max(MaxDeltaStageBody, checked((int)request.Content!.Headers.ContentLength!.Value));
                if (dropAck && DeltaStageDropped == 0)
                {
                    DeltaStageDropped++;
                    response.Dispose();
                    throw new HttpRequestException(HttpRequestError.ResponseEnded, "Synthetic lost stage response.");
                }
            }
            if (path == V8PrivateDifferentialHttp.Route + "/final")
            {
                DeltaFinalSuccesses++;
                if (dropAck && DeltaFinalDropped == 0)
                {
                    DeltaFinalDropped++;
                    response.Dispose();
                    throw new HttpRequestException(HttpRequestError.ResponseEnded, "Synthetic lost final response.");
                }
            }
            if (path == V8SequentialReplacementHttp.Route + "/final-compact")
            {
                FinalSuccesses++;
                if (FinalSuccesses == 2)
                {
                    Assert.Equal(2, SequentialCompactBodies.Count);
                    Assert.Equal(SequentialCompactBodies[0], SequentialCompactBodies[1]);
                    Console.WriteLine($"V8_SEQ_COMPACT_FINAL_NATIVE_HTTPS EXACT_REPLAY NO_OBJECT_ARRAY BYTES={SequentialCompactBodies[0].Length}");
                }
                if (dropAck && Dropped == 0)
                {
                    Dropped++;
                    response.Dispose();
                    throw new V8SequentialUnknownResultException();
                }
            }
            return response;
        }
    }

    // Only the private sequential binding uses this fixture provider. Its first
    // ready-verification read pauses before forwarding to the real local store;
    // no production provider/driver is changed.
    private sealed class DelayedFinalizeReadStorage(IStorageProvider inner) : IStorageProvider
    {
        private readonly TaskCompletionSource _entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _once;
        internal Task Entered => _entered.Task;
        internal void Release() => _release.TrySetResult();
        public string RecoveryIdentity => inner.RecoveryIdentity;
        public bool SupportsImmutableCreate => inner.SupportsImmutableCreate;
        public async Task<bool> CopyToAsync(string key, Stream destination, CancellationToken ct = default)
        {
            if (Interlocked.Exchange(ref _once, 1) == 0)
            {
                _entered.TrySetResult();
                await _release.Task.WaitAsync(ct);
            }
            return await inner.CopyToAsync(key, destination, ct);
        }
        public Task<bool> TryCreateImmutableAsync(string key, Stream body, CancellationToken ct = default) => inner.TryCreateImmutableAsync(key, body, ct);
        public Task<byte[]?> ReadAsync(string key, CancellationToken ct = default) => inner.ReadAsync(key, ct);
        public Task WriteAsync(string key, Stream body, CancellationToken ct = default) => inner.WriteAsync(key, body, ct);
        public Task WriteAtomicAsync(string key, Stream body, CancellationToken ct = default) => inner.WriteAtomicAsync(key, body, ct);
        public Task DeleteAsync(string key, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<bool> ExistsAsync(string key, CancellationToken ct = default) => inner.ExistsAsync(key, ct);
        public Task<IReadOnlyList<string>> ListAsync(string? prefix = null, CancellationToken ct = default) => inner.ListAsync(prefix, ct);
        public Task<IDisposable> AcquireLockAsync(string key, CancellationToken ct = default) => inner.AcquireLockAsync(key, ct);
        public void RemoveLock(string key) => inner.RemoveLock(key);
    }

    private sealed class GeneratedBytes(long length, long patchOffset = -1, byte[]? patch = null, bool overlay = false, bool expandedChanged = false) : Stream
    {
        private long _offset;
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => length;
        public override long Position { get => _offset; set => throw new NotSupportedException(); }
        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));
        public override int Read(Span<byte> destination)
        {
            int n = (int)Math.Min(destination.Length, length - _offset);
            for (int i = 0; i < n; i++) destination[i] = unchecked((byte)((_offset + i) * 53 + 11));
            if (overlay) ApplyOverlayFixturePattern(_offset, destination[..n], expandedChanged);
            if (patch is not null)
            {
                long first = Math.Max(_offset, patchOffset), last = Math.Min(_offset + n, patchOffset + patch.Length);
                if (first < last) patch.AsSpan((int)(first - patchOffset), (int)(last - first)).CopyTo(destination.Slice((int)(first - _offset)));
            }
            _offset += n;
            return n;
        }
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
        {
            ct.ThrowIfCancellationRequested();
            return ValueTask.FromResult(Read(buffer.Span));
        }
        public override void Flush() => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long length) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
