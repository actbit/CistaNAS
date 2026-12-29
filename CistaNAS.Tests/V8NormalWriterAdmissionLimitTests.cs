using CistaNAS.Shared.Crypto;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Services.V8;
using Xunit;

namespace CistaNAS.Tests;

public sealed class V8NormalWriterAdmissionLimitTests
{
    [Fact]
    public void DefaultPolicyIsUnchanged()
    {
        var limits = V8NormalWriterAdmissionLimits.Create(new(), 1, V8PairVerificationBudget.Default);
        Assert.Equal(V8NormalWriterAdmissionLimits.Default, limits);
        Assert.Equal(4, limits.Sequential.MaxStreamedInitialRoots);
        Assert.Equal(4, limits.Overlay.MaxDrafts);
        Assert.Equal(16, limits.Overlay.MaxCandidates);
        Assert.Equal(16L * 1024 * 1024, limits.Sequential.MaxPlainLength);
        Assert.Equal(4 * V8SequentialStagingService.MaxReservedBytesPerVolume, limits.Sequential.MaxRetainedCiphertextBytes);
    }

    [Fact]
    public void ExplicitLargerPolicySharesGeometryAndRequiresVerificationBudgetForEveryPin()
    {
        var mode = new V8NormalLocalWriteServingOptions { MaxRetainedInitialRoots = 6, MaxInitialFileBytes = 32L * 1024 * 1024 };
        var sufficient = new V8PairVerificationBudget(2L * 1024 * 1024 * 1024, TimeSpan.FromMinutes(2));
        Assert.Throws<InvalidDataException>(() => V8NormalWriterAdmissionLimits.Create(mode, 2, sufficient));
        mode.VerificationMaxCiphertextBytes = sufficient.MaxCiphertextBytes;
        var policy = V8NormalWriterAdmissionLimits.Create(mode, 2, sufficient);
        Assert.Equal(6, policy.Sequential.MaxStreamedInitialRoots);
        Assert.Equal(6, policy.Overlay.MaxDrafts);
        Assert.Equal(mode.MaxInitialFileBytes, policy.Sequential.MaxPlainLength);
        Assert.Equal(mode.MaxInitialFileBytes, policy.Overlay.MaxPlainLength);
        long expected = E2eeCrypto.ComputeEncryptedLength(mode.MaxInitialFileBytes, V8SequentialSavePreparation.PlainChunkLimit);
        Assert.Equal(12 * expected, policy.Sequential.MaxRetainedCiphertextBytes);
        Assert.Equal(6 * V8InitialOverlayWriteLimits.Charge(mode.MaxInitialFileBytes, 16), policy.Overlay.MaxRetainedBytes);
        long onePin = policy.Sequential.MaxRetainedCiphertextBytes + policy.Overlay.MaxRetainedBytes;
        mode.VerificationMaxCiphertextBytes = onePin;
        Assert.Throws<InvalidDataException>(() => V8NormalWriterAdmissionLimits.Create(mode, 2, new(onePin, TimeSpan.FromMinutes(2))));
    }

    [Fact]
    public void ExpandedInitialSpillCountIsSeparateStrictAndFullyCharged()
    {
        var mode = new V8NormalLocalWriteServingOptions
        {
            MaxRetainedInitialRoots = 4, MaxInitialFileBytes = 96L * 1024 * 1024,
            MaxInitialOverlayCandidates = 128, VerificationMaxCiphertextBytes = 16L * 1024 * 1024 * 1024,
        };
        var budget = new V8PairVerificationBudget(mode.VerificationMaxCiphertextBytes.Value, TimeSpan.FromMinutes(10));
        Assert.Throws<InvalidDataException>(() => V8NormalWriterAdmissionLimits.Create(mode, 1, budget));
        mode.RequireSignedVolumeCreationProofs = true;
        var policy = V8NormalWriterAdmissionLimits.Create(mode, 1, budget);
        Assert.Equal(128, policy.Overlay.MaxCandidates);
        Assert.Equal(mode.MaxInitialFileBytes, policy.Overlay.MaxPlainLength);
        Assert.Equal(4 * V8InitialOverlayWriteLimits.Charge(mode.MaxInitialFileBytes, 128), policy.Overlay.MaxRetainedBytes);
        Assert.Equal(16, policy.Delta.MaxChangedChunks);
        mode.VerificationMaxCiphertextBytes = policy.RequiredFutureCiphertextHeadroom(1) - 1;
        Assert.Throws<InvalidDataException>(() => V8NormalWriterAdmissionLimits.Create(mode, 1,
            new(mode.VerificationMaxCiphertextBytes.Value, TimeSpan.FromMinutes(10))));
        mode.VerificationMaxCiphertextBytes = budget.MaxCiphertextBytes;
        mode.MaxInitialOverlayCandidates = 8193;
        Assert.Throws<InvalidDataException>(() => V8NormalWriterAdmissionLimits.Create(mode, 1, budget));
        mode.MaxInitialOverlayCandidates = 0;
        Assert.Throws<InvalidDataException>(() => V8NormalWriterAdmissionLimits.Create(mode, 1, budget));
    }

    [Theory]
    [InlineData(1L * 1024 * 1024 * 1024, 2048)]
    [InlineData(4L * 1024 * 1024 * 1024, 8192)]
    public void GigabyteInitialSpillBudgetsAreIndependentAndChecked(long length, int candidates)
    {
        var mode = new V8NormalLocalWriteServingOptions
        {
            RequireSignedVolumeCreationProofs = true, MaxRetainedInitialRoots = 2,
            MaxInitialFileBytes = length, MaxInitialOverlayCandidates = candidates,
            VerificationMaxCiphertextBytes = 256L * 1024 * 1024 * 1024,
        };
        var budget = new V8PairVerificationBudget(mode.VerificationMaxCiphertextBytes.Value, TimeSpan.FromMinutes(30));
        var policy = V8NormalWriterAdmissionLimits.Create(mode, 1, budget);
        Assert.Equal(length, policy.Sequential.MaxPlainLength);
        Assert.Equal(length, policy.Overlay.MaxPlainLength);
        Assert.Equal(candidates, policy.Overlay.MaxCandidates);
        Assert.Equal(2 * V8InitialOverlayWriteLimits.Charge(length, candidates), policy.Overlay.MaxRetainedBytes);
        Assert.Equal(16, policy.Delta.MaxChangedChunks);
        mode.VerificationMaxCiphertextBytes = policy.RequiredFutureCiphertextHeadroom(1) - 1;
        Assert.Throws<InvalidDataException>(() => V8NormalWriterAdmissionLimits.Create(mode, 1,
            new(mode.VerificationMaxCiphertextBytes.Value, TimeSpan.FromMinutes(30))));
    }

    [Fact]
    public void StrictPolicyIncludesAllNormalAdmissionRoutesAndEveryFutureVolume()
    {
        var mode = new V8NormalLocalWriteServingOptions { RequireSignedVolumeCreationProofs = true };
        var policy = V8NormalWriterAdmissionLimits.Default;
        long all = checked(8 * (policy.Sequential.MaxRetainedCiphertextBytes + policy.Overlay.MaxRetainedBytes
            + V8AdmissionLimits.Default.RetainedBytes + V8DeltaWriteLimits.Default.RetainedChangedBytes));
        Assert.Equal(all, policy.RequiredFutureCiphertextHeadroom(8));
        Assert.Throws<InvalidDataException>(() => V8NormalWriterAdmissionLimits.Create(mode, 8, V8PairVerificationBudget.Default));
        mode.VerificationMaxCiphertextBytes = all - 1;
        Assert.Throws<InvalidDataException>(() => V8NormalWriterAdmissionLimits.Create(mode, 8, new(all - 1, TimeSpan.FromMinutes(5))));
        mode.VerificationMaxCiphertextBytes = all;
        Assert.Equal(policy, V8NormalWriterAdmissionLimits.Create(mode, 8, new(all, TimeSpan.FromMinutes(5))));
        Assert.Throws<InvalidDataException>(() => V8NormalWriterAdmissionLimits.Create(mode, 8, new(all + 1, TimeSpan.FromMinutes(5))));
    }

    [Fact]
    public void ExpandedDifferentialLimitsStrictOnlyAndIncludedInHeadroom()
    {
        var mode = new V8NormalLocalWriteServingOptions
        {
            MaxRetainedDifferentialSaves = 256, MaxDifferentialChangedChunks = 64,
            MaxInitialFileBytes = 64L * 1024 * 1024,
            MaxRetainedDifferentialChangedBytes = V8DeltaSavePreparation.MaxRetainedChangedBytes,
            VerificationMaxCiphertextBytes = 16L * 1024 * 1024 * 1024,
        };
        var budget = new V8PairVerificationBudget(mode.VerificationMaxCiphertextBytes.Value, TimeSpan.FromMinutes(10));
        Assert.Throws<InvalidDataException>(() => V8NormalWriterAdmissionLimits.Create(mode, 8, budget));
        mode.RequireSignedVolumeCreationProofs = true;
        var policy = V8NormalWriterAdmissionLimits.Create(mode, 8, budget);
        Assert.Equal(256, policy.Delta.RetainedAdmissions);
        Assert.Equal(mode.MaxInitialFileBytes, policy.Delta.MaxPlainLength);
        Assert.Equal(64, policy.Delta.MaxChangedChunks);
        Assert.Equal(V8DeltaSavePreparation.MaxRetainedChangedBytes, policy.Delta.RetainedChangedBytes);
        Assert.Equal(64 * 256, policy.Delta.RetainedManifestRows);
        Assert.Equal(8 * (policy.Sequential.MaxRetainedCiphertextBytes + policy.Overlay.MaxRetainedBytes
            + V8AdmissionLimits.Default.RetainedBytes + policy.Delta.RetainedChangedBytes), policy.RequiredFutureCiphertextHeadroom(8));
        Assert.Equal(32, V8NormalWriterAdmissionLimits.Default.Delta.RetainedAdmissions);
        mode.MaxRetainedDifferentialSaves = 257;
        Assert.Throws<InvalidDataException>(() => V8NormalWriterAdmissionLimits.Create(mode, 8, budget));
    }

    [Fact]
    public void ExpandedInlineRetentionStrictOnlyAndIncludedInHeadroom()
    {
        var mode = new V8NormalLocalWriteServingOptions
        {
            MaxRetainedInlineSaves = 128, MaxRetainedInlineCiphertextBytes = 256L * 1024 * 1024,
            VerificationMaxCiphertextBytes = 8L * 1024 * 1024 * 1024,
        };
        var budget = new V8PairVerificationBudget(mode.VerificationMaxCiphertextBytes.Value, TimeSpan.FromMinutes(10));
        Assert.Throws<InvalidDataException>(() => V8NormalWriterAdmissionLimits.Create(mode, 8, budget));
        mode.RequireSignedVolumeCreationProofs = true;
        var policy = V8NormalWriterAdmissionLimits.Create(mode, 8, budget);
        Assert.Equal(128, policy.Inline.RetainedCount);
        Assert.Equal(mode.MaxRetainedInlineCiphertextBytes, policy.Inline.RetainedBytes);
        Assert.Equal(4, policy.Inline.ActiveCount);
        Assert.Equal(16L * 1024 * 1024, policy.Inline.ActiveBytes);
        Assert.Equal(8 * (policy.Sequential.MaxRetainedCiphertextBytes + policy.Overlay.MaxRetainedBytes
            + policy.Inline.RetainedBytes + policy.Delta.RetainedChangedBytes), policy.RequiredFutureCiphertextHeadroom(8));
        Assert.Equal(16, V8NormalWriterAdmissionLimits.Default.Inline.RetainedCount);
        mode.MaxRetainedInlineSaves = 257;
        Assert.Throws<ArgumentOutOfRangeException>(() => V8NormalWriterAdmissionLimits.Create(mode, 8, budget));
    }

    [Theory]
    [InlineData(63, true)]
    [InlineData(64, true)]
    [InlineData(65, true)]
    [InlineData(127, true)]
    [InlineData(128, true)]
    [InlineData(129, false)]
    public void StreamedRootCeilingIsDistinctFromNamespaceEntryCeiling(int roots, bool accepted)
    {
        var mode = new V8NormalLocalWriteServingOptions
        {
            RequireSignedVolumeCreationProofs = true, MaxRetainedInitialRoots = roots,
            MaxInitialFileBytes = 18L * 1024 * 1024, VerificationMaxCiphertextBytes = 128L * 1024 * 1024 * 1024,
        };
        var budget = new V8PairVerificationBudget(mode.VerificationMaxCiphertextBytes.Value, TimeSpan.FromMinutes(2));
        if (!accepted)
        {
            Assert.Throws<InvalidDataException>(() => V8NormalWriterAdmissionLimits.Create(mode, 8, budget));
            return;
        }
        var policy = V8NormalWriterAdmissionLimits.Create(mode, 8, budget);
        Assert.Equal(roots, policy.Sequential.MaxStreamedInitialRoots);
        Assert.Equal(roots, policy.Overlay.MaxDrafts);
        Assert.Equal(128, V8SequentialWriteLimits.MaxSupportedInitialNamedRoots);
        Assert.Equal(128, V8SequentialWriteLimits.MaxSupportedStreamedInitialRoots);
        Assert.Equal(256, V8SequentialWriteLimits.MaxSupportedRetainedSequentialAdmissions);
        Assert.Equal(4, V8NormalWriterAdmissionLimits.Default.Sequential.MaxStreamedInitialRoots);
        Assert.True(policy.RequiredFutureCiphertextHeadroom(8) <= budget.MaxCiphertextBytes);
    }

    [Theory]
    [InlineData(0, 16777216L)]
    [InlineData(17, 16777216L)]
    [InlineData(4, 0L)]
    [InlineData(16, 68719476736L)]
    public void InvalidOrUnsupportedCombinedGeometryIsRejected(int roots, long bytes)
    {
        var mode = new V8NormalLocalWriteServingOptions { MaxRetainedInitialRoots = roots, MaxInitialFileBytes = bytes };
        Assert.Throws<InvalidDataException>(() => V8NormalWriterAdmissionLimits.Create(mode, 1, V8PairVerificationBudget.Default));
    }
}
