using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Services.V8;
using Xunit;

namespace CistaNAS.StorageTests;

public sealed class V8MixedStoppedPairCaptureCommandTests
{
    [Fact]
    public void PriorOwnerSetRequiresExactDigestAndAllIndependentRoots()
    {
        Guid deployment = Guid.NewGuid();
        var pin = new V8SlotSignerPin("fixture-owner", new string('A', 64));
        V8QuiescedLocalPair.VolumeCut Cut(long revision) => new(new(deployment, Guid.NewGuid(), 1, revision), pin);
        var root = Cut(2);
        var priorExtension = Cut(3);
        var newExtension = Cut(4);
        var current = new[] { newExtension, root, priorExtension };
        var digest = V8PostgreSqlWriterAdmission.OwnerSetDigest([root, priorExtension]);
        var prior = Assert.IsType<V8QuiescedLocalPair.VolumeCut[]>(
            V8MixedStoppedPairCaptureCommand.FindExactPriorCuts(current, [root], digest));
        Assert.Equal(2, prior.Length);
        Assert.Contains(root, prior); Assert.Contains(priorExtension, prior);
        Assert.DoesNotContain(newExtension, prior);
        Assert.Null(V8MixedStoppedPairCaptureCommand.FindExactPriorCuts(current, [newExtension], digest));
        Assert.Null(V8MixedStoppedPairCaptureCommand.FindExactPriorCuts(current, [root], new string('0', 64)));
        Assert.Null(V8MixedStoppedPairCaptureCommand.FindExactPriorCuts(current, [], digest));
        // Current catalog revisions may advance: only the owner/volume/epoch pin set is bound.
        var later = current.Select(c => c with { Expected = c.Expected with { CatalogRevision = c.Expected.CatalogRevision + 1 } }).ToArray();
        var found = V8MixedStoppedPairCaptureCommand.FindExactPriorCuts(later, [root], digest);
        Assert.NotNull(found);
        Assert.Equal(digest, V8PostgreSqlWriterAdmission.OwnerSetDigest(found!));
    }
}
