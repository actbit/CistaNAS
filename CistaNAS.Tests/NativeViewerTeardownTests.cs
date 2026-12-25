using CistaNAS.Mobile.Core.Services;
using Xunit;

namespace CistaNAS.Tests;

public sealed class NativeViewerTeardownTests
{
    [Fact]
    public void ReleaseAndDisposeFailuresDoNotSkipOtherStepsOrPlatformTeardown()
    {
        List<string> steps = [];
        int failures = NativeViewerTeardown.Complete(
            () => steps.Add("platform"),
            () => steps.Add("cancel source"),
            () => { steps.Add("release native player"); throw new InvalidOperationException(); },
            () => { steps.Add("dispose native wrapper"); throw new ObjectDisposedException("fixture"); },
            () => steps.Add("dispose media source"),
            () => steps.Add("dispose handlers"));

        Assert.Equal(2, failures);
        Assert.Equal(new[] { "cancel source", "release native player", "dispose native wrapper",
            "dispose media source", "dispose handlers", "platform" }, steps);
    }

    [Fact]
    public void PlatformCompletionFailureIsNotSwallowed()
    {
        bool disposed = false;
        Assert.Throws<InvalidOperationException>(() => NativeViewerTeardown.Complete(
            () => throw new InvalidOperationException(),
            () => disposed = true));
        Assert.True(disposed);
    }
}
