using CistaNAS.Client.Security;
using CistaNAS.Client.Services;
using CistaNAS.Client.ViewModels;

namespace CistaNAS.Viewer.Tests;

public sealed class ViewerBuildTests
{
    [Fact]
    public async Task ViewerDoesNotReferenceDokanOrEnableLocalMount()
    {
        Assert.False(new MainViewModel().CanMountDrives);
        Assert.DoesNotContain(typeof(MountService).Assembly.GetReferencedAssemblies(), a => a.Name == "DokanNet");
        await Assert.ThrowsAsync<PlatformNotSupportedException>(() => new MountService().UnmountAsync("example"));
    }

    [Fact]
    public void SecureBufferCanBeUsedAndIsClearedOnThisOS()
    {
        byte[] bytes = [1, 2, 3];
        using (var buffer = new SecureBuffer(bytes))
            Assert.Equal(3, buffer.Span.Length);
        Assert.All(bytes, b => Assert.Equal(0, b));
    }
}
