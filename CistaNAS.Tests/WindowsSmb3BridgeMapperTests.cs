using CistaNAS.Client.Services;

namespace CistaNAS.Tests;

public sealed class WindowsSmb3BridgeMapperTests
{
    [Fact]
    public void ABridgePlanIsScopedToOneVolumeSessionAndLoopbackDrive()
    {
        Guid volume = Guid.NewGuid(), bridgeSession = Guid.NewGuid();
        var plan = WindowsSmb3BridgeMapper.Plan(volume, volume, bridgeSession, "z:\\", 1445, "cistauser");
        Assert.Equal("Z:", plan.Drive);
        Assert.Equal($@"\\127.0.0.1\cista-{bridgeSession:N}", plan.RemotePath);
        Assert.Equal(1445, plan.Port);
    }

    [Fact]
    public void ABridgeCannotClaimAnotherVolumeOrAnEmptySession()
    {
        Guid volume = Guid.NewGuid();
        Assert.Throws<ArgumentException>(() =>
            WindowsSmb3BridgeMapper.Plan(volume, Guid.NewGuid(), Guid.NewGuid(), "Z:", 1445, "cistauser"));
        Assert.Throws<ArgumentException>(() =>
            WindowsSmb3BridgeMapper.Plan(volume, volume, Guid.Empty, "Z:", 1445, "cistauser"));
    }

    [Theory]
    [InlineData("Z:\\other", 1445, "cistauser")]
    [InlineData("Z:", 445, "cistauser")]
    [InlineData("Z:", 1445, "root")]
    [InlineData("Z:", 1445, "user\nshare")]
    public void RejectsInvalidMountInputs(string drive, int port, string user)
    {
        Guid id = Guid.NewGuid();
        Assert.ThrowsAny<ArgumentException>(() =>
            WindowsSmb3BridgeMapper.Plan(id, id, Guid.NewGuid(), drive, port, user));
    }
}
