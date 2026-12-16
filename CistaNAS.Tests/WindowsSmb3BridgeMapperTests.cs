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

    [Fact]
    public void AnAttestationMustMatchTheExactLocalProtectedVolumeSession()
    {
        Guid volume = Guid.NewGuid(), session = Guid.NewGuid();
        var plan = WindowsSmb3BridgeMapper.Plan(volume, volume, session, "Z:", 1445, "cistauser");
        var good = new WindowsSmb3BridgeMapper.BridgeAttestation(volume, session, plan.Share,
            "127.0.0.1", "SMB3_11", Encrypted: true, Signed: true);
        WindowsSmb3BridgeMapper.Verify(plan, good);
        foreach (var invalid in new[]
        {
            good with { VolumeId = Guid.NewGuid() },
            good with { SessionId = Guid.NewGuid() },
            good with { Share = "other" },
            good with { ClientAddress = "192.0.2.1" },
            good with { Dialect = "SMB2_10" },
            good with { Encrypted = false },
            good with { Signed = false },
        })
            Assert.Throws<IOException>(() => WindowsSmb3BridgeMapper.Verify(plan, invalid));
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
