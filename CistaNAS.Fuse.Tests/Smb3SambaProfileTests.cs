using CistaNAS.FileSystem.Smb;

namespace CistaNAS.Fuse.Tests;

public sealed class Smb3SambaProfileTests
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void LimitsTheShareAndRequiresModernProtectedTransport(bool readOnly)
    {
        string profile = Smb3SambaProfile.Render("/run/user/1000/cistanas-123", "cista_user", 1445, readOnly);
        Assert.Contains("interfaces = lo", profile);
        Assert.Contains("hosts allow = 127.0.0.1", profile);
        Assert.Contains("hosts deny = ALL", profile);
        Assert.Contains("ncalrpc dir = /run/user/1000/cistanas-123/run/ncalrpc", profile);
        Assert.Contains("bind interfaces only = yes", profile);
        Assert.Contains("disable netbios = yes", profile);
        Assert.Contains("smb ports = 1445", profile);
        Assert.Contains("server min protocol = SMB3_00", profile);
        Assert.Contains("server signing = mandatory", profile);
        Assert.Contains("server smb encrypt = required", profile);
        Assert.Contains("map to guest = Never", profile);
        Assert.Contains("guest ok = no", profile);
        Assert.Contains("valid users = cista_user", profile);
        Assert.Contains("path = /run/user/1000/cistanas-123/mount", profile);
        Assert.Contains("read only = " + (readOnly ? "yes" : "no"), profile);
        Assert.Contains("follow symlinks = no", profile);
        Assert.Contains("wide links = no", profile);
        Assert.Contains("passdb backend = tdbsam:/run/user/1000/cistanas-123/private/passdb.tdb", profile);
    }

    [Theory]
    [InlineData("/")]
    [InlineData("relative")]
    [InlineData("/tmp/../srv")]
    [InlineData("/tmp//data")]
    [InlineData("/tmp/%U")]
    [InlineData("/tmp/yes\n[other]")]
    public void RejectsAmbiguousOrInjectedPaths(string path)
        => Assert.Throws<ArgumentException>(() => Smb3SambaProfile.Render(path, "cista", 1445, true));

    [Theory]
    [InlineData("root")]
    [InlineData("guest")]
    [InlineData("nobody")]
    [InlineData("name,alice")]
    [InlineData("@group")]
    [InlineData("fake\ninclude = /tmp/config")]
    public void RejectsPrivilegedOrAmbiguousUsers(string user)
        => Assert.Throws<ArgumentException>(() => Smb3SambaProfile.Render("/run/user/1000/cista", user, 1445, true));
}
