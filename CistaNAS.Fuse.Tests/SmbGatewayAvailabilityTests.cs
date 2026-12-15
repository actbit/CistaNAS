using CistaNAS.Client.Api;
using CistaNAS.FileSystem;
using CistaNAS.FileSystem.Smb;

namespace CistaNAS.Fuse.Tests;

public sealed class SmbGatewayAvailabilityTests
{
    [Fact]
    public async Task UnsupportedTransportFailsClosedEvenWithValidSmb3Settings()
    {
        using var http = new HttpClient { BaseAddress = new Uri("http://127.0.0.1:1/") };
        using var fs = new E2eeFileSystem(new CistaNasApiClient(http), "fixture", 4096,
            new E2eeKeyRing(new byte[32]));
        await using var gateway = new E2eeSmb3Gateway(fs, new E2eeSmb3GatewayOptions
        {
            RequireSigning = true,
            EnableEncryption = true,
            PasswordResolver = _ => throw new InvalidOperationException("No credentials should be requested.")
        });

        var error = await Assert.ThrowsAsync<PlatformNotSupportedException>(async () => await gateway.StartAsync());
        Assert.Contains("No listener was opened", error.Message);
        Assert.False(gateway.IsRunning);
        await gateway.StopAsync();
    }
}
