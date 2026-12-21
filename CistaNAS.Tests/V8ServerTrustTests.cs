using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Tests;

public sealed class V8ServerTrustTests
{
    [Fact]
    public void IndependentlyPinnedIdentityMustMatchOriginDeploymentAndActualPublicKey()
    {
        var deployment = Guid.NewGuid();
        var key = new byte[1952];
        var origin = new Uri("https://example.invalid/");
        var pin = new V8SlotSignerPin("operator-designated-server",
            V8SlotSignatures.GetFingerprint(key).ToLowerInvariant());
        var trust = V8ServerTrust.Provision(origin, deployment, pin);
        var card = V8ContactIdentity.CreateCard(deployment, pin.UserId, key);

        Assert.True(trust.Matches(new Uri("https://EXAMPLE.invalid:443/"), card));
        Assert.False(trust.Matches(new Uri("https://example.invalid:444/"), card));
        Assert.False(trust.Matches(new Uri("https://other.invalid/"), card));
        Assert.False(trust.Matches(new Uri("http://example.invalid/"), card));
        Assert.False(trust.Matches(null, card));
        Assert.False(trust.Matches(origin, null));
        Assert.False(trust.Matches(origin, card with { DeploymentId = Guid.NewGuid() }));
        Assert.False(trust.Matches(origin, card with { UserId = "different" }));
        key[0] = 1;
        Assert.False(trust.Matches(origin, card with { SigningPublicKey = key }));
        Assert.False(trust.Matches(origin, V8ContactIdentity.CreateCard(deployment, pin.UserId, key)));
        Assert.True(trust.Matches(origin, card)); // mismatch never updates the provisioned pin
    }

    [Theory]
    [InlineData("http://example.invalid/")]
    [InlineData("https://user@example.invalid/")]
    [InlineData("https://example.invalid/path")]
    [InlineData("https://example.invalid/?query")]
    [InlineData("https://example.invalid/#fragment")]
    public void NonOriginOrInsecureConfigurationFails(string value) =>
        Assert.Throws<ArgumentException>(() => V8ServerTrust.Provision(new Uri(value),
            Guid.NewGuid(), new("server", new string('A', 64))));

    [Fact]
    public void MissingDeploymentOrPinFails()
    {
        var origin = new Uri("https://example.invalid/");
        Assert.Throws<ArgumentException>(() => V8ServerTrust.Provision(origin, Guid.Empty,
            new("server", new string('A', 64))));
        Assert.Throws<ArgumentException>(() => V8ServerTrust.Provision(origin, Guid.NewGuid(),
            new("server", "")));
    }
}
