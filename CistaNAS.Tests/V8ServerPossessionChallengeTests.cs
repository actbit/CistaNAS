using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V8;
using Org.BouncyCastle.Crypto.Parameters;

namespace CistaNAS.Tests;

public sealed class V8ServerPossessionChallengeTests
{
    private readonly MLDsaPrivateKeyParameters _key = MLDsaPrivateKeyParameters.FromSeed(
        MLDsaParameters.ml_dsa_65, RandomNumberGenerator.GetBytes(32));
    private readonly Uri _origin = new("https://v8.example.invalid:8443/");
    private readonly Guid _deployment = Guid.NewGuid();

    private (V8ServerTrust Trust, V8ContactIdentityCard Card) State()
    {
        var card = V8ContactIdentity.CreateCard(_deployment, "test-server", _key.GetPublicKey().GetEncoded());
        return (V8ServerTrust.Provision(_origin, _deployment, new(card.UserId, card.Fingerprint)), card);
    }

    [Fact]
    public async Task DetachedProofConsumesOneChallengeAcrossConcurrentAttempts()
    {
        var (trust, card) = State();
        var attempt = new V8ServerPossessionChallenge(trust);
        var signature = V8SlotSignatures.Sign(attempt.CreateSigningMessage(), _key);
        // A card match alone leaves the challenge unauthenticated.
        Assert.True(trust.Matches(_origin, card));
        var replies = await Task.WhenAll(Enumerable.Range(0, 6).Select(_ =>
            Task.Run(() => attempt.TryVerify(_origin, card, signature))));
        Assert.Single(replies, success => success);
        Assert.False(attempt.TryVerify(_origin, card, signature));
        Assert.False(new V8ServerPossessionChallenge(trust).TryVerify(_origin, card, signature));
    }

    [Theory]
    [InlineData("origin")]
    [InlineData("deployment")]
    [InlineData("identity")]
    [InlineData("key")]
    [InlineData("domain")]
    [InlineData("expired")]
    [InlineData("rollback")]
    public void WrongScopeOrExpiredProofFailsAndCannotBeReused(string wrong)
    {
        var (trust, card) = State();
        var clock = new Clock();
        var attempt = new V8ServerPossessionChallenge(trust, clock);
        var origin = _origin;
        var supplied = card;
        var signBytes = attempt.CreateSigningMessage();
        switch (wrong)
        {
            case "origin": origin = new("https://v8.example.invalid:443/"); break;
            case "deployment": supplied = card with { DeploymentId = Guid.NewGuid() }; break;
            case "identity": supplied = card with { UserId = "another-server" }; break;
            case "key":
                var altered = card.SigningPublicKey.ToArray();
                altered[0] ^= 1;
                supplied = card with { SigningPublicKey = altered };
                break;
            case "domain": signBytes[0] ^= 1; break;
            case "expired": clock.Wall = clock.Wall.AddSeconds(30); break;
            case "rollback":
                clock.Timestamp += 30 * clock.TimestampFrequency;
                clock.Wall = clock.Wall.AddMinutes(-3);
                break;
        }
        Assert.False(attempt.TryVerify(origin, supplied, V8SlotSignatures.Sign(signBytes, _key)));
        Assert.False(attempt.TryVerify(_origin, card, V8SlotSignatures.Sign(attempt.CreateSigningMessage(), _key)));
    }

    private sealed class Clock : TimeProvider
    {
        internal DateTimeOffset Wall = new(2026, 12, 21, 0, 0, 0, TimeSpan.Zero);
        internal long Timestamp = 1;
        public override DateTimeOffset GetUtcNow() => Wall;
        public override long GetTimestamp() => Timestamp;
        public override long TimestampFrequency => 1000;
    }
}
