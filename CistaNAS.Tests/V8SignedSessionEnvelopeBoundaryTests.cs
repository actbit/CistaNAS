using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V8;
using Org.BouncyCastle.Crypto.Parameters;

namespace CistaNAS.Tests;

public sealed class V8SignedSessionEnvelopeBoundaryTests
{
    [Theory]
    [InlineData("valid-owner")]
    [InlineData("valid-recipient")]
    [InlineData("body")]
    [InlineData("account")]
    [InlineData("login")]
    [InlineData("deployment")]
    [InlineData("origin")]
    [InlineData("role")]
    [InlineData("slot")]
    [InlineData("volume")]
    [InlineData("epoch")]
    [InlineData("authority")]
    [InlineData("policy-generation")]
    [InlineData("policy-digest")]
    [InlineData("cancel")]
    [InlineData("unbound-proof")]
    [InlineData("oversized")]
    [InlineData("unsigned")]
    public void OnlyExactSignedSnapshotReturnsOwnedOpaqueBytes(string variant)
    {
        using var life = new CancellationTokenSource();
        var server = MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_65, RandomNumberGenerator.GetBytes(32));
        var uri = new Uri("https://example.invalid:8443/");
        var deployment = Guid.NewGuid();
        var card = V8ContactIdentity.CreateCard(deployment, "server", server.GetPublicKey().GetEncoded());
        var trust = V8ServerTrust.Provision(uri, deployment, new(card.UserId, card.Fingerprint));
        var expected = new V8SessionEnvelopeScope(deployment, Guid.NewGuid(), "account", Guid.NewGuid(), 1, 2,
            V8SessionEnvelopeRole.Recipient, Guid.NewGuid(), 3, new string('A', 64));
        if (variant is "valid-owner") expected = expected with
        {
            Role = V8SessionEnvelopeRole.Owner, ReceiverSlot = default, PolicyGeneration = 0, PolicyDigest = null,
        };
        var boundary = new V8SignedSessionEnvelopeBoundary(trust, expected, life.Token);
        byte[] body = [1, 2, 3, 4];
        byte[]? signature = V8SlotSignatures.Sign(boundary.CreateSigningMessage(body), server);
        V8SessionEnvelopeScope current = expected;
        var responseOrigin = uri;
        switch (variant)
        {
            case "body": body[0] ^= 1; break;
            case "account": current = current with { AccountId = "someone-else" }; break;
            case "login": current = current with { LoginInstance = Guid.NewGuid() }; break;
            case "deployment": current = current with { DeploymentId = Guid.NewGuid() }; break;
            case "origin": responseOrigin = new UriBuilder(uri) { Port = 443 }.Uri; break;
            case "role": current = current with { Role = V8SessionEnvelopeRole.Owner }; break;
            case "slot": current = current with { ReceiverSlot = Guid.NewGuid() }; break;
            case "volume": current = current with { VolumeId = Guid.NewGuid() }; break;
            case "epoch": current = current with { KeyEpoch = 2 }; break;
            case "authority": current = current with { AuthorityRevision = 4 }; break;
            case "policy-generation": current = current with { PolicyGeneration = 4 }; break;
            case "policy-digest": current = current with { PolicyDigest = new string('B', 64) }; break;
            case "cancel": life.Cancel(); break;
            case "unbound-proof":
                // Strip the nested proof transcript from this exact attempt, retaining its nonce.
                byte[] compound = boundary.CreateSigningMessage(body);
                int offset = "CistaNAS/v8/server-session-envelope/v1\0"u8.Length;
                int size = System.Buffers.Binary.BinaryPrimitives.ReadInt32LittleEndian(compound.AsSpan(offset, 4));
                signature = V8SlotSignatures.Sign(compound.AsSpan(offset + 4, size).ToArray(), server);
                break;
            case "oversized": body = new byte[V8SignedSessionEnvelopeBoundary.MaxEnvelopeBytes + 1]; break;
            case "unsigned": signature = null; break;
        }
        var result = boundary.VerifyOpaqueEnvelope(responseOrigin, card, current, body, signature);
        if (variant.StartsWith("valid-", StringComparison.Ordinal))
        {
            byte[] owned = Assert.IsType<byte[]>(result);
            Assert.Equal(body, owned);
            body[0] ^= 1;
            Assert.NotEqual(body[0], owned[0]);
        }
        else Assert.Null(result);
        Assert.Null(boundary.VerifyOpaqueEnvelope(uri, card, expected, [1, 2, 3, 4], signature));
    }
}
