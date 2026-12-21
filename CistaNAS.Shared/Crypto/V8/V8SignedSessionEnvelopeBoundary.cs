using System.Text;

namespace CistaNAS.Shared.Crypto.V8;

internal enum V8SessionEnvelopeRole : byte { Owner = 1, Recipient = 2 }

// Only a trusted resolver using the concrete authenticated login and current server-owned authority may supply this snapshot.
// Capture login identity, lifetime and authority once per snapshot; never fall back to reply fields. All fields are immutable values.
internal sealed record V8SessionEnvelopeScope(Guid DeploymentId, Guid LoginInstance, string AccountId,
    Guid VolumeId, int KeyEpoch, long AuthorityRevision, V8SessionEnvelopeRole Role,
    Guid ReceiverSlot = default, int PolicyGeneration = 0, string? PolicyDigest = null);

/// <summary>Dormant verifier for a signed opaque response, not granting transport or file authorization.</summary>
internal sealed class V8SignedSessionEnvelopeBoundary
{
    internal const int MaxEnvelopeBytes = 4096;
    private readonly V8ServerPossessionChallenge _challenge;
    private readonly V8SessionEnvelopeScope _expected;
    private readonly CancellationToken _loginLifetime;

    internal V8SignedSessionEnvelopeBoundary(V8ServerTrust trust, V8SessionEnvelopeScope expected,
        CancellationToken loginLifetime, TimeProvider? clock = null)
    {
        ArgumentNullException.ThrowIfNull(trust);
        ArgumentNullException.ThrowIfNull(expected);
        if (expected.DeploymentId != trust.DeploymentId || expected.LoginInstance == Guid.Empty
            || !V8ContactIdentity.IsUserId(expected.AccountId) || expected.VolumeId == Guid.Empty
            || expected.KeyEpoch < 1 || expected.AuthorityRevision < 0 || !loginLifetime.CanBeCanceled
            || !ValidRole(expected))
            throw new ArgumentException("An independent, bounded live scope is required.", nameof(expected));

        _expected = expected;
        _loginLifetime = loginLifetime;
        _challenge = new(trust, clock);
    }

    private static bool ValidRole(V8SessionEnvelopeScope scope) => scope.Role switch
    {
        V8SessionEnvelopeRole.Owner => scope.ReceiverSlot == Guid.Empty && scope.PolicyGeneration == 0 && scope.PolicyDigest is null,
        V8SessionEnvelopeRole.Recipient => scope.ReceiverSlot != Guid.Empty && scope.PolicyGeneration > 0
            && scope.PolicyDigest is { Length: 64 } digest && digest.All(c => c is >= '0' and <= '9' or >= 'A' and <= 'F'),
        _ => false,
    };

    // The current scope is a fresh independently resolved authority snapshot. This
    // check does not turn that snapshot into a distributed lease or authorization.
    internal byte[]? VerifyOpaqueEnvelope(Uri? authenticatedOrigin, V8ContactIdentityCard? serverCard,
        V8SessionEnvelopeScope? current, byte[]? encodedEnvelope, byte[]? signature)
    {
        byte[]? owned = null;
        bool verified = _challenge.VerifyOnce(authenticatedOrigin, serverCard, signature, () =>
        {
            if (_loginLifetime.IsCancellationRequested || current != _expected
                || encodedEnvelope is not { Length: > 0 and <= MaxEnvelopeBytes })
                return null;
            owned = encodedEnvelope.ToArray();
            return CreateSigningMessage(owned);
        });
        return verified && !_loginLifetime.IsCancellationRequested ? owned : null;
    }

    // Fixture transcript only, not an independent approved server issuance or wire standard.
    // Integers and explicit length fields are LE; GUIDs are in network byte order.
    internal byte[] CreateSigningMessage(ReadOnlySpan<byte> envelope)
    {
        if (envelope.IsEmpty || envelope.Length > MaxEnvelopeBytes)
            throw new ArgumentException("Opaque envelope size is out of bounds.", nameof(envelope));
        using var stream = new MemoryStream();
        using var w = new BinaryWriter(stream);
        w.Write("CistaNAS/v8/server-session-envelope/v1\0"u8);
        Write(_challenge.CreateSigningMessage());
        w.Write(_expected.LoginInstance.ToByteArray(bigEndian: true));
        Write(Encoding.UTF8.GetBytes(_expected.AccountId));
        w.Write(_expected.VolumeId.ToByteArray(bigEndian: true));
        w.Write(_expected.KeyEpoch);
        w.Write(_expected.AuthorityRevision);
        w.Write((byte)_expected.Role);
        if (_expected.Role == V8SessionEnvelopeRole.Recipient)
        {
            w.Write(_expected.ReceiverSlot.ToByteArray(bigEndian: true));
            w.Write(_expected.PolicyGeneration);
            w.Write(Convert.FromHexString(_expected.PolicyDigest!));
        }
        Write(envelope);
        w.Flush();
        return stream.ToArray();

        void Write(ReadOnlySpan<byte> bytes)
        {
            w.Write(bytes.Length);
            w.Write(bytes);
        }
    }
}
