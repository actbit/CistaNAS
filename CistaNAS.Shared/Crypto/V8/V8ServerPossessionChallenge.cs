using System.Security.Cryptography;
using System.Text;

namespace CistaNAS.Shared.Crypto.V8;

/// <summary>Internal verifier-owned, single-use proof of a pinned server signing identity.
/// Not a transport session, traffic key exchange, account authorization, or wire contract.</summary>
internal sealed class V8ServerPossessionChallenge
{
    private static readonly TimeSpan Lifetime = TimeSpan.FromSeconds(30);
    private readonly V8ServerTrust _trust;
    private readonly TimeProvider _clock;
    private readonly long _started;
    private readonly long _expiresUnixMilliseconds;
    private readonly byte[] _nonce = RandomNumberGenerator.GetBytes(32);
    private int _used;

    internal V8ServerPossessionChallenge(V8ServerTrust trust, TimeProvider? clock = null)
    {
        _trust = trust ?? throw new ArgumentNullException(nameof(trust));
        _clock = clock ?? TimeProvider.System;
        _started = _clock.GetTimestamp();
        _expiresUnixMilliseconds = _clock.GetUtcNow().Add(Lifetime).ToUnixTimeMilliseconds();
    }

    // Internal canonical fixture bytes only. BinaryWriter integers/UTF-8 field lengths are
    // little endian, GUID is network byte order. Never use an endpoint or role from a reply.
    internal byte[] CreateSigningMessage()
    {
        using var stream = new MemoryStream();
        using var writer = new BinaryWriter(stream, Encoding.UTF8);
        writer.Write("CistaNAS/v8/pinned-server-possession/v1\0"u8);
        writer.Write(_trust.DeploymentId.ToByteArray(bigEndian: true));
        WriteString(_trust.Origin.IdnHost.ToLowerInvariant());
        writer.Write(_trust.Origin.Port);
        WriteString(_trust.Signer.UserId);
        writer.Write(Convert.FromHexString(_trust.Signer.Fingerprint));
        writer.Write(_expiresUnixMilliseconds);
        writer.Write(_nonce);
        writer.Flush();
        return stream.ToArray();

        void WriteString(string value)
        {
            var bytes = Encoding.UTF8.GetBytes(value);
            writer.Write(bytes.Length);
            writer.Write(bytes);
        }
    }

    // One attempted reply consumes the challenge, including a rejected reply. The origin is
    // supplied by the already-authenticated caller transport, not by response JSON.
    internal bool TryVerify(Uri? authenticatedOrigin, V8ContactIdentityCard? card, byte[]? signature)
        => VerifyOnce(authenticatedOrigin, card, signature, CreateSigningMessage);

    // Both proof variants share a single-use challenge. A possession signature alone
    // cannot pass the envelope role's separate canonical transcript.
    internal bool VerifyOnce(Uri? authenticatedOrigin, V8ContactIdentityCard? card,
        byte[]? signature, Func<byte[]?> createBoundMessage)
    {
        if (Interlocked.Exchange(ref _used, 1) != 0 || !Fresh()
            || card?.SigningPublicKey is not { Length: V8SlotSignatures.PublicKeyLength }
            || signature is not { Length: V8SlotSignatures.SignatureLength })
            return false;

        // Use the same single owned key snapshot for both the pin check and detached verify.
        var snapshot = card with { SigningPublicKey = card.SigningPublicKey.ToArray() };
        if (!_trust.Matches(authenticatedOrigin, snapshot))
            return false;
        try
        {
            var message = createBoundMessage();
            return message is not null && V8SlotSignatures.Verify(message, signature.ToArray(), snapshot.SigningPublicKey)
                && Fresh();
        }
        catch (ArgumentException) { return false; }
    }

    private bool Fresh()
    {
        var elapsed = _clock.GetElapsedTime(_started);
        return elapsed >= TimeSpan.Zero && elapsed < Lifetime
            && _clock.GetUtcNow().ToUnixTimeMilliseconds() < _expiresUnixMilliseconds;
    }
}
