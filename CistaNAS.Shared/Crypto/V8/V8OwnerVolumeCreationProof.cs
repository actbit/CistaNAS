using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V7;

namespace CistaNAS.Shared.Crypto.V8;

/// <summary>Exact initial-volume statement. Volume ID is the idempotency key;
/// the owner signs the exact scoped public password envelope, not its plaintext.</summary>
public sealed record V8OwnerVolumeCreationProof(V8OwnerBootstrapScope Scope, string OwnerFingerprint, byte[] WrapSha256, byte[] Signature);
public sealed record V8SignedOwnerVolumeBootstrap(V8OwnerPasswordWrap PasswordWrap, V8OwnerVolumeCreationProof Proof);

public static class V8OwnerVolumeCreationVerification
{
    internal static V8OwnerPasswordWrap SnapshotWrap(V8OwnerPasswordWrap wrap)
    {
        if (!V8OwnerPasswordBootstrap.HasSupportedWrap(wrap)) throw new ArgumentException("Invalid V8 initial owner wrap.");
        return wrap with { Kdf = wrap.Kdf with { Salt = wrap.Kdf.Salt.ToArray() },
            WrappedMasterKey = wrap.WrappedMasterKey with { Nonce = wrap.WrappedMasterKey.Nonce.ToArray(),
                Ciphertext = wrap.WrappedMasterKey.Ciphertext.ToArray(), Tag = wrap.WrappedMasterKey.Tag.ToArray() } };
    }

    public static byte[] WrapDigest(V8OwnerPasswordWrap wrap)
    {
        if (!V8OwnerPasswordBootstrap.HasSupportedWrap(wrap)) throw new ArgumentException("Invalid V8 initial owner wrap.");
        var k = wrap.Kdf; var encrypted = wrap.WrappedMasterKey;
        return SHA256.HashData(V7BinaryEncoding.EncodeDomain("CistaNAS/v8/initial-owner-wrap-digest/1",
            V7ContextField.String("wrapType", wrap.WrapType), V7ContextField.String("kdf", k.Algorithm),
            V7ContextField.Int32("iterations", k.Iterations), V7ContextField.Int32("memoryKiB", k.MemoryKiB),
            V7ContextField.Int32("timeCost", k.TimeCost), V7ContextField.Int32("parallelism", k.Parallelism),
            V7ContextField.Bytes("salt", k.Salt), V7ContextField.String("algorithm", encrypted.Algorithm),
            V7ContextField.Bytes("nonce", encrypted.Nonce), V7ContextField.Bytes("ciphertext", encrypted.Ciphertext),
            V7ContextField.Bytes("tag", encrypted.Tag)));
    }

    internal static byte[] SigningMessage(V8OwnerBootstrapScope scope, string fingerprint, byte[] digest)
    {
        _ = V8OwnerPasswordBootstrap.GetBinding(scope);
        if (fingerprint is not { Length: 64 } || !fingerprint.All(Uri.IsHexDigit) || digest is not { Length: 32 })
            throw new ArgumentException("Invalid V8 owner creation fingerprint or wrap digest.");
        return V7BinaryEncoding.EncodeDomain("CistaNAS/v8/signed-owner-volume-creation/ml-dsa-65/1",
            V7ContextField.String("deployment", scope.DeploymentId.ToString("N")), V7ContextField.String("volume", scope.VolumeId.ToString("N")),
            V7ContextField.String("owner", scope.OwnerId), V7ContextField.Int32("protocol", scope.ProtocolVersion),
            V7ContextField.Int32("epoch", scope.KeyEpoch), V7ContextField.Bytes("ownerFingerprint", Convert.FromHexString(fingerprint)),
            V7ContextField.Bytes("wrapDigest", digest));
    }

    public static bool Verify(V8SignedOwnerVolumeBootstrap? signed, V8OwnerBootstrapScope expected,
        V8SlotSignerPin independentlyPinnedOwner, V8ContactIdentityCard enrolledCard)
    {
        if (signed?.Proof is not { } proof || proof.Scope != expected || proof.WrapSha256 is not { Length: 32 }
            || proof.Signature is not { Length: V8SlotSignatures.SignatureLength } || !V8OwnerPasswordBootstrap.HasSupportedWrap(signed.PasswordWrap)
            || !string.Equals(expected.OwnerId, independentlyPinnedOwner.UserId, StringComparison.Ordinal)
            || !string.Equals(proof.OwnerFingerprint, independentlyPinnedOwner.Fingerprint, StringComparison.OrdinalIgnoreCase)
            || !V8ContactIdentity.TryConfirmPin(enrolledCard, expected.DeploymentId, expected.OwnerId, independentlyPinnedOwner.Fingerprint, out _)) return false;
        try
        {
            return CryptographicOperations.FixedTimeEquals(WrapDigest(signed.PasswordWrap), proof.WrapSha256)
                && V8SlotSignatures.Verify(SigningMessage(expected, proof.OwnerFingerprint, proof.WrapSha256), proof.Signature, enrolledCard.SigningPublicKey);
        }
        catch (ArgumentException) { return false; }
    }
}
