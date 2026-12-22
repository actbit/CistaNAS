using System.Security.Cryptography;

namespace CistaNAS.Shared.Crypto.V8;

public static partial class V8CommunicationIdentity
{
    /// <summary>Sign only confirmed owner-local file metadata. The application must check a
    /// successful durable save and exact generation; do not sign an arbitrary server response.</summary>
    public static V8ConferredFileProof SignFileProof(ReadOnlySpan<byte> communicationPassphrase,
        ReadOnlySpan<byte> salt, int version, Guid deployment, V8SlotSignerPin enrolledOwner,
        V8PinnedReadScope scope, ReadOnlySpan<byte> encryptedMetadata)
    {
        ArgumentNullException.ThrowIfNull(enrolledOwner);
        if (!V8ConferredFileVerification.ValidScope(scope) || scope.File.DeploymentId != deployment
            || encryptedMetadata.Length is < 1 or > V8ConferredFileVerification.MaxEncryptedMetadataBytes)
            throw new ArgumentException("The statement must match an exact file in the enrolled deployment.", nameof(scope));
        byte[] digest = SHA256.HashData(encryptedMetadata);
        byte[] message = V8ConferredFileVerification.SigningMessage(scope, enrolledOwner.UserId, digest);
        var key = DerivePrivateKey(communicationPassphrase, salt, version, deployment, enrolledOwner.UserId);
        RequireEnrolledKey(key, enrolledOwner);
        return new(scope, enrolledOwner.UserId, digest, V8SlotSignatures.Sign(message, key));
    }
}
