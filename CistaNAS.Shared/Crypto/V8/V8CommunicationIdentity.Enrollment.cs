using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Parameters;

namespace CistaNAS.Shared.Crypto.V8;

public static partial class V8CommunicationIdentity
{
    /// <summary>Derives the local public identity and signs its immutable enrollment fields in one
    /// operation. The caller must provide the deployment and stable user ID of the current account.</summary>
    public static V8IdentityEnrollment CreateEnrollment(ReadOnlySpan<byte> passphraseUtf8, ReadOnlySpan<byte> salt,
        int version, Guid deploymentId, string authenticatedUserId)
    {
        // Validate lengths before copying caller data. Only a public salt snapshot leaves this operation.
        if (salt.Length != SaltSize) throw new ArgumentException("Invalid V8 communication identity salt.", nameof(salt));
        if (!V8ContactIdentity.IsUserId(authenticatedUserId))
            throw new ArgumentException("Invalid V8 enrollment user ID.", nameof(authenticatedUserId));

        byte[] enrollmentSalt = salt.ToArray();
        var key = DerivePrivateKey(passphraseUtf8, enrollmentSalt, version, deploymentId, authenticatedUserId);
        var card = V8ContactIdentity.CreateCard(deploymentId, authenticatedUserId, key.GetPublicKeyEncoded());
        return new(card, version, enrollmentSalt, V8SlotSignatures.Sign(
            V8IdentityEnrollmentProof.Encode(card, version, enrollmentSalt), key));
    }
    // Browser Argon2id performs only the fixed memory-hard stage. The
    // enrolled identity and proof use the same native contextual derivation.
    internal static V8IdentityEnrollment CreateEnrollmentFromArgonBase(byte[] baseKey, byte[] salt,
        int version, Guid deploymentId, string authenticatedUserId)
    {
        if (!V8ContactIdentity.IsUserId(authenticatedUserId))
            throw new ArgumentException("Invalid V8 enrollment user ID.", nameof(authenticatedUserId));
        byte[] seed = DeriveSeedFromArgonBase(baseKey, salt, version, deploymentId, authenticatedUserId);
        try
        {
            byte[] enrollmentSalt = salt.ToArray();
            var key = MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_65, seed);
            var card = V8ContactIdentity.CreateCard(deploymentId, authenticatedUserId, key.GetPublicKeyEncoded());
            return new(card, version, enrollmentSalt,
                V8SlotSignatures.Sign(V8IdentityEnrollmentProof.Encode(card, version, enrollmentSalt), key));
        }
        finally { CryptographicOperations.ZeroMemory(seed); }
    }
}
