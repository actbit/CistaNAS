using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using CistaNAS.Shared.Crypto.V7;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;

namespace CistaNAS.Web.Services.V8;

// Draft: standalone strict framing and cryptographic verification for retained
// historical policy. Authorization must separately bind the live grant/epoch,
// immutable slot key, current recipient identity, and independently pinned owner.
internal static class V8SlotPolicyHistoryCodec
{
    internal const int MaxRecordBytes = 384 * 1024;
    // Bounded independently of current quota. No age-based deletion or silent pruning.
    internal const int MaxHistoryRecords = 4096;
    internal const long MaxTotalHistoryBytes = 64L * 1024 * 1024;
    private static readonly JsonSerializerOptions Strict = new()
    {
        MaxDepth = 12, AllowDuplicateProperties = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        PropertyNameCaseInsensitive = false,
    };

    internal static V8SlotPolicyHistoryRecord EncodeVerified(V8ReceiverSlotRegistration registration,
        Guid deployment, Guid slotId, V8SlotSignerPin receiverPin, byte[] receiverKey)
    {
        if (!VerifyRegistration(registration, deployment, slotId, receiverPin, receiverKey))
            throw new InvalidDataException("Invalid historical receiver policy.");
        byte[] body = JsonSerializer.SerializeToUtf8Bytes(registration, Strict);
        if (body.Length is < 1 or > MaxRecordBytes)
            throw new InvalidDataException("Historical receiver policy exceeds its bound.");
        return new() { SlotId = slotId, PolicyGeneration = registration.Policy.Generation,
            PolicySha256 = V8SlotSignatures.GetPolicyDigest(registration.Policy), Registration = body };
    }

    internal static V8ReceiverSlotRegistration? DecodeVerified(V8SlotPolicyHistoryRecord row,
        Guid deployment, Guid slotId, int generation, byte[] expectedDigest,
        V8ReceiverSlotRegistration current, V8SlotSignerPin receiverPin, byte[] receiverKey)
    {
        if (row.SlotId != slotId || row.PolicyGeneration != generation
            || generation < 1 || generation >= current.Policy.Generation
            || row.Registration is not { Length: > 0 and <= MaxRecordBytes }
            || row.PolicySha256 is not { Length: 32 } || expectedDigest is not { Length: 32 }
            || !CryptographicOperations.FixedTimeEquals(row.PolicySha256, expectedDigest)) return null;
        try
        {
            var old = JsonSerializer.Deserialize<V8ReceiverSlotRegistration>(row.Registration, Strict);
            if (old is null || !VerifyRegistration(old, deployment, slotId, receiverPin, receiverKey)
                || old.Policy.Generation != generation
                || !CryptographicOperations.FixedTimeEquals(V8SlotSignatures.GetPolicyDigest(old.Policy), expectedDigest)
                || old.Policy.DerivationVersion != current.Policy.DerivationVersion
                || !old.Policy.DerivationSalt.AsSpan().SequenceEqual(current.Policy.DerivationSalt)
                || !old.SlotEncryptionPublicKey.AsSpan().SequenceEqual(current.SlotEncryptionPublicKey)) return null;
            return old;
        }
        catch (JsonException) { return null; }
        catch (ArgumentException) { return null; }
        catch (InvalidDataException) { return null; }
    }

    internal static bool VerifyRegistration(V8ReceiverSlotRegistration? registration,
        Guid deployment, Guid slotId, V8SlotSignerPin pin, byte[] key)
    {
        if (registration?.Policy is not { Generation: > 0 } policy
            || policy.DeploymentId != deployment || policy.SlotId != slotId || policy.RecipientId != pin.UserId
            || policy.MaxVolumes is < 1 or > 1024 || policy.DerivationVersion != V8SlotIdentity.DerivationVersion
            || policy.DerivationSalt?.Length != V8SlotIdentity.SaltSize || policy.SlotPublicKeySha256?.Length != 32
            || policy.Owners is null || policy.Owners.Count > 64 || policy.Owners.Any(p => p is null)
            || registration.PolicySignature?.Length != 3309
            || registration.SlotEncryptionPublicKey is not { Length: 22696 }
            || registration.UserSet is null || registration.UserSet.Count != policy.Owners.Count
            || registration.UserSet.Any(e => e is null || e.Signature?.Length != 3309)
            || registration.UserSet.Select(e => e.UserId).Distinct(StringComparer.Ordinal).Count() != registration.UserSet.Count)
            return false;
        try
        {
            var parsed = V7HybridKemProvider.DeserializePublicKey(registration.SlotEncryptionPublicKey);
            return parsed.Sntrup761.Length == 1158 && parsed.FrodoKem1344Shake.Length == 21520
                && V7HybridKemProvider.SerializePublicKey(parsed).AsSpan().SequenceEqual(registration.SlotEncryptionPublicKey)
                && V8SlotSignatures.VerifyPolicy(policy, registration.PolicySignature, pin, key, deployment, slotId, policy.Generation)
                && V8SlotSignatures.MatchesSlotEncryptionKey(policy, registration.SlotEncryptionPublicKey)
                && registration.UserSet.All(e => V8SlotSignatures.VerifyUserSetEntry(policy,e,pin,key));
        }
        catch (ArgumentException) { return false; }
        catch (InvalidDataException) { return false; }
    }
}
