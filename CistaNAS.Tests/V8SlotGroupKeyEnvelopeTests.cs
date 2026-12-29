using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Shared.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Xunit.Abstractions;

namespace CistaNAS.Tests;

public sealed class V8SlotGroupKeyEnvelopeTests(ITestOutputHelper output)
{
    private static readonly byte[] CorrectPassphrase = "実機 testing-only slot phrase"u8.ToArray();
    private static readonly byte[] MalformedPassphrase = [0xff];

    [Fact]
    public void SplitBrowserArgonBaseUsesIdenticalSignedAttachmentAndKdfContext()
    {
        var test = new Fixture();
        byte[] key = RandomNumberGenerator.GetBytes(32), baseKey = test.DeriveArgonBase();
        byte[]? recovered = null;
        try
        {
            var attachment = test.Wrap(key);
            var signature = test.Sign(attachment);
            recovered = test.OpenFromBase(baseKey, test.Scope, attachment, signature);
            Assert.Equal(key, recovered);
            signature[0] ^= 1;
            Assert.Throws<CryptographicException>(() => test.OpenFromBase(baseKey, test.Scope, attachment, signature));
            signature[0] ^= 1;
            baseKey[0] ^= 1;
            Assert.Throws<CryptographicException>(() => test.OpenFromBase(baseKey, test.Scope, attachment, signature));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(baseKey);
            if (recovered is not null) CryptographicOperations.ZeroMemory(recovered);
        }
    }

    [Fact]
    public void OfflineOwnerWrapsForRecipientAndSerializedSignedAttachmentFitsStorage()
    {
        // Each ID reaches the 256-byte limit and each character consumes six JSON escape bytes.
        var test = new Fixture(new string('\u0001', 256), new string('\u0002', 256));
        byte[] groupKey = RandomNumberGenerator.GetBytes(32);
        byte[]? recovered = null;
        try
        {
            V8SlotAttachment attachment = test.Wrap(groupKey);
            Assert.Equal(22767, V8SlotGroupKeyEnvelope.EnvelopeSize);
            Assert.Equal(22767, attachment.EncryptedKeyEnvelope.Length);
            Assert.Equal(30356, Convert.ToBase64String(attachment.EncryptedKeyEnvelope).Length);
            Assert.True(attachment.EncryptedKeyEnvelope.AsSpan().StartsWith("C8S\x01"u8));

            byte[] signature = test.Sign(attachment);
            var options = new JsonSerializerOptions(JsonSerializerDefaults.Web);
            var stored = JsonSerializer.SerializeToUtf8Bytes(new { attachment, signature }, options);
            var request = JsonSerializer.SerializeToUtf8Bytes(new { signedEnvelope = stored }, options);
            output.WriteLine("V8 slot envelope binary={0}; signed attachment JSON={1}; outer request JSON={2}",
                attachment.EncryptedKeyEnvelope.Length, stored.Length, request.Length);
            Assert.InRange(stored.Length, 35000, 65536);
            Assert.InRange(request.Length, stored.Length + 1, 65536);
            Assert.DoesNotContain(Convert.ToBase64String(groupKey), Encoding.UTF8.GetString(stored), StringComparison.Ordinal);
            Assert.DoesNotContain(Convert.ToBase64String(CorrectPassphrase), Encoding.UTF8.GetString(stored), StringComparison.Ordinal);
            using var json = JsonDocument.Parse(stored);
            Assert.Equal(new[] { "attachment", "signature" }, json.RootElement.EnumerateObject().Select(p => p.Name).ToArray());
            Assert.Equal(9, json.RootElement.GetProperty("attachment").EnumerateObject().Count());

            recovered = test.Open(CorrectPassphrase, test.Scope, attachment, signature);
            Assert.Equal(groupKey, recovered);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(groupKey);
            if (recovered is not null) CryptographicOperations.ZeroMemory(recovered);
        }
    }

    [Fact]
    public void PolicySignaturesShapeAndExpectedScopeAreCheckedBeforeUsingPassphrase()
    {
        var test = new Fixture();
        byte[] groupKey = RandomNumberGenerator.GetBytes(32);
        try
        {
            var attachment = test.Wrap(groupKey);
            var signature = test.Sign(attachment);
            var otherSlotKey = test.SlotPublicKey.ToArray();
            otherSlotKey[^1] ^= 1;
            var badSig = signature.ToArray();
            badSig[^1] ^= 1;
            var badHeader = attachment.EncryptedKeyEnvelope.ToArray();
            badHeader[3] ^= 1;

            Assert.Throws<CryptographicException>(() => test.Open(MalformedPassphrase,
                test.Scope with { SlotId = Guid.NewGuid() }, attachment, signature));
            Assert.Throws<CryptographicException>(() => test.Open(MalformedPassphrase,
                test.Scope with { DeploymentId = Guid.NewGuid() }, attachment, signature));
            Assert.Throws<CryptographicException>(() => test.Open(MalformedPassphrase,
                test.Scope with { VolumeId = Guid.NewGuid() }, attachment, signature));
            Assert.Throws<CryptographicException>(() => test.Open(MalformedPassphrase,
                test.Scope with { KeyEpoch = test.Scope.KeyEpoch + 1 }, attachment, signature));
            Assert.Throws<CryptographicException>(() => test.Open(MalformedPassphrase,
                test.Scope with { OwnerId = "unrelated-owner" }, attachment, signature));
            Assert.Throws<CryptographicException>(() => test.Open(MalformedPassphrase,
                test.Scope with { PolicySha256 = new byte[32] }, attachment, signature));
            Assert.Throws<CryptographicException>(() => test.Open(MalformedPassphrase,
                test.Scope, attachment, badSig));
            Assert.Throws<CryptographicException>(() => test.Open(MalformedPassphrase,
                test.Scope, attachment with { EncryptedKeyEnvelope = badHeader }, signature));
            Assert.Throws<CryptographicException>(() => test.Open(MalformedPassphrase,
                test.Scope, attachment, signature, slotKey: otherSlotKey));
            Assert.Throws<CryptographicException>(() => test.Wrap(groupKey,
                recipientPin: test.RecipientPin with { UserId = "different-recipient" }));
            Assert.Throws<CryptographicException>(() => test.Wrap(groupKey, policySignature: badSig));
            Assert.Throws<CryptographicException>(() => test.Wrap(groupKey, slotKey: otherSlotKey));

            // The same malformed passphrase reaches validation when the signed packet and scope are correct.
            var error = Assert.Throws<ArgumentException>(() => test.Open(MalformedPassphrase, test.Scope, attachment, signature));
            Assert.Null(error.InnerException);
        }
        finally { CryptographicOperations.ZeroMemory(groupKey); }
    }

    [Fact]
    public void WrongPassphraseAndAuthenticallyResignedButReboundCiphertextAreDenied()
    {
        var test = new Fixture();
        byte[] groupKey = RandomNumberGenerator.GetBytes(32);
        try
        {
            var attachment = test.Wrap(groupKey);
            var signature = test.Sign(attachment);
            Assert.Throws<CryptographicException>(() => test.Open("wrong slot phrase"u8, test.Scope, attachment, signature));

            // Both outer signatures will be valid for the changed scope; the unchanged inner ciphertext must not open.
            var otherVolume = attachment with { VolumeId = Guid.NewGuid() };
            Assert.ThrowsAny<CryptographicException>(() => test.Open(CorrectPassphrase,
                test.Scope with { VolumeId = otherVolume.VolumeId }, otherVolume, test.Sign(otherVolume)));
            var otherEpoch = attachment with { KeyEpoch = attachment.KeyEpoch + 1 };
            Assert.ThrowsAny<CryptographicException>(() => test.Open(CorrectPassphrase,
                test.Scope with { KeyEpoch = otherEpoch.KeyEpoch }, otherEpoch, test.Sign(otherEpoch)));
        }
        finally { CryptographicOperations.ZeroMemory(groupKey); }
    }

    [Fact]
    public void ExactShapeAndIndependentlyAuthenticatedKemAndAeadMutationsFailClosed()
    {
        var test = new Fixture();
        byte[] expected = RandomNumberGenerator.GetBytes(32), baseKey = test.DeriveArgonBase();
        try
        {
            var original = test.Wrap(expected);
            byte[] signature = test.Sign(original);
            void ConfirmOriginal()
            {
                byte[] opened = test.OpenFromBase(baseKey, test.Scope, original, signature);
                try { Assert.Equal(expected, opened); }
                finally { CryptographicOperations.ZeroMemory(opened); }
            }
            ConfirmOriginal();
            Assert.Equal(22767, original.EncryptedKeyEnvelope.Length);
            Assert.True(V8SlotGroupKeyEnvelope.HasSupportedShape(original.EncryptedKeyEnvelope));
            foreach (var (risk, malformed) in new[] {
                ("R-336", original.EncryptedKeyEnvelope[..^1]),
                ("R-337", original.EncryptedKeyEnvelope.Concat(new byte[] { 0 }).ToArray()) })
            {
                var changed = original with { EncryptedKeyEnvelope = malformed };
                byte[] validOwnerSignature = test.Sign(changed);
                // The actual owner signature remains valid for the altered
                // bytes; only the strict wire-shape guard must reject them.
                Assert.True(test.VerifyAttachment(changed, validOwnerSignature));
                Assert.False(V8SlotGroupKeyEnvelope.HasSupportedShape(malformed));
                Assert.Throws<CryptographicException>(() => test.Open(MalformedPassphrase, test.Scope, changed, validOwnerSignature));
                Console.WriteLine($"V8_RISK_ENVELOPE ID={risk} BINARY_LENGTH={malformed.Length} VALID_OUTER_SIGNATURE STRICT_SHAPE_REFUSED");
            }
            // Wire bias: 4-byte C8S header, 1039-byte sntrup761,
            // 21632-byte FrodoKEM-1344-SHAKE, salt32, nonce12, key32, tag16.
            foreach (var (risk, field, offset) in new[] {
                ("R-339", "SNTRUP", 4 + 517),
                ("R-339", "FRODO", 4 + 1039 + 10816),
                ("R-199", "SALT", 4 + 1039 + 21632),
                ("R-199", "NONCE", 4 + 1039 + 21632 + 32),
                ("R-199", "CIPHERTEXT", 4 + 1039 + 21632 + 32 + 12),
                ("R-199", "TAG", 22766) })
            {
                byte[] damaged = original.EncryptedKeyEnvelope.ToArray();
                damaged[offset] ^= 1;
                var changed = original with { EncryptedKeyEnvelope = damaged };
                byte[] validOwnerSignature = test.Sign(changed);
                Assert.True(V8SlotGroupKeyEnvelope.HasSupportedShape(damaged));
                Assert.True(test.VerifyAttachment(changed, validOwnerSignature));
                Assert.ThrowsAny<CryptographicException>(() => test.OpenFromBase(baseKey, test.Scope, changed, validOwnerSignature));
                Console.WriteLine($"V8_RISK_ENVELOPE ID={risk} FIELD={field} VALID_OUTER_SIGNATURE SAME_SCOPE ARGON_KEY_CORRECT NO_GROUP_KEY_RETURNED");
            }
            foreach (byte[] invalid in new[] { signature[..^1], signature.Concat(new byte[] { 0 }).ToArray() })
            {
                Assert.False(test.VerifyAttachment(original, invalid));
                Assert.Throws<CryptographicException>(() => test.Open(MalformedPassphrase, test.Scope, original, invalid));
                Console.WriteLine($"V8_RISK_ENVELOPE ID=R-322 SIGNATURE_LENGTH={invalid.Length} REFUSED");
            }
            ConfirmOriginal();
            Console.WriteLine("V8_RISK_ENVELOPE ORIGINAL_EXACT_GROUP_KEY_RECOVERED_BEFORE_AFTER");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(expected);
            CryptographicOperations.ZeroMemory(baseKey);
        }
    }

    [Fact]
    public void ExistingStringSlotDerivationMatchesNewCallerWipeableUtf8Input()
    {
        var salt = V8SlotIdentity.CreateSalt();
        var slot = Guid.NewGuid();
        Assert.Equal(V8SlotIdentity.DerivePublicKey("実機 testing-only slot phrase", salt, 1, slot, "recipient"),
            V8SlotIdentity.DerivePublicKey(CorrectPassphrase.AsSpan(), salt, 1, slot, "recipient"));
    }

    private sealed class Fixture
    {
        private readonly MLDsaPrivateKeyParameters _owner = Key();
        private readonly byte[] _recipientSigningPublicKey;
        private readonly V8SlotPolicy _policy;
        private readonly byte[] _policySignature;

        public Fixture(string recipientId = "recipient", string ownerId = "owner")
        {
            var recipient = Key();
            _recipientSigningPublicKey = recipient.GetPublicKeyEncoded();
            RecipientPin = new(recipientId, V8SlotSignatures.GetFingerprint(_recipientSigningPublicKey));
            var ownerPin = new V8SlotSignerPin(ownerId, V8SlotSignatures.GetFingerprint(_owner.GetPublicKeyEncoded()));
            var slot = Guid.NewGuid();
            var salt = V8SlotIdentity.CreateSalt();
            SlotPublicKey = V8SlotIdentity.DerivePublicKey(CorrectPassphrase.AsSpan(), salt, V8SlotIdentity.DerivationVersion,
                slot, recipientId);
            _policy = new(Guid.NewGuid(), slot, recipientId, SHA256.HashData(SlotPublicKey), salt,
                V8SlotIdentity.DerivationVersion, 2, 3, [ownerPin]);
            _policySignature = V8SlotSignatures.SignPolicy(_policy, recipient);
            Scope = new(_policy.DeploymentId, slot, Guid.NewGuid(), ownerId, 7, _policy.Generation,
                V8SlotSignatures.GetPolicyDigest(_policy));
        }

        public V8SlotSignerPin RecipientPin { get; }
        public byte[] SlotPublicKey { get; }
        public V8SlotGroupKeyScope Scope { get; }

        public V8SlotAttachment Wrap(byte[] groupKey, V8SlotSignerPin? recipientPin = null,
            byte[]? policySignature = null, byte[]? slotKey = null)
            => V8SlotGroupKeyEnvelope.WrapForOwner(groupKey, Scope, _policy, policySignature ?? _policySignature,
                recipientPin ?? RecipientPin, _recipientSigningPublicKey, slotKey ?? SlotPublicKey);

        public byte[] Sign(V8SlotAttachment attachment) => V8SlotSignatures.SignAttachment(attachment, _owner);

        public bool VerifyAttachment(V8SlotAttachment attachment, byte[] signature)
            => V8SlotSignatures.VerifyAttachment(_policy, _policySignature, RecipientPin, _recipientSigningPublicKey,
                attachment, signature, _owner.GetPublicKeyEncoded(), SlotPublicKey,
                Scope.DeploymentId, Scope.SlotId, Scope.VolumeId, Scope.KeyEpoch, Scope.PolicyGeneration);

        public byte[] Open(ReadOnlySpan<byte> passphrase, V8SlotGroupKeyScope scope, V8SlotAttachment attachment,
            byte[] signature, byte[]? slotKey = null)
            => V8SlotGroupKeyEnvelope.OpenForRecipient(passphrase, scope, _policy, _policySignature, RecipientPin,
                _recipientSigningPublicKey, slotKey ?? SlotPublicKey, attachment, signature, _owner.GetPublicKeyEncoded());
        public byte[] DeriveArgonBase()
            => Argon2idKdf.Derive(CorrectPassphrase, _policy.DerivationSalt, timeCost: 4, memoryKiB: 65536, parallelism: 4, length: 32);

        public byte[] OpenFromBase(byte[] baseKey, V8SlotGroupKeyScope scope, V8SlotAttachment attachment, byte[] signature)
            => V8SlotGroupKeyEnvelope.OpenForRecipientFromArgonBase(baseKey, scope, _policy, _policySignature, RecipientPin,
                _recipientSigningPublicKey, SlotPublicKey, attachment, signature, _owner.GetPublicKeyEncoded());

        private static MLDsaPrivateKeyParameters Key()
            => MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_65, RandomNumberGenerator.GetBytes(32));
    }
}
