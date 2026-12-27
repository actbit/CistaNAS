using CistaNAS.Shared.Crypto.V8;
using System.Security.Cryptography;
using Xunit;

namespace CistaNAS.Tests;

public sealed class V8OwnerVolumeCreationProofTests
{
    [Fact]
    public void SignedInitialWrapBindsExactIndependentScopeAndBytes()
    {
        byte[] communication = "synthetic owner creation communication"u8.ToArray();
        byte[] password = "synthetic volume unwrap password"u8.ToArray();
        try
        {
            var scope = new V8OwnerBootstrapScope(Guid.NewGuid(), Guid.NewGuid(), "fixture-owner", 8, 1);
            var enrollment = V8CommunicationIdentity.CreateEnrollment(communication, V8CommunicationIdentity.CreateSalt(), 1, scope.DeploymentId, scope.OwnerId);
            var pin = new V8SlotSignerPin(scope.OwnerId, enrollment.Card.Fingerprint);
            using var material = V8OwnerPasswordBootstrap.Create(scope, password);
            var signed = V8CommunicationIdentity.SignOwnerVolumeCreation(communication, enrollment.Salt, 1, scope, pin, material.PasswordWrap);
            Assert.True(V8OwnerVolumeCreationVerification.Verify(signed, scope, pin, enrollment.Card));
            Assert.False(V8OwnerVolumeCreationVerification.Verify(signed, scope with { VolumeId = Guid.NewGuid() }, pin, enrollment.Card));
            Assert.False(V8OwnerVolumeCreationVerification.Verify(signed, scope with { DeploymentId = Guid.NewGuid() }, pin, enrollment.Card));
            Assert.False(V8OwnerVolumeCreationVerification.Verify(signed, scope with { KeyEpoch = 2 }, pin, enrollment.Card));
            Assert.False(V8OwnerVolumeCreationVerification.Verify(signed, scope, pin with { Fingerprint = new string('0', 64) }, enrollment.Card));
            byte[] tag = signed.PasswordWrap.WrappedMasterKey.Tag.ToArray(); tag[0] ^= 1;
            Assert.False(V8OwnerVolumeCreationVerification.Verify(signed with { PasswordWrap = signed.PasswordWrap with
                { WrappedMasterKey = signed.PasswordWrap.WrappedMasterKey with { Tag = tag } } }, scope, pin, enrollment.Card));
            byte[] signature = signed.Proof.Signature.ToArray(); signature[^1] ^= 1;
            Assert.False(V8OwnerVolumeCreationVerification.Verify(signed with { Proof = signed.Proof with { Signature = signature } }, scope, pin, enrollment.Card));
            using var opened = V8OwnerPasswordBootstrap.Open(scope, signed.PasswordWrap, password);
            Assert.True(CryptographicOperations.FixedTimeEquals(material.GroupKey.Borrow(), opened.Borrow()));
        }
        finally { CryptographicOperations.ZeroMemory(communication); CryptographicOperations.ZeroMemory(password); }
    }
}
