using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;
using Xunit;

namespace CistaNAS.StorageTests;

public sealed class NativeSetupRestoreFactAttribute : FactAttribute
{
    public NativeSetupRestoreFactAttribute()
    {
        if (string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("CISTANAS_QA_NATIVE_FIRST_SETUP_RUN")))
            Skip = "Requires the exact stopped synthetic native UI fixture.";
    }
}

public sealed class V8NativeFirstSetupIndependentRestoreTests
{
    [NativeSetupRestoreFact]
    public async Task NativeUiFirstSetupAndNormalWriteRestoreFromIndependentClosedPair()
    {
        await VerifyClosedFixtureAsync(Environment.GetEnvironmentVariable("CISTANAS_QA_NATIVE_FIRST_SETUP_RUN")!);
    }

    internal static async Task VerifyClosedFixtureAsync(string root)
    {
        Assert.True(Path.IsPathFullyQualified(root) && Directory.Exists(root)
            && Path.GetFileName(root).StartsWith("native-v8-setup-", StringComparison.Ordinal));
        // A test-only marker/manifest from the successfully stopped native app.
        // No access to an arbitrary live deployment, no restoration into the source.
        using var manifest = JsonDocument.Parse(await File.ReadAllBytesAsync(Path.Combine(root, "native-proof.json")));
        var proof = manifest.RootElement;
        Guid deployment = proof.GetProperty("deployment").GetGuid(), volume = proof.GetProperty("volumeId").GetGuid();
        string owner = proof.GetProperty("stableOwner").GetString()!, fingerprint = proof.GetProperty("pin").GetString()!;
        Guid file = proof.GetProperty("fileId").GetGuid();
        Guid? editedSlot = proof.TryGetProperty("slotId",out var slotId) ? slotId.GetGuid() : null;
        Assert.Equal("native-setup-folder", proof.GetProperty("directory").GetString());
        Assert.Equal("native-setup-fixture.bin", proof.GetProperty("source").GetString());
        Assert.Equal(1048589, proof.GetProperty("bytes").GetInt64());
        byte[] oracle = Enumerable.Range(0, 1048589).Select(i => (byte)(i * 29 + 11)).ToArray();
        byte[] expected = SHA256.HashData(oracle);
        CryptographicOperations.ZeroMemory(oracle);
        Assert.Equal(Convert.ToHexString(expected), proof.GetProperty("expectedSha").GetString());
        var pin = new V8SlotSignerPin(owner, fingerprint);
        var scope = new V8PinnedReadScope(new(deployment, volume, file, 1), 1);
        string[] pairs = Directory.GetDirectories(Path.Combine(root, "pairs"));
        Assert.Equal(2, pairs.Length);
        using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        var ct = deadline.Token;
        byte[] phrase = "synthetic native independent volume phrase"u8.ToArray();
        byte[]? initialGroup = null;
        int initial = 0, normal = 0;
        try
        {
            // Open only the independently retained paired DB/objects, never the active source.
            // A read-only copy from each actual graceful close must authenticate the same owner wrap.
            foreach (string pair in pairs)
            {
                await using var db = V8LocalWriterAdmission.Open(pair, readOnly: true);
                var enrollment = Assert.IsType<V8IdentityEnrollment>(await new V8SigningIdentityRegistry(db).ReadOwnAsync(deployment, owner, ct));
                Assert.Equal(fingerprint, enrollment.Card.Fingerprint);
                var creation = Assert.IsType<V8SignedOwnerVolumeBootstrap>(await new V8VolumeBootstrap(db).ReadVerifiedCreationAsync(deployment, volume, pin, ct));
                using var unlocked = V8OwnerPasswordBootstrap.Open(creation.Proof.Scope, creation.PasswordWrap, phrase);
                byte[] group = unlocked.Borrow().ToArray();
                try
                {
                    if (initialGroup is null) initialGroup = group.ToArray();
                    else Assert.Equal(initialGroup, group);
                    var storage = new LocalStorageProvider(Path.Combine(pair, V8QuiescedLocalPair.ObjectsDirectory), true);
                    var snapshot = Assert.IsType<V8NamespaceSnapshot>(await new V8NamespaceReadService(db, storage).ListAsync(deployment, volume, 1, owner, null, ct));
                    var names = V8NamespaceProjection.Open(snapshot, deployment, volume, 1, pin, enrollment.Card, group);
                    var row = await db.Set<V8FileDescriptorRecord>().AsNoTracking().SingleOrDefaultAsync(r => r.DeploymentId == deployment
                        && r.VolumeId == volume && r.FileId == file && r.KeyEpoch == 1 && r.Generation == 1, ct);
                    if (row is null)
                    {
                        initial++;
                        Assert.Empty(names.Entries); Assert.Equal(0, names.CatalogRevision);
                        if (editedSlot.HasValue) Assert.Null(await new V8VolumeSlotRegistry(db).ReadOwnAsync(owner,deployment,editedSlot.Value,ct));
                        continue;
                    }
                    normal++;
                    if (editedSlot.HasValue)
                    {
                        var slot = Assert.IsType<V8ReceiverSlotRegistration>(await new V8VolumeSlotRegistry(db).ReadOwnAsync(owner,deployment,editedSlot.Value,ct));
                        bool activeEdited = proof.TryGetProperty("activeBoundGeneration", out var boundGeneration);
                        int expectedGeneration = activeEdited ? 3 : 2;
                        int expectedMax = activeEdited ? 3 : 4;
                        Assert.Equal(expectedGeneration,proof.GetProperty("slotGeneration").GetInt32());
                        Assert.Equal(expectedMax,proof.GetProperty("slotMaxVolumes").GetInt32());
                        Assert.Equal(expectedGeneration,slot.Policy.Generation); Assert.Equal(expectedMax,slot.Policy.MaxVolumes);
                        Assert.Equal(pin,Assert.Single(slot.Policy.Owners));
                        Assert.True(V8SlotSignatures.VerifyPolicy(slot.Policy,slot.PolicySignature,pin,enrollment.Card.SigningPublicKey,deployment,editedSlot.Value,expectedGeneration));
                        Assert.True(V8SlotSignatures.MatchesSlotEncryptionKey(slot.Policy,slot.SlotEncryptionPublicKey));
                        Assert.True(V8SlotSignatures.VerifyUserSetEntry(slot.Policy,Assert.Single(slot.UserSet),pin,enrollment.Card.SigningPublicKey));
                        Assert.Equal(proof.GetProperty("slotPolicySha").GetString(),Convert.ToHexString(V8SlotSignatures.GetPolicyDigest(slot.Policy)));
                        Assert.Equal(proof.GetProperty("slotKeySha").GetString(),Convert.ToHexString(SHA256.HashData(slot.SlotEncryptionPublicKey)));
                        Assert.Equal(proof.GetProperty("slotSignatureSha").GetString(),Convert.ToHexString(SHA256.HashData(slot.PolicySignature)));
                        if (activeEdited)
                        {
                            var registry = new V8VolumeSlotRegistry(db);
                            var bound = Assert.IsType<V8ReceiverSlotRegistration>(await registry.ReadBoundReceivedPolicyAsync(deployment, owner, editedSlot.Value, volume, 1, ct));
                            Assert.Equal(2, boundGeneration.GetInt32()); Assert.Equal(2, bound.Policy.Generation);
                            Assert.Equal(proof.GetProperty("activeBoundPolicySha").GetString(), Convert.ToHexString(V8SlotSignatures.GetPolicyDigest(bound.Policy)));
                            Assert.Equal(proof.GetProperty("activeBoundSignatureSha").GetString(), Convert.ToHexString(SHA256.HashData(bound.PolicySignature)));
                            var attachment = Assert.IsType<V8SignedOwnerAttachment>(JsonSerializer.Deserialize<V8SignedOwnerAttachment>(Assert.IsType<byte[]>(await registry.ReadEnvelopeAsync(deployment, owner, editedSlot.Value, volume, 1, ct))));
                            var shareScope = new V8SlotGroupKeyScope(deployment,editedSlot.Value,volume,owner,1,bound.Policy.Generation,V8SlotSignatures.GetPolicyDigest(bound.Policy));
                            byte[] receiverGroup = V8SlotGroupKeyEnvelope.OpenForRecipient("synthetic independent slot password"u8,shareScope,bound.Policy,bound.PolicySignature,pin,enrollment.Card.SigningPublicKey,bound.SlotEncryptionPublicKey,attachment.Attachment,attachment.Signature,enrollment.Card.SigningPublicKey);
                            try { Assert.Equal(group,receiverGroup); }
                            finally { CryptographicOperations.ZeroMemory(receiverGroup); }
                            Console.WriteLine("V8_STANDARD_LOCAL_INDEPENDENT_ACTIVE_EDIT_EXACT_RETAINED_SIGNED_POLICY_AND_GROUP");
                        }
                        else Console.WriteLine("V8_STANDARD_LOCAL_INDEPENDENT_UNUSED_EDIT_EXACT_SIGNED_POLICY");
                    }
                    Assert.Equal(2, names.CatalogRevision);
                    Assert.Equal(2, names.Entries.Count);
                    var folder = Assert.Single(names.Entries, n => n.RelativePath == "native-setup-folder");
                    Assert.Null(folder.FileScope);
                    var entry = Assert.Single(names.Entries, n => n.RelativePath == "native-setup-fixture.bin");
                    Assert.Equal(scope, entry.FileScope);
                    var receipt = await db.Set<V8SaveOperationReceipt>().AsNoTracking().SingleAsync(r => r.DeploymentId == deployment
                        && r.VolumeId == volume && r.FileId == file && r.CompletedGeneration == 1, ct);
                    var saved = Assert.IsType<V8SequentialCommitIntent>(await V8SequentialCommittedReadService.ValidateCommittedAsync(
                        db, row, receipt, scope, pin, enrollment.Card, ct, allowNamed: true));
                    byte[] metadata = Assert.IsType<byte[]>(V8ConferredFileVerification.VerifyMetadata(scope, pin,
                        enrollment.Card, saved.OwnerProof, saved.EncryptedMetadata));
                    var descriptor = V8ReadManifestCommitment.OpenVerifiedLayout(scope, metadata, saved.Dek, group,
                        saved.Objects.Select(o => new V8PinnedChunkMetadata(o.Ordinal, 0, o.CiphertextSha256)).ToArray());
                    using var reader = V8PinnedFileReader.Open(scope, descriptor, group, async (chunk, buffer, token) =>
                    {
                        byte[] ciphertext = Assert.IsType<byte[]>(await storage.ReadAsync(V8SequentialStagingService.ObjectKey(saved.Reservation, chunk.Ordinal), token));
                        ciphertext.AsSpan().CopyTo(buffer.Span);
                        return new(chunk, ciphertext.Length);
                    }, ct);
                    Assert.Equal(1048589, reader.Length);
                    using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                    byte[] bytes = new byte[64 * 1024];
                    try
                    {
                        for (long offset = 0; offset < reader.Length;)
                        {
                            int count = await reader.ReadAsync(offset, bytes, ct);
                            Assert.True(count > 0);
                            hash.AppendData(bytes, 0, count); offset += count;
                        }
                        Assert.Equal(expected, hash.GetHashAndReset());
                    }
                    finally { CryptographicOperations.ZeroMemory(bytes); }
                    Console.WriteLine($"V8_NATIVE_FIRST_SETUP_INDEPENDENT_PAIR_SHA {Convert.ToHexString(expected)} BYTES={reader.Length} NATIVE_DIR_AND_FILE_SIGNED");
                }
                finally { CryptographicOperations.ZeroMemory(group); }
            }
            Assert.Equal(1, initial); Assert.Equal(1, normal);
            Console.WriteLine("V8_NATIVE_FIRST_SETUP_INITIAL_AND_NORMAL_PAIRED_RESTORE_EXACT");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(phrase); if (initialGroup is not null) CryptographicOperations.ZeroMemory(initialGroup);
        }
    }
}
