using System.Text.Json;
using System.Text.Json.Serialization;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Shared.Crypto.V7;
using CistaNAS.Web.Identity;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

/// <summary>Read-only qualification of the stopped public control plane. Logical
/// equality alone does not establish signature validity. Self enrollment proves
/// key possession, not out-of-band contact trust; independent volume-owner pins
/// remain mandatory and recipient clients must still confirm their own pins.</summary>
internal static class V8StoppedControlPlaneVerifier
{
    internal const int MaxIdentities = 4096, MaxSlots = 4096, MaxLinks = 32768;
    private static readonly JsonSerializerOptions StrictEnvelope = new()
    { MaxDepth = 8, AllowDuplicateProperties = false, UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow };
    internal sealed record Report(int Identities, int Slots, int LiveAttachments, int RevokedAttachments);

    internal static async Task<Report> VerifyAsync(AppDbContext db, IReadOnlyList<V8QuiescedLocalPair.VolumeCut> supplied,
        TimeSpan timeout, CancellationToken ct = default, bool requireSignedVolumeCreationProofs = false)
    {
        var cuts = V8QuiescedLocalPair.FreezeCuts(supplied);
        Guid deployment = cuts[0].Expected.DeploymentId;
        if (deployment == Guid.Empty || cuts.Any(c => c.Expected.DeploymentId != deployment))
            throw new InvalidDataException("Control-plane verification requires one exact deployment.");
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(timeout);
        var stop = deadline.Token;
        var identityRows = await db.V8SigningIdentities.AsNoTracking().Select(r => new { r.DeploymentId, r.UserId })
            .Take(MaxIdentities + 1).ToArrayAsync(stop);
        if (identityRows.Length > MaxIdentities || identityRows.Any(r => r.DeploymentId != deployment || string.IsNullOrEmpty(r.UserId) || r.UserId.Length > 256))
            throw new InvalidDataException("The stopped V8 signing registry exceeds its bound or deployment.");
        var registry = new V8SigningIdentityRegistry(db);
        var identities = new Dictionary<string, V8ContactIdentityCard>(StringComparer.Ordinal);
        foreach (var row in identityRows)
        {
            stop.ThrowIfCancellationRequested();
            var signed = await registry.ReadOwnAsync(deployment, row.UserId, stop);
            if (signed is null || !identities.TryAdd(row.UserId, signed.Card))
                throw new InvalidDataException("Invalid stopped V8 signing identity.");
        }
        foreach (var cut in cuts)
            if (!identities.TryGetValue(cut.IndependentlyPinnedOwner.UserId, out var card)
                || !V8ContactIdentity.TryConfirmPin(card, deployment, cut.IndependentlyPinnedOwner.UserId,
                    cut.IndependentlyPinnedOwner.Fingerprint, out _))
                throw new InvalidDataException("The stopped control-plane owner does not match its independent pin.");

        var creationProofs = await db.Set<V8OwnerVolumeCreationProofRecord>().AsNoTracking().Select(p => new { p.DeploymentId, p.VolumeId })
            .Take(cuts.Length + 1).ToArrayAsync(stop);
        if (creationProofs.Length > cuts.Length || requireSignedVolumeCreationProofs && creationProofs.Length != cuts.Length)
            throw new InvalidDataException("The stopped signed volume creation proof set is incomplete or unexpected.");
        var bootstrap = new V8VolumeBootstrap(db);
        foreach (var proof in creationProofs)
        {
            var cut = cuts.SingleOrDefault(c => c.Expected.DeploymentId == proof.DeploymentId && c.Expected.VolumeId == proof.VolumeId);
            if (cut is null || !await bootstrap.VerifyCreationProofAsync(proof.DeploymentId, proof.VolumeId, cut.IndependentlyPinnedOwner, stop))
                throw new InvalidDataException("The stopped signed initial owner volume proof is invalid.");
        }

        var slots = await db.V8VolumeSlots.AsNoTracking().Select(s => new
        {
            s.SlotId, s.DeploymentId, s.RecipientId, s.PolicyGeneration, s.MaxVolumes, s.VolumeCount,
            Owners = s.AllowedOwners.Count, Links = s.Volumes.Count,
        }).Take(MaxSlots + 1).ToArrayAsync(stop);
        if (slots.Length > MaxSlots || slots.Any(s => s.DeploymentId != deployment || s.SlotId == Guid.Empty
            || s.PolicyGeneration < 1 || s.MaxVolumes is < 1 or > 1024 || s.VolumeCount < 0 || s.VolumeCount > s.MaxVolumes
            || s.Owners is < 0 or > 64 || s.Links < 0 || s.Links > cuts.Length)
            || slots.Sum(s => (long)s.Links) > MaxLinks)
            throw new InvalidDataException("The stopped V8 slot registry has an invalid bound or shape.");
        // Check aggregate size and row bounds before loading registration blobs.
        // The database is stopped; no other writer can interleave these checks.
        var historyQuery = db.Set<V8SlotPolicyHistoryRecord>().AsNoTracking();
        var historySizes = await historyQuery.Select(h => new { h.SlotId, h.PolicyGeneration,
            Bytes = h.Registration.Length, DigestBytes = h.PolicySha256.Length })
            .Take(V8SlotPolicyHistoryCodec.MaxHistoryRecords + 1).ToArrayAsync(stop);
        if (historySizes.Length > V8SlotPolicyHistoryCodec.MaxHistoryRecords
            || historySizes.Any(h => h.SlotId == Guid.Empty || h.PolicyGeneration < 1
                || h.Bytes < 1 || h.Bytes > V8SlotPolicyHistoryCodec.MaxRecordBytes || h.DigestBytes != 32)
            || historySizes.Sum(h => (long)h.Bytes) > V8SlotPolicyHistoryCodec.MaxTotalHistoryBytes)
            throw new InvalidDataException("The stopped historical slot policy set exceeds its bound or shape.");
        int verifiedHistory = 0;
        var slotRegistry = new V8VolumeSlotRegistry(db);
        int live = 0, revoked = 0, ownerEntries = 0;
        foreach (var slot in slots)
        {
            stop.ThrowIfCancellationRequested();
            if (!identities.TryGetValue(slot.RecipientId, out var recipient))
                throw new InvalidDataException("A stopped slot has no verified recipient enrollment.");
            var registration = await slotRegistry.ReadOwnAsync(slot.RecipientId, deployment, slot.SlotId, stop);
            var pin = new V8SlotSignerPin(recipient.UserId, recipient.Fingerprint);
            if (registration is null || registration.Policy.Owners.Count != slot.Owners || registration.UserSet.Count != slot.Owners
                || registration.UserSet.Select(e => e.UserId).Distinct(StringComparer.Ordinal).Count() != slot.Owners
                || !V8SlotSignatures.VerifyPolicy(registration.Policy, registration.PolicySignature, pin, recipient.SigningPublicKey,
                    deployment, slot.SlotId, 1)
                || !IsCanonicalSlotKey(registration.SlotEncryptionPublicKey)
                || !V8SlotSignatures.MatchesSlotEncryptionKey(registration.Policy, registration.SlotEncryptionPublicKey)
                || registration.UserSet.Any(e => !V8SlotSignatures.VerifyUserSetEntry(registration.Policy, e, pin, recipient.SigningPublicKey)))
                throw new InvalidDataException("The stopped V8 slot policy or signed allowed-owner set is invalid.");
            // Validate every retained policy, even if its only attachment was
            // revoked. A historical policy cannot authorize a new grant.
            var historical = new Dictionary<int, V8ReceiverSlotRegistration>();
            var slotHistory = await historyQuery.Where(h => h.SlotId == slot.SlotId)
                .ToArrayAsync(stop);
            foreach (var record in slotHistory)
            {
                stop.ThrowIfCancellationRequested();
                var old = V8SlotPolicyHistoryCodec.DecodeVerified(record, deployment, slot.SlotId,
                    record.PolicyGeneration, record.PolicySha256, registration, pin, recipient.SigningPublicKey);
                if (old is null || !historical.TryAdd(record.PolicyGeneration, old))
                    throw new InvalidDataException("Invalid stopped historical receiver policy.");
                verifiedHistory++;
            }
            ownerEntries += slot.Owners;
            var links = await db.Set<V8SlotVolume>().AsNoTracking().Where(v => v.SlotId == slot.SlotId)
                .Take(cuts.Length + 1).ToArrayAsync(stop);
            if (links.Length != slot.Links || links.Count(v => !v.IsRevoked) != slot.VolumeCount)
                throw new InvalidDataException("The stopped V8 slot quota does not match its live attachments.");
            foreach (var link in links)
            {
                var expected = cuts.SingleOrDefault(c => c.Expected.VolumeId == link.VolumeId);
                if (expected is null || expected.Expected.KeyEpoch != link.Epoch || expected.IndependentlyPinnedOwner.UserId != link.OwnerId
                    || !identities.TryGetValue(link.OwnerId, out var owner))
                    throw new InvalidDataException("The stopped attachment is not bound to a pinned volume authority.");
                if (link.IsRevoked)
                {
                    if (link.SignedEnvelope is not null) throw new InvalidDataException("A revoked slot attachment retains an active envelope.");
                    revoked++; continue;
                }
                if (link.SignedEnvelope is not { Length: >= 1 and <= 65536 })
                    throw new InvalidDataException("An active stopped slot has no bounded signed envelope.");
                V8SignedOwnerAttachment? signed;
                try { signed = JsonSerializer.Deserialize<V8SignedOwnerAttachment>(link.SignedEnvelope, StrictEnvelope); }
                catch (JsonException ex) { throw new InvalidDataException("Invalid stopped signed envelope framing.", ex); }
                // A legacy null binding can only refer to the exact current
                // signed policy. Never guess an old generation from the envelope.
                int generation = link.PolicyGeneration ?? registration.Policy.Generation;
                var bound = generation == registration.Policy.Generation ? registration
                    : historical.GetValueOrDefault(generation);
                if (bound is null || signed?.Attachment is not { } attachment
                    || attachment.PolicyGeneration != generation || attachment.OwnerId != link.OwnerId || attachment.RecipientId != slot.RecipientId
                    || signed.Signature?.Length != V8SlotSignatures.SignatureLength
                    || !V8SlotGroupKeyEnvelope.HasSupportedShape(attachment.EncryptedKeyEnvelope)
                    || !V8SlotSignatures.VerifyAttachment(bound.Policy, bound.PolicySignature, pin, recipient.SigningPublicKey,
                        attachment, signed.Signature, owner.SigningPublicKey, bound.SlotEncryptionPublicKey,
                        deployment, slot.SlotId, link.VolumeId, link.Epoch, generation))
                    throw new InvalidDataException("A stopped signed attachment is invalid.");
                live++;
            }
        }
        if (verifiedHistory != historySizes.Length
            || await db.Set<V8SlotAllowedOwner>().AsNoTracking().CountAsync(stop) != ownerEntries
            || await db.Set<V8SlotVolume>().AsNoTracking().CountAsync(stop) != live + revoked)
            throw new InvalidDataException("The stopped V8 registry contains unexpected orphan records.");
        // Vault is a distinct, optional per-account encrypted store. Its framing
        // and durable consent/account relationships must also be qualified.
        await V8StoppedVaultVerifier.VerifyAsync(db, deployment, stop);
        return new(identities.Count, slots.Length, live, revoked);
    }

    private static bool IsCanonicalSlotKey(byte[] key)
    {
        if (key.Length != 22696) return false;
        try
        {
            var parsed = V7HybridKemProvider.DeserializePublicKey(key);
            return parsed.Sntrup761.Length == 1158 && parsed.FrodoKem1344Shake.Length == 21520
                && V7HybridKemProvider.SerializePublicKey(parsed).AsSpan().SequenceEqual(key);
        }
        catch (Exception e) when (e is InvalidDataException or ArgumentException) { return false; }
    }
}
