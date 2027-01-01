namespace CistaNAS.Shared.Crypto.V8;

/// <summary>Only public metadata and recipient signatures; never a slot passphrase or private key.</summary>
public sealed record V8ReceiverSlotRegistration(V8SlotPolicy Policy, byte[] PolicySignature,
    byte[] SlotEncryptionPublicKey, IReadOnlyList<V8SignedUserSetEntry> UserSet);

public sealed record V8ReceiverSlotSummary(Guid SlotId, int MaxVolumes, int ActiveVolumes);

public sealed record V8ReceiverSlotPage(IReadOnlyList<V8ReceiverSlotSummary> Slots, int? NextOffset);

public sealed record V8ReceiverSlotUpdate(int ExpectedGeneration, byte[] ExpectedPolicySha256, V8ReceiverSlotRegistration Registration);
