using System.Text.Json;
using CistaNAS.Web.Volume;
using Microsoft.AspNetCore.Identity;

namespace CistaNAS.Web.Identity;

/// <summary>
/// Plans an offline legacy import without persisting rows or changing authority.
/// The source headers must come from a consistent offline snapshot. Importing
/// these rows requires a persistent one-time marker and verified storage cut.
/// </summary>
internal static class ServerVolumePasswordWrapImportPlan
{
    public static async Task<IReadOnlyList<ServerVolumePasswordWrapRecord>> PlanAsync(
        UserManager<ApplicationUser> accounts,
        IReadOnlyCollection<VolumeHeader> snapshot, CancellationToken ct)
    {
        if (snapshot.Count is < 1 or > 1024)
            throw new InvalidDataException("Password wrap import snapshot has an invalid size.");

        var volumes = new HashSet<Guid>();
        var accountIds = new Dictionary<string, string>(StringComparer.Ordinal);
        var planned = new Dictionary<(Guid, string), ServerVolumePasswordWrapRecord>();
        foreach (var header in snapshot)
        {
            ct.ThrowIfCancellationRequested();
            if (!header.Encrypted || header.IsE2ee) continue;
            if (!string.Equals(header.EncryptionMode, "server", StringComparison.Ordinal)
                || !string.Equals(header.StorageMode, "chunk", StringComparison.Ordinal)
                || header.EffectiveCipherAlgorithm == CistaNAS.Shared.Crypto.CipherAlgorithm.Aes256Xts
                || !Guid.TryParse(header.VolumeId, out Guid volumeId) || volumeId == Guid.Empty
                || !volumes.Add(volumeId) || !header.UserKeys.TryGetValue(header.OwnerUser, out var owner)
                || !string.Equals(owner.WrapType, "password", StringComparison.Ordinal))
                throw new InvalidDataException("Unsupported or ambiguous server-encrypted volume snapshot.");
            foreach (var (username, wrap) in header.UserKeys)
            {
                if (string.Equals(wrap.WrapType, "ecdh", StringComparison.Ordinal)) continue;
                if (!string.Equals(wrap.WrapType, "password", StringComparison.Ordinal)
                    || wrap.PreviousKdf is not null || wrap.PreviousWrappedMasterKey is not null)
                    throw new InvalidDataException("Unsupported or pending server-volume password wrap.");
                if (!accountIds.TryGetValue(username, out var accountId))
                {
                    var account = await accounts.FindByNameAsync(username);
                    if (account is null || !string.Equals(account.UserName, username, StringComparison.Ordinal))
                        throw new InvalidDataException("Existing volume user is not an exact account mapping.");
                    accountIds.Add(username, accountId = account.Id);
                }
                byte[] encoded = JsonSerializer.SerializeToUtf8Bytes(wrap);
                _ = ServerVolumePasswordWrapPreparation.ReadCurrent(encoded, username);
                var key = (volumeId, accountId);
                if (!planned.TryAdd(key, new()
                {
                    VolumeId = volumeId, AccountId = accountId, Version = Guid.NewGuid(), EncodedWrap = encoded,
                }))
                    throw new InvalidDataException("Duplicate server-volume password wrap import identity.");
                if (planned.Count > 4096)
                    throw new InvalidDataException("Password wrap import snapshot has too many entries.");
            }
        }

        return planned.Values.ToArray();
    }
}
