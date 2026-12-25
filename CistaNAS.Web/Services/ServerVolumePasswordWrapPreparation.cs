using System.Text.Json;
using System.Text.Json.Serialization;
using CistaNAS.Shared.Crypto;
using CistaNAS.Web.Volume;

namespace CistaNAS.Web.Identity;

/// <summary>Prepares an already-authoritative password wrap without mutating or persisting the source.</summary>
internal static class ServerVolumePasswordWrapPreparation
{
    private static readonly JsonSerializerOptions Format = new()
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    };

    public static ServerVolumePasswordPublisher.Replacement Prepare(
        ServerVolumePasswordWrapRecord snapshot, string accountId, string username,
        string oldPassword, string newPassword, KdfSpec kdf)
    {
        if (!string.Equals(snapshot.AccountId, accountId, StringComparison.Ordinal)
            || string.IsNullOrWhiteSpace(username)
            || snapshot.VolumeId == Guid.Empty || snapshot.Version == Guid.Empty)
            throw new InvalidDataException("Password wrap row does not match the selected account or volume.");
        var header = ReadCurrent(snapshot.EncodedWrap, username);
        header.BeginRewrapUser(username, oldPassword, newPassword, kdf);
        // Preparation stays in memory, so no transitional fallback needs to reach storage.
        header.CommitRewrapUser(username);
        byte[] result = JsonSerializer.SerializeToUtf8Bytes(header.UserKeys[username], Format);
        if (result.Length > 65536)
            throw new InvalidDataException("Prepared server-volume password wrap is too large.");
        return new(snapshot.VolumeId, snapshot.Version, result);
    }

    internal static VolumeHeader ReadCurrent(byte[] serialized, string username)
    {
        if (serialized.Length is < 1 or > 65536)
            throw new InvalidDataException("Server-volume password wrap has an invalid size.");
        var wrap = JsonSerializer.Deserialize<VolumeHeader.UserWrappedKey>(serialized, Format);
        if (wrap is null || !string.Equals(wrap.WrapType, "password", StringComparison.Ordinal)
            || wrap.Kdf is null || wrap.WrappedMasterKey is null
            || wrap.PreviousKdf is not null || wrap.PreviousWrappedMasterKey is not null
            || wrap.EphemeralPublicKey is not null || wrap.KemCiphertext is not null)
            throw new InvalidDataException("Only a single canonical server-volume password wrap can be prepared.");
        var result = new VolumeHeader { Encrypted = true, EncryptionMode = "server" };
        result.UserKeys.Add(username, wrap);
        return result;
    }
}
