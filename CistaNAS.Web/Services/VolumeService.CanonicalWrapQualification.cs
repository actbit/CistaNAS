using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Models;
using Microsoft.AspNetCore.Identity;
using CistaNAS.Web.Volume;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace CistaNAS.Web.Services;

public sealed partial class VolumeService
{
    internal bool CanonicalWrapReadQualification => _canonicalWrapReadQualification;

    // Only the isolated qualification constructor can invoke this account
    // publication path. The ordinary runtime remains disabled until the full
    // cross-process lifecycle and verified cutover/recovery are supported.
    internal Task<ServerVolumePasswordPublisher.Outcome> PublishQualifiedCanonicalPasswordAsync(
        string accountId, string username, string expectedStamp, string oldPassword, string newPassword)
        => UnderMountGateAsync(async () =>
        {
            if (!_canonicalWrapReadQualification || string.IsNullOrWhiteSpace(accountId)
                || string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(expectedStamp))
                return ServerVolumePasswordPublisher.Outcome.StaleSnapshot;

            // The fixture owns all writers. This existing storage lease plus
            // the mount gate is not declared a production multi-writer fence.
            using var storageLock = await _metaStore.Storage.AcquireLockAsync("canonical-wrap-qualification");
            var expected = new HashSet<Guid>();
            var seen = new HashSet<Guid>();
            var authority = new ServerVolumePasswordWrapAuthority(_scopeFactory);
            foreach (string name in await _metaStore.ListVolumeNamesAsync())
            {
                var raw = await _metaStore.LoadAsync(name);
                if (raw is null || !string.Equals(raw.Name, name, StringComparison.Ordinal))
                    return ServerVolumePasswordPublisher.Outcome.StaleSnapshot;
                if (!raw.Encrypted || raw.IsE2ee)
                {
                    if (raw.ServerPasswordWrapAuthority is not null)
                        return ServerVolumePasswordPublisher.Outcome.StaleSnapshot;
                    continue;
                }
                var canonical = await authority.ReadCanonicalVolumeAsync(raw, default);
                if (canonical is null)
                {
                    // The authoritative DB publication cannot safely cover a
                    // remaining legacy password-wrap volume for this account.
                    if (raw.UserKeys.TryGetValue(username, out var prior)
                        && string.Equals(prior.WrapType, "password", StringComparison.Ordinal))
                        return ServerVolumePasswordPublisher.Outcome.StaleSnapshot;
                    continue;
                }
                if (!Guid.TryParse(raw.VolumeId, out Guid volumeId) || !seen.Add(volumeId))
                    return ServerVolumePasswordPublisher.Outcome.StaleSnapshot;
                if (!canonical.ContainsKey(username)) continue;
                if (_mounted.ContainsKey(name))
                    return ServerVolumePasswordPublisher.Outcome.StaleSnapshot;
                expected.Add(volumeId);
            }

            await using var scope = _scopeFactory.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
            var rows = await db.Set<ServerVolumePasswordWrapRecord>().AsNoTracking()
                .Where(row => row.AccountId == accountId).Take(1025).ToArrayAsync();
            if (rows.Length is < 1 or > 1024 || !expected.SetEquals(rows.Select(row => row.VolumeId)))
                return ServerVolumePasswordPublisher.Outcome.StaleSnapshot;

            // Preparation changes no tracked row and no storage object. The
            // publisher rechecks account stamp and every row version in its
            // one short Identity/DB transaction.
            var replacements = rows.Select(row => ServerVolumePasswordWrapPreparation.Prepare(
                row, accountId, username, oldPassword, newPassword, VolOpts.ToKdfSpec())).ToArray();
            try
            {
                return await new ServerVolumePasswordPublisher(_scopeFactory).PublishAsync(accountId,
                    expectedStamp, oldPassword, newPassword, replacements, default);
            }
            finally
            {
                foreach (var replacement in replacements)
                    System.Security.Cryptography.CryptographicOperations.ZeroMemory(replacement.EncodedWrap);
            }
        });

    private async Task ChangeQualifiedMembershipAsync(string name, VolumeHeader header, string ownerName,
        string targetName, string? ownerPassword, string? targetPassword, bool revoke)
    {
        if (!_canonicalWrapReadQualification || header.ServerPasswordWrapAuthority != VolumeHeader.CanonicalServerPasswordWraps
            || ownerName != header.OwnerUser || targetName == ownerName
            || !Guid.TryParse(header.VolumeId, out Guid volumeId) || volumeId == Guid.Empty)
            throw new VolumeException("正規鍵管理の対象が一致しません。");
        using var storageLock = await _metaStore.Storage.AcquireLockAsync("canonical-wrap-qualification");
        await using var scope = _scopeFactory.CreateAsyncScope();
        var accounts = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
        var owner = await accounts.FindByNameAsync(ownerName);
        var target = await accounts.FindByNameAsync(targetName);
        if (owner?.UserName != ownerName || target?.UserName != targetName)
            throw new VolumeException("共有対象のアカウントを確認できません。");
        var authority = new ServerVolumePasswordWrapAuthority(_scopeFactory);
        var ownerState = await authority.ReadAsync(volumeId, owner.Id, default);
        var targetState = await authority.ReadAsync(volumeId, target.Id, default);
        if (ownerState is not { Authority: ServerVolumePasswordWrapAuthority.Source.CanonicalPresent, Wrap: { } ownerRow }
            || targetState.Authority == ServerVolumePasswordWrapAuthority.Source.Legacy
            || (header.UserKeys.TryGetValue(targetName, out var rawTarget) && rawTarget.WrapType != "password"))
            throw new VolumeException("共有対象の正規鍵を確認できません。");
        byte[]? encoded = null;
        try
        {
            if (!revoke)
            {
                ArgumentException.ThrowIfNullOrEmpty(ownerPassword);
                ArgumentException.ThrowIfNullOrEmpty(targetPassword);
                var current = ServerVolumePasswordWrapPreparation.ReadCurrent(ownerRow.EncodedWrap, ownerName);
                byte[] master = current.UnwrapMasterKey(ownerName, ownerPassword)
                    ?? throw new VolumeException("付与者の認証情報が正しくありません。");
                try
                {
                    current.AddUserWrap(targetName, targetPassword, master, VolOpts.ToKdfSpec());
                    encoded = JsonSerializer.SerializeToUtf8Bytes(current.UserKeys[targetName]);
                }
                finally { CryptographicOperations.ZeroMemory(master); }
            }
            if (!await new ServerVolumePasswordWrapMembership(_scopeFactory).PublishAsync(volumeId,
                    owner.Id, ownerRow.Version, target.Id, targetName, targetState.Wrap?.Version, encoded, default))
                throw new VolumeException("共有対象の鍵が変更されました。再試行してください。");
        }
        finally { if (encoded is not null) CryptographicOperations.ZeroMemory(encoded); }
        RefreshMountedHeader(name, await LoadHeaderOrThrowAsync(name));
    }
}
