using CistaNAS.Shared;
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
                    throw new PasswordRotationBlockedException(PasswordRotationErrors.LockRequired);
                expected.Add(volumeId);
            }

            await using var scope = _scopeFactory.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
            var rows = await db.Set<ServerVolumePasswordWrapRecord>().AsNoTracking()
                .Where(row => row.AccountId == accountId).Take(1025).ToArrayAsync();
            if (rows.Length > 1024 || !expected.SetEquals(rows.Select(row => row.VolumeId)))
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

    // Legacy account-only changes are safe only when no existing server
    // password wrap needs to be changed. Never commit Identity first and
    // attempt nontransactional volume.json publication afterwards.
    internal Task<IdentityResult> ChangeLegacyAccountOnlyPasswordAsync(string username,
        Func<Task<IdentityResult>> changeIdentity)
        => UnderMountGateAsync(async () =>
        {
            foreach (string name in await _metaStore.ListVolumeNamesAsync())
            {
                var raw = await _metaStore.LoadAsync(name);
                if (raw is null || !string.Equals(raw.Name, name, StringComparison.Ordinal))
                    throw new InvalidDataException("Legacy password rotation volume inventory is incomplete.");
                if (raw.ServerPasswordWrapAuthority is not null)
                    throw new PasswordRotationBlockedException(PasswordRotationErrors.MigrationRequired);
                if (!raw.Encrypted || raw.IsE2ee || raw.RequiresGroupTransport) continue;
                if (!string.Equals(raw.EncryptionMode, "server", StringComparison.Ordinal)
                    || raw.UserKeys.TryGetValue(username, out var wrap) && wrap.WrapType != "ecdh"
                    || string.Equals(raw.OwnerUser, username, StringComparison.Ordinal) && !raw.UserKeys.ContainsKey(username))
                    throw new PasswordRotationBlockedException(PasswordRotationErrors.MigrationRequired);
            }
            return await changeIdentity();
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

    private async Task CreateQualifiedCanonicalStorageAsync(string name, VolumeHeader header)
    {
        using var storageLock = await _metaStore.Storage.AcquireLockAsync("canonical-wrap-qualification");
        await using var scope = _scopeFactory.CreateAsyncScope();
        var accounts = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
        if (await _metaStore.ExistsAsync(name))
            throw new VolumeException("ボリュームが既に存在します。");
        var plan = await ServerVolumePasswordWrapImportPlan.PlanAsync(accounts, [header], default);
        var lifecycle = new ServerVolumePasswordWrapLifecycle(_scopeFactory);
        Guid prepared = await lifecycle.PrepareBoundAsync(header, plan, default);
        var effective = header.UserKeys;
        header.ServerPasswordWrapAuthority = VolumeHeader.CanonicalServerPasswordWraps;
        header.UserKeys = effective.Where(p => p.Value.WrapType == "ecdh")
            .ToDictionary(p => p.Key, p => p.Value, StringComparer.Ordinal);
        await _metaStore.SaveAsync(name, header);
        await CistaNAS.Web.Storage.CatalogStorage.InitializeEmptyAsync(_metaStore.Storage, name, e2ee: false);
        var persisted = await _metaStore.LoadAsync(name)
            ?? throw new InvalidDataException("The prepared canonical header did not persist.");
        byte[] catalog = await _metaStore.Storage.ReadAsync($"{name}/catalog.json")
            ?? throw new InvalidDataException("The prepared canonical catalog did not persist.");
        using var json = JsonDocument.Parse(catalog);
        if (!persisted.CatalogInitialized || !json.RootElement.TryGetProperty("Files", out var files)
            || files.ValueKind != JsonValueKind.Object || files.EnumerateObject().Any())
            throw new InvalidDataException("The prepared canonical empty catalog differs.");
        await lifecycle.ActivatePreparedAsync(persisted, prepared, default);
        // Only the in-memory mounted header may retain projected password wraps.
        header.UserKeys = effective;
    }

    private async Task<(ServerVolumePasswordWrapLifecycle.Retirement? Retirement, VolumeHeader? Raw)>
        BeginQualifiedRetirementAsync(string name, string? username, bool isAdmin)
    {
        var raw = await _metaStore.LoadAsync(name);
        await using var scope = _scopeFactory.CreateAsyncScope();
        var accounts = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
        var user = username is null ? null : await accounts.FindByNameAsync(username);
        string ownerId = user?.UserName == username && !isAdmin ? user?.Id ?? "" : "";
        var lifecycle = new ServerVolumePasswordWrapLifecycle(_scopeFactory);
        if (raw?.ServerPasswordWrapAuthority is not null)
        {
            if (string.IsNullOrEmpty(ownerId) || raw.OwnerUser != username)
                throw new VolumeException("正規鍵管理ボリュームは所有者だけが削除できます。");
            var retirement = await lifecycle.BeginRetiringAsync(raw, ownerId, default);
            return (retirement, raw);
        }
        // A resumed deletion is allowed only by the same stable owner and
        // only if the original raw header is absent.
        var resumed = await lifecycle.ReadRetiringAsync(name, ownerId, default);
        if (resumed is not null && raw is not null)
            throw new InvalidDataException("A retiring canonical name has an unrelated raw header.");
        return (resumed, raw);
    }

    private async Task SaveQualifiedHeaderMetadataAsync(string name, VolumeHeader effective)
    {
        if (effective.ServerPasswordWrapAuthority is null)
        {
            await _metaStore.SaveAsync(name, effective);
            return;
        }
        if (!_canonicalWrapReadQualification)
            throw new VolumeException("正規鍵管理のメタデータ更新は未検証です。");
        using var storageLock = await _metaStore.Storage.AcquireLockAsync("canonical-wrap-qualification");
        var current = await _metaStore.LoadAsync(name);
        if (current is null || current.VolumeId != effective.VolumeId
            || current.ServerPasswordWrapAuthority != effective.ServerPasswordWrapAuthority)
            throw new InvalidDataException("The canonical metadata identity changed.");
        var wraps = effective.UserKeys;
        effective.UserKeys = wraps.Where(pair => pair.Value.WrapType == "ecdh")
            .ToDictionary(pair => pair.Key, pair => pair.Value, StringComparer.Ordinal);
        try
        {
            _ = await new ServerVolumePasswordWrapAuthority(_scopeFactory).ReadCanonicalVolumeAsync(effective, default)
                ?? throw new InvalidDataException("The canonical metadata authority disappeared.");
            await _metaStore.SaveAsync(name, effective);
        }
        finally { effective.UserKeys = wraps; }
    }
}
