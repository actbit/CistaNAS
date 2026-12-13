using CistaNAS.Web.Crypto.V5;
using CistaNAS.Web.Crypto.V7;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Models;
using CistaNAS.Web.Storage;
using CistaNAS.Web.Volume;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace CistaNAS.Web.Services;

/// <summary>
/// GroupStore の置き換え。EF Core でグループ CRUD を提供する。Scoped（AppDbContext が Scoped）。
/// </summary>
public sealed class GroupService(
    AppDbContext db,
    IServiceScopeFactory scopeFactory,
    V5GroupTransportKeyStore v5TransportKeys,
    V7GroupTransportKeyStore v7TransportKeys,
    VolumeMetadataStore metadata)
{
    public static void ValidateGroupName(string groupName)
    {
        ArgumentException.ThrowIfNullOrEmpty(groupName);
        if (groupName.Length > 64
            || groupName is "." or ".."
            || groupName.Contains('/', StringComparison.Ordinal)
            || groupName.Contains('\\', StringComparison.Ordinal)
            || groupName.Any(char.IsControl)
            || groupName.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
            throw new InvalidOperationException("グループ名に使用できない文字が含まれています。");
    }

    public async Task<IReadOnlyList<GroupEntity>> ListGroupsAsync()
        => await db.Groups.AsNoTracking().ToListAsync();

    public async Task<GroupEntity?> FindAsync(string groupName)
        => await db.Groups.Include(g => g.Members).FirstOrDefaultAsync(
            g => g.GroupName == groupName);

    public async Task<List<GroupEntity>> GetGroupsForUserAsync(string username)
        => await db.Groups
            .Include(g => g.Members)
            .Where(g => g.Members.Any(m => m.Username == username))
            .ToListAsync();

    /// <summary>ユーザーが所属するグループを DTO（EF ナビゲーションの循環参照回避）で返す。</summary>
    public async Task<List<GroupDto>> GetGroupDtosForUserAsync(string username)
        => (await GetGroupsForUserAsync(username))
            .Select(g => new GroupDto(g.GroupName, g.OwnerUser, g.CreatedAt,
                g.Members.Select(m => new MemberDto(m.Username)).ToList()))
            .ToList();

    public async Task<bool> IsMemberAsync(string groupName, string username)
        => await db.Groups
            .Where(g => g.GroupName == groupName && g.Members.Any(m => m.Username == username))
            .AnyAsync();

    // グループ名の昇順、同名では必ず v5 → v7 の順に取得し、DB 保存完了まで両方を保持する。
    public async Task CreateGroupAsync(string groupName, string ownerUser)
    {
        ValidateGroupName(groupName);
        ArgumentException.ThrowIfNullOrEmpty(ownerUser);

        using var v5Guard = await v5TransportKeys.EnterAsync(groupName);
        using var v7Guard = await v7TransportKeys.EnterAsync(groupName);
        if (await metadata.ExistsAsync(VolumeHeader.GroupPrefix + groupName))
            throw new InvalidOperationException("同名の専用ボリュームが残っています。");
        if (await db.Groups.AnyAsync(g => g.GroupName == groupName))
            throw new InvalidOperationException($"グループ '{groupName}' は既に存在します。");

        db.Groups.Add(new GroupEntity
        {
            GroupName = groupName,
            OwnerUser = ownerUser,
            CreatedAt = DateTimeOffset.UtcNow,
            Members = [new GroupMemberEntity { Username = ownerUser }],
        });
        await db.SaveChangesAsync();
    }

    public async Task DeleteGroupAsync(string groupName, string requester)
    {
        using var v5Guard = await v5TransportKeys.EnterAsync(groupName);
        using var v7Guard = await v7TransportKeys.EnterAsync(groupName);
        var group = await db.Groups.Include(g => g.Members)
            .FirstOrDefaultAsync(g => g.GroupName == groupName)
            ?? throw new InvalidOperationException($"グループ '{groupName}' が見つかりません。");

        if (group.OwnerUser != requester)
            throw new InvalidOperationException("オーナーのみがグループを削除できます。");

        // 先に全ボリュームから参照を除去する。DB のグループを先に消して
        // 参照除去をベストエフォートにすると、同名グループの再作成後に
        // 新メンバーが旧ボリュームへアクセスできるセキュリティ問題になる。
        // 途中で失敗した場合はグループを残して再試行可能にする。
        await using (var scope = scopeFactory.CreateAsyncScope())
        {
            var volumeService = scope.ServiceProvider.GetRequiredService<VolumeService>();
            if (await metadata.ExistsAsync(VolumeHeader.GroupPrefix + groupName))
                throw new InvalidOperationException("専用ボリュームが残っているグループは削除できません。");
            await volumeService.RemoveGroupFromAllVolumesAsync(groupName);
        }

        // v5/v7 の通信鍵を残したまま同名グループを再作成すると、旧グループの
        // Camellia 通信鍵が再利用されるため、DB削除より先に破棄する。
        await v5TransportKeys.DeleteLockedAsync(groupName);
        await v7TransportKeys.DeleteLockedAsync(groupName);
        db.Groups.Remove(group);
        await db.SaveChangesAsync();
    }

    public async Task AddMemberAsync(string groupName, string requester, string username)
    {
        ArgumentException.ThrowIfNullOrEmpty(username);

        using var v5Guard = await v5TransportKeys.EnterAsync(groupName);
        using var v7Guard = await v7TransportKeys.EnterAsync(groupName);
        var group = await FindAsync(groupName)
            ?? throw new InvalidOperationException($"グループ '{groupName}' が見つかりません。");

        if (group.OwnerUser != requester)
            throw new InvalidOperationException("オーナーのみがメンバーを追加できます。");

        if (group.Members.Any(m => m.Username == username))
            throw new InvalidOperationException($"ユーザー '{username}' は既にメンバーです。");

        await v5TransportKeys.RotateLockedAsync(groupName);
        await v7TransportKeys.RotateLockedAsync(groupName);
        group.Members.Add(new GroupMemberEntity { Username = username });
        await db.SaveChangesAsync();
    }

    public async Task RemoveMemberAsync(string groupName, string requester, string username)
    {
        using var v5Guard = await v5TransportKeys.EnterAsync(groupName);
        using var v7Guard = await v7TransportKeys.EnterAsync(groupName);
        var group = await FindAsync(groupName)
            ?? throw new InvalidOperationException($"グループ '{groupName}' が見つかりません。");

        if (group.OwnerUser != requester)
            throw new InvalidOperationException("オーナーのみがメンバーを削除できます。");
        if (username == group.OwnerUser)
            throw new InvalidOperationException("オーナーは削除できません。");

        var member = group.Members.FirstOrDefault(m => m.Username == username)
            ?? throw new InvalidOperationException($"ユーザー '{username}' はメンバーではありません。");

        await v5TransportKeys.RotateLockedAsync(groupName);
        await v7TransportKeys.RotateLockedAsync(groupName);
        db.GroupMembers.Remove(member);
        await db.SaveChangesAsync();
    }

    public async Task RemoveUserFromAllGroupsAsync(string username)
    {
        var memberships = await db.GroupMembers
            .Include(m => m.Group)
            .Where(m => m.Username == username)
            .ToListAsync();

        if (memberships.Count > 0)
        {
            string[] groups = memberships
                .Select(m => m.Group.GroupName)
                .Distinct(StringComparer.Ordinal)
                .ToArray();
            // Key distribution takes the same locks. A storage failure must not
            // commit membership changes. A DB failure only causes an extra rekey.
            var guards = new Stack<IDisposable>();
            try
            {
                foreach (string groupName in groups.Order(StringComparer.Ordinal))
                {
                    guards.Push(await v5TransportKeys.EnterAsync(groupName));
                    guards.Push(await v7TransportKeys.EnterAsync(groupName));
                    await v5TransportKeys.RotateLockedAsync(groupName);
                    await v7TransportKeys.RotateLockedAsync(groupName);
                }
                db.GroupMembers.RemoveRange(memberships);
                await db.SaveChangesAsync();
            }
            finally
            {
                while (guards.TryPop(out var guard)) guard.Dispose();
            }
        }
    }
}
