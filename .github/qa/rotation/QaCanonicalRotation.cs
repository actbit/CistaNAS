using CistaNAS.Web.Identity;
using CistaNAS.Web.Models;
using CistaNAS.Web.Volume;
using Microsoft.AspNetCore.Identity;

namespace CistaNAS.Web.Services;

// Only compiled into the disposable runner server. No deployment or real-data import.
public sealed partial class VolumeService
{
    private static readonly string[] QaRotationNames = ["fixtureone", "fixturetwo"];
    private static bool QaRotationEnabled => Environment.GetEnvironmentVariable("CISTANAS_QA_CANONICAL_PASSWORDS") == "1";

    private async Task<(VolumeHeader Header, bool Canonical)> QaMountPasswordHeaderAsync(
        string name, VolumeHeader header, string username)
    {
        if (!QaRotationEnabled || !QaRotationNames.Contains(name) || header.IsE2ee)
            return (header, false);
        if (!Guid.TryParse(header.VolumeId, out var id))
            throw new VolumeException("Fixture volume ID is absent.");
        await using var lookup = _scopeFactory.CreateAsyncScope();
        var account = await lookup.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>().FindByNameAsync(username);
        if (account is null || !string.Equals(account.UserName, username, StringComparison.Ordinal))
            throw new VolumeException("Fixture volume account not found.");
        var result = await new ServerVolumePasswordWrapAuthority(_scopeFactory).ReadAsync(id, account.Id, default);
        return result.Authority switch
        {
            ServerVolumePasswordWrapAuthority.Source.Legacy => (header, false),
            ServerVolumePasswordWrapAuthority.Source.CanonicalPresent =>
                (ServerVolumePasswordWrapPreparation.ReadCurrent(result.Wrap!.EncodedWrap, username), true),
            _ => throw new VolumeException("Fixture canonical password wrap not found."),
        };
    }

    internal Task<bool> QaRotateAtomicallyAsync(ApplicationUser user, string oldPassword, string newPassword)
        => UnderMountGateAsync(async () =>
        {
            if (!QaRotationEnabled || user.UserName != "admin" || string.IsNullOrEmpty(user.SecurityStamp))
                throw new InvalidOperationException("Only the synthetic account is allowed.");
            await using var lookup = _scopeFactory.CreateAsyncScope();
            var apps = lookup.ServiceProvider;
            var identity = apps.GetRequiredService<UserManager<ApplicationUser>>();
            // Capture the entire inventory under the same mount gate. This is safe
            // only in the disposable single-process fixture, with no external writers.
            var names = await _metaStore.ListVolumeNamesAsync();
            var headers = new List<VolumeHeader>();
            foreach (var name in names.OrderBy(n => n, StringComparer.Ordinal))
            {
                var header = await LoadHeaderOrThrowAsync(name);
                if (!header.Encrypted || header.IsE2ee
                    || !header.UserKeys.TryGetValue(user.UserName!, out var entry)
                    || !string.Equals(entry.WrapType, "password", StringComparison.Ordinal))
                    continue;
                if (_mounted.ContainsKey(name) || !QaRotationNames.Contains(name)
                    || !string.Equals(header.OwnerUser, user.UserName, StringComparison.Ordinal)
                    || header.UserKeys.Count != 1 || !Guid.TryParse(header.VolumeId, out _))
                    throw new InvalidOperationException("Fixture inventory covers only isolated locked owner volumes.");
                headers.Add(header);
            }
            if (headers.Count != QaRotationNames.Length)
                throw new InvalidOperationException("Fixture did not discover the complete two-volume inventory.");

            var authority = new ServerVolumePasswordWrapAuthority(_scopeFactory);
            async Task<ServerVolumePasswordWrapAuthority.Snapshot[]> ReadAll()
            {
                var output = new List<ServerVolumePasswordWrapAuthority.Snapshot>();
                foreach (var header in headers)
                    output.Add(await authority.ReadAsync(Guid.Parse(header.VolumeId!), user.Id, default));
                return output.ToArray();
            }

            var current = await ReadAll();
            if (current.All(s => s.Authority == ServerVolumePasswordWrapAuthority.Source.Legacy))
            {
                var plan = await ServerVolumePasswordWrapImportPlan.PlanAsync(identity, headers, default);
                if (plan.Count != QaRotationNames.Length) throw new InvalidOperationException("Fixture plan incomplete.");
                await new ServerVolumePasswordWrapImportWriter(_scopeFactory).ImportAsync(plan, default);
                current = await ReadAll();
            }
            if (current.Length != QaRotationNames.Length
                || current.Any(s => s.Authority != ServerVolumePasswordWrapAuthority.Source.CanonicalPresent))
                throw new InvalidOperationException("Fixture cannot mix canonical and legacy records.");
            var next = new List<ServerVolumePasswordPublisher.Replacement>(current.Length);
            try
            {
                foreach (var snapshot in current)
                    next.Add(ServerVolumePasswordWrapPreparation.Prepare(snapshot.Wrap!, user.Id,
                        user.UserName!, oldPassword, newPassword, VolOpts.ToKdfSpec()));
                return await new ServerVolumePasswordPublisher(_scopeFactory)
                    .PublishAsync(user.Id, user.SecurityStamp!, oldPassword, newPassword, next, default)
                    == ServerVolumePasswordPublisher.Outcome.Committed;
            }
            finally
            {
                foreach (var row in next) System.Security.Cryptography.CryptographicOperations.ZeroMemory(row.EncodedWrap);
            }
        });
}
