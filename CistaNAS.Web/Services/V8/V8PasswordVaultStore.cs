using CistaNAS.Web.Identity;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

/// <summary>Dormant account capability. Never accept deployment/account identifiers from the request body.</summary>
internal sealed class V8PasswordVaultAccount
{
    private V8PasswordVaultAccount(Guid deploymentId, string accountId)
        => (DeploymentId, AccountId) = (deploymentId, accountId);

    internal Guid DeploymentId { get; }
    internal string AccountId { get; }

    internal static async Task<V8PasswordVaultAccount?> ResolveAsync(bool enabled, Guid configuredDeploymentId,
        HttpContext request, UserManager<ApplicationUser> accounts)
    {
        if (!enabled || configuredDeploymentId == Guid.Empty || !request.Request.IsHttps)
            return null;
        var auth = await request.AuthenticateAsync(JwtBearerDefaults.AuthenticationScheme);
        if (!auth.Succeeded || auth.Principal?.Identity is not { IsAuthenticated: true, Name: { Length: > 0 } name }
            || auth.Principal.FindFirst("secst")?.Value is not { Length: > 0 } stamp)
            return null;
        var account = await accounts.FindByNameAsync(name);
        if (account is null || string.IsNullOrWhiteSpace(account.Id) || account.Id.Length > 256
            || !string.Equals(account.SecurityStamp, stamp, StringComparison.Ordinal))
            return null;
        request.RequestAborted.ThrowIfCancellationRequested();
        return new(configuredDeploymentId, account.Id);
    }
}

internal sealed record V8PasswordVaultSnapshot(long Revision, byte[] Envelope);
internal enum V8PasswordVaultWrite { Written, Conflict, Invalid }

/// <summary>No route, no auto-enrollment, no encryption or interpretation of payload here.
/// An authenticated caller must explicitly opt in and pass only client-encrypted bytes.</summary>
internal sealed class V8PasswordVaultStore(AppDbContext db)
{
    internal const int MaxEnvelopeBytes = 32 * 1024;
    // A bounded opaque blob, not a server assertion that the bytes are valid encrypted vault data.
    private const int MinEnvelopeBytes = 16;

    internal async Task<V8PasswordVaultSnapshot?> ReadAsync(V8PasswordVaultAccount account, CancellationToken ct = default)
    {
        // Keep the bounds check and payload in the same database statement, even while a writer commits.
        var row = await AccountRows(account).AsNoTracking().Select(v => new
        {
            v.Revision,
            Envelope = v.Revision > 0 && v.Envelope.Length >= MinEnvelopeBytes
                && v.Envelope.Length <= MaxEnvelopeBytes ? v.Envelope : null,
        }).SingleOrDefaultAsync(ct);
        if (row is null)
            return null;
        if (row.Envelope is null)
            throw new InvalidDataException("Invalid stored V8 vault envelope.");
        return new(row.Revision, row.Envelope);
    }

    internal async Task<V8PasswordVaultWrite> WriteAsync(V8PasswordVaultAccount account, long expectedRevision,
        ReadOnlyMemory<byte> envelope, CancellationToken ct = default)
    {
        if (expectedRevision is < 0 or long.MaxValue || envelope.Length is < MinEnvelopeBytes or > MaxEnvelopeBytes)
            return V8PasswordVaultWrite.Invalid;
        if (db.ChangeTracker.HasChanges() || db.Database.CurrentTransaction is not null
            || System.Transactions.Transaction.Current is not null)
            throw new InvalidOperationException("V8 vault writes require a standalone database unit of work.");

        byte[] snapshot = envelope.ToArray();
        int changed;
        if (expectedRevision == 0)
        {
            changed = await db.Database.ExecuteSqlInterpolatedAsync($"""
                INSERT INTO "V8PasswordVaults" ("DeploymentId", "AccountId", "Revision", "Envelope")
                VALUES ({account.DeploymentId}, {account.AccountId}, 1, {snapshot})
                ON CONFLICT ("DeploymentId", "AccountId") DO NOTHING
                """, ct);
        }
        else
        {
            changed = await AccountRows(account).Where(v => v.Revision == expectedRevision)
                .ExecuteUpdateAsync(u => u.SetProperty(v => v.Revision, expectedRevision + 1)
                    .SetProperty(v => v.Envelope, snapshot), ct);
        }
        return changed == 1 ? V8PasswordVaultWrite.Written : V8PasswordVaultWrite.Conflict;
    }

    private IQueryable<V8PasswordVaultRecord> AccountRows(V8PasswordVaultAccount account)
        => db.Set<V8PasswordVaultRecord>().Where(v => v.DeploymentId == account.DeploymentId
            && v.AccountId == account.AccountId);
}
