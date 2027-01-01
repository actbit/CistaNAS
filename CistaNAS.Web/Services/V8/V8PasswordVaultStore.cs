using CistaNAS.Web.Identity;
using CistaNAS.Shared.Crypto.V8;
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
internal enum V8PasswordVaultWrite { Written, Conflict, Invalid, StaleConsent }
internal sealed record V8PasswordVaultConsent(long Revision, bool Enabled);

/// <summary>No route, no auto-enrollment, no encryption or interpretation of payload here.
/// An authenticated caller must explicitly opt in and pass only client-encrypted bytes.</summary>
internal sealed class V8PasswordVaultStore(AppDbContext db, V8StandardLocalControlPlane? standard = null)
{
    internal const int MaxEnvelopeBytes = 32 * 1024;
    // A bounded opaque blob, not a server assertion that the bytes are valid encrypted vault data.
    private const int MinEnvelopeBytes = 16;

    internal async Task<V8PasswordVaultConsent> ReadConsentAsync(V8PasswordVaultAccount account, CancellationToken ct = default)
        => await ConsentRows(account).AsNoTracking()
            .Select(v => new V8PasswordVaultConsent(v.Revision, v.Enabled)).SingleOrDefaultAsync(ct)
            ?? new V8PasswordVaultConsent(0, false);

    internal async Task<bool> TrySetConsentAsync(V8PasswordVaultAccount account, long expectedConsentRevision,
        bool enabled, CancellationToken ct = default)
    {
        if (expectedConsentRevision is < 0 or long.MaxValue || (expectedConsentRevision == 0 && !enabled))
            return false;
        RequireStandaloneWrite();
        if (standard is null) return await SetConsentCoreAsync(account, expectedConsentRevision, enabled, ct);
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        if (!await standard.LockAsync(db, account.DeploymentId, ct)) return false;
        if (expectedConsentRevision == 0 && await db.Set<V8PasswordVaultConsentRecord>().CountAsync(ct) >= V8StoppedVaultVerifier.MaxAccounts) return false;
        bool written = await SetConsentCoreAsync(account, expectedConsentRevision, enabled, ct);
        if (written) await transaction.CommitAsync(ct);
        return written;
    }

    internal async Task<bool> TrySetVerifiedConsentAsync(V8PasswordVaultAccount account, long expectedConsentRevision,
        bool enabled, V8PostgreSqlWriterAdmission.State active, CancellationToken ct)
    {
        if (!db.Database.IsNpgsql() || active.WriterId is null || active.DeploymentId != account.DeploymentId
            || expectedConsentRevision is < 0 or long.MaxValue || (expectedConsentRevision == 0 && !enabled)) return false;
        RequireStandaloneWrite();
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        if (await V8PostgreSqlWriterAdmission.LockActiveDbAsync(db, active, ct) != 1) return false;
        if (expectedConsentRevision == 0 && await db.Set<V8PasswordVaultConsentRecord>().CountAsync(ct) >= 4096) return false;
        bool written = await SetConsentCoreAsync(account, expectedConsentRevision, enabled, ct);
        if (written) await transaction.CommitAsync(ct);
        return written;
    }

    private async Task<bool> SetConsentCoreAsync(V8PasswordVaultAccount account, long expectedConsentRevision, bool enabled, CancellationToken ct)
    {
        if (expectedConsentRevision == 0)
            return 1 == await db.Database.ExecuteSqlInterpolatedAsync($"""
                INSERT INTO "V8PasswordVaultConsents" ("DeploymentId", "AccountId", "Revision", "Enabled")
                VALUES ({account.DeploymentId}, {account.AccountId}, 1, {enabled})
                ON CONFLICT ("DeploymentId", "AccountId") DO NOTHING
                """, ct);
        return 1 == await ConsentRows(account).Where(v => v.Revision == expectedConsentRevision && v.Enabled != enabled)
            .ExecuteUpdateAsync(u => u.SetProperty(v => v.Revision, expectedConsentRevision + 1)
                .SetProperty(v => v.Enabled, enabled), ct);
    }

    internal Task<V8PasswordVaultSnapshot?> ReadWithConsentAsync(V8PasswordVaultAccount account,
        long expectedConsentRevision, CancellationToken ct = default)
    {
        var consent = ConsentRows(account).Where(v => v.Enabled && v.Revision == expectedConsentRevision);
        return ReadEnvelopeAsync(AccountRows(account).Where(_ => consent.Any()), ct);
    }

    // Existing dormant storage fixtures only; never expose without consent.
    internal Task<V8PasswordVaultSnapshot?> ReadAsync(V8PasswordVaultAccount account, CancellationToken ct = default)
        => ReadEnvelopeAsync(AccountRows(account), ct);

    private static async Task<V8PasswordVaultSnapshot?> ReadEnvelopeAsync(IQueryable<V8PasswordVaultRecord> rows,
        CancellationToken ct)
    {
        var row = await rows.AsNoTracking().Select(v => new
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
        if (standard is not null || expectedRevision is < 0 or long.MaxValue || envelope.Length is < MinEnvelopeBytes or > MaxEnvelopeBytes)
            return V8PasswordVaultWrite.Invalid;
        RequireStandaloneWrite();
        return await WriteEnvelopeAsync(account, expectedRevision, envelope.ToArray(), ct);
    }

    internal async Task<V8PasswordVaultWrite> WriteWithConsentAsync(V8PasswordVaultAccount account,
        long expectedConsentRevision, long expectedRevision, ReadOnlyMemory<byte> envelope, CancellationToken ct = default,
        V8PostgreSqlWriterAdmission.State? active = null)
    {
        if (active is not null && (!db.Database.IsNpgsql() || active.WriterId is null || active.DeploymentId != account.DeploymentId
            || !V8VaultEnvelopeWire.IsSupportedShape(envelope.Span))) return V8PasswordVaultWrite.Invalid;
        if (standard is not null && (active is not null || !V8VaultEnvelopeWire.IsSupportedShape(envelope.Span)))
            return V8PasswordVaultWrite.Invalid;
        if (expectedConsentRevision <= 0 || expectedRevision is < 0 or long.MaxValue
            || envelope.Length is < MinEnvelopeBytes or > MaxEnvelopeBytes)
            return V8PasswordVaultWrite.Invalid;
        RequireStandaloneWrite();
        byte[] snapshot = envelope.ToArray();
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        if (active is not null && await V8PostgreSqlWriterAdmission.LockActiveDbAsync(db, active, ct) != 1)
            return V8PasswordVaultWrite.Conflict;
        if (standard is not null && !await standard.LockAsync(db, account.DeploymentId, ct))
            return V8PasswordVaultWrite.Conflict;
        if (standard is not null && expectedRevision == 0 &&
            await db.Set<V8PasswordVaultRecord>().CountAsync(ct) >= V8StoppedVaultVerifier.MaxAccounts)
            return V8PasswordVaultWrite.Conflict;
        // Hold the same consent row lock used by TrySetConsentAsync until the envelope commits.
        int guarded = await ConsentRows(account).Where(v => v.Enabled && v.Revision == expectedConsentRevision)
            .ExecuteUpdateAsync(u => u.SetProperty(v => v.Enabled, true), ct);
        if (guarded != 1)
            return V8PasswordVaultWrite.StaleConsent;
        var status = await WriteEnvelopeAsync(account, expectedRevision, snapshot, ct);
        if (status == V8PasswordVaultWrite.Written)
            await transaction.CommitAsync(ct);
        return status;
    }

    private async Task<V8PasswordVaultWrite> WriteEnvelopeAsync(V8PasswordVaultAccount account, long expectedRevision,
        byte[] snapshot, CancellationToken ct)
    {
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

    private void RequireStandaloneWrite()
    {
        if (db.ChangeTracker.HasChanges() || db.Database.CurrentTransaction is not null
            || System.Transactions.Transaction.Current is not null)
            throw new InvalidOperationException("V8 vault writes require a standalone database unit of work.");
    }

    private IQueryable<V8PasswordVaultConsentRecord> ConsentRows(V8PasswordVaultAccount account)
        => db.Set<V8PasswordVaultConsentRecord>().Where(v => v.DeploymentId == account.DeploymentId
            && v.AccountId == account.AccountId);

    private IQueryable<V8PasswordVaultRecord> AccountRows(V8PasswordVaultAccount account)
        => db.Set<V8PasswordVaultRecord>().Where(v => v.DeploymentId == account.DeploymentId
            && v.AccountId == account.AccountId);
}
