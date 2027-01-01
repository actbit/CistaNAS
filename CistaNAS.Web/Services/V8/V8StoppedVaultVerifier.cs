using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using Microsoft.EntityFrameworkCore;

namespace CistaNAS.Web.Services.V8;

/// <summary>Stopped public framing/consent/account verification. Envelopes are
/// opaque; their exact bytes are covered by the paired logical digest, not
/// authenticated by the server. No password, signing key or clear payload is read.</summary>
internal static class V8StoppedVaultVerifier
{
    internal const int MaxAccounts = 4096;
    internal sealed record Report(int Consents, int Enabled, int Envelopes);

    internal static async Task<Report> VerifyAsync(AppDbContext db, Guid deployment, CancellationToken ct)
    {
        if (deployment == Guid.Empty) throw new InvalidDataException("Invalid stopped vault deployment.");
        var consent = await db.Set<V8PasswordVaultConsentRecord>().AsNoTracking()
            .Select(c => new { c.DeploymentId, c.AccountId, c.Revision, c.Enabled }).Take(MaxAccounts + 1).ToArrayAsync(ct);
        if (consent.Length > MaxAccounts || consent.Any(c => c.DeploymentId != deployment
            || !V8ContactIdentity.IsUserId(c.AccountId) || c.Revision <= 0
            // The first explicit opt-in is revision 1; every subsequent accepted
            // consent change flips the state and advances exactly one revision.
            || c.Enabled != ((c.Revision & 1) == 1)))
            throw new InvalidDataException("Invalid stopped vault consent state or bound.");
        var accounts = new HashSet<string>(StringComparer.Ordinal);
        foreach (var c in consent)
        {
            ct.ThrowIfCancellationRequested();
            if (!accounts.Add(c.AccountId) || !await db.Users.AsNoTracking().AnyAsync(u => u.Id == c.AccountId, ct))
                throw new InvalidDataException("A stopped vault consent has no exact existing account.");
        }

        // First bound every envelope using only metadata. Fetch one bounded
        // opaque ciphertext at a time; never bulk-load all vault bodies.
        var rows = await db.Set<V8PasswordVaultRecord>().AsNoTracking()
            .Select(v => new { v.DeploymentId, v.AccountId, v.Revision, Length = v.Envelope.Length })
            .Take(MaxAccounts + 1).ToArrayAsync(ct);
        if (rows.Length > MaxAccounts || rows.Any(v => v.DeploymentId != deployment || !accounts.Contains(v.AccountId)
            || v.Revision <= 0 || v.Length < V8VaultEnvelopeWire.MinEnvelopeBytes || v.Length > V8VaultEnvelopeWire.MaxEnvelopeBytes))
            throw new InvalidDataException("Invalid stopped vault ciphertext scope or bound.");
        foreach (var v in rows)
        {
            ct.ThrowIfCancellationRequested();
            var envelope = await db.Set<V8PasswordVaultRecord>().AsNoTracking().Where(r => r.DeploymentId == deployment
                && r.AccountId == v.AccountId && r.Revision == v.Revision && r.Envelope.Length == v.Length)
                .Select(r => r.Envelope).SingleOrDefaultAsync(ct);
            if (envelope is null || !V8VaultEnvelopeWire.IsSupportedShape(envelope))
                throw new InvalidDataException("Invalid stopped V8 vault public framing.");
        }
        return new(consent.Length, consent.Count(c => c.Enabled), rows.Length);
    }
}
