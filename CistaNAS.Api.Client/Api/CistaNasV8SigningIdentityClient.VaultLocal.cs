using System.Security.Cryptography;

namespace CistaNAS.Client.Api;

public sealed partial class CistaNasV8SigningIdentityClient
{
    // Each derivation allocates 64 MiB. Serialize attempts across logins in a process.
    private static readonly SemaphoreSlim VaultKdfGate = new(1, 1);

    /// <summary>Seals the explicit non-login entries locally, then uploads only authenticated ciphertext.</summary>
    public async Task<V8VaultEnvelopeWrite> SaveLocalVaultAsync(V8VaultConsentSnapshot consent, long expectedRevision,
        ReadOnlyMemory<byte> passphraseUtf8, IReadOnlyList<V8VaultSecret> entries, CancellationToken ct = default)
    {
        RequireEnabledVaultConsent(consent, ct);
        if (expectedRevision is < 0 or long.MaxValue) throw new ArgumentOutOfRangeException(nameof(expectedRevision));
        byte[] password = V8PasswordVaultCodec.CopyPassword(passphraseUtf8.Span);
        byte[]? body = null;
        try
        {
            body = V8PasswordVaultCodec.EncodeEntries(entries);
            var input = body;
            var sealedBytes = await RunVaultKdfAsync(() => V8PasswordVaultCodec.Seal(consent.DeploymentId,
                consent.UserId, expectedRevision + 1, password, input), ct).ConfigureAwait(false);
            CheckVaultConsentSession(ct);
            return await PutVaultEnvelopeAsync(consent, expectedRevision, sealedBytes, ct).ConfigureAwait(false);
        }
        finally
        {
            if (body is not null) CryptographicOperations.ZeroMemory(body);
            CryptographicOperations.ZeroMemory(password);
        }
    }

    /// <summary>Opens an encrypted vault locally for the current login and explicit consent.
    /// No auto-unlock or password persistence; caller must dispose the result when it locks.</summary>
    public async Task<V8UnlockedPasswordVault?> UnlockLocalVaultAsync(V8VaultConsentSnapshot consent,
        ReadOnlyMemory<byte> passphraseUtf8, CancellationToken ct = default)
    {
        RequireEnabledVaultConsent(consent, ct);
        byte[] password = V8PasswordVaultCodec.CopyPassword(passphraseUtf8.Span);
        V8UnlockedPasswordVault? opened = null;
        try
        {
            var envelope = await GetVaultEnvelopeAsync(consent, ct).ConfigureAwait(false);
            if (envelope is null) return null;
            opened = await RunVaultKdfAsync(() => V8PasswordVaultCodec.Open(consent.DeploymentId,
                consent.UserId, envelope.Revision, password, envelope.Bytes), ct).ConfigureAwait(false);
            CheckVaultConsentSession(ct);
            var current = await GetVaultConsentAsync(consent.DeploymentId, consent.UserId, ct).ConfigureAwait(false);
            if (current is null || !current.Enabled || current.Revision != consent.Revision) return null;
            CheckVaultConsentSession(ct);
            var result = opened;
            opened = null;
            return result;
        }
        finally
        {
            opened?.Dispose();
            CryptographicOperations.ZeroMemory(password);
        }
    }

    /// <summary>Updates exactly one entry. Other entries are preserved, with revision checks against concurrent saves.</summary>
    public async Task<V8VaultEnvelopeWrite> SaveVaultEntryAsync(V8VaultConsentSnapshot consent,
        ReadOnlyMemory<byte> passphraseUtf8, V8VaultSecret entry, bool replaceExisting, CancellationToken ct = default)
    {
        RequireEnabledVaultConsent(consent, ct);
        ArgumentNullException.ThrowIfNull(entry);
        using var opened = await UnlockLocalVaultAsync(consent, passphraseUtf8, ct).ConfigureAwait(false);
        var entries = new List<V8VaultSecret>();
        var temporary = new List<byte[]>();
        try
        {
            if (opened is not null)
            {
                foreach (var existing in opened.ListEntries())
                {
                    if (existing.Kind == entry.Kind && existing.TargetId == entry.TargetId)
                    {
                        if (!replaceExisting) return V8VaultEnvelopeWrite.Conflict;
                        continue;
                    }
                    var bytes = opened.CopySecret(existing.Kind, existing.TargetId)
                        ?? throw new InvalidOperationException("A verified vault entry is missing.");
                    temporary.Add(bytes);
                    entries.Add(new(existing.Kind, existing.TargetId, bytes));
                }
            }
            entries.Add(entry);
            return await SaveLocalVaultAsync(consent, opened?.Revision ?? 0,
                passphraseUtf8, entries, ct).ConfigureAwait(false);
        }
        finally
        {
            foreach (var bytes in temporary) CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private static async Task<T> RunVaultKdfAsync<T>(Func<T> work, CancellationToken ct)
    {
        await VaultKdfGate.WaitAsync(ct).ConfigureAwait(false);
        try { return await Task.Run(work, ct).ConfigureAwait(false); }
        finally { VaultKdfGate.Release(); }
    }
}
