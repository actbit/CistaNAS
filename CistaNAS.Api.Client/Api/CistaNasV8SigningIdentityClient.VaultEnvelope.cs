using System.Globalization;
using System.Net;
using System.Net.Http.Headers;

namespace CistaNAS.Client.Api;

/// <summary>Opaque bytes only. The caller must authenticate and open client-encrypted data locally.</summary>
internal sealed record V8VaultEnvelope(long Revision, byte[] Bytes);
public enum V8VaultEnvelopeWrite { Written, Conflict, Invalid }

public sealed partial class CistaNasV8SigningIdentityClient
{
    private const string VaultEnvelopePath = "/api/v8/password-vault/envelope";
    private const string VaultBinary = "application/octet-stream";
    private const int MaxVaultEnvelopeBytes = 32 * 1024;

    /// <summary>Returns null for absent data or no longer current consent; never enables or unlocks the vault.</summary>
    internal async Task<V8VaultEnvelope?> GetVaultEnvelopeAsync(V8VaultConsentSnapshot consent, CancellationToken ct = default)
    {
        RequireEnabledVaultConsent(consent, ct);
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(ct);
        budget.CancelAfter(TimeSpan.FromSeconds(30));
        using var request = CreateRequest(HttpMethod.Get,
            FormattableString.Invariant($"{VaultEnvelopePath}?consentRevision={consent.Revision}"));
        request.Headers.Accept.Clear();
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue(VaultBinary));
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, budget.Token)
            .ConfigureAwait(false);
        CheckVaultConsentSession(budget.Token);
        if (response.StatusCode == HttpStatusCode.NotFound)
            return null;
        if (response.StatusCode != HttpStatusCode.OK)
            throw VaultConsentUnexpectedStatus(response.StatusCode);

        if (response.Headers.CacheControl?.NoStore != true
            || !string.Equals(response.Content.Headers.ContentType?.MediaType, VaultBinary, StringComparison.OrdinalIgnoreCase)
            || response.Content.Headers.ContentEncoding.Count != 0
            || response.Content.Headers.ContentLength is not long length || length is < 16 or > MaxVaultEnvelopeBytes
            || VaultHeader(response.Headers, "X-CistaNAS-Vault-Deployment") != consent.DeploymentId.ToString("D")
            || VaultHeader(response.Headers, "X-CistaNAS-Vault-Account") != Convert.ToBase64String(StrictUtf8.GetBytes(consent.UserId))
            || !long.TryParse(VaultHeader(response.Headers, "X-CistaNAS-Vault-Revision"), NumberStyles.None,
                CultureInfo.InvariantCulture, out long revision) || revision <= 0)
            throw new InvalidDataException("Invalid V8 vault envelope response.");

        var bytes = new byte[(int)length];
        await using var stream = await response.Content.ReadAsStreamAsync(budget.Token).ConfigureAwait(false);
        await stream.ReadExactlyAsync(bytes, budget.Token).ConfigureAwait(false);
        if (await stream.ReadAsync(new byte[1].AsMemory(), budget.Token).ConfigureAwait(false) != 0)
            throw new InvalidDataException("Unexpected trailing V8 vault envelope data.");
        CheckVaultConsentSession(budget.Token);
        return new(revision, bytes);
    }

    /// <summary>Stores only an already encrypted envelope. Do not retry automatically or advance a stale revision.</summary>
    internal async Task<V8VaultEnvelopeWrite> PutVaultEnvelopeAsync(V8VaultConsentSnapshot consent, long expectedRevision,
        ReadOnlyMemory<byte> encryptedEnvelope, CancellationToken ct = default)
    {
        RequireEnabledVaultConsent(consent, ct);
        if (expectedRevision is < 0 or long.MaxValue || encryptedEnvelope.Length is < 16 or > MaxVaultEnvelopeBytes)
            throw new ArgumentException("Invalid V8 vault envelope or revision.");

        using var request = CreateRequest(HttpMethod.Put, FormattableString.Invariant(
            $"{VaultEnvelopePath}?consentRevision={consent.Revision}&expectedRevision={expectedRevision}"));
        request.Headers.Add("X-CistaNAS-Vault-Deployment", consent.DeploymentId.ToString("D"));
        request.Headers.Add("X-CistaNAS-Vault-Account", Convert.ToBase64String(StrictUtf8.GetBytes(consent.UserId)));
        request.Content = new ByteArrayContent(encryptedEnvelope.ToArray());
        request.Content.Headers.ContentType = new MediaTypeHeaderValue(VaultBinary);
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        CheckVaultConsentSession(ct);
        return response.StatusCode switch
        {
            HttpStatusCode.NoContent => V8VaultEnvelopeWrite.Written,
            HttpStatusCode.Conflict => V8VaultEnvelopeWrite.Conflict,
            HttpStatusCode.BadRequest => V8VaultEnvelopeWrite.Invalid,
            _ => throw VaultConsentUnexpectedStatus(response.StatusCode),
        };
    }

    private void RequireEnabledVaultConsent(V8VaultConsentSnapshot consent, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(consent);
        CheckVaultConsentSession(ct);
        if (!ReferenceEquals(consent.Session, _session) || !consent.Enabled || consent.Revision <= 0)
            throw new ArgumentException("Current login and explicit enabled consent are required.", nameof(consent));
    }

    private static string? VaultHeader(HttpResponseHeaders headers, string name)
    {
        if (!headers.TryGetValues(name, out var values)) return null;
        using var iterator = values.GetEnumerator();
        if (!iterator.MoveNext()) return null;
        var value = iterator.Current;
        return iterator.MoveNext() ? null : value;
    }
}
