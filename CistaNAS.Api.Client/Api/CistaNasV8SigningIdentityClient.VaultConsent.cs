using System.Net;
using System.Net.Http.Json;
using System.Text.Json;

namespace CistaNAS.Client.Api;

public enum V8VaultConsentWrite { Written, Conflict, Invalid }

public sealed class V8VaultConsentSnapshot
{
    internal V8VaultConsentSnapshot(object session, Guid deploymentId, string userId, long revision, bool enabled)
        => (Session, DeploymentId, UserId, Revision, Enabled) = (session, deploymentId, userId, revision, enabled);

    internal object Session { get; }
    public Guid DeploymentId { get; }
    public string UserId { get; }
    public long Revision { get; }
    public bool Enabled { get; }
}

public sealed partial class CistaNasV8SigningIdentityClient
{
    private const string VaultConsentPath = "/api/v8/password-vault/consent";

    /// <summary>Reads explicit consent for the independently expected signed-in scope. Never grants consent.</summary>
    public async Task<V8VaultConsentSnapshot?> GetVaultConsentAsync(Guid expectedDeploymentId,
        string expectedUserId, CancellationToken ct = default)
    {
        if (expectedDeploymentId == Guid.Empty || !IsUserId(expectedUserId))
            throw new ArgumentException("Invalid expected V8 vault scope.");

        using var request = CreateRequest(HttpMethod.Get, VaultConsentPath);
        using var response = await _http.SendAsync(request, ct).ConfigureAwait(false);
        CheckVaultConsentSession(ct);
        if (response.StatusCode == HttpStatusCode.NotFound)
            return null;
        if (response.StatusCode != HttpStatusCode.OK)
            throw VaultConsentUnexpectedStatus(response.StatusCode);
        if (response.Headers.CacheControl?.NoStore != true ||
            !string.Equals(response.Content.Headers.ContentType?.MediaType, "application/json",
                StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Invalid V8 vault consent response headers.");

        using var json = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(ct).ConfigureAwait(false));
        var root = json.RootElement;
        if (root.ValueKind != JsonValueKind.Object || root.EnumerateObject().Count() != 4 ||
            !root.TryGetProperty("deploymentId", out var deployment) || deployment.ValueKind != JsonValueKind.String ||
            !deployment.TryGetGuid(out var id) || id != expectedDeploymentId ||
            !root.TryGetProperty("userId", out var user) || user.ValueKind != JsonValueKind.String ||
            !string.Equals(user.GetString(), expectedUserId, StringComparison.Ordinal) ||
            !root.TryGetProperty("revision", out var revision) || revision.ValueKind != JsonValueKind.Number ||
            !revision.TryGetInt64(out long version) || version < 0 ||
            !root.TryGetProperty("enabled", out var enabled) ||
            enabled.ValueKind is not (JsonValueKind.True or JsonValueKind.False) ||
            (version == 0 && enabled.GetBoolean()))
            throw new InvalidDataException("Invalid V8 vault consent response.");
        ConfirmServingMode(response);
        if (!CanUsePasswordVault) throw new InvalidDataException("The normal V8 vault capability is not advertised.");
        CheckVaultConsentSession(ct);
        return new(_session, id, expectedUserId, version, enabled.GetBoolean());
    }

    /// <summary>Uses a snapshot from this login only. Never retries; obtain a fresh snapshot after ambiguity.</summary>
    public async Task<V8VaultConsentWrite> PutVaultConsentAsync(V8VaultConsentSnapshot state, bool enabled,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(state);
        CheckVaultConsentSession(ct);
        if (!ReferenceEquals(state.Session, _session))
            throw new ArgumentException("The vault consent snapshot belongs to another login.", nameof(state));

        using var request = CreateRequest(HttpMethod.Put, VaultConsentPath);
        request.Content = JsonContent.Create(new VaultConsentWriteRequest(state.Revision, enabled), options: JsonOptions);
        using var response = await _http.SendAsync(request, ct).ConfigureAwait(false);
        CheckVaultConsentSession(ct);
        return response.StatusCode switch
        {
            HttpStatusCode.NoContent => V8VaultConsentWrite.Written,
            HttpStatusCode.Conflict => V8VaultConsentWrite.Conflict,
            HttpStatusCode.BadRequest => V8VaultConsentWrite.Invalid,
            _ => throw VaultConsentUnexpectedStatus(response.StatusCode),
        };
    }

    /// <summary>Applies explicit consent once, then rereads the same scope. A missing or different
    /// state is unconfirmed and must not enable controls; this method never retries.</summary>
    public async Task<V8VaultConsentSnapshot?> SetAndVerifyVaultConsentAsync(
        V8VaultConsentSnapshot expected, bool enabled, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(expected);
        if (expected.Enabled == enabled || expected.Revision == long.MaxValue)
            return null;
        if (await PutVaultConsentAsync(expected, enabled, ct).ConfigureAwait(false) != V8VaultConsentWrite.Written)
            return null;
        var actual = await GetVaultConsentAsync(expected.DeploymentId, expected.UserId, ct).ConfigureAwait(false);
        return actual is not null && actual.Enabled == enabled && actual.Revision == expected.Revision + 1
            ? actual : null;
    }

    private void CheckVaultConsentSession(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _authorization) is null, this);
    }

    private static HttpRequestException VaultConsentUnexpectedStatus(HttpStatusCode status)
        => new($"Unexpected V8 vault consent HTTP status {(int)status}.", null, status);

    private sealed record VaultConsentWriteRequest(long ExpectedRevision, bool Enabled);
}
