using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Text.Json.Serialization;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Client.Api;

public enum V8OwnerVolumeCreation
{
    Created,
    AlreadyCreated,
    Conflict,
}

public sealed class V8OwnerVolumesSession
{
    internal V8OwnerVolumesSession(object session, Guid deploymentId, V8SlotSignerPin pin, byte[] salt, int version, V8ContactIdentityCard card)
        => (Session, DeploymentId, Pin, SigningSalt, SigningDerivationVersion, VerifiedCard) = (session, deploymentId, pin, salt, version, card);

    internal object Session { get; }
    internal V8SlotSignerPin Pin { get; }
    internal byte[] SigningSalt { get; }
    internal int SigningDerivationVersion { get; }
    internal V8ContactIdentityCard VerifiedCard { get; }
    public Guid DeploymentId { get; }
    public string OwnerId => Pin.UserId;
}

/// <summary>Public ciphertext only. Preserve this draft after an ambiguous attempt so that
/// an explicit retry sends the same volume ID and exact ciphertext to the same login.</summary>
public sealed class V8OwnerVolumeDraft
{
    private readonly byte[] _body;
    internal V8OwnerVolumeDraft(V8OwnerVolumesSession session, Guid volumeId, byte[] body)
        => (Session, VolumeId, _body) = (session, volumeId, body.ToArray());

    internal V8OwnerVolumesSession Session { get; }
    public Guid VolumeId { get; }
    internal bool MatchesCanonicalBody(byte[] candidate) => _body.AsSpan().SequenceEqual(candidate);
    internal HttpContent CreateContent()
    {
        var content = new ByteArrayContent(_body.ToArray());
        content.Headers.ContentType = new MediaTypeHeaderValue("application/json") { CharSet = "utf-8" };
        return content;
    }
}

public sealed class V8SignedOwnerVolumeDraft
{
    private readonly byte[] _body;
    internal V8SignedOwnerVolumeDraft(V8OwnerVolumesSession session, Guid volumeId, byte[] body)
        => (Session, VolumeId, _body) = (session, volumeId, body.ToArray());
    internal V8OwnerVolumesSession Session { get; }
    public Guid VolumeId { get; }
    internal bool Matches(byte[] body) => _body.AsSpan().SequenceEqual(body);
    internal HttpContent CreateContent()
    {
        var content = new ByteArrayContent(_body.ToArray());
        content.Headers.ContentType = new MediaTypeHeaderValue("application/json") { CharSet = "utf-8" };
        return content;
    }
}

public sealed record V8OwnerVolumePage(IReadOnlyList<Guid> VolumeIds, Guid? NextAfter);

public sealed record V8OwnOwnerVolume(V8OwnerBootstrapScope Scope, V8OwnerPasswordWrap PasswordWrap);

public sealed partial class CistaNasV8SigningIdentityClient
{
    private const string OwnerVolumesPath = "/api/v8/owner/volumes/";
    private const int OwnerVolumeBodyLimit = 4096;
    private static readonly JsonSerializerOptions OwnerVolumeJson = new(JsonSerializerDefaults.Web)
    {
        MaxDepth = 8,
        PropertyNameCaseInsensitive = false,
        NumberHandling = JsonNumberHandling.Strict,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        AllowDuplicateProperties = false,
    };

    /// <summary>Tests route support only; it does not establish trust or return any volume data.</summary>
    public async Task<bool> IsOwnerVolumeManagementAvailableAsync(V8OwnSigningIdentity state, CancellationToken ct = default)
    {
        RequireCurrentState(state);
        if (state.Enrollment is null) return false;
        using var deadline = ReceiverDeadline(ct);
        using var request = CreateRequest(HttpMethod.Head, OwnerVolumesPath + "capability");
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead,
            deadline.Token).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.NoContent
            || !response.Headers.TryGetValues("X-CistaNAS-V8-Owner-Capability", out var values)
            || !values.SequenceEqual(["owner-volumes-v1"], StringComparer.Ordinal)) return false;
        ConfirmServingMode(response);
        return true;
    }

    internal async Task ConfirmNormalReadModeAsync(V8OwnerVolumesSession owner, CancellationToken ct = default)
    {
        RequireOwnerVolumesSession(owner);
        if (!IsVerifiedNormalReadOnlySession) throw new InvalidOperationException("Verified normal V8 read mode was not advertised.");
        using var deadline = ReceiverDeadline(ct);
        using var request = CreateRequest(HttpMethod.Head, OwnerVolumesPath + "capability");
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
        if (response.StatusCode != HttpStatusCode.NoContent
            || !response.Headers.TryGetValues("X-CistaNAS-V8-Owner-Capability", out var values)
            || !values.SequenceEqual(["owner-volumes-v1"], StringComparer.Ordinal))
            throw new InvalidDataException("The exact owner read capability is unavailable.");
        ConfirmServingMode(response);
    }

    internal async Task ConfirmNormalResolvedWriterModeAsync(V8OwnerVolumesSession owner, CancellationToken ct = default)
    {
        RequireOwnerVolumesSession(owner);
        if (!IsVerifiedNormalWriterSession && !IsVerifiedNormalLocalWriterSession) throw new InvalidOperationException("Verified normal V8 writer mode was not advertised.");
        using var deadline = ReceiverDeadline(ct);
        using var request = CreateRequest(HttpMethod.Head, OwnerVolumesPath + "capability");
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
        if (response.StatusCode != HttpStatusCode.NoContent || !response.Headers.TryGetValues("X-CistaNAS-V8-Owner-Capability", out var values)
            || !values.SequenceEqual(["owner-volumes-v1"], StringComparer.Ordinal))
            throw new InvalidDataException("The exact normal owner writer capability is unavailable.");
        ConfirmServingMode(response);
    }

    /// <summary>Checks this login's public enrollment against the independently known
    /// deployment and self fingerprint. Never pin a fingerprint merely because GET returns it.</summary>
    public V8OwnerVolumesSession BindOwnerVolumes(V8OwnSigningIdentity state, Guid expectedDeploymentId,
        V8SlotSignerPin trustedOwnPin)
    {
        RequireCurrentState(state);
        ArgumentNullException.ThrowIfNull(trustedOwnPin);
        if (expectedDeploymentId == Guid.Empty || state.DeploymentId != expectedDeploymentId
            || !string.Equals(state.UserId, trustedOwnPin.UserId, StringComparison.Ordinal))
            throw new ArgumentException("The expected V8 owner scope does not match this login.", nameof(state));
        if (state.Enrollment is null)
            throw new InvalidOperationException("Enroll the V8 signing identity before creating owner volumes.");
        var enrollment = SnapshotPublicEnrollment(state.Enrollment);
        if (!V8IdentityEnrollmentProof.Verify(enrollment, expectedDeploymentId, state.UserId)
            || !V8ContactIdentity.TryConfirmPin(enrollment.Card, expectedDeploymentId, trustedOwnPin.UserId,
                trustedOwnPin.Fingerprint, out _))
            throw new InvalidDataException("The V8 owner signing identity did not match the trusted pin.");

        return new V8OwnerVolumesSession(_session, expectedDeploymentId, trustedOwnPin,
            enrollment.Salt, enrollment.DerivationVersion, enrollment.Card);
    }

    /// <summary>Locally creates the initial password envelope and destroys the temporary clear
    /// group key. Caller clears their passphrase buffer. This does not send any request.</summary>
    public V8OwnerVolumeDraft PrepareOwnerVolume(V8OwnerVolumesSession scope, Guid volumeId,
        ReadOnlySpan<byte> passphraseUtf8)
    {
        if (IsNormalControlPlaneReadOnly) throw new NotSupportedException("The V8 control plane is explicitly read-only.");
        var expected = GetExpectedOwnerScope(scope, volumeId);
        using var material = V8OwnerPasswordBootstrap.Create(expected, passphraseUtf8);
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(new OwnerVolumePut(material.PasswordWrap), OwnerVolumeJson);
        if (json.Length > OwnerVolumeBodyLimit)
            throw new InvalidDataException("The V8 owner volume request exceeds its body limit.");
        return new V8OwnerVolumeDraft(scope, volumeId, json);
    }

    private const int SignedOwnerVolumeBodyLimit = 8192;

    /// <summary>Prepare a portable public signed wrap for explicit offline first-owner
    /// commissioning. No API request, clear key, or password is retained. The owner
    /// scope must already be bound to the independently verified enrollment.
    /// Serialize this public object only; the separate owner pin must come from
    /// the operator's independent identity confirmation, not the draft itself.</summary>
    public V8SignedOwnerVolumeBootstrap PrepareFirstOwnerCommissionDraft(V8OwnerVolumesSession scope, Guid volumeId,
        ReadOnlySpan<byte> volumePassphrase, ReadOnlySpan<byte> communicationPassphrase)
    {
        var expected = GetExpectedOwnerScope(scope, volumeId);
        using var material = V8OwnerPasswordBootstrap.Create(expected, volumePassphrase);
        return V8CommunicationIdentity.SignOwnerVolumeCreation(communicationPassphrase, scope.SigningSalt,
            scope.SigningDerivationVersion, expected, scope.Pin, material.PasswordWrap);
    }


    public V8SignedOwnerVolumeDraft PrepareSignedOwnerVolume(V8OwnerVolumesSession scope, Guid volumeId,
        ReadOnlySpan<byte> volumePassphrase, ReadOnlySpan<byte> communicationPassphrase)
    {
        if (!CanCreateSignedOwnerVolume) throw new NotSupportedException("Signed V8 owner volume creation is not advertised.");
        var expected = GetExpectedOwnerScope(scope, volumeId);
        using var material = V8OwnerPasswordBootstrap.Create(expected, volumePassphrase);
        var signed = V8CommunicationIdentity.SignOwnerVolumeCreation(communicationPassphrase, scope.SigningSalt,
            scope.SigningDerivationVersion, expected, scope.Pin, material.PasswordWrap);
        byte[] body = JsonSerializer.SerializeToUtf8Bytes(signed, OwnerVolumeJson);
        if (body.Length > SignedOwnerVolumeBodyLimit) throw new InvalidDataException("Signed owner volume creation exceeds its body limit.");
        return new(scope, volumeId, body);
    }

    internal V8SignedOwnerVolumeDraft PrepareSignedOwnerVolumeWithSigner(V8OwnerVolumesSession scope, Guid volumeId,
        V8OwnerPasswordWrap wrap, V8CommunicationIdentity.ScopedSigner signer)
    {
        if (!CanCreateSignedOwnerVolume) throw new NotSupportedException("Signed V8 owner volume creation is not advertised.");
        var expected = GetExpectedOwnerScope(scope, volumeId);
        if (!signer.IsBoundTo(scope.DeploymentId, scope.Pin)) throw new ArgumentException("The V8 signer belongs to another scope.");
        var snapshot = V8OwnerVolumeCreationVerification.SnapshotWrap(wrap);
        byte[] digest = V8OwnerVolumeCreationVerification.WrapDigest(snapshot);
        byte[] signature = signer.SignStatement(scope.DeploymentId, scope.Pin,
            V8OwnerVolumeCreationVerification.SigningMessage(expected, scope.Pin.Fingerprint, digest));
        var signed = new V8SignedOwnerVolumeBootstrap(snapshot, new(expected, scope.Pin.Fingerprint.ToUpperInvariant(), digest, signature));
        byte[] body = JsonSerializer.SerializeToUtf8Bytes(signed, OwnerVolumeJson);
        if (body.Length > SignedOwnerVolumeBodyLimit) throw new InvalidDataException("Signed owner volume creation exceeds its body limit.");
        return new(scope, volumeId, body);
    }

    public async Task<V8OwnerVolumeCreation> CreateSignedOwnerVolumeAsync(V8OwnerVolumesSession scope,
        V8SignedOwnerVolumeDraft draft, CancellationToken ct = default)
    {
        RequireSignedDraft(scope, draft);
        string path = OwnerVolumesPath + draft.VolumeId.ToString("D") + "/signed-creation";
        using var deadline = ReceiverDeadline(ct);
        using var request = CreateRequest(HttpMethod.Put, path);
        request.Content = draft.CreateContent();
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.Created)
        {
            if (response.Headers.Location?.OriginalString != path) throw new InvalidDataException("Unexpected signed owner volume location.");
            return V8OwnerVolumeCreation.Created;
        }
        if (response.StatusCode == HttpStatusCode.NoContent) return V8OwnerVolumeCreation.AlreadyCreated;
        if (response.StatusCode == HttpStatusCode.Conflict)
        {
            var conflict = await ReadOwnerVolumeJsonAsync<OwnerVolumeConflict>(response, deadline.Token).ConfigureAwait(false);
            if (conflict.Code == "v8_volume_id_unavailable") return V8OwnerVolumeCreation.Conflict;
        }
        throw UnexpectedStatus(response.StatusCode);
    }

    public async Task<V8OwnOwnerVolume> ConfirmCreatedSignedOwnerVolumeAsync(V8OwnerVolumesSession scope,
        V8SignedOwnerVolumeDraft draft, CancellationToken ct = default)
    {
        RequireSignedDraft(scope, draft);
        var expected = GetExpectedOwnerScope(scope, draft.VolumeId);
        using var deadline = ReceiverDeadline(ct);
        using var request = CreateRequest(HttpMethod.Get, OwnerVolumesPath + draft.VolumeId.ToString("D") + "/signed-creation");
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.OK) throw UnexpectedStatus(response.StatusCode);
        var signed = await ReadOwnerVolumeJsonAsync<V8SignedOwnerVolumeBootstrap>(response, deadline.Token, SignedOwnerVolumeBodyLimit).ConfigureAwait(false);
        if (signed.Proof?.Scope != expected || !draft.Matches(JsonSerializer.SerializeToUtf8Bytes(signed, OwnerVolumeJson)))
            throw new InvalidDataException("Signed V8 owner volume creation readback differs from the exact locally signed draft.");
        var volume = await ReadOwnOwnerVolumeAsync(scope, draft.VolumeId, deadline.Token).ConfigureAwait(false);
        if (volume is null || !V8OwnerVolumeCreationVerification.WrapDigest(volume.PasswordWrap).AsSpan().SequenceEqual(
            V8OwnerVolumeCreationVerification.WrapDigest(signed.PasswordWrap)))
            throw new InvalidDataException("The ordinary owner volume read does not match the signed creation proof.");
        return volume;
    }

    private void RequireSignedDraft(V8OwnerVolumesSession scope, V8SignedOwnerVolumeDraft draft)
    {
        if (!CanCreateSignedOwnerVolume) throw new NotSupportedException("Signed V8 owner volume creation is not advertised.");
        ArgumentNullException.ThrowIfNull(draft);
        GetExpectedOwnerScope(scope, draft.VolumeId);
        if (!ReferenceEquals(scope, draft.Session)) throw new ArgumentException("The signed draft belongs to another bound session.", nameof(draft));
    }

    /// <summary>Sends only the prepared password wrap. No implicit retries, reauth, or fallback.</summary>
    public async Task<V8OwnerVolumeCreation> CreateOwnerVolumeAsync(V8OwnerVolumesSession scope,
        V8OwnerVolumeDraft draft, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(draft);
        GetExpectedOwnerScope(scope, draft.VolumeId);
        if (!ReferenceEquals(scope, draft.Session))
            throw new ArgumentException("The V8 owner volume draft belongs to another bound scope.", nameof(draft));
        string path = OwnerVolumesPath + draft.VolumeId.ToString("D");
        using var deadline = ReceiverDeadline(ct);
        using var request = CreateRequest(HttpMethod.Put, path);
        request.Content = draft.CreateContent();
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead,
            deadline.Token).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.Created)
        {
            if (response.Headers.Location?.OriginalString != path)
                throw new InvalidDataException("The created V8 volume does not match the requested location.");
            return V8OwnerVolumeCreation.Created;
        }
        if (response.StatusCode == HttpStatusCode.NoContent)
            return V8OwnerVolumeCreation.AlreadyCreated;
        if (response.StatusCode == HttpStatusCode.Conflict)
        {
            var conflict = await ReadOwnerVolumeJsonAsync<OwnerVolumeConflict>(response, deadline.Token).ConfigureAwait(false);
            if (conflict.Code is "v8_volume_id_unavailable" or "v8_signing_identity_required")
                return V8OwnerVolumeCreation.Conflict;
        }

        throw UnexpectedStatus(response.StatusCode);
    }

    public async Task<V8OwnOwnerVolume> ConfirmCreatedOwnerVolumeAsync(V8OwnerVolumesSession scope,
        V8OwnerVolumeDraft draft, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(draft);
        if (!ReferenceEquals(scope, draft.Session))
            throw new ArgumentException("The V8 owner volume draft belongs to another login.", nameof(draft));
        var volume = await ReadOwnOwnerVolumeAsync(scope, draft.VolumeId, ct).ConfigureAwait(false);
        if (volume is null || !draft.MatchesCanonicalBody(
                JsonSerializer.SerializeToUtf8Bytes(new OwnerVolumePut(volume.PasswordWrap), OwnerVolumeJson)))
            throw new InvalidDataException("The returned V8 owner volume does not match the locally prepared envelope.");
        return volume;
    }

    /// <summary>Reads the initial wrap for the exact expected login and volume. Shape and scope
    /// checks are not cryptographic authentication; use the local password bootstrap helper to open it.</summary>
    public async Task<V8OwnOwnerVolume?> ReadOwnOwnerVolumeAsync(V8OwnerVolumesSession scope,
        Guid volumeId, CancellationToken ct = default)
    {
        var expected = GetExpectedOwnerScope(scope, volumeId);
        using var deadline = ReceiverDeadline(ct);
        using var request = CreateRequest(HttpMethod.Get, OwnerVolumesPath + volumeId.ToString("D"));
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead,
            deadline.Token).ConfigureAwait(false);
        if (ReceiverUnavailable(response)) return null;
        if (response.StatusCode != HttpStatusCode.OK) throw UnexpectedStatus(response.StatusCode);
        var result = await ReadOwnerVolumeJsonAsync<V8OwnOwnerVolume>(response, deadline.Token).ConfigureAwait(false);
        if (result.Scope != expected || !V8OwnerPasswordBootstrap.HasSupportedWrap(result.PasswordWrap))
            throw new InvalidDataException("The V8 owner volume response has an invalid scope or envelope.");
        // First-owner commissioning and strict normal serving are signed-only. A different device has no
        // original draft in RAM, so verify the server-stored proof independently
        // against this session's independently confirmed public card.
        if (RequiresSignedOwnerVolumeProof)
        {
            using var proofRequest = CreateRequest(HttpMethod.Get, OwnerVolumesPath + volumeId.ToString("D") + "/signed-creation");
            using var proofResponse = await _http.SendAsync(proofRequest, HttpCompletionOption.ResponseHeadersRead, deadline.Token).ConfigureAwait(false);
            if (proofResponse.StatusCode != HttpStatusCode.OK) throw new InvalidDataException("The required signed owner creation proof is unavailable.");
            var signed = await ReadOwnerVolumeJsonAsync<V8SignedOwnerVolumeBootstrap>(proofResponse, deadline.Token, SignedOwnerVolumeBodyLimit).ConfigureAwait(false);
            if (!V8OwnerVolumeCreationVerification.Verify(signed, expected, scope.Pin, scope.VerifiedCard)
                || !V8OwnerVolumeCreationVerification.WrapDigest(result.PasswordWrap).AsSpan().SequenceEqual(V8OwnerVolumeCreationVerification.WrapDigest(signed.PasswordWrap)))
                throw new InvalidDataException("The owner creation signature or encrypted wrap does not match.");
        }
        return result;
    }

    /// <summary>Reads only owner volume IDs, not keys or authority to open a volume.
    /// A selected ID must still be read and unlocked under this bound login.</summary>
    public async Task<V8OwnerVolumePage?> ListOwnerVolumesAsync(V8OwnerVolumesSession scope, Guid? after = null,
        int limit = 64, CancellationToken ct = default)
    {
        RequireOwnerVolumesSession(scope);
        if (after == Guid.Empty || limit is < 1 or > 64)
            throw new ArgumentException("Invalid V8 owner volume page.");
        string path = FormattableString.Invariant($"{OwnerVolumesPath.TrimEnd('/')}?limit={limit}");
        if (after.HasValue) path += $"&after={after.Value:D}";
        using var deadline = ReceiverDeadline(ct);
        using var request = CreateRequest(HttpMethod.Get, path);
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead,
            deadline.Token).ConfigureAwait(false);
        if (ReceiverUnavailable(response)) return null;
        if (response.StatusCode != HttpStatusCode.OK) throw UnexpectedStatus(response.StatusCode);
        var page = await ReadOwnerVolumeJsonAsync<OwnerVolumePageWire>(response, deadline.Token).ConfigureAwait(false);
        if (page.DeploymentId != scope.DeploymentId || !string.Equals(page.OwnerId, scope.OwnerId, StringComparison.Ordinal)
            || page.VolumeIds is not { } ids || ids.Length > limit
            || (page.NextAfter.HasValue && (ids.Length != limit || page.NextAfter.Value != ids[^1])))
            throw new InvalidDataException("Invalid V8 owner volume page.");
        var previous = after ?? Guid.Empty;
        foreach (var id in ids)
        {
            if (id.CompareTo(previous) <= 0) throw new InvalidDataException("Invalid V8 owner volume ID order.");
            previous = id;
        }
        return new V8OwnerVolumePage(Array.AsReadOnly(ids), page.NextAfter);
    }

    private sealed record OwnerVolumePageWire(Guid DeploymentId, string OwnerId, Guid[] VolumeIds, Guid? NextAfter);

    private V8OwnerBootstrapScope GetExpectedOwnerScope(V8OwnerVolumesSession scope, Guid volumeId)
    {
        RequireOwnerVolumesSession(scope);
        if (volumeId == Guid.Empty)
            throw new ArgumentException("The V8 owner volume scope or volume ID is invalid.");
        return new V8OwnerBootstrapScope(scope.DeploymentId, volumeId, scope.OwnerId,
            V8OwnerPasswordBootstrap.ProtocolVersion, V8OwnerPasswordBootstrap.InitialKeyEpoch);
    }

    private void RequireOwnerVolumesSession(V8OwnerVolumesSession scope)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _authorization) is null, this);
        ArgumentNullException.ThrowIfNull(scope);
        if (!ReferenceEquals(scope.Session, _session))
            throw new ArgumentException("The V8 owner scope belongs to another login.", nameof(scope));
    }

    private static async Task<T> ReadOwnerVolumeJsonAsync<T>(HttpResponseMessage response, CancellationToken ct, int bodyLimit = OwnerVolumeBodyLimit)
        where T : class
    {
        if (!string.Equals(response.Content.Headers.ContentType?.MediaType, "application/json", StringComparison.OrdinalIgnoreCase)
            || response.Content.Headers.ContentLength > bodyLimit)
            throw new InvalidDataException("Invalid V8 owner volume response type or length.");
        byte[] buffer = new byte[bodyLimit + 1];
        using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        int length = await stream.ReadAtLeastAsync(buffer, buffer.Length, false, ct).ConfigureAwait(false);
        if (length > bodyLimit)
            throw new InvalidDataException("The V8 owner volume response exceeds its body limit.");
        try
        {
            return JsonSerializer.Deserialize<T>(buffer.AsSpan(0, length), OwnerVolumeJson)
                ?? throw new InvalidDataException("The V8 owner volume response is empty.");
        }
        catch (JsonException ex) { throw new InvalidDataException("Invalid V8 owner volume JSON.", ex); }
    }

    private sealed record OwnerVolumePut(V8OwnerPasswordWrap PasswordWrap);
    private sealed record OwnerVolumeConflict(string Code);
}
