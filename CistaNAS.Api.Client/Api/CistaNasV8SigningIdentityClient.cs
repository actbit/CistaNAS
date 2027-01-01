using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Client.Api;

public enum V8SigningIdentityRegistration
{
    Created,
    AlreadyRegistered,
    Conflict,
}

/// <summary>The signed-in account's public V8 identity state. It is not an independently confirmed contact pin.</summary>
public sealed class V8OwnSigningIdentity
{
    internal V8OwnSigningIdentity(object session, Guid deploymentId, string userId, V8IdentityEnrollment? enrollment)
        => (Session, DeploymentId, UserId, Enrollment) = (session, deploymentId, userId, enrollment);

    internal object Session { get; }
    public Guid DeploymentId { get; }
    public string UserId { get; }
    public V8IdentityEnrollment? Enrollment { get; }
}

/// <summary>
/// Per-login HTTPS client for optional V8 identity enrollment. Create with the current server origin
/// and bearer token; dispose on logout, token change, or server switch. No requests are redirected.
/// </summary>
public sealed partial class CistaNasV8SigningIdentityClient : IDisposable
{
    private const string Path = "/api/v8/signing-identity";
    private const int MaxBodyBytes = 16 * 1024;
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private readonly object _session = new();
    private readonly Uri _origin;
    private readonly HttpClient _http;
    // Only exact sequential finalization uses the longer bounded client;
    // every ordinary request retains the original 30-second transport limit.
    private readonly HttpClient _sequentialFinalHttp;
    private AuthenticationHeaderValue? _authorization;
    // One client is one authenticated origin/login. A changed or unknown
    // advertised mode must never silently become a legacy mutable session.
    private int _servingMode = -1; // unknown, legacy=0, verified normal read-only=1, invalid=2, verified local writer=3
    internal bool IsVerifiedNormalReadOnlySession => Volatile.Read(ref _servingMode) == 1;
    private const string NormalReadOnlyMode = "verified-normal-read-only-v1";
    private const string NormalLocalWriterMode = "verified-normal-local-writer-v1";
    internal bool IsVerifiedNormalLocalWriterSession => Volatile.Read(ref _servingMode) == 3;
    private const string NormalResolvedWriterMode = "verified-normal-writer-v1";
    private const string NormalExistingControlMode = "verified-normal-writer-existing-control-v1";
    private const string NormalSignedVolumeCreationMode = "verified-normal-writer-signed-volume-control-v1";
    private const string NormalExistingVaultMode = "verified-normal-writer-existing-vault-control-v1";
    private const string NormalSignedVolumeVaultMode = "verified-normal-writer-signed-volume-vault-control-v1";
    private const string StrictSignedOwnerMode = "verified-normal-writer-strict-signed-volume-control-v1";
    private const string StrictSignedVaultMode = "verified-normal-writer-strict-signed-volume-vault-control-v1";
    // Mixed serving is a distinct authenticated capability, never inferred from
    // a successful legacy list request or the presence of V8 endpoints.
    private const string MixedSignedOwnerMode = "verified-normal-writer-mixed-strict-signed-volume-control-v1";
    private const string MixedSignedVaultMode = "verified-normal-writer-mixed-strict-signed-volume-vault-control-v1";
    private const string StandardMixedExistingSignedMode = "verified-normal-writer-mixed-existing-signed-v1";
    private const string StandardMixedSignedCreationMode = "verified-normal-writer-mixed-standard-signed-volume-v1";
    private const string StandardMixedExistingControlMode = "verified-normal-writer-mixed-standard-existing-control-v1";
    private const string StandardMixedCreationControlMode = "verified-normal-writer-mixed-standard-signed-volume-control-v1";
    private const string StandardMixedExistingVaultControlMode = "verified-normal-writer-mixed-standard-existing-vault-control-v1";
    private const string StandardMixedCreationVaultControlMode = "verified-normal-writer-mixed-standard-signed-volume-vault-control-v1";
    internal bool IsVerifiedMixedV8WriterSession => Volatile.Read(ref _servingMode) is 12 or 13 or 14 or 15 or 17 or 18 or 19 or 20;
    internal bool IsVerifiedNormalWriterSession => Volatile.Read(ref _servingMode) is 4 or 5 or 6 or 7 or 8 or 10 or 11 or 12 or 13 or 14 or 15 or 17 or 18 or 19 or 20;
    internal bool RequiresSignedOwnerVolumeProof => Volatile.Read(ref _servingMode) is 9 or 10 or 11 or 12 or 13 or 14 or 15 or 16 or 17 or 18 or 19 or 20;
    private const string FirstOwnerCommissionMode = "verified-first-owner-commission-v1";
    private const string StandardFirstSetupMode = "verified-standard-local-first-setup-v1";
    public bool IsStandardLocalFirstSetupSession => Volatile.Read(ref _servingMode) == 16;
    internal bool IsFirstOwnerCommissioningSession => Volatile.Read(ref _servingMode) is 9 or 16;
    public bool CanCreateSignedOwnerVolume => Volatile.Read(ref _servingMode) is 6 or 8 or 9 or 10 or 11 or 12 or 13 or 15 or 18 or 20;
    public bool CanUsePasswordVault => Volatile.Read(ref _servingMode) is 0 or 7 or 8 or 11 or 13 or 19 or 20;
    // Existing-volume control only, not owner-volume creation, vault or legacy APIs.
    internal bool CanWriteExistingVolumeControlPlane => Volatile.Read(ref _servingMode) is 0 or 5 or 6 or 7 or 8 or 10 or 11 or 12 or 13 or 17 or 18 or 19 or 20;
    internal bool IsNormalControlPlaneReadOnly => IsVerifiedNormalReadOnlySession || IsVerifiedNormalLocalWriterSession || IsVerifiedNormalWriterSession || IsFirstOwnerCommissioningSession;
    // V8's unsigned control paths remain read-only in both profiles; only
    // the exclusively prepared profile hides the separate legacy V7 UI.
    internal bool IsExclusiveV8VolumeHome => IsNormalControlPlaneReadOnly && !IsVerifiedMixedV8WriterSession;
    internal bool CanUseResolvedWriterTransport(bool resolvedScope) => !IsFirstOwnerCommissioningSession && (IsVerifiedNormalWriterSession ? resolvedScope : IsNumericLoopbackSession);
    private string ResolvedInitialWriterPath(V8FileDekContext file) => IsVerifiedNormalWriterSession
        ? V8SequentialReplacementHttp.NormalResolvedInitialPath(file) : V8SequentialReplacementHttp.ResolvedInitialPath(file);
    private string ResolvedContinuationWriterPath(V8FileDekContext file) => IsVerifiedNormalWriterSession
        ? V8SequentialReplacementHttp.NormalResolvedContinuationPath(file) : V8SequentialReplacementHttp.ResolvedContinuationPath(file);
    private string ResolvedDifferentialWriterRoute => IsVerifiedNormalWriterSession
        ? V8PrivateDifferentialHttp.NormalResolvedRoute : V8PrivateDifferentialHttp.ResolvedRoute;
    private string ResolvedInitialWriterProtocol => IsVerifiedNormalWriterSession
        ? V8SequentialReplacementHttp.NormalResolvedInitialCapabilityVersion : V8SequentialReplacementHttp.ResolvedInitialCapabilityVersion;
    private string ResolvedContinuationWriterProtocol => IsVerifiedNormalWriterSession
        ? V8SequentialReplacementHttp.NormalResolvedContinuationCapabilityVersion : V8SequentialReplacementHttp.ResolvedContinuationCapabilityVersion;
    private int ResolvedOverlayWriterProtocol => IsVerifiedNormalWriterSession
        ? V8SequentialReplacementHttp.NormalResolvedInitialOverlayCapabilityVersion : V8SequentialReplacementHttp.ResolvedInitialOverlayCapabilityVersion;
    private string ResolvedVolumeWriterProtocol => IsVerifiedNormalWriterSession
        ? V8PrivateDifferentialHttp.NormalResolvedVolumeCapabilityVersion : V8PrivateDifferentialHttp.ResolvedVolumeCapabilityVersion;
    private string ResolvedGeometryWriterProtocol => IsVerifiedNormalWriterSession
        ? V8PrivateDifferentialHttp.NormalResolvedChangedCapabilityVersion : V8PrivateDifferentialHttp.ResolvedChangedCapabilityVersion;


    public CistaNasV8SigningIdentityClient(Uri origin, string accessToken) : this(origin, accessToken, null) { }

    internal CistaNasV8SigningIdentityClient(Uri origin, string accessToken, HttpMessageHandler? handler)
    {
        ArgumentNullException.ThrowIfNull(origin);
        if (!origin.IsAbsoluteUri || !string.Equals(origin.Scheme, Uri.UriSchemeHttps, StringComparison.Ordinal)
            || origin.Host.Length == 0 || origin.UserInfo.Length != 0 || origin.AbsolutePath != "/"
            || origin.Query.Length != 0 || origin.Fragment.Length != 0)
            throw new ArgumentException("A V8 HTTPS server origin with no credentials, path, query, or fragment is required.", nameof(origin));
        ArgumentException.ThrowIfNullOrWhiteSpace(accessToken);

        _origin = origin;
        _authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        var wire = handler ?? CreateWireHandler();
        _http = new HttpClient(wire)
        {
            MaxResponseContentBufferSize = MaxBodyBytes,
            Timeout = TimeSpan.FromSeconds(30),
        };
        // Both share the same exact origin/auth request construction and
        // wire handler. The regular client owns the handler.
        _sequentialFinalHttp = new HttpClient(wire, disposeHandler: false)
        {
            MaxResponseContentBufferSize = MaxBodyBytes,
            Timeout = TimeSpan.FromMinutes(15),
        };
    }

    internal bool IsNumericLoopbackSession => _origin.Scheme == Uri.UriSchemeHttps
        && IPAddress.TryParse(_origin.DnsSafeHost, out IPAddress? address) && IPAddress.IsLoopback(address);

    internal static HttpClientHandler CreateWireHandler() => new() { AllowAutoRedirect = false, UseCookies = false };

    /// <summary>Returns null if the optional API is unavailable (404 or a 200 HTML SPA fallback).
    /// A 200 JSON result can instead represent a supported account that has not enrolled.</summary>
    public async Task<V8OwnSigningIdentity?> GetOwnAsync(CancellationToken ct = default)
    {
        using var request = CreateRequest(HttpMethod.Get);
        using var response = await _http.SendAsync(request, ct).ConfigureAwait(false);
        var mediaType = response.Content.Headers.ContentType?.MediaType;
        if (response.StatusCode == HttpStatusCode.NotFound ||
            (response.StatusCode == HttpStatusCode.OK && string.Equals(mediaType, "text/html", StringComparison.OrdinalIgnoreCase)))
            return null;
        if (response.StatusCode != HttpStatusCode.OK)
            throw UnexpectedStatus(response.StatusCode);
        if (!string.Equals(mediaType, "application/json", StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Unexpected content type for the V8 signing identity.");

        // Test for the explicit nullable property: missing and null are not interchangeable.
        using var json = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(ct).ConfigureAwait(false));
        if (json.RootElement.ValueKind != JsonValueKind.Object
            || !json.RootElement.TryGetProperty("enrollment", out _))
            throw new InvalidDataException("Missing V8 signing identity response fields.");
        var payload = json.RootElement.Deserialize<OwnResponse>(JsonOptions);
        if (payload is null || payload.DeploymentId == Guid.Empty || !IsUserId(payload.UserId)
            || (payload.Enrollment is not null &&
                !V8IdentityEnrollmentProof.Verify(payload.Enrollment, payload.DeploymentId, payload.UserId)))
            throw new InvalidDataException("Invalid V8 signing identity response.");

        ConfirmServingMode(response);
        return new V8OwnSigningIdentity(_session, payload.DeploymentId, payload.UserId!, payload.Enrollment);
    }

    /// <summary>Generates a new public enrollment locally; no HTTP request and no secret is retained.
    /// The caller owns the original UTF-8 passphrase buffer and must clear it in a finally block.</summary>
    public V8IdentityEnrollment PrepareEnrollment(V8OwnSigningIdentity state, ReadOnlySpan<byte> passphraseUtf8)
    {
        RequireCurrentState(state);
        if (!CanWriteExistingVolumeControlPlane) throw new NotSupportedException("The V8 control plane is explicitly read-only.");
        if (state.Enrollment is not null)
            throw new InvalidOperationException("The V8 signing identity is already enrolled and cannot be replaced.");
        return V8CommunicationIdentity.CreateEnrollment(passphraseUtf8, V8CommunicationIdentity.CreateSalt(),
            V8CommunicationIdentity.DerivationVersion, state.DeploymentId, state.UserId);
    }

    internal V8IdentityEnrollment PrepareEnrollmentFromArgonBase(V8OwnSigningIdentity state, byte[] baseKey, byte[] salt)
    {
        RequireCurrentState(state);
        if (!CanWriteExistingVolumeControlPlane || state.Enrollment is not null)
            throw new InvalidOperationException("The exact mutable, unenrolled V8 account is required.");
        return V8CommunicationIdentity.CreateEnrollmentFromArgonBase(baseKey, salt, V8CommunicationIdentity.DerivationVersion,
            state.DeploymentId, state.UserId);
    }

    /// <summary>Sends only public first-enrollment metadata and its signature. No retries, redirects,
    /// credential transfer, or fallback to another API are performed.</summary>
    public async Task<V8SigningIdentityRegistration> PutOwnAsync(V8OwnSigningIdentity state,
        V8IdentityEnrollment enrollment, CancellationToken ct = default)
    {
        RequireCurrentState(state);
        var publicEnrollment = SnapshotPublicEnrollment(enrollment);
        if (!V8IdentityEnrollmentProof.Verify(publicEnrollment, state.DeploymentId, state.UserId))
            throw new ArgumentException("The V8 enrollment does not match this session's account.", nameof(enrollment));
        using var request = CreateRequest(HttpMethod.Put);
        request.Content = JsonContent.Create(publicEnrollment, options: JsonOptions);
        using var response = await _http.SendAsync(request, ct).ConfigureAwait(false);
        return response.StatusCode switch
        {
            HttpStatusCode.Created => V8SigningIdentityRegistration.Created,
            HttpStatusCode.NoContent => V8SigningIdentityRegistration.AlreadyRegistered,
            HttpStatusCode.Conflict => V8SigningIdentityRegistration.Conflict,
            _ => throw UnexpectedStatus(response.StatusCode),
        };
    }

    private static V8IdentityEnrollment SnapshotPublicEnrollment(V8IdentityEnrollment enrollment)
    {
        ArgumentNullException.ThrowIfNull(enrollment);
        // Enforce the ML-DSA-65 and v1 salt sizes before copying caller-owned public arrays.
        if (enrollment.Card?.SigningPublicKey?.Length != 1952
            || enrollment.Signature?.Length != 3309 || enrollment.Salt?.Length != V8CommunicationIdentity.SaltSize)
            throw new ArgumentException("Malformed V8 enrollment.", nameof(enrollment));
        return enrollment with
        {
            Card = enrollment.Card with { SigningPublicKey = enrollment.Card.SigningPublicKey.ToArray() },
            Salt = enrollment.Salt.ToArray(),
            Signature = enrollment.Signature.ToArray(),
        };
    }

    private void RequireCurrentState(V8OwnSigningIdentity state)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _authorization) is null, this);
        ArgumentNullException.ThrowIfNull(state);
        if (!ReferenceEquals(state.Session, _session))
            throw new ArgumentException("The V8 identity state belongs to another login session.", nameof(state));
    }

    private void ConfirmServingMode(HttpResponseMessage response)
    {
        int mode = 0;
        if (response.Headers.TryGetValues("X-CistaNAS-V8-Owner-Mode", out var values))
        {
            if (values.SequenceEqual([NormalReadOnlyMode], StringComparer.Ordinal)) mode = 1;
            else if (values.SequenceEqual([NormalLocalWriterMode], StringComparer.Ordinal) && IsNumericLoopbackSession) mode = 3;
            else if (values.SequenceEqual([NormalResolvedWriterMode], StringComparer.Ordinal)) mode = 4;
            else if (values.SequenceEqual([NormalExistingControlMode], StringComparer.Ordinal)) mode = 5;
            else if (values.SequenceEqual([NormalSignedVolumeCreationMode], StringComparer.Ordinal)) mode = 6;
            else if (values.SequenceEqual([NormalExistingVaultMode], StringComparer.Ordinal)) mode = 7;
            else if (values.SequenceEqual([NormalSignedVolumeVaultMode], StringComparer.Ordinal)) mode = 8;
            else if (values.SequenceEqual([FirstOwnerCommissionMode], StringComparer.Ordinal)) mode = 9;
            else if (values.SequenceEqual([StrictSignedOwnerMode], StringComparer.Ordinal)) mode = 10;
            else if (values.SequenceEqual([StrictSignedVaultMode], StringComparer.Ordinal)) mode = 11;
            else if (values.SequenceEqual([MixedSignedOwnerMode], StringComparer.Ordinal)) mode = 12;
            else if (values.SequenceEqual([MixedSignedVaultMode], StringComparer.Ordinal)) mode = 13;
            else if (values.SequenceEqual([StandardMixedExistingSignedMode], StringComparer.Ordinal)) mode = 14;
            else if (values.SequenceEqual([StandardMixedSignedCreationMode], StringComparer.Ordinal)) mode = 15;
            else if (values.SequenceEqual([StandardFirstSetupMode], StringComparer.Ordinal) && IsNumericLoopbackSession) mode = 16;
            else if (values.SequenceEqual([StandardMixedExistingControlMode], StringComparer.Ordinal)) mode = 17;
            else if (values.SequenceEqual([StandardMixedCreationControlMode], StringComparer.Ordinal)) mode = 18;
            else if (values.SequenceEqual([StandardMixedExistingVaultControlMode], StringComparer.Ordinal)) mode = 19;
            else if (values.SequenceEqual([StandardMixedCreationVaultControlMode], StringComparer.Ordinal)) mode = 20;
            if (mode == 0 || response.Headers.CacheControl?.NoStore != true)
            {
                Interlocked.Exchange(ref _servingMode, 2);
                throw new InvalidDataException("Unsupported or unauthenticated V8 serving mode.");
            }
        }
        int prior = Interlocked.CompareExchange(ref _servingMode, mode, -1);
        if (prior != -1 && prior != mode)
        {
            Interlocked.Exchange(ref _servingMode, 2);
            throw new InvalidDataException("V8 serving mode changed within this login. Reconnect explicitly.");
        }
    }

    private HttpRequestMessage CreateRequest(HttpMethod method, string path = Path)
    {
        var authorization = Volatile.Read(ref _authorization);
        ObjectDisposedException.ThrowIf(authorization is null, this);
        int servingMode = Volatile.Read(ref _servingMode);
        if (servingMode == 2) throw new InvalidDataException("The V8 serving mode is no longer valid.");
        if (servingMode == 16 && !(method == HttpMethod.Get && path == Path)
            && !IsScopedStandardFirstCreation(method, path))
            throw new NotSupportedException("First standard local setup permits only identity read and the combined signed first-volume wire.");
        if (servingMode == 9 && (path.StartsWith("/api/v8/private/", StringComparison.Ordinal)
            || method != HttpMethod.Get && method != HttpMethod.Head && !IsScopedSignedVolumeCreation(method, path)))
            throw new NotSupportedException("First-owner commissioning permits only explicit signed volume registration.");
        if (servingMode == 1 && method != HttpMethod.Get && method != HttpMethod.Head)
            throw new NotSupportedException("This V8 server is explicitly read-only.");
        // Apply the identical explicit scoped wire to every normal writer,
        // including strict and mixed modes. Use the one captured mode so a
        // concurrent invalidation cannot accidentally loosen an authorization.
        bool normalWriter = servingMode is 4 or 5 or 6 or 7 or 8 or 10 or 11 or 12 or 13 or 14 or 15 or 17 or 18 or 19 or 20;
        if (normalWriter && path.StartsWith("/api/v8/private/", StringComparison.Ordinal))
            throw new NotSupportedException("The normal V8 writer cannot fall back to the private wire.");
        if ((servingMode == 3 || normalWriter) && method != HttpMethod.Get && method != HttpMethod.Head
            && !IsScopedWriterFileMutation(path, normalWriter, streamOnly: servingMode is 14 or 15 or 17 or 18 or 19 or 20)
            && !((servingMode is 5 or 6 or 7 or 8 or 10 or 11 or 12 or 13 or 17 or 18 or 19 or 20) && IsScopedExistingControlMutation(method, path))
            && !((servingMode is 6 or 8 or 10 or 11 or 12 or 13 or 15 or 18 or 20) && IsScopedSignedVolumeCreation(method, path))
            && !((servingMode is 7 or 8 or 11 or 13 or 19 or 20) && IsScopedVaultMutation(method, path))
            && !((servingMode is 17 or 18 or 19 or 20) && IsScopedStandardReceiverSlotUpdate(method, path)))
            throw new NotSupportedException("The V8 writer permits only its explicitly scoped file mutations.");
        var endpoint = new Uri(_origin, path);
        if (!string.Equals(endpoint.GetLeftPart(UriPartial.Authority),
            _origin.GetLeftPart(UriPartial.Authority), StringComparison.OrdinalIgnoreCase)
            || !string.Equals(endpoint.Scheme, Uri.UriSchemeHttps, StringComparison.Ordinal))
            throw new InvalidOperationException("A V8 request must stay on this session's HTTPS origin.");
        var request = new HttpRequestMessage(method, endpoint);
        request.Headers.Authorization = authorization;
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        request.Headers.CacheControl = new CacheControlHeaderValue { NoStore = true };
        return request;
    }

    private static bool IsScopedVaultMutation(HttpMethod method, string path)
    {
        if (method != HttpMethod.Put) return false;
        if (path == VaultConsentPath) return true;
        // The envelope method builds both numeric revision query fields itself;
        // no other route, verb, key or extra query is authorized by this mode.
        if (!path.StartsWith(VaultEnvelopePath + "?consentRevision=", StringComparison.Ordinal)) return false;
        string[] query = path[(VaultEnvelopePath.Length + 1)..].Split('&');
        return query.Length == 2 && query[0].StartsWith("consentRevision=", StringComparison.Ordinal)
            && query[1].StartsWith("expectedRevision=", StringComparison.Ordinal)
            && long.TryParse(query[0][16..], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out long consent) && consent > 0
            && long.TryParse(query[1][17..], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out long expected) && expected >= 0;
    }

    private static bool IsScopedSignedVolumeCreation(HttpMethod method, string path)
    {
        if (method != HttpMethod.Put || !path.StartsWith(OwnerVolumesPath, StringComparison.Ordinal)) return false;
        string[] parts = path[OwnerVolumesPath.Length..].Split('/');
        return parts.Length == 2 && parts[1] == "signed-creation" && Guid.TryParseExact(parts[0], "D", out var id) && id != Guid.Empty;
    }

    // StandardLocal alone exposes the signed unused-slot update route. No
    // extra segments, query, arbitrary control mutation or older writer mode.
    private static bool IsScopedStandardReceiverSlotUpdate(HttpMethod method, string path)
    {
        if (method != HttpMethod.Put || !path.StartsWith(ReceiverSlotsPath + "/", StringComparison.Ordinal)) return false;
        string target = path[(ReceiverSlotsPath.Length + 1)..];
        return target.Length == 36 && Guid.TryParseExact(target, "D", out var slot) && slot != Guid.Empty;
    }

    private static bool IsScopedExistingControlMutation(HttpMethod method, string path)
    {
        if (method == HttpMethod.Put && path == Path) return true;
        if (method == HttpMethod.Post && path == ReceiverSlotsPath) return true;
        if (method == HttpMethod.Delete && path.StartsWith(ReceiverSlotsPath + "/", StringComparison.Ordinal))
        {
            // Only the exact recipient attachment route and one positive epoch.
            // This does not enable arbitrary volume, file, slot or owner deletion.
            string[] query = path[(ReceiverSlotsPath.Length + 1)..].Split('?');
            if (query.Length != 2 || !query[1].StartsWith("epoch=", StringComparison.Ordinal)) return false;
            string[] target = query[0].Split('/');
            return target.Length == 3 && target[1] == "volumes"
                && Guid.TryParseExact(target[0], "D", out var targetSlot) && targetSlot != Guid.Empty
                && Guid.TryParseExact(target[2], "D", out var targetVolume) && targetVolume != Guid.Empty
                && int.TryParse(query[1][6..], System.Globalization.NumberStyles.None,
                    System.Globalization.CultureInfo.InvariantCulture, out int epoch) && epoch > 0;
        }
        if (method != HttpMethod.Put || !path.StartsWith(OwnerVolumesPath, StringComparison.Ordinal)) return false;
        string[] parts = path[OwnerVolumesPath.Length..].Split('/');
        return parts.Length == 3 && parts[1] == "recipients" && Guid.TryParseExact(parts[0], "D", out var volume) && volume != Guid.Empty
            && Guid.TryParseExact(parts[2], "D", out var slot) && slot != Guid.Empty;
    }

    private static bool IsScopedWriterFileMutation(string path, bool normal, bool streamOnly = false)
    {
        // The explicitly limited local writer has no enrollment, volume create,
        // receiver-slot/delivery, vault or old unsigned/fixed-file fallback.
        string route = path.Split('?', 2)[0];
        string[] prefixes = normal ? [V8SequentialReplacementHttp.NormalResolvedInitialRoute,
            V8SequentialReplacementHttp.NormalResolvedContinuationRoute, V8PrivateDifferentialHttp.NormalResolvedRoute]
            : [V8SequentialReplacementHttp.ResolvedInitialRoute, V8SequentialReplacementHttp.ResolvedContinuationRoute, V8PrivateDifferentialHttp.ResolvedRoute];
        if (prefixes.Any(prefix => route.StartsWith(prefix + "/deployments/", StringComparison.Ordinal))) return true;
        if (!route.StartsWith(OwnerVolumesPath, StringComparison.Ordinal)) return false;
        var parts = route[OwnerVolumesPath.Length..].Split('/');
        if (parts.Length < 3 || !Guid.TryParseExact(parts[0], "D", out var volume) || volume == Guid.Empty) return false;
        if (parts[1] == "namespace") return parts.Length == 3 && parts[2] is "root-directories" or "root-child-directories"
            or "nested-directories" or "root-renames" or "root-unlinks" or "file-moves" or "file-unlinks"
            or "file-replacements" or "directory-moves" or "directory-unlinks";
        return !streamOnly && parts.Length >= 4 && parts[1] == "files" && Guid.TryParseExact(parts[2], "D", out var file) && file != Guid.Empty
            && parts[3] is "owner-proof" or "signed-saves" or "named-saves" or "named-child-saves" or "named-deeper-saves" or "named-nested-saves";
    }

    private static bool IsUserId(string? userId)
    {
        if (userId is null || userId.Length is < 1 or > 256 || string.IsNullOrWhiteSpace(userId))
            return false;
        try { return StrictUtf8.GetByteCount(userId) <= 256; }
        catch (EncoderFallbackException) { return false; }
    }

    private static HttpRequestException UnexpectedStatus(HttpStatusCode status)
        => new($"Unexpected V8 signing identity HTTP status {(int)status}.", null, status);

    public void Dispose()
    {
        Interlocked.Exchange(ref _authorization, null);
        _sequentialFinalHttp.Dispose();
        _http.Dispose();
    }

    private sealed record OwnResponse(Guid DeploymentId, string? UserId, V8IdentityEnrollment? Enrollment);
}
