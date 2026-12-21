namespace CistaNAS.Shared.Crypto.V8;

/// <summary>
/// Independently provisioned public trust metadata for an operator-designated V8 server
/// identity. This binds an application identity, not a TLS certificate, and does not
/// prove key possession or replace HTTPS validation or protocol signature verification.
/// </summary>
public sealed class V8ServerTrust
{
    private readonly string _host;
    private readonly int _port;

    private V8ServerTrust(Uri origin, Guid deploymentId, V8SlotSignerPin signer)
    {
        Origin = origin;
        DeploymentId = deploymentId;
        Signer = signer;
        _host = origin.IdnHost;
        _port = origin.Port;
    }

    public Uri Origin { get; }
    public Guid DeploymentId { get; }
    public V8SlotSignerPin Signer { get; }

    /// <summary>All values must be provisioned out of band; never use a server response here.</summary>
    public static V8ServerTrust Provision(Uri origin, Guid deploymentId, V8SlotSignerPin signer)
    {
        if (!IsOrigin(origin))
            throw new ArgumentException("A bare HTTPS origin is required.", nameof(origin));
        if (deploymentId == Guid.Empty)
            throw new ArgumentException("A deployment ID is required.", nameof(deploymentId));
        ArgumentNullException.ThrowIfNull(signer);
        if (!V8ContactIdentity.IsUserId(signer.UserId) ||
            signer.Fingerprint is not { Length: 64 } || !signer.Fingerprint.All(Uri.IsHexDigit))
            throw new ArgumentException("A valid independent server identity pin is required.", nameof(signer));

        return new(origin, deploymentId, new(signer.UserId, signer.Fingerprint.ToUpperInvariant()));
    }

    /// <summary>
    /// Confirms public metadata from the actual authenticated HTTPS peer origin as reported
    /// by the caller's trusted transport. Do not use an origin field from the response body.
    /// This check never learns or updates a pin.
    /// A match does not authorize I/O. If a caller subsequently verifies a signature,
    /// it must first take an owned snapshot of the card and public-key bytes, then
    /// use that same snapshot in both operations to avoid mutable-buffer races.
    /// </summary>
    public bool Matches(Uri? responseOrigin, V8ContactIdentityCard? card) =>
        IsOrigin(responseOrigin) && responseOrigin!.Port == _port &&
        string.Equals(responseOrigin.IdnHost, _host, StringComparison.OrdinalIgnoreCase) &&
        V8ContactIdentity.TryConfirmPin(card, DeploymentId, Signer.UserId, Signer.Fingerprint, out _);

    private static bool IsOrigin(Uri? uri) =>
        uri is { IsAbsoluteUri: true } &&
        string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.Ordinal) &&
        uri.Host.Length != 0 && uri.UserInfo.Length == 0 && uri.AbsolutePath == "/" &&
        uri.Query.Length == 0 && uri.Fragment.Length == 0;
}
