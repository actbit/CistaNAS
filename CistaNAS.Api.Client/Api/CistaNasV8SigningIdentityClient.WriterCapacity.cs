using System.Net;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Client.Api;

public sealed partial class CistaNasV8SigningIdentityClient
{
    internal async Task<V8OwnerWriterInitialCapacity?> ReadNormalWriterInitialCapacityAsync(
        V8OwnerVolumesSession login, Guid volumeId, CancellationToken ct = default)
    {
        var expected = GetExpectedOwnerScope(login, volumeId);
        if (!IsVerifiedNormalWriterSession && !IsVerifiedNormalLocalWriterSession) return null;
        await ConfirmNormalResolvedWriterModeAsync(login, ct).ConfigureAwait(false);
        using var deadline = ReceiverDeadline(ct);
        string route = ResolvedDifferentialWriterRoute + V8SequentialReplacementHttp.ResolvedVolumePath(
            new(expected.DeploymentId, expected.VolumeId, Guid.Empty, expected.KeyEpoch));
        using var request = CreateRequest(HttpMethod.Get, route + "/initial-capacity");
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token).ConfigureAwait(false);
        if (Missing(response)) return null;
        RequireCapabilityResponse(response);
        var value = await ReadReceiverJsonAsync<V8OwnerWriterInitialCapacity>(response, 4096, deadline.Token).ConfigureAwait(false);
        if (value.Protocol != (IsVerifiedNormalWriterSession ? V8OwnerWriterInitialCapacity.NormalProtocol
                : V8OwnerWriterInitialCapacity.LocalProtocol) || value.Scope != expected
            || value.InitialRootLimit is < 1 or > V8NamespaceProjection.MaxEntries || value.AvailableInitialRoots < 0
            || value.AvailableInitialRoots > value.InitialRootLimit
            || value.MaxNewPlainLength <= 0 || value.MaxNewPlainLength > V8SequentialSavePreparation.MaxSupportedPlainLength)
            throw new InvalidDataException("The explicit writer capacity hint does not match this volume or bounded geometry.");
        return value;
    }
}
