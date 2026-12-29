using System.Globalization;
using System.Net;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Client.Api;

public sealed partial class CistaNasV8SigningIdentityClient
{
    /// <summary>An HTTPS discovery hint only. This is not proof of ownership, permission or a trusted key.</summary>
    public sealed record V8ReceivedVolumeHint(Guid VolumeId, string OwnerId, int KeyEpoch);
    public sealed record V8ReceivedVolumeHintPage(V8ReceivedVolumeHint[] Items, int? NextOffset);

    /// <summary>Remove only this verified received attachment from its own recipient slot.
    /// This does not delete a source file or promise erasure of previously received plaintext.</summary>
    public async Task<bool> RevokeReceivedVolumeAsync(V8ReceiverSlotsSession login, V8ReceivedKey received,
        CancellationToken loginLifetime, CancellationToken ct = default)
    {
        RequireReceiverScope(login);
        ArgumentNullException.ThrowIfNull(received);
        if (!ReferenceEquals(received.Login, login) || !loginLifetime.CanBeCanceled)
            throw new ArgumentException("A verified attachment and its active recipient login are required.");
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, loginLifetime);
        linked.Token.ThrowIfCancellationRequested();
        using var deadline = ReceiverDeadline(linked.Token);
        var scope = received.Expected;
        string path = FormattableString.Invariant(
            $"{ReceiverSlotsPath}/{scope.SlotId:D}/volumes/{scope.VolumeId:D}?epoch={scope.KeyEpoch}");
        using var request = CreateRequest(HttpMethod.Delete, path);
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead,
            deadline.Token).ConfigureAwait(false);
        deadline.Token.ThrowIfCancellationRequested();
        if (response.StatusCode == HttpStatusCode.NotFound) return false;
        if (response.StatusCode != HttpStatusCode.NoContent) throw UnexpectedReceiverStatus(response.StatusCode);
        return true;
    }

    public async Task<V8ReceivedVolumeHintPage?> ListReceivedVolumeHintsAsync(
        V8ReceiverSlotsSession scope, V8ReceiverSlotRegistration currentSlot, int offset = 0, int limit = 32,
        CancellationToken ct = default)
    {
        RequireReceiverScope(scope);
        var slot = CaptureReceiverSlot(currentSlot);
        var slotId = slot.Policy.SlotId;
        RequireVerifiedSlot(slot, scope, slotId);
        if (offset is < 0 or > 1024 || limit is < 1 or > 64)
            throw new ArgumentOutOfRangeException(nameof(offset), "Invalid V8 discovery page.");
        var knownOwners = slot.Policy.Owners.Select(o => o.UserId).ToHashSet(StringComparer.Ordinal);
        using var deadline = ReceiverDeadline(ct);
        using var request = CreateRequest(HttpMethod.Get,
            $"{ReceiverSlotsPath}/{slotId:D}/received-volumes?offset={offset.ToString(CultureInfo.InvariantCulture)}&limit={limit.ToString(CultureInfo.InvariantCulture)}");
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead,
            deadline.Token).ConfigureAwait(false);
        if (ReceiverUnavailable(response)) return null;
        if (response.StatusCode != HttpStatusCode.OK) throw UnexpectedReceiverStatus(response.StatusCode);
        var page = await ReadReceiverJsonAsync<V8ReceivedVolumeHintPage>(response, 48 * 1024, deadline.Token)
            .ConfigureAwait(false);
        if (page.Items is null || page.Items.Length > limit
            || page.Items.Any(item => item is null || item.VolumeId == Guid.Empty
                || item.KeyEpoch < 1 || !knownOwners.Contains(item.OwnerId))
            || page.Items.Select(item => item.VolumeId).Distinct().Count() != page.Items.Length
            || (page.NextOffset is int next && (next != offset + limit || next > 1024 || page.Items.Length != limit)))
            throw new InvalidDataException("Invalid V8 received-volume discovery response.");
        return page;
    }
}
