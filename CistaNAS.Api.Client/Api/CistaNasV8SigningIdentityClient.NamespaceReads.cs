using System.Net;
using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Client.Api;

public sealed partial class CistaNasV8SigningIdentityClient
{
    internal Task<V8VerifiedNamespace?> ListVerifiedOwnerNamespaceAsync(V8OwnerVolumesSession login,
        V8ContactIdentityCard pinnedOwnerCard, Guid volume, int epoch, ReadOnlyMemory<byte> groupKey,
        CancellationToken loginLifetime, long minimumCatalogRevision = 0, CancellationToken ct = default)
    {
        RequireOwnerVolumesSession(login);
        if (pinnedOwnerCard is null || !V8ContactIdentity.TryConfirmPin(pinnedOwnerCard,
            login.DeploymentId, login.Pin.UserId, login.Pin.Fingerprint, out _) || groupKey.Length != 32)
            throw new ArgumentException("An independently pinned owner and unlocked group key are required.");
        byte[] ownedKey = groupKey.ToArray();
        return ReadVerifiedNamespaceAsync(FormattableString.Invariant(
            $"{OwnerVolumesPath}{volume:D}/namespace?epoch={epoch}"), login.DeploymentId,
            volume, epoch, login.Pin, pinnedOwnerCard with { SigningPublicKey = pinnedOwnerCard.SigningPublicKey.ToArray() },
            ownedKey, loginLifetime, minimumCatalogRevision, ct);
    }

    internal Task<V8VerifiedNamespace?> ListVerifiedReceiverNamespaceAsync(V8ReceiverSlotsSession login,
        V8ReceivedKey received, ReadOnlySpan<byte> slotPassphrase, CancellationToken loginLifetime,
        long minimumCatalogRevision = 0, CancellationToken ct = default)
    {
        RequireReceiverScope(login);
        if (received is null || !ReferenceEquals(received.Login, login) || !loginLifetime.CanBeCanceled)
            throw new ArgumentException("A verified receiver attachment and active login are required.");
        ct.ThrowIfCancellationRequested();
        loginLifetime.ThrowIfCancellationRequested();
        var scope = received.Expected;
        var pinnedOwnerCard = V8ContactIdentity.CreateCard(login.DeploymentId, scope.OwnerId, received.OwnerSigningKey);
        byte[] ownedKey = OpenReceivedKey(login, received, slotPassphrase);
        return ReadVerifiedNamespaceAsync(FormattableString.Invariant(
            $"{ReceiverSlotsPath}/{scope.SlotId:D}/volumes/{scope.VolumeId:D}/namespace?epoch={scope.KeyEpoch}"),
            login.DeploymentId, scope.VolumeId, scope.KeyEpoch, new(scope.OwnerId, pinnedOwnerCard.Fingerprint),
            pinnedOwnerCard, ownedKey, loginLifetime, minimumCatalogRevision, ct);
    }

    internal Task<V8VerifiedNamespace?> ListVerifiedReceiverNamespaceUsingGroupKeyAsync(V8ReceiverSlotsSession login,
        V8ReceivedKey received, ReadOnlyMemory<byte> unlockedGroupKey, CancellationToken loginLifetime,
        long minimumCatalogRevision = 0, CancellationToken ct = default)
    {
        RequireReceiverScope(login);
        if (received is null || !ReferenceEquals(received.Login, login)
            || !loginLifetime.CanBeCanceled || unlockedGroupKey.Length != 32)
            throw new ArgumentException("A verified receiver attachment and active unlocked group key are required.");
        ct.ThrowIfCancellationRequested();
        loginLifetime.ThrowIfCancellationRequested();
        var scope = received.Expected;
        var pinnedOwnerCard = V8ContactIdentity.CreateCard(login.DeploymentId, scope.OwnerId, received.OwnerSigningKey);
        return ReadVerifiedNamespaceAsync(FormattableString.Invariant(
            $"{ReceiverSlotsPath}/{scope.SlotId:D}/volumes/{scope.VolumeId:D}/namespace?epoch={scope.KeyEpoch}"),
            login.DeploymentId, scope.VolumeId, scope.KeyEpoch, new(scope.OwnerId, pinnedOwnerCard.Fingerprint),
            pinnedOwnerCard, unlockedGroupKey.ToArray(), loginLifetime, minimumCatalogRevision, ct);
    }

    private async Task<V8VerifiedNamespace?> ReadVerifiedNamespaceAsync(string path, Guid deployment,
        Guid volume, int epoch, V8SlotSignerPin pin, V8ContactIdentityCard card, byte[] ownedGroupKey,
        CancellationToken loginLifetime, long minimumCatalogRevision, CancellationToken ct)
    {
        try
        {
            if (!loginLifetime.CanBeCanceled || volume == Guid.Empty || epoch < 1 || minimumCatalogRevision < 0)
                throw new ArgumentException("A fixed V8 namespace scope and active login are required.");
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, loginLifetime);
            using var deadline = ReceiverDeadline(linked.Token);
            deadline.Token.ThrowIfCancellationRequested();
            using var request = CreateRequest(HttpMethod.Get, path);
            using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead,
                deadline.Token).ConfigureAwait(false);
            if (ReceiverUnavailable(response)) return null;
            if (response.StatusCode != HttpStatusCode.OK) throw UnexpectedReceiverStatus(response.StatusCode);
            if (response.Headers.CacheControl?.NoStore != true)
                throw new InvalidDataException("The V8 namespace response was not marked no-store.");
            var snapshot = await ReadReceiverJsonAsync<V8NamespaceSnapshot>(response, V8NamespaceProjection.MaxResponseBytes,
                deadline.Token, V8PinnedDescriptorJson).ConfigureAwait(false);
            var projected = V8NamespaceProjection.Open(snapshot, deployment, volume, epoch, pin, card,
                ownedGroupKey, minimumCatalogRevision);
            deadline.Token.ThrowIfCancellationRequested();
            return projected;
        }
        finally { CryptographicOperations.ZeroMemory(ownedGroupKey); }
    }
}
