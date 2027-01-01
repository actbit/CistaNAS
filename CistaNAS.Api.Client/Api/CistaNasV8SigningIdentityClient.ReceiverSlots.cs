using System.Buffers;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using CistaNAS.Shared.Crypto.V7;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Client.Api;

public enum V8ReceiverSlotCreation
{
    Created,
    AlreadyRegistered,
    SigningIdentityRequired,
}

/// <summary>Session-bound recipient scope with a locally trusted signing pin. Do not use an
/// owner or contact slot response to create this scope.</summary>
public sealed class V8ReceiverSlotsSession
{
    internal V8ReceiverSlotsSession(object session, Guid deploymentId, V8SlotSignerPin pin, byte[] signingPublicKey)
        => (Session, DeploymentId, TrustedPin, SigningPublicKey) = (session, deploymentId, pin, signingPublicKey);

    internal object Session { get; }
    internal V8SlotSignerPin TrustedPin { get; }
    internal byte[] SigningPublicKey { get; }
    public Guid DeploymentId { get; }
    public string RecipientId => TrustedPin.UserId;
}

public sealed partial class CistaNasV8SigningIdentityClient
{
    private const string ReceiverSlotsPath = "/api/v8/receiver-slots";
    private const int ReceiverSlotBodyLimit = 384 * 1024; // Live POST cap; shared with signed detail readback.
    private const int ReceiverSlotPageSize = 25;
    private const int ReceiverSlotMaxOffset = 100_000;
    private const int ReceiverSlotMaxOwners = 64;
    private const int ReceiverSlotKeyLength = 22_696;
    private const int ReceiverSlotSignatureLength = 3309;
    private static readonly JsonSerializerOptions ReceiverSlotJson = new(JsonSerializerDefaults.Web)
    {
        MaxDepth = 12,
        PropertyNameCaseInsensitive = false,
        NumberHandling = JsonNumberHandling.Strict,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    };

    /// <summary>Checks this login's own enrollment against the independently known deployment
    /// and the account's locally trusted signing pin. Never auto-trust a fingerprint from GET.</summary>
    public V8ReceiverSlotsSession BindReceiverSlots(V8OwnSigningIdentity state, Guid expectedDeploymentId,
        V8SlotSignerPin trustedOwnPin)
    {
        RequireCurrentState(state);
        ArgumentNullException.ThrowIfNull(trustedOwnPin);
        if (expectedDeploymentId == Guid.Empty || state.DeploymentId != expectedDeploymentId
            || !string.Equals(state.UserId, trustedOwnPin.UserId, StringComparison.Ordinal))
            throw new ArgumentException("The expected V8 recipient scope does not match this login.", nameof(state));
        if (state.Enrollment is null)
            throw new InvalidOperationException("Enroll the V8 signing identity before managing receiver slots.");
        V8IdentityEnrollment enrollment = SnapshotPublicEnrollment(state.Enrollment);
        if (!V8IdentityEnrollmentProof.Verify(enrollment, expectedDeploymentId, state.UserId)
            || !V8ContactIdentity.TryConfirmPin(enrollment.Card, expectedDeploymentId,
                trustedOwnPin.UserId, trustedOwnPin.Fingerprint, out var confirmed))
            throw new InvalidDataException("The V8 recipient signing identity did not match the trusted pin.");

        return new V8ReceiverSlotsSession(_session, expectedDeploymentId, confirmed!, enrollment.Card.SigningPublicKey);
    }

    /// <summary>Registers a locally prepared and signed public receiver slot. No credential,
    /// slot passphrase or grant is sent. An existing slot is not automatically replaced.</summary>
    public async Task<V8ReceiverSlotCreation> CreateReceiverSlotAsync(V8ReceiverSlotsSession scope,
        V8ReceiverSlotRegistration registration, CancellationToken ct = default)
    {
        RequireReceiverScope(scope);
        var captured = CaptureReceiverSlot(registration);
        RequireReceiverSlotShape(captured);
        if (captured.Policy.Generation != 1) throw new InvalidDataException("A new receiver slot requires generation one.");
        RequireVerifiedSlot(captured, scope, captured.Policy.SlotId);
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(captured, ReceiverSlotJson);
        if (json.Length > ReceiverSlotBodyLimit)
            throw new InvalidDataException("The V8 receiver-slot request exceeds its body limit.");

        using var deadline = ReceiverDeadline(ct);
        using var request = CreateRequest(HttpMethod.Post, ReceiverSlotsPath);
        request.Content = new ByteArrayContent(json);
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json") { CharSet = "utf-8" };
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead,
            deadline.Token).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.Created)
        {
            var created = await ReadReceiverJsonAsync<CreatedSlot>(response, MaxBodyBytes, deadline.Token).ConfigureAwait(false);
            if (created.SlotId != captured.Policy.SlotId)
                throw new InvalidDataException("The created V8 receiver slot ID did not match the request.");
            return V8ReceiverSlotCreation.Created;
        }
        if (response.StatusCode == HttpStatusCode.Conflict)
        {
            var conflict = await ReadReceiverJsonAsync<SlotConflict>(response, MaxBodyBytes, deadline.Token).ConfigureAwait(false);
            if (conflict.Code == "v8_receiver_slot_already_registered")
                return V8ReceiverSlotCreation.AlreadyRegistered;
            if (conflict.Code == "v8_signing_identity_required")
                return V8ReceiverSlotCreation.SigningIdentityRequired;
        }
        throw UnexpectedReceiverStatus(response.StatusCode);
    }

    // A caller supplies a previously verified current revision and a separately
    // signed replacement. Never retry automatically after an ambiguous result.
    internal async Task<bool> UpdateUnusedReceiverSlotAsync(V8ReceiverSlotsSession scope,
        V8ReceiverSlotUpdate update, CancellationToken ct = default)
    {
        RequireReceiverScope(scope);
        ArgumentNullException.ThrowIfNull(update);
        if (!CanWriteExistingVolumeControlPlane) throw new NotSupportedException("The V8 control plane is read-only.");
        var captured = CaptureReceiverSlot(update.Registration);
        if (update.ExpectedGeneration < 1 || update.ExpectedGeneration == int.MaxValue
            || update.ExpectedPolicySha256?.Length != 32
            || captured.Policy.Generation != update.ExpectedGeneration + 1)
            throw new InvalidDataException("The V8 receiver-slot update generation is invalid.");
        RequireVerifiedSlot(captured, scope, captured.Policy.SlotId);
        var requestBody = new V8ReceiverSlotUpdate(update.ExpectedGeneration,
            update.ExpectedPolicySha256.ToArray(), captured);
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(requestBody, ReceiverSlotJson);
        if (json.Length > ReceiverSlotBodyLimit)
            throw new InvalidDataException("The V8 receiver-slot update exceeds its body limit.");
        using var deadline = ReceiverDeadline(ct);
        using var request = CreateRequest(HttpMethod.Put, $"{ReceiverSlotsPath}/{captured.Policy.SlotId:D}");
        request.Content = new ByteArrayContent(json);
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json") { CharSet = "utf-8" };
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead,
            deadline.Token).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.NoContent) return true;
        if (response.StatusCode == HttpStatusCode.Conflict)
        {
            var conflict = await ReadReceiverJsonAsync<SlotConflict>(response, MaxBodyBytes, deadline.Token).ConfigureAwait(false);
            if (conflict.Code is "v8_slot_update_conflict" or "v8_signing_identity_required") return false;
        }
        throw UnexpectedReceiverStatus(response.StatusCode);
    }

    /// <summary>Checks the optional recipient-only route for this enrolled login before opening
    /// its UI. Does not return the page or establish a trust pin.</summary>
    public async Task<bool> IsReceiverSlotManagementAvailableAsync(V8OwnSigningIdentity state,
        CancellationToken ct = default)
    {
        RequireCurrentState(state);
        return state.Enrollment is not null
            && await ReadReceiverSlotPageAsync(0, ct).ConfigureAwait(false) is not null;
    }

    /// <summary>Bearer-scoped unsigned summaries only; they are not authority or verified policy.
    /// A null result indicates an unavailable route. Use the full read to verify a policy.</summary>
    public Task<V8ReceiverSlotPage?> ListReceiverSlotsAsync(V8ReceiverSlotsSession scope, int offset = 0,
        CancellationToken ct = default)
    {
        RequireReceiverScope(scope);
        return ReadReceiverSlotPageAsync(offset, ct);
    }

    private int _receiverSlotEditCapabilities;
    internal bool CanEditUnusedReceiverSlots => CanWriteExistingVolumeControlPlane
        && (Volatile.Read(ref _receiverSlotEditCapabilities) & 1) != 0;
    internal bool CanEditActiveReceiverSlots => CanWriteExistingVolumeControlPlane
        && (Volatile.Read(ref _receiverSlotEditCapabilities) & 3) == 3;

    private async Task<V8ReceiverSlotPage?> ReadReceiverSlotPageAsync(int offset, CancellationToken ct)
    {
        if (offset is < 0 or > ReceiverSlotMaxOffset)
            throw new ArgumentOutOfRangeException(nameof(offset));

        using var deadline = ReceiverDeadline(ct);
        Volatile.Write(ref _receiverSlotEditCapabilities, 0);
        string path = ReceiverSlotsPath + "?offset=" + offset.ToString(CultureInfo.InvariantCulture);
        using var request = CreateRequest(HttpMethod.Get, path);
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead,
            deadline.Token).ConfigureAwait(false);
        if (ReceiverUnavailable(response)) return null;
        if (response.StatusCode != HttpStatusCode.OK) throw UnexpectedReceiverStatus(response.StatusCode);

        var page = await ReadReceiverJsonAsync<V8ReceiverSlotPage>(response, MaxBodyBytes, deadline.Token).ConfigureAwait(false);
        if (page.Slots is null || page.Slots.Count > ReceiverSlotPageSize
            || page.Slots.Any(s => s is null || s.SlotId == Guid.Empty || s.MaxVolumes is < 1 or > 1024
                || s.ActiveVolumes < 0 || s.ActiveVolumes > s.MaxVolumes)
            || page.Slots.Select(s => s.SlotId).Distinct().Count() != page.Slots.Count
            || (page.NextOffset is int next && (next != offset + ReceiverSlotPageSize
                || next > ReceiverSlotMaxOffset || page.Slots.Count != ReceiverSlotPageSize)))
            throw new InvalidDataException("The V8 receiver-slot summary page is invalid.");

        int capabilities = 0;
        if (response.Headers.TryGetValues("X-CistaNAS-V8-Slot-Edit", out var values)
            && values.SequenceEqual(new[] { "unused-v1" }, StringComparer.Ordinal))
        {
            capabilities = 1;
            if (response.Headers.TryGetValues("X-CistaNAS-V8-Slot-Active-Edit", out var activeValues)
                && activeValues.SequenceEqual(new[] { "retained-v1" }, StringComparer.Ordinal))
                capabilities |= 2;
        }
        Volatile.Write(ref _receiverSlotEditCapabilities, capabilities);
        return page;
    }

    /// <summary>Reads and verifies one own slot. A null result indicates an unavailable route
    /// or a missing slot. Successful return verifies the policy, exact slot key and every user entry.</summary>
    public async Task<V8ReceiverSlotRegistration?> ReadReceiverSlotAsync(V8ReceiverSlotsSession scope,
        Guid slotId, CancellationToken ct = default)
    {
        RequireReceiverScope(scope);
        if (slotId == Guid.Empty) throw new ArgumentException("A V8 receiver slot ID is required.", nameof(slotId));

        using var deadline = ReceiverDeadline(ct);
        using var request = CreateRequest(HttpMethod.Get, $"{ReceiverSlotsPath}/{slotId:D}");
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead,
            deadline.Token).ConfigureAwait(false);
        if (ReceiverUnavailable(response)) return null;
        if (response.StatusCode != HttpStatusCode.OK) throw UnexpectedReceiverStatus(response.StatusCode);
        var registration = await ReadReceiverJsonAsync<V8ReceiverSlotRegistration>(
            response, ReceiverSlotBodyLimit, deadline.Token).ConfigureAwait(false);
        RequireReceiverSlotShape(registration);
        RequireVerifiedSlot(registration, scope, slotId);
        return registration;
    }

    // A historic registration is useful only for the selected live grant.
    // Independently verify both registrations and immutable KEM material; the
    // caller must still verify the signed envelope against its independent owner pin.
    internal async Task<V8ReceiverSlotRegistration?> ReadBoundReceivedPolicyAsync(V8ReceiverSlotsSession scope,
        Guid volumeId, int epoch, V8ReceiverSlotRegistration current, CancellationToken ct)
    {
        RequireReceiverScope(scope);
        var slot = CaptureReceiverSlot(current);
        RequireVerifiedSlot(slot, scope, slot.Policy.SlotId);
        if (volumeId == Guid.Empty || epoch < 1) throw new ArgumentException("Exact received volume and epoch required.");
        using var deadline = ReceiverDeadline(ct);
        using var request = CreateRequest(HttpMethod.Get,
            $"{ReceiverSlotsPath}/{slot.Policy.SlotId:D}/volumes/{volumeId:D}/bound-policy?epoch={epoch.ToString(CultureInfo.InvariantCulture)}");
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token).ConfigureAwait(false);
        if (ReceiverUnavailable(response)) return null;
        if (response.StatusCode != HttpStatusCode.OK) throw UnexpectedReceiverStatus(response.StatusCode);
        var bound = await ReadReceiverJsonAsync<V8ReceiverSlotRegistration>(response, ReceiverSlotBodyLimit, deadline.Token).ConfigureAwait(false);
        RequireReceiverSlotShape(bound);
        RequireVerifiedSlot(bound, scope, slot.Policy.SlotId);
        if (bound.Policy.Generation > slot.Policy.Generation
            || bound.Policy.DerivationVersion != slot.Policy.DerivationVersion
            || !bound.Policy.DerivationSalt.AsSpan().SequenceEqual(slot.Policy.DerivationSalt)
            || !bound.SlotEncryptionPublicKey.AsSpan().SequenceEqual(slot.SlotEncryptionPublicKey)
            || (bound.Policy.Generation == slot.Policy.Generation
                && !CryptographicOperations.FixedTimeEquals(V8SlotSignatures.GetPolicyDigest(bound.Policy), V8SlotSignatures.GetPolicyDigest(slot.Policy))))
            throw new InvalidDataException("The bound receiver policy disagrees with the current slot.");
        return bound;
    }

    private void RequireReceiverScope(V8ReceiverSlotsSession scope)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _authorization) is null, this);
        ArgumentNullException.ThrowIfNull(scope);
        if (!ReferenceEquals(scope.Session, _session))
            throw new ArgumentException("The V8 receiver scope belongs to another login session.", nameof(scope));
    }

    private static CancellationTokenSource ReceiverDeadline(CancellationToken ct)
    {
        // Headers-only HTTP completion avoids inflating the identity client's global 16 KiB cap.
        // Its HTTP timeout no longer covers the body, so impose a deadline across both stages.
        var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromSeconds(30));
        return deadline;
    }

    private static bool ReceiverUnavailable(HttpResponseMessage response)
        => response.StatusCode == HttpStatusCode.NotFound
            || (response.StatusCode == HttpStatusCode.OK
                && string.Equals(response.Content.Headers.ContentType?.MediaType, "text/html", StringComparison.OrdinalIgnoreCase));

    private static async Task<T> ReadReceiverJsonAsync<T>(HttpResponseMessage response, int limit, CancellationToken ct,
        JsonSerializerOptions? options = null)
        where T : class
    {
        if (!string.Equals(response.Content.Headers.ContentType?.MediaType, "application/json", StringComparison.OrdinalIgnoreCase)
            || response.Content.Headers.ContentLength > limit)
            throw new InvalidDataException("Invalid V8 receiver-slot response type or length.");

        // The maximum is a refusal boundary, not a per-request allocation.
        // Most namespace responses are small; grow on observed bytes only.
        int capacity = Math.Min(checked(limit + 1), 16 * 1024);
        if (response.Content.Headers.ContentLength is long known)
            capacity = Math.Max(1, Math.Min(capacity, checked((int)known + 1)));
        byte[] buffer = ArrayPool<byte>.Shared.Rent(capacity);
        try
        {
            using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            int length = 0;
            while (true)
            {
                if (length == capacity)
                {
                    capacity = Math.Min(checked(limit + 1), checked(capacity * 2));
                    byte[] expanded = ArrayPool<byte>.Shared.Rent(capacity);
                    buffer.AsSpan(0, length).CopyTo(expanded);
                    ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
                    buffer = expanded;
                }
                int read = await stream.ReadAsync(buffer.AsMemory(length, capacity - length), ct).ConfigureAwait(false);
                if (read == 0) break;
                length += read;
                if (length > limit)
                    throw new InvalidDataException("The V8 receiver-slot response exceeds its body limit.");
            }
            return JsonSerializer.Deserialize<T>(buffer.AsSpan(0, length), options ?? ReceiverSlotJson)
                ?? throw new InvalidDataException("The V8 receiver-slot response is empty.");
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException("Invalid V8 receiver-slot JSON.", ex);
        }
        finally { ArrayPool<byte>.Shared.Return(buffer, clearArray: true); }
    }

    private static V8ReceiverSlotRegistration CaptureReceiverSlot(V8ReceiverSlotRegistration? registration)
    {
        RequireReceiverSlotShape(registration);
        var p = registration!.Policy;
        return registration with
        {
            Policy = p with
            {
                DerivationSalt = p.DerivationSalt.ToArray(),
                SlotPublicKeySha256 = p.SlotPublicKeySha256.ToArray(),
                Owners = p.Owners.Take(ReceiverSlotMaxOwners + 1).ToArray(),
            },
            PolicySignature = registration.PolicySignature.ToArray(),
            SlotEncryptionPublicKey = registration.SlotEncryptionPublicKey.ToArray(),
            UserSet = registration.UserSet.Take(ReceiverSlotMaxOwners + 1)
                .Select(e => e with { Signature = e.Signature.ToArray() }).ToArray(),
        };
    }

    private static void RequireReceiverSlotShape(V8ReceiverSlotRegistration? registration)
    {
        if (registration?.Policy is not { Generation: > 0 } p
            || p.DeploymentId == Guid.Empty || p.SlotId == Guid.Empty || !IsUserId(p.RecipientId)
            || p.MaxVolumes is < 1 or > 1024 || p.DerivationVersion != V8SlotIdentity.DerivationVersion
            || p.SlotPublicKeySha256?.Length != 32 || p.DerivationSalt?.Length != V8SlotIdentity.SaltSize
            || p.Owners is null || p.Owners.Count > ReceiverSlotMaxOwners
            || registration.PolicySignature?.Length != ReceiverSlotSignatureLength
            || registration.SlotEncryptionPublicKey?.Length != ReceiverSlotKeyLength
            || registration.UserSet is null || registration.UserSet.Count != p.Owners.Count
            || p.Owners.Any(pin => pin is null || !ValidReceiverPin(pin.UserId, pin.Fingerprint))
            || registration.UserSet.Any(e => e is null || !ValidReceiverPin(e.UserId, e.Fingerprint)
                || e.Signature?.Length != ReceiverSlotSignatureLength))
            throw new InvalidDataException("Invalid V8 receiver-slot registration shape.");
    }

    private static bool ValidReceiverPin(string? userId, string? fingerprint)
        => IsUserId(userId) && fingerprint is { Length: 64 } && fingerprint.All(Uri.IsHexDigit);

    private static void RequireVerifiedSlot(V8ReceiverSlotRegistration registration, V8ReceiverSlotsSession scope, Guid slotId)
    {
        var policy = registration.Policy;
        if (policy.Owners.Count != registration.UserSet.Count
            || registration.UserSet.Select(e => e.UserId).Distinct(StringComparer.Ordinal).Count() != registration.UserSet.Count
            || !V8SlotSignatures.VerifyPolicy(policy, registration.PolicySignature, scope.TrustedPin, scope.SigningPublicKey,
                scope.DeploymentId, slotId, minimumPolicyGeneration: 1)
            || !V8SlotSignatures.MatchesSlotEncryptionKey(policy, registration.SlotEncryptionPublicKey)
            || registration.UserSet.Any(e => !V8SlotSignatures.VerifyUserSetEntry(policy, e, scope.TrustedPin, scope.SigningPublicKey)))
            throw new InvalidDataException("The V8 receiver slot is not a verified policy for the expected account.");

        var key = V7HybridKemProvider.DeserializePublicKey(registration.SlotEncryptionPublicKey);
        if (key.Sntrup761.Length != 1158 || key.FrodoKem1344Shake.Length != 21520)
            throw new InvalidDataException("Invalid V8 receiver-slot public key shape.");
    }

    private static HttpRequestException UnexpectedReceiverStatus(HttpStatusCode status)
        => new($"Unexpected V8 receiver-slot HTTP status {(int)status}.", null, status);

    private sealed record CreatedSlot(Guid SlotId);
    private sealed record SlotConflict(string? Code);
}
