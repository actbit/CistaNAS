using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Client.Api;

// Public signed enrollment and encrypted wrap only. This in-RAM draft is
// immutable, exact-retryable within its authenticated setup login.
public sealed class V8StandardFirstSetupDraft
{
    private readonly byte[] _body;
    internal V8StandardFirstSetupDraft(object session, V8OwnerBootstrapScope scope, V8SlotSignerPin pin, byte[] body)
        => (Session, Scope, Pin, _body) = (session, scope, pin, body.ToArray());
    internal object Session { get; }
    internal V8OwnerBootstrapScope Scope { get; }
    internal V8SlotSignerPin Pin { get; }
    public Guid VolumeId => Scope.VolumeId;
    internal bool Matches(byte[] candidate) => _body.AsSpan().SequenceEqual(candidate);
    internal HttpContent CreateContent()
    {
        var content = new ByteArrayContent(_body.ToArray());
        content.Headers.ContentType = new MediaTypeHeaderValue("application/json") { CharSet = "utf-8" };
        return content;
    }
}

public sealed partial class CistaNasV8SigningIdentityClient
{
    private const int FirstSetupBodyLimit = 24 * 1024;
    private sealed record FirstSetupWire(V8IdentityEnrollment Enrollment, V8SignedOwnerVolumeBootstrap Volume);

    private static bool IsScopedStandardFirstCreation(HttpMethod method, string path)
    {
        if ((method != HttpMethod.Get && method != HttpMethod.Put)
            || !path.StartsWith(OwnerVolumesPath, StringComparison.Ordinal)) return false;
        string[] parts = path[OwnerVolumesPath.Length..].Split('/');
        return parts.Length == 2 && parts[1] == "first-signed-creation"
            && Guid.TryParseExact(parts[0], "D", out var id) && id != Guid.Empty;
    }

    // Stage one only: make a public draft locally. The caller must retain the
    // public salt/card in RAM across the setup host restart and independently
    // confirm the full fingerprint. No standalone enrollment PUT exists.
    public V8IdentityEnrollment PrepareStandardFirstSetupEnrollment(V8OwnSigningIdentity state,
        ReadOnlySpan<byte> communicationPassphrase)
    {
        RequireCurrentState(state);
        if (!IsStandardLocalFirstSetupSession || state.Enrollment is not null)
            throw new NotSupportedException("A fresh standard local setup login is required.");
        return V8CommunicationIdentity.CreateEnrollment(communicationPassphrase, V8CommunicationIdentity.CreateSalt(),
            V8CommunicationIdentity.DerivationVersion, state.DeploymentId, state.UserId);
    }

    internal V8IdentityEnrollment PrepareStandardFirstSetupEnrollmentFromArgonBase(V8OwnSigningIdentity state,
        byte[] baseKey, byte[] salt)
    {
        RequireCurrentState(state);
        if (!IsStandardLocalFirstSetupSession || state.Enrollment is not null)
            throw new NotSupportedException("A fresh standard local setup login is required.");
        return V8CommunicationIdentity.CreateEnrollmentFromArgonBase(baseKey, salt,
            V8CommunicationIdentity.DerivationVersion, state.DeploymentId, state.UserId);
    }

    public V8StandardFirstSetupDraft PrepareStandardFirstSetupVolume(V8OwnSigningIdentity state,
        Guid independentlyExpectedDeployment, V8SlotSignerPin independentlyConfirmedOwner, V8IdentityEnrollment publicDraft,
        Guid volumeId, ReadOnlySpan<byte> volumePassphrase, ReadOnlySpan<byte> communicationPassphrase)
    {
        var (enrollment, expected, pin) = RequireFirstSetupScope(state, independentlyExpectedDeployment,
            independentlyConfirmedOwner, publicDraft, volumeId);
        using var material = V8OwnerPasswordBootstrap.Create(expected, volumePassphrase);
        var signed = V8CommunicationIdentity.SignOwnerVolumeCreation(communicationPassphrase, enrollment.Salt,
            enrollment.DerivationVersion, expected, pin, material.PasswordWrap);
        return EncodeFirstSetupDraft(enrollment, expected, pin, signed);
    }

    internal V8StandardFirstSetupDraft PrepareStandardFirstSetupVolumeWithSigner(V8OwnSigningIdentity state,
        Guid independentlyExpectedDeployment, V8SlotSignerPin independentlyConfirmedOwner, V8IdentityEnrollment publicDraft,
        Guid volumeId, V8OwnerPasswordWrap wrap, V8CommunicationIdentity.ScopedSigner signer)
    {
        var (enrollment, expected, pin) = RequireFirstSetupScope(state, independentlyExpectedDeployment,
            independentlyConfirmedOwner, publicDraft, volumeId);
        if (!signer.IsBoundTo(expected.DeploymentId, pin))
            throw new ArgumentException("The V8 signer belongs to another scope.");
        var snapshot = V8OwnerVolumeCreationVerification.SnapshotWrap(wrap);
        var digest = V8OwnerVolumeCreationVerification.WrapDigest(snapshot);
        var signature = signer.SignStatement(expected.DeploymentId, pin,
            V8OwnerVolumeCreationVerification.SigningMessage(expected, pin.Fingerprint, digest));
        return EncodeFirstSetupDraft(enrollment, expected, pin,
            new(snapshot, new(expected, pin.Fingerprint.ToUpperInvariant(), digest, signature)));
    }

    private (V8IdentityEnrollment Enrollment, V8OwnerBootstrapScope Scope, V8SlotSignerPin Pin) RequireFirstSetupScope(
        V8OwnSigningIdentity state, Guid independentlyExpectedDeployment, V8SlotSignerPin independentlyConfirmedOwner,
        V8IdentityEnrollment publicDraft, Guid volumeId)
    {
        RequireCurrentState(state);
        if (!IsStandardLocalFirstSetupSession || state.Enrollment is not null || volumeId == Guid.Empty)
            throw new NotSupportedException("An unenrolled standard local setup login is required.");
        var enrollment = SnapshotPublicEnrollment(publicDraft);
        if (state.DeploymentId != independentlyExpectedDeployment || state.UserId != independentlyConfirmedOwner.UserId
            || !V8IdentityEnrollmentProof.Verify(enrollment, independentlyExpectedDeployment, state.UserId)
            || !V8ContactIdentity.TryConfirmPin(enrollment.Card, independentlyExpectedDeployment, state.UserId,
                independentlyConfirmedOwner.Fingerprint, out var pin) || pin is null)
            throw new InvalidDataException("The locally prepared signing identity did not match the independent setup pin.");
        var expected = new V8OwnerBootstrapScope(independentlyExpectedDeployment, volumeId, state.UserId, 8, 1);
        return (enrollment, expected, pin);
    }

    private V8StandardFirstSetupDraft EncodeFirstSetupDraft(V8IdentityEnrollment enrollment,
        V8OwnerBootstrapScope expected, V8SlotSignerPin pin, V8SignedOwnerVolumeBootstrap signed)
    {
        if (!V8OwnerVolumeCreationVerification.Verify(signed, expected, pin, enrollment.Card))
            throw new InvalidDataException("The locally signed initial volume does not match its enrollment.");
        byte[] body = JsonSerializer.SerializeToUtf8Bytes(new FirstSetupWire(enrollment, signed), OwnerVolumeJson);
        if (body.Length > FirstSetupBodyLimit) throw new InvalidDataException("The first signed creation exceeds its body limit.");
        return new(_session, expected, pin, body);
    }

    public async Task<V8OwnerVolumeCreation> CreateStandardFirstSetupVolumeAsync(V8StandardFirstSetupDraft draft,
        CancellationToken ct = default)
    {
        RequireStandardFirstSetupDraft(draft);
        string path = OwnerVolumesPath + draft.VolumeId.ToString("D") + "/first-signed-creation";
        using var deadline = ReceiverDeadline(ct);
        V8OwnerVolumeCreation result;
        using (var request = CreateRequest(HttpMethod.Put, path))
        {
            request.Content = draft.CreateContent();
            using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token).ConfigureAwait(false);
            if (response.StatusCode == HttpStatusCode.Created)
            {
                if (response.Headers.Location?.OriginalString != path)
                    throw new InvalidDataException("Unexpected first signed owner volume location.");
                result = V8OwnerVolumeCreation.Created;
            }
            else if (response.StatusCode == HttpStatusCode.NoContent) result = V8OwnerVolumeCreation.AlreadyCreated;
            else if (response.StatusCode == HttpStatusCode.Conflict)
            {
                var conflict = await ReadOwnerVolumeJsonAsync<OwnerVolumeConflict>(response, deadline.Token).ConfigureAwait(false);
                if (conflict.Code == "v8_first_volume_unavailable") return V8OwnerVolumeCreation.Conflict;
                throw UnexpectedStatus(response.StatusCode);
            }
            else throw UnexpectedStatus(response.StatusCode);
        }
        // A successful HTTP status is not sufficient: verify exact readback
        // against the independently pinned locally signed public draft.
        using var read = CreateRequest(HttpMethod.Get, path);
        using var readback = await _http.SendAsync(read, HttpCompletionOption.ResponseHeadersRead, deadline.Token).ConfigureAwait(false);
        if (readback.StatusCode != HttpStatusCode.OK) throw UnexpectedStatus(readback.StatusCode);
        ConfirmServingMode(readback);
        var wire = await ReadOwnerVolumeJsonAsync<FirstSetupWire>(readback, deadline.Token, FirstSetupBodyLimit).ConfigureAwait(false);
        if (!V8IdentityEnrollmentProof.Verify(wire.Enrollment, draft.Scope.DeploymentId, draft.Scope.OwnerId)
            || !V8OwnerVolumeCreationVerification.Verify(wire.Volume, draft.Scope, draft.Pin, wire.Enrollment.Card)
            || !draft.Matches(JsonSerializer.SerializeToUtf8Bytes(wire, OwnerVolumeJson)))
            throw new InvalidDataException("First owner enrollment or signed volume readback differs from the locally signed draft.");
        return result;
    }

    private void RequireStandardFirstSetupDraft(V8StandardFirstSetupDraft draft)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _authorization) is null, this);
        ArgumentNullException.ThrowIfNull(draft);
        if (!IsStandardLocalFirstSetupSession || !ReferenceEquals(draft.Session, _session))
            throw new NotSupportedException("The first signed draft must belong to this standard local setup login.");
    }
}
