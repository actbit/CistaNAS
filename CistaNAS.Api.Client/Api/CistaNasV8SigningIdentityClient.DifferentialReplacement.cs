using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Client.Api;

internal sealed record V8PrivateDifferentialWriteCapability(string Protocol, V8PinnedReadScope Target, long MaxPlainLength, int MaxOverlayCandidates = 0,
    int MaxChangedChunks = V8DeltaSavePreparation.DefaultChangedChunks, bool FileScoped = false, bool ResolvedScope = false);

public sealed partial class CistaNasV8SigningIdentityClient
{
    internal const long PrivateDifferentialMaxLength = V8DeltaSavePreparation.MaxLength;
    internal const long PrivateDifferentialMaxSupportedLength = V8DeltaSavePreparation.MaxSupportedLength;
    internal const int PrivateDifferentialMaxChangedChunks = V8DeltaSavePreparation.DefaultChangedChunks;
    internal const int PrivateDifferentialMaxSupportedChangedChunks = V8DeltaSavePreparation.MaxSupportedChangedChunks;

    // A private file capability is only a hint. The mount must independently
    // verify the selected signed name and exact predecessor before accepting writes.
    internal async Task<V8PinnedReadScope?> ReadPrivateDifferentialCapabilityAsync(V8OwnerVolumesSession login,
        Guid volumeId, CancellationToken ct = default)
        => (await ReadPrivateDifferentialWriteCapabilityAsync(login, volumeId, ct))?.Target;

    internal async Task<bool> IsPrivateVolumeDifferentialAvailableAsync(V8OwnerVolumesSession login,
        Guid volumeId, CancellationToken ct = default, bool resolvedScope = false)
    {
        var expected = GetExpectedOwnerScope(login, volumeId);
        if (!CanUseResolvedWriterTransport(resolvedScope)) return false;
        using var deadline = ReceiverDeadline(ct);
        string route = resolvedScope ? ResolvedDifferentialWriterRoute + V8SequentialReplacementHttp.ResolvedVolumePath(
            new(expected.DeploymentId, expected.VolumeId, Guid.Empty, expected.KeyEpoch)) : V8PrivateDifferentialHttp.Route;
        using var request = CreateRequest(HttpMethod.Get, route + $"/volume-capability?volume={volumeId:D}");
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
        if (Missing(response)) return false;
        RequireCapabilityResponse(response);
        var capability = await ReadReceiverJsonAsync<V8PrivateDifferentialVolumeCapability>(response, 4096, deadline.Token);
        if (capability.Protocol != (resolvedScope ? ResolvedVolumeWriterProtocol : V8PrivateDifferentialHttp.VolumeCapabilityVersion) || capability.Scope != expected)
            throw new InvalidDataException("The private differential volume capability does not match the selected owner volume.");
        return true;
    }

    internal async Task<V8PrivateDifferentialWriteCapability?> ReadPrivateDifferentialWriteCapabilityAsync(
        V8OwnerVolumesSession login, Guid volumeId, CancellationToken ct = default, V8FileDekContext? fileScope = null, bool resolvedScope = false)
    {
        var expected = GetExpectedOwnerScope(login, volumeId);
        if (!CanUseResolvedWriterTransport(resolvedScope)) return null;
        if (fileScope is not null && (fileScope.DeploymentId != expected.DeploymentId || fileScope.VolumeId != expected.VolumeId
            || fileScope.KeyEpoch != expected.KeyEpoch || fileScope.FileId == Guid.Empty))
            throw new ArgumentException("The scoped differential file is outside the verified owner volume.");
        if (resolvedScope && fileScope is null) throw new ArgumentException("A resolved differential hint requires the exact file.");
        string route = resolvedScope ? ResolvedDifferentialWriterRoute : V8PrivateDifferentialHttp.Route;
        string prefix = resolvedScope ? V8PrivateDifferentialHttp.ResolvedFilePrefix(fileScope!)
            : fileScope is null ? "" : V8PrivateDifferentialHttp.FilePath(fileScope.FileId);
        using var deadline = ReceiverDeadline(ct);
        V8PrivateDifferentialCapability? capability = null;
        foreach (int version in fileScope is null ? new[] { 3, 2 } : new[] { 3 })
        {
            using (var request = CreateRequest(HttpMethod.Get, route + prefix + $"/capability-v{version}?volume={volumeId:D}"))
            using (var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token))
            {
                if (Missing(response)) capability = null;
                else
                {
                    RequireCapabilityResponse(response);
                    capability = await ReadReceiverJsonAsync<V8PrivateDifferentialCapability>(response, 4096, deadline.Token);
                    if (capability.Protocol != (resolvedScope ? ResolvedGeometryWriterProtocol : version == 3 ? V8PrivateDifferentialHttp.ChangedCapabilityVersion : V8PrivateDifferentialHttp.CapabilityVersion)
                        || version == 3 && (capability.MaxChangedChunks is < 1 or > V8DeltaSavePreparation.MaxSupportedChangedChunks)
                        || version == 2 && capability.MaxChangedChunks != 0)
                        throw new InvalidDataException("Unknown private differential capability.");
                }
            }
            if (capability is not null) break;
        }
        // Old private hosts retain their original bounded capability.
        if (capability is null)
        {
            if (fileScope is not null) return null; // never fall back to a volume-wide ambiguous file hint
            using var request = CreateRequest(HttpMethod.Get, V8PrivateDifferentialHttp.Route + $"/capability?volume={volumeId:D}");
            using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            if (Missing(response)) return null;
            RequireCapabilityResponse(response);
            capability = new("private-differential-v1",
                await ReadReceiverJsonAsync<V8PinnedReadScope>(response, 4096, deadline.Token), V8DeltaSavePreparation.MaxLength);
        }
        var target = capability.Target;
        if (capability.MaxPlainLength is <= 0 or > V8DeltaSavePreparation.MaxSupportedLength
            || capability.MaxOverlayCandidates is < 0 or > V8DeltaOverlayPage.MaxRetainedCandidates)
            throw new InvalidDataException("Invalid private differential logical capacity.");
        if (target.ContentGeneration is < 3 or > V8DeltaSavePreparation.MaxGeneration
            || target.File is not { } file || file.DeploymentId != expected.DeploymentId || file.VolumeId != expected.VolumeId
            || file.KeyEpoch != expected.KeyEpoch || file.FileId == Guid.Empty || fileScope is not null && file != fileScope)
            throw new InvalidDataException("The private differential hint does not match the selected owner volume.");
        return new(capability.Protocol, target, capability.MaxPlainLength, capability.MaxOverlayCandidates,
            capability.Protocol is V8PrivateDifferentialHttp.ChangedCapabilityVersion or V8PrivateDifferentialHttp.ResolvedChangedCapabilityVersion or V8PrivateDifferentialHttp.NormalResolvedChangedCapabilityVersion ? capability.MaxChangedChunks : V8DeltaSavePreparation.DefaultChangedChunks,
            FileScoped: fileScope is not null, ResolvedScope: resolvedScope);
    }

    private static bool Missing(HttpResponseMessage response) => response.StatusCode == HttpStatusCode.NotFound
        || response.StatusCode == HttpStatusCode.OK && response.Content.Headers.ContentType?.MediaType == "text/html";
    private static void RequireCapabilityResponse(HttpResponseMessage response)
    {
        if (response.StatusCode == HttpStatusCode.ServiceUnavailable)
            throw new InvalidOperationException("The private V8 differential writer is stopped.");
        if (response.StatusCode != HttpStatusCode.OK || response.Headers.CacheControl?.NoStore != true)
            throw new InvalidDataException("The private V8 differential capability is invalid.");
    }

    internal async Task<V8PinnedReadScope> ReplacePrivateDifferentialOwnerFileAsync(V8OwnerVolumesSession login,
        V8VerifiedNamespaceEntry entry, V8PinnedReadScope target, Guid operation, long length,
        IReadOnlyCollection<int> changed, Func<int, int, CancellationToken, ValueTask<byte[]>> readChanged,
        byte[] groupKey, ReadOnlyMemory<byte> communication, CancellationToken loginLifetime, CancellationToken ct, bool fileScoped = false, bool resolvedScope = false,
        Action<V8DeltaIntent>? captureFinal = null, V8CommunicationIdentity.ScopedSigner? signer = null)
    {
        RequireOwnerVolumesSession(login);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(loginLifetime, ct);
        var capability = await ReadPrivateDifferentialWriteCapabilityAsync(login, target.File.VolumeId, linked.Token, fileScoped ? target.File : null, resolvedScope);
        if (capability?.Target != target || length < 0 || length > capability.MaxPlainLength || changed.Count > capability.MaxChangedChunks)
            throw new InvalidDataException("The exact private differential capability does not authorize this file length.");
        string prefix = resolvedScope ? V8PrivateDifferentialHttp.ResolvedFilePrefix(target.File) : fileScoped ? V8PrivateDifferentialHttp.FilePath(target.File.FileId) : "";
        var (layout, save) = await ReadPrivateDifferentialBaselineAsync(login, entry, groupKey, loginLifetime, linked.Token, fileScoped, resolvedScope);
        if (layout.Scope.File != target.File || layout.Scope.ContentGeneration != target.ContentGeneration - 1)
            throw new InvalidDataException("The verified differential predecessor changed.");
        // Reserve only the geometry before reading plaintext; acknowledge and
        // wipe each ciphertext body before reading the next changed ordinal.
        var intent = await V8DeltaSavePreparation.PrepareStreamingAsync(layout, save, operation, length, changed,
            readChanged, async (chunk, body, token) =>
            {
                using var stage = await SendPrivateDifferentialExactAsync(login,
                    prefix + $"/draft/stage/{target.ContentGeneration}/{operation:N}/{chunk.Ordinal}/{chunk.Revision}",
                    body, "application/octet-stream", token, chunk.CiphertextSha256, resolvedScope: resolvedScope);
                if (stage.StatusCode != HttpStatusCode.NoContent)
                    throw new InvalidDataException("Unexpected differential draft stage response.");
            }, groupKey, login.Pin, communication, login.SigningSalt, login.SigningDerivationVersion, linked.Token,
            async (plan, token) =>
            {
                if (plan.Target != target || plan.SaveId != operation)
                    throw new InvalidDataException("Wrong differential draft target.");
                byte[] json = JsonSerializer.SerializeToUtf8Bytes(plan, new JsonSerializerOptions(JsonSerializerDefaults.Web));
                try
                {
                    if (json.Length > V8PrivateDifferentialHttp.MaxIntentBytes)
                        throw new InvalidDataException("The differential draft exceeds its wire bound.");
                    using var begin = await SendPrivateDifferentialExactAsync(login, prefix + "/draft/begin", json, "application/json", token, resolvedScope: resolvedScope);
                    if (begin.StatusCode != HttpStatusCode.NoContent)
                        throw new InvalidDataException("Unexpected differential draft reservation response.");
                }
                finally { CryptographicOperations.ZeroMemory(json); }
            }, maxLength: capability.MaxPlainLength, maxChangedChunks: capability.MaxChangedChunks, signer: signer);
        if (intent.Target != target) throw new InvalidDataException("Wrong prepared differential target.");
        captureFinal?.Invoke(intent);
        return await ConfirmPrivateDifferentialAsync(login, intent, prefix + "/draft/final-compact", linked.Token, compact: true, bindDigest: capability.Protocol is V8PrivateDifferentialHttp.CapabilityVersion or V8PrivateDifferentialHttp.ChangedCapabilityVersion or V8PrivateDifferentialHttp.ResolvedChangedCapabilityVersion or V8PrivateDifferentialHttp.NormalResolvedChangedCapabilityVersion, resolvedScope: resolvedScope);
    }

    // Only the ordinary independently verified namespace entry is accepted
    // as authority for the encrypted layout. The private save-ID hint cannot
    // substitute for that metadata or the authenticated chunk commitment.
    internal async Task<(V8AuthenticatedFileReadDescriptor Layout, Guid SaveId)> ReadPrivateDifferentialBaselineAsync(
        V8OwnerVolumesSession login, V8VerifiedNamespaceEntry entry, byte[] groupKey,
        CancellationToken loginLifetime, CancellationToken ct = default, bool fileScoped = false, bool resolvedScope = false)
    {
        RequireOwnerVolumesSession(login);
        ArgumentNullException.ThrowIfNull(entry);
        if (!CanUseResolvedWriterTransport(resolvedScope) || !loginLifetime.CanBeCanceled || groupKey is not { Length: 32 }
            || entry.FileScope is not { File: { } file } expected || entry.AuthenticatedName is null
            || entry.VerifiedMetadata is not { Length: > 0 and <= V8SignedMetadataLimit } metadata
            || expected.ContentGeneration is < 2 or >= V8DeltaSavePreparation.MaxGeneration
            || file.FileId == Guid.Empty || file.DeploymentId != login.DeploymentId || file.KeyEpoch != GetExpectedOwnerScope(login, file.VolumeId).KeyEpoch)
            throw new ArgumentException("A verified private owner namespace file is required.");
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(loginLifetime, ct);
        using var deadline = ReceiverDeadline(linked.Token);
        string path = $"{OwnerVolumesPath}{file.VolumeId:D}/files/{file.FileId:D}?epoch={file.KeyEpoch}&generation={expected.ContentGeneration}";
        using var descriptorRequest = CreatePinnedDescriptorRequest(path);
        using var descriptorResponse = await _http.SendAsync(descriptorRequest, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
        if (descriptorResponse.StatusCode != HttpStatusCode.OK || descriptorResponse.Headers.CacheControl?.NoStore != true)
            throw new InvalidDataException("The current pinned owner descriptor is unavailable.");
        var wire = await ReadPinnedDescriptorAsync(descriptorResponse, deadline.Token);
        if (wire.Scope != expected || wire.EncryptedMetadata is not { } encrypted
            || !CryptographicOperations.FixedTimeEquals(encrypted, metadata)
            || wire.Chunks is not { Length: > 0 } chunks || chunks.Any(c => c is null || c.Revision < 0 || c.CiphertextLength < 1))
            throw new InvalidDataException("The differential predecessor does not match the verified owner metadata.");
        var layout = V8ReadManifestCommitment.OpenVerifiedLayout(expected, encrypted, wire.Dek, groupKey,
            chunks.Select(c => new V8PinnedChunkMetadata(c.Ordinal, c.Revision, c.CiphertextSha256)).ToArray());
        ValidatePinnedBodyLengths(layout, chunks);
        if (resolvedScope && !fileScoped) throw new ArgumentException("A resolved baseline requires an exact file.");
        using var hintRequest = CreateRequest(HttpMethod.Get,
            (resolvedScope ? ResolvedDifferentialWriterRoute + V8PrivateDifferentialHttp.ResolvedFilePrefix(file)
                : V8PrivateDifferentialHttp.Route + (fileScoped ? V8PrivateDifferentialHttp.FilePath(file.FileId) : "")) + $"/baseline/{expected.ContentGeneration}");
        using var hintResponse = await _http.SendAsync(hintRequest, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
        if (hintResponse.StatusCode != HttpStatusCode.OK || hintResponse.Headers.CacheControl?.NoStore != true)
            throw new InvalidDataException("The private differential predecessor hint is unavailable.");
        var hint = await ReadReceiverJsonAsync<V8PrivateDifferentialBaseline>(hintResponse, 4096, deadline.Token);
        if (hint.Scope != expected || hint.SaveId == Guid.Empty)
            throw new InvalidDataException("The predecessor operation hint does not match the verified scope.");
        return (layout, hint.SaveId);
    }

    // Private adapter: the caller is responsible for preparing the exact signed
    // draft from an independently pinned, authenticated previous layout. The
    // same draft/operation ID must survive a response loss; no new encryption
    // or operation ID is generated in a retry.
    internal async Task<V8PinnedReadScope> PublishPrivateDifferentialOwnerFileAsync(V8OwnerVolumesSession login,
        V8DeltaPreparedSave draft, CancellationToken loginLifetime, CancellationToken ct = default)
    {
        RequireOwnerVolumesSession(login);
        ArgumentNullException.ThrowIfNull(draft);
        var intent = draft.Intent;
        var expected = GetExpectedOwnerScope(login, intent.Target.File.VolumeId);
        if (!IsNumericLoopbackSession || IsVerifiedNormalWriterSession || !loginLifetime.CanBeCanceled
            || intent.Target.File.FileId == Guid.Empty || intent.Target.File.DeploymentId != expected.DeploymentId
            || intent.Target.File.KeyEpoch != expected.KeyEpoch
            || intent.OwnerProof.OwnerId != login.OwnerId
            || intent.Target.ContentGeneration is < 3 or > V8DeltaSavePreparation.MaxGeneration)
            throw new ArgumentException("The differential save requires an exact live private owner session.");
        var changed = intent.Chunks.Where(c => c.Changed).ToArray();
        if (draft.ChangedCiphertext.Count != changed.Length
            || changed.Any(c => !draft.ChangedCiphertext.TryGetValue(c.Ordinal, out var body)
                || body.Length != c.CiphertextLength
                || !string.Equals(Convert.ToHexString(SHA256.HashData(body)), c.CiphertextSha256, StringComparison.Ordinal)))
            throw new InvalidDataException("The prepared exact changed ciphertext set is required.");
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(loginLifetime, ct);
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(intent, new JsonSerializerOptions(JsonSerializerDefaults.Web));
        if (json.Length > V8PrivateDifferentialHttp.MaxIntentBytes)
            throw new InvalidDataException("The private differential intent exceeds its wire bound.");
        try
        {
            using (var begin = await SendPrivateDifferentialExactAsync(login, "/begin", json, "application/json", linked.Token))
                if (begin.StatusCode != HttpStatusCode.NoContent) throw new InvalidDataException("Unexpected differential admission response.");
            foreach (var chunk in changed)
            {
                using var stage = await SendPrivateDifferentialExactAsync(login, $"/stage/{intent.Target.ContentGeneration}/{intent.SaveId:N}/{chunk.Ordinal}",
                    draft.ChangedCiphertext[chunk.Ordinal], "application/octet-stream", linked.Token);
                if (stage.StatusCode != HttpStatusCode.NoContent) throw new InvalidDataException("Unexpected differential stage response.");
            }
            return await ConfirmPrivateDifferentialAsync(login, intent, "/final", linked.Token);
        }
        finally { CryptographicOperations.ZeroMemory(json); }
    }

    private async Task<V8PinnedReadScope> ConfirmPrivateDifferentialAsync(V8OwnerVolumesSession login, V8DeltaIntent intent,
        string path, CancellationToken token, bool compact = false, bool bindDigest = false, bool resolvedScope = false)
    {
        var wireJson = new JsonSerializerOptions(JsonSerializerDefaults.Web);
        byte[] json = compact
            ? JsonSerializer.SerializeToUtf8Bytes(V8DeltaDraftFinalHeader.FromIntent(intent, bindDigest), wireJson)
            : JsonSerializer.SerializeToUtf8Bytes(intent, wireJson);
        try
        {
            if (json.Length > V8PrivateDifferentialHttp.MaxIntentBytes)
                throw new InvalidDataException("The private differential intent exceeds its wire bound.");
            // Compact final re-verifies every referenced immutable object, not
            // only the changed ones. Give just the validated compact final a
            // geometry-bounded budget, including the small response body.
            bool boundedFinal = compact && path.EndsWith("/draft/final-compact", StringComparison.Ordinal);
            if (boundedFinal && (intent.Length is < 0 or > V8DeltaSavePreparation.MaxSupportedLength))
                throw new InvalidDataException("Invalid compact differential final length.");
            const long allowanceBytes = 8L * 1024 * 1024;
            long seconds = boundedFinal ? Math.Min(900L, 30 + (intent.Length + allowanceBytes - 1) / allowanceBytes) : 30;
            bool qa = Environment.GetEnvironmentVariable("CISTANAS_QA_V8_FUSE_DIAGNOSTICS") == "1";
            // An unknown response repeats the identical final statement, never
            // another operation, changed ciphertext, or generation.
            for (int attempt = 0; ; attempt++)
            {
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
                deadline.CancelAfter(TimeSpan.FromSeconds(seconds));
                var elapsed = System.Diagnostics.Stopwatch.StartNew();
                try
                {
                    using var final = await SendPrivateDifferentialExactAsync(login, path, json, "application/json",
                        deadline.Token, resolvedScope: resolvedScope, boundedFinal: boundedFinal);
                    if (final.StatusCode != HttpStatusCode.OK)
                        throw new InvalidDataException("Unexpected differential completion response.");
                    V8PinnedReadScope completed;
                    try { completed = await ReadReceiverJsonAsync<V8PinnedReadScope>(final, 4096, deadline.Token).ConfigureAwait(false); }
                    catch (IOException) when (attempt == 0 && !token.IsCancellationRequested) { continue; }
                    catch (HttpRequestException ex) when (attempt == 0 && !token.IsCancellationRequested
                        && ex.HttpRequestError == HttpRequestError.ResponseEnded) { continue; }
                    if (completed != intent.Target) throw new InvalidDataException("The differential completion does not match the requested generation.");
                    if (qa && boundedFinal) Console.Error.WriteLine($"V8_QA_DELTA_FINAL HTTP={(int)final.StatusCode} ELAPSED_MS={elapsed.ElapsedMilliseconds} BUDGET_SECONDS={seconds}");
                    return completed;
                }
                catch (OperationCanceledException e) when (boundedFinal && attempt == 0 && !token.IsCancellationRequested
                    && (deadline.IsCancellationRequested || e.InnerException is TimeoutException))
                {
                    if (qa) Console.Error.WriteLine($"V8_QA_DELTA_FINAL UNKNOWN_TIMEOUT ELAPSED_MS={elapsed.ElapsedMilliseconds} BUDGET_SECONDS={seconds}");
                    continue;
                }
            }
        }
        finally { CryptographicOperations.ZeroMemory(json); }
    }

    private async Task<HttpResponseMessage> SendPrivateDifferentialExactAsync(V8OwnerVolumesSession login,
        string path, ReadOnlyMemory<byte> payload, string contentType, CancellationToken token, string? ciphertextHash = null, bool resolvedScope = false, bool boundedFinal = false)
    {
        if (boundedFinal && !path.EndsWith("/draft/final-compact", StringComparison.Ordinal))
            throw new InvalidOperationException("Long request budget is restricted to the exact compact final.");
        for (int attempt = 0; ; attempt++)
        {
            token.ThrowIfCancellationRequested();
            RequireOwnerVolumesSession(login);
            using var request = CreateRequest(HttpMethod.Post, (resolvedScope ? ResolvedDifferentialWriterRoute : V8PrivateDifferentialHttp.Route) + path);
            request.Content = new ReadOnlyMemoryContent(payload);
            request.Content.Headers.ContentType = new(contentType);
            if (ciphertextHash is not null) request.Headers.Add(V8PrivateDifferentialHttp.HashHeader, ciphertextHash);
            HttpResponseMessage response;
            try { response = await (boundedFinal ? _sequentialFinalHttp : _http).SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token).ConfigureAwait(false); }
            catch (HttpRequestException ex) when (attempt == 0 && !token.IsCancellationRequested
                && ex.HttpRequestError is HttpRequestError.ResponseEnded or HttpRequestError.ConnectionError)
            { continue; }
            catch (OperationCanceledException) when (!boundedFinal && attempt == 0 && !token.IsCancellationRequested)
            { continue; }
            // Retry only an uncertain transient response, never conflict,
            // authentication failure, redirect, or the stopped-writer policy.
            if (response.StatusCode is HttpStatusCode.BadGateway or HttpStatusCode.GatewayTimeout && attempt == 0)
            {
                response.Dispose();
                continue;
            }
            if (response.Headers.CacheControl?.NoStore != true)
            {
                response.Dispose();
                throw new InvalidDataException("The private differential response is not explicitly non-cacheable.");
            }
            if (!response.IsSuccessStatusCode)
            {
                var status = response.StatusCode;
                response.Dispose();
                throw new HttpRequestException("The private differential request was rejected.", null, status);
            }
            return response;
        }
    }
}
