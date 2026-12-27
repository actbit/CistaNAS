using System.Text.Json;

namespace CistaNAS.Shared.Crypto.V8;

/// <summary>Typed wire binding for the separately authorized versioned sequential
/// replacement protocol. The caller supplies its current fixed-origin HTTPS session
/// dispatcher, which must not follow redirects or persist bodies. No API is mapped by this type.</summary>
public sealed record V8PrivateSequentialCapability(string Protocol, V8PinnedReadScope Target, long MaxPlainLength);

public static class V8SequentialReplacementHttp
{
    public const string Route = "/api/v8/private/sequential-v1";
    public const string NamedCapabilityVersion = "private-sequential-named-v1";
    internal const string InitialRoute = "/api/v8/private/sequential-initial-v1";
    internal const string InitialCapabilityVersion = "private-sequential-named-initial-v1";
    internal const string InitialContinuationRoute = "/api/v8/private/sequential-initial-continuation-v1";
    internal const string InitialContinuationCapabilityVersion = "private-sequential-named-initial-continuation-v1";
    internal static string InitialContinuationPath(V8FileDekContext file) => InitialContinuationRoute + $"/volumes/{file.VolumeId:D}/files/{file.FileId:D}";
    internal static string InitialPath(V8FileDekContext file) => InitialRoute + $"/volumes/{file.VolumeId:D}/files/{file.FileId:D}";
    internal const string ResolvedInitialCapabilityVersion = "private-resolved-sequential-initial-v1";
    internal const string ResolvedContinuationCapabilityVersion = "private-resolved-sequential-continuation-v1";
    internal const int ResolvedInitialOverlayCapabilityVersion = 2;
    internal const string ResolvedInitialRoute = "/api/v8/private/resolved-sequential-initial-v1";
    internal const string ResolvedContinuationRoute = "/api/v8/private/resolved-sequential-initial-continuation-v1";
    // Normal HTTPS owner protocol is distinct from the private loopback wire.
    internal const string NormalResolvedInitialRoute = "/api/v8/owner/resolved-sequential-initial-v1";
    internal const string NormalResolvedContinuationRoute = "/api/v8/owner/resolved-sequential-continuation-v1";
    internal const string NormalResolvedInitialCapabilityVersion = "owner-resolved-sequential-initial-v1";
    internal const string NormalResolvedContinuationCapabilityVersion = "owner-resolved-sequential-continuation-v1";
    internal const int NormalResolvedInitialOverlayCapabilityVersion = 3;
    internal static string NormalResolvedInitialPath(V8FileDekContext file)
        => NormalResolvedInitialRoute + ResolvedVolumePath(file) + $"/files/{file.FileId:D}";
    internal static string NormalResolvedContinuationPath(V8FileDekContext file)
        => NormalResolvedContinuationRoute + ResolvedVolumePath(file) + $"/files/{file.FileId:D}";
    internal const string ResolvedVolumeRoutePattern = "/deployments/{deploymentId:guid}/volumes/{volumeId:guid}/epochs/{epoch:int}";
    internal static string ResolvedVolumePath(V8FileDekContext file)
        => FormattableString.Invariant($"/deployments/{file.DeploymentId:D}/volumes/{file.VolumeId:D}/epochs/{file.KeyEpoch}");
    internal static string ResolvedInitialPath(V8FileDekContext file)
        => ResolvedInitialRoute + ResolvedVolumePath(file) + $"/files/{file.FileId:D}";
    internal static string ResolvedContinuationPath(V8FileDekContext file)
        => ResolvedContinuationRoute + ResolvedVolumePath(file) + $"/files/{file.FileId:D}";
    public const int MaxPrivatePlainLength = V8SequentialSavePreparation.MaxPlainLength;
    public const long MaxSupportedPlainLength = V8SequentialSavePreparation.MaxSupportedPlainLength;

    public static async Task<V8PinnedReadScope> ReplaceAsync(V8PinnedReadScope exactTarget, Guid operationId,
        long plaintextLength, Stream plaintext, byte[] groupKey, V8SlotSignerPin pinnedOwner,
        ReadOnlyMemory<byte> communicationPassphrase, ReadOnlyMemory<byte> signingSalt, int signingVersion,
        Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send, CancellationToken ct = default,
        long maxPlainLength = MaxPrivatePlainLength)
    {
        ArgumentNullException.ThrowIfNull(send);
        if (exactTarget is not { ContentGeneration: >= 2 })
            throw new ArgumentException("A sequential replacement requires the immediately following generation.", nameof(exactTarget));
        var reservation = new V8SequentialReservation(exactTarget, operationId, plaintextLength,
            V8SequentialSavePreparation.PlainChunkLimit);
        return (await V8SequentialSavePreparation.SaveAsync(reservation, plaintext, groupKey, pinnedOwner,
            communicationPassphrase, signingSalt, signingVersion, new Transport(send), ct, maxPlainLength).ConfigureAwait(false)).Published;
    }

    internal static async Task<V8PinnedReadScope> CreateNamedInitialAsync(V8SequentialReservation reservation,
        Stream plaintext, byte[] groupKey, V8SlotSignerPin pinnedOwner, ReadOnlyMemory<byte> communicationPassphrase,
        ReadOnlyMemory<byte> signingSalt, int signingVersion,
        Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send, CancellationToken ct = default,
        long maxPlainLength = MaxPrivatePlainLength)
    {
        ArgumentNullException.ThrowIfNull(send);
        if (reservation.Target.ContentGeneration != 1 || reservation.InitialName is null || !reservation.HasValidInitialNameShape)
            throw new ArgumentException("An exact signed named G1 sequential reservation is required.");
        return (await V8SequentialSavePreparation.SaveAsync(reservation, plaintext, groupKey, pinnedOwner,
            communicationPassphrase, signingSalt, signingVersion,
            new Transport(send, InitialPath(reservation.Target.File)), ct, maxPlainLength).ConfigureAwait(false)).Published;
    }

    // A forward-only resolved normal stream. An exact final intent is exposed
    // only after all bounded ciphertext bodies have been acknowledged. No
    // plaintext, DEK or whole-file image is needed to repeat confirmation.
    internal static async Task<V8PinnedReadScope> SaveResolvedStreamAsync(V8SequentialReservation reservation,
        Stream plaintext, byte[] groupKey, V8SlotSignerPin pinnedOwner, ReadOnlyMemory<byte> communicationPassphrase,
        ReadOnlyMemory<byte> signingSalt, int signingVersion,
        Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send,
        Action<V8SequentialCommitIntent> captureFinal, CancellationToken ct, long maxPlainLength,
        V8CommunicationIdentity.ScopedSigner? signer = null)
    {
        if (reservation.Target.ContentGeneration is not (1 or 2)
            || reservation.Target.ContentGeneration == 1 && reservation.InitialName is null
            || reservation.Target.ContentGeneration == 2 && reservation.InitialName is not null)
            throw new ArgumentException("An exact initial or immediate continuation reservation is required.");
        string route = reservation.InitialName is null ? Route : InitialPath(reservation.Target.File);
        return (await V8SequentialSavePreparation.SaveAsync(reservation, plaintext, groupKey, pinnedOwner,
            communicationPassphrase, signingSalt, signingVersion, new Transport(send, route), ct,
            maxPlainLength, captureFinal, signer).ConfigureAwait(false)).Published;
    }

    internal static async Task<V8PinnedReadScope> ReplayResolvedStreamFinalAsync(V8SequentialCommitIntent intent,
        Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(intent);
        string route = intent.Reservation.InitialName is null ? Route : InitialPath(intent.Reservation.Target.File);
        var transport = new Transport(send, route);
        V8SequentialCommitReceipt exact;
        try { exact = await transport.CommitAsync(intent, ct).ConfigureAwait(false); }
        catch (V8SequentialUnknownResultException) when (!ct.IsCancellationRequested)
        { exact = await transport.CommitAsync(intent, ct).ConfigureAwait(false); }
        if (exact.SaveId != intent.Reservation.SaveId || exact.Published != intent.Reservation.Target)
            throw new InvalidDataException("The peer did not confirm the exact committed generation.");
        return exact.Published;
    }

    private sealed class Transport(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send, string route = Route)
        : IV8SequentialSaveTransport
    {
        public async Task BeginAsync(V8SequentialReservation request, CancellationToken ct)
        {
            using var reply = await SendAsync(() => PostJsonAsync("/begin", request, ct));
            reply.EnsureSuccessStatusCode();
        }

        public async Task<V8SequentialStageReceipt> StageAsync(V8SequentialReservation request, V8SequentialObject item,
            ReadOnlyMemory<byte> ciphertext, CancellationToken ct)
        {
            using var post = new HttpRequestMessage(HttpMethod.Post, route + $"/stage/{request.SaveId:N}/{item.Ordinal}");
            post.Content = new ReadOnlyMemoryContent(ciphertext);
            post.Content.Headers.ContentType = new("application/octet-stream");
            post.Headers.Add("X-Sequential-Cipher-Sha256", item.CiphertextSha256);
            using var response = await SendAsync(() => send(post, ct));
            response.EnsureSuccessStatusCode();
            var receipt = await ReadSmallJsonAsync<V8SequentialStageReceipt>(response, ct);
            return receipt ?? throw new InvalidDataException("Missing exact sequential ordinal receipt.");
        }

        public async Task<V8SequentialCommitReceipt> CommitAsync(V8SequentialCommitIntent intent, CancellationToken ct)
        {
            using var response = await SendAsync(() => PostJsonAsync("/final-compact", V8SequentialCompactFinal.From(intent), ct));
            response.EnsureSuccessStatusCode();
            return await ReadSmallJsonAsync<V8SequentialCommitReceipt>(response, ct)
                ?? throw new InvalidDataException("Missing exact sequential commit receipt.");
        }

        private async Task<HttpResponseMessage> PostJsonAsync<T>(string path, T value, CancellationToken ct)
        {
            byte[] wire = JsonSerializer.SerializeToUtf8Bytes(value, new JsonSerializerOptions(JsonSerializerDefaults.Web));
            using var body = new ByteArrayContent(wire);
            body.Headers.ContentType = new("application/json");
            using var request = new HttpRequestMessage(HttpMethod.Post, route + path) { Content = body };
            return await send(request, ct);
        }

        private static async Task<T?> ReadSmallJsonAsync<T>(HttpResponseMessage response, CancellationToken ct) where T : class
        {
            const int limit = 8192;
            if (response.Content.Headers.ContentType?.MediaType != "application/json"
                || response.Content.Headers.ContentLength > limit)
                throw new InvalidDataException("Unexpected sequential write receipt shape.");
            await using var wire = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            byte[] bytes = new byte[limit + 1];
            int count = await wire.ReadAtLeastAsync(bytes, bytes.Length, false, ct).ConfigureAwait(false);
            if (count == 0 || count > limit) throw new InvalidDataException("Unexpected sequential write receipt length.");
            return JsonSerializer.Deserialize<T>(bytes.AsSpan(0, count), new JsonSerializerOptions(JsonSerializerDefaults.Web));
        }

        private static async Task<HttpResponseMessage> SendAsync(Func<Task<HttpResponseMessage>> send)
        {
            try { return await send(); }
            catch (HttpRequestException e) when (e.HttpRequestError is HttpRequestError.ResponseEnded)
            { throw new V8SequentialUnknownResultException(); }
        }


    }
}
