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

    private sealed class Transport(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send)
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
            using var post = new HttpRequestMessage(HttpMethod.Post, Route + $"/stage/{request.SaveId:N}/{item.Ordinal}");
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
            using var request = new HttpRequestMessage(HttpMethod.Post, Route + path) { Content = body };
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
