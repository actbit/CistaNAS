using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Security.Cryptography;
using System.Security.Claims;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Services.V8;
using CistaNAS.Web.Storage;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.Http.Metadata;
using Microsoft.AspNetCore.Authorization;

namespace CistaNAS.StorageTests;

// Used only by the isolated loopback QA host; nothing registers this in the application.
internal sealed class V8SequentialHttpsTransport(HttpClient client) : IV8SequentialSaveTransport
{
    internal const string Route = "/fixture/v8/sequential-v1";
    internal int LargestStageBody { get; private set; }
    internal int ConfirmedStages { get; private set; }

    public async Task BeginAsync(V8SequentialReservation request, CancellationToken ct)
    {
        using var reply = await SendAsync(() => PostJsonAsync("/begin", request, ct));
        reply.EnsureSuccessStatusCode();
    }

    public async Task<V8SequentialStageReceipt> StageAsync(V8SequentialReservation request, V8SequentialObject item,
        ReadOnlyMemory<byte> ciphertext, CancellationToken ct)
    {
        LargestStageBody = Math.Max(LargestStageBody, ciphertext.Length);
        using var post = new HttpRequestMessage(HttpMethod.Post, Route + $"/stage/{request.SaveId:N}/{item.Ordinal}");
        post.Content = new ReadOnlyMemoryContent(ciphertext);
        post.Content.Headers.ContentType = new("application/octet-stream");
        post.Headers.Add("X-Sequential-Cipher-Sha256", item.CiphertextSha256);
        using var response = await SendAsync(() => client.SendAsync(post, HttpCompletionOption.ResponseHeadersRead, ct));
        response.EnsureSuccessStatusCode();
        var receipt = await response.Content.ReadFromJsonAsync<V8SequentialStageReceipt>(cancellationToken: ct);
        ConfirmedStages++;
        return receipt ?? throw new InvalidDataException("Missing exact sequential ordinal receipt.");
    }

    public async Task<V8SequentialCommitReceipt> CommitAsync(V8SequentialCommitIntent intent, CancellationToken ct)
    {
        using var response = await SendAsync(() => PostJsonAsync("/final", intent, ct));
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<V8SequentialCommitReceipt>(cancellationToken: ct)
            ?? throw new InvalidDataException("Missing exact sequential commit receipt.");
    }

    private async Task<HttpResponseMessage> PostJsonAsync<T>(string path, T value, CancellationToken ct)
    {
        byte[] wire = JsonSerializer.SerializeToUtf8Bytes(value, new JsonSerializerOptions(JsonSerializerDefaults.Web));
        using var body = new ByteArrayContent(wire);
        body.Headers.ContentType = new("application/json");
        return await client.PostAsync(Route + path, body, ct);
    }

    private static async Task<HttpResponseMessage> SendAsync(Func<Task<HttpResponseMessage>> send)
    {
        try { return await send(); }
        catch (HttpRequestException e) when (e.HttpRequestError is HttpRequestError.ResponseEnded)
        { throw new V8SequentialUnknownResultException(); }
    }

    internal static void MapIsolated(WebApplication app, V8SequentialReservation exact, V8SlotSignerPin pin,
        Func<AppDbContext> open, IStorageProvider objects, bool explicitlyEnabled)
    {
        if (!explicitlyEnabled) return;
        var api = app.MapGroup(Route).RequireAuthorization();
        api.AddEndpointFilter(async (context, next) =>
        {
            HttpContext http = context.HttpContext;
            http.Response.Headers.CacheControl = "no-store";
            if (!http.Request.IsHttps || !IPAddress.IsLoopback(http.Connection.RemoteIpAddress ?? IPAddress.None)
                || http.User.FindFirstValue(ClaimTypes.NameIdentifier) != pin.UserId)
                return Results.NotFound();
            try { return await next(context); }
            catch (Exception e) when (e is InvalidDataException or System.Text.Json.JsonException or EndOfStreamException)
            { return Results.Conflict(); }
        });
        api.MapPost("/begin", async Task<IResult> (HttpContext http, CancellationToken ct) =>
        {
            if (http.Request.ContentLength is not (> 0 and <= 4096))
                return Results.BadRequest();
            var request = await http.Request.ReadFromJsonAsync<V8SequentialReservation>(ct);
            if (request != exact) return Results.NotFound();
            await using var db = open();
            await new V8SequentialStagingService(db, objects, pin.UserId).CreateAsync(exact, ct);
            return Results.NoContent();
        });
        api.MapPost("/stage/{save:guid}/{ordinal:int}", async Task<IResult> (
            HttpContext http, Guid save, int ordinal, CancellationToken ct) =>
        {
            const int max = V8SequentialSavePreparation.PlainChunkLimit + 44;
            if (save != exact.SaveId || ordinal < 0 || ordinal >= V8SequentialSavePreparation.MaxObjects
                || http.Request.ContentLength is not (> 0 and <= max)
                || http.Request.Headers["X-Sequential-Cipher-Sha256"].Count != 1)
                return Results.BadRequest();
            var item = new V8SequentialObject(ordinal, (int)http.Request.ContentLength.Value,
                http.Request.Headers["X-Sequential-Cipher-Sha256"].ToString());
            byte[] payload = new byte[item.CiphertextLength];
            try
            {
                await http.Request.Body.ReadExactlyAsync(payload, ct);
                await using var db = open();
                return Results.Ok(await new V8SequentialStagingService(db, objects, pin.UserId)
                    .StageAsync(exact, item, payload, ct));
            }
            finally { CryptographicOperations.ZeroMemory(payload); }
        });
        api.MapPost("/final", async Task<IResult> (HttpContext http, CancellationToken ct) =>
        {
            // JSON may carry base64; the service still enforces the canonical 128 KiB intent.
            if (http.Request.ContentLength is not (> 0 and <= 192 * 1024)) return Results.BadRequest();
            var intent = await http.Request.ReadFromJsonAsync<V8SequentialCommitIntent>(ct);
            if (intent?.Reservation != exact) return Results.NotFound();
            if (!await HasExactCommittedAsync(intent, ct))
            {
                try
                {
                    await using var ready = open();
                    await new V8SequentialStagingService(ready, objects, pin.UserId).VerifyAndMarkReadyAsync(intent, ct);
                }
                catch (InvalidDataException) when (!ct.IsCancellationRequested)
                {
                    // Readiness only accepts G1. Allow a simultaneous exact finalize to finish;
                    // a different or unauthorized receipt is never used as a substitute.
                    if (!await HasExactCommittedAsync(intent, ct)) throw;
                }
            }
            await using var db = open();
            return Results.Ok(await new V8SequentialCommittedStore(db, pin.UserId).PublishUnnamedReplacementAsync(intent, ct));
        });
        api.MapGet("/current", async Task<IResult> (CancellationToken ct) =>
        {
            await using var db = open();
            var current = await new V8SequentialCommittedReadService(db).DescribeOwnAsync(exact.Target, pin, ct);
            return current is null ? Results.NotFound() : Results.Ok(current);
        });
        api.MapGet("/current/{ordinal:int}", async Task<IResult> (int ordinal, CancellationToken ct) =>
        {
            await using var db = open();
            var current = await new V8SequentialCommittedReadService(db).DescribeOwnAsync(exact.Target, pin, ct);
            if (current is null || ordinal < 0 || ordinal >= current.Objects.Count) return Results.NotFound();
            var payload = await objects.ReadAsync(V8SequentialStagingService.ObjectKey(exact, ordinal), ct);
            return payload is null || payload.Length != current.Objects[ordinal].CiphertextLength
                ? Results.NotFound() : Results.Bytes(payload, "application/octet-stream");
        });
        async Task<bool> HasExactCommittedAsync(V8SequentialCommitIntent supplied, CancellationToken ct)
        {
            await using var db = open();
            var current = await new V8SequentialCommittedReadService(db).DescribeOwnAsync(exact.Target, pin, ct);
            return current is not null && CryptographicOperations.FixedTimeEquals(
                V8SequentialCommitBinding.Digest(current),
                V8SequentialCommitBinding.Digest(V8SequentialCommitBinding.Snapshot(supplied)));
        }
    }
}
