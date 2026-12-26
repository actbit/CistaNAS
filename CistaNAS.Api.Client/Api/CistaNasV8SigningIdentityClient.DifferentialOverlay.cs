using System.Net;
using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Client.Api;

internal sealed record V8PrivateOverlayPageHandle(V8DeltaOverlayDeclaration Declaration);

// Owned by one frozen/mutable file handle. The file key and decrypted page
// never go to the server. Only an encrypted candidate and its hash do.
internal sealed class V8PrivateOverlaySession(
    V8PinnedReadScope target, Guid baselineSave, Guid save, byte[] fileDek,
    Func<V8DeltaOverlayDeclaration, ReadOnlyMemory<byte>, CancellationToken, Task> stage,
    Func<V8DeltaOverlayDeclaration, CancellationToken, Task<byte[]>> read) : IDisposable
{
    private bool _disposed;
    internal async Task<V8PrivateOverlayPageHandle> StageAsync(int ordinal, byte[] page, CancellationToken ct)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ct.ThrowIfCancellationRequested();
        var c = new V8DeltaOverlayCoordinate(target, baselineSave, save, Guid.NewGuid(), ordinal);
        byte[] body = V8DeltaOverlayPage.Seal(c, page, fileDek);
        try
        {
            var d = new V8DeltaOverlayDeclaration(c, Convert.ToHexString(SHA256.HashData(body)));
            await stage(d, body, ct).ConfigureAwait(false);
            ct.ThrowIfCancellationRequested();
            return new(d);
        }
        finally { CryptographicOperations.ZeroMemory(body); }
    }

    internal async Task<byte[]> ReadAsync(V8PrivateOverlayPageHandle handle, CancellationToken ct)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        var d = handle.Declaration;
        if (d.Coordinate.Target != target || d.Coordinate.BaselineSaveId != baselineSave || d.Coordinate.SaveId != save)
            throw new InvalidDataException("The temporary page is from another overlay.");
        byte[] body = await read(d, ct).ConfigureAwait(false);
        try
        {
            ct.ThrowIfCancellationRequested();
            return V8DeltaOverlayPage.Open(d, body, fileDek);
        }
        finally { CryptographicOperations.ZeroMemory(body); }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        CryptographicOperations.ZeroMemory(fileDek);
    }
}

public sealed partial class CistaNasV8SigningIdentityClient
{
    internal async Task<V8PrivateOverlaySession> OpenPrivateOverlaySessionAsync(V8OwnerVolumesSession login,
        V8VerifiedNamespaceEntry entry, V8PrivateDifferentialWriteCapability capability, Guid operation,
        byte[] groupKey, CancellationToken loginLifetime, CancellationToken ct)
    {
        RequireOwnerVolumesSession(login);
        if (capability.MaxOverlayCandidates <= 0 || operation == Guid.Empty)
            throw new InvalidDataException("The exact private overlay capability is required.");
        var (layout, baselineSave) = await ReadPrivateDifferentialBaselineAsync(login, entry, groupKey, loginLifetime, ct, capability.FileScoped, capability.ResolvedScope);
        if (layout.Scope.File != capability.Target.File || layout.Scope.ContentGeneration != capability.Target.ContentGeneration - 1)
            throw new InvalidDataException("The independently verified overlay predecessor changed.");
        string prefix = capability.ResolvedScope ? V8PrivateDifferentialHttp.ResolvedFilePrefix(capability.Target.File) : capability.FileScoped ? V8PrivateDifferentialHttp.FilePath(capability.Target.File.FileId) : "";
        byte[] dek = V8FileDekRecords.Unwrap(layout.FileDek, groupKey, capability.Target.File);
        return new(capability.Target, baselineSave, operation, dek,
            async (d, body, token) =>
            {
                using var linked = CancellationTokenSource.CreateLinkedTokenSource(loginLifetime, token);
                using var response = await SendPrivateDifferentialExactAsync(login, prefix + OverlayPath(d), body,
                    "application/octet-stream", linked.Token, d.CiphertextSha256, resolvedScope: capability.ResolvedScope);
                if (response.StatusCode != HttpStatusCode.NoContent)
                    throw new InvalidDataException("Unexpected exact overlay stage response.");
            },
            async (d, token) =>
            {
                using var linked = CancellationTokenSource.CreateLinkedTokenSource(loginLifetime, token);
                using var deadline = ReceiverDeadline(linked.Token);
                RequireOwnerVolumesSession(login);
                using var request = CreateRequest(HttpMethod.Get, (capability.ResolvedScope ? V8PrivateDifferentialHttp.ResolvedRoute : V8PrivateDifferentialHttp.Route) + prefix + OverlayPath(d));
                request.Headers.Add(V8PrivateDifferentialHttp.HashHeader, d.CiphertextSha256);
                using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
                if (response.StatusCode != HttpStatusCode.OK || response.Headers.CacheControl?.NoStore != true
                    || response.Content.Headers.ContentType?.MediaType != "application/octet-stream"
                    || response.Content.Headers.ContentLength != V8DeltaOverlayPage.CiphertextBytes)
                    throw new InvalidDataException("The exact encrypted overlay body is unavailable.");
                byte[] body = new byte[V8DeltaOverlayPage.CiphertextBytes];
                byte[] extra = new byte[1];
                try
                {
                    await using var input = await response.Content.ReadAsStreamAsync(deadline.Token);
                    await input.ReadExactlyAsync(body.AsMemory(), deadline.Token);
                    if (await input.ReadAsync(extra.AsMemory(), deadline.Token) != 0)
                        throw new InvalidDataException("The overlay response exceeded its exact body length.");
                    return body;
                }
                catch { CryptographicOperations.ZeroMemory(body); throw; }
                finally { CryptographicOperations.ZeroMemory(extra); }
            });
    }

    private static string OverlayPath(V8DeltaOverlayDeclaration d)
    {
        var c = d.Coordinate;
        return FormattableString.Invariant($"/overlay/{c.Target.ContentGeneration}/{c.BaselineSaveId:N}/{c.SaveId:N}/{c.CandidateId:N}/{c.Ordinal}");
    }
}
