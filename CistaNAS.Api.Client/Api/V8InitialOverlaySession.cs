using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Client.Api;

internal sealed record V8InitialOverlayPageHandle(V8InitialOverlayDeclaration Declaration);

// Mutable initial-file handle owns a temporary key independent from the final
// canonical file DEK. Transport callbacks receive only immutable ciphertext.
internal sealed class V8InitialOverlaySession : IDisposable
{
    private readonly Func<V8InitialOverlayDeclaration, ReadOnlyMemory<byte>, CancellationToken, Task> _stage;
    private readonly Func<V8InitialOverlayDeclaration, CancellationToken, Task<byte[]>> _read;
    private readonly byte[] _temporaryKey;
    private bool _disposed;

    internal V8InitialOverlayReservation Reservation { get; }
    internal bool ResolvedScope { get; }
    internal V8PinnedReadScope Target => Reservation.Target;
    internal long MaxPlainLength => Reservation.MaxPlainLength;

    internal V8InitialOverlaySession(V8InitialOverlayReservation reservation,
        Func<V8InitialOverlayDeclaration, ReadOnlyMemory<byte>, CancellationToken, Task> stage,
        Func<V8InitialOverlayDeclaration, CancellationToken, Task<byte[]>> read, bool resolvedScope = false)
    {
        ArgumentNullException.ThrowIfNull(reservation);
        ArgumentNullException.ThrowIfNull(stage);
        ArgumentNullException.ThrowIfNull(read);
        if (!reservation.HasValidShape) throw new ArgumentException("An exact signed initial draft is required.", nameof(reservation));
        ResolvedScope = resolvedScope;
        Reservation = reservation with { InitialName = reservation.Freeze(0).FreezeInitialName().InitialName! };
        (_stage, _read) = (stage, read);
        _temporaryKey = RandomNumberGenerator.GetBytes(32);
    }

    internal async Task<V8InitialOverlayPageHandle> StageAsync(int ordinal, byte[] page, CancellationToken ct)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ct.ThrowIfCancellationRequested();
        var coordinate = new V8InitialOverlayCoordinate(Reservation.Target, Reservation.DraftId, Reservation.SaveId, Guid.NewGuid(), ordinal);
        if (!V8InitialOverlayPage.Matches(Reservation, coordinate)) throw new InvalidDataException("The page exceeds its initial draft.");
        byte[] body = V8InitialOverlayPage.Seal(coordinate, page, _temporaryKey);
        try
        {
            var declaration = new V8InitialOverlayDeclaration(coordinate, Convert.ToHexString(SHA256.HashData(body)));
            try { await _stage(declaration, body, ct).ConfigureAwait(false); }
            catch (V8SequentialUnknownResultException) when (!ct.IsCancellationRequested)
            {
                // The one retry retains both candidate identity and exact AEAD bytes.
                await _stage(declaration, body, ct).ConfigureAwait(false);
            }
            ct.ThrowIfCancellationRequested();
            return new(declaration);
        }
        finally { CryptographicOperations.ZeroMemory(body); }
    }

    internal async Task<byte[]> ReadAsync(V8InitialOverlayPageHandle handle, CancellationToken ct)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        var declaration = handle.Declaration;
        if (!V8InitialOverlayPage.Matches(Reservation, declaration.Coordinate))
            throw new InvalidDataException("The temporary page belongs to another initial draft.");
        byte[] body = await _read(declaration, ct).ConfigureAwait(false);
        try
        {
            ct.ThrowIfCancellationRequested();
            return V8InitialOverlayPage.Open(declaration, body, _temporaryKey);
        }
        finally { CryptographicOperations.ZeroMemory(body); }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        CryptographicOperations.ZeroMemory(_temporaryKey);
    }
}
