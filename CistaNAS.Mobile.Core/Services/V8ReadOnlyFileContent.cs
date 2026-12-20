using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Mobile.Core.Services;

/// <summary>Read-only Android inline preview over an already verified V8 handle.
/// This does not resolve any path or choose a communication mode on its own.</summary>
internal sealed class V8ReadOnlyFileContent(string name, V8PinnedFileReader reader)
    : ReadOnlyFileContent(name, reader.Length, reader.Cancellation, stageUntilCurrent: true)
{
    protected override ValueTask<int> ReadCoreAsync(long offset, Memory<byte> destination, CancellationToken ct)
        => reader.ReadAsync(offset, destination, ct);

    protected override void CloseReadSource() => reader.Dispose();
}
