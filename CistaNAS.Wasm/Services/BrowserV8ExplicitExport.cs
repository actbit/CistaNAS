using Microsoft.JSInterop;
using CistaNAS.Shared.Crypto.V8;
using Org.BouncyCastle.Crypto.Digests;
using System.Security.Cryptography;

namespace CistaNAS.Wasm.Services;

/// <summary>Only an explicit user save may open the browser's file writer or
/// create a download. No target path, authorizations or plaintext persisted.</summary>
public sealed class BrowserV8ExplicitExport(IJSRuntime js) : IAsyncDisposable
{
    public const int BlockBytes = 64 * 1024;
    public const int BufferedDownloadBytes = 32 * 1024 * 1024;
    private Task<IJSObjectReference>? _module;
    private int _active;
    // Serialize exports even if logout cancels an old UI instance while its
    // native write/chooser is still settling.
    internal bool TryEnter() => Interlocked.CompareExchange(ref _active, 1, 0) == 0;
    internal void Exit() => Interlocked.Exchange(ref _active, 0);

    private Task<IJSObjectReference> ModuleAsync()
        => _module ??= js.InvokeAsync<IJSObjectReference>("import", "./js/v8ExplicitSave.js").AsTask();

    internal async Task<bool> NativeAvailableAsync()
    {
        try { return await (await ModuleAsync()).InvokeAsync<bool>("supportsNativeV8Save"); }
        catch (JSException) { return false; }
    }

    internal async Task<string?> PickAsync(string name)
        => await (await ModuleAsync()).InvokeAsync<string?>("pickV8Save", name);

    internal async Task StartAsync(string id, long length)
        => await (await ModuleAsync()).InvokeVoidAsync("startV8Save", id, length);

    internal async Task WriteAsync(string id, long offset, byte[] buffer, int count)
        => await (await ModuleAsync()).InvokeVoidAsync("writeV8Save", id, offset, buffer, count);

    internal async Task CommitAsync(string id)
        => await (await ModuleAsync()).InvokeVoidAsync("commitV8Save", id);

    internal async Task<byte[]> ReadBackAsync(string id, long offset, int count)
        => await (await ModuleAsync()).InvokeAsync<byte[]>("readBackV8Save", id, offset, count);

    internal async Task<bool> ReleaseAsync(string id)
    {
        try { return await (await ModuleAsync()).InvokeAsync<bool>("releaseV8Save", id); }
        catch (Exception ex) when (ex is JSException or OperationCanceledException or InvalidOperationException) { return false; }
    }

    internal async Task<bool> DownloadAsync(string name, byte[] bytes)
        => await (await ModuleAsync()).InvokeAsync<bool>("downloadV8VerifiedBytes", name, bytes);

    internal enum Completion { VerifiedNative, DownloadRequested, LimitExceeded }
    internal sealed class CommitUncertainException(Exception inner)
        : IOException("The explicit save may be committed; readback is not confirmed.", inner);

    internal async Task<Completion> SaveVerifiedReaderAsync(V8PinnedFileReader reader, string name,
        string? sink, Action requireCurrent, CancellationToken stop)
    {
        byte[] bytes = [], expectedSha = [], actualSha = [];
        Sha256Digest? hash = null, readHash = null;
        bool commitStarted = false;
        try
        {
            requireCurrent();
            if (sink is null)
            {
                if (reader.Length > BufferedDownloadBytes) return Completion.LimitExceeded;
                bytes = new byte[checked((int)reader.Length)];
                for (int offset = 0; offset < bytes.Length;)
                {
                    requireCurrent();
                    int count = await reader.ReadAsync(offset, bytes.AsMemory(offset), stop);
                    if (count <= 0) throw new InvalidDataException();
                    offset += count;
                }
                requireCurrent();
                if (!await DownloadAsync(name, bytes)) throw new IOException();
                return Completion.DownloadRequested;
            }
            await StartAsync(sink, reader.Length);
            bytes = new byte[BlockBytes];
            hash = new Sha256Digest();
            for (long offset = 0; offset < reader.Length;)
            {
                requireCurrent();
                int count = await reader.ReadAsync(offset, bytes.AsMemory(0, (int)Math.Min(bytes.Length, reader.Length - offset)), stop);
                if (count <= 0) throw new InvalidDataException();
                hash.BlockUpdate(bytes, 0, count);
                requireCurrent();
                await WriteAsync(sink, offset, bytes, count);
                CryptographicOperations.ZeroMemory(bytes);
                offset += count;
            }
            expectedSha = new byte[32];
            hash.DoFinal(expectedSha, 0);
            requireCurrent();
            commitStarted = true;
            await CommitAsync(sink);
            readHash = new Sha256Digest();
            for (long offset = 0; offset < reader.Length;)
            {
                requireCurrent();
                int count = (int)Math.Min(BlockBytes, reader.Length - offset);
                byte[] back = await ReadBackAsync(sink, offset, count);
                try
                {
                    if (back.Length != count) throw new InvalidDataException();
                    readHash.BlockUpdate(back, 0, count);
                }
                finally { CryptographicOperations.ZeroMemory(back); }
                offset += count;
            }
            actualSha = new byte[32];
            readHash.DoFinal(actualSha, 0);
            if (!CryptographicOperations.FixedTimeEquals(expectedSha, actualSha)) throw new InvalidDataException();
            return Completion.VerifiedNative;
        }
        catch (Exception ex) when (commitStarted) { throw new CommitUncertainException(ex); }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
            CryptographicOperations.ZeroMemory(expectedSha);
            CryptographicOperations.ZeroMemory(actualSha);
            hash?.Reset();
            readHash?.Reset();
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_module is { IsCompletedSuccessfully: true })
        {
            var module = await _module;
            try { await module.InvokeVoidAsync("releaseAllV8Saves"); }
            catch (JSException) { }
            await module.DisposeAsync();
        }
    }
}
