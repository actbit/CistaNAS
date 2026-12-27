using Microsoft.JSInterop;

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
