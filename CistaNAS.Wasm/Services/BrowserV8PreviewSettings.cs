using CistaNAS.Shared.Media;
using Microsoft.JSInterop;

namespace CistaNAS.Wasm.Services;

/// <summary>Only nonsecret UI limits are stored in browser localStorage.
/// Decrypted names, contents, keys and passwords are never saved here.</summary>
public sealed class BrowserV8PreviewSettings(IJSRuntime js)
{
    private const string StorageKey = "cista_v8_preview_limits";
    private Task? _load;
    public BufferedPreviewBudget Budget { get; } = new(BufferedPreviewLimits.MobileDefault);
    public Task LoadAsync() => _load ??= LoadCoreAsync();

    private async Task LoadCoreAsync()
    {
        try
        {
            string? json = await js.InvokeAsync<string?>("localStorage.getItem", StorageKey);
            Budget.SetLimits(BufferedPreviewLimits.Load(json, BufferedPreviewLimits.MobileDefault));
        }
        catch (JSException) { /* default limits still apply */ }
    }

    public async Task SaveAsync(BufferedPreviewLimits limits, CancellationToken ct)
    {
        string json = limits.Serialize();
        await js.InvokeVoidAsync("localStorage.setItem", ct, StorageKey, json);
        ct.ThrowIfCancellationRequested();
        Budget.SetLimits(limits);
    }
}
