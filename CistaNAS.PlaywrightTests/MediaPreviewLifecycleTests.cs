using Microsoft.Playwright;

namespace CistaNAS.PlaywrightTests;

[Collection("Playwright")]
public sealed class MediaPreviewLifecycleTests(PlaywrightWebAppFixture fixture)
{
    [Theory]
    [InlineData("close")]
    [InlineData("remove")]
    [InlineData("logout")]
    [InlineData("replace")]
    public async Task PendingChunk_CannotRestoreClosedOrSupersededPreview(string action)
    {
        await using var context = await fixture.CreateAnonymousContextAsync();
        var page = await context.NewPageAsync();
        await fixture.AuthenticateAndNavigateAsync(page, fixture.BaseUrl + "/volumes");
        await page.WaitForFunctionAsync("() => !!window.cistaMedia");
        bool safe = await page.EvaluateAsync<bool>("""
            async action => {
                window.MediaSource = class extends EventTarget {
                    static isTypeSupported() { return true; }
                    constructor() {
                        super();
                        this.readyState = 'open';
                        setTimeout(() => this.dispatchEvent(new Event('sourceopen')), 0);
                    }
                    addSourceBuffer() { return { mode: '' }; }
                    endOfStream() { this.readyState = 'ended'; }
                };
                const element = document.createElement('video');
                element.load = () => {};
                const create = URL.createObjectURL;
                URL.createObjectURL = source => {
                    if (!(source instanceof MediaSource)) throw new Error('unexpected Blob');
                    return 'blob:replacement-media';
                };
                element.id = 'lifecycle-media';
                document.body.appendChild(element);
                const originalFetch = window.fetch;
                const originalDecrypt = window.cistaE2ee.decryptChunk;
                let release, started;
                const pending = new Promise(resolve => release = resolve);
                const entered = new Promise(resolve => started = resolve);
                let fetches = 0, decryptions = 0, requestedGeneration;
                window.fetch = async (url, options) => {
                    // Only intercept this fixture's media request. The authenticated
                    // page can independently issue ordinary background requests.
                    if (typeof url !== 'string' || !url.startsWith(location.origin + '/api/v1/e2ee/v/download-chunk/f/'))
                        return originalFetch.call(window, url, options);
                    fetches++;
                    requestedGeneration = options.headers["X-CistaNAS-Content-Generation"];
                    started();
                    await pending; // Deliberately ignore AbortSignal.
                    return new Response(new Uint8Array(33), { status: 200 });
                };
                window.cistaE2ee.decryptChunk = async () => { decryptions++; return btoa('old'); };
                const stream = window.cistaMedia.streamE2eeDirect({
                    elementId: element.id, mimeType: 'video/mp4', apiUrl: location.origin,
                    jwtToken: "", sessionVersion: 1, volumeName: 'v', fileId: 'f',
                    chunkCount: 2, expectedLength: 6, chunkSize: 3, contentGeneration: '9007199254740993', masterKeyHandle: 'key'
                }).then(() => null, error => error.name);
                let replacementUrl = null;
                try {
                    await entered;
                    if (action === 'close') {
                        if (!window.cistaMedia.stop) return false;
                        window.cistaMedia.stop(element.id);
                    }
                    if (action === 'remove') {
                        element.remove();
                        await new Promise(resolve => setTimeout(resolve, 0));
                    }
                    if (action === 'logout') window.cistaMedia.setSession(2, null);
                    if (action === 'replace') {
                        await window.cistaMedia.streamE2ee(element, 'video/mp4', async () => null);
                        replacementUrl = element.getAttribute('src');
                    }
                    release();
                    await stream;
                    const valid = fetches === 1 && decryptions === 0 && requestedGeneration === "9007199254740993"
                        && (action === 'replace' ? replacementUrl === 'blob:replacement-media'
                            && element.getAttribute('src') === replacementUrl
                            : !element.hasAttribute('src'));
                    if (!valid) throw new Error('preview invariant: ' + JSON.stringify({
                        fetches, decryptions, correctGeneration: requestedGeneration === "9007199254740993",
                        replacementInstalled: replacementUrl === 'blob:replacement-media',
                        replacementStillInstalled: element.getAttribute('src') === replacementUrl,
                        hasSource: element.hasAttribute('src')
                    }));
                    return true;
                } finally {
                    release();
                    await stream;
                    window.cistaMedia.stop?.(element.id);
                    element.remove();
                    URL.createObjectURL = create;
                    window.fetch = originalFetch;
                    window.cistaE2ee.decryptChunk = originalDecrypt;
                }
            }
            """, action).WaitAsync(TimeSpan.FromSeconds(15));
        Assert.True(safe, $"The {action} action allowed stale media reads or publication.");
    }

    [Theory]
    [InlineData("image/png", "available")]
    [InlineData("video/mp4", "unsupported")]
    [InlineData("video/mp4", "absent")]
    public async Task UnsupportedE2eePreview_DoesNotReadOrCreateObjectUrl(string mimeType, string support)
    {
        await using var context = await fixture.CreateAnonymousContextAsync();
        var page = await context.NewPageAsync();
        await fixture.AuthenticateAndNavigateAsync(page, fixture.BaseUrl + "/volumes");
        await page.WaitForFunctionAsync("() => !!window.cistaMedia");
        bool rejected = await page.EvaluateAsync<bool>("""
            async ({ mimeType, support }) => {
                window.MediaSource = support === 'absent'
                    ? undefined : { isTypeSupported: () => support === 'available' };
                const element = document.createElement('video');
                element.id = 'no-blob-media';
                document.body.appendChild(element);
                const create = URL.createObjectURL, fetchOriginal = window.fetch;
                let urls = 0, reads = 0;
                URL.createObjectURL = () => { urls++; throw new Error('unexpected URL'); };
                window.fetch = async () => { reads++; throw new Error('unexpected fetch'); };
                const read = async () => { reads++; return null; };
                const reject = task => task.then(() => false,
                    error => error.message.includes('クライアントアプリ'));
                try {
                    const media = window.cistaMedia;
                    const client = await reject(media.streamClient(element.id, mimeType,
                        { invokeMethodAsync: read }));
                    const direct = await reject(media.streamE2eeDirect({
                        elementId: element.id, mimeType, chunkCount: 1, contentGeneration: '7'
                    }));
                    const generic = await reject(media.streamE2ee(element, mimeType, read));
                    return !media.supportsE2eePreview(mimeType) && client && direct && generic
                        && urls === 0 && reads === 0 && !element.hasAttribute('src');
                } finally {
                    window.cistaMedia.stop(element.id);
                    URL.createObjectURL = create;
                    window.fetch = fetchOriginal;
                    element.remove();
                }
            }
            """, new { mimeType, support }).WaitAsync(TimeSpan.FromSeconds(15));
        Assert.True(rejected, "An unsupported preview attempted to read or create a plaintext preview.");
    }

    [Fact]
    public async Task FailedMediaSourceInitialization_ReleasesItsObjectUrl()
    {
        await using var context = await fixture.CreateAnonymousContextAsync();
        var page = await context.NewPageAsync();
        await fixture.AuthenticateAndNavigateAsync(page, fixture.BaseUrl + "/volumes");
        await page.WaitForFunctionAsync("() => !!window.cistaMedia");
        bool released = await page.EvaluateAsync<bool>("""
            async () => {
                window.MediaSource = class extends EventTarget {
                    static isTypeSupported() { return true; }
                    constructor() { super(); setTimeout(() => this.dispatchEvent(new Event('sourceopen')), 0); }
                    addSourceBuffer() { throw new Error('decoder initialization failed'); }
                };
                const element = document.createElement('video');
                element.id = 'failed-media';
                document.body.appendChild(element);
                const create = URL.createObjectURL, revoke = URL.revokeObjectURL;
                let revoked = false;
                URL.createObjectURL = () => 'blob:failed-media';
                URL.revokeObjectURL = url => { if (url === 'blob:failed-media') revoked = true; };
                try {
                    await window.cistaMedia.streamE2ee(element, 'video/mp4', async () => null).catch(() => {});
                    return revoked && !element.hasAttribute('src');
                } finally {
                    URL.createObjectURL = create;
                    URL.revokeObjectURL = revoke;
                    element.remove();
                }
            }
            """).WaitAsync(TimeSpan.FromSeconds(15));
        Assert.True(released, "Failed MediaSource initialization retained an object URL.");
    }

    [Theory]
    [InlineData("sourceopen")]
    [InlineData("append")]
    [InlineData("complete")]
    [InlineData("playpending")]
    public async Task DecoderCompletionOrCancellation_CleansListenersAndPlaintext(string stage)
    {
        await using var context = await fixture.CreateAnonymousContextAsync();
        var page = await context.NewPageAsync();
        await fixture.AuthenticateAndNavigateAsync(page, fixture.BaseUrl + "/volumes");
        await page.WaitForFunctionAsync("() => !!window.cistaMedia");
        bool cleaned = await page.EvaluateAsync<bool>("""
            async stage => {
                let source, buffer, reached;
                const entered = new Promise(resolve => reached = resolve);
                const targets = [], plaintext = [];
                class TrackedTarget extends EventTarget {
                    constructor() { super(); this.listeners = new Map(); targets.push(this); }
                    addEventListener(type, listener, options) {
                        if (!this.listeners.has(type)) this.listeners.set(type, new Set());
                        this.listeners.get(type).add(listener);
                        super.addEventListener(type, listener, options);
                    }
                    removeEventListener(type, listener) {
                        this.listeners.get(type)?.delete(listener);
                        super.removeEventListener(type, listener);
                    }
                }
                window.MediaSource = class extends TrackedTarget {
                    static isTypeSupported() { return true; }
                    constructor() {
                        super(); source = this; this.readyState = 'open';
                        setTimeout(() => {
                            if (stage === 'sourceopen') reached();
                            else this.dispatchEvent(new Event('sourceopen'));
                        }, 0);
                    }
                    addSourceBuffer() {
                        buffer = new TrackedTarget();
                        buffer.appendBuffer = bytes => {
                            plaintext.push(bytes);
                            if (stage === 'append') reached();
                            else setTimeout(() => buffer.dispatchEvent(new Event('updateend')), 0);
                        };
                        return buffer;
                    }
                    endOfStream() { this.readyState = 'ended'; }
                };
                const element = document.createElement('video');
                element.id = 'decoder-media';
                element.play = () => stage === 'playpending' ? new Promise(() => {}) : Promise.resolve();
                element.load = () => {};
                document.body.appendChild(element);
                const create = URL.createObjectURL, revoke = URL.revokeObjectURL;
                let revoked = false;
                URL.createObjectURL = () => 'blob:decoder-media';
                URL.revokeObjectURL = url => { if (url === 'blob:decoder-media') revoked = true; };
                let index = 0;
                const running = window.cistaMedia.streamE2ee(element, 'video/mp4', async () =>
                    index++ < 3 ? btoa('plaintext') : null).then(() => null, error => error.name);
                try {
                    if (stage !== 'complete' && stage !== 'playpending') {
                        await entered;
                        window.cistaMedia.stop(element.id);
                    }
                    const error = await running;
                    window.cistaMedia.stop(element.id);
                    return (stage === 'complete' || stage === 'playpending'
                        ? error === null && plaintext.length === 3 : error === 'AbortError')
                        && plaintext.every(bytes => bytes.every(value => value === 0))
                        && targets.every(target => [...target.listeners.values()].every(set => set.size === 0))
                        && revoked && !element.hasAttribute('src');
                } finally {
                    window.cistaMedia.stop?.(element.id);
                    URL.createObjectURL = create;
                    URL.revokeObjectURL = revoke;
                    element.remove();
                }
            }
            """, stage).WaitAsync(TimeSpan.FromSeconds(15));
        Assert.True(cleaned, $"Decoder {stage} retained listeners, URLs or plaintext buffers.");
    }
}

public partial class E2eeBrowserTests
{
    [Fact]
    public async Task EncryptedImagePreview_RecommendsClientWithoutFetchingContent()
    {
        string volume = await CreateE2eeVolumeAsync();
        await using var context = await fixture.CreateAnonymousContextAsync();
        var page = await context.NewPageAsync();
        await fixture.AuthenticateAndNavigateAsync(page, $"{fixture.BaseUrl}/files/{volume}");
        await page.Locator("#file-volume-password").FillAsync(PlaywrightWebAppFixture.Password);
        await page.Locator("#file-volume-password").PressAsync("Tab");
        await page.GetByRole(AriaRole.Button, new() { Name = "ロック解除", Exact = true }).ClickAsync();
        await page.WaitForFunctionAsync("() => document.body.textContent.includes('クライアント側暗号化有効')");
        await page.SetInputFilesAsync("input[type=file]", new FilePayload
        {
            Name = "preview.png", MimeType = "image/png",
            Buffer = Convert.FromBase64String("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jRZkAAAAASUVORK5CYII=")
        });
        await page.GetByRole(AriaRole.Button, new() { Name = "プレビュー", Exact = true }).WaitForAsync();
        int reads = 0;
        page.Request += (_, request) =>
        {
            if (request.Url.Contains("/download-chunk/", StringComparison.Ordinal))
                Interlocked.Increment(ref reads);
        };
        await page.GetByRole(AriaRole.Button, new() { Name = "プレビュー", Exact = true }).ClickAsync();
        await page.GetByText("この形式はWeb版でE2EEプレビューできません。クライアントアプリで開いてください。",
            new() { Exact = false }).WaitForAsync();
        Assert.Equal(0, Volatile.Read(ref reads));
        Assert.Equal(0, await page.Locator(".media-preview").CountAsync());
    }
}
