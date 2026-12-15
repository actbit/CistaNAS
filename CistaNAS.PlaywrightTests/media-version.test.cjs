const assert = require('node:assert/strict');
const test = require('node:test');
const fs = require('node:fs');
const vm = require('node:vm');
const source = fs.readFileSync(require('node:path').join(__dirname, '../CistaNAS.Wasm/wwwroot/js/mediaHelper.js'), 'utf8');

function fixture(failRequest) {
    const seen = [];
    const appended = [];
    let decoder;
    let clearCount = 0;
    class MediaSource extends EventTarget {
        static isTypeSupported() { return true; }
        constructor() { super(); decoder = this; this.readyState = 'open'; }
        addSourceBuffer() {
            const buffer = new EventTarget();
            buffer.appendBuffer = bytes => {
                appended.push(...bytes);
                buffer.dispatchEvent(new Event('updateend'));
            };
            return buffer;
        }
        endOfStream() {}
    }
    const element = {
        isConnected: true, tagName: 'VIDEO', paused: false,
        set src(value) { decoder.dispatchEvent(new Event('sourceopen')); },
        removeAttribute() { clearCount++; }, load() {}, pause() {}
    };
    const window = {
        MediaSource, cistaE2ee: { decryptChunk: async data => data }
    };
    vm.runInNewContext(source, {
        window, document: { getElementById: () => element, documentElement: {} },
        MutationObserver: class { observe() {} },
        sessionStorage: { getItem: () => 'synthetic-session' },
        AbortController, DOMException, URL: { createObjectURL: () => 'blob:test', revokeObjectURL() {} },
        MediaSource, atob, btoa, setTimeout, clearTimeout,
        fetch: async (url, options) => {
            seen.push(options.headers['X-CistaNAS-Content-Generation']);
            const index = +url.split('/').at(-1);
            if (seen.length === failRequest)
                return { status: 409, ok: false, arrayBuffer() { assert.fail('Conflict body read as media'); } };
            return { status: 200, ok: true, headers: { get: () => '0' },
                arrayBuffer: async () => Uint8Array.of(index + 1).buffer };
        }
    });
    const options = { elementId: 'test', mimeType: 'video/mp4', apiUrl: 'http://test.invalid',
        fileId: 'file', volumeName: 'vol', expectedLength: 2, chunkCount: 2, chunkSize: 1,
        contentGeneration: '9007199254740993' };
    return { seen, appended, get cleared() { return clearCount; },
        run: override => window.cistaMedia.streamE2eeDirect({ ...options, ...override }) };
}

test('retains exact generation in both preview passes', async () => {
    const f = fixture();
    await f.run();
    assert.deepEqual(f.seen, Array(4).fill('9007199254740993'));
    assert.deepEqual(f.appended, [1, 2]);
});

test('conflict during validation never opens partial media', async () => {
    const f = fixture(2);
    await assert.rejects(f.run(), /File changed/);
    assert.deepEqual(f.appended, []);
    assert.equal(f.cleared, 1);
});

test('conflict after beginning playback drops the preview without appending replacement', async () => {
    const f = fixture(4);
    await assert.rejects(f.run(), /File changed/);
    assert.deepEqual(f.seen, Array(4).fill('9007199254740993'));
    assert.deepEqual(f.appended, [1]);
    assert.equal(f.cleared, 1);
});

test('missing generation fails without requesting bytes', async () => {
    const f = fixture();
    await assert.rejects(f.run({contentGeneration: undefined}), /Missing file version/);
    assert.deepEqual(f.seen, []);
});
