const assert = require('node:assert/strict');
const test = require('node:test');
const fs = require('node:fs');
const vm = require('node:vm');
const source = fs.readFileSync(require('node:path').join(__dirname, '../CistaNAS.Wasm/wwwroot/js/mediaHelper.js'), 'utf8');

function fixture(failRequest, changedSalt = false) {
    const seen = [];
    const reads = [];
    const appended = [];
    const salts = [];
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
        MediaSource, cistaE2ee: { decryptChunk: async (data, _key, index, salt) => {
            salts.push(salt);
            return index === 0 ? btoa(atob(data).slice(16)) : data;
        } }
    };
    vm.runInNewContext(source, {
        window, document: { getElementById: () => element, documentElement: {} },
        MutationObserver: class { observe() {} },
        sessionStorage: { getItem: () => assert.fail('Media must not read persistent authentication') },
        AbortController, DOMException, URL: { createObjectURL: () => 'blob:test', revokeObjectURL() {} },
        MediaSource, atob, btoa, setTimeout, clearTimeout,
        fetch: async (url, options) => {
            seen.push(options.headers['X-CistaNAS-Content-Generation']);
            const index = +url.split('/').at(-1);
            reads.push(index);
            if (seen.length === failRequest)
                return { status: 409, ok: false, arrayBuffer() { assert.fail('Conflict body read as media'); } };
            return { status: 200, ok: true, headers: { get: () => '0' },
                arrayBuffer: async () => index === 0
                    ? Uint8Array.of(...new Array(16).fill(changedSalt && seen.length > 2 ? 66 : 65), 1).buffer
                    : Uint8Array.of(index + 1).buffer };
        }
    });
    window.cistaMedia.setSession(1, 'synthetic-session');
    const options = { sessionVersion: 1, elementId: 'test', mimeType: 'video/mp4', apiUrl: 'http://test.invalid',
        fileId: 'file', volumeName: 'vol', expectedLength: 2, chunkCount: 2, chunkSize: 1,
        contentGeneration: '9007199254740993' };
    return { seen, reads, appended, salts, get cleared() { return clearCount; },
        setSession: (version, token) => window.cistaMedia.setSession(version, token),
        run: override => window.cistaMedia.streamE2eeDirect({ ...options, ...override }) };
}

test('fetches each chunk just once per independent pass at the exact generation', async () => {
    const f = fixture();
    await f.run();
    assert.deepEqual(f.seen, Array(4).fill('9007199254740993'));
    assert.deepEqual(f.reads, [0, 1, 0, 1]);
    assert.deepEqual(f.appended, [1, 2]);
    assert.deepEqual(f.salts, Array(4).fill(btoa("A".repeat(16))));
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

test('independent playback read also checks the validated file salt', async () => {
    const f = fixture(undefined, true);
    await assert.rejects(f.run(), /File changed/);
    assert.deepEqual(f.appended, []);
    assert.equal(f.seen.length, 3);
});
test('the same bearer in a new RAM generation rejects delayed old playback', async () => {
    const f = fixture();
    f.setSession(2, 'synthetic-session');
    f.setSession(1, 'old-session'); // a delayed publisher may not restore old auth
    await assert.rejects(f.run(), error => error.name === 'AbortError');
    assert.deepEqual(f.seen, []);
    await f.run({sessionVersion: 2});
    assert.deepEqual(f.appended, [1, 2]);
});