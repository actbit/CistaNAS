// Explicit user-selected export only. Handles and writable streams are never
// persisted. A native writable stream publishes only on close; cancellation
// aborts the unfinished stream. No OPFS or invisible file cache is used.
const saves = new Map();
const blockLimit = 64 * 1024;
const browserDownloadLimit = 32 * 1024 * 1024;

function validName(name) {
    return typeof name === "string" && name.length > 0 && name.length <= 255
        && name !== "." && name !== ".." && !/[\/\\:\x00-\x1f]/u.test(name);
}
function current(id) {
    const s = saves.get(id);
    if (!s) throw new Error("V8 explicit save is unavailable.");
    return s;
}
export function supportsNativeV8Save() {
    return isSecureContext && typeof window.showSaveFilePicker === "function";
}
export async function pickV8Save(name) {
    if (!supportsNativeV8Save() || !validName(name)) throw new Error("Native save picker unavailable.");
    let handle;
    try { handle = await window.showSaveFilePicker({ suggestedName: name }); }
    catch (error) { if (error?.name === "AbortError") return null; throw error; }
    const id = crypto.randomUUID();
    saves.set(id, { handle, stream: null, snapshot: null, length: null, offset: 0, closeStarted: false });
    return id;
}
export async function startV8Save(id, length) {
    const s = current(id);
    if (s.stream || s.length !== null || !Number.isSafeInteger(length) || length < 0)
        throw new Error("Invalid V8 save length.");
    s.stream = await s.handle.createWritable({ keepExistingData: false });
    s.length = length;
}
export async function writeV8Save(id, offset, bytes, count) {
    try {
        const s = current(id);
        if (!s.stream || s.closeStarted || offset !== s.offset || !(bytes instanceof Uint8Array)
            || !Number.isSafeInteger(count) || count <= 0 || count > blockLimit
            || count > bytes.length || count > s.length - s.offset)
            throw new Error("V8 explicit save block is outside its exact range.");
        await s.stream.write(bytes.subarray(0, count));
        s.offset += count;
    } finally { if (bytes instanceof Uint8Array) bytes.fill(0); }
}
export async function commitV8Save(id) {
    const s = current(id);
    if (!s.stream || s.closeStarted || s.offset !== s.length) throw new Error("V8 save is incomplete.");
    s.closeStarted = true;
    await s.stream.close();
    s.stream = null;
    s.snapshot = await s.handle.getFile();
    if (s.snapshot.size !== s.length) throw new Error("V8 save size readback mismatch.");
}
export async function readBackV8Save(id, offset, count) {
    const s = current(id);
    if (!s.closeStarted || !s.snapshot || !Number.isSafeInteger(offset) || offset < 0
        || !Number.isSafeInteger(count) || count <= 0 || count > blockLimit || count > s.length - offset)
        throw new Error("V8 readback range invalid.");
    const bytes = new Uint8Array(await s.snapshot.slice(offset, offset + count).arrayBuffer());
    if (bytes.length !== count) { bytes.fill(0); throw new Error("V8 readback length mismatch."); }
    return bytes;
}
export async function releaseV8Save(id) {
    const s = saves.get(id);
    if (!s) return true;
    saves.delete(id);
    try {
        if (s.stream) await s.stream.abort();
        return true;
    } catch { return false; }
}
export async function releaseAllV8Saves() {
    await Promise.all(Array.from(saves.keys(), id => releaseV8Save(id)));
}
export function downloadV8VerifiedBytes(name, bytes) {
    try {
        if (!validName(name) || !(bytes instanceof Uint8Array) || bytes.length > browserDownloadLimit)
            throw new Error("V8 browser download is outside its bounded range.");
        // Only after an explicit download click and full independent body
        // authentication. This is an actual user download, not a viewer cache.
        const blob = new Blob([bytes], { type: "application/octet-stream" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        try {
            a.href = url;
            a.download = name;
            document.body.appendChild(a);
            a.click();
        } finally {
            a.remove();
            setTimeout(() => URL.revokeObjectURL(url), 30000);
        }
        return true;
    } finally { if (bytes instanceof Uint8Array) bytes.fill(0); }
}
