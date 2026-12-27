// Browser image preview is intentionally limited to still PNG/JPEG via a
// byte-buffer decoder. No Blob, object URL, fetch or persistent cache.
export async function drawV8StillImage(canvas, bytes, type, width, height, maxSide) {
    let decoder, frame;
    try {
        if (!(canvas instanceof HTMLCanvasElement) || !canvas.isConnected
            || !(bytes instanceof Uint8Array) || !bytes.length
            || (type !== "image/png" && type !== "image/jpeg")
            || !Number.isInteger(width) || !Number.isInteger(height) || width < 1 || height < 1
            || width * height > 64 * 1024 * 1024 || maxSide !== 1600
            || typeof ImageDecoder !== "function" || !await ImageDecoder.isTypeSupported(type))
            throw new Error("V8 image preview is unavailable.");
        decoder = new ImageDecoder({ data: bytes, type, preferAnimation: false });
        await decoder.tracks.ready;
        const track = decoder.tracks.selectedTrack;
        if (!track || track.animated || track.frameCount !== 1) throw new Error("V8 preview requires one still frame.");
        const result = await decoder.decode({ frameIndex: 0, completeFramesOnly: true });
        frame = result.image;
        const w = frame.displayWidth, h = frame.displayHeight;
        if (!result.complete || !((w === width && h === height) || (w === height && h === width))
            || frame.codedWidth * frame.codedHeight > Math.ceil(width / 64) * 64 * Math.ceil(height / 64) * 64
            || !canvas.isConnected)
            throw new Error("V8 image geometry changed.");
        const scale = Math.min(1, maxSide / Math.max(w, h));
        canvas.width = Math.max(1, Math.ceil(w * scale));
        canvas.height = Math.max(1, Math.ceil(h * scale));
        const ctx = canvas.getContext("2d");
        if (!ctx) throw new Error("V8 image canvas is unavailable.");
        ctx.drawImage(frame, 0, 0, canvas.width, canvas.height);
        return true;
    } catch (error) {
        if (canvas instanceof HTMLCanvasElement) { canvas.width = 0; canvas.height = 0; }
        throw error;
    } finally {
        try { frame?.close(); }
        finally {
            try { decoder?.close(); }
            finally { if (bytes instanceof Uint8Array) bytes.fill(0); }
        }
    }
}

export function clearV8StillImage(canvas) {
    if (canvas instanceof HTMLCanvasElement) { canvas.width = 0; canvas.height = 0; }
}
