// Media previews own their requests, decoder buffers and object URLs until
// replaced or closed. E2EE preview uses MediaSource, never a plaintext Blob.
(() => {
    const previews = new WeakMap();
    const active = new Set();
    let session = { version: 0, token: null };

    function abortError() { return new DOMException("Preview cancelled", "AbortError"); }
    function clearElement(element) {
        if (element.tagName === "VIDEO" || element.tagName === "AUDIO") element.pause();
        element.removeAttribute("src");
        if (element.tagName === "VIDEO" || element.tagName === "AUDIO") element.load();
    }
    function stop(operation) {
        if (!operation || operation.controller.signal.aborted) return;
        operation.controller.abort();
        operation.token = null;
        active.delete(operation);
        if (previews.get(operation.element) === operation) {
            previews.delete(operation.element);
            clearElement(operation.element);
        }
        for (const url of operation.urls) URL.revokeObjectURL(url);
        operation.urls.clear();
    }
    function begin(element, expectedVersion = session.version) {
        if (expectedVersion !== session.version) throw abortError();
        stop(previews.get(element));
        const operation = {
            element, controller: new AbortController(), urls: new Set(),
            token: session.token, sessionVersion: session.version
        };
        previews.set(element, operation);
        active.add(operation);
        return operation;
    }
    function ensureCurrent(operation) {
        if (operation.controller.signal.aborted || !operation.element.isConnected
            || previews.get(operation.element) !== operation
            || session.version !== operation.sessionVersion || session.token !== operation.token) {
            stop(operation);
            throw abortError();
        }
    }
    function setObjectSource(operation, value) {
        ensureCurrent(operation);
        const url = URL.createObjectURL(value);
        operation.urls.add(url);
        operation.element.src = url;
    }
    function waitForEvent(target, success, failure, signal, start, timeout) {
        return new Promise((resolve, reject) => {
            let timer;
            const cleanup = () => {
                target.removeEventListener(success, onSuccess);
                target.removeEventListener(failure, onFailure);
                signal.removeEventListener("abort", onAbort);
                clearTimeout(timer);
            };
            const onSuccess = () => { cleanup(); resolve(); };
            const onFailure = () => { cleanup(); reject(new Error("Media decoder failed")); };
            const onAbort = () => { cleanup(); reject(abortError()); };
            target.addEventListener(success, onSuccess);
            target.addEventListener(failure, onFailure);
            signal.addEventListener("abort", onAbort, { once: true });
            if (signal.aborted) { onAbort(); return; }
            if (timeout) timer = setTimeout(() => { cleanup(); reject(new Error("MediaSource sourceopen timeout")); }, timeout);
            try { if (start) start(); } catch (error) { cleanup(); reject(error); }
        });
    }
    function base64ToUint8(base64) {
        const binary = atob(base64);
        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
        return bytes;
    }
    function streamingMimeType(mimeType) {
        if (!/^(audio|video)\//.test(mimeType) || typeof window.MediaSource?.isTypeSupported !== "function")
            return null;
        const codecsMap = {
            "video/mp4": ['video/mp4; codecs="avc1.42E01E,mp4a.40.2"', 'video/mp4; codecs="avc1.42E01E"', 'video/mp4; codecs="mp4a.40.2"', "video/mp4"],
            "video/webm": ['video/webm; codecs="vp8,vorbis"', 'video/webm; codecs="vp9,opus"', "video/webm"],
            "audio/webm": ['audio/webm; codecs="opus"', "audio/webm"]
        };
        return (codecsMap[mimeType] || [mimeType]).find(type => MediaSource.isTypeSupported(type)) ?? null;
    }

    function requireStreamingMimeType(mimeType) {
        const supported = streamingMimeType(mimeType);
        if (!supported)
            throw new Error("この形式はWeb版でE2EEプレビューできません。クライアントアプリで開いてください。");
        return supported;
    }

    async function stream(operation, mimeType, getNextChunk, onProgress) {
        try {
            ensureCurrent(operation);
            const mseMime = requireStreamingMimeType(mimeType);
            const source = new MediaSource();
            await waitForEvent(source, "sourceopen", "error", operation.controller.signal,
                () => setObjectSource(operation, source), 5000);
            ensureCurrent(operation);
            const buffer = source.addSourceBuffer(mseMime);
            buffer.mode = "segments";
            let index = 0;
            while (true) {
                ensureCurrent(operation);
                const chunk = await getNextChunk();
                ensureCurrent(operation);
                if (chunk === null) break;
                const bytes = base64ToUint8(chunk);
                try {
                    if (buffer.updating)
                        await waitForEvent(buffer, "updateend", "error", operation.controller.signal);
                    ensureCurrent(operation);
                    await waitForEvent(buffer, "updateend", "error", operation.controller.signal,
                        () => buffer.appendBuffer(bytes));
                    ensureCurrent(operation);
                } finally { bytes.fill(0); }
                index++;
                if (onProgress) onProgress(index, -1);
                if (index === 1 && operation.element.paused) {
                    try { operation.element.play().catch(() => {}); } catch { }
                    ensureCurrent(operation);
                }
            }
            if (source.readyState === "open") source.endOfStream();
        } catch (error) {
            stop(operation);
            throw error;
        }
    }

    // Blazor may remove a player before its pending JS interop call completes.
    new MutationObserver(() => {
        for (const operation of active)
            if (!operation.element.isConnected) stop(operation);
    }).observe(document.documentElement, { childList: true, subtree: true });

    window.cistaMedia = {
        setSession(version, token) {
            if (!Number.isSafeInteger(version) || version < 0 || (token !== null && typeof token !== "string")) throw new Error("Invalid media session");
            if (version < session.version) return;
            if (version === session.version && token === session.token) return;
            if (version === session.version) throw new Error("Media session generation reused");
            session = { version, token };
            for (const operation of active) { try { stop(operation); } catch { } }
        },
        supportsE2eePreview(mimeType) { return streamingMimeType(mimeType) !== null; },
        revokeBlobUrl(url) { if (url?.startsWith("blob:")) URL.revokeObjectURL(url); },
        stop(elementId) {
            for (const operation of active)
                if (operation.element.id === elementId) stop(operation);
        },
        stopAll() { for (const operation of active) stop(operation); },
        async getStreamUrl(apiBase, volumeName, fileName, jwtToken, signal) {
            const response = await fetch(apiBase + "/api/v1/stream/token", {
                method: "POST", signal, cache: "no-store",
                headers: { "Authorization": "Bearer " + jwtToken, "Content-Type": "application/json" },
                body: JSON.stringify({ volumeName, fileName })
            });
            if (!response.ok) throw new Error("stream token failed: " + response.status);
            const data = await response.json();
            return apiBase + "/api/v1/stream/" + encodeURIComponent(volumeName) + "/"
                + encodeURIComponent(fileName) + "?token=" + encodeURIComponent(data.token);
        },
        async setStreamUrl(elementId, apiBase, volumeName, fileName, sessionVersion) {
            const element = document.getElementById(elementId);
            if (!element) throw abortError();
            const operation = begin(element, sessionVersion);
            try {
                if (!operation.token) throw new Error("ログインしてください。");
                const url = await this.getStreamUrl(apiBase, volumeName, fileName,
                    operation.token, operation.controller.signal);
                ensureCurrent(operation);
                element.src = url;
                if (element.tagName === "VIDEO" || element.tagName === "AUDIO") element.load();
            } catch (error) { stop(operation); throw error; }
        },
        async streamE2ee(element, mimeType, getNextChunk, onProgress) {
            return await stream(begin(element), mimeType, getNextChunk, onProgress);
        },
        async streamClient(elementId, mimeType, reader, sessionVersion) {
            const element = document.getElementById(elementId);
            if (!element) throw abortError();
            return await stream(begin(element, sessionVersion), mimeType, () => reader.invokeMethodAsync("ReadNext"));
        },
        async streamE2eeDirect(options) {
            const element = document.getElementById(options.elementId);
            if (!element) throw abortError();
            const operation = begin(element, options.sessionVersion);
            let index = 0;
            let remaining = Number(options.expectedLength);
            const chunkSize = Number(options.chunkSize);
            const generation = options.contentGeneration;
            let fileSaltBase64;
            const getNextChunk = async () => {
                ensureCurrent(operation);
                if (options.jwtToken && options.jwtToken !== operation.token) throw abortError();
                if (!operation.token) throw new Error("ログインしてください。");
                if (index >= options.chunkCount) return null;
                const response = await fetch(options.apiUrl + "/api/v1/e2ee/" + encodeURIComponent(options.volumeName)
                    + "/download-chunk/" + encodeURIComponent(options.fileId) + "/" + index, {
                    signal: operation.controller.signal, cache: "no-store",
                    headers: { "Authorization": "Bearer " + operation.token,
                         "X-CistaNAS-Content-Generation": generation }
                });
                ensureCurrent(operation);
                if (response.status === 409) throw new Error("File changed during preview. Reopen it to continue.");
                if (!response.ok) throw new Error("chunk download failed: " + response.status + " idx=" + index);
                const encrypted = new Uint8Array(await response.arrayBuffer());
                ensureCurrent(operation);
                const revision = Number(response.headers.get("X-Chunk-Revision") || "0");
                if (!Number.isSafeInteger(revision) || revision < 0) throw new Error("Invalid chunk revision");
                let binary = "";
                try {
                    for (const byte of encrypted) binary += String.fromCharCode(byte);
                    if (index === 0) {
                        // The first 16 bytes of v1 chunk 0 are the file salt.
                        if (encrypted.length < 16) throw new Error("Missing file salt.");
                        const salt = btoa(binary.slice(0, 16));
                        if (fileSaltBase64 !== undefined && fileSaltBase64 !== salt)
                            throw new Error("File changed during preview. Reopen it to continue.");
                        fileSaltBase64 = salt;
                    }
                } finally { encrypted.fill(0); }
                const plaintext = await window.cistaE2ee.decryptChunk(btoa(binary), options.masterKeyHandle,
                    index, fileSaltBase64, revision);
                ensureCurrent(operation);
                const padding = plaintext.endsWith("==") ? 2 : plaintext.endsWith("=") ? 1 : 0;
                const plainLength = (plaintext.length * 3) / 4 - padding;
                const expectedChunkLength = Math.min(chunkSize,
                    Number(options.expectedLength) - index * chunkSize);
                if (expectedChunkLength < 0 || plainLength !== expectedChunkLength)
                    throw new Error("preview chunk length mismatch");
                remaining -= plainLength;
                if (remaining < 0 || (index === options.chunkCount - 1 && remaining !== 0))
                    throw new Error("preview file length mismatch");
                index++;
                try { options.dotNetRef?.invokeMethod("OnProgress", index); } catch { }
                return plaintext;
            };
            try {
                if (typeof generation !== "string" || !/^(0|[1-9][0-9]*)$/.test(generation))
                    throw new Error("Missing file version for preview.");
                requireStreamingMimeType(options.mimeType);
                // Validate every chunk before attaching a MediaSource to the element.
                for (let i = 0; i < options.chunkCount; i++) {
                    const chunk = await getNextChunk();
                    if (chunk === null) throw new Error("preview ended before all chunks were verified");
                }
                if (await getNextChunk() !== null) throw new Error("preview returned too many chunks");
                index = 0;
                remaining = Number(options.expectedLength);
                return await stream(operation, options.mimeType, getNextChunk);
            } catch (error) {
                stop(operation);
                throw error;
            }
        }
    };
})();
