// CistaNAS E2EE — Web Crypto API によるクライアント側暗号化モジュール
// Blazor から JSInterop 経由で呼び出される
// 鍵は JS 側の Map にキャッシュし、文字列ハンドルで参照する

const FILE_SALT_SIZE = 16;
const GCM_NONCE_SIZE = 12;
const GCM_TAG_SIZE = 16;
const CHUNK_OVERHEAD = GCM_NONCE_SIZE + GCM_TAG_SIZE;

// 鍵ハンドルマネージャー
const _keys = new Map();
let _nextId = 1;

function storeKey(cryptoKey) {
    const id = "key_" + (_nextId++);
    _keys.set(id, cryptoKey);
    return id;
}

function getKey(handle) {
    const k = _keys.get(handle);
    if (!k) throw new Error("Invalid key handle: " + handle);
    return k;
}

function removeKey(handle) {
    _keys.delete(handle);
}

// ---- KDF ----

// KDF パラメータを正規化する。
// - 数値が渡された場合はレガシー PBKDF2 単段（既存データ互換）
// - オブジェクト { algorithm, iterations, memoryKiB, timeCost, parallelism } を受け取る。
//   algorithm === "argon2id" は合成 KDF:
//     KEK = PBKDF2-SHA256( Argon2id(password, salt, t, m, p), salt, iterations, 32 )
//   algorithm === "argon2id-raw" は Argon2id 単独（PBKDF2 後段なし）:
//     KEK = Argon2id(password, salt, t, m, p)
//   （.NET 側 KeyDerivation.DeriveKek / hash-wasm と同一規約。RFC 9106 ベクトルで相互運性検証済み）
function normalizeKdf(kdf) {
    if (typeof kdf === "number") {
        return { algorithm: "pbkdf2-sha256", iterations: kdf, memoryKiB: 0, timeCost: 0, parallelism: 0 };
    }
    const spec = kdf || {};
    return {
        algorithm: spec.algorithm || "pbkdf2-sha256",
        iterations: spec.iterations || 0,
        memoryKiB: spec.memoryKiB || 0,
        timeCost: spec.timeCost || 0,
        parallelism: spec.parallelism || 0,
    };
}

async function pbkdf2Bits(passwordBytes, salt, iterations) {
    if (!iterations || iterations < 1) throw new Error("PBKDF2 反復数が不正です。");
    const keyMaterial = await crypto.subtle.importKey(
        "raw", passwordBytes, "PBKDF2", false, ["deriveBits"]);
    return new Uint8Array(await crypto.subtle.deriveBits(
        { name: "PBKDF2", salt, iterations, hash: "SHA-256" }, keyMaterial, 256));
}

// Argon2id (RFC 9106)。hash-wasm (wwwroot/js/argon2.umd.min.js, index.html で読み込み) を使用。
// メモリ困難性により GPU/ASIC での総当たり攻撃を困難にする。
async function argon2idBits(passwordBytes, salt, timeCost, memoryKiB, parallelism) {
    const hw = globalThis.hashwasm;
    if (!hw || typeof hw.argon2id !== "function") {
        throw new Error("hash-wasm (argon2) がロードされていません。");
    }
    return new Uint8Array(await hw.argon2id({
        password: passwordBytes,
        salt: salt,
        iterations: timeCost,
        parallelism: parallelism,
        memorySize: memoryKiB,
        hashLength: 32,
        outputType: "binary"
    }));
}

// KEK の raw ビット列（32 バイト）を導出する。combinedSalt は結合済みを想定。
async function deriveKekBits(password, combinedSalt, spec) {
    const enc = new TextEncoder();
    const passwordBytes = enc.encode(password);
    if (spec.algorithm === "argon2id") {
        const argonOut = await argon2idBits(passwordBytes, combinedSalt, spec.timeCost, spec.memoryKiB, spec.parallelism);
        try {
            // 後段 PBKDF2: Argon2id 実装が将来破られた場合の CPU 困難性バックストップ
            return await pbkdf2Bits(argonOut, combinedSalt, spec.iterations);
        } finally {
            argonOut.fill(0);
        }
    }
    if (spec.algorithm === "argon2id-raw") {
        // Argon2id 単独: RFC 9106 の出力をそのまま鍵として使う（後段変換なし）
        return argon2idBits(passwordBytes, combinedSalt, spec.timeCost, spec.memoryKiB, spec.parallelism);
    }
    return pbkdf2Bits(passwordBytes, combinedSalt, spec.iterations);
}

// Cross-platform compatibility: SHA256(username) || salt
// (matching KeyDerivation.CombineUserSalt / e2ee deriveKek)
async function combineUserSalt(username, salt) {
    if (!username) return salt;
    const userHash = new Uint8Array(
        await crypto.subtle.digest("SHA-256", new TextEncoder().encode(username)));
    return concatBufs(userHash, salt);
}

// ---- 鍵管理 ----

// kdf: { algorithm, iterations, memoryKiB, timeCost, parallelism }（数値はレガシー PBKDF2）
export async function deriveKek(password, saltBase64, kdf, username) {
    const spec = normalizeKdf(kdf);
    const salt = uint8FromBase64(saltBase64);
    const combinedSalt = await combineUserSalt(username, salt);

    const kekBits = await deriveKekBits(password, combinedSalt, spec);
    const kek = await crypto.subtle.importKey(
        "raw", kekBits, { name: "AES-GCM", length: 256 },
        false,
        ["wrapKey", "unwrapKey", "encrypt", "decrypt"]);
    kekBits.fill(0);

    return storeKey(kek);
}

// ML-KEM identity derivation needs the same KDF bytes as the .NET clients.
// Return them only to the short-lived managed derivation path; the regular
// deriveKek API continues to keep KEKs non-extractable in the key store.
export async function deriveRawKek(password, saltBase64, kdf, username) {
    const spec = normalizeKdf(kdf);
    const salt = uint8FromBase64(saltBase64);
    const combinedSalt = await combineUserSalt(username, salt);
    const kekBits = await deriveKekBits(password, combinedSalt, spec);
    combinedSalt.fill(0);
    try {
        return uint8ToBase64(kekBits);
    } finally {
        kekBits.fill(0);
    }
}

// File-key derivation exports the master key inside WebCrypto. Only the handle
// is retained by the mount service, just as for password-unwrapped keys.
export async function importMasterKey(raw) {
    try {
        return storeKey(await crypto.subtle.importKey(
            "raw", raw, { name: "AES-GCM" }, true, ["encrypt", "decrypt"]));
    } finally {
        raw.fill(0);
    }
}

// The browser's fixed V8 owner wrap opening uses the existing WebCrypto
// and hash-wasm primitives, not the generic legacy password envelope. The
// binding is validated by the shared V8 C# scope helper before JS interop.
// Return only one short-lived raw GroupKey to managed WASM; never store it
// in the legacy key-handle map, a disk cache, or browser storage.
export async function openV8OwnerGroupKey(binding, saltBase64, nonceBase64, ciphertextBase64, tagBase64, passwordBytes) {
    let combinedSalt, argon, kekBits;
    try {
        if (typeof binding !== "string" || binding.length > 512
            || !/^CistaNAS\/v8\/owner-password\/v1\/[0-9a-f]{32}\/[0-9a-f]{32}\/epoch-1\/[\s\S]+$/u.test(binding)
            || !(passwordBytes instanceof Uint8Array) || passwordBytes.length < 1 || passwordBytes.length > 1024)
            throw new Error("Invalid V8 owner scope or passphrase.");
        const salt = uint8FromBase64(saltBase64);
        const nonce = uint8FromBase64(nonceBase64);
        const ciphertext = uint8FromBase64(ciphertextBase64);
        const tag = uint8FromBase64(tagBase64);
        if (salt.length !== 16 || nonce.length !== 12 || ciphertext.length !== 32 || tag.length !== 16)
            throw new Error("Invalid V8 owner wrap geometry.");
        combinedSalt = await combineUserSalt(binding, salt);
        argon = await argon2idBits(passwordBytes, combinedSalt, 4, 65536, 4);
        kekBits = await pbkdf2Bits(argon, combinedSalt, 600000);
        const kek = await crypto.subtle.importKey("raw", kekBits, "AES-GCM", false, ["decrypt"]);
        const raw = new Uint8Array(await crypto.subtle.decrypt(
            { name: "AES-GCM", iv: nonce, tagLength: 128 }, kek, concatBufs(ciphertext, tag)));
        if (raw.length !== 32) { raw.fill(0); throw new Error("Invalid V8 GroupKey length."); }
        return raw;
    } finally {
        if (passwordBytes instanceof Uint8Array) passwordBytes.fill(0);
        combinedSalt?.fill(0);
        argon?.fill(0);
        kekBits?.fill(0);
    }
}

// Generate and wrap an initial V8 GroupKey entirely in this operation.
export async function createV8OwnerPasswordWrap(binding, passwordBytes) {
    let combinedSalt, argon, kekBits, rawGroup;
    try {
        if (typeof binding !== "string" || binding.length > 512
            || !/^CistaNAS\/v8\/owner-password\/v1\/[0-9a-f]{32}\/[0-9a-f]{32}\/epoch-1\/[\s\S]+$/u.test(binding)
            || !(passwordBytes instanceof Uint8Array) || passwordBytes.length < 1 || passwordBytes.length > 1024)
            throw new Error("Invalid V8 owner scope or passphrase.");
        const salt = crypto.getRandomValues(new Uint8Array(16));
        const nonce = crypto.getRandomValues(new Uint8Array(12));
        combinedSalt = await combineUserSalt(binding, salt);
        argon = await argon2idBits(passwordBytes, combinedSalt, 4, 65536, 4);
        kekBits = await pbkdf2Bits(argon, combinedSalt, 600000);
        const kek = await crypto.subtle.importKey("raw", kekBits, "AES-GCM", false, ["encrypt"]);
        rawGroup = crypto.getRandomValues(new Uint8Array(32));
        const encrypted = new Uint8Array(await crypto.subtle.encrypt(
            { name: "AES-GCM", iv: nonce, tagLength: 128 }, kek, rawGroup));
        if (encrypted.length !== 48) throw new Error("Invalid V8 owner wrap geometry.");
        return { salt: uint8ToBase64(salt), nonce: uint8ToBase64(nonce),
            ciphertext: uint8ToBase64(encrypted.slice(0,32)), tag: uint8ToBase64(encrypted.slice(32)) };
    } finally {
        if (passwordBytes instanceof Uint8Array) passwordBytes.fill(0);
        combinedSalt?.fill(0);
        argon?.fill(0);
        kekBits?.fill(0);
        rawGroup?.fill(0);
    }
}

// Slot derivation v1 uses raw Argon2id (not the owner-wrap PBKDF2
// composition). The shared V8 managed core performs the context-bound HKDF,
// deterministic KEM generation and re-verifies the signed slot/attachment.
export async function deriveV8SlotArgonBase(passwordBytes, saltBase64, version) {
    try {
        if (version !== 1 || !(passwordBytes instanceof Uint8Array)
            || passwordBytes.length < 1 || passwordBytes.length > 1024)
            throw new Error("Invalid V8 slot derivation parameters.");
        const salt = uint8FromBase64(saltBase64);
        if (salt.length !== 32) throw new Error("Invalid V8 slot salt.");
        return await argon2idBits(passwordBytes, salt, 4, 65536, 4);
    } finally {
        if (passwordBytes instanceof Uint8Array) passwordBytes.fill(0);
    }
}

// Same raw Argon2id profile as slot v1; the separate communication
// identity context is applied only by the shared managed HKDF/signing core.
export async function deriveV8CommunicationArgonBase(passwordBytes, saltBase64, version) {
    return await deriveV8SlotArgonBase(passwordBytes, saltBase64, version);
}

export async function generateMasterKey() {
    const key = await crypto.subtle.generateKey(
        { name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
    return storeKey(key);
}

export async function wrapMasterKey(masterKeyHandle, kekHandle) {
    const masterKey = getKey(masterKeyHandle);
    const kek = getKey(kekHandle);
    const nonce = crypto.getRandomValues(new Uint8Array(GCM_NONCE_SIZE));

    // exportKey("raw") で 32 バイトの鍵データを取り出し、AES-GCM で暗号化。
    // 出力フォーマット: ciphertext(32) || tag(16) — Web Crypto encrypt の標準形式。
    const rawKey = await crypto.subtle.exportKey("raw", masterKey);
    const wrapped = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv: nonce, tagLength: 128 }, kek, rawKey);
    const buf = new Uint8Array(wrapped);
    return {
        nonce: uint8ToBase64(nonce),
        ciphertext: uint8ToBase64(buf.slice(0, 32)),
        tag: uint8ToBase64(buf.slice(32))
    };
}

export async function unwrapMasterKey(wrappedNonce, wrappedCt, wrappedTag, kekHandle) {
    const kek = getKey(kekHandle);
    const nonce = uint8FromBase64(wrappedNonce);
    const ct = uint8FromBase64(wrappedCt);
    const tag = uint8FromBase64(wrappedTag);

    // ciphertext || tag を復元して AES-GCM で復号 → importKey で CryptoKey に戻す。
    const raw = concatBufs(ct, tag);
    const rawKey = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: nonce, tagLength: 128 }, kek, raw);

    const masterKey = await crypto.subtle.importKey(
        "raw", rawKey, { name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);

    return storeKey(masterKey);
}

export function clearKey(handle) {
    removeKey(handle);
}

export function clearAllKeys() {
    _keys.clear();
}

// ---- ファイル暗号化（チャンク単位） ----

async function deriveFileKey(masterKey, fileSalt) {
    const rawKey = await crypto.subtle.exportKey("raw", masterKey);
    const keyMaterial = await crypto.subtle.importKey("raw", rawKey, "HKDF", false, ["deriveKey"]);
    // extractable=true: the raw key is used only for the v2 key API and is never
    // used to derive a chunk nonce. Chunk nonces are generated randomly per call.
    return await crypto.subtle.deriveKey(
        { name: "HKDF", hash: "SHA-256", salt: fileSalt, info: new TextEncoder().encode("cista-file-key") },
        keyMaterial,
        { name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
}

// WebCrypto derives the file key. Only the per-file key crosses into WASM.
export async function deriveChaChaFileKey(masterKeyHandle, fileSaltBase64) {
    const key = await deriveFileKey(getKey(masterKeyHandle), uint8FromBase64(fileSaltBase64));
    return new Uint8Array(await crypto.subtle.exportKey("raw", key));
}

export async function encryptChunk(plainBase64, masterKeyHandle, chunkIndex, fileSaltBase64, isFirstChunk, revision = 0) {
    const masterKey = getKey(masterKeyHandle);
    const plainBytes = uint8FromBase64(plainBase64);
    const fileSalt = uint8FromBase64(fileSaltBase64);
    const fileKey = await deriveFileKey(masterKey, fileSalt);
    const nonce = crypto.getRandomValues(new Uint8Array(GCM_NONCE_SIZE));

    const aad = new ArrayBuffer(8);
    new DataView(aad).setUint32(0, chunkIndex, true);
    new DataView(aad).setUint32(4, revision, true);

    const ct = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 },
        fileKey, plainBytes);

    const ctBuf = new Uint8Array(ct);
    const result = isFirstChunk ? concatBufs(fileSalt, nonce, ctBuf) : concatBufs(nonce, ctBuf);
    return uint8ToBase64(result);
}

export async function decryptChunk(encBase64, masterKeyHandle, chunkIndex, fileSaltBase64, revision = 0) {
    const masterKey = getKey(masterKeyHandle);
    let encBytes = uint8FromBase64(encBase64);
    const fileSalt = uint8FromBase64(fileSaltBase64);
    const fileKey = await deriveFileKey(masterKey, fileSalt);
    const aad = new ArrayBuffer(8);
    new DataView(aad).setUint32(0, chunkIndex, true);
    new DataView(aad).setUint32(4, revision, true);

    // チャンク 0 は salt(16) + nonce(12) + ciphertext + tag(16) の形式で保存されている。
    // salt は fileSaltBase64 として別途渡されているため、ここでは ciphertext + tag のみを復号対象とする。
    let offset = chunkIndex === 0 ? FILE_SALT_SIZE : 0;
    if (encBytes.length < offset + CHUNK_OVERHEAD) throw new Error("暗号化チャンクが短すぎます。");
    const nonce = encBytes.slice(offset, offset + GCM_NONCE_SIZE);
    const ciphertext = encBytes.slice(offset + GCM_NONCE_SIZE);

    const plain = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 },
        fileKey, ciphertext);

    return uint8ToBase64(new Uint8Array(plain));
}

// ---- ファイル名暗号化 ----

export async function encryptFilename(plainName, masterKeyHandle) {
    const masterKey = getKey(masterKeyHandle);
    const nonce = crypto.getRandomValues(new Uint8Array(GCM_NONCE_SIZE));
    const enc = new TextEncoder();
    const ct = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv: nonce, tagLength: 128 },
        masterKey, enc.encode(plainName));
    const ctBuf = new Uint8Array(ct);
    return uint8ToBase64(concatBufs(nonce, ctBuf));
}

export async function decryptFilename(encBase64, masterKeyHandle) {
    const masterKey = getKey(masterKeyHandle);
    const raw = uint8FromBase64(encBase64);
    const nonce = raw.slice(0, GCM_NONCE_SIZE);
    const ct = raw.slice(GCM_NONCE_SIZE);
    const plain = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: nonce, tagLength: 128 },
        masterKey, ct);
    return new TextDecoder().decode(plain);
}

// ---- crypto format v2: GroupKey epoch / per-file DEK / 強化 AAD ----
// C# 側 CistaNAS.Shared.Crypto.E2eeV2 とプロトコル互換。
// - GroupKey: メンバー縮小（revoke）ごとに新鍵を生成し、remaining members の公開鍵で ECDH ラップ
// - per-file DEK: ファイルごとにランダム 32B。GroupKey ローテーション時は再ラップのみで本体不変
// - AAD: volumeId / fileId / chunkIndex / revision / keyEpoch を認証対象に含める

const ECIES_V2_INFO = new TextEncoder().encode("CistaNAS-ECIES-V2");
const AAD_PREFIX_CHUNK = utf8Bytes("CISTAV2\x01");
const AAD_PREFIX_FILEKEY = utf8Bytes("CISTAV2\x02");
const AAD_PREFIX_GROUPKEY = utf8Bytes("CISTAV2\x03");

function utf8Bytes(str) {
    return new TextEncoder().encode(str);
}

function le32(value) {
    const buf = new ArrayBuffer(4);
    new DataView(buf).setUint32(0, value, true);
    return new Uint8Array(buf);
}

// AAD 構築: prefix || le32(len(p1)) || p1 || ... （文字列部分は length-prefix で曖昧性排除）
function buildAadV2(prefix, stringParts, intParts) {
    const bufs = [prefix];
    for (const s of stringParts) {
        const b = utf8Bytes(s);
        bufs.push(le32(b.length), b);
    }
    for (const i of intParts) bufs.push(le32(i));
    return concatBufs(...bufs);
}

// GroupKey wrap の AAD（C# BuildGroupKeyAad と完全一致）:
// prefix || le32(len(volumeId)) || volumeId || le32(keyEpoch) || le32(len(username)) || username
// （volumeId と username の間に keyEpoch を挟む — buildAadV2 の strings-then-ints とは異なる順序）
function buildGroupKeyAadV2(volumeId, keyEpoch, username) {
    const v = utf8Bytes(volumeId);
    const u = utf8Bytes(username);
    return concatBufs(AAD_PREFIX_GROUPKEY, le32(v.length), v, le32(keyEpoch), le32(u.length), u);
}

export async function generateGroupKeyV2() {
    return uint8ToBase64(crypto.getRandomValues(new Uint8Array(32)));
}

export function generateFileKeyV2() {
    return uint8ToBase64(crypto.getRandomValues(new Uint8Array(32)));
}

// SHA-256(publicKeyRaw) の fingerprint（大文字 hex）。TOFU pinning 用。
export async function computeFingerprint(publicKeyBase64) {
    const digest = await crypto.subtle.digest("SHA-256", uint8FromBase64(publicKeyBase64));
    return uint8ToHex(new Uint8Array(digest));
}

function uint8ToHex(bytes) {
    return Array.from(bytes).map(b => b.toString(16).padStart(2, "0")).join("").toUpperCase();
}

async function hkdfWrapKeyV2(sharedBits) {
    const material = await crypto.subtle.importKey("raw", sharedBits, "HKDF", false, ["deriveKey"]);
    return await crypto.subtle.deriveKey(
        { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: ECIES_V2_INFO },
        material, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

// GroupKey を受信者の公開鍵に対して ECDH+HKDF+AES-GCM（AAD: volumeId/epoch/username）でラップ
export async function ecdhWrapGroupKey(groupKeyBase64, recipientPublicKeyBase64, volumeId, keyEpoch, username) {
    const ephemeral = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
    const recipientPub = await crypto.subtle.importKey(
        "raw", uint8FromBase64(recipientPublicKeyBase64), { name: "ECDH", namedCurve: "P-256" }, false, []);
    const sharedBits = await crypto.subtle.deriveBits({ name: "ECDH", public: recipientPub }, ephemeral.privateKey, 256);
    const wrappingKey = await hkdfWrapKeyV2(sharedBits);

    const aad = buildGroupKeyAadV2(volumeId, keyEpoch, username);
    const nonce = crypto.getRandomValues(new Uint8Array(GCM_NONCE_SIZE));
    const wrapped = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 },
        wrappingKey, uint8FromBase64(groupKeyBase64));
    const w = new Uint8Array(wrapped); // ciphertext(32) || tag(16)

    const ephPubRaw = new Uint8Array(await crypto.subtle.exportKey("raw", ephemeral.publicKey));
    return {
        ephemeralPublicKey: uint8ToBase64(ephPubRaw),
        nonce: uint8ToBase64(nonce),
        ciphertext: uint8ToBase64(w.slice(0, 32)),
        tag: uint8ToBase64(w.slice(32))
    };
}

export async function ecdhUnwrapGroupKey(nonceBase64, ciphertextBase64, tagBase64,
                                          ephemeralPublicKeyBase64, privateKeyHandle, volumeId, keyEpoch, username) {
    const ephPub = await crypto.subtle.importKey(
        "raw", uint8FromBase64(ephemeralPublicKeyBase64), { name: "ECDH", namedCurve: "P-256" }, false, []);
    const privateKey = getKey(privateKeyHandle);
    const sharedBits = await crypto.subtle.deriveBits({ name: "ECDH", public: ephPub }, privateKey, 256);
    const wrappingKey = await hkdfWrapKeyV2(sharedBits);

    const aad = buildGroupKeyAadV2(volumeId, keyEpoch, username);
    const raw = concatBufs(uint8FromBase64(ciphertextBase64), uint8FromBase64(tagBase64));
    const plain = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: uint8FromBase64(nonceBase64), additionalData: aad, tagLength: 128 },
        wrappingKey, raw);
    return uint8ToBase64(new Uint8Array(plain));
}

// per-file DEK を GroupKey でラップ（AAD: volumeId/fileId/epoch → カタログ差し替え攻撃を検知）
export async function wrapFileKey(fileKeyBase64, groupKeyBase64, volumeId, fileId, keyEpoch) {
    const groupKey = await crypto.subtle.importKey(
        "raw", uint8FromBase64(groupKeyBase64), { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
    const aad = buildAadV2(AAD_PREFIX_FILEKEY, [volumeId, fileId], [keyEpoch]);
    const nonce = crypto.getRandomValues(new Uint8Array(GCM_NONCE_SIZE));
    const wrapped = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 },
        groupKey, uint8FromBase64(fileKeyBase64));
    const w = new Uint8Array(wrapped);
    return {
        nonce: uint8ToBase64(nonce),
        ciphertext: uint8ToBase64(w.slice(0, 32)),
        tag: uint8ToBase64(w.slice(32))
    };
}

export async function unwrapFileKey(nonceBase64, ciphertextBase64, tagBase64,
                                      groupKeyBase64, volumeId, fileId, keyEpoch) {
    const groupKey = await crypto.subtle.importKey(
        "raw", uint8FromBase64(groupKeyBase64), { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
    const aad = buildAadV2(AAD_PREFIX_FILEKEY, [volumeId, fileId], [keyEpoch]);
    const raw = concatBufs(uint8FromBase64(ciphertextBase64), uint8FromBase64(tagBase64));
    const plain = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: uint8FromBase64(nonceBase64), additionalData: aad, tagLength: 128 },
        groupKey, raw);
    return uint8ToBase64(new Uint8Array(plain));
}

async function importAesKeyFromB64(base64) {
    return await crypto.subtle.importKey(
        "raw", uint8FromBase64(base64), { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

// v2: raw 鍵 (base64, 32B) を AES-GCM CryptoKey として登録してハンドルを返す。
// 共有 v2 では GroupKey でファイル名も暗号化する（encryptFilename/decryptFilename に渡す）。
export async function importKeyHandleFromB64(base64) {
    return storeKey(await importAesKeyFromB64(base64));
}

export async function encryptChunkV2(plainBase64, fileKeyBase64, chunkIndex, revision, keyEpoch,
                                       volumeId, fileId, fileSaltBase64, isFirstChunk) {
    const fileKeyRaw = uint8FromBase64(fileKeyBase64);
    const fileKey = await crypto.subtle.importKey(
        "raw", fileKeyRaw, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
    const fileSalt = uint8FromBase64(fileSaltBase64);
    const nonce = crypto.getRandomValues(new Uint8Array(GCM_NONCE_SIZE));
    const aad = buildAadV2(AAD_PREFIX_CHUNK, [volumeId, fileId], [chunkIndex, revision, keyEpoch]);
    const ct = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 },
        fileKey, uint8FromBase64(plainBase64));
    const ctBuf = new Uint8Array(ct);
    return uint8ToBase64(isFirstChunk ? concatBufs(fileSalt, nonce, ctBuf) : concatBufs(nonce, ctBuf));
}

export async function decryptChunkV2(encBase64, fileKeyBase64, chunkIndex, revision, keyEpoch,
                                       volumeId, fileId, fileSaltBase64) {
    const fileKeyRaw = uint8FromBase64(fileKeyBase64);
    const fileKey = await crypto.subtle.importKey(
        "raw", fileKeyRaw, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
    const fileSalt = uint8FromBase64(fileSaltBase64);
    const aad = buildAadV2(AAD_PREFIX_CHUNK, [volumeId, fileId], [chunkIndex, revision, keyEpoch]);

    let encBytes = uint8FromBase64(encBase64);
    let offset = chunkIndex === 0 ? FILE_SALT_SIZE : 0;
    if (encBytes.length < offset + CHUNK_OVERHEAD) throw new Error("暗号化チャンクが短すぎます。");
    const nonce = encBytes.slice(offset, offset + GCM_NONCE_SIZE);
    const ciphertext = encBytes.slice(offset + GCM_NONCE_SIZE);
    const plain = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 },
        fileKey, ciphertext);
    return uint8ToBase64(new Uint8Array(plain));
}

// ---- ヘルパー ----

export function generateFileSalt() {
    return uint8ToBase64(crypto.getRandomValues(new Uint8Array(FILE_SALT_SIZE)));
}

function uint8ToBase64(bytes) {
    let binary = "";
    for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
    return btoa(binary);
}

function uint8FromBase64(base64) {
    const binary = atob(base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes;
}

function concatBufs(...bufs) {
    const total = bufs.reduce((sum, b) => sum + b.length, 0);
    const result = new Uint8Array(total);
    let offset = 0;
    for (const b of bufs) { result.set(b, offset); offset += b.length; }
    return result;
}

// ---- 決定論的 ECDH identity 導出（C# EcdhIdentityKey と同一仕様） ----
// 秘密鍵はランダム生成してストレージへ保存するのではなく、username / E2EE password /
// identity salt から必要時に決定論的に導出する。localStorage 等の永続化ストレージには
// 一切書き込まず、non-extractable な WebCrypto CryptoKey としてメモリ上にのみ保持する。

const ECDH_IDENTITY_KDF_CONTEXT = "CistaNAS-ECDH-Identity-v1";
const P256_SCALAR_CONTEXT = "CistaNAS-P256-Scalar-v1";

// NIST P-256 ドメインパラメータ（BigInt）
const P256_P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const P256_A = modP(-3n);
const P256_GX = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n;
const P256_GY = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n;
const P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

function modP(v) {
    const r = v % P256_P;
    return r < 0n ? r + P256_P : r;
}

// 拡張ユークリッド法による mod P 逆元
function modInvP(v) {
    let [old_r, r] = [modP(v), P256_P];
    let [old_s, s] = [1n, 0n];
    while (r !== 0n) {
        const q = old_r / r;
        [old_r, r] = [r, old_r - q * r];
        [old_s, s] = [s, old_s - q * s];
    }
    return modP(old_s);
}

// アフィン座標の楕円曲線演算（null = 無限遠点）
function ecDouble(pt) {
    if (!pt) return null;
    const [x, y] = pt;
    if (y === 0n) return null;
    const lam = modP(3n * x * x + P256_A) * modInvP(modP(2n * y));
    const x3 = modP(lam * lam - 2n * x);
    const y3 = modP(lam * (x - x3) - y);
    return [x3, y3];
}

function ecAdd(p1, p2) {
    if (!p1) return p2;
    if (!p2) return p1;
    const [x1, y1] = p1, [x2, y2] = p2;
    if (x1 === x2) {
        if (modP(y1 + y2) === 0n) return null;
        return ecDouble(p1);
    }
    const lam = modP(y2 - y1) * modInvP(modP(x2 - x1));
    const x3 = modP(lam * lam - x1 - x2);
    const y3 = modP(lam * (x1 - x3) - y1);
    return [x3, y3];
}

function ecMul(k, pt) {
    let result = null, addend = pt;
    while (k > 0n) {
        if (k & 1n) result = ecAdd(result, addend);
        addend = ecDouble(addend);
        k >>= 1n;
    }
    return result;
}

function bytes32ToBigint(bytes) {
    let v = 0n;
    for (const b of bytes) v = (v << 8n) | BigInt(b);
    return v;
}

function bigintToBytes32(v) {
    const out = new Uint8Array(32);
    for (let i = 31; i >= 0; i--) {
        out[i] = Number(v & 0xffn);
        v >>= 8n;
    }
    return out;
}

// JWK 用 base64url（32 バイト固定長）
function b64urlFromBytes32(bytes) {
    let s = "";
    for (const b of bytes) s += String.fromCharCode(b);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function hmacSha256(keyBytes, dataBytes) {
    const key = await crypto.subtle.importKey(
        "raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    return new Uint8Array(await crypto.subtle.sign("HMAC", key, dataBytes));
}

async function hkdfSha256Bits(ikm, salt, info, lengthBits) {
    const key = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
    return new Uint8Array(await crypto.subtle.deriveBits(
        { name: "HKDF", hash: "SHA-256", salt, info }, key, lengthBits));
}

// username / password / identity salt から ECDH identity 鍵ペアを決定論的に導出する。
// C# EcdhIdentityKey.DeriveKeyPair とバイト等価（テストベクトルで相互運性を検証）:
//   ikm  = KDF(password, SHA256(username) || identitySalt)   … ボリューム KEK と同一の入力規約
//   seed = HKDF-SHA256(ikm, salt = identitySalt,
//                      info = "CistaNAS-ECDH-Identity-v1" || normalizedUsername, 32)
//   d    = HMAC-SHA256(seed, "CistaNAS-P256-Scalar-v1" || le32(counter)) の rejection sampling
//          （1 <= d < n。mod n は bias のため不使用）
// normalizedUsername は username.trim().toLowerCase()（C# の ToLowerInvariant 相当）。
// 秘密鍵は non-extractable（ext=false, d の export 不可）として WebCrypto に登録する。
// 注意: JS の BigInt はイミュータブルなため scalar の zeroize は不可能（言語制限）。
// 秘密鍵の保持は non-extractable CryptoKey に限定され、raw bytes は関数外に出ない。
export async function deriveIdentityKeyPair(username, password, identitySaltBase64, kdf) {
    const spec = normalizeKdf(kdf);
    const normalized = username.trim().toLowerCase();
    const identitySalt = uint8FromBase64(identitySaltBase64);

    // 1. ikm = KDF（CombineUserSalt 規約。username は正規化して渡す — C# 側も導出前に正規化する）
    const combinedSalt = await combineUserSalt(normalized, identitySalt);
    const ikm = await deriveKekBits(password, combinedSalt, spec);
    combinedSalt.fill(0);
    try {
        // 2. seed = HKDF-SHA256(ikm, salt = identitySalt, info = context || normalizedUsername)
        const seed = await hkdfSha256Bits(
            ikm, identitySalt,
            concatBufs(utf8Bytes(ECDH_IDENTITY_KDF_CONTEXT), utf8Bytes(normalized)), 256);
        try {
            // 3. d = rejection sampling（1 <= d < n）
            const prefix = utf8Bytes(P256_SCALAR_CONTEXT);
            let d = null;
            for (let counter = 0; ; counter++) {
                const candidate = await hmacSha256(seed, concatBufs(prefix, le32(counter)));
                const cd = bytes32ToBigint(candidate);
                if (cd >= 1n && cd < P256_N) {
                    d = cd;
                    break;
                }
            }
            seed.fill(0);

            // 4. 公開鍵 Q = d * G（raw 非圧縮 65B: 0x04 || X || Y）
            const q = ecMul(d, [P256_GX, P256_GY]);
            if (!q) throw new Error("P-256 公開鍵の導出に失敗しました。");
            const x = bigintToBytes32(q[0]);
            const y = bigintToBytes32(q[1]);
            const publicKeyRaw = concatBufs(new Uint8Array([0x04]), x, y);

            const privKey = await crypto.subtle.importKey(
                "jwk",
                {
                    kty: "EC", crv: "P-256", ext: false,
                    x: b64urlFromBytes32(x),
                    y: b64urlFromBytes32(y),
                    d: b64urlFromBytes32(bigintToBytes32(d)),
                },
                { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
            // 公開鍵は非秘密のため extractable（exportPublicKey で raw 取得可）。
            // 秘密鍵のみ non-extractable にして raw bytes の取り出しを防ぐ。
            const pubKey = await crypto.subtle.importKey(
                "raw", publicKeyRaw, { name: "ECDH", namedCurve: "P-256" }, true, []);

            return {
                publicKeyHandle: storeKey(pubKey),
                privateKeyHandle: storeKey(privKey),
                publicKeyBase64: uint8ToBase64(publicKeyRaw),
            };
        } finally {
            seed.fill(0);
        }
    } finally {
        ikm.fill(0);
    }
}

export async function exportPublicKey(handle) {
    const key = getKey(handle);
    const raw = await crypto.subtle.exportKey("raw", key);
    return uint8ToBase64(new Uint8Array(raw));
}

// masterKey CryptoKey は extractable=true で生成されるため、ML-KEM の
// pure managed 実装へ一時的に渡すためのエクスポートを提供する。
export async function exportRawKey(handle) {
    const key = getKey(handle);
    const raw = await crypto.subtle.exportKey("raw", key);
    return uint8ToBase64(new Uint8Array(raw));
}

// ---- ECIES wrap/unwrap (ECDH + HKDF + AES-256-GCM) ----

export async function ecdhWrap(masterKeyHandle, recipientPublicKeyBase64) {
    // 1. Ephemeral ECDH key pair
    const ephemeral = await crypto.subtle.generateKey(
        { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);

    // 2. Import recipient public key
    const recipientPubRaw = uint8FromBase64(recipientPublicKeyBase64);
    const recipientPub = await crypto.subtle.importKey(
        "raw", recipientPubRaw, { name: "ECDH", namedCurve: "P-256" }, false, []);

    // 3. ECDH agree -> 256-bit shared secret
    const sharedBits = await crypto.subtle.deriveBits(
        { name: "ECDH", public: recipientPub }, ephemeral.privateKey, 256);

    // 4. HKDF-SHA256 -> wrapping key
    const wrappingKeyMaterial = await crypto.subtle.importKey(
        "raw", sharedBits, "HKDF", false, ["deriveKey"]);
    const wrappingKey = await crypto.subtle.deriveKey(
        { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0),
          info: new TextEncoder().encode("CistaNAS-ECIES") },
        wrappingKeyMaterial, { name: "AES-GCM", length: 256 }, false, ["wrapKey"]);

    // 5. Wrap master key
    const masterKey = getKey(masterKeyHandle);
    const nonce = crypto.getRandomValues(new Uint8Array(GCM_NONCE_SIZE));
    const wrapped = await crypto.subtle.wrapKey("raw", masterKey, wrappingKey,
        { name: "AES-GCM", iv: nonce });
    const wrappedBuf = new Uint8Array(wrapped); // ciphertext(32) + tag(16)

    // 6. Export ephemeral public key
    const ephPubRaw = new Uint8Array(await crypto.subtle.exportKey("raw", ephemeral.publicKey));

    return {
        ephemeralPublicKey: uint8ToBase64(ephPubRaw),
        nonce: uint8ToBase64(nonce),
        ciphertext: uint8ToBase64(wrappedBuf.slice(0, 32)),
        tag: uint8ToBase64(wrappedBuf.slice(32))
    };
}

export async function ecdhUnwrap(nonceBase64, ciphertextBase64, tagBase64,
                                  ephemeralPublicKeyBase64, privateKeyHandle) {
    // 1. Import ephemeral public key
    const ephPubRaw = uint8FromBase64(ephemeralPublicKeyBase64);
    const ephPub = await crypto.subtle.importKey(
        "raw", ephPubRaw, { name: "ECDH", namedCurve: "P-256" }, false, []);

    // 2. ECDH agree -> same shared secret
    const privateKey = getKey(privateKeyHandle);
    const sharedBits = await crypto.subtle.deriveBits(
        { name: "ECDH", public: ephPub }, privateKey, 256);

    // 3. HKDF -> same wrapping key
    const wrappingKeyMaterial = await crypto.subtle.importKey(
        "raw", sharedBits, "HKDF", false, ["deriveKey"]);
    const wrappingKey = await crypto.subtle.deriveKey(
        { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0),
          info: new TextEncoder().encode("CistaNAS-ECIES") },
        wrappingKeyMaterial, { name: "AES-GCM", length: 256 }, false, ["unwrapKey"]);

    // 4. Unwrap master key
    const nonce = uint8FromBase64(nonceBase64);
    const ct = uint8FromBase64(ciphertextBase64);
    const tag = uint8FromBase64(tagBase64);
    const raw = concatBufs(ct, tag);

    const masterKey = await crypto.subtle.unwrapKey("raw", raw, wrappingKey,
        { name: "AES-GCM", iv: nonce },
        { name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);

    return storeKey(masterKey);
}

// ---- Invitation key exchange helpers ----

export async function deriveInvitationKey(secretBase64) {
    const secret = uint8FromBase64(secretBase64);
    const keyMaterial = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveKey"]);
    const key = await crypto.subtle.deriveKey(
        { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0),
          info: new TextEncoder().encode("CistaNAS-Invite") },
        keyMaterial, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
    return storeKey(key);
}

export async function encryptForInvitation(dataBase64, invitationKeyHandle) {
    const data = uint8FromBase64(dataBase64);
    const nonce = crypto.getRandomValues(new Uint8Array(GCM_NONCE_SIZE));
    const key = getKey(invitationKeyHandle);
    const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, key, data);
    return {
        nonce: uint8ToBase64(nonce),
        ciphertext: uint8ToBase64(new Uint8Array(ct))
    };
}

export async function decryptFromInvitation(ciphertextBase64, nonceBase64, invitationKeyHandle) {
    const nonce = uint8FromBase64(nonceBase64);
    const ct = uint8FromBase64(ciphertextBase64);
    const key = getKey(invitationKeyHandle);
    const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce }, key, ct);
    return uint8ToBase64(new Uint8Array(plain));
}

// ---- グローバル公開（非モジュールスクリプトからの呼び出し用） ----

window.cistaE2ee = { decryptChunk, generateFileSalt };
