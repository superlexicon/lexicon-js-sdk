/**
 * @superlexicon/sdk/crypto
 *
 * Constant-time WASM-backed CNSA 2.0 / FIPS 203-205 & sovereign account primitives for SuperLexicon:
 *  - Byte, hex & UTF-8 conversion helpers + CSPRNG `randomBytes`
 *  - Constant-time WASM Keccak-256 & domain-separated BLAKE3 (`keccak256Bytes`, `blake3DomainBytes`)
 *  - Constant-time WASM `secp256k1` keypair derivation, ECDH & RFC 6979 low-S ECDSA signing
 *  - Per-subnet 128-bit ShortUUID `ChainUuid` helpers (`encodeShortUuid`, `parseChainUuid`, `deriveU53ChainId`)
 *  - `0x53` Zero-Gas Typed Envelope & `0x54` Hash-Anchored Sovereign Account Envelope (`SlxSovereignAccount`, `signSovereignTx`)
 */

import {
  wasmKeccak256,
  wasmBlake3Domain,
  wasmSecpPubkey64,
  wasmSecpEoa20,
  wasmSecpSign65,
  wasmSecpRecoverPub64,
  wasmSecpRecoverEoa20,
  wasmSecpEcdh32,
  wasmEncodeShortUuid,
  wasmDecodeShortUuid,
  wasmDeriveSovereignRoots,
  wasmDeriveSubnetJoinMaterial,
  wasmBuildHdBatchTree,
  wasmExtractHdLeaf,
  wasmSolveGenesisPow,
  wasmSlhSign,
  wasmVerifyPqSig,
} from './vendor/slx-crypto-wasm.js';

// ---------------------------------------------------------------------------
// 1. Byte, Hex, UTF-8 & CSPRNG Utilities
// ---------------------------------------------------------------------------

export function hexToBytes(hex) {
  const s = String(hex || '');
  const clean = s.startsWith('0x') || s.startsWith('0X') ? s.slice(2) : s;
  if (clean.length === 0) return new Uint8Array(0);
  const padded = clean.length % 2 === 1 ? '0' + clean : clean;
  const out = new Uint8Array(padded.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(padded.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToHex(bytes, prefix = true) {
  let s = prefix ? '0x' : '';
  for (let i = 0; i < bytes.length; i++) {
    s += bytes[i].toString(16).padStart(2, '0');
  }
  return s;
}

export function utf8ToBytes(str) {
  return new TextEncoder().encode(String(str ?? ''));
}

export function bytesToUtf8(bytes) {
  return new TextDecoder().decode(bytes);
}

export function concatBytes(...arrays) {
  let total = 0;
  for (const a of arrays) total += a.length;
  const out = new Uint8Array(total);
  let pos = 0;
  for (const a of arrays) {
    out.set(a, pos);
    pos += a.length;
  }
  return out;
}

export function randomBytes(len) {
  const out = new Uint8Array(len);
  if (typeof globalThis.crypto !== 'undefined' && typeof globalThis.crypto.getRandomValues === 'function') {
    globalThis.crypto.getRandomValues(out);
  } else {
    throw new Error('CSPRNG crypto.getRandomValues is unavailable in this environment');
  }
  return out;
}

// ---------------------------------------------------------------------------
// 2. Keccak-256 (Ethereum / SuperLexicon Standard, 0x01 Domain Byte)
// ---------------------------------------------------------------------------

export function keccak256Bytes(input) {
  const data =
    typeof input === 'string'
      ? input.startsWith('0x') || input.startsWith('0X')
        ? hexToBytes(input)
        : utf8ToBytes(input)
      : input;
  return wasmKeccak256(data);
}

export function blake3DomainBytes(domain, input) {
  const domBytes = typeof domain === 'string' ? utf8ToBytes(domain) : domain;
  const dataBytes =
    typeof input === 'string'
      ? input.startsWith('0x') || input.startsWith('0X')
        ? hexToBytes(input)
        : utf8ToBytes(input)
      : input;
  return wasmBlake3Domain(domBytes, dataBytes);
}

export function keccak256Hex(input) {
  return bytesToHex(keccak256Bytes(input), true);
}

export function selectorBytes(signature) {
  return keccak256Bytes(utf8ToBytes(signature)).slice(0, 4);
}

export function selectorHex(signature) {
  return bytesToHex(selectorBytes(signature), true);
}

export function eventTopic(signature) {
  return keccak256Hex(utf8ToBytes(signature)).toLowerCase();
}

// ---------------------------------------------------------------------------
// 2b. Per-Subnet 128-bit ShortUUID `chain_id` Helpers
// ---------------------------------------------------------------------------

export const ZERO_CHAIN_UUID_BYTES = new Uint8Array(16);

export function encodeShortUuid(uuidBytesOrHex) {
  const b =
    uuidBytesOrHex instanceof Uint8Array
      ? uuidBytesOrHex
      : parseChainUuid(uuidBytesOrHex);
  if (!b || b.length !== 16) throw new Error('Expected 16-byte ChainUuid');
  return wasmEncodeShortUuid(b);
}

export function parseChainUuid(input) {
  if (input instanceof Uint8Array) {
    if (input.length === 16) return new Uint8Array(input);
    throw new Error(`Expected 16-byte ChainUuid Uint8Array, got ${input.length} bytes`);
  }
  const t = String(input ?? '').trim();
  if (
    !t ||
    t === '0' ||
    t === '0x0' ||
    t === '00000000' ||
    t === '00000000000000000000000000' ||
    t === '00000000000000000000000000000000'
  ) {
    return new Uint8Array(16);
  }
  if (t.length === 26) {
    const dec = wasmDecodeShortUuid(t);
    if (dec) return dec;
  }
  if (t.length === 36 && t[8] === '-') {
    const bareUuid = t.replace(/-/g, '');
    if (/^[0-9a-fA-F]{32}$/.test(bareUuid)) {
      return hexToBytes(bareUuid);
    }
  }
  const bare = t.startsWith('0x') || t.startsWith('0X') ? t.slice(2) : t;
  if (/^[0-9a-fA-F]{32}$/.test(bare)) {
    return hexToBytes(bare);
  }
  throw new Error(`Invalid ShortUUID / 128-bit chain_id: ${t}`);
}

export function deriveU53ChainId(chainUuidInput) {
  const u16 = parseChainUuid(chainUuidInput);
  let allZero = true;
  for (let i = 0; i < 16; i++) {
    if (u16[i] !== 0) {
      allZero = false;
      break;
    }
  }
  if (allZero) return 1337n;
  let top64 = 0n;
  for (let i = 0; i < 8; i++) {
    top64 = (top64 << 8n) | BigInt(u16[i]);
  }
  const u53 = top64 & 0x001fffffffffffffn;
  return u53 === 0n ? 1n : u53;
}

// ---------------------------------------------------------------------------
// 3. Constant-Time WASM secp256k1 Keypair Derivation, ECDH & RFC 6979 ECDSA
// ---------------------------------------------------------------------------

export const SECP256K1_P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
export const SECP256K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;

function bytesToBigInt(bytes) {
  if (bytes.length === 0) return 0n;
  return BigInt(bytesToHex(bytes, true));
}

export function generatePrivateKeyHex() {
  while (true) {
    const b = randomBytes(32);
    const d = bytesToBigInt(b);
    if (d > 0n && d < SECP256K1_N) return bytesToHex(b, true);
  }
}

export function normalizePrivateKeyHex(rawInput) {
  const trimmed = String(rawInput || '').trim();
  const clean = trimmed.startsWith('0x') || trimmed.startsWith('0X') ? trimmed.slice(2) : trimmed;
  if (!/^[0-9a-fA-F]{64}$/.test(clean)) {
    throw new Error('Private key must be 64 hex characters (32 bytes).');
  }
  const bytes = hexToBytes(clean);
  const d = bytesToBigInt(bytes);
  if (d <= 0n || d >= SECP256K1_N) {
    throw new Error('Private key scalar out of valid secp256k1 range.');
  }
  return '0x' + clean.toLowerCase();
}

export function deriveKeypairInfo(privateKeyHex) {
  const normPriv = normalizePrivateKeyHex(privateKeyHex);
  const privBytes = hexToBytes(normPriv);
  const pubRaw64 = wasmSecpPubkey64(privBytes);
  const eoa20 = wasmSecpEoa20(privBytes);
  const xBytes = pubRaw64.subarray(0, 32);
  const prefixByte = (pubRaw64[63] & 1) === 0 ? 0x02 : 0x03;
  const compressedPubKey = bytesToHex(concatBytes(new Uint8Array([prefixByte]), xBytes), true);
  const uncompressedPubKey = bytesToHex(concatBytes(new Uint8Array([0x04]), pubRaw64), true);
  return {
    privateKey: normPriv,
    compressedPubKey,
    uncompressedPubKey,
    address: bytesToHex(eoa20, true),
  };
}

export function computeAddress(privateKeyHex) {
  const normPriv = normalizePrivateKeyHex(privateKeyHex);
  return bytesToHex(wasmSecpEoa20(hexToBytes(normPriv)), true);
}

/**
 * Compute a constant-time 32-byte `secp256k1` ECDH shared secret (`keccak256(domain || sharedX)`)
 * from `privateKeyHex` and `peerUncompressedPubHex` (`64`-byte `X||Y` or `65`-byte `0x04||X||Y`).
 */
export function ecdhSharedSecretBytes(
  privateKeyHex,
  peerUncompressedPubHex,
  domain = 'SLX_ECDH_V1'
) {
  const normPriv = normalizePrivateKeyHex(privateKeyHex);
  const privBytes = hexToBytes(normPriv);
  const raw =
    peerUncompressedPubHex instanceof Uint8Array
      ? peerUncompressedPubHex
      : hexToBytes(peerUncompressedPubHex);
  let xy;
  if (raw.length === 65 && raw[0] === 0x04) {
    xy = raw.slice(1, 65);
  } else if (raw.length === 64) {
    xy = raw;
  } else {
    throw new Error('ECDH expects 64-byte raw X||Y or 65-byte 0x04||X||Y uncompressed public key');
  }
  const sharedX32 = wasmSecpEcdh32(privBytes, xy);
  return keccak256Bytes(concatBytes(utf8ToBytes(domain), sharedX32));
}

/**
 * Symmetric Keccak-256 CTR stream cipher over an `ecdhSharedSecretBytes` key + context nonce.
 * Encrypts and decrypts identically (`ecdhXorTransform(key, ctx, cipher) === plain`).
 */
export function ecdhXorTransform(sharedSecret32, contextBytes, payloadBytes) {
  const key = typeof sharedSecret32 === 'string' ? hexToBytes(sharedSecret32) : sharedSecret32;
  const ctx =
    typeof contextBytes === 'string'
      ? contextBytes.startsWith('0x')
        ? hexToBytes(contextBytes)
        : utf8ToBytes(contextBytes)
      : contextBytes;
  const data = typeof payloadBytes === 'string' ? hexToBytes(payloadBytes) : payloadBytes;
  const out = new Uint8Array(data.length);
  const ctr = new Uint8Array(4);
  for (let off = 0, blk = 0; off < data.length; off += 32, blk++) {
    ctr[0] = (blk >>> 24) & 0xff;
    ctr[1] = (blk >>> 16) & 0xff;
    ctr[2] = (blk >>> 8) & 0xff;
    ctr[3] = blk & 0xff;
    const stream = keccak256Bytes(concatBytes(key, ctx, ctr));
    const take = Math.min(32, data.length - off);
    for (let i = 0; i < take; i++) {
      out[off + i] = data[off + i] ^ stream[i];
    }
  }
  return out;
}

export function signSecp256k1(privateKeyHex, digest32) {
  const normPriv = normalizePrivateKeyHex(privateKeyHex);
  const privBytes = hexToBytes(normPriv);
  const digestBytes = typeof digest32 === 'string' ? hexToBytes(digest32) : digest32;
  if (digestBytes.length !== 32) {
    throw new Error('signSecp256k1 expects a 32-byte message digest');
  }
  const sig65 = wasmSecpSign65(privBytes, digestBytes);
  return {
    r: bytesToBigInt(sig65.subarray(0, 32)),
    s: bytesToBigInt(sig65.subarray(32, 64)),
    yParity: sig65[64] & 1,
    sig65,
  };
}

export function recoverSecp256k1Eoa(digest32, sig65) {
  const d = typeof digest32 === 'string' ? hexToBytes(digest32) : digest32;
  const s = typeof sig65 === 'string' ? hexToBytes(sig65) : sig65;
  const eoa = wasmSecpRecoverEoa20(d, s);
  return eoa ? bytesToHex(eoa, true).toLowerCase() : null;
}

export function recoverSecp256k1Pub64(digest32, sig65) {
  const d = typeof digest32 === 'string' ? hexToBytes(digest32) : digest32;
  const s = typeof sig65 === 'string' ? hexToBytes(sig65) : sig65;
  return wasmSecpRecoverPub64(d, s);
}

// ---------------------------------------------------------------------------
// 4. RLP & SuperLexicon 10-Field Zero-Gas `extraTargets` Transaction Signing
// ---------------------------------------------------------------------------

function encodeLength(len, offset) {
  if (len < 56) return new Uint8Array([len + offset]);
  let hex = len.toString(16);
  if (hex.length % 2 === 1) hex = '0' + hex;
  const lenBytes = hexToBytes(hex);
  return concatBytes(new Uint8Array([offset + 55 + lenBytes.length]), lenBytes);
}

export function encodeRlpBytes(item) {
  if (Array.isArray(item)) {
    const encodedItems = item.map((sub) => encodeRlpBytes(sub));
    const payload = concatBytes(...encodedItems);
    return concatBytes(encodeLength(payload.length, 0xc0), payload);
  }
  const bytes = typeof item === 'string' ? hexToBytes(item) : item;
  if (bytes.length === 1 && bytes[0] < 0x80) return bytes;
  return concatBytes(encodeLength(bytes.length, 0x80), bytes);
}

function bigIntToRlpItem(v) {
  const n = BigInt(v);
  if (n === 0n) return new Uint8Array(0);
  let hex = n.toString(16);
  if (hex.length % 2 === 1) hex = '0' + hex;
  return hexToBytes(hex);
}

export function computeRawTxHash(rawTxHex) {
  return keccak256Hex(hexToBytes(rawTxHex)).toLowerCase();
}

/**
 * Deterministically compute the deployed contract address for a `CREATE` (`to: null`)
 * transaction from `(senderAddr, nonce)` via `keccak256(rlp([sender, nonce]))[12..32]`.
 */
export function computeCreateAddress(senderAddr, nonce = 0n) {
  const addrBytes = hexToBytes(senderAddr).slice(-20);
  const rlp = encodeRlpBytes([addrBytes, bigIntToRlpItem(BigInt(nonce))]);
  return bytesToHex(keccak256Bytes(rlp).slice(12), true).toLowerCase();
}

export const SLX_ZEROGAS_TX_TYPE = 0x53;
export const SLX_SOVEREIGN_TX_TYPE = 0x54;
export const AUTH_MODE_HD_LEAF = 0x01;
export const AUTH_MODE_SUBNET_JOIN = 0x02;
export const AUTH_MODE_PQ_ROOT = 0x03;

function _shouldUseLegacyRlp(legacyRlp) {
  return legacyRlp === true;
}

function signLexiconTxSingle({
  privateKey,
  nonce,
  to = null,
  value = 0n,
  data = '0x',
  salt = 0n,
  gasLimit = 5_000_000n,
  gasPrice = 1_000_000_000n,
  chainId = 1337n,
  extraTargets = [],
  legacyRlp = undefined,
}) {
  const toBytes = to ? hexToBytes(to) : new Uint8Array(0);
  const dataBytes = typeof data === 'string' ? hexToBytes(data) : data;
  const targetSet = [];
  if (to) targetSet.push(String(to).toLowerCase());
  for (const t of extraTargets || []) {
    if (!t) continue;
    const low = String(t).toLowerCase();
    if (!targetSet.includes(low)) targetSet.push(low);
  }
  const targetItems = targetSet.map((a) => hexToBytes(a));

  if (_shouldUseLegacyRlp(legacyRlp)) {
    const preimage = encodeRlpBytes([
      bigIntToRlpItem(nonce),
      bigIntToRlpItem(gasPrice),
      bigIntToRlpItem(gasLimit),
      toBytes,
      bigIntToRlpItem(value),
      dataBytes,
      targetItems,
      bigIntToRlpItem(chainId),
      new Uint8Array(0),
      new Uint8Array(0),
    ]);
    const digest = keccak256Bytes(preimage);
    const sig = signSecp256k1(privateKey, digest);
    const v = BigInt(sig.yParity) + BigInt(chainId) * 2n + 35n;
    const rawTx = encodeRlpBytes([
      bigIntToRlpItem(nonce),
      bigIntToRlpItem(gasPrice),
      bigIntToRlpItem(gasLimit),
      toBytes,
      bigIntToRlpItem(value),
      dataBytes,
      bigIntToRlpItem(v),
      bigIntToRlpItem(sig.r),
      bigIntToRlpItem(sig.s),
      targetItems,
    ]);
    return bytesToHex(rawTx, true);
  }

  // SuperLexicon Zero-Gas Typed Envelope (`0x53 || rlp([nonce, salt, to, value, data, v, r, s, targetItems])`):
  // No user-sent `gasPrice` or `gasLimit`; node estimates gas at mempool admission and enforces max VM budget.
  const cleanSalt = BigInt(salt || 0n);
  const rlpPre = encodeRlpBytes([
    bigIntToRlpItem(nonce),
    bigIntToRlpItem(cleanSalt),
    toBytes,
    bigIntToRlpItem(value),
    dataBytes,
    targetItems,
    bigIntToRlpItem(chainId),
    new Uint8Array(0),
    new Uint8Array(0),
  ]);
  const preimage = new Uint8Array(1 + rlpPre.length);
  preimage[0] = SLX_ZEROGAS_TX_TYPE;
  preimage.set(rlpPre, 1);

  const digest = keccak256Bytes(preimage);
  const sig = signSecp256k1(privateKey, digest);
  const v = BigInt(sig.yParity) + BigInt(chainId) * 2n + 35n;

  const rlpWire = encodeRlpBytes([
    bigIntToRlpItem(nonce),
    bigIntToRlpItem(cleanSalt),
    toBytes,
    bigIntToRlpItem(value),
    dataBytes,
    bigIntToRlpItem(v),
    bigIntToRlpItem(sig.r),
    bigIntToRlpItem(sig.s),
    targetItems,
  ]);
  const rawTx = new Uint8Array(1 + rlpWire.length);
  rawTx[0] = SLX_ZEROGAS_TX_TYPE;
  rawTx.set(rlpWire, 1);

  return bytesToHex(rawTx, true);
}

const _signedTxMetaMap = new Map();

function _recordSignedTxMeta(txHashHex, { privateKey, nonce, to, data, extraTargets }) {
  if (!txHashHex || !privateKey) return;
  try {
    const cleanHash = String(txHashHex).toLowerCase();
    const from = computeAddress(privateKey).toLowerCase();
    const toClean = to ? String(to).toLowerCase() : null;
    const dataHex = typeof data === 'string' ? data : bytesToHex(data || new Uint8Array(0), true);
    const targets = Array.from(
      new Set([toClean, ...(extraTargets || [])].filter(Boolean).map((a) => String(a).toLowerCase()))
    );
    const appCtx =
      typeof globalThis !== 'undefined' && globalThis.window?.__SLX_CURRENT_APP__
        ? globalThis.window.__SLX_CURRENT_APP__
        : null;
    const pageSlug =
      appCtx?.appId ||
      (typeof globalThis !== 'undefined' && globalThis.document?.body?.dataset?.slxAppSlug) ||
      '';
    _signedTxMetaMap.set(cleanHash, {
      txHash: cleanHash,
      from,
      to: toClean,
      nonce: Number(BigInt(nonce || 0n)),
      dataHex,
      extraTargets: targets,
      appId: pageSlug,
      appTitle: appCtx?.appTitle || '',
      signedAtMs: Date.now(),
    });
    if (_signedTxMetaMap.size > 256) {
      const oldest = _signedTxMetaMap.keys().next().value;
      if (oldest) _signedTxMetaMap.delete(oldest);
    }
  } catch (_) {}
}

export function getSignedTxMetadata(txHashOrRawHex) {
  if (!txHashOrRawHex) return null;
  const s = String(txHashOrRawHex).toLowerCase();
  if (_signedTxMetaMap.has(s)) return _signedTxMetaMap.get(s);
  if (s.length > 66) {
    try {
      const h = computeRawTxHash(s);
      return _signedTxMetaMap.get(h) || null;
    } catch (_) {}
  }
  return null;
}

/**
 * Sign a SuperLexicon zero-gas transaction AND optionally enforce canonical intra-block `txHash`
 * ordering (`txHash > lowerBoundHashHex`) via `salt` so dependent transactions execute sequentially
 * in a single block! Returns `{ raw, txHash, saltUsed, gasLimitUsed }`.
 */
export function signOrderedLexiconTx({
  privateKey,
  nonce,
  to = null,
  value = 0n,
  data = '0x',
  gasLimit = 5_000_000n,
  gasPrice = 50_000_000_000n,
  chainId = 1337n,
  extraTargets = [],
  lowerBoundHashHex = null,
  candidatePool = 12,
  maxSalt = 192n,
  legacyRlp = undefined,
}) {
  const useLegacy = _shouldUseLegacyRlp(legacyRlp);
  const baseGas = BigInt(gasLimit || 5_000_000n);
  const lb = lowerBoundHashHex ? String(lowerBoundHashHex).toLowerCase() : null;
  if (!lb) {
    const raw = signLexiconTxSingle({
      privateKey,
      nonce,
      to,
      value,
      data,
      salt: 0n,
      gasLimit: baseGas,
      gasPrice,
      chainId,
      extraTargets,
      legacyRlp: useLegacy,
    });
    const txHash = computeRawTxHash(raw);
    _recordSignedTxMeta(txHash, { privateKey, nonce, to, data, extraTargets });
    return { raw, txHash, saltUsed: 0n, gasLimitUsed: useLegacy ? baseGas : 0n };
  }

  let best = null;
  let valid = 0;
  const hardCap = BigInt(maxSalt) > 256n ? BigInt(maxSalt) : 256n;
  for (let salt = 0n; salt < hardCap; salt++) {
    if (salt >= BigInt(maxSalt) && valid > 0) break;
    const tryGas = useLegacy ? baseGas + salt : 0n;
    const raw = signLexiconTxSingle({
      privateKey,
      nonce,
      to,
      value,
      data,
      salt,
      gasLimit: tryGas,
      gasPrice,
      chainId,
      extraTargets,
      legacyRlp: useLegacy,
    });
    const txHash = computeRawTxHash(raw);
    if (txHash > lb) {
      if (!best || txHash < best.txHash) {
        best = { raw, txHash, saltUsed: salt, gasLimitUsed: tryGas };
      }
      valid += 1;
      if (valid >= candidatePool) break;
    }
  }
  if (best) {
    _recordSignedTxMeta(best.txHash, { privateKey, nonce, to, data, extraTargets });
    return best;
  }

  const fallback = signLexiconTxSingle({
    privateKey,
    nonce,
    to,
    value,
    data,
    salt: 0n,
    gasLimit: baseGas,
    gasPrice,
    chainId,
    extraTargets,
    legacyRlp: useLegacy,
  });
  const fallbackHash = computeRawTxHash(fallback);
  _recordSignedTxMeta(fallbackHash, { privateKey, nonce, to, data, extraTargets });
  return { raw: fallback, txHash: fallbackHash, saltUsed: 0n, gasLimitUsed: useLegacy ? baseGas : 0n };
}

/**
 * Sign a SuperLexicon 10-field EIP-155 `$0`-gas transaction and return the `0x`-prefixed RLP hex string.
 * Supports optional `lowerBoundHashHex` for same-block sequential pipelining.
 */
export function signLexiconTx(txParams) {
  if (txParams && txParams.lowerBoundHashHex) {
    return signOrderedLexiconTx(txParams).raw;
  }
  const raw = signLexiconTxSingle(txParams);
  if (txParams?.privateKey) {
    _recordSignedTxMeta(computeRawTxHash(raw), txParams);
  }
  return raw;
}

// ---------------------------------------------------------------------------
// 5. `0x54` Hash-Anchored Sovereign Account Envelope (`SLH-DSA-SHAKE-128s` + 512-Leaf HD Tree)
// ---------------------------------------------------------------------------

function _u16LeBytes(v) {
  const n = Number(v) & 0xffff;
  return new Uint8Array([n & 0xff, (n >>> 8) & 0xff]);
}

function _u32LeBytes(v) {
  const n = Number(v) >>> 0;
  return new Uint8Array([n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, (n >>> 24) & 0xff]);
}

function _u64LeBytes(v) {
  let n = BigInt(v);
  const out = new Uint8Array(8);
  for (let i = 0; i < 8; i++) {
    out[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  return out;
}

function _buildTargetItems(to, extraTargets) {
  const targetSet = [];
  if (to) targetSet.push(String(to).toLowerCase());
  for (const t of extraTargets || []) {
    if (!t) continue;
    const low = String(t).toLowerCase();
    if (!targetSet.includes(low)) targetSet.push(low);
  }
  return targetSet.map((a) => hexToBytes(a).slice(-20));
}

export function computeSovereignSigningDigest({
  chainUuid,
  sender,
  nonce = 0n,
  salt = 0n,
  to = null,
  value = 0n,
  data = '0x',
  extraTargets = [],
  hdRootUpdate = null,
}) {
  const chainUuid16 = parseChainUuid(chainUuid);
  const sender20 = (sender instanceof Uint8Array ? sender : hexToBytes(sender)).slice(-20);
  const toBytes = to ? hexToBytes(to).slice(-20) : new Uint8Array(0);
  const dataBytes = typeof data === 'string' ? hexToBytes(data) : data;
  const targetItems = _buildTargetItems(to, extraTargets);

  const body = encodeRlpBytes([
    bigIntToRlpItem(nonce),
    bigIntToRlpItem(salt),
    toBytes,
    bigIntToRlpItem(value),
    dataBytes,
    targetItems,
  ]);
  const hdFlagAndRoot = hdRootUpdate
    ? concatBytes(new Uint8Array([1]), hdRootUpdate instanceof Uint8Array ? hdRootUpdate : hexToBytes(hdRootUpdate))
    : new Uint8Array([0]);

  const preimage = concatBytes(
    chainUuid16,
    sender20,
    _u32LeBytes(body.length),
    body,
    hdFlagAndRoot
  );
  return wasmBlake3Domain(utf8ToBytes('SLX_SOVEREIGN_0X54_SIGN_PREIMAGE_V1'), preimage);
}

export function encodeSovereignWitness(spec) {
  if (spec.mode === AUTH_MODE_HD_LEAF) {
    let flags = 0;
    if (spec.merkleProof288) flags |= 0x01;
    if (spec.nextHdRoot32) flags |= 0x02;
    return concatBytes(
      new Uint8Array([AUTH_MODE_HD_LEAF, flags]),
      _u16LeBytes(spec.leafIdx),
      spec.sig65,
      spec.merkleProof288 || new Uint8Array(0),
      spec.nextHdRoot32 || new Uint8Array(0)
    );
  }
  if (spec.mode === AUTH_MODE_SUBNET_JOIN) {
    return concatBytes(
      new Uint8Array([AUTH_MODE_SUBNET_JOIN]),
      _u16LeBytes(spec.joinIdx || 0),
      _u64LeBytes(spec.powNonce ?? 0n),
      spec.pqRootHash32,
      spec.joinRoot32,
      spec.subnetHdRoot32,
      spec.joinProof192,
      spec.sig65
    );
  }
  if (spec.mode === AUTH_MODE_PQ_ROOT) {
    let flags = 0;
    if (spec.joinRootIfInit32) flags |= 0x01;
    if (spec.newHdRoot32) flags |= 0x02;
    return concatBytes(
      new Uint8Array([AUTH_MODE_PQ_ROOT, flags]),
      spec.slhPk32,
      spec.joinRootIfInit32 || new Uint8Array(0),
      spec.newHdRoot32 || new Uint8Array(0),
      spec.slhSig7856
    );
  }
  throw new Error(`Unsupported SovereignAuthWitness mode: ${spec.mode}`);
}

/**
 * Stateful client-side `0x54` Sovereign Account Wallet:
 *  - Permanent global 20-byte `address` (`0x...`) across all subnets
 *  - Automatic `nonce == 0` `SubnetJoin` onboarding (`364 B` witness + 12-bit BLAKE3 PoW)
 *  - Per-subnet `512`-leaf hardened `secp256k1` HD tree cache + `69 B` active-ring proof omission
 *  - Automatic leaf `#511` -> `batchEpoch + 1` in-band `hd_root` rollover (`0` SLH-DSA signatures!)
 *  - Cold `SLH-DSA-SHAKE-128s` (`FIPS 205`) `PqRoot` emergency cutover & key rotation
 */
export class SlxSovereignAccount {
  constructor(masterSeedInput, { deviceSlot = 0, powBits = 12 } = {}) {
    this.seedBytes =
      masterSeedInput instanceof Uint8Array
        ? new Uint8Array(masterSeedInput)
        : typeof masterSeedInput === 'string' && masterSeedInput.startsWith('0x')
          ? hexToBytes(masterSeedInput)
          : utf8ToBytes(String(masterSeedInput));
    if (this.seedBytes.length < 16) {
      throw new Error('Master seed for SlxSovereignAccount must be at least 16 bytes');
    }
    this.deviceSlot = deviceSlot >>> 0;
    this.powBits = powBits >>> 0;
    this.roots = wasmDeriveSovereignRoots(this.seedBytes, this.deviceSlot);
    this.senderBytes = this.roots.sender;
    this.address = bytesToHex(this.roots.sender, true).toLowerCase();
    this.pqRootHashHex = bytesToHex(this.roots.pqRootHash, true).toLowerCase();
    this.joinRootHex = bytesToHex(this.roots.joinRoot, true).toLowerCase();
    this._batchTreeCache = new Map(); // `${shortUuid}:${batchEpoch}` -> { hdRoot, treeNodes }
  }

  getBatchTree(chainUuidInput, batchEpoch = 0) {
    const chainUuid16 = parseChainUuid(chainUuidInput);
    const shortId = wasmEncodeShortUuid(chainUuid16);
    const key = `${shortId}:${batchEpoch >>> 0}`;
    let hit = this._batchTreeCache.get(key);
    if (!hit) {
      hit = wasmBuildHdBatchTree(this.seedBytes, chainUuid16, this.deviceSlot, batchEpoch >>> 0);
      this._batchTreeCache.set(key, hit);
    }
    return { chainUuid16, shortId, ...hit };
  }

  signTx({
    chainUuid,
    nonce = 0n,
    salt = 0n,
    to = null,
    value = 0n,
    data = '0x',
    extraTargets = [],
    sovereignState = null,
    currentBlock = 0,
    leafIdx = null,
    batchEpoch = null,
    joinIdx = 0,
    forcePqRoot = false,
    newBatchEpochOnPq = null,
  }) {
    const chainUuid16 = parseChainUuid(chainUuid);
    const nonceBig = BigInt(nonce);
    const saltBig = BigInt(salt || 0n);
    const valBig = BigInt(value || 0n);
    const toBytes = to ? hexToBytes(to).slice(-20) : new Uint8Array(0);
    const dataBytes = typeof data === 'string' ? hexToBytes(data) : data;
    const targetItems = _buildTargetItems(to, extraTargets);

    const initialized =
      sovereignState !== null ? Boolean(sovereignState.initialized) : nonceBig > 0n;

    let witnessBytes;
    let modeUsed;

    if (forcePqRoot) {
      const targetBatch =
        newBatchEpochOnPq !== null
          ? newBatchEpochOnPq >>> 0
          : ((sovereignState?.batch_epoch ?? batchEpoch ?? 0) + 1) >>> 0;
      const nextTree = this.getBatchTree(chainUuid16, targetBatch);
      const joinRootIfInit32 = initialized ? null : this.roots.joinRoot;
      const digest = computeSovereignSigningDigest({
        chainUuid: chainUuid16,
        sender: this.senderBytes,
        nonce: nonceBig,
        salt: saltBig,
        to,
        value: valBig,
        data: dataBytes,
        extraTargets,
        hdRootUpdate: nextTree.hdRoot,
      });
      const slhSig7856 = wasmSlhSign(this.roots.slhSk, digest, randomBytes(32));
      witnessBytes = encodeSovereignWitness({
        mode: AUTH_MODE_PQ_ROOT,
        slhPk32: this.roots.slhPk,
        joinRootIfInit32,
        newHdRoot32: nextTree.hdRoot,
        slhSig7856,
      });
      modeUsed = 'pq_root';
    } else if (!initialized && nonceBig === 0n) {
      const batch0 = this.getBatchTree(chainUuid16, 0);
      const joinMat = wasmDeriveSubnetJoinMaterial(this.seedBytes, this.deviceSlot, joinIdx & 0x3f);
      const digest = computeSovereignSigningDigest({
        chainUuid: chainUuid16,
        sender: this.senderBytes,
        nonce: 0n,
        salt: saltBig,
        to,
        value: valBig,
        data: dataBytes,
        extraTargets,
        hdRootUpdate: batch0.hdRoot,
      });
      const powNonce = wasmSolveGenesisPow(chainUuid16, this.senderBytes, digest, this.powBits);
      const sig65 = wasmSecpSign65(joinMat.joinPriv32, digest);
      witnessBytes = encodeSovereignWitness({
        mode: AUTH_MODE_SUBNET_JOIN,
        joinIdx: joinIdx & 0x3f,
        powNonce,
        pqRootHash32: this.roots.pqRootHash,
        joinRoot32: this.roots.joinRoot,
        subnetHdRoot32: batch0.hdRoot,
        joinProof192: joinMat.joinProof192,
        sig65,
      });
      modeUsed = 'subnet_join';
    } else {
      const stateBatch = sovereignState?.batchEpoch ?? sovereignState?.batch_epoch;
      const stateMinLeaf = sovereignState?.minLeafIdx ?? sovereignState?.min_leaf_idx;
      const stateRing = sovereignState?.activeRing ?? sovereignState?.active_ring;

      const effBatch =
        batchEpoch !== null
          ? batchEpoch >>> 0
          : stateBatch !== undefined
            ? stateBatch >>> 0
            : Number((nonceBig > 0n ? nonceBig - 1n : 0n) / 512n);
      const effLeaf =
        leafIdx !== null
          ? leafIdx & 0x1ff
          : stateMinLeaf !== undefined
            ? Math.min(511, stateMinLeaf >>> 0)
            : Number((nonceBig > 0n ? nonceBig - 1n : 0n) % 512n);

      const curTree = this.getBatchTree(chainUuid16, effBatch);
      const leafMat = wasmExtractHdLeaf(
        this.seedBytes,
        chainUuid16,
        this.deviceSlot,
        effBatch,
        effLeaf,
        curTree.treeNodes
      );

      let nextHdRoot32 = null;
      if (effLeaf === 511) {
        nextHdRoot32 = this.getBatchTree(chainUuid16, effBatch + 1).hdRoot;
      }

      // Check whether `(effBatch, effLeaf)` is already warm in the node's 4-slot `activeRing`
      const effCurBlk = currentBlock || Number(sovereignState?.currentBlock || 0);
      let omitProof = false;
      if (
        effLeaf < 511 &&
        Array.isArray(stateRing) &&
        effCurBlk > 0
      ) {
        omitProof = stateRing.some(
          (slot) =>
            Number(slot.batchEpoch ?? slot.batch_epoch) === effBatch &&
            Number(slot.leafIdx ?? slot.leaf_idx) === effLeaf &&
            Number(slot.expiresBlock ?? slot.expires_block) > effCurBlk
        );
      }

      const digest = computeSovereignSigningDigest({
        chainUuid: chainUuid16,
        sender: this.senderBytes,
        nonce: nonceBig,
        salt: saltBig,
        to,
        value: valBig,
        data: dataBytes,
        extraTargets,
        hdRootUpdate: nextHdRoot32,
      });
      const sig65 = wasmSecpSign65(leafMat.leafPriv32, digest);
      witnessBytes = encodeSovereignWitness({
        mode: AUTH_MODE_HD_LEAF,
        leafIdx: effLeaf,
        sig65,
        merkleProof288: omitProof ? null : leafMat.merkleProof288,
        nextHdRoot32,
      });
      modeUsed = omitProof ? 'hd_leaf_cached_69b' : 'hd_leaf_merkle';
    }

    const rlpWire = encodeRlpBytes([
      chainUuid16,
      this.senderBytes,
      bigIntToRlpItem(nonceBig),
      bigIntToRlpItem(saltBig),
      toBytes,
      bigIntToRlpItem(valBig),
      dataBytes,
      targetItems,
      witnessBytes,
    ]);
    const rawBytes = new Uint8Array(1 + rlpWire.length);
    rawBytes[0] = SLX_SOVEREIGN_TX_TYPE;
    rawBytes.set(rlpWire, 1);
    const raw = bytesToHex(rawBytes, true);
    const txHash = keccak256Hex(rawBytes).toLowerCase();
    return {
      raw,
      txHash,
      sender: this.address,
      witnessBytesLen: witnessBytes.length,
      rawBytesLen: rawBytes.length,
      modeUsed,
    };
  }
}

export function verifyPqSignature(algId, pubKeyBytes, messageBytes, sigBytes) {
  return wasmVerifyPqSig(algId, pubKeyBytes, messageBytes, sigBytes);
}
