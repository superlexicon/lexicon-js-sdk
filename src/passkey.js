/**
 * @superlexicon/sdk/passkey
 *
 * Seedless W3C WebAuthn / FIDO2 (`NIST P-256` `ES256`) Hardware Passkey Custody, Constant-Salt `PRF`
 * `AES-256-GCM` E2EE Backup, Device-to-Device Post-Quantum `ML-KEM-1024` Pairing, & Corporate
 * Treasury Circuit-Breaker Step-Up Helpers:
 *  - Pure-JS synchronous FIPS 180-4 `sha256Bytes` & unpadded `base64url` helpers
 *  - ASN.1 DER `(r, s)` -> canonical `64`-byte low-`S` `NIST P-256` signature normalizer
 *  - SPKI & CBOR `attestationObject` `authData` parser (`pk64`, `credIdHash`, `rpIdHash`, `aaguid`, `BE/BS` flags)
 *  - Ecosystem + `BE` (`0x08`) + iPadOS `maxTouchPoints` biometric/device auto-detector
 *  - Constant-salt `PRF` (`SHA256("SLX-PASSKEY-PRF-E2EE-V1")`) `HKDF-SHA256` + `AES-256-GCM` `60B` E2EE wrapper
 *  - Stateless QR `pairPriv` + `ML-KEM-1024` (`1,600B` / `1,660B`) device-to-device E2EE handoff + 4-digit SAS
 *  - Full ABI encoders & binary decoders for `Identity` v7 Passkeys and `AccountingLedger` Treasury Guard + `Q32.32` IFRS 9
 */

import {
  hexToBytes,
  bytesToHex,
  utf8ToBytes,
  bytesToUtf8,
  concatBytes,
  randomBytes,
  keccak256Bytes,
  selectorBytes,
  parseChainUuid,
  generatePrivateKeyHex,
  deriveKeypairInfo,
  signSecp256k1,
} from './crypto.js';
import {
  ZERO_ADDR,
  ZERO_BYTES32,
  u16BEBytes,
  u64BEBytes,
  readU16BE,
  readU32BE,
  readU64BE,
  encodeAbi,
} from './abi.js';
import {
  HYBRID_KEM_EK_LEN,
  HYBRID_SEALED_KEY32_LEN,
  wasmHybridKemKeygen,
  wasmHybridSealKey32,
  wasmHybridOpenKey32,
} from './vendor/slx-crypto-wasm.js';

// ============================================================================
// 1. Synchronous FIPS 180-4 SHA-256 & Base64URL Utilities
// ============================================================================

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function rotr32(x, n) {
  return (x >>> n) | (x << (32 - n));
}

export function sha256Bytes(input) {
  const msg =
    input instanceof Uint8Array
      ? input
      : typeof input === 'string'
        ? input.startsWith('0x')
          ? hexToBytes(input)
          : utf8ToBytes(input)
        : new Uint8Array(input || []);

  const bitLen = msg.length * 8;
  const padZero = (55 - (msg.length % 64) + 64) % 64;
  const totalLen = msg.length + 1 + padZero + 8;
  const buf = new Uint8Array(totalLen);
  buf.set(msg);
  buf[msg.length] = 0x80;
  const hi = Math.floor(bitLen / 0x100000000);
  const lo = bitLen >>> 0;
  buf[totalLen - 8] = (hi >>> 24) & 0xff;
  buf[totalLen - 7] = (hi >>> 16) & 0xff;
  buf[totalLen - 6] = (hi >>> 8) & 0xff;
  buf[totalLen - 5] = hi & 0xff;
  buf[totalLen - 4] = (lo >>> 24) & 0xff;
  buf[totalLen - 3] = (lo >>> 16) & 0xff;
  buf[totalLen - 2] = (lo >>> 8) & 0xff;
  buf[totalLen - 1] = lo & 0xff;

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;
  const w = new Uint32Array(64);

  for (let off = 0; off < totalLen; off += 64) {
    for (let i = 0; i < 16; i++) {
      const p = off + i * 4;
      w[i] = ((buf[p] << 24) | (buf[p + 1] << 16) | (buf[p + 2] << 8) | buf[p + 3]) >>> 0;
    }
    for (let i = 16; i < 64; i++) {
      const s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g;
      g = f;
      f = e;
      e = (d + t1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const hs = [h0, h1, h2, h3, h4, h5, h6, h7];
  for (let i = 0; i < 8; i++) {
    const v = hs[i];
    out[i * 4] = (v >>> 24) & 0xff;
    out[i * 4 + 1] = (v >>> 16) & 0xff;
    out[i * 4 + 2] = (v >>> 8) & 0xff;
    out[i * 4 + 3] = v & 0xff;
  }
  return out;
}

const B64URL_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

export function base64UrlEncode(bytesInput) {
  const b = bytesInput instanceof Uint8Array ? bytesInput : new Uint8Array(bytesInput || []);
  let out = '';
  let i = 0;
  while (i + 3 <= b.length) {
    const n = (b[i] << 16) | (b[i + 1] << 8) | b[i + 2];
    out +=
      B64URL_ALPHABET[(n >>> 18) & 63] +
      B64URL_ALPHABET[(n >>> 12) & 63] +
      B64URL_ALPHABET[(n >>> 6) & 63] +
      B64URL_ALPHABET[n & 63];
    i += 3;
  }
  const rem = b.length - i;
  if (rem === 1) {
    const n = b[i] << 16;
    out += B64URL_ALPHABET[(n >>> 18) & 63] + B64URL_ALPHABET[(n >>> 12) & 63];
  } else if (rem === 2) {
    const n = (b[i] << 16) | (b[i + 1] << 8);
    out +=
      B64URL_ALPHABET[(n >>> 18) & 63] +
      B64URL_ALPHABET[(n >>> 12) & 63] +
      B64URL_ALPHABET[(n >>> 6) & 63];
  }
  return out;
}

export function base64UrlDecode(str) {
  const clean = String(str || '').replace(/=+$/g, '').replace(/\+/g, '-').replace(/\//g, '_');
  const vals = [];
  for (let i = 0; i < clean.length; i++) {
    const idx = B64URL_ALPHABET.indexOf(clean[i]);
    if (idx >= 0) vals.push(idx);
  }
  const out = new Uint8Array(Math.floor((vals.length * 6) / 8));
  let bitBuf = 0;
  let bits = 0;
  let pos = 0;
  for (const v of vals) {
    bitBuf = (bitBuf << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[pos++] = (bitBuf >>> bits) & 0xff;
    }
  }
  return out;
}

// ============================================================================
// 2. NIST P-256 Low-S DER Normalizer & Attestation Public-Key Extractor
// ============================================================================

export const P256_ORDER_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
export const P256_HALF_N = P256_ORDER_N >> 1n;

export const PASSKEY_STATUS_EMPTY = 0;
export const PASSKEY_STATUS_ACTIVE = 1;
export const PASSKEY_STATUS_REVOKED = 2;

export const PASSKEY_MODALITY = {
  AUTO_BIOMETRIC: 0,
  FACE_ID: 1,
  FINGERPRINT: 2,
  HARDWARE_KEY: 3,
};

export const WEBAUTHN_FLAG_UP = 0x01;
export const WEBAUTHN_FLAG_UV = 0x04;
export const WEBAUTHN_FLAG_BE = 0x08;
export const WEBAUTHN_FLAG_BS = 0x10;
export const PRF_WRAPPED_E2EE_LEN = 60;
export const PASSKEY_AUTO_SLOT = 0xff;

/**
 * Constant global `PRF` evaluation salt (`SHA256("SLX-PASSKEY-PRF-E2EE-V1")`) so wiped-browser
 * `navigator.credentials.get()` discovers `identityAddr` (`userHandle`) AND evaluates `PRF` in 1 scan!
 */
export const PRF_GLOBAL_EVAL_SALT32 = sha256Bytes('SLX-PASSKEY-PRF-E2EE-V1');

function bigIntFromBeBytes(bytes) {
  let v = 0n;
  for (let i = 0; i < bytes.length; i++) {
    v = (v << 8n) | BigInt(bytes[i]);
  }
  return v;
}

function bigIntToBeBytes32(val) {
  let v = BigInt(val);
  const out = new Uint8Array(32);
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

/**
 * Converts WebAuthn's ASN.1 DER ECDSA signature (`0x30 <len> 0x02 <rLen> <r> 0x02 <sLen> <s>`)
 * or raw `64`-byte `r || s` into canonical low-`S` `64`-byte `r || s` required by `host_sig_verify`.
 */
export function normalizeP256SignatureLowS64(sigInput) {
  const b = sigInput instanceof Uint8Array ? sigInput : new Uint8Array(sigInput || []);
  let r;
  let s;
  if (b.length === 64) {
    r = bigIntFromBeBytes(b.subarray(0, 32));
    s = bigIntFromBeBytes(b.subarray(32, 64));
  } else {
    if (b.length < 8 || b[0] !== 0x30) {
      throw new Error('Invalid P-256 ASN.1 DER signature header');
    }
    let pos = 1;
    if (b[pos] & 0x80) {
      const lenBytes = b[pos] & 0x7f;
      pos += 1 + lenBytes;
    } else {
      pos += 1;
    }
    if (pos + 2 > b.length || b[pos] !== 0x02) {
      throw new Error('Invalid DER INTEGER tag for r');
    }
    const rLen = b[pos + 1];
    pos += 2;
    if (pos + rLen + 2 > b.length) throw new Error('Truncated DER r');
    r = bigIntFromBeBytes(b.subarray(pos, pos + rLen));
    pos += rLen;
    if (b[pos] !== 0x02) throw new Error('Invalid DER INTEGER tag for s');
    const sLen = b[pos + 1];
    pos += 2;
    if (pos + sLen > b.length) throw new Error('Truncated DER s');
    s = bigIntFromBeBytes(b.subarray(pos, pos + sLen));
  }
  if (r <= 0n || r >= P256_ORDER_N || s <= 0n || s >= P256_ORDER_N) {
    throw new Error('Out-of-range P-256 signature scalar');
  }
  if (s > P256_HALF_N) {
    s = P256_ORDER_N - s;
  }
  return concatBytes(bigIntToBeBytes32(r), bigIntToBeBytes32(s));
}

/**
 * Extracts raw `64`-byte `X || Y` `NIST P-256` public key from SPKI DER (`response.getPublicKey()`)
 * or uncompressed `65`-byte `0x04 || X || Y`.
 */
export function extractP256PubKey64FromSpki(spkiInput) {
  const b = spkiInput instanceof Uint8Array ? spkiInput : new Uint8Array(spkiInput || []);
  if (b.length === 64) return new Uint8Array(b);
  if (b.length === 65 && b[0] === 0x04) return b.slice(1, 65);
  // Standard P-256 SubjectPublicKeyInfo ends with `03 42 00 04 <X:32> <Y:32>` (91 bytes total)
  if (b.length >= 68 && b[b.length - 65] === 0x04 && b[b.length - 66] === 0x00) {
    return b.slice(b.length - 64);
  }
  throw new Error(`Unsupported P-256 public key format (${b.length} bytes)`);
}

/**
 * Minimal CBOR reader sufficient to extract `authData` from `attestationObject` and `(X, Y)` from
 * `COSE_Key` (`-2 -> X[32]`, `-3 -> Y[32]`) when `getAuthenticatorData()` / `getPublicKey()` are absent.
 */
function decodeCborItem(buf, offset = 0) {
  if (offset >= buf.length) throw new Error('Unexpected CBOR EOF');
  const ib = buf[offset++];
  const major = ib >>> 5;
  const ai = ib & 0x1f;
  let val = 0;
  if (ai < 24) val = ai;
  else if (ai === 24) val = buf[offset++];
  else if (ai === 25) {
    val = (buf[offset] << 8) | buf[offset + 1];
    offset += 2;
  } else if (ai === 26) {
    val = ((buf[offset] << 24) | (buf[offset + 1] << 16) | (buf[offset + 2] << 8) | buf[offset + 3]) >>> 0;
    offset += 4;
  } else {
    throw new Error(`Unsupported CBOR additional info: ${ai}`);
  }

  if (major === 0) return { value: val, offset };
  if (major === 1) return { value: -1 - val, offset };
  if (major === 2) return { value: buf.slice(offset, offset + val), offset: offset + val };
  if (major === 3) return { value: bytesToUtf8(buf.slice(offset, offset + val)), offset: offset + val };
  if (major === 4) {
    const arr = [];
    for (let i = 0; i < val; i++) {
      const it = decodeCborItem(buf, offset);
      arr.push(it.value);
      offset = it.offset;
    }
    return { value: arr, offset };
  }
  if (major === 5) {
    const map = new Map();
    for (let i = 0; i < val; i++) {
      const k = decodeCborItem(buf, offset);
      const v = decodeCborItem(buf, k.offset);
      map.set(k.value, v.value);
      offset = v.offset;
    }
    return { value: map, offset };
  }
  return { value: null, offset };
}

export function parseAttestationAuthData(attestationResponse) {
  let authData = null;
  if (typeof attestationResponse?.getAuthenticatorData === 'function') {
    const ab = attestationResponse.getAuthenticatorData();
    if (ab) authData = new Uint8Array(ab);
  }
  if (!authData && attestationResponse?.attestationObject) {
    const attBytes = new Uint8Array(attestationResponse.attestationObject);
    const { value } = decodeCborItem(attBytes, 0);
    if (value instanceof Map && value.get('authData') instanceof Uint8Array) {
      authData = value.get('authData');
    }
  }
  if (!authData || authData.length < 55) {
    throw new Error('Missing attested credential data in WebAuthn registration');
  }
  const rpIdHash = authData.slice(0, 32);
  const authFlags = authData[32];
  const signCount = readU32BE(authData, 33);
  const aaguidBytes = authData.slice(37, 53);
  const aaguidHex = bytesToHex(aaguidBytes, false).toLowerCase();
  const credIdLen = (authData[53] << 8) | authData[54];
  const credId = authData.slice(55, 55 + credIdLen);

  let pk64 = null;
  if (typeof attestationResponse?.getPublicKey === 'function') {
    const spki = attestationResponse.getPublicKey();
    if (spki) pk64 = extractP256PubKey64FromSpki(new Uint8Array(spki));
  }
  if (!pk64) {
    const coseSlice = authData.slice(55 + credIdLen);
    const { value: coseMap } = decodeCborItem(coseSlice, 0);
    const x = coseMap instanceof Map ? coseMap.get(-2) : null;
    const y = coseMap instanceof Map ? coseMap.get(-3) : null;
    if (!(x instanceof Uint8Array) || x.length !== 32 || !(y instanceof Uint8Array) || y.length !== 32) {
      throw new Error('Failed to decode P-256 (X, Y) coordinates from COSE_Key');
    }
    pk64 = concatBytes(x, y);
  }
  return {
    authData,
    rpIdHash,
    authFlags,
    signCount,
    aaguidHex,
    credId,
    credIdHash: keccak256Bytes(credId),
    pk64,
  };
}

// ============================================================================
// 3. AAGUID + `BE` (`0x08`) + iPadOS `maxTouchPoints` Biometric Auto-Detector
// ============================================================================

const KNOWN_AAGUIDS = {
  fbfc3007154e4ecc8c0b6e020557d7bd: { provider: 'Apple Passkeys', ecosystem: 'apple' },
  dd4ec289e01d41c9bb8970fa845d4bf2: { provider: 'Apple iCloud Keychain', ecosystem: 'apple' },
  ea9b8d664d011d213ce4b6b48cb575d4: { provider: 'Google Password Manager', ecosystem: 'google' },
  '08987058cadc4b81b6e130de50dcbe96': { provider: 'Windows Hello', ecosystem: 'windows' },
  '9ddd1817af5a4672a2b93e3dd95000a9': { provider: 'Windows Hello', ecosystem: 'windows' },
  '6028b017b1d44c02b4b3afcdafc96bb2': { provider: 'Windows Hello', ecosystem: 'windows' },
  d8522d9f575b486688a9ba99fa02f35b: {
    provider: 'YubiKey Bio',
    ecosystem: 'yubikey_bio',
    fixedModality: PASSKEY_MODALITY.FINGERPRINT,
  },
  '73bb0cd4e50249b89c6fb59445bf720b': {
    provider: 'YubiKey Bio',
    ecosystem: 'yubikey_bio',
    fixedModality: PASSKEY_MODALITY.FINGERPRINT,
  },
  '2fc0579f811347ea-b116bb5a8db9202a': { provider: 'YubiKey 5 NFC', ecosystem: 'yubikey' },
  '2fc0579f811347eab116bb5a8db9202a': { provider: 'YubiKey 5 NFC', ecosystem: 'yubikey' },
  ee882879721c491397753dfcce97072a: { provider: 'YubiKey 5', ecosystem: 'yubikey' },
  fa2b99dc9e3942578f924a30d23c4118: { provider: 'YubiKey 5 NFC', ecosystem: 'yubikey' },
};

export function detectPasskeyDeviceMetadata({
  aaguidHex = '',
  authFlags = 0,
  authenticatorAttachment = '',
  userAgent = typeof navigator !== 'undefined' ? navigator.userAgent : '',
  maxTouchPoints = typeof navigator !== 'undefined' ? Number(navigator.maxTouchPoints || 0) : 0,
} = {}) {
  const cleanAaguid = String(aaguidHex || '').replace(/-/g, '').toLowerCase();
  const known = KNOWN_AAGUIDS[cleanAaguid] || null;
  const isSynced = (authFlags & WEBAUTHN_FLAG_BE) !== 0;
  const isSameDevice = authenticatorAttachment === 'platform';
  const ua = String(userAgent || '');

  if (known?.ecosystem === 'yubikey_bio') {
    return {
      label: 'YubiKey Bio - Fingerprint',
      modalityTag: PASSKEY_MODALITY.FINGERPRINT,
      isSynced,
      syncBadge: isSynced ? 'Synced Passkey' : 'Device-Bound Hardware',
      providerName: known.provider,
    };
  }
  if (known?.ecosystem === 'yubikey' || (!isSameDevice && !isSynced && cleanAaguid !== '0'.repeat(32))) {
    return {
      label: `${known?.provider || 'Security Key'} - Hardware`,
      modalityTag: PASSKEY_MODALITY.HARDWARE_KEY,
      isSynced,
      syncBadge: isSynced ? 'Synced Passkey' : 'Device-Bound Hardware',
      providerName: known?.provider || 'FIDO2 Security Key',
    };
  }

  if (isSameDevice) {
    // Distinguish iPadOS Safari (`Macintosh` UA + `maxTouchPoints > 1`) from real MacBooks!
    const isIpad = /iPad/i.test(ua) || (/Macintosh/i.test(ua) && maxTouchPoints > 1);
    if (isIpad) {
      return {
        label: 'iPad - FaceID / TouchID',
        modalityTag: PASSKEY_MODALITY.AUTO_BIOMETRIC,
        isSynced,
        syncBadge: isSynced ? 'Synced Passkey (iCloud)' : 'Device-Bound',
        providerName: known?.provider || 'Apple Passkey',
      };
    }
    if (/iPhone/i.test(ua)) {
      return {
        label: 'iPhone - FaceID',
        modalityTag: PASSKEY_MODALITY.FACE_ID,
        isSynced,
        syncBadge: isSynced ? 'Synced Passkey (iCloud)' : 'Device-Bound',
        providerName: known?.provider || 'Apple Passkey',
      };
    }
    if (/Macintosh|Mac OS X/i.test(ua)) {
      return {
        label: 'Mac - TouchID',
        modalityTag: PASSKEY_MODALITY.FINGERPRINT,
        isSynced,
        syncBadge: isSynced ? 'Synced Passkey (iCloud)' : 'Device-Bound',
        providerName: known?.provider || 'Apple Passkey',
      };
    }
    if (/Android/i.test(ua)) {
      return {
        label: 'Android - Biometric',
        modalityTag: PASSKEY_MODALITY.AUTO_BIOMETRIC,
        isSynced,
        syncBadge: isSynced ? 'Synced Passkey (Google)' : 'Device-Bound',
        providerName: known?.provider || 'Google Passkey',
      };
    }
    if (/Windows/i.test(ua)) {
      return {
        label: 'Windows Hello',
        modalityTag: PASSKEY_MODALITY.AUTO_BIOMETRIC,
        isSynced,
        syncBadge: isSynced ? 'Synced Passkey' : 'Device-Bound TPM',
        providerName: known?.provider || 'Windows Hello',
      };
    }
  }

  if (known?.ecosystem === 'apple') {
    return {
      label: 'Apple - FaceID / TouchID',
      modalityTag: PASSKEY_MODALITY.AUTO_BIOMETRIC,
      isSynced,
      syncBadge: isSynced ? 'Synced Passkey (iCloud)' : 'Device-Bound',
      providerName: known.provider,
    };
  }
  if (known?.ecosystem === 'google') {
    return {
      label: 'Android - Biometric',
      modalityTag: PASSKEY_MODALITY.AUTO_BIOMETRIC,
      isSynced,
      syncBadge: isSynced ? 'Synced Passkey (Google)' : 'Device-Bound',
      providerName: known.provider,
    };
  }
  return {
    label: isSameDevice ? 'Device Passkey' : 'Hardware Security Key',
    modalityTag: isSameDevice ? PASSKEY_MODALITY.AUTO_BIOMETRIC : PASSKEY_MODALITY.HARDWARE_KEY,
    isSynced,
    syncBadge: isSynced ? 'Synced Passkey' : 'Device-Bound Hardware',
    providerName: known?.provider || 'WebAuthn Passkey',
  };
}

export function formatPasskeyModalityBadge(modalityTag) {
  switch (Number(modalityTag)) {
    case PASSKEY_MODALITY.FACE_ID:
      return 'FaceID';
    case PASSKEY_MODALITY.FINGERPRINT:
      return 'Fingerprint / TouchID';
    case PASSKEY_MODALITY.HARDWARE_KEY:
      return 'Hardware Security Key';
    default:
      return 'Biometric (Face / Fingerprint)';
  }
}

export function getWebAuthnEnvironmentSupport() {
  const isBrowser = typeof window !== 'undefined' && typeof navigator !== 'undefined';
  const isSecure = isBrowser ? Boolean(window.isSecureContext) : false;
  const hasCreds =
    isBrowser &&
    isSecure &&
    typeof window.PublicKeyCredential !== 'undefined' &&
    Boolean(navigator.credentials?.create);
  const host = isBrowser ? String(window.location?.hostname || '') : '';
  const isLocalhost = host === 'localhost' || host === '127.0.0.1' || host === '[::1]';
  return {
    supported: hasCreds,
    isSecureContext: isSecure,
    rpId: host || 'localhost',
    isLocalhost,
    qrPairingHttpsReady: isSecure && !isLocalhost && host.length > 0,
  };
}

export function rpIdHashBytes32(rpId) {
  return sha256Bytes(utf8ToBytes(String(rpId || 'localhost').trim().toLowerCase()));
}

// ============================================================================
// 4. Constant-Salt WebAuthn `PRF` -> `AES-256-GCM` (`60B`) E2EE Backup Wrapper
// ============================================================================

async function derivePrfAes256GcmKey(prfOutput32, identityAddrHex, credIdHash32) {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw new Error('WebCrypto subtle API unavailable');
  const prf = prfOutput32 instanceof Uint8Array ? prfOutput32 : new Uint8Array(prfOutput32);
  if (prf.length !== 32) throw new Error('PRF output must be 32 bytes');
  const id20 = hexToBytes(identityAddrHex).slice(-20);
  const ch32 = credIdHash32 instanceof Uint8Array ? credIdHash32 : hexToBytes(credIdHash32);
  const hkdfKey = await subtle.importKey('raw', prf, 'HKDF', false, ['deriveKey']);
  return subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: id20,
      info: concatBytes(utf8ToBytes('SLX-PRF-WRAP-AES256-V1:'), ch32.slice(0, 32)),
    },
    hkdfKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

export async function wrapE2eeMasterSeedWithPrf(
  masterSeedBytes32,
  prfOutput32,
  identityAddrHex,
  credIdHash32
) {
  const seed =
    masterSeedBytes32 instanceof Uint8Array ? masterSeedBytes32 : hexToBytes(masterSeedBytes32);
  if (seed.length !== 32) throw new Error('masterSeedBytes32 must be 32 bytes');
  const id20 = hexToBytes(identityAddrHex).slice(-20);
  const ch32 = credIdHash32 instanceof Uint8Array ? credIdHash32 : hexToBytes(credIdHash32);
  const key = await derivePrfAes256GcmKey(prfOutput32, identityAddrHex, ch32);
  const iv12 = randomBytes(12);
  const aad = concatBytes(utf8ToBytes('SLX-PRF-AAD-V1:'), id20, ch32.slice(0, 32));
  const ctBuf = await globalThis.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv12, additionalData: aad },
    key,
    seed
  );
  const out = concatBytes(iv12, new Uint8Array(ctBuf));
  if (out.length !== PRF_WRAPPED_E2EE_LEN) {
    throw new Error(`Unexpected PRF wrap length: ${out.length}`);
  }
  return out;
}

export async function unwrapE2eeMasterSeedWithPrf(
  wrapped60Input,
  prfOutput32,
  identityAddrHex,
  credIdHash32
) {
  const wrap = wrapped60Input instanceof Uint8Array ? wrapped60Input : hexToBytes(wrapped60Input);
  if (wrap.length !== PRF_WRAPPED_E2EE_LEN) return null;
  try {
    const id20 = hexToBytes(identityAddrHex).slice(-20);
    const ch32 = credIdHash32 instanceof Uint8Array ? credIdHash32 : hexToBytes(credIdHash32);
    const key = await derivePrfAes256GcmKey(prfOutput32, identityAddrHex, ch32);
    const iv12 = wrap.subarray(0, 12);
    const ct48 = wrap.subarray(12, 60);
    const aad = concatBytes(utf8ToBytes('SLX-PRF-AAD-V1:'), id20, ch32.slice(0, 32));
    const plain = await globalThis.crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: iv12, additionalData: aad },
      key,
      ct48
    );
    const out = new Uint8Array(plain);
    return out.length === 32 ? out : null;
  } catch {
    return null;
  }
}

export function extractPrfFirstOutput(credential) {
  try {
    const ext = credential?.getClientExtensionResults?.();
    const first = ext?.prf?.results?.first;
    if (!first) return null;
    const out = first instanceof Uint8Array ? first : new Uint8Array(first);
    return out.length === 32 ? out : null;
  } catch {
    return null;
  }
}

// ============================================================================
// 5. Wire Encoders, Domain Challenges, & Post-Quantum `ML-KEM-1024` Pairing
// ============================================================================

export function packPasskeyInitDescriptor({
  pk64Bytes,
  credIdHash32,
  rpIdHash32,
  authFlags = 0x05,
  modalityTag = PASSKEY_MODALITY.AUTO_BIOMETRIC,
  label = 'Device Passkey',
  prfWrapped60 = null,
}) {
  const pk = pk64Bytes instanceof Uint8Array ? pk64Bytes : hexToBytes(pk64Bytes);
  if (pk.length !== 33 && pk.length !== 64 && pk.length !== 65) {
    throw new Error('pkBytes must be 33, 64, or 65 bytes');
  }
  const ch = credIdHash32 instanceof Uint8Array ? credIdHash32 : hexToBytes(credIdHash32);
  const rph = rpIdHash32 instanceof Uint8Array ? rpIdHash32 : hexToBytes(rpIdHash32);
  const lblBytes = utf8ToBytes(String(label || 'Passkey').trim()).slice(0, 32);
  const prf =
    prfWrapped60 && prfWrapped60.length === PRF_WRAPPED_E2EE_LEN
      ? prfWrapped60 instanceof Uint8Array
        ? prfWrapped60
        : hexToBytes(prfWrapped60)
      : new Uint8Array(0);
  return concatBytes(
    new Uint8Array([pk.length]),
    pk,
    ch.slice(0, 32),
    rph.slice(0, 32),
    new Uint8Array([authFlags & 0xff, modalityTag & 0x03, lblBytes.length]),
    lblBytes,
    new Uint8Array([prf.length]),
    prf
  );
}

export function unpackPasskeyInitDescriptor(descInput) {
  const b = descInput instanceof Uint8Array ? descInput : hexToBytes(descInput);
  if (b.length < 102) throw new Error('Truncated PasskeyInitDescriptor');
  const pkLen = b[0];
  let pos = 1;
  const pkBytes = b.slice(pos, pos + pkLen);
  pos += pkLen;
  const credIdHash = b.slice(pos, pos + 32);
  pos += 32;
  const rpIdHash = b.slice(pos, pos + 32);
  pos += 32;
  const authFlags = b[pos];
  const modalityTag = b[pos + 1];
  const lblLen = b[pos + 2];
  pos += 3;
  const label = bytesToUtf8(b.slice(pos, pos + lblLen));
  pos += lblLen;
  const prfLen = b[pos];
  pos += 1;
  const prfWrapped60 = prfLen === PRF_WRAPPED_E2EE_LEN ? b.slice(pos, pos + PRF_WRAPPED_E2EE_LEN) : null;
  return {
    pkBytes,
    credIdHash,
    credIdHashHex: bytesToHex(credIdHash, true),
    rpIdHash,
    rpIdHashHex: bytesToHex(rpIdHash, true),
    authFlags,
    modalityTag,
    isSynced: (authFlags & WEBAUTHN_FLAG_BE) !== 0,
    label,
    prfWrapped60,
  };
}

export function computePasskeyExecChallenge32({
  chainUuid,
  identityAddr,
  passkeyNonce,
  targetAddr,
  subCalldata,
}) {
  const cid16 = chainUuid instanceof Uint8Array && chainUuid.length === 16 ? chainUuid : parseChainUuid(chainUuid);
  const id20 = hexToBytes(identityAddr).slice(-20);
  const tgt20 = hexToBytes(targetAddr).slice(-20);
  const subBytes = typeof subCalldata === 'string' ? hexToBytes(subCalldata) : subCalldata;
  const cdHash = keccak256Bytes(subBytes);
  return sha256Bytes(
    concatBytes(
      utf8ToBytes('SLX_PASSKEY_EXEC_1'),
      cid16,
      id20,
      u64BEBytes(BigInt(passkeyNonce)),
      tgt20,
      cdHash
    )
  );
}

export function computePasskeyAddChallenge32({
  chainUuid,
  identityAddr,
  passkeyNonce,
  newPasskeyDesc,
  newDelegateAddr = ZERO_ADDR,
  sealedE2eeBytes = new Uint8Array(0),
}) {
  const cid16 = chainUuid instanceof Uint8Array && chainUuid.length === 16 ? chainUuid : parseChainUuid(chainUuid);
  const id20 = hexToBytes(identityAddr).slice(-20);
  const del20 = hexToBytes(newDelegateAddr || ZERO_ADDR).slice(-20);
  const descBytes = newPasskeyDesc instanceof Uint8Array ? newPasskeyDesc : hexToBytes(newPasskeyDesc);
  const sealBytes = sealedE2eeBytes instanceof Uint8Array ? sealedE2eeBytes : hexToBytes(sealedE2eeBytes);
  return sha256Bytes(
    concatBytes(
      utf8ToBytes('SLX_PASSKEY_ADD_1'),
      cid16,
      id20,
      u64BEBytes(BigInt(passkeyNonce)),
      keccak256Bytes(descBytes),
      del20,
      keccak256Bytes(sealBytes)
    )
  );
}

export function computePasskeySealChallenge32({
  chainUuid,
  identityAddr,
  passkeyNonce,
  slotIdx,
  callerAddr,
}) {
  const cid16 = chainUuid instanceof Uint8Array && chainUuid.length === 16 ? chainUuid : parseChainUuid(chainUuid);
  const id20 = hexToBytes(identityAddr).slice(-20);
  const caller20 = hexToBytes(callerAddr).slice(-20);
  return sha256Bytes(
    concatBytes(
      utf8ToBytes('SLX_PASSKEY_SEAL_1'),
      cid16,
      id20,
      u64BEBytes(BigInt(passkeyNonce)),
      u64BEBytes(BigInt(slotIdx)),
      caller20
    )
  );
}

export function computePasskeyLoginChallenge32({
  chainUuid,
  sessionDelegateAddr,
  allowed = true,
  expiryBlock,
}) {
  const cid16 = chainUuid instanceof Uint8Array && chainUuid.length === 16 ? chainUuid : parseChainUuid(chainUuid);
  const del20 = hexToBytes(sessionDelegateAddr).slice(-20);
  return sha256Bytes(
    concatBytes(
      utf8ToBytes('SLX_PASSKEY_LOGIN_1'),
      cid16,
      del20,
      new Uint8Array([allowed ? 1 : 0]),
      u64BEBytes(BigInt(expiryBlock))
    )
  );
}

export function computePasskeyRemoveChallenge32({
  chainUuid,
  identityAddr,
  passkeyNonce,
  targetSlotIdx,
  revokeDelegateAddr = ZERO_ADDR,
  newSecp64Bytes = new Uint8Array(0),
  newEd32Hex = ZERO_BYTES32,
  rewrappedSlotsPacked = new Uint8Array(0),
}) {
  const cid16 = chainUuid instanceof Uint8Array && chainUuid.length === 16 ? chainUuid : parseChainUuid(chainUuid);
  const id20 = hexToBytes(identityAddr).slice(-20);
  const rev20 = hexToBytes(revokeDelegateAddr || ZERO_ADDR).slice(-20);
  const secp = newSecp64Bytes instanceof Uint8Array ? newSecp64Bytes : hexToBytes(newSecp64Bytes);
  const ed32 = hexToBytes(newEd32Hex || ZERO_BYTES32).slice(0, 32);
  const wrap =
    rewrappedSlotsPacked instanceof Uint8Array ? rewrappedSlotsPacked : hexToBytes(rewrappedSlotsPacked);
  return sha256Bytes(
    concatBytes(
      utf8ToBytes('SLX_PASSKEY_REMOVE_1'),
      cid16,
      id20,
      u64BEBytes(BigInt(passkeyNonce)),
      u64BEBytes(BigInt(targetSlotIdx)),
      rev20,
      keccak256Bytes(secp),
      ed32,
      keccak256Bytes(wrap)
    )
  );
}

export function computeTreasuryUnlockChallenge32({
  chainUuid,
  accountingLedgerAddr,
  unlockNonce,
  officerIdentityAddr,
}) {
  const cid16 = chainUuid instanceof Uint8Array && chainUuid.length === 16 ? chainUuid : parseChainUuid(chainUuid);
  const acc20 = hexToBytes(accountingLedgerAddr).slice(-20);
  const off20 = hexToBytes(officerIdentityAddr).slice(-20);
  return sha256Bytes(
    concatBytes(
      utf8ToBytes('SLX_TREASURY_UNLOCK_1'),
      cid16,
      acc20,
      u64BEBytes(BigInt(unlockNonce)),
      off20
    )
  );
}

export function computeTreasuryConfigChallenge32({
  chainUuid,
  accountingLedgerAddr,
  unlockNonce,
  officerIdentityAddr,
  burstBudget,
  dailyCap,
}) {
  const cid16 = chainUuid instanceof Uint8Array && chainUuid.length === 16 ? chainUuid : parseChainUuid(chainUuid);
  const acc20 = hexToBytes(accountingLedgerAddr).slice(-20);
  const off20 = hexToBytes(officerIdentityAddr).slice(-20);
  return sha256Bytes(
    concatBytes(
      utf8ToBytes('SLX_TREASURY_CFG_V1'),
      cid16,
      acc20,
      u64BEBytes(BigInt(unlockNonce)),
      off20,
      u64BEBytes(BigInt(burstBudget)),
      u64BEBytes(BigInt(dailyCap))
    )
  );
}

/**
 * Generates a 1-time Pairing QR payload & keypair (`pairPriv`, `pairEoa`) on Existing Device 1.
 */
export function createPasskeyPairingInvite(identityAddrHex, baseOriginUrl = '') {
  const pairPriv = generatePrivateKeyHex();
  const pairKp = deriveKeypairInfo(pairPriv);
  const origin =
    baseOriginUrl ||
    (typeof window !== 'undefined' ? `${window.location.origin}${window.location.pathname}` : 'https://superlexicon.com/');
  const sep = origin.includes('?') ? '&' : '?';
  const url = `${origin}${sep}slxPairId=${encodeURIComponent(
    String(identityAddrHex).toLowerCase()
  )}&slxPairKey=${encodeURIComponent(pairPriv)}`;
  return {
    identityAddr: String(identityAddrHex).toLowerCase(),
    pairPrivateKey: pairPriv,
    pairEoa: pairKp.address.toLowerCase(),
    pairingUrl: url,
  };
}

export function parsePasskeyPairingInviteFromUrl(hrefInput = '') {
  try {
    const raw =
      hrefInput || (typeof window !== 'undefined' ? String(window.location.href || '') : '');
    if (!raw) return null;
    const u = new URL(raw, 'https://superlexicon.local');
    const idAddr = String(u.searchParams.get('slxPairId') || '').trim().toLowerCase();
    const pairKey = String(u.searchParams.get('slxPairKey') || '').trim();
    if (!/^0x[0-9a-f]{40}$/.test(idAddr) || !/^0x[0-9a-f]{64}$/i.test(pairKey)) return null;
    const kp = deriveKeypairInfo(pairKey);
    return {
      identityAddr: idAddr,
      pairPrivateKey: kp.privateKey,
      pairEoa: kp.address.toLowerCase(),
    };
  } catch {
    return null;
  }
}

export function computePairingSas4Digits(credIdHashBytes, ek1600Bytes) {
  const ch = credIdHashBytes instanceof Uint8Array ? credIdHashBytes : hexToBytes(credIdHashBytes);
  const ek = ek1600Bytes instanceof Uint8Array ? ek1600Bytes : hexToBytes(ek1600Bytes);
  const d = keccak256Bytes(concatBytes(utf8ToBytes('SLX_PAIR_SAS_V1:'), ch.slice(0, 32), ek));
  const num = (((d[0] << 8) | d[1]) >>> 0) % 10000;
  return String(num).padStart(4, '0');
}

export function generateEphemeralHybridKemKeypair() {
  const seed32 = randomBytes(32);
  const { encapsKey1600, decapsKey3200 } = wasmHybridKemKeygen(seed32);
  return { ek1600: encapsKey1600, dk3200: decapsKey3200 };
}

export function sealMasterSeedForNewDeviceKem(masterSeedBytes32, ek1600Bytes, identityAddrHex) {
  const seed =
    masterSeedBytes32 instanceof Uint8Array ? masterSeedBytes32 : hexToBytes(masterSeedBytes32);
  const ek = ek1600Bytes instanceof Uint8Array ? ek1600Bytes : hexToBytes(ek1600Bytes);
  if (ek.length !== HYBRID_KEM_EK_LEN) throw new Error('Invalid ML-KEM-1024 ek length');
  const aad = concatBytes(utf8ToBytes('SLX_PASSKEY_KEM_E2EE_V1:'), hexToBytes(identityAddrHex).slice(-20));
  return wasmHybridSealKey32(ek, seed.slice(0, 32), aad, randomBytes(32));
}

export function openMasterSeedFromDeviceKem(sealed1660Bytes, dk3200Bytes, identityAddrHex) {
  const sealed =
    sealed1660Bytes instanceof Uint8Array ? sealed1660Bytes : hexToBytes(sealed1660Bytes);
  if (sealed.length !== HYBRID_SEALED_KEY32_LEN) return null;
  try {
    const aad = concatBytes(utf8ToBytes('SLX_PASSKEY_KEM_E2EE_V1:'), hexToBytes(identityAddrHex).slice(-20));
    return wasmHybridOpenKey32(dk3200Bytes, sealed, aad);
  } catch {
    return null;
  }
}

// ============================================================================
// 6. Browser WebAuthn Registration & Assertion Ceremonies
// ============================================================================

export async function registerBrowserPasskey({
  identityAddrHex,
  handle,
  nickname,
  attachmentMode = 'platform', // 'platform' = Current Device, 'cross-platform' = Hardware Key
  rpId = '',
  rpName = 'SuperLexicon Sovereign Identity',
}) {
  const env = getWebAuthnEnvironmentSupport();
  if (!env.supported) {
    throw new Error(
      env.isSecureContext
        ? 'WebAuthn Passkeys are not supported in this browser.'
        : 'WebAuthn requires HTTPS or http://localhost (plain HTTP LAN IP disables Passkeys).'
    );
  }
  const effectiveRpId = rpId || env.rpId;
  const userId20 = hexToBytes(identityAddrHex).slice(-20);
  const challenge = randomBytes(32);

  const authenticatorSelection = {
    userVerification: 'required',
    residentKey: 'required',
    requireResidentKey: true,
  };
  if (attachmentMode === 'platform' || attachmentMode === 'cross-platform') {
    authenticatorSelection.authenticatorAttachment = attachmentMode;
  }

  const cred = await navigator.credentials.create({
    publicKey: {
      rp: { id: effectiveRpId, name: rpName },
      user: {
        id: userId20,
        name: String(handle || nickname || shortAddrLabel(identityAddrHex)),
        displayName: String(nickname || handle || 'SuperLexicon User'),
      },
      challenge,
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }], // ES256 (NIST P-256)
      timeout: 90_000,
      attestation: attachmentMode === 'cross-platform' ? 'direct' : 'none',
      authenticatorSelection,
      hints: attachmentMode === 'cross-platform' ? ['security-key'] : ['client-device'],
      extensions: {
        prf: {
          eval: { first: PRF_GLOBAL_EVAL_SALT32 },
        },
      },
    },
  });

  if (!cred || !cred.response) {
    throw new Error('Passkey registration was canceled.');
  }

  const parsed = parseAttestationAuthData(cred.response);
  const detected = detectPasskeyDeviceMetadata({
    aaguidHex: parsed.aaguidHex,
    authFlags: parsed.authFlags,
    authenticatorAttachment: cred.authenticatorAttachment || attachmentMode,
  });
  const prfFirst32 = extractPrfFirstOutput(cred);
  const prfEnabled = Boolean(cred.getClientExtensionResults?.()?.prf?.enabled || prfFirst32);

  return {
    credentialId: new Uint8Array(cred.rawId),
    credentialIdB64Url: base64UrlEncode(new Uint8Array(cred.rawId)),
    credIdHash: parsed.credIdHash,
    credIdHashHex: bytesToHex(parsed.credIdHash, true),
    rpId: effectiveRpId,
    rpIdHash: parsed.rpIdHash,
    rpIdHashHex: bytesToHex(parsed.rpIdHash, true),
    pk64: parsed.pk64,
    authFlags: parsed.authFlags,
    aaguidHex: parsed.aaguidHex,
    detected,
    prfEnabled,
    prfOutput32: prfFirst32,
  };
}

function shortAddrLabel(addr) {
  const s = String(addr || '');
  return s.length >= 10 ? `${s.slice(0, 6)}…${s.slice(-4)}` : s;
}

export async function signBrowserPasskeyAssertion({
  challenge32Bytes,
  rpId = '',
  allowCredentialIds = [], // empty = Discoverable Resident Key mode!
  requestPrf = true,
}) {
  const env = getWebAuthnEnvironmentSupport();
  if (!env.supported) {
    throw new Error(
      env.isSecureContext
        ? 'WebAuthn Passkeys are not supported in this browser.'
        : 'WebAuthn requires HTTPS or http://localhost.'
    );
  }
  const effectiveRpId = rpId || env.rpId;
  const chal =
    challenge32Bytes instanceof Uint8Array ? challenge32Bytes : hexToBytes(challenge32Bytes);
  if (chal.length !== 32) throw new Error('WebAuthn challenge32Bytes must be 32 bytes');

  const publicKeyOpts = {
    challenge: chal,
    rpId: effectiveRpId,
    userVerification: 'required',
    timeout: 90_000,
  };
  if (Array.isArray(allowCredentialIds) && allowCredentialIds.length > 0) {
    publicKeyOpts.allowCredentials = allowCredentialIds.map((id) => ({
      type: 'public-key',
      id: id instanceof Uint8Array ? id : base64UrlDecode(id),
    }));
  }
  if (requestPrf) {
    publicKeyOpts.extensions = {
      prf: {
        eval: { first: PRF_GLOBAL_EVAL_SALT32 },
      },
    };
  }

  const assertion = await navigator.credentials.get({ publicKey: publicKeyOpts });
  if (!assertion || !assertion.response) {
    throw new Error('Passkey verification was canceled.');
  }

  const rawId = new Uint8Array(assertion.rawId);
  const authData = new Uint8Array(assertion.response.authenticatorData);
  const clientDataJson = new Uint8Array(assertion.response.clientDataJSON);
  const sig64 = normalizeP256SignatureLowS64(new Uint8Array(assertion.response.signature));
  const userHandle = assertion.response.userHandle
    ? new Uint8Array(assertion.response.userHandle)
    : null;
  const discoveredIdentityAddr =
    userHandle && userHandle.length === 20 ? bytesToHex(userHandle, true).toLowerCase() : null;

  return {
    credentialId: rawId,
    credIdHash: keccak256Bytes(rawId),
    credIdHashHex: bytesToHex(keccak256Bytes(rawId), true),
    authData,
    clientDataJson,
    sig64,
    discoveredIdentityAddr,
    prfOutput32: extractPrfFirstOutput(assertion),
  };
}

// ============================================================================
// 7. ABI Encoders, Event Topics, & Binary Decoders (`Identity` v7 & `AccountingLedger`)
// ============================================================================

export const PASSKEY_EVENT_TOPICS = {
  PasskeyPairingAnnounced: bytesToHex(
    keccak256Bytes(utf8ToBytes('PasskeyPairingAnnounced(address,bytes32)')),
    true
  ),
  PasskeyAdded: bytesToHex(
    keccak256Bytes(utf8ToBytes('PasskeyAdded(uint64,bytes32,address)')),
    true
  ),
};

export function decodePasskeyPairingAnnouncedLog(log) {
  if (!log || !Array.isArray(log.topics) || log.topics.length < 3) return null;
  if (String(log.topics[0] || '').toLowerCase() !== PASSKEY_EVENT_TOPICS.PasskeyPairingAnnounced.toLowerCase()) {
    return null;
  }
  const pairEoa = '0x' + String(log.topics[1] || '').slice(-40).toLowerCase();
  const credIdHashHex = String(log.topics[2] || '').toLowerCase();
  const data = hexToBytes(log.data || '0x');
  if (data.length < 2 + 102 + HYBRID_KEM_EK_LEN) return null;
  const descLen = readU16BE(data, 0);
  if (data.length < 2 + descLen + HYBRID_KEM_EK_LEN) return null;
  const passkeyDescBytes = data.slice(2, 2 + descLen);
  const ek1600Bytes = data.slice(2 + descLen, 2 + descLen + HYBRID_KEM_EK_LEN);
  const parsedDesc = unpackPasskeyInitDescriptor(passkeyDescBytes);
  const sas4Digits = computePairingSas4Digits(parsedDesc.credIdHash, ek1600Bytes);
  return {
    pairEoa,
    credIdHashHex,
    passkeyDescBytes,
    parsedDesc,
    ek1600Bytes,
    sas4Digits,
  };
}

export const IdentityPasskeyAbi = {
  initializeWithPasskey(
    sessionDelegate,
    handle,
    nickname,
    secpPub64Bytes,
    edPub32Hex,
    fullName,
    billingAddr,
    shippingAddr,
    passkeyDescBytes
  ) {
    return encodeAbi(
      'initializeWithPasskey(address,string,string,bytes,bytes32,string,string,string,bytes)',
      [
        ['address', sessionDelegate || ZERO_ADDR],
        ['string', handle],
        ['string', nickname],
        ['bytes', secpPub64Bytes],
        ['bytes32', edPub32Hex],
        ['string', fullName || ''],
        ['string', billingAddr || ''],
        ['string', shippingAddr || ''],
        ['bytes', passkeyDescBytes],
      ]
    );
  },
  enrollFirstPasskey(passkeyDescBytes) {
    return encodeAbi('enrollFirstPasskey(bytes)', [['bytes', passkeyDescBytes]]);
  },
  announcePasskeyPairing(passkeyDescBytes, ek1600Bytes) {
    return encodeAbi('announcePasskeyPairing(bytes,bytes)', [
      ['bytes', passkeyDescBytes],
      ['bytes', ek1600Bytes],
    ]);
  },
  addPasskeyWithAssertion(
    authSlotIdx,
    newPasskeyDescBytes,
    newDelegateAddr,
    sealedE2eeBytes,
    authData,
    clientDataJson,
    sig64
  ) {
    return encodeAbi('addPasskeyWithAssertion(uint64,bytes,address,bytes,bytes,bytes,bytes)', [
      ['uint64', authSlotIdx],
      ['bytes', newPasskeyDescBytes],
      ['address', newDelegateAddr || ZERO_ADDR],
      ['bytes', sealedE2eeBytes || new Uint8Array(0)],
      ['bytes', authData],
      ['bytes', clientDataJson],
      ['bytes', sig64],
    ]);
  },
  sealPasskeyPrfBackup(slotIdx, prfWrapped60, authData, clientDataJson, sig64) {
    return encodeAbi('sealPasskeyPrfBackup(uint64,bytes,bytes,bytes,bytes)', [
      ['uint64', slotIdx],
      ['bytes', prfWrapped60],
      ['bytes', authData],
      ['bytes', clientDataJson],
      ['bytes', sig64],
    ]);
  },
  authorizeSessionWithPasskey(
    slotIdx,
    sessionDelegateAddr,
    allowed,
    expiryBlock,
    authData,
    clientDataJson,
    sig64
  ) {
    return encodeAbi(
      'authorizeSessionWithPasskey(uint64,address,bool,uint64,bytes,bytes,bytes)',
      [
        ['uint64', slotIdx],
        ['address', sessionDelegateAddr],
        ['bool', Boolean(allowed)],
        ['uint64', expiryBlock],
        ['bytes', authData],
        ['bytes', clientDataJson],
        ['bytes', sig64],
      ]
    );
  },
  removePasskeyWithAssertion(
    authSlotIdx,
    targetSlotIdx,
    revokeDelegateAddr,
    newSecp64,
    newEd32Hex,
    rewrappedSlotsPacked,
    authData,
    clientDataJson,
    sig64
  ) {
    return encodeAbi(
      'removePasskeyWithAssertion(uint64,uint64,address,bytes,bytes32,bytes,bytes,bytes,bytes)',
      [
        ['uint64', authSlotIdx],
        ['uint64', targetSlotIdx],
        ['address', revokeDelegateAddr || ZERO_ADDR],
        ['bytes', newSecp64 || new Uint8Array(0)],
        ['bytes32', newEd32Hex || ZERO_BYTES32],
        ['bytes', rewrappedSlotsPacked || new Uint8Array(0)],
        ['bytes', authData],
        ['bytes', clientDataJson],
        ['bytes', sig64],
      ]
    );
  },
  updatePasskeyMetadata(slotIdx, modalityTag, newLabel) {
    return encodeAbi('updatePasskeyMetadata(uint64,uint64,string)', [
      ['uint64', slotIdx],
      ['uint64', modalityTag],
      ['string', newLabel],
    ]);
  },
  executeWithPasskey(targetAddr, subCalldata, authData, clientDataJson, sig64) {
    return encodeAbi('executeWithPasskey(address,bytes,bytes,bytes,bytes)', [
      ['address', targetAddr],
      ['bytes', subCalldata],
      ['bytes', authData],
      ['bytes', clientDataJson],
      ['bytes', sig64],
    ]);
  },
  executeWithPasskeySlot(slotIdx, targetAddr, subCalldata, authData, clientDataJson, sig64) {
    return encodeAbi('executeWithPasskeySlot(uint64,address,bytes,bytes,bytes,bytes)', [
      ['uint64', slotIdx],
      ['address', targetAddr],
      ['bytes', subCalldata],
      ['bytes', authData],
      ['bytes', clientDataJson],
      ['bytes', sig64],
    ]);
  },
  getPasskeys() {
    return bytesToHex(selectorBytes('getPasskeys()'), true);
  },
  activePasskeyCount() {
    return bytesToHex(selectorBytes('activePasskeyCount()'), true);
  },
  passkeyNonce() {
    return bytesToHex(selectorBytes('passkeyNonce()'), true);
  },
  // Identity v8 Option A Dual-Key Custody + Timelocked Master Key Emergency Recovery
  initializeWithPasskeyAndMaster(
    sessionDelegate,
    handle,
    nickname,
    secpPub64Bytes,
    edPub32Hex,
    fullName,
    billingAddr,
    shippingAddr,
    passkeyDescBytes,
    masterAddr,
    masterWrapped60
  ) {
    return encodeAbi(
      'initializeWithPasskeyAndMaster(address,string,string,bytes,bytes32,string,string,string,bytes,address,bytes)',
      [
        ['address', sessionDelegate || ZERO_ADDR],
        ['string', handle],
        ['string', nickname],
        ['bytes', secpPub64Bytes],
        ['bytes32', edPub32Hex],
        ['string', fullName || ''],
        ['string', billingAddr || ''],
        ['string', shippingAddr || ''],
        ['bytes', passkeyDescBytes],
        ['address', masterAddr],
        ['bytes', masterWrapped60 || new Uint8Array(0)],
      ]
    );
  },
  enrollFirstPasskeyWithMaster(passkeyDescBytes, masterAddr, masterWrapped60) {
    return encodeAbi('enrollFirstPasskeyWithMaster(bytes,address,bytes)', [
      ['bytes', passkeyDescBytes],
      ['address', masterAddr],
      ['bytes', masterWrapped60 || new Uint8Array(0)],
    ]);
  },
  setInitialMasterKey(masterAddr, masterWrapped60, authSlotIdx, authData, clientDataJson, sig64) {
    return encodeAbi('setInitialMasterKey(address,bytes,uint64,bytes,bytes,bytes)', [
      ['address', masterAddr],
      ['bytes', masterWrapped60 || new Uint8Array(0)],
      ['uint64', authSlotIdx],
      ['bytes', authData],
      ['bytes', clientDataJson],
      ['bytes', sig64],
    ]);
  },
  addPasskeyDual(
    slot1Idx,
    newPasskeyDescBytes,
    newDelegateAddr,
    sealedE2eeBytes,
    authData1,
    clientDataJson1,
    sig1_64,
    secondFactorBytes
  ) {
    return encodeAbi('addPasskeyDual(uint64,bytes,address,bytes,bytes,bytes,bytes,bytes)', [
      ['uint64', slot1Idx],
      ['bytes', newPasskeyDescBytes],
      ['address', newDelegateAddr || ZERO_ADDR],
      ['bytes', sealedE2eeBytes || new Uint8Array(0)],
      ['bytes', authData1],
      ['bytes', clientDataJson1],
      ['bytes', sig1_64],
      ['bytes', secondFactorBytes],
    ]);
  },
  removePasskeyDual(
    slot1Idx,
    targetSlotIdx,
    revokeDelegateAddr,
    newSecp64,
    newEd32Hex,
    rewrappedSlotsPacked,
    authData1,
    clientDataJson1,
    sig1_64,
    secondFactorBytes
  ) {
    return encodeAbi(
      'removePasskeyDual(uint64,uint64,address,bytes,bytes32,bytes,bytes,bytes,bytes,bytes)',
      [
        ['uint64', slot1Idx],
        ['uint64', targetSlotIdx],
        ['address', revokeDelegateAddr || ZERO_ADDR],
        ['bytes', newSecp64 || new Uint8Array(0)],
        ['bytes32', newEd32Hex || ZERO_BYTES32],
        ['bytes', rewrappedSlotsPacked || new Uint8Array(0)],
        ['bytes', authData1],
        ['bytes', clientDataJson1],
        ['bytes', sig1_64],
        ['bytes', secondFactorBytes],
      ]
    );
  },
  rotateMasterKeyDual(
    slot1Idx,
    newMasterAddr,
    newMasterWrapped60,
    authData1,
    clientDataJson1,
    sig1_64,
    secondFactorBytes
  ) {
    return encodeAbi('rotateMasterKeyDual(uint64,address,bytes,bytes,bytes,bytes,bytes)', [
      ['uint64', slot1Idx],
      ['address', newMasterAddr],
      ['bytes', newMasterWrapped60 || new Uint8Array(0)],
      ['bytes', authData1],
      ['bytes', clientDataJson1],
      ['bytes', sig1_64],
      ['bytes', secondFactorBytes],
    ]);
  },
  initiateMasterEmergencyRecovery(
    newPasskeyDescBytes,
    newDelegateAddr,
    timelockBlocks,
    sig65Master
  ) {
    return encodeAbi('initiateMasterEmergencyRecovery(bytes,address,uint64,bytes)', [
      ['bytes', newPasskeyDescBytes],
      ['address', newDelegateAddr || ZERO_ADDR],
      ['uint64', timelockBlocks],
      ['bytes', sig65Master],
    ]);
  },
  cancelMasterEmergencyRecovery(authSlotIdx, authData, clientDataJson, sig64) {
    return encodeAbi('cancelMasterEmergencyRecovery(uint64,bytes,bytes,bytes)', [
      ['uint64', authSlotIdx],
      ['bytes', authData],
      ['bytes', clientDataJson],
      ['bytes', sig64],
    ]);
  },
  finalizeMasterEmergencyRecovery() {
    return bytesToHex(selectorBytes('finalizeMasterEmergencyRecovery()'), true);
  },
  getMasterRecoveryInfo() {
    return bytesToHex(selectorBytes('getMasterRecoveryInfo()'), true);
  },
};

export const SECOND_FACTOR_MASTER_KEY = 1;
export const SECOND_FACTOR_PASSKEY = 2;
export const MIN_MASTER_EMERG_TIMELOCK_BLOCKS = 4;
export const MASTER_EMERG_STATUS = Object.freeze({
  NONE: 0,
  TIMELOCKED: 1,
  FINALIZED: 2,
  CANCELLED: 3,
});

const LOCAL_MASTER_RECOVERY_KEYS_STORAGE = 'slx_local_master_recovery_keys_v8';
const _memMasterRecoveryKeys = new Map();

export function saveLocalMasterRecoveryKey(identityAddrHex, masterPrivateKeyHex) {
  const idLow = String(identityAddrHex || '').trim().toLowerCase();
  if (!/^0x[0-9a-f]{40}$/.test(idLow)) return null;
  const kp = deriveKeypairInfo(masterPrivateKeyHex);
  const entry = {
    identityAddr: idLow,
    masterPrivateKey: kp.privateKey,
    masterAddress: kp.address.toLowerCase(),
    savedAt: new Date().toISOString(),
  };
  _memMasterRecoveryKeys.set(idLow, entry);
  if (typeof localStorage !== 'undefined') {
    try {
      const cur = JSON.parse(localStorage.getItem(LOCAL_MASTER_RECOVERY_KEYS_STORAGE) || '{}') || {};
      cur[idLow] = entry;
      localStorage.setItem(LOCAL_MASTER_RECOVERY_KEYS_STORAGE, JSON.stringify(cur));
    } catch (_) {}
  }
  return entry;
}

export function loadLocalMasterRecoveryKey(identityAddrHex) {
  const idLow = String(identityAddrHex || '').trim().toLowerCase();
  if (_memMasterRecoveryKeys.has(idLow)) return _memMasterRecoveryKeys.get(idLow);
  if (typeof localStorage !== 'undefined') {
    try {
      const cur = JSON.parse(localStorage.getItem(LOCAL_MASTER_RECOVERY_KEYS_STORAGE) || '{}') || {};
      if (cur[idLow]?.masterPrivateKey) {
        _memMasterRecoveryKeys.set(idLow, cur[idLow]);
        return cur[idLow];
      }
    } catch (_) {}
  }
  return null;
}

export function clearLocalMasterRecoveryKey(identityAddrHex) {
  const idLow = String(identityAddrHex || '').trim().toLowerCase();
  _memMasterRecoveryKeys.delete(idLow);
  if (typeof localStorage !== 'undefined') {
    try {
      const cur = JSON.parse(localStorage.getItem(LOCAL_MASTER_RECOVERY_KEYS_STORAGE) || '{}') || {};
      delete cur[idLow];
      localStorage.setItem(LOCAL_MASTER_RECOVERY_KEYS_STORAGE, JSON.stringify(cur));
    } catch (_) {}
  }
}

export function buildMasterRecoveryKitObject({
  identityAddr,
  nickname = '',
  handle = '',
  masterPrivateKeyHex,
}) {
  const kp = deriveKeypairInfo(masterPrivateKeyHex);
  return {
    protocol: 'SuperLexicon-IdentityV8-MasterRecoveryKit',
    version: 8,
    identityAddr: String(identityAddr || '').toLowerCase(),
    nickname: String(nickname || ''),
    handle: String(handle || ''),
    masterAddress: kp.address.toLowerCase(),
    masterPrivateKey: kp.privateKey,
    custodyRule:
      'Option A: Master Key cannot sign daily transactions alone; pairs with 1 active Passkey for instant admin, or initiates timelocked emergency Passkey replacement if all devices are lost.',
    exportedAt: new Date().toISOString(),
  };
}

export function parseMasterRecoveryKitObject(rawInput) {
  const txt = typeof rawInput === 'string' ? rawInput.trim() : JSON.stringify(rawInput || {});
  if (/^(0x)?[0-9a-fA-F]{64}$/.test(txt)) {
    const kp = deriveKeypairInfo(txt.startsWith('0x') ? txt : `0x${txt}`);
    return {
      identityAddr: '',
      masterPrivateKey: kp.privateKey,
      masterAddress: kp.address.toLowerCase(),
    };
  }
  const obj = JSON.parse(txt);
  const sk = obj?.masterPrivateKey || obj?.privateKey;
  if (!sk) throw new Error('Invalid Master Recovery Kit JSON (missing masterPrivateKey)');
  const kp = deriveKeypairInfo(sk);
  return {
    identityAddr: String(obj.identityAddr || obj.identity?.identityAddr || '').toLowerCase(),
    masterPrivateKey: kp.privateKey,
    masterAddress: kp.address.toLowerCase(),
    nickname: String(obj.nickname || ''),
  };
}

async function deriveMasterE2eeWrapAesKey(masterPrivateKeyHex, identityAddrHex) {
  const kp = deriveKeypairInfo(masterPrivateKeyHex);
  const ikm = hexToBytes(kp.privateKey);
  const id20 = hexToBytes(identityAddrHex).slice(-20);
  const hkdfKey = await globalThis.crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveKey']);
  return globalThis.crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: sha256Bytes(utf8ToBytes('SLX-MASTER-KEY-E2EE-WRAP-SALT-V8')),
      info: concatBytes(utf8ToBytes('SLX-MASTER-E2EE-INFO-V8:'), id20),
    },
    hkdfKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

export async function wrapE2eeMasterSeedWithMasterKey(
  e2eeSeedBytes32,
  masterPrivateKeyHex,
  identityAddrHex
) {
  const seed =
    e2eeSeedBytes32 instanceof Uint8Array ? e2eeSeedBytes32 : hexToBytes(e2eeSeedBytes32);
  if (seed.length !== 32) throw new Error('e2eeSeedBytes32 must be 32 bytes');
  const id20 = hexToBytes(identityAddrHex).slice(-20);
  const kp = deriveKeypairInfo(masterPrivateKeyHex);
  const master20 = hexToBytes(kp.address).slice(-20);
  const key = await deriveMasterE2eeWrapAesKey(kp.privateKey, identityAddrHex);
  const iv12 = randomBytes(12);
  const aad = concatBytes(utf8ToBytes('SLX-MASTER-AAD-V8:'), id20, master20);
  const ctBuf = await globalThis.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv12, additionalData: aad },
    key,
    seed
  );
  const out = concatBytes(iv12, new Uint8Array(ctBuf));
  if (out.length !== 60) throw new Error(`Unexpected masterWrapped60 length: ${out.length}`);
  return out;
}

export async function unwrapE2eeMasterSeedWithMasterKey(
  wrapped60Input,
  masterPrivateKeyHex,
  identityAddrHex
) {
  try {
    const wrap = wrapped60Input instanceof Uint8Array ? wrapped60Input : hexToBytes(wrapped60Input);
    if (wrap.length !== 60) return null;
    const id20 = hexToBytes(identityAddrHex).slice(-20);
    const kp = deriveKeypairInfo(masterPrivateKeyHex);
    const master20 = hexToBytes(kp.address).slice(-20);
    const key = await deriveMasterE2eeWrapAesKey(kp.privateKey, identityAddrHex);
    const aad = concatBytes(utf8ToBytes('SLX-MASTER-AAD-V8:'), id20, master20);
    const plain = await globalThis.crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: wrap.subarray(0, 12), additionalData: aad },
      key,
      wrap.subarray(12, 60)
    );
    const out = new Uint8Array(plain);
    return out.length === 32 ? out : null;
  } catch {
    return null;
  }
}

export function computeSetInitialMasterChallenge32({
  chainUuid,
  identityAddr,
  passkeyNonce,
  masterAddr,
  masterWrapped60 = new Uint8Array(0),
}) {
  const cid16 =
    chainUuid instanceof Uint8Array && chainUuid.length === 16 ? chainUuid : parseChainUuid(chainUuid);
  const id20 = hexToBytes(identityAddr).slice(-20);
  const m20 = hexToBytes(masterAddr).slice(-20);
  const wrapBytes =
    masterWrapped60 instanceof Uint8Array ? masterWrapped60 : hexToBytes(masterWrapped60);
  return sha256Bytes(
    concatBytes(
      utf8ToBytes('SLX_PASSKEY_INIT_MK1'),
      cid16,
      id20,
      u64BEBytes(BigInt(passkeyNonce)),
      m20,
      keccak256Bytes(wrapBytes)
    )
  );
}

export function computePasskeyAddDualChallenge32({
  chainUuid,
  identityAddr,
  passkeyNonce,
  newPasskeyDesc,
  newDelegateAddr = ZERO_ADDR,
  sealedE2eeBytes = new Uint8Array(0),
}) {
  const cid16 =
    chainUuid instanceof Uint8Array && chainUuid.length === 16 ? chainUuid : parseChainUuid(chainUuid);
  const id20 = hexToBytes(identityAddr).slice(-20);
  const del20 = hexToBytes(newDelegateAddr || ZERO_ADDR).slice(-20);
  const descBytes = newPasskeyDesc instanceof Uint8Array ? newPasskeyDesc : hexToBytes(newPasskeyDesc);
  const sealBytes =
    sealedE2eeBytes instanceof Uint8Array ? sealedE2eeBytes : hexToBytes(sealedE2eeBytes);
  return sha256Bytes(
    concatBytes(
      utf8ToBytes('SLX_PASSKEY_ADD_2'),
      cid16,
      id20,
      u64BEBytes(BigInt(passkeyNonce)),
      keccak256Bytes(descBytes),
      del20,
      keccak256Bytes(sealBytes)
    )
  );
}

export function computePasskeyRemoveDualChallenge32({
  chainUuid,
  identityAddr,
  passkeyNonce,
  targetSlotIdx,
  revokeDelegateAddr = ZERO_ADDR,
  newSecp64Bytes = new Uint8Array(0),
  newEd32Hex = ZERO_BYTES32,
  rewrappedSlotsPacked = new Uint8Array(0),
}) {
  const cid16 =
    chainUuid instanceof Uint8Array && chainUuid.length === 16 ? chainUuid : parseChainUuid(chainUuid);
  const id20 = hexToBytes(identityAddr).slice(-20);
  const rev20 = hexToBytes(revokeDelegateAddr || ZERO_ADDR).slice(-20);
  const secp = newSecp64Bytes instanceof Uint8Array ? newSecp64Bytes : hexToBytes(newSecp64Bytes);
  const ed32 = hexToBytes(newEd32Hex || ZERO_BYTES32).slice(0, 32);
  const wrap =
    rewrappedSlotsPacked instanceof Uint8Array
      ? rewrappedSlotsPacked
      : hexToBytes(rewrappedSlotsPacked);
  return sha256Bytes(
    concatBytes(
      utf8ToBytes('SLX_PASSKEY_REM_2'),
      cid16,
      id20,
      u64BEBytes(BigInt(passkeyNonce)),
      u64BEBytes(BigInt(targetSlotIdx)),
      rev20,
      keccak256Bytes(secp),
      ed32,
      keccak256Bytes(wrap)
    )
  );
}

export function computeMasterRotateDualChallenge32({
  chainUuid,
  identityAddr,
  passkeyNonce,
  newMasterAddr,
  newMasterWrapped60 = new Uint8Array(0),
}) {
  const cid16 =
    chainUuid instanceof Uint8Array && chainUuid.length === 16 ? chainUuid : parseChainUuid(chainUuid);
  const id20 = hexToBytes(identityAddr).slice(-20);
  const m20 = hexToBytes(newMasterAddr).slice(-20);
  const wrap =
    newMasterWrapped60 instanceof Uint8Array ? newMasterWrapped60 : hexToBytes(newMasterWrapped60);
  return sha256Bytes(
    concatBytes(
      utf8ToBytes('SLX_MASTER_ROTATE_2'),
      cid16,
      id20,
      u64BEBytes(BigInt(passkeyNonce)),
      m20,
      keccak256Bytes(wrap)
    )
  );
}

export function computeMasterEmergInitiateChallenge32({
  chainUuid,
  identityAddr,
  passkeyNonce,
  newPasskeyDesc,
  newDelegateAddr = ZERO_ADDR,
  timelockBlocks = MIN_MASTER_EMERG_TIMELOCK_BLOCKS,
}) {
  const cid16 =
    chainUuid instanceof Uint8Array && chainUuid.length === 16 ? chainUuid : parseChainUuid(chainUuid);
  const id20 = hexToBytes(identityAddr).slice(-20);
  const del20 = hexToBytes(newDelegateAddr || ZERO_ADDR).slice(-20);
  const desc = newPasskeyDesc instanceof Uint8Array ? newPasskeyDesc : hexToBytes(newPasskeyDesc);
  return sha256Bytes(
    concatBytes(
      utf8ToBytes('SLX_MASTER_EMERG_1'),
      cid16,
      id20,
      u64BEBytes(BigInt(passkeyNonce)),
      keccak256Bytes(desc),
      del20,
      u64BEBytes(BigInt(timelockBlocks))
    )
  );
}

export function computeMasterEmergCancelChallenge32({
  chainUuid,
  identityAddr,
  passkeyNonce,
  sessionId,
}) {
  const cid16 =
    chainUuid instanceof Uint8Array && chainUuid.length === 16 ? chainUuid : parseChainUuid(chainUuid);
  const id20 = hexToBytes(identityAddr).slice(-20);
  return sha256Bytes(
    concatBytes(
      utf8ToBytes('SLX_MASTER_CANCEL_1'),
      cid16,
      id20,
      u64BEBytes(BigInt(passkeyNonce)),
      u64BEBytes(BigInt(sessionId))
    )
  );
}

export function packDualFactorMasterSig(masterPrivateKeyHex, challenge32Bytes) {
  const chal =
    challenge32Bytes instanceof Uint8Array ? challenge32Bytes : hexToBytes(challenge32Bytes);
  const { sig65 } = signSecp256k1(masterPrivateKeyHex, chal);
  return concatBytes(new Uint8Array([SECOND_FACTOR_MASTER_KEY]), sig65);
}

export function packDualFactorSecondPasskey({
  slot2Idx = 0xff,
  authData2,
  clientDataJson2,
  sig2_64,
}) {
  const slotByte = slot2Idx >= 0 && slot2Idx < 4 ? slot2Idx & 0xff : 0xff;
  const ad2 = authData2 instanceof Uint8Array ? authData2 : hexToBytes(authData2);
  const cd2 = clientDataJson2 instanceof Uint8Array ? clientDataJson2 : hexToBytes(clientDataJson2);
  const s2 = sig2_64 instanceof Uint8Array ? sig2_64 : hexToBytes(sig2_64);
  if (s2.length !== 64) throw new Error('Second Passkey signature must be 64 bytes');
  return concatBytes(
    new Uint8Array([SECOND_FACTOR_PASSKEY, slotByte]),
    u16BEBytes(ad2.length),
    ad2,
    u16BEBytes(cd2.length),
    cd2,
    s2
  );
}

export function decodeMasterRecoveryInfoHex(rawHex) {
  const b = hexToBytes(rawHex || '0x');
  if (b.length < 126) {
    return {
      configured: false,
      masterAddress: ZERO_ADDR,
      hasMasterWrappedE2ee: false,
      masterWrapped60: null,
      emergStatus: MASTER_EMERG_STATUS.NONE,
      sessionId: 0,
      initiatedBlock: 0,
      unlockBlock: 0,
      newDelegate: ZERO_ADDR,
    };
  }
  const masterAddress = bytesToHex(b.slice(0, 20), true).toLowerCase();
  const wrapLen = b[20];
  const masterWrapped60 = wrapLen === 60 ? b.slice(21, 81) : null;
  const emergStatus = b[81];
  const sessionId = Number(readU64BE(b, 82));
  const initiatedBlock = Number(readU64BE(b, 90));
  const unlockBlock = Number(readU64BE(b, 98));
  const newDelegate = bytesToHex(b.slice(106, 126), true).toLowerCase();
  return {
    configured: masterAddress !== ZERO_ADDR,
    masterAddress,
    hasMasterWrappedE2ee: Boolean(masterWrapped60),
    masterWrapped60,
    emergStatus,
    sessionId,
    initiatedBlock,
    unlockBlock,
    newDelegate,
  };
}

export function decodeIdentityPasskeysHex(rawHex) {
  const b = hexToBytes(rawHex);
  if (b.length < 2) return [];
  const count = readU16BE(b, 0);
  const out = [];
  let pos = 2;
  for (let i = 0; i < count; i++) {
    if (pos + 208 > b.length) break;
    const slotIdx = b[pos];
    const status = b[pos + 1];
    const pkLen = b[pos + 2];
    const pkBytes = b.slice(pos + 3, pos + 3 + pkLen);
    const credIdHash = b.slice(pos + 68, pos + 100);
    const rpIdHash = b.slice(pos + 100, pos + 132);
    const signCount = readU32BE(b, pos + 132);
    const authFlags = b[pos + 136];
    const modalityTag = b[pos + 137];
    const addedBlock = Number(readU64BE(b, pos + 138));
    const prfWrapLen = b[pos + 146];
    const prfWrapped60 =
      prfWrapLen === PRF_WRAPPED_E2EE_LEN ? b.slice(pos + 147, pos + 207) : null;
    const lblLen = b[pos + 207];
    pos += 208;
    if (pos + lblLen > b.length) break;
    const label = bytesToUtf8(b.slice(pos, pos + lblLen));
    pos += lblLen;
    const isSynced = (authFlags & WEBAUTHN_FLAG_BE) !== 0;
    out.push({
      slotIdx,
      status,
      pkLen,
      pkBytes,
      pkHex: bytesToHex(pkBytes, true),
      credIdHash,
      credIdHashHex: bytesToHex(credIdHash, true).toLowerCase(),
      rpIdHash,
      rpIdHashHex: bytesToHex(rpIdHash, true).toLowerCase(),
      signCount,
      authFlags,
      modalityTag,
      modalityLabel: formatPasskeyModalityBadge(modalityTag),
      isSynced,
      syncBadge: isSynced ? 'Synced Passkey (iCloud / Google)' : 'Device-Bound Hardware',
      addedBlock,
      hasPrfBackup: prfWrapLen === PRF_WRAPPED_E2EE_LEN,
      prfWrapped60,
      label,
    });
  }
  return out;
}

export const AccountingTreasuryGuardAbi = {
  configureTreasuryGuard(burstBudget, dailyCap, authObj = ZERO_ADDR) {
    return encodeAbi('configureTreasuryGuard(uint64,uint64,address)', [
      ['uint64', burstBudget],
      ['uint64', dailyCap],
      ['address', authObj || ZERO_ADDR],
    ]);
  },
  configureTreasuryGuardWithPasskey(
    officerIdentityAddr,
    slotIdx,
    burstBudget,
    dailyCap,
    authData,
    clientDataJson,
    sig64
  ) {
    return encodeAbi(
      'configureTreasuryGuardWithPasskey(address,uint64,uint64,uint64,bytes,bytes,bytes)',
      [
        ['address', officerIdentityAddr],
        ['uint64', slotIdx],
        ['uint64', burstBudget],
        ['uint64', dailyCap],
        ['bytes', authData],
        ['bytes', clientDataJson],
        ['bytes', sig64],
      ]
    );
  },
  unlockTreasuryWithPasskey(officerIdentityAddr, slotIdx, authData, clientDataJson, sig64) {
    return encodeAbi('unlockTreasuryWithPasskey(address,uint64,bytes,bytes,bytes)', [
      ['address', officerIdentityAddr],
      ['uint64', slotIdx],
      ['bytes', authData],
      ['bytes', clientDataJson],
      ['bytes', sig64],
    ]);
  },
  getTreasuryGuardState() {
    return bytesToHex(selectorBytes('getTreasuryGuardState()'), true);
  },
  computeIfrs9MarkovEcl(horizonPeriods = 1) {
    return encodeAbi('computeIfrs9MarkovEcl(uint64)', [['uint64', horizonPeriods]]);
  },
};

export function decodeTreasuryGuardStateHex(rawHex) {
  const b = hexToBytes(rawHex);
  if (b.length < 320) return null;
  const w = (idx) => Number(readU64BE(b, idx * 32 + 24));
  return {
    enabled: w(0) === 1,
    locked: w(1) === 1,
    unlockNonce: w(2),
    burstBudget: w(3),
    dailyCap: w(4),
    burstOutflow: w(5),
    dailyOutflow: w(6),
    burstTxCount: w(7),
    unseenPayees: w(8),
    lastRiskBps: w(9),
  };
}

export function decodeIfrs9MarkovEclHex(rawHex) {
  const b = hexToBytes(rawHex);
  if (b.length < 224) return null;
  const w = (idx) => Number(readU64BE(b, idx * 32 + 24));
  return {
    stage1Performing: w(0),
    stage2aEarlyWatch: w(1),
    stage2bSicr: w(2),
    stage3Impaired: w(3),
    migratedStage3AtHorizon: w(4),
    markovEclTotal: w(5),
    deterministicAgingEcl: w(6),
  };
}
