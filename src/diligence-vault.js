/**
 * @superlexicon/sdk/diligence-vault
 *
 * Post-Quantum (`ML-KEM-1024 + X25519`) & `secp256k1` E2EE Due Diligence Data Room Client
 * for `diligence_vault.wasm`:
 *  - Viewer flow: E2EE-encrypts `{ name, firm, email, note, requesterSecpPub64Hex, requestedAt }`
 *    to the Vault Inbox's `ML-KEM-1024 + X25519` public key and submits `requestAccess(bytes)` via `Identity.execute`.
 *  - Admin flow: Unwraps `{ slidesCek32, inboxSeed32 }` from `adminSeal`, decrypts all pending/historical
 *    access requests in RAM, and calls `grantAccess(viewerIdentity, sealedCek, expiresAtUnix)` or `revokeAccess`.
 *  - One-Time Admin Bootstrap: Proves knowledge of the legacy master code via a `secp256k1` signature
 *    (`claimBootstrapAdmin`) without transmitting the secret, sealing `{ slidesCek32, inboxSeed32 }`
 *    to the caller's Passkey `Identity` and permanently wiping the bootstrap slot on-chain.
 */

import {
  hexToBytes,
  bytesToHex,
  utf8ToBytes,
  bytesToUtf8,
  concatBytes,
  randomBytes,
  keccak256Bytes,
  deriveKeypairInfo,
  signSecp256k1,
  selectorBytes,
} from './crypto.js';
import {
  encodeAbi,
  u16BEBytes,
  u64BEBytes,
  readU16BE,
  readU64BE,
  ZERO_ADDR,
} from './abi.js';
import { SlxNonceQueue, slxNodeRpc } from './rpc.js';
import { slxWaitForReceipt } from './events.js';
import {
  wrapSecretForRecipientSecp,
  unwrapSecretWithPrivKey,
  deriveIdentityEncryptionKeys,
} from './confidential.js';
import { resolveIdentityEncryptionKeys } from './recovery.js';
import { fetchRegisteredHfsByType } from './identity.js';
import {
  HYBRID_KEM_EK_LEN,
  HYBRID_SEALED_KEY32_LEN,
  wasmHybridSealKey32,
  wasmHybridOpenKey32,
} from './vendor/slx-crypto-wasm.js';

export const HFS_TYPE_DILIGENCE_VAULT = 'DILIGENCE_VAULT';
export const DILIGENCE_KEM_SECP_TAG = 'SLX_DILIGENCE_KEM_V1';

export const DILIGENCE_STATUS = Object.freeze({
  NONE: 0,
  PENDING: 1,
  GRANTED: 2,
  REJECTED: 3,
  REVOKED: 4,
});

const ENVELOPE_MODE_SECP = 1;
const ENVELOPE_MODE_HYBRID_PQ = 2;

function asBytes(v) {
  if (v instanceof Uint8Array) return v;
  if (typeof v === 'string') return v.startsWith('0x') ? hexToBytes(v) : utf8ToBytes(v);
  return new Uint8Array(v || []);
}

async function aesGcmEncrypt(key32, plainBytes, aadBytes) {
  const iv12 = randomBytes(12);
  const ck = await globalThis.crypto.subtle.importKey(
    'raw',
    asBytes(key32).slice(0, 32),
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt']
  );
  const ctBuf = await globalThis.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv12, additionalData: asBytes(aadBytes) },
    ck,
    asBytes(plainBytes)
  );
  return { iv12, ctAndTag: new Uint8Array(ctBuf) };
}

async function aesGcmDecrypt(key32, iv12, ctAndTag, aadBytes) {
  const ck = await globalThis.crypto.subtle.importKey(
    'raw',
    asBytes(key32).slice(0, 32),
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt']
  );
  const ptBuf = await globalThis.crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: asBytes(iv12).slice(0, 12), additionalData: asBytes(aadBytes) },
    ck,
    asBytes(ctAndTag)
  );
  return new Uint8Array(ptBuf);
}

// ============================================================================
// 1. Post-Quantum Hybrid KEM-DEM Envelopes (`ML-KEM-1024 + X25519` / `secp256k1`)
// ============================================================================

export function packInboxPublicKeys({ secpPub64Bytes, hybridKemEk1600 = null }) {
  const pk64 = asBytes(secpPub64Bytes).slice(0, 64);
  if (pk64.length !== 64) throw new Error('packInboxPublicKeys expects 64B secp256k1 pubkey');
  const ek = hybridKemEk1600 ? asBytes(hybridKemEk1600) : new Uint8Array(0);
  const validEk = ek.length === HYBRID_KEM_EK_LEN ? ek : new Uint8Array(0);
  return concatBytes(pk64, u16BEBytes(validEk.length), validEk);
}

export function unpackInboxPublicKeys(packedInput) {
  const b = asBytes(packedInput);
  if (b.length < 64) return null;
  const secpPub64Bytes = b.slice(0, 64);
  let hybridKemEk1600 = null;
  if (b.length >= 66) {
    const ekLen = readU16BE(b, 64);
    if (ekLen === HYBRID_KEM_EK_LEN && 66 + ekLen <= b.length) {
      hybridKemEk1600 = b.slice(66, 66 + ekLen);
    }
  }
  return { secpPub64Bytes, hybridKemEk1600 };
}

export async function sealDiligenceEnvelope(plainBytes, recipientPubKeys, aadBytes) {
  const demKey32 = randomBytes(32);
  const aad = asBytes(aadBytes);
  const ek = recipientPubKeys?.hybridKemEk1600
    ? asBytes(recipientPubKeys.hybridKemEk1600)
    : null;

  let mode;
  let kemWrap;
  if (ek && ek.length === HYBRID_KEM_EK_LEN && ek.some((x) => x !== 0)) {
    mode = ENVELOPE_MODE_HYBRID_PQ;
    kemWrap = wasmHybridSealKey32(ek, demKey32, aad, randomBytes(32));
  } else {
    const pk64 = recipientPubKeys?.secpPub64Bytes
      ? asBytes(recipientPubKeys.secpPub64Bytes)
      : new Uint8Array(0);
    if (pk64.length !== 64 || pk64.every((x) => x === 0)) {
      throw new Error('Recipient Identity has no valid encryption public key');
    }
    mode = ENVELOPE_MODE_SECP;
    kemWrap = wrapSecretForRecipientSecp(demKey32, pk64, DILIGENCE_KEM_SECP_TAG);
  }

  const { iv12, ctAndTag } = await aesGcmEncrypt(demKey32, plainBytes, aad);
  demKey32.fill(0);
  return concatBytes(new Uint8Array([mode]), u16BEBytes(kemWrap.length), kemWrap, iv12, ctAndTag);
}

export async function openDiligenceEnvelope(envelopeInput, identityKeys, aadBytes) {
  const env = asBytes(envelopeInput);
  if (env.length < 1 + 2 + 12 + 16) return null;
  const mode = env[0];
  const wLen = readU16BE(env, 1);
  if (3 + wLen + 12 + 16 > env.length) return null;
  const kemWrap = env.subarray(3, 3 + wLen);
  const iv12 = env.subarray(3 + wLen, 15 + wLen);
  const ctAndTag = env.subarray(15 + wLen);
  const aad = asBytes(aadBytes);

  let demKey32 = null;
  if (mode === ENVELOPE_MODE_HYBRID_PQ) {
    const dk = identityKeys?.hybridKemDk3200 ? asBytes(identityKeys.hybridKemDk3200) : null;
    if (!dk || dk.length !== 3200 || kemWrap.length !== HYBRID_SEALED_KEY32_LEN) return null;
    try {
      demKey32 = wasmHybridOpenKey32(dk, kemWrap, aad);
    } catch {
      return null;
    }
  } else if (mode === ENVELOPE_MODE_SECP) {
    if (!identityKeys?.secpPrivHex) return null;
    demKey32 = unwrapSecretWithPrivKey(kemWrap, identityKeys.secpPrivHex, DILIGENCE_KEM_SECP_TAG);
  }
  if (!demKey32 || demKey32.length !== 32) return null;

  try {
    const plain = await aesGcmDecrypt(demKey32, iv12, ctAndTag, aad);
    demKey32.fill(0);
    return plain;
  } catch {
    demKey32.fill(0);
    return null;
  }
}

export function buildAdminSealAad(vaultAddr, adminIdentityAddr) {
  return concatBytes(
    utf8ToBytes('SLX_DILIGENCE_ADMIN_SEAL_V1:'),
    hexToBytes(vaultAddr).slice(-20),
    hexToBytes(adminIdentityAddr).slice(-20)
  );
}

export function buildRequestAad(vaultAddr, requesterIdentityAddr) {
  return concatBytes(
    utf8ToBytes('SLX_DILIGENCE_REQ_META_V1:'),
    hexToBytes(vaultAddr).slice(-20),
    hexToBytes(requesterIdentityAddr).slice(-20)
  );
}

export function buildViewerGrantAad(vaultAddr, viewerIdentityAddr, cekEpoch, expiresAtUnix) {
  return concatBytes(
    utf8ToBytes('SLX_DILIGENCE_VIEWER_GRANT_V1:'),
    hexToBytes(vaultAddr).slice(-20),
    hexToBytes(viewerIdentityAddr).slice(-20),
    u64BEBytes(BigInt(cekEpoch)),
    u64BEBytes(BigInt(expiresAtUnix))
  );
}

export function buildItemRequestAad(vaultAddr, itemId, requesterIdentityAddr) {
  return concatBytes(
    utf8ToBytes('SLX_VAULT_ITEM_REQ_META_V1:'),
    hexToBytes(vaultAddr).slice(-20),
    u64BEBytes(BigInt(itemId)),
    hexToBytes(requesterIdentityAddr).slice(-20)
  );
}

export function buildItemViewerGrantAad(
  vaultAddr,
  itemId,
  viewerIdentityAddr,
  itemEpoch,
  expiresAtUnix
) {
  return concatBytes(
    utf8ToBytes('SLX_VAULT_ITEM_VIEWER_GRANT_V1:'),
    hexToBytes(vaultAddr).slice(-20),
    u64BEBytes(BigInt(itemId)),
    hexToBytes(viewerIdentityAddr).slice(-20),
    u64BEBytes(BigInt(itemEpoch)),
    u64BEBytes(BigInt(expiresAtUnix || 0))
  );
}

export function deriveItemAdminWrapKey32(vaultMasterKey32, ciphertextMerkleRootHex) {
  return keccak256Bytes(
    concatBytes(
      utf8ToBytes('SLX_VAULT_ITEM_WRAP_V1:'),
      asBytes(vaultMasterKey32).slice(0, 32),
      hexToBytes(ciphertextMerkleRootHex).slice(0, 32)
    )
  );
}

export function buildItemAdminWrapAad(vaultAddr, ciphertextMerkleRootHex) {
  return concatBytes(
    utf8ToBytes('SLX_VAULT_ITEM_AWRAP_AAD_V1:'),
    hexToBytes(vaultAddr).slice(-20),
    hexToBytes(ciphertextMerkleRootHex).slice(0, 32)
  );
}

export async function wrapItemCekForVaultAdmins(
  vaultMasterKey32,
  vaultAddr,
  ciphertextMerkleRootHex,
  itemCek32
) {
  const cek = asBytes(itemCek32);
  if (cek.length !== 32) throw new Error('itemCek32 must be 32 bytes');
  const wrapKey = deriveItemAdminWrapKey32(vaultMasterKey32, ciphertextMerkleRootHex);
  const aad = buildItemAdminWrapAad(vaultAddr, ciphertextMerkleRootHex);
  const { iv12, ctAndTag } = await aesGcmEncrypt(wrapKey, cek, aad);
  wrapKey.fill(0);
  return concatBytes(iv12, ctAndTag); // 60 bytes (12B IV + 32B ct + 16B tag)
}

export async function unwrapItemCekForVaultAdmins(
  vaultMasterKey32,
  vaultAddr,
  ciphertextMerkleRootHex,
  wrappedBytesInput
) {
  const wrapped = asBytes(wrappedBytesInput);
  if (wrapped.length < 12 + 32 + 16) return null;
  const wrapKey = deriveItemAdminWrapKey32(vaultMasterKey32, ciphertextMerkleRootHex);
  const aad = buildItemAdminWrapAad(vaultAddr, ciphertextMerkleRootHex);
  try {
    const plain = await aesGcmDecrypt(
      wrapKey,
      wrapped.subarray(0, 12),
      wrapped.subarray(12),
      aad
    );
    wrapKey.fill(0);
    return plain.length === 32 ? plain : null;
  } catch {
    wrapKey.fill(0);
    return null;
  }
}

// ============================================================================
// 1b. Pure-JS Multi-File ZIP Packer & Extractor + `16 KiB` Merkle `.slxvault`
// ============================================================================

export const SLXVAULT_MAGIC = 'SLXVLT01';
export const SLXVAULT_CHUNK_SIZE = 16_384; // 16 KiB plaintext chunks (Dual-Radio data-plane ready)
export const SLXVAULT_KIND_ARCHIVE_ZIP = 'slx/archive-zip';

function u32BEBytesLocal(n) {
  const b = new Uint8Array(4);
  const v = Number(n) >>> 0;
  b[0] = (v >>> 24) & 0xff;
  b[1] = (v >>> 16) & 0xff;
  b[2] = (v >>> 8) & 0xff;
  b[3] = v & 0xff;
  return b;
}

function readU32BELocal(b, off) {
  return (
    (((b[off] << 24) >>> 0) +
      ((b[off + 1] << 16) >>> 0) +
      ((b[off + 2] << 8) >>> 0) +
      (b[off + 3] >>> 0)) >>>
    0
  );
}

function u16LE(n) {
  const b = new Uint8Array(2);
  b[0] = n & 0xff;
  b[1] = (n >>> 8) & 0xff;
  return b;
}

function u32LE(n) {
  const b = new Uint8Array(4);
  const v = Number(n) >>> 0;
  b[0] = v & 0xff;
  b[1] = (v >>> 8) & 0xff;
  b[2] = (v >>> 16) & 0xff;
  b[3] = (v >>> 24) & 0xff;
  return b;
}

function readU16LE(b, off) {
  return (b[off] | (b[off + 1] << 8)) >>> 0;
}

function readU32LE(b, off) {
  return (
    ((b[off] >>> 0) +
      ((b[off + 1] << 8) >>> 0) +
      ((b[off + 2] << 16) >>> 0) +
      ((b[off + 3] << 24) >>> 0)) >>>
    0
  );
}

const CRC32_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    t[i] = c >>> 0;
  }
  return t;
})();

export function crc32Bytes(dataInput) {
  const b = asBytes(dataInput);
  let c = 0xffffffff;
  for (let i = 0; i < b.length; i++) {
    c = CRC32_TABLE[(c ^ b[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

async function runWebStreamTransform(bytes, streamInstance) {
  const writer = streamInstance.writable.getWriter();
  const writePromise = writer.write(bytes).then(() => writer.close());
  const reader = streamInstance.readable.getReader();
  const parts = [];
  let total = 0;
  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    if (value && value.byteLength) {
      const u8 = value instanceof Uint8Array ? value : new Uint8Array(value);
      parts.push(u8);
      total += u8.length;
    }
  }
  await writePromise;
  const out = new Uint8Array(total);
  let p = 0;
  for (const part of parts) {
    out.set(part, p);
    p += part.length;
  }
  return out;
}

async function deflateRawIfBeneficial(rawBytes) {
  if (rawBytes.length < 96 || typeof globalThis.CompressionStream !== 'function') {
    return { method: 0, data: rawBytes };
  }
  try {
    const deflated = await runWebStreamTransform(
      rawBytes,
      new globalThis.CompressionStream('deflate-raw')
    );
    if (deflated.length + 16 < rawBytes.length) {
      return { method: 8, data: deflated };
    }
  } catch (_) {}
  return { method: 0, data: rawBytes };
}

async function inflateRawBytes(compBytes) {
  if (typeof globalThis.DecompressionStream !== 'function') {
    throw new Error('DecompressionStream("deflate-raw") unavailable in this runtime.');
  }
  return runWebStreamTransform(compBytes, new globalThis.DecompressionStream('deflate-raw'));
}

function dateToDosTimeDate(ms) {
  const d = new Date(ms || Date.now());
  const year = Math.max(1980, Math.min(2107, d.getFullYear()));
  const dosTime =
    ((d.getHours() & 0x1f) << 11) |
    ((d.getMinutes() & 0x3f) << 5) |
    ((d.getSeconds() >> 1) & 0x1f);
  const dosDate =
    (((year - 1980) & 0x7f) << 9) | (((d.getMonth() + 1) & 0x0f) << 5) | (d.getDate() & 0x1f);
  return { dosTime, dosDate };
}

export function isZipBytes(input) {
  const b = asBytes(input);
  return (
    b.length >= 22 &&
    b[0] === 0x50 &&
    b[1] === 0x4b &&
    ((b[2] === 0x03 && b[3] === 0x04) || (b[2] === 0x05 && b[3] === 0x06))
  );
}

/**
 * Packs an array of `{ path, bytes, mtimeMs? }` entries into a standard PKZIP (`.zip`) archive
 * using `DEFLATE` (`method = 8`) when beneficial and `STORE` (`method = 0`) otherwise.
 */
export async function packFilesToZipBytes(entries = [], { compress = true } = {}) {
  if (!Array.isArray(entries) || entries.length === 0) {
    throw new Error('packFilesToZipBytes requires at least 1 file entry.');
  }
  const localParts = [];
  const centralParts = [];
  let localOffset = 0;
  let count = 0;

  for (const entry of entries) {
    const cleanPath = String(entry?.path || entry?.name || `file-${count + 1}`)
      .replace(/\\/g, '/')
      .replace(/^\/+/, '')
      .replace(/\.\.\//g, '')
      .slice(0, 512);
    if (!cleanPath) continue;
    const raw = asBytes(entry?.bytes || new Uint8Array(0));
    const crc = crc32Bytes(raw);
    const { method, data } = compress
      ? await deflateRawIfBeneficial(raw)
      : { method: 0, data: raw };
    const nameBytes = utf8ToBytes(cleanPath);
    const { dosTime, dosDate } = dateToDosTimeDate(entry?.mtimeMs);

    // Local File Header (`PK\x03\x04`, UTF-8 flag bit 11 = `0x0800`)
    const lfh = concatBytes(
      new Uint8Array([0x50, 0x4b, 0x03, 0x04]),
      u16LE(20),
      u16LE(0x0800),
      u16LE(method),
      u16LE(dosTime),
      u16LE(dosDate),
      u32LE(crc),
      u32LE(data.length),
      u32LE(raw.length),
      u16LE(nameBytes.length),
      u16LE(0),
      nameBytes,
      data
    );
    localParts.push(lfh);

    // Central Directory File Header (`PK\x01\x02`)
    const cdfh = concatBytes(
      new Uint8Array([0x50, 0x4b, 0x01, 0x02]),
      u16LE(20),
      u16LE(20),
      u16LE(0x0800),
      u16LE(method),
      u16LE(dosTime),
      u16LE(dosDate),
      u32LE(crc),
      u32LE(data.length),
      u32LE(raw.length),
      u16LE(nameBytes.length),
      u16LE(0),
      u16LE(0),
      u16LE(0),
      u16LE(0),
      u32LE(0),
      u32LE(localOffset),
      nameBytes
    );
    centralParts.push(cdfh);
    localOffset += lfh.length;
    count += 1;
  }

  const cdBytes = concatBytes(...centralParts);
  const eocd = concatBytes(
    new Uint8Array([0x50, 0x4b, 0x05, 0x06]),
    u16LE(0),
    u16LE(0),
    u16LE(count),
    u16LE(count),
    u32LE(cdBytes.length),
    u32LE(localOffset),
    u16LE(0)
  );
  return concatBytes(...localParts, cdBytes, eocd);
}

/**
 * Extracts a standard `.zip` archive (`STORE` & `DEFLATE`) in memory, verifying every entry's CRC-32.
 */
export async function extractZipBytesToFiles(zipBytesInput) {
  const zip = asBytes(zipBytesInput);
  if (!isZipBytes(zip)) throw new Error('Invalid ZIP archive header.');

  // Locate End of Central Directory (`PK\x05\x06`) scanning backwards up to 65 KiB
  let eocdPos = -1;
  const minPos = Math.max(0, zip.length - 65558);
  for (let i = zip.length - 22; i >= minPos; i--) {
    if (zip[i] === 0x50 && zip[i + 1] === 0x4b && zip[i + 2] === 0x05 && zip[i + 3] === 0x06) {
      eocdPos = i;
      break;
    }
  }
  if (eocdPos < 0) throw new Error('ZIP End-of-Central-Directory record not found.');

  const entryCount = readU16LE(zip, eocdPos + 10);
  const cdSize = readU32LE(zip, eocdPos + 12);
  const cdOffset = readU32LE(zip, eocdPos + 16);
  if (cdOffset + cdSize > zip.length) throw new Error('Corrupt ZIP Central Directory bounds.');

  const files = [];
  let pos = cdOffset;
  for (let i = 0; i < entryCount && pos + 46 <= cdOffset + cdSize; i++) {
    if (
      zip[pos] !== 0x50 ||
      zip[pos + 1] !== 0x4b ||
      zip[pos + 2] !== 0x01 ||
      zip[pos + 3] !== 0x02
    ) {
      throw new Error('Corrupt ZIP Central Directory entry signature.');
    }
    const method = readU16LE(zip, pos + 10);
    const expectedCrc = readU32LE(zip, pos + 16);
    const compSize = readU32LE(zip, pos + 20);
    const uncompSize = readU32LE(zip, pos + 24);
    const nameLen = readU16LE(zip, pos + 28);
    const extraLen = readU16LE(zip, pos + 30);
    const commentLen = readU16LE(zip, pos + 32);
    const localHeaderOff = readU32LE(zip, pos + 42);
    const path = bytesToUtf8(zip.subarray(pos + 46, pos + 46 + nameLen));
    pos += 46 + nameLen + extraLen + commentLen;

    if (path.endsWith('/')) continue; // skip directory marker entries
    if (localHeaderOff + 30 > zip.length) throw new Error(`Corrupt local header for ${path}`);
    if (
      zip[localHeaderOff] !== 0x50 ||
      zip[localHeaderOff + 1] !== 0x4b ||
      zip[localHeaderOff + 2] !== 0x03 ||
      zip[localHeaderOff + 3] !== 0x04
    ) {
      throw new Error(`Invalid ZIP local header signature for ${path}`);
    }
    const lNameLen = readU16LE(zip, localHeaderOff + 26);
    const lExtraLen = readU16LE(zip, localHeaderOff + 28);
    const dataStart = localHeaderOff + 30 + lNameLen + lExtraLen;
    const dataEnd = dataStart + compSize;
    if (dataEnd > zip.length) throw new Error(`Truncated ZIP entry payload for ${path}`);
    const compSlice = zip.subarray(dataStart, dataEnd);

    let plain;
    if (method === 0) {
      plain = compSlice.slice();
    } else if (method === 8) {
      plain = await inflateRawBytes(compSlice);
    } else {
      throw new Error(`Unsupported ZIP compression method ${method} on ${path}`);
    }
    if (plain.length !== uncompSize) {
      throw new Error(`ZIP size mismatch on ${path} (${plain.length} != ${uncompSize})`);
    }
    if (crc32Bytes(plain) !== expectedCrc) {
      throw new Error(`ZIP CRC-32 integrity check failed on ${path}`);
    }
    files.push({
      path,
      name: path.split('/').pop() || path,
      size: plain.length,
      compressedSize: compSize,
      bytes: plain,
    });
  }
  return files;
}

export function computeSlxVaultChunkLeafHash(chunkIndex, encryptedChunkBytes) {
  const enc = asBytes(encryptedChunkBytes);
  return keccak256Bytes(
    concatBytes(
      new Uint8Array([0x00]),
      u32BEBytesLocal(chunkIndex),
      u32BEBytesLocal(enc.length),
      enc
    )
  );
}

export function computeSlxVaultMerkleRoot(leafHashes) {
  if (!Array.isArray(leafHashes) || leafHashes.length === 0) {
    throw new Error('computeSlxVaultMerkleRoot requires >= 1 chunk leaf hash');
  }
  let level = leafHashes.map((h) => asBytes(h).slice(0, 32));
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      if (i + 1 < level.length) {
        next.push(
          keccak256Bytes(concatBytes(new Uint8Array([0x01]), level[i], level[i + 1]))
        );
      } else {
        next.push(level[i]);
      }
    }
    level = next;
  }
  return level[0];
}

export function buildSlxVaultMerkleProof(leafHashes, targetChunkIndex) {
  let idx = Number(targetChunkIndex);
  if (!Array.isArray(leafHashes) || idx < 0 || idx >= leafHashes.length) {
    throw new Error('Invalid chunk index for Merkle proof');
  }
  let level = leafHashes.map((h) => asBytes(h).slice(0, 32));
  const proof = [];
  while (level.length > 1) {
    const isRight = idx % 2 === 1;
    const siblingIdx = isRight ? idx - 1 : idx + 1;
    if (siblingIdx < level.length) {
      proof.push({
        side: isRight ? 'L' : 'R',
        hashHex: bytesToHex(level[siblingIdx], true),
      });
    }
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      if (i + 1 < level.length) {
        next.push(
          keccak256Bytes(concatBytes(new Uint8Array([0x01]), level[i], level[i + 1]))
        );
      } else {
        next.push(level[i]);
      }
    }
    idx = Math.floor(idx / 2);
    level = next;
  }
  return proof;
}

export function verifySlxVaultChunkMerkleProof({
  chunkIndex,
  encryptedChunkBytes,
  proof = [],
  expectedRootHex,
}) {
  let cur = computeSlxVaultChunkLeafHash(chunkIndex, encryptedChunkBytes);
  for (const step of proof) {
    const sib = hexToBytes(step.hashHex).slice(0, 32);
    if (sib.length !== 32) return false;
    cur =
      step.side === 'L'
        ? keccak256Bytes(concatBytes(new Uint8Array([0x01]), sib, cur))
        : keccak256Bytes(concatBytes(new Uint8Array([0x01]), cur, sib));
  }
  return bytesToHex(cur, true).toLowerCase() === String(expectedRootHex || '').toLowerCase();
}

function buildSlxVaultChunkIv12(baseIv8, chunkIndex) {
  return concatBytes(baseIv8.subarray(0, 8), u32BEBytesLocal(chunkIndex));
}

function buildSlxVaultChunkAad(baseIv8, chunkIndex, chunkCount) {
  const isFinal = chunkIndex === chunkCount - 1 ? 1 : 0;
  return concatBytes(
    utf8ToBytes('SLX_VAULT_CHUNK_V1:'),
    baseIv8.subarray(0, 8),
    u32BEBytesLocal(chunkIndex),
    u32BEBytesLocal(chunkCount),
    new Uint8Array([isFinal])
  );
}

function buildSlxVaultHeaderPrefix(headerObj) {
  const magic = utf8ToBytes(SLXVAULT_MAGIC);
  const jsonBytes = utf8ToBytes(JSON.stringify(headerObj));
  return concatBytes(magic, u32BEBytesLocal(jsonBytes.length), jsonBytes);
}

/**
 * Encrypts raw file or `.zip` archive bytes into a portable, Dual-Radio-ready `16 KiB`
 * chunked-Merkle `.slxvault` container with an independent 256-bit `itemCek32`.
 */
export async function encryptSlxVaultContainer({
  plainBytes,
  title = 'Encrypted File',
  fileName = 'secret.bin',
  mimeType = 'application/octet-stream',
  isArchive = false,
  archiveFileManifest = null,
  chunkPlainSize = SLXVAULT_CHUNK_SIZE,
  itemCek32 = null,
  vaultAddr = '',
  itemId = 0,
  itemEpoch = 1,
  chainId = '',
  chainUuid = '',
  externalUri = '',
} = {}) {
  const plain = asBytes(plainBytes || new Uint8Array(0));
  const cek = itemCek32 ? asBytes(itemCek32).slice(0, 32) : randomBytes(32);
  if (cek.length !== 32) throw new Error('encryptSlxVaultContainer expects 32-byte itemCek32');
  const baseIv8 = randomBytes(8);
  const cSize = Math.max(1024, Number(chunkPlainSize || SLXVAULT_CHUNK_SIZE));
  const chunkCount = Math.max(1, Math.ceil(plain.length / cSize));

  const ck = await globalThis.crypto.subtle.importKey(
    'raw',
    cek,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt']
  );

  // Encrypt private inner manifest (exact filename, MIME, archive entry names/sizes)
  const manifestObj = {
    v: 1,
    fileName: String(fileName || title || 'encrypted.bin').slice(0, 256),
    mimeType: String(mimeType || 'application/octet-stream').slice(0, 128),
    isArchive: Boolean(isArchive),
    totalPlainBytes: plain.length,
    files: Array.isArray(archiveFileManifest) ? archiveFileManifest.slice(0, 512) : null,
    encryptedAtUnix: Math.floor(Date.now() / 1000),
  };
  const manifestIv12 = concatBytes(baseIv8, new Uint8Array([0xff, 0xff, 0xff, 0xff]));
  const encManifestBuf = await globalThis.crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: manifestIv12,
      additionalData: utf8ToBytes('SLX_VAULT_MANIFEST_V1:'),
    },
    ck,
    utf8ToBytes(JSON.stringify(manifestObj))
  );
  const encryptedManifestHex = bytesToHex(new Uint8Array(encManifestBuf), true);

  // Encrypt `16 KiB` chunks & compute leaf hashes
  const chunkRecords = [];
  const leafHashes = [];
  for (let i = 0; i < chunkCount; i++) {
    const start = i * cSize;
    const end = Math.min(plain.length, start + cSize);
    const slice = plain.subarray(start, end);
    const iv12 = buildSlxVaultChunkIv12(baseIv8, i);
    const aad = buildSlxVaultChunkAad(baseIv8, i, chunkCount);
    const ctBuf = await globalThis.crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: iv12, additionalData: aad },
      ck,
      slice
    );
    const encChunk = new Uint8Array(ctBuf);
    leafHashes.push(computeSlxVaultChunkLeafHash(i, encChunk));
    chunkRecords.push(concatBytes(u32BEBytesLocal(encChunk.length), encChunk));
  }

  const merkleRootBytes = computeSlxVaultMerkleRoot(leafHashes);
  const ciphertextMerkleRoot = bytesToHex(merkleRootBytes, true);
  const kind = isArchive ? SLXVAULT_KIND_ARCHIVE_ZIP : String(mimeType || 'application/octet-stream').slice(0, 64);

  const header = {
    v: 1,
    vaultAddr: vaultAddr ? String(vaultAddr).toLowerCase() : '',
    itemId: Number(itemId || 0),
    itemEpoch: Number(itemEpoch || 1),
    chainId: String(chainId || ''),
    chainUuid: String(chainUuid || ''),
    title: String(title || fileName || 'Encrypted Vault Item').slice(0, 128),
    kind,
    isArchive: Boolean(isArchive),
    fileCount: Array.isArray(archiveFileManifest) ? archiveFileManifest.length : 1,
    totalPlainBytes: plain.length,
    chunkPlainSize: cSize,
    chunkCount,
    baseIv8Hex: bytesToHex(baseIv8, true),
    ciphertextMerkleRoot,
    externalUri: String(externalUri || '').slice(0, 256),
    encryptedManifestHex,
  };

  const containerBytes = concatBytes(buildSlxVaultHeaderPrefix(header), ...chunkRecords);
  return {
    containerBytes,
    header,
    itemCek32: cek,
    ciphertextMerkleRoot,
    leafHashes,
    chunkCount,
    chunkPlainSize: cSize,
    totalPlainBytes: plain.length,
  };
}

export function parseSlxVaultContainer(containerInput) {
  const b = asBytes(containerInput);
  if (b.length < 16) throw new Error('File is too small to be a .slxvault container.');
  const magic = bytesToUtf8(b.subarray(0, 8));
  if (magic !== SLXVAULT_MAGIC) {
    throw new Error('Not a valid SuperLexicon .slxvault encrypted container (bad magic).');
  }
  const headerLen = readU32BELocal(b, 8);
  const chunksOffset = 12 + headerLen;
  if (headerLen === 0 || chunksOffset > b.length) {
    throw new Error('Corrupt .slxvault header length.');
  }
  let header;
  try {
    header = JSON.parse(bytesToUtf8(b.subarray(12, chunksOffset)));
  } catch {
    throw new Error('Corrupt .slxvault JSON header.');
  }

  const chunks = [];
  let pos = chunksOffset;
  while (pos < b.length) {
    if (pos + 4 > b.length) throw new Error('Truncated .slxvault chunk frame header.');
    const cLen = readU32BELocal(b, pos);
    pos += 4;
    if (pos + cLen > b.length) throw new Error('Truncated .slxvault encrypted chunk payload.');
    chunks.push(b.subarray(pos, pos + cLen));
    pos += cLen;
  }
  if (chunks.length !== Number(header.chunkCount)) {
    throw new Error(
      `.slxvault chunk count mismatch (${chunks.length} chunks != expected ${header.chunkCount}).`
    );
  }
  return { header, chunks, chunksPayloadBytes: b.subarray(chunksOffset) };
}

/**
 * Updates cleartext routing metadata (`vaultAddr`, `itemId`, `itemEpoch`, `chainId`, `chainUuid`, `externalUri`)
 * without re-encrypting chunks or altering `ciphertextMerkleRoot`.
 */
export function rebindSlxVaultHeader(containerInput, headerPatch = {}) {
  const { header, chunksPayloadBytes } = parseSlxVaultContainer(containerInput);
  const nextHeader = {
    ...header,
    ...(headerPatch.vaultAddr !== undefined
      ? { vaultAddr: String(headerPatch.vaultAddr || '').toLowerCase() }
      : {}),
    ...(headerPatch.itemId !== undefined ? { itemId: Number(headerPatch.itemId || 0) } : {}),
    ...(headerPatch.itemEpoch !== undefined ? { itemEpoch: Number(headerPatch.itemEpoch || 1) } : {}),
    ...(headerPatch.chainId !== undefined ? { chainId: String(headerPatch.chainId || '') } : {}),
    ...(headerPatch.chainUuid !== undefined ? { chainUuid: String(headerPatch.chainUuid || '') } : {}),
    ...(headerPatch.externalUri !== undefined
      ? { externalUri: String(headerPatch.externalUri || '').slice(0, 256) }
      : {}),
  };
  return {
    header: nextHeader,
    containerBytes: concatBytes(buildSlxVaultHeaderPrefix(nextHeader), chunksPayloadBytes),
  };
}

export function verifySlxVaultContainerMerkle(containerInput, expectedOnChainRootHex = '') {
  const { header, chunks } = parseSlxVaultContainer(containerInput);
  const leafHashes = chunks.map((enc, idx) => computeSlxVaultChunkLeafHash(idx, enc));
  const computedRootHex = bytesToHex(computeSlxVaultMerkleRoot(leafHashes), true).toLowerCase();
  const headerRootHex = String(header.ciphertextMerkleRoot || '').toLowerCase();
  const targetRootHex = String(expectedOnChainRootHex || headerRootHex).toLowerCase();
  const valid =
    computedRootHex === headerRootHex && (!targetRootHex || computedRootHex === targetRootHex);
  return {
    valid,
    computedRootHex,
    headerRootHex,
    expectedOnChainRootHex: targetRootHex,
    chunkCount: chunks.length,
    leafHashes,
  };
}

export async function decryptSlxVaultContainer(
  containerInput,
  itemCek32Input,
  { expectedMerkleRootHex = '' } = {}
) {
  const { header, chunks } = parseSlxVaultContainer(containerInput);
  const merkleCheck = verifySlxVaultContainerMerkle(containerInput, expectedMerkleRootHex);
  if (!merkleCheck.valid) {
    throw new Error(
      'Ciphertext Merkle root verification failed — container chunks were tampered with or do not match on-chain commitment!'
    );
  }
  const cek = asBytes(itemCek32Input).slice(0, 32);
  if (cek.length !== 32) throw new Error('decryptSlxVaultContainer requires 32-byte itemCek32.');
  const baseIv8 = hexToBytes(header.baseIv8Hex);
  if (baseIv8.length !== 8) throw new Error('Invalid baseIv8Hex in .slxvault header.');

  const ck = await globalThis.crypto.subtle.importKey(
    'raw',
    cek,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt']
  );

  let manifest = null;
  if (header.encryptedManifestHex) {
    const manifestIv12 = concatBytes(baseIv8, new Uint8Array([0xff, 0xff, 0xff, 0xff]));
    const mPt = await globalThis.crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: manifestIv12,
        additionalData: utf8ToBytes('SLX_VAULT_MANIFEST_V1:'),
      },
      ck,
      hexToBytes(header.encryptedManifestHex)
    );
    manifest = JSON.parse(bytesToUtf8(new Uint8Array(mPt)));
  }

  const plainParts = [];
  let totalPlain = 0;
  for (let i = 0; i < chunks.length; i++) {
    const iv12 = buildSlxVaultChunkIv12(baseIv8, i);
    const aad = buildSlxVaultChunkAad(baseIv8, i, chunks.length);
    const ptBuf = await globalThis.crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: iv12, additionalData: aad },
      ck,
      chunks[i]
    );
    const part = new Uint8Array(ptBuf);
    plainParts.push(part);
    totalPlain += part.length;
  }
  if (totalPlain !== Number(header.totalPlainBytes)) {
    throw new Error(
      `Decrypted byte length mismatch (${totalPlain} != ${header.totalPlainBytes}).`
    );
  }
  const plainBytes = concatBytes(...plainParts);
  return {
    header,
    manifest,
    plainBytes,
    merkleRootHex: merkleCheck.computedRootHex,
  };
}

// ============================================================================
// 2. One-Time Self-Wiping Bootstrap Derivation & Claim Helpers
// ============================================================================

export function deriveBootstrapCredentials(rawMasterCode) {
  const norm = String(rawMasterCode || '').trim().toUpperCase();
  if (!norm) throw new Error('Bootstrap code cannot be empty');
  const sigPrivBytes = keccak256Bytes(
    concatBytes(utf8ToBytes('SLX_DILIGENCE_BOOTSTRAP_PRIV_V1:'), utf8ToBytes(norm))
  );
  const kp = deriveKeypairInfo(bytesToHex(sigPrivBytes, true));
  const aesKey32 = keccak256Bytes(
    concatBytes(utf8ToBytes('SLX_DILIGENCE_BOOTSTRAP_AES_V1:'), utf8ToBytes(norm))
  );
  return {
    bootstrapPrivHex: kp.privateKey,
    bootstrapVerifierAddr: kp.address.toLowerCase(),
    bootstrapAesKey32: aesKey32,
  };
}

export async function encryptBootstrapMasterBundle(
  rawMasterCode,
  vaultAddr,
  slidesCek32,
  inboxSeed32
) {
  const { bootstrapVerifierAddr, bootstrapAesKey32 } = deriveBootstrapCredentials(rawMasterCode);
  const plain64 = concatBytes(asBytes(slidesCek32).slice(0, 32), asBytes(inboxSeed32).slice(0, 32));
  const aad = concatBytes(
    utf8ToBytes('SLX_DILIGENCE_BOOT_CT_V1:'),
    hexToBytes(vaultAddr).slice(-20)
  );
  const { iv12, ctAndTag } = await aesGcmEncrypt(bootstrapAesKey32, plain64, aad);
  bootstrapAesKey32.fill(0);
  plain64.fill(0);
  return {
    bootstrapVerifierAddr,
    bootstrapCiphertextBytes: concatBytes(iv12, ctAndTag),
  };
}

export async function decryptBootstrapMasterBundle(rawMasterCode, vaultAddr, bootCiphertextInput) {
  const ctAll = asBytes(bootCiphertextInput);
  if (ctAll.length < 12 + 64 + 16) {
    throw new Error('Bootstrap slot is empty or already claimed on-chain.');
  }
  const { bootstrapPrivHex, bootstrapAesKey32 } = deriveBootstrapCredentials(rawMasterCode);
  const aad = concatBytes(
    utf8ToBytes('SLX_DILIGENCE_BOOT_CT_V1:'),
    hexToBytes(vaultAddr).slice(-20)
  );
  const plain64 = await aesGcmDecrypt(
    bootstrapAesKey32,
    ctAll.subarray(0, 12),
    ctAll.subarray(12),
    aad
  );
  bootstrapAesKey32.fill(0);
  return {
    bootstrapPrivHex,
    slidesCek32: plain64.slice(0, 32),
    inboxSeed32: plain64.slice(32, 64),
  };
}

export function signBootstrapAdminClaim(bootstrapPrivHex, vaultAddr, callerIdentityAddr, newAdminSealBytes) {
  const sealHash = keccak256Bytes(asBytes(newAdminSealBytes));
  const digest = keccak256Bytes(
    concatBytes(
      utf8ToBytes('SLX_DILIGENCE_CLAIM_V1:'),
      hexToBytes(vaultAddr).slice(-20),
      hexToBytes(callerIdentityAddr).slice(-20),
      sealHash
    )
  );
  const { sig65 } = signSecp256k1(bootstrapPrivHex, digest);
  return sig65;
}

// ============================================================================
// 3. `DiligenceVault` ABI Codec & Wire Decoders
// ============================================================================

export const DiligenceVaultAbi = {
  initialize(initialAdmin, initialAdminSeal, inboxPub, bootVerifier, bootCiphertext) {
    return encodeAbi('initialize(address,bytes,bytes,address,bytes)', [
      ['address', initialAdmin],
      ['bytes', asBytes(initialAdminSeal)],
      ['bytes', asBytes(inboxPub)],
      ['address', bootVerifier || ZERO_ADDR],
      ['bytes', asBytes(bootCiphertext || new Uint8Array(0))],
    ]);
  },
  initializeWithCharter(sovereignCharterAddr, inboxPub, bootVerifier, bootCiphertext) {
    return encodeAbi('initializeWithCharter(address,bytes,address,bytes)', [
      ['address', sovereignCharterAddr],
      ['bytes', asBytes(inboxPub)],
      ['address', bootVerifier || ZERO_ADDR],
      ['bytes', asBytes(bootCiphertext || new Uint8Array(0))],
    ]);
  },
  initializePersonal(ownerIdentityAddr, vaultTitle, adminSealBytes, inboxPubBytes) {
    return encodeAbi('initializePersonal(address,string,bytes,bytes)', [
      ['address', ownerIdentityAddr],
      ['string', String(vaultTitle || '').slice(0, 128)],
      ['bytes', asBytes(adminSealBytes)],
      ['bytes', asBytes(inboxPubBytes)],
    ]);
  },
  initializeCorporate(
    sovereignCharterAddr,
    officerAdminIdentityAddr,
    vaultTitle,
    officerAdminSealBytes,
    inboxPubBytes
  ) {
    return encodeAbi('initializeCorporate(address,address,string,bytes,bytes)', [
      ['address', sovereignCharterAddr],
      ['address', officerAdminIdentityAddr],
      ['string', String(vaultTitle || '').slice(0, 128)],
      ['bytes', asBytes(officerAdminSealBytes)],
      ['bytes', asBytes(inboxPubBytes)],
    ]);
  },
  setVaultTitle(vaultTitle) {
    return encodeAbi('setVaultTitle(string)', [['string', String(vaultTitle || '').slice(0, 128)]]);
  },
  vaultTitle() {
    return encodeAbi('vaultTitle()', []);
  },
  claimBootstrapAdmin(sig65Bytes, newAdminSealBytes) {
    return encodeAbi('claimBootstrapAdmin(bytes,bytes)', [
      ['bytes', asBytes(sig65Bytes)],
      ['bytes', asBytes(newAdminSealBytes)],
    ]);
  },
  sealKeysForCharterAdmin(officerIdentityAddr, newAdminSealBytes) {
    return encodeAbi('sealKeysForCharterAdmin(address,bytes)', [
      ['address', officerIdentityAddr],
      ['bytes', asBytes(newAdminSealBytes)],
    ]);
  },
  sovereignCharter() {
    return encodeAbi('sovereignCharter()', []);
  },
  addAdmin(newAdminAddr, newAdminSealBytes) {
    return encodeAbi('addAdmin(address,bytes)', [
      ['address', newAdminAddr],
      ['bytes', asBytes(newAdminSealBytes)],
    ]);
  },
  removeAdmin(targetAdminAddr) {
    return encodeAbi('removeAdmin(address)', [['address', targetAdminAddr]]);
  },
  requestAccess(encryptedMetaBytes) {
    return encodeAbi('requestAccess(bytes)', [['bytes', asBytes(encryptedMetaBytes)]]);
  },
  grantAccess(viewerIdentityAddr, sealedCekBytes, expiresAtUnix = 0) {
    return encodeAbi('grantAccess(address,bytes,uint64)', [
      ['address', viewerIdentityAddr],
      ['bytes', asBytes(sealedCekBytes)],
      ['uint64', BigInt(expiresAtUnix || 0)],
    ]);
  },
  revokeAccess(viewerIdentityAddr) {
    return encodeAbi('revokeAccess(address)', [['address', viewerIdentityAddr]]);
  },
  rejectRequest(viewerIdentityAddr) {
    return encodeAbi('rejectRequest(address)', [['address', viewerIdentityAddr]]);
  },
  publishItem({
    title,
    kind,
    totalPlainBytes,
    chunkSize = SLXVAULT_CHUNK_SIZE,
    chunkCount,
    ciphertextMerkleRoot,
    externalUri = '',
    adminWrappedItemCek,
  }) {
    return encodeAbi(
      'publishItem(string,string,uint64,uint64,uint64,bytes32,string,bytes)',
      [
        ['string', String(title || 'Encrypted Item').slice(0, 128)],
        ['string', String(kind || 'application/octet-stream').slice(0, 64)],
        ['uint64', BigInt(totalPlainBytes || 0)],
        ['uint64', BigInt(chunkSize || SLXVAULT_CHUNK_SIZE)],
        ['uint64', BigInt(chunkCount || 1)],
        ['bytes32', ciphertextMerkleRoot],
        ['string', String(externalUri || '').slice(0, 256)],
        ['bytes', asBytes(adminWrappedItemCek)],
      ]
    );
  },
  updateItem({
    itemId,
    title,
    kind,
    totalPlainBytes,
    chunkSize = SLXVAULT_CHUNK_SIZE,
    chunkCount,
    ciphertextMerkleRoot,
    externalUri = '',
    adminWrappedItemCek,
    active = true,
  }) {
    return encodeAbi(
      'updateItem(uint64,string,string,uint64,uint64,uint64,bytes32,string,bytes,bool)',
      [
        ['uint64', BigInt(itemId)],
        ['string', String(title || 'Encrypted Item').slice(0, 128)],
        ['string', String(kind || 'application/octet-stream').slice(0, 64)],
        ['uint64', BigInt(totalPlainBytes || 0)],
        ['uint64', BigInt(chunkSize || SLXVAULT_CHUNK_SIZE)],
        ['uint64', BigInt(chunkCount || 1)],
        ['bytes32', ciphertextMerkleRoot],
        ['string', String(externalUri || '').slice(0, 256)],
        ['bytes', asBytes(adminWrappedItemCek)],
        ['bool', Boolean(active)],
      ]
    );
  },
  requestItemAccess(itemId, encryptedMetaBytes) {
    return encodeAbi('requestItemAccess(uint64,bytes)', [
      ['uint64', BigInt(itemId)],
      ['bytes', asBytes(encryptedMetaBytes)],
    ]);
  },
  grantItemAccess(itemId, viewerIdentityAddr, sealedCekBytes, expiresAtUnix = 0) {
    return encodeAbi('grantItemAccess(uint64,address,bytes,uint64)', [
      ['uint64', BigInt(itemId)],
      ['address', viewerIdentityAddr],
      ['bytes', asBytes(sealedCekBytes)],
      ['uint64', BigInt(expiresAtUnix || 0)],
    ]);
  },
  revokeItemAccess(itemId, viewerIdentityAddr) {
    return encodeAbi('revokeItemAccess(uint64,address)', [
      ['uint64', BigInt(itemId)],
      ['address', viewerIdentityAddr],
    ]);
  },
  rejectItemRequest(itemId, viewerIdentityAddr) {
    return encodeAbi('rejectItemRequest(uint64,address)', [
      ['uint64', BigInt(itemId)],
      ['address', viewerIdentityAddr],
    ]);
  },
  itemCount() {
    return encodeAbi('itemCount()', []);
  },
  getItem(itemId, viewerIdentityAddr = ZERO_ADDR) {
    return encodeAbi('getItem(uint64,address)', [
      ['uint64', BigInt(itemId)],
      ['address', viewerIdentityAddr || ZERO_ADDR],
    ]);
  },
  listItems(offset = 0, limit = 8, viewerIdentityAddr = ZERO_ADDR) {
    return encodeAbi('listItems(uint64,uint64,address)', [
      ['uint64', BigInt(offset)],
      ['uint64', BigInt(limit)],
      ['address', viewerIdentityAddr || ZERO_ADDR],
    ]);
  },
  listItemRequests(itemId, offset = 0, limit = 16) {
    return encodeAbi('listItemRequests(uint64,uint64,uint64)', [
      ['uint64', BigInt(itemId)],
      ['uint64', BigInt(offset)],
      ['uint64', BigInt(limit)],
    ]);
  },
  canReadItem(itemId, viewerIdentityAddr, nowUnix = Math.floor(Date.now() / 1000)) {
    return encodeAbi('canReadItem(uint64,address,uint64)', [
      ['uint64', BigInt(itemId)],
      ['address', viewerIdentityAddr || ZERO_ADDR],
      ['uint64', BigInt(nowUnix || 0)],
    ]);
  },
  getVaultMeta(viewerIdentityAddr = ZERO_ADDR) {
    return encodeAbi('getVaultMeta(address)', [['address', viewerIdentityAddr || ZERO_ADDR]]);
  },
  listRequests(offset = 0, limit = 16) {
    return encodeAbi('listRequests(uint64,uint64)', [
      ['uint64', BigInt(offset)],
      ['uint64', BigInt(limit)],
    ]);
  },
};

export function decodeDiligenceVaultMetaHex(hex) {
  if (!hex || hex === '0x') return null;
  const b = hexToBytes(hex);
  if (b.length < 60) return null;
  const cekEpoch = Number(readU64BE(b, 0));
  const totalRequests = Number(readU64BE(b, 8));
  const adminCount = b[16];
  const isViewerAdmin = b[17] === 1;
  const bootClaimed = b[18] === 1;
  const viewerStatus = b[19];
  const viewerGrantEpoch = Number(readU64BE(b, 20));
  const viewerExpiresAtUnix = Number(readU64BE(b, 28));
  const viewerReqBlock = Number(readU64BE(b, 36));
  const viewerGrantBlock = Number(readU64BE(b, 44));
  const inboxLen = readU16BE(b, 52);
  const adminSealLen = readU16BE(b, 54);
  const grantSealLen = readU16BE(b, 56);
  const bootCtLen = readU16BE(b, 58);

  let pos = 60;
  if (pos + inboxLen + adminSealLen + grantSealLen + bootCtLen > b.length) return null;
  const inboxPubBytes = b.slice(pos, pos + inboxLen);
  pos += inboxLen;
  const adminSealBytes = b.slice(pos, pos + adminSealLen);
  pos += adminSealLen;
  const viewerGrantSealBytes = b.slice(pos, pos + grantSealLen);
  pos += grantSealLen;
  const bootCiphertextBytes = b.slice(pos, pos + bootCtLen);
  pos += bootCtLen;
  let sovereignCharterAddr = ZERO_ADDR;
  if (pos + 20 <= b.length) {
    sovereignCharterAddr = bytesToHex(b.slice(pos, pos + 20), true).toLowerCase();
    pos += 20;
  }

  let itemCount = 0;
  let ownerIdentityAddr = ZERO_ADDR;
  let vaultTitle = '';
  if (pos + 8 <= b.length) {
    itemCount = Number(readU64BE(b, pos));
    pos += 8;
  }
  if (pos + 20 <= b.length) {
    ownerIdentityAddr = bytesToHex(b.slice(pos, pos + 20), true).toLowerCase();
    pos += 20;
  }
  if (pos + 2 <= b.length) {
    const tLen = readU16BE(b, pos);
    pos += 2;
    if (pos + tLen <= b.length) {
      vaultTitle = bytesToUtf8(b.slice(pos, pos + tLen));
      pos += tLen;
    }
  }

  return {
    cekEpoch,
    totalRequests,
    adminCount,
    isViewerAdmin,
    bootClaimed,
    viewerStatus,
    viewerGrantEpoch,
    viewerExpiresAtUnix,
    viewerReqBlock,
    viewerGrantBlock,
    inboxPub: unpackInboxPublicKeys(inboxPubBytes),
    inboxPubBytes,
    adminSealBytes,
    viewerGrantSealBytes,
    bootCiphertextBytes,
    sovereignCharterAddr,
    itemCount,
    ownerIdentityAddr,
    vaultTitle,
  };
}

export function decodeVaultItemRecordBytes(b, startOffset = 0) {
  if (!b || startOffset + 156 > b.length) return null;
  const o = startOffset;
  const itemId = Number(readU64BE(b, o));
  const itemEpoch = Number(readU64BE(b, o + 8));
  const active = b[o + 16] === 1;
  const totalPlainBytes = Number(readU64BE(b, o + 17));
  const chunkSize = readU32BELocal(b, o + 25);
  const chunkCount = Number(readU64BE(b, o + 29));
  const createdBlock = Number(readU64BE(b, o + 37));
  const updatedBlock = Number(readU64BE(b, o + 45));
  const totalRequests = Number(readU64BE(b, o + 53));
  const ciphertextMerkleRoot = bytesToHex(b.slice(o + 61, o + 93), true).toLowerCase();
  const publisherIdentityAddr = bytesToHex(b.slice(o + 93, o + 113), true).toLowerCase();
  const viewerStatus = b[o + 113];
  const viewerGrantEpoch = Number(readU64BE(b, o + 114));
  const viewerExpiresAtUnix = Number(readU64BE(b, o + 122));
  const viewerReqBlock = Number(readU64BE(b, o + 130));
  const viewerGrantBlock = Number(readU64BE(b, o + 138));
  const titleLen = readU16BE(b, o + 146);
  const kindLen = readU16BE(b, o + 148);
  const uriLen = readU16BE(b, o + 150);
  const adminWrapLen = readU16BE(b, o + 152);
  const viewerSealLen = readU16BE(b, o + 154);

  let pos = o + 156;
  const endPos = pos + titleLen + kindLen + uriLen + adminWrapLen + viewerSealLen;
  if (endPos > b.length) return null;

  const title = bytesToUtf8(b.slice(pos, pos + titleLen));
  pos += titleLen;
  const kind = bytesToUtf8(b.slice(pos, pos + kindLen));
  pos += kindLen;
  const externalUri = bytesToUtf8(b.slice(pos, pos + uriLen));
  pos += uriLen;
  const adminWrappedItemCekBytes = b.slice(pos, pos + adminWrapLen);
  pos += adminWrapLen;
  const viewerGrantSealBytes = b.slice(pos, pos + viewerSealLen);
  pos += viewerSealLen;

  return {
    nextOffset: pos,
    item: {
      itemId,
      itemEpoch,
      active,
      totalPlainBytes,
      chunkSize,
      chunkCount,
      createdBlock,
      updatedBlock,
      totalRequests,
      ciphertextMerkleRoot,
      publisherIdentityAddr,
      viewerStatus,
      viewerGrantEpoch,
      viewerExpiresAtUnix,
      viewerReqBlock,
      viewerGrantBlock,
      title,
      kind,
      isArchive: kind === SLXVAULT_KIND_ARCHIVE_ZIP || kind === 'application/zip',
      externalUri,
      adminWrappedItemCekBytes,
      viewerGrantSealBytes,
    },
  };
}

export function decodeVaultItemHex(hex) {
  if (!hex || hex === '0x') return null;
  const parsed = decodeVaultItemRecordBytes(hexToBytes(hex), 0);
  return parsed ? parsed.item : null;
}

export function decodeVaultItemsSliceHex(hex) {
  if (!hex || hex === '0x') return { totalCount: 0, items: [] };
  const b = hexToBytes(hex);
  if (b.length < 10) return { totalCount: 0, items: [] };
  const totalCount = Number(readU64BE(b, 0));
  const returned = readU16BE(b, 8);
  let pos = 10;
  const items = [];
  for (let i = 0; i < returned && pos + 156 <= b.length; i++) {
    const parsed = decodeVaultItemRecordBytes(b, pos);
    if (!parsed) break;
    items.push(parsed.item);
    pos = parsed.nextOffset;
  }
  return { totalCount, items };
}

export function decodeDiligenceRequestsSliceHex(hex) {
  if (!hex || hex === '0x') return { totalCount: 0, items: [] };
  const b = hexToBytes(hex);
  if (b.length < 10) return { totalCount: 0, items: [] };
  const totalCount = Number(readU64BE(b, 0));
  const returned = readU16BE(b, 8);
  let pos = 10;
  const items = [];
  for (let i = 0; i < returned && pos + 55 <= b.length; i++) {
    const identityAddr = bytesToHex(b.slice(pos, pos + 20), true).toLowerCase();
    const status = b[pos + 20];
    const grantEpoch = Number(readU64BE(b, pos + 21));
    const expiresAtUnix = Number(readU64BE(b, pos + 29));
    const reqBlock = Number(readU64BE(b, pos + 37));
    const grantBlock = Number(readU64BE(b, pos + 45));
    const metaLen = readU16BE(b, pos + 53);
    pos += 55;
    if (pos + metaLen > b.length) break;
    const encryptedMetaBytes = b.slice(pos, pos + metaLen);
    pos += metaLen;
    items.push({
      identityAddr,
      status,
      grantEpoch,
      expiresAtUnix,
      reqBlock,
      grantBlock,
      encryptedMetaBytes,
    });
  }
  return { totalCount, items };
}

// ============================================================================
// 4. High-Level `DiligenceVaultClient`
// ============================================================================

export class DiligenceVaultClient {
  constructor({ rpcUrlFn, vaultAddr = '', hfsRegistryAddr = '' } = {}) {
    this._rpcUrlFn = typeof rpcUrlFn === 'function' ? rpcUrlFn : () => String(rpcUrlFn || '');
    this.vaultAddr = String(vaultAddr || '').toLowerCase();
    this.hfsRegistryAddr = String(hfsRegistryAddr || '').toLowerCase();
    this._nonceQueue = new SlxNonceQueue({ rpcUrlFn: () => this.rpcUrl });
  }

  get rpcUrl() {
    return this._rpcUrlFn();
  }

  async resolveAddress() {
    const rpcNow = this.rpcUrl;
    if (/^0x[0-9a-f]{40}$/.test(this.vaultAddr) && this.vaultAddr !== ZERO_ADDR) {
      if (this._verifiedVaultKey === `${rpcNow}|${this.vaultAddr}`) {
        return this.vaultAddr;
      }
      const probeHex = await slxNodeRpc(
        rpcNow,
        'eth_call',
        [{ to: this.vaultAddr, data: DiligenceVaultAbi.getVaultMeta(ZERO_ADDR) }, 'latest']
      ).catch(() => '0x');
      if (decodeDiligenceVaultMetaHex(probeHex)) {
        this._verifiedVaultKey = `${rpcNow}|${this.vaultAddr}`;
        return this.vaultAddr;
      }
    }
    const items = await fetchRegisteredHfsByType(HFS_TYPE_DILIGENCE_VAULT, {
      rpcUrl: rpcNow,
      registryAddr: this.hfsRegistryAddr || null,
    }).catch(() => []);
    const charterBound = items.find((it) => it?.meta?.sovereignCharter && it.primaryAddr);
    const picked = charterBound?.primaryAddr || items[0]?.primaryAddr || '';
    if (picked) {
      this.vaultAddr = picked.toLowerCase();
      this._verifiedVaultKey = `${rpcNow}|${this.vaultAddr}`;
      return this.vaultAddr;
    }
    return '';
  }

  async fetchIdentityOnChainPubKeys(identityAddr) {
    const secpSel = bytesToHex(selectorBytes('secp256k1PubKey()'), true);
    const kemSel = bytesToHex(selectorBytes('hybridKemPubKey()'), true);
    const [secpHex, kemHex] = await Promise.all([
      slxNodeRpc(this.rpcUrl, 'eth_call', [{ to: identityAddr, data: secpSel }, 'latest']).catch(
        () => '0x'
      ),
      slxNodeRpc(this.rpcUrl, 'eth_call', [{ to: identityAddr, data: kemSel }, 'latest']).catch(
        () => '0x'
      ),
    ]);
    const secpRaw = hexToBytes(secpHex || '0x');
    const secpPub64Bytes =
      secpRaw.length >= 64 && secpRaw.slice(0, 64).some((x) => x !== 0)
        ? secpRaw.slice(0, 64)
        : null;
    const kemRaw = hexToBytes(kemHex || '0x');
    const hybridKemEk1600 =
      kemRaw.length === HYBRID_KEM_EK_LEN && kemRaw.some((x) => x !== 0) ? kemRaw : null;
    return { secpPub64Bytes, hybridKemEk1600 };
  }

  async executeViaIdentity(wallet, innerCalldataHex, fnLabel = 'DiligenceVault') {
    const vault = await this.resolveAddress();
    if (!vault) throw new Error('DiligenceVault HFS address not resolved on this subnet.');
    const idRec = wallet.getIdentityRecord?.(wallet.keypair?.address, { rpcUrl: this.rpcUrl });
    if (!idRec?.identityAddr) {
      throw new Error('Create or sign in to your Passkey Identity first.');
    }
    const execData = encodeAbi('execute(address,bytes)', [
      ['address', vault],
      ['bytes', hexToBytes(innerCalldataHex)],
    ]);
    const sent = await this._nonceQueue.sendSigned({
      privateKey: wallet.keypair.privateKey,
      to: idRec.identityAddr,
      data: execData,
      gasLimit: 6_800_000n,
      extraTargets: [idRec.identityAddr, vault],
      label: fnLabel,
    });
    try {
      const rcpt = await slxWaitForReceipt(
        (m, p) => slxNodeRpc(this.rpcUrl, m, p),
        sent.txHash,
        { timeoutMs: 25_000 }
      );
      if (!rcpt || rcpt.status !== '0x1') {
        throw new Error(`${fnLabel} reverted on-chain (${sent.txHash})`);
      }
      wallet.recordExternalRpcTx?.({
        txHash: sent.txHash,
        rawTx: sent.rawTx,
        from: sent.senderAddr,
        to: idRec.identityAddr,
        contractLabel: 'DiligenceVault',
        fnLabel,
        dataHex: execData,
        blockNumber: Number(rcpt.blockNumber || 0),
        nonce: Number(sent.nonce),
      });
      return { txHash: sent.txHash, receipt: rcpt, identityAddr: idRec.identityAddr };
    } finally {
      this._nonceQueue.release(sent.senderAddr, sent.nonce);
    }
  }

  async inspectViewerAndAdminState(wallet) {
    const vault = await this.resolveAddress();
    if (!vault) return null;
    const idRec = wallet?.getIdentityRecord?.(wallet?.keypair?.address, { rpcUrl: this.rpcUrl });
    const myId = idRec?.identityAddr ? idRec.identityAddr.toLowerCase() : ZERO_ADDR;
    const rawHex = await slxNodeRpc(this.rpcUrl, 'eth_call', [
      { to: vault, data: DiligenceVaultAbi.getVaultMeta(myId) },
      'latest',
    ]);
    const meta = decodeDiligenceVaultMetaHex(rawHex);
    if (!meta) return null;

    let unwrappedSlidesCek32 = null;
    let unwrappedInboxKeys = null;
    const nowUnix = Math.floor(Date.now() / 1000);
    const isExpired =
      meta.viewerStatus === DILIGENCE_STATUS.GRANTED &&
      meta.viewerExpiresAtUnix > 0 &&
      nowUnix > meta.viewerExpiresAtUnix;

    if (myId !== ZERO_ADDR && wallet?.keypair?.privateKey) {
      const myKeys = await resolveIdentityEncryptionKeys(
        this.rpcUrl,
        wallet.keypair.privateKey,
        myId
      ).catch(() => null);

      if (myKeys && meta.isViewerAdmin && meta.adminSealBytes.length > 0) {
        const plain64 = await openDiligenceEnvelope(
          meta.adminSealBytes,
          myKeys,
          buildAdminSealAad(vault, myId)
        );
        if (plain64 && plain64.length >= 64) {
          unwrappedSlidesCek32 = plain64.slice(0, 32);
          const inboxSeedHex = bytesToHex(plain64.slice(32, 64), true);
          unwrappedInboxKeys = deriveIdentityEncryptionKeys(inboxSeedHex, vault);
        }
      } else if (
        myKeys &&
        meta.viewerStatus === DILIGENCE_STATUS.GRANTED &&
        !isExpired &&
        meta.viewerGrantSealBytes.length > 0
      ) {
        const plain32 = await openDiligenceEnvelope(
          meta.viewerGrantSealBytes,
          myKeys,
          buildViewerGrantAad(vault, myId, meta.cekEpoch, meta.viewerExpiresAtUnix)
        );
        if (plain32 && plain32.length === 32) {
          unwrappedSlidesCek32 = plain32;
        }
      }
    }

    return {
      vaultAddr: vault,
      myIdentityAddr: myId === ZERO_ADDR ? '' : myId,
      ...meta,
      isExpired,
      unwrappedSlidesCek32,
      unwrappedInboxKeys,
    };
  }

  async submitAccessRequest(wallet, { name = '', firm = '', email = '', note = '' } = {}) {
    const vault = await this.resolveAddress();
    if (!vault) throw new Error('DiligenceVault not found on-chain.');
    const idRec = wallet.getIdentityRecord?.(wallet.keypair?.address, { rpcUrl: this.rpcUrl });
    if (!idRec?.identityAddr) throw new Error('Create or sign in to your Identity first.');
    const myId = idRec.identityAddr.toLowerCase();

    const [metaHex, myKeys] = await Promise.all([
      slxNodeRpc(this.rpcUrl, 'eth_call', [
        { to: vault, data: DiligenceVaultAbi.getVaultMeta(myId) },
        'latest',
      ]),
      resolveIdentityEncryptionKeys(this.rpcUrl, wallet.keypair.privateKey, myId),
    ]);
    const meta = decodeDiligenceVaultMetaHex(metaHex);
    if (!meta?.inboxPub) throw new Error('DiligenceVault inbox public key unavailable.');

    const payloadObj = {
      v: 1,
      name: String(name || '').trim().slice(0, 80),
      firm: String(firm || '').trim().slice(0, 96),
      email: String(email || '').trim().slice(0, 96),
      note: String(note || '').trim().slice(0, 240),
      handle: String(idRec.handle || idRec.nickname || '').slice(0, 48),
      secpPub64Hex: myKeys.secpPub64Hex,
      requestedAtUnix: Math.floor(Date.now() / 1000),
    };

    const sealedReq = await sealDiligenceEnvelope(
      utf8ToBytes(JSON.stringify(payloadObj)),
      meta.inboxPub,
      buildRequestAad(vault, myId)
    );
    return this.executeViaIdentity(
      wallet,
      DiligenceVaultAbi.requestAccess(sealedReq),
      'requestDueDiligenceAccess'
    );
  }

  async claimBootstrapAdmin(wallet, rawBootstrapCode) {
    const vault = await this.resolveAddress();
    if (!vault) throw new Error('DiligenceVault not found on-chain.');
    const idRec = wallet.getIdentityRecord?.(wallet.keypair?.address, { rpcUrl: this.rpcUrl });
    if (!idRec?.identityAddr) throw new Error('Sign in or create your Passkey Identity first.');
    const myId = idRec.identityAddr.toLowerCase();

    const [metaHex, myKeys] = await Promise.all([
      slxNodeRpc(this.rpcUrl, 'eth_call', [
        { to: vault, data: DiligenceVaultAbi.getVaultMeta(myId) },
        'latest',
      ]),
      resolveIdentityEncryptionKeys(this.rpcUrl, wallet.keypair.privateKey, myId),
    ]);
    const meta = decodeDiligenceVaultMetaHex(metaHex);
    if (!meta) throw new Error('Unable to read DiligenceVault state.');
    if (meta.bootClaimed || !meta.bootCiphertextBytes?.length) {
      throw new Error('One-time Admin bootstrap slot has already been claimed and wiped.');
    }

    const { bootstrapPrivHex, slidesCek32, inboxSeed32 } = await decryptBootstrapMasterBundle(
      rawBootstrapCode,
      vault,
      meta.bootCiphertextBytes
    );
    const plain64 = concatBytes(slidesCek32, inboxSeed32);
    const newAdminSeal = await sealDiligenceEnvelope(
      plain64,
      {
        secpPub64Bytes: myKeys.secpPub64Bytes,
        hybridKemEk1600: myKeys.hybridKemEk1600,
      },
      buildAdminSealAad(vault, myId)
    );
    plain64.fill(0);
    const sig65 = signBootstrapAdminClaim(bootstrapPrivHex, vault, myId, newAdminSeal);
    return this.executeViaIdentity(
      wallet,
      DiligenceVaultAbi.claimBootstrapAdmin(sig65, newAdminSeal),
      'claimDiligenceAdmin'
    );
  }

  async fetchDecryptedRequests(inboxKeys, { offset = 0, limit = 16 } = {}) {
    const vault = await this.resolveAddress();
    if (!vault) return { totalCount: 0, requests: [] };
    const rawHex = await slxNodeRpc(this.rpcUrl, 'eth_call', [
      { to: vault, data: DiligenceVaultAbi.listRequests(offset, limit) },
      'latest',
    ]);
    const { totalCount, items } = decodeDiligenceRequestsSliceHex(rawHex);
    const requests = [];
    for (const item of items) {
      let details = null;
      if (inboxKeys && item.encryptedMetaBytes.length > 0) {
        const pt = await openDiligenceEnvelope(
          item.encryptedMetaBytes,
          inboxKeys,
          buildRequestAad(vault, item.identityAddr)
        );
        if (pt) {
          try {
            details = JSON.parse(bytesToUtf8(pt));
          } catch (_) {}
        }
      }
      requests.push({
        ...item,
        details,
      });
    }
    return { totalCount, requests };
  }

  async grantViewerAccess(
    wallet,
    { viewerIdentityAddr, slidesCek32, expiresAtUnix = 0, requesterSecpPub64Hex = '' }
  ) {
    const vault = await this.resolveAddress();
    if (!vault) throw new Error('DiligenceVault not found on-chain.');
    const viewerLow = String(viewerIdentityAddr || '').trim().toLowerCase();
    if (!/^0x[0-9a-f]{40}$/.test(viewerLow) || viewerLow === ZERO_ADDR) {
      throw new Error('Invalid viewer Identity address (0x…).');
    }

    const [metaHex, onChainPubs] = await Promise.all([
      slxNodeRpc(this.rpcUrl, 'eth_call', [
        { to: vault, data: DiligenceVaultAbi.getVaultMeta(ZERO_ADDR) },
        'latest',
      ]),
      this.fetchIdentityOnChainPubKeys(viewerLow),
    ]);
    const meta = decodeDiligenceVaultMetaHex(metaHex);
    const cekEpoch = meta?.cekEpoch || 1;
    const effPubs = {
      hybridKemEk1600: onChainPubs.hybridKemEk1600,
      secpPub64Bytes: requesterSecpPub64Hex
        ? hexToBytes(requesterSecpPub64Hex).slice(-64)
        : onChainPubs.secpPub64Bytes,
    };

    const expNum = Number(expiresAtUnix || 0);
    const sealedCek = await sealDiligenceEnvelope(
      slidesCek32,
      effPubs,
      buildViewerGrantAad(vault, viewerLow, cekEpoch, expNum)
    );
    return this.executeViaIdentity(
      wallet,
      DiligenceVaultAbi.grantAccess(viewerLow, sealedCek, expNum),
      `grantDiligenceAccess(${viewerLow.slice(0, 8)})`
    );
  }

  async revokeViewerAccess(wallet, viewerIdentityAddr) {
    const viewerLow = String(viewerIdentityAddr || '').trim().toLowerCase();
    return this.executeViaIdentity(
      wallet,
      DiligenceVaultAbi.revokeAccess(viewerLow),
      `revokeDiligenceAccess(${viewerLow.slice(0, 8)})`
    );
  }

  async rejectViewerRequest(wallet, viewerIdentityAddr) {
    const viewerLow = String(viewerIdentityAddr || '').trim().toLowerCase();
    return this.executeViaIdentity(
      wallet,
      DiligenceVaultAbi.rejectRequest(viewerLow),
      `rejectDiligenceRequest(${viewerLow.slice(0, 8)})`
    );
  }

  /**
   * Seals the vault's `{ slidesCek32, inboxSeed32 }` bundle for another active `Superlexicon Pte. Ltd.`
   * Charter Director, appointed Executive Officer (`ROLE_CEO`, `ROLE_COO`, `ROLE_CTO`, `ROLE_DATA_ROOM_ADMIN`),
   * or `@superlexicon` (`corporateIdentity()`). On-chain `sealKeysForCharterAdmin` enforces that both
   * caller and recipient are active Charter-authorized Admins.
   */
  async sealKeysForCharterAdmin(wallet, officerIdentityAddr) {
    const vault = await this.resolveAddress();
    if (!vault) throw new Error('DiligenceVault not found on-chain.');
    const officerLow = String(officerIdentityAddr || '').trim().toLowerCase();
    if (!/^0x[0-9a-f]{40}$/.test(officerLow) || officerLow === ZERO_ADDR) {
      throw new Error('Invalid Charter Officer Identity address (0x…).');
    }
    const idRec = wallet.getIdentityRecord?.(wallet.keypair?.address, { rpcUrl: this.rpcUrl });
    if (!idRec?.identityAddr) throw new Error('Sign in with your Charter Admin Identity first.');
    const myId = idRec.identityAddr.toLowerCase();

    const [metaHex, myKeys, officerPubs] = await Promise.all([
      slxNodeRpc(this.rpcUrl, 'eth_call', [
        { to: vault, data: DiligenceVaultAbi.getVaultMeta(myId) },
        'latest',
      ]),
      resolveIdentityEncryptionKeys(this.rpcUrl, wallet.keypair.privateKey, myId),
      this.fetchIdentityOnChainPubKeys(officerLow),
    ]);
    const meta = decodeDiligenceVaultMetaHex(metaHex);
    if (!meta?.isViewerAdmin || !meta.adminSealBytes?.length) {
      throw new Error('Caller Identity does not hold an unwrapped Data Room Admin key seal.');
    }
    const plain64 = await openDiligenceEnvelope(
      meta.adminSealBytes,
      myKeys,
      buildAdminSealAad(vault, myId)
    );
    if (!plain64 || plain64.length < 64) {
      throw new Error('Failed to unwrap caller Admin key bundle.');
    }
    const officerSeal = await sealDiligenceEnvelope(
      plain64.slice(0, 64),
      officerPubs,
      buildAdminSealAad(vault, officerLow)
    );
    plain64.fill(0);

    return this.executeViaIdentity(
      wallet,
      DiligenceVaultAbi.sealKeysForCharterAdmin(officerLow, officerSeal),
      `sealDiligenceCharterAdmin(${officerLow.slice(0, 8)})`
    );
  }

  // -------------------------------------------------------------------------
  // Multi-Item Personal & Corporate `.slxvault` File / Archive Methods (v3)
  // -------------------------------------------------------------------------

  async setVaultTitle(wallet, vaultTitle) {
    return this.executeViaIdentity(
      wallet,
      DiligenceVaultAbi.setVaultTitle(vaultTitle),
      'setVaultTitle'
    );
  }

  async getItem(itemId, viewerIdentityAddr = ZERO_ADDR) {
    const vault = await this.resolveAddress();
    if (!vault) return null;
    const rawHex = await slxNodeRpc(this.rpcUrl, 'eth_call', [
      { to: vault, data: DiligenceVaultAbi.getItem(itemId, viewerIdentityAddr || ZERO_ADDR) },
      'latest',
    ]);
    return decodeVaultItemHex(rawHex);
  }

  async listItems({ offset = 0, limit = 8, viewerIdentityAddr = ZERO_ADDR } = {}) {
    const vault = await this.resolveAddress();
    if (!vault) return { totalCount: 0, items: [] };
    const rawHex = await slxNodeRpc(this.rpcUrl, 'eth_call', [
      {
        to: vault,
        data: DiligenceVaultAbi.listItems(offset, limit, viewerIdentityAddr || ZERO_ADDR),
      },
      'latest',
    ]);
    return decodeVaultItemsSliceHex(rawHex);
  }

  async listAllItems(wallet = null, { maxItems = 64 } = {}) {
    const idRec = wallet?.getIdentityRecord?.(wallet?.keypair?.address, { rpcUrl: this.rpcUrl });
    const viewer = idRec?.identityAddr ? idRec.identityAddr.toLowerCase() : ZERO_ADDR;
    const all = [];
    let totalCount = 0;
    let offset = 0;
    const pageSize = 8;
    while (offset < maxItems) {
      const page = await this.listItems({ offset, limit: pageSize, viewerIdentityAddr: viewer });
      totalCount = page.totalCount;
      if (!page.items.length) break;
      all.push(...page.items);
      offset += page.items.length;
      if (offset >= totalCount) break;
    }
    return { totalCount, items: all };
  }

  async canReadItem(itemId, viewerIdentityAddr, nowUnix = Math.floor(Date.now() / 1000)) {
    const vault = await this.resolveAddress();
    if (!vault || !viewerIdentityAddr) return false;
    const rawHex = await slxNodeRpc(this.rpcUrl, 'eth_call', [
      {
        to: vault,
        data: DiligenceVaultAbi.canReadItem(itemId, viewerIdentityAddr, nowUnix),
      },
      'latest',
    ]).catch(() => '0x');
    const b = hexToBytes(rawHex || '0x');
    return b.length >= 32 && b[31] === 1;
  }

  async unwrapAuthorizedItemCek(
    wallet,
    itemId,
    { vaultState = null, itemRecord = null } = {}
  ) {
    const vault = await this.resolveAddress();
    if (!vault) return { itemCek32: null, itemRecord: null, role: 'none', isExpired: false };
    const idRec = wallet?.getIdentityRecord?.(wallet?.keypair?.address, { rpcUrl: this.rpcUrl });
    const myId = idRec?.identityAddr ? idRec.identityAddr.toLowerCase() : ZERO_ADDR;
    const state = vaultState || (await this.inspectViewerAndAdminState(wallet));
    const item = itemRecord || (await this.getItem(itemId, myId));
    if (!item) return { itemCek32: null, itemRecord: null, role: 'none', isExpired: false };

    const nowUnix = Math.floor(Date.now() / 1000);
    const isExpired =
      item.viewerStatus === DILIGENCE_STATUS.GRANTED &&
      item.viewerExpiresAtUnix > 0 &&
      nowUnix > item.viewerExpiresAtUnix;

    if (
      state?.isViewerAdmin &&
      state?.unwrappedSlidesCek32 &&
      item.adminWrappedItemCekBytes?.length >= 60
    ) {
      const cek = await unwrapItemCekForVaultAdmins(
        state.unwrappedSlidesCek32,
        vault,
        item.ciphertextMerkleRoot,
        item.adminWrappedItemCekBytes
      );
      if (cek) {
        return { itemCek32: cek, itemRecord: item, role: 'admin', isExpired: false };
      }
    }

    if (
      myId !== ZERO_ADDR &&
      wallet?.keypair?.privateKey &&
      item.viewerStatus === DILIGENCE_STATUS.GRANTED &&
      !isExpired &&
      item.viewerGrantSealBytes?.length > 0
    ) {
      const myKeys = await resolveIdentityEncryptionKeys(
        this.rpcUrl,
        wallet.keypair.privateKey,
        myId
      ).catch(() => null);
      if (myKeys) {
        const cek = await openDiligenceEnvelope(
          item.viewerGrantSealBytes,
          myKeys,
          buildItemViewerGrantAad(
            vault,
            item.itemId,
            myId,
            item.itemEpoch,
            item.viewerExpiresAtUnix
          )
        );
        if (cek && cek.length === 32) {
          return { itemCek32: cek, itemRecord: item, role: 'viewer', isExpired: false };
        }
      }
    }

    return { itemCek32: null, itemRecord: item, role: 'none', isExpired };
  }

  async publishEncryptedContainer(
    wallet,
    {
      containerBytes,
      itemCek32,
      title = '',
      externalUri = '',
      chainId = '',
      chainUuid = '',
    }
  ) {
    const vault = await this.resolveAddress();
    if (!vault) throw new Error('Vault address not resolved on this subnet.');
    const state = await this.inspectViewerAndAdminState(wallet);
    if (!state?.isViewerAdmin || !state?.unwrappedSlidesCek32) {
      throw new Error(
        'Only an active Vault Owner or Corporate Charter Admin with unwrapped vault keys can publish items.'
      );
    }
    const { header } = parseSlxVaultContainer(containerBytes);
    const effTitle = String(title || header.title || 'Encrypted Vault Item').slice(0, 128);
    const effUri = String(externalUri ?? header.externalUri ?? '').trim().slice(0, 256);

    const adminWrappedItemCek = await wrapItemCekForVaultAdmins(
      state.unwrappedSlidesCek32,
      vault,
      header.ciphertextMerkleRoot,
      itemCek32
    );

    const txRes = await this.executeViaIdentity(
      wallet,
      DiligenceVaultAbi.publishItem({
        title: effTitle,
        kind: header.kind || 'application/octet-stream',
        totalPlainBytes: header.totalPlainBytes,
        chunkSize: header.chunkPlainSize || SLXVAULT_CHUNK_SIZE,
        chunkCount: header.chunkCount,
        ciphertextMerkleRoot: header.ciphertextMerkleRoot,
        externalUri: effUri,
        adminWrappedItemCek,
      }),
      `publishVaultItem(${effTitle.slice(0, 24)})`
    );

    // Extract assigned `itemId` from `VaultItemPublished` log (`topics[1]`) or fallback to `itemCount()`
    let assignedItemId = 0;
    const logs = Array.isArray(txRes.receipt?.logs) ? txRes.receipt.logs : [];
    for (const lg of logs) {
      if (
        String(lg?.address || '').toLowerCase() === vault &&
        Array.isArray(lg?.topics) &&
        lg.topics.length >= 2
      ) {
        const tb = hexToBytes(lg.topics[1]);
        if (tb.length === 32) {
          const idNum = Number(readU64BE(tb, 24));
          if (idNum > 0) {
            assignedItemId = idNum;
            break;
          }
        }
      }
    }
    if (!assignedItemId) {
      const cntHex = await slxNodeRpc(this.rpcUrl, 'eth_call', [
        { to: vault, data: DiligenceVaultAbi.itemCount() },
        'latest',
      ]);
      const cb = hexToBytes(cntHex || '0x');
      if (cb.length >= 32) assignedItemId = Number(readU64BE(cb, 24));
    }

    const rebound = rebindSlxVaultHeader(containerBytes, {
      vaultAddr: vault,
      itemId: assignedItemId,
      itemEpoch: 1,
      chainId,
      chainUuid,
      externalUri: effUri,
    });

    return {
      ...txRes,
      vaultAddr: vault,
      itemId: assignedItemId,
      containerBytes: rebound.containerBytes,
      header: rebound.header,
    };
  }

  async submitItemAccessRequest(
    wallet,
    itemId,
    { name = '', firm = '', email = '', note = '' } = {}
  ) {
    const vault = await this.resolveAddress();
    if (!vault) throw new Error('Vault not found on-chain.');
    const idRec = wallet.getIdentityRecord?.(wallet.keypair?.address, { rpcUrl: this.rpcUrl });
    if (!idRec?.identityAddr) throw new Error('Create or sign in to your Identity first.');
    const myId = idRec.identityAddr.toLowerCase();

    const [metaHex, myKeys] = await Promise.all([
      slxNodeRpc(this.rpcUrl, 'eth_call', [
        { to: vault, data: DiligenceVaultAbi.getVaultMeta(myId) },
        'latest',
      ]),
      resolveIdentityEncryptionKeys(this.rpcUrl, wallet.keypair.privateKey, myId),
    ]);
    const meta = decodeDiligenceVaultMetaHex(metaHex);
    if (!meta?.inboxPub) throw new Error('Vault inbox public key unavailable.');

    const payloadObj = {
      v: 1,
      itemId: Number(itemId),
      name: String(name || '').trim().slice(0, 80),
      firm: String(firm || '').trim().slice(0, 96),
      email: String(email || '').trim().slice(0, 96),
      note: String(note || '').trim().slice(0, 240),
      handle: String(idRec.handle || idRec.nickname || '').slice(0, 48),
      secpPub64Hex: myKeys.secpPub64Hex,
      requestedAtUnix: Math.floor(Date.now() / 1000),
    };

    const sealedReq = await sealDiligenceEnvelope(
      utf8ToBytes(JSON.stringify(payloadObj)),
      meta.inboxPub,
      buildItemRequestAad(vault, itemId, myId)
    );
    return this.executeViaIdentity(
      wallet,
      DiligenceVaultAbi.requestItemAccess(itemId, sealedReq),
      `requestVaultItemAccess(#${itemId})`
    );
  }

  async fetchDecryptedItemRequests(inboxKeys, itemId, { offset = 0, limit = 16 } = {}) {
    const vault = await this.resolveAddress();
    if (!vault) return { totalCount: 0, requests: [] };
    const rawHex = await slxNodeRpc(this.rpcUrl, 'eth_call', [
      { to: vault, data: DiligenceVaultAbi.listItemRequests(itemId, offset, limit) },
      'latest',
    ]);
    const { totalCount, items } = decodeDiligenceRequestsSliceHex(rawHex);
    const requests = [];
    for (const req of items) {
      let details = null;
      if (inboxKeys && req.encryptedMetaBytes.length > 0) {
        const pt = await openDiligenceEnvelope(
          req.encryptedMetaBytes,
          inboxKeys,
          buildItemRequestAad(vault, itemId, req.identityAddr)
        );
        if (pt) {
          try {
            details = JSON.parse(bytesToUtf8(pt));
          } catch (_) {}
        }
      }
      requests.push({ ...req, details });
    }
    return { totalCount, requests };
  }

  async grantItemViewerAccess(
    wallet,
    {
      itemId,
      viewerIdentityAddr,
      itemCek32 = null,
      expiresAtUnix = 0,
      requesterSecpPub64Hex = '',
    }
  ) {
    const vault = await this.resolveAddress();
    if (!vault) throw new Error('Vault not found on-chain.');
    const viewerLow = String(viewerIdentityAddr || '').trim().toLowerCase();
    if (!/^0x[0-9a-f]{40}$/.test(viewerLow) || viewerLow === ZERO_ADDR) {
      throw new Error('Invalid viewer Identity address (0x…).');
    }

    const idRec = wallet.getIdentityRecord?.(wallet.keypair?.address, { rpcUrl: this.rpcUrl });
    const myId = idRec?.identityAddr ? idRec.identityAddr.toLowerCase() : ZERO_ADDR;
    const [item, onChainPubs] = await Promise.all([
      this.getItem(itemId, myId),
      this.fetchIdentityOnChainPubKeys(viewerLow),
    ]);
    if (!item) throw new Error(`Vault item #${itemId} not found.`);

    let cek = itemCek32 ? asBytes(itemCek32) : null;
    if (!cek || cek.length !== 32) {
      const unwrapped = await this.unwrapAuthorizedItemCek(wallet, itemId, { itemRecord: item });
      if (!unwrapped.itemCek32) {
        throw new Error('Unable to unwrap item encryption key as Admin.');
      }
      cek = unwrapped.itemCek32;
    }

    const effPubs = {
      hybridKemEk1600: onChainPubs.hybridKemEk1600,
      secpPub64Bytes: requesterSecpPub64Hex
        ? hexToBytes(requesterSecpPub64Hex).slice(-64)
        : onChainPubs.secpPub64Bytes,
    };

    const expNum = Number(expiresAtUnix || 0);
    const sealedCek = await sealDiligenceEnvelope(
      cek,
      effPubs,
      buildItemViewerGrantAad(vault, itemId, viewerLow, item.itemEpoch, expNum)
    );
    return this.executeViaIdentity(
      wallet,
      DiligenceVaultAbi.grantItemAccess(itemId, viewerLow, sealedCek, expNum),
      `grantVaultItemAccess(#${itemId},${viewerLow.slice(0, 8)})`
    );
  }

  async revokeItemViewerAccess(wallet, itemId, viewerIdentityAddr) {
    const viewerLow = String(viewerIdentityAddr || '').trim().toLowerCase();
    return this.executeViaIdentity(
      wallet,
      DiligenceVaultAbi.revokeItemAccess(itemId, viewerLow),
      `revokeVaultItemAccess(#${itemId},${viewerLow.slice(0, 8)})`
    );
  }

  async rejectItemViewerRequest(wallet, itemId, viewerIdentityAddr) {
    const viewerLow = String(viewerIdentityAddr || '').trim().toLowerCase();
    return this.executeViaIdentity(
      wallet,
      DiligenceVaultAbi.rejectItemRequest(itemId, viewerLow),
      `rejectVaultItemRequest(#${itemId},${viewerLow.slice(0, 8)})`
    );
  }
}
