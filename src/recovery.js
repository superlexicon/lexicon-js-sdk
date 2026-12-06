/**
 * @superlexicon/sdk/recovery
 *
 * Identity E2EE Master Encryption Seed derivation and local paired-seed resolution
 * across WebAuthn PRF (`AES-256-GCM`), ML-KEM-1024 device pairing, and Option A
 * Master Recovery Key (`KEY_MASTER_WRAPPED_E2EE`) continuity.
 */

import {
  hexToBytes,
  bytesToHex,
  utf8ToBytes,
  concatBytes,
  keccak256Bytes,
  deriveKeypairInfo,
} from './crypto.js';
import { deriveIdentityEncryptionKeys } from './confidential.js';

function asBytes(v) {
  if (v instanceof Uint8Array) return v;
  if (typeof v === 'string') return v.startsWith('0x') ? hexToBytes(v) : utf8ToBytes(v);
  return new Uint8Array(v || []);
}

/**
 * Derives a domain-separated 32-byte Identity Master Encryption Seed (`idEncSeed`)
 * from an initial `privateKeyHex` + `identityAddrHex`.
 */
export function deriveIdentityMasterSeedBytes32(creatorPrivateKeyHex, identityAddrHex) {
  const kp = deriveKeypairInfo(creatorPrivateKeyHex);
  const id20 = hexToBytes(identityAddrHex).slice(-20);
  let seed = keccak256Bytes(
    concatBytes(utf8ToBytes('SLX_ID_MASTER_ENC_SEED_V1:'), hexToBytes(kp.privateKey), id20)
  );
  try {
    deriveKeypairInfo(bytesToHex(seed, true));
  } catch {
    seed = keccak256Bytes(concatBytes(seed, new Uint8Array([1])));
  }
  return seed;
}

const LOCAL_PAIRED_SEEDS_KEY = 'slx_local_paired_master_seeds_v1';
const _memPairedSeeds = new Map();

export function saveLocalPairedMasterSeed(identityAddrHex, masterSeedHex) {
  const idLow = String(identityAddrHex || '').toLowerCase();
  const cleanSeed = bytesToHex(asBytes(masterSeedHex).slice(0, 32), true);
  if (!/^0x[0-9a-f]{40}$/.test(idLow)) return;
  _memPairedSeeds.set(idLow, cleanSeed);
  if (typeof localStorage !== 'undefined') {
    try {
      const cur = JSON.parse(localStorage.getItem(LOCAL_PAIRED_SEEDS_KEY) || '{}') || {};
      cur[idLow] = cleanSeed;
      localStorage.setItem(LOCAL_PAIRED_SEEDS_KEY, JSON.stringify(cur));
    } catch (_) {}
  }
}

export function loadLocalPairedMasterSeed(identityAddrHex) {
  const idLow = String(identityAddrHex || '').toLowerCase();
  if (_memPairedSeeds.has(idLow)) return _memPairedSeeds.get(idLow);
  if (typeof localStorage !== 'undefined') {
    try {
      const cur = JSON.parse(localStorage.getItem(LOCAL_PAIRED_SEEDS_KEY) || '{}') || {};
      if (cur[idLow]) return cur[idLow];
    } catch (_) {}
  }
  return null;
}

/**
 * Resolves the canonical `(secpPrivHex, secpPub64Hex, edSecretScalar, edPub32Hex)` encryption keys
 * for `identityAddrHex`:
 *  1. Uses the locally unsealed `e2eeMasterSeed` (restored via WebAuthn PRF, ML-KEM-1024 device pairing,
 *     or Option A Master Key / 3-Oracle Video Selfie recovery).
 *  2. Falls back cleanly to deterministic derivation from `devicePrivateKeyHex` for headless bot Identities.
 */
export async function resolveIdentityEncryptionKeys(_rpcUrl, devicePrivateKeyHex, identityAddrHex) {
  const devKp = deriveKeypairInfo(devicePrivateKeyHex);
  const devEoa = devKp.address.toLowerCase();
  const localSeedHex = loadLocalPairedMasterSeed(identityAddrHex);
  if (localSeedHex) {
    const seed32 = hexToBytes(localSeedHex).slice(0, 32);
    const derived = deriveIdentityEncryptionKeys(localSeedHex, identityAddrHex);
    return {
      ...derived,
      masterSeedBytes32: seed32,
      masterSeedHex: bytesToHex(seed32, true),
      deviceEoa: devEoa,
      deviceSecpPub64Bytes: hexToBytes(devKp.uncompressedPubKey).slice(1, 65),
      unwrappedFromDeviceRing: true,
    };
  }
  const fallbackSeed = hexToBytes(devKp.privateKey);
  const derived = deriveIdentityEncryptionKeys(devKp.privateKey, identityAddrHex);
  return {
    ...derived,
    masterSeedBytes32: fallbackSeed,
    masterSeedHex: bytesToHex(fallbackSeed, true),
    deviceEoa: devEoa,
    deviceSecpPub64Bytes: hexToBytes(devKp.uncompressedPubKey).slice(1, 65),
    unwrappedFromDeviceRing: false,
  };
}
