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
  const sovereignCharterAddr =
    pos + 20 <= b.length ? bytesToHex(b.slice(pos, pos + 20), true).toLowerCase() : ZERO_ADDR;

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
  };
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
    if (/^0x[0-9a-f]{40}$/.test(this.vaultAddr) && this.vaultAddr !== ZERO_ADDR) {
      return this.vaultAddr;
    }
    const items = await fetchRegisteredHfsByType(HFS_TYPE_DILIGENCE_VAULT, {
      rpcUrl: this.rpcUrl,
      registryAddr: this.hfsRegistryAddr || null,
    }).catch(() => []);
    if (items.length > 0 && items[0].primaryAddr) {
      this.vaultAddr = items[0].primaryAddr.toLowerCase();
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
    const idRec = wallet.getIdentityRecord?.();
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
        18_000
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
    const idRec = wallet?.getIdentityRecord?.();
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
    const idRec = wallet.getIdentityRecord?.();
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
    const idRec = wallet.getIdentityRecord?.();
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
    const idRec = wallet.getIdentityRecord?.();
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
}
