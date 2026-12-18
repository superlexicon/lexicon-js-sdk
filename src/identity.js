/**
 * @superlexicon/sdk/identity
 *
 * Headless Unified Cross-App Identity (`identity.wasm` + `IdentityRegistry`), Keypair Wallet Manager
 * (`SlxWalletManager`), and Global On-Chain `HfsRegistry` Discovery Client.
 *
 * 100% DOM-free so Node bots, CLI tools, and custom frontends can manage identities and query/register
 * HFS instances without browser dependencies. Importing `@superlexicon/sdk/ui` upgrades
 * `wallet.ensureIdentityWithPrompt()` to display the interactive nickname modal automatically.
 */

import {
  hexToBytes,
  bytesToHex,
  utf8ToBytes,
  bytesToUtf8,
  concatBytes,
  keccak256Bytes,
  selectorBytes,
  computeAddress,
  computeCreateAddress,
  generatePrivateKeyHex,
  deriveKeypairInfo,
  parseChainUuid,
  encodeShortUuid,
  signSecp256k1,
  signOrderedLexiconTx,
  getSignedTxMetadata,
} from './crypto.js';
import {
  ZERO_ADDR,
  ZERO_BYTES32,
  shortHex,
  shortAddr,
  truncAddr4,
  u16BEBytes,
  readU16BE,
  readU32BE,
  readU64BE,
  encodeAbi,
  decodeUintWord,
  decodeAddrWord,
  decodeAbiStringHex,
} from './abi.js';
import { deriveIdentityEncryptionKeys } from './confidential.js';
import {
  loadLocalPairedMasterSeed,
  saveLocalPairedMasterSeed,
} from './recovery.js';
import {
  PASSKEY_AUTO_SLOT,
  PASSKEY_STATUS_ACTIVE,
  IdentityPasskeyAbi,
  packPasskeyInitDescriptor,
  registerBrowserPasskey,
  signBrowserPasskeyAssertion,
  wrapE2eeMasterSeedWithPrf,
  unwrapE2eeMasterSeedWithPrf,
  wrapE2eeMasterSeedWithMasterKey,
  unwrapE2eeMasterSeedWithMasterKey,
  saveLocalMasterRecoveryKey,
  loadLocalMasterRecoveryKey,
  decodeMasterRecoveryInfoHex,
  computePasskeyLoginChallenge32,
  decodeIdentityPasskeysHex,
} from './passkey.js';
import {
  getDefaultNodeWsUrl,
  SlxHfsCache,
  slxNodeRpc,
  slxResolveSubnetChainInfo,
  slxGetCachedChainInfoSync,
} from './rpc.js';
import { slxWaitForReceipt } from './events.js';

const STORAGE_KEY_WALLET = 'slx_wallet_keypair_v1';
const STORAGE_KEY_UNIFIED_IDENTITIES = 'slx_unified_identities_v1';
const STORAGE_KEY_MULTI_SUBNET_IDENTITIES = 'slx_multi_subnet_identities_v1';
const STORAGE_KEY_PREFERRED_NICKNAMES = 'slx_preferred_nicknames_v1';
const STORAGE_KEY_TX_JOURNAL = 'slx_identity_tx_journal_v1';
const SUBNET1_KNOWN_CHAIN_UUID = '6nevvmzampnbdcs0b4mzg2w0ya';
const SUBNET2_KNOWN_CHAIN_UUID = '56h3rajq0dv4qbw2mnwmayqzwr';

export function normalizeSubnetScopeKey({ chainUuid = '', rpcUrl = '' } = {}) {
  const rawCu = String(chainUuid || '').trim();
  if (rawCu) {
    try {
      const u16 = parseChainUuid(rawCu);
      if (u16 && u16.some((b) => b !== 0)) {
        return encodeShortUuid(u16);
      }
    } catch (_) {}
    return rawCu.toLowerCase();
  }
  const effRpc = String(rpcUrl || '').trim();
  if (effRpc) {
    const cached = slxGetCachedChainInfoSync(effRpc);
    if (cached?.chainUuid) {
      return normalizeSubnetScopeKey({ chainUuid: cached.chainUuid });
    }
    if (isSubnet2RpcUrl(effRpc)) {
      return SUBNET2_KNOWN_CHAIN_UUID;
    }
    if (
      /node[1-9]\.superlexicon\.com|192\.168\.50\.(4|91|92)\b|:8545\b|:8546\b/i.test(effRpc) &&
      !isSubnet2RpcUrl(effRpc)
    ) {
      return SUBNET1_KNOWN_CHAIN_UUID;
    }
    return `rpc:${effRpc.toLowerCase().replace(/\/+$/, '')}`;
  }
  if (typeof localStorage !== 'undefined') {
    try {
      const actKey = localStorage.getItem('slx_active_subnet_v1');
      if (actKey === 'subnet2') return SUBNET2_KNOWN_CHAIN_UUID;
      if (actKey === 'subnet1') return SUBNET1_KNOWN_CHAIN_UUID;
      const selRaw = localStorage.getItem('slx_selected_subnet_v1');
      if (selRaw) {
        const parsed = JSON.parse(selRaw);
        const sid = parsed?.chainUuid || parsed?.subnetId || '';
        if (sid) return normalizeSubnetScopeKey({ chainUuid: sid });
      }
    } catch (_) {}
  }
  const defRpc = getDefaultNodeWsUrl();
  if (defRpc) {
    const cachedDef = slxGetCachedChainInfoSync(defRpc);
    if (cachedDef?.chainUuid) {
      return normalizeSubnetScopeKey({ chainUuid: cachedDef.chainUuid });
    }
    if (isSubnet2RpcUrl(defRpc)) return SUBNET2_KNOWN_CHAIN_UUID;
  }
  return SUBNET1_KNOWN_CHAIN_UUID;
}
const IDENTITY_EXECUTE_SELECTOR = bytesToHex(selectorBytes('execute(address,bytes)'), true).toLowerCase();

export function decodeIdentityExecuteCalldata(dataHex) {
  const clean = String(dataHex || '').toLowerCase();
  if (!clean.startsWith(IDENTITY_EXECUTE_SELECTOR) || clean.length < 202) {
    return null;
  }
  try {
    const innerTargetAddr = '0x' + clean.slice(34, 74);
    const offsetBytes = parseInt(clean.slice(74, 138), 16);
    if (!Number.isFinite(offsetBytes) || offsetBytes < 64) return null;
    const lenStart = 10 + offsetBytes * 2;
    if (clean.length < lenStart + 64) return null;
    const dataLen = parseInt(clean.slice(lenStart, lenStart + 64), 16);
    if (!Number.isFinite(dataLen) || dataLen < 0) return null;
    const payloadStart = lenStart + 64;
    const innerDataHex = '0x' + clean.slice(payloadStart, payloadStart + dataLen * 2);
    const innerSelector = dataLen >= 4 ? '0x' + clean.slice(payloadStart, payloadStart + 8) : '0x';
    return { innerTargetAddr, innerDataHex, innerSelector };
  } catch (_) {
    return null;
  }
}
const IDENTITY_VERIFY_TTL_MS = 15_000;
const PROFILE_VAULT_HFS_SENTINEL = '0x0000000000000000000000000000000050524f46';
const BYTECODE_STORE_SYS_ADDR = '0x0000000000000000000000000000000000000100';
export const IDENTITY_V5_CODE_HASH =
  '0xcc46a2588c305b47ce5407b744b2c730479459d60fbe3aae1d001a6d740f19cb';
export const IDENTITY_V7_CODE_HASH =
  '0x4c9e0d8f580d68e685f9e8f8c8909d189029df803da3801dc62a407b26beb35c';
export const IDENTITY_V9_CODE_HASH =
  '0x311945b445952e9a2d0a7fed233d17b400284ce684f30a31f72606e290f2c7d7';
export const IDENTITY_V10_CODE_HASH =
  '0x12882094c613396307819aa15f659df55280e6524c644bcf415b147c13f05668';
export const IDENTITY_V11_CODE_HASH =
  '0xac113e129e4e8cc9e0df0f4897e8fc370935c4324faf9fd173aa0e138bb51731';
export const CORPORATE_CHARTER_V7_CODE_HASH =
  '0x077dc49e518c9e816b13f595dc3d1b5a2ea269e2bb64ed6e6be069e51296c045';
export const AUTHORIZATION_V2_CODE_HASH =
  '0xec3f58106d10d3e71e4d78154eb512eb21d3e7ab5acb939bf67e7fe6d295d9a7';

/**
 * Packs `1..16` `{ target, data }` subcall specs into the canonical `Identity.executeBatch` /
 * `CorporateCharter.executeBatchAsCorporateIdentity` binary wire format:
 * `[count: u16 BE]` followed by `count` entries of `[target: 20B][cd_len: u32 BE][calldata]`.
 */
export function encodeIdentityBatchCalls(calls = []) {
  if (!Array.isArray(calls) || calls.length === 0 || calls.length > 16) {
    throw new Error(`Identity batch requires 1..16 subcalls (got ${calls?.length ?? 0}).`);
  }
  const parts = [u16BEBytes(calls.length)];
  for (const item of calls) {
    const rawTarget = Array.isArray(item) ? item[0] : item?.target || item?.to;
    const rawData = Array.isArray(item) ? item[1] : item?.data ?? item?.calldata;
    const cleanTarget = String(rawTarget || '').trim().toLowerCase();
    if (!/^0x[0-9a-f]{40}$/.test(cleanTarget) || cleanTarget === ZERO_ADDR) {
      throw new Error(`Invalid batch subcall target address: "${rawTarget}"`);
    }
    const cdBytes = rawData instanceof Uint8Array ? rawData : hexToBytes(rawData || '0x');
    if (cdBytes.length < 4) {
      throw new Error(`Batch subcall to ${cleanTarget} must include at least a 4-byte selector.`);
    }
    const len = cdBytes.length >>> 0;
    const lenB = new Uint8Array([
      (len >>> 24) & 0xff,
      (len >>> 16) & 0xff,
      (len >>> 8) & 0xff,
      len & 0xff,
    ]);
    parts.push(hexToBytes(cleanTarget).slice(-20), lenB, cdBytes);
  }
  return concatBytes(...parts);
}

export const CorporateCharterIdentityAbi = {
  executeAsCorporateIdentity(targetAddr, innerDataBytesOrHex, authObjAddr = ZERO_ADDR) {
    const inner =
      innerDataBytesOrHex instanceof Uint8Array
        ? innerDataBytesOrHex
        : hexToBytes(innerDataBytesOrHex);
    return encodeAbi('executeAsCorporateIdentity(address,bytes,address)', [
      ['address', targetAddr],
      ['bytes', inner],
      ['address', authObjAddr || ZERO_ADDR],
    ]);
  },
  executeBatchAsCorporateIdentity(callsOrPackedBytes, authObjAddr = ZERO_ADDR) {
    const packed =
      callsOrPackedBytes instanceof Uint8Array
        ? callsOrPackedBytes
        : Array.isArray(callsOrPackedBytes)
          ? encodeIdentityBatchCalls(callsOrPackedBytes)
          : hexToBytes(callsOrPackedBytes);
    return encodeAbi('executeBatchAsCorporateIdentity(bytes,address)', [
      ['bytes', packed],
      ['address', authObjAddr || ZERO_ADDR],
    ]);
  },
  hashExecuteAsCorporateIdentity(targetAddr, innerDataBytesOrHex) {
    const inner =
      innerDataBytesOrHex instanceof Uint8Array
        ? innerDataBytesOrHex
        : hexToBytes(innerDataBytesOrHex);
    return encodeAbi('hashExecuteAsCorporateIdentity(address,bytes)', [
      ['address', targetAddr],
      ['bytes', inner],
    ]);
  },
  hashExecuteBatchAsCorporateIdentity(callsOrPackedBytes) {
    const packed =
      callsOrPackedBytes instanceof Uint8Array
        ? callsOrPackedBytes
        : Array.isArray(callsOrPackedBytes)
          ? encodeIdentityBatchCalls(callsOrPackedBytes)
          : hexToBytes(callsOrPackedBytes);
    return encodeAbi('hashExecuteBatchAsCorporateIdentity(bytes)', [['bytes', packed]]);
  },
  setCorporateOfficerKeySeal(officerIdentityAddr, sealBytes) {
    return encodeAbi('setCorporateOfficerKeySeal(address,bytes)', [
      ['address', officerIdentityAddr],
      ['bytes', sealBytes instanceof Uint8Array ? sealBytes : hexToBytes(sealBytes)],
    ]);
  },
};

export const NICKNAME_STATUS = Object.freeze({
  AVAILABLE: 0,
  ACTIVE_TAKEN: 1,
  PENDING_TAKEOVER: 2,
  RESERVED: 3,
});

export const PERSON_TYPE = Object.freeze({
  NATURAL: 1,
  CORPORATE: 2,
});

export const IDENTITY_LIFECYCLE_STATE = Object.freeze({
  UNINITIALIZED: 0,
  PENDING_TAKEOVER: 1,
  ACTIVE: 2,
});

/**
 * Normalizes a nickname identically to `hps_sdk::governance::normalize_nickname_key`:
 * trims ASCII whitespace, collapses consecutive ASCII whitespace to a single `' '`,
 * lowercases ASCII `A-Z`, and returns `''` if empty or `> 32` UTF-8 bytes.
 */
export function normalizeNicknameKey(rawNickname) {
  const collapsed = String(rawNickname ?? '')
    .replace(/[\t\n\x0b\x0c\r ]+/g, ' ')
    .trim()
    .replace(/[A-Z]/g, (c) => c.toLowerCase());
  if (!collapsed) return '';
  const bytes = utf8ToBytes(collapsed);
  if (bytes.length === 0 || bytes.length > 32) return '';
  return collapsed;
}

export function deriveNaturalTakeoverCredentials(rawSecret) {
  const norm = String(rawSecret || '').trim().toUpperCase();
  if (!norm) throw new Error('Takeover secret cannot be empty.');
  const privBytes = keccak256Bytes(
    concatBytes(utf8ToBytes('SLX_SOVEREIGN_TAKEOVER_PRIV_V1:'), utf8ToBytes(norm))
  );
  const kp = deriveKeypairInfo(bytesToHex(privBytes, true));
  return {
    takeoverPrivHex: kp.privateKey,
    takeoverVerifierAddr: kp.address.toLowerCase(),
  };
}

export function signNaturalPersonTakeover({
  takeoverPrivHex,
  chainUuid,
  identityAddr,
  sessionDelegateAddr = ZERO_ADDR,
  secpPub64Bytes,
  edPub32Hex,
  hybridKemEkBytes = new Uint8Array(0),
  passkeyDescBytes = new Uint8Array(0),
  masterAddr = ZERO_ADDR,
  masterWrapped60Bytes = new Uint8Array(0),
}) {
  const cid16 =
    chainUuid instanceof Uint8Array && chainUuid.length === 16
      ? chainUuid
      : parseChainUuid(chainUuid);
  const secp64 =
    secpPub64Bytes instanceof Uint8Array ? secpPub64Bytes : hexToBytes(secpPub64Bytes);
  const kemEk =
    hybridKemEkBytes instanceof Uint8Array
      ? hybridKemEkBytes
      : hexToBytes(hybridKemEkBytes || '0x');
  const pkDesc =
    passkeyDescBytes instanceof Uint8Array
      ? passkeyDescBytes
      : hexToBytes(passkeyDescBytes || '0x');
  const mw60 =
    masterWrapped60Bytes instanceof Uint8Array
      ? masterWrapped60Bytes
      : hexToBytes(masterWrapped60Bytes || '0x');

  const pre = concatBytes(
    utf8ToBytes('SLX_NATURAL_TAKEOVER_V1'),
    cid16,
    hexToBytes(identityAddr).slice(-20),
    hexToBytes(sessionDelegateAddr || ZERO_ADDR).slice(-20),
    keccak256Bytes(secp64),
    hexToBytes(edPub32Hex).slice(0, 32),
    keccak256Bytes(kemEk),
    keccak256Bytes(pkDesc),
    hexToBytes(masterAddr || ZERO_ADDR).slice(-20),
    keccak256Bytes(mw60)
  );
  const digest = keccak256Bytes(pre);
  return signSecp256k1(takeoverPrivHex, digest).sig65;
}

export const IdentityLegalPersonAbi = {
  initializePendingNaturalPerson(handle, nickname, fullName, takeoverVerifierAddr) {
    return encodeAbi('initializePendingNaturalPerson(string,string,string,address)', [
      ['string', String(handle || '')],
      ['string', String(nickname || '')],
      ['string', String(fullName || '')],
      ['address', takeoverVerifierAddr],
    ]);
  },
  claimNaturalPersonOwnership({
    sessionDelegateAddr = ZERO_ADDR,
    secpPub64Bytes,
    edPub32Hex,
    hybridKemEkBytes = new Uint8Array(0),
    passkeyDescBytes = new Uint8Array(0),
    masterAddr = ZERO_ADDR,
    masterWrapped60Bytes = new Uint8Array(0),
    takeoverSig65Bytes,
  }) {
    return encodeAbi(
      'claimNaturalPersonOwnership(address,bytes,bytes32,bytes,bytes,address,bytes,bytes)',
      [
        ['address', sessionDelegateAddr || ZERO_ADDR],
        ['bytes', secpPub64Bytes],
        ['bytes32', edPub32Hex],
        ['bytes', hybridKemEkBytes || new Uint8Array(0)],
        ['bytes', passkeyDescBytes || new Uint8Array(0)],
        ['address', masterAddr || ZERO_ADDR],
        ['bytes', masterWrapped60Bytes || new Uint8Array(0)],
        ['bytes', takeoverSig65Bytes],
      ]
    );
  },
  initializeBodyCorporate({
    corporateCharterAddr,
    identityRegistryAddr,
    handle,
    nickname,
    legalName,
    secpPub64Bytes,
    edPub32Hex,
    hybridKemEkBytes = new Uint8Array(0),
  }) {
    return encodeAbi(
      'initializeBodyCorporate(address,address,string,string,string,bytes,bytes32,bytes)',
      [
        ['address', corporateCharterAddr],
        ['address', identityRegistryAddr],
        ['string', String(handle || '')],
        ['string', String(nickname || '')],
        ['string', String(legalName || '')],
        ['bytes', secpPub64Bytes],
        ['bytes32', edPub32Hex],
        ['bytes', hybridKemEkBytes || new Uint8Array(0)],
      ]
    );
  },
  executeWithCharterAuth(targetAddr, innerDataBytesOrHex, authObjAddr) {
    const inner =
      innerDataBytesOrHex instanceof Uint8Array
        ? innerDataBytesOrHex
        : hexToBytes(innerDataBytesOrHex);
    return encodeAbi('executeWithCharterAuth(address,bytes,address)', [
      ['address', targetAddr],
      ['bytes', inner],
      ['address', authObjAddr],
    ]);
  },
  setCorporateOfficerKeySeal(officerIdentityAddr, sealBytes) {
    return encodeAbi('setCorporateOfficerKeySeal(address,bytes)', [
      ['address', officerIdentityAddr],
      ['bytes', sealBytes instanceof Uint8Array ? sealBytes : hexToBytes(sealBytes)],
    ]);
  },
  getCorporateOfficerKeySeal(officerIdentityAddr) {
    return encodeAbi('getCorporateOfficerKeySeal(address)', [['address', officerIdentityAddr]]);
  },
  setHybridKemKey(hybridKemEk1600) {
    return encodeAbi('setHybridKemKey(bytes)', [
      ['bytes', hybridKemEk1600 instanceof Uint8Array ? hybridKemEk1600 : hexToBytes(hybridKemEk1600)],
    ]);
  },
  initializeFullAndRegister({
    ownerOrDelegateAddr = ZERO_ADDR,
    handle,
    nickname,
    secpPub64Bytes,
    edPub32Hex,
    hybridKemEkBytes = new Uint8Array(0),
    fullName = '',
    billingAddress = '',
    shippingAddress = '',
    passkeyDescBytes = new Uint8Array(0),
    masterAddr = ZERO_ADDR,
    masterWrapped60Bytes = new Uint8Array(0),
    uniqueIdentityRegistryAddr = ZERO_ADDR,
    reservationSigBytes = new Uint8Array(0),
    sandboxFaucetAddr = ZERO_ADDR,
    sealAuthObjAddr = ZERO_ADDR,
  }) {
    return encodeAbi(
      'initializeFullAndRegister(address,string,string,bytes,bytes32,bytes,string,string,string,bytes,address,bytes,address,bytes,address,address)',
      [
        ['address', ownerOrDelegateAddr || ZERO_ADDR],
        ['string', String(handle || '')],
        ['string', String(nickname || '')],
        ['bytes', secpPub64Bytes],
        ['bytes32', edPub32Hex],
        [
          'bytes',
          hybridKemEkBytes instanceof Uint8Array
            ? hybridKemEkBytes
            : hexToBytes(hybridKemEkBytes || '0x'),
        ],
        ['string', String(fullName || '')],
        ['string', String(billingAddress || '')],
        ['string', String(shippingAddress || '')],
        [
          'bytes',
          passkeyDescBytes instanceof Uint8Array
            ? passkeyDescBytes
            : hexToBytes(passkeyDescBytes || '0x'),
        ],
        ['address', masterAddr || ZERO_ADDR],
        [
          'bytes',
          masterWrapped60Bytes instanceof Uint8Array
            ? masterWrapped60Bytes
            : hexToBytes(masterWrapped60Bytes || '0x'),
        ],
        ['address', uniqueIdentityRegistryAddr || ZERO_ADDR],
        [
          'bytes',
          reservationSigBytes instanceof Uint8Array
            ? reservationSigBytes
            : hexToBytes(reservationSigBytes || '0x'),
        ],
        ['address', sandboxFaucetAddr || ZERO_ADDR],
        ['address', sealAuthObjAddr || ZERO_ADDR],
      ]
    );
  },
  personType: () => bytesToHex(selectorBytes('personType()'), true),
  lifecycleState: () => bytesToHex(selectorBytes('lifecycleState()'), true),
  isActive: () => bytesToHex(selectorBytes('isActive()'), true),
  takeoverVerifier: () => bytesToHex(selectorBytes('takeoverVerifier()'), true),
  corporateCharter: () => bytesToHex(selectorBytes('corporateCharter()'), true),
  executeBatch(callsOrPackedBytes) {
    const packed =
      callsOrPackedBytes instanceof Uint8Array
        ? callsOrPackedBytes
        : Array.isArray(callsOrPackedBytes)
          ? encodeIdentityBatchCalls(callsOrPackedBytes)
          : hexToBytes(callsOrPackedBytes);
    return encodeAbi('executeBatch(bytes)', [['bytes', packed]]);
  },
  executeBatchAndAssociate(callsOrPackedBytes, assocEntriesOrBytes = []) {
    const packedCalls =
      callsOrPackedBytes instanceof Uint8Array
        ? callsOrPackedBytes
        : Array.isArray(callsOrPackedBytes)
          ? encodeIdentityBatchCalls(callsOrPackedBytes)
          : hexToBytes(callsOrPackedBytes);
    const packedAssocs =
      assocEntriesOrBytes instanceof Uint8Array
        ? assocEntriesOrBytes
        : Array.isArray(assocEntriesOrBytes) && assocEntriesOrBytes.length > 0
          ? packHfsAssociationBatch(assocEntriesOrBytes)
          : new Uint8Array(0);
    return encodeAbi('executeBatchAndAssociate(bytes,bytes)', [
      ['bytes', packedCalls],
      ['bytes', packedAssocs],
    ]);
  },
  setProfileAndSync({
    nickname,
    fullName = '',
    billingAddress = '',
    shippingAddress = '',
    uniqueIdentityRegistryAddr = ZERO_ADDR,
    reservationSigBytes = new Uint8Array(0),
  }) {
    return encodeAbi('setProfileAndSync(string,string,string,string,address,bytes)', [
      ['string', String(nickname || '')],
      ['string', String(fullName || '')],
      ['string', String(billingAddress || '')],
      ['string', String(shippingAddress || '')],
      ['address', uniqueIdentityRegistryAddr || ZERO_ADDR],
      [
        'bytes',
        reservationSigBytes instanceof Uint8Array
          ? reservationSigBytes
          : hexToBytes(reservationSigBytes || '0x'),
      ],
    ]);
  },
  claimNaturalPersonAndActivate({
    sessionDelegateAddr = ZERO_ADDR,
    secpPub64Bytes,
    edPub32Hex,
    hybridKemEkBytes = new Uint8Array(0),
    passkeyDescBytes = new Uint8Array(0),
    masterAddr = ZERO_ADDR,
    masterWrapped60Bytes = new Uint8Array(0),
    takeoverSig65Bytes,
    fullName = '',
    billingAddress = '',
    shippingAddress = '',
    uniqueIdentityRegistryAddr = ZERO_ADDR,
    pendingCharterAddr = ZERO_ADDR,
    assocCorporateIdentityAddr = ZERO_ADDR,
  }) {
    return encodeAbi(
      'claimNaturalPersonAndActivate(address,bytes,bytes32,bytes,bytes,address,bytes,bytes,string,string,string,address,address,address)',
      [
        ['address', sessionDelegateAddr || ZERO_ADDR],
        ['bytes', secpPub64Bytes],
        ['bytes32', edPub32Hex],
        ['bytes', hybridKemEkBytes || new Uint8Array(0)],
        ['bytes', passkeyDescBytes || new Uint8Array(0)],
        ['address', masterAddr || ZERO_ADDR],
        ['bytes', masterWrapped60Bytes || new Uint8Array(0)],
        ['bytes', takeoverSig65Bytes],
        ['string', String(fullName || '')],
        ['string', String(billingAddress || '')],
        ['string', String(shippingAddress || '')],
        ['address', uniqueIdentityRegistryAddr || ZERO_ADDR],
        ['address', pendingCharterAddr || ZERO_ADDR],
        ['address', assocCorporateIdentityAddr || ZERO_ADDR],
      ]
    );
  },
};

export const UniqueIdentityRegistryAbi = {
  selfRegisterIdentity(reservationSigBytes = new Uint8Array(0)) {
    return encodeAbi('selfRegisterIdentity(bytes)', [
      ['bytes', reservationSigBytes instanceof Uint8Array ? reservationSigBytes : hexToBytes(reservationSigBytes || '0x')],
    ]);
  },
  activateClaimedIdentity(subjectAddr) {
    return encodeAbi('activateClaimedIdentity(address)', [['address', subjectAddr]]);
  },
  syncMyNickname(reservationSigBytes = new Uint8Array(0)) {
    return encodeAbi('syncMyNickname(bytes)', [
      ['bytes', reservationSigBytes instanceof Uint8Array ? reservationSigBytes : hexToBytes(reservationSigBytes || '0x')],
    ]);
  },
  checkNicknameStatus(rawNickname) {
    return encodeAbi('checkNicknameStatus(string)', [['string', String(rawNickname || '')]]);
  },
  resolveNickname(rawNickname) {
    return encodeAbi('resolveNickname(string)', [['string', String(rawNickname || '')]]);
  },
  isProvisionedOrValidIdentity(identityAddr) {
    return encodeAbi('isProvisionedOrValidIdentity(address)', [['address', identityAddr]]);
  },
  reserveNickname(rawNickname, verifierAddr, authObjAddr) {
    return encodeAbi('reserveNickname(string,address,address)', [
      ['string', String(rawNickname || '')],
      ['address', verifierAddr],
      ['address', authObjAddr],
    ]);
  },
};

export function isSubnet2RpcUrl(rpcUrl) {
  const u = String(rpcUrl || '').toLowerCase();
  return (
    u.includes('node21.superlexicon.com') ||
    u.includes('node22.superlexicon.com') ||
    u.includes('node23.superlexicon.com') ||
    u.includes('node6.superlexicon.com') ||
    /192\.168\.50\.(93|94|95)\b/.test(u) ||
    u.includes('subnet2')
  );
}

const _subnetRegistryOverrides = new Map();
const _discoveredReplicaRegCache = new Map();

export function registerSubnetRegistryOverrides(scopeOrChainUuid, overrides = {}) {
  const key = normalizeSubnetScopeKey({
    chainUuid: overrides?.chainUuid || scopeOrChainUuid,
    rpcUrl: overrides?.rpcUrl || '',
  });
  if (!key) return;
  const prev = _subnetRegistryOverrides.get(key) || {};
  _subnetRegistryOverrides.set(key, { ...prev, ...overrides });
}

export async function resolveSovereignRegistryContext(rpcUrl, manifest = null) {
  const isS2 = isSubnet2RpcUrl(rpcUrl);
  const scopeKey = normalizeSubnetScopeKey({ rpcUrl });
  const ov = _subnetRegistryOverrides.get(scopeKey) || {};
  let resolvedManifest = manifest;
  if (!resolvedManifest) {
    const manifestUrl = isS2
      ? '/contracts/subnet2-deployments.json'
      : '/contracts/subnet1-deployments.json';
    resolvedManifest = (await SlxHfsCache.hydrateWithManifest(manifestUrl).catch(() => ({})))
      ?.manifest || null;
  }
  const manifestMatchesSubnet =
    Boolean(manifest) ||
    (isS2 && resolvedManifest?.chainUuid === SUBNET2_KNOWN_CHAIN_UUID) ||
    (!isS2 && (!resolvedManifest?.chainUuid || resolvedManifest?.chainUuid === SUBNET1_KNOWN_CHAIN_UUID));
  const safeManifest = manifestMatchesSubnet ? resolvedManifest : null;

  let uniqueIdentityRegistry = String(
    ov.uniqueIdentityRegistry ||
      safeManifest?.uniqueIdentityRegistry ||
      safeManifest?.sovereignSuperlexicon?.identityRegistry ||
      ''
  ).toLowerCase();
  let sovereignCharter = String(
    ov.sovereignCharter || safeManifest?.sovereignSuperlexicon?.corporateCharter || ''
  ).toLowerCase();
  let corporateIdentity = String(
    ov.corporateIdentity || safeManifest?.sovereignSuperlexicon?.corporateIdentity || ''
  ).toLowerCase();
  let founderIdentity = String(
    ov.founderIdentity || safeManifest?.sovereignSuperlexicon?.founderIdentity || ''
  ).toLowerCase();
  let hfsRegistry = String(
    ov.hfsRegistry ||
      safeManifest?.hfsRegistry ||
      (isS2
        ? '0x2533a70cf9f41dcfc55560f7b28b86b97fdf3ef0'
        : SUBNET1_HFS_REGISTRY_ADDRESS)
  ).toLowerCase();
  let hfsReplicaRegistry = String(
    ov.hfsReplicaRegistry || safeManifest?.hfsReplicaRegistry || ''
  ).toLowerCase();

  // Fallback 1: embedded `<script id="vc-vault-bundle">` on standalone presentation pages
  if ((!uniqueIdentityRegistry || !sovereignCharter) && typeof document !== 'undefined') {
    const el = document.getElementById('vc-vault-bundle');
    if (el) {
      try {
        const b = JSON.parse(el.textContent);
        const subKey = isS2 ? 'subnet2' : 'subnet1';
        if (!uniqueIdentityRegistry && b?.identityRegistries?.[subKey]) {
          uniqueIdentityRegistry = String(b.identityRegistries[subKey]).toLowerCase();
        }
        if (!sovereignCharter && b?.sovereignCharters?.[subKey]) {
          sovereignCharter = String(b.sovereignCharters[subKey]).toLowerCase();
        }
      } catch (_) {}
    }
  }

  // Fallback 2: direct on-chain `HfsRegistry.sovereignCharter()` discovery (works in headless Node CLI!)
  if ((!sovereignCharter || sovereignCharter === ZERO_ADDR) && hfsRegistry && hfsRegistry !== ZERO_ADDR) {
    try {
      const chrHex = await slxNodeRpc(rpcUrl, 'eth_call', [
        { to: hfsRegistry, data: HfsRegistryAbi.sovereignCharter() },
        'latest',
      ]);
      const chr = decodeAddrWord(chrHex);
      if (chr && chr !== ZERO_ADDR) sovereignCharter = chr.toLowerCase();
    } catch (_) {}
  }

  if (sovereignCharter && sovereignCharter !== ZERO_ADDR && (!uniqueIdentityRegistry || !corporateIdentity)) {
    try {
      const [regHex, corpHex, dirHex] = await Promise.all([
        slxNodeRpc(rpcUrl, 'eth_call', [
          { to: sovereignCharter, data: bytesToHex(selectorBytes('identityRegistry()'), true) },
          'latest',
        ]).catch(() => '0x'),
        slxNodeRpc(rpcUrl, 'eth_call', [
          { to: sovereignCharter, data: bytesToHex(selectorBytes('corporateIdentity()'), true) },
          'latest',
        ]).catch(() => '0x'),
        slxNodeRpc(rpcUrl, 'eth_call', [
          { to: sovereignCharter, data: encodeAbi('directorAt(uint64)', [['uint64', 0]]) },
          'latest',
        ]).catch(() => '0x'),
      ]);
      const rAddr = decodeAddrWord(regHex);
      const cAddr = decodeAddrWord(corpHex);
      const dAddr = decodeAddrWord(dirHex);
      if (!uniqueIdentityRegistry && rAddr && rAddr !== ZERO_ADDR) uniqueIdentityRegistry = rAddr;
      if (!corporateIdentity && cAddr && cAddr !== ZERO_ADDR) corporateIdentity = cAddr;
      if (!founderIdentity && dAddr && dAddr !== ZERO_ADDR) founderIdentity = dAddr;
    } catch (_) {}
  }

  if (
    (!hfsReplicaRegistry || hfsReplicaRegistry === ZERO_ADDR) &&
    hfsRegistry &&
    hfsRegistry !== ZERO_ADDR
  ) {
    const cacheHit = _discoveredReplicaRegCache.get(`${scopeKey}:${hfsRegistry}`);
    if (cacheHit && Date.now() - cacheHit.at < 30_000) {
      hfsReplicaRegistry = cacheHit.addr;
    } else if (rpcUrl) {
      try {
        const repHex = await slxNodeRpc(rpcUrl, 'eth_call', [
          { to: hfsRegistry, data: HfsRegistryAbi.getInstancesByType('HFS_REPLICA_REGISTRY', 0, 4) },
          'latest',
        ]);
        const page = decodeHfsInstancesSliceHex(repHex);
        const activeRep = (page.items || []).filter((it) => it.status === 1);
        const latestRep = activeRep.length ? activeRep[activeRep.length - 1].primaryAddr : '';
        hfsReplicaRegistry = latestRep ? latestRep.toLowerCase() : '';
        _discoveredReplicaRegCache.set(`${scopeKey}:${hfsRegistry}`, {
          at: Date.now(),
          addr: hfsReplicaRegistry,
        });
      } catch (_) {}
    }
  }

  return {
    manifest: safeManifest || resolvedManifest,
    hfsRegistry,
    hfsReplicaRegistry:
      /^0x[0-9a-f]{40}$/.test(hfsReplicaRegistry) && hfsReplicaRegistry !== ZERO_ADDR
        ? hfsReplicaRegistry
        : '',
    uniqueIdentityRegistry:
      /^0x[0-9a-f]{40}$/.test(uniqueIdentityRegistry) && uniqueIdentityRegistry !== ZERO_ADDR
        ? uniqueIdentityRegistry
        : '',
    sovereignCharter:
      /^0x[0-9a-f]{40}$/.test(sovereignCharter) && sovereignCharter !== ZERO_ADDR
        ? sovereignCharter
        : '',
    corporateIdentity:
      /^0x[0-9a-f]{40}$/.test(corporateIdentity) && corporateIdentity !== ZERO_ADDR
        ? corporateIdentity
        : '',
    founderIdentity:
      /^0x[0-9a-f]{40}$/.test(founderIdentity) && founderIdentity !== ZERO_ADDR
        ? founderIdentity
        : '',
  };
}

export async function checkNicknameAvailabilityOnChain(
  rpcUrl,
  rawNickname,
  { registryAddr = '', manifest = null, excludeIdentityAddr = '' } = {}
) {
  const normalized = normalizeNicknameKey(rawNickname);
  if (!normalized) {
    return {
      available: false,
      status: -1,
      normalized: '',
      ownerAddr: ZERO_ADDR,
      reservationVerifierAddr: ZERO_ADDR,
      reason: 'Enter a valid nickname (1–24 characters).',
    };
  }

  let reg = String(registryAddr || '').toLowerCase();
  if (!/^0x[0-9a-f]{40}$/.test(reg) || reg === ZERO_ADDR) {
    const ctx = await resolveSovereignRegistryContext(rpcUrl, manifest);
    reg = ctx.uniqueIdentityRegistry;
  }
  if (!reg) {
    return {
      available: true,
      status: NICKNAME_STATUS.AVAILABLE,
      normalized,
      ownerAddr: ZERO_ADDR,
      reservationVerifierAddr: ZERO_ADDR,
      registryAddr: '',
      reason: '',
    };
  }

  const rawHex = await slxNodeRpc(rpcUrl, 'eth_call', [
    { to: reg, data: UniqueIdentityRegistryAbi.checkNicknameStatus(rawNickname) },
    'latest',
  ]);
  const b = hexToBytes(rawHex || '0x');
  if (b.length < 64) {
    return {
      available: true,
      status: NICKNAME_STATUS.AVAILABLE,
      normalized,
      ownerAddr: ZERO_ADDR,
      reservationVerifierAddr: ZERO_ADDR,
      registryAddr: reg,
      reason: '',
    };
  }
  const status = Number(decodeUintWord('0x' + bytesToHex(b.slice(0, 32), false)));
  const ownerAddr = ('0x' + bytesToHex(b.slice(44, 64), false)).toLowerCase();
  const reservationVerifierAddr =
    b.length >= 96 ? ('0x' + bytesToHex(b.slice(76, 96), false)).toLowerCase() : ZERO_ADDR;
  const excl = String(excludeIdentityAddr || '').toLowerCase();

  if (status === NICKNAME_STATUS.AVAILABLE || (excl && ownerAddr === excl && status === NICKNAME_STATUS.ACTIVE_TAKEN)) {
    return {
      available: true,
      status: NICKNAME_STATUS.AVAILABLE,
      normalized,
      ownerAddr,
      reservationVerifierAddr,
      registryAddr: reg,
      reason: '',
    };
  }
  if (status === NICKNAME_STATUS.PENDING_TAKEOVER) {
    return {
      available: false,
      isPendingTakeover: true,
      status,
      normalized,
      ownerAddr,
      reservationVerifierAddr,
      registryAddr: reg,
      reason: `Nickname "@${normalized}" is a pre-deployed Identity awaiting owner takeover.`,
    };
  }
  if (status === NICKNAME_STATUS.RESERVED) {
    return {
      available: false,
      isReserved: true,
      status,
      normalized,
      ownerAddr,
      reservationVerifierAddr,
      registryAddr: reg,
      reason: `Nickname "@${normalized}" is reserved by Superlexicon governance.`,
    };
  }
  return {
    available: false,
    isTaken: true,
    status,
    normalized,
    ownerAddr,
    reservationVerifierAddr,
    registryAddr: reg,
    reason: `Nickname "@${normalized}" is already taken on-chain. Please choose a unique nickname.`,
  };
}

let _uiIdentityPromptHandler = null;

function _deriveProfileSymmetricKey(privateKeyHex, identityAddrHex) {
  const pk = hexToBytes(privateKeyHex);
  const id = hexToBytes(String(identityAddrHex || ZERO_ADDR).toLowerCase());
  return keccak256Bytes(concatBytes(utf8ToBytes('SLX_ID_PROFILE_KEY_V1'), pk, id));
}

function _keccakCtrXor(key32, nonce16, inputBytes) {
  const out = new Uint8Array(inputBytes.length);
  const blocks = Math.ceil(inputBytes.length / 32);
  for (let b = 0; b < blocks; b++) {
    const ctr = new Uint8Array(4);
    ctr[0] = (b >>> 24) & 0xff;
    ctr[1] = (b >>> 16) & 0xff;
    ctr[2] = (b >>> 8) & 0xff;
    ctr[3] = b & 0xff;
    const ks = keccak256Bytes(concatBytes(key32, nonce16, ctr));
    const off = b * 32;
    const lim = Math.min(32, inputBytes.length - off);
    for (let i = 0; i < lim; i++) {
      out[off + i] = inputBytes[off + i] ^ ks[i];
    }
  }
  return out;
}

/**
 * Deterministically seals a profile PII field (`fullName`, `billingAddress`, `shippingAddress`)
 * into an authenticated `enc1:<nonce16Hex>:<ctHex>:<mac16Hex>` string so on-chain `Identity` HFS
 * storage never exposes cleartext customer addresses on public RF mesh `WorldState`.
 */
export function sealIdentityProfileField(plainText, privateKeyHex, identityAddrHex, fieldTag = 'f') {
  const clean = String(plainText || '').trim();
  if (!clean) return '';
  const pairedMaster = identityAddrHex ? loadLocalPairedMasterSeed(identityAddrHex) : null;
  const effSecretHex = pairedMaster || privateKeyHex;
  if (!effSecretHex || !identityAddrHex) return clean;
  const key32 = _deriveProfileSymmetricKey(effSecretHex, identityAddrHex);
  const ptBytes = utf8ToBytes(clean);
  const nonceFull = keccak256Bytes(concatBytes(key32, utf8ToBytes(fieldTag), ptBytes));
  const nonce16 = nonceFull.subarray(0, 16);
  const ct = _keccakCtrXor(key32, nonce16, ptBytes);
  const macFull = keccak256Bytes(concatBytes(utf8ToBytes('SLX_ID_PROFILE_MAC_V1'), key32, nonce16, ct));
  const mac16 = macFull.subarray(0, 16);
  return `enc1:${bytesToHex(nonce16, false)}:${bytesToHex(ct, false)}:${bytesToHex(mac16, false)}`;
}

export function openIdentityProfileField(storedStr, privateKeyHex, identityAddrHex) {
  const raw = String(storedStr || '').trim();
  if (!raw) return '';
  if (!raw.startsWith('enc1:')) return raw;
  const pairedMaster = identityAddrHex ? loadLocalPairedMasterSeed(identityAddrHex) : null;
  if ((!pairedMaster && !privateKeyHex) || !identityAddrHex) return '';
  const parts = raw.split(':');
  if (parts.length !== 4) return '';
  const candidates = [];
  if (pairedMaster) candidates.push(pairedMaster);
  if (privateKeyHex && privateKeyHex !== pairedMaster) candidates.push(privateKeyHex);
  for (const candHex of candidates) {
    try {
      const key32 = _deriveProfileSymmetricKey(candHex, identityAddrHex);
      const nonce16 = hexToBytes('0x' + parts[1]);
      const ct = hexToBytes('0x' + parts[2]);
      const mac16 = hexToBytes('0x' + parts[3]);
      const expectedMac = keccak256Bytes(
        concatBytes(utf8ToBytes('SLX_ID_PROFILE_MAC_V1'), key32, nonce16, ct)
      ).subarray(0, 16);
      if (expectedMac.length !== mac16.length) continue;
      let diff = 0;
      for (let i = 0; i < 16; i++) diff |= expectedMac[i] ^ mac16[i];
      if (diff === 0) {
        return bytesToUtf8(_keccakCtrXor(key32, nonce16, ct));
      }
    } catch (_) {}
  }
  return '';
}

export function computeIdentityProfileCommitment({ fullName = '', billingAddress = '', shippingAddress = '' } = {}) {
  const fnH = keccak256Bytes(utf8ToBytes(String(fullName || '').trim()));
  const blH = keccak256Bytes(utf8ToBytes(String(billingAddress || '').trim()));
  const shH = keccak256Bytes(utf8ToBytes(String(shippingAddress || '').trim()));
  return bytesToHex(keccak256Bytes(concatBytes(fnH, blH, shH)), true);
}

export async function readOnChainIdentityProfile(rpcUrl, identityAddr, privateKeyHex = '') {
  const empty = { nickname: '', fullName: '', billingAddress: '', shippingAddress: '', version: 0 };
  if (!identityAddr || /^0x0{40}$/i.test(identityAddr)) return empty;
  const nickname = await readOnChainIdentityNickname(rpcUrl, identityAddr);
  let version = 0;
  try {
    const verHex = await slxNodeRpc(rpcUrl, 'eth_call', [
      { to: identityAddr, data: bytesToHex(selectorBytes('identityVersion()')) },
      'latest',
    ]);
    version = decodeUintWord(verHex);
  } catch (_) {}

  if (version >= 5) {
    try {
      const [fnHex, blHex, shHex] = await Promise.all([
        slxNodeRpc(rpcUrl, 'eth_call', [{ to: identityAddr, data: bytesToHex(selectorBytes('fullName()')) }, 'latest']),
        slxNodeRpc(rpcUrl, 'eth_call', [{ to: identityAddr, data: bytesToHex(selectorBytes('billingAddress()')) }, 'latest']),
        slxNodeRpc(rpcUrl, 'eth_call', [{ to: identityAddr, data: bytesToHex(selectorBytes('shippingAddress()')) }, 'latest']),
      ]);
      return {
        nickname,
        fullName: openIdentityProfileField(decodeAbiStringHex(fnHex), privateKeyHex, identityAddr),
        billingAddress: openIdentityProfileField(decodeAbiStringHex(blHex), privateKeyHex, identityAddr),
        shippingAddress: openIdentityProfileField(decodeAbiStringHex(shHex), privateKeyHex, identityAddr),
        version,
      };
    } catch (_) {}
  }

  return { ...empty, nickname, version };
}

export function registerIdentityPromptHandler(handlerFn) {
  _uiIdentityPromptHandler = handlerFn;
}

export async function readOnChainIdentityNickname(rpcUrl, identityAddr) {
  if (!identityAddr || /^0x0{40}$/i.test(identityAddr)) return '';
  try {
    const nickHex = await slxNodeRpc(rpcUrl, 'eth_call', [
      { to: identityAddr, data: bytesToHex(selectorBytes('nickname()')) },
      'latest',
    ]);
    const nick = decodeAbiStringHex(nickHex);
    if (nick) return nick;
  } catch (_) {}
  try {
    const hdlHex = await slxNodeRpc(rpcUrl, 'eth_call', [
      { to: identityAddr, data: bytesToHex(selectorBytes('handle()')) },
      'latest',
    ]);
    return decodeAbiStringHex(hdlHex);
  } catch (_) {
    return '';
  }
}

export async function readOnChainIdentityOwner(rpcUrl, identityAddr) {
  if (!identityAddr || /^0x0{40}$/i.test(identityAddr)) return '';
  try {
    const hex = await slxNodeRpc(rpcUrl, 'eth_call', [
      { to: identityAddr, data: bytesToHex(selectorBytes('owner()')) },
      'latest',
    ]);
    const owner = decodeAddrWord(hex);
    return owner === ZERO_ADDR ? '' : owner;
  } catch (_) {
    return '';
  }
}

export const SUBNET1_SANDBOX_FAUCET_ADDRESS = '0xc938c834b1c8d3ab4dd4838d64a09bfc7da25ffd';
export const SUBNET1_INST_REGISTRY_ADDRESS = '0xc3c478093771b8be813e03cae8c877fa2c063f53';
export const SUBNET1_FORBIDDEN_SLX_COMMON_LEDGER = '0xb776f199d1288693b226774ce35d8a8a1cec4d63';

export const SandboxFaucetAbi = {
  sealIdentity: (subject, freshAuthHfs = ZERO_ADDR) =>
    encodeAbi('sealIdentity(address,address)', [
      ['address', subject],
      ['address', freshAuthHfs || ZERO_ADDR],
    ]),
  claimPusd: (recipient, requestedUnits = 250_000_000n, optionalSealAuthHfs = ZERO_ADDR) =>
    encodeAbi('claimPusd(address,uint64,address)', [
      ['address', recipient],
      ['uint64', requestedUnits],
      ['address', optionalSealAuthHfs || ZERO_ADDR],
    ]),
  claimAsset: (assetLedger, recipient, requestedUnits = 500n, optionalSealAuthHfs = ZERO_ADDR) =>
    encodeAbi('claimAsset(address,address,uint64,address)', [
      ['address', assetLedger],
      ['address', recipient],
      ['uint64', requestedUnits],
      ['address', optionalSealAuthHfs || ZERO_ADDR],
    ]),
  config: () => bytesToHex(selectorBytes('config()')),
};

export function resolveSandboxFaucetAddress(manifest) {
  const explicit = String(
    manifest?.sandboxFaucet || manifest?.institutional?.sandboxFaucet || ''
  )
    .trim()
    .toLowerCase();
  if (/^0x[0-9a-f]{40}$/.test(explicit) && explicit !== ZERO_ADDR) {
    return explicit;
  }
  const instReg = String(manifest?.institutional?.registry || '')
    .trim()
    .toLowerCase();
  if (instReg === SUBNET1_INST_REGISTRY_ADDRESS) {
    return SUBNET1_SANDBOX_FAUCET_ADDRESS;
  }
  return '';
}

export async function probeInstRegistrySealState(rpcUrl, registryAddr, subjectAddr) {
  if (!registryAddr || /^0x0{40}$/i.test(registryAddr)) {
    return { registryDeployed: false, sealed: true };
  }
  const target = subjectAddr && !/^0x0{40}$/i.test(subjectAddr) ? subjectAddr : ZERO_ADDR;
  try {
    const raw = await slxNodeRpc(rpcUrl, 'eth_call', [
      { to: registryAddr, data: encodeAbi('isValidIdentity(address)', [['address', target]]) },
      'latest',
    ]);
    return { registryDeployed: true, sealed: decodeUintWord(raw) === 1 };
  } catch (err) {
    const msg = String(err?.message || err || '');
    if (/no account/i.test(msg)) {
      return { registryDeployed: false, sealed: true };
    }
    throw err;
  }
}

export async function isHfsAccountDeployedOnChain(rpcUrl, addr) {
  if (!addr || !/^0x[0-9a-f]{40}$/i.test(addr) || /^0x0{40}$/i.test(addr)) return false;
  try {
    await slxNodeRpc(rpcUrl, 'eth_call', [{ to: addr, data: '0x00000000' }, 'latest']);
    return true;
  } catch (err) {
    if (/no account/i.test(String(err?.message || err || ''))) return false;
    if (err?.isJsonRpcError) return true;
    return false;
  }
}

export async function sealIdentityViaSandboxFaucet({
  rpcUrl = getDefaultNodeWsUrl(),
  manifest = null,
  signerPrivateKey,
  subjectIdentityAddr,
  existingAuthAddr = '',
} = {}) {
  const low = String(subjectIdentityAddr || '').trim().toLowerCase();
  if (!low || low === ZERO_ADDR || !signerPrivateKey) return false;
  const [chainInfo, sovCtx] = await Promise.all([
    slxResolveSubnetChainInfo(rpcUrl),
    resolveSovereignRegistryContext(rpcUrl, manifest),
  ]);
  const resolvedManifest = sovCtx.manifest;
  const inst = resolvedManifest?.institutional;
  const authCodeHash = resolvedManifest?.codeHashes?.authorization;
  const sandboxFaucetAddr = resolveSandboxFaucetAddress(resolvedManifest);
  if (!inst?.registry || !sandboxFaucetAddr || !authCodeHash) return false;

  const probe = await probeInstRegistrySealState(rpcUrl, inst.registry, low);
  if (!probe.registryDeployed || probe.sealed) return true;

  const signerEoa = computeAddress(signerPrivateKey).toLowerCase();
  const ZERO_LB = '0x' + '00'.repeat(32);
  let nonceCursor = BigInt(
    await slxNodeRpc(rpcUrl, 'eth_getTransactionCount', [signerEoa, 'latest'])
  );
  let prevLb = ZERO_LB;
  const cleanExistingAuth = String(existingAuthAddr || '').trim().toLowerCase();
  const useExisting =
    cleanExistingAuth && (await isHfsAccountDeployedOnChain(rpcUrl, cleanExistingAuth));

  const txObjs = [];
  let authAddr = cleanExistingAuth;
  if (!useExisting) {
    authAddr = computeCreateAddress(signerEoa, nonceCursor).toLowerCase();
    const tCreate = signOrderedLexiconTx({
      privateKey: signerPrivateKey,
      nonce: nonceCursor,
      to: null,
      data: authCodeHash,
      gasLimit: 4_000_000n,
      chainId: chainInfo.u53ChainId,
      extraTargets: [authAddr],
      lowerBoundHashHex: prevLb,
    });
    txObjs.push(tCreate);
    nonceCursor += 1n;
    prevLb = tCreate.txHash;
  }

  const tSeal = signOrderedLexiconTx({
    privateKey: signerPrivateKey,
    nonce: nonceCursor,
    to: sandboxFaucetAddr,
    data: SandboxFaucetAbi.sealIdentity(low, authAddr),
    gasLimit: 8_500_000n,
    chainId: chainInfo.u53ChainId,
    extraTargets: [sandboxFaucetAddr, inst.keeperIdentity, inst.registry, authAddr, low].filter(
      Boolean
    ),
    lowerBoundHashHex: prevLb,
  });
  txObjs.push(tSeal);

  const hashes = [];
  for (const txObj of txObjs) {
    hashes.push(await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [txObj.raw]));
  }
  await waitReceiptsChecked(rpcUrl, hashes, { timeoutMs: 32_000, fallbackPollMs: 240 });
  const after = await probeInstRegistrySealState(rpcUrl, inst.registry, low);
  return after.sealed;
}

/**
 * Checks on-chain whether an `Identity` HFS contract is actually deployed & initialized at `identityAddr`
 * via a single `owner()` `eth_call`. Distinguishes `reachable: false` (transient network failure) from
 * `reachable: true, deployed: false` (`no account at 0x...` / chain reset / undeployed).
 */
export async function checkIdentityDeployedOnChain(rpcUrl, identityAddr) {
  if (!identityAddr || /^0x0{40}$/i.test(identityAddr)) {
    return { reachable: true, deployed: false, owner: '' };
  }
  try {
    const hex = await slxNodeRpc(rpcUrl, 'eth_call', [
      { to: identityAddr, data: bytesToHex(selectorBytes('owner()')) },
      'latest',
    ]);
    const owner = decodeAddrWord(hex);
    if (!owner || owner === ZERO_ADDR) {
      return { reachable: true, deployed: false, owner: '' };
    }
    return { reachable: true, deployed: true, owner };
  } catch (err) {
    if (!err?.isJsonRpcError) {
      return { reachable: false, deployed: false, owner: '' };
    }
    return { reachable: true, deployed: false, owner: '' };
  }
}

async function waitReceiptsChecked(rpcUrl, hashes, { timeoutMs = 56_000, fallbackPollMs = 240 } = {}) {
  const rcpts = await Promise.all(
    hashes.map((h) =>
      slxWaitForReceipt((m, p) => slxNodeRpc(rpcUrl, m, p), h, {
        timeoutMs,
        fallbackPollMs,
      })
    )
  );
  rcpts.forEach((r, idx) => {
    const h = hashes[idx];
    if (!r) throw new Error(`Timed out waiting for subnet block confirmation (${h.slice(0, 10)}…)`);
    if (r.status !== '0x1') {
      throw new Error(`On-chain transaction reverted (${h.slice(0, 10)}…)`);
    }
  });
  return rcpts;
}

export class SlxWalletManager {
  constructor({ privateKey = null, activeSubnet = null } = {}) {
    this.nonces = new Map();
    this.txHistory = [];
    this.listeners = new Set();
    this._pendingRegistrySeals = new Map();
    this._verifyInFlight = new Map();
    this._verifiedCache = new Map();
    this._activeSubnetContext = {
      chainUuid: String(activeSubnet?.chainUuid || '').trim(),
      rpcUrl: String(activeSubnet?.rpcUrl || '').trim(),
    };
    this.lastClearedIdentityNotice = null;
    this.keypair = privateKey
      ? { ...deriveKeypairInfo(privateKey), source: 'imported' }
      : this._loadOrCreate();
    this._receiptTrackers = new Set();
    this.txHistory = this._loadTxJournal(this.keypair.address);
    if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
      this._onSubnetChanged = (ev) => {
        const prof = ev?.detail || {};
        this.setActiveSubnetContext({
          chainUuid: prof.chainUuid || '',
          rpcUrl: prof.rpcUrl || '',
        });
      };
      window.addEventListener('slx:subnet-changed', this._onSubnetChanged);
    }
  }

  setActiveSubnetContext({ chainUuid = '', rpcUrl = '' } = {}) {
    const prevScope = this.getActiveSubnetScope();
    this._activeSubnetContext = {
      chainUuid: String(chainUuid || '').trim(),
      rpcUrl: String(rpcUrl || '').trim(),
    };
    const nextScope = this.getActiveSubnetScope();
    if (prevScope !== nextScope) {
      this._emit();
    }
    return nextScope;
  }

  getActiveSubnetScope(opts = {}) {
    if (opts && (opts.chainUuid || opts.rpcUrl)) {
      return normalizeSubnetScopeKey({
        chainUuid: opts.chainUuid || '',
        rpcUrl: opts.rpcUrl || '',
      });
    }
    if (this._activeSubnetContext.chainUuid || this._activeSubnetContext.rpcUrl) {
      return normalizeSubnetScopeKey(this._activeSubnetContext);
    }
    return normalizeSubnetScopeKey();
  }

  async awaitRegistrySeal(
    identityAddr,
    { rpcUrl = getDefaultNodeWsUrl(), manifest = null, onSealing = null } = {}
  ) {
    const low = String(identityAddr || '').toLowerCase();
    if (!low || low === '0x' + '00'.repeat(20)) return false;
    const scopeKey = normalizeSubnetScopeKey({ rpcUrl });
    const sealKey = `${scopeKey}:${low}`;

    const existingPending = this._pendingRegistrySeals.get(sealKey);
    if (existingPending) {
      await existingPending.catch(() => false);
    }

    const sovCtx = await resolveSovereignRegistryContext(rpcUrl, manifest);
    const resolvedManifest = sovCtx.manifest;
    const inst = resolvedManifest?.institutional;
    const authCodeHash = resolvedManifest?.codeHashes?.authorization;
    if (!inst?.registry) return true;

    const probe = await probeInstRegistrySealState(rpcUrl, inst.registry, low);
    if (!probe.registryDeployed || probe.sealed) {
      return true;
    }

    const chk = await checkIdentityDeployedOnChain(rpcUrl, low);
    if (!chk.reachable) {
      throw new Error(`Cannot reach subnet RPC (${rpcUrl}) to verify Identity HFS.`);
    }
    if (!chk.deployed) {
      const curRec = this.getIdentityRecord(this.keypair.address, { rpcUrl });
      if (curRec?.identityAddr && String(curRec.identityAddr).toLowerCase() === low) {
        await this.resolveVerifiedIdentity(rpcUrl, { force: true }).catch(() => null);
      }
      return false;
    }

    const sandboxFaucetAddr = resolveSandboxFaucetAddress(resolvedManifest);
    const hasKeeperCreds = Boolean(inst.keeperPriv && inst.keeperIdentity);
    if ((!hasKeeperCreds && !sandboxFaucetAddr) || !authCodeHash) {
      return false;
    }

    if (typeof onSealing === 'function') {
      try {
        onSealing(low);
      } catch (_) {}
    }

    const sealed = await this._sealIdentityInRegistryOnChain(low, {
      rpcUrl,
      manifest: resolvedManifest,
      existingAuthAddr: '',
      onProgress: onSealing,
    });
    if (!sealed) {
      throw new Error(`Failed to seal Identity HFS (${shortHex(low)}) in IdentityRegistry.`);
    }
    return true;
  }

  _sealIdentityInRegistryOnChain(
    identityAddr,
    {
      rpcUrl = getDefaultNodeWsUrl(),
      manifest = null,
      existingAuthAddr = '',
      onProgress = null,
    } = {}
  ) {
    const low = String(identityAddr || '').toLowerCase();
    const scopeKey = normalizeSubnetScopeKey({ rpcUrl });
    const sealKey = `${scopeKey}:${low}`;
    const inflight = this._pendingRegistrySeals.get(sealKey);
    if (inflight) return inflight;

    const ZERO_LB = '0x' + '00'.repeat(32);
    const sealPromise = (async () => {
      const [chainInfo, sovCtx] = await Promise.all([
        slxResolveSubnetChainInfo(rpcUrl),
        resolveSovereignRegistryContext(rpcUrl, manifest),
      ]);
      const resolvedManifest = sovCtx.manifest;
      const inst = resolvedManifest?.institutional;
      const authCodeHash = resolvedManifest?.codeHashes?.authorization;
      const sandboxFaucetAddr = resolveSandboxFaucetAddress(resolvedManifest);
      const hasKeeperCreds = Boolean(inst?.keeperPriv && inst?.keeperIdentity);
      if (!inst?.registry || (!hasKeeperCreds && !sandboxFaucetAddr) || !authCodeHash) {
        return false;
      }

      const initialProbe = await probeInstRegistrySealState(rpcUrl, inst.registry, low);
      if (!initialProbe.registryDeployed || initialProbe.sealed) {
        return true;
      }

      const checkSealed = async () => {
        const p = await probeInstRegistrySealState(rpcUrl, inst.registry, low);
        return !p.registryDeployed || p.sealed;
      };

      // Keyless on-chain SandboxFaucet sealer path (zero private keys in manifest)
      if (!hasKeeperCreds && sandboxFaucetAddr) {
        if (!this.keypair?.privateKey) return false;
        for (let attempt = 0; attempt < 3; attempt++) {
          try {
            if (attempt > 0 && (await checkSealed())) return true;
            const ok = await sealIdentityViaSandboxFaucet({
              rpcUrl,
              manifest: resolvedManifest,
              signerPrivateKey: this.keypair.privateKey,
              subjectIdentityAddr: low,
              existingAuthAddr: attempt === 0 ? existingAuthAddr : '',
            });
            if (ok) return true;
          } catch (_) {
            if (await checkSealed().catch(() => false)) return true;
          }
        }
        return await checkSealed().catch(() => false);
      }

      const regActionHash = await slxNodeRpc(rpcUrl, 'eth_call', [
        {
          to: inst.registry,
          data: encodeAbi('hashRegisterIdentity(address)', [['address', low]]),
        },
        'latest',
      ]);
      const keeperEoa = computeAddress(inst.keeperPriv);

      for (let attempt = 0; attempt < 4; attempt++) {
        try {
          if (attempt > 0 && (await checkSealed())) return true;

          const knBase = BigInt(
            await slxNodeRpc(rpcUrl, 'eth_getTransactionCount', [keeperEoa, 'latest'])
          );
          let useExistingAuth = false;
          const cleanExistingAuth = String(existingAuthAddr || '').toLowerCase();
          if (attempt === 0 && cleanExistingAuth) {
            useExistingAuth = await isHfsAccountDeployedOnChain(rpcUrl, cleanExistingAuth);
          }

          const txObjs = [];
          let nonceCursor = knBase;
          let prevLb = ZERO_LB;
          let authAddr = cleanExistingAuth;

          if (!useExistingAuth) {
            authAddr = computeCreateAddress(keeperEoa, nonceCursor).toLowerCase();
            const k0 = signOrderedLexiconTx({
              privateKey: inst.keeperPriv,
              nonce: nonceCursor,
              to: null,
              data: authCodeHash,
              gasLimit: 4_000_000n,
              chainId: chainInfo.u53ChainId,
              extraTargets: [authAddr],
              lowerBoundHashHex: prevLb,
            });
            txObjs.push(k0);
            nonceCursor += 1n;
            prevLb = k0.txHash;
          }

          const targets = [inst.keeperIdentity, inst.registry, authAddr, low];
          const k1 = signOrderedLexiconTx({
            privateKey: inst.keeperPriv,
            nonce: nonceCursor,
            to: inst.keeperIdentity,
            data: encodeAbi('initOracleAuth(address,address,address,address,bytes32,uint64)', [
              ['address', authAddr],
              ['address', inst.registry],
              ['address', inst.keeperIdentity],
              ['address', inst.registry],
              ['bytes32', regActionHash],
              ['uint64', 100],
            ]),
            gasLimit: 4_800_000n,
            chainId: chainInfo.u53ChainId,
            extraTargets: targets,
            lowerBoundHashHex: prevLb,
          });
          txObjs.push(k1);
          nonceCursor += 1n;
          prevLb = k1.txHash;

          const k2 = signOrderedLexiconTx({
            privateKey: inst.keeperPriv,
            nonce: nonceCursor,
            to: inst.keeperIdentity,
            data: encodeAbi('approveAndFinalizeAuth(address)', [['address', authAddr]]),
            gasLimit: 4_800_000n,
            chainId: chainInfo.u53ChainId,
            extraTargets: targets,
            lowerBoundHashHex: prevLb,
          });
          txObjs.push(k2);
          nonceCursor += 1n;
          prevLb = k2.txHash;

          const regInner = encodeAbi('registerIdentity(address,address)', [
            ['address', low],
            ['address', authAddr],
          ]);
          const k3 = signOrderedLexiconTx({
            privateKey: inst.keeperPriv,
            nonce: nonceCursor,
            to: inst.keeperIdentity,
            data: encodeAbi('execute(address,bytes)', [
              ['address', inst.registry],
              ['bytes', hexToBytes(regInner)],
            ]),
            gasLimit: 5_200_000n,
            chainId: chainInfo.u53ChainId,
            extraTargets: targets,
            lowerBoundHashHex: prevLb,
          });
          txObjs.push(k3);

          const kh = [];
          for (const txObj of txObjs) {
            kh.push(await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [txObj.raw]));
          }

          let stopPoll = false;
          const startedAt = Date.now();
          const sealPollPromise = (async () => {
            while (!stopPoll && Date.now() - startedAt < 22_000) {
              await new Promise((r) => setTimeout(r, 650));
              if (stopPoll) break;
              try {
                if (await checkSealed()) return true;
                if (typeof onProgress === 'function') {
                  const bnHex = await slxNodeRpc(rpcUrl, 'eth_blockNumber', []).catch(() => null);
                  const blk = bnHex ? Number(BigInt(bnHex)) : null;
                  const elapsedSec = Math.round((Date.now() - startedAt) / 1000);
                  onProgress(low, { attempt: attempt + 1, blockNumber: blk, elapsedSec });
                }
              } catch (_) {}
            }
            return false;
          })();

          try {
            await Promise.race([
              waitReceiptsChecked(rpcUrl, kh, { timeoutMs: 22_000, fallbackPollMs: 240 }),
              sealPollPromise.then((ok) => {
                if (!ok) return new Promise(() => {});
                return true;
              }),
            ]);
          } finally {
            stopPoll = true;
          }
          if (await checkSealed()) return true;
        } catch (_) {
          if (await checkSealed().catch(() => false)) return true;
        }
      }
      return await checkSealed().catch(() => false);
    })().finally(() => {
      this._pendingRegistrySeals.delete(sealKey);
    });

    this._pendingRegistrySeals.set(sealKey, sealPromise);
    return sealPromise;
  }

  /**
   * Keyless 1-block canonical PaperUSD (`PUSD`) faucet claim via the on-chain `SandboxFaucet` HFS.
   * Signed strictly by the user's own browser session keypair (`this.keypair.privateKey`) — zero
   * institutional private keys required! If the user's `Identity` HFS is not yet sealed in
   * `inst.registry`, automatically pipelines `CREATE Authorization` + `SandboxFaucet.claimPusd`
   * in the exact same block.
   */
  async claimSandboxPusd({
    identityAddr = '',
    amountUnits = 250_000_000n,
    rpcUrl = getDefaultNodeWsUrl(),
    manifest = null,
    onStatus = null,
  } = {}) {
    if (!this.keypair?.privateKey) {
      throw new Error('Wallet session keypair is not initialized.');
    }
    let targetId = String(identityAddr || '').trim().toLowerCase();
    if (!targetId || targetId === ZERO_ADDR) {
      const rec = await this.resolveVerifiedIdentity(rpcUrl);
      targetId = String(rec?.identityAddr || '').trim().toLowerCase();
    }
    if (!targetId || targetId === ZERO_ADDR) {
      throw new Error('No verified Identity HFS found to credit PaperUSD.');
    }

    const pendingSeal = this._pendingRegistrySeals.get(
      `${normalizeSubnetScopeKey({ rpcUrl })}:${targetId}`
    );
    if (pendingSeal) {
      await pendingSeal.catch(() => false);
    }

    const [chainInfo, sovCtx] = await Promise.all([
      slxResolveSubnetChainInfo(rpcUrl),
      resolveSovereignRegistryContext(rpcUrl, manifest),
    ]);
    const resolvedManifest = sovCtx.manifest;
    const inst = resolvedManifest?.institutional;
    const sandboxFaucetAddr = resolveSandboxFaucetAddress(resolvedManifest);
    if (!sandboxFaucetAddr) {
      throw new Error('On-chain SandboxFaucet HFS is not configured for this subnet.');
    }

    const fiatLedger = String(
      resolvedManifest?.canonicalPusdLedger || inst?.fiatLedger || ''
    )
      .trim()
      .toLowerCase();
    const authCodeHash = resolvedManifest?.codeHashes?.authorization;
    const probe = inst?.registry
      ? await probeInstRegistrySealState(rpcUrl, inst.registry, targetId)
      : { registryDeployed: false, sealed: true };
    const needsAutoSeal = Boolean(probe.registryDeployed && !probe.sealed);
    if (needsAutoSeal && !authCodeHash) {
      throw new Error('Missing Authorization bytecode hash to seal Identity in IdentityRegistry.');
    }

    const DEFAULT_PUSD_GRANT = 250_000_000n;
    const MAX_PER_TX = 2_500_000_000n;
    let remaining = BigInt(amountUnits ?? DEFAULT_PUSD_GRANT);
    if (remaining <= 0n) remaining = DEFAULT_PUSD_GRANT;
    const chunks = [];
    while (remaining > 0n && chunks.length < 8) {
      const step = remaining > MAX_PER_TX ? MAX_PER_TX : remaining;
      chunks.push(step);
      remaining -= step;
    }

    const myEoa = this.keypair.address;
    const myPriv = this.keypair.privateKey;
    const ZERO_LB = '0x' + '00'.repeat(32);
    let nonceCursor = BigInt(
      await slxNodeRpc(rpcUrl, 'eth_getTransactionCount', [myEoa, 'latest'])
    );
    let prevLb = ZERO_LB;
    const txObjs = [];
    let sealAuthAddr = ZERO_ADDR;

    if (needsAutoSeal) {
      if (typeof onStatus === 'function') {
        onStatus('Sealing Identity HFS & crediting PaperUSD from Subnet 1 SandboxFaucet…');
      }
      sealAuthAddr = computeCreateAddress(myEoa, nonceCursor).toLowerCase();
      const tAuth = signOrderedLexiconTx({
        privateKey: myPriv,
        nonce: nonceCursor,
        to: null,
        data: authCodeHash,
        gasLimit: 4_000_000n,
        chainId: chainInfo.u53ChainId,
        extraTargets: [sealAuthAddr],
        lowerBoundHashHex: prevLb,
      });
      txObjs.push({ signed: tAuth, label: 'instantiate(Authorization)', dataHex: authCodeHash, to: '(instantiate Authorization)' });
      nonceCursor += 1n;
      prevLb = tAuth.txHash;
    }

    for (let i = 0; i < chunks.length; i++) {
      const optAuth = i === 0 && needsAutoSeal ? sealAuthAddr : ZERO_ADDR;
      const cd = SandboxFaucetAbi.claimPusd(targetId, chunks[i], optAuth);
      const targets = [
        sandboxFaucetAddr,
        inst?.keeperIdentity,
        inst?.faucetIdentity,
        inst?.registry,
        fiatLedger,
        optAuth !== ZERO_ADDR ? optAuth : '',
        targetId,
      ].filter(Boolean);
      const tClaim = signOrderedLexiconTx({
        privateKey: myPriv,
        nonce: nonceCursor,
        to: sandboxFaucetAddr,
        data: cd,
        gasLimit: 8_500_000n,
        chainId: chainInfo.u53ChainId,
        extraTargets: targets,
        lowerBoundHashHex: prevLb,
      });
      txObjs.push({
        signed: tClaim,
        label: `claimPusd(${chunks[i]})`,
        dataHex: cd,
        to: sandboxFaucetAddr,
      });
      nonceCursor += 1n;
      prevLb = tClaim.txHash;
    }

    const txHashes = [];
    for (const item of txObjs) {
      const h = await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [item.signed.raw]);
      txHashes.push(h);
      this.recordExternalRpcTx({
        txHash: h,
        rawTx: item.signed.raw,
        from: myEoa,
        to: item.to,
        contractLabel: 'SandboxFaucet',
        fnLabel: item.label,
        dataHex: item.dataHex,
      });
    }
    await waitReceiptsChecked(rpcUrl, txHashes, { timeoutMs: 42_000, fallbackPollMs: 240 });
    return {
      identityAddr: targetId,
      txHash: txHashes[0] || '',
      txHashes,
      txCount: txHashes.length,
      sandboxFaucetAddr,
      fiatLedger,
    };
  }

  /**
   * Keyless 1-block `[SIM-BOT]` DEX demo asset claim via the on-chain `SandboxFaucet` HFS.
   * Rejects sovereign `SLX-COMMON` equity on-chain and client-side.
   */
  async claimSandboxAsset({
    assetLedger,
    identityAddr = '',
    amountUnits = 500n,
    rpcUrl = getDefaultNodeWsUrl(),
    manifest = null,
    onStatus = null,
  } = {}) {
    if (!this.keypair?.privateKey) {
      throw new Error('Wallet session keypair is not initialized.');
    }
    const cleanLedger = String(assetLedger || '').trim().toLowerCase();
    if (!cleanLedger || cleanLedger === ZERO_ADDR) {
      throw new Error('AssetLedger address is required for demo asset grant.');
    }
    if (cleanLedger === SUBNET1_FORBIDDEN_SLX_COMMON_LEDGER) {
      throw new Error('Sovereign SLX-COMMON equity cannot be minted or granted from the demo faucet.');
    }

    let targetId = String(identityAddr || '').trim().toLowerCase();
    if (!targetId || targetId === ZERO_ADDR) {
      const rec = await this.resolveVerifiedIdentity(rpcUrl);
      targetId = String(rec?.identityAddr || '').trim().toLowerCase();
    }
    if (!targetId || targetId === ZERO_ADDR) {
      throw new Error('No verified Identity HFS found to receive demo asset grant.');
    }

    const pendingSeal = this._pendingRegistrySeals.get(
      `${normalizeSubnetScopeKey({ rpcUrl })}:${targetId}`
    );
    if (pendingSeal) {
      await pendingSeal.catch(() => false);
    }

    const [chainInfo, sovCtx] = await Promise.all([
      slxResolveSubnetChainInfo(rpcUrl),
      resolveSovereignRegistryContext(rpcUrl, manifest),
    ]);
    const resolvedManifest = sovCtx.manifest;
    const inst = resolvedManifest?.institutional;
    const sandboxFaucetAddr = resolveSandboxFaucetAddress(resolvedManifest);
    if (!sandboxFaucetAddr) {
      throw new Error('On-chain SandboxFaucet HFS is not configured for this subnet.');
    }

    const authCodeHash = resolvedManifest?.codeHashes?.authorization;
    const probe = inst?.registry
      ? await probeInstRegistrySealState(rpcUrl, inst.registry, targetId)
      : { registryDeployed: false, sealed: true };
    const needsAutoSeal = Boolean(probe.registryDeployed && !probe.sealed);
    if (needsAutoSeal && !authCodeHash) {
      throw new Error('Missing Authorization bytecode hash to seal Identity in IdentityRegistry.');
    }

    const MAX_ASSET_TX = 50_000n;
    let remaining = BigInt(amountUnits ?? 500n);
    if (remaining <= 0n) remaining = 500n;
    const chunks = [];
    while (remaining > 0n && chunks.length < 5) {
      const step = remaining > MAX_ASSET_TX ? MAX_ASSET_TX : remaining;
      chunks.push(step);
      remaining -= step;
    }

    const myEoa = this.keypair.address;
    const myPriv = this.keypair.privateKey;
    const ZERO_LB = '0x' + '00'.repeat(32);
    let nonceCursor = BigInt(
      await slxNodeRpc(rpcUrl, 'eth_getTransactionCount', [myEoa, 'latest'])
    );
    let prevLb = ZERO_LB;
    const txObjs = [];
    let sealAuthAddr = ZERO_ADDR;

    if (needsAutoSeal) {
      if (typeof onStatus === 'function') {
        onStatus('Sealing Identity HFS & transferring demo asset units…');
      }
      sealAuthAddr = computeCreateAddress(myEoa, nonceCursor).toLowerCase();
      const tAuth = signOrderedLexiconTx({
        privateKey: myPriv,
        nonce: nonceCursor,
        to: null,
        data: authCodeHash,
        gasLimit: 4_000_000n,
        chainId: chainInfo.u53ChainId,
        extraTargets: [sealAuthAddr],
        lowerBoundHashHex: prevLb,
      });
      txObjs.push({ signed: tAuth, label: 'instantiate(Authorization)', dataHex: authCodeHash, to: '(instantiate Authorization)' });
      nonceCursor += 1n;
      prevLb = tAuth.txHash;
    }

    for (let i = 0; i < chunks.length; i++) {
      const optAuth = i === 0 && needsAutoSeal ? sealAuthAddr : ZERO_ADDR;
      const cd = SandboxFaucetAbi.claimAsset(cleanLedger, targetId, chunks[i], optAuth);
      const targets = [
        sandboxFaucetAddr,
        inst?.keeperIdentity,
        inst?.faucetIdentity,
        inst?.registry,
        cleanLedger,
        optAuth !== ZERO_ADDR ? optAuth : '',
        targetId,
      ].filter(Boolean);
      const tClaim = signOrderedLexiconTx({
        privateKey: myPriv,
        nonce: nonceCursor,
        to: sandboxFaucetAddr,
        data: cd,
        gasLimit: 8_500_000n,
        chainId: chainInfo.u53ChainId,
        extraTargets: targets,
        lowerBoundHashHex: prevLb,
      });
      txObjs.push({
        signed: tClaim,
        label: `claimAsset(${chunks[i]})`,
        dataHex: cd,
        to: sandboxFaucetAddr,
      });
      nonceCursor += 1n;
      prevLb = tClaim.txHash;
    }

    const txHashes = [];
    for (const item of txObjs) {
      const h = await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [item.signed.raw]);
      txHashes.push(h);
      this.recordExternalRpcTx({
        txHash: h,
        rawTx: item.signed.raw,
        from: myEoa,
        to: item.to,
        contractLabel: 'SandboxFaucet',
        fnLabel: item.label,
        dataHex: item.dataHex,
      });
    }
    await waitReceiptsChecked(rpcUrl, txHashes, { timeoutMs: 42_000, fallbackPollMs: 240 });
    return { identityAddr: targetId, assetLedger: cleanLedger, txHashes, sandboxFaucetAddr };
  }

  _loadOrCreate() {
    if (typeof localStorage !== 'undefined') {
      try {
        const raw = localStorage.getItem(STORAGE_KEY_WALLET);
        if (raw) {
          const parsed = JSON.parse(raw);
          if (parsed && parsed.privateKey) {
            return {
              ...deriveKeypairInfo(parsed.privateKey),
              source: parsed.source || 'persisted',
            };
          }
        }
      } catch (_) {}
    }
    const freshPriv = generatePrivateKeyHex();
    const info = { ...deriveKeypairInfo(freshPriv), source: 'generated' };
    this._save(info);
    return info;
  }

  _save(info) {
    if (typeof localStorage !== 'undefined') {
      try {
        localStorage.setItem(
          STORAGE_KEY_WALLET,
          JSON.stringify({ privateKey: info.privateKey, source: info.source })
        );
      } catch (_) {}
    }
  }

  _loadMultiSubnetIdentityMap() {
    if (typeof localStorage === 'undefined') {
      return this._memMultiIdentityMap || {};
    }
    try {
      const multiRaw = localStorage.getItem(STORAGE_KEY_MULTI_SUBNET_IDENTITIES);
      if (multiRaw) {
        const parsed = JSON.parse(multiRaw);
        if (parsed && typeof parsed === 'object') return parsed;
      }
      // Transparent one-time migration from legacy flat `slx_unified_identities_v1` into Subnet 1 scope
      const legacyRaw = localStorage.getItem(STORAGE_KEY_UNIFIED_IDENTITIES);
      if (legacyRaw) {
        const legacyMap = JSON.parse(legacyRaw);
        if (legacyMap && typeof legacyMap === 'object' && Object.keys(legacyMap).length > 0) {
          const migrated = { [SUBNET1_KNOWN_CHAIN_UUID]: {} };
          for (const [eoaLow, rec] of Object.entries(legacyMap)) {
            if (rec && typeof rec === 'object') {
              migrated[SUBNET1_KNOWN_CHAIN_UUID][eoaLow.toLowerCase()] = {
                ...rec,
                chainUuid: rec.chainUuid || SUBNET1_KNOWN_CHAIN_UUID,
              };
            }
          }
          localStorage.setItem(STORAGE_KEY_MULTI_SUBNET_IDENTITIES, JSON.stringify(migrated));
          return migrated;
        }
      }
    } catch (_) {}
    return {};
  }

  _saveMultiSubnetIdentityMap(multiMap) {
    this._memMultiIdentityMap = multiMap;
    if (typeof localStorage !== 'undefined') {
      try {
        localStorage.setItem(STORAGE_KEY_MULTI_SUBNET_IDENTITIES, JSON.stringify(multiMap));
      } catch (_) {}
    }
  }

  _loadIdentityMap(opts = {}) {
    const scope = this.getActiveSubnetScope(opts);
    const multiMap = this._loadMultiSubnetIdentityMap();
    return multiMap[scope] || {};
  }

  _saveIdentityMap(map, opts = {}) {
    const scope = this.getActiveSubnetScope(opts);
    const multiMap = this._loadMultiSubnetIdentityMap();
    multiMap[scope] = map || {};
    this._saveMultiSubnetIdentityMap(multiMap);
  }

  _loadPreferredNicknameMap() {
    if (typeof localStorage === 'undefined') {
      return this._memPreferredNicks || {};
    }
    try {
      const raw = localStorage.getItem(STORAGE_KEY_PREFERRED_NICKNAMES);
      return raw ? JSON.parse(raw) : {};
    } catch (_) {
      return {};
    }
  }

  _savePreferredNicknameMap(map) {
    this._memPreferredNicks = map;
    if (typeof localStorage !== 'undefined') {
      try {
        localStorage.setItem(STORAGE_KEY_PREFERRED_NICKNAMES, JSON.stringify(map));
      } catch (_) {}
    }
  }

  getPreferredNickname(eoaAddr = this.keypair.address, opts = {}) {
    const k = String(eoaAddr || '').toLowerCase();
    const rec = this.getIdentityRecord(k, opts);
    if (rec?.nickname) return rec.nickname;
    const allRecs = this.getAllSubnetIdentities(k);
    for (const otherRec of Object.values(allRecs)) {
      if (otherRec?.nickname) return otherRec.nickname;
    }
    const map = this._loadPreferredNicknameMap();
    return map[k] || '';
  }

  setPreferredNickname(nickname, eoaAddr = this.keypair.address) {
    const clean = String(nickname || '').trim().slice(0, 24);
    if (!clean) return;
    const k = String(eoaAddr || '').toLowerCase();
    const map = this._loadPreferredNicknameMap();
    map[k] = clean;
    this._savePreferredNicknameMap(map);
  }

  _hydrateIdentityRecord(raw, eoaLow, scope) {
    if (!raw) return null;
    const priv = eoaLow === this.keypair.address.toLowerCase() ? this.keypair.privateKey : '';
    const idAddr = raw.identityAddr || '';
    return {
      ...raw,
      chainUuid: raw.chainUuid || scope,
      fullName: raw.fullNameEnc
        ? openIdentityProfileField(raw.fullNameEnc, priv, idAddr)
        : String(raw.fullName || ''),
      billingAddress: raw.billingAddressEnc
        ? openIdentityProfileField(raw.billingAddressEnc, priv, idAddr)
        : String(raw.billingAddress || ''),
      shippingAddress: raw.shippingAddressEnc
        ? openIdentityProfileField(raw.shippingAddressEnc, priv, idAddr)
        : String(raw.shippingAddress || ''),
    };
  }

  getIdentityRecord(eoaAddr = this.keypair.address, opts = {}) {
    const scope = this.getActiveSubnetScope(opts);
    const multiMap = this._loadMultiSubnetIdentityMap();
    const k = String(eoaAddr || '').toLowerCase();
    const raw = multiMap[scope]?.[k];
    return this._hydrateIdentityRecord(raw, k, scope);
  }

  getAllSubnetIdentities(eoaAddr = this.keypair.address) {
    const multiMap = this._loadMultiSubnetIdentityMap();
    const k = String(eoaAddr || '').toLowerCase();
    const out = {};
    for (const [scope, subMap] of Object.entries(multiMap)) {
      const raw = subMap?.[k];
      if (raw?.identityAddr) {
        out[scope] = this._hydrateIdentityRecord(raw, k, scope);
      }
    }
    return out;
  }

  saveIdentityRecord(record, eoaAddr = this.keypair.address, opts = {}) {
    const scope = this.getActiveSubnetScope({
      chainUuid: opts?.chainUuid || record?.chainUuid || '',
      rpcUrl: opts?.rpcUrl || '',
    });
    const multiMap = this._loadMultiSubnetIdentityMap();
    if (!multiMap[scope]) multiMap[scope] = {};
    const map = multiMap[scope];
    const k = String(eoaAddr || '').toLowerCase();
    const prev = map[k] || {};
    const idAddr = record.identityAddr || prev.identityAddr || '';
    const priv = k === this.keypair.address.toLowerCase() ? this.keypair.privateKey : '';

    const fullName =
      record.fullName !== undefined
        ? String(record.fullName || '').trim()
        : prev.fullNameEnc
        ? openIdentityProfileField(prev.fullNameEnc, priv, idAddr)
        : String(prev.fullName || '');
    const billingAddress =
      record.billingAddress !== undefined
        ? String(record.billingAddress || '').trim()
        : prev.billingAddressEnc
        ? openIdentityProfileField(prev.billingAddressEnc, priv, idAddr)
        : String(prev.billingAddress || '');
    const shippingAddress =
      record.shippingAddress !== undefined
        ? String(record.shippingAddress || '').trim()
        : prev.shippingAddressEnc
        ? openIdentityProfileField(prev.shippingAddressEnc, priv, idAddr)
        : String(prev.shippingAddress || '');

    map[k] = {
      chainUuid: scope,
      identityAddr: idAddr,
      nickname: record.nickname ?? prev.nickname ?? '',
      handle: record.handle || record.nickname || prev.handle || '',
      registryAddr: record.registryAddr ?? prev.registryAddr ?? '',
      passkeyCustody: Boolean(record.passkeyCustody ?? prev.passkeyCustody ?? false),
      passkeyLabel: record.passkeyLabel ?? prev.passkeyLabel ?? undefined,
      fullNameEnc: priv && idAddr ? sealIdentityProfileField(fullName, priv, idAddr, 'name') : '',
      billingAddressEnc: priv && idAddr ? sealIdentityProfileField(billingAddress, priv, idAddr, 'bill') : '',
      shippingAddressEnc: priv && idAddr ? sealIdentityProfileField(shippingAddress, priv, idAddr, 'ship') : '',
      piiCommitment:
        fullName || billingAddress || shippingAddress
          ? computeIdentityProfileCommitment({ fullName, billingAddress, shippingAddress })
          : '',
    };
    this._saveMultiSubnetIdentityMap(multiMap);
    if (map[k].nickname) {
      this.setPreferredNickname(map[k].nickname, k);
    }
    this._verifiedCache.delete(`${k}:${scope}`);
    this.lastClearedIdentityNotice = null;
    if (idAddr && map[k].nickname) {
      _writeSharedIdentityLabel(idAddr, `${map[k].nickname} · ${truncAddr4(k)}`);
    }
    this._emit();
    return this.getIdentityRecord(k, { chainUuid: scope });
  }

  clearIdentityRecord(eoaAddr = this.keypair.address, opts = {}) {
    const scope = this.getActiveSubnetScope(opts);
    const multiMap = this._loadMultiSubnetIdentityMap();
    const k = String(eoaAddr || '').toLowerCase();
    const prev = multiMap[scope]?.[k];
    if (prev?.nickname) {
      this.setPreferredNickname(prev.nickname, k);
    }
    if (multiMap[scope]) {
      delete multiMap[scope][k];
      this._saveMultiSubnetIdentityMap(multiMap);
    }
    this._verifiedCache.delete(`${k}:${scope}`);
    this._emit();
  }

  async resolveVerifiedIdentity(
    rpcUrl = getDefaultNodeWsUrl(),
    { force = false, chainUuid = '' } = {}
  ) {
    const eoa = this.keypair.address.toLowerCase();
    const prelimScope = normalizeSubnetScopeKey({ chainUuid, rpcUrl });
    const prelimCacheKey = `${eoa}:${prelimScope}`;

    if (!force) {
      const memo = this._verifiedCache.get(prelimCacheKey);
      if (memo && Date.now() - memo.at < IDENTITY_VERIFY_TTL_MS) {
        return memo.record;
      }
    }

    const inFlightKey = `${eoa}:${String(rpcUrl || prelimScope).toLowerCase()}`;
    if (this._verifyInFlight.has(inFlightKey)) {
      return this._verifyInFlight.get(inFlightKey);
    }

    const task = (async () => {
      let resolvedChainUuid = chainUuid;
      if (!resolvedChainUuid && rpcUrl) {
        const chainInfo = await slxResolveSubnetChainInfo(rpcUrl).catch(() => null);
        if (chainInfo?.chainUuid) {
          resolvedChainUuid = chainInfo.chainUuid;
        }
      }
      const scope = normalizeSubnetScopeKey({ chainUuid: resolvedChainUuid, rpcUrl });
      const cacheKey = `${eoa}:${scope}`;

      // Upgrade any temporary `rpc:...` entry to canonical `chainUuid` once resolved
      if (prelimScope.startsWith('rpc:') && scope !== prelimScope) {
        const multiMap = this._loadMultiSubnetIdentityMap();
        if (multiMap[prelimScope]?.[eoa] && !multiMap[scope]?.[eoa]) {
          if (!multiMap[scope]) multiMap[scope] = {};
          multiMap[scope][eoa] = { ...multiMap[prelimScope][eoa], chainUuid: scope };
          delete multiMap[prelimScope][eoa];
          this._saveMultiSubnetIdentityMap(multiMap);
        }
      }

      if (!force && cacheKey !== prelimCacheKey) {
        const memo = this._verifiedCache.get(cacheKey);
        if (memo && Date.now() - memo.at < IDENTITY_VERIFY_TTL_MS) {
          return memo.record;
        }
      }

      const rec = this.getIdentityRecord(eoa, { chainUuid: scope, rpcUrl });
      if (rec && rec.identityAddr) {
        const chk = await checkIdentityDeployedOnChain(rpcUrl, rec.identityAddr);
        if (!chk.reachable) {
          // Transient RPC disconnect: do not wipe localStorage blindly while offline
          return rec;
        }
        let isActiveOwner = chk.deployed && chk.owner.toLowerCase() === eoa;
        if (chk.deployed && !isActiveOwner) {
          try {
            const devRaw = await slxNodeRpc(rpcUrl, 'eth_call', [
              { to: rec.identityAddr, data: encodeAbi('isOwnerDevice(address)', [['address', eoa]]) },
              'latest',
            ]);
            isActiveOwner = decodeUintWord(devRaw) === 1;
          } catch (_) {}
        }
        if (isActiveOwner) {
          this.lastClearedIdentityNotice = null;
          const liveProf = await readOnChainIdentityProfile(
            rpcUrl,
            rec.identityAddr,
            this.keypair.privateKey
          );
          const liveNick = liveProf.nickname || '';
          const nextFullName = liveProf.version >= 5 && liveProf.fullName ? liveProf.fullName : rec.fullName;
          const nextBilling =
            liveProf.version >= 5 && liveProf.billingAddress
              ? liveProf.billingAddress
              : rec.billingAddress;
          const nextShipping =
            liveProf.version >= 5 && liveProf.shippingAddress
              ? liveProf.shippingAddress
              : rec.shippingAddress;
          const changed =
            (liveNick && liveNick !== rec.nickname) ||
            nextFullName !== rec.fullName ||
            nextBilling !== rec.billingAddress ||
            nextShipping !== rec.shippingAddress;
          const verifiedRec = changed
            ? this.saveIdentityRecord(
                {
                  ...rec,
                  chainUuid: scope,
                  nickname: liveNick || rec.nickname,
                  fullName: nextFullName,
                  billingAddress: nextBilling,
                  shippingAddress: nextShipping,
                },
                eoa,
                { chainUuid: scope, rpcUrl }
              )
            : rec;
          this._verifiedCache.set(cacheKey, { at: Date.now(), record: verifiedRec });
          return verifiedRec;
        }

        // Cached Identity HFS is NOT deployed on THIS subnet (e.g. after subnet reset) or owner mismatched:
        // Clear ONLY this subnet's entry — NEVER wipe identities cached for other subnets!
        this.lastClearedIdentityNotice = {
          chainUuid: scope,
          identityAddr: rec.identityAddr,
          nickname: rec.nickname || '',
        };
        this.clearIdentityRecord(eoa, { chainUuid: scope, rpcUrl });
      }

      // Probe deterministic CREATE slots (`nonce = 0..3`) if this EOA already transacted on the current subnet
      // (recovers an already-deployed Identity HFS across tabs/browsers or after a cache reset!)
      try {
        const txCountHex = await slxNodeRpc(rpcUrl, 'eth_getTransactionCount', [eoa, 'latest']);
        const txCount = Number(BigInt(txCountHex || '0x0'));
        if (txCount > 0) {
          const maxProbe = Math.min(txCount, 4);
          const candidates = Array.from({ length: maxProbe }, (_, n) =>
            computeCreateAddress(eoa, BigInt(n)).toLowerCase()
          );
          const checks = await Promise.all(
            candidates.map((cand) => checkIdentityDeployedOnChain(rpcUrl, cand))
          );
          const hitIdx = checks.findIndex((c) => c.deployed && c.owner.toLowerCase() === eoa);
          if (hitIdx >= 0) {
            const foundAddr = candidates[hitIdx];
            const foundProf = await readOnChainIdentityProfile(
              rpcUrl,
              foundAddr,
              this.keypair.privateKey
            );
            const foundNick =
              foundProf.nickname ||
              this.getPreferredNickname(eoa, { chainUuid: scope, rpcUrl }) ||
              `Capt_${truncAddr4(eoa)}`;
            const recovered = this.saveIdentityRecord(
              {
                chainUuid: scope,
                identityAddr: foundAddr,
                nickname: foundNick,
                handle: foundNick,
                fullName: foundProf.fullName || '',
                billingAddress: foundProf.billingAddress || '',
                shippingAddress: foundProf.shippingAddress || '',
              },
              eoa,
              { chainUuid: scope, rpcUrl }
            );
            this._verifiedCache.set(cacheKey, { at: Date.now(), record: recovered });
            return recovered;
          }
        }

        // Also check manifest actor registry and Passkey SessionDelegate authorization for preferred handle / founderIdentity
        const sovCtx = await resolveSovereignRegistryContext(rpcUrl);
        const manifestActor = (sovCtx.manifest?.institutional?.actors || []).find(
          (a) => String(a.eoa || '').toLowerCase() === eoa && a.identityAddr
        );
        if (manifestActor?.identityAddr) {
          const mAddr = String(manifestActor.identityAddr).toLowerCase();
          const mChk = await checkIdentityDeployedOnChain(rpcUrl, mAddr);
          if (mChk.deployed && mChk.owner.toLowerCase() === eoa) {
            const mProf = await readOnChainIdentityProfile(rpcUrl, mAddr, this.keypair.privateKey);
            const mNick = mProf.nickname || manifestActor.name || `Capt_${truncAddr4(eoa)}`;
            const recovered = this.saveIdentityRecord(
              {
                chainUuid: scope,
                identityAddr: mAddr,
                nickname: mNick,
                handle: manifestActor.handle || mNick,
                fullName: mProf.fullName || '',
                billingAddress: mProf.billingAddress || '',
                shippingAddress: mProf.shippingAddress || '',
              },
              eoa,
              { chainUuid: scope, rpcUrl }
            );
            this._verifiedCache.set(cacheKey, { at: Date.now(), record: recovered });
            return recovered;
          }
        }

        // Recover Passkey-authorized `SessionDelegate` sessions (e.g. claimed sovereign/founder identities
        // or multi-device paired browsers where `owner() == self` and `isOwnerDevice(eoa) == 1`)
        const candidateAddrs = new Set();
        const prefNick = this.getPreferredNickname(eoa, { chainUuid: scope, rpcUrl });
        if (prefNick && sovCtx?.uniqueIdentityRegistry && sovCtx.uniqueIdentityRegistry !== ZERO_ADDR) {
          const cleanPref = String(prefNick).replace(/^@+/, '').trim().toLowerCase();
          if (cleanPref) {
            const resHex = await slxNodeRpc(rpcUrl, 'eth_call', [
              {
                to: sovCtx.uniqueIdentityRegistry,
                data: UniqueIdentityRegistryAbi.resolveNickname(cleanPref),
              },
              'latest',
            ]).catch(() => '0x');
            const resolvedId = decodeAddrWord(resHex);
            if (resolvedId && resolvedId !== ZERO_ADDR) {
              candidateAddrs.add(resolvedId.toLowerCase());
            }
          }
        }
        if (sovCtx?.founderIdentity && sovCtx.founderIdentity !== ZERO_ADDR) {
          candidateAddrs.add(String(sovCtx.founderIdentity).toLowerCase());
        }

        for (const candAddr of candidateAddrs) {
          const cChk = await checkIdentityDeployedOnChain(rpcUrl, candAddr);
          if (!cChk.deployed) continue;
          let authorized = cChk.owner.toLowerCase() === eoa;
          if (!authorized) {
            const devRaw = await slxNodeRpc(rpcUrl, 'eth_call', [
              { to: candAddr, data: encodeAbi('isOwnerDevice(address)', [['address', eoa]]) },
              'latest',
            ]).catch(() => '0x0');
            authorized = decodeUintWord(devRaw) === 1;
          }
          if (authorized) {
            const cProf = await readOnChainIdentityProfile(rpcUrl, candAddr, this.keypair.privateKey);
            const cNick = cProf.nickname || prefNick || `Capt_${truncAddr4(candAddr)}`;
            const recovered = this.saveIdentityRecord(
              {
                chainUuid: scope,
                identityAddr: candAddr,
                nickname: cNick,
                handle: cNick,
                fullName: cProf.fullName || '',
                billingAddress: cProf.billingAddress || '',
                shippingAddress: cProf.shippingAddress || '',
                passkeyCustody: cChk.owner.toLowerCase() === candAddr,
              },
              eoa,
              { chainUuid: scope, rpcUrl }
            );
            this._verifiedCache.set(cacheKey, { at: Date.now(), record: recovered });
            return recovered;
          }
        }
      } catch (_) {}

      this._verifiedCache.set(cacheKey, { at: Date.now(), record: null });
      return null;
    })().finally(() => {
      this._verifyInFlight.delete(inFlightKey);
    });

    this._verifyInFlight.set(inFlightKey, task);
    return task;
  }

  async deployUnifiedIdentityWithNickname(
    rawNickname,
    {
      rpcUrl = getDefaultNodeWsUrl(),
      manifest = null,
      onStatus = null,
      waitForRegistrySeal = false,
      fullName = '',
      billingAddress = '',
      shippingAddress = '',
    } = {}
  ) {
    const nickname = String(rawNickname || '').trim().slice(0, 24);
    if (!nickname) throw new Error('Please enter a nickname (1–24 characters).');
    const cleanFullName = String(fullName || '').trim().slice(0, 160);
    const cleanBilling = String(billingAddress || '').trim().slice(0, 480);
    const cleanShipping = String(shippingAddress || '').trim().slice(0, 480);
    const hasProfilePii = Boolean(cleanFullName || cleanBilling || cleanShipping);

    const emitStatus = (msg, meta = {}) => {
      if (typeof onStatus === 'function') {
        try {
          onStatus(msg, meta);
        } catch (_) {}
      }
    };

    emitStatus(`Preparing "${nickname}" Identity deployment…`, {
      pct: 14,
      sub: 'Loading subnet WASM code hashes & account nonce',
    });

    const [chainInfo, sovCtx] = await Promise.all([
      slxResolveSubnetChainInfo(rpcUrl),
      resolveSovereignRegistryContext(rpcUrl, manifest),
    ]);
    const resolvedManifest = sovCtx.manifest;
    const idCodeHash = (
      resolvedManifest?.codeHashes?.identity || IDENTITY_V11_CODE_HASH
    ).toLowerCase();
    const isV10CodeHash =
      idCodeHash === IDENTITY_V11_CODE_HASH || idCodeHash === IDENTITY_V10_CODE_HASH;
    const authCodeHash = resolvedManifest?.codeHashes?.authorization || AUTHORIZATION_V2_CODE_HASH;
    const inst = resolvedManifest?.institutional;
    const uniqueIdReg = sovCtx.uniqueIdentityRegistry;
    const isV5CodeHash = Boolean(idCodeHash);
    const subnetChainId = chainInfo.u53ChainId;

    if (uniqueIdReg) {
      const nickChk = await checkNicknameAvailabilityOnChain(rpcUrl, nickname, {
        registryAddr: uniqueIdReg,
        manifest: resolvedManifest,
      });
      if (!nickChk.available) {
        const err = new Error(nickChk.reason || `Nickname "@${nickname}" is unavailable.`);
        err.nicknameStatus = nickChk.status;
        err.isPendingTakeover = Boolean(nickChk.isPendingTakeover);
        err.pendingIdentityAddr = nickChk.ownerAddr;
        throw err;
      }
    }

    const myEoa = this.keypair.address;
    const myPriv = this.keypair.privateKey;
    const slug =
      nickname
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, '.')
        .replace(/^\.+|\.+$/g, '')
        .slice(0, 20) || 'user';
    const handle = `${slug}.${truncAddr4(myEoa)}`;

    const sandboxFaucetAddr = resolveSandboxFaucetAddress(resolvedManifest);
    let canRegisterInst = Boolean(
      inst?.registry &&
        ((inst?.keeperPriv && inst?.keeperIdentity) || sandboxFaucetAddr) &&
        authCodeHash
    );
    if (canRegisterInst && chainInfo.chainUuid !== SUBNET1_KNOWN_CHAIN_UUID) {
      const probe = await probeInstRegistrySealState(rpcUrl, inst.registry, ZERO_ADDR).catch(
        () => ({ registryDeployed: false })
      );
      canRegisterInst = Boolean(probe.registryDeployed);
    }

    // 1. Fetch user's uncontended nonce on target subnet and precompute deterministic CREATE addresses!
    const myNonce0 = BigInt(
      await slxNodeRpc(rpcUrl, 'eth_getTransactionCount', [myEoa, 'latest'])
    );
    const newIdAddr = computeCreateAddress(myEoa, myNonce0);

    emitStatus(`Signing 1-block Identity pipeline (${shortHex(newIdAddr)})…`, {
      pct: 38,
      identityAddr: newIdAddr,
      sub: `Pre-computed Identity HFS ${shortHex(newIdAddr)} • Zero-gas RLP signing`,
    });

    const ZERO_LB = '0x' + '00'.repeat(32);

    // 2. User EOA deploys Identity + initializes Nickname & Profile (+ Auth HFS) in ONE block on target subnet!
    const idInstSigned = signOrderedLexiconTx({
      privateKey: myPriv,
      nonce: myNonce0,
      to: null,
      data: idCodeHash,
      gasLimit: 4_000_000n,
      chainId: subnetChainId,
      extraTargets: [newIdAddr],
      lowerBoundHashHex: ZERO_LB,
    });

    const derivedKeys = deriveIdentityEncryptionKeys(myPriv, newIdAddr);
    const sealedFullName = cleanFullName
      ? sealIdentityProfileField(cleanFullName, myPriv, newIdAddr, 'name')
      : '';
    const sealedBilling = cleanBilling
      ? sealIdentityProfileField(cleanBilling, myPriv, newIdAddr, 'bill')
      : '';
    const sealedShipping = cleanShipping
      ? sealIdentityProfileField(cleanShipping, myPriv, newIdAddr, 'ship')
      : '';

    const inlineSandboxSeal = Boolean(canRegisterInst && !inst?.keeperPriv && sandboxFaucetAddr);
    const userRawTxs = [idInstSigned.raw];
    let prevUserTxHash = idInstSigned.txHash;
    let nextNonceOffset = 1n;
    let regAuthCreateIdx = -1;
    let dynRegAuthAddr = '';
    let initCd = '';
    let initSigned = null;
    let initTxIdx = 1;

    if (isV10CodeHash) {
      if (canRegisterInst) {
        dynRegAuthAddr = computeCreateAddress(myEoa, myNonce0 + nextNonceOffset).toLowerCase();
        const authInstSigned = signOrderedLexiconTx({
          privateKey: myPriv,
          nonce: myNonce0 + nextNonceOffset,
          to: null,
          data: authCodeHash,
          gasLimit: 4_000_000n,
          chainId: subnetChainId,
          extraTargets: [dynRegAuthAddr],
          lowerBoundHashHex: prevUserTxHash,
        });
        regAuthCreateIdx = userRawTxs.length;
        userRawTxs.push(authInstSigned.raw);
        prevUserTxHash = authInstSigned.txHash;
        nextNonceOffset += 1n;
      }

      initCd = IdentityLegalPersonAbi.initializeFullAndRegister({
        ownerOrDelegateAddr: myEoa,
        handle,
        nickname,
        secpPub64Bytes: derivedKeys.secpPub64Bytes,
        edPub32Hex: derivedKeys.edPub32Hex,
        hybridKemEkBytes:
          derivedKeys.hybridKemEk1600?.length === 1600
            ? derivedKeys.hybridKemEk1600
            : new Uint8Array(0),
        fullName: sealedFullName,
        billingAddress: sealedBilling,
        shippingAddress: sealedShipping,
        uniqueIdentityRegistryAddr: uniqueIdReg || ZERO_ADDR,
        sandboxFaucetAddr: inlineSandboxSeal ? sandboxFaucetAddr : ZERO_ADDR,
        sealAuthObjAddr: inlineSandboxSeal ? dynRegAuthAddr : ZERO_ADDR,
      });
      initSigned = signOrderedLexiconTx({
        privateKey: myPriv,
        nonce: myNonce0 + nextNonceOffset,
        to: newIdAddr,
        data: initCd,
        gasLimit: 18_000_000n,
        chainId: subnetChainId,
        extraTargets: [
          newIdAddr,
          uniqueIdReg,
          sovCtx.hfsRegistry,
          ...(inlineSandboxSeal
            ? [sandboxFaucetAddr, inst?.keeperIdentity, inst?.registry, dynRegAuthAddr]
            : []),
        ].filter(Boolean),
        lowerBoundHashHex: prevUserTxHash,
      });
      initTxIdx = userRawTxs.length;
      userRawTxs.push(initSigned.raw);
      prevUserTxHash = initSigned.txHash;
      nextNonceOffset += 1n;
    } else {
      initCd =
        isV5CodeHash && hasProfilePii
          ? encodeAbi(
              'initializeWithProfile(address,string,string,bytes,bytes32,string,string,string)',
              [
                ['address', myEoa],
                ['string', handle],
                ['string', nickname],
                ['bytes', derivedKeys.secpPub64Bytes],
                ['bytes32', derivedKeys.edPub32Hex],
                ['string', sealedFullName],
                ['string', sealedBilling],
                ['string', sealedShipping],
              ]
            )
          : encodeAbi('initializeWithKeys(address,string,string,bytes,bytes32)', [
              ['address', myEoa],
              ['string', handle],
              ['string', nickname],
              ['bytes', derivedKeys.secpPub64Bytes],
              ['bytes32', derivedKeys.edPub32Hex],
            ]);

      initSigned = signOrderedLexiconTx({
        privateKey: myPriv,
        nonce: myNonce0 + nextNonceOffset,
        to: newIdAddr,
        data: initCd,
        gasLimit: 5_200_000n,
        chainId: subnetChainId,
        extraTargets: [newIdAddr],
        lowerBoundHashHex: prevUserTxHash,
      });
      initTxIdx = userRawTxs.length;
      userRawTxs.push(initSigned.raw);
      prevUserTxHash = initSigned.txHash;
      nextNonceOffset += 1n;

      if (derivedKeys.hybridKemEk1600?.length === 1600 && idCodeHash === IDENTITY_V9_CODE_HASH) {
        const kemCd = IdentityLegalPersonAbi.setHybridKemKey(derivedKeys.hybridKemEk1600);
        const kemSigned = signOrderedLexiconTx({
          privateKey: myPriv,
          nonce: myNonce0 + nextNonceOffset,
          to: newIdAddr,
          data: kemCd,
          gasLimit: 4_500_000n,
          chainId: subnetChainId,
          extraTargets: [newIdAddr],
          lowerBoundHashHex: prevUserTxHash,
        });
        userRawTxs.push(kemSigned.raw);
        prevUserTxHash = kemSigned.txHash;
        nextNonceOffset += 1n;
      }

      if (uniqueIdReg) {
        const selfRegCd = encodeAbi('execute(address,bytes)', [
          ['address', uniqueIdReg],
          ['bytes', hexToBytes(UniqueIdentityRegistryAbi.selfRegisterIdentity())],
        ]);
        const selfRegSigned = signOrderedLexiconTx({
          privateKey: myPriv,
          nonce: myNonce0 + nextNonceOffset,
          to: newIdAddr,
          data: selfRegCd,
          gasLimit: 5_000_000n,
          chainId: subnetChainId,
          extraTargets: [newIdAddr, uniqueIdReg],
          lowerBoundHashHex: prevUserTxHash,
        });
        userRawTxs.push(selfRegSigned.raw);
        prevUserTxHash = selfRegSigned.txHash;
        nextNonceOffset += 1n;
      }

      dynRegAuthAddr = canRegisterInst
        ? computeCreateAddress(myEoa, myNonce0 + nextNonceOffset)
        : '';
      if (canRegisterInst) {
        const authInstSigned = signOrderedLexiconTx({
          privateKey: myPriv,
          nonce: myNonce0 + nextNonceOffset,
          to: null,
          data: authCodeHash,
          gasLimit: 4_000_000n,
          chainId: subnetChainId,
          extraTargets: [dynRegAuthAddr],
          lowerBoundHashHex: prevUserTxHash,
        });
        regAuthCreateIdx = userRawTxs.length;
        userRawTxs.push(authInstSigned.raw);
        prevUserTxHash = authInstSigned.txHash;
        nextNonceOffset += 1n;

        if (inlineSandboxSeal) {
          const sealInstSigned = signOrderedLexiconTx({
            privateKey: myPriv,
            nonce: myNonce0 + nextNonceOffset,
            to: sandboxFaucetAddr,
            data: SandboxFaucetAbi.sealIdentity(newIdAddr, dynRegAuthAddr),
            gasLimit: 8_500_000n,
            chainId: subnetChainId,
            extraTargets: [
              sandboxFaucetAddr,
              inst?.keeperIdentity,
              inst?.registry,
              dynRegAuthAddr,
              newIdAddr,
            ].filter(Boolean),
            lowerBoundHashHex: prevUserTxHash,
          });
          userRawTxs.push(sealInstSigned.raw);
          prevUserTxHash = sealInstSigned.txHash;
          nextNonceOffset += 1n;
        }
      }
    }

    let profileSealTxInfo = null;
    if (hasProfilePii && !isV5CodeHash) {
      const piiCommit = computeIdentityProfileCommitment({
        fullName: cleanFullName,
        billingAddress: cleanBilling,
        shippingAddress: cleanShipping,
      });
      const profAssocCd = IdentityHfsWhitelistAbi.setHfsAssociation(
        PROFILE_VAULT_HFS_SENTINEL,
        piiCommit,
        2,
        'SLX_ORDER_PROFILE_V1'
      );
      const profAssocSigned = signOrderedLexiconTx({
        privateKey: myPriv,
        nonce: myNonce0 + nextNonceOffset,
        to: newIdAddr,
        data: profAssocCd,
        gasLimit: 4_500_000n,
        chainId: subnetChainId,
        extraTargets: [newIdAddr, PROFILE_VAULT_HFS_SENTINEL],
        lowerBoundHashHex: prevUserTxHash,
      });
      userRawTxs.push(profAssocSigned.raw);
      profileSealTxInfo = { signed: profAssocSigned, dataHex: profAssocCd };
    }

    emitStatus(`Broadcasting "${nickname}" (${shortHex(newIdAddr)}) to subnet…`, {
      pct: 60,
      identityAddr: newIdAddr,
      sub: `Submitting ${userRawTxs.length} atomic zero-gas HFS transactions in 1 block round`,
    });

    const userHashes = [];
    for (const raw of userRawTxs) {
      userHashes.push(await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [raw]));
    }

    this.recordExternalRpcTx({
      txHash: userHashes[0],
      rawTx: idInstSigned.raw,
      from: myEoa,
      to: '(instantiate Identity)',
      contractLabel: 'Identity',
      fnLabel: 'instantiate',
      dataHex: idCodeHash,
    });
    this.recordExternalRpcTx({
      txHash: userHashes[initTxIdx],
      rawTx: initSigned.raw,
      from: myEoa,
      to: newIdAddr,
      contractLabel: 'Identity',
      fnLabel: isV10CodeHash
        ? `initializeFullAndRegister("${nickname}")`
        : isV5CodeHash && hasProfilePii
          ? `initializeWithProfile("${nickname}")`
          : `initializeWithNickname("${nickname}")`,
      dataHex: initCd,
    });
    if (profileSealTxInfo) {
      this.recordExternalRpcTx({
        txHash: userHashes[userHashes.length - 1],
        rawTx: profileSealTxInfo.signed.raw,
        from: myEoa,
        to: newIdAddr,
        contractLabel: 'Identity',
        fnLabel: 'sealOrderProfileCommitment()',
        dataHex: profileSealTxInfo.dataHex,
      });
    }

    emitStatus(`Confirming "${nickname}" (${shortHex(newIdAddr)}) in next block…`, {
      pct: 76,
      awaitingBlock: true,
      identityAddr: newIdAddr,
      sub: 'Awaiting single-block validator finality',
    });

    // 3. Confirm user's single-block Identity creation + nickname initialization!
    const userRcpts = await waitReceiptsChecked(rpcUrl, userHashes);
    const confirmedAddr = (userRcpts[0]?.contractAddress || newIdAddr).toLowerCase();
    const confirmedRegAuth =
      canRegisterInst && regAuthCreateIdx >= 0
        ? (userRcpts[regAuthCreateIdx]?.contractAddress || dynRegAuthAddr).toLowerCase()
        : '';

    // 4. Launch non-blocking post-commit IdentityRegistry oracle seal when using separate keeperPriv
    // (when inlineSandboxSeal is active, the Identity was already sealed atomically in Block 1 above!).
    if (canRegisterInst && confirmedRegAuth && !inlineSandboxSeal) {
      const sealPromise = this._sealIdentityInRegistryOnChain(confirmedAddr, {
        rpcUrl,
        manifest: resolvedManifest,
        existingAuthAddr: confirmedRegAuth,
      });
      sealPromise.catch(() => false);
      if (waitForRegistrySeal) {
        emitStatus(`Sealing IdentityRegistry for ${shortHex(confirmedAddr)}…`, {
          pct: 91,
          awaitingBlock: true,
          identityAddr: confirmedAddr,
        });
        const ok = await sealPromise;
        if (!ok) {
          throw new Error(`Failed to seal Identity ${shortHex(confirmedAddr)} in IdentityRegistry.`);
        }
      }
    }

    emitStatus(`✓ Identity "${nickname}" (${shortHex(confirmedAddr)}) Live!`, {
      pct: 100,
      done: true,
      identityAddr: confirmedAddr,
      sub: `Unified HFS Identity anchored to subnet ${chainInfo.chainUuid}`,
    });

    return this.saveIdentityRecord(
      {
        chainUuid: chainInfo.chainUuid,
        identityAddr: confirmedAddr,
        nickname,
        handle,
        registryAddr: uniqueIdReg || (canRegisterInst ? inst?.registry || '' : ''),
        fullName: cleanFullName,
        billingAddress: cleanBilling,
        shippingAddress: cleanShipping,
      },
      myEoa,
      { chainUuid: chainInfo.chainUuid, rpcUrl }
    );
  }

  async updateIdentityNickname(rawNickname, { rpcUrl = getDefaultNodeWsUrl() } = {}) {
    const nickname = String(rawNickname || '').trim().slice(0, 24);
    if (!nickname) throw new Error('Nickname must be 1–24 characters.');
    return this.updateIdentityProfile({ nickname }, { rpcUrl });
  }

  /**
   * Updates any combination of `nickname`, `fullName` (as per credit card), `billingAddress`,
   * and `shippingAddress` on the user's deployed `Identity` HFS at any time.
   *
   * - On ABI `v5+` `Identity` contracts, executes `setProfile(string,string,string,string)` directly
   *   with `enc1:...` authenticated client-side encryption for PII fields.
   * - On ABI `v2–v4` `Identity` contracts, updates `setNickname(string)` and seals the deterministic
   *   PII commitment `keccak256(H(name)||H(bill)||H(ship))` on-chain in the `Identity` HFS register.
   */
  async updateIdentityProfile(
    { nickname, fullName, billingAddress, shippingAddress } = {},
    { rpcUrl = getDefaultNodeWsUrl(), onStatus = null } = {}
  ) {
    const emitStatus = (msg, meta = {}) => {
      if (typeof onStatus === 'function') {
        try {
          onStatus(msg, meta);
        } catch (_) {}
      }
    };

    const rec = await this.resolveVerifiedIdentity(rpcUrl);
    const nextNick =
      nickname !== undefined
        ? String(nickname || '').trim().slice(0, 24)
        : String(rec?.nickname || '').trim().slice(0, 24);
    if (!nextNick) throw new Error('Nickname must be 1–24 characters.');

    const nextFullName =
      fullName !== undefined
        ? String(fullName || '').trim().slice(0, 160)
        : String(rec?.fullName || '').trim().slice(0, 160);
    const nextBilling =
      billingAddress !== undefined
        ? String(billingAddress || '').trim().slice(0, 480)
        : String(rec?.billingAddress || '').trim().slice(0, 480);
    const nextShipping =
      shippingAddress !== undefined
        ? String(shippingAddress || '').trim().slice(0, 480)
        : String(rec?.shippingAddress || '').trim().slice(0, 480);

    if (!rec || !rec.identityAddr) {
      return this.deployUnifiedIdentityWithNickname(nextNick, {
        rpcUrl,
        onStatus,
        fullName: nextFullName,
        billingAddress: nextBilling,
        shippingAddress: nextShipping,
      });
    }

    const myEoa = this.keypair.address;
    const myPriv = this.keypair.privateKey;
    const idAddr = rec.identityAddr.toLowerCase();

    const [chainInfo, verHex, txCntHex] = await Promise.all([
      slxResolveSubnetChainInfo(rpcUrl),
      slxNodeRpc(rpcUrl, 'eth_call', [
        { to: idAddr, data: bytesToHex(selectorBytes('identityVersion()')) },
        'latest',
      ]).catch(() => '0x0'),
      slxNodeRpc(rpcUrl, 'eth_getTransactionCount', [myEoa, 'latest']),
    ]);
    const idVersion = decodeUintWord(verHex);
    const subnetChainId = chainInfo.u53ChainId;
    const baseNonce = BigInt(txCntHex);
    const ZERO_LB = '0x' + '00'.repeat(32);

    const piiTouched =
      fullName !== undefined || billingAddress !== undefined || shippingAddress !== undefined;
    const nickChanged = normalizeNicknameKey(nextNick) !== normalizeNicknameKey(rec.nickname);
    const sovCtx = nickChanged ? await resolveSovereignRegistryContext(rpcUrl) : null;
    const uniqueIdReg = sovCtx?.uniqueIdentityRegistry || '';

    if (nickChanged && uniqueIdReg) {
      const nickChk = await checkNicknameAvailabilityOnChain(rpcUrl, nextNick, {
        registryAddr: uniqueIdReg,
        manifest: sovCtx?.manifest || null,
        excludeIdentityAddr: idAddr,
      });
      if (!nickChk.available) {
        throw new Error(nickChk.reason || `Nickname "@${nextNick}" is already taken.`);
      }
    }

    const txBatch = [];
    let nextBatchNonce = baseNonce;
    let prevBatchHash = ZERO_LB;
    if (idVersion >= 11 && nickChanged && uniqueIdReg) {
      const sealedName = nextFullName
        ? sealIdentityProfileField(nextFullName, myPriv, idAddr, 'name')
        : '';
      const sealedBill = nextBilling
        ? sealIdentityProfileField(nextBilling, myPriv, idAddr, 'bill')
        : '';
      const sealedShip = nextShipping
        ? sealIdentityProfileField(nextShipping, myPriv, idAddr, 'ship')
        : '';
      const cd = IdentityLegalPersonAbi.setProfileAndSync({
        nickname: nextNick,
        fullName: sealedName,
        billingAddress: sealedBill,
        shippingAddress: sealedShip,
        uniqueIdentityRegistryAddr: uniqueIdReg,
      });
      const signed = signOrderedLexiconTx({
        privateKey: myPriv,
        nonce: baseNonce,
        to: idAddr,
        data: cd,
        gasLimit: 7_500_000n,
        chainId: subnetChainId,
        extraTargets: [idAddr, uniqueIdReg].filter(Boolean),
        lowerBoundHashHex: ZERO_LB,
      });
      txBatch.push({ signed, fnLabel: `setProfileAndSync("${nextNick}")`, dataHex: cd });
      nextBatchNonce = baseNonce + 1n;
      prevBatchHash = signed.txHash;
    } else if (idVersion >= 5 && (piiTouched || idVersion >= 11)) {
      const sealedName = nextFullName
        ? sealIdentityProfileField(nextFullName, myPriv, idAddr, 'name')
        : '';
      const sealedBill = nextBilling
        ? sealIdentityProfileField(nextBilling, myPriv, idAddr, 'bill')
        : '';
      const sealedShip = nextShipping
        ? sealIdentityProfileField(nextShipping, myPriv, idAddr, 'ship')
        : '';
      const cd = encodeAbi('setProfile(string,string,string,string)', [
        ['string', nextNick],
        ['string', sealedName],
        ['string', sealedBill],
        ['string', sealedShip],
      ]);
      const signed = signOrderedLexiconTx({
        privateKey: myPriv,
        nonce: baseNonce,
        to: idAddr,
        data: cd,
        gasLimit: 5_000_000n,
        chainId: subnetChainId,
        extraTargets: [idAddr],
        lowerBoundHashHex: ZERO_LB,
      });
      txBatch.push({ signed, fnLabel: `setProfile("${nextNick}")`, dataHex: cd });
      nextBatchNonce = baseNonce + 1n;
      prevBatchHash = signed.txHash;
    } else {
      let curNonce = baseNonce;
      let prevHash = ZERO_LB;
      if (nickChanged || !piiTouched) {
        const cdNick = encodeAbi('setNickname(string)', [['string', nextNick]]);
        const sNick = signOrderedLexiconTx({
          privateKey: myPriv,
          nonce: curNonce,
          to: idAddr,
          data: cdNick,
          gasLimit: 4_000_000n,
          chainId: subnetChainId,
          extraTargets: [idAddr],
          lowerBoundHashHex: prevHash,
        });
        txBatch.push({ signed: sNick, fnLabel: `setNickname("${nextNick}")`, dataHex: cdNick });
        curNonce += 1n;
        prevHash = sNick.txHash;
      }
      if (piiTouched) {
        const piiCommit =
          nextFullName || nextBilling || nextShipping
            ? computeIdentityProfileCommitment({
                fullName: nextFullName,
                billingAddress: nextBilling,
                shippingAddress: nextShipping,
              })
            : ZERO_BYTES32;
        const cdAssoc = IdentityHfsWhitelistAbi.setHfsAssociation(
          PROFILE_VAULT_HFS_SENTINEL,
          piiCommit,
          2,
          'SLX_ORDER_PROFILE_V1'
        );
        const sAssoc = signOrderedLexiconTx({
          privateKey: myPriv,
          nonce: curNonce,
          to: idAddr,
          data: cdAssoc,
          gasLimit: 4_500_000n,
          chainId: subnetChainId,
          extraTargets: [idAddr, PROFILE_VAULT_HFS_SENTINEL],
          lowerBoundHashHex: prevHash,
        });
        txBatch.push({
          signed: sAssoc,
          fnLabel: 'updateOrderProfileCommitment()',
          dataHex: cdAssoc,
        });
        curNonce += 1n;
        prevHash = sAssoc.txHash;
      }
      nextBatchNonce = curNonce;
      prevBatchHash = prevHash;
    }

    if (nickChanged && uniqueIdReg && idVersion < 11) {
      const syncCd = encodeAbi('execute(address,bytes)', [
        ['address', uniqueIdReg],
        ['bytes', hexToBytes(UniqueIdentityRegistryAbi.syncMyNickname())],
      ]);
      const sSync = signOrderedLexiconTx({
        privateKey: myPriv,
        nonce: nextBatchNonce,
        to: idAddr,
        data: syncCd,
        gasLimit: 5_000_000n,
        chainId: subnetChainId,
        extraTargets: [idAddr, uniqueIdReg],
        lowerBoundHashHex: prevBatchHash,
      });
      txBatch.push({
        signed: sSync,
        fnLabel: `syncMyNickname("${nextNick}")`,
        dataHex: syncCd,
      });
    }

    if (txBatch.length) {
      emitStatus(`Updating Identity HFS profile (${shortHex(idAddr)})…`, {
        pct: 55,
        awaitingBlock: true,
        identityAddr: idAddr,
      });
      const hashes = [];
      for (const item of txBatch) {
        const h = await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [item.signed.raw]);
        hashes.push(h);
        this.recordExternalRpcTx({
          txHash: h,
          rawTx: item.signed.raw,
          from: myEoa,
          to: idAddr,
          contractLabel: 'Identity',
          fnLabel: item.fnLabel,
          dataHex: item.dataHex,
        });
      }
      await waitReceiptsChecked(rpcUrl, hashes);
      _invalidateIdentityAssocCache(idAddr, rpcUrl);
    }

    emitStatus(`✓ Identity HFS profile updated (${shortHex(idAddr)})!`, {
      pct: 100,
      done: true,
      identityAddr: idAddr,
    });

    return this.saveIdentityRecord(
      {
        ...rec,
        chainUuid: chainInfo.chainUuid,
        nickname: nextNick,
        fullName: nextFullName,
        billingAddress: nextBilling,
        shippingAddress: nextShipping,
      },
      myEoa,
      { chainUuid: chainInfo.chainUuid, rpcUrl }
    );
  }

  /**
   * 1-Block Seedless WebAuthn Passkey Onboarding (`Identity` v7+):
   *  1. Reuses the unified wallet `SessionDelegate` keypair across subnets (or generates one if absent)
   *     so deploying on Subnet B never invalidates the user's session key on Subnet A.
   *  2. Pre-computes deterministic `newIdAddr = CREATE(sessionEoa, baseNonce)` BEFORE prompting WebAuthn so
   *     `user.id` (`userHandle`) embeds `newIdAddr` in a single FaceID / TouchID / Fingerprint scan.
   *  3. Seals `60B` `AES-256-GCM(PRF, e2eeMasterKey)` immediately if `create()` returned `PRF`.
   *  4. Broadcasts `[instantiate Identity, initializeWithPasskey, ...]` in 1 block at `$0.00` gas!
   */
  async deploySeedlessPasskeyIdentity(
    rawNickname,
    {
      rpcUrl = getDefaultNodeWsUrl(),
      manifest = null,
      onStatus = null,
      waitForRegistrySeal = false,
      fullName = '',
      billingAddress = '',
      shippingAddress = '',
      attachmentMode = 'platform',
      modalityTagOverride = null,
      deviceLabelOverride = '',
      forceFreshSessionKey = false,
    } = {}
  ) {
    const nickname = String(rawNickname || '').trim().slice(0, 24);
    if (!nickname) throw new Error('Please enter a nickname (1–24 characters).');
    const cleanFullName = String(fullName || '').trim().slice(0, 160);
    const cleanBilling = String(billingAddress || '').trim().slice(0, 480);
    const cleanShipping = String(shippingAddress || '').trim().slice(0, 480);

    const emitStatus = (msg, meta = {}) => {
      if (typeof onStatus === 'function') {
        try {
          onStatus(msg, meta);
        } catch (_) {}
      }
    };

    const [chainInfo, sovCtx] = await Promise.all([
      slxResolveSubnetChainInfo(rpcUrl),
      resolveSovereignRegistryContext(rpcUrl, manifest),
    ]);
    const resolvedManifest = sovCtx.manifest;
    const idCodeHash = (
      resolvedManifest?.codeHashes?.identity || IDENTITY_V11_CODE_HASH
    ).toLowerCase();
    const isV10CodeHash =
      idCodeHash === IDENTITY_V11_CODE_HASH || idCodeHash === IDENTITY_V10_CODE_HASH;
    const authCodeHash = resolvedManifest?.codeHashes?.authorization || AUTHORIZATION_V2_CODE_HASH;
    const inst = resolvedManifest?.institutional;
    const uniqueIdReg = sovCtx.uniqueIdentityRegistry;
    const subnetChainId = chainInfo.u53ChainId;

    if (uniqueIdReg) {
      const nickChk = await checkNicknameAvailabilityOnChain(rpcUrl, nickname, {
        registryAddr: uniqueIdReg,
        manifest: resolvedManifest,
      });
      if (!nickChk.available) {
        const err = new Error(nickChk.reason || `Nickname "@${nickname}" is unavailable.`);
        err.nicknameStatus = nickChk.status;
        err.isPendingTakeover = Boolean(nickChk.isPendingTakeover);
        err.pendingIdentityAddr = nickChk.ownerAddr;
        throw err;
      }
    }

    // Reuse unified SessionDelegate EOA across subnets (never overwrite active keypair unless requested!)
    const reusingUnifiedKey = Boolean(!forceFreshSessionKey && this.keypair?.privateKey);
    const sessPriv = reusingUnifiedKey ? this.keypair.privateKey : generatePrivateKeyHex();
    const sessKp = deriveKeypairInfo(sessPriv);
    const sessEoa = sessKp.address;
    const baseNonce = BigInt(
      await slxNodeRpc(rpcUrl, 'eth_getTransactionCount', [sessEoa, 'latest'])
    );
    const newIdAddr = computeCreateAddress(sessEoa, baseNonce).toLowerCase();
    const pkSandboxFaucet = resolveSandboxFaucetAddress(resolvedManifest);
    let canRegisterInst = Boolean(
      inst?.registry &&
        ((inst?.keeperPriv && inst?.keeperIdentity) || pkSandboxFaucet) &&
        authCodeHash
    );
    if (canRegisterInst && chainInfo.chainUuid !== SUBNET1_KNOWN_CHAIN_UUID) {
      const probe = await probeInstRegistrySealState(rpcUrl, inst.registry, ZERO_ADDR).catch(
        () => ({ registryDeployed: false })
      );
      canRegisterInst = Boolean(probe.registryDeployed);
    }

    const slug =
      nickname
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, '.')
        .replace(/^\.+|\.+$/g, '')
        .slice(0, 20) || 'user';
    const handle = `${slug}.${truncAddr4(newIdAddr)}`;

    emitStatus(`Scan FaceID / Fingerprint to bind Passkey to ${shortHex(newIdAddr)}…`, {
      pct: 26,
      identityAddr: newIdAddr,
      sub:
        attachmentMode === 'cross-platform'
          ? 'Touch your external Hardware Security Key'
          : 'Waiting for native device biometric verification',
    });

    const reg = await registerBrowserPasskey({
      identityAddrHex: newIdAddr,
      handle,
      nickname,
      attachmentMode,
    });

    // Reuse existing paired E2EE Master Key if newIdAddr matches another subnet's deterministic CREATE(eoa,0), or generate fresh
    const existingPairedSeed = loadLocalPairedMasterSeed(newIdAddr);
    const e2eeMasterPrivHex = existingPairedSeed || generatePrivateKeyHex();
    const e2eeMasterBytes32 = hexToBytes(e2eeMasterPrivHex).slice(0, 32);
    saveLocalPairedMasterSeed(newIdAddr, e2eeMasterPrivHex);

    const existingMasterRec = loadLocalMasterRecoveryKey(newIdAddr);
    const masterRecoveryPrivHex =
      existingMasterRec?.masterPrivateKey || generatePrivateKeyHex();
    const masterRecoveryKp = deriveKeypairInfo(masterRecoveryPrivHex);
    saveLocalMasterRecoveryKey(newIdAddr, masterRecoveryPrivHex);
    const masterWrapped60 = await wrapE2eeMasterSeedWithMasterKey(
      e2eeMasterBytes32,
      masterRecoveryPrivHex,
      newIdAddr
    );

    let prfWrapped60 = null;
    if (reg.prfOutput32) {
      prfWrapped60 = await wrapE2eeMasterSeedWithPrf(
        e2eeMasterBytes32,
        reg.prfOutput32,
        newIdAddr,
        reg.credIdHash
      );
    }

    const effModality =
      modalityTagOverride !== null && modalityTagOverride !== undefined
        ? Number(modalityTagOverride)
        : reg.detected.modalityTag;
    const effLabel = String(deviceLabelOverride || reg.detected.label || 'Primary Passkey')
      .trim()
      .slice(0, 32);

    const passkeyDesc = packPasskeyInitDescriptor({
      pk64Bytes: reg.pk64,
      credIdHash32: reg.credIdHash,
      rpIdHash32: reg.rpIdHash,
      authFlags: reg.authFlags,
      modalityTag: effModality,
      label: effLabel,
      prfWrapped60,
    });

    const derivedKeys = deriveIdentityEncryptionKeys(e2eeMasterPrivHex, newIdAddr);
    const sealedFullName = cleanFullName
      ? sealIdentityProfileField(cleanFullName, e2eeMasterPrivHex, newIdAddr, 'name')
      : '';
    const sealedBilling = cleanBilling
      ? sealIdentityProfileField(cleanBilling, e2eeMasterPrivHex, newIdAddr, 'bill')
      : '';
    const sealedShipping = cleanShipping
      ? sealIdentityProfileField(cleanShipping, e2eeMasterPrivHex, newIdAddr, 'ship')
      : '';

    const ZERO_LB = '0x' + '00'.repeat(32);
    const idInstSigned = signOrderedLexiconTx({
      privateKey: sessPriv,
      nonce: baseNonce,
      to: null,
      data: idCodeHash,
      gasLimit: 4_500_000n,
      chainId: subnetChainId,
      extraTargets: [newIdAddr],
      lowerBoundHashHex: ZERO_LB,
    });

    const inlinePkSandboxSeal = Boolean(canRegisterInst && !inst?.keeperPriv && pkSandboxFaucet);
    const rawTxs = [idInstSigned.raw];
    let prevPkTxHash = idInstSigned.txHash;
    let pkNonceOffset = 1n;
    let pkAuthCreateIdx = -1;
    let dynPkAuthAddr = '';

    if (isV10CodeHash) {
      if (canRegisterInst) {
        dynPkAuthAddr = computeCreateAddress(sessEoa, baseNonce + pkNonceOffset).toLowerCase();
        const authInstSigned = signOrderedLexiconTx({
          privateKey: sessPriv,
          nonce: baseNonce + pkNonceOffset,
          to: null,
          data: authCodeHash,
          gasLimit: 4_000_000n,
          chainId: subnetChainId,
          extraTargets: [dynPkAuthAddr],
          lowerBoundHashHex: prevPkTxHash,
        });
        pkAuthCreateIdx = rawTxs.length;
        rawTxs.push(authInstSigned.raw);
        prevPkTxHash = authInstSigned.txHash;
        pkNonceOffset += 1n;
      }

      const initFullCd = IdentityLegalPersonAbi.initializeFullAndRegister({
        ownerOrDelegateAddr: sessEoa,
        handle,
        nickname,
        secpPub64Bytes: derivedKeys.secpPub64Bytes,
        edPub32Hex: derivedKeys.edPub32Hex,
        hybridKemEkBytes:
          derivedKeys.hybridKemEk1600?.length === 1600
            ? derivedKeys.hybridKemEk1600
            : new Uint8Array(0),
        fullName: sealedFullName,
        billingAddress: sealedBilling,
        shippingAddress: sealedShipping,
        passkeyDescBytes: passkeyDesc,
        masterAddr: masterRecoveryKp.address,
        masterWrapped60Bytes: masterWrapped60,
        uniqueIdentityRegistryAddr: uniqueIdReg || ZERO_ADDR,
        sandboxFaucetAddr: inlinePkSandboxSeal ? pkSandboxFaucet : ZERO_ADDR,
        sealAuthObjAddr: inlinePkSandboxSeal ? dynPkAuthAddr : ZERO_ADDR,
      });
      const initFullSigned = signOrderedLexiconTx({
        privateKey: sessPriv,
        nonce: baseNonce + pkNonceOffset,
        to: newIdAddr,
        data: initFullCd,
        gasLimit: 18_000_000n,
        chainId: subnetChainId,
        extraTargets: [
          newIdAddr,
          uniqueIdReg,
          sovCtx.hfsRegistry,
          ...(inlinePkSandboxSeal
            ? [pkSandboxFaucet, inst?.keeperIdentity, inst?.registry, dynPkAuthAddr]
            : []),
        ].filter(Boolean),
        lowerBoundHashHex: prevPkTxHash,
      });
      rawTxs.push(initFullSigned.raw);
      prevPkTxHash = initFullSigned.txHash;
      pkNonceOffset += 1n;
    } else {
      // Legacy v9 fallback: initialize with `owner = sessEoa`, set hybrid KEM while `sessEoa`
      // is still owner (avoiding ERR_PASSKEY_CUSTODY_LOCKED -44), then lock Passkey custody via
      // `enrollFirstPasskeyWithMaster`!
      const hasPkPii = Boolean(sealedFullName || sealedBilling || sealedShipping);
      const initLegacyCd = hasPkPii
        ? encodeAbi(
            'initializeWithProfile(address,string,string,bytes,bytes32,string,string,string)',
            [
              ['address', sessEoa],
              ['string', handle],
              ['string', nickname],
              ['bytes', derivedKeys.secpPub64Bytes],
              ['bytes32', derivedKeys.edPub32Hex],
              ['string', sealedFullName],
              ['string', sealedBilling],
              ['string', sealedShipping],
            ]
          )
        : encodeAbi('initializeWithKeys(address,string,string,bytes,bytes32)', [
            ['address', sessEoa],
            ['string', handle],
            ['string', nickname],
            ['bytes', derivedKeys.secpPub64Bytes],
            ['bytes32', derivedKeys.edPub32Hex],
          ]);

      const initSigned = signOrderedLexiconTx({
        privateKey: sessPriv,
        nonce: baseNonce + pkNonceOffset,
        to: newIdAddr,
        data: initLegacyCd,
        gasLimit: 5_200_000n,
        chainId: subnetChainId,
        extraTargets: [newIdAddr],
        lowerBoundHashHex: prevPkTxHash,
      });
      rawTxs.push(initSigned.raw);
      prevPkTxHash = initSigned.txHash;
      pkNonceOffset += 1n;

      if (derivedKeys.hybridKemEk1600?.length === 1600 && idCodeHash === IDENTITY_V9_CODE_HASH) {
        const kemSigned = signOrderedLexiconTx({
          privateKey: sessPriv,
          nonce: baseNonce + pkNonceOffset,
          to: newIdAddr,
          data: IdentityLegalPersonAbi.setHybridKemKey(derivedKeys.hybridKemEk1600),
          gasLimit: 4_500_000n,
          chainId: subnetChainId,
          extraTargets: [newIdAddr],
          lowerBoundHashHex: prevPkTxHash,
        });
        rawTxs.push(kemSigned.raw);
        prevPkTxHash = kemSigned.txHash;
        pkNonceOffset += 1n;
      }

      const enrollSigned = signOrderedLexiconTx({
        privateKey: sessPriv,
        nonce: baseNonce + pkNonceOffset,
        to: newIdAddr,
        data: IdentityPasskeyAbi.enrollFirstPasskeyWithMaster(
          passkeyDesc,
          masterRecoveryKp.address,
          masterWrapped60
        ),
        gasLimit: 5_500_000n,
        chainId: subnetChainId,
        extraTargets: [newIdAddr],
        lowerBoundHashHex: prevPkTxHash,
      });
      rawTxs.push(enrollSigned.raw);
      prevPkTxHash = enrollSigned.txHash;
      pkNonceOffset += 1n;

      if (uniqueIdReg) {
        const selfRegSigned = signOrderedLexiconTx({
          privateKey: sessPriv,
          nonce: baseNonce + pkNonceOffset,
          to: newIdAddr,
          data: encodeAbi('execute(address,bytes)', [
            ['address', uniqueIdReg],
            ['bytes', hexToBytes(UniqueIdentityRegistryAbi.selfRegisterIdentity())],
          ]),
          gasLimit: 5_000_000n,
          chainId: subnetChainId,
          extraTargets: [newIdAddr, uniqueIdReg],
          lowerBoundHashHex: prevPkTxHash,
        });
        rawTxs.push(selfRegSigned.raw);
        prevPkTxHash = selfRegSigned.txHash;
        pkNonceOffset += 1n;
      }

      dynPkAuthAddr = canRegisterInst
        ? computeCreateAddress(sessEoa, baseNonce + pkNonceOffset).toLowerCase()
        : '';
      if (canRegisterInst) {
        const authInstSigned = signOrderedLexiconTx({
          privateKey: sessPriv,
          nonce: baseNonce + pkNonceOffset,
          to: null,
          data: authCodeHash,
          gasLimit: 4_000_000n,
          chainId: subnetChainId,
          extraTargets: [dynPkAuthAddr],
          lowerBoundHashHex: prevPkTxHash,
        });
        pkAuthCreateIdx = rawTxs.length;
        rawTxs.push(authInstSigned.raw);
        prevPkTxHash = authInstSigned.txHash;
        pkNonceOffset += 1n;

        if (inlinePkSandboxSeal) {
          const pkSealSigned = signOrderedLexiconTx({
            privateKey: sessPriv,
            nonce: baseNonce + pkNonceOffset,
            to: pkSandboxFaucet,
            data: SandboxFaucetAbi.sealIdentity(newIdAddr, dynPkAuthAddr),
            gasLimit: 8_500_000n,
            chainId: subnetChainId,
            extraTargets: [
              pkSandboxFaucet,
              inst?.keeperIdentity,
              inst?.registry,
              dynPkAuthAddr,
              newIdAddr,
            ].filter(Boolean),
            lowerBoundHashHex: prevPkTxHash,
          });
          rawTxs.push(pkSealSigned.raw);
          prevPkTxHash = pkSealSigned.txHash;
          pkNonceOffset += 1n;
        }
      }
    }

    emitStatus(`Broadcasting Passkey Identity "${nickname}" (${shortHex(newIdAddr)})…`, {
      pct: 64,
      identityAddr: newIdAddr,
      sub: `${effLabel} • ${reg.detected.syncBadge} • Zero-seed hardware custody`,
    });

    const txHashes = [];
    for (const raw of rawTxs) {
      txHashes.push(await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [raw]));
    }

    emitStatus(`Confirming "${nickname}" (${shortHex(newIdAddr)}) in next block…`, {
      pct: 82,
      awaitingBlock: true,
      identityAddr: newIdAddr,
    });

    const rcpts = await waitReceiptsChecked(rpcUrl, txHashes);
    const confirmedAddr = (rcpts[0]?.contractAddress || newIdAddr).toLowerCase();
    const confirmedRegAuth =
      canRegisterInst && pkAuthCreateIdx >= 0
        ? (rcpts[pkAuthCreateIdx]?.contractAddress || dynPkAuthAddr).toLowerCase()
        : '';

    if (!reusingUnifiedKey) {
      this.importPrivateKey(sessPriv);
    }

    if (canRegisterInst && confirmedRegAuth && !inlinePkSandboxSeal) {
      const sealPromise = this._sealIdentityInRegistryOnChain(confirmedAddr, {
        rpcUrl,
        manifest: resolvedManifest,
        existingAuthAddr: confirmedRegAuth,
      });
      sealPromise.catch(() => false);
      if (waitForRegistrySeal) {
        await sealPromise;
      }
    }

    emitStatus(`✓ Passkey Identity "${nickname}" (${shortHex(confirmedAddr)}) Live!`, {
      pct: 100,
      done: true,
      identityAddr: confirmedAddr,
      sub: `Secured by ${effLabel} (${reg.detected.syncBadge})`,
    });

    return this.saveIdentityRecord(
      {
        chainUuid: chainInfo.chainUuid,
        identityAddr: confirmedAddr,
        nickname,
        handle,
        registryAddr: uniqueIdReg || (canRegisterInst ? inst?.registry || '' : ''),
        fullName: cleanFullName,
        billingAddress: cleanBilling,
        shippingAddress: cleanShipping,
        passkeyCustody: true,
        passkeyLabel: effLabel,
      },
      sessEoa,
      { chainUuid: chainInfo.chainUuid, rpcUrl }
    );
  }

  /**
   * Claims ownership of a pre-deployed `PENDING_TAKEOVER` Natural-Person `Identity` (e.g., `@mano`),
   * activates it in `IdentityRegistry`, and — if the claimed Identity is the initial Director /
   * Shareholder of an unratified `CorporateCharter` (e.g., `Superlexicon Pte. Ltd.`) — automatically
   * executes the **First Shareholder Resolution** (`activateCharter`) and activates `@superlexicon`!
   */
  async claimPreDeployedNaturalIdentity(
    rawNicknameOrAddr,
    rawTakeoverSecret,
    {
      rpcUrl = getDefaultNodeWsUrl(),
      manifest = null,
      registryAddr = '',
      charterAddr = '',
      usePasskey = false,
      attachmentMode = 'platform',
      modalityTagOverride = null,
      deviceLabelOverride = '',
      fullName = '',
      billingAddress = '',
      shippingAddress = '',
      autoRatifyCharter = true,
      onStatus = null,
    } = {}
  ) {
    const emitStatus = (msg, meta = {}) => {
      if (typeof onStatus === 'function') {
        try {
          onStatus(msg, meta);
        } catch (_) {}
      }
    };

    const { takeoverPrivHex, takeoverVerifierAddr } =
      deriveNaturalTakeoverCredentials(rawTakeoverSecret);

    const sovCtx = await resolveSovereignRegistryContext(rpcUrl, manifest);
    const resolvedManifest = sovCtx.manifest;
    const uniqueIdReg = String(registryAddr || sovCtx.uniqueIdentityRegistry || '').toLowerCase();
    const effCharterAddr = String(charterAddr || sovCtx.sovereignCharter || '').toLowerCase();
    const authCodeHash =
      resolvedManifest?.codeHashes?.authorization || AUTHORIZATION_V2_CODE_HASH;

    let targetIdAddr = String(rawNicknameOrAddr || '').trim().toLowerCase();
    if (!/^0x[0-9a-f]{40}$/.test(targetIdAddr)) {
      if (!uniqueIdReg) {
        throw new Error('Cannot resolve nickname without uniqueIdentityRegistry address.');
      }
      const resHex = await slxNodeRpc(rpcUrl, 'eth_call', [
        { to: uniqueIdReg, data: UniqueIdentityRegistryAbi.resolveNickname(rawNicknameOrAddr) },
        'latest',
      ]);
      targetIdAddr = decodeAddrWord(resHex).toLowerCase();
    }
    if (!/^0x[0-9a-f]{40}$/.test(targetIdAddr) || targetIdAddr === ZERO_ADDR) {
      throw new Error(`No pre-deployed Identity found for "${rawNicknameOrAddr}".`);
    }

    emitStatus(`Verifying pre-deployed Identity ${shortHex(targetIdAddr)}…`, {
      pct: 18,
      identityAddr: targetIdAddr,
    });

    const [chainInfo, lifeHex, verHex, nickHex, fnHex] = await Promise.all([
      slxResolveSubnetChainInfo(rpcUrl),
      slxNodeRpc(rpcUrl, 'eth_call', [
        { to: targetIdAddr, data: IdentityLegalPersonAbi.lifecycleState() },
        'latest',
      ]),
      slxNodeRpc(rpcUrl, 'eth_call', [
        { to: targetIdAddr, data: IdentityLegalPersonAbi.takeoverVerifier() },
        'latest',
      ]),
      slxNodeRpc(rpcUrl, 'eth_call', [
        { to: targetIdAddr, data: bytesToHex(selectorBytes('nickname()'), true) },
        'latest',
      ]).catch(() => '0x'),
      slxNodeRpc(rpcUrl, 'eth_call', [
        { to: targetIdAddr, data: bytesToHex(selectorBytes('fullName()'), true) },
        'latest',
      ]).catch(() => '0x'),
    ]);

    const lifecycleState = Number(decodeUintWord(lifeHex));
    if (lifecycleState !== IDENTITY_LIFECYCLE_STATE.PENDING_TAKEOVER) {
      throw new Error(
        lifecycleState === IDENTITY_LIFECYCLE_STATE.ACTIVE
          ? 'This Identity has already been claimed and activated — sign in with your Passkey instead.'
          : `Identity ${shortHex(targetIdAddr)} is not in PENDING_TAKEOVER state.`
      );
    }

    const onChainVerifier = decodeAddrWord(verHex).toLowerCase();
    if (onChainVerifier !== takeoverVerifierAddr) {
      throw new Error('Invalid takeover authorization key for this pre-deployed Identity.');
    }

    const onChainNick = decodeAbiStringHex(nickHex) || String(rawNicknameOrAddr || 'founder');
    const onChainFullName = decodeAbiStringHex(fnHex) || '';
    const subnetChainId = chainInfo.u53ChainId;

    // Reuse unified keypair across subnets so claiming on Subnet B never overwrites Subnet A's active session key!
    const reusingUnifiedKey = Boolean(this.keypair?.privateKey);
    const sessPriv = reusingUnifiedKey ? this.keypair.privateKey : generatePrivateKeyHex();
    const sessKp = deriveKeypairInfo(sessPriv);
    const sessEoa = sessKp.address;

    const existingPairedSeed = loadLocalPairedMasterSeed(targetIdAddr);
    const e2eeMasterPrivHex = existingPairedSeed || generatePrivateKeyHex();
    const e2eeMasterBytes32 = hexToBytes(e2eeMasterPrivHex).slice(0, 32);
    saveLocalPairedMasterSeed(targetIdAddr, e2eeMasterPrivHex);
    const derivedKeys = deriveIdentityEncryptionKeys(e2eeMasterPrivHex, targetIdAddr);
    const hybridKemEkBytes =
      derivedKeys.hybridKemEk1600?.length === 1600
        ? derivedKeys.hybridKemEk1600
        : new Uint8Array(0);

    let passkeyDescBytes = new Uint8Array(0);
    let masterAddr = ZERO_ADDR;
    let masterWrapped60Bytes = new Uint8Array(0);
    let passkeyLabel = '';

    if (usePasskey) {
      emitStatus(`Scan FaceID / Fingerprint to bind Passkey to @${onChainNick}…`, {
        pct: 34,
        identityAddr: targetIdAddr,
      });
      const reg = await registerBrowserPasskey({
        identityAddrHex: targetIdAddr,
        handle: onChainNick,
        nickname: onChainNick,
        attachmentMode,
      });
      const existingMasterRec = loadLocalMasterRecoveryKey(targetIdAddr);
      const masterRecoveryPrivHex =
        existingMasterRec?.masterPrivateKey || generatePrivateKeyHex();
      const masterRecoveryKp = deriveKeypairInfo(masterRecoveryPrivHex);
      saveLocalMasterRecoveryKey(targetIdAddr, masterRecoveryPrivHex);
      masterAddr = masterRecoveryKp.address;
      masterWrapped60Bytes = await wrapE2eeMasterSeedWithMasterKey(
        e2eeMasterBytes32,
        masterRecoveryPrivHex,
        targetIdAddr
      );
      let prfWrapped60 = null;
      if (reg.prfOutput32) {
        prfWrapped60 = await wrapE2eeMasterSeedWithPrf(
          e2eeMasterBytes32,
          reg.prfOutput32,
          targetIdAddr,
          reg.credIdHash
        );
      }
      const effModality =
        modalityTagOverride !== null && modalityTagOverride !== undefined
          ? Number(modalityTagOverride)
          : reg.detected.modalityTag;
      passkeyLabel = String(deviceLabelOverride || reg.detected.label || 'Founder Passkey')
        .trim()
        .slice(0, 32);
      passkeyDescBytes = packPasskeyInitDescriptor({
        pk64Bytes: reg.pk64,
        credIdHash32: reg.credIdHash,
        rpIdHash32: reg.rpIdHash,
        authFlags: reg.authFlags,
        modalityTag: effModality,
        label: passkeyLabel,
        prfWrapped60,
      });
    }

    const takeoverSig65Bytes = signNaturalPersonTakeover({
      takeoverPrivHex,
      chainUuid: chainInfo.chainUuid,
      identityAddr: targetIdAddr,
      sessionDelegateAddr: sessEoa,
      secpPub64Bytes: derivedKeys.secpPub64Bytes,
      edPub32Hex: derivedKeys.edPub32Hex,
      hybridKemEkBytes,
      passkeyDescBytes,
      masterAddr,
      masterWrapped60Bytes,
    });

    const ZERO_LB = '0x' + '00'.repeat(32);
    const effFullName = String(fullName || onChainFullName || '').trim().slice(0, 160);
    const effBilling = String(billingAddress || '').trim().slice(0, 480);
    const effShipping = String(shippingAddress || '').trim().slice(0, 480);
    const targetVerHex = await slxNodeRpc(rpcUrl, 'eth_call', [
      { to: targetIdAddr, data: bytesToHex(selectorBytes('identityVersion()'), true) },
      'latest',
    ]).catch(() => '0x0');
    const targetIdVersion = decodeUintWord(targetVerHex);

    let curNonce = BigInt(
      await slxNodeRpc(rpcUrl, 'eth_getTransactionCount', [sessEoa, 'latest'])
    );
    let prevLb = ZERO_LB;
    const claimBatch = [];

    if (targetIdVersion >= 11) {
      const oneTxClaimCd = IdentityLegalPersonAbi.claimNaturalPersonAndActivate({
        sessionDelegateAddr: sessEoa,
        secpPub64Bytes: derivedKeys.secpPub64Bytes,
        edPub32Hex: derivedKeys.edPub32Hex,
        hybridKemEkBytes,
        passkeyDescBytes,
        masterAddr,
        masterWrapped60Bytes,
        takeoverSig65Bytes,
        fullName: effFullName
          ? sealIdentityProfileField(effFullName, e2eeMasterPrivHex, targetIdAddr, 'name')
          : '',
        billingAddress: effBilling
          ? sealIdentityProfileField(effBilling, e2eeMasterPrivHex, targetIdAddr, 'bill')
          : '',
        shippingAddress: effShipping
          ? sealIdentityProfileField(effShipping, e2eeMasterPrivHex, targetIdAddr, 'ship')
          : '',
        uniqueIdentityRegistryAddr:
          uniqueIdReg && /^0x[0-9a-f]{40}$/.test(uniqueIdReg) ? uniqueIdReg : ZERO_ADDR,
        pendingCharterAddr: ZERO_ADDR,
        assocCorporateIdentityAddr: ZERO_ADDR,
      });
      const txOne = signOrderedLexiconTx({
        privateKey: sessPriv,
        nonce: curNonce,
        to: targetIdAddr,
        data: oneTxClaimCd,
        gasLimit: 12_000_000n,
        chainId: subnetChainId,
        extraTargets: [targetIdAddr, uniqueIdReg].filter(
          (x) => x && /^0x[0-9a-f]{40}$/.test(x) && x !== ZERO_ADDR
        ),
        lowerBoundHashHex: prevLb,
      });
      claimBatch.push(txOne.raw);
      curNonce += 1n;
      prevLb = txOne.txHash;
    } else {
      const claimCd = IdentityLegalPersonAbi.claimNaturalPersonOwnership({
        sessionDelegateAddr: sessEoa,
        secpPub64Bytes: derivedKeys.secpPub64Bytes,
        edPub32Hex: derivedKeys.edPub32Hex,
        hybridKemEkBytes,
        passkeyDescBytes,
        masterAddr,
        masterWrapped60Bytes,
        takeoverSig65Bytes,
      });
      const txClaim = signOrderedLexiconTx({
        privateKey: sessPriv,
        nonce: curNonce,
        to: targetIdAddr,
        data: claimCd,
        gasLimit: 6_500_000n,
        chainId: subnetChainId,
        extraTargets: [targetIdAddr],
        lowerBoundHashHex: prevLb,
      });
      claimBatch.push(txClaim.raw);
      curNonce += 1n;
      prevLb = txClaim.txHash;

      if (effFullName || effBilling || effShipping) {
        const profCd = encodeAbi('setProfile(string,string,string,string)', [
          ['string', onChainNick],
          ['string', effFullName ? sealIdentityProfileField(effFullName, e2eeMasterPrivHex, targetIdAddr, 'name') : ''],
          ['string', effBilling ? sealIdentityProfileField(effBilling, e2eeMasterPrivHex, targetIdAddr, 'bill') : ''],
          ['string', effShipping ? sealIdentityProfileField(effShipping, e2eeMasterPrivHex, targetIdAddr, 'ship') : ''],
        ]);
        const txProf = signOrderedLexiconTx({
          privateKey: sessPriv,
          nonce: curNonce,
          to: targetIdAddr,
          data: profCd,
          gasLimit: 5_000_000n,
          chainId: subnetChainId,
          extraTargets: [targetIdAddr],
          lowerBoundHashHex: prevLb,
        });
        claimBatch.push(txProf.raw);
        curNonce += 1n;
        prevLb = txProf.txHash;
      }

      if (uniqueIdReg && /^0x[0-9a-f]{40}$/.test(uniqueIdReg)) {
        const txAct = signOrderedLexiconTx({
          privateKey: sessPriv,
          nonce: curNonce,
          to: uniqueIdReg,
          data: UniqueIdentityRegistryAbi.activateClaimedIdentity(targetIdAddr),
          gasLimit: 4_500_000n,
          chainId: subnetChainId,
          extraTargets: [uniqueIdReg, targetIdAddr],
          lowerBoundHashHex: prevLb,
        });
        claimBatch.push(txAct.raw);
        curNonce += 1n;
        prevLb = txAct.txHash;
      }
    }

    emitStatus(`Claiming @${onChainNick} (${shortHex(targetIdAddr)}) & wiping takeover verifier…`, {
      pct: 58,
      awaitingBlock: true,
      identityAddr: targetIdAddr,
    });

    const claimHashes = [];
    for (const raw of claimBatch) {
      claimHashes.push(await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [raw]));
    }
    await waitReceiptsChecked(rpcUrl, claimHashes);

    if (!reusingUnifiedKey) {
      this.importPrivateKey(sessPriv);
    }

    // Non-blocking seal in legacy S1 institutional registry if configured on this subnet
    if (
      chainInfo.chainUuid === SUBNET1_KNOWN_CHAIN_UUID &&
      resolvedManifest?.institutional?.registry &&
      (resolvedManifest?.institutional?.keeperPriv || resolveSandboxFaucetAddress(resolvedManifest))
    ) {
      this._sealIdentityInRegistryOnChain(targetIdAddr, {
        rpcUrl,
        manifest: resolvedManifest,
      }).catch(() => false);
    }

    // Automatically pass the First Shareholder Resolution on an unratified Charter (e.g. Superlexicon Pte. Ltd.)!
    let ratifiedCharterAddr = '';
    let activatedCorporateIdentityAddr = '';
    if (
      autoRatifyCharter &&
      effCharterAddr &&
      /^0x[0-9a-f]{40}$/.test(effCharterAddr) &&
      effCharterAddr !== ZERO_ADDR
    ) {
      try {
        const [stHex, regHex, actHashHex, corpIdHex, vpHex] = await Promise.all([
          slxNodeRpc(rpcUrl, 'eth_call', [
            { to: effCharterAddr, data: bytesToHex(selectorBytes('state()'), true) },
            'latest',
          ]),
          slxNodeRpc(rpcUrl, 'eth_call', [
            { to: effCharterAddr, data: bytesToHex(selectorBytes('identityRegistry()'), true) },
            'latest',
          ]),
          slxNodeRpc(rpcUrl, 'eth_call', [
            { to: effCharterAddr, data: bytesToHex(selectorBytes('hashActivateCharter()'), true) },
            'latest',
          ]),
          slxNodeRpc(rpcUrl, 'eth_call', [
            { to: effCharterAddr, data: bytesToHex(selectorBytes('corporateIdentity()'), true) },
            'latest',
          ]).catch(() => '0x'),
          slxNodeRpc(rpcUrl, 'eth_call', [
            {
              to: effCharterAddr,
              data: encodeAbi('shareholderVotingPower(address)', [['address', targetIdAddr]]),
            },
            'latest',
          ]).catch(() => '0x'),
        ]);
        const chrState = Number(decodeUintWord(stHex));
        const chrReg = decodeAddrWord(regHex).toLowerCase() || uniqueIdReg;
        const corpId = decodeAddrWord(corpIdHex).toLowerCase();
        const vpBytes = hexToBytes(vpHex || '0x');
        const voterPower =
          vpBytes.length >= 32
            ? Number(decodeUintWord('0x' + bytesToHex(vpBytes.slice(0, 32), false)))
            : 0;

        if (chrState === 1 && voterPower > 0 && chrReg && authCodeHash) {
          emitStatus(
            'Passing First Shareholder Resolution to ratify CorporateCharter & activate @superlexicon…',
            { pct: 80, awaitingBlock: true, identityAddr: targetIdAddr }
          );
          const polFirst = bytesToHex(
            keccak256Bytes(utf8ToBytes('FIRST_SHAREHOLDER_RESOLUTION')),
            true
          );
          const ratifyAuthAddr = computeCreateAddress(sessEoa, curNonce).toLowerCase();
          const targets = [
            targetIdAddr,
            effCharterAddr,
            chrReg,
            ratifyAuthAddr,
            ...(corpId && corpId !== ZERO_ADDR ? [corpId] : []),
          ];
          let rLb = ZERO_LB;
          const ratifyBatch = [];

          const t0 = signOrderedLexiconTx({
            privateKey: sessPriv,
            nonce: curNonce,
            to: null,
            data: authCodeHash,
            gasLimit: 5_000_000n,
            chainId: subnetChainId,
            extraTargets: [ratifyAuthAddr],
            lowerBoundHashHex: rLb,
          });
          ratifyBatch.push(t0.raw);
          curNonce += 1n;
          rLb = t0.txHash;

          const t1 = signOrderedLexiconTx({
            privateKey: sessPriv,
            nonce: curNonce,
            to: targetIdAddr,
            data: encodeAbi('execute(address,bytes)', [
              ['address', ratifyAuthAddr],
              [
                'bytes',
                hexToBytes(
                  encodeAbi('initializeFromCharter(address,address,address,bytes32,bytes32)', [
                    ['address', chrReg],
                    ['address', effCharterAddr],
                    ['address', effCharterAddr],
                    ['bytes32', polFirst],
                    ['bytes32', actHashHex],
                  ])
                ),
              ],
            ]),
            gasLimit: 6_500_000n,
            chainId: subnetChainId,
            extraTargets: targets,
            lowerBoundHashHex: rLb,
          });
          ratifyBatch.push(t1.raw);
          curNonce += 1n;
          rLb = t1.txHash;

          const t2 = signOrderedLexiconTx({
            privateKey: sessPriv,
            nonce: curNonce,
            to: targetIdAddr,
            data: encodeAbi('execute(address,bytes)', [
              ['address', ratifyAuthAddr],
              ['bytes', hexToBytes(encodeAbi('approveAndFinalize()', []))],
            ]),
            gasLimit: 6_000_000n,
            chainId: subnetChainId,
            extraTargets: targets,
            lowerBoundHashHex: rLb,
          });
          ratifyBatch.push(t2.raw);
          curNonce += 1n;
          rLb = t2.txHash;

          const t3 = signOrderedLexiconTx({
            privateKey: sessPriv,
            nonce: curNonce,
            to: targetIdAddr,
            data: encodeAbi('execute(address,bytes)', [
              ['address', effCharterAddr],
              ['bytes', hexToBytes(encodeAbi('activateCharter(address)', [['address', ratifyAuthAddr]]))],
            ]),
            gasLimit: 7_500_000n,
            chainId: subnetChainId,
            extraTargets: targets,
            lowerBoundHashHex: rLb,
          });
          ratifyBatch.push(t3.raw);
          curNonce += 1n;
          rLb = t3.txHash;

          if (corpId && corpId !== ZERO_ADDR) {
            const t4 = signOrderedLexiconTx({
              privateKey: sessPriv,
              nonce: curNonce,
              to: chrReg,
              data: UniqueIdentityRegistryAbi.activateClaimedIdentity(corpId),
              gasLimit: 4_500_000n,
              chainId: subnetChainId,
              extraTargets: [chrReg, corpId, effCharterAddr],
              lowerBoundHashHex: rLb,
            });
            ratifyBatch.push(t4.raw);
            curNonce += 1n;
            rLb = t4.txHash;
          }

          const ratifyHashes = [];
          for (const raw of ratifyBatch) {
            ratifyHashes.push(await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [raw]));
          }
          await waitReceiptsChecked(rpcUrl, ratifyHashes);
          ratifiedCharterAddr = effCharterAddr;
          activatedCorporateIdentityAddr = corpId && corpId !== ZERO_ADDR ? corpId : '';
        }
      } catch (ratifyErr) {
        console.warn('[claimPreDeployedNaturalIdentity] Charter ratification warning:', ratifyErr);
      }
    }

    const saved = this.saveIdentityRecord(
      {
        chainUuid: chainInfo.chainUuid,
        identityAddr: targetIdAddr,
        nickname: onChainNick,
        handle: onChainNick,
        registryAddr: uniqueIdReg || resolvedManifest?.institutional?.registry || '',
        fullName: effFullName,
        billingAddress: effBilling,
        shippingAddress: effShipping,
        passkeyCustody: Boolean(usePasskey),
        passkeyLabel: passkeyLabel || undefined,
      },
      sessEoa,
      { chainUuid: chainInfo.chainUuid, rpcUrl }
    );

    // Automatically seal Sovereign DiligenceVault Admin keys (`claimBootstrapAdmin`) when the
    // claimed Identity is an active Charter Director/Officer and the one-time bootstrap slot is unclaimed!
    let boundDiligenceVaultAddr = '';
    if (rawTakeoverSecret) {
      try {
        const { DiligenceVaultClient } = await import('./diligence-vault.js');
        const dvClient = new DiligenceVaultClient({
          rpcUrl,
          vaultAddr: String(resolvedManifest?.diligenceVault || '').toLowerCase(),
          hfsRegistryAddr: String(resolvedManifest?.hfsRegistry || '').toLowerCase(),
        });
        const dvState = await dvClient.inspectViewerAndAdminState(this);
        if (dvState && dvState.isViewerAdmin && !dvState.bootClaimed && !dvState.unwrappedSlidesCek32) {
          emitStatus('Sealing Data Room Admin keys via ML-KEM-1024 + X25519…', {
            pct: 94,
            identityAddr: targetIdAddr,
          });
          await dvClient.claimBootstrapAdmin(this, rawTakeoverSecret);
          boundDiligenceVaultAddr = dvState.vaultAddr || '';
        }
      } catch (dvErr) {
        console.warn('[claimPreDeployedNaturalIdentity] DiligenceVault auto-bind skipped:', dvErr?.message || dvErr);
      }
    }

    emitStatus(
      boundDiligenceVaultAddr
        ? `✓ Claimed @${onChainNick}, Ratified Charter & Sealed Data Room Keys!`
        : ratifiedCharterAddr
          ? `✓ Claimed @${onChainNick} & Ratified CorporateCharter!`
          : `✓ Claimed & Activated @${onChainNick} (${shortHex(targetIdAddr)})!`,
      { pct: 100, done: true, identityAddr: targetIdAddr }
    );

    return {
      ...saved,
      ratifiedCharterAddr,
      activatedCorporateIdentityAddr,
      boundDiligenceVaultAddr,
    };
  }

  /**
   * Universal All-or-Nothing Multi-HFS Execution Gateway (`Identity` v11+ & `CorporateCharter` v7+):
   *
   * Automatically routes through the signed-in human user's `Persona` (`NATURAL_PERSON` `Identity` HFS)
   * across all custody topologies:
   *  1. **Personal Action (`1-hop`)**:
   *     `Session EOA -> Persona.executeBatch(calls)` (or `executeBatchAndAssociate` when `associations`
   *     are supplied). On pre-v11 legacy Personas (`v9`/`v10`), transparently falls back to a 1-block
   *     `lowerBoundHashHex`-chained transaction pipeline.
   *  2. **Corporate Action (`2-hop via CorporateCharter`)**:
   *     `Session EOA -> Director/Officer Persona -> CorporateCharter.executeBatchAsCorporateIdentity(calls, authObjOrZero) -> Corporate Identity -> Target HFSes`
   *     (supporting both passed Board/Shareholder Resolution `authObjAddr` and `ZERO_ADDR` 1-of-1 quorum
   *     or routine executive actions, with automatic legacy fallback for pre-v7 Charters).
   *  3. **Sub-Identity Action (`2-hop Parent Persona -> Child Identity`)**:
   *     `Session EOA -> Parent Persona -> Child Identity.executeBatch(calls) -> Target HFSes`.
   *  4. **Optional Pre-Computed `CREATE` Prefix (`prependCreateTxs` or `buildCalls(createdAddrs)`)**:
   *     Fetches `eth_getTransactionCount` ONCE, computes deterministic `CREATE(eoa, nonce + i)` addresses,
   *     passes `createdAddrs` into `calls` (if `calls` is a builder function `(createdAddrs) => [...]`),
   *     and broadcasts `[CREATE_0, ..., CREATE_{K-1}, executeBatch(...)]` in **1 single block**!
   */
  async executeIdentityBatch(
    callsOrBuilder,
    {
      rpcUrl = getDefaultNodeWsUrl(),
      identityAddr = '',
      directorIdentityAddr = '',
      corporateCharterAddr = '',
      corporateIdentityAddr = '',
      authObjAddr = ZERO_ADDR,
      associations = [],
      prependCreateTxs = [],
      extraTargets = [],
      gasLimit = 0n,
      appName = 'SuperLexicon HFS',
      appId = '',
      appTitle = '',
      contractLabel = 'Identity',
      fnLabel = '',
      promptIfMissing = false,
    } = {}
  ) {
    let myRec = await this.resolveVerifiedIdentity(rpcUrl);
    if (!myRec?.identityAddr && promptIfMissing) {
      myRec = await this.ensureIdentityWithPrompt({ rpcUrl, appName });
    }
    if (!myRec?.identityAddr) {
      myRec = this.getIdentityRecord(this.keypair.address, { rpcUrl });
    }
    const explicitPersona = String(
      directorIdentityAddr ||
        (!corporateCharterAddr && !corporateIdentityAddr ? identityAddr : '') ||
        ''
    )
      .trim()
      .toLowerCase();
    if (!myRec?.identityAddr && !explicitPersona) {
      throw new Error('Sign in or deploy a Persona Identity on this subnet first.');
    }

    const personaId = (myRec?.identityAddr || explicitPersona).toLowerCase();
    const myEoa = this.keypair.address.toLowerCase();
    const myPriv = this.keypair.privateKey;

    let effCharter = String(corporateCharterAddr || '').trim().toLowerCase();
    let effCorpId = String(corporateIdentityAddr || '').trim().toLowerCase();
    let actingId = String(identityAddr || '').trim().toLowerCase() || personaId;

    // Auto-detect if `actingId` or `effCorpId` is a `BODY_CORPORATE` Identity governed by a `CorporateCharter`
    const probeCorpTarget =
      effCorpId && effCorpId !== ZERO_ADDR
        ? effCorpId
        : actingId !== personaId
          ? actingId
          : '';
    if (probeCorpTarget && (!effCharter || effCharter === ZERO_ADDR)) {
      const [ptHex, chrHex] = await Promise.all([
        slxNodeRpc(rpcUrl, 'eth_call', [
          { to: probeCorpTarget, data: IdentityLegalPersonAbi.personType() },
          'latest',
        ]).catch(() => '0x0'),
        slxNodeRpc(rpcUrl, 'eth_call', [
          { to: probeCorpTarget, data: IdentityLegalPersonAbi.corporateCharter() },
          'latest',
        ]).catch(() => '0x0'),
      ]);
      if (decodeUintWord(ptHex) === PERSON_TYPE.CORPORATE) {
        const detectedChr = decodeAddrWord(chrHex).toLowerCase();
        if (detectedChr && detectedChr !== ZERO_ADDR) {
          effCharter = detectedChr;
          effCorpId = probeCorpTarget;
        }
      }
    }

    const [chainInfo, { version: personaVer }, nonceHex] = await Promise.all([
      slxResolveSubnetChainInfo(rpcUrl),
      resolveIdentityWhitelistTarget(rpcUrl, personaId),
      slxNodeRpc(rpcUrl, 'eth_getTransactionCount', [myEoa, 'latest']),
    ]);
    let curNonce = BigInt(nonceHex);
    const ZERO_LB = '0x' + '00'.repeat(32);
    let prevLb = ZERO_LB;
    const txQueue = [];
    const createdAddrs = [];

    for (let i = 0; i < (prependCreateTxs || []).length; i++) {
      const cSpec = prependCreateTxs[i];
      const codeHashHex = String(
        typeof cSpec === 'string' ? cSpec : cSpec?.codeHash || cSpec?.data || ''
      )
        .trim()
        .toLowerCase();
      if (!/^0x[0-9a-f]{64}$/.test(codeHashHex)) {
        throw new Error(`Invalid CREATE codeHash at prependCreateTxs[${i}]: "${codeHashHex}"`);
      }
      const predAddr = computeCreateAddress(myEoa, curNonce).toLowerCase();
      createdAddrs.push(predAddr);
      const cTargets = Array.from(
        new Set(
          [predAddr, ...(cSpec?.extraTargets || [])]
            .map((a) => String(a || '').trim().toLowerCase())
            .filter((a) => /^0x[0-9a-f]{40}$/.test(a) && a !== ZERO_ADDR)
        )
      );
      const signedCreate = signOrderedLexiconTx({
        privateKey: myPriv,
        nonce: curNonce,
        to: null,
        data: codeHashHex,
        gasLimit: BigInt(cSpec?.gasLimit || 4_800_000n),
        chainId: chainInfo.u53ChainId,
        extraTargets: cTargets,
        lowerBoundHashHex: prevLb,
      });
      txQueue.push({
        signed: signedCreate,
        to: '(instantiate HFS)',
        contractLabel: cSpec?.contractLabel || contractLabel || 'HFS',
        fnLabel: cSpec?.fnLabel || cSpec?.label || `instantiate(${shortHex(predAddr)})`,
        dataHex: codeHashHex,
      });
      curNonce += 1n;
      prevLb = signedCreate.txHash;
    }

    const rawCalls =
      typeof callsOrBuilder === 'function' ? await callsOrBuilder(createdAddrs) : callsOrBuilder;
    const normCalls = (rawCalls || []).map((c, idx) => {
      const target = String(Array.isArray(c) ? c[0] : c?.target || c?.to || '')
        .trim()
        .toLowerCase();
      const d = Array.isArray(c) ? c[1] : c?.data ?? c?.calldata;
      if (!/^0x[0-9a-f]{40}$/.test(target) || target === ZERO_ADDR) {
        throw new Error(`Invalid target in executeIdentityBatch[${idx}]: "${target}"`);
      }
      const dataBytes = d instanceof Uint8Array ? d : hexToBytes(d || '0x');
      return {
        target,
        dataBytes,
        dataHex: bytesToHex(dataBytes, true),
        extraTargets: Array.isArray(c?.extraTargets) ? c.extraTargets : [],
        fnLabel: c?.fnLabel || c?.label || '',
      };
    });

    const resolvedAssocs =
      typeof associations === 'function' ? await associations(createdAddrs) : associations;
    const validAssocs = (resolvedAssocs || []).filter(
      (e) =>
        e &&
        /^0x[0-9a-f]{40}$/i.test(String(e.hfsAddr || '')) &&
        String(e.hfsAddr).toLowerCase() !== ZERO_ADDR
    );

    if (normCalls.length === 0 && validAssocs.length === 0 && txQueue.length === 0) {
      return {
        txHash: '',
        txHashes: [],
        receipts: [],
        createdAddrs,
        createdAddresses: createdAddrs,
      };
    }

    const collectTargets = (...lists) =>
      Array.from(
        new Set(
          lists
            .flat(3)
            .map((a) => String(a || '').trim().toLowerCase())
            .filter((a) => /^0x[0-9a-f]{40}$/.test(a) && a !== ZERO_ADDR)
        )
      );

    const effAuth =
      authObjAddr && /^0x[0-9a-f]{40}$/i.test(String(authObjAddr))
        ? String(authObjAddr).toLowerCase()
        : ZERO_ADDR;

    // --- Path A: Corporate Custody (`Director Persona -> CorporateCharter -> Corporate Identity -> Target HFSes`) ---
    if (effCharter && effCharter !== ZERO_ADDR) {
      const [cidHex, chrRegHex, probeHashHex] = await Promise.all([
        effCorpId && effCorpId !== ZERO_ADDR
          ? Promise.resolve(effCorpId)
          : slxNodeRpc(rpcUrl, 'eth_call', [
              { to: effCharter, data: bytesToHex(selectorBytes('corporateIdentity()'), true) },
              'latest',
            ]).catch(() => '0x0'),
        slxNodeRpc(rpcUrl, 'eth_call', [
          { to: effCharter, data: bytesToHex(selectorBytes('identityRegistry()'), true) },
          'latest',
        ]).catch(() => '0x0'),
        slxNodeRpc(rpcUrl, 'eth_call', [
          {
            to: effCharter,
            data: CorporateCharterIdentityAbi.hashExecuteAsCorporateIdentity(
              normCalls[0]?.target || effCharter,
              new Uint8Array([0, 0, 0, 0])
            ),
          },
          'latest',
        ]).catch(() => null),
      ]);
      const resolvedCorpId =
        effCorpId && effCorpId !== ZERO_ADDR ? effCorpId : decodeAddrWord(cidHex).toLowerCase();
      const chrReg = decodeAddrWord(chrRegHex).toLowerCase();
      const charterSupportsGateway = Boolean(
        probeHashHex && typeof probeHashHex === 'string' && probeHashHex.length >= 66
      );

      if (charterSupportsGateway) {
        const charterCd =
          normCalls.length === 1
            ? CorporateCharterIdentityAbi.executeAsCorporateIdentity(
                normCalls[0].target,
                normCalls[0].dataBytes,
                effAuth
              )
            : CorporateCharterIdentityAbi.executeBatchAsCorporateIdentity(
                normCalls.map((c) => ({ target: c.target, data: c.dataBytes })),
                effAuth
              );
        const outerCd =
          validAssocs.length > 0 && personaVer >= 11
            ? IdentityLegalPersonAbi.executeBatchAndAssociate(
                [{ target: effCharter, data: hexToBytes(charterCd) }],
                validAssocs
              )
            : encodeAbi('execute(address,bytes)', [
                ['address', effCharter],
                ['bytes', hexToBytes(charterCd)],
              ]);
        const allTargets = collectTargets(
          personaId,
          effCharter,
          resolvedCorpId,
          chrReg,
          effAuth !== ZERO_ADDR ? effAuth : '',
          extraTargets,
          normCalls.map((c) => [c.target, ...c.extraTargets]),
          validAssocs.map((a) => a.hfsAddr)
        );
        const autoGas =
          gasLimit > 0n
            ? BigInt(gasLimit)
            : BigInt(Math.min(45_000_000, 9_500_000 + normCalls.length * 3_500_000));
        const signedCorp = signOrderedLexiconTx({
          privateKey: myPriv,
          nonce: curNonce,
          to: personaId,
          data: outerCd,
          gasLimit: autoGas,
          chainId: chainInfo.u53ChainId,
          extraTargets: allTargets,
          lowerBoundHashHex: prevLb,
        });
        txQueue.push({
          signed: signedCorp,
          to: personaId,
          contractLabel: contractLabel || 'CorporateCharter',
          fnLabel:
            fnLabel ||
            (normCalls.length === 1
              ? `executeAsCorporateIdentity(${normCalls[0].fnLabel || shortHex(normCalls[0].target)})`
              : `executeBatchAsCorporateIdentity(${normCalls.length} calls)`),
          dataHex: outerCd,
        });
        curNonce += 1n;
        prevLb = signedCorp.txHash;
      } else {
        // Legacy pre-v7 CorporateCharter fallback (e.g. historic deployed contract before upgrade)
        for (const c of normCalls) {
          const legacyCorpCd =
            effAuth && effAuth !== ZERO_ADDR
              ? IdentityLegalPersonAbi.executeWithCharterAuth(c.target, c.dataBytes, effAuth)
              : encodeAbi('execute(address,bytes)', [
                  ['address', c.target],
                  ['bytes', c.dataBytes],
                ]);
          const outerCd = encodeAbi('execute(address,bytes)', [
            ['address', resolvedCorpId],
            ['bytes', hexToBytes(legacyCorpCd)],
          ]);
          const tTargets = collectTargets(
            personaId,
            effCharter,
            resolvedCorpId,
            chrReg,
            effAuth !== ZERO_ADDR ? effAuth : '',
            c.target,
            c.extraTargets,
            extraTargets
          );
          const sTx = signOrderedLexiconTx({
            privateKey: myPriv,
            nonce: curNonce,
            to: personaId,
            data: outerCd,
            gasLimit: gasLimit > 0n ? BigInt(gasLimit) : 8_500_000n,
            chainId: chainInfo.u53ChainId,
            extraTargets: tTargets,
            lowerBoundHashHex: prevLb,
          });
          txQueue.push({
            signed: sTx,
            to: personaId,
            contractLabel: contractLabel || 'CorporateIdentity',
            fnLabel: fnLabel || c.fnLabel || `corpExecute(${shortHex(c.target)})`,
            dataHex: outerCd,
          });
          curNonce += 1n;
          prevLb = sTx.txHash;
        }
      }
    } else if (actingId !== personaId) {
      // --- Path B: 2-Hop Parent Persona -> Child / Delegated Identity HFS ---
      const { version: childVer } = await resolveIdentityWhitelistTarget(rpcUrl, actingId);
      if (childVer >= 11 && normCalls.length > 1) {
        const childCd = IdentityLegalPersonAbi.executeBatch(
          normCalls.map((c) => ({ target: c.target, data: c.dataBytes }))
        );
        const outerCd = encodeAbi('execute(address,bytes)', [
          ['address', actingId],
          ['bytes', hexToBytes(childCd)],
        ]);
        const allTargets = collectTargets(
          personaId,
          actingId,
          extraTargets,
          normCalls.map((c) => [c.target, ...c.extraTargets])
        );
        const autoGas =
          gasLimit > 0n
            ? BigInt(gasLimit)
            : BigInt(Math.min(45_000_000, 8_500_000 + normCalls.length * 3_200_000));
        const sSub = signOrderedLexiconTx({
          privateKey: myPriv,
          nonce: curNonce,
          to: personaId,
          data: outerCd,
          gasLimit: autoGas,
          chainId: chainInfo.u53ChainId,
          extraTargets: allTargets,
          lowerBoundHashHex: prevLb,
        });
        txQueue.push({
          signed: sSub,
          to: personaId,
          contractLabel,
          fnLabel: fnLabel || `executeSubIdentityBatch(${normCalls.length})`,
          dataHex: outerCd,
        });
        curNonce += 1n;
        prevLb = sSub.txHash;
      } else {
        for (const c of normCalls) {
          const childCd = encodeAbi('execute(address,bytes)', [
            ['address', c.target],
            ['bytes', c.dataBytes],
          ]);
          const outerCd = encodeAbi('execute(address,bytes)', [
            ['address', actingId],
            ['bytes', hexToBytes(childCd)],
          ]);
          const sSub = signOrderedLexiconTx({
            privateKey: myPriv,
            nonce: curNonce,
            to: personaId,
            data: outerCd,
            gasLimit: gasLimit > 0n ? BigInt(gasLimit) : 7_500_000n,
            chainId: chainInfo.u53ChainId,
            extraTargets: collectTargets(personaId, actingId, c.target, c.extraTargets, extraTargets),
            lowerBoundHashHex: prevLb,
          });
          txQueue.push({
            signed: sSub,
            to: personaId,
            contractLabel,
            fnLabel: fnLabel || c.fnLabel || `executeSubIdentity(${shortHex(c.target)})`,
            dataHex: outerCd,
          });
          curNonce += 1n;
          prevLb = sSub.txHash;
        }
      }
    } else if (personaVer >= 11) {
      // --- Path C: 1-Hop Atomic `Persona v11+` (`1` single all-or-nothing transaction!) ---
      let dataHex;
      let autoLabel;
      if (normCalls.length === 0 && validAssocs.length > 0) {
        dataHex = IdentityHfsWhitelistAbi.setHfsAssociationBatch(
          packHfsAssociationBatch(validAssocs)
        );
        autoLabel = fnLabel || `setHfsAssociationBatch(${validAssocs.length})`;
      } else if (normCalls.length === 1 && validAssocs.length === 0) {
        dataHex = encodeAbi('execute(address,bytes)', [
          ['address', normCalls[0].target],
          ['bytes', normCalls[0].dataBytes],
        ]);
        autoLabel =
          fnLabel || normCalls[0].fnLabel || `execute(${shortHex(normCalls[0].target)})`;
      } else if (validAssocs.length > 0) {
        dataHex = IdentityLegalPersonAbi.executeBatchAndAssociate(
          normCalls.map((c) => ({ target: c.target, data: c.dataBytes })),
          validAssocs
        );
        autoLabel =
          fnLabel ||
          `executeBatchAndAssociate(${normCalls.length} calls, ${validAssocs.length} HFS)`;
      } else {
        dataHex = IdentityLegalPersonAbi.executeBatch(
          normCalls.map((c) => ({ target: c.target, data: c.dataBytes }))
        );
        autoLabel = fnLabel || `executeBatch(${normCalls.length} calls)`;
      }
      const allTargets = collectTargets(
        personaId,
        extraTargets,
        normCalls.map((c) => [c.target, ...c.extraTargets]),
        validAssocs.map((a) => a.hfsAddr)
      );
      const autoGas =
        gasLimit > 0n
          ? BigInt(gasLimit)
          : BigInt(Math.min(45_000_000, 6_500_000 + normCalls.length * 3_500_000));
      const sBatch = signOrderedLexiconTx({
        privateKey: myPriv,
        nonce: curNonce,
        to: personaId,
        data: dataHex,
        gasLimit: autoGas,
        chainId: chainInfo.u53ChainId,
        extraTargets: allTargets,
        lowerBoundHashHex: prevLb,
      });
      txQueue.push({
        signed: sBatch,
        to: personaId,
        contractLabel,
        fnLabel: autoLabel,
        dataHex,
      });
      curNonce += 1n;
      prevLb = sBatch.txHash;
    } else {
      // --- Path D: Pre-v11 Legacy Persona (`v9`/`v10`) Automatic 1-Block Pipeline Fallback ---
      for (const c of normCalls) {
        const execCd = encodeAbi('execute(address,bytes)', [
          ['address', c.target],
          ['bytes', c.dataBytes],
        ]);
        const sLegacy = signOrderedLexiconTx({
          privateKey: myPriv,
          nonce: curNonce,
          to: personaId,
          data: execCd,
          gasLimit: gasLimit > 0n ? BigInt(gasLimit) : 6_800_000n,
          chainId: chainInfo.u53ChainId,
          extraTargets: collectTargets(personaId, c.target, c.extraTargets, extraTargets),
          lowerBoundHashHex: prevLb,
        });
        txQueue.push({
          signed: sLegacy,
          to: personaId,
          contractLabel,
          fnLabel: c.fnLabel || fnLabel || `execute(${shortHex(c.target)})`,
          dataHex: execCd,
        });
        curNonce += 1n;
        prevLb = sLegacy.txHash;
      }
      if (validAssocs.length > 0 && personaVer >= 2) {
        const assocCd = IdentityHfsWhitelistAbi.setHfsAssociationBatch(
          packHfsAssociationBatch(validAssocs)
        );
        const sAssoc = signOrderedLexiconTx({
          privateKey: myPriv,
          nonce: curNonce,
          to: personaId,
          data: assocCd,
          gasLimit: 5_200_000n,
          chainId: chainInfo.u53ChainId,
          extraTargets: collectTargets(personaId, validAssocs.map((a) => a.hfsAddr)),
          lowerBoundHashHex: prevLb,
        });
        txQueue.push({
          signed: sAssoc,
          to: personaId,
          contractLabel: 'Identity',
          fnLabel: `setHfsAssociationBatch(${validAssocs.length})`,
          dataHex: assocCd,
        });
        curNonce += 1n;
        prevLb = sAssoc.txHash;
      }
    }

    const txHashes = [];
    for (const item of txQueue) {
      const h = await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [item.signed.raw]);
      txHashes.push(h);
      this.recordExternalRpcTx({
        txHash: h,
        rawTx: item.signed.raw,
        from: myEoa,
        to: item.to,
        contractLabel: item.contractLabel,
        fnLabel: item.fnLabel,
        dataHex: item.dataHex,
        appId,
        appTitle,
      });
    }
    const receipts = await waitReceiptsChecked(rpcUrl, txHashes);
    if (validAssocs.length > 0 || normCalls.length > 0) {
      _invalidateIdentityAssocCache(personaId, rpcUrl);
    }
    return {
      txHash: txHashes[txHashes.length - 1] || '',
      txHashes,
      receipt: receipts[receipts.length - 1] || null,
      receipts,
      createdAddrs,
      createdAddresses: createdAddrs,
      identityAddr: personaId,
    };
  }

  /**
   * Executes an outbound call (or batch) from a `BODY_CORPORATE` `Identity` (e.g., `@superlexicon`)
   * routed canonically through `Director/Officer Persona -> CorporateCharter -> Corporate Identity -> Target HFS`.
   * Accepts either `(corporateIdentityOrCharterAddr, targetAddr, innerCalldata, opts)` OR an options object
   * `({ corporateIdentityAddr, charterAddr, corporateCharterAddr, directorIdentityAddr, calls, target, data, authObjAddr, rpcUrl, ... })`.
   */
  async executeAsBodyCorporate(
    corporateIdentityOrCharterOrOpts,
    targetAddr,
    innerCalldataHexOrBytes,
    {
      rpcUrl = getDefaultNodeWsUrl(),
      corporateCharterAddr = '',
      directorIdentityAddr = '',
      authObjAddr = ZERO_ADDR,
      extraTargets = [],
    } = {}
  ) {
    if (
      corporateIdentityOrCharterOrOpts &&
      typeof corporateIdentityOrCharterOrOpts === 'object' &&
      !Array.isArray(corporateIdentityOrCharterOrOpts)
    ) {
      const o = corporateIdentityOrCharterOrOpts;
      const callsList = Array.isArray(o.calls)
        ? o.calls
        : o.target
          ? [{ target: o.target, data: o.data ?? o.calldata, extraTargets: o.extraTargets || [] }]
          : [];
      return this.executeIdentityBatch(callsList, {
        rpcUrl: o.rpcUrl || getDefaultNodeWsUrl(),
        directorIdentityAddr: o.directorIdentityAddr || o.identityAddr || '',
        corporateCharterAddr: o.corporateCharterAddr || o.charterAddr || '',
        corporateIdentityAddr: o.corporateIdentityAddr || '',
        authObjAddr: o.authObjAddr || ZERO_ADDR,
        associations: o.associations || [],
        prependCreateTxs: o.prependCreateTxs || [],
        extraTargets: o.extraTargets || [],
        gasLimit: o.gasLimit || 0n,
        contractLabel: o.contractLabel || 'CorporateCharter',
        fnLabel: o.fnLabel || '',
      });
    }
    const addrLow = String(corporateIdentityOrCharterOrOpts || '').trim().toLowerCase();
    let effChr = String(corporateCharterAddr || '').trim().toLowerCase();
    let effCorp = '';
    if (effChr && effChr !== ZERO_ADDR) {
      effCorp = addrLow;
    } else if (addrLow && addrLow !== ZERO_ADDR) {
      // Probe whether `addrLow` is a CorporateCharter (exposes `corporateIdentity()`) or a Corporate Identity
      const cidProbe = await slxNodeRpc(rpcUrl, 'eth_call', [
        { to: addrLow, data: bytesToHex(selectorBytes('corporateIdentity()'), true) },
        'latest',
      ]).catch(() => '0x0');
      const cidDecoded = decodeAddrWord(cidProbe).toLowerCase();
      if (cidDecoded && cidDecoded !== ZERO_ADDR) {
        effChr = addrLow;
        effCorp = cidDecoded;
      } else {
        effCorp = addrLow;
      }
    }
    return this.executeIdentityBatch(
      [{ target: targetAddr, data: innerCalldataHexOrBytes, extraTargets }],
      {
        rpcUrl,
        directorIdentityAddr,
        corporateCharterAddr: effChr,
        corporateIdentityAddr: effCorp,
        authObjAddr: authObjAddr || ZERO_ADDR,
        contractLabel: 'CorporateCharter',
      }
    );
  }

  /**
   * 1-Scan Discoverable Passkey Sign-In on any wiped or fresh browser:
   *  1. Reuses the unified wallet `SessionDelegate` EOA across subnets (or generates one if absent)
   *     and queries `(chainUuid, headBlock)` on `rpcUrl`.
   *  2. Prompts `navigator.credentials.get()` with `PRF_GLOBAL_EVAL_SALT32` (zero username needed!).
   *  3. Discovers `identityAddr` from `userHandle`, unwraps `60B` `AES-256-GCM(PRF)` E2EE backup if present,
   *     and authorizes the `SessionDelegate` on-chain at `$0.00` gas!
   */
  async signInWithPasskey({
    rpcUrl = getDefaultNodeWsUrl(),
    onStatus = null,
    forceFreshSessionKey = false,
  } = {}) {
    const emitStatus = (msg, meta = {}) => {
      if (typeof onStatus === 'function') {
        try {
          onStatus(msg, meta);
        } catch (_) {}
      }
    };

    emitStatus('Fetching active subnet head & preparing Passkey sign-in…', { pct: 18 });
    const [chainInfo, blkHex] = await Promise.all([
      slxResolveSubnetChainInfo(rpcUrl),
      slxNodeRpc(rpcUrl, 'eth_blockNumber', []),
    ]);
    const headBlock = Number(BigInt(blkHex || '0x0'));
    const expiryBlock = headBlock + 90;

    const reusingUnifiedKey = Boolean(!forceFreshSessionKey && this.keypair?.privateKey);
    const newSessPriv = reusingUnifiedKey ? this.keypair.privateKey : generatePrivateKeyHex();
    const newSessKp = deriveKeypairInfo(newSessPriv);
    const newSessEoa = newSessKp.address;

    const chal32 = computePasskeyLoginChallenge32({
      chainUuid: chainInfo.chainUuid,
      sessionDelegateAddr: newSessEoa,
      allowed: true,
      expiryBlock,
    });

    emitStatus('Scan FaceID / Fingerprint to sign in with your Passkey…', { pct: 42 });
    const assertion = await signBrowserPasskeyAssertion({
      challenge32Bytes: chal32,
      allowCredentialIds: [],
      requestPrf: true,
    });

    const identityAddr = assertion.discoveredIdentityAddr;
    if (!identityAddr) {
      throw new Error(
        'Selected Passkey did not return a 20-byte SuperLexicon Identity address in userHandle.'
      );
    }

    emitStatus(`Verifying ${shortHex(identityAddr)} Passkey slots & authorizing session…`, {
      pct: 68,
      identityAddr,
    });
    const [pkRawHex, sessNonceHex] = await Promise.all([
      slxNodeRpc(rpcUrl, 'eth_call', [
        { to: identityAddr, data: IdentityPasskeyAbi.getPasskeys() },
        'latest',
      ]),
      slxNodeRpc(rpcUrl, 'eth_getTransactionCount', [newSessEoa, 'latest']),
    ]);
    const sessNonce = BigInt(sessNonceHex || '0x0');
    const slots = decodeIdentityPasskeysHex(pkRawHex);
    const matchedSlot = slots.find(
      (s) => s.status === PASSKEY_STATUS_ACTIVE && s.credIdHashHex === assertion.credIdHashHex
    );

    let unwrappedE2ee = false;
    if (matchedSlot?.hasPrfBackup && matchedSlot.prfWrapped60 && assertion.prfOutput32) {
      const unwrapped32 = await unwrapE2eeMasterSeedWithPrf(
        matchedSlot.prfWrapped60,
        assertion.prfOutput32,
        identityAddr,
        matchedSlot.credIdHash
      );
      if (unwrapped32) {
        saveLocalPairedMasterSeed(identityAddr, bytesToHex(unwrapped32, true));
        unwrappedE2ee = true;
      }
    }
    if (!unwrappedE2ee) {
      const localMaster = loadLocalMasterRecoveryKey(identityAddr);
      if (localMaster?.masterPrivateKey) {
        try {
          const mInfoHex = await slxNodeRpc(rpcUrl, 'eth_call', [
            { to: identityAddr, data: IdentityPasskeyAbi.getMasterRecoveryInfo() },
            'latest',
          ]);
          const mInfo = decodeMasterRecoveryInfoHex(mInfoHex);
          if (mInfo.masterWrapped60) {
            const unwrapped32 = await unwrapE2eeMasterSeedWithMasterKey(
              mInfo.masterWrapped60,
              localMaster.masterPrivateKey,
              identityAddr
            );
            if (unwrapped32) {
              saveLocalPairedMasterSeed(identityAddr, bytesToHex(unwrapped32, true));
            }
          }
        } catch (_) {}
      }
    }

    const authCd = IdentityPasskeyAbi.authorizeSessionWithPasskey(
      matchedSlot ? matchedSlot.slotIdx : PASSKEY_AUTO_SLOT,
      newSessEoa,
      true,
      expiryBlock,
      assertion.authData,
      assertion.clientDataJson,
      assertion.sig64
    );
    const signedTx = signOrderedLexiconTx({
      privateKey: newSessPriv,
      nonce: sessNonce,
      to: identityAddr,
      data: authCd,
      gasLimit: 4_800_000n,
      chainId: chainInfo.u53ChainId,
      extraTargets: [identityAddr],
      lowerBoundHashHex: '0x' + '00'.repeat(32),
    });
    const txHash = await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [signedTx.raw]);
    await waitReceiptsChecked(rpcUrl, [txHash]);

    if (!reusingUnifiedKey) {
      this.importPrivateKey(newSessPriv);
    }
    const prof = await readOnChainIdentityProfile(rpcUrl, identityAddr, newSessPriv);
    const nickname = prof.nickname || `Capt_${truncAddr4(identityAddr)}`;
    const rec = this.saveIdentityRecord(
      {
        chainUuid: chainInfo.chainUuid,
        identityAddr,
        nickname,
        handle: nickname,
        fullName: prof.fullName || '',
        billingAddress: prof.billingAddress || '',
        shippingAddress: prof.shippingAddress || '',
        passkeyCustody: true,
        passkeyLabel: matchedSlot?.label || 'Passkey',
      },
      newSessEoa,
      { chainUuid: chainInfo.chainUuid, rpcUrl }
    );
    emitStatus(`✓ Signed in as "${nickname}" (${shortHex(identityAddr)}) via Passkey!`, {
      pct: 100,
      done: true,
      identityAddr,
    });
    return rec;
  }

  async ensureIdentityWithPrompt({
    rpcUrl = getDefaultNodeWsUrl(),
    appName = 'SuperLexicon',
    forcePrompt = false,
    defaultNickname = '',
    requireOrderProfile = false,
  } = {}) {
    let existing = null;
    if (!forcePrompt) {
      existing = await this.resolveVerifiedIdentity(rpcUrl);
      const hasOrderProfile = Boolean(
        existing?.fullName?.trim() &&
          existing?.billingAddress?.trim() &&
          existing?.shippingAddress?.trim()
      );
      if (existing && (!requireOrderProfile || hasOrderProfile)) {
        return existing;
      }
    } else {
      existing = await this.resolveVerifiedIdentity(rpcUrl);
    }
    if (typeof document !== 'undefined' && typeof _uiIdentityPromptHandler === 'function') {
      return _uiIdentityPromptHandler(this, {
        rpcUrl,
        appName,
        requireOrderProfile,
        existingRecord: existing || null,
      });
    }
    if (existing) return existing;
    const fallbackNick =
      defaultNickname ||
      this.getPreferredNickname(this.keypair.address, { rpcUrl }) ||
      `Capt_${truncAddr4(this.keypair.address)}`;
    return this.deployUnifiedIdentityWithNickname(fallbackNick, { rpcUrl });
  }

  onChange(fn) {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  _emit() {
    for (const fn of this.listeners) {
      try {
        fn(this.keypair, this.txHistory);
      } catch (_) {}
    }
  }

  generateNewKeypair() {
    const freshPriv = generatePrivateKeyHex();
    this.keypair = { ...deriveKeypairInfo(freshPriv), source: 'generated' };
    this._verifiedCache.clear();
    this.lastClearedIdentityNotice = null;
    this.txHistory = this._loadTxJournal(this.keypair.address);
    this._save(this.keypair);
    this._emit();
    return this.keypair;
  }

  importPrivateKey(inputStr) {
    let rawPriv = String(inputStr || '').trim();
    let importedIdentity = null;
    let importedIdentitiesBySubnet = null;
    if (rawPriv.startsWith('{')) {
      const parsed = JSON.parse(rawPriv);
      rawPriv = parsed.privateKey || parsed.privKey || parsed.secretKey || '';
      importedIdentity = parsed.identity || null;
      importedIdentitiesBySubnet =
        parsed.identitiesBySubnet && typeof parsed.identitiesBySubnet === 'object'
          ? parsed.identitiesBySubnet
          : null;
    }
    const derived = deriveKeypairInfo(rawPriv);
    this.keypair = { ...derived, source: 'imported' };
    this._verifiedCache.clear();
    this.lastClearedIdentityNotice = null;
    this.txHistory = this._loadTxJournal(derived.address);
    if (importedIdentitiesBySubnet) {
      for (const [scope, rec] of Object.entries(importedIdentitiesBySubnet)) {
        if (rec?.identityAddr) {
          this.saveIdentityRecord(rec, derived.address, { chainUuid: scope });
        }
      }
    }
    if (importedIdentity?.nickname) {
      this.setPreferredNickname(importedIdentity.nickname, derived.address);
    }
    if (importedIdentity?.identityAddr) {
      this.saveIdentityRecord(importedIdentity, derived.address, {
        chainUuid: importedIdentity.chainUuid || '',
      });
    }
    this._save(this.keypair);
    this._emit();
    return this.keypair;
  }

  _loadTxJournal(eoaAddr = this.keypair?.address) {
    const k = String(eoaAddr || '').toLowerCase();
    if (!k || typeof localStorage === 'undefined') return [];
    try {
      const map = JSON.parse(localStorage.getItem(STORAGE_KEY_TX_JOURNAL) || '{}');
      const list = Array.isArray(map[k]) ? map[k] : [];
      return list.slice(0, 160);
    } catch (_) {
      return [];
    }
  }

  _saveTxJournal(eoaAddr = this.keypair?.address, entries = this.txHistory) {
    const k = String(eoaAddr || '').toLowerCase();
    if (!k || typeof localStorage === 'undefined') return;
    try {
      const map = JSON.parse(localStorage.getItem(STORAGE_KEY_TX_JOURNAL) || '{}');
      map[k] = (entries || []).slice(0, 160).map((e) => {
        // Keep persisted localStorage lean by omitting huge rawTx blobs (>512 chars)
        const slimRaw = e.rawTx && String(e.rawTx).length <= 512 ? e.rawTx : '';
        return { ...e, rawTx: slimRaw };
      });
      const eoaKeys = Object.keys(map);
      if (eoaKeys.length > 12) {
        for (const oldEoa of eoaKeys.slice(0, eoaKeys.length - 12)) {
          delete map[oldEoa];
        }
      }
      localStorage.setItem(STORAGE_KEY_TX_JOURNAL, JSON.stringify(map));
    } catch (_) {}
  }

  nextNonce(addrHex) {
    const k = String(addrHex || this.keypair.address).toLowerCase();
    const cur = this.nonces.get(k) || 0;
    this.nonces.set(k, cur + 1);
    return cur;
  }

  recordExternalRpcTx({
    txHash,
    rawTx = '',
    from,
    to,
    contractLabel,
    fnLabel,
    dataHex = '0x',
    blockNumber = 0,
    nonce = null,
    appId = '',
    appTitle = '',
    extraTargets = [],
    pending = false,
    ok = true,
  }) {
    if (!txHash) return null;
    const cleanHash = String(txHash).toLowerCase();
    const signedMeta = getSignedTxMetadata(cleanHash) || getSignedTxMetadata(rawTx);
    const effDataHex =
      dataHex && dataHex !== '0x' ? dataHex : signedMeta?.dataHex || '0x';
    const execDecoded = decodeIdentityExecuteCalldata(effDataHex);
    const appCtx =
      typeof globalThis !== 'undefined' && globalThis.window?.__SLX_CURRENT_APP__
        ? globalThis.window.__SLX_CURRENT_APP__
        : null;
    const effAppId = appId || signedMeta?.appId || appCtx?.appId || '';
    const effAppTitle = appTitle || signedMeta?.appTitle || appCtx?.appTitle || '';
    const effTo = to || (signedMeta?.to ? signedMeta.to : '(deploy)');
    const effTargets = Array.from(
      new Set(
        [
          ...(extraTargets || []),
          ...(signedMeta?.extraTargets || []),
          execDecoded?.innerTargetAddr || '',
        ]
          .filter(Boolean)
          .map((x) => String(x).toLowerCase())
      )
    );

    const existingIdx = this.txHistory.findIndex(
      (x) => String(x.txHash || '').toLowerCase() === cleanHash
    );
    const prev = existingIdx >= 0 ? this.txHistory[existingIdx] : null;

    const entry = {
      txHash: cleanHash,
      rawTx: rawTx || prev?.rawTx || '',
      nonce:
        nonce !== null && nonce !== undefined
          ? nonce
          : signedMeta?.nonce ?? prev?.nonce ?? this.nextNonce(from || this.keypair.address),
      from: String(from || signedMeta?.from || prev?.from || this.keypair.address).toLowerCase(),
      to: effTo !== '(deploy)' ? effTo : prev?.to || '(deploy)',
      contractLabel:
        contractLabel && contractLabel !== 'AutoCaptured'
          ? contractLabel
          : prev?.contractLabel || contractLabel || 'HFS Contract',
      fnLabel:
        fnLabel && fnLabel !== 'call' ? fnLabel : prev?.fnLabel || fnLabel || 'execute',
      selector: String(effDataHex || '0x').slice(0, 10).toLowerCase(),
      innerTargetAddr: execDecoded?.innerTargetAddr || prev?.innerTargetAddr || '',
      innerSelector: execDecoded?.innerSelector || prev?.innerSelector || '',
      extraTargets: effTargets.length ? effTargets : prev?.extraTargets || [],
      appId: effAppId || prev?.appId || '',
      appTitle: effAppTitle || prev?.appTitle || '',
      rc: 0,
      ok: ok !== undefined ? ok : prev?.ok ?? true,
      pending: blockNumber > 0 ? false : Boolean(pending && !(prev?.blockNumber > 0)),
      returnHex: '0x',
      blockNumber: Number(blockNumber || prev?.blockNumber || 0),
      createdAtMs: prev?.createdAtMs || signedMeta?.signedAtMs || Date.now(),
      timestamp: prev?.timestamp || new Date().toLocaleTimeString(),
    };

    if (existingIdx >= 0) {
      this.txHistory.splice(existingIdx, 1);
    }
    this.txHistory.unshift(entry);
    if (this.txHistory.length > 160) this.txHistory.length = 160;
    this._saveTxJournal(this.keypair.address, this.txHistory);
    saveCachedSignedTx(entry);
    this._emit();
    return entry;
  }

  notifySubmittedRawTx({ rawTx = '', txHash = '', rpcUrl = '' } = {}) {
    const cleanHash = String(txHash || '').toLowerCase();
    if (!cleanHash.startsWith('0x') || cleanHash.length !== 66) return;
    const meta = getSignedTxMetadata(cleanHash) || getSignedTxMetadata(rawTx);
    if (!meta) return;

    const myEoa = String(this.keypair?.address || '').toLowerCase();
    const knownIds = new Set(
      [
        this.getIdentityRecord(myEoa, { rpcUrl })?.identityAddr,
        ...Object.values(this.getAllSubnetIdentities(myEoa)).map((r) => r?.identityAddr),
      ]
        .filter(Boolean)
        .map((a) => String(a).toLowerCase())
    );
    const touchesUser =
      meta.from === myEoa ||
      (meta.to && knownIds.has(meta.to)) ||
      (meta.extraTargets || []).some((t) => knownIds.has(t));
    if (!touchesUser) return;

    const execDecoded = decodeIdentityExecuteCalldata(meta.dataHex);
    const targetForLabel = execDecoded?.innerTargetAddr || meta.to || '';
    const selForLabel =
      execDecoded?.innerSelector && execDecoded.innerSelector !== '0x'
        ? execDecoded.innerSelector
        : String(meta.dataHex || '0x').slice(0, 10);

    this.recordExternalRpcTx({
      txHash: cleanHash,
      rawTx,
      from: meta.from,
      to: meta.to || '(deploy)',
      contractLabel: 'AutoCaptured',
      fnLabel: selForLabel && selForLabel.length === 10 ? `tx(${selForLabel})` : 'call',
      dataHex: meta.dataHex || '0x',
      nonce: meta.nonce,
      appId: meta.appId || '',
      appTitle: meta.appTitle || '',
      extraTargets: [targetForLabel, ...(meta.extraTargets || [])].filter(Boolean),
      pending: true,
    });

    if (rpcUrl && !this._receiptTrackers.has(cleanHash)) {
      this._receiptTrackers.add(cleanHash);
      slxWaitForReceipt((m, p) => slxNodeRpc(rpcUrl, m, p), cleanHash, {
        timeoutMs: 45_000,
        fallbackPollMs: 450,
      })
        .then((rcpt) => {
          if (!rcpt) return;
          const blk = Number(BigInt(rcpt.blockNumber || '0x0'));
          const ok = rcpt.status === '0x1';
          const cur = this.txHistory.find((x) => x.txHash === cleanHash);
          if (cur) {
            cur.blockNumber = blk || cur.blockNumber;
            cur.pending = false;
            cur.ok = ok;
            this._saveTxJournal(this.keypair.address, this.txHistory);
            this._emit();
          }
        })
        .catch(() => {})
        .finally(() => {
          this._receiptTrackers.delete(cleanHash);
        });
    }
  }

  async fetchHfsAssociations({ rpcUrl = getDefaultNodeWsUrl(), identityAddr = null } = {}) {
    const idAddr = (
      identityAddr ||
      this.getIdentityRecord(this.keypair.address, { rpcUrl })?.identityAddr ||
      ''
    ).toLowerCase();
    if (!idAddr) {
      return { version: 2, items: [], byAddr: new Map() };
    }
    return fetchIdentityHfsAssociations(rpcUrl, idAddr);
  }

  async setHfsAssociation({
    hfsAddr,
    typeName = '',
    status = 2,
    label = '',
    rpcUrl = getDefaultNodeWsUrl(),
  }) {
    const cleanAddr = String(hfsAddr || '').trim().toLowerCase();
    if (!/^0x[0-9a-f]{40}$/.test(cleanAddr) || cleanAddr === ZERO_ADDR) {
      throw new Error('Enter a valid 20-byte HFS contract address (0x…).');
    }
    const stNum = Number(status);
    if (![1, 2, 3].includes(stNum)) {
      throw new Error('Association status must be 1 (Pending), 2 (Whitelisted), or 3 (Spam).');
    }
    const idRec = await this.ensureIdentityWithPrompt({ rpcUrl, appName: 'Identity HFS Whitelist' });
    const myId = idRec.identityAddr.toLowerCase();
    const myEoa = this.keypair.address;
    const myPriv = this.keypair.privateKey;
    const typeIdHex = typeName ? encodeHfsTypeId(typeName) : ZERO_BYTES32;
    const safeLabel = String(label || '').slice(0, 64);

    const [chainInfo, { version, extAddr }, nonceHex] = await Promise.all([
      slxResolveSubnetChainInfo(rpcUrl),
      resolveIdentityWhitelistTarget(rpcUrl, myId),
      slxNodeRpc(rpcUrl, 'eth_getTransactionCount', [myEoa, 'latest']),
    ]);
    const nonce = BigInt(nonceHex);

    let dataHex;
    let extraTargets;
    if (version >= 2) {
      dataHex = IdentityHfsWhitelistAbi.setHfsAssociation(cleanAddr, typeIdHex, stNum, safeLabel);
      extraTargets = [myId, cleanAddr];
    } else {
      if (!extAddr) {
        throw new Error('Missing identityHfsExtension for v1 Identity');
      }
      const inner = IdentityHfsWhitelistAbi.setDelegatedHfsAssociation(
        cleanAddr,
        typeIdHex,
        stNum,
        safeLabel
      );
      dataHex = encodeAbi('execute(address,bytes)', [
        ['address', extAddr],
        ['bytes', hexToBytes(inner)],
      ]);
      extraTargets = [myId, extAddr, cleanAddr];
    }

    const signed = signOrderedLexiconTx({
      privateKey: myPriv,
      nonce,
      to: myId,
      data: dataHex,
      gasLimit: 4_800_000n,
      chainId: chainInfo.u53ChainId,
      extraTargets,
    });
    const txHash = await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [signed.raw]);
    const [rcpt] = await waitReceiptsChecked(rpcUrl, [txHash]);
    _invalidateIdentityAssocCache(myId, rpcUrl);
    this.recordExternalRpcTx({
      txHash,
      rawTx: signed.raw,
      from: myEoa,
      to: myId,
      contractLabel: 'Identity',
      fnLabel: `setHfsAssociation(${shortHex(cleanAddr)}, state=${stNum})`,
      dataHex,
      blockNumber: Number(BigInt(rcpt.blockNumber || 0)),
      nonce: Number(nonce),
    });
    return rcpt;
  }

  async setHfsAssociationBatch(entries = [], { rpcUrl = getDefaultNodeWsUrl() } = {}) {
    const valid = (entries || []).filter(
      (e) => e && /^0x[0-9a-f]{40}$/i.test(String(e.hfsAddr || '')) && String(e.hfsAddr).toLowerCase() !== ZERO_ADDR
    );
    if (!valid.length) return null;
    const idRec = await this.resolveVerifiedIdentity(rpcUrl);
    if (!idRec?.identityAddr) return null;
    const myId = idRec.identityAddr.toLowerCase();
    const myEoa = this.keypair.address;
    const myPriv = this.keypair.privateKey;

    const [chainInfo, { version, extAddr }, nonceHex] = await Promise.all([
      slxResolveSubnetChainInfo(rpcUrl),
      resolveIdentityWhitelistTarget(rpcUrl, myId),
      slxNodeRpc(rpcUrl, 'eth_getTransactionCount', [myEoa, 'latest']),
    ]);
    const packed = packHfsAssociationBatch(valid);
    const nonce = BigInt(nonceHex);
    const hfsTargets = valid.map((e) => e.hfsAddr.toLowerCase());

    let dataHex;
    let extraTargets;
    if (version >= 2) {
      dataHex = IdentityHfsWhitelistAbi.setHfsAssociationBatch(packed);
      extraTargets = Array.from(new Set([myId, ...hfsTargets]));
    } else {
      if (!extAddr) return null;
      const inner = IdentityHfsWhitelistAbi.setDelegatedHfsAssociationBatch(packed);
      dataHex = encodeAbi('execute(address,bytes)', [
        ['address', extAddr],
        ['bytes', hexToBytes(inner)],
      ]);
      extraTargets = Array.from(new Set([myId, extAddr, ...hfsTargets]));
    }

    const signed = signOrderedLexiconTx({
      privateKey: myPriv,
      nonce,
      to: myId,
      data: dataHex,
      gasLimit: 5_200_000n,
      chainId: chainInfo.u53ChainId,
      extraTargets,
    });
    const txHash = await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [signed.raw]);
    const [rcpt] = await waitReceiptsChecked(rpcUrl, [txHash]);
    _invalidateIdentityAssocCache(myId, rpcUrl);
    this.recordExternalRpcTx({
      txHash,
      rawTx: signed.raw,
      from: myEoa,
      to: myId,
      contractLabel: 'Identity',
      fnLabel: `setHfsAssociationBatch(${valid.length})`,
      dataHex,
      blockNumber: Number(BigInt(rcpt.blockNumber || 0)),
      nonce: Number(nonce),
    });
    return rcpt;
  }

  async notifyExternalHfsAssociation({
    targetIdentityAddr,
    hfsAddr,
    typeName = '',
    label = '',
    rpcUrl = getDefaultNodeWsUrl(),
  }) {
    const targetId = String(targetIdentityAddr || '').trim().toLowerCase();
    const cleanHfs = String(hfsAddr || '').trim().toLowerCase();
    if (!/^0x[0-9a-f]{40}$/.test(targetId) || !/^0x[0-9a-f]{40}$/.test(cleanHfs)) return null;

    const myEoa = this.keypair.address;
    const myPriv = this.keypair.privateKey;
    const typeIdHex = typeName ? encodeHfsTypeId(typeName) : ZERO_BYTES32;
    const safeLabel = String(label || '').slice(0, 64);

    const [chainInfo, { version, extAddr }, nonceHex] = await Promise.all([
      slxResolveSubnetChainInfo(rpcUrl),
      resolveIdentityWhitelistTarget(rpcUrl, targetId),
      slxNodeRpc(rpcUrl, 'eth_getTransactionCount', [myEoa, 'latest']),
    ]);
    const nonce = BigInt(nonceHex);

    let toAddr;
    let dataHex;
    let extraTargets;
    if (version >= 2) {
      toAddr = targetId;
      dataHex = IdentityHfsWhitelistAbi.notifyHfsAssociation(cleanHfs, typeIdHex, safeLabel);
      extraTargets = [targetId, cleanHfs];
    } else if (extAddr) {
      toAddr = extAddr;
      dataHex = IdentityHfsWhitelistAbi.notifyDelegatedHfsAssociation(
        targetId,
        cleanHfs,
        typeIdHex,
        safeLabel
      );
      extraTargets = [extAddr, targetId, cleanHfs];
    } else {
      return null;
    }

    const signed = signOrderedLexiconTx({
      privateKey: myPriv,
      nonce,
      to: toAddr,
      data: dataHex,
      gasLimit: 4_200_000n,
      chainId: chainInfo.u53ChainId,
      extraTargets,
    });
    const txHash = await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [signed.raw]);
    const [rcpt] = await waitReceiptsChecked(rpcUrl, [txHash]);
    _invalidateIdentityAssocCache(targetId, rpcUrl);
    return rcpt;
  }
}

const STORAGE_KEY_SIGNED_TX_PROOFS = 'slx_signed_tx_proof_cache_v1';
const _memSignedTxProofs = new Map();

export function lookupCachedSignedTx(txHash) {
  if (!txHash) return null;
  const key = String(txHash).toLowerCase();
  if (_memSignedTxProofs.has(key)) return _memSignedTxProofs.get(key);
  try {
    if (typeof localStorage === 'undefined') return null;
    const map = JSON.parse(localStorage.getItem(STORAGE_KEY_SIGNED_TX_PROOFS) || '{}');
    return map[key] || null;
  } catch (_) {
    return null;
  }
}

function saveCachedSignedTx(entry) {
  if (!entry?.txHash) return;
  const key = String(entry.txHash).toLowerCase();
  _memSignedTxProofs.set(key, entry);
  if (_memSignedTxProofs.size > 60) {
    const oldest = _memSignedTxProofs.keys().next().value;
    if (oldest) _memSignedTxProofs.delete(oldest);
  }
  try {
    if (typeof localStorage === 'undefined') return;
    const map = JSON.parse(localStorage.getItem(STORAGE_KEY_SIGNED_TX_PROOFS) || '{}');
    map[key] = entry;
    const keys = Object.keys(map);
    if (keys.length > 60) {
      for (const oldKey of keys.slice(0, keys.length - 60)) {
        delete map[oldKey];
      }
    }
    localStorage.setItem(STORAGE_KEY_SIGNED_TX_PROOFS, JSON.stringify(map));
  } catch (_) {}
}

// ---------------------------------------------------------------------------
// Headless Global On-Chain `HfsRegistry` Client
// ---------------------------------------------------------------------------

export const HFS_TYPES = {
  DEX_CLOB: {
    typeName: 'DEX_CLOB',
    icon: '📈',
    shortLabel: 'DEX Market',
    deployBtnText: '+ New Market',
    modalTitle: 'Deploy & Register New DEX CLOB Market',
    placeholder: 'e.g. SLX-AI / PUSD Spot CLOB',
  },
  PHANTOM_FLEET: {
    typeName: 'PHANTOM_FLEET',
    icon: '⚓',
    shortLabel: 'Fleet Arena',
    deployBtnText: '+ New Arena',
    modalTitle: 'Deploy & Register New Phantom Fleet HFS Arena',
    placeholder: 'e.g. South China Sea Fleet Arena',
  },
  CORPORATE_CHARTER: {
    typeName: 'CORPORATE_CHARTER',
    icon: '🏛️',
    shortLabel: 'Charter HFS',
    deployBtnText: '+ Incorporate',
    modalTitle: 'Incorporate New CorporateCharter HFS',
    placeholder: 'e.g. Aegis Naval Robotics Pte. Ltd.',
  },
  PRODUCT_LEDGER: {
    typeName: 'PRODUCT_LEDGER',
    icon: '🛒',
    shortLabel: 'Storefront HFS',
    deployBtnText: null,
    modalTitle: 'Select ProductLedger HFS',
    placeholder: '',
  },
  SOCIAL_CHARTER: {
    typeName: 'SOCIAL_CHARTER',
    icon: '📡',
    shortLabel: 'Guild HFS',
    deployBtnText: null,
    modalTitle: 'Select SocialCharter HFS',
    placeholder: '',
  },
  FRACTURED_HEGEMONY: {
    typeName: 'FRACTURED_HEGEMONY',
    icon: '⬢',
    shortLabel: 'Hegemony Realm',
    deployBtnText: '+ New Realm',
    modalTitle: 'Deploy & Register New Fractured Hegemony Command Realm',
    placeholder: 'e.g. Boreal Rift Command Realm',
  },
  CIPHER_NOIR: {
    typeName: 'CIPHER_NOIR',
    icon: '🔐',
    shortLabel: 'Noir Tribunal',
    deployBtnText: '+ New Tribunal',
    modalTitle: 'Deploy & Register New Cipher Noir Sabotage Tribunal',
    placeholder: 'e.g. Geneva Clearinghouse Audit',
  },
  VOLATILE_VOLES: {
    typeName: 'VOLATILE_VOLES',
    icon: '🐹',
    shortLabel: 'Voles Burrow',
    deployBtnText: '+ New Burrow Arena',
    modalTitle: 'Deploy & Register New Volatile Voles Burrow Arena',
    placeholder: 'e.g. High-Voltage Burrow Club #1',
  },
  JONES_BLOCKCHAIN: {
    typeName: 'JONES_BLOCKCHAIN',
    icon: '⚡',
    shortLabel: 'Jones Sector',
    deployBtnText: '+ New Sector Board',
    modalTitle: 'Deploy & Register New Jones in the Blockchain Board',
    placeholder: 'e.g. Neo-Sector Family Board #2',
  },
  HALTFREE_ECOSYSTEM: {
    typeName: 'HALTFREE_ECOSYSTEM',
    icon: '🌿',
    shortLabel: 'Haltfree Eco',
    deployBtnText: '+ New Sanctuary Lab',
    modalTitle: 'Deploy & Register New Haltfree Ecosystem Classroom Sanctuary',
    placeholder: 'e.g. Grade 5 Permaculture Pond Lab',
  },
  SWARM_MESH: {
    typeName: 'SWARM_MESH',
    icon: '🛸',
    shortLabel: 'SwarmMesh',
    deployBtnText: '+ New Swarm Subnet',
    modalTitle: 'Deploy & Register New Autonomous SwarmMesh Search & Quorum HFS',
    placeholder: 'e.g. Maritime SAR & Tactical Grid Subnet #2',
  },
  RIDE_EXCHANGE: {
    typeName: 'RIDE_EXCHANGE',
    icon: '🚖',
    shortLabel: 'Ride Exchange',
    deployBtnText: '+ New Metro Exchange',
    modalTitle: 'Deploy & Register New Metro Ride Service Futures Exchange',
    placeholder: 'e.g. Singapore Metro Ride Exchange',
  },
  BETTING_EXCHANGE: {
    typeName: 'BETTING_EXCHANGE',
    icon: '🎯',
    shortLabel: 'Event Exchange',
    deployBtnText: '+ New Event Exchange',
    modalTitle: 'Deploy & Register New P2P PUSD Event Exchange + Bonded Oracle',
    placeholder: 'e.g. Global Macro & Sports PUSD Event Exchange',
  },
  EVENT_ORACLE: {
    typeName: 'EVENT_ORACLE',
    icon: '🔮',
    shortLabel: 'Event Oracle',
    deployBtnText: '+ New Oracle Panel',
    modalTitle: 'Deploy & Register New Bonded M-of-N Event Oracle HFS',
    placeholder: 'e.g. Subnet 1 Institutional BFT Event Oracle',
  },
  WEATHER_INSURANCE: {
    typeName: 'WEATHER_INSURANCE',
    icon: '⛈️',
    shortLabel: 'WeatherShield',
    deployBtnText: '+ New Insurance Pool',
    modalTitle: 'Deploy & Register New Parametric Weather Insurance & Reinsurance Exchange',
    placeholder: 'e.g. Global Monsoon, Cyclone & Agri-Drought Underwriting Pool',
  },
  WEATHER_ORACLE: {
    typeName: 'WEATHER_ORACLE',
    icon: '🛰️',
    shortLabel: 'Weather Oracle',
    deployBtnText: '+ New Meteo Panel',
    modalTitle: 'Deploy & Register New Multi-Agency Bonded Weather Oracle HFS',
    placeholder: 'e.g. WMO 5-Agency Synoptic Telemetry & Median Oracle',
  },
  QUANTUM_LOTTERY: {
    typeName: 'QUANTUM_LOTTERY',
    icon: '🎰',
    shortLabel: '4D Lottery',
    deployBtnText: '+ New 4D Pool',
    modalTitle: 'Deploy & Register New Quantum 4D Threshold-VRF Jackpot Pool',
    placeholder: 'e.g. Subnet 1 Evening 4D Sweeps',
  },
  SECRET_BALLOT: {
    typeName: 'SECRET_BALLOT',
    icon: '🗳️',
    shortLabel: 'CipherVote',
    deployBtnText: '+ New Ballot Hub',
    modalTitle: 'Deploy & Register New CipherVote Homomorphic Ballot Hub',
    placeholder: 'e.g. Subnet 1 Institutional & Civic Ballot Hub',
  },
  IFRS_LEDGER: {
    typeName: 'IFRS_LEDGER',
    icon: '📒',
    shortLabel: 'IFRS Ledger',
    deployBtnText: '+ Incorporate IFRS Suite',
    modalTitle: 'Deploy Self-Contained IFRS AccountingLedger + Virgin Treasury Custody',
    placeholder: 'e.g. Bostun Dynamix Pte. Ltd.',
  },
  CONF_LEDGER: {
    typeName: 'CONF_LEDGER',
    icon: '🔒',
    shortLabel: 'Confidential Ledger',
    deployBtnText: null,
    modalTitle: 'Select Confidential Category Roll-Up Ledger HFS',
    placeholder: '',
  },
  SUBNET_REGISTRY: {
    typeName: 'SUBNET_REGISTRY',
    icon: '🌐',
    shortLabel: 'Subnet Registry HFS',
    deployBtnText: null,
    modalTitle: 'Select On-Chain SubnetRegistry HFS',
    placeholder: '',
  },
  APP_STORE: {
    typeName: 'APP_STORE',
    icon: '🧩',
    shortLabel: 'HFS App Store',
    deployBtnText: '+ Deploy AppStore',
    modalTitle: 'Deploy & Register On-Chain HFS App Store',
    placeholder: 'e.g. Subnet 1 Community App Store',
  },
  WEBRTC_SIGNAL: {
    typeName: 'WEBRTC_SIGNAL',
    icon: '📹',
    shortLabel: 'LexiCall Hub',
    deployBtnText: '+ New Call Hub',
    modalTitle: 'Deploy & Register Private LexiCall Signaling Hub',
    placeholder: 'e.g. Sovereign Ops Private Signaling Hub',
  },
  ASSET_LEDGER: {
    typeName: 'ASSET_LEDGER',
    icon: '💵',
    shortLabel: 'Asset Ledger',
    deployBtnText: null,
    modalTitle: 'Select AssetLedger HFS',
    placeholder: 'e.g. PUSD — PaperUSD Demo Currency Ledger',
  },
  LEXI_WORLD_CUP: {
    typeName: 'LEXI_WORLD_CUP',
    icon: '⚽',
    shortLabel: 'Lexi World Cup',
    deployBtnText: null,
    modalTitle: 'Select Lexi World Cup HFS',
    placeholder: 'e.g. Lexi World Cup Sequential Simulation',
  },
  WORLD_CUP_PUSD_POOL: {
    typeName: 'WORLD_CUP_PUSD_POOL',
    icon: '🏆',
    shortLabel: 'World Cup PUSD Pool',
    deployBtnText: null,
    modalTitle: 'Select World Cup PaperUSD (PUSD) Forecast Pool',
    placeholder: 'e.g. PaperUSD (PUSD) Match Forecast Pool',
  },
  DILIGENCE_VAULT: {
    typeName: 'DILIGENCE_VAULT',
    icon: '🗄️',
    shortLabel: 'CipherVault',
    deployBtnText: '+ New Vault',
    modalTitle: 'Deploy Personal or Corporate CipherVault HFS',
    placeholder: 'e.g. Mano Personal Encrypted Archive Vault',
  },
  HFS_REPLICA_REGISTRY: {
    typeName: 'HFS_REPLICA_REGISTRY',
    icon: '⇄',
    shortLabel: 'HFS Replica Registry',
    deployBtnText: null,
    modalTitle: 'Select Subnet HfsReplicaRegistry HFS',
    placeholder: '',
  },
};

export function encodeHfsTypeId(typeName) {
  const b = new Uint8Array(32);
  b.set(utf8ToBytes(String(typeName || '')).slice(0, 32), 0);
  return bytesToHex(b, true);
}

export const HfsRegistryAbi = {
  pinSovereignCharter(charterAddr) {
    return encodeAbi('pinSovereignCharter(address)', [['address', charterAddr]]);
  },
  sovereignCharter() {
    return bytesToHex(selectorBytes('sovereignCharter()'));
  },
  getInstancesByType(typeName, offset = 0, limit = 32) {
    return encodeAbi('getInstancesByType(bytes32,uint64,uint64)', [
      ['bytes32', encodeHfsTypeId(typeName)],
      ['uint64', offset],
      ['uint64', limit],
    ]);
  },
  registerInstance(typeName, primaryAddr, creatorIdentity, label, metaObj = {}) {
    const metaBytes =
      metaObj instanceof Uint8Array
        ? metaObj
        : utf8ToBytes(typeof metaObj === 'string' ? metaObj : JSON.stringify(metaObj || {}));
    return encodeAbi('registerInstance(bytes32,address,address,string,bytes)', [
      ['bytes32', encodeHfsTypeId(typeName)],
      ['address', primaryAddr],
      ['address', creatorIdentity || ZERO_ADDR],
      ['string', String(label || '').slice(0, 64)],
      ['bytes', metaBytes],
    ]);
  },
};

export function makeHfsSelectionKey(primaryAddr, meta = {}) {
  const addrLow = String(primaryAddr || '').toLowerCase();
  const sub = String(meta?.battleId || meta?.matchId || '').toLowerCase();
  return sub ? `${addrLow}:${sub}` : addrLow;
}

export function decodeHfsInstancesSliceHex(hex) {
  if (!hex || hex === '0x') return { totalCount: 0, items: [] };
  const b = hexToBytes(hex);
  if (b.length < 16) return { totalCount: 0, items: [] };

  const totalCount = readU64BE(b, 0);
  const returnedCount = readU64BE(b, 8);
  let pos = 16;
  const items = [];

  for (let i = 0; i < returnedCount && pos + 8 + 109 <= b.length; i++) {
    const entryIdx = readU64BE(b, pos);
    pos += 8;
    const abiVersion = readU32BE(b, pos);
    const status = b[pos + 4];
    const primaryAddr = bytesToHex(b.slice(pos + 5, pos + 25)).toLowerCase();
    const codeHash = bytesToHex(b.slice(pos + 25, pos + 57)).toLowerCase();
    const creatorEoa = bytesToHex(b.slice(pos + 57, pos + 77)).toLowerCase();
    const rawId = bytesToHex(b.slice(pos + 77, pos + 97)).toLowerCase();
    const creatorIdentity = /^0x0{40}$/.test(rawId) ? '' : rawId;
    const createdBlock = readU64BE(b, pos + 97);
    const labelLen = readU16BE(b, pos + 105);
    const metaLen = readU16BE(b, pos + 107);
    const recTotal = 109 + labelLen + metaLen;
    if (pos + recTotal > b.length) break;

    const label = bytesToUtf8(b.slice(pos + 109, pos + 109 + labelLen));
    const metaRaw = bytesToUtf8(b.slice(pos + 109 + labelLen, pos + recTotal));
    let meta = {};
    if (metaRaw) {
      try {
        meta = JSON.parse(metaRaw);
      } catch (_) {
        meta = { raw: metaRaw };
      }
    }
    pos += recTotal;

    items.push({
      entryIdx,
      abiVersion,
      status,
      primaryAddr,
      codeHash,
      creatorEoa,
      creatorIdentity,
      createdBlock,
      label,
      meta,
      selectionKey: makeHfsSelectionKey(primaryAddr, meta),
    });
  }

  return { totalCount, items };
}

const _creatorNickCache = new Map();

export const SUBNET1_HFS_REGISTRY_ADDRESS = '0xb0e0bd39e3c168e9650e0212a5eeac7220b921f4';

export async function fetchRegisteredHfsByType(
  typeName,
  { rpcUrl = getDefaultNodeWsUrl(), registryAddr = null } = {}
) {
  let reg = registryAddr;
  if (!reg) {
    const sovCtx = await resolveSovereignRegistryContext(rpcUrl);
    reg = sovCtx.hfsRegistry || SUBNET1_HFS_REGISTRY_ADDRESS;
  }
  if (!reg) return [];
  const scopeKey = normalizeSubnetScopeKey({ rpcUrl });

  const items = [];
  let offset = 0;
  let totalCount = Infinity;
  while (offset < totalCount && offset < 256) {
    const rawHex = await slxNodeRpc(rpcUrl, 'eth_call', [
      { to: reg, data: HfsRegistryAbi.getInstancesByType(typeName, offset, 32) },
      'latest',
    ]);
    const page = decodeHfsInstancesSliceHex(rawHex);
    totalCount = page.totalCount || 0;
    if (!page.items.length) break;
    items.push(...page.items);
    offset += 32;
  }
  const active = items.filter((it) => it.status === 1);

  await Promise.all(
    active.map(async (it) => {
      it.subnetChainUuid = scopeKey;
      if (!it.creatorIdentity) {
        it.creatorTag = truncAddr4(it.creatorEoa);
        return;
      }
      const nickCacheKey = `${scopeKey}:${it.creatorIdentity}`;
      if (_creatorNickCache.has(nickCacheKey)) {
        it.creatorNick = _creatorNickCache.get(nickCacheKey);
      } else {
        const nick = await readOnChainIdentityNickname(rpcUrl, it.creatorIdentity).catch(() => '');
        if (nick) _creatorNickCache.set(nickCacheKey, nick);
        it.creatorNick = nick || '';
      }
      it.creatorTag = it.creatorNick
        ? `${it.creatorNick} · ${truncAddr4(it.creatorEoa)}`
        : truncAddr4(it.creatorEoa);
    })
  );

  return active;
}

export async function registerHfsInstanceOnChain({
  wallet,
  rpcUrl = getDefaultNodeWsUrl(),
  registryAddr = null,
  typeName,
  primaryAddr,
  label,
  meta = {},
}) {
  const [, sovCtx] = await Promise.all([
    slxResolveSubnetChainInfo(rpcUrl),
    resolveSovereignRegistryContext(rpcUrl),
  ]);
  const reg = registryAddr || sovCtx.hfsRegistry;
  if (!reg) throw new Error('Missing hfsRegistry address for target subnet');

  const idRec = await wallet.ensureIdentityWithPrompt({
    rpcUrl,
    appName: HFS_TYPES[typeName]?.shortLabel || typeName,
  });
  const creatorIdentity = idRec?.identityAddr || ZERO_ADDR;
  const cd = HfsRegistryAbi.registerInstance(typeName, primaryAddr, creatorIdentity, label, meta);

  const batchRes = await wallet.executeIdentityBatch(
    [
      {
        target: reg,
        data: cd,
        extraTargets: [reg, primaryAddr, ...(creatorIdentity ? [creatorIdentity] : [])],
        fnLabel: `registerInstance(${typeName}, "${label}")`,
      },
    ],
    {
      rpcUrl,
      associations: [{ hfsAddr: primaryAddr, typeName, status: 2, label }],
      contractLabel: 'HfsRegistry',
      fnLabel: `registerAndWhitelist(${typeName}, "${label}")`,
    }
  );
  return batchRes.receipt;
}

export function getUrlHfsParam() {
  if (typeof window === 'undefined') return '';
  try {
    const u = new URL(window.location.href);
    return (u.searchParams.get('hfs') || '').trim().toLowerCase();
  } catch (_) {
    return '';
  }
}

export function setUrlHfsParam(primaryAddr, push = false) {
  if (typeof window === 'undefined' || !primaryAddr) return;
  try {
    const u = new URL(window.location.href);
    u.searchParams.set('hfs', primaryAddr.toLowerCase());
    if (push) {
      window.history.pushState({}, '', u.toString());
    } else {
      window.history.replaceState({}, '', u.toString());
    }
  } catch (_) {}
}

export function clearUrlHfsParam(push = false) {
  if (typeof window === 'undefined') return;
  try {
    const u = new URL(window.location.href);
    u.searchParams.delete('hfs');
    if (push) {
      window.history.pushState({}, '', u.toString());
    } else {
      window.history.replaceState({}, '', u.toString());
    }
  } catch (_) {}
}

// ---------------------------------------------------------------------------
// Cross-App Cached & Debounced Identity Label Directory + Standard HFS Helpers
// ---------------------------------------------------------------------------

const STORAGE_KEY_IDENTITY_DIRECTORY = 'slx_identity_directory_v2';
const _sharedMemIdentityLabels = new Map();
let _sharedLabelsHydrated = false;

function _hydrateSharedIdentityLabels() {
  if (_sharedLabelsHydrated) return;
  _sharedLabelsHydrated = true;
  if (typeof localStorage === 'undefined') return;
  try {
    const raw = localStorage.getItem(STORAGE_KEY_IDENTITY_DIRECTORY);
    if (!raw) return;
    const obj = JSON.parse(raw);
    for (const [k, v] of Object.entries(obj || {})) {
      if (k && typeof v === 'string' && v) {
        _sharedMemIdentityLabels.set(k.toLowerCase(), v);
      }
    }
  } catch (_) {}
}

function _writeSharedIdentityLabel(addrHex, labelStr, persist = true) {
  if (!addrHex || !labelStr) return;
  _hydrateSharedIdentityLabels();
  const low = String(addrHex).toLowerCase();
  _sharedMemIdentityLabels.set(low, labelStr);
  while (_sharedMemIdentityLabels.size > 300) {
    const oldest = _sharedMemIdentityLabels.keys().next().value;
    if (oldest === undefined) break;
    _sharedMemIdentityLabels.delete(oldest);
  }
  if (persist && typeof localStorage !== 'undefined') {
    try {
      const out = {};
      for (const [k, v] of _sharedMemIdentityLabels.entries()) {
        out[k] = v;
      }
      localStorage.setItem(STORAGE_KEY_IDENTITY_DIRECTORY, JSON.stringify(out));
    } catch (_) {}
  }
}

/**
 * Shared cross-app Identity handle directory (`SlxIdentityDirectory`).
 * - Shares resolved `identityAddr -> "Handle · eoa4"` labels across all SuperLexicon apps via `localStorage` + memory.
 * - Deduplicates concurrent on-chain `nickname()` + `owner()` lookups per address.
 * - Batches resolved label notifications with a `debounceMs` timer (default `150ms`) so UIs repaint cleanly
 *   with zero RPC refresh storms.
 */
export class SlxIdentityDirectory {
  constructor({
    rpcUrlFn = () => getDefaultNodeWsUrl(),
    wallet = null,
    debounceMs = 150,
    onLabelsUpdated = null,
    persistToStorage = true,
    onlineFn = () => true,
    resolverFn = null,
  } = {}) {
    _hydrateSharedIdentityLabels();
    this.rpcUrlFn = typeof rpcUrlFn === 'function' ? rpcUrlFn : () => String(rpcUrlFn || getDefaultNodeWsUrl());
    this.wallet = wallet || null;
    this.debounceMs = Math.max(0, Number(debounceMs ?? 150));
    this.onLabelsUpdated = onLabelsUpdated || null;
    this.persistToStorage = persistToStorage !== false;
    this.onlineFn = typeof onlineFn === 'function' ? onlineFn : () => true;
    this.resolverFn = resolverFn || null;

    this.labels = new Map(_sharedMemIdentityLabels);
    this.myIdentityAddr = '';
    this.myIdentityHandle = '';
    this._resolving = new Set();
    this._listeners = new Set();
    this._notifyTimer = null;
  }

  onChange(fn) {
    if (typeof fn !== 'function') return () => {};
    this._listeners.add(fn);
    return () => this._listeners.delete(fn);
  }

  setMyIdentity(identityAddr, handle = '') {
    this.myIdentityAddr = String(identityAddr || '').toLowerCase();
    this.myIdentityHandle = String(handle || '');
    if (this.myIdentityAddr && this.myIdentityHandle) {
      const eoa = this.wallet?.keypair?.address;
      const tag = eoa ? `${this.myIdentityHandle} · ${truncAddr4(eoa)}` : this.myIdentityHandle;
      this.seed(this.myIdentityAddr, tag, { persist: this.persistToStorage });
    }
  }

  seed(addrHex, labelStr, { persist = false } = {}) {
    if (!addrHex || !labelStr) return;
    const low = String(addrHex).toLowerCase();
    this.labels.set(low, labelStr);
    _writeSharedIdentityLabel(low, labelStr, persist && this.persistToStorage);
  }

  seedMany(entries = [], opts = {}) {
    for (const item of entries) {
      if (Array.isArray(item)) {
        this.seed(item[0], item[1], opts);
      } else if (item && item.addr && item.label) {
        this.seed(item.addr, item.label, opts);
      }
    }
  }

  invalidate(addrHex) {
    if (!addrHex) return;
    const low = String(addrHex).toLowerCase();
    this.labels.delete(low);
    _sharedMemIdentityLabels.delete(low);
    this._resolving.delete(low);
  }

  _scheduleNotify() {
    if (this._notifyTimer) return;
    const fire = () => {
      this._notifyTimer = null;
      if (typeof this.onLabelsUpdated === 'function') {
        try {
          this.onLabelsUpdated(this.labels);
        } catch (_) {}
      }
      for (const fn of this._listeners) {
        try {
          fn(this.labels);
        } catch (_) {}
      }
    };
    if (this.debounceMs === 0) {
      fire();
    } else {
      this._notifyTimer = setTimeout(fire, this.debounceMs);
    }
  }

  labelFor(addrHex, { resolveIfMissing = true } = {}) {
    if (!addrHex) return '—';
    const low = String(addrHex).toLowerCase();
    if (this.myIdentityAddr && low === this.myIdentityAddr) {
      const eoa = this.wallet?.keypair?.address;
      const base = this.myIdentityHandle || shortAddr(low);
      return eoa ? `${base} · ${truncAddr4(eoa)} (You)` : `${base} (You)`;
    }
    if (this.labels.has(low)) {
      return this.labels.get(low);
    }
    if (_sharedMemIdentityLabels.has(low)) {
      const shared = _sharedMemIdentityLabels.get(low);
      this.labels.set(low, shared);
      return shared;
    }

    if (resolveIfMissing && this.onlineFn() && !this._resolving.has(low) && low !== ZERO_ADDR) {
      this._resolving.add(low);
      const rpcUrl = this.rpcUrlFn();
      const lookupPromise =
        typeof this.resolverFn === 'function'
          ? Promise.resolve(this.resolverFn(low, rpcUrl))
          : Promise.all([
              readOnChainIdentityNickname(rpcUrl, low),
              readOnChainIdentityOwner(rpcUrl, low),
            ]).then(([nick, owner]) => ({ nick, owner }));

      lookupPromise
        .then((res) => {
          const nick = res?.nick || '';
          const owner = res?.owner || '';
          if (nick) {
            const tag = owner && owner !== ZERO_ADDR ? `${nick} · ${truncAddr4(owner)}` : nick;
            this.labels.set(low, tag);
            _writeSharedIdentityLabel(low, tag, this.persistToStorage);
            this._scheduleNotify();
          }
        })
        .catch(() => {
          this._resolving.delete(low);
        });
    }
    return shortAddr(low);
  }
}

/**
 * Enumerate non-zero holder addresses from any HFS `AssetLedger` / `ShareLedger`
 * implementing `registeredHolderCount()` + `registeredHolderAt(uint64)`.
 */
export async function fetchRegisteredHolders(
  rpcUrl,
  ledgerAddr,
  { limit = 64, callFn = null } = {}
) {
  if (!ledgerAddr || ledgerAddr.toLowerCase() === ZERO_ADDR) return [];
  const execCall =
    typeof callFn === 'function'
      ? (to, data) => callFn(to, data)
      : (to, data) => slxNodeRpc(rpcUrl, 'eth_call', [{ to, data }, 'latest']);
  try {
    const cnt = decodeUintWord(
      await execCall(ledgerAddr, encodeAbi('registeredHolderCount()')).catch(() => '0x0')
    );
    if (cnt === 0) return [];
    const addrs = await Promise.all(
      Array.from({ length: Math.min(cnt, limit) }, (_, idx) =>
        execCall(ledgerAddr, encodeAbi('registeredHolderAt(uint64)', [['uint64', idx]]))
          .then(decodeAddrWord)
          .catch(() => ZERO_ADDR)
      )
    );
    return addrs.filter((a) => a && a !== ZERO_ADDR);
  } catch (_) {
    return [];
  }
}

/**
 * Standard predicate indicating whether an HFS `Authorization` contract has reached an
 * immutable terminal state (`3` = Expired, `4` = Consumed with 0 pending claims, or failed Step-1 bids)
 * and can be permanently cached via `SlxCallCache.getOrComputeImmutable`.
 */
export function isTerminalAuthStatus(
  statusNum,
  { failedBidsStage = false, pendingClaims = 0 } = {}
) {
  const s = Number(statusNum || 0);
  if (failedBidsStage) return true;
  if (s === 3) return true;
  if (s === 4 && Number(pendingClaims || 0) === 0) return true;
  return false;
}

// ---------------------------------------------------------------------------
// Identity Smart-Contract HFS Subroutine Whitelist & Spam Register (v2 + v1 Extension)
// ---------------------------------------------------------------------------

export const HFS_ASSOC_STATUS = {
  UNLISTED: 0,
  PENDING: 1,
  WHITELISTED: 2,
  SPAM: 3,
};

export const HFS_ASSOC_STATUS_LABELS = {
  0: 'Unlisted',
  1: 'Pending / Unverified',
  2: 'Whitelisted (Valid)',
  3: 'Spam / Blocked',
};

export function decodeHfsTypeIdHex(hex32) {
  if (!hex32 || hex32 === '0x') return '';
  const b = hexToBytes(hex32);
  let end = b.length;
  while (end > 0 && b[end - 1] === 0) end--;
  return bytesToUtf8(b.slice(0, end));
}

export function packHfsAssociationBatch(entries = []) {
  const safe = entries.slice(0, 32);
  const chunks = [u16BEBytes(safe.length)];
  for (const e of safe) {
    const addrB = hexToBytes(e.hfsAddr).slice(-20);
    const typeHex = e.typeIdHex || (e.typeName ? encodeHfsTypeId(e.typeName) : ZERO_BYTES32);
    const typeB = hexToBytes(typeHex).slice(0, 32);
    const statusB = new Uint8Array([Number(e.status ?? HFS_ASSOC_STATUS.WHITELISTED) & 0xff]);
    const lblB = utf8ToBytes(String(e.label || '')).slice(0, 64);
    const lblLenB = new Uint8Array([lblB.length & 0xff]);
    chunks.push(addrB, typeB, statusB, lblLenB, lblB);
  }
  return concatBytes(...chunks);
}

function normalizeHfsTypeIdHex(typeIdOrName) {
  if (!typeIdOrName) return ZERO_BYTES32;
  const s = String(typeIdOrName).trim();
  if (/^0x[0-9a-fA-F]{64}$/.test(s)) return s.toLowerCase();
  return encodeHfsTypeId(s);
}

export const IdentityHfsWhitelistAbi = {
  identityVersion() {
    return encodeAbi('identityVersion()');
  },
  encryptionKeys() {
    return encodeAbi('encryptionKeys()');
  },
  setEncryptionKeys(secpPub64Bytes, edPub32Hex) {
    return encodeAbi('setEncryptionKeys(bytes,bytes32)', [
      ['bytes', secpPub64Bytes],
      ['bytes32', edPub32Hex],
    ]);
  },
  setHfsAssociation(hfsAddr, typeIdOrName, status, label = '') {
    return encodeAbi('setHfsAssociation(address,bytes32,uint64,string)', [
      ['address', hfsAddr],
      ['bytes32', normalizeHfsTypeIdHex(typeIdOrName)],
      ['uint64', status],
      ['string', String(label || '').slice(0, 64)],
    ]);
  },
  setHfsAssociationBatch(packedBytes) {
    return encodeAbi('setHfsAssociationBatch(bytes)', [['bytes', packedBytes]]);
  },
  notifyHfsAssociation(hfsAddr, typeIdOrName, label = '') {
    return encodeAbi('notifyHfsAssociation(address,bytes32,string)', [
      ['address', hfsAddr],
      ['bytes32', normalizeHfsTypeIdHex(typeIdOrName)],
      ['string', String(label || '').slice(0, 64)],
    ]);
  },
  getHfsAssociationStatus(hfsAddr) {
    return encodeAbi('getHfsAssociationStatus(address)', [['address', hfsAddr]]);
  },
  isHfsWhitelisted(hfsAddr) {
    return encodeAbi('isHfsWhitelisted(address)', [['address', hfsAddr]]);
  },
  getHfsAssociationsSlice(offset = 0, limit = 64) {
    return encodeAbi('getHfsAssociationsSlice(uint64,uint64)', [
      ['uint64', offset],
      ['uint64', limit],
    ]);
  },
  setDelegatedHfsAssociation(hfsAddr, typeIdOrName, status, label = '') {
    return encodeAbi('setDelegatedHfsAssociation(address,bytes32,uint64,string)', [
      ['address', hfsAddr],
      ['bytes32', normalizeHfsTypeIdHex(typeIdOrName)],
      ['uint64', status],
      ['string', String(label || '').slice(0, 64)],
    ]);
  },
  setDelegatedHfsAssociationBatch(packedBytes) {
    return encodeAbi('setDelegatedHfsAssociationBatch(bytes)', [['bytes', packedBytes]]);
  },
  notifyDelegatedHfsAssociation(subjectIdentity, hfsAddr, typeIdOrName, label = '') {
    return encodeAbi('notifyDelegatedHfsAssociation(address,address,bytes32,string)', [
      ['address', subjectIdentity],
      ['address', hfsAddr],
      ['bytes32', normalizeHfsTypeIdHex(typeIdOrName)],
      ['string', String(label || '').slice(0, 64)],
    ]);
  },
  getDelegatedHfsAssociationsSlice(subjectIdentity, offset = 0, limit = 64) {
    return encodeAbi('getDelegatedHfsAssociationsSlice(address,uint64,uint64)', [
      ['address', subjectIdentity],
      ['uint64', offset],
      ['uint64', limit],
    ]);
  },
};

export function decodeIdentityHfsSliceHex(hex) {
  if (!hex || hex === '0x') return { totalCount: 0, items: [] };
  const b = hexToBytes(hex);
  if (b.length < 16) return { totalCount: 0, items: [] };

  const totalCount = readU64BE(b, 0);
  const returnedCount = readU64BE(b, 8);
  let pos = 16;
  const items = [];

  for (let i = 0; i < returnedCount && pos + 8 + 83 <= b.length; i++) {
    const entryIdx = readU64BE(b, pos);
    pos += 8;
    const status = b[pos];
    const hfsAddr = bytesToHex(b.slice(pos + 1, pos + 21)).toLowerCase();
    const typeIdHex = bytesToHex(b.slice(pos + 21, pos + 53)).toLowerCase();
    const typeName = decodeHfsTypeIdHex(typeIdHex);
    const updatedBlock = readU64BE(b, pos + 53);
    const actor = bytesToHex(b.slice(pos + 61, pos + 81)).toLowerCase();
    const labelLen = readU16BE(b, pos + 81);
    const recTotal = 83 + labelLen;
    if (pos + recTotal > b.length) break;
    const label = bytesToUtf8(b.slice(pos + 83, pos + recTotal));
    pos += recTotal;

    items.push({
      entryIdx,
      status,
      statusLabel: HFS_ASSOC_STATUS_LABELS[status] || 'Unlisted',
      hfsAddr,
      typeIdHex,
      typeName,
      updatedBlock,
      actor,
      label,
    });
  }

  return { totalCount, items };
}

const _identityAbiVerCache = new Map();
const _identityAssocMemCache = new Map();
const _identityAssocListeners = new Set();

export function onIdentityHfsAssociationsChanged(fn) {
  if (typeof fn !== 'function') return () => {};
  _identityAssocListeners.add(fn);
  return () => _identityAssocListeners.delete(fn);
}

function _invalidateIdentityAssocCache(identityAddr, rpcUrl = '') {
  if (identityAddr) {
    const low = String(identityAddr).toLowerCase();
    if (rpcUrl) {
      _identityAssocMemCache.delete(`${normalizeSubnetScopeKey({ rpcUrl })}:${low}`);
    } else {
      for (const k of Array.from(_identityAssocMemCache.keys())) {
        if (k === low || k.endsWith(`:${low}`)) {
          _identityAssocMemCache.delete(k);
        }
      }
    }
  } else {
    _identityAssocMemCache.clear();
  }
  for (const fn of _identityAssocListeners) {
    try {
      fn(identityAddr ? String(identityAddr).toLowerCase() : '');
    } catch (_) {}
  }
}

export const SUBNET1_IDENTITY_HFS_EXTENSION_ADDRESS =
  '0x78b12a31dfdf38f98cea39c79c420de6f0674139';

export async function resolveIdentityWhitelistTarget(rpcUrl, identityAddr, { manifest = null } = {}) {
  const low = String(identityAddr || '').toLowerCase();
  const scopeKey = normalizeSubnetScopeKey({ rpcUrl });
  const cacheKey = `${scopeKey}:${low}`;
  const sovCtx = await resolveSovereignRegistryContext(rpcUrl, manifest);
  const resolvedManifest = sovCtx.manifest;
  const extAddr = String(
    resolvedManifest?.identityHfsExtension ||
      (scopeKey === SUBNET1_KNOWN_CHAIN_UUID ? SUBNET1_IDENTITY_HFS_EXTENSION_ADDRESS : '')
  ).toLowerCase();
  if (!low || low === ZERO_ADDR) {
    return { version: 2, extAddr };
  }
  if (_identityAbiVerCache.has(cacheKey)) {
    return { version: _identityAbiVerCache.get(cacheKey), extAddr };
  }
  let ver = 1;
  try {
    const raw = await slxNodeRpc(rpcUrl, 'eth_call', [
      { to: low, data: IdentityHfsWhitelistAbi.identityVersion() },
      'latest',
    ]);
    const parsed = decodeUintWord(raw);
    if (parsed >= 2) ver = parsed;
  } catch (_) {
    ver = 1;
  }
  _identityAbiVerCache.set(cacheKey, ver);
  return { version: ver, extAddr };
}

export async function fetchIdentityHfsAssociations(
  rpcUrl,
  identityAddr,
  { manifest = null, forceRefresh = false } = {}
) {
  const low = String(identityAddr || '').toLowerCase();
  if (!low || low === ZERO_ADDR) {
    return { version: 2, items: [], byAddr: new Map() };
  }
  const scopeKey = normalizeSubnetScopeKey({ rpcUrl });
  const cacheKey = `${scopeKey}:${low}`;
  if (!forceRefresh && _identityAssocMemCache.has(cacheKey)) {
    const cached = _identityAssocMemCache.get(cacheKey);
    if (Date.now() - cached.at < 4500) {
      return cached.value;
    }
  }

  const { version, extAddr } = await resolveIdentityWhitelistTarget(rpcUrl, low, { manifest });
  const items = [];
  let offset = 0;
  let totalCount = Infinity;

  while (offset < totalCount && offset < 256) {
    let rawHex = '0x';
    try {
      if (version >= 2) {
        rawHex = await slxNodeRpc(rpcUrl, 'eth_call', [
          { to: low, data: IdentityHfsWhitelistAbi.getHfsAssociationsSlice(offset, 64) },
          'latest',
        ]);
      } else if (extAddr) {
        rawHex = await slxNodeRpc(rpcUrl, 'eth_call', [
          {
            to: extAddr,
            data: IdentityHfsWhitelistAbi.getDelegatedHfsAssociationsSlice(low, offset, 64),
          },
          'latest',
        ]);
      } else {
        break;
      }
    } catch (_) {
      break;
    }
    const page = decodeIdentityHfsSliceHex(rawHex);
    totalCount = page.totalCount || 0;
    if (!page.items.length) break;
    items.push(...page.items);
    offset += 64;
  }

  const byAddr = new Map();
  for (const it of items) {
    byAddr.set(it.hfsAddr, it);
  }
  const value = { version, items, byAddr };
  _identityAssocMemCache.set(cacheKey, { at: Date.now(), value });
  return value;
}

function buildManifestShowcaseAddrSet(manifest) {
  const set = new Set();
  if (!manifest) return set;
  const inst = manifest.institutional || {};
  const sec = manifest.secondaryDeployments || {};
  const ifrs = manifest.ifrsAccounting || {};
  const ifrsSec = ifrs.secondaryCompany || {};
  const add = (v) => {
    if (typeof v === 'string' && /^0x[0-9a-f]{40}$/i.test(v)) {
      set.add(v.toLowerCase());
    }
  };
  [
    manifest.battleship?.contractAddr,
    sec.battleship2?.contractAddr,
    inst.corporateCharter,
    inst.dexClob,
    inst.productLedger,
    inst.accountingLedger,
    inst.fiatLedger,
    inst.shareLedger,
    sec.techDex?.dexClob,
    ifrs.primaryLedger,
    ifrs.primaryProductLedger,
    ifrsSec.corporateCharter,
    ifrsSec.accountingLedger,
    manifest.fleetSocial?.charter,
    manifest.commonsRf?.charter,
    manifest.commonsRf?.meiProductLedger,
    manifest.hegemony?.contractAddr,
    sec.hegemony2?.contractAddr,
    manifest.cipherNoir?.contractAddr,
    sec.cipherNoir2?.contractAddr,
    manifest.quantumLottery?.contractAddr,
    manifest.quantumLottery?.secondaryPool?.contractAddr,
    manifest.secretBallot?.contractAddr,
    manifest.secretBallot?.secondaryHub,
  ].forEach(add);
  return set;
}

const _probeCache = new Map();

async function probeUnwhitelistedHfsAssociation(rpcUrl, typeName, it, identityAddr, baseShareLedger = '') {
  const key = `${typeName}:${it.primaryAddr}:${identityAddr}`;
  const hit = _probeCache.get(key);
  if (hit && Date.now() - hit.at < 15_000) {
    return hit.reason;
  }

  let reason = '';
  const m = it.meta || {};
  const metaJsonLow = JSON.stringify(m).toLowerCase();

  try {
    if (typeName === 'CORPORATE_CHARTER') {
      const shLed = String(m.sh || m.shareLedger || '').toLowerCase();
      const [isDirHex, isPendHex, shBalHex] = await Promise.all([
        slxNodeRpc(rpcUrl, 'eth_call', [
          { to: it.primaryAddr, data: encodeAbi('isDirector(address)', [['address', identityAddr]]) },
          'latest',
        ]).catch(() => '0x0'),
        slxNodeRpc(rpcUrl, 'eth_call', [
          {
            to: it.primaryAddr,
            data: encodeAbi('isPendingDirector(address)', [['address', identityAddr]]),
          },
          'latest',
        ]).catch(() => '0x0'),
        shLed && /^0x[0-9a-f]{40}$/.test(shLed)
          ? slxNodeRpc(rpcUrl, 'eth_call', [
              { to: shLed, data: encodeAbi('balanceOf(address)', [['address', identityAddr]]) },
              'latest',
            ]).catch(() => '0x0')
          : Promise.resolve('0x0'),
      ]);
      if (decodeUintWord(isPendHex) === 1) {
        reason = 'Named your Identity as Pending Director without whitelist';
      } else if (decodeUintWord(isDirHex) === 1) {
        reason = 'Named your Identity on Board of Directors without whitelist';
      } else if (decodeUintWord(shBalHex) > 0) {
        reason = `Allocated ${decodeUintWord(shBalHex).toLocaleString('en-US')} unsolicited shares without whitelist`;
      }
    } else if (typeName === 'IFRS_LEDGER') {
      const chr = String(m.corporateCharter || '').toLowerCase();
      if (String(m.treasuryIdentity || '').toLowerCase() === identityAddr) {
        reason = 'Bound your Identity as Treasury Vault without whitelist';
      } else if (chr && /^0x[0-9a-f]{40}$/.test(chr)) {
        const [dHex, pHex] = await Promise.all([
          slxNodeRpc(rpcUrl, 'eth_call', [
            { to: chr, data: encodeAbi('isDirector(address)', [['address', identityAddr]]) },
            'latest',
          ]).catch(() => '0x0'),
          slxNodeRpc(rpcUrl, 'eth_call', [
            { to: chr, data: encodeAbi('isPendingDirector(address)', [['address', identityAddr]]) },
            'latest',
          ]).catch(() => '0x0'),
        ]);
        if (decodeUintWord(dHex) === 1 || decodeUintWord(pHex) === 1) {
          reason = 'Associated IFRS Ledger with your Identity without whitelist';
        }
      }
    } else if (typeName === 'DEX_CLOB') {
      const shLed = String(m.shareLedger || '').toLowerCase();
      if (shLed && /^0x[0-9a-f]{40}$/.test(shLed) && shLed !== baseShareLedger) {
        const bal = decodeUintWord(
          await slxNodeRpc(rpcUrl, 'eth_call', [
            { to: shLed, data: encodeAbi('balanceOf(address)', [['address', identityAddr]]) },
            'latest',
          ]).catch(() => '0x0')
        );
        if (bal > 0) {
          reason = `Allocated ${bal.toLocaleString('en-US')} unsolicited tokens on unwhitelisted DEX`;
        }
      }
    }
    if (!reason && metaJsonLow.includes(identityAddr)) {
      reason = 'Referenced your Identity in HFS metadata without whitelist';
    }
  } catch (_) {}

  _probeCache.set(key, { at: Date.now(), reason });
  return reason;
}

/**
 * Partition HFS instances of `typeName` into:
 *  - `whitelistedItems`: Subroutines validly whitelisted in `Identity` (`State = 2`) or deployed by `myEoa`.
 *  - `spamItems`: Subroutines that attempted to associate with `identityAddr` without being whitelisted
 *                 (`State = 1` Pending, unsolicited on-chain Board/Cap-Table/Token association, or `State = 3` Blocked Spam).
 *  - `publicItems`: Public network instances that have not attempted to associate with `identityAddr`.
 */
export async function classifyHfsInstancesForIdentity(
  instances = [],
  {
    typeName = '',
    identityAddr = '',
    myEoa = '',
    assocByAddr = null,
    rpcUrl = getDefaultNodeWsUrl(),
    manifest = null,
    callFn = null,
  } = {}
) {
  const idLow = String(identityAddr || '').toLowerCase();
  const eoaLow = String(myEoa || '').toLowerCase();
  if (!idLow || idLow === ZERO_ADDR) {
    return {
      whitelistedItems: [],
      publicItems: instances.map((it) => ({ ...it, assocStatus: 0, assocCategory: 'public' })),
      spamItems: [],
      validItems: instances.map((it) => ({ ...it, assocStatus: 0, assocCategory: 'public' })),
    };
  }

  const resolvedManifest =
    manifest || (callFn ? null : (await SlxHfsCache.hydrateWithManifest()).manifest);
  const byAddr =
    assocByAddr || (await fetchIdentityHfsAssociations(rpcUrl, idLow, { manifest: resolvedManifest })).byAddr;
  const showcaseSet = buildManifestShowcaseAddrSet(resolvedManifest);
  const dexDeskSet = new Set(
    (resolvedManifest?.institutional?.dexDeskIdentities || [])
      .map((d) => String(d.identityAddr || '').toLowerCase())
      .filter(Boolean)
  );
  const baseShareLedger = String(resolvedManifest?.institutional?.shareLedger || '').toLowerCase();

  const whitelistedItems = [];
  const publicItems = [];
  const spamItems = [];
  const seenPrimary = new Set();

  const classified = await Promise.all(
    instances.map(async (it) => {
      const addrLow = String(it.primaryAddr || '').toLowerCase();
      seenPrimary.add(addrLow);
      const rec = byAddr.get(addrLow);

      if (rec?.status === HFS_ASSOC_STATUS.WHITELISTED) {
        return {
          bucket: 'whitelisted',
          item: {
            ...it,
            assocStatus: HFS_ASSOC_STATUS.WHITELISTED,
            assocCategory: 'whitelisted',
            assocBadge: 'Whitelisted (State 2)',
            assocRecord: rec,
          },
        };
      }

      if (rec?.status === HFS_ASSOC_STATUS.SPAM) {
        return {
          bucket: 'spam',
          item: {
            ...it,
            assocStatus: HFS_ASSOC_STATUS.SPAM,
            assocCategory: 'spam',
            spamReason: 'Blocked as Spam in your Identity HFS Register (State = 3)',
            assocRecord: rec,
          },
        };
      }

      if (rec?.status === HFS_ASSOC_STATUS.PENDING) {
        return {
          bucket: 'spam',
          item: {
            ...it,
            assocStatus: HFS_ASSOC_STATUS.PENDING,
            assocCategory: 'spam',
            spamReason: rec.label
              ? `Unverified association "${rec.label}" awaiting whitelist (State = 1)`
              : 'Unverified inbound association awaiting whitelist (State = 1)',
            assocRecord: rec,
          },
        };
      }

      // Implicitly valid if deployed directly from this wallet's EOA (unless explicitly marked SPAM = 3 above)
      if (eoaLow && String(it.creatorEoa || '').toLowerCase() === eoaLow) {
        return {
          bucket: 'whitelisted',
          item: {
            ...it,
            assocStatus: HFS_ASSOC_STATUS.WHITELISTED,
            assocCategory: 'whitelisted',
            isImplicitOwnEoa: true,
            assocBadge: 'Deployed by Your Keypair',
          },
        };
      }

      // Spoofed creatorIdentity!
      if (String(it.creatorIdentity || '').toLowerCase() === idLow) {
        return {
          bucket: 'spam',
          item: {
            ...it,
            assocStatus: HFS_ASSOC_STATUS.UNLISTED,
            assocCategory: 'spam',
            spamReason: 'Claimed your Identity as creator without authorization',
          },
        };
      }

      const isSimShowcase =
        showcaseSet.has(addrLow) ||
        (typeName === 'DEX_CLOB' &&
          it.creatorIdentity &&
          dexDeskSet.has(String(it.creatorIdentity).toLowerCase()));

      if (!isSimShowcase && !callFn) {
        const probeReason = await probeUnwhitelistedHfsAssociation(
          rpcUrl,
          typeName,
          it,
          idLow,
          baseShareLedger
        );
        if (probeReason) {
          return {
            bucket: 'spam',
            item: {
              ...it,
              assocStatus: HFS_ASSOC_STATUS.UNLISTED,
              assocCategory: 'spam',
              spamReason: probeReason,
            },
          };
        }
      }

      return {
        bucket: 'public',
        item: {
          ...it,
          assocStatus: HFS_ASSOC_STATUS.UNLISTED,
          assocCategory: 'public',
        },
      };
    })
  );

  for (const entry of classified) {
    if (entry.bucket === 'whitelisted') whitelistedItems.push(entry.item);
    else if (entry.bucket === 'spam') spamItems.push(entry.item);
    else publicItems.push(entry.item);
  }

  // Also surface off-registry entries recorded directly in Identity's HFS Register for `typeName`!
  for (const rec of byAddr.values()) {
    if (seenPrimary.has(rec.hfsAddr)) continue;
    if (typeName && rec.typeName && rec.typeName !== typeName) continue;
    const synth = {
      entryIdx: rec.entryIdx,
      abiVersion: 2,
      status: 1,
      primaryAddr: rec.hfsAddr,
      codeHash: ZERO_BYTES32,
      creatorEoa: rec.actor,
      creatorIdentity: '',
      createdBlock: rec.updatedBlock,
      label: rec.label || `${rec.typeName || typeName || 'HFS'} · ${shortHex(rec.hfsAddr)}`,
      meta: {},
      selectionKey: makeHfsSelectionKey(rec.hfsAddr, {}),
      assocStatus: rec.status,
      assocRecord: rec,
      isOffRegistry: true,
    };
    if (rec.status === HFS_ASSOC_STATUS.WHITELISTED) {
      whitelistedItems.push({
        ...synth,
        assocCategory: 'whitelisted',
        assocBadge: 'Whitelisted (Off-Registry)',
      });
    } else if (rec.status === HFS_ASSOC_STATUS.PENDING || rec.status === HFS_ASSOC_STATUS.SPAM) {
      spamItems.push({
        ...synth,
        assocCategory: 'spam',
        spamReason:
          rec.status === HFS_ASSOC_STATUS.SPAM
            ? 'Blocked as Spam in your Identity HFS Register (State = 3)'
            : `Unverified inbound notification "${rec.label || shortHex(rec.hfsAddr)}" (State = 1)`,
      });
    }
  }

  return {
    whitelistedItems,
    publicItems,
    spamItems,
    validItems: [...whitelistedItems, ...publicItems],
  };
}

export async function readOnChainIdentityEncryptionKeys(rpcUrl, identityAddr) {
  if (!identityAddr || identityAddr === ZERO_ADDR) return null;
  try {
    const raw = await slxNodeRpc(rpcUrl, 'eth_call', [
      { to: identityAddr, data: IdentityHfsWhitelistAbi.encryptionKeys() },
      'latest',
    ]);
    const b = hexToBytes(raw);
    if (b.length !== 96) return null;
    const secp = b.slice(0, 64);
    const ed = b.slice(64, 96);
    if (secp.every((x) => x === 0) || ed.every((x) => x === 0)) return null;
    return {
      secpPub64Bytes: secp,
      secpPub64Hex: bytesToHex(secp, true),
      edPub32Bytes: ed,
      edPub32Hex: bytesToHex(ed, true),
    };
  } catch (_) {
    return null;
  }
}
