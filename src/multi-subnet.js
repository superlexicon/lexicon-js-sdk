/**
 * @superlexicon/sdk/multi-subnet
 *
 * Multi-Subnet Client State Coordinator & Cross-Subnet Request Router (`SlxMultiSubnetManager`).
 *
 * Design Guarantees:
 *  1. **No Privileged "Home Subnet" & Single Unified Keypair:** Any subnet is a first-class
 *     deployment target; the client connects concurrently to multiple subnets using the user's
 *     single unified secp256k1 keypair (`SlxWalletManager`) with per-subnet nonces & `Identity`s.
 *  2. **Strictly One Subnet Per HFS (Zero Copies / Zero Forks):** Mutable HFS contracts are NEVER
 *     copied or mirrored across subnets. Instead, every HFS lives on its single anchored subnet
 *     and clients route reads (`routeCall`) and transactions (`routeTransaction`) directly to that
 *     subnet (or via RF roamer/repeater `ForeignSubnetTxn` relay when off-grid on a single radio).
 *  3. **Automatic Redirect & Impersonation Detection:** Retired/migrated deployments and deprecated
 *     accidental duplicates (`MIGRATED_OUT`) are hidden from selectors and automatically redirect
 *     callers to `(activeChainUuid, activeAddr)`, while unverified cross-subnet duplicates deployed
 *     by a different controlling keypair are flagged `UNVERIFIED_DIFF_KEY`.
 */

import {
  hexToBytes,
  bytesToHex,
  utf8ToBytes,
  concatBytes,
  keccak256Bytes,
  selectorBytes,
  parseChainUuid,
  encodeShortUuid,
  signSecp256k1,
  signOrderedLexiconTx,
} from './crypto.js';
import {
  ZERO_ADDR,
  ZERO_BYTES32,
  shortHex,
  readU16BE,
  readU32BE,
  readU64BE,
  encodeAbi,
} from './abi.js';
import {
  SlxHfsCache,
  SlxSubnetManager,
  slxNodeRpc,
  slxResolveSubnetChainInfo,
  getDefaultNodeWsUrl,
} from './rpc.js';
import { slxWaitForReceipt } from './events.js';
import {
  encodeHfsTypeId,
  decodeHfsTypeIdHex,
  normalizeSubnetScopeKey,
  resolveSovereignRegistryContext,
  registerSubnetRegistryOverrides,
  fetchRegisteredHfsByType,
  registerHfsInstanceOnChain,
} from './identity.js';
import { fetchOnChainSubnets } from './subnet-registry.js';

export const HFS_REPLICA_CODE_HASH =
  '0x211d02a56bf34f747737a90ae7215d831e2de544ed0db5eedf44aa170dba3e97';

export const HFS_REPLICA_WIRE_REC_LEN = 268;
export const ERR_HFS_NOT_ACTIVE_REPLICA = -120;

export const REPLICA_FLAGS = Object.freeze({
  UNSET: 0,
  PRIMARY_ACTIVE: 1,
  MIGRATED_OUT: 3,
});

export const REPLICA_FLAG_NAMES = Object.freeze({
  0: 'UNSET',
  1: 'PRIMARY_ACTIVE',
  3: 'MIGRATED_OUT',
});

export const REPLICA_FLAG_LABELS = Object.freeze({
  0: 'Unregistered',
  1: 'Active Subnet',
  3: 'Redirected to Active Subnet',
});

const LEGACY_DEPRECATED_MIRROR_BYTE = 2;

function _u64BEBytes(val) {
  let n = BigInt(val || 0);
  const out = new Uint8Array(8);
  for (let i = 7; i >= 0; i--) {
    out[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  return out;
}

function _normAddr(addr) {
  const s = String(addr || '').trim().toLowerCase();
  return /^0x[0-9a-f]{40}$/.test(s) ? s : ZERO_ADDR;
}

function _isNonZeroBytes(u8) {
  for (let i = 0; i < u8.length; i++) {
    if (u8[i] !== 0) return true;
  }
  return false;
}

function _normalizeTypeIdHex(typeIdOrName) {
  const s = String(typeIdOrName || '').trim();
  if (!s) return ZERO_BYTES32;
  if (/^0x[0-9a-fA-F]{64}$/.test(s)) return s.toLowerCase();
  return encodeHfsTypeId(s);
}

/**
 * Convert a 26-char `ChainUuid` (or 16-byte hex/UUID) into its 16-byte binary form.
 */
export function chainUuidToBytes16(chainUuid) {
  if (chainUuid instanceof Uint8Array) {
    if (chainUuid.length === 16) return chainUuid;
    if (chainUuid.length === 32) return chainUuid.slice(0, 16);
  }
  const s = String(chainUuid || '').trim();
  if (!s) return new Uint8Array(16);
  if (/^0x[0-9a-fA-F]{64}$/.test(s)) {
    return hexToBytes(s).slice(0, 16);
  }
  return parseChainUuid(s);
}

/**
 * Pack a 16-byte `ChainUuid` into a right-padded `bytes32` ABI word (`word[0..16] = uuid16`).
 */
export function chainUuidToWord32Hex(chainUuid) {
  const u16 = chainUuidToBytes16(chainUuid);
  const w32 = new Uint8Array(32);
  w32.set(u16.slice(0, 16), 0);
  return bytesToHex(w32, true);
}

/**
 * Decode a 16-byte `ChainUuid` slice into canonical 26-char short UUID (or `''` if all zero).
 */
export function chainUuidFromBytes16(bytes16) {
  if (!bytes16 || bytes16.length < 16 || !_isNonZeroBytes(bytes16.subarray(0, 16))) {
    return '';
  }
  return encodeShortUuid(bytes16.subarray(0, 16));
}

/**
 * Decode the right-padded `bytes32` word returned by `HfsReplicaRegistry.localChainUuid()`.
 */
export function decodeChainUuidWordHex(wordHex) {
  if (!wordHex || wordHex === '0x') return '';
  const b = hexToBytes(wordHex);
  if (b.length < 16) return '';
  return chainUuidFromBytes16(b.subarray(0, 16));
}

/**
 * Compute deterministic `lineageId = keccak256("SLX_HFS_LINEAGE_V1:" || originChainUuid16 || originAddr20)`.
 */
export function computeHfsGenesisLineageId(originChainUuid, originAddr) {
  const u16 = chainUuidToBytes16(originChainUuid);
  const a20 = hexToBytes(_normAddr(originAddr)).slice(-20);
  const pre = concatBytes(utf8ToBytes('SLX_HFS_LINEAGE_V1:'), u16, a20);
  return bytesToHex(keccak256Bytes(pre), true);
}

/**
 * Build the 175-byte canonical preimage for cross-subnet Redirect / Migration controller
 * attestations (`SLX_HFS_REPLICA_ATTEST_V1:`).
 */
export function buildHfsReplicaAttestationPreimage({
  replicaFlag = REPLICA_FLAGS.PRIMARY_ACTIVE,
  lineageIdHex,
  originChainUuid,
  originAddr,
  prevOrActiveChainUuid,
  prevOrActiveAddr,
  targetChainUuid,
  targetAddr,
  migrationEpoch = 0,
}) {
  const prefix26 = utf8ToBytes('SLX_HFS_REPLICA_ATTEST_V1:');
  const flag1 = new Uint8Array([Number(replicaFlag) & 0xff]);
  const lid32 = hexToBytes(lineageIdHex || ZERO_BYTES32).slice(0, 32);
  const origCid16 = chainUuidToBytes16(originChainUuid);
  const origAddr20 = hexToBytes(_normAddr(originAddr)).slice(-20);
  const prevCid16 = chainUuidToBytes16(prevOrActiveChainUuid);
  const prevAddr20 = hexToBytes(_normAddr(prevOrActiveAddr)).slice(-20);
  const tgtCid16 = chainUuidToBytes16(targetChainUuid);
  const tgtAddr20 = hexToBytes(_normAddr(targetAddr)).slice(-20);
  const epoch8 = _u64BEBytes(migrationEpoch);
  return concatBytes(
    prefix26,
    flag1,
    lid32,
    origCid16,
    origAddr20,
    prevCid16,
    prevAddr20,
    tgtCid16,
    tgtAddr20,
    epoch8
  );
}

export function signHfsReplicaAttestation(privateKeyHex, params) {
  const pre = buildHfsReplicaAttestationPreimage(params);
  const digest = keccak256Bytes(pre);
  const { sig65 } = signSecp256k1(privateKeyHex, digest);
  return {
    preimage175: pre,
    digest32: digest,
    sig65Bytes: sig65,
    sig65Hex: bytesToHex(sig65, true),
  };
}

/**
 * ABI encoders for `hfs_replica.wasm` (`HfsReplicaRegistry` — Single-Subnet Anchor & Redirect Registry).
 */
export const HfsReplicaAbi = {
  initialize(adminAddr, hfsRegistryAddr = ZERO_ADDR) {
    return encodeAbi('initialize(address,address)', [
      ['address', _normAddr(adminAddr)],
      ['address', _normAddr(hfsRegistryAddr)],
    ]);
  },

  rotateAdmin(nextAdminAddr) {
    return encodeAbi('rotateAdmin(address)', [['address', _normAddr(nextAdminAddr)]]);
  },

  setHfsRegistry(hfsRegistryAddr) {
    return encodeAbi('setHfsRegistry(address)', [['address', _normAddr(hfsRegistryAddr)]]);
  },

  admin() {
    return bytesToHex(selectorBytes('admin()'), true);
  },

  hfsRegistry() {
    return bytesToHex(selectorBytes('hfsRegistry()'), true);
  },

  localChainUuid() {
    return bytesToHex(selectorBytes('localChainUuid()'), true);
  },

  registerPrimary(contractAddr, typeIdOrName, controllerIdentity = ZERO_ADDR) {
    return encodeAbi('registerPrimary(address,bytes32,address)', [
      ['address', _normAddr(contractAddr)],
      ['bytes32', _normalizeTypeIdHex(typeIdOrName)],
      ['address', _normAddr(controllerIdentity)],
    ]);
  },

  migrateOut({ contractAddr, typeIdOrName = '', targetChainUuid, targetAddr }) {
    return encodeAbi('migrateOut(address,bytes32,bytes32,address)', [
      ['address', _normAddr(contractAddr)],
      ['bytes32', _normalizeTypeIdHex(typeIdOrName)],
      ['bytes32', chainUuidToWord32Hex(targetChainUuid)],
      ['address', _normAddr(targetAddr)],
    ]);
  },

  activateMigrationTarget({
    contractAddr,
    typeIdOrName,
    lineageIdHex,
    originChainUuid,
    originAddr,
    prevChainUuid,
    prevAddr,
    migrationEpoch,
    controllerEoa,
    controllerIdentity = ZERO_ADDR,
    sig65Bytes = new Uint8Array(65),
  }) {
    const sigBytes =
      sig65Bytes instanceof Uint8Array ? sig65Bytes : hexToBytes(sig65Bytes || '0x');
    return encodeAbi(
      'activateMigrationTarget(address,bytes32,bytes32,bytes32,address,bytes32,address,uint64,address,address,bytes)',
      [
        ['address', _normAddr(contractAddr)],
        ['bytes32', _normalizeTypeIdHex(typeIdOrName)],
        ['bytes32', lineageIdHex],
        ['bytes32', chainUuidToWord32Hex(originChainUuid)],
        ['address', _normAddr(originAddr)],
        ['bytes32', chainUuidToWord32Hex(prevChainUuid)],
        ['address', _normAddr(prevAddr)],
        ['uint64', BigInt(migrationEpoch)],
        ['address', _normAddr(controllerEoa)],
        ['address', _normAddr(controllerIdentity)],
        ['bytes', sigBytes],
      ]
    );
  },

  getReplica(contractAddr) {
    return encodeAbi('getReplica(address)', [['address', _normAddr(contractAddr)]]);
  },

  getReplicasBatch(contractAddrs = []) {
    const chunks = contractAddrs
      .slice(0, 48)
      .map((a) => hexToBytes(_normAddr(a)).slice(-20));
    return encodeAbi('getReplicasBatch(bytes)', [['bytes', concatBytes(...chunks)]]);
  },

  getLineageLocalContract(lineageIdHex) {
    return encodeAbi('getLineageLocalContract(bytes32)', [
      ['bytes32', lineageIdHex || ZERO_BYTES32],
    ]);
  },

  listExplicitReplicas(offset = 0, limit = 32) {
    return encodeAbi('listExplicitReplicas(uint64,uint64)', [
      ['uint64', BigInt(offset)],
      ['uint64', BigInt(limit)],
    ]);
  },
};

function _decodeWireRecordAt(b, offset = 0) {
  if (!b || offset + HFS_REPLICA_WIRE_REC_LEN > b.length) return null;
  const s = b.subarray(offset, offset + HFS_REPLICA_WIRE_REC_LEN);
  const explicit = s[0] === 1;
  const rawFlag = s[1];
  // Any legacy byte `2` (deprecated duplicate) or `3` (`MIGRATED_OUT`) is treated uniformly as
  // a retired redirect pointer (`MIGRATED_OUT`) forwarding requests to `(activeChainUuid, activeAddr)`.
  const isRedirected =
    rawFlag === REPLICA_FLAGS.MIGRATED_OUT || rawFlag === LEGACY_DEPRECATED_MIRROR_BYTE;
  const replicaFlag = isRedirected ? REPLICA_FLAGS.MIGRATED_OUT : rawFlag;

  const contractAddr = bytesToHex(s.subarray(4, 24), true).toLowerCase();
  const localChainUuid = chainUuidFromBytes16(s.subarray(24, 40));
  const lineageIdHex = bytesToHex(s.subarray(40, 72), true).toLowerCase();
  const typeIdHex = bytesToHex(s.subarray(72, 104), true).toLowerCase();
  const typeName = decodeHfsTypeIdHex(typeIdHex);
  const migrationEpoch = readU64BE(s, 104);
  const updatedBlock = readU64BE(s, 112);
  const rawCtrlEoa = bytesToHex(s.subarray(120, 140), true).toLowerCase();
  const controllerEoa = rawCtrlEoa === ZERO_ADDR ? '' : rawCtrlEoa;
  const rawCtrlId = bytesToHex(s.subarray(140, 160), true).toLowerCase();
  const controllerIdentity = rawCtrlId === ZERO_ADDR ? '' : rawCtrlId;
  const originChainUuid = chainUuidFromBytes16(s.subarray(160, 176));
  const rawOriginAddr = bytesToHex(s.subarray(176, 196), true).toLowerCase();
  const originAddr = rawOriginAddr === ZERO_ADDR ? '' : rawOriginAddr;
  const activeChainUuid = chainUuidFromBytes16(s.subarray(196, 212));
  const rawActiveAddr = bytesToHex(s.subarray(212, 232), true).toLowerCase();
  const activeAddr = rawActiveAddr === ZERO_ADDR ? '' : rawActiveAddr;
  const prevChainUuid = chainUuidFromBytes16(s.subarray(232, 248));
  const rawPrevAddr = bytesToHex(s.subarray(248, 268), true).toLowerCase();
  const prevAddr = rawPrevAddr === ZERO_ADDR ? '' : rawPrevAddr;

  return {
    explicit,
    rawFlag,
    replicaFlag,
    replicaFlagName: REPLICA_FLAG_NAMES[replicaFlag] || 'UNSET',
    replicaFlagLabel: REPLICA_FLAG_LABELS[replicaFlag] || 'Unregistered',
    isRedirected,
    isWritable: replicaFlag === REPLICA_FLAGS.PRIMARY_ACTIVE,
    contractAddr,
    localChainUuid,
    lineageIdHex: lineageIdHex === ZERO_BYTES32 ? '' : lineageIdHex,
    typeIdHex,
    typeName,
    migrationEpoch,
    updatedBlock,
    controllerEoa,
    controllerIdentity,
    originChainUuid,
    originAddr,
    activeChainUuid,
    activeAddr,
    prevChainUuid,
    prevAddr,
  };
}

/**
 * Decode the 268-byte raw return payload of `HfsReplicaRegistry.getReplica(address)`.
 */
export function decodeHfsReplicaHex(hex) {
  if (!hex || hex === '0x') return null;
  const b = hexToBytes(hex);
  if (b.length < HFS_REPLICA_WIRE_REC_LEN) return null;
  return _decodeWireRecordAt(b, 0);
}

/**
 * Decode the `[count: u32 BE] + count * 268B` return payload of `HfsReplicaRegistry.getReplicasBatch(bytes)`.
 */
export function decodeHfsReplicasBatchHex(hex) {
  if (!hex || hex === '0x') return [];
  const b = hexToBytes(hex);
  if (b.length < 4) return [];
  const count = readU32BE(b, 0);
  const out = [];
  let pos = 4;
  for (let i = 0; i < count && pos + HFS_REPLICA_WIRE_REC_LEN <= b.length; i++) {
    const rec = _decodeWireRecordAt(b, pos);
    if (rec) out.push(rec);
    pos += HFS_REPLICA_WIRE_REC_LEN;
  }
  return out;
}

/**
 * Decode `[total: u64 BE][returned: u16 BE] + returned * 268B` from `listExplicitReplicas(offset, limit)`.
 */
export function decodeExplicitReplicasSliceHex(hex) {
  if (!hex || hex === '0x') return { totalCount: 0, items: [] };
  const b = hexToBytes(hex);
  if (b.length < 10) return { totalCount: 0, items: [] };
  const totalCount = readU64BE(b, 0);
  const returned = readU16BE(b, 8);
  const items = [];
  let pos = 10;
  for (let i = 0; i < returned && pos + HFS_REPLICA_WIRE_REC_LEN <= b.length; i++) {
    const rec = _decodeWireRecordAt(b, pos);
    if (rec) items.push(rec);
    pos += HFS_REPLICA_WIRE_REC_LEN;
  }
  return { totalCount, items };
}

/**
 * Synthesize the deterministic implicit `PRIMARY_ACTIVE` anchor record for an HFS contract
 * when a subnet has no explicit redirect/migration entry for `contractAddr`.
 */
export function buildImplicitPrimaryReplicaRecord({
  chainUuid,
  contractAddr,
  typeName = '',
  creatorEoa = '',
  creatorIdentity = '',
}) {
  const addr = _normAddr(contractAddr);
  const normCid = chainUuid ? normalizeSubnetScopeKey({ chainUuid }) : '';
  const lid = normCid && addr !== ZERO_ADDR ? computeHfsGenesisLineageId(normCid, addr) : '';
  return {
    explicit: false,
    rawFlag: REPLICA_FLAGS.PRIMARY_ACTIVE,
    replicaFlag: REPLICA_FLAGS.PRIMARY_ACTIVE,
    replicaFlagName: 'PRIMARY_ACTIVE',
    replicaFlagLabel: REPLICA_FLAG_LABELS[REPLICA_FLAGS.PRIMARY_ACTIVE],
    isRedirected: false,
    isWritable: true,
    contractAddr: addr,
    localChainUuid: normCid,
    lineageIdHex: lid,
    typeIdHex: typeName ? encodeHfsTypeId(typeName) : ZERO_BYTES32,
    typeName,
    migrationEpoch: 0,
    updatedBlock: 0,
    controllerEoa: creatorEoa ? String(creatorEoa).toLowerCase() : '',
    controllerIdentity: creatorIdentity ? String(creatorIdentity).toLowerCase() : '',
    originChainUuid: normCid,
    originAddr: addr,
    activeChainUuid: normCid,
    activeAddr: addr,
    prevChainUuid: '',
    prevAddr: '',
  };
}

/**
 * Batch-query `HfsReplicaRegistry` on a subnet for any number of HFS contract addresses
 * to check for retired/redirected pointers (falls back cleanly to implicit active records).
 */
export async function fetchSubnetReplicasBatch(
  rpcUrl,
  contractAddrs = [],
  { replicaRegistryAddr = '', chainUuid = '', fallbackItemsByAddr = null } = {}
) {
  const cleanAddrs = Array.from(
    new Set(
      (contractAddrs || [])
        .map((a) => String(a || '').trim().toLowerCase())
        .filter((a) => /^0x[0-9a-f]{40}$/.test(a) && a !== ZERO_ADDR)
    )
  );
  const byAddr = new Map();
  if (!cleanAddrs.length) return byAddr;

  let repReg = String(replicaRegistryAddr || '').trim().toLowerCase();
  let effChainUuid = chainUuid;
  if (!repReg || !effChainUuid) {
    const [chainInfo, sovCtx] = await Promise.all([
      effChainUuid
        ? Promise.resolve({ chainUuid: effChainUuid })
        : slxResolveSubnetChainInfo(rpcUrl).catch(() => null),
      repReg ? Promise.resolve({ hfsReplicaRegistry: repReg }) : resolveSovereignRegistryContext(rpcUrl),
    ]);
    if (!effChainUuid && chainInfo?.chainUuid) effChainUuid = chainInfo.chainUuid;
    if (!repReg && sovCtx?.hfsReplicaRegistry) repReg = sovCtx.hfsReplicaRegistry;
  }

  if (repReg && /^0x[0-9a-f]{40}$/.test(repReg) && repReg !== ZERO_ADDR) {
    try {
      const chunks = [];
      for (let i = 0; i < cleanAddrs.length; i += 48) {
        chunks.push(cleanAddrs.slice(i, i + 48));
      }
      const pages = await Promise.all(
        chunks.map((chunk) =>
          slxNodeRpc(rpcUrl, 'eth_call', [
            { to: repReg, data: HfsReplicaAbi.getReplicasBatch(chunk) },
            'latest',
          ]).then(decodeHfsReplicasBatchHex)
        )
      );
      for (const list of pages) {
        for (const rec of list) {
          byAddr.set(rec.contractAddr, rec);
        }
      }
    } catch (_) {}
  }

  for (const addr of cleanAddrs) {
    if (!byAddr.has(addr)) {
      const fb = fallbackItemsByAddr?.get?.(addr) || null;
      byAddr.set(
        addr,
        buildImplicitPrimaryReplicaRecord({
          chainUuid: effChainUuid,
          contractAddr: addr,
          typeName: fb?.typeName || '',
          creatorEoa: fb?.creatorEoa || '',
          creatorIdentity: fb?.creatorIdentity || '',
        })
      );
    }
  }
  return byAddr;
}

function _buildRoutingBadge(entry, subnetByUuid) {
  const actSub = subnetByUuid.get(entry.activeTarget?.chainUuid || '');
  const origSub = subnetByUuid.get(entry.originTarget?.chainUuid || '');
  const actSubLabel =
    actSub?.shortLabel || actSub?.name || entry.activeTarget?.chainUuid?.slice(0, 8) || 'active subnet';
  const origSubLabel =
    origSub?.shortLabel || origSub?.name || entry.originTarget?.chainUuid?.slice(0, 8) || 'origin subnet';

  switch (entry.effectiveStatus) {
    case 'REDIRECTED':
      return {
        icon: '↪️',
        shortText: `ROUTES TO ${actSubLabel}`,
        tone: 'slate',
        bannerTitle: `↪️ Redirected to ${actSubLabel}`,
        bannerBody: `This retired deployment automatically routes requests to ${actSubLabel} (${shortHex(entry.activeTarget?.contractAddr || '')}).`,
      };
    case 'UNVERIFIED_DIFF_KEY':
      return {
        icon: '⚠️',
        shortText: 'UNVERIFIED KEY',
        tone: 'red',
        bannerTitle: `⚠️ Unverified Cross-Subnet Duplicate — Different Controlling Keypair`,
        bannerBody: `An earlier deployment with the same name exists on ${origSubLabel} (${shortHex(entry.duplicateOf?.primaryAddr || '')}) controlled by a different keypair (${shortHex(entry.duplicateOf?.controllerEoa || '')}). Verify the controller Identity & key before interacting.`,
      };
    case 'UNFINALIZED_MIGRATION':
      return {
        icon: '⏳',
        shortText: 'CUTOVER PENDING',
        tone: 'amber',
        bannerTitle: `⏳ Unfinalized Migration Target — Source Subnet Still Active`,
        bannerBody: `The prior subnet has not yet recorded migrateOut(). Requests continue routing to ${actSubLabel}.`,
      };
    case 'SUPERSEDED_EPOCH':
      return {
        icon: '↪️',
        shortText: `ROUTES TO ${actSubLabel}`,
        tone: 'slate',
        bannerTitle: `↪️ Superseded Epoch — Active on ${actSubLabel}`,
        bannerBody: `A newer migration epoch is active on ${actSubLabel} (${shortHex(entry.activeTarget?.contractAddr || '')}).`,
      };
    default:
      return {
        icon: '📡',
        shortText: entry.subnetShortLabel || 'ACTIVE',
        tone: 'emerald',
        bannerTitle: '',
        bannerBody: '',
      };
  }
}

/**
 * Pure deterministic cross-subnet HFS routing & single-active-subnet reconciler.
 *
 * Guarantees:
 *  1. **Zero Copies:** Every retired/deprecated deployment (`MIGRATED_OUT` or legacy byte `2`) is
 *     classified `REDIRECTED` (`isRedirected = true`, `hiddenFromSelector = true`) and resolves directly
 *     to its single authoritative `activeTarget` `(chainUuid, rpcUrl, contractAddr)`.
 *  2. **Single Active Subnet Per Lineage:** Rejects split-brain unfinalized migrations where a
 *     `migrationEpoch > 0` target claims `PRIMARY_ACTIVE` while its `prevChainUuid` source is still active.
 *  3. **Impersonation Detection (`UNVERIFIED_DIFF_KEY`):** Detects cross-subnet name duplicates
 *     deployed by a different controlling keypair.
 */
export function reconcileCrossSubnetHfsCatalog(
  subnetCatalogs = [],
  { walletEoa = '', walletIdentitiesBySubnet = {} } = {}
) {
  const myEoa = String(walletEoa || '').trim().toLowerCase();
  const myIdentitySet = new Set(
    Object.values(walletIdentitiesBySubnet || {})
      .map((r) => String(r?.identityAddr || '').toLowerCase())
      .filter(Boolean)
  );

  const subnetByUuid = new Map();
  const rawEntries = [];

  for (const subCat of subnetCatalogs) {
    const sub = subCat.subnet || {};
    const chainUuid = normalizeSubnetScopeKey({
      chainUuid: sub.chainUuid || '',
      rpcUrl: sub.rpcUrl || '',
    });
    const normSub = { ...sub, chainUuid };
    subnetByUuid.set(chainUuid, normSub);

    const replicasByAddr = subCat.replicasByAddr || new Map();
    for (const item of subCat.items || []) {
      const addrLow = String(item.primaryAddr || '').toLowerCase();
      const rep =
        replicasByAddr.get(addrLow) ||
        buildImplicitPrimaryReplicaRecord({
          chainUuid,
          contractAddr: addrLow,
          typeName: subCat.typeName || '',
          creatorEoa: item.creatorEoa || '',
          creatorIdentity: item.creatorIdentity || '',
        });

      const effControllerEoa = (rep.controllerEoa || item.creatorEoa || '').toLowerCase();
      const effControllerId = (rep.controllerIdentity || item.creatorIdentity || '').toLowerCase();
      const lineageIdHex = rep.lineageIdHex || computeHfsGenesisLineageId(chainUuid, addrLow);

      rawEntries.push({
        ...item,
        subnet: normSub,
        subnetChainUuid: chainUuid,
        subnetKey: normSub.key || chainUuid,
        subnetName: normSub.name || chainUuid,
        subnetShortLabel: normSub.shortLabel || normSub.name || chainUuid.slice(0, 8),
        subnetRpcUrl: normSub.rpcUrl || '',
        crossSubnetSelectionKey: `${chainUuid}::${item.selectionKey || addrLow}`,
        replica: {
          ...rep,
          localChainUuid: rep.localChainUuid || chainUuid,
          lineageIdHex,
          controllerEoa: effControllerEoa,
          controllerIdentity: effControllerId,
        },
        lineageIdHex,
        controllerEoa: effControllerEoa,
        controllerIdentity: effControllerId,
        isControlledByWallet: Boolean(
          (myEoa && effControllerEoa === myEoa) ||
            (effControllerId && myIdentitySet.has(effControllerId))
        ),
      });
    }
  }

  const bySubnetAddr = new Map();
  const byLineage = new Map();
  for (const entry of rawEntries) {
    bySubnetAddr.set(`${entry.subnetChainUuid}:${entry.primaryAddr}`, entry);
    if (!byLineage.has(entry.lineageIdHex)) {
      byLineage.set(entry.lineageIdHex, []);
    }
    byLineage.get(entry.lineageIdHex).push(entry);
  }

  const lineages = new Map();

  for (const [lineageIdHex, group] of byLineage.entries()) {
    const validActives = [];
    for (const e of group) {
      if (e.replica.isRedirected || e.replica.replicaFlag !== REPLICA_FLAGS.PRIMARY_ACTIVE) {
        continue;
      }
      if (e.replica.migrationEpoch > 0 && e.replica.prevChainUuid && e.replica.prevAddr) {
        const prevEntry = bySubnetAddr.get(`${e.replica.prevChainUuid}:${e.replica.prevAddr}`);
        if (prevEntry && !prevEntry.replica.isRedirected) {
          e._unfinalizedMigration = true;
          continue;
        }
      }
      validActives.push(e);
    }

    validActives.sort((a, b) => {
      if (b.replica.migrationEpoch !== a.replica.migrationEpoch) {
        return b.replica.migrationEpoch - a.replica.migrationEpoch;
      }
      const aIsGenesis =
        a.replica.originChainUuid === a.subnetChainUuid && a.replica.originAddr === a.primaryAddr
          ? 1
          : 0;
      const bIsGenesis =
        b.replica.originChainUuid === b.subnetChainUuid && b.replica.originAddr === b.primaryAddr
          ? 1
          : 0;
      return bIsGenesis - aIsGenesis;
    });

    const soleActive = validActives[0] || null;

    let activeTarget = soleActive
      ? {
          chainUuid: soleActive.subnetChainUuid,
          subnetKey: soleActive.subnetKey,
          subnetName: soleActive.subnetName,
          shortLabel: soleActive.subnetShortLabel,
          rpcUrl: soleActive.subnetRpcUrl,
          contractAddr: soleActive.primaryAddr,
        }
      : null;

    if (!activeTarget) {
      const pointerSource = [...group].sort(
        (a, b) => b.replica.migrationEpoch - a.replica.migrationEpoch
      )[0];
      if (pointerSource?.replica?.activeChainUuid && pointerSource?.replica?.activeAddr) {
        const sub = subnetByUuid.get(pointerSource.replica.activeChainUuid);
        activeTarget = {
          chainUuid: pointerSource.replica.activeChainUuid,
          subnetKey: sub?.key || pointerSource.replica.activeChainUuid,
          subnetName: sub?.name || pointerSource.replica.activeChainUuid,
          shortLabel:
            sub?.shortLabel ||
            sub?.name ||
            pointerSource.replica.activeChainUuid.slice(0, 8),
          rpcUrl: sub?.rpcUrl || '',
          contractAddr: pointerSource.replica.activeAddr,
        };
      }
    }

    const sampleOrigin = group[0]?.replica || {};
    const origSub = subnetByUuid.get(sampleOrigin.originChainUuid || '');
    const originTarget = {
      chainUuid: sampleOrigin.originChainUuid || group[0]?.subnetChainUuid || '',
      subnetKey: origSub?.key || sampleOrigin.originChainUuid || '',
      subnetName: origSub?.name || sampleOrigin.originChainUuid || '',
      shortLabel:
        origSub?.shortLabel ||
        origSub?.name ||
        (sampleOrigin.originChainUuid || '').slice(0, 8),
      rpcUrl: origSub?.rpcUrl || '',
      contractAddr: sampleOrigin.originAddr || group[0]?.primaryAddr || '',
    };

    for (const e of group) {
      let effectiveStatus = 'PRIMARY_ACTIVE';
      let isRedirected = false;
      let isWritable = false;

      if (e.replica.isRedirected || e.meta?.deprecatedDuplicate) {
        effectiveStatus = 'REDIRECTED';
        isRedirected = true;
        isWritable = false;
      } else if (e._unfinalizedMigration) {
        effectiveStatus = 'UNFINALIZED_MIGRATION';
        isRedirected = true;
        isWritable = false;
      } else if (soleActive && soleActive !== e) {
        effectiveStatus = 'SUPERSEDED_EPOCH';
        isRedirected = true;
        isWritable = false;
      } else {
        effectiveStatus = 'PRIMARY_ACTIVE';
        isRedirected = false;
        isWritable = true;
      }

      e.effectiveFlag = e.replica.replicaFlag;
      e.effectiveStatus = effectiveStatus;
      e.isRedirected = isRedirected;
      e.hiddenFromSelector = isRedirected;
      e.isWritable = isWritable;
      e.originTarget = originTarget;
      e.activeTarget = activeTarget
        ? {
            ...activeTarget,
            isLocalSubnet:
              activeTarget.chainUuid === e.subnetChainUuid &&
              activeTarget.contractAddr === e.primaryAddr,
          }
        : null;
    }

    lineages.set(lineageIdHex, {
      lineageIdHex,
      originTarget,
      activeTarget,
      soleActiveEntry: soleActive,
      replicas: group,
    });
  }

  // Detect unflagged cross-subnet label duplicates deployed by a DIFFERENT controlling keypair
  const primariesByNormLabel = new Map();
  for (const e of rawEntries) {
    if (e.effectiveStatus !== 'PRIMARY_ACTIVE') continue;
    const normLbl = String(e.label || '')
      .trim()
      .toLowerCase()
      .replace(/\s+/g, ' ');
    if (!normLbl || normLbl.length < 3) continue;
    if (!primariesByNormLabel.has(normLbl)) {
      primariesByNormLabel.set(normLbl, []);
    }
    primariesByNormLabel.get(normLbl).push(e);
  }

  for (const sameLabelGroup of primariesByNormLabel.values()) {
    if (sameLabelGroup.length < 2) continue;
    const distinctSubnets = new Set(sameLabelGroup.map((x) => x.subnetChainUuid));
    if (distinctSubnets.size < 2) continue;
    const distinctControllers = new Set(
      sameLabelGroup.map((x) => x.controllerEoa).filter(Boolean)
    );
    if (distinctControllers.size < 2) continue;

    const sorted = [...sameLabelGroup].sort((a, b) => {
      if (a.isControlledByWallet !== b.isControlledByWallet) {
        return a.isControlledByWallet ? -1 : 1;
      }
      if (a.replica.explicit !== b.replica.explicit) {
        return a.replica.explicit ? -1 : 1;
      }
      return (a.createdBlock || 0) - (b.createdBlock || 0);
    });
    const canonical = sorted[0];
    for (let i = 1; i < sorted.length; i++) {
      const suspect = sorted[i];
      if (
        suspect.subnetChainUuid !== canonical.subnetChainUuid &&
        suspect.controllerEoa &&
        canonical.controllerEoa &&
        suspect.controllerEoa !== canonical.controllerEoa &&
        !suspect.replica.explicit
      ) {
        suspect.effectiveStatus = 'UNVERIFIED_DIFF_KEY';
        suspect.duplicateOf = canonical;
        suspect.originTarget = {
          chainUuid: canonical.subnetChainUuid,
          subnetKey: canonical.subnetKey,
          subnetName: canonical.subnetName,
          shortLabel: canonical.subnetShortLabel,
          rpcUrl: canonical.subnetRpcUrl,
          contractAddr: canonical.primaryAddr,
        };
      }
    }
  }

  const activeEntries = [];
  const redirectedEntries = [];
  for (const e of rawEntries) {
    e.badge = _buildRoutingBadge(e, subnetByUuid);
    if (e.hiddenFromSelector) {
      redirectedEntries.push(e);
    } else {
      activeEntries.push(e);
    }
  }

  return {
    entries: rawEntries,
    activeEntries,
    redirectedEntries,
    lineages,
    bySubnetAddr,
    subnetByUuid,
  };
}

async function _sendReplicaTx({
  wallet,
  rpcUrl,
  to,
  dataHex,
  extraTargets = [],
  fnLabel = 'replicaTx',
}) {
  const myEoa = wallet.keypair.address;
  const [chainInfo, nonceHex] = await Promise.all([
    slxResolveSubnetChainInfo(rpcUrl),
    slxNodeRpc(rpcUrl, 'eth_getTransactionCount', [myEoa, 'latest']),
  ]);
  const nonce = BigInt(nonceHex);
  const signed = signOrderedLexiconTx({
    privateKey: wallet.keypair.privateKey,
    nonce,
    to,
    data: dataHex,
    gasLimit: 5_500_000n,
    chainId: chainInfo.u53ChainId,
    extraTargets: Array.from(new Set([to, ...extraTargets].filter(Boolean).map(_normAddr))),
  });
  const txHash = await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [signed.raw]);
  const rcpt = await slxWaitForReceipt((m, p) => slxNodeRpc(rpcUrl, m, p), txHash, {
    timeoutMs: 48_000,
    fallbackPollMs: 240,
  });
  if (!rcpt || rcpt.status !== '0x1') {
    throw new Error(`HfsReplicaRegistry ${fnLabel} reverted on ${rpcUrl} (${shortHex(txHash)})`);
  }
  wallet.recordExternalRpcTx?.({
    txHash,
    rawTx: signed.raw,
    from: myEoa,
    to,
    contractLabel: 'HfsReplicaRegistry',
    fnLabel,
    dataHex,
    blockNumber: Number(BigInt(rcpt.blockNumber || 0)),
    nonce: Number(nonce),
  });
  return { txHash, receipt: rcpt, chainInfo };
}

export async function registerPrimaryHfsOnChain({
  wallet,
  rpcUrl = getDefaultNodeWsUrl(),
  replicaRegistryAddr = '',
  contractAddr,
  typeName,
  controllerIdentity = '',
}) {
  const sovCtx = replicaRegistryAddr
    ? { hfsReplicaRegistry: replicaRegistryAddr }
    : await resolveSovereignRegistryContext(rpcUrl);
  const repReg = _normAddr(sovCtx.hfsReplicaRegistry);
  if (repReg === ZERO_ADDR) {
    throw new Error(`No HfsReplicaRegistry deployed on subnet (${rpcUrl})`);
  }
  const idAddr =
    controllerIdentity ||
    wallet.getIdentityRecord(wallet.keypair.address, { rpcUrl })?.identityAddr ||
    ZERO_ADDR;
  const cd = HfsReplicaAbi.registerPrimary(contractAddr, typeName, idAddr);
  return _sendReplicaTx({
    wallet,
    rpcUrl,
    to: repReg,
    dataHex: cd,
    extraTargets: [contractAddr, idAddr !== ZERO_ADDR ? idAddr : ''],
    fnLabel: `registerPrimary(${typeName}, ${shortHex(contractAddr)})`,
  });
}

/**
 * Multi-Subnet Client State Coordinator & Cross-Subnet Request Router.
 *
 * Connects concurrently to all configured/on-chain SuperLexicon subnets using a single unified
 * keypair, discovers HFS instances across subnets without copies, and routes reads & transactions
 * directly to the subnet where each HFS lives.
 */
export class SlxMultiSubnetManager {
  constructor({ wallet = null, subnets = null } = {}) {
    this.wallet = wallet;
    this._explicitSubnets = Array.isArray(subnets) ? subnets : null;
    this._connectedSubnets = [];
    this._lastDiscoveryAt = 0;
  }

  /**
   * Discover and probe all configured & on-chain registered subnets concurrently, resolving each
   * subnet's 128-bit `chainUuid`, `u53ChainId`, `hfsRegistry`, `hfsReplicaRegistry`, and the
   * user's per-subnet `IdentityRecord` controlled by the unified `wallet.keypair`.
   */
  async discoverConnectedSubnets({ force = false, verifyIdentities = true } = {}) {
    if (!force && this._connectedSubnets.length && Date.now() - this._lastDiscoveryAt < 10_000) {
      return this._connectedSubnets;
    }

    let candidates = [];
    if (this._explicitSubnets?.length) {
      candidates = [...this._explicitSubnets];
    } else {
      const baseList = SlxSubnetManager.listSubnets();
      candidates = [...baseList];

      if (candidates.length < 2 && candidates[0]?.rpcUrl) {
        try {
          const { subnets: onChainSubs } = await fetchOnChainSubnets({
            rpcUrl: candidates[0].rpcUrl,
          });
          const isHttps =
            typeof window !== 'undefined' &&
            (window.location?.protocol === 'https:' ||
              String(window.location?.hostname || '').toLowerCase().endsWith('superlexicon.com'));
          for (const oc of onChainSubs || []) {
            if (oc.forming || String(oc.transport || '').toLowerCase() === 'tcp') continue;
            const rpc = isHttps
              ? oc.publicRpcUrls?.[0] || ''
              : oc.lanRpcUrls?.[0] || oc.publicRpcUrls?.[0] || '';
            if (!rpc) continue;
            if (
              !candidates.some(
                (c) =>
                  String(c.subnetId || '').toLowerCase() === String(oc.subnetId || '').toLowerCase() ||
                  String(c.rpcUrl || '').toLowerCase() === String(rpc).toLowerCase()
              )
            ) {
              candidates.push({
                key: oc.subnetId === '61e42a33' ? 'subnet2' : `subnet_${oc.subnetId}`,
                subnetId: oc.subnetId,
                name: oc.name,
                shortLabel: oc.shortLabel || oc.name,
                transport: oc.transport,
                channelHz: oc.channelHz,
                rpcUrl: rpc,
                hfsRegistry: oc.hfsRegistry || '',
                contracts: oc.contracts || {},
              });
            }
          }
        } catch (_) {}
      }
    }

    const probed = await Promise.all(
      candidates
        .filter((c) => Boolean(c?.rpcUrl))
        .map(async (c) => {
          try {
            const [chainInfo, sovCtx] = await Promise.all([
              slxResolveSubnetChainInfo(c.rpcUrl),
              resolveSovereignRegistryContext(c.rpcUrl),
            ]);
            const hfsRegistry = (c.hfsRegistry || sovCtx.hfsRegistry || '').toLowerCase();
            const hfsReplicaRegistry = (
              c.hfsReplicaRegistry ||
              c.contracts?.hfsReplicaRegistry ||
              sovCtx.hfsReplicaRegistry ||
              ''
            ).toLowerCase();
            if (chainInfo.chainUuid) {
              registerSubnetRegistryOverrides(chainInfo.chainUuid, {
                chainUuid: chainInfo.chainUuid,
                rpcUrl: c.rpcUrl,
                hfsRegistry,
                hfsReplicaRegistry,
                uniqueIdentityRegistry: sovCtx.uniqueIdentityRegistry,
              });
            }
            let identityRecord = null;
            if (this.wallet) {
              identityRecord = verifyIdentities
                ? await this.wallet
                    .resolveVerifiedIdentity(c.rpcUrl, { chainUuid: chainInfo.chainUuid })
                    .catch(() =>
                      this.wallet.getIdentityRecord(this.wallet.keypair.address, {
                        chainUuid: chainInfo.chainUuid,
                        rpcUrl: c.rpcUrl,
                      })
                    )
                : this.wallet.getIdentityRecord(this.wallet.keypair.address, {
                    chainUuid: chainInfo.chainUuid,
                    rpcUrl: c.rpcUrl,
                  });
            }
            return {
              ...c,
              online: true,
              chainUuid: chainInfo.chainUuid,
              u53ChainId: chainInfo.u53ChainId,
              hfsRegistry,
              hfsReplicaRegistry,
              uniqueIdentityRegistry: sovCtx.uniqueIdentityRegistry || '',
              sovereignCharter: sovCtx.sovereignCharter || '',
              manifest: sovCtx.manifest || null,
              identityRecord,
            };
          } catch (_) {
            const fallbackUuid = normalizeSubnetScopeKey({
              chainUuid: c.chainUuid || '',
              rpcUrl: c.rpcUrl || '',
            });
            return {
              ...c,
              online: false,
              chainUuid: fallbackUuid,
              u53ChainId: 0n,
              hfsRegistry: (c.hfsRegistry || '').toLowerCase(),
              hfsReplicaRegistry: (c.hfsReplicaRegistry || '').toLowerCase(),
              uniqueIdentityRegistry: '',
              sovereignCharter: '',
              manifest: null,
              identityRecord: this.wallet
                ? this.wallet.getIdentityRecord(this.wallet.keypair.address, {
                    chainUuid: fallbackUuid,
                    rpcUrl: c.rpcUrl,
                  })
                : null,
            };
          }
        })
    );

    const dedup = new Map();
    for (const s of probed) {
      const prev = dedup.get(s.chainUuid);
      if (!prev || (!prev.online && s.online)) {
        dedup.set(s.chainUuid, s);
      }
    }
    this._connectedSubnets = Array.from(dedup.values());
    this._lastDiscoveryAt = Date.now();
    return this._connectedSubnets;
  }

  /**
   * Ensure the user's unified `wallet.keypair` has a deployed & verified `Identity` HFS on
   * `targetSubnet` without overwriting their keypair or any other subnet's `IdentityRecord`.
   */
  async ensureIdentityOnSubnet(targetSubnet, { preferredNickname = '', onStatus = null } = {}) {
    if (!this.wallet) throw new Error('SlxMultiSubnetManager requires a wallet instance');
    const rpcUrl = typeof targetSubnet === 'string' ? targetSubnet : targetSubnet?.rpcUrl;
    if (!rpcUrl) throw new Error('Target subnet rpcUrl is required');

    const existing = await this.wallet.resolveVerifiedIdentity(rpcUrl, { force: true });
    if (existing?.identityAddr) return existing;

    const nick =
      preferredNickname ||
      this.wallet.getPreferredNickname(this.wallet.keypair.address, { rpcUrl }) ||
      `user_${this.wallet.keypair.address.slice(2, 6).toLowerCase()}`;
    return this.wallet.deployUnifiedIdentityWithNickname(nick, { rpcUrl, onStatus });
  }

  /**
   * Fetch all registered HFS deployments of `typeName` across ALL connected subnets concurrently,
   * collapse retired/redirected duplicates into `redirectedEntries`, and return `activeEntries`
   * (strictly 1 anchored subnet per active HFS, zero copies).
   */
  async fetchMultiSubnetHfsCatalog(typeName, { forceSubnetDiscovery = false } = {}) {
    const subnets = await this.discoverConnectedSubnets({ force: forceSubnetDiscovery });
    const onlineSubnets = subnets.filter((s) => s.online && s.rpcUrl);

    const subnetCatalogs = await Promise.all(
      onlineSubnets.map(async (subnet) => {
        try {
          const items = await fetchRegisteredHfsByType(typeName, {
            rpcUrl: subnet.rpcUrl,
            registryAddr: subnet.hfsRegistry || null,
          });
          const byAddrFb = new Map(
            items.map((it) => [String(it.primaryAddr).toLowerCase(), { ...it, typeName }])
          );
          const replicasByAddr = await fetchSubnetReplicasBatch(
            subnet.rpcUrl,
            items.map((it) => it.primaryAddr),
            {
              replicaRegistryAddr: subnet.hfsReplicaRegistry,
              chainUuid: subnet.chainUuid,
              fallbackItemsByAddr: byAddrFb,
            }
          );
          return { subnet, typeName, items, replicasByAddr };
        } catch (_) {
          return { subnet, typeName, items: [], replicasByAddr: new Map() };
        }
      })
    );

    const reconciled = reconcileCrossSubnetHfsCatalog(subnetCatalogs, {
      walletEoa: this.wallet?.keypair?.address || '',
      walletIdentitiesBySubnet: this.wallet ? this.wallet.getAllSubnetIdentities() : {},
    });
    return {
      subnets,
      onlineSubnets,
      ...reconciled,
    };
  }

  /**
   * Resolve the single authoritative subnet & contract address for an HFS, following any retired
   * redirect pointers (`MIGRATED_OUT` / deprecated duplicates) or searching across connected
   * subnets when a bare `contractAddr` lives on another subnet.
   */
  async resolveHfsRoute({
    chainUuid = '',
    rpcUrl = '',
    contractAddr,
    typeName = '',
    forceSubnetDiscovery = false,
  } = {}) {
    const addrLow = _normAddr(contractAddr);
    if (addrLow === ZERO_ADDR) {
      throw new Error('resolveHfsRoute requires a valid 20-byte HFS contractAddr');
    }

    const subnets = await this.discoverConnectedSubnets({
      force: forceSubnetDiscovery,
      verifyIdentities: false,
    });
    const onlineSubnets = subnets.filter((s) => s.online && s.rpcUrl);
    const byUuid = new Map(subnets.map((s) => [s.chainUuid, s]));

    let startSub = null;
    if (chainUuid) {
      const normCid = normalizeSubnetScopeKey({ chainUuid });
      startSub = byUuid.get(normCid) || null;
    }
    if (!startSub && rpcUrl) {
      startSub =
        onlineSubnets.find(
          (s) => String(s.rpcUrl || '').toLowerCase() === String(rpcUrl).toLowerCase()
        ) || null;
      if (!startSub) {
        const info = await slxResolveSubnetChainInfo(rpcUrl).catch(() => null);
        if (info?.chainUuid) startSub = byUuid.get(info.chainUuid) || null;
      }
    }

    // Helper: inspect a specific subnet for `(addrLow)` redirect record or deployed bytecode
    const probeOnSubnet = async (sub) => {
      if (!sub?.rpcUrl) return null;
      // 1. Check manifest-level deprecated duplicate redirects (e.g. Subnet 2 sovereign duplicates -> Subnet 1)
      let manifest = sub.manifest;
      if (!manifest) {
        const subManifestUrl =
          sub.manifestUrl ||
          (String(sub.key || '').toLowerCase() === 'subnet2'
            ? '/contracts/subnet2-deployments.json'
            : '/contracts/subnet1-deployments.json');
        const hyd = await SlxHfsCache.hydrateWithManifest(subManifestUrl).catch(() => null);
        manifest = hyd?.manifest || null;
      }
      const sov = manifest?.sovereignSuperlexicon;
      const activeCid = sov?.activeChainUuid || sov?.redirectToChainUuid || '';
      if (activeCid && activeCid !== sub.chainUuid) {
        if (
          sov?.corporateCharter &&
          String(sov.corporateCharter).toLowerCase() === addrLow &&
          sov?.activeCorporateCharter
        ) {
          return {
            redirectToChainUuid: activeCid,
            redirectToAddr: String(sov.activeCorporateCharter).toLowerCase(),
          };
        }
        if (
          sov?.diligenceVault &&
          String(sov.diligenceVault).toLowerCase() === addrLow &&
          sov?.activeDiligenceVault
        ) {
          return {
            redirectToChainUuid: activeCid,
            redirectToAddr: String(sov.activeDiligenceVault).toLowerCase(),
          };
        }
      }

      // 2. Check on-chain `HfsReplicaRegistry` redirect record if registry exists on `sub`
      if (sub.hfsReplicaRegistry && sub.hfsReplicaRegistry !== ZERO_ADDR) {
        const repMap = await fetchSubnetReplicasBatch(sub.rpcUrl, [addrLow], {
          replicaRegistryAddr: sub.hfsReplicaRegistry,
          chainUuid: sub.chainUuid,
        }).catch(() => new Map());
        const rep = repMap.get(addrLow);
        if (rep?.isRedirected && rep.activeChainUuid && rep.activeAddr) {
          return {
            redirectToChainUuid: rep.activeChainUuid,
            redirectToAddr: rep.activeAddr,
          };
        }
        if (rep?.explicit && rep.replicaFlag === REPLICA_FLAGS.PRIMARY_ACTIVE) {
          return { foundActive: true };
        }
      }

      // 3. Check whether `addrLow` actually has deployed contract code on `sub`
      const codeHex = await slxNodeRpc(sub.rpcUrl, 'eth_getCode', [addrLow, 'latest']).catch(
        () => '0x'
      );
      if (codeHex && codeHex !== '0x' && codeHex.length > 4) {
        return { foundActive: true };
      }
      return null;
    };

    const buildRouteResult = (sub, targetAddr, wasRedirected = false, redirectedFrom = null) => ({
      chainUuid: sub?.chainUuid || chainUuid || '',
      subnetKey: sub?.key || sub?.chainUuid || '',
      subnetName: sub?.name || sub?.chainUuid || '',
      shortLabel: sub?.shortLabel || sub?.name || (sub?.chainUuid || '').slice(0, 8),
      rpcUrl: sub?.rpcUrl || rpcUrl || getDefaultNodeWsUrl(),
      u53ChainId: sub?.u53ChainId || 0n,
      contractAddr: targetAddr,
      wasRedirected,
      redirectedFrom,
      subnet: sub || null,
    });

    // Follow up to 3 redirect hops if starting from a known subnet
    if (startSub) {
      let curSub = startSub;
      let curAddr = addrLow;
      let wasRedirected = false;
      const originRef = { chainUuid: startSub.chainUuid, contractAddr: addrLow };

      for (let hop = 0; hop < 3 && curSub; hop++) {
        const res = await probeOnSubnet(curSub);
        if (res?.redirectToChainUuid && res?.redirectToAddr) {
          wasRedirected = true;
          const nextSub = byUuid.get(res.redirectToChainUuid);
          curAddr = res.redirectToAddr;
          if (!nextSub || (nextSub.chainUuid === curSub.chainUuid && curAddr === addrLow)) {
            return {
              chainUuid: res.redirectToChainUuid,
              subnetKey: nextSub?.key || res.redirectToChainUuid,
              subnetName: nextSub?.name || res.redirectToChainUuid,
              shortLabel:
                nextSub?.shortLabel || nextSub?.name || res.redirectToChainUuid.slice(0, 8),
              rpcUrl: nextSub?.rpcUrl || '',
              u53ChainId: nextSub?.u53ChainId || 0n,
              contractAddr: curAddr,
              wasRedirected: true,
              redirectedFrom: originRef,
              subnet: nextSub || null,
            };
          }
          curSub = nextSub;
          continue;
        }
        if (res?.foundActive) {
          return buildRouteResult(curSub, curAddr, wasRedirected, wasRedirected ? originRef : null);
        }
        break;
      }
    }

    // Not active on `startSub` (or no `chainUuid` supplied): search across all other online subnets!
    if (typeName) {
      const cat = await this.fetchMultiSubnetHfsCatalog(typeName);
      const exactMatch =
        cat.activeEntries.find((e) => e.primaryAddr === addrLow) ||
        cat.redirectedEntries.find((e) => e.primaryAddr === addrLow);
      if (exactMatch) {
        if (exactMatch.isRedirected && exactMatch.activeTarget?.chainUuid) {
          const tgtSub = byUuid.get(exactMatch.activeTarget.chainUuid);
          return buildRouteResult(
            tgtSub,
            exactMatch.activeTarget.contractAddr,
            true,
            { chainUuid: exactMatch.subnetChainUuid, contractAddr: addrLow }
          );
        }
        return buildRouteResult(exactMatch.subnet, exactMatch.primaryAddr, false, null);
      }
    }

    const otherSubs = onlineSubnets.filter((s) => !startSub || s.chainUuid !== startSub.chainUuid);
    const probes = await Promise.all(
      otherSubs.map(async (sub) => ({ sub, res: await probeOnSubnet(sub) }))
    );
    for (const { sub, res } of probes) {
      if (res?.redirectToChainUuid && res?.redirectToAddr) {
        const tgtSub = byUuid.get(res.redirectToChainUuid);
        return buildRouteResult(tgtSub, res.redirectToAddr, true, {
          chainUuid: sub.chainUuid,
          contractAddr: addrLow,
        });
      }
      if (res?.foundActive) {
        return buildRouteResult(sub, addrLow, false, null);
      }
    }

    // Fallback to `startSub` or default RPC if unprobed/offline
    return buildRouteResult(startSub || onlineSubnets[0] || null, addrLow, false, null);
  }

  /**
   * Route a read-only `eth_call` directly to the subnet where `(chainUuid, contractAddr)` lives.
   */
  async routeCall({
    chainUuid = '',
    rpcUrl = '',
    contractAddr,
    dataHex,
    from = '',
    blockTag = 'latest',
    typeName = '',
  }) {
    const route = await this.resolveHfsRoute({ chainUuid, rpcUrl, contractAddr, typeName });
    if (!route.rpcUrl) {
      throw new Error(
        `Target subnet (${route.chainUuid || 'unknown'}) is not directly reachable over RPC`
      );
    }
    const callObj = {
      to: route.contractAddr,
      data: dataHex,
      ...(from ? { from: _normAddr(from) } : {}),
    };
    const resultHex = await slxNodeRpc(route.rpcUrl, 'eth_call', [callObj, blockTag]);
    return { resultHex, route };
  }

  /**
   * Sign a transaction with the user's unified `wallet.keypair` for the HFS's anchored subnet and
   * route it directly to that subnet's RPC (or forward via local RF node foreign-subnet relay if
   * the target subnet is only reachable over multi-hop RF roamers/repeaters).
   */
  async routeTransaction({
    chainUuid = '',
    rpcUrl = '',
    localRpcUrl = '',
    contractAddr,
    dataHex,
    value = 0n,
    gasLimit = 6_000_000n,
    extraTargets = [],
    typeName = '',
    fnLabel = 'routedTx',
    nonceOverride = null,
  }) {
    if (!this.wallet) {
      throw new Error('SlxMultiSubnetManager.routeTransaction requires a wallet instance');
    }
    const route = await this.resolveHfsRoute({
      chainUuid,
      rpcUrl: rpcUrl || localRpcUrl,
      contractAddr,
      typeName,
    });
    const myEoa = this.wallet.keypair.address;

    let targetChainId = route.u53ChainId;
    let nonceBig = nonceOverride !== null ? BigInt(nonceOverride) : null;

    if (route.rpcUrl) {
      const [info, nonceHex] = await Promise.all([
        targetChainId ? Promise.resolve({ u53ChainId: targetChainId }) : slxResolveSubnetChainInfo(route.rpcUrl),
        nonceBig !== null
          ? Promise.resolve(null)
          : slxNodeRpc(route.rpcUrl, 'eth_getTransactionCount', [myEoa, 'latest']),
      ]);
      if (!targetChainId && info?.u53ChainId) targetChainId = info.u53ChainId;
      if (nonceBig === null) nonceBig = BigInt(nonceHex || 0);
    } else {
      if (nonceBig === null) nonceBig = 0n;
    }

    const signed = signOrderedLexiconTx({
      privateKey: this.wallet.keypair.privateKey,
      nonce: nonceBig,
      to: route.contractAddr,
      value: BigInt(value || 0),
      data: dataHex,
      gasLimit: BigInt(gasLimit || 6_000_000n),
      chainId: targetChainId || 1337n,
      extraTargets: Array.from(
        new Set([route.contractAddr, ...extraTargets].filter(Boolean).map(_normAddr))
      ),
    });

    if (route.rpcUrl) {
      const txHash = await slxNodeRpc(route.rpcUrl, 'eth_sendRawTransaction', [signed.raw]);
      const receipt = await slxWaitForReceipt((m, p) => slxNodeRpc(route.rpcUrl, m, p), txHash, {
        timeoutMs: 48_000,
        fallbackPollMs: 240,
      });
      if (!receipt || receipt.status !== '0x1') {
        throw new Error(
          `Routed transaction ${fnLabel} reverted on ${route.shortLabel || route.chainUuid} (${shortHex(txHash)})`
        );
      }
      this.wallet.recordExternalRpcTx?.({
        txHash,
        rawTx: signed.raw,
        from: myEoa,
        to: route.contractAddr,
        contractLabel: typeName || 'RoutedHFS',
        fnLabel,
        dataHex,
        blockNumber: Number(BigInt(receipt.blockNumber || 0)),
        nonce: Number(nonceBig),
      });
      return {
        txHash,
        receipt,
        route,
        routedMode: 'direct',
      };
    }

    // Off-grid single-radio fallback: relay via local RF validator/roamer foreign-subnet queue
    const relayRpc = localRpcUrl || getDefaultNodeWsUrl();
    const txHash = await slxNodeRpc(relayRpc, 'slx_sendForeignTransaction', [
      { targetChainUuid: route.chainUuid, rawTx: signed.raw },
    ]);
    return {
      txHash,
      receipt: null,
      route,
      routedMode: 'rf-foreign-relay',
    };
  }

  /**
   * Perform a one-time subnet migration cutover from `sourceSubnet` to `targetSubnet` (zero copies):
   *  1. Deploys a fresh HFS instance on `targetSubnet` (unless `existingTargetAddr` is supplied).
   *  2. Retires the source deployment (`MIGRATED_OUT = 3`) on `sourceSubnet` with a redirect pointer.
   *  3. Activates `targetAddr` on `targetSubnet` as the sole `PRIMARY_ACTIVE (1)` at `epoch + 1`.
   */
  async migrateHfsToSubnet({
    typeName,
    sourceSubnet,
    targetSubnet,
    sourceInstance,
    existingTargetAddr = '',
    deployTargetFn = null,
    label = '',
    meta = {},
    onStatus = null,
  }) {
    if (!this.wallet) throw new Error('Wallet is required to migrate an HFS across subnets');

    const emit = (msg, pct = 0) => {
      if (typeof onStatus === 'function') {
        try {
          onStatus(msg, { pct });
        } catch (_) {}
      }
    };

    const [srcInfo, tgtInfo, srcSov, tgtSov] = await Promise.all([
      slxResolveSubnetChainInfo(sourceSubnet.rpcUrl),
      slxResolveSubnetChainInfo(targetSubnet.rpcUrl),
      resolveSovereignRegistryContext(sourceSubnet.rpcUrl),
      resolveSovereignRegistryContext(targetSubnet.rpcUrl),
    ]);
    if (srcInfo.chainUuid === tgtInfo.chainUuid) {
      throw new Error('Target subnet must differ from the currently active source subnet.');
    }

    const srcRepReg = _normAddr(sourceSubnet.hfsReplicaRegistry || srcSov.hfsReplicaRegistry);
    const tgtRepReg = _normAddr(targetSubnet.hfsReplicaRegistry || tgtSov.hfsReplicaRegistry);
    if (srcRepReg === ZERO_ADDR || tgtRepReg === ZERO_ADDR) {
      throw new Error('Both source and target subnets must have HfsReplicaRegistry deployed.');
    }

    const srcAddr = _normAddr(sourceInstance.primaryAddr);
    const srcRepMap = await fetchSubnetReplicasBatch(sourceSubnet.rpcUrl, [srcAddr], {
      replicaRegistryAddr: srcRepReg,
      chainUuid: srcInfo.chainUuid,
    });
    const srcRep = srcRepMap.get(srcAddr);
    if (srcRep && srcRep.replicaFlag !== REPLICA_FLAGS.PRIMARY_ACTIVE) {
      throw new Error(
        `Source HFS (${shortHex(srcAddr)}) is already retired/redirected (${srcRep.replicaFlagName}).`
      );
    }

    const lineageIdHex =
      srcRep?.lineageIdHex || computeHfsGenesisLineageId(srcInfo.chainUuid, srcAddr);
    const originChainUuid = srcRep?.originChainUuid || srcInfo.chainUuid;
    const originAddr = srcRep?.originAddr || srcAddr;
    const nextEpoch = Number(srcRep?.migrationEpoch || 0) + 1;

    emit(`Ensuring unified-keypair Identity on ${targetSubnet.name || tgtInfo.chainUuid}…`, 18);
    const targetIdentity = await this.ensureIdentityOnSubnet(targetSubnet);

    let targetAddr = _normAddr(existingTargetAddr);
    if (targetAddr === ZERO_ADDR) {
      if (typeof deployTargetFn !== 'function') {
        throw new Error('Provide deployTargetFn (or existingTargetAddr) to instantiate target HFS.');
      }
      const effLabel = String(label || sourceInstance.label || typeName).slice(0, 64);
      const mergedMeta = {
        ...(sourceInstance.meta || {}),
        ...(meta || {}),
        lineageId: lineageIdHex,
        originChainUuid,
        originAddr,
        migratedFromChainUuid: srcInfo.chainUuid,
        migratedFromAddr: srcAddr,
      };
      emit(`Deploying target HFS on ${targetSubnet.name || tgtInfo.chainUuid}…`, 38);
      const deployed = await deployTargetFn({
        wallet: this.wallet,
        rpcUrl: targetSubnet.rpcUrl,
        chainUuid: tgtInfo.chainUuid,
        u53ChainId: tgtInfo.u53ChainId,
        targetIdentity,
        sourceInstance,
        mode: 'MIGRATE',
        label: effLabel,
        meta: mergedMeta,
        metaExtra: mergedMeta,
        onStatus: (s) => emit(s, 45),
      });
      targetAddr = _normAddr(deployed?.primaryAddr || deployed?.contractAddr);
      if (targetAddr === ZERO_ADDR) {
        throw new Error('deployTargetFn did not return a valid target primaryAddr');
      }
      if (!deployed?.skipHfsRegistry && !deployed?.registeredInHfsRegistry) {
        await registerHfsInstanceOnChain({
          wallet: this.wallet,
          rpcUrl: targetSubnet.rpcUrl,
          registryAddr: targetSubnet.hfsRegistry || tgtSov.hfsRegistry,
          typeName,
          primaryAddr: targetAddr,
          label: deployed?.label || effLabel,
          meta: deployed?.meta || mergedMeta,
        });
      }
    }

    emit(
      `Retiring source HFS on ${sourceSubnet.name || srcInfo.chainUuid} with redirect pointer (Epoch #${nextEpoch})…`,
      68
    );
    const migOutCd = HfsReplicaAbi.migrateOut({
      contractAddr: srcAddr,
      typeIdOrName: typeName,
      targetChainUuid: tgtInfo.chainUuid,
      targetAddr,
    });
    const migOutRes = await _sendReplicaTx({
      wallet: this.wallet,
      rpcUrl: sourceSubnet.rpcUrl,
      to: srcRepReg,
      dataHex: migOutCd,
      extraTargets: [srcAddr],
      fnLabel: `migrateOut(${shortHex(srcAddr)} -> ${tgtInfo.chainUuid.slice(0, 6)}:${shortHex(targetAddr)})`,
    });

    emit(
      `Activating sole PRIMARY_ACTIVE on ${targetSubnet.name || tgtInfo.chainUuid} (Epoch #${nextEpoch})…`,
      88
    );
    const att = signHfsReplicaAttestation(this.wallet.keypair.privateKey, {
      replicaFlag: REPLICA_FLAGS.PRIMARY_ACTIVE,
      lineageIdHex,
      originChainUuid,
      originAddr,
      prevOrActiveChainUuid: srcInfo.chainUuid,
      prevOrActiveAddr: srcAddr,
      targetChainUuid: tgtInfo.chainUuid,
      targetAddr,
      migrationEpoch: nextEpoch,
    });

    const actCd = HfsReplicaAbi.activateMigrationTarget({
      contractAddr: targetAddr,
      typeIdOrName: typeName,
      lineageIdHex,
      originChainUuid,
      originAddr,
      prevChainUuid: srcInfo.chainUuid,
      prevAddr: srcAddr,
      migrationEpoch: nextEpoch,
      controllerEoa: this.wallet.keypair.address,
      controllerIdentity: targetIdentity?.identityAddr || ZERO_ADDR,
      sig65Bytes: att.sig65Bytes,
    });

    const actRes = await _sendReplicaTx({
      wallet: this.wallet,
      rpcUrl: targetSubnet.rpcUrl,
      to: tgtRepReg,
      dataHex: actCd,
      extraTargets: [targetAddr, targetIdentity?.identityAddr || ''],
      fnLabel: `activateMigrationTarget(${shortHex(targetAddr)}, epoch=${nextEpoch})`,
    });

    emit(`✓ HFS migrated — requests now route to ${targetSubnet.name || tgtInfo.chainUuid}!`, 100);
    return {
      lineageIdHex,
      migrationEpoch: nextEpoch,
      originChainUuid,
      originAddr,
      retiredSource: {
        chainUuid: srcInfo.chainUuid,
        rpcUrl: sourceSubnet.rpcUrl,
        contractAddr: srcAddr,
        replicaFlag: REPLICA_FLAGS.MIGRATED_OUT,
        txHash: migOutRes.txHash,
      },
      activeTarget: {
        chainUuid: tgtInfo.chainUuid,
        rpcUrl: targetSubnet.rpcUrl,
        contractAddr: targetAddr,
        replicaFlag: REPLICA_FLAGS.PRIMARY_ACTIVE,
        txHash: actRes.txHash,
      },
      attestationSigHex: att.sig65Hex,
    };
  }
}
