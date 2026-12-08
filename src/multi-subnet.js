/**
 * @superlexicon/sdk/multi-subnet
 *
 * Multi-Subnet Client State Coordinator (`SlxMultiSubnetManager`), On-Chain `HfsReplicaRegistry`
 * Codec & Attestation Signer (`HfsReplicaAbi`), Single-Active-Subnet Lineage Reconciliation,
 * and 1-Keypair Cross-Subnet Copy / Mirror / Migrate Workflows.
 *
 * Design Guarantees:
 *  1. **No Privileged "Home Subnet":** Any subnet is a first-class deployment target; the client
 *     connects concurrently to multiple subnets using the user's single unified secp256k1 keypair.
 *  2. **Strictly One Active Subnet Per HFS Lineage (`REPLICA_PRIMARY_ACTIVE = 1`):** At most one
 *     subnet holds active execution authority for a `lineageId` at any time. Migrating an HFS
 *     atomically tombstones the source deployment (`REPLICA_MIGRATED_OUT = 3`) at `epoch + 1`
 *     before activating the target deployment.
 *  3. **Explicit On-Chain Copy Flags (`REPLICA_MIRROR_COPY = 2`, `REPLICA_CLONE_COPY = 4`):**
 *     Every mirror or template copy carries `isCopy = true` on-chain with a secp256k1 controller
 *     attestation (`SLX_HFS_REPLICA_ATTEST_V1:`), while unflagged duplicates deployed on another
 *     subnet by a different keypair are automatically flagged as unverified copies.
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
  decodeAddrWord,
} from './abi.js';
import {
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
  '0x7beeb2b6f90de167bf697565fefe26d3222c8d9fb8041b557c19f0c172b4db52';

export const HFS_REPLICA_WIRE_REC_LEN = 268;
export const ERR_HFS_NOT_ACTIVE_REPLICA = -120;

export const REPLICA_FLAGS = Object.freeze({
  UNSET: 0,
  PRIMARY_ACTIVE: 1,
  MIRROR_COPY: 2,
  MIGRATED_OUT: 3,
  CLONE_COPY: 4,
});

export const REPLICA_FLAG_NAMES = Object.freeze({
  0: 'UNSET',
  1: 'PRIMARY_ACTIVE',
  2: 'MIRROR_COPY',
  3: 'MIGRATED_OUT',
  4: 'CLONE_COPY',
});

export const REPLICA_FLAG_LABELS = Object.freeze({
  0: 'Unregistered',
  1: 'Active Primary',
  2: 'Mirror Copy (Read-Only)',
  3: 'Migrated Out (Retired)',
  4: 'Clone Copy (Independent)',
});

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
 * Pack a 16-byte `ChainUuid` into a right-padded `bytes32` ABI word (`word[0..16] = uuid16`),
 * matching `hps_sdk::replica::word_from_chain_uuid16`.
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
 * Compute the permanent 32-byte `lineageId` of an HFS deployment from its birth
 * `(originChainUuid, originAddr)`, matching `hps_sdk::replica::compute_genesis_lineage_id`:
 *   `keccak256("SLX_HFS_LINEAGE_V1:" || originChainUuid16 || originAddr20)`
 */
export function computeHfsGenesisLineageId(originChainUuid, originAddr) {
  const cid16 = chainUuidToBytes16(originChainUuid);
  const addr20 = hexToBytes(_normAddr(originAddr)).slice(-20);
  const pre = concatBytes(utf8ToBytes('SLX_HFS_LINEAGE_V1:'), cid16, addr20);
  return bytesToHex(keccak256Bytes(pre), true);
}

function _normalizeTypeIdHex(typeIdOrName) {
  const s = String(typeIdOrName || '').trim();
  if (!s) return ZERO_BYTES32;
  if (/^0x[0-9a-fA-F]{64}$/.test(s)) return s.toLowerCase();
  return encodeHfsTypeId(s);
}

/**
 * Build the canonical 175-byte preimage for cross-subnet Copy / Mirror / Migration controller
 * attestations (`SLX_HFS_REPLICA_ATTEST_V1:`), matching `hps_sdk::replica::build_replica_attestation_preimage`.
 */
export function buildHfsReplicaAttestationPreimage({
  replicaFlag,
  lineageIdHex,
  originChainUuid,
  originAddr,
  prevOrActiveChainUuid,
  prevOrActiveAddr,
  targetChainUuid,
  targetAddr,
  migrationEpoch = 0,
}) {
  const flagByte = new Uint8Array([Number(replicaFlag) & 0xff]);
  const lid32 = hexToBytes(lineageIdHex || ZERO_BYTES32);
  if (lid32.length !== 32) {
    throw new Error('lineageIdHex must be a 32-byte hex value');
  }
  const origCid16 = chainUuidToBytes16(originChainUuid);
  const origAddr20 = hexToBytes(_normAddr(originAddr)).slice(-20);
  const prevCid16 = chainUuidToBytes16(prevOrActiveChainUuid);
  const prevAddr20 = hexToBytes(_normAddr(prevOrActiveAddr)).slice(-20);
  const tgtCid16 = chainUuidToBytes16(targetChainUuid);
  const tgtAddr20 = hexToBytes(_normAddr(targetAddr)).slice(-20);
  const epoch8 = _u64BEBytes(migrationEpoch);

  const pre = concatBytes(
    utf8ToBytes('SLX_HFS_REPLICA_ATTEST_V1:'),
    flagByte,
    lid32,
    origCid16,
    origAddr20,
    prevCid16,
    prevAddr20,
    tgtCid16,
    tgtAddr20,
    epoch8
  );
  if (pre.length !== 175) {
    throw new Error(`Invalid replica attestation preimage length: ${pre.length}`);
  }
  return pre;
}

/**
 * Sign a 65-byte recoverable secp256k1 controller attestation (`[r(32) || s(32) || v(1)]`)
 * authorizing a cross-subnet Copy (`MIRROR_COPY = 2` or `CLONE_COPY = 4`) or Migration Target
 * Activation (`PRIMARY_ACTIVE = 1` at `migrationEpoch >= 1`).
 */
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
 * ABI encoders for `hfs_replica.wasm` (`HfsReplicaRegistry`).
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

  registerCopy({
    contractAddr,
    typeIdOrName,
    copyFlag = REPLICA_FLAGS.MIRROR_COPY,
    lineageIdHex,
    originChainUuid,
    originAddr,
    activeChainUuid,
    activeAddr,
    migrationEpoch = 0,
    controllerEoa,
    controllerIdentity = ZERO_ADDR,
    sig65Bytes = new Uint8Array(65),
  }) {
    const sigBytes =
      sig65Bytes instanceof Uint8Array ? sig65Bytes : hexToBytes(sig65Bytes || '0x');
    return encodeAbi(
      'registerCopy(address,bytes32,uint64,bytes32,bytes32,address,bytes32,address,uint64,address,address,bytes)',
      [
        ['address', _normAddr(contractAddr)],
        ['bytes32', _normalizeTypeIdHex(typeIdOrName)],
        ['uint64', BigInt(copyFlag)],
        ['bytes32', lineageIdHex || ZERO_BYTES32],
        ['bytes32', chainUuidToWord32Hex(originChainUuid)],
        ['address', _normAddr(originAddr)],
        ['bytes32', chainUuidToWord32Hex(activeChainUuid)],
        ['address', _normAddr(activeAddr)],
        ['uint64', BigInt(migrationEpoch || 0)],
        ['address', _normAddr(controllerEoa)],
        ['address', _normAddr(controllerIdentity)],
        ['bytes', sigBytes],
      ]
    );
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

  syncMirrorActivePointer({ contractAddr, activeChainUuid, activeAddr, migrationEpoch }) {
    return encodeAbi('syncMirrorActivePointer(address,bytes32,address,uint64)', [
      ['address', _normAddr(contractAddr)],
      ['bytes32', chainUuidToWord32Hex(activeChainUuid)],
      ['address', _normAddr(activeAddr)],
      ['uint64', BigInt(migrationEpoch)],
    ]);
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
  const replicaFlag = s[1];
  const isCopy =
    s[2] === 1 ||
    replicaFlag === REPLICA_FLAGS.MIRROR_COPY ||
    replicaFlag === REPLICA_FLAGS.CLONE_COPY;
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
    replicaFlag,
    replicaFlagName: REPLICA_FLAG_NAMES[replicaFlag] || 'UNSET',
    replicaFlagLabel: REPLICA_FLAG_LABELS[replicaFlag] || 'Unregistered',
    isCopy,
    isWritable:
      replicaFlag === REPLICA_FLAGS.PRIMARY_ACTIVE ||
      replicaFlag === REPLICA_FLAGS.CLONE_COPY,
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
 * Synthesize the deterministic implicit `PRIMARY_ACTIVE` replica record for an HFS contract
 * when a subnet has not yet explicitly registered a replica entry for `contractAddr`.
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
    replicaFlag: REPLICA_FLAGS.PRIMARY_ACTIVE,
    replicaFlagName: 'PRIMARY_ACTIVE',
    replicaFlagLabel: REPLICA_FLAG_LABELS[REPLICA_FLAGS.PRIMARY_ACTIVE],
    isCopy: false,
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
 * (chunked into 48-address `eth_call`s; falls back cleanly to implicit primary records if
 * `HfsReplicaRegistry` is not deployed on that subnet yet).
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

function _buildReplicaBadge(entry, subnetByUuid) {
  const actSub = subnetByUuid.get(entry.activeTarget?.chainUuid || '');
  const origSub = subnetByUuid.get(entry.originTarget?.chainUuid || '');
  const actSubLabel = actSub?.shortLabel || actSub?.name || entry.activeTarget?.chainUuid?.slice(0, 8) || 'other subnet';
  const origSubLabel = origSub?.shortLabel || origSub?.name || entry.originTarget?.chainUuid?.slice(0, 8) || 'origin subnet';

  switch (entry.effectiveStatus) {
    case 'MIRROR_COPY':
      return {
        icon: '🪞',
        shortText: 'COPY · MIRROR',
        tone: 'amber',
        bannerTitle: `🪞 Read-Only Mirror Copy — Active Subnet: ${actSubLabel}`,
        bannerBody: `This HFS deployment is an attested Mirror Copy (flag = 2, isCopy = true) of ${shortHex(entry.originTarget?.contractAddr || entry.primaryAddr)}. Only one subnet can be active at a time; state mutations must be submitted on ${actSubLabel} (${shortHex(entry.activeTarget?.contractAddr || '')}).`,
      };
    case 'MIGRATED_OUT':
      return {
        icon: '📦',
        shortText: `MIGRATED → ${actSubLabel}`,
        tone: 'slate',
        bannerTitle: `📦 Retired Deployment — Migrated to ${actSubLabel} (Epoch #${entry.replica.migrationEpoch})`,
        bannerBody: `Active execution for this HFS lineage was migrated to ${actSubLabel} (${shortHex(entry.activeTarget?.contractAddr || '')}). This source deployment is permanently tombstoned in read-only archival mode.`,
      };
    case 'CLONE_COPY':
      return {
        icon: '📋',
        shortText: 'COPY · CLONE',
        tone: 'cyan',
        bannerTitle: `📋 Independent Clone Copy — Cloned from ${origSubLabel}`,
        bannerBody: `Flagged on-chain as a Clone Copy (flag = 4, isCopy = true) derived from ${origSubLabel} (${shortHex(entry.originTarget?.contractAddr || '')}). Operates as its own independent writable lineage on this subnet.`,
      };
    case 'UNVERIFIED_COPY_DIFF_KEY':
      return {
        icon: '⚠️',
        shortText: 'UNVERIFIED COPY',
        tone: 'red',
        bannerTitle: `⚠️ Unverified Duplicate HFS — Different Controlling Keypair`,
        bannerBody: `An earlier deployment with the same name exists on ${origSubLabel} (${shortHex(entry.duplicateOf?.primaryAddr || '')}) controlled by a different keypair (${shortHex(entry.duplicateOf?.controllerEoa || '')}). Verify the controller Identity & key before trusting this deployment.`,
      };
    case 'UNFINALIZED_MIGRATION':
      return {
        icon: '⏳',
        shortText: 'MIGRATION PENDING',
        tone: 'amber',
        bannerTitle: `⏳ Unfinalized Migration Target — Source Still Active`,
        bannerBody: `The prior subnet has not yet recorded migrateOut() for this lineage. Until the source deployment is tombstoned, ${actSubLabel} remains the sole active subnet.`,
      };
    case 'CONFLICT_DUPLICATE_ACTIVE':
      return {
        icon: '⚠️',
        shortText: 'STANDBY (EPOCH SUPERSEDED)',
        tone: 'amber',
        bannerTitle: `⚠️ Superseded Replica — Active on ${actSubLabel}`,
        bannerBody: `A newer validated migration epoch is active on ${actSubLabel} (${shortHex(entry.activeTarget?.contractAddr || '')}).`,
      };
    default:
      return {
        icon: '🟢',
        shortText: entry.replica?.migrationEpoch > 0 ? `ACTIVE · EPOCH ${entry.replica.migrationEpoch}` : 'ACTIVE',
        tone: 'emerald',
        bannerTitle: '',
        bannerBody: '',
      };
  }
}

/**
 * Pure deterministic cross-subnet lineage & single-active-subnet reconciler.
 *
 * Given per-subnet HFS instances and their `HfsReplicaRecord`s:
 *  1. Groups all deployments across subnets by `lineageIdHex`.
 *  2. Enforces **Strictly One Active Subnet Per Lineage**:
 *     - Any migrated target claiming `PRIMARY_ACTIVE` at `migrationEpoch > 0` is verified against
 *       its `prevChainUuid` deployment (when present in `subnetCatalogs`): if the prior deployment
 *       is still `PRIMARY_ACTIVE` (not `MIGRATED_OUT`), the target is demoted to
 *       `UNFINALIZED_MIGRATION` (`isWritable = false`) so two subnets can NEVER be active simultaneously.
 *     - Resolves the single authoritative `activeTarget` for every `MIRROR_COPY` and `MIGRATED_OUT`
 *       deployment across multi-hop migrations (`S1 -> S2 -> S3`).
 *  3. Detects **Unflagged Cross-Subnet Duplicates by Different Controlling Keypairs**:
 *     - Compares `(controllerEoa, label)` across subnets; if another keypair duplicated an HFS name
 *       on a second subnet without an attested copy flag, marks the newer/non-sovereign duplicate
 *       `UNVERIFIED_COPY_DIFF_KEY`!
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
    const normSub = {
      ...sub,
      chainUuid,
    };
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
      const lineageIdHex =
        rep.lineageIdHex || computeHfsGenesisLineageId(chainUuid, addrLow);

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

  // Index by `(chainUuid, contractAddr)` for O(1) cross-subnet provenance & migration verification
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
    // 1. Validate each `PRIMARY_ACTIVE` candidate in this lineage
    const validActives = [];
    for (const e of group) {
      if (e.replica.replicaFlag !== REPLICA_FLAGS.PRIMARY_ACTIVE) continue;
      if (e.replica.migrationEpoch > 0 && e.replica.prevChainUuid && e.replica.prevAddr) {
        const prevEntry = bySubnetAddr.get(
          `${e.replica.prevChainUuid}:${e.replica.prevAddr}`
        );
        // If prior subnet is online in catalog and has NOT migrated out, reject split-brain!
        if (prevEntry && prevEntry.replica.replicaFlag !== REPLICA_FLAGS.MIGRATED_OUT) {
          e._unfinalizedMigration = true;
          continue;
        }
      }
      validActives.push(e);
    }

    // 2. Pick at most ONE authoritative active deployment for `lineageIdHex`
    validActives.sort((a, b) => {
      if (b.replica.migrationEpoch !== a.replica.migrationEpoch) {
        return b.replica.migrationEpoch - a.replica.migrationEpoch;
      }
      const aIsGenesis =
        a.replica.originChainUuid === a.subnetChainUuid &&
        a.replica.originAddr === a.primaryAddr
          ? 1
          : 0;
      const bIsGenesis =
        b.replica.originChainUuid === b.subnetChainUuid &&
        b.replica.originAddr === b.primaryAddr
          ? 1
          : 0;
      return bIsGenesis - aIsGenesis;
    });

    const soleActive = validActives[0] || null;

    // Determine activeTarget pointer even if the active subnet wasn't in `subnetCatalogs`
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
      // Follow highest-epoch `activeChainUuid` pointer from `MIGRATED_OUT` or `MIRROR_COPY`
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
      const rf = e.replica.replicaFlag;
      let effectiveStatus = 'PRIMARY_ACTIVE';
      let isWritable = false;
      let isCopy = Boolean(e.replica.isCopy);

      if (rf === REPLICA_FLAGS.MIRROR_COPY) {
        effectiveStatus = 'MIRROR_COPY';
        isWritable = false;
        isCopy = true;
      } else if (rf === REPLICA_FLAGS.MIGRATED_OUT) {
        effectiveStatus = 'MIGRATED_OUT';
        isWritable = false;
        isCopy = false;
      } else if (rf === REPLICA_FLAGS.CLONE_COPY) {
        effectiveStatus = 'CLONE_COPY';
        isWritable = true;
        isCopy = true;
      } else if (e._unfinalizedMigration) {
        effectiveStatus = 'UNFINALIZED_MIGRATION';
        isWritable = false;
      } else if (soleActive && soleActive !== e) {
        effectiveStatus = 'CONFLICT_DUPLICATE_ACTIVE';
        isWritable = false;
      } else {
        effectiveStatus = 'PRIMARY_ACTIVE';
        isWritable = true;
      }

      e.effectiveFlag = rf;
      e.effectiveStatus = effectiveStatus;
      e.isCopy = isCopy;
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

  // 3. Detect unflagged cross-subnet label duplicates deployed by a DIFFERENT controlling keypair!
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

    // Prefer: (1) controlled by current user's unified keypair, (2) explicit on-chain primary registration, (3) lower createdBlock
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
        suspect.effectiveStatus = 'UNVERIFIED_COPY_DIFF_KEY';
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

  for (const e of rawEntries) {
    e.badge = _buildReplicaBadge(e, subnetByUuid);
  }

  return {
    entries: rawEntries,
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

export async function registerCopyHfsOnChain({
  wallet,
  rpcUrl = getDefaultNodeWsUrl(),
  replicaRegistryAddr = '',
  contractAddr,
  typeName,
  copyFlag = REPLICA_FLAGS.MIRROR_COPY,
  lineageIdHex = '',
  originChainUuid,
  originAddr,
  activeChainUuid = '',
  activeAddr = '',
  migrationEpoch = 0,
  controllerIdentity = '',
}) {
  if (copyFlag !== REPLICA_FLAGS.MIRROR_COPY && copyFlag !== REPLICA_FLAGS.CLONE_COPY) {
    throw new Error('Copy flag must be REPLICA_FLAGS.MIRROR_COPY (2) or REPLICA_FLAGS.CLONE_COPY (4)');
  }
  const [chainInfo, sovCtx] = await Promise.all([
    slxResolveSubnetChainInfo(rpcUrl),
    replicaRegistryAddr
      ? Promise.resolve({ hfsReplicaRegistry: replicaRegistryAddr })
      : resolveSovereignRegistryContext(rpcUrl),
  ]);
  const repReg = _normAddr(sovCtx.hfsReplicaRegistry);
  if (repReg === ZERO_ADDR) {
    throw new Error(`No HfsReplicaRegistry deployed on target subnet (${rpcUrl})`);
  }

  const effLineage =
    copyFlag === REPLICA_FLAGS.CLONE_COPY
      ? computeHfsGenesisLineageId(chainInfo.chainUuid, contractAddr)
      : lineageIdHex || computeHfsGenesisLineageId(originChainUuid, originAddr);
  const effActiveCid =
    copyFlag === REPLICA_FLAGS.CLONE_COPY
      ? chainInfo.chainUuid
      : activeChainUuid || originChainUuid;
  const effActiveAddr =
    copyFlag === REPLICA_FLAGS.CLONE_COPY ? contractAddr : activeAddr || originAddr;

  const idAddr =
    controllerIdentity ||
    wallet.getIdentityRecord(wallet.keypair.address, {
      chainUuid: chainInfo.chainUuid,
      rpcUrl,
    })?.identityAddr ||
    ZERO_ADDR;

  const att = signHfsReplicaAttestation(wallet.keypair.privateKey, {
    replicaFlag: copyFlag,
    lineageIdHex: effLineage,
    originChainUuid,
    originAddr,
    prevOrActiveChainUuid: effActiveCid,
    prevOrActiveAddr: effActiveAddr,
    targetChainUuid: chainInfo.chainUuid,
    targetAddr: contractAddr,
    migrationEpoch,
  });

  const cd = HfsReplicaAbi.registerCopy({
    contractAddr,
    typeIdOrName: typeName,
    copyFlag,
    lineageIdHex: effLineage,
    originChainUuid,
    originAddr,
    activeChainUuid: effActiveCid,
    activeAddr: effActiveAddr,
    migrationEpoch,
    controllerEoa: wallet.keypair.address,
    controllerIdentity: idAddr,
    sig65Bytes: att.sig65Bytes,
  });

  const res = await _sendReplicaTx({
    wallet,
    rpcUrl,
    to: repReg,
    dataHex: cd,
    extraTargets: [contractAddr, idAddr !== ZERO_ADDR ? idAddr : ''],
    fnLabel: `registerCopy(flag=${copyFlag}, ${shortHex(contractAddr)})`,
  });
  return { ...res, lineageIdHex: effLineage, attestationSigHex: att.sig65Hex };
}

/**
 * High-level multi-subnet state & HFS Copy/Mirror/Migrate manager operating across all
 * SuperLexicon subnets with a single unified `SlxWalletManager` keypair and zero "home subnet" bias.
 */
export class SlxMultiSubnetManager {
  constructor({ wallet = null, subnets = null } = {}) {
    this.wallet = wallet;
    this._explicitSubnets = Array.isArray(subnets) ? subnets : null;
    this._connectedSubnets = [];
    this._lastDiscoveryAt = 0;
  }

  /**
   * Discover and probe all configured & on-chain registered subnets concurrently,
   * resolving each subnet's 128-bit `chainUuid`, `u53ChainId`, `hfsRegistry`, `hfsReplicaRegistry`,
   * and the user's per-subnet `IdentityRecord` controlled by the unified `wallet.keypair`.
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

      // Also pull live `SubnetRegistry` entries if only 1 subnet is currently in localStorage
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

    // Deduplicate by resolved `chainUuid` (preferring online endpoints)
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
   * Fetch all registered HFS deployments of `typeName` across ALL connected subnets in parallel,
   * query each subnet's `HfsReplicaRegistry`, and enforce Single-Active-Subnet + Copy-Flag
   * reconciliation across lineages.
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
   * Deploy a Standby / Read-Only Mirror Copy (`REPLICA_MIRROR_COPY = 2`, `isCopy = true`) OR
   * Independent Clone Copy (`REPLICA_CLONE_COPY = 4`, `isCopy = true`) of an existing HFS onto
   * `targetSubnet` using the exact same controlling keypair.
   *
   * `deployTargetFn({ wallet, rpcUrl, chainUuid, targetIdentity, sourceInstance, copyFlag, label, meta })`
   * must deploy & initialize the new contract on `targetSubnet` and return `{ primaryAddr, label?, meta?, skipHfsRegistry? }`.
   */
  async copyHfsToSubnet({
    typeName,
    sourceSubnet,
    targetSubnet,
    sourceInstance,
    copyFlag = REPLICA_FLAGS.MIRROR_COPY,
    deployTargetFn,
    label = '',
    meta = {},
    onStatus = null,
  }) {
    if (!this.wallet) throw new Error('Wallet is required to copy/mirror an HFS across subnets');
    if (typeof deployTargetFn !== 'function') {
      throw new Error('deployTargetFn is required to instantiate the target HFS subroutine');
    }
    if (copyFlag !== REPLICA_FLAGS.MIRROR_COPY && copyFlag !== REPLICA_FLAGS.CLONE_COPY) {
      throw new Error('copyFlag must be MIRROR_COPY (2) or CLONE_COPY (4)');
    }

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

    if (srcInfo.chainUuid === tgtInfo.chainUuid && copyFlag === REPLICA_FLAGS.MIRROR_COPY) {
      throw new Error('Select a different target subnet to mirror this HFS onto.');
    }

    const srcAddr = _normAddr(sourceInstance.primaryAddr);
    const srcRepMap = await fetchSubnetReplicasBatch(sourceSubnet.rpcUrl, [srcAddr], {
      replicaRegistryAddr: sourceSubnet.hfsReplicaRegistry || srcSov.hfsReplicaRegistry,
      chainUuid: srcInfo.chainUuid,
    });
    const srcRep = srcRepMap.get(srcAddr);

    // Ensure source has an explicit PRIMARY_ACTIVE record on sourceSubnet if controlled by wallet and still implicit
    if (
      copyFlag === REPLICA_FLAGS.MIRROR_COPY &&
      !srcRep?.explicit &&
      (sourceSubnet.hfsReplicaRegistry || srcSov.hfsReplicaRegistry)
    ) {
      emit('Anchoring active primary lineage on source subnet…', 15);
      await registerPrimaryHfsOnChain({
        wallet: this.wallet,
        rpcUrl: sourceSubnet.rpcUrl,
        replicaRegistryAddr: sourceSubnet.hfsReplicaRegistry || srcSov.hfsReplicaRegistry,
        contractAddr: srcAddr,
        typeName,
      }).catch(() => null);
    }

    emit(`Ensuring unified-keypair Identity on ${targetSubnet.name || tgtInfo.chainUuid}…`, 28);
    const targetIdentity = await this.ensureIdentityOnSubnet(targetSubnet);

    const lineageIdHex =
      srcRep?.lineageIdHex || computeHfsGenesisLineageId(srcInfo.chainUuid, srcAddr);
    const originChainUuid = srcRep?.originChainUuid || srcInfo.chainUuid;
    const originAddr = srcRep?.originAddr || srcAddr;
    const activeChainUuid = srcRep?.activeChainUuid || srcInfo.chainUuid;
    const activeAddr = srcRep?.activeAddr || srcAddr;
    const migrationEpoch = Number(srcRep?.migrationEpoch || 0);

    const effLabel = String(label || sourceInstance.label || `${typeName} Copy`).slice(0, 64);
    const mergedMeta = {
      ...(sourceInstance.meta || {}),
      ...(meta || {}),
      replicaFlag: copyFlag === REPLICA_FLAGS.MIRROR_COPY ? 'MIRROR_COPY' : 'CLONE_COPY',
      isCopy: true,
      originChainUuid,
      originAddr,
      ...(copyFlag === REPLICA_FLAGS.MIRROR_COPY
        ? { lineageId: lineageIdHex, activeChainUuid, activeAddr }
        : {}),
    };

    emit(
      `Deploying ${copyFlag === REPLICA_FLAGS.MIRROR_COPY ? 'Mirror Copy' : 'Clone Copy'} on ${targetSubnet.name || tgtInfo.chainUuid}…`,
      52
    );
    const deployed = await deployTargetFn({
      wallet: this.wallet,
      rpcUrl: targetSubnet.rpcUrl,
      chainUuid: tgtInfo.chainUuid,
      u53ChainId: tgtInfo.u53ChainId,
      targetIdentity,
      sourceInstance,
      copyFlag,
      mode: copyFlag === REPLICA_FLAGS.MIRROR_COPY ? 'MIRROR_COPY' : 'CLONE_COPY',
      label: effLabel,
      meta: mergedMeta,
      metaExtra: mergedMeta,
      onStatus: (s) => emit(s, 60),
    });
    const targetAddr = _normAddr(deployed?.primaryAddr || deployed?.contractAddr);
    if (targetAddr === ZERO_ADDR) {
      throw new Error('deployTargetFn did not return a valid 20-byte primaryAddr');
    }

    if (!deployed?.skipHfsRegistry && !deployed?.registeredInHfsRegistry) {
      emit('Registering HFS instance in target subnet HfsRegistry…', 72);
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

    emit('Sealing on-chain Copy Flag & controller signature in HfsReplicaRegistry…', 88);
    const copyRes = await registerCopyHfsOnChain({
      wallet: this.wallet,
      rpcUrl: targetSubnet.rpcUrl,
      replicaRegistryAddr: targetSubnet.hfsReplicaRegistry || tgtSov.hfsReplicaRegistry,
      contractAddr: targetAddr,
      typeName,
      copyFlag,
      lineageIdHex,
      originChainUuid,
      originAddr,
      activeChainUuid,
      activeAddr,
      migrationEpoch,
      controllerIdentity: targetIdentity?.identityAddr || ZERO_ADDR,
    });

    emit('✓ Cross-subnet Copy registered & verified!', 100);
    return {
      copyFlag,
      isCopy: true,
      lineageIdHex: copyRes.lineageIdHex,
      originChainUuid,
      originAddr,
      activeChainUuid: copyFlag === REPLICA_FLAGS.CLONE_COPY ? tgtInfo.chainUuid : activeChainUuid,
      activeAddr: copyFlag === REPLICA_FLAGS.CLONE_COPY ? targetAddr : activeAddr,
      targetChainUuid: tgtInfo.chainUuid,
      targetAddr,
      attestationSigHex: copyRes.attestationSigHex,
      txHash: copyRes.txHash,
    };
  }

  async mirrorHfsToSubnet(opts) {
    return this.copyHfsToSubnet({ ...opts, copyFlag: REPLICA_FLAGS.MIRROR_COPY });
  }

  async cloneHfsToSubnet(opts) {
    return this.copyHfsToSubnet({ ...opts, copyFlag: REPLICA_FLAGS.CLONE_COPY });
  }

  /**
   * Migrate the single active subnet of an HFS from `sourceSubnet` to `targetSubnet` using
   * the user's unified keypair:
   *  1. Promotes an `existingTargetAddr` (e.g. an existing `MIRROR_COPY` on `targetSubnet`) OR
   *     deploys a fresh target HFS contract via `deployTargetFn`.
   *  2. Executes `HfsReplicaRegistry.migrateOut(...)` on `sourceSubnet`, atomically flipping the
   *     source deployment to `REPLICA_MIGRATED_OUT (3)` at `nextEpoch = epoch + 1`.
   *  3. Signs the controller's `PRIMARY_ACTIVE` migration certificate at `nextEpoch` and executes
   *     `HfsReplicaRegistry.activateMigrationTarget(...)` on `targetSubnet`!
   *  4. Optionally updates any 3rd-subnet `MIRROR_COPY` pointers (`otherMirrors`).
   */
  async migrateHfsToSubnet({
    typeName,
    sourceSubnet,
    targetSubnet,
    sourceInstance,
    existingTargetAddr = '',
    deployTargetFn = null,
    syncTargetStateFn = null,
    otherMirrors = [],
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
        `Source HFS (${shortHex(srcAddr)}) is not PRIMARY_ACTIVE (current flag: ${srcRep.replicaFlagName}). Only the active subnet can migrate out.`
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
      // Check if targetSubnet already has a local MIRROR_COPY for `lineageIdHex`!
      try {
        const locHex = await slxNodeRpc(targetSubnet.rpcUrl, 'eth_call', [
          { to: tgtRepReg, data: HfsReplicaAbi.getLineageLocalContract(lineageIdHex) },
          'latest',
        ]);
        const foundLocal = decodeAddrWord(locHex);
        if (foundLocal && foundLocal !== ZERO_ADDR) {
          targetAddr = foundLocal.toLowerCase();
        }
      } catch (_) {}
    }

    if (targetAddr === ZERO_ADDR) {
      if (typeof deployTargetFn !== 'function') {
        throw new Error(
          'No existing Mirror Copy found on target subnet; provide deployTargetFn to instantiate target HFS.'
        );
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
      emit(`Deploying migration target HFS on ${targetSubnet.name || tgtInfo.chainUuid}…`, 38);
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
    } else if (typeof syncTargetStateFn === 'function') {
      emit('Synchronizing latest HFS state onto target mirror before cutover…', 44);
      await syncTargetStateFn({
        wallet: this.wallet,
        sourceRpcUrl: sourceSubnet.rpcUrl,
        targetRpcUrl: targetSubnet.rpcUrl,
        sourceAddr: srcAddr,
        targetAddr,
        targetIdentity,
      });
    }

    // Step A: Atomically tombstone source deployment (`REPLICA_MIGRATED_OUT = 3`) on `sourceSubnet` FIRST!
    emit(
      `Retiring source HFS on ${sourceSubnet.name || srcInfo.chainUuid} (MIGRATED_OUT @ Epoch #${nextEpoch})…`,
      66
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

    // Step B: Sign controller migration certificate & activate target on `targetSubnet` as sole `PRIMARY_ACTIVE (1)`!
    emit(
      `Activating sole PRIMARY_ACTIVE on ${targetSubnet.name || tgtInfo.chainUuid} (Epoch #${nextEpoch})…`,
      86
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

    // Step C: Best-effort pointer update on any 3rd-subnet mirrors
    if (Array.isArray(otherMirrors) && otherMirrors.length) {
      await Promise.allSettled(
        otherMirrors.map(async (m) => {
          if (!m?.rpcUrl || !m?.contractAddr || !m?.hfsReplicaRegistry) return;
          const syncCd = HfsReplicaAbi.syncMirrorActivePointer({
            contractAddr: m.contractAddr,
            activeChainUuid: tgtInfo.chainUuid,
            activeAddr: targetAddr,
            migrationEpoch: nextEpoch,
          });
          await _sendReplicaTx({
            wallet: this.wallet,
            rpcUrl: m.rpcUrl,
            to: m.hfsReplicaRegistry,
            dataHex: syncCd,
            extraTargets: [m.contractAddr],
            fnLabel: `syncMirrorActivePointer(${shortHex(m.contractAddr)})`,
          });
        })
      );
    }

    emit(`✓ Active subnet migrated to ${targetSubnet.name || tgtInfo.chainUuid}!`, 100);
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
