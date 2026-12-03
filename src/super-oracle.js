/**
 * SuperOracle & OracleRegistry SDK (`@superlexicon/sdk/super-oracle`)
 *
 * Zero-dependency ABI encoders, wire decoders, and client helpers for:
 *  - `oracle_registry.wasm` (`HFS_TYPE_ORACLE_REGISTRY`) — Stateless Zero-DB Feed & Reporter Directory
 *  - `super_oracle.wasm` (`HFS_TYPE_SUPER_ORACLE`) — Unified Multi-Domain Bonded BFT Truth HFS
 */

import {
  hexToBytes,
  bytesToHex,
  utf8ToBytes,
  keccak256Hex,
  computeAddress,
  signOrderedLexiconTx,
} from './crypto.js';
import { ZERO_ADDR, encodeAbi, decodeUintWord, decodeAddrWord, readU16BE, readU64BE } from './abi.js';
import { getDefaultNodeWsUrl, slxNodeRpc } from './rpc.js';
import { slxWaitForReceipt } from './events.js';
import { fetchRegisteredHfsByType } from './identity.js';

export const HFS_TYPE_ORACLE_REGISTRY = 'ORACLE_REGISTRY';
export const HFS_TYPE_SUPER_ORACLE = 'SUPER_ORACLE';

export const SUPER_ORACLE_SCHEMAS = Object.freeze({
  SCALAR_I64_STREAM: 1,
  DISCRETE_OUTCOME: 2,
  BYTES32_DIGEST: 3,
});

export const SUPER_ORACLE_CONNECTORS = Object.freeze({
  WEATHER_WMO: 1,
  SEISMIC_FDSN: 2,
  HYDRO_GLOFAS: 3,
  MARINE_SURGE: 4,
  FX_SPOT: 5,
  SPORTS_EVENTS: 6,
  WEBHOOK_DIGEST: 7,
  EQUITIES_YAHOO: 8,
  AVIATION_FLIGHTS: 9,
  CRYPTO_MARKET: 10,
  MACRO_RATES: 11,
  AIR_ENVIRONMENTAL: 12,
  ENERGY_GRID_CARBON: 13,
  SPACE_WEATHER_RF: 14,
  SHIPPING_TRANSIT: 15,
  NET_CLOUD_SLA: 16,
  MARITIME_FREIGHT: 17,
  POWER_COMMODITIES: 18,
  SOVEREIGN_RATES: 19,
  BEACON_ANCHORS: 20,
  CIVIL_CYBER_ALERTS: 21,
});

export const SUPER_ORACLE_CAPABILITIES = Object.freeze({
  WEATHER_WMO: 1 << 0,
  SEISMIC_FDSN: 1 << 1,
  HYDRO_GLOFAS: 1 << 2,
  MARINE_SURGE: 1 << 3,
  FX_SPOT: 1 << 4,
  SPORTS_EVENTS: 1 << 5,
  WEBHOOK_DIGEST: 1 << 6,
  EQUITIES_YAHOO: 1 << 7,
  AVIATION_FLIGHTS: 1 << 8,
  CRYPTO_MARKET: 1 << 9,
  MACRO_RATES: 1 << 10,
  AIR_ENVIRONMENTAL: 1 << 11,
  ENERGY_GRID_CARBON: 1 << 12,
  SPACE_WEATHER_RF: 1 << 13,
  SHIPPING_TRANSIT: 1 << 14,
  NET_CLOUD_SLA: 1 << 15,
  MARITIME_FREIGHT: 1 << 16,
  POWER_COMMODITIES: 1 << 17,
  SOVEREIGN_RATES: 1 << 18,
  BEACON_ANCHORS: 1 << 19,
  CIVIL_CYBER_ALERTS: 1 << 20,
  ALL_PUBLIC: 0x001fffff,
});

export function packSuperOracleFeedRules(schemaKind, connectorKind, quorumM = 3) {
  return (
    ((BigInt(schemaKind) & 0xffn) << 16n) |
    ((BigInt(connectorKind) & 0xffn) << 8n) |
    (BigInt(quorumM) & 0xffn)
  );
}

function asU64Twos(signedInt) {
  return BigInt.asUintN(64, BigInt(Math.round(Number(signedInt || 0))));
}

function readI64BE(bytes, off) {
  const dv = new DataView(bytes.buffer, bytes.byteOffset + off, 8);
  return Number(dv.getBigInt64(0, false));
}

function readI32BE(bytes, off) {
  const dv = new DataView(bytes.buffer, bytes.byteOffset + off, 4);
  return dv.getInt32(0, false);
}

function unwrapAbiBytes(hex) {
  if (!hex || hex === '0x') return new Uint8Array(0);
  const raw = hexToBytes(hex);
  if (raw.length >= 64) {
    const off = Number(readU64BE(raw, 24));
    if (off === 32) {
      const len = Number(readU64BE(raw, 56));
      if (64 + len <= raw.length) return raw.slice(64, 64 + len);
    }
  }
  return raw;
}

export const OracleRegistryAbi = Object.freeze({
  initialize(identityRegistryAddr, canonicalSuperOracleAddr = ZERO_ADDR) {
    return encodeAbi('initialize(address,address)', [
      ['address', identityRegistryAddr],
      ['address', canonicalSuperOracleAddr],
    ]);
  },
  setCanonicalSuperOracle(superOracleAddr) {
    return encodeAbi('setCanonicalSuperOracle(address)', [['address', superOracleAddr]]);
  },
  canonicalSuperOracle() {
    return encodeAbi('canonicalSuperOracle()', []);
  },
  identityRegistry() {
    return encodeAbi('identityRegistry()', []);
  },
  feedCount() {
    return encodeAbi('feedCount()', []);
  },
  reporterCount() {
    return encodeAbi('reporterCount()', []);
  },
  registerReporter(capabilitiesMask, agencySlot, endpointLabel) {
    return encodeAbi('registerReporter(uint64,uint64,string)', [
      ['uint64', BigInt(capabilitiesMask)],
      ['uint64', BigInt(agencySlot)],
      ['string', String(endpointLabel || '')],
    ]);
  },
  getReporterProfile(reporterAddr) {
    return encodeAbi('getReporterProfile(address)', [['address', reporterAddr]]);
  },
  getReportersSlice(offset = 0, limit = 16) {
    return encodeAbi('getReportersSlice(uint64,uint64)', [
      ['uint64', BigInt(offset)],
      ['uint64', BigInt(limit)],
    ]);
  },
  registerFeed({
    feedId,
    schemaKind = SUPER_ORACLE_SCHEMAS.SCALAR_I64_STREAM,
    connectorKind,
    quorumM = 3,
    cadenceBlocks = 10,
    expiryBlock = 0,
    maxDeviationX100 = 0,
    targetOracle = ZERO_ADDR,
    label,
    paramsJson,
  }) {
    const paramsBytes =
      typeof paramsJson === 'string'
        ? utf8ToBytes(paramsJson)
        : utf8ToBytes(JSON.stringify(paramsJson || {}));
    return encodeAbi(
      'registerFeed(bytes32,uint64,uint64,uint64,uint64,address,string,bytes)',
      [
        ['bytes32', feedId],
        ['uint64', packSuperOracleFeedRules(schemaKind, connectorKind, quorumM)],
        ['uint64', BigInt(cadenceBlocks)],
        ['uint64', BigInt(expiryBlock)],
        ['uint64', BigInt(maxDeviationX100)],
        ['address', targetOracle || ZERO_ADDR],
        ['string', String(label || '')],
        ['bytes', paramsBytes],
      ]
    );
  },
  setFeedStatus(feedId, status) {
    return encodeAbi('setFeedStatus(bytes32,uint64)', [
      ['bytes32', feedId],
      ['uint64', BigInt(status)],
    ]);
  },
  getFeedSpec(feedId) {
    return encodeAbi('getFeedSpec(bytes32)', [['bytes32', feedId]]);
  },
  getActiveFeedsForReporter(reporterAddr = ZERO_ADDR, offset = 0, limit = 32) {
    return encodeAbi('getActiveFeedsForReporter(address,uint64,uint64)', [
      ['address', reporterAddr || ZERO_ADDR],
      ['uint64', BigInt(offset)],
      ['uint64', BigInt(limit)],
    ]);
  },
});

export const SuperOracleAbi = Object.freeze({
  initialize(identityRegistryAddr, oracleRegistryAddr, bondLedgerAddr, bondEscrowAddr) {
    return encodeAbi('initialize(address,address,address,address)', [
      ['address', identityRegistryAddr],
      ['address', oracleRegistryAddr],
      ['address', bondLedgerAddr],
      ['address', bondEscrowAddr],
    ]);
  },
  setOracleRegistry(oracleRegistryAddr) {
    return encodeAbi('setOracleRegistry(address)', [['address', oracleRegistryAddr]]);
  },
  claimAndStakeDemoBond() {
    return encodeAbi('claimAndStakeDemoBond()', []);
  },
  syncDepositedBond() {
    return encodeAbi('syncDepositedBond()', []);
  },
  stakeBond(amountUnits) {
    return encodeAbi('stakeBond(uint64)', [['uint64', BigInt(amountUnits)]]);
  },
  withdrawBond(amountUnits) {
    return encodeAbi('withdrawBond(uint64)', [['uint64', BigInt(amountUnits)]]);
  },
  getReporterStake(reporterAddr) {
    return encodeAbi('getReporterStake(address)', [['address', reporterAddr]]);
  },
  submitScalarStream(feedId, valueX100, covariatesPacked, rawDigest) {
    return encodeAbi('submitScalarStream(bytes32,uint64,uint64,bytes32)', [
      ['bytes32', feedId],
      ['uint64', asU64Twos(valueX100)],
      ['uint64', BigInt(covariatesPacked || 0)],
      ['bytes32', rawDigest],
    ]);
  },
  submitFinalScalar(feedId, finalValueX100, rawDigest) {
    return encodeAbi('submitFinalScalar(bytes32,uint64,bytes32)', [
      ['bytes32', feedId],
      ['uint64', asU64Twos(finalValueX100)],
      ['bytes32', rawDigest],
    ]);
  },
  submitDiscreteOutcome(feedId, outcomeCode, scoreA, scoreB, rawDigest) {
    return encodeAbi('submitDiscreteOutcome(bytes32,uint64,uint64,uint64,bytes32)', [
      ['bytes32', feedId],
      ['uint64', BigInt(outcomeCode)],
      ['uint64', asU64Twos(scoreA)],
      ['uint64', asU64Twos(scoreB)],
      ['bytes32', rawDigest],
    ]);
  },
  submitDigestAttestation(feedId, attestedRoot, rawDigest) {
    return encodeAbi('submitDigestAttestation(bytes32,bytes32,bytes32)', [
      ['bytes32', feedId],
      ['bytes32', attestedRoot],
      ['bytes32', rawDigest],
    ]);
  },
  finalizeFeed(feedId) {
    return encodeAbi('finalizeFeed(bytes32)', [['bytes32', feedId]]);
  },
  getFeedState(feedId) {
    return encodeAbi('getFeedState(bytes32)', [['bytes32', feedId]]);
  },
  getFeedDetails(feedId) {
    return encodeAbi('getFeedDetails(bytes32)', [['bytes32', feedId]]);
  },
});

export function decodeOracleRegistryFeedsHex(hex) {
  const b = unwrapAbiBytes(hex);
  if (b.length < 24) return { currentBlock: 0, totalMatched: 0, feeds: [] };
  const currentBlock = Number(readU64BE(b, 0));
  const totalMatched = Number(readU64BE(b, 8));
  const returned = Number(readU64BE(b, 16));
  const dec = new TextDecoder();
  const feeds = [];
  let pos = 24;

  for (let i = 0; i < returned; i++) {
    if (pos + 128 > b.length) break;
    const lLen = readU16BE(b, pos + 124);
    const pLen = readU16BE(b, pos + 126);
    const end = pos + 128 + lLen + pLen;
    if (end > b.length) break;
    const paramsStr = dec.decode(b.slice(pos + 128 + lLen, end));
    let params = null;
    try {
      params = JSON.parse(paramsStr);
    } catch (_) {}

    feeds.push({
      feedId: bytesToHex(b.slice(pos, pos + 32)).toLowerCase(),
      status: b[pos + 32],
      schemaKind: b[pos + 33],
      connectorKind: b[pos + 34],
      quorumM: b[pos + 35],
      hasFinal: b[pos + 36] === 1,
      dueNow: b[pos + 37] === 1,
      targetOracle: bytesToHex(b.slice(pos + 40, pos + 60)).toLowerCase(),
      creator: bytesToHex(b.slice(pos + 60, pos + 80)).toLowerCase(),
      cadenceBlocks: Number(readU64BE(b, pos + 80)),
      expiryBlock: Number(readU64BE(b, pos + 88)),
      maxDeviationX100: Number(readU64BE(b, pos + 96)),
      lastReportedBlock: Number(readU64BE(b, pos + 104)),
      minBondUnits: Number(readU64BE(b, pos + 112)),
      label: dec.decode(b.slice(pos + 128, pos + 128 + lLen)),
      paramsJson: paramsStr,
      params,
    });
    pos = end;
  }
  return { currentBlock, totalMatched, feeds };
}

export function decodeSuperOracleFeedStateHex(hex) {
  const b = unwrapAbiBytes(hex);
  if (b.length < 160 || b[0] !== 1) return null;
  return {
    exists: true,
    status: b[1],
    schemaKind: b[2],
    connectorKind: b[3],
    quorumM: b[4],
    slotCount: b[5],
    activeCount: b[6],
    consensusOutcome: readU16BE(b, 8),
    consensusScoreA: readI32BE(b, 12),
    consensusScoreB: readI32BE(b, 16),
    seq: Number(readU64BE(b, 24)),
    expiryBlock: Number(readU64BE(b, 32)),
    quorumBlock: Number(readU64BE(b, 40)),
    finalizedBlock: Number(readU64BE(b, 48)),
    medianScalarX100: readI64BE(b, 56),
    spreadX100: Number(readU64BE(b, 64)),
    bftCovariates: readU64BE(b, 72),
    minBondUnits: Number(readU64BE(b, 80)),
    maxDeviationX100: Number(readU64BE(b, 88)),
    consensusDigest: bytesToHex(b.slice(96, 128)).toLowerCase(),
    historyTotal: Number(readU64BE(b, 128)),
  };
}

export function decodeSuperOracleFeedDetailsHex(hex) {
  const b = unwrapAbiBytes(hex);
  if (b.length < 160 || b[0] !== 1) return null;
  const header = decodeSuperOracleFeedStateHex(hex);
  if (b.length < 164) return { ...header, slots: [], history: [] };

  const repWritten = readU16BE(b, 160);
  const histWritten = readU16BE(b, 162);
  let pos = 164;
  const slots = [];
  for (let i = 0; i < repWritten; i++) {
    if (pos + 96 > b.length) break;
    slots.push({
      slotIndex: i,
      reporter: bytesToHex(b.slice(pos, pos + 20)).toLowerCase(),
      hasLive: b[pos + 20] === 1,
      hasFinal: b[pos + 21] === 1,
      slashed: b[pos + 22] === 1,
      outcomeCode: readU16BE(b, pos + 24),
      scoreA: readI32BE(b, pos + 26),
      scoreB: readI32BE(b, pos + 30),
      scalarX100: readI64BE(b, pos + 34),
      covariates: readU64BE(b, pos + 42),
      lastBlock: Number(readU64BE(b, pos + 50)),
      rawDigest: bytesToHex(b.slice(pos + 64, pos + 96)).toLowerCase(),
    });
    pos += 96;
  }

  const history = [];
  for (let i = 0; i < histWritten; i++) {
    if (pos + 32 > b.length) break;
    history.push({
      block: Number(readU64BE(b, pos)),
      medianX100: readI64BE(b, pos + 8),
      spreadX100: Number(readU64BE(b, pos + 16)),
      covariates: readU64BE(b, pos + 24),
    });
    pos += 32;
  }

  return { ...header, slots, history };
}

export function decodeOracleRegistryReportersHex(hex) {
  const b = unwrapAbiBytes(hex);
  if (b.length < 16) return { total: 0, reporters: [] };
  const total = Number(readU64BE(b, 0));
  const count = Number(readU64BE(b, 8));
  const dec = new TextDecoder();
  const reporters = [];
  let pos = 16;
  for (let i = 0; i < count; i++) {
    if (pos + 46 > b.length) break;
    const lblLen = readU16BE(b, pos + 44);
    const end = pos + 46 + lblLen;
    if (end > b.length) break;
    reporters.push({
      identityAddr: bytesToHex(b.slice(pos, pos + 20)).toLowerCase(),
      active: b[pos + 20] === 1,
      agencySlot: b[pos + 21],
      capabilitiesMask: readU64BE(b, pos + 28),
      registeredBlock: Number(readU64BE(b, pos + 36)),
      endpointLabel: dec.decode(b.slice(pos + 46, end)),
    });
    pos = end;
  }
  return { total, reporters };
}

export function decodeReporterStakeHex(hex) {
  const b = unwrapAbiBytes(hex);
  if (b.length < 32) {
    return { stakedBondUnits: 0, reportsCount: 0, slashesCount: 0, lastActiveBlock: 0 };
  }
  return {
    stakedBondUnits: Number(readU64BE(b, 0)),
    reportsCount: Number(readU64BE(b, 8)),
    slashesCount: Number(readU64BE(b, 16)),
    lastActiveBlock: Number(readU64BE(b, 24)),
  };
}

export class SuperOracleClient {
  constructor({ rpcUrlFn = () => getDefaultNodeWsUrl(), registryAddr = '', oracleAddr = '' } = {}) {
    this.rpcUrlFn = rpcUrlFn;
    this.registryAddr = registryAddr ? registryAddr.toLowerCase() : '';
    this.oracleAddr = oracleAddr ? oracleAddr.toLowerCase() : '';
  }

  async resolveAddresses() {
    const rpc = this.rpcUrlFn();
    if (!this.registryAddr) {
      const regs = await fetchRegisteredHfsByType(HFS_TYPE_ORACLE_REGISTRY, { rpcUrl: rpc });
      const active = regs.filter((x) => x.status === 1);
      const chosen = active.length ? active[active.length - 1] : regs[regs.length - 1];
      if (chosen?.primaryAddr) this.registryAddr = chosen.primaryAddr.toLowerCase();
    }
    if (!this.oracleAddr && this.registryAddr) {
      const hx = await slxNodeRpc(rpc, 'eth_call', [
        { to: this.registryAddr, data: OracleRegistryAbi.canonicalSuperOracle() },
        'latest',
      ]);
      const addr = decodeAddrWord(hx);
      if (addr && addr !== ZERO_ADDR) this.oracleAddr = addr.toLowerCase();
    }
    return { registryAddr: this.registryAddr, oracleAddr: this.oracleAddr };
  }

  async fetchOverview(reporterAddr = ZERO_ADDR) {
    const { registryAddr, oracleAddr } = await this.resolveAddresses();
    if (!registryAddr || !oracleAddr) return null;
    const rpc = this.rpcUrlFn();
    const pageSize = 20;
    let offset = 0;
    let currentBlock = 0;
    const allFeeds = [];
    while (true) {
      const rawFeeds = await slxNodeRpc(rpc, 'eth_call', [
        { to: registryAddr, data: OracleRegistryAbi.getActiveFeedsForReporter(reporterAddr, offset, pageSize) },
        'latest',
      ]);
      const parsed = decodeOracleRegistryFeedsHex(rawFeeds);
      currentBlock = parsed.currentBlock;
      allFeeds.push(...parsed.feeds);
      offset += parsed.feeds.length;
      if (parsed.feeds.length === 0 || offset >= parsed.totalMatched) break;
    }
    const states = await Promise.all(
      allFeeds.map((f) =>
        slxNodeRpc(rpc, 'eth_call', [
          { to: f.targetOracle || oracleAddr, data: SuperOracleAbi.getFeedState(f.feedId) },
          'latest',
        ])
          .then(decodeSuperOracleFeedStateHex)
          .catch(() => null)
      )
    );
    return {
      registryAddr,
      oracleAddr,
      currentBlock,
      feeds: allFeeds.map((f, i) => ({ ...f, state: states[i] })),
    };
  }

  async fetchFeedDetails(feedId, targetOracleOverride = '') {
    const { oracleAddr } = await this.resolveAddresses();
    const target = (targetOracleOverride || oracleAddr || '').toLowerCase();
    if (!target || target === ZERO_ADDR) return null;
    const rpc = this.rpcUrlFn();
    const hx = await slxNodeRpc(rpc, 'eth_call', [
      { to: target, data: SuperOracleAbi.getFeedDetails(feedId) },
      'latest',
    ]);
    return decodeSuperOracleFeedDetailsHex(hx);
  }

  async fetchReporters(limit = 16) {
    const { registryAddr, oracleAddr } = await this.resolveAddresses();
    if (!registryAddr || !oracleAddr) return [];
    const rpc = this.rpcUrlFn();
    const hx = await slxNodeRpc(rpc, 'eth_call', [
      { to: registryAddr, data: OracleRegistryAbi.getReportersSlice(0, limit) },
      'latest',
    ]);
    const { reporters } = decodeOracleRegistryReportersHex(hx);
    const stakes = await Promise.all(
      reporters.map((r) =>
        slxNodeRpc(rpc, 'eth_call', [
          { to: oracleAddr, data: SuperOracleAbi.getReporterStake(r.identityAddr) },
          'latest',
        ])
          .then(decodeReporterStakeHex)
          .catch(() => ({ stakedBondUnits: 0, reportsCount: 0, slashesCount: 0, lastActiveBlock: 0 }))
      )
    );
    return reporters.map((r, i) => ({ ...r, ...stakes[i] }));
  }

  async registerFeedOnChain(wallet, feedSpec) {
    const rpc = this.rpcUrlFn();
    const { registryAddr, oracleAddr } = await this.resolveAddresses();
    if (!registryAddr || !oracleAddr) throw new Error('OracleRegistry / SuperOracle not resolved');

    const idRegHex = await slxNodeRpc(rpc, 'eth_call', [
      { to: registryAddr, data: OracleRegistryAbi.identityRegistry() },
      'latest',
    ]);
    const idRegAddr = decodeAddrWord(idRegHex);

    const idRec = await wallet.ensureIdentityWithPrompt({
      rpcUrl: rpc,
      appName: 'SuperOracle Data Registry',
    });
    const myId = idRec.identityAddr.toLowerCase();
    const myPriv = wallet.keypair.privateKey;
    const myEoa = computeAddress(myPriv);
    const nonce = BigInt(await slxNodeRpc(rpc, 'eth_getTransactionCount', [myEoa, 'latest']));

    const innerHex = OracleRegistryAbi.registerFeed({
      targetOracle: oracleAddr,
      ...feedSpec,
    });
    const outerHex = encodeAbi('execute(address,bytes)', [
      ['address', registryAddr],
      ['bytes', hexToBytes(innerHex)],
    ]);

    const signed = signOrderedLexiconTx({
      privateKey: myPriv,
      nonce,
      to: myId,
      data: outerHex,
      gasLimit: 7_500_000n,
      extraTargets: [myId, registryAddr, oracleAddr, idRegAddr].filter((x) => x && x !== ZERO_ADDR),
    });
    const txHash = await slxNodeRpc(rpc, 'eth_sendRawTransaction', [signed.raw]);
    await slxWaitForReceipt((m, p) => slxNodeRpc(rpc, m, p), txHash, {
      timeoutMs: 35_000,
      fallbackPollMs: 400,
    });
    return txHash;
  }
}

export function deriveSuperOracleFeedId(domain, key) {
  return keccak256Hex(utf8ToBytes(`SLX_SUPER_ORACLE_FEED_V1:${domain}:${key}`)).toLowerCase();
}
