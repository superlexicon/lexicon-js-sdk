/**
 * @superlexicon/sdk/betting-exchange
 *
 * Headless SDK for the Return-per-Dollar Prefunded Event Betting Exchange (`betting_exchange.wasm`)
 * and Bonded M-of-N Byzantine-Resilient Event Oracle (`event_oracle.wasm`) Haltproof Subroutines:
 *  - Return-per-Dollar <-> Probability/Price-Bps exact integer converters
 *  - Binary wire codecs for `EventOracle` (`getEventDetails`, `getEventsSlice`, `getReporterBond`)
 *    and `BettingExchange` (`getMarketsOverview`, `getMarketSnapshot`, `getTraderPortfolio`)
 *  - `BettingExchangeClient` executing verified `Identity.execute(...)` prefunded orders,
 *    secondary exits (`sellBoughtWager` / `closeShortLiability`), oracle updates, and settlements
 */

import {
  hexToBytes,
  bytesToHex,
  bytesToUtf8,
  concatBytes,
  computeAddress,
  eventTopic,
  signOrderedLexiconTx,
} from './crypto.js';
import {
  ZERO_ADDR,
  encodeAbi,
  decodeAbiBytesHex,
  decodeAddrWord,
  decodeUintWord,
  readU16BE,
  readU64BE,
} from './abi.js';
import { getDefaultNodeWsUrl, SlxHfsCache, slxNodeRpc } from './rpc.js';
import { slxWaitForReceipt } from './events.js';
import { fetchRegisteredHfsByType } from './identity.js';

export const EVENT_ORACLE_CODE_HASH =
  '0x5f3110cbd148e7d64357ab45e1c57804b5df233d7eb788e088517d3ff1caa814';

export const BETTING_EXCHANGE_CODE_HASH =
  '0xdfb99e543d22b67cc1775f85d678b5ee30f8c9f33e2c65b623e1de50f979e56b';

export const ORDER_FLAG_KEEP_IN_PLAY = 1;

export const LOT_PAYOUT_UNITS = 10_000; // $1.00 per contract lot (4 ledger decimals)
export const PRICE_MIN_BPS = 100; // 1.00% ($0.0100)
export const PRICE_MAX_BPS = 9_900; // 99.00% ($0.9900)

export const BET_SIDE = Object.freeze({
  BID: 1,
  ASK: 2,
});

export const BET_ORDER_STATUS = Object.freeze({
  PENDING: 0,
  ACTIVE: 1,
  FILLED: 2,
  CANCELLED: 3,
});

export const BET_MARKET_STATUS = Object.freeze({
  NONE: 0,
  ACTIVE: 1,
  SETTLED: 2,
});

export const ORACLE_EVENT_STATUS = Object.freeze({
  NONE: 0,
  ACTIVE: 1,
  QUORUM_REACHED: 2,
  FINALIZED: 3,
});

export const EVENT_OUTCOME = Object.freeze({
  NONE: 0,
  YES: 1,
  NO: 2,
  VOID: 3,
});

export const OUTCOME_LABELS = Object.freeze({
  0: 'OPEN / LIVE',
  1: 'OCCURRED (YES)',
  2: 'DID NOT OCCUR (NO)',
  3: 'VOID / REFUNDED',
});

export const BETTING_EXCHANGE_TOPICS = Object.freeze({
  BX_INIT: eventTopic('BettingExchangeInitialized(address,address,address,address)'),
  MARKET_LISTED: eventTopic('EventMarketListed(bytes32,address,uint64,uint64,uint64)'),
  ORDER_PLACED: eventTopic(
    'BetOrderPlaced(bytes32,uint64,address,uint8,uint64,uint64,uint64,uint64)'
  ),
  ORDER_CANCELLED: eventTopic('BetOrderCancelled(bytes32,uint64,address,uint64,uint64)'),
  MARKET_MATCHED: eventTopic(
    'BetMarketMatched(bytes32,uint64,uint64,uint64,uint64,uint64)'
  ),
  MARKET_SETTLED: eventTopic('BetMarketSettled(bytes32,uint8,uint64,uint64)'),
  PAYOUT_CLAIMED: eventTopic('BetPayoutDistributed(bytes32,address,uint8,uint64)'),
  SHOCK_SWEPT: eventTopic('BetMarketShockSwept(bytes32,uint64,uint64,uint64)'),
  ORACLE_PROB_UPDATED: eventTopic(
    'OracleProbabilityUpdated(bytes32,address,uint64,uint64,uint64)'
  ),
  ORACLE_MATERIAL_SHOCK: eventTopic('OracleMaterialShock(bytes32,address,uint64,uint64)'),
  ORACLE_FINALIZED: eventTopic('OracleEventFinalized(bytes32,uint64,uint64,uint64)'),
});

export function bidPriceFromMinReturnBps(minNetReturnBps) {
  const r = Math.floor(Number(minNetReturnBps || 0));
  if (r <= 0) return 0;
  const px = Math.floor((LOT_PAYOUT_UNITS * LOT_PAYOUT_UNITS) / (LOT_PAYOUT_UNITS + r));
  return px >= PRICE_MIN_BPS && px <= PRICE_MAX_BPS ? px : 0;
}

export function askPriceFromMaxReturnBps(maxNetReturnBps) {
  const r = Math.floor(Number(maxNetReturnBps || 0));
  if (r <= 0) return 0;
  const denom = LOT_PAYOUT_UNITS + r;
  const numer = LOT_PAYOUT_UNITS * LOT_PAYOUT_UNITS;
  const px = Math.floor((numer + denom - 1) / denom);
  return px >= PRICE_MIN_BPS && px <= PRICE_MAX_BPS ? px : 0;
}

export function netReturnBpsFromPrice(priceBps) {
  const p = Math.floor(Number(priceBps || 0));
  if (p <= 0 || p >= LOT_PAYOUT_UNITS) return 0;
  return Math.floor(((LOT_PAYOUT_UNITS - p) * LOT_PAYOUT_UNITS) / p);
}

export function grossPayoutBpsFromPrice(priceBps) {
  const p = Math.floor(Number(priceBps || 0));
  if (p <= 0 || p >= LOT_PAYOUT_UNITS) return 0;
  return Math.floor((LOT_PAYOUT_UNITS * LOT_PAYOUT_UNITS) / p);
}

export function formatUsdUnits(units, decimals = 2) {
  const val = Number(units || 0) / LOT_PAYOUT_UNITS;
  return `$${val.toLocaleString('en-US', {
    minimumFractionDigits: decimals,
    maximumFractionDigits: decimals,
  })}`;
}

export function formatReturnPerDollar(netReturnBps) {
  const netUsd = Number(netReturnBps || 0) / 10_000;
  const grossMult = 1 + netUsd;
  return {
    netUsdStr: `+$${netUsd.toFixed(2)}`,
    grossMultStr: `${grossMult.toFixed(2)}x`,
    combined: `+$${netUsd.toFixed(2)}/$1 (${grossMult.toFixed(2)}x)`,
  };
}

export function formatEventPusdUnits(units, decimals = 2) {
  const val = Number(units || 0) / LOT_PAYOUT_UNITS;
  return `${val.toLocaleString('en-US', {
    minimumFractionDigits: decimals,
    maximumFractionDigits: decimals,
  })} PUSD`;
}

export function formatReturnPerPusd(netReturnBps) {
  const netPusd = Number(netReturnBps || 0) / 10_000;
  const grossMult = 1 + netPusd;
  return {
    netStr: `+${netPusd.toFixed(2)} PUSD`,
    shortStr: `+${netPusd.toFixed(2)}`,
    grossMultStr: `${grossMult.toFixed(2)}x`,
    combined: `+${netPusd.toFixed(2)} / 1 PUSD (${grossMult.toFixed(2)}x)`,
  };
}

export const EventOracleAbi = Object.freeze({
  initialize: (reg, bondLedger, bondEscrow) =>
    encodeAbi('initialize(address,address,address)', [
      ['address', reg],
      ['address', bondLedger],
      ['address', bondEscrow],
    ]),
  claimAndStakeDemoBond: () => encodeAbi('claimAndStakeDemoBond()', []),
  stakeReporterBond: (amount) =>
    encodeAbi('stakeReporterBond(uint64)', [['uint64', BigInt(amount)]]),
  withdrawReporterBond: (amount) =>
    encodeAbi('withdrawReporterBond(uint64)', [['uint64', BigInt(amount)]]),
  getReporterBond: (who) =>
    encodeAbi('getReporterBond(address)', [['address', who]]),
  registerEvent: ({
    eventId,
    title,
    category,
    sourceSpec,
    earliestResolveBlock,
    initialProbBps,
    quorumM,
    minReporterBond,
    challengeBlocks,
    reporters,
  }) => {
    const packedReps = concatBytes(
      ...reporters.map((a) => hexToBytes(a).slice(-20))
    );
    return encodeAbi(
      'registerEvent(bytes32,string,string,string,uint64,uint64,uint64,uint64,uint64,bytes)',
      [
        ['bytes32', eventId],
        ['string', String(title || '')],
        ['string', String(category || 'GENERAL')],
        ['string', String(sourceSpec || '')],
        ['uint64', BigInt(earliestResolveBlock)],
        ['uint64', BigInt(initialProbBps)],
        ['uint64', BigInt(quorumM)],
        ['uint64', BigInt(minReporterBond)],
        ['uint64', BigInt(challengeBlocks)],
        ['bytes', packedReps],
      ]
    );
  },
  submitProbability: (eventId, probBps, evidenceHash) =>
    encodeAbi('submitProbability(bytes32,uint64,bytes32)', [
      ['bytes32', eventId],
      ['uint64', BigInt(probBps)],
      ['bytes32', evidenceHash],
    ]),
  reportMaterialShock: (eventId, shockKind, evidenceHash) =>
    encodeAbi('reportMaterialShock(bytes32,uint64,bytes32)', [
      ['bytes32', eventId],
      ['uint64', BigInt(shockKind)],
      ['bytes32', evidenceHash],
    ]),
  submitOutcomeVote: (eventId, outcome, proofHash) =>
    encodeAbi('submitOutcomeVote(bytes32,uint64,bytes32)', [
      ['bytes32', eventId],
      ['uint64', BigInt(outcome)],
      ['bytes32', proofHash],
    ]),
  finalizeEventOutcome: (eventId) =>
    encodeAbi('finalizeEventOutcome(bytes32)', [['bytes32', eventId]]),
  getEventVerification: (eventId) =>
    encodeAbi('getEventVerification(bytes32)', [['bytes32', eventId]]),
  getEventShockBlock: (eventId) =>
    encodeAbi('getEventShockBlock(bytes32)', [['bytes32', eventId]]),
  getEventDetails: (eventId) =>
    encodeAbi('getEventDetails(bytes32)', [['bytes32', eventId]]),
  getEventsSlice: (offset = 0, limit = 24) =>
    encodeAbi('getEventsSlice(uint64,uint64)', [
      ['uint64', BigInt(offset)],
      ['uint64', BigInt(limit)],
    ]),
  bondLedger: () => encodeAbi('bondLedger()', []),
  bondEscrowIdentity: () => encodeAbi('bondEscrowIdentity()', []),
});

export const CB_REASONS = Object.freeze({
  NONE: 0,
  PRICE_CRASH_DOWN: 1,
  PRICE_SPIKE_UP: 2,
  GOVERNANCE_EMERGENCY: 3,
  MATCH_GOAL: 4,
  MATCH_RED_CARD: 5,
  MATCH_PENALTY: 6,
  ORACLE_JUMP: 7,
});

export const CB_REASON_LABELS = Object.freeze({
  0: 'Normal (Armed)',
  1: '📉 LULD Market Crash (-Band)',
  2: '📈 LULD Volatility Spike (+Band)',
  3: '🛑 Governance Emergency Halt',
  4: '⚽ Match Shock: Goal Scored',
  5: '🟥 Match Shock: Red Card',
  6: '🎯 Match Shock: Penalty Kick',
  7: '⚡ Oracle Consensus Jump',
});

export function formatCircuitBreakerReason(reasonCode) {
  return CB_REASON_LABELS[Number(reasonCode || 0)] || `Circuit Breaker #${reasonCode}`;
}

export const DexCircuitBreakerAbi = Object.freeze({
  dexAdmin: () => encodeAbi('dexAdmin()', []),
  setDexAdmin: (newAdmin) => encodeAbi('setDexAdmin(address)', [['address', newAdmin]]),
  getCircuitBreakerStatus: () => encodeAbi('getCircuitBreakerStatus()', []),
  configureCircuitBreaker: (enabled, maxDropBps, maxSpikeBps, cooldownBlocks) =>
    encodeAbi('configureCircuitBreaker(bool,uint64,uint64,uint64)', [
      ['bool', Boolean(enabled)],
      ['uint64', BigInt(maxDropBps)],
      ['uint64', BigInt(maxSpikeBps)],
      ['uint64', BigInt(cooldownBlocks)],
    ]),
  triggerCircuitBreaker: (cooldownBlocks = 0, reasonCode = 3) =>
    encodeAbi('triggerCircuitBreaker(uint64,uint64)', [
      ['uint64', BigInt(cooldownBlocks)],
      ['uint64', BigInt(reasonCode)],
    ]),
  resumeTrading: () => encodeAbi('resumeTrading()', []),
  resetCircuitBreakerAnchor: (newRefPrice) =>
    encodeAbi('resetCircuitBreakerAnchor(uint64)', [['uint64', BigInt(newRefPrice)]]),
});

export function decodeCircuitBreakerStatusHex(hex) {
  const b = decodeAbiBytesHex(hex);
  if (!b || b.length < 72) {
    return {
      supported: false,
      isHalted: false,
      enabled: false,
      manualHalt: false,
      lastReason: 0,
      lastReasonLabel: CB_REASON_LABELS[0],
      maxDropBps: 0,
      maxSpikeBps: 0,
      cooldownBlocks: 0,
      tripCount: 0,
      currentBlock: 0,
      lastTripBlock: 0,
      haltUntilBlock: 0,
      remainingBlocks: 0,
      referencePrice: 0,
      lastTriggerPrice: 0,
      lastSweptOrders: 0,
      lastExternalShockBlock: 0,
    };
  }
  const currentBlock = Number(readU64BE(b, 16));
  const haltUntilRaw = readU64BE(b, 32);
  const isManualIndef = b[2] !== 0 && haltUntilRaw > 0xffffffffffffn;
  const haltUntilBlock = isManualIndef ? 0 : Number(haltUntilRaw);
  const lastReason = b[3];
  return {
    supported: true,
    isHalted: b[0] !== 0,
    enabled: b[1] !== 0,
    manualHalt: b[2] !== 0,
    lastReason,
    lastReasonLabel: formatCircuitBreakerReason(lastReason),
    maxDropBps: readU16BE(b, 4),
    maxSpikeBps: readU16BE(b, 6),
    cooldownBlocks:
      ((b[8] << 24) >>> 0) + (b[9] << 16) + (b[10] << 8) + b[11],
    tripCount:
      ((b[12] << 24) >>> 0) + (b[13] << 16) + (b[14] << 8) + b[15],
    currentBlock,
    lastTripBlock: Number(readU64BE(b, 24)),
    haltUntilBlock,
    remainingBlocks: isManualIndef ? -1 : Math.max(0, haltUntilBlock - currentBlock),
    referencePrice: Number(readU64BE(b, 40)),
    lastTriggerPrice: Number(readU64BE(b, 48)),
    lastSweptOrders: Number(readU64BE(b, 56)),
    lastExternalShockBlock: Number(readU64BE(b, 64)),
  };
}

export const BettingExchangeAbi = Object.freeze({
  initialize: (reg, hfsReg, quoteLedger, escrowId) =>
    encodeAbi('initialize(address,address,address,address)', [
      ['address', reg],
      ['address', hfsReg],
      ['address', quoteLedger],
      ['address', escrowId],
    ]),
  claimDemoBankroll: () => encodeAbi('claimDemoBankroll()', []),
  listEventMarket: (eventId, oracleAddr) =>
    encodeAbi('listEventMarket(bytes32,address)', [
      ['bytes32', eventId],
      ['address', oracleAddr],
    ]),
  listEventMarketWithSource: (eventId, oracleAddr, shockSourceAddr, shockMatchId) =>
    encodeAbi('listEventMarketWithSource(bytes32,address,address,uint64)', [
      ['bytes32', eventId],
      ['address', oracleAddr],
      ['address', shockSourceAddr],
      ['uint64', BigInt(shockMatchId)],
    ]),
  setMarketShockSource: (eventId, shockSourceAddr, shockMatchId) =>
    encodeAbi('setMarketShockSource(bytes32,address,uint64)', [
      ['bytes32', eventId],
      ['address', shockSourceAddr],
      ['uint64', BigInt(shockMatchId)],
    ]),
  syncOracleProbability: (eventId) =>
    encodeAbi('syncOracleProbability(bytes32)', [['bytes32', eventId]]),
  placeBidByReturn: (eventId, minNetReturnBps, lots) =>
    encodeAbi('placeBidByReturn(bytes32,uint64,uint64)', [
      ['bytes32', eventId],
      ['uint64', BigInt(minNetReturnBps)],
      ['uint64', BigInt(lots)],
    ]),
  placeAskByReturn: (eventId, maxNetReturnBps, lots) =>
    encodeAbi('placeAskByReturn(bytes32,uint64,uint64)', [
      ['bytes32', eventId],
      ['uint64', BigInt(maxNetReturnBps)],
      ['uint64', BigInt(lots)],
    ]),
  placeBidByReturnWithFlags: (eventId, minNetReturnBps, lots, keepInPlay = false) =>
    encodeAbi('placeBidByReturnWithFlags(bytes32,uint64,uint64,bool)', [
      ['bytes32', eventId],
      ['uint64', BigInt(minNetReturnBps)],
      ['uint64', BigInt(lots)],
      ['bool', Boolean(keepInPlay)],
    ]),
  placeAskByReturnWithFlags: (eventId, maxNetReturnBps, lots, keepInPlay = false) =>
    encodeAbi('placeAskByReturnWithFlags(bytes32,uint64,uint64,bool)', [
      ['bytes32', eventId],
      ['uint64', BigInt(maxNetReturnBps)],
      ['uint64', BigInt(lots)],
      ['bool', Boolean(keepInPlay)],
    ]),
  placeBid: (eventId, priceBps, lots) =>
    encodeAbi('placeBid(bytes32,uint64,uint64)', [
      ['bytes32', eventId],
      ['uint64', BigInt(priceBps)],
      ['uint64', BigInt(lots)],
    ]),
  placeAsk: (eventId, priceBps, lots) =>
    encodeAbi('placeAsk(bytes32,uint64,uint64)', [
      ['bytes32', eventId],
      ['uint64', BigInt(priceBps)],
      ['uint64', BigInt(lots)],
    ]),
  placeBidWithFlags: (eventId, priceBps, lots, keepInPlay = false) =>
    encodeAbi('placeBidWithFlags(bytes32,uint64,uint64,bool)', [
      ['bytes32', eventId],
      ['uint64', BigInt(priceBps)],
      ['uint64', BigInt(lots)],
      ['bool', Boolean(keepInPlay)],
    ]),
  placeAskWithFlags: (eventId, priceBps, lots, keepInPlay = false) =>
    encodeAbi('placeAskWithFlags(bytes32,uint64,uint64,bool)', [
      ['bytes32', eventId],
      ['uint64', BigInt(priceBps)],
      ['uint64', BigInt(lots)],
      ['bool', Boolean(keepInPlay)],
    ]),
  sellBoughtWager: (eventId, minSalePriceBps, lots) =>
    encodeAbi('sellBoughtWager(bytes32,uint64,uint64)', [
      ['bytes32', eventId],
      ['uint64', BigInt(minSalePriceBps)],
      ['uint64', BigInt(lots)],
    ]),
  closeShortLiability: (eventId, maxBuybackPriceBps, lots) =>
    encodeAbi('closeShortLiability(bytes32,uint64,uint64)', [
      ['bytes32', eventId],
      ['uint64', BigInt(maxBuybackPriceBps)],
      ['uint64', BigInt(lots)],
    ]),
  cancelOrder: (orderId) =>
    encodeAbi('cancelOrder(uint64)', [['uint64', BigInt(orderId)]]),
  matchMarket: (eventId) =>
    encodeAbi('matchMarket(bytes32)', [['bytes32', eventId]]),
  matchAllMarkets: () => encodeAbi('matchAllMarkets()', []),
  settleEventMarket: (eventId) =>
    encodeAbi('settleEventMarket(bytes32)', [['bytes32', eventId]]),
  claimPayout: (eventId) =>
    encodeAbi('claimPayout(bytes32)', [['bytes32', eventId]]),
  getMarketsOverview: () => encodeAbi('getMarketsOverview()', []),
  getMarketSnapshot: (eventId) =>
    encodeAbi('getMarketSnapshot(bytes32)', [['bytes32', eventId]]),
  getTraderPortfolio: (trader) =>
    encodeAbi('getTraderPortfolio(address)', [['address', trader]]),
  quoteLedger: () => encodeAbi('quoteLedger()', []),
  escrowIdentity: () => encodeAbi('escrowIdentity()', []),
  identityRegistry: () => encodeAbi('identityRegistry()', []),
  hfsRegistry: () => encodeAbi('hfsRegistry()', []),
  getMarketCircuitBreaker: (eventId) =>
    encodeAbi('getMarketCircuitBreaker(bytes32)', [['bytes32', eventId]]),
  getGlobalCircuitBreaker: () => encodeAbi('getGlobalCircuitBreaker()', []),
  configureMarketCircuitBreaker: (eventId, enabled, maxDropBps, maxSpikeBps, cooldownBlocks) =>
    encodeAbi('configureMarketCircuitBreaker(bytes32,bool,uint64,uint64,uint64)', [
      ['bytes32', eventId],
      ['bool', Boolean(enabled)],
      ['uint64', BigInt(maxDropBps)],
      ['uint64', BigInt(maxSpikeBps)],
      ['uint64', BigInt(cooldownBlocks)],
    ]),
  triggerMarketCircuitBreaker: (eventId, cooldownBlocks = 0, reasonCode = 3) =>
    encodeAbi('triggerMarketCircuitBreaker(bytes32,uint64,uint64)', [
      ['bytes32', eventId],
      ['uint64', BigInt(cooldownBlocks)],
      ['uint64', BigInt(reasonCode)],
    ]),
  resumeMarketTrading: (eventId) =>
    encodeAbi('resumeMarketTrading(bytes32)', [['bytes32', eventId]]),
  triggerGlobalCircuitBreaker: (cooldownBlocks = 0, reasonCode = 3) =>
    encodeAbi('triggerGlobalCircuitBreaker(uint64,uint64)', [
      ['uint64', BigInt(cooldownBlocks)],
      ['uint64', BigInt(reasonCode)],
    ]),
  resumeGlobalTrading: () => encodeAbi('resumeGlobalTrading()', []),
  identityExecute: (targetAddr, innerHex) =>
    encodeAbi('execute(address,bytes)', [
      ['address', targetAddr],
      ['bytes', hexToBytes(innerHex)],
    ]),
});

export function decodeOracleVerificationBytes(b, off = 0) {
  if (!b || b.length < off + 96) return null;
  return {
    exists: b[off] === 1,
    status: b[off + 1],
    reporterCount: b[off + 2],
    quorumM: b[off + 3],
    finalOutcome: b[off + 4],
    tentativeOutcome: b[off + 5],
    confidenceBps: readU16BE(b, off + 6),
    currentProbBps: Number(readU64BE(b, off + 8)),
    impliedNetReturnBps: Number(readU64BE(b, off + 16)),
    impliedGrossPayoutBps: Number(readU64BE(b, off + 24)),
    probSeq: Number(readU64BE(b, off + 32)),
    lastProbBlock: Number(readU64BE(b, off + 40)),
    earliestResolveBlock: Number(readU64BE(b, off + 48)),
    finalizedBlock: Number(readU64BE(b, off + 56)),
    minReporterBond: Number(readU64BE(b, off + 64)),
    totalBondedUnits: Number(readU64BE(b, off + 72)),
    challengeBlocks: Number(readU64BE(b, off + 80)),
    quorumBlock: Number(readU64BE(b, off + 88)),
  };
}

export function decodeEventDetailsHex(hex) {
  const b = decodeAbiBytesHex(hex);
  if (b.length < 96 + 20 + 2 + 6) return null;
  const ver = decodeOracleVerificationBytes(b, 0);
  let pos = 96;
  const creator = bytesToHex(b.slice(pos, pos + 20)).toLowerCase();
  pos += 20;
  const histCnt = readU16BE(b, pos);
  pos += 2;

  const tLen = readU16BE(b, pos);
  const cLen = readU16BE(b, pos + 2);
  const sLen = readU16BE(b, pos + 4);
  pos += 6;

  const title = bytesToUtf8(b.slice(pos, pos + tLen));
  pos += tLen;
  const category = bytesToUtf8(b.slice(pos, pos + cLen));
  pos += cLen;
  const sourceSpec = bytesToUtf8(b.slice(pos, pos + sLen));
  pos += sLen;

  const reporters = [];
  for (let i = 0; i < ver.reporterCount && pos + 108 <= b.length; i++) {
    reporters.push({
      slot: i,
      reporter: bytesToHex(b.slice(pos, pos + 20)).toLowerCase(),
      probBps: Number(readU64BE(b, pos + 20)),
      probBlock: Number(readU64BE(b, pos + 28)),
      evidenceHash: bytesToHex(b.slice(pos + 36, pos + 68)),
      voteOutcome: b[pos + 68],
      proofHash: bytesToHex(b.slice(pos + 76, pos + 108)),
    });
    pos += 108;
  }

  const history = [];
  for (let i = 0; i < histCnt && pos + 16 <= b.length; i++) {
    history.push({
      block: Number(readU64BE(b, pos)),
      probBps: Number(readU64BE(b, pos + 8)),
    });
    pos += 16;
  }

  return {
    ...ver,
    creator,
    title,
    category,
    sourceSpec,
    reporters,
    history,
  };
}

export function decodeReporterBondHex(hex) {
  const b = decodeAbiBytesHex(hex);
  if (b.length < 32) {
    return { stakedBond: 0, activeLocks: 0, slashedCount: 0, honestResolved: 0 };
  }
  return {
    stakedBond: Number(readU64BE(b, 0)),
    activeLocks: Number(readU64BE(b, 8)),
    slashedCount: Number(readU64BE(b, 16)),
    honestResolved: Number(readU64BE(b, 24)),
  };
}

function decodeMarketSummaryRowBytes(b, off) {
  const lastSweptShockBlock =
    ((b[off + 60] << 24) >>> 0) +
    (b[off + 61] << 16) +
    (b[off + 62] << 8) +
    b[off + 63];
  const flagsByte = b[off + 7];
  const cbReason = (flagsByte >> 4) & 0x0f;
  return {
    marketIdx: readU16BE(b, off),
    status: b[off + 2],
    finalOutcome: b[off + 3],
    oracleReporterCount: b[off + 4],
    oracleQuorumM: b[off + 5],
    oracleStatus: b[off + 6],
    hasShockGuard: (flagsByte & 0x01) !== 0,
    cbHalted: (flagsByte & 0x02) !== 0,
    cbReason,
    cbReasonLabel: formatCircuitBreakerReason(cbReason),
    lastSweptShockBlock,
    eventId: bytesToHex(b.slice(off + 8, off + 40)).toLowerCase(),
    oracleAddr: bytesToHex(b.slice(off + 40, off + 60)).toLowerCase(),
    oracleProbBps: Number(readU64BE(b, off + 64)),
    oracleNetReturnBps: Number(readU64BE(b, off + 72)),
    oracleProbSeq: Number(readU64BE(b, off + 80)),
    bestBidBps: Number(readU64BE(b, off + 88)),
    bestAskBps: Number(readU64BE(b, off + 96)),
    lastClearingPriceBps: Number(readU64BE(b, off + 104)),
    openPairs: Number(readU64BE(b, off + 112)),
    restingEscrowUnits: Number(readU64BE(b, off + 120)),
    totalMatchedLots: Number(readU64BE(b, off + 128)),
    totalSettledPayout: Number(readU64BE(b, off + 136)),
    pendingCount: Number(readU64BE(b, off + 144)),
    lastMatchBlock: Number(readU64BE(b, off + 152)),
  };
}

export function decodeMarketsOverviewHex(hex) {
  const b = decodeAbiBytesHex(hex);
  if (b.length < 32) {
    return { totalMarkets: 0, lockedEscrowUnits: 0, orderSeq: 0, blockNumber: 0, markets: [] };
  }
  const totalMarkets = Number(readU64BE(b, 0));
  const lockedEscrowUnits = Number(readU64BE(b, 8));
  const orderSeq = Number(readU64BE(b, 16));
  const blockNumber = Number(readU64BE(b, 24));
  const markets = [];
  let pos = 32;
  while (pos + 160 <= b.length) {
    markets.push(decodeMarketSummaryRowBytes(b, pos));
    pos += 160;
  }
  return { totalMarkets, lockedEscrowUnits, orderSeq, blockNumber, markets };
}

export function decodeMarketSnapshotHex(hex) {
  const b = decodeAbiBytesHex(hex);
  if (b.length < 168) return null;
  const summary = decodeMarketSummaryRowBytes(b, 0);
  const bidLvlCnt = readU16BE(b, 160);
  const askLvlCnt = readU16BE(b, 162);
  const pendCnt = readU16BE(b, 164);
  let pos = 168;

  const bids = [];
  for (let i = 0; i < bidLvlCnt && pos + 32 <= b.length; i++) {
    bids.push({
      priceBps: Number(readU64BE(b, pos)),
      netReturnBps: Number(readU64BE(b, pos + 8)),
      totalLots: Number(readU64BE(b, pos + 16)),
      orderCount: Number(readU64BE(b, pos + 24)),
    });
    pos += 32;
  }

  const asks = [];
  for (let i = 0; i < askLvlCnt && pos + 32 <= b.length; i++) {
    asks.push({
      priceBps: Number(readU64BE(b, pos)),
      netReturnBps: Number(readU64BE(b, pos + 8)),
      totalLots: Number(readU64BE(b, pos + 16)),
      orderCount: Number(readU64BE(b, pos + 24)),
    });
    pos += 32;
  }

  const pendingOrders = [];
  for (let i = 0; i < pendCnt && pos + 64 <= b.length; i++) {
    pendingOrders.push({
      orderId: Number(readU64BE(b, pos)),
      trader: bytesToHex(b.slice(pos + 8, pos + 28)).toLowerCase(),
      side: b[pos + 28],
      flags: b[pos + 29],
      keepInPlay: (b[pos + 29] & ORDER_FLAG_KEEP_IN_PLAY) !== 0,
      priceBps: Number(readU64BE(b, pos + 32)),
      remLots: Number(readU64BE(b, pos + 40)),
      closeLots: Number(readU64BE(b, pos + 48)),
      blockNumber: Number(readU64BE(b, pos + 56)),
    });
    pos += 64;
  }

  return { summary, bids, asks, pendingOrders };
}

export function decodeTraderPortfolioHex(hex) {
  const b = decodeAbiBytesHex(hex);
  if (b.length < 16) {
    return { walletBalanceUnits: 0, positions: [], openOrders: [] };
  }
  const walletBalanceUnits = Number(readU64BE(b, 0));
  const pRows = readU16BE(b, 8);
  const oRows = readU16BE(b, 10);
  let pos = 16;

  const positions = [];
  for (let i = 0; i < pRows && pos + 104 <= b.length; i++) {
    positions.push({
      eventId: bytesToHex(b.slice(pos, pos + 32)).toLowerCase(),
      marketIdx: readU16BE(b, pos + 32),
      marketStatus: b[pos + 34],
      finalOutcome: b[pos + 35],
      longLots: Number(readU64BE(b, pos + 40)),
      reservedLongLots: Number(readU64BE(b, pos + 48)),
      shortLots: Number(readU64BE(b, pos + 56)),
      reservedShortLots: Number(readU64BE(b, pos + 64)),
      longCostUnits: Number(readU64BE(b, pos + 72)),
      shortLiabUnits: Number(readU64BE(b, pos + 80)),
      realizedProceedsUnits: Number(readU64BE(b, pos + 88)),
      settledClaimed: b[pos + 96] === 1,
    });
    pos += 104;
  }

  const openOrders = [];
  for (let i = 0; i < oRows && pos + 88 <= b.length; i++) {
    openOrders.push({
      eventId: bytesToHex(b.slice(pos, pos + 32)).toLowerCase(),
      orderId: Number(readU64BE(b, pos + 32)),
      side: b[pos + 40],
      status: b[pos + 41],
      flags: b[pos + 42],
      keepInPlay: (b[pos + 42] & ORDER_FLAG_KEEP_IN_PLAY) !== 0,
      priceBps: Number(readU64BE(b, pos + 48)),
      origLots: Number(readU64BE(b, pos + 56)),
      remLots: Number(readU64BE(b, pos + 64)),
      remCloseLots: Number(readU64BE(b, pos + 72)),
      escrowedUnits: Number(readU64BE(b, pos + 80)),
    });
    pos += 88;
  }

  return { walletBalanceUnits, positions, openOrders };
}

export class BettingExchangeClient {
  constructor({ rpcUrlFn = () => getDefaultNodeWsUrl(), exchangeAddr = '', preferWorldCup = false } = {}) {
    this.rpcUrlFn = rpcUrlFn;
    this.exchangeAddr = String(exchangeAddr || '').toLowerCase();
    this.preferWorldCup = Boolean(preferWorldCup);
    this.staticCfg = null;
  }

  async resolveAddress() {
    if (this.exchangeAddr && this.exchangeAddr !== ZERO_ADDR) return this.exchangeAddr;
    try {
      const found = await fetchRegisteredHfsByType('BETTING_EXCHANGE', { rpcUrl: this.rpcUrlFn() });
      if (found.length > 0) {
        const active = found.filter((x) => x.status === 1);
        const pool = active.length > 0 ? active : found;
        let chosen = null;
        if (this.preferWorldCup) {
          const wcPool = pool.filter((x) => x.meta?.role !== 'super_oracle_events');
          chosen = wcPool.length > 0 ? wcPool[wcPool.length - 1] : pool[pool.length - 1];
        } else {
          const soPool = pool.filter((x) => x.meta?.role === 'super_oracle_events');
          chosen = soPool.length > 0 ? soPool[soPool.length - 1] : pool[pool.length - 1];
        }
        if (chosen?.primaryAddr && chosen.primaryAddr !== ZERO_ADDR) {
          this.exchangeAddr = chosen.primaryAddr.toLowerCase();
          return this.exchangeAddr;
        }
      }
    } catch (_) {}
    const { manifest } = await SlxHfsCache.hydrateWithManifest();
    const fromManifest = String(manifest?.bettingExchange?.contractAddr || '').toLowerCase();
    if (fromManifest && fromManifest !== ZERO_ADDR) {
      this.exchangeAddr = fromManifest;
      return this.exchangeAddr;
    }
    return '';
  }

  async ensureStaticConfig() {
    const addr = await this.resolveAddress();
    if (!addr) return null;
    if (this.staticCfg && this.staticCfg.addr === addr) return this.staticCfg;
    const rpc = this.rpcUrlFn();
    const [qHex, eHex, rHex, hHex, lwcList] = await Promise.all([
      slxNodeRpc(rpc, 'eth_call', [{ to: addr, data: BettingExchangeAbi.quoteLedger() }, 'latest']),
      slxNodeRpc(rpc, 'eth_call', [{ to: addr, data: BettingExchangeAbi.escrowIdentity() }, 'latest']),
      slxNodeRpc(rpc, 'eth_call', [{ to: addr, data: BettingExchangeAbi.identityRegistry() }, 'latest']),
      slxNodeRpc(rpc, 'eth_call', [{ to: addr, data: BettingExchangeAbi.hfsRegistry() }, 'latest']),
      fetchRegisteredHfsByType('LEXI_WORLD_CUP', { rpcUrl: rpc }).catch(() => []),
    ]);
    const activeLwc = (lwcList || []).filter((x) => x.status === 1);
    const chosenLwc =
      activeLwc.length > 0 ? activeLwc[activeLwc.length - 1] : (lwcList || [])[lwcList.length - 1];
    this.staticCfg = {
      addr,
      quoteLedger: decodeAddrWord(qHex),
      escrowIdentity: decodeAddrWord(eHex),
      identityRegistry: decodeAddrWord(rHex),
      hfsRegistry: decodeAddrWord(hHex),
      lexiWorldCupAddr:
        chosenLwc?.primaryAddr && chosenLwc.primaryAddr !== ZERO_ADDR
          ? chosenLwc.primaryAddr.toLowerCase()
          : '',
    };
    return this.staticCfg;
  }

  async fetchFullState(selectedEventId = '', myIdentityAddr = '') {
    const cfg = await this.ensureStaticConfig();
    if (!cfg) return null;
    const rpc = this.rpcUrlFn();

    const baseCalls = [
      slxNodeRpc(rpc, 'eth_call', [{ to: cfg.addr, data: BettingExchangeAbi.getMarketsOverview() }, 'latest']),
      slxNodeRpc(rpc, 'eth_call', [
        { to: cfg.quoteLedger, data: encodeAbi('balanceOf(address)', [['address', cfg.escrowIdentity]]) },
        'latest',
      ]),
    ];
    if (myIdentityAddr && myIdentityAddr !== ZERO_ADDR) {
      baseCalls.push(
        slxNodeRpc(rpc, 'eth_call', [
          { to: cfg.addr, data: BettingExchangeAbi.getTraderPortfolio(myIdentityAddr) },
          'latest',
        ])
      );
    }

    const [ovHex, escBalHex, portHex] = await Promise.all(baseCalls);
    const overview = decodeMarketsOverviewHex(ovHex);
    const escrowTotalBal = decodeUintWord(escBalHex);
    const portfolio = portHex
      ? decodeTraderPortfolioHex(portHex)
      : { walletBalanceUnits: 0, positions: [], openOrders: [] };

    // Fetch EventOracle details + 3-deep orderbook snapshots (up to 48 active markets) in parallel
    const snapTargets = overview.markets.slice(0, 48);
    const [oracleDetailsList, snapList] = await Promise.all([
      Promise.all(
        overview.markets.map((m) =>
          slxNodeRpc(rpc, 'eth_call', [
            { to: m.oracleAddr, data: EventOracleAbi.getEventDetails(m.eventId) },
            'latest',
          ])
            .then(decodeEventDetailsHex)
            .catch(() => null)
        )
      ),
      Promise.all(
        snapTargets.map((m) =>
          slxNodeRpc(rpc, 'eth_call', [
            { to: cfg.addr, data: BettingExchangeAbi.getMarketSnapshot(m.eventId) },
            'latest',
          ])
            .then(decodeMarketSnapshotHex)
            .catch(() => null)
        )
      ),
    ]);

    const snapByEvent = new Map();
    snapTargets.forEach((m, i) => {
      if (snapList[i]) snapByEvent.set(m.eventId, snapList[i]);
    });

    const enrichedMarkets = overview.markets.map((m, idx) => ({
      ...m,
      oracleDetails: oracleDetailsList[idx] || null,
      snapshot: snapByEvent.get(m.eventId) || null,
    }));

    const activeWithBook = [...enrichedMarkets]
      .reverse()
      .find(
        (m) =>
          m.status === BET_MARKET_STATUS.ACTIVE &&
          ((m.bestBidBps || 0) > 0 || (m.bestAskBps || 0) > 0)
      );
    const latestActive = [...enrichedMarkets]
      .reverse()
      .find((m) => m.status === BET_MARKET_STATUS.ACTIVE);

    const activeTargetEventId =
      (selectedEventId &&
        enrichedMarkets.some((m) => m.eventId === selectedEventId.toLowerCase()) &&
        selectedEventId.toLowerCase()) ||
      activeWithBook?.eventId ||
      latestActive?.eventId ||
      enrichedMarkets[0]?.eventId ||
      '';

    let selectedSnapshot = activeTargetEventId ? snapByEvent.get(activeTargetEventId) || null : null;
    let myReporterBond = null;
    if (activeTargetEventId) {
      const targetMarket = enrichedMarkets.find((m) => m.eventId === activeTargetEventId);
      const snapCalls = [];
      if (!selectedSnapshot) {
        snapCalls.push(
          slxNodeRpc(rpc, 'eth_call', [
            { to: cfg.addr, data: BettingExchangeAbi.getMarketSnapshot(activeTargetEventId) },
            'latest',
          ]).then((hx) => {
            selectedSnapshot = decodeMarketSnapshotHex(hx);
          })
        );
      }
      if (myIdentityAddr && myIdentityAddr !== ZERO_ADDR && targetMarket?.oracleAddr) {
        snapCalls.push(
          slxNodeRpc(rpc, 'eth_call', [
            { to: targetMarket.oracleAddr, data: EventOracleAbi.getReporterBond(myIdentityAddr) },
            'latest',
          ]).then((hx) => {
            myReporterBond = decodeReporterBondHex(hx);
          })
        );
      }
      if (snapCalls.length) await Promise.all(snapCalls);
    }

    return {
      exchangeAddr: cfg.addr,
      staticCfg: cfg,
      overview,
      markets: enrichedMarkets,
      activeEventId: activeTargetEventId,
      snapshot: selectedSnapshot,
      portfolio,
      myReporterBond,
      faucetReserveUnits: Math.max(0, escrowTotalBal - overview.lockedEscrowUnits),
    };
  }

  /**
   * Fast single-round-trip slice for live multi-leg match screens (e.g. SuperLexicon World Cup):
   * Fetches `getMarketsOverview`, `getTraderPortfolio(myIdentityAddr)`, and `getMarketSnapshot`
   * across all `eventIds` in 1 parallel round-trip so every runner row renders 3-deep Back & Lay ladders.
   */
  async fetchMatchExchangeSlice({ eventIds = [], selectedEventId = '', myIdentityAddr = '' } = {}) {
    const cfg = await this.ensureStaticConfig();
    if (!cfg) return null;
    const rpc = this.rpcUrlFn();
    const uniqIds = Array.from(
      new Set(eventIds.filter(Boolean).map((e) => String(e).toLowerCase()))
    );
    const wantedSet = new Set(uniqIds);
    const targetEv = String(selectedEventId || uniqIds[0] || '').toLowerCase();

    const [ovHex, portHex, ...snapHexes] = await Promise.all([
      slxNodeRpc(rpc, 'eth_call', [{ to: cfg.addr, data: BettingExchangeAbi.getMarketsOverview() }, 'latest']),
      myIdentityAddr && myIdentityAddr !== ZERO_ADDR
        ? slxNodeRpc(rpc, 'eth_call', [
            { to: cfg.addr, data: BettingExchangeAbi.getTraderPortfolio(myIdentityAddr) },
            'latest',
          ]).catch(() => '0x')
        : Promise.resolve('0x'),
      ...uniqIds.map((evId) =>
        slxNodeRpc(rpc, 'eth_call', [
          { to: cfg.addr, data: BettingExchangeAbi.getMarketSnapshot(evId) },
          'latest',
        ]).catch(() => '0x')
      ),
    ]);

    const overview = decodeMarketsOverviewHex(ovHex);
    const portfolio =
      portHex && portHex !== '0x'
        ? decodeTraderPortfolioHex(portHex)
        : { walletBalanceUnits: 0, positions: [], openOrders: [] };

    const matchedMarkets = overview.markets.filter((m) => wantedSet.has(m.eventId));
    const marketsByEventId = new Map(matchedMarkets.map((m) => [m.eventId, m]));
    const snapshotsByEventId = new Map();
    for (let i = 0; i < uniqIds.length; i++) {
      const evId = uniqIds[i];
      if (!marketsByEventId.has(evId)) continue;
      const sh = snapHexes[i];
      if (sh && sh !== '0x') {
        const decoded = decodeMarketSnapshotHex(sh);
        if (decoded) snapshotsByEventId.set(evId, decoded);
      }
    }

    const listedSelected = marketsByEventId.get(targetEv) || null;
    const snapshot = snapshotsByEventId.get(targetEv) || null;

    return {
      exchangeAddr: cfg.addr,
      quoteLedger: cfg.quoteLedger,
      escrowIdentity: cfg.escrowIdentity,
      blockNumber: overview.blockNumber,
      marketsByEventId,
      snapshotsByEventId,
      selectedMarket: listedSelected,
      snapshot,
      portfolio,
    };
  }

  async executeViaIdentity(
    wallet,
    targetHfsAddr,
    innerCalldataHex,
    { extraTargets = [], gasLimit = 8_800_000n } = {}
  ) {
    const rpc = this.rpcUrlFn();
    const cfg = await this.ensureStaticConfig();
    if (!cfg) throw new Error('EventExchange HFS address not resolved');

    const idRec = await wallet.ensureIdentityWithPrompt({
      rpcUrl: rpc,
      appName: 'SuperLexicon Event Exchange',
    });
    const myId = idRec.identityAddr.toLowerCase();
    const myPriv = wallet.keypair.privateKey;
    const myEoa = computeAddress(myPriv);
    const nonce = BigInt(await slxNodeRpc(rpc, 'eth_getTransactionCount', [myEoa, 'latest']));

    const targets = Array.from(
      new Set(
        [
          myId,
          targetHfsAddr,
          cfg.addr,
          cfg.identityRegistry,
          cfg.hfsRegistry,
          cfg.quoteLedger,
          cfg.escrowIdentity,
          cfg.lexiWorldCupAddr,
          ...extraTargets,
        ]
          .filter((x) => x && x !== ZERO_ADDR)
          .map((x) => x.toLowerCase())
      )
    );

    const signed = signOrderedLexiconTx({
      privateKey: myPriv,
      nonce,
      to: myId,
      data: BettingExchangeAbi.identityExecute(targetHfsAddr, innerCalldataHex),
      gasLimit,
      extraTargets: targets,
    });

    const txHash = await slxNodeRpc(rpc, 'eth_sendRawTransaction', [signed.raw]);
    const rcpt = await slxWaitForReceipt((m, p) => slxNodeRpc(rpc, m, p), txHash, {
      timeoutMs: 35_000,
      fallbackPollMs: 350,
    });
    if (!rcpt || rcpt.status !== '0x1') {
      throw new Error(`Transaction reverted (${txHash.slice(0, 12)}…)`);
    }
    return { txHash, receipt: rcpt, identityAddr: myId };
  }

  async executeBatchViaIdentity(
    wallet,
    callsOrBuilder,
    { extraTargets = [], gasLimit = 9_200_000n, ...batchOpts } = {}
  ) {
    const rpc = this.rpcUrlFn();
    const cfg = await this.ensureStaticConfig();
    if (!cfg) throw new Error('EventExchange HFS address not resolved');

    const idRec = await wallet.ensureIdentityWithPrompt({
      rpcUrl: rpc,
      appName: 'SuperLexicon Event Exchange',
    });
    const myId = idRec.identityAddr.toLowerCase();
    const baseTargets = [
      myId,
      cfg.addr,
      cfg.identityRegistry,
      cfg.hfsRegistry,
      cfg.quoteLedger,
      cfg.escrowIdentity,
      cfg.lexiWorldCupAddr,
      ...extraTargets,
    ].filter((x) => x && x !== ZERO_ADDR);

    return wallet.executeIdentityBatch(callsOrBuilder, {
      rpcUrl: rpc,
      identityAddr: myId,
      extraTargets: baseTargets,
      gasLimit,
      appId: 'lexi-world-cup',
      appTitle: 'SuperLexicon Event Exchange',
      ...batchOpts,
    });
  }

  async triggerMatchMarket(wallet, eventId, oracleAddr = '', { extraTargets = [] } = {}) {
    const rpc = this.rpcUrlFn();
    const cfg = await this.ensureStaticConfig();
    if (!cfg) throw new Error('BettingExchange HFS address not resolved');
    const myPriv = wallet.keypair.privateKey;
    const myEoa = computeAddress(myPriv);
    const nonce = BigInt(await slxNodeRpc(rpc, 'eth_getTransactionCount', [myEoa, 'latest']));

    const targets = Array.from(
      new Set(
        [
          cfg.addr,
          cfg.identityRegistry,
          cfg.quoteLedger,
          cfg.escrowIdentity,
          cfg.lexiWorldCupAddr,
          oracleAddr,
          ...extraTargets,
        ]
          .filter((x) => x && x !== ZERO_ADDR)
          .map((x) => x.toLowerCase())
      )
    );

    const signed = signOrderedLexiconTx({
      privateKey: myPriv,
      nonce,
      to: cfg.addr,
      data: eventId ? BettingExchangeAbi.matchMarket(eventId) : BettingExchangeAbi.matchAllMarkets(),
      gasLimit: 7_500_000n,
      extraTargets: targets,
    });

    const txHash = await slxNodeRpc(rpc, 'eth_sendRawTransaction', [signed.raw]);
    const rcpt = await slxWaitForReceipt((m, p) => slxNodeRpc(rpc, m, p), txHash, {
      timeoutMs: 35_000,
      fallbackPollMs: 350,
    });
    if (!rcpt || rcpt.status !== '0x1') {
      throw new Error('Market already matched in current block or no crossing orders');
    }
    return { txHash, receipt: rcpt };
  }
}
