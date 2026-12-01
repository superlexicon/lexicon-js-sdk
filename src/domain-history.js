/**
 * Cross-Market & Cross-Match Domain Lifecycle History Engine
 * (`@superlexicon/sdk/domain-history`)
 *
 * While the Wallet Popup (`identity-tx-history.js`) focuses cleanly on PaperUSD (`PUSD`) fiat
 * cashflow accounting per use case, multi-market & multi-match applications require full domain
 * lifecycle audit trails across every market, match, event, or peril:
 *   - `order`        (`📋 Orders`)        — Limit Bids/Asks, Support YES / Counter NO quotes, Policy/Cede quotes
 *   - `fulfilment`   (`⚡ Fulfilments`)   — Partial & Full CLOB fills @ uniform P*, Matched YES/NO & Secondary fills, Call-Auction fills
 *   - `subscription` (`🪙 Subscriptions`) — World Cup 7-Outcome Match Pool allocations, Primary Policy/Underwriting allocations, IPO/ROFR & ESOP subscriptions
 *   - `redemption`   (`💰 Redemptions`)   — Settled payouts, Early cash-outs / secondary closes, Cancelled order refunds, Indemnity claims & Share buybacks
 */

import { hexToBytes, bytesToHex, keccak256Hex, utf8ToBytes } from './crypto.js';
import {
  ZERO_ADDR,
  shortHex,
  encodeAbi,
  decodeUintWord,
  decodeAbiStringHex,
  readU64BE,
  normalizePaperFiatSymbol,
} from './abi.js';
import { slxNodeRpc } from './rpc.js';
import {
  BETTING_EXCHANGE_TOPICS,
  BET_MARKET_STATUS,
  BET_ORDER_STATUS,
  BET_SIDE,
  EVENT_OUTCOME,
  LOT_PAYOUT_UNITS,
  netReturnBpsFromPrice,
  formatEventPusdUnits,
  formatReturnPerPusd,
} from './betting-exchange.js';
import {
  PUSD_MARKETS,
  PUSD_TICKET_STATUS,
  PUSD_UNIT_SCALE,
  STAGE_LABELS,
  LWC_MARKET_LEGS,
  LexiWorldCupAbi,
  decodeMatchStateHex,
  computeWorldCupMarketEventId,
  formatPusdUnits,
} from './lexi-world-cup.js';
import {
  WEATHER_INSURANCE_TOPICS,
  WEATHER_POLICY_STATUS,
  WEATHER_SIDE,
} from './weather-insurance.js';

export const DOMAIN_LIFECYCLE_STAGES = Object.freeze({
  ALL: 'all',
  ORDER: 'order',
  FULFILMENT: 'fulfilment',
  SUBSCRIPTION: 'subscription',
  REDEMPTION: 'redemption',
});

export const DOMAIN_LIFECYCLE_TOPICS = Object.freeze({
  // DexClob (`dex_clob.wasm`)
  DEX_ORDER_PLACED: keccak256Hex(
    utf8ToBytes('OrderPlaced(uint64,address,uint8,uint64,uint64,uint64)')
  ).toLowerCase(),
  DEX_ORDER_FILLED: keccak256Hex(
    utf8ToBytes('OrderFilled(uint64,address,uint8,uint64,uint64,uint64)')
  ).toLowerCase(),
  DEX_ORDER_CANCELLED: keccak256Hex(
    utf8ToBytes('OrderCancelled(uint64,address,uint64)')
  ).toLowerCase(),

  // ShareCapital / Authorization / AssetLedger (`share_capital.wasm`, `authorization.wasm`, `asset_ledger.wasm`)
  AUTH_BUY_ORDER_PLACED: keccak256Hex(
    utf8ToBytes('BuyOrderPlaced(address,uint64,uint64,uint64)')
  ).toLowerCase(),
  AUTH_BUY_ORDER_CANCELLED: keccak256Hex(
    utf8ToBytes('BuyOrderCancelled(address,uint64,uint64,uint64)')
  ).toLowerCase(),
  SC_AUCTION_BUY_CLEARED: keccak256Hex(
    utf8ToBytes('AuctionBuyOrderCleared(address,address,uint64)')
  ).toLowerCase(),
  SC_AUCTION_BUY_REFUNDED: keccak256Hex(
    utf8ToBytes('AuctionBuyOrderRefunded(address,address,uint64)')
  ).toLowerCase(),
  SC_SHARE_BUYBACK_EXECUTED: keccak256Hex(
    utf8ToBytes('ShareBuybackExecuted(address,address,uint64,uint64,uint64)')
  ).toLowerCase(),
  SC_ESOP_OPTIONS_EXERCISED: keccak256Hex(
    utf8ToBytes('EsopOptionsExercised(uint64,uint64,address,uint64,bool)')
  ).toLowerCase(),
  SC_ISSUANCE_SHARES_CLAIMED: keccak256Hex(
    utf8ToBytes('IssuanceSharesClaimed(address,address,address,uint64,uint64)')
  ).toLowerCase(),
  AL_AUCTION_BUYER_FILLED: keccak256Hex(
    utf8ToBytes('AuctionBuyerFilled(address,uint64,uint64,uint64)')
  ).toLowerCase(),
  AL_AUCTION_SELLER_FILLED: keccak256Hex(
    utf8ToBytes('AuctionSellerFilled(address,uint64,uint64,uint64,uint64)')
  ).toLowerCase(),

  // WorldCupPaperPool (`world_cup_pusd_pool.wasm`)
  WC_POOL_ALLOC_PLACED: keccak256Hex(
    utf8ToBytes('PaperAllocationPlaced(uint64,uint64,address,uint8,uint64,uint64,uint64)')
  ).toLowerCase(),
  WC_POOL_ALLOC_SETTLED: keccak256Hex(
    utf8ToBytes('PaperAllocationSettled(uint64,uint64,address,uint8,uint64)')
  ).toLowerCase(),

  // BettingExchange (`betting_exchange.wasm`)
  BX_ORDER_PLACED: BETTING_EXCHANGE_TOPICS.ORDER_PLACED.toLowerCase(),
  BX_ORDER_CANCELLED: BETTING_EXCHANGE_TOPICS.ORDER_CANCELLED.toLowerCase(),
  BX_MARKET_MATCHED: BETTING_EXCHANGE_TOPICS.MARKET_MATCHED.toLowerCase(),
  BX_PAYOUT_CLAIMED: BETTING_EXCHANGE_TOPICS.PAYOUT_CLAIMED.toLowerCase(),
  BX_MARKET_SETTLED: BETTING_EXCHANGE_TOPICS.MARKET_SETTLED.toLowerCase(),
  ASSET_TRANSFER: keccak256Hex(utf8ToBytes('Transfer(address,address,uint64)')).toLowerCase(),

  // WeatherInsurance (`weather_insurance.wasm`)
  WX_ORDER_PLACED: WEATHER_INSURANCE_TOPICS.ORDER_PLACED.toLowerCase(),
  WX_ORDER_CANCELLED: WEATHER_INSURANCE_TOPICS.ORDER_CANCELLED.toLowerCase(),
  WX_POLICY_MATCHED: WEATHER_INSURANCE_TOPICS.POLICY_MATCHED.toLowerCase(),
  WX_INDEMNITY_PAID: keccak256Hex(
    utf8ToBytes('WeatherIndemnityDistributed(bytes32,address,uint64,uint64)')
  ).toLowerCase(),
});

const _domainScanCache = new Map();
const _dexMetaCache = new Map();
const _lwcMatchStateCache = new Map();

function esc(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function fmtWhole(n) {
  return Number(n || 0).toLocaleString('en-US');
}

function padAddrTopic(addrHex) {
  const clean = String(addrHex || '').toLowerCase().replace(/^0x/, '');
  return '0x' + clean.padStart(64, '0');
}

function topicToAddr(topicHex) {
  if (!topicHex || topicHex.length < 42) return '';
  return '0x' + String(topicHex).slice(-40).toLowerCase();
}

function parseHexNum(hexVal) {
  if (!hexVal || hexVal === '0x') return 0;
  try {
    return Number(BigInt(hexVal));
  } catch (_) {
    return 0;
  }
}

function decodeDexOrderStructHex(hex) {
  if (!hex || hex === '0x') return null;
  const b = hexToBytes(hex);
  if (b.length < 256) return null;
  return {
    orderId: readU64BE(b, 24),
    trader: bytesToHex(b.slice(44, 64)).toLowerCase(),
    side: b[95], // 1 = BID, 2 = ASK
    status: b[127], // 0 = PENDING, 1 = ACTIVE, 2 = FILLED, 3 = CANCELLED
    price: readU64BE(b, 152),
    origQty: readU64BE(b, 184),
    remQty: readU64BE(b, 216),
    blockNumber: readU64BE(b, 248),
  };
}

// ─── Exact WASM Log Decoders ─────────────────────────────────────────────────

export function decodeDexOrderPlacedLog(lg) {
  if (!lg || !Array.isArray(lg.topics) || lg.topics.length < 3) return null;
  const b = hexToBytes(lg.data || '0x');
  if (b.length < 32) return null;
  return {
    dexAddr: String(lg.address || '').toLowerCase(),
    orderId: decodeUintWord(lg.topics[1]),
    trader: topicToAddr(lg.topics[2]),
    side: b[0],
    price: readU64BE(b, 8),
    origQty: readU64BE(b, 16),
    arrivalBlock: readU64BE(b, 24) || parseHexNum(lg.blockNumber),
    blockNumber: parseHexNum(lg.blockNumber),
    logIndex: parseHexNum(lg.logIndex),
    txHash: String(lg.transactionHash || '').toLowerCase(),
  };
}

export function decodeDexOrderFilledLog(lg) {
  if (!lg || !Array.isArray(lg.topics) || lg.topics.length < 3) return null;
  const b = hexToBytes(lg.data || '0x');
  if (b.length < 32) return null;
  return {
    dexAddr: String(lg.address || '').toLowerCase(),
    orderId: decodeUintWord(lg.topics[1]),
    trader: topicToAddr(lg.topics[2]),
    side: b[0],
    clearingPrice: readU64BE(b, 8),
    fillQty: readU64BE(b, 16),
    remAfter: readU64BE(b, 24),
    blockNumber: parseHexNum(lg.blockNumber),
    logIndex: parseHexNum(lg.logIndex),
    txHash: String(lg.transactionHash || '').toLowerCase(),
  };
}

export function decodeDexOrderCancelledLog(lg) {
  if (!lg || !Array.isArray(lg.topics) || lg.topics.length < 3) return null;
  const b = hexToBytes(lg.data || '0x');
  if (b.length < 8) return null;
  return {
    dexAddr: String(lg.address || '').toLowerCase(),
    orderId: decodeUintWord(lg.topics[1]),
    trader: topicToAddr(lg.topics[2]),
    refundQty: readU64BE(b, 0),
    blockNumber: parseHexNum(lg.blockNumber),
    logIndex: parseHexNum(lg.logIndex),
    txHash: String(lg.transactionHash || '').toLowerCase(),
  };
}

export function decodeWorldCupPoolPlacedLog(lg) {
  if (!lg || !Array.isArray(lg.topics) || lg.topics.length < 3) return null;
  const b = hexToBytes(lg.data || '0x');
  if (b.length < 40) return null;
  return {
    poolAddr: String(lg.address || '').toLowerCase(),
    ticketId: decodeUintWord(lg.topics[1]),
    holder: topicToAddr(lg.topics[2]),
    matchId: readU64BE(b, 0),
    marketCode: b[15],
    entryProbBps: readU64BE(b, 16),
    amountUnits: readU64BE(b, 24),
    projectedPayoutUnits: readU64BE(b, 32),
    blockNumber: parseHexNum(lg.blockNumber),
    logIndex: parseHexNum(lg.logIndex),
    txHash: String(lg.transactionHash || '').toLowerCase(),
  };
}

export function decodeWorldCupPoolSettledLog(lg) {
  if (!lg || !Array.isArray(lg.topics) || lg.topics.length < 3) return null;
  const b = hexToBytes(lg.data || '0x');
  if (b.length < 24) return null;
  return {
    poolAddr: String(lg.address || '').toLowerCase(),
    ticketId: decodeUintWord(lg.topics[1]),
    holder: topicToAddr(lg.topics[2]),
    matchId: readU64BE(b, 0),
    status: b[15],
    payoutUnits: readU64BE(b, 16),
    blockNumber: parseHexNum(lg.blockNumber),
    logIndex: parseHexNum(lg.logIndex),
    txHash: String(lg.transactionHash || '').toLowerCase(),
  };
}

export function decodeBetExchangeOrderPlacedLog(lg) {
  if (!lg || !Array.isArray(lg.topics) || lg.topics.length < 4) return null;
  const b = hexToBytes(lg.data || '0x');
  if (b.length < 40) return null;
  return {
    contractAddr: String(lg.address || '').toLowerCase(),
    eventId: String(lg.topics[1] || '').toLowerCase(),
    orderId: decodeUintWord(lg.topics[2]),
    trader: topicToAddr(lg.topics[3]),
    side: b[0],
    priceBps: readU64BE(b, 8),
    origLots: readU64BE(b, 16),
    closeQty: readU64BE(b, 24),
    escrowedUnits: readU64BE(b, 32),
    blockNumber: parseHexNum(lg.blockNumber),
    logIndex: parseHexNum(lg.logIndex),
    txHash: String(lg.transactionHash || '').toLowerCase(),
  };
}

export function decodeBetExchangeOrderCancelledLog(lg) {
  if (!lg || !Array.isArray(lg.topics) || lg.topics.length < 4) return null;
  const b = hexToBytes(lg.data || '0x');
  if (b.length < 16) return null;
  return {
    contractAddr: String(lg.address || '').toLowerCase(),
    eventId: String(lg.topics[1] || '').toLowerCase(),
    orderId: decodeUintWord(lg.topics[2]),
    trader: topicToAddr(lg.topics[3]),
    refundLots: readU64BE(b, 0),
    refundFiatUnits: readU64BE(b, 8),
    blockNumber: parseHexNum(lg.blockNumber),
    logIndex: parseHexNum(lg.logIndex),
    txHash: String(lg.transactionHash || '').toLowerCase(),
  };
}

export function decodeBetExchangeMarketMatchedLog(lg) {
  if (!lg || !Array.isArray(lg.topics) || lg.topics.length < 2) return null;
  const b = hexToBytes(lg.data || '0x');
  if (b.length < 40) return null;
  return {
    contractAddr: String(lg.address || '').toLowerCase(),
    eventId: String(lg.topics[1] || '').toLowerCase(),
    matchBlock: readU64BE(b, 0) || parseHexNum(lg.blockNumber),
    clearingPriceBps: readU64BE(b, 8),
    netReturnBps: readU64BE(b, 16),
    matchedLots: readU64BE(b, 24),
    openPairs: readU64BE(b, 32),
    blockNumber: parseHexNum(lg.blockNumber),
    logIndex: parseHexNum(lg.logIndex),
    txHash: String(lg.transactionHash || '').toLowerCase(),
  };
}

export function decodeBetExchangePayoutLog(lg) {
  if (!lg || !Array.isArray(lg.topics) || lg.topics.length < 3) return null;
  const b = hexToBytes(lg.data || '0x');
  if (b.length < 16) return null;
  return {
    contractAddr: String(lg.address || '').toLowerCase(),
    eventId: String(lg.topics[1] || '').toLowerCase(),
    trader: topicToAddr(lg.topics[2]),
    finalOutcome: b[0],
    payoutUnits: readU64BE(b, 8),
    blockNumber: parseHexNum(lg.blockNumber),
    logIndex: parseHexNum(lg.logIndex),
    txHash: String(lg.transactionHash || '').toLowerCase(),
  };
}

export const decodeWeatherOrderPlacedLog = decodeBetExchangeOrderPlacedLog;
export const decodeWeatherOrderCancelledLog = decodeBetExchangeOrderCancelledLog;
export const decodeWeatherPolicyMatchedLog = decodeBetExchangeMarketMatchedLog;

export function decodeWeatherIndemnityLog(lg) {
  if (!lg || !Array.isArray(lg.topics) || lg.topics.length < 3) return null;
  const b = hexToBytes(lg.data || '0x');
  if (b.length < 16) return null;
  return {
    contractAddr: String(lg.address || '').toLowerCase(),
    perilId: String(lg.topics[1] || '').toLowerCase(),
    trader: topicToAddr(lg.topics[2]),
    settledPayoutBps: readU64BE(b, 0),
    payoutUnits: readU64BE(b, 8),
    blockNumber: parseHexNum(lg.blockNumber),
    logIndex: parseHexNum(lg.logIndex),
    txHash: String(lg.transactionHash || '').toLowerCase(),
  };
}

// ─── Validator-Indexed (`slx_getIdentityLogs`) + Fallback Log Scanner ────────

async function scanDomainLogsIncrementally({
  cacheKey,
  rpcUrl,
  myId = '',
  indexedTopic0s = [],
  indexedAddresses = [],
  buildQueriesForWindow,
  maxInitialSpan = 300,
  scanOlderBlocks = 0,
  forceFull = false,
}) {
  let st = _domainScanCache.get(cacheKey);
  if (!st || forceFull) {
    st = {
      highestScannedBlock: 0,
      lowestScannedBlock: 0,
      logsByKey: new Map(),
    };
    _domainScanCache.set(cacheKey, st);
  }

  const ingestLogs = (arr) => {
    for (const lg of arr || []) {
      if (!lg?.transactionHash) continue;
      const dedupKey = `${String(lg.transactionHash).toLowerCase()}:${parseHexNum(lg.logIndex)}`;
      st.logsByKey.set(dedupKey, lg);
    }
  };

  // Primary Fast Path: Validator RocksDB `CF_LOG_INDEX` (`slx_getIdentityLogs`) — scans Block #1..latest in <2ms!
  if (myId && myId !== ZERO_ADDR) {
    const baseFilter = {
      identity: myId,
      limit: 600,
      ...(indexedTopic0s?.length ? { topic0s: indexedTopic0s } : {}),
      ...(indexedAddresses?.length ? { addresses: indexedAddresses } : {}),
    };

    if (st.highestScannedBlock <= 0) {
      const idxRes = await slxNodeRpc(rpcUrl, 'slx_getIdentityLogs', [
        { ...baseFilter, fromBlock: '0x1', toBlock: 'latest' },
      ]).catch(() => null);
      if (idxRes && idxRes.indexed === true && Array.isArray(idxRes.logs)) {
        ingestLogs(idxRes.logs);
        const latestBlk = parseHexNum(idxRes.latestBlock) || 1;
        st.highestScannedBlock = latestBlk;
        st.lowestScannedBlock =
          idxRes.hasMore && idxRes.nextToBlock
            ? Math.max(2, parseHexNum(idxRes.nextToBlock) + 1)
            : 1;
        return st;
      }
    } else {
      const newRes = await slxNodeRpc(rpcUrl, 'slx_getIdentityLogs', [
        {
          ...baseFilter,
          fromBlock: '0x' + (st.highestScannedBlock + 1).toString(16),
          toBlock: 'latest',
        },
      ]).catch(() => null);
      if (newRes && newRes.indexed === true && Array.isArray(newRes.logs)) {
        ingestLogs(newRes.logs);
        const latestBlk = parseHexNum(newRes.latestBlock);
        if (latestBlk > st.highestScannedBlock) {
          st.highestScannedBlock = latestBlk;
        }
        if (scanOlderBlocks > 0 && st.lowestScannedBlock > 1) {
          const olderRes = await slxNodeRpc(rpcUrl, 'slx_getIdentityLogs', [
            {
              ...baseFilter,
              fromBlock: '0x1',
              toBlock: '0x' + (st.lowestScannedBlock - 1).toString(16),
            },
          ]).catch(() => null);
          if (olderRes && olderRes.indexed === true && Array.isArray(olderRes.logs)) {
            ingestLogs(olderRes.logs);
            st.lowestScannedBlock =
              olderRes.hasMore && olderRes.nextToBlock
                ? Math.max(2, parseHexNum(olderRes.nextToBlock) + 1)
                : 1;
          }
        }
        return st;
      }
    }
  }

  const tipHex = await slxNodeRpc(rpcUrl, 'eth_blockNumber', []);
  const tip = parseHexNum(tipHex);
  if (tip <= 0) return st;

  // 60 blocks * ~65 txs/block <= 4,096 (`MAX_SCAN_TXS`), guaranteeing zero server-side log truncation!
  const WINDOW_BLOCKS = 60;
  const windows = [];

  if (st.highestScannedBlock <= 0) {
    const startFrom = Math.max(1, tip - maxInitialSpan + 1);
    for (let hi = tip; hi >= startFrom; hi -= WINDOW_BLOCKS) {
      const lo = Math.max(startFrom, hi - WINDOW_BLOCKS + 1);
      windows.push([lo, hi]);
    }
    st.highestScannedBlock = tip;
    st.lowestScannedBlock = startFrom;
  } else {
    if (tip > st.highestScannedBlock) {
      const startFrom = st.highestScannedBlock + 1;
      for (let hi = tip; hi >= startFrom; hi -= WINDOW_BLOCKS) {
        const lo = Math.max(startFrom, hi - WINDOW_BLOCKS + 1);
        windows.push([lo, hi]);
      }
      st.highestScannedBlock = tip;
    }
    if (scanOlderBlocks > 0 && st.lowestScannedBlock > 1) {
      const oldHi = st.lowestScannedBlock - 1;
      const oldLo = Math.max(1, oldHi - scanOlderBlocks + 1);
      for (let hi = oldHi; hi >= oldLo; hi -= WINDOW_BLOCKS) {
        const lo = Math.max(oldLo, hi - WINDOW_BLOCKS + 1);
        windows.push([lo, hi]);
      }
      st.lowestScannedBlock = oldLo;
    }
  }

  if (windows.length > 0) {
    for (let i = 0; i < windows.length; i += 4) {
      const batch = windows.slice(i, i + 4);
      await Promise.all(
        batch.map(async ([lo, hi]) => {
          const fromBlock = '0x' + lo.toString(16);
          const toBlock = '0x' + hi.toString(16);
          const filterObjs = buildQueriesForWindow(fromBlock, toBlock);
          const results = await Promise.all(
            filterObjs.map((flt) => slxNodeRpc(rpcUrl, 'eth_getLogs', [flt]).catch(() => []))
          );
          for (const arr of results) {
            for (const lg of arr || []) {
              if (!lg?.transactionHash) continue;
              const dedupKey = `${String(lg.transactionHash).toLowerCase()}:${parseHexNum(lg.logIndex)}`;
              st.logsByKey.set(dedupKey, lg);
            }
          }
        })
      );
    }
  }

  return st;
}

function summarizeBlotterItems(items, scanState) {
  const counts = {
    all: items.length,
    order: 0,
    fulfilment: 0,
    subscription: 0,
    redemption: 0,
  };
  const scopeMap = new Map();

  for (const it of items) {
    if (counts[it.stage] !== undefined) counts[it.stage] += 1;
    if (it.scopeKey) {
      const cur = scopeMap.get(it.scopeKey) || {
        key: it.scopeKey,
        label: it.scopeShortLabel || it.scopeLabel || shortHex(it.scopeKey),
        fullLabel: it.scopeLabel || shortHex(it.scopeKey),
        count: 0,
        latestBlock: 0,
      };
      cur.count += 1;
      if ((it.blockNumber || 0) > cur.latestBlock) cur.latestBlock = it.blockNumber || 0;
      scopeMap.set(it.scopeKey, cur);
    }
  }

  const scopes = Array.from(scopeMap.values()).sort((a, b) => {
    if (b.latestBlock !== a.latestBlock) return b.latestBlock - a.latestBlock;
    return b.count - a.count;
  });

  return {
    items,
    counts,
    scopes,
    lowestScannedBlock: scanState?.lowestScannedBlock || 1,
    highestScannedBlock: scanState?.highestScannedBlock || 0,
  };
}

// ─── 1. Cross-DEX & ShareCapital Lifecycle History (All 16+ DEX Markets) ─────

async function resolveDexMarketMeta(rpcUrl, dexAddr, listingsMap, manifest) {
  const low = String(dexAddr || '').toLowerCase();
  if (listingsMap.has(low)) return listingsMap.get(low);
  if (_dexMetaCache.has(low)) return _dexMetaCache.get(low);

  const inst = manifest?.institutional || {};
  if (low && low === String(inst.dexClob || '').toLowerCase()) {
    const baseSym = inst.shareTicker || 'NVDAX-EQ';
    const m = {
      dexAddr: low,
      baseSymbol: baseSym,
      quoteSymbol: 'PUSD',
      pair: `${baseSym} / PUSD`,
      displayName: `${baseSym} / PUSD CLOB`,
    };
    _dexMetaCache.set(low, m);
    return m;
  }

  try {
    const alHex = await slxNodeRpc(rpcUrl, 'eth_call', [
      { to: low, data: encodeAbi('assetLedger()', []) },
      'latest',
    ]);
    const assetLedger = topicToAddr(alHex);
    let baseSymbol = 'ASSET';
    if (assetLedger && assetLedger !== ZERO_ADDR) {
      const symHex = await slxNodeRpc(rpcUrl, 'eth_call', [
        { to: assetLedger, data: encodeAbi('symbol()', []) },
        'latest',
      ]).catch(() => '0x');
      baseSymbol = decodeAbiStringHex(symHex) || 'ASSET';
    }
    const resolved = {
      dexAddr: low,
      baseSymbol,
      quoteSymbol: 'PUSD',
      pair: `${baseSymbol} / PUSD`,
      displayName: `${baseSymbol} / PUSD (${shortHex(low)})`,
    };
    _dexMetaCache.set(low, resolved);
    return resolved;
  } catch (_) {
    const fallback = {
      dexAddr: low,
      baseSymbol: 'ASSET',
      quoteSymbol: 'PUSD',
      pair: `CLOB ${shortHex(low)}`,
      displayName: `DEX ${shortHex(low)}`,
    };
    _dexMetaCache.set(low, fallback);
    return fallback;
  }
}

export async function fetchCrossDexLifecycleHistory({
  rpcUrl,
  myId,
  listings = [],
  manifest = null,
  scanOlderBlocks = 0,
  forceFull = false,
} = {}) {
  const cleanMyId = String(myId || '').toLowerCase();
  if (!cleanMyId || cleanMyId === ZERO_ADDR) {
    return summarizeBlotterItems([], null);
  }

  const listingsMap = new Map();
  for (const entry of listings || []) {
    if (!entry?.primaryAddr) continue;
    const low = entry.primaryAddr.toLowerCase();
    const m = entry.meta || {};
    const baseSymbol =
      m.baseSymbol ||
      String(entry.label || 'ASSET')
        .split('/')[0]
        .trim()
        .split(/\s+/)
        .pop() ||
      'ASSET';
    const quoteSymbol = normalizePaperFiatSymbol(m.quoteSymbol || 'PUSD');
    listingsMap.set(low, {
      dexAddr: low,
      baseSymbol,
      quoteSymbol,
      pair: m.pair || `${baseSymbol} / ${quoteSymbol}`,
      displayName: entry.label || `${baseSymbol} / ${quoteSymbol}`,
      entry,
    });
  }

  const idTopic = padAddrTopic(cleanMyId);
  const scanState = await scanDomainLogsIncrementally({
    cacheKey: `dex|${String(rpcUrl || '').toLowerCase()}|${cleanMyId}`,
    rpcUrl,
    myId: cleanMyId,
    indexedTopic0s: [
      DOMAIN_LIFECYCLE_TOPICS.DEX_ORDER_PLACED,
      DOMAIN_LIFECYCLE_TOPICS.DEX_ORDER_FILLED,
      DOMAIN_LIFECYCLE_TOPICS.DEX_ORDER_CANCELLED,
      DOMAIN_LIFECYCLE_TOPICS.SC_AUCTION_BUY_CLEARED,
      DOMAIN_LIFECYCLE_TOPICS.SC_AUCTION_BUY_REFUNDED,
      DOMAIN_LIFECYCLE_TOPICS.SC_SHARE_BUYBACK_EXECUTED,
      DOMAIN_LIFECYCLE_TOPICS.AUTH_BUY_ORDER_PLACED,
      DOMAIN_LIFECYCLE_TOPICS.AUTH_BUY_ORDER_CANCELLED,
      DOMAIN_LIFECYCLE_TOPICS.SC_ESOP_OPTIONS_EXERCISED,
      DOMAIN_LIFECYCLE_TOPICS.AL_AUCTION_BUYER_FILLED,
      DOMAIN_LIFECYCLE_TOPICS.AL_AUCTION_SELLER_FILLED,
      DOMAIN_LIFECYCLE_TOPICS.SC_ISSUANCE_SHARES_CLAIMED,
    ],
    scanOlderBlocks,
    forceFull,
    buildQueriesForWindow: (fromBlock, toBlock) => [
      // Merged `topics[2] == myId` query captures ALL OrderPlaced, OrderFilled & OrderCancelled across ALL 16+ DEX CLOBs
      // PLUS ShareCapital Call-Auction Fills, Refunds & Buyback Redemptions in ONE single RPC scan!
      {
        fromBlock,
        toBlock,
        topics: [
          [
            DOMAIN_LIFECYCLE_TOPICS.DEX_ORDER_PLACED,
            DOMAIN_LIFECYCLE_TOPICS.DEX_ORDER_FILLED,
            DOMAIN_LIFECYCLE_TOPICS.DEX_ORDER_CANCELLED,
            DOMAIN_LIFECYCLE_TOPICS.SC_AUCTION_BUY_CLEARED,
            DOMAIN_LIFECYCLE_TOPICS.SC_AUCTION_BUY_REFUNDED,
            DOMAIN_LIFECYCLE_TOPICS.SC_SHARE_BUYBACK_EXECUTED,
          ],
          null,
          idTopic,
        ],
      },
      // ShareCapital / Authorization Subscriptions, Cancellations & ESOP Exercises (`topics[1] = myId`)
      {
        fromBlock,
        toBlock,
        topics: [
          [
            DOMAIN_LIFECYCLE_TOPICS.AUTH_BUY_ORDER_PLACED,
            DOMAIN_LIFECYCLE_TOPICS.AUTH_BUY_ORDER_CANCELLED,
            DOMAIN_LIFECYCLE_TOPICS.SC_ESOP_OPTIONS_EXERCISED,
            DOMAIN_LIFECYCLE_TOPICS.AL_AUCTION_BUYER_FILLED,
            DOMAIN_LIFECYCLE_TOPICS.AL_AUCTION_SELLER_FILLED,
          ],
          idTopic,
        ],
      },
      // Primary Issuance Shares Claimed (`topics[3] = myId`)
      {
        fromBlock,
        toBlock,
        topics: [DOMAIN_LIFECYCLE_TOPICS.SC_ISSUANCE_SHARES_CLAIMED, null, null, idTopic],
      },
    ],
  });

  const placedByKey = new Map();
  const filledLogs = [];
  const cancelledByKey = new Map();
  const corpLogs = [];

  for (const lg of scanState.logsByKey.values()) {
    const t0 = String(lg.topics?.[0] || '').toLowerCase();
    if (t0 === DOMAIN_LIFECYCLE_TOPICS.DEX_ORDER_PLACED) {
      const dec = decodeDexOrderPlacedLog(lg);
      if (dec && dec.trader === cleanMyId) {
        placedByKey.set(`${dec.dexAddr}:${dec.orderId}`, dec);
      }
    } else if (t0 === DOMAIN_LIFECYCLE_TOPICS.DEX_ORDER_FILLED) {
      const dec = decodeDexOrderFilledLog(lg);
      if (dec && dec.trader === cleanMyId) {
        filledLogs.push(dec);
      }
    } else if (t0 === DOMAIN_LIFECYCLE_TOPICS.DEX_ORDER_CANCELLED) {
      const dec = decodeDexOrderCancelledLog(lg);
      if (dec && dec.trader === cleanMyId) {
        cancelledByKey.set(`${dec.dexAddr}:${dec.orderId}`, dec);
      }
    } else {
      corpLogs.push(lg);
    }
  }

  // Resolve metadata for every touched DEX contract
  const touchedDexAddrs = new Set([
    ...Array.from(placedByKey.values()).map((x) => x.dexAddr),
    ...filledLogs.map((x) => x.dexAddr),
    ...Array.from(cancelledByKey.values()).map((x) => x.dexAddr),
  ]);
  await Promise.all(
    Array.from(touchedDexAddrs).map((addr) =>
      resolveDexMarketMeta(rpcUrl, addr, listingsMap, manifest)
    )
  );

  // Query live `getOrder(orderId)` for any placed order not yet seen as terminally filled/cancelled
  const terminalKeys = new Set(cancelledByKey.keys());
  for (const fl of filledLogs) {
    if (fl.remAfter === 0) terminalKeys.add(`${fl.dexAddr}:${fl.orderId}`);
  }
  // Also query live `getOrder` for any filled/cancelled order whose `OrderPlaced` occurred prior to the scan window
  const needLiveOrderKeys = new Set();
  for (const k of placedByKey.keys()) {
    if (!terminalKeys.has(k)) needLiveOrderKeys.add(k);
  }
  for (const fl of filledLogs) {
    const k = `${fl.dexAddr}:${fl.orderId}`;
    if (!placedByKey.has(k)) needLiveOrderKeys.add(k);
  }
  for (const k of cancelledByKey.keys()) {
    if (!placedByKey.has(k)) needLiveOrderKeys.add(k);
  }

  const liveOrderByKey = new Map();
  const keysList = Array.from(needLiveOrderKeys);
  for (let i = 0; i < keysList.length; i += 8) {
    const slice = keysList.slice(i, i + 8);
    await Promise.all(
      slice.map(async (k) => {
        const [dexAddr, oidStr] = k.split(':');
        const oid = Number(oidStr);
        try {
          const hex = await slxNodeRpc(rpcUrl, 'eth_call', [
            { to: dexAddr, data: encodeAbi('getOrder(uint64)', [['uint64', oid]]) },
            'latest',
          ]);
          const ord = decodeDexOrderStructHex(hex);
          if (ord && ord.orderId === oid) liveOrderByKey.set(k, ord);
        } catch (_) {}
      })
    );
  }

  const items = [];

  // 1. Emit DEX `ORDER` records
  for (const [k, pl] of placedByKey.entries()) {
    const meta = await resolveDexMarketMeta(rpcUrl, pl.dexAddr, listingsMap, manifest);
    const liveOrd = liveOrderByKey.get(k);
    const isCancelled = cancelledByKey.has(k) || liveOrd?.status === 3;
    const isFilled =
      liveOrd?.status === 2 ||
      filledLogs.some((f) => f.dexAddr === pl.dexAddr && f.orderId === pl.orderId && f.remAfter === 0);
    const remQty = isCancelled || isFilled ? 0 : liveOrd ? liveOrd.remQty : pl.origQty;
    const canCancel = !isCancelled && !isFilled && remQty > 0;
    const isBid = pl.side === 1;
    const notional = pl.price * pl.origQty;

    let statusBadge = 'RESTING BOOK';
    let statusTone = 'cyan';
    if (isCancelled) {
      statusBadge = 'CANCELLED';
      statusTone = 'rose';
    } else if (isFilled) {
      statusBadge = '100% FILLED';
      statusTone = 'emerald';
    } else if (remQty < pl.origQty) {
      statusBadge = `PARTIAL (${fmtWhole(pl.origQty - remQty)}/${fmtWhole(pl.origQty)})`;
      statusTone = 'amber';
    } else if (liveOrd?.status === 0) {
      statusBadge = 'PENDING INTAKE';
      statusTone = 'amber';
    }

    items.push({
      id: `dex-ord:${pl.txHash}:${pl.logIndex}`,
      stage: DOMAIN_LIFECYCLE_STAGES.ORDER,
      scopeKey: pl.dexAddr,
      scopeLabel: meta.pair,
      scopeShortLabel: meta.baseSymbol,
      icon: isBid ? '🟢' : '🔴',
      title: `Order #${pl.orderId} • ${isBid ? 'BUY (Bid)' : 'SELL (Ask)'} ${meta.baseSymbol}`,
      subtitle: `${meta.displayName} • ${canCancel ? `${fmtWhole(remQty)} / ${fmtWhole(pl.origQty)} ${meta.baseSymbol} resting` : `Orig ${fmtWhole(pl.origQty)} ${meta.baseSymbol}`}`,
      qtyText: `${fmtWhole(pl.origQty)} ${meta.baseSymbol}`,
      priceText: `${fmtWhole(pl.price)} ${meta.quoteSymbol}`,
      pusdDeltaText: isBid ? `-${fmtWhole(notional)} ${meta.quoteSymbol} Escrow` : `0.00 ${meta.quoteSymbol}`,
      pusdDeltaPositive: null,
      assetDeltaText: !isBid ? `-${fmtWhole(pl.origQty)} ${meta.baseSymbol} Escrow` : '',
      statusBadge,
      statusTone,
      blockNumber: pl.blockNumber,
      logIndex: pl.logIndex,
      txHash: pl.txHash,
      actions: [
        ...(canCancel
          ? [
              {
                kind: 'cancel-dex-order',
                label: '✕ Cancel & Redeem',
                tone: 'rose',
                attrs: {
                  'data-blotter-cancel-dex': pl.dexAddr,
                  'data-blotter-cancel-oid': String(pl.orderId),
                },
              },
            ]
          : []),
        {
          kind: 'open-dex-market',
          label: `📈 ${meta.baseSymbol} Book`,
          tone: 'sky',
          attrs: { 'data-open-dex': pl.dexAddr },
        },
      ],
    });
  }

  // 2. Emit DEX `FULFILMENT` records (`OrderFilled`)
  for (const fl of filledLogs) {
    const k = `${fl.dexAddr}:${fl.orderId}`;
    const meta = await resolveDexMarketMeta(rpcUrl, fl.dexAddr, listingsMap, manifest);
    const refOrd = placedByKey.get(k) || liveOrderByKey.get(k);
    const isBid = fl.side === 1;
    const clearedPusd = fl.clearingPrice * fl.fillQty;
    const pxImprove =
      isBid && refOrd?.price && refOrd.price > fl.clearingPrice
        ? (refOrd.price - fl.clearingPrice) * fl.fillQty
        : 0;

    items.push({
      id: `dex-fill:${fl.txHash}:${fl.logIndex}`,
      stage: DOMAIN_LIFECYCLE_STAGES.FULFILMENT,
      scopeKey: fl.dexAddr,
      scopeLabel: meta.pair,
      scopeShortLabel: meta.baseSymbol,
      icon: '⚡',
      title: `Order #${fl.orderId} ${fl.remAfter === 0 ? 'Fulfilled' : 'Partially Fulfilled'} • ${isBid ? 'Bought' : 'Sold'} ${meta.baseSymbol}`,
      subtitle: `Cleared @ Uniform P* = ${fmtWhole(fl.clearingPrice)} ${meta.quoteSymbol}${pxImprove > 0 ? ` (+${fmtWhole(pxImprove)} ${meta.quoteSymbol} price-improvement refunded)` : ''}${fl.remAfter > 0 ? ` • ${fmtWhole(fl.remAfter)} ${meta.baseSymbol} still resting` : ''}`,
      qtyText: `${isBid ? '+' : '-'}${fmtWhole(fl.fillQty)} ${meta.baseSymbol}`,
      priceText: `P* ${fmtWhole(fl.clearingPrice)} ${meta.quoteSymbol}`,
      pusdDeltaText: isBid
        ? pxImprove > 0
          ? `+${fmtWhole(pxImprove)} ${meta.quoteSymbol} Saved`
          : `Settled ${fmtWhole(clearedPusd)} ${meta.quoteSymbol}`
        : `+${fmtWhole(clearedPusd)} ${meta.quoteSymbol}`,
      pusdDeltaPositive: !isBid || pxImprove > 0 ? true : null,
      assetDeltaText: `${isBid ? '+' : '-'}${fmtWhole(fl.fillQty)} ${meta.baseSymbol}`,
      statusBadge: fl.remAfter === 0 ? 'FILLED @ P*' : 'PARTIAL FILL',
      statusTone: 'emerald',
      blockNumber: fl.blockNumber,
      logIndex: fl.logIndex + 0.2,
      txHash: fl.txHash,
      actions: [
        {
          kind: 'open-dex-market',
          label: `📈 ${meta.baseSymbol} Book`,
          tone: 'sky',
          attrs: { 'data-open-dex': fl.dexAddr },
        },
      ],
    });
  }

  // 3. Emit DEX `REDEMPTION` records (`OrderCancelled` escrow refunds)
  for (const [k, cn] of cancelledByKey.entries()) {
    const meta = await resolveDexMarketMeta(rpcUrl, cn.dexAddr, listingsMap, manifest);
    const refOrd = placedByKey.get(k) || liveOrderByKey.get(k);
    const isBid = (refOrd?.side || 1) === 1;
    const limPx = refOrd?.price || 0;
    const refundPusd = isBid && limPx > 0 ? limPx * cn.refundQty : 0;

    items.push({
      id: `dex-cancel:${cn.txHash}:${cn.logIndex}`,
      stage: DOMAIN_LIFECYCLE_STAGES.REDEMPTION,
      scopeKey: cn.dexAddr,
      scopeLabel: meta.pair,
      scopeShortLabel: meta.baseSymbol,
      icon: '💰',
      title: `Order #${cn.orderId} Cancelled & Escrow Redeemed`,
      subtitle: `${meta.displayName} • Unfilled ${isBid ? 'Bid PUSD' : `Ask ${meta.baseSymbol}`} returned to Identity HFS`,
      qtyText: `${fmtWhole(cn.refundQty)} ${meta.baseSymbol}`,
      priceText: limPx > 0 ? `${fmtWhole(limPx)} ${meta.quoteSymbol}` : 'Escrow Refund',
      pusdDeltaText:
        isBid && refundPusd > 0 ? `+${fmtWhole(refundPusd)} ${meta.quoteSymbol}` : `0.00 ${meta.quoteSymbol}`,
      pusdDeltaPositive: isBid && refundPusd > 0 ? true : null,
      assetDeltaText: !isBid ? `+${fmtWhole(cn.refundQty)} ${meta.baseSymbol}` : '',
      statusBadge: 'REDEEMED',
      statusTone: 'emerald',
      blockNumber: cn.blockNumber,
      logIndex: cn.logIndex + 0.3,
      txHash: cn.txHash,
      actions: [
        {
          kind: 'open-dex-market',
          label: `📈 ${meta.baseSymbol} Book`,
          tone: 'sky',
          attrs: { 'data-open-dex': cn.dexAddr },
        },
      ],
    });
  }

  // 4. Emit Corporate ShareCapital Subscriptions, Call-Auction Fulfilments & Share Buyback Redemptions
  for (const lg of corpLogs) {
    const t0 = String(lg.topics?.[0] || '').toLowerCase();
    const em = String(lg.address || '').toLowerCase();
    const b = hexToBytes(lg.data || '0x');
    const blk = parseHexNum(lg.blockNumber);
    const lIdx = parseHexNum(lg.logIndex);
    const txHash = String(lg.transactionHash || '').toLowerCase();

    if (t0 === DOMAIN_LIFECYCLE_TOPICS.AUTH_BUY_ORDER_PLACED && b.length >= 24) {
      const ordIdx = readU64BE(b, 0);
      const px = readU64BE(b, 8);
      const qty = readU64BE(b, 16);
      items.push({
        id: `sc-sub:${txHash}:${lIdx}`,
        stage: DOMAIN_LIFECYCLE_STAGES.SUBSCRIPTION,
        scopeKey: em,
        scopeLabel: 'ShareCapital ROFR / Issuance',
        scopeShortLabel: 'ROFR / IPO',
        icon: '🪙',
        title: `ROFR / Share Issuance Subscription #${ordIdx}`,
        subtitle: `Authorization ${shortHex(em)} • Subscribed ${fmtWhole(qty)} shares @ ${fmtWhole(px)} PUSD`,
        qtyText: `${fmtWhole(qty)} sh`,
        priceText: `${fmtWhole(px)} PUSD`,
        pusdDeltaText: `-${fmtWhole(px * qty)} PUSD Escrow`,
        pusdDeltaPositive: null,
        assetDeltaText: '',
        statusBadge: 'SUBSCRIBED',
        statusTone: 'violet',
        blockNumber: blk,
        logIndex: lIdx,
        txHash,
        actions: [],
      });
    } else if (t0 === DOMAIN_LIFECYCLE_TOPICS.SC_ISSUANCE_SHARES_CLAIMED && b.length >= 16) {
      const shares = readU64BE(b, 0);
      const refund = readU64BE(b, 8);
      items.push({
        id: `sc-iss:${txHash}:${lIdx}`,
        stage: DOMAIN_LIFECYCLE_STAGES.SUBSCRIPTION,
        scopeKey: em,
        scopeLabel: 'Primary Share Issuance',
        scopeShortLabel: 'IPO Claim',
        icon: '🏛️',
        title: `Primary Share Subscription Settled (+${fmtWhole(shares)} Shares)`,
        subtitle: `ShareCapital ${shortHex(em)}${refund > 0 ? ` • Oversubscription refund +${fmtWhole(refund)} PUSD` : ''}`,
        qtyText: `+${fmtWhole(shares)} sh`,
        priceText: 'IPO Allocation',
        pusdDeltaText: refund > 0 ? `+${fmtWhole(refund)} PUSD Refund` : 'Settled',
        pusdDeltaPositive: refund > 0 ? true : null,
        assetDeltaText: `+${fmtWhole(shares)} sh`,
        statusBadge: 'ALLOTTED',
        statusTone: 'emerald',
        blockNumber: blk,
        logIndex: lIdx,
        txHash,
        actions: [],
      });
    } else if (t0 === DOMAIN_LIFECYCLE_TOPICS.SC_ESOP_OPTIONS_EXERCISED && b.length >= 32) {
      const progId = readU64BE(b, 0);
      const grantId = readU64BE(b, 8);
      const shares = readU64BE(b, 16);
      items.push({
        id: `sc-esop:${txHash}:${lIdx}`,
        stage: DOMAIN_LIFECYCLE_STAGES.SUBSCRIPTION,
        scopeKey: em,
        scopeLabel: 'ESOP Option Exercise',
        scopeShortLabel: 'ESOP',
        icon: '🎖️',
        title: `ESOP Grant #${grantId} Exercised (Program #${progId})`,
        subtitle: `Converted vested options into +${fmtWhole(shares)} common shares`,
        qtyText: `+${fmtWhole(shares)} sh`,
        priceText: 'Strike Paid',
        pusdDeltaText: '',
        pusdDeltaPositive: null,
        assetDeltaText: `+${fmtWhole(shares)} sh`,
        statusBadge: 'EXERCISED',
        statusTone: 'violet',
        blockNumber: blk,
        logIndex: lIdx,
        txHash,
        actions: [],
      });
    } else if (
      (t0 === DOMAIN_LIFECYCLE_TOPICS.AL_AUCTION_BUYER_FILLED ||
        t0 === DOMAIN_LIFECYCLE_TOPICS.AL_AUCTION_SELLER_FILLED) &&
      b.length >= 24
    ) {
      const isBuy = t0 === DOMAIN_LIFECYCLE_TOPICS.AL_AUCTION_BUYER_FILLED;
      const ordIdx = readU64BE(b, 0);
      const fillQty = readU64BE(b, 8);
      const clearPx = readU64BE(b, 16);
      items.push({
        id: `sc-aucfill:${txHash}:${lIdx}`,
        stage: DOMAIN_LIFECYCLE_STAGES.FULFILMENT,
        scopeKey: em,
        scopeLabel: 'Call-Auction Settlement',
        scopeShortLabel: 'Auction',
        icon: '⚡',
        title: `3-Window Call-Auction ${isBuy ? 'Buyer' : 'Seller'} Fill #${ordIdx}`,
        subtitle: `AssetLedger ${shortHex(em)} • ${fmtWhole(fillQty)} shares @ P* = ${fmtWhole(clearPx)} PUSD`,
        qtyText: `${isBuy ? '+' : '-'}${fmtWhole(fillQty)} sh`,
        priceText: `P* ${fmtWhole(clearPx)} PUSD`,
        pusdDeltaText: !isBuy ? `+${fmtWhole(fillQty * clearPx)} PUSD` : '',
        pusdDeltaPositive: !isBuy ? true : null,
        assetDeltaText: `${isBuy ? '+' : '-'}${fmtWhole(fillQty)} sh`,
        statusBadge: 'AUCTION FILL',
        statusTone: 'emerald',
        blockNumber: blk,
        logIndex: lIdx,
        txHash,
        actions: [],
      });
    } else if (t0 === DOMAIN_LIFECYCLE_TOPICS.SC_SHARE_BUYBACK_EXECUTED && b.length >= 24) {
      const shares = readU64BE(b, 0);
      const px = readU64BE(b, 8);
      const totalPayout = readU64BE(b, 16);
      items.push({
        id: `sc-buyback:${txHash}:${lIdx}`,
        stage: DOMAIN_LIFECYCLE_STAGES.REDEMPTION,
        scopeKey: em,
        scopeLabel: 'Corporate Share Buyback',
        scopeShortLabel: 'Buyback',
        icon: '💰',
        title: `Corporate Share Buyback Redemption (${fmtWhole(shares)} Shares)`,
        subtitle: `Redeemed @ ${fmtWhole(px)} PUSD / share from Corporate Treasury`,
        qtyText: `-${fmtWhole(shares)} sh`,
        priceText: `${fmtWhole(px)} PUSD`,
        pusdDeltaText: `+${fmtWhole(totalPayout)} PUSD`,
        pusdDeltaPositive: true,
        assetDeltaText: `-${fmtWhole(shares)} sh`,
        statusBadge: 'REDEEMED',
        statusTone: 'emerald',
        blockNumber: blk,
        logIndex: lIdx,
        txHash,
        actions: [],
      });
    } else if (t0 === DOMAIN_LIFECYCLE_TOPICS.SC_AUCTION_BUY_REFUNDED && b.length >= 16) {
      const ordIdx = readU64BE(b, 0);
      const refundCash = readU64BE(b, 8);
      items.push({
        id: `sc-aucrefund:${txHash}:${lIdx}`,
        stage: DOMAIN_LIFECYCLE_STAGES.REDEMPTION,
        scopeKey: em,
        scopeLabel: 'Call-Auction Escrow Refund',
        scopeShortLabel: 'Auction',
        icon: '💰',
        title: `Call-Auction Order #${ordIdx} Unfilled Escrow Refund`,
        subtitle: `ShareCapital ${shortHex(em)} returned unfilled PUSD`,
        qtyText: '—',
        priceText: 'Escrow Refund',
        pusdDeltaText: `+${fmtWhole(refundCash)} PUSD`,
        pusdDeltaPositive: true,
        assetDeltaText: '',
        statusBadge: 'REFUNDED',
        statusTone: 'emerald',
        blockNumber: blk,
        logIndex: lIdx,
        txHash,
        actions: [],
      });
    }
  }

  items.sort((a, b) => {
    if ((b.blockNumber || 0) !== (a.blockNumber || 0)) return (b.blockNumber || 0) - (a.blockNumber || 0);
    return (b.logIndex || 0) - (a.logIndex || 0);
  });

  return summarizeBlotterItems(items, scanState);
}

// ─── 2. Lexi World Cup Cross-Match Lifecycle History (All 31+ Soccer Matches) ─

function wcPoolMarketLabel(marketCode, homeCode, awayCode) {
  if (marketCode === PUSD_MARKETS.HOME_WIN_90) return `${homeCode} 90m Win`;
  if (marketCode === PUSD_MARKETS.DRAW_90) return `${homeCode}–${awayCode} 90m Draw`;
  if (marketCode === PUSD_MARKETS.AWAY_WIN_90) return `${awayCode} 90m Win`;
  if (marketCode === PUSD_MARKETS.OVER_25_90) return `3+ Goals (90m)`;
  if (marketCode === PUSD_MARKETS.UNDER_25_90) return `0–2 Goals (90m)`;
  if (marketCode === PUSD_MARKETS.HOME_ADVANCE) return `🏆 ${homeCode} To Advance`;
  if (marketCode === PUSD_MARKETS.AWAY_ADVANCE) return `🏆 ${awayCode} To Advance`;
  return `Outcome #${marketCode}`;
}

function wcLegLabel(leg, homeCode, awayCode) {
  if (leg === LWC_MARKET_LEGS.HOME_WIN_90) return `${homeCode} 90m Win`;
  if (leg === LWC_MARKET_LEGS.DRAW_90) return `${homeCode}–${awayCode} 90m Draw`;
  if (leg === LWC_MARKET_LEGS.AWAY_WIN_90) return `${awayCode} 90m Win`;
  if (leg === LWC_MARKET_LEGS.OVER_25_90) return `3+ Goals (90m)`;
  if (leg === LWC_MARKET_LEGS.HOME_ADVANCE) return `🏆 ${homeCode} To Advance`;
  return String(leg || 'Match Leg');
}

export async function fetchWorldCupCrossMatchHistory({
  rpcUrl,
  myId,
  lwcAddr = '',
  pusdPoolAddr = '',
  bettingAddr = '',
  tournament = null,
  activeMatch = null,
  latestMatchId = 0,
  paperAccount = null,
  traderPortfolio = null,
  lookupTeamBrief = null,
  scanOlderBlocks = 0,
  forceFull = false,
} = {}) {
  const cleanMyId = String(myId || '').toLowerCase();
  const cleanLwc = String(lwcAddr || '').toLowerCase();
  const cleanPool = String(pusdPoolAddr || '').toLowerCase();
  const cleanBx = String(bettingAddr || '').toLowerCase();

  if (!cleanMyId || cleanMyId === ZERO_ADDR) {
    return summarizeBlotterItems([], null);
  }

  const teamCode = (tid) => {
    const b = typeof lookupTeamBrief === 'function' ? lookupTeamBrief(tid) : null;
    return b?.code || `T${tid}`;
  };
  const teamName = (tid) => {
    const b = typeof lookupTeamBrief === 'function' ? lookupTeamBrief(tid) : null;
    return b?.name || `Nation #${tid}`;
  };

  // Index known match metadata from active match, 31-match tournament schedule & pool tickets
  const matchInfoById = new Map();
  const putMatchInfo = (mid, info) => {
    if (!mid || mid <= 0) return;
    const prev = matchInfoById.get(mid) || {};
    matchInfoById.set(mid, { ...prev, ...info, matchId: mid });
  };

  for (const fx of tournament?.fixtures || []) {
    if (fx.matchId > 0) {
      putMatchInfo(fx.matchId, {
        homeTeam: fx.homeTeam,
        awayTeam: fx.awayTeam,
        stageLabel: fx.stageLabel || STAGE_LABELS[fx.stageCode] || 'Match',
        scoreHome: fx.scoreHome,
        scoreAway: fx.scoreAway,
        fixtureNumber: fx.matchNumber,
        finished: fx.status === 2,
      });
    }
  }
  if (activeMatch?.matchId > 0) {
    putMatchInfo(activeMatch.matchId, {
      homeTeam: activeMatch.homeTeam,
      awayTeam: activeMatch.awayTeam,
      stageLabel: activeMatch.stageLabel || STAGE_LABELS[activeMatch.stageCode] || 'Match',
      scoreHome: activeMatch.scoreHome,
      scoreAway: activeMatch.scoreAway,
      finished: activeMatch.phase === 6,
    });
  }
  for (const tk of paperAccount?.tickets || []) {
    if (tk.matchId > 0) {
      putMatchInfo(tk.matchId, {
        homeTeam: tk.homeTeam,
        awayTeam: tk.awayTeam,
        stageLabel: STAGE_LABELS[tk.stageCode] || 'Match',
        scoreHome: tk.scoreHome,
        scoreAway: tk.scoreAway,
        finished: tk.phase === 6,
      });
    }
  }

  // Precompute deterministic `[WC]` EventIds across recent & tournament match IDs
  const wcEventMetaById = new Map();
  const _settleRcptCache = _lwcMatchStateCache;
  const maxMid = Math.max(
    Number(latestMatchId || 0),
    activeMatch?.matchId || 0,
    ...Array.from(matchInfoById.keys()),
    256
  );
  const minMid = 1;
  const allLegs = [
    LWC_MARKET_LEGS.HOME_WIN_90,
    LWC_MARKET_LEGS.DRAW_90,
    LWC_MARKET_LEGS.AWAY_WIN_90,
    LWC_MARKET_LEGS.OVER_25_90,
    LWC_MARKET_LEGS.HOME_ADVANCE,
  ];
  if (cleanLwc) {
    for (let mid = minMid; mid <= maxMid + 2; mid++) {
      for (const leg of allLegs) {
        const evId = computeWorldCupMarketEventId(cleanLwc, mid, leg);
        wcEventMetaById.set(evId, { matchId: mid, leg });
      }
    }
  }

  const idTopic = padAddrTopic(cleanMyId);
  const scanState = await scanDomainLogsIncrementally({
    cacheKey: `lwc|${String(rpcUrl || '').toLowerCase()}|${cleanMyId}|${cleanLwc}`,
    rpcUrl,
    myId: cleanMyId,
    indexedTopic0s: [
      DOMAIN_LIFECYCLE_TOPICS.WC_POOL_ALLOC_PLACED,
      DOMAIN_LIFECYCLE_TOPICS.WC_POOL_ALLOC_SETTLED,
      DOMAIN_LIFECYCLE_TOPICS.BX_ORDER_PLACED,
      DOMAIN_LIFECYCLE_TOPICS.BX_ORDER_CANCELLED,
      DOMAIN_LIFECYCLE_TOPICS.BX_PAYOUT_CLAIMED,
      DOMAIN_LIFECYCLE_TOPICS.ASSET_TRANSFER,
    ],
    scanOlderBlocks,
    forceFull,
    buildQueriesForWindow: (fromBlock, toBlock) => {
      const q = [];
      if (cleanPool) {
        q.push({
          fromBlock,
          toBlock,
          address: cleanPool,
          topics: [
            [
              DOMAIN_LIFECYCLE_TOPICS.WC_POOL_ALLOC_PLACED,
              DOMAIN_LIFECYCLE_TOPICS.WC_POOL_ALLOC_SETTLED,
            ],
            null,
            idTopic,
          ],
        });
      }
      if (cleanBx) {
        q.push(
          {
            fromBlock,
            toBlock,
            address: cleanBx,
            topics: [
              [DOMAIN_LIFECYCLE_TOPICS.BX_ORDER_PLACED, DOMAIN_LIFECYCLE_TOPICS.BX_ORDER_CANCELLED],
              null,
              null,
              idTopic,
            ],
          },
          {
            fromBlock,
            toBlock,
            address: cleanBx,
            topics: [DOMAIN_LIFECYCLE_TOPICS.BX_PAYOUT_CLAIMED, null, idTopic],
          }
        );
      }
      return q;
    },
  });

  const poolPlacedByTid = new Map();
  const poolSettledByTid = new Map();
  const bxPlacedByOid = new Map();
  const bxCancelledByOid = new Map();
  const bxPayoutLogs = [];
  const inboundTransferLogs = [];

  for (const lg of scanState.logsByKey.values()) {
    const t0 = String(lg.topics?.[0] || '').toLowerCase();
    if (t0 === DOMAIN_LIFECYCLE_TOPICS.WC_POOL_ALLOC_PLACED) {
      const dec = decodeWorldCupPoolPlacedLog(lg);
      if (dec && dec.holder === cleanMyId) poolPlacedByTid.set(dec.ticketId, dec);
    } else if (t0 === DOMAIN_LIFECYCLE_TOPICS.WC_POOL_ALLOC_SETTLED) {
      const dec = decodeWorldCupPoolSettledLog(lg);
      if (dec && dec.holder === cleanMyId) poolSettledByTid.set(dec.ticketId, dec);
    } else if (t0 === DOMAIN_LIFECYCLE_TOPICS.BX_ORDER_PLACED) {
      const dec = decodeBetExchangeOrderPlacedLog(lg);
      if (dec && dec.trader === cleanMyId && wcEventMetaById.has(dec.eventId)) {
        bxPlacedByOid.set(dec.orderId, dec);
      }
    } else if (t0 === DOMAIN_LIFECYCLE_TOPICS.BX_ORDER_CANCELLED) {
      const dec = decodeBetExchangeOrderCancelledLog(lg);
      if (dec && dec.trader === cleanMyId && wcEventMetaById.has(dec.eventId)) {
        bxCancelledByOid.set(dec.orderId, dec);
      }
    } else if (t0 === DOMAIN_LIFECYCLE_TOPICS.BX_PAYOUT_CLAIMED) {
      const dec = decodeBetExchangePayoutLog(lg);
      if (dec && dec.trader === cleanMyId && wcEventMetaById.has(dec.eventId)) {
        bxPayoutLogs.push(dec);
      }
    } else if (t0 === DOMAIN_LIFECYCLE_TOPICS.ASSET_TRANSFER && lg.topics?.length >= 3) {
      const toAddr = topicToAddr(lg.topics[2]);
      if (toAddr === cleanMyId) {
        const b = hexToBytes(lg.data || '0x');
        if (b.length >= 8) {
          inboundTransferLogs.push({
            txHash: String(lg.transactionHash || '').toLowerCase(),
            blockNumber: parseHexNum(lg.blockNumber),
            logIndex: parseHexNum(lg.logIndex),
            amountUnits: readU64BE(b, 0),
          });
        }
      }
    }
  }

  // Detect unfilled `[WC]` resting orders auto-refunded at `BetMarketSettled` (emits PUSD `Transfer` without `BetOrderCancelled`)
  const knownExplicitRefundTxs = new Set([
    ...Array.from(poolSettledByTid.values()).map((x) => x.txHash),
    ...Array.from(bxCancelledByOid.values()).map((x) => x.txHash),
  ]);
  const payoutSumByTx = new Map();
  for (const py of bxPayoutLogs) {
    payoutSumByTx.set(py.txHash, (payoutSumByTx.get(py.txHash) || 0) + py.payoutUnits);
  }
  const bxSettledRefundByEventId = new Map();
  if (cleanBx && bxPlacedByOid.size > 0 && inboundTransferLogs.length > 0) {
    const candTransfers = inboundTransferLogs.filter(
      (tr) => tr.txHash && !knownExplicitRefundTxs.has(tr.txHash)
    );
    const uniqTxHashes = Array.from(new Set(candTransfers.map((t) => t.txHash))).slice(0, 24);
    await Promise.all(
      uniqTxHashes.map(async (th) => {
        const ck = `rcpt:${th}`;
        let rcpt = _settleRcptCache.get(ck);
        if (!rcpt) {
          rcpt = await slxNodeRpc(rpcUrl, 'eth_getTransactionReceipt', [th]).catch(() => null);
          if (rcpt) _settleRcptCache.set(ck, rcpt);
        }
        if (!rcpt?.logs) return;
        const settledLog = rcpt.logs.find(
          (l) =>
            String(l.address || '').toLowerCase() === cleanBx &&
            String(l.topics?.[0] || '').toLowerCase() === DOMAIN_LIFECYCLE_TOPICS.BX_MARKET_SETTLED
        );
        if (!settledLog) return;
        const evId = String(settledLog.topics?.[1] || '').toLowerCase();
        if (!wcEventMetaById.has(evId)) return;
        const totalInTx = candTransfers
          .filter((t) => t.txHash === th)
          .reduce((s, t) => s + t.amountUnits, 0);
        const alreadyPayout = payoutSumByTx.get(th) || 0;
        const refundUnits = Math.max(0, totalInTx - alreadyPayout);
        if (refundUnits > 0) {
          bxSettledRefundByEventId.set(evId, {
            eventId: evId,
            refundUnits,
            txHash: th,
            blockNumber: parseHexNum(settledLog.blockNumber),
            logIndex: parseHexNum(settledLog.logIndex),
          });
        }
      })
    );
  }

  // Hydrate missing `matchId` team codes via `getMatchState(matchId)` (cached permanently per matchId)
  const referencedMids = new Set();
  for (const p of poolPlacedByTid.values()) referencedMids.add(p.matchId);
  for (const s of poolSettledByTid.values()) referencedMids.add(s.matchId);
  for (const o of bxPlacedByOid.values()) referencedMids.add(wcEventMetaById.get(o.eventId)?.matchId);
  for (const c of bxCancelledByOid.values()) referencedMids.add(wcEventMetaById.get(c.eventId)?.matchId);
  for (const py of bxPayoutLogs) referencedMids.add(wcEventMetaById.get(py.eventId)?.matchId);
  for (const pos of traderPortfolio?.positions || []) {
    const meta = wcEventMetaById.get(pos.eventId);
    if (meta?.matchId) referencedMids.add(meta.matchId);
  }
  for (const ord of traderPortfolio?.openOrders || []) {
    const meta = wcEventMetaById.get(ord.eventId);
    if (meta?.matchId) referencedMids.add(meta.matchId);
  }

  if (cleanLwc) {
    const missingMids = Array.from(referencedMids).filter(
      (mid) => mid > 0 && !matchInfoById.has(mid)
    );
    await Promise.all(
      missingMids.slice(0, 16).map(async (mid) => {
        const ck = `${cleanLwc}:${mid}`;
        let ms = _lwcMatchStateCache.get(ck);
        if (!ms) {
          try {
            const hex = await slxNodeRpc(rpcUrl, 'eth_call', [
              { to: cleanLwc, data: LexiWorldCupAbi.getMatchState(mid) },
              'latest',
            ]);
            ms = decodeMatchStateHex(hex);
            if (ms && ms.matchId === mid) _lwcMatchStateCache.set(ck, ms);
          } catch (_) {}
        }
        if (ms && ms.matchId === mid) {
          putMatchInfo(mid, {
            homeTeam: ms.homeTeam,
            awayTeam: ms.awayTeam,
            stageLabel: ms.stageLabel || STAGE_LABELS[ms.stageCode] || 'Match',
            scoreHome: ms.scoreHome,
            scoreAway: ms.scoreAway,
            finished: ms.phase === 6,
          });
        }
      })
    );
  }

  const formatMatchScope = (mid) => {
    const inf = matchInfoById.get(mid);
    if (!inf) {
      return {
        scopeKey: `match:${mid}`,
        scopeLabel: `Match #${mid}`,
        scopeShortLabel: `M#${mid}`,
        hCode: 'HOM',
        aCode: 'AWY',
      };
    }
    const hc = teamCode(inf.homeTeam);
    const ac = teamCode(inf.awayTeam);
    const scorePart =
      inf.scoreHome !== undefined && inf.scoreAway !== undefined
        ? ` (${inf.scoreHome}-${inf.scoreAway})`
        : '';
    return {
      scopeKey: `match:${mid}`,
      scopeLabel: `Match #${mid} • ${hc} vs ${ac}${scorePart}`,
      scopeShortLabel: `M#${mid} ${hc}-${ac}`,
      hCode: hc,
      aCode: ac,
      hName: teamName(inf.homeTeam),
      aName: teamName(inf.awayTeam),
      stageLabel: inf.stageLabel || 'Match',
    };
  };

  const liveTicketsById = new Map((paperAccount?.tickets || []).map((t) => [t.ticketId, t]));
  const openBxByOid = new Map((traderPortfolio?.openOrders || []).map((o) => [o.orderId, o]));
  const bxPosByEv = new Map((traderPortfolio?.positions || []).map((p) => [p.eventId, p]));

  const items = [];

  // 1. Pool Subscriptions (`WorldCupPaperPool` allocations across all matches)
  const allTicketIds = new Set([...poolPlacedByTid.keys(), ...liveTicketsById.keys()]);
  for (const tid of allTicketIds) {
    const pl = poolPlacedByTid.get(tid);
    const liveTk = liveTicketsById.get(tid);
    const matchId = pl?.matchId || liveTk?.matchId || 0;
    const marketCode = pl?.marketCode || liveTk?.marketCode || 1;
    const entryProbBps = pl?.entryProbBps || liveTk?.entryProbBps || 3333;
    const amountUnits = pl?.amountUnits || liveTk?.amountUnits || 0;
    const projPayoutUnits = pl?.projectedPayoutUnits || liveTk?.projectedPayoutUnits || 0;
    const multStr = entryProbBps > 0 ? `${(10_000 / entryProbBps).toFixed(2)}x` : '—';
    const mScope = formatMatchScope(matchId);
    const outLbl = wcPoolMarketLabel(marketCode, mScope.hCode, mScope.aCode);

    const status = liveTk?.status ?? (poolSettledByTid.has(tid) ? poolSettledByTid.get(tid).status : PUSD_TICKET_STATUS.LIVE);
    let statusBadge = 'IN PLAY';
    let statusTone = 'cyan';
    const actions = [];

    if (status === PUSD_TICKET_STATUS.LIVE && liveTk) {
      statusBadge = `LIVE (${liveTk.liveProbPct})`;
      statusTone = 'cyan';
      actions.push({
        kind: 'close-wc-ticket',
        label: `⚡ Cash Out ${formatPusdUnits(liveTk.liveOrSettledUnits)}`,
        tone: 'amber',
        attrs: { 'data-close-ticket': String(tid) },
      });
    } else if (status === PUSD_TICKET_STATUS.WON_CLAIMABLE) {
      statusBadge = 'WON • CLAIMABLE';
      statusTone = 'emerald';
      actions.push({
        kind: 'settle-wc-tickets',
        label: `💰 Claim +${formatPusdUnits(projPayoutUnits)}`,
        tone: 'emerald',
        attrs: { 'data-blotter-settle-pool': '1' },
      });
    } else if (status === PUSD_TICKET_STATUS.WON_PAID) {
      statusBadge = 'WON & SETTLED';
      statusTone = 'emerald';
    } else if (status === PUSD_TICKET_STATUS.CASHED_OUT) {
      statusBadge = 'CLOSED EARLY';
      statusTone = 'amber';
    } else if (status === PUSD_TICKET_STATUS.REFUNDED) {
      statusBadge = 'REFUNDED';
      statusTone = 'cyan';
    } else if (status === PUSD_TICKET_STATUS.LOST || status === PUSD_TICKET_STATUS.LOST_SETTLEABLE) {
      statusBadge = 'FINALIZED (0 PUSD)';
      statusTone = 'slate';
    }
    if (matchId > 0) {
      actions.push({
        kind: 'select-wc-match',
        label: `⚽ Match #${matchId}`,
        tone: 'sky',
        attrs: { 'data-blotter-pick-match': String(matchId) },
      });
    }

    items.push({
      id: `wc-sub:${tid}`,
      stage: DOMAIN_LIFECYCLE_STAGES.SUBSCRIPTION,
      scopeKey: mScope.scopeKey,
      scopeLabel: mScope.scopeLabel,
      scopeShortLabel: mScope.scopeShortLabel,
      icon: '🪙',
      title: `Pool Ticket #${tid} • ${outLbl}`,
      subtitle: `${mScope.scopeLabel}${liveTk?.placedMinuteStr ? ` • Entered @ ${liveTk.placedMinuteStr}` : ''} • Projected ${formatPusdUnits(projPayoutUnits)}`,
      qtyText: formatPusdUnits(amountUnits),
      priceText: `${(entryProbBps / 100).toFixed(1)}% (${multStr})`,
      pusdDeltaText: `-${formatPusdUnits(amountUnits)} Escrow`,
      pusdDeltaPositive: null,
      assetDeltaText: '',
      statusBadge,
      statusTone,
      blockNumber: pl?.blockNumber || 0,
      logIndex: pl?.logIndex || tid,
      txHash: pl?.txHash || '',
      actions,
    });
  }

  // 2. Pool Redemptions (`PaperAllocationSettled` — Won payouts, Early cash-outs & Refunds)
  for (const [tid, stLog] of poolSettledByTid.entries()) {
    const mScope = formatMatchScope(stLog.matchId);
    const pl = poolPlacedByTid.get(tid) || liveTicketsById.get(tid);
    const outLbl = pl ? wcPoolMarketLabel(pl.marketCode, mScope.hCode, mScope.aCode) : `Ticket #${tid}`;

    let verb = 'Match Pool Settlement';
    let tone = 'emerald';
    let badge = 'SETTLED';
    if (stLog.status === PUSD_TICKET_STATUS.CASHED_OUT) {
      verb = 'Early In-Play Cash-Out Redemption';
      tone = 'cyan';
      badge = 'EARLY EXIT';
    } else if (stLog.status === PUSD_TICKET_STATUS.WON_PAID) {
      verb = 'Winning Match Pool Redemption';
      tone = 'emerald';
      badge = 'WON PAYOUT';
    } else if (stLog.status === PUSD_TICKET_STATUS.REFUNDED) {
      verb = 'Match Pool Principal Refund';
      tone = 'cyan';
      badge = 'REFUNDED';
    } else {
      verb = 'Match Pool Resolution (Out-of-Money)';
      tone = 'slate';
      badge = 'RESOLVED';
    }

    items.push({
      id: `wc-pool-red:${stLog.txHash}:${stLog.logIndex}`,
      stage: DOMAIN_LIFECYCLE_STAGES.REDEMPTION,
      scopeKey: mScope.scopeKey,
      scopeLabel: mScope.scopeLabel,
      scopeShortLabel: mScope.scopeShortLabel,
      icon: stLog.payoutUnits > 0 ? '💰' : '🏁',
      title: `Ticket #${tid} • ${verb}`,
      subtitle: `${mScope.scopeLabel} • ${outLbl}`,
      qtyText: `Ticket #${tid}`,
      priceText: badge,
      pusdDeltaText:
        stLog.payoutUnits > 0 ? `+${formatPusdUnits(stLog.payoutUnits)}` : '0.00 PUSD',
      pusdDeltaPositive: stLog.payoutUnits > 0 ? true : null,
      assetDeltaText: '',
      statusBadge: badge,
      statusTone: tone,
      blockNumber: stLog.blockNumber,
      logIndex: stLog.logIndex + 0.3,
      txHash: stLog.txHash,
      actions:
        stLog.matchId > 0
          ? [
              {
                kind: 'select-wc-match',
                label: `⚽ Match #${stLog.matchId}`,
                tone: 'sky',
                attrs: { 'data-blotter-pick-match': String(stLog.matchId) },
              },
            ]
          : [],
    });
  }

  // 3. P2P `[WC]` Event Exchange Orders & Fulfilments across all matches
  const seenFulfilledOrderIds = new Set();
  for (const [oid, ordLog] of bxPlacedByOid.entries()) {
    const evMeta = wcEventMetaById.get(ordLog.eventId);
    if (!evMeta) continue;
    const mScope = formatMatchScope(evMeta.matchId);
    const legTitle = wcLegLabel(evMeta.leg, mScope.hCode, mScope.aCode);
    const openOrd = openBxByOid.get(oid);
    const cancelLog = bxCancelledByOid.get(oid);
    const pos = bxPosByEv.get(ordLog.eventId);

    const isBid = ordLog.side === BET_SIDE.BID;
    const isClose = ordLog.closeQty > 0;
    const retFmt = formatReturnPerPusd(netReturnBpsFromPrice(ordLog.priceBps));

    const openRem = openOrd ? openOrd.remLots : 0;
    const cancelledLots = cancelLog ? cancelLog.refundLots : 0;
    const settledRefund = bxSettledRefundByEventId.get(ordLog.eventId);
    const perLotEscrow =
      ordLog.origLots > 0 && ordLog.escrowedUnits > 0
        ? ordLog.escrowedUnits / ordLog.origLots
        : isBid
          ? ordLog.priceBps
          : Math.max(1, 10_000 - ordLog.priceBps);
    const settledRefundLots =
      settledRefund && perLotEscrow > 0
        ? Math.min(ordLog.origLots, Math.round(settledRefund.refundUnits / perLotEscrow))
        : 0;
    const marketSettled = Boolean(settledRefund) || pos?.marketStatus === BET_MARKET_STATUS.SETTLED;
    const filledLots = !marketSettled
      ? Math.max(0, ordLog.origLots - openRem - cancelledLots)
      : openOrd
        ? 0
        : Math.max(0, ordLog.origLots - cancelledLots - settledRefundLots);

    let statusBadge = 'RESTING';
    let statusTone = 'cyan';
    if (cancelLog && filledLots === 0) {
      statusBadge = 'CANCELLED';
      statusTone = 'rose';
    } else if (settledRefundLots > 0 && filledLots === 0) {
      statusBadge = 'UNFILLED • REFUNDED';
      statusTone = 'slate';
    } else if (settledRefundLots > 0 && filledLots > 0) {
      statusBadge = `PARTIAL (${filledLots}/${ordLog.origLots}u)`;
      statusTone = 'emerald';
    } else if (openOrd) {
      statusBadge =
        openOrd.status === BET_ORDER_STATUS.PENDING
          ? 'PENDING COHORT'
          : openRem < ordLog.origLots
            ? `PARTIAL (${filledLots}/${ordLog.origLots}u)`
            : 'RESTING BOOK';
      statusTone = openOrd.status === BET_ORDER_STATUS.PENDING ? 'amber' : 'cyan';
    } else if (filledLots > 0) {
      statusBadge = 'MATCHED';
      statusTone = 'emerald';
    } else if (marketSettled) {
      statusBadge = 'SETTLED';
      statusTone = 'slate';
    }

    const ordActions = [];
    if (openOrd && openRem > 0) {
      ordActions.push({
        kind: 'cancel-bx-order',
        label: '✕ Cancel',
        tone: 'rose',
        attrs: { 'data-lwc-cancel-order': String(oid) },
      });
    }
    ordActions.push({
      kind: 'select-wc-match',
      label: `⚽ Match #${evMeta.matchId}`,
      tone: 'sky',
      attrs: { 'data-blotter-pick-match': String(evMeta.matchId) },
    });

    items.push({
      id: `wc-bx-ord:${ordLog.txHash}:${ordLog.logIndex}`,
      stage: DOMAIN_LIFECYCLE_STAGES.ORDER,
      scopeKey: mScope.scopeKey,
      scopeLabel: mScope.scopeLabel,
      scopeShortLabel: mScope.scopeShortLabel,
      icon: isBid ? '🟢' : '🟠',
      title: `CLOB Order #${oid} • ${isClose ? (isBid ? 'Close NO' : 'Close YES') : isBid ? 'Support YES' : 'Counter NO'} (${legTitle})`,
      subtitle: `${mScope.scopeLabel} • ${openOrd ? `${openRem}/${ordLog.origLots}u open` : `${ordLog.origLots}u submitted`}`,
      qtyText: `${ordLog.origLots}u`,
      priceText: `${retFmt.shortStr}/1 PUSD (${(ordLog.priceBps / 100).toFixed(1)}%)`,
      pusdDeltaText:
        ordLog.escrowedUnits > 0
          ? `-${formatEventPusdUnits(ordLog.escrowedUnits)} Escrow`
          : '0.00 PUSD (Close)',
      pusdDeltaPositive: null,
      assetDeltaText: '',
      statusBadge,
      statusTone,
      blockNumber: ordLog.blockNumber,
      logIndex: ordLog.logIndex,
      txHash: ordLog.txHash,
      actions: ordActions,
    });

    if (filledLots > 0) {
      seenFulfilledOrderIds.add(oid);
      items.push({
        id: `wc-bx-fill:${oid}`,
        stage: DOMAIN_LIFECYCLE_STAGES.FULFILMENT,
        scopeKey: mScope.scopeKey,
        scopeLabel: mScope.scopeLabel,
        scopeShortLabel: mScope.scopeShortLabel,
        icon: '⚡',
        title: `Matched ${filledLots}u ${isClose ? 'Secondary Exit' : isBid ? 'YES (Support)' : 'NO (Counter)'} • ${legTitle}`,
        subtitle: `${mScope.scopeLabel} • Filled from Order #${oid}`,
        qtyText: `${filledLots}u`,
        priceText: `${retFmt.shortStr}/1 PUSD`,
        pusdDeltaText: isClose ? 'Position Closed → PUSD' : `${filledLots}.00 PUSD Pot`,
        pusdDeltaPositive: isClose ? true : null,
        assetDeltaText: `${isClose ? '-' : '+'}${filledLots}u ${isBid ? 'YES' : 'NO'}`,
        statusBadge: 'FULFILLED',
        statusTone: 'emerald',
        blockNumber: ordLog.blockNumber + 1,
        logIndex: ordLog.logIndex + 0.2,
        txHash: ordLog.txHash,
        actions: [
          {
            kind: 'select-wc-match',
            label: `⚽ Match #${evMeta.matchId}`,
            tone: 'sky',
            attrs: { 'data-blotter-pick-match': String(evMeta.matchId) },
          },
        ],
      });
    }
  }

  // Also include any active `[WC]` positions in `traderPortfolio.positions` whose orders predated the scan window
  for (const pos of traderPortfolio?.positions || []) {
    const evMeta = wcEventMetaById.get(pos.eventId);
    if (!evMeta) continue;
    const hasLogForEv = Array.from(bxPlacedByOid.values()).some((o) => o.eventId === pos.eventId);
    if (hasLogForEv) continue;
    const totYes = pos.longLots + pos.reservedLongLots;
    const totNo = pos.shortLots + pos.reservedShortLots;
    if (totYes === 0 && totNo === 0) continue;

    const mScope = formatMatchScope(evMeta.matchId);
    const legTitle = wcLegLabel(evMeta.leg, mScope.hCode, mScope.aCode);
    items.push({
      id: `wc-bx-pos:${pos.eventId}`,
      stage: DOMAIN_LIFECYCLE_STAGES.FULFILMENT,
      scopeKey: mScope.scopeKey,
      scopeLabel: mScope.scopeLabel,
      scopeShortLabel: mScope.scopeShortLabel,
      icon: '⚡',
      title: `Active Match Position • ${totYes > 0 ? `${totYes}u YES` : `${totNo}u NO`} (${legTitle})`,
      subtitle: `${mScope.scopeLabel} • Collateral ${formatEventPusdUnits(pos.longCostUnits + pos.shortLiabUnits)}`,
      qtyText: `${totYes || totNo}u`,
      priceText: 'Active Position',
      pusdDeltaText: formatEventPusdUnits(pos.longCostUnits + pos.shortLiabUnits),
      pusdDeltaPositive: null,
      assetDeltaText: '',
      statusBadge: pos.marketStatus === BET_MARKET_STATUS.ACTIVE ? 'OPEN POSITION' : 'RESOLVED',
      statusTone: 'emerald',
      blockNumber: 0,
      logIndex: 0,
      txHash: '',
      actions: [
        ...(pos.marketStatus === BET_MARKET_STATUS.ACTIVE && pos.longLots > 0
          ? [
              {
                kind: 'exit-yes',
                label: '⚡ Close YES',
                tone: 'amber',
                attrs: {
                  'data-lwc-exit-yes': pos.eventId,
                  'data-lwc-exit-units': String(pos.longLots),
                },
              },
            ]
          : []),
        ...(pos.marketStatus === BET_MARKET_STATUS.ACTIVE && pos.shortLots > 0
          ? [
              {
                kind: 'exit-no',
                label: '🛡️ Close NO',
                tone: 'amber',
                attrs: {
                  'data-lwc-exit-no': pos.eventId,
                  'data-lwc-exit-units': String(pos.shortLots),
                },
              },
            ]
          : []),
      ],
    });
  }

  // 4. P2P `[WC]` Event Exchange Redemptions (Cancelled order refunds & Settled match payouts)
  for (const [oid, cn] of bxCancelledByOid.entries()) {
    const evMeta = wcEventMetaById.get(cn.eventId);
    if (!evMeta) continue;
    const mScope = formatMatchScope(evMeta.matchId);
    const legTitle = wcLegLabel(evMeta.leg, mScope.hCode, mScope.aCode);
    items.push({
      id: `wc-bx-cancel:${cn.txHash}:${cn.logIndex}`,
      stage: DOMAIN_LIFECYCLE_STAGES.REDEMPTION,
      scopeKey: mScope.scopeKey,
      scopeLabel: mScope.scopeLabel,
      scopeShortLabel: mScope.scopeShortLabel,
      icon: '💰',
      title: `CLOB Order #${oid} Cancelled & Refunded (${legTitle})`,
      subtitle: `${mScope.scopeLabel} • Unfilled ${cn.refundLots}u returned`,
      qtyText: `${cn.refundLots}u`,
      priceText: 'Order Refund',
      pusdDeltaText:
        cn.refundFiatUnits > 0 ? `+${formatEventPusdUnits(cn.refundFiatUnits)}` : 'Unlocked Lots',
      pusdDeltaPositive: cn.refundFiatUnits > 0 ? true : null,
      assetDeltaText: '',
      statusBadge: 'REFUNDED',
      statusTone: 'emerald',
      blockNumber: cn.blockNumber,
      logIndex: cn.logIndex + 0.3,
      txHash: cn.txHash,
      actions: [],
    });
  }

  for (const sr of bxSettledRefundByEventId.values()) {
    const evMeta = wcEventMetaById.get(sr.eventId);
    if (!evMeta) continue;
    const mScope = formatMatchScope(evMeta.matchId);
    const legTitle = wcLegLabel(evMeta.leg, mScope.hCode, mScope.aCode);
    items.push({
      id: `wc-bx-settlerefund:${sr.txHash}:${sr.logIndex}`,
      stage: DOMAIN_LIFECYCLE_STAGES.REDEMPTION,
      scopeKey: mScope.scopeKey,
      scopeLabel: mScope.scopeLabel,
      scopeShortLabel: mScope.scopeShortLabel,
      icon: '💰',
      title: `CLOB Unfilled Order Escrow Refunded (${legTitle})`,
      subtitle: `${mScope.scopeLabel} • Auto-refunded to Identity HFS at Match Settlement`,
      qtyText: 'Escrow Refund',
      priceText: 'Match Ended',
      pusdDeltaText: `+${formatEventPusdUnits(sr.refundUnits)}`,
      pusdDeltaPositive: true,
      assetDeltaText: '',
      statusBadge: 'REFUNDED',
      statusTone: 'cyan',
      blockNumber: sr.blockNumber,
      logIndex: sr.logIndex + 0.35,
      txHash: sr.txHash,
      actions: [
        {
          kind: 'select-wc-match',
          label: `⚽ Match #${evMeta.matchId}`,
          tone: 'sky',
          attrs: { 'data-blotter-pick-match': String(evMeta.matchId) },
        },
      ],
    });
  }

  for (const py of bxPayoutLogs) {
    const evMeta = wcEventMetaById.get(py.eventId);
    if (!evMeta) continue;
    const mScope = formatMatchScope(evMeta.matchId);
    const legTitle = wcLegLabel(evMeta.leg, mScope.hCode, mScope.aCode);
    const outStr =
      py.finalOutcome === EVENT_OUTCOME.YES
        ? 'YES Won'
        : py.finalOutcome === EVENT_OUTCOME.NO
          ? 'NO Won'
          : 'VOID';
    items.push({
      id: `wc-bx-pay:${py.txHash}:${py.logIndex}`,
      stage: DOMAIN_LIFECYCLE_STAGES.REDEMPTION,
      scopeKey: mScope.scopeKey,
      scopeLabel: mScope.scopeLabel,
      scopeShortLabel: mScope.scopeShortLabel,
      icon: '🏆',
      title: `CLOB Match Settlement Payout • ${legTitle} (${outStr})`,
      subtitle: `${mScope.scopeLabel} • Verified Oracle Resolution`,
      qtyText: outStr,
      priceText: '1.00 PUSD / u',
      pusdDeltaText: `+${formatEventPusdUnits(py.payoutUnits)}`,
      pusdDeltaPositive: true,
      assetDeltaText: '',
      statusBadge: 'PAID OUT',
      statusTone: 'emerald',
      blockNumber: py.blockNumber,
      logIndex: py.logIndex + 0.4,
      txHash: py.txHash,
      actions: [],
    });
  }

  items.sort((a, b) => {
    if ((b.blockNumber || 0) !== (a.blockNumber || 0)) return (b.blockNumber || 0) - (a.blockNumber || 0);
    return (b.logIndex || 0) - (a.logIndex || 0);
  });

  return summarizeBlotterItems(items, scanState);
}

// ─── 3. Event Exchange Cross-Market Lifecycle History (`/betting.html`) ──────

export async function fetchEventExchangeLifecycleHistory({
  rpcUrl,
  myId,
  exchangeAddr = '',
  markets = [],
  traderPortfolio = null,
  scanOlderBlocks = 0,
  forceFull = false,
} = {}) {
  const cleanMyId = String(myId || '').toLowerCase();
  const cleanBx = String(exchangeAddr || '').toLowerCase();
  if (!cleanMyId || cleanMyId === ZERO_ADDR || !cleanBx) {
    return summarizeBlotterItems([], null);
  }

  const mktByEv = new Map((markets || []).map((m) => [String(m.eventId).toLowerCase(), m]));
  const openByOid = new Map((traderPortfolio?.openOrders || []).map((o) => [o.orderId, o]));
  const posByEv = new Map((traderPortfolio?.positions || []).map((p) => [p.eventId, p]));

  const idTopic = padAddrTopic(cleanMyId);
  const scanState = await scanDomainLogsIncrementally({
    cacheKey: `bx|${String(rpcUrl || '').toLowerCase()}|${cleanMyId}|${cleanBx}`,
    rpcUrl,
    myId: cleanMyId,
    indexedAddresses: [cleanBx].filter(Boolean),
    indexedTopic0s: [
      DOMAIN_LIFECYCLE_TOPICS.BX_ORDER_PLACED,
      DOMAIN_LIFECYCLE_TOPICS.BX_ORDER_CANCELLED,
      DOMAIN_LIFECYCLE_TOPICS.BX_PAYOUT_CLAIMED,
    ],
    scanOlderBlocks,
    forceFull,
    buildQueriesForWindow: (fromBlock, toBlock) => [
      {
        fromBlock,
        toBlock,
        address: cleanBx,
        topics: [
          [DOMAIN_LIFECYCLE_TOPICS.BX_ORDER_PLACED, DOMAIN_LIFECYCLE_TOPICS.BX_ORDER_CANCELLED],
          null,
          null,
          idTopic,
        ],
      },
      {
        fromBlock,
        toBlock,
        address: cleanBx,
        topics: [DOMAIN_LIFECYCLE_TOPICS.BX_PAYOUT_CLAIMED, null, idTopic],
      },
    ],
  });

  const placedByOid = new Map();
  const cancelledByOid = new Map();
  const payoutLogs = [];

  for (const lg of scanState.logsByKey.values()) {
    const t0 = String(lg.topics?.[0] || '').toLowerCase();
    if (t0 === DOMAIN_LIFECYCLE_TOPICS.BX_ORDER_PLACED) {
      const dec = decodeBetExchangeOrderPlacedLog(lg);
      if (dec && dec.trader === cleanMyId) placedByOid.set(dec.orderId, dec);
    } else if (t0 === DOMAIN_LIFECYCLE_TOPICS.BX_ORDER_CANCELLED) {
      const dec = decodeBetExchangeOrderCancelledLog(lg);
      if (dec && dec.trader === cleanMyId) cancelledByOid.set(dec.orderId, dec);
    } else if (t0 === DOMAIN_LIFECYCLE_TOPICS.BX_PAYOUT_CLAIMED) {
      const dec = decodeBetExchangePayoutLog(lg);
      if (dec && dec.trader === cleanMyId) payoutLogs.push(dec);
    }
  }

  const labelForEv = (evId) => {
    const m = mktByEv.get(evId);
    const title = m?.oracleDetails?.title || `Event ${shortHex(evId, 8, 6)}`;
    const shortLbl = title.length > 26 ? title.slice(0, 24) + '…' : title;
    return { title, shortLbl };
  };

  const items = [];

  for (const [oid, ord] of placedByOid.entries()) {
    const { title, shortLbl } = labelForEv(ord.eventId);
    const openOrd = openByOid.get(oid);
    const cn = cancelledByOid.get(oid);
    const pos = posByEv.get(ord.eventId);
    const isBid = ord.side === BET_SIDE.BID;
    const isClose = ord.closeQty > 0;
    const retFmt = formatReturnPerPusd(netReturnBpsFromPrice(ord.priceBps));

    const openRem = openOrd ? openOrd.remLots : 0;
    const cancelledLots = cn ? cn.refundLots : 0;
    const marketSettled = pos?.marketStatus === BET_MARKET_STATUS.SETTLED;
    const filledLots = !marketSettled
      ? Math.max(0, ord.origLots - openRem - cancelledLots)
      : openOrd
        ? 0
        : Math.max(0, ord.origLots - cancelledLots);

    items.push({
      id: `bx-ord:${ord.txHash}:${ord.logIndex}`,
      stage: DOMAIN_LIFECYCLE_STAGES.ORDER,
      scopeKey: ord.eventId,
      scopeLabel: title,
      scopeShortLabel: shortLbl,
      icon: isBid ? '🟢' : '🟠',
      title: `Order #${oid} • ${isClose ? (isBid ? 'Close NO Liability' : 'Sell YES Wager') : isBid ? 'Support YES (Bid)' : 'Counter NO (Ask)'}`,
      subtitle: title,
      qtyText: `${ord.origLots}u`,
      priceText: `${retFmt.shortStr}/1 PUSD (${(ord.priceBps / 100).toFixed(1)}%)`,
      pusdDeltaText:
        ord.escrowedUnits > 0
          ? `-${formatEventPusdUnits(ord.escrowedUnits)} Escrow`
          : '0.00 PUSD (Close)',
      pusdDeltaPositive: null,
      assetDeltaText: '',
      statusBadge: openOrd ? (openOrd.status === 0 ? 'PENDING' : 'RESTING') : cn && !filledLots ? 'CANCELLED' : 'PROCESSED',
      statusTone: openOrd ? 'cyan' : cn && !filledLots ? 'rose' : 'emerald',
      blockNumber: ord.blockNumber,
      logIndex: ord.logIndex,
      txHash: ord.txHash,
      actions: openOrd
        ? [
            {
              kind: 'cancel-bx-order',
              label: '✕ Cancel',
              tone: 'rose',
              attrs: { 'data-cancel-order': String(oid) },
            },
          ]
        : [],
    });

    if (filledLots > 0) {
      items.push({
        id: `bx-fill:${oid}`,
        stage: DOMAIN_LIFECYCLE_STAGES.FULFILMENT,
        scopeKey: ord.eventId,
        scopeLabel: title,
        scopeShortLabel: shortLbl,
        icon: '⚡',
        title: `Order #${oid} Fulfilled • ${filledLots}u ${isClose ? 'Early Secondary Exit' : isBid ? 'YES (Support)' : 'NO (Counter)'}`,
        subtitle: title,
        qtyText: `${filledLots}u`,
        priceText: `${retFmt.shortStr}/1 PUSD`,
        pusdDeltaText: isClose ? 'Credited PUSD Proceeds' : `${filledLots}.00 PUSD Pot`,
        pusdDeltaPositive: isClose ? true : null,
        assetDeltaText: `${isClose ? '-' : '+'}${filledLots}u`,
        statusBadge: 'FULFILLED',
        statusTone: 'emerald',
        blockNumber: ord.blockNumber + 1,
        logIndex: ord.logIndex + 0.2,
        txHash: ord.txHash,
        actions: [],
      });
    }
  }

  for (const [oid, cn] of cancelledByOid.entries()) {
    const { title, shortLbl } = labelForEv(cn.eventId);
    items.push({
      id: `bx-cn:${cn.txHash}:${cn.logIndex}`,
      stage: DOMAIN_LIFECYCLE_STAGES.REDEMPTION,
      scopeKey: cn.eventId,
      scopeLabel: title,
      scopeShortLabel: shortLbl,
      icon: '💰',
      title: `Order #${oid} Cancelled & Escrow Refunded`,
      subtitle: title,
      qtyText: `${cn.refundLots}u`,
      priceText: 'Order Refund',
      pusdDeltaText:
        cn.refundFiatUnits > 0 ? `+${formatEventPusdUnits(cn.refundFiatUnits)}` : 'Unlocked Lots',
      pusdDeltaPositive: cn.refundFiatUnits > 0 ? true : null,
      assetDeltaText: '',
      statusBadge: 'REFUNDED',
      statusTone: 'emerald',
      blockNumber: cn.blockNumber,
      logIndex: cn.logIndex + 0.3,
      txHash: cn.txHash,
      actions: [],
    });
  }

  for (const py of payoutLogs) {
    const { title, shortLbl } = labelForEv(py.eventId);
    const outStr =
      py.finalOutcome === EVENT_OUTCOME.YES
        ? 'YES Occurred'
        : py.finalOutcome === EVENT_OUTCOME.NO
          ? 'NO Occurred'
          : 'VOID';
    items.push({
      id: `bx-pay:${py.txHash}:${py.logIndex}`,
      stage: DOMAIN_LIFECYCLE_STAGES.REDEMPTION,
      scopeKey: py.eventId,
      scopeLabel: title,
      scopeShortLabel: shortLbl,
      icon: '🏆',
      title: `Event Oracle Settlement Redemption (${outStr})`,
      subtitle: title,
      qtyText: outStr,
      priceText: '1.00 PUSD / u',
      pusdDeltaText: `+${formatEventPusdUnits(py.payoutUnits)}`,
      pusdDeltaPositive: true,
      assetDeltaText: '',
      statusBadge: 'SETTLED PAYOUT',
      statusTone: 'emerald',
      blockNumber: py.blockNumber,
      logIndex: py.logIndex + 0.4,
      txHash: py.txHash,
      actions: [],
    });
  }

  items.sort((a, b) => {
    if ((b.blockNumber || 0) !== (a.blockNumber || 0)) return (b.blockNumber || 0) - (a.blockNumber || 0);
    return (b.logIndex || 0) - (a.logIndex || 0);
  });

  return summarizeBlotterItems(items, scanState);
}

// ─── 4. WeatherShield Cross-Peril Lifecycle History (`/weather-insurance.html`)

export async function fetchWeatherLifecycleHistory({
  rpcUrl,
  myId,
  insuranceAddr = '',
  policies = [],
  portfolio = null,
  scanOlderBlocks = 0,
  forceFull = false,
} = {}) {
  const cleanMyId = String(myId || '').toLowerCase();
  const cleanWx = String(insuranceAddr || '').toLowerCase();
  if (!cleanMyId || cleanMyId === ZERO_ADDR || !cleanWx) {
    return summarizeBlotterItems([], null);
  }

  const polByPid = new Map((policies || []).map((p) => [String(p.perilId).toLowerCase(), p]));
  const openByOid = new Map((portfolio?.openOrders || []).map((o) => [o.orderId, o]));
  const posByPid = new Map((portfolio?.positions || []).map((p) => [p.perilId, p]));

  const idTopic = padAddrTopic(cleanMyId);
  const scanState = await scanDomainLogsIncrementally({
    cacheKey: `wx|${String(rpcUrl || '').toLowerCase()}|${cleanMyId}|${cleanWx}`,
    rpcUrl,
    myId: cleanMyId,
    indexedAddresses: [cleanWx].filter(Boolean),
    indexedTopic0s: [
      DOMAIN_LIFECYCLE_TOPICS.WX_ORDER_PLACED,
      DOMAIN_LIFECYCLE_TOPICS.WX_ORDER_CANCELLED,
      DOMAIN_LIFECYCLE_TOPICS.WX_INDEMNITY_PAID,
    ],
    scanOlderBlocks,
    forceFull,
    buildQueriesForWindow: (fromBlock, toBlock) => [
      {
        fromBlock,
        toBlock,
        address: cleanWx,
        topics: [
          [DOMAIN_LIFECYCLE_TOPICS.WX_ORDER_PLACED, DOMAIN_LIFECYCLE_TOPICS.WX_ORDER_CANCELLED],
          null,
          null,
          idTopic,
        ],
      },
      {
        fromBlock,
        toBlock,
        address: cleanWx,
        topics: [DOMAIN_LIFECYCLE_TOPICS.WX_INDEMNITY_PAID, null, idTopic],
      },
    ],
  });

  const placedByOid = new Map();
  const cancelledByOid = new Map();
  const indemnityLogs = [];

  for (const lg of scanState.logsByKey.values()) {
    const t0 = String(lg.topics?.[0] || '').toLowerCase();
    if (t0 === DOMAIN_LIFECYCLE_TOPICS.WX_ORDER_PLACED) {
      const dec = decodeWeatherOrderPlacedLog(lg);
      if (dec && dec.trader === cleanMyId) placedByOid.set(dec.orderId, dec);
    } else if (t0 === DOMAIN_LIFECYCLE_TOPICS.WX_ORDER_CANCELLED) {
      const dec = decodeWeatherOrderCancelledLog(lg);
      if (dec && dec.trader === cleanMyId) cancelledByOid.set(dec.orderId, dec);
    } else if (t0 === DOMAIN_LIFECYCLE_TOPICS.WX_INDEMNITY_PAID) {
      const dec = decodeWeatherIndemnityLog(lg);
      if (dec && dec.trader === cleanMyId) indemnityLogs.push(dec);
    }
  }

  const labelForPeril = (pid) => {
    const p = polByPid.get(pid);
    const title = p?.perilDetails?.title || `Peril ${shortHex(pid, 8, 6)}`;
    const reg = p?.perilDetails?.regionCode || shortHex(pid, 6, 4);
    return { title, reg };
  };

  const items = [];

  for (const [oid, ord] of placedByOid.entries()) {
    const { title, reg } = labelForPeril(ord.eventId);
    const openOrd = openByOid.get(oid);
    const cn = cancelledByOid.get(oid);
    const pos = posByPid.get(ord.eventId);
    const isBuy = ord.side === WEATHER_SIDE.BUY_COVERAGE;
    const isClose = ord.closeQty > 0;

    const openRem = openOrd ? openOrd.remLots : 0;
    const cancelledLots = cn ? cn.refundLots : 0;
    const settled = pos?.marketStatus === WEATHER_POLICY_STATUS.SETTLED;
    const filledLots = !settled
      ? Math.max(0, ord.origLots - openRem - cancelledLots)
      : openOrd
        ? 0
        : Math.max(0, ord.origLots - cancelledLots);

    items.push({
      id: `wx-ord:${ord.txHash}:${ord.logIndex}`,
      stage: DOMAIN_LIFECYCLE_STAGES.ORDER,
      scopeKey: ord.eventId,
      scopeLabel: title,
      scopeShortLabel: reg,
      icon: isBuy ? '🛡️' : '🏛️',
      title: `Quote #${oid} • ${isClose ? (isBuy ? 'Reinsurance Cede' : 'Policy Assignment') : isBuy ? 'Buy Policy Coverage' : 'Underwrite Capacity'}`,
      subtitle: `${reg} • ${title}`,
      qtyText: `${ord.origLots} Lots`,
      priceText: `${(ord.priceBps / 100).toFixed(2)}% Prem`,
      pusdDeltaText:
        ord.escrowedUnits > 0
          ? `-${formatEventPusdUnits(ord.escrowedUnits)} Escrow`
          : '0.00 PUSD (Secondary)',
      pusdDeltaPositive: null,
      assetDeltaText: '',
      statusBadge: openOrd ? 'OPEN QUOTE' : cn && !filledLots ? 'CANCELLED' : 'PROCESSED',
      statusTone: openOrd ? 'cyan' : cn && !filledLots ? 'rose' : 'emerald',
      blockNumber: ord.blockNumber,
      logIndex: ord.logIndex,
      txHash: ord.txHash,
      actions: openOrd
        ? [
            {
              kind: 'cancel-wx-order',
              label: '✕ Cancel',
              tone: 'rose',
              attrs: { 'data-cancel-oid': String(oid) },
            },
          ]
        : [],
    });

    if (filledLots > 0) {
      items.push({
        id: `wx-subfill:${oid}`,
        stage: isClose ? DOMAIN_LIFECYCLE_STAGES.FULFILMENT : DOMAIN_LIFECYCLE_STAGES.SUBSCRIPTION,
        scopeKey: ord.eventId,
        scopeLabel: title,
        scopeShortLabel: reg,
        icon: isClose ? '⚡' : '🪙',
        title: isClose
          ? `Secondary ${isBuy ? 'Reinsurance Cede' : 'Policy Assignment'} Fulfilled (${filledLots} Lots)`
          : `${isBuy ? 'Policyholder Coverage Subscription' : 'Syndicate Underwriting Subscription'} (${filledLots} Lots)`,
        subtitle: `${reg} • ${title}`,
        qtyText: `${filledLots} Lots`,
        priceText: `${(ord.priceBps / 100).toFixed(2)}% Rate`,
        pusdDeltaText: `${filledLots}.00 PUSD Statutory Pot`,
        pusdDeltaPositive: isClose ? true : null,
        assetDeltaText: '',
        statusBadge: isClose ? 'FULFILLED' : 'SUBSCRIBED',
        statusTone: 'emerald',
        blockNumber: ord.blockNumber + 1,
        logIndex: ord.logIndex + 0.2,
        txHash: ord.txHash,
        actions: [],
      });
    }
  }

  for (const [oid, cn] of cancelledByOid.entries()) {
    const { title, reg } = labelForPeril(cn.eventId);
    items.push({
      id: `wx-cn:${cn.txHash}:${cn.logIndex}`,
      stage: DOMAIN_LIFECYCLE_STAGES.REDEMPTION,
      scopeKey: cn.eventId,
      scopeLabel: title,
      scopeShortLabel: reg,
      icon: '💰',
      title: `Quote #${oid} Cancelled & Statutory Escrow Refunded`,
      subtitle: `${reg} • ${title}`,
      qtyText: `${cn.refundLots} Lots`,
      priceText: 'Quote Refund',
      pusdDeltaText:
        cn.refundFiatUnits > 0 ? `+${formatEventPusdUnits(cn.refundFiatUnits)}` : 'Unlocked Lots',
      pusdDeltaPositive: cn.refundFiatUnits > 0 ? true : null,
      assetDeltaText: '',
      statusBadge: 'REFUNDED',
      statusTone: 'emerald',
      blockNumber: cn.blockNumber,
      logIndex: cn.logIndex + 0.3,
      txHash: cn.txHash,
      actions: [],
    });
  }

  for (const ind of indemnityLogs) {
    const { title, reg } = labelForPeril(ind.perilId);
    items.push({
      id: `wx-ind:${ind.txHash}:${ind.logIndex}`,
      stage: DOMAIN_LIFECYCLE_STAGES.REDEMPTION,
      scopeKey: ind.perilId,
      scopeLabel: title,
      scopeShortLabel: reg,
      icon: '🏆',
      title: `Statutory Policy Redemption (${(ind.settledPayoutBps / 100).toFixed(1)}% Payout Ratio)`,
      subtitle: `${reg} • ${title}`,
      qtyText: `${(ind.settledPayoutBps / 100).toFixed(1)}%`,
      priceText: 'BFT Quorum Final',
      pusdDeltaText: `+${formatEventPusdUnits(ind.payoutUnits)}`,
      pusdDeltaPositive: true,
      assetDeltaText: '',
      statusBadge: 'INDEMNITY PAID',
      statusTone: 'emerald',
      blockNumber: ind.blockNumber,
      logIndex: ind.logIndex + 0.4,
      txHash: ind.txHash,
      actions: [],
    });
  }

  items.sort((a, b) => {
    if ((b.blockNumber || 0) !== (a.blockNumber || 0)) return (b.blockNumber || 0) - (a.blockNumber || 0);
    return (b.logIndex || 0) - (a.logIndex || 0);
  });

  return summarizeBlotterItems(items, scanState);
}

// ─── Shared Institutional Lifecycle Blotter Renderer ─────────────────────────

const STAGE_UI = Object.freeze({
  order: {
    label: 'ORDER',
    pillBg: 'rgba(56,189,248,0.16)',
    pillBorder: 'rgba(56,189,248,0.45)',
    pillColor: '#7dd3fc',
  },
  fulfilment: {
    label: 'FULFILMENT',
    pillBg: 'rgba(16,185,129,0.18)',
    pillBorder: 'rgba(52,211,153,0.48)',
    pillColor: '#6ee7b7',
  },
  subscription: {
    label: 'SUBSCRIPTION',
    pillBg: 'rgba(168,85,247,0.18)',
    pillBorder: 'rgba(192,132,252,0.48)',
    pillColor: '#e9d5ff',
  },
  redemption: {
    label: 'REDEMPTION',
    pillBg: 'rgba(245,158,11,0.18)',
    pillBorder: 'rgba(251,191,36,0.48)',
    pillColor: '#fde68a',
  },
});

const TONE_COLORS = Object.freeze({
  emerald: { bg: 'rgba(16,185,129,0.18)', border: 'rgba(52,211,153,0.45)', fg: '#6ee7b7' },
  cyan: { bg: 'rgba(6,182,212,0.16)', border: 'rgba(34,211,238,0.44)', fg: '#67e8f9' },
  sky: { bg: 'rgba(14,165,233,0.16)', border: 'rgba(56,189,248,0.44)', fg: '#bae6fd' },
  amber: { bg: 'rgba(245,158,11,0.16)', border: 'rgba(251,191,36,0.44)', fg: '#fde68a' },
  violet: { bg: 'rgba(168,85,247,0.16)', border: 'rgba(192,132,252,0.44)', fg: '#e9d5ff' },
  rose: { bg: 'rgba(244,63,94,0.16)', border: 'rgba(251,113,133,0.45)', fg: '#fda4af' },
  slate: { bg: 'rgba(100,116,139,0.16)', border: 'rgba(148,163,184,0.32)', fg: '#cbd5e1' },
});

export function renderDomainLifecycleBlotterHtml({
  blotter,
  title = '📜 Full Cross-Market Lifecycle History — Orders • Fulfilments • Subscriptions • Redemptions',
  subtitle = 'Complete on-chain lifecycle audit trail across all markets for your Sovereign Identity HFS.',
  allScopesLabel = '🌐 All Markets',
  currentScopeKey = '',
  currentScopeLabel = '',
  selectedScope = 'all',
  selectedStage = 'all',
  myIdentityAddr = '',
  emptyText = 'No lifecycle activity recorded yet for your Identity HFS. Place an order or subscription above to populate your blotter.',
  loading = false,
  busy = false,
} = {}) {
  const allItems = blotter?.items || [];
  const scopes = blotter?.scopes || [];

  const effScope =
    selectedScope === 'current' && currentScopeKey
      ? currentScopeKey
      : selectedScope !== 'all' && scopes.some((s) => s.key === selectedScope)
        ? selectedScope
        : 'all';

  const scopeFiltered =
    effScope === 'all' ? allItems : allItems.filter((it) => it.scopeKey === effScope);

  const stageCounts = {
    all: scopeFiltered.length,
    order: 0,
    fulfilment: 0,
    subscription: 0,
    redemption: 0,
  };
  for (const it of scopeFiltered) {
    if (stageCounts[it.stage] !== undefined) stageCounts[it.stage] += 1;
  }

  const effStage =
    selectedStage !== 'all' && stageCounts[selectedStage] !== undefined ? selectedStage : 'all';
  const visibleItems =
    effStage === 'all' ? scopeFiltered : scopeFiltered.filter((it) => it.stage === effStage);

  const btnStyle = (active, accent = '#38bdf8') =>
    `padding:5px 10px;border-radius:999px;font-family:'JetBrains Mono',monospace;font-size:11px;font-weight:700;cursor:pointer;border:1px solid ${
      active ? accent : 'rgba(148,163,184,0.28)'
    };background:${active ? 'rgba(14,165,233,0.22)' : 'rgba(15,23,42,0.68)'};color:${
      active ? '#f8fafc' : '#cbd5e1'
    };`;

  return `
    <div style="display:flex;flex-direction:column;gap:12px;padding:16px;border-radius:14px;background:rgba(8,15,30,0.9);border:1px solid rgba(56,189,248,0.34);">
      <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:10px;flex-wrap:wrap;">
        <div>
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
            <strong style="font-size:15px;color:#f8fafc;">${esc(title)}</strong>
            <span style="padding:2px 8px;border-radius:999px;background:rgba(56,189,248,0.16);border:1px solid rgba(56,189,248,0.42);color:#7dd3fc;font-family:'JetBrains Mono',monospace;font-size:10.5px;font-weight:700;">
              ${allItems.length} Event${allItems.length === 1 ? '' : 's'} • ${scopes.length} Active Scope${scopes.length === 1 ? '' : 's'}
            </span>
          </div>
          <div style="font-size:12px;color:#94a3b8;margin-top:3px;">
            ${esc(subtitle)}${myIdentityAddr ? ` (Identity <code style="color:#7dd3fc;">${shortHex(myIdentityAddr)}</code>)` : ''}
          </div>
        </div>
        <div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap;">
          ${
            (blotter?.lowestScannedBlock || 1) > 1
              ? `<button type="button" data-blotter-scan-older="1" ${loading || busy ? 'disabled' : ''} style="${btnStyle(false)}">
                   ⏪ Blocks &lt; #${blotter.lowestScannedBlock}
                 </button>`
              : ''
          }
          <button type="button" data-blotter-refresh="1" ${loading || busy ? 'disabled' : ''} style="${btnStyle(false)}">
            ${loading ? '⏳ Syncing…' : '↻ Sync Blotter'}
          </button>
        </div>
      </div>

      <!-- 4 Canonical Domain Lifecycle KPIs -->
      <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(155px,1fr));gap:8px;">
        <div style="padding:8px 11px;border-radius:10px;background:rgba(15,23,42,0.72);border:1px solid rgba(56,189,248,0.3);">
          <div style="font-size:10px;color:#7dd3fc;font-family:'JetBrains Mono',monospace;font-weight:700;">📋 ORDERS PLACED</div>
          <div style="font-size:16px;font-weight:800;color:#f8fafc;font-family:'JetBrains Mono',monospace;margin-top:2px;">${stageCounts.order}</div>
        </div>
        <div style="padding:8px 11px;border-radius:10px;background:rgba(15,23,42,0.72);border:1px solid rgba(52,211,153,0.32);">
          <div style="font-size:10px;color:#6ee7b7;font-family:'JetBrains Mono',monospace;font-weight:700;">⚡ FULFILMENTS / FILLS</div>
          <div style="font-size:16px;font-weight:800;color:#6ee7b7;font-family:'JetBrains Mono',monospace;margin-top:2px;">${stageCounts.fulfilment}</div>
        </div>
        <div style="padding:8px 11px;border-radius:10px;background:rgba(15,23,42,0.72);border:1px solid rgba(192,132,252,0.32);">
          <div style="font-size:10px;color:#e9d5ff;font-family:'JetBrains Mono',monospace;font-weight:700;">🪙 SUBSCRIPTIONS</div>
          <div style="font-size:16px;font-weight:800;color:#e9d5ff;font-family:'JetBrains Mono',monospace;margin-top:2px;">${stageCounts.subscription}</div>
        </div>
        <div style="padding:8px 11px;border-radius:10px;background:rgba(15,23,42,0.72);border:1px solid rgba(251,191,36,0.32);">
          <div style="font-size:10px;color:#fde68a;font-family:'JetBrains Mono',monospace;font-weight:700;">💰 REDEMPTIONS / CLAIMS</div>
          <div style="font-size:16px;font-weight:800;color:#fde68a;font-family:'JetBrains Mono',monospace;margin-top:2px;">${stageCounts.redemption}</div>
        </div>
      </div>

      <!-- Scope & Stage Filter Strips -->
      <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
        <div style="display:flex;gap:5px;flex-wrap:wrap;align-items:center;">
          <button type="button" data-blotter-scope="all" style="${btnStyle(effScope === 'all')}">
            ${esc(allScopesLabel)} (${allItems.length})
          </button>
          ${
            currentScopeKey && currentScopeLabel
              ? `<button type="button" data-blotter-scope="${esc(currentScopeKey)}" style="${btnStyle(effScope === currentScopeKey)}">
                   📍 ${esc(currentScopeLabel)}
                 </button>`
              : ''
          }
          ${scopes
            .filter((s) => s.key !== currentScopeKey)
            .slice(0, 8)
            .map(
              (s) => `
              <button type="button" data-blotter-scope="${esc(s.key)}" style="${btnStyle(effScope === s.key)}">
                ${esc(s.label)} (${s.count})
              </button>
            `
            )
            .join('')}
        </div>

        <div style="display:flex;gap:5px;flex-wrap:wrap;align-items:center;">
          <button type="button" data-blotter-stage="all" style="${btnStyle(effStage === 'all')}">All (${stageCounts.all})</button>
          <button type="button" data-blotter-stage="order" style="${btnStyle(effStage === 'order', '#38bdf8')}">📋 Orders (${stageCounts.order})</button>
          <button type="button" data-blotter-stage="fulfilment" style="${btnStyle(effStage === 'fulfilment', '#34d399')}">⚡ Fulfilments (${stageCounts.fulfilment})</button>
          <button type="button" data-blotter-stage="subscription" style="${btnStyle(effStage === 'subscription', '#c084fc')}">🪙 Subscriptions (${stageCounts.subscription})</button>
          <button type="button" data-blotter-stage="redemption" style="${btnStyle(effStage === 'redemption', '#fbbf24')}">💰 Redemptions (${stageCounts.redemption})</button>
        </div>
      </div>

      ${
        !myIdentityAddr
          ? `<div style="padding:14px;border-radius:10px;border:1px dashed rgba(148,163,184,0.3);color:#94a3b8;font-size:12.5px;">
               🪪 Connect or create your on-chain Sovereign <code>Identity</code> HFS (via any Faucet or Order action) to track your cross-market Orders, Fulfilments, Subscriptions &amp; Redemptions.
             </div>`
          : !visibleItems.length
            ? `<div style="padding:14px;border-radius:10px;border:1px dashed rgba(148,163,184,0.3);color:#94a3b8;font-size:12.5px;">
                 ${loading ? '⏳ Scanning Subnet 1 domain lifecycle logs across all contracts…' : esc(emptyText)}
               </div>`
            : `
            <div style="overflow-x:auto;max-height:420px;overflow-y:auto;border-radius:10px;border:1px solid rgba(148,163,184,0.18);">
              <table style="width:100%;border-collapse:collapse;font-size:12px;">
                <thead>
                  <tr style="background:rgba(15,23,42,0.92);text-align:left;font-family:'JetBrains Mono',monospace;font-size:10.5px;color:#94a3b8;position:sticky;top:0;z-index:1;">
                    <th style="padding:8px 10px;">Stage</th>
                    <th style="padding:8px 10px;">Scope / Market</th>
                    <th style="padding:8px 10px;">Lifecycle Event</th>
                    <th style="padding:8px 10px;">Qty / Size</th>
                    <th style="padding:8px 10px;">Price / Rate</th>
                    <th style="padding:8px 10px;">Settlement / Escrow</th>
                    <th style="padding:8px 10px;">Status &amp; Block</th>
                    <th style="padding:8px 10px;text-align:right;">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  ${visibleItems
                    .map((it) => {
                      const stg = STAGE_UI[it.stage] || STAGE_UI.order;
                      const tn = TONE_COLORS[it.statusTone] || TONE_COLORS.slate;
                      const pusdCol =
                        it.pusdDeltaPositive === true
                          ? '#6ee7b7'
                          : it.pusdDeltaPositive === false
                            ? '#fda4af'
                            : '#fde68a';
                      const actBtns = (it.actions || [])
                        .map((ac) => {
                          const at = TONE_COLORS[ac.tone] || TONE_COLORS.sky;
                          const attrStr = Object.entries(ac.attrs || {})
                            .map(([k, v]) => `${k}="${esc(v)}"`)
                            .join(' ');
                          return `<button type="button" ${attrStr} ${busy ? 'disabled' : ''} style="padding:3px 8px;border-radius:6px;border:1px solid ${at.border};background:${at.bg};color:${at.fg};font-family:'JetBrains Mono',monospace;font-size:10.5px;font-weight:700;cursor:pointer;">${esc(ac.label)}</button>`;
                        })
                        .join(' ');

                      return `
                        <tr style="border-top:1px solid rgba(148,163,184,0.12);background:rgba(15,23,42,0.42);">
                          <td style="padding:8px 10px;white-space:nowrap;">
                            <span style="padding:2px 7px;border-radius:999px;background:${stg.pillBg};border:1px solid ${stg.pillBorder};color:${stg.pillColor};font-family:'JetBrains Mono',monospace;font-size:10px;font-weight:800;">
                              ${stg.label}
                            </span>
                          </td>
                          <td style="padding:8px 10px;font-family:'JetBrains Mono',monospace;font-weight:700;color:#e2e8f0;white-space:nowrap;">
                            ${esc(it.scopeShortLabel || it.scopeLabel)}
                          </td>
                          <td style="padding:8px 10px;">
                            <div style="font-weight:700;color:#f8fafc;">${it.icon || ''} ${esc(it.title)}</div>
                            <div style="font-size:11px;color:#94a3b8;margin-top:1px;">${esc(it.subtitle)}</div>
                          </td>
                          <td style="padding:8px 10px;font-family:'JetBrains Mono',monospace;font-weight:700;color:#f1f5f9;white-space:nowrap;">
                            ${esc(it.qtyText || '—')}
                          </td>
                          <td style="padding:8px 10px;font-family:'JetBrains Mono',monospace;color:#bae6fd;white-space:nowrap;">
                            ${esc(it.priceText || '—')}
                          </td>
                          <td style="padding:8px 10px;font-family:'JetBrains Mono',monospace;white-space:nowrap;">
                            ${it.pusdDeltaText ? `<div style="color:${pusdCol};font-weight:700;">${esc(it.pusdDeltaText)}</div>` : ''}
                            ${it.assetDeltaText ? `<div style="color:#7dd3fc;font-size:10.5px;">${esc(it.assetDeltaText)}</div>` : ''}
                          </td>
                          <td style="padding:8px 10px;font-family:'JetBrains Mono',monospace;white-space:nowrap;">
                            <span style="padding:2px 6px;border-radius:6px;background:${tn.bg};border:1px solid ${tn.border};color:${tn.fg};font-size:10px;font-weight:700;">
                              ${esc(it.statusBadge || 'OK')}
                            </span>
                            ${it.blockNumber > 0 ? `<div style="font-size:10px;color:#94a3b8;margin-top:2px;">Blk #${fmtWhole(it.blockNumber)}</div>` : ''}
                          </td>
                          <td style="padding:8px 10px;text-align:right;white-space:nowrap;">
                            <div style="display:inline-flex;gap:4px;align-items:center;justify-content:flex-end;flex-wrap:wrap;">
                              ${actBtns}
                              ${
                                it.txHash
                                  ? `<a href="/explorer.html?tx=${encodeURIComponent(it.txHash)}" target="_blank" rel="noopener" style="padding:3px 7px;border-radius:6px;border:1px solid rgba(148,163,184,0.3);background:rgba(15,23,42,0.75);color:#94a3b8;font-family:'JetBrains Mono',monospace;font-size:10px;text-decoration:none;">🔍 Tx ↗</a>`
                                  : ''
                              }
                            </div>
                          </td>
                        </tr>
                      `;
                    })
                    .join('')}
                </tbody>
              </table>
            </div>
          `
      }
    </div>
  `;
}
