/**
 * Unified On-Chain + Cross-Page Transaction & Settlement History Grouped by Use Case / App
 * (`@superlexicon/sdk/ui/identity-tx-history`)
 *
 * Combines two complementary sources for the active Sovereign Identity HFS (`myId`) & EOA (`myEoa`):
 *   1. Live on-chain `eth_getLogs` + batch `eth_getTransactionReceipts` (chunked in 140-block windows so
 *      validator `MAX_SCAN_TXS` never truncates results, cached incrementally per Identity) — captures
 *      counterparty fills, oracle settlements, escrow releases, faucet grants, and historical activity!
 *   2. Persistent browser `wallet.txHistory` (`slx_identity_tx_journal_v1`, auto-hooked into
 *      `eth_sendRawTransaction` + `recordExternalRpcTx`) — captures non-financial HFS actions (Social,
 *      Ballot, Telephony, Games, HFS Studio IDE) and pending/just-submitted transactions across reloads!
 */

import {
  hexToBytes,
  keccak256Hex,
  selectorBytes,
  bytesToHex,
} from '../crypto.js';
import {
  ZERO_ADDR,
  shortHex,
  readU64BE,
} from '../abi.js';
import { slxNodeRpc } from '../rpc.js';
import {
  LWC_MARKET_LEGS,
  computeWorldCupMarketEventId,
} from '../lexi-world-cup.js';

const PUSD_SCALE = 10_000;

const _wcEventMapCache = new Map();
function getWcEventMapForLwc(lwcAddr) {
  const clean = String(lwcAddr || '').toLowerCase();
  if (!clean || clean === ZERO_ADDR) return null;
  if (_wcEventMapCache.has(clean)) return _wcEventMapCache.get(clean);
  const m = new Map();
  const legs = [
    LWC_MARKET_LEGS.HOME_WIN_90,
    LWC_MARKET_LEGS.AWAY_WIN_90,
    LWC_MARKET_LEGS.OVER_25_90,
    LWC_MARKET_LEGS.HOME_ADVANCE,
  ];
  for (let mid = 1; mid <= 512; mid++) {
    for (const leg of legs) {
      m.set(computeWorldCupMarketEventId(clean, mid, leg), { matchId: mid, leg });
    }
  }
  _wcEventMapCache.set(clean, m);
  return m;
}

const TOPIC_CREDITED = keccak256Hex('Credited(address,uint64,uint64)').toLowerCase();
const TOPIC_DEBITED = keccak256Hex('Debited(address,uint64,uint64)').toLowerCase();
const TOPIC_TRANSFER = keccak256Hex('Transfer(address,address,uint64)').toLowerCase();
const TOPIC_IDENTITY_REGISTERED = keccak256Hex(
  'IdentityRegistered(address,uint64,address)'
).toLowerCase();
const TOPIC_ORDER_PLACED = keccak256Hex(
  'OrderPlaced(uint64,address,uint8,uint64,uint64,uint64)'
).toLowerCase();
const TOPIC_ORDER_FILLED = keccak256Hex(
  'OrderFilled(uint64,address,uint8,uint64,uint64,uint64)'
).toLowerCase();
const TOPIC_ORDER_CANCELLED = keccak256Hex(
  'OrderCancelled(uint64,address,uint64)'
).toLowerCase();
const TOPIC_BLOCK_MATCHED = keccak256Hex(
  'BlockMatched(uint64,uint64,uint64,uint64,uint64,uint64)'
).toLowerCase();
const TOPIC_PRODUCT_PURCHASED =
  '0x336492c0694dc5511a4594acc0f3bb4c3860f2a671bcdfc67ca6966811494b59';

export const USE_CASE_BLOTTER_LINKS = Object.freeze({
  dex: {
    href: '/dex.html#blotter',
    label: '📈 All-DEX Orders & Fills ↗',
  },
  'lexi-world-cup': {
    href: '/lexi-world-cup.html#blotter',
    label: '⚽ All-Match Blotter ↗',
  },
  betting: {
    href: '/lexi-world-cup.html#blotter',
    label: '⚽ World Cup & P2P Odds Blotter ↗',
  },
  'weather-insurance': {
    href: '/weather-insurance.html#blotter',
    label: '⛈️ All-Peril Blotter ↗',
  },
  charter: {
    href: '/dex.html#blotter',
    label: '🏛️ Subscriptions & Redemptions ↗',
  },
});

export const USE_CASE_DEFS = Object.freeze({
  commerce: {
    key: 'commerce',
    icon: '🛒',
    title: 'E-Commerce Storefront',
    shortTitle: 'Storefront',
    appHref: '/commerce.html',
    accent: '#34d399',
    border: 'rgba(52,211,153,0.42)',
    bg: 'rgba(16,185,129,0.12)',
  },
  dex: {
    key: 'dex',
    icon: '📈',
    title: 'dCLOB DEX Markets',
    shortTitle: 'dCLOB DEX',
    appHref: '/dex.html',
    accent: '#38bdf8',
    border: 'rgba(56,189,248,0.42)',
    bg: 'rgba(14,165,233,0.12)',
  },
  betting: {
    key: 'betting',
    icon: '🎯',
    title: 'Event Exchange & Predictions',
    shortTitle: 'Event Exchange',
    appHref: '/lexi-world-cup.html',
    accent: '#c084fc',
    border: 'rgba(192,132,252,0.44)',
    bg: 'rgba(168,85,247,0.12)',
  },
  'lexi-world-cup': {
    key: 'lexi-world-cup',
    icon: '⚽',
    title: 'Lexi World Cup 2026',
    shortTitle: 'World Cup',
    appHref: '/lexi-world-cup.html',
    accent: '#fbbf24',
    border: 'rgba(251,191,36,0.44)',
    bg: 'rgba(245,158,11,0.12)',
  },
  rides: {
    key: 'rides',
    icon: '🚖',
    title: 'TransitDEX Ride-Hailing',
    shortTitle: 'TransitDEX',
    appHref: '/rides.html',
    accent: '#facc15',
    border: 'rgba(250,204,21,0.42)',
    bg: 'rgba(234,179,8,0.12)',
  },
  'weather-insurance': {
    key: 'weather-insurance',
    icon: '⛈️',
    title: 'WeatherShield Parametric',
    shortTitle: 'WeatherShield',
    appHref: '/weather-insurance.html',
    accent: '#22d3ee',
    border: 'rgba(34,211,238,0.42)',
    bg: 'rgba(6,182,212,0.12)',
  },
  charter: {
    key: 'charter',
    icon: '🏛️',
    title: 'Corporate Charter & Equity',
    shortTitle: 'Charter & Equity',
    appHref: '/charter.html',
    accent: '#60a5fa',
    border: 'rgba(96,165,250,0.42)',
    bg: 'rgba(59,130,246,0.12)',
  },
  accounting: {
    key: 'accounting',
    icon: '📒',
    title: 'IFRS Double-Entry & Shielded',
    shortTitle: 'IFRS Accounting',
    appHref: '/accounting.html',
    accent: '#818cf8',
    border: 'rgba(129,140,248,0.42)',
    bg: 'rgba(99,102,241,0.12)',
  },
  crowdfunding: {
    key: 'crowdfunding',
    icon: '🚀',
    title: 'Launchpad Pre-Orders',
    shortTitle: 'Launchpad',
    appHref: '/crowdfunding.html',
    accent: '#fb923c',
    border: 'rgba(251,146,60,0.42)',
    bg: 'rgba(249,115,22,0.12)',
  },
  rewards: {
    key: 'rewards',
    icon: '🎁',
    title: 'Hardware Voucher & Rewards',
    shortTitle: 'Rewards',
    appHref: '/crowdfunding.html',
    accent: '#f472b6',
    border: 'rgba(244,114,182,0.42)',
    bg: 'rgba(236,72,153,0.12)',
  },
  lottery: {
    key: 'lottery',
    icon: '🎰',
    title: 'Quantum 4D VRF Jackpot',
    shortTitle: '4D Jackpot',
    appHref: '/lottery.html',
    accent: '#fbbf24',
    border: 'rgba(251,191,36,0.42)',
    bg: 'rgba(245,158,11,0.12)',
  },
  ballot: {
    key: 'ballot',
    icon: '🗳️',
    title: 'SecretVote Private Ballot',
    shortTitle: 'SecretVote',
    appHref: '/ballot.html',
    accent: '#a78bfa',
    border: 'rgba(167,139,250,0.42)',
    bg: 'rgba(139,92,246,0.12)',
  },
  social: {
    key: 'social',
    icon: '🌐',
    title: 'LexiComm Social & E2EE',
    shortTitle: 'LexiComm',
    appHref: '/telephony.html',
    accent: '#38bdf8',
    border: 'rgba(56,189,248,0.42)',
    bg: 'rgba(14,165,233,0.12)',
  },
  telephony: {
    key: 'telephony',
    icon: '🌐',
    title: 'LexiComm Social, Groups & WebRTC',
    shortTitle: 'LexiComm',
    appHref: '/telephony.html',
    accent: '#2dd4bf',
    border: 'rgba(45,212,191,0.42)',
    bg: 'rgba(20,184,166,0.12)',
  },
  battleship: {
    key: 'battleship',
    icon: '⚓',
    title: 'Phantom Fleet: Naval ZK',
    shortTitle: 'Phantom Fleet',
    appHref: '/battleship.html',
    accent: '#38bdf8',
    border: 'rgba(56,189,248,0.42)',
    bg: 'rgba(14,165,233,0.12)',
  },
  'cipher-noir': {
    key: 'cipher-noir',
    icon: '🕵️',
    title: 'Cipher Noir: Sabotage',
    shortTitle: 'Cipher Noir',
    appHref: '/cipher-noir.html',
    accent: '#e879f9',
    border: 'rgba(232,121,249,0.42)',
    bg: 'rgba(217,70,239,0.12)',
  },
  hegemony: {
    key: 'hegemony',
    icon: '🌍',
    title: 'Fractured Hegemony',
    shortTitle: 'Hegemony',
    appHref: '/hegemony.html',
    accent: '#f87171',
    border: 'rgba(248,113,113,0.42)',
    bg: 'rgba(239,68,68,0.12)',
  },
  'volatile-voles': {
    key: 'volatile-voles',
    icon: '🐹',
    title: 'Volatile Voles',
    shortTitle: 'Volatile Voles',
    appHref: '/volatile-voles.html',
    accent: '#fb923c',
    border: 'rgba(251,146,60,0.42)',
    bg: 'rgba(249,115,22,0.12)',
  },
  jones: {
    key: 'jones',
    icon: '🏙️',
    title: 'Jones in the Blockchain',
    shortTitle: 'Jones Sim',
    appHref: '/jones.html',
    accent: '#22d3ee',
    border: 'rgba(34,211,238,0.42)',
    bg: 'rgba(6,182,212,0.12)',
  },
  'haltfree-ecosystem': {
    key: 'haltfree-ecosystem',
    icon: '🌿',
    title: 'Haltfree Ecosystem',
    shortTitle: 'Ecosystem Lab',
    appHref: '/haltfree-ecosystem.html',
    accent: '#4ade80',
    border: 'rgba(74,222,128,0.42)',
    bg: 'rgba(34,197,94,0.12)',
  },
  'swarm-mesh': {
    key: 'swarm-mesh',
    icon: '🛸',
    title: 'SwarmMesh Autonomous Subnet',
    shortTitle: 'SwarmMesh',
    appHref: '/swarm-mesh.html',
    accent: '#38bdf8',
    border: 'rgba(56,189,248,0.42)',
    bg: 'rgba(14,165,233,0.12)',
  },
  'hfs-ide': {
    key: 'hfs-ide',
    icon: '💻',
    title: 'HFS Studio IDE & AppStore',
    shortTitle: 'HFS Studio',
    appHref: '/hfs-ide.html',
    accent: '#a3e635',
    border: 'rgba(163,230,53,0.42)',
    bg: 'rgba(132,204,22,0.12)',
  },
  'identity-faucet': {
    key: 'identity-faucet',
    icon: '💧',
    title: 'PaperUSD Reserve & Identity',
    shortTitle: 'Faucet & Identity',
    appHref: '/commerce.html',
    accent: '#6ee7b7',
    border: 'rgba(110,231,183,0.42)',
    bg: 'rgba(16,185,129,0.12)',
  },
});

const CODEHASH_KEY_TO_USE_CASE = Object.freeze({
  product_ledger: 'commerce',
  dex_clob: 'dex',
  betting_exchange: 'betting',
  event_oracle: 'betting',
  lexi_world_cup: 'lexi-world-cup',
  world_cup_pusd_pool: 'lexi-world-cup',
  ride_exchange: 'rides',
  weather_insurance: 'weather-insurance',
  weather_oracle: 'weather-insurance',
  corporate_charter: 'charter',
  share_capital: 'charter',
  accounting_ledger: 'accounting',
  confidential_ledger: 'accounting',
  crowdfunding: 'crowdfunding',
  reward_voucher: 'rewards',
  lottery: 'lottery',
  secret_ballot: 'ballot',
  social_charter: 'social',
  social_events: 'social',
  social_feed: 'social',
  social_relationships: 'social',
  messaging: 'social',
  webrtc_signal: 'telephony',
  battleship: 'battleship',
  cipher_noir: 'cipher-noir',
  hegemony: 'hegemony',
  volatile_voles: 'volatile-voles',
  jones_blockchain: 'jones',
  haltfree_ecosystem: 'haltfree-ecosystem',
  swarm_mesh: 'swarm-mesh',
  app_store: 'hfs-ide',
  subnet_registry: 'hfs-ide',
  identity: 'identity-faucet',
  identity_registry: 'identity-faucet',
  authorization: 'identity-faucet',
  sandbox_faucet: 'identity-faucet',
});

const HFS_TYPE_TO_USE_CASE = Object.freeze({
  PRODUCT_LEDGER: 'commerce',
  DEX_CLOB: 'dex',
  BETTING_EXCHANGE: 'betting',
  EVENT_ORACLE: 'betting',
  LEXI_WORLD_CUP: 'lexi-world-cup',
  WORLD_CUP_PUSD_POOL: 'lexi-world-cup',
  RIDE_EXCHANGE: 'rides',
  WEATHER_INSURANCE: 'weather-insurance',
  WEATHER_ORACLE: 'weather-insurance',
  CORPORATE_CHARTER: 'charter',
  IFRS_LEDGER: 'accounting',
  CONF_LEDGER: 'accounting',
  CROWDFUNDING: 'crowdfunding',
  CROWDFUNDING_V2: 'crowdfunding',
  QUANTUM_LOTTERY: 'lottery',
  SECRET_BALLOT: 'ballot',
  SOCIAL_CHARTER: 'social',
  WEBRTC_SIGNAL: 'telephony',
  PHANTOM_FLEET: 'battleship',
  CIPHER_NOIR: 'cipher-noir',
  FRACTURED_HEGEMONY: 'hegemony',
  VOLATILE_VOLES: 'volatile-voles',
  JONES_BLOCKCHAIN: 'jones',
  HALTFREE_ECOSYSTEM: 'haltfree-ecosystem',
  SWARM_MESH: 'swarm-mesh',
  APP_STORE: 'hfs-ide',
  SUBNET_REGISTRY: 'hfs-ide',
});

function selHex(sig) {
  return bytesToHex(selectorBytes(sig), true).toLowerCase();
}

const KNOWN_SELECTOR_ACTIONS = (() => {
  const pairs = [
    ['buyProduct(bytes32,uint64)', 'Storefront DvP Product Purchase'],
    ['buyProductB2B(bytes32,uint64,address)', 'B2B Storefront Purchase'],
    ['placeBid(uint64,uint64)', 'Placed Resting Limit Bid'],
    ['placeAsk(uint64,uint64)', 'Placed Resting Limit Ask'],
    ['cancelOrder(uint64)', 'Cancelled Resting Order'],
    ['placeOrder(bytes32,uint8,uint64,uint64)', 'Placed Event Prediction Order'],
    ['cancelEventOrder(uint64)', 'Cancelled Event Order'],
    ['claimPayout(bytes32)', 'Claimed Event Payout'],
    ['placeForecastOrder(uint64,uint8,uint8,uint64,uint64)', 'Placed World Cup Match Order'],
    ['claimPaperUsd()', 'Claimed PaperUSD Faucet Grant'],
    ['claimPusd(address,uint64,address)', 'Universal PaperUSD Faucet Credit'],
    ['claimAsset(address,address,uint64,address)', 'Demo Market Asset Faucet Grant'],
    ['sealIdentity(address,address)', 'Sealed Identity in IdentityRegistry'],
    ['settleMyResolvedForecasts()', 'Settled World Cup Winnings'],
    ['transferBankBalance(address,address,uint64)', 'Universal PaperUSD Faucet Credit'],
    ['transferDirect(address,uint64)', 'Direct Ledger Transfer'],
    ['requestRide(bytes32,bytes32,uint64,uint64)', 'Requested Escrowed Ride'],
    ['acceptRide(uint64)', 'Accepted Ride Offer'],
    ['completeRide(uint64)', 'Completed Ride & Released Fare'],
    ['cancelRide(uint64)', 'Cancelled Ride & Refunded Fare'],
    ['buyPolicy(bytes32,uint64,uint64)', 'Purchased Parametric Weather Policy'],
    ['depositSyndicateLiquidity(bytes32,uint64)', 'Deposited Underwriting Liquidity'],
    ['buyTicket(uint16,uint8,uint64)', 'Purchased 4D Lottery Ticket'],
    ['claimTicket(uint64)', 'Claimed 4D Lottery Prize'],
    ['castVote(uint64,bytes)', 'Submitted Encrypted Ballot Vote'],
    ['pledge(uint64)', 'Pledged to Crowdfunding Campaign'],
    ['claimRefund()', 'Claimed Crowdfunding Refund'],
    ['initializeWithKeys(address,string,string,bytes,bytes32)', 'Initialized Sovereign Identity'],
    [
      'initializeWithProfile(address,string,string,bytes,bytes32,string,string,string)',
      'Initialized Identity & Encrypted Profile',
    ],
    ['setNickname(string)', 'Updated Identity Nickname'],
    ['updateProfile(string,string,string,string)', 'Updated Encrypted Identity Profile'],
    ['registerIdentity(address,address)', 'Sealed Identity in IdentityRegistry'],
    ['setHfsAssociation(address,bytes32,uint8,string)', 'Updated HFS Whitelist Association'],
    ['setHfsAssociationBatch(bytes)', 'Batch-Updated HFS Whitelist'],
    ['publishApp(bytes32,address,address,bytes32,bytes32,uint32,string,string)', 'Published App to On-Chain AppStore'],
    ['launchMission(address,bytes)', 'Configured & Launched SwarmMesh Subnet'],
    ['stepMission(address)', 'Stepped SwarmMesh Formation & Area Search'],
    ['commenceOnCommandEvent(address)', 'Executed Synchronized SwarmMesh Command Event'],
    ['setDroneConnection(address,uint64,uint64)', 'Updated SwarmMesh Drone Subnet Link'],
  ];
  const m = new Map();
  for (const [sig, label] of pairs) {
    m.set(selHex(sig), label);
  }
  return m;
})();

const _scanStateByIdentity = new Map();
const _resolvedCodeHashByAddr = new Map();

function esc(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function padAddrTopic(addrHex) {
  const clean = String(addrHex || '').toLowerCase().replace(/^0x/, '');
  return '0x' + clean.padStart(64, '0');
}

function topicToAddr(topicHex) {
  if (!topicHex || topicHex.length < 42) return '';
  return '0x' + String(topicHex).slice(-40).toLowerCase();
}

export function formatSignedPusd4(unitsSigned) {
  const abs = Math.abs(Number(unitsSigned || 0));
  const val = (abs / PUSD_SCALE).toLocaleString('en-US', {
    minimumFractionDigits: 2,
    maximumFractionDigits: 2,
  });
  if (unitsSigned > 0) return `+${val} PUSD`;
  if (unitsSigned < 0) return `-${val} PUSD`;
  return `0.00 PUSD`;
}

export function normalizeAppIdToUseCaseKey(rawAppId, rawLabel = '') {
  const id = String(rawAppId || '').trim().toLowerCase();
  if (USE_CASE_DEFS[id]) return id;
  if (id === 'jones-blockchain' || id === 'jones_blockchain') return 'jones';
  if (id === 'world-cup' || id === 'lexi_world_cup') return 'lexi-world-cup';
  if (id === 'weather' || id === 'weather_insurance') return 'weather-insurance';
  if (id === 'ballots' || id === 'secret-ballot') return 'ballot';
  if (id === '4d' || id === 'quantum-lottery') return 'lottery';
  if (id === 'ide' || id === 'app-store' || id === 'apps') return 'hfs-ide';
  if (id === 'faucet' || id === 'identity' || id === 'wallet') return 'identity-faucet';

  const lbl = String(rawLabel || '').toLowerCase();
  if (lbl.includes('storefront') || lbl.includes('productledger') || lbl.includes('buyproduct')) return 'commerce';
  if (lbl.includes('dex') || lbl.includes('clob') || lbl.includes('orderbook')) return 'dex';
  if (lbl.includes('betting') || lbl.includes('event exchange') || lbl.includes('prediction')) return 'betting';
  if (lbl.includes('world cup') || lbl.includes('worldcup')) return 'lexi-world-cup';
  if (lbl.includes('ride')) return 'rides';
  if (lbl.includes('weather')) return 'weather-insurance';
  if (lbl.includes('charter') || lbl.includes('sharecapital') || lbl.includes('equity')) return 'charter';
  if (lbl.includes('ifrs') || lbl.includes('accounting') || lbl.includes('confidential')) return 'accounting';
  if (lbl.includes('crowdfund')) return 'crowdfunding';
  if (lbl.includes('reward') || lbl.includes('voucher')) return 'rewards';
  if (lbl.includes('lottery') || lbl.includes('4d')) return 'lottery';
  if (lbl.includes('ballot') || lbl.includes('vote')) return 'ballot';
  if (lbl.includes('social') || lbl.includes('message') || lbl.includes('ecies')) return 'social';
  if (lbl.includes('webrtc') || lbl.includes('telephony') || lbl.includes('call')) return 'telephony';
  if (lbl.includes('battleship') || lbl.includes('phantom fleet')) return 'battleship';
  if (lbl.includes('cipher') || lbl.includes('noir')) return 'cipher-noir';
  if (lbl.includes('hegemony')) return 'hegemony';
  if (lbl.includes('voles')) return 'volatile-voles';
  if (lbl.includes('jones')) return 'jones';
  if (lbl.includes('haltfree') || lbl.includes('ecosystem')) return 'haltfree-ecosystem';
  if (lbl.includes('swarm') || lbl.includes('sar')) return 'swarm-mesh';
  if (lbl.includes('appstore') || lbl.includes('bundle') || lbl.includes('bytecode')) return 'hfs-ide';
  return 'identity-faucet';
}

export function buildAddressUseCaseMap({
  manifest,
  regDexClobs = [],
  regCharters = [],
  regAssetLedgers = [],
  regPusdPools = [],
  extraRegRowsByType = {},
} = {}) {
  const addrMap = new Map();
  const put = (addr, appKey, sublabel = '', priority = 10) => {
    const low = String(addr || '').toLowerCase();
    if (!/^0x[0-9a-f]{40}$/.test(low) || low === ZERO_ADDR) return;
    const prev = addrMap.get(low);
    if (!prev || priority >= prev.priority) {
      addrMap.set(low, { appKey, sublabel: sublabel || prev?.sublabel || '', priority });
    }
  };

  const inst = manifest?.institutional || {};
  const sec = manifest?.secondaryDeployments || {};
  const ifrs = manifest?.ifrsAccounting || {};
  const ifrsSec = ifrs?.secondaryCompany || {};

  // System stores & AppStore
  put('0x0000000000000000000000000000000000000100', 'hfs-ide', 'WASM Bytecode Store (0x0100)', 20);
  put('0x0000000000000000000000000000000000000101', 'hfs-ide', 'UI Bundle Store (0x0101)', 20);
  put(manifest?.appStore, 'hfs-ide', 'On-Chain HFS AppStore', 20);

  // Storefronts (higher priority than downstream AccountingLedger bookkeeping!)
  put(inst.productLedger, 'commerce', 'Nvidya Hardware Storefront', 25);
  put(ifrs.primaryProductLedger, 'commerce', 'Nvidya Hardware Storefront', 25);
  put(ifrsSec.productLedger, 'commerce', 'Bostun Robotics Storefront', 25);
  put(manifest?.commonsRf?.meiProductLedger, 'commerce', 'Community Merchant Storefront', 25);
  put(inst.merchantRevenueIdentity, 'commerce', 'Merchant Settlement Vault', 13);

  // DEX CLOBs
  put(inst.dexClob, 'dex', `${inst.shareTicker || 'NVDAX-EQ'} / PUSD`, 20);
  put(sec.techDex?.dexClob || sec.techDex, 'dex', 'Secondary Spot CLOB', 20);
  for (const d of regDexClobs || []) {
    if (d?.primaryAddr) {
      const pair =
        d.meta?.baseSymbol && d.meta?.quoteSymbol
          ? `${d.meta.baseSymbol} / ${d.meta.quoteSymbol}`
          : d.label || 'DEX CLOB';
      put(d.primaryAddr, 'dex', pair, 22);
      if (d.meta?.baseLedger && String(d.meta.baseLedger).toLowerCase() !== String(manifest?.canonicalPusdLedger || '').toLowerCase()) {
        put(d.meta.baseLedger, 'dex', `${d.meta?.baseSymbol || 'Asset'} Ledger`, 9);
      }
    }
  }

  // Event Exchange & Predictions
  put(manifest?.bettingExchange?.contractAddr, 'betting', manifest?.bettingExchange?.label || 'P2P PUSD Event Exchange', 22);
  put(manifest?.bettingExchange?.oracleAddr, 'betting', 'Bonded M-of-N Event Oracle', 18);

  // Lexi World Cup 2026
  put(manifest?.lexiWorldCup?.contractAddr, 'lexi-world-cup', 'Lexi World Cup Match Engine', 22);
  put(manifest?.lexiWorldCup?.pusdPoolAddr, 'lexi-world-cup', 'World Cup PUSD Forecast Pool', 22);
  for (const p of regPusdPools || []) {
    if (p?.primaryAddr) put(p.primaryAddr, 'lexi-world-cup', p.label || 'World Cup PUSD Pool', 22);
  }

  // Rides
  put(manifest?.rideExchange?.contractAddr, 'rides', manifest?.rideExchange?.label || 'Metro Ride Exchange', 22);

  // WeatherShield
  put(manifest?.weatherInsurance?.contractAddr, 'weather-insurance', manifest?.weatherInsurance?.label || 'WeatherShield Multi-Peril Pool', 22);
  put(manifest?.weatherInsurance?.oracleAddr, 'weather-insurance', 'Synoptic Weather Oracle', 18);

  // Corporate Charter & Equity
  put(inst.corporateCharter, 'charter', inst.companyName || 'Nvidya CorporateCharter', 20);
  put(inst.shareCapital, 'charter', 'Nvidya ShareCapital & ROFR', 20);
  put(inst.shareLedger, 'charter', `${inst.shareTicker || 'NVDAX-EQ'} Share Register`, 15);
  put(ifrsSec.corporateCharter, 'charter', ifrsSec.name || 'Bostun CorporateCharter', 20);
  put(ifrsSec.shareCapital, 'charter', 'Bostun ShareCapital & ROFR', 20);
  put(ifrsSec.shareLedger, 'charter', `${ifrsSec.ticker || 'BDYNX-EQ'} Share Register`, 15);
  for (const ch of regCharters || []) {
    if (ch?.primaryAddr) put(ch.primaryAddr, 'charter', ch.label || 'CorporateCharter', 21);
    const sh = ch?.meta?.sh || ch?.meta?.shareLedger;
    if (sh) put(sh, 'charter', `${ch.meta?.sym || ch.meta?.ticker || 'Equity'} Share Register`, 15);
  }

  // IFRS Accounting & Shielded Ledger (priority 14 so Storefront/Charter/Crowdfunding callers take precedence when they invoke IFRS internally)
  put(inst.accountingLedger, 'accounting', 'Nvidya IFRS AccountingLedger', 14);
  put(ifrs.primaryLedger, 'accounting', 'Nvidya IFRS AccountingLedger', 14);
  put(inst.confidentialLedger, 'accounting', 'Nvidya Shielded ConfidentialLedger', 19);
  put(ifrs.primaryConfidentialLedger, 'accounting', 'Nvidya Shielded ConfidentialLedger', 19);
  put(ifrsSec.accountingLedger, 'accounting', 'Bostun IFRS AccountingLedger', 14);
  put(ifrsSec.confidentialLedger, 'accounting', 'Bostun Shielded ConfidentialLedger', 19);

  // Rewards, Lottery, Ballot
  put('0xd5000000000000000000000000000000000000d5', 'rewards', 'SLXR Hardware Voucher HFS', 20);
  put(manifest?.quantumLottery?.contractAddr, 'lottery', 'Quantum 4D VRF Jackpot', 22);
  put(manifest?.quantumLottery?.secondaryPool, 'lottery', 'Quantum 4D Secondary Pool', 22);
  put(manifest?.secretBallot?.contractAddr, 'ballot', 'CipherVote Ballot Hub', 22);
  put(manifest?.secretBallot?.secondaryHub, 'ballot', 'CipherVote Secondary Hub', 22);

  // Social & Telephony
  for (const sObj of [manifest?.fleetSocial, manifest?.commonsRf]) {
    if (!sObj) continue;
    put(sObj.charter, 'social', 'Social Guild Charter', 18);
    put(sObj.feed, 'social', 'Sovereign Social Feed', 20);
    put(sObj.relationships, 'social', 'Social Graph', 20);
    put(sObj.events, 'social', 'Community Events', 20);
    put(sObj.messaging, 'social', 'ECIES Encrypted DMs', 20);
  }
  put(manifest?.webrtcSignal?.contractAddr, 'telephony', manifest?.webrtcSignal?.label || 'LexiCall WebRTC Hub', 22);

  // Games
  put(manifest?.battleship?.contractAddr, 'battleship', 'Phantom Fleet Arena', 22);
  put(sec?.battleship2, 'battleship', 'Phantom Fleet Arena #2', 22);
  put(manifest?.cipherNoir?.contractAddr, 'cipher-noir', 'Cipher Noir Tribunal', 22);
  put(sec?.cipherNoir2, 'cipher-noir', 'Cipher Noir Tribunal #2', 22);
  put(manifest?.hegemony?.contractAddr, 'hegemony', 'Fractured Hegemony Realm', 22);
  put(sec?.hegemony2, 'hegemony', 'Fractured Hegemony Realm #2', 22);
  put(manifest?.volatileVoles?.contractAddr, 'volatile-voles', manifest?.volatileVoles?.label || 'Volatile Voles Burrow', 22);
  put(manifest?.jonesBlockchain?.contractAddr, 'jones', manifest?.jonesBlockchain?.label || 'Jones in the Blockchain', 22);
  put(manifest?.haltfreeEcosystem?.contractAddr, 'haltfree-ecosystem', manifest?.haltfreeEcosystem?.label || 'Haltfree Ecosystem Lab', 22);
  put(manifest?.swarmMesh?.contractAddr, 'swarm-mesh', manifest?.swarmMesh?.label || 'SwarmMesh Autonomous Subnet', 22);

  // Identity, Faucet & Canonical PUSD (lower priority so specific protocol emitters win!)
  put(
    manifest?.sandboxFaucet || inst.sandboxFaucet || '0xf59ef9bb7a1346f8956dcb6e3371264926510e29',
    'identity-faucet',
    'PaperUSD Universal Faucet',
    12
  );
  put(inst.faucetIdentity, 'identity-faucet', 'PaperUSD Universal Faucet', 12);
  put(inst.registry, 'identity-faucet', 'Subnet 1 IdentityRegistry', 11);
  put(manifest?.identityHfsExtension, 'identity-faucet', 'Identity HFS Whitelist Extension', 11);
  put(manifest?.recoveryOracle?.identityAddr, 'identity-faucet', 'Shamir Recovery Oracle', 11);
  put(manifest?.canonicalPusdLedger || inst.fiatLedger, 'identity-faucet', 'Canonical PaperUSD (PUSD)', 4);

  // Extra dynamic HfsRegistry rows
  for (const [tName, rows] of Object.entries(extraRegRowsByType || {})) {
    const mapped = HFS_TYPE_TO_USE_CASE[tName];
    if (!mapped) continue;
    for (const r of rows || []) {
      if (r?.primaryAddr) put(r.primaryAddr, mapped, r.label || tName, 21);
    }
  }
  for (const al of regAssetLedgers || []) {
    if (!al?.primaryAddr) continue;
    const low = String(al.primaryAddr).toLowerCase();
    if (!addrMap.has(low)) {
      put(low, 'charter', al.label || `${al.meta?.symbol || 'Asset'} Ledger`, 8);
    }
  }

  return addrMap;
}

async function resolveUnknownAddressesByCodeHash(rpcUrl, unknownAddrs, codeHashesObj, addrMap) {
  if (!unknownAddrs.length || !codeHashesObj) return;
  const reverseCodeMap = new Map();
  for (const [wasmName, hashHex] of Object.entries(codeHashesObj)) {
    if (hashHex) reverseCodeMap.set(String(hashHex).toLowerCase(), wasmName);
  }

  const toQuery = [];
  for (const a of unknownAddrs) {
    if (_resolvedCodeHashByAddr.has(a)) {
      const hit = _resolvedCodeHashByAddr.get(a);
      if (hit) addrMap.set(a, hit);
    } else {
      toQuery.push(a);
    }
  }

  // Probe at most 12 unknown contract addresses per refresh in small parallel batches
  for (let i = 0; i < Math.min(toQuery.length, 12); i += 4) {
    const slice = toQuery.slice(i, i + 4);
    await Promise.all(
      slice.map(async (addr) => {
        try {
          const code = await slxNodeRpc(rpcUrl, 'eth_getCode', [addr, 'latest']);
          if (!code || code === '0x' || code.length <= 4) {
            _resolvedCodeHashByAddr.set(addr, null);
            return;
          }
          const ch = keccak256Hex(hexToBytes(code)).toLowerCase();
          const wasmName = reverseCodeMap.get(ch);
          const appKey = wasmName ? CODEHASH_KEY_TO_USE_CASE[wasmName] : null;
          if (appKey) {
            const info = {
              appKey,
              sublabel: `${wasmName.replace(/_/g, ' ')} (${shortHex(addr)})`,
              priority: 16,
            };
            _resolvedCodeHashByAddr.set(addr, info);
            addrMap.set(addr, info);
          } else {
            _resolvedCodeHashByAddr.set(addr, null);
          }
        } catch (_) {}
      })
    );
  }
}

async function scanLogsIncrementallyForIdentity(
  rpcUrl,
  myId,
  { forceFull = false, scanOlderBlocks = 0 } = {}
) {
  const key = `${String(rpcUrl || '').toLowerCase()}|${myId}`;
  let st = _scanStateByIdentity.get(key);
  if (!st || forceFull) {
    st = {
      highestScannedBlock: 0,
      lowestScannedBlock: 0,
      matchedTxHashes: new Set(),
      receiptsByHash: new Map(),
    };
    _scanStateByIdentity.set(key, st);
  }

  // Primary Fast Path: Validator RocksDB `CF_LOG_INDEX` (`slx_getIdentityLogs`) — scans Block #1..latest in <2ms!
  if (myId && myId !== ZERO_ADDR) {
    const ingestTxHashes = (logs) => {
      for (const lg of logs || []) {
        if (lg?.transactionHash) {
          st.matchedTxHashes.add(String(lg.transactionHash).toLowerCase());
        }
      }
    };

    if (st.highestScannedBlock <= 0) {
      const idxRes = await slxNodeRpc(rpcUrl, 'slx_getIdentityLogs', [
        { identity: myId, fromBlock: '0x1', toBlock: 'latest', limit: 600 },
      ]).catch(() => null);
      if (idxRes && idxRes.indexed === true && Array.isArray(idxRes.logs)) {
        ingestTxHashes(idxRes.logs);
        const latestBlk = Number(BigInt(idxRes.latestBlock || '0x1'));
        st.highestScannedBlock = latestBlk;
        st.lowestScannedBlock =
          idxRes.hasMore && idxRes.nextToBlock
            ? Math.max(2, Number(BigInt(idxRes.nextToBlock)) + 1)
            : 1;
        return st;
      }
    } else {
      const newRes = await slxNodeRpc(rpcUrl, 'slx_getIdentityLogs', [
        {
          identity: myId,
          fromBlock: '0x' + (st.highestScannedBlock + 1).toString(16),
          toBlock: 'latest',
          limit: 600,
        },
      ]).catch(() => null);
      if (newRes && newRes.indexed === true && Array.isArray(newRes.logs)) {
        ingestTxHashes(newRes.logs);
        const latestBlk = Number(BigInt(newRes.latestBlock || '0x0'));
        if (latestBlk > st.highestScannedBlock) {
          st.highestScannedBlock = latestBlk;
        }
        if (scanOlderBlocks > 0 && st.lowestScannedBlock > 1) {
          const olderRes = await slxNodeRpc(rpcUrl, 'slx_getIdentityLogs', [
            {
              identity: myId,
              fromBlock: '0x1',
              toBlock: '0x' + (st.lowestScannedBlock - 1).toString(16),
              limit: 600,
            },
          ]).catch(() => null);
          if (olderRes && olderRes.indexed === true && Array.isArray(olderRes.logs)) {
            ingestTxHashes(olderRes.logs);
            st.lowestScannedBlock =
              olderRes.hasMore && olderRes.nextToBlock
                ? Math.max(2, Number(BigInt(olderRes.nextToBlock)) + 1)
                : 1;
          }
        }
        return st;
      }
    }
  }

  const tipHex = await slxNodeRpc(rpcUrl, 'eth_blockNumber', []);
  const tip = Number(BigInt(tipHex || '0x0'));
  if (tip <= 0) return st;

  const WINDOW_BLOCKS = 60;
  const MAX_INITIAL_SPAN = 300; // 5 x 60-block windows on initial scan (<= MAX_SCAN_TXS per window)
  const windows = [];

  if (st.highestScannedBlock <= 0) {
    const startFrom = Math.max(1, tip - MAX_INITIAL_SPAN + 1);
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
    const idTopic = padAddrTopic(myId);
    for (let i = 0; i < windows.length; i += 4) {
      const batch = windows.slice(i, i + 4);
      await Promise.all(
        batch.map(async ([lo, hi]) => {
          const fromBlock = '0x' + lo.toString(16);
          const toBlock = '0x' + hi.toString(16);
          const [logsT1, logsT2, logsT3, logsSelf] = await Promise.all([
            slxNodeRpc(rpcUrl, 'eth_getLogs', [{ fromBlock, toBlock, topics: [null, idTopic] }]).catch(
              () => []
            ),
            slxNodeRpc(rpcUrl, 'eth_getLogs', [
              { fromBlock, toBlock, topics: [null, null, idTopic] },
            ]).catch(() => []),
            slxNodeRpc(rpcUrl, 'eth_getLogs', [
              { fromBlock, toBlock, topics: [null, null, null, idTopic] },
            ]).catch(() => []),
            slxNodeRpc(rpcUrl, 'eth_getLogs', [{ fromBlock, toBlock, address: myId }]).catch(
              () => []
            ),
          ]);
          for (const lg of [
            ...(logsT1 || []),
            ...(logsT2 || []),
            ...(logsT3 || []),
            ...(logsSelf || []),
          ]) {
            if (lg?.transactionHash) {
              st.matchedTxHashes.add(String(lg.transactionHash).toLowerCase());
            }
          }
        })
      );
    }
  }

  return st;
}

async function fetchReceiptsBatch(rpcUrl, txHashes, receiptsByHash) {
  const missing = txHashes.filter((h) => h && !receiptsByHash.has(h));
  if (!missing.length) return;

  for (let i = 0; i < missing.length; i += 32) {
    const chunk = missing.slice(i, i + 32);
    try {
      const res = await slxNodeRpc(rpcUrl, 'eth_getTransactionReceipts', [chunk]);
      if (Array.isArray(res)) {
        for (const r of res) {
          if (r?.transactionHash) {
            receiptsByHash.set(String(r.transactionHash).toLowerCase(), r);
          }
        }
        continue;
      }
    } catch (_) {}
    await Promise.all(
      chunk.map(async (h) => {
        try {
          const r = await slxNodeRpc(rpcUrl, 'eth_getTransactionReceipt', [h]);
          if (r?.transactionHash) {
            receiptsByHash.set(String(r.transactionHash).toLowerCase(), r);
          }
        } catch (_) {}
      })
    );
  }
}

export async function fetchUnifiedIdentityTxHistory({
  rpcUrl,
  wallet,
  myId,
  manifest,
  regDexClobs = [],
  regCharters = [],
  regAssetLedgers = [],
  regPusdPools = [],
  extraRegRowsByType = {},
  canonicalPusdAddr = '',
  canonicalPusdDecimals = 4,
  ledgerMetaByAddr = new Map(),
  scanOlderBlocks = 0,
} = {}) {
  const cleanMyId = String(myId || '').toLowerCase();
  const myEoa = String(wallet?.keypair?.address || '').toLowerCase();
  const canonPusd = String(canonicalPusdAddr || manifest?.canonicalPusdLedger || '').toLowerCase();
  const pusdDecScale = 10 ** Math.max(0, Number(canonicalPusdDecimals ?? 4));

  const addrMap = buildAddressUseCaseMap({
    manifest,
    regDexClobs,
    regCharters,
    regAssetLedgers,
    regPusdPools,
    extraRegRowsByType,
  });

  const scanState =
    cleanMyId && cleanMyId !== ZERO_ADDR
      ? await scanLogsIncrementallyForIdentity(rpcUrl, cleanMyId, { scanOlderBlocks })
      : { lowestScannedBlock: 1, highestScannedBlock: 0, matchedTxHashes: new Set(), receiptsByHash: new Map() };

  const localEntries = (wallet?.txHistory || []).filter((e) => {
    if (!e?.txHash) return false;
    const eFrom = String(e.from || '').toLowerCase();
    return (
      eFrom === myEoa ||
      (cleanMyId &&
        (String(e.to || '').toLowerCase() === cleanMyId ||
          (e.extraTargets || []).some((t) => String(t).toLowerCase() === cleanMyId)))
    );
  });

  const localByHash = new Map();
  for (const le of localEntries) {
    localByHash.set(String(le.txHash).toLowerCase(), le);
  }

  const allHashes = Array.from(
    new Set([...scanState.matchedTxHashes, ...localByHash.keys()])
  );

  await fetchReceiptsBatch(rpcUrl, allHashes, scanState.receiptsByHash);

  // Collect unknown emitter/target addresses for 1-time codeHash classification
  const unknownAddrs = new Set();
  for (const h of allHashes) {
    const rcpt = scanState.receiptsByHash.get(h);
    for (const lg of rcpt?.logs || []) {
      const em = String(lg.address || '').toLowerCase();
      if (em && em !== cleanMyId && !addrMap.has(em)) unknownAddrs.add(em);
    }
    const loc = localByHash.get(h);
    const candTargets = [loc?.innerTargetAddr, loc?.to, ...(loc?.extraTargets || [])];
    for (const ct of candTargets) {
      const low = String(ct || '').toLowerCase();
      if (/^0x[0-9a-f]{40}$/.test(low) && low !== cleanMyId && low !== ZERO_ADDR && !addrMap.has(low)) {
        unknownAddrs.add(low);
      }
    }
  }
  await resolveUnknownAddressesByCodeHash(
    rpcUrl,
    Array.from(unknownAddrs),
    manifest?.codeHashes,
    addrMap
  );

  const faucetId = String(manifest?.institutional?.faucetIdentity || '').toLowerCase();
  const escrowId = String(manifest?.institutional?.dexEscrowIdentity || '').toLowerCase();
  const merchantVaultId = String(manifest?.institutional?.merchantRevenueIdentity || '').toLowerCase();
  const bettingExAddr = String(manifest?.bettingExchange?.contractAddr || '').toLowerCase();
  const wcEventMap = getWcEventMapForLwc(manifest?.lexiWorldCup?.contractAddr);

  const unifiedItems = [];

  for (const txHash of allHashes) {
    const rcpt = scanState.receiptsByHash.get(txHash) || null;
    const loc = localByHash.get(txHash) || null;

    const blockNumber = rcpt?.blockNumber
      ? Number(BigInt(rcpt.blockNumber))
      : Number(loc?.blockNumber || 0);
    const txIndex = rcpt?.transactionIndex ? Number(BigInt(rcpt.transactionIndex)) : 0;
    const statusOk = rcpt ? rcpt.status === '0x1' : loc?.ok !== false;
    const pending = !rcpt && Boolean(loc?.pending);

    // 1. Compute exact PUSD & Equity/Token deltas for `cleanMyId` from receipt logs
    let netPusdRaw = 0;
    let sawExplicitPusdCreditDebit = false;
    let fallbackTransferPusdRaw = 0;
    const assetDeltas = new Map(); // ledgerAddr -> signed raw units
    const counterparties = new Set();
    let bestUseCaseMatch = null;
    const eventHints = [];
    const touchedAddrsSet = new Set();
    const excludedSelfOrVaults = new Set(
      [cleanMyId, myEoa, ZERO_ADDR, faucetId, escrowId, merchantVaultId].filter(Boolean)
    );
    const noteTouchedAddr = (rawAddr) => {
      const low = String(rawAddr || '').toLowerCase();
      if (/^0x[0-9a-f]{40}$/.test(low) && !excludedSelfOrVaults.has(low)) {
        touchedAddrsSet.add(low);
      }
    };

    for (const lg of rcpt?.logs || []) {
      const em = String(lg.address || '').toLowerCase();
      noteTouchedAddr(em);
      const t0 = String(lg.topics?.[0] || '').toLowerCase();
      const t1Addr = topicToAddr(lg.topics?.[1]);
      const t2Addr = topicToAddr(lg.topics?.[2]);
      const dataBytes = lg.data && lg.data !== '0x' ? hexToBytes(lg.data) : new Uint8Array(0);

      const ucInfo = addrMap.get(em);
      if (ucInfo && (!bestUseCaseMatch || ucInfo.priority > bestUseCaseMatch.priority)) {
        bestUseCaseMatch = { ...ucInfo, addr: em };
      }
      if (em && em === bettingExAddr && wcEventMap && lg.topics?.length >= 2) {
        const wcMeta = wcEventMap.get(String(lg.topics[1] || '').toLowerCase());
        if (wcMeta) {
          bestUseCaseMatch = {
            appKey: 'lexi-world-cup',
            sublabel: `Match #${wcMeta.matchId} • World Cup P2P Exchange`,
            priority: 30,
            addr: em,
          };
        }
      }

      if (em === canonPusd && cleanMyId) {
        if (t0 === TOPIC_CREDITED && t1Addr === cleanMyId && dataBytes.length >= 8) {
          netPusdRaw += readU64BE(dataBytes, 0);
          sawExplicitPusdCreditDebit = true;
        } else if (t0 === TOPIC_DEBITED && t1Addr === cleanMyId && dataBytes.length >= 8) {
          netPusdRaw -= readU64BE(dataBytes, 0);
          sawExplicitPusdCreditDebit = true;
        } else if (t0 === TOPIC_TRANSFER && dataBytes.length >= 8) {
          const amt = readU64BE(dataBytes, 0);
          if (t2Addr === cleanMyId) {
            fallbackTransferPusdRaw += amt;
            if (t1Addr && t1Addr !== cleanMyId) counterparties.add(t1Addr);
          } else if (t1Addr === cleanMyId) {
            fallbackTransferPusdRaw -= amt;
            if (t2Addr && t2Addr !== cleanMyId) counterparties.add(t2Addr);
          }
        }
      } else if (cleanMyId && (t0 === TOPIC_CREDITED || t0 === TOPIC_DEBITED) && t1Addr === cleanMyId && dataBytes.length >= 8) {
        const amt = readU64BE(dataBytes, 0);
        assetDeltas.set(em, (assetDeltas.get(em) || 0) + (t0 === TOPIC_CREDITED ? amt : -amt));
      }

      if (t0 === TOPIC_PRODUCT_PURCHASED) {
        eventHints.push('Storefront DvP Product Checkout');
      } else if (t0 === TOPIC_ORDER_PLACED && (t1Addr === cleanMyId || t2Addr === cleanMyId)) {
        eventHints.push('DEX Limit Order Placed');
      } else if (t0 === TOPIC_ORDER_FILLED && (t1Addr === cleanMyId || t2Addr === cleanMyId)) {
        eventHints.push('DEX Limit Order Fulfilled @ Uniform P*');
      } else if (t0 === TOPIC_ORDER_CANCELLED && (t1Addr === cleanMyId || t2Addr === cleanMyId)) {
        eventHints.push('DEX Limit Order Cancelled & Refunded');
      } else if (t0 === TOPIC_BLOCK_MATCHED) {
        eventHints.push('CLOB Order Matched & Settled');
      } else if (t0 === TOPIC_IDENTITY_REGISTERED && t1Addr === cleanMyId) {
        eventHints.push('Sealed Identity in Subnet 1 IdentityRegistry');
      }
    }

    if (!sawExplicitPusdCreditDebit && fallbackTransferPusdRaw !== 0) {
      netPusdRaw = fallbackTransferPusdRaw;
    }
    const netPusdUnits = Math.round((netPusdRaw / pusdDecScale) * PUSD_SCALE);

    // 2. Also inspect direct call target (`innerTargetAddr` / `to`); only fall back to `extraTargets`
    //    if neither `receipt.logs` nor direct call target resolved a specific use case!
    if (loc) {
      for (const ca of [loc.innerTargetAddr, loc.to]) {
        const low = String(ca || '').toLowerCase();
        noteTouchedAddr(low);
        const ucInfo = addrMap.get(low);
        if (ucInfo && (!bestUseCaseMatch || ucInfo.priority > bestUseCaseMatch.priority)) {
          bestUseCaseMatch = { ...ucInfo, addr: low };
        }
      }
      if (!bestUseCaseMatch || bestUseCaseMatch.appKey === 'identity-faucet' || touchedAddrsSet.size === 0) {
        for (const ca of loc.extraTargets || []) {
          const low = String(ca || '').toLowerCase();
          const ucInfo = addrMap.get(low);
          if (touchedAddrsSet.size === 0 && (!ucInfo || ucInfo.appKey !== 'identity-faucet')) {
            noteTouchedAddr(low);
          }
          if (ucInfo && ucInfo.appKey !== 'identity-faucet' && (!bestUseCaseMatch || ucInfo.priority > bestUseCaseMatch.priority)) {
            bestUseCaseMatch = { ...ucInfo, addr: low };
            noteTouchedAddr(low);
          }
        }
      }
    }
    if (netPusdUnits !== 0 && canonPusd) {
      noteTouchedAddr(canonPusd);
    }

    // 3. Counterparty & appId fallback when only `canonicalPusdAddr` emitted logs
    let appKey = bestUseCaseMatch?.appKey || '';
    let sublabel = bestUseCaseMatch?.sublabel || '';

    if (!appKey || appKey === 'identity-faucet') {
      if (counterparties.has(faucetId)) {
        appKey = 'identity-faucet';
        sublabel = 'PaperUSD Universal Faucet';
      } else if (counterparties.has(merchantVaultId)) {
        appKey = 'commerce';
        sublabel = sublabel || 'Storefront Checkout';
      } else if (loc?.appId) {
        const fromAppId = normalizeAppIdToUseCaseKey(loc.appId, loc.contractLabel || loc.fnLabel);
        if (fromAppId !== 'identity-faucet' || !appKey) {
          appKey = fromAppId;
        }
      } else if (loc?.contractLabel || loc?.fnLabel) {
        appKey = normalizeAppIdToUseCaseKey('', `${loc.contractLabel || ''} ${loc.fnLabel || ''}`);
      }
    }
    if (!appKey || !USE_CASE_DEFS[appKey]) {
      appKey = 'identity-faucet';
    }

    // 4. Build crisp human-readable Action Title
    const effSel =
      loc?.innerSelector && loc.innerSelector !== '0x'
        ? loc.innerSelector
        : loc?.selector || '';
    const knownSelTitle = effSel ? KNOWN_SELECTOR_ACTIONS.get(effSel.toLowerCase()) : '';

    let actionTitle = '';
    if (loc?.fnLabel && !loc.fnLabel.startsWith('tx(0x') && loc.fnLabel !== 'execute' && loc.fnLabel !== 'call') {
      actionTitle =
        loc.contractLabel &&
        loc.contractLabel !== 'AutoCaptured' &&
        loc.contractLabel !== 'HFS Contract' &&
        loc.contractLabel !== 'Identity(You)' &&
        loc.contractLabel !== 'IdentityHoldings'
          ? `${loc.contractLabel} · ${loc.fnLabel}`
          : loc.fnLabel;
    } else if (knownSelTitle) {
      actionTitle = knownSelTitle;
    } else if (eventHints.length > 0) {
      actionTitle = eventHints[0];
    } else if (counterparties.has(faucetId) && netPusdUnits > 0) {
      actionTitle = 'Universal PaperUSD Faucet Credit';
    } else if (netPusdUnits > 0 && counterparties.has(escrowId)) {
      actionTitle = `${USE_CASE_DEFS[appKey].shortTitle} Settlement Payout`;
    } else if (netPusdUnits > 0) {
      actionTitle = `${USE_CASE_DEFS[appKey].shortTitle} Credit / Proceeds`;
    } else if (netPusdUnits < 0 && counterparties.has(escrowId)) {
      actionTitle = `${USE_CASE_DEFS[appKey].shortTitle} Order / Position Escrow`;
    } else if (netPusdUnits < 0) {
      actionTitle = `${USE_CASE_DEFS[appKey].shortTitle} Payment / Spend`;
    } else if (loc?.to === '(deploy)' || loc?.fnLabel === 'instantiate') {
      actionTitle = `Deployed ${loc?.contractLabel || 'HFS Smart Contract'}`;
    } else {
      actionTitle = `${USE_CASE_DEFS[appKey].shortTitle} On-Chain Transaction`;
    }

    // Format non-PUSD share/token deltas
    const shareBadges = [];
    for (const [ledAddr, deltaRaw] of assetDeltas.entries()) {
      if (!deltaRaw) continue;
      const meta = ledgerMetaByAddr.get(ledAddr);
      const sym = meta?.symbol || addrMap.get(ledAddr)?.sublabel?.split(' ')[0] || 'SHARES';
      const dec = meta?.decimals ?? 0;
      const val =
        dec > 0
          ? (Math.abs(deltaRaw) / 10 ** dec).toLocaleString('en-US', {
              minimumFractionDigits: Math.min(2, dec),
              maximumFractionDigits: dec,
            })
          : Math.abs(deltaRaw).toLocaleString('en-US');
      shareBadges.push({
        positive: deltaRaw > 0,
        text: `${deltaRaw > 0 ? '+' : '-'}${val} ${sym}`,
      });
    }

    const isCounterpartySettlement =
      !loc || (loc.from && myEoa && loc.from.toLowerCase() !== myEoa);

    const touchedAddrs = Array.from(touchedAddrsSet);
    unifiedItems.push({
      txHash,
      appKey,
      useCase: USE_CASE_DEFS[appKey],
      sublabel: sublabel || loc?.appTitle || '',
      actionTitle,
      blockNumber,
      txIndex,
      statusOk,
      pending,
      netPusdUnits,
      shareBadges,
      touchedAddrs,
      primaryHfsAddr: bestUseCaseMatch?.addr || touchedAddrs[0] || '',
      assetDeltaByAddr: Object.fromEntries(assetDeltas.entries()),
      isCounterpartySettlement,
      selector: effSel || '',
      nonce: loc?.nonce ?? null,
      timestamp: loc?.timestamp || '',
      createdAtMs: loc?.createdAtMs || 0,
    });
  }

  // Sort newest first: pending first -> blockNumber DESC -> txIndex DESC -> createdAtMs DESC
  unifiedItems.sort((a, b) => {
    if (a.pending !== b.pending) return a.pending ? -1 : 1;
    if (b.blockNumber !== a.blockNumber) return b.blockNumber - a.blockNumber;
    if (b.txIndex !== a.txIndex) return b.txIndex - a.txIndex;
    return (b.createdAtMs || 0) - (a.createdAtMs || 0);
  });

  // Group per Use Case / App
  const groupMap = new Map();
  let totalInflowUnits = 0;
  let totalOutflowUnits = 0;

  for (const item of unifiedItems) {
    if (item.netPusdUnits > 0) totalInflowUnits += item.netPusdUnits;
    else if (item.netPusdUnits < 0) totalOutflowUnits += Math.abs(item.netPusdUnits);

    let g = groupMap.get(item.appKey);
    if (!g) {
      g = {
        appKey: item.appKey,
        useCase: item.useCase,
        items: [],
        inflowUnits: 0,
        outflowUnits: 0,
        netUnits: 0,
        latestBlock: 0,
      };
      groupMap.set(item.appKey, g);
    }
    g.items.push(item);
    if (item.netPusdUnits > 0) g.inflowUnits += item.netPusdUnits;
    else if (item.netPusdUnits < 0) g.outflowUnits += Math.abs(item.netPusdUnits);
    g.netUnits += item.netPusdUnits;
    if (item.blockNumber > g.latestBlock) g.latestBlock = item.blockNumber;
  }

  const groups = Array.from(groupMap.values()).sort((a, b) => {
    if (b.latestBlock !== a.latestBlock) return b.latestBlock - a.latestBlock;
    return b.items.length - a.items.length;
  });

  const fiatItems = unifiedItems.filter((it) => it.netPusdUnits !== 0 || it.pending);
  const fiatAppKeys = new Set(fiatItems.map((it) => it.appKey));

  return {
    items: unifiedItems,
    fiatItems,
    groups,
    addrMetaByAddr: Object.fromEntries(addrMap.entries()),
    totalCount: unifiedItems.length,
    fiatCount: fiatItems.length,
    nonFiatCount: Math.max(0, unifiedItems.length - fiatItems.length),
    activeUseCaseCount: groups.length,
    fiatUseCaseCount: fiatAppKeys.size,
    totalInflowUnits,
    totalOutflowUnits,
    lowestScannedBlock: scanState.lowestScannedBlock || 1,
    highestScannedBlock: scanState.highestScannedBlock || 0,
  };
}

export function renderSingleDecodedTxRowHtml(tx, { showRawTechDetails = false } = {}) {
  const pusdBadge =
    tx.netPusdUnits !== 0
      ? `<span style="padding:0.12rem 0.48rem;border-radius:999px;background:${
          tx.netPusdUnits > 0 ? 'rgba(16,185,129,0.2)' : 'rgba(245,158,11,0.18)'
        };border:1px solid ${
          tx.netPusdUnits > 0 ? 'rgba(52,211,153,0.48)' : 'rgba(251,191,36,0.45)'
        };color:${
          tx.netPusdUnits > 0 ? '#6ee7b7' : '#fde68a'
        };font-family:monospace;font-size:0.68rem;font-weight:800;">
          ${esc(formatSignedPusd4(tx.netPusdUnits))}
        </span>`
      : '';

  const sharePills = (tx.shareBadges || [])
    .map(
      (sb) =>
        `<span style="padding:0.12rem 0.46rem;border-radius:999px;background:rgba(56,189,248,0.16);border:1px solid rgba(56,189,248,0.42);color:#bae6fd;font-family:monospace;font-size:0.67rem;font-weight:700;">${esc(sb.text)}</span>`
    )
    .join('');

  const statusBadge = tx.pending
    ? `<span style="color:#fde68a;font-family:monospace;font-size:0.67rem;">⏳ Pending Block…</span>`
    : tx.statusOk
      ? `<span style="color:#94a3b8;font-family:monospace;font-size:0.67rem;">✓ Blk #${tx.blockNumber}</span>`
      : `<span style="color:#fda4af;font-family:monospace;font-size:0.67rem;">⚠ Reverted Blk #${tx.blockNumber}</span>`;

  return `
    <div style="padding:0.46rem 0.65rem;border-bottom:1px solid rgba(148,163,184,0.1);display:flex;flex-direction:column;gap:0.24rem;">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:0.45rem;flex-wrap:wrap;">
        <div style="display:flex;align-items:center;gap:0.4rem;flex-wrap:wrap;">
          <strong style="font-size:0.75rem;color:${tx.statusOk ? '#f1f5f9' : '#fda4af'};">${esc(tx.actionTitle)}</strong>
          ${
            tx.sublabel && !tx.actionTitle.includes(tx.sublabel)
              ? `<span style="font-size:0.65rem;color:#94a3b8;font-family:monospace;">• ${esc(tx.sublabel)}</span>`
              : ''
          }
          ${
            tx.isCounterpartySettlement
              ? `<span style="padding:0.06rem 0.38rem;border-radius:999px;background:rgba(168,85,247,0.18);border:1px solid rgba(192,132,252,0.38);color:#e9d5ff;font-family:monospace;font-size:0.61rem;">Auto-Settlement</span>`
              : ''
          }
        </div>
        <div style="display:flex;align-items:center;gap:0.35rem;flex-wrap:wrap;">
          ${pusdBadge}
          ${sharePills}
          ${statusBadge}
        </div>
      </div>

      <div style="display:flex;justify-content:space-between;align-items:center;gap:0.45rem;flex-wrap:wrap;font-family:monospace;font-size:0.66rem;color:#94a3b8;">
        <div>
          tx: <code style="color:#7dd3fc;">${shortHex(tx.txHash, 10, 8)}</code>
          ${
            showRawTechDetails
              ? `${tx.selector ? ` • sel <code>${esc(tx.selector)}</code>` : ''}${tx.nonce !== null ? ` • nonce #${tx.nonce}` : ''}`
              : ''
          }
        </div>
        <div style="display:inline-flex;align-items:center;gap:0.3rem;">
          <button type="button" class="slx-mini-btn" data-copy="${esc(tx.txHash)}" style="padding:0.12rem 0.4rem;font-size:0.63rem;">Copy</button>
          <a href="/explorer.html?tx=${encodeURIComponent(tx.txHash)}" class="slx-mini-btn sky" data-verify-tx="${esc(tx.txHash)}" style="padding:0.12rem 0.44rem;font-size:0.63rem;text-decoration:none;">🔍 Verify ↗</a>
        </div>
      </div>
    </div>
  `;
}

export function renderTxHistoryByUseCaseHtml({
  txSummary,
  selectedAppFilter = 'all',
  fiatOnly = true,
  showRawTechDetails = false,
  loading = false,
} = {}) {
  const allItems = txSummary?.items || [];
  const rawGroups = txSummary?.groups || [];
  const nonFiatCount =
    txSummary?.nonFiatCount ??
    allItems.filter((it) => it.netPusdUnits === 0 && !it.pending).length;

  const groups = fiatOnly
    ? rawGroups
        .map((g) => {
          const fItems = g.items.filter((it) => it.netPusdUnits !== 0 || it.pending);
          return fItems.length ? { ...g, items: fItems } : null;
        })
        .filter(Boolean)
    : rawGroups;

  const items = fiatOnly
    ? allItems.filter((it) => it.netPusdUnits !== 0 || it.pending)
    : allItems;

  const activeFilter =
    selectedAppFilter !== 'all' && groups.some((g) => g.appKey === selectedAppFilter)
      ? selectedAppFilter
      : 'all';

  const visibleGroups =
    activeFilter === 'all' ? groups : groups.filter((g) => g.appKey === activeFilter);

  return `
    <div class="slx-panel-box" style="border-color:rgba(168,85,247,0.42);">
      <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:0.55rem;flex-wrap:wrap;">
        <div>
          <strong style="color:#e9d5ff;font-size:0.84rem;">💵 PaperUSD (<code>PUSD</code>) Fiat Transaction History by Use Case (${items.length})</strong>
          <div style="font-size:0.7rem;color:#94a3b8;margin-top:2px;">
            Fiat cashflow ledger of <code>PUSD</code> faucet credits, Storefront DvP checkouts, protocol escrow locks/releases, and settled payouts. For full non-fiat Orders, Fulfilments, Subscriptions &amp; Redemptions across all DEXes or all soccer matches, open each app's Blotter below.
          </div>
        </div>
        <div style="display:flex;align-items:center;gap:0.55rem;flex-wrap:wrap;">
          ${
            (txSummary?.lowestScannedBlock || 1) > 1
              ? `<button type="button" class="slx-mini-btn" id="slxBtnScanOlderTxBlocks" ${loading ? 'disabled' : ''} title="Scan earlier Subnet 1 block history">
                   ⏪ Load Blocks &lt; #${txSummary.lowestScannedBlock}
                 </button>`
              : ''
          }
          <label style="font-size:0.68rem;color:#cbd5e1;display:inline-flex;align-items:center;gap:4px;cursor:pointer;user-select:none;">
            <input type="checkbox" id="slxTxIncludeNonFiatChk" ${!fiatOnly ? 'checked' : ''} />
            Include non-fiat (0 PUSD) calls${nonFiatCount > 0 ? ` (${nonFiatCount})` : ''}
          </label>
          <label style="font-size:0.68rem;color:#94a3b8;display:inline-flex;align-items:center;gap:4px;cursor:pointer;user-select:none;">
            <input type="checkbox" id="slxTxShowRawChk" ${showRawTechDetails ? 'checked' : ''} />
            Show ABI selectors &amp; nonces
          </label>
        </div>
      </div>

      ${
        items.length > 0
          ? `
        <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:0.42rem;margin-top:0.5rem;">
          <div style="padding:0.42rem 0.58rem;border-radius:0.48rem;background:rgba(15,23,42,0.68);border:1px solid rgba(148,163,184,0.22);">
            <div style="font-size:0.63rem;color:#94a3b8;font-family:monospace;">${fiatOnly ? 'FIAT-ACTIVE USE CASES' : 'ACTIVE USE CASES'}</div>
            <div style="font-size:0.88rem;font-weight:800;color:#f8fafc;font-family:monospace;margin-top:1px;">${groups.length} App${groups.length === 1 ? '' : 's'} • ${items.length} ${fiatOnly ? 'Fiat ' : ''}Tx${items.length === 1 ? '' : 's'}</div>
          </div>
          <div style="padding:0.42rem 0.58rem;border-radius:0.48rem;background:rgba(16,185,129,0.1);border:1px solid rgba(52,211,153,0.3);">
            <div style="font-size:0.63rem;color:#6ee7b7;font-family:monospace;">GROSS PUSD CREDITS / PAYOUTS</div>
            <div style="font-size:0.88rem;font-weight:800;color:#6ee7b7;font-family:monospace;margin-top:1px;">${esc(formatSignedPusd4(txSummary.totalInflowUnits || 0))}</div>
          </div>
          <div style="padding:0.42rem 0.58rem;border-radius:0.48rem;background:rgba(245,158,11,0.1);border:1px solid rgba(251,191,36,0.3);">
            <div style="font-size:0.63rem;color:#fde68a;font-family:monospace;">GROSS PUSD SPENT / ESCROWED</div>
            <div style="font-size:0.88rem;font-weight:800;color:#fde68a;font-family:monospace;margin-top:1px;">${txSummary.totalOutflowUnits > 0 ? esc(formatSignedPusd4(-txSummary.totalOutflowUnits)) : '0.00 PUSD'}</div>
          </div>
        </div>

        <div style="display:flex;gap:0.35rem;flex-wrap:wrap;margin-top:0.55rem;">
          <button type="button" class="slx-mini-btn ${activeFilter === 'all' ? 'sky' : ''}" data-tx-app-filter="all">
            🗂️ All Use Cases (${items.length})
          </button>
          ${groups
            .map(
              (g) => `
            <button type="button" class="slx-mini-btn ${activeFilter === g.appKey ? 'sky' : ''}" data-tx-app-filter="${esc(g.appKey)}">
              ${g.useCase.icon} ${esc(g.useCase.shortTitle)} (${g.items.length})
            </button>
          `
            )
            .join('')}
        </div>
      `
          : ''
      }

      <div style="display:flex;flex-direction:column;gap:0.42rem;margin-top:0.5rem;padding:0.45rem 0.6rem;border-radius:0.5rem;background:rgba(14,165,233,0.08);border:1px solid rgba(56,189,248,0.28);">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:0.45rem;flex-wrap:wrap;">
          <span style="font-size:0.69rem;color:#bae6fd;font-family:monospace;">
            📊 <strong>Full Cross-Market / Cross-Match Domain Blotters</strong> (Orders • Fulfilments • Subscriptions • Redemptions):
          </span>
          <div style="display:flex;gap:0.32rem;flex-wrap:wrap;">
            <a href="/dex.html#blotter" class="slx-mini-btn sky" style="text-decoration:none;font-size:0.64rem;padding:0.13rem 0.44rem;">📈 All 16 DEXes Blotter ↗</a>
            <a href="/lexi-world-cup.html#blotter" class="slx-mini-btn" style="text-decoration:none;font-size:0.64rem;padding:0.13rem 0.44rem;">⚽ All Soccer Matches Blotter ↗</a>
            <a href="/weather-insurance.html#blotter" class="slx-mini-btn" style="text-decoration:none;font-size:0.64rem;padding:0.13rem 0.44rem;">⛈️ WeatherShield Blotter ↗</a>
          </div>
        </div>
      </div>

      <div style="display:flex;flex-direction:column;gap:0.6rem;margin-top:0.55rem;">
        ${
          !items.length
            ? `<div style="padding:0.65rem;border-radius:0.5rem;background:rgba(15,23,42,0.5);border:1px dashed rgba(148,163,184,0.28);color:#94a3b8;font-size:0.74rem;">
                ${
                  loading
                    ? '⏳ Scanning Subnet 1 on-chain receipts &amp; PaperUSD cashflows for your Identity HFS…'
                    : fiatOnly && nonFiatCount > 0
                      ? `0 Fiat (<code>PUSD</code>) cashflow transactions found (${nonFiatCount} non-fiat contract call${nonFiatCount === 1 ? '' : 's'} hidden — check <strong>Include non-fiat (0 PUSD) calls</strong> above or open an app Blotter).`
                      : 'No Fiat (PUSD) transactions recorded yet for this Identity on Subnet 1. Claim PaperUSD from the Faucet or transact in any SuperLexicon app to see per-app fiat history here.'
                }
               </div>`
            : visibleGroups
                .map((g) => {
                  const netColor =
                    g.netUnits > 0 ? '#6ee7b7' : g.netUnits < 0 ? '#fcd34d' : '#94a3b8';
                  const blotterLnk = USE_CASE_BLOTTER_LINKS[g.appKey] || null;
                  return `
              <div style="border-radius:0.58rem;border:1px solid ${g.useCase.border};background:rgba(15,23,42,0.62);overflow:hidden;">
                <div style="padding:0.48rem 0.65rem;background:${g.useCase.bg};border-bottom:1px solid rgba(148,163,184,0.16);display:flex;justify-content:space-between;align-items:center;gap:0.5rem;flex-wrap:wrap;">
                  <div style="display:flex;align-items:center;gap:0.45rem;flex-wrap:wrap;">
                    <span style="font-size:1rem;">${g.useCase.icon}</span>
                    <strong style="font-size:0.81rem;color:#f8fafc;">${esc(g.useCase.title)}</strong>
                    <span style="padding:0.1rem 0.44rem;border-radius:999px;background:rgba(15,23,42,0.65);border:1px solid rgba(148,163,184,0.3);color:#cbd5e1;font-family:monospace;font-size:0.65rem;font-weight:700;">
                      ${g.items.length} ${fiatOnly ? 'Fiat ' : ''}Tx${g.items.length === 1 ? '' : 's'}
                    </span>
                    ${
                      g.inflowUnits > 0 || g.outflowUnits > 0
                        ? `<span style="padding:0.1rem 0.46rem;border-radius:999px;background:rgba(15,23,42,0.72);border:1px solid rgba(148,163,184,0.28);color:${netColor};font-family:monospace;font-size:0.66rem;font-weight:700;">
                             Net: ${esc(formatSignedPusd4(g.netUnits))}
                           </span>`
                        : ''
                    }
                  </div>
                  <div style="display:flex;gap:0.32rem;align-items:center;flex-wrap:wrap;">
                    ${
                      blotterLnk
                        ? `<a href="${esc(blotterLnk.href)}" class="slx-mini-btn sky" style="text-decoration:none;font-size:0.65rem;padding:0.16rem 0.46rem;">${esc(blotterLnk.label)}</a>`
                        : ''
                    }
                    <a href="${esc(g.useCase.appHref)}" class="slx-mini-btn" style="text-decoration:none;font-size:0.66rem;padding:0.16rem 0.48rem;">
                      ${g.useCase.icon} Open ${esc(g.useCase.shortTitle)} ↗
                    </a>
                  </div>
                </div>

                <div style="display:flex;flex-direction:column;divide-y:1px solid rgba(148,163,184,0.12);max-height:280px;overflow-y:auto;">
                  ${g.items
                    .map((tx) => {
                      const pusdBadge =
                        tx.netPusdUnits !== 0
                          ? `<span style="padding:0.12rem 0.48rem;border-radius:999px;background:${
                              tx.netPusdUnits > 0
                                ? 'rgba(16,185,129,0.2)'
                                : 'rgba(245,158,11,0.18)'
                            };border:1px solid ${
                              tx.netPusdUnits > 0
                                ? 'rgba(52,211,153,0.48)'
                                : 'rgba(251,191,36,0.45)'
                            };color:${
                              tx.netPusdUnits > 0 ? '#6ee7b7' : '#fde68a'
                            };font-family:monospace;font-size:0.68rem;font-weight:800;">
                              ${esc(formatSignedPusd4(tx.netPusdUnits))}
                            </span>`
                          : '';

                      const sharePills = (tx.shareBadges || [])
                        .map(
                          (sb) =>
                            `<span style="padding:0.12rem 0.46rem;border-radius:999px;background:rgba(56,189,248,0.16);border:1px solid rgba(56,189,248,0.42);color:#bae6fd;font-family:monospace;font-size:0.67rem;font-weight:700;">${esc(sb.text)}</span>`
                        )
                        .join('');

                      const statusBadge = tx.pending
                        ? `<span style="color:#fde68a;font-family:monospace;font-size:0.67rem;">⏳ Pending Block…</span>`
                        : tx.statusOk
                          ? `<span style="color:#94a3b8;font-family:monospace;font-size:0.67rem;">✓ Blk #${tx.blockNumber}</span>`
                          : `<span style="color:#fda4af;font-family:monospace;font-size:0.67rem;">⚠ Reverted Blk #${tx.blockNumber}</span>`;

                      return `
                        <div style="padding:0.44rem 0.65rem;border-bottom:1px solid rgba(148,163,184,0.1);display:flex;flex-direction:column;gap:0.24rem;">
                          <div style="display:flex;justify-content:space-between;align-items:center;gap:0.45rem;flex-wrap:wrap;">
                            <div style="display:flex;align-items:center;gap:0.4rem;flex-wrap:wrap;">
                              <strong style="font-size:0.75rem;color:${tx.statusOk ? '#f1f5f9' : '#fda4af'};">${esc(tx.actionTitle)}</strong>
                              ${
                                tx.sublabel && !tx.actionTitle.includes(tx.sublabel)
                                  ? `<span style="font-size:0.65rem;color:#94a3b8;font-family:monospace;">• ${esc(tx.sublabel)}</span>`
                                  : ''
                              }
                              ${
                                tx.isCounterpartySettlement
                                  ? `<span style="padding:0.06rem 0.38rem;border-radius:999px;background:rgba(168,85,247,0.18);border:1px solid rgba(192,132,252,0.38);color:#e9d5ff;font-family:monospace;font-size:0.61rem;">Auto-Settlement</span>`
                                  : ''
                              }
                            </div>
                            <div style="display:flex;align-items:center;gap:0.35rem;flex-wrap:wrap;">
                              ${pusdBadge}
                              ${sharePills}
                              ${statusBadge}
                            </div>
                          </div>

                          <div style="display:flex;justify-content:space-between;align-items:center;gap:0.45rem;flex-wrap:wrap;font-family:monospace;font-size:0.66rem;color:#94a3b8;">
                            <div>
                              tx: <code style="color:#7dd3fc;">${shortHex(tx.txHash, 10, 8)}</code>
                              ${
                                showRawTechDetails
                                  ? `${tx.selector ? ` • sel <code>${esc(tx.selector)}</code>` : ''}${tx.nonce !== null ? ` • nonce #${tx.nonce}` : ''}`
                                  : ''
                              }
                            </div>
                            <div style="display:inline-flex;align-items:center;gap:0.3rem;">
                              <button type="button" class="slx-mini-btn" data-copy="${esc(tx.txHash)}" style="padding:0.12rem 0.4rem;font-size:0.63rem;">Copy</button>
                              <a href="/explorer.html?tx=${encodeURIComponent(tx.txHash)}" class="slx-mini-btn sky" data-verify-tx="${esc(tx.txHash)}" style="padding:0.12rem 0.44rem;font-size:0.63rem;text-decoration:none;">🔍 Verify ↗</a>
                            </div>
                          </div>
                        </div>
                      `;
                    })
                    .join('')}
                </div>
              </div>
            `;
                })
                .join('')
        }
      </div>
    </div>
  `;
}
