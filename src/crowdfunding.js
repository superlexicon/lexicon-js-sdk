/**
 * @superlexicon/sdk/crowdfunding
 *
 * Client, Binary Wire Codec & Multi-Company Launchpad Helpers for Board-Resolution-Activated
 * Pre-Order Crowdfunding & Stretch-Goal Corporate Growth Budget HFS (`crowdfunding.wasm`, HPS #26),
 * linked directly to `AccountingLedger` -> `CorporateCharter` -> `Authorization` (`BOARD_RESOLUTION`).
 */

import {
  hexToBytes,
  bytesToHex,
  utf8ToBytes,
  bytesToUtf8,
  concatBytes,
  keccak256Bytes,
  keccak256Hex,
  computeAddress,
  signOrderedLexiconTx,
} from './crypto.js';
import {
  ZERO_ADDR,
  ZERO_BYTES32,
  u64BEBytes,
  readU64BE,
  encodeAbi,
  decodeUintWord,
  decodeAddrWord,
  decodeAbiStringHex,
} from './abi.js';
import {
  slxNodeRpc,
  getDefaultNodeWsUrl,
  SlxHfsCache,
} from './rpc.js';
import { slxWaitForReceipt } from './events.js';
import {
  fetchRegisteredHfsByType,
  HfsRegistryAbi,
} from './identity.js';

export const HFS_TYPE_CROWDFUNDING = 'CROWDFUNDING';
export const ACTION_LAUNCH_CROWDFUNDING = keccak256Hex(utf8ToBytes('LAUNCH_CROWDFUNDING'));
export const POLICY_BOARD_RESOLUTION_ID = keccak256Hex(utf8ToBytes('BOARD_RESOLUTION'));

export const CROWDFUNDING_MODE = Object.freeze({
  SINGLE_HARD_CAP: 1,
  SINGLE_ALL_OR_NOTHING: 2,
  MULTI_TIER_GROWTH_BUDGET: 3,
});

export const CROWDFUNDING_MODE_META = Object.freeze({
  1: {
    key: 'SINGLE_HARD_CAP',
    shortLabel: 'All-or-Nothing · Hard Cap',
    badge: 'Hard Cap',
    notice:
      'All-or-nothing with strict hard cap. Backers are refunded 100% ($0 charged on holds) if the funding goal is not reached by the deadline block, and pledges stop automatically at 100% capacity.',
  },
  2: {
    key: 'SINGLE_ALL_OR_NOTHING',
    shortLabel: 'All-or-Nothing',
    badge: 'All-or-Nothing',
    notice:
      'All or nothing. This project will only be funded if it reaches its goal before the deadline block; otherwise $0 is charged on holds and 100% of escrowed PUSD is refundable.',
  },
  3: {
    key: 'MULTI_TIER_GROWTH_BUDGET',
    shortLabel: 'All-or-Nothing + Stretch Goals',
    badge: 'Stretch Goals + IFRS',
    notice:
      'All or nothing + ring-fenced stretch milestones. Reaching the base goal funds manufacturing; crossing higher milestones unlocks governed IAS/IFRS corporate budget lines.',
  },
});

export const CROWDFUNDING_STATE = Object.freeze({
  UNINITIALIZED: 0,
  PENDING_BOARD_RESOLUTION: 1,
  LIVE: 2,
  SETTLED_SUCCEEDED: 3,
  FAILED_REFUNDABLE: 4,
  // Backwards-compatible aliases
  ACTIVE: 2,
  SUCCEEDED: 3,
});

export const CROWDFUNDING_STATE_META = Object.freeze({
  0: { label: 'Draft', tone: 'muted' },
  1: { label: 'Awaiting Board Resolution', tone: 'warn' },
  2: { label: 'Live Now', tone: 'live' },
  3: { label: 'Funded & Settled', tone: 'funded' },
  4: { label: 'Ended · 100% Refundable', tone: 'failed' },
});

export const PLEDGE_STATUS = Object.freeze({
  NONE: 0,
  ESCROWED_ONCHAIN: 1,
  PREAUTH_HOLD_ORACLE: 2,
  FINALIZED_CAPTURED: 3,
  REFUNDED_OR_VOIDED: 4,
});

export const PLEDGE_RAIL = Object.freeze({
  ONCHAIN_ESCROW: 1,
  ORACLE_PREAUTH_HOLD: 2,
});

export const ERR_ALREADY_CHARGED_NO_USER_CANCEL = -43;

export const GROWTH_BUDGET_CATEGORY = Object.freeze({
  BASE_MANUFACTURING_MOQ: 1,
  RND_ENGINEERING: 2,
  CAPEX_EQUIPMENT: 3,
  CERTIFICATION_COMPLIANCE: 4,
  GROWTH_DISTRIBUTION: 5,
});

export const GROWTH_BUDGET_CATEGORY_META = Object.freeze({
  1: { code: '1200-MOQ', ifrsAccount: '1200 Inventory (IAS 2)', label: 'Base Manufacturing & Tooling MOQ' },
  2: { code: '6400-RND', ifrsAccount: '6400 R&D Expense (IAS 38)', label: 'R&D Engineering & Prototyping' },
  3: { code: '1500-CAPEX', ifrsAccount: '1500 PPE Machinery (IAS 16)', label: 'Production Line & Test Equipment' },
  4: { code: '6400-CERT', ifrsAccount: '6400 G&A Compliance (IAS 1)', label: 'Safety & Regulatory Certifications' },
  5: { code: '6400-GROWTH', ifrsAccount: '6400 S&M Growth (IAS 1)', label: 'Global Fulfillment & Channel Expansion' },
});

function padUtf8Fixed32(str) {
  const out = new Uint8Array(32);
  const raw = utf8ToBytes(String(str || ''));
  out.set(raw.subarray(0, 32), 0);
  return out;
}

function trimFixedUtf8(bytes) {
  let end = bytes.length;
  while (end > 0 && bytes[end - 1] === 0) end--;
  return bytesToUtf8(bytes.subarray(0, end));
}

function resolveAmount(primary, legacyMicros) {
  if (primary !== undefined && primary !== null) return Math.round(Number(primary));
  if (legacyMicros !== undefined && legacyMicros !== null) return Math.round(Number(legacyMicros));
  return 0;
}

/**
 * Pack a list of Reward SKU definitions (`64 bytes` each) for `Crowdfunding.proposeCampaign(...)`.
 */
export function packCrowdfundingRewardSkus(skus = []) {
  const chunks = skus.map((s, idx) => {
    const out = new Uint8Array(64);
    const price = Math.max(1, resolveAmount(s.unitPrice ?? s.unitPriceUsd, s.unitPriceMicros));
    out.set(u64BEBytes(Number(s.skuCode || idx + 1)), 0);
    out.set(u64BEBytes(price), 8);
    out.set(u64BEBytes(Math.max(1, Number(s.maxUnits || 500))), 16);
    out.set(u64BEBytes(Number(s.voucherTierBps || 0)), 24);
    out.set(padUtf8Fixed32(s.name || `Reward Tier ${idx + 1}`), 32);
    return out;
  });
  return chunks.length ? concatBytes(...chunks) : new Uint8Array(0);
}

/**
 * Pack a list of ascending Corporate Growth Budget Tiers (`88 bytes` each) for `Crowdfunding.proposeCampaign(...)`.
 */
export function packCrowdfundingBudgetTiers(tiers = []) {
  const chunks = tiers.map((t, idx) => {
    const out = new Uint8Array(88);
    const threshold = resolveAmount(t.threshold ?? t.thresholdUsd, t.thresholdMicros);
    const alloc = resolveAmount(t.budgetAllocation ?? t.budgetAllocationUsd, t.budgetAllocationMicros);
    out.set(u64BEBytes(threshold), 0);
    out.set(u64BEBytes(alloc), 8);
    out.set(u64BEBytes(Number(t.ifrsCategory || 1)), 16);
    const codeBytes = t.lineItemCodeHex
      ? hexToBytes(t.lineItemCodeHex)
      : keccak256Bytes(utf8ToBytes(`BUDGET_TIER_${idx}_${t.title || ''}`));
    out.set(codeBytes.subarray(0, 32), 24);
    out.set(padUtf8Fixed32(t.title || `Stretch Tier ${idx + 1}`), 56);
    return out;
  });
  return chunks.length ? concatBytes(...chunks) : new Uint8Array(0);
}

export const CrowdfundingAbi = Object.freeze({
  proposeCampaign({
    accountingLedger = ZERO_ADDR,
    escrowIdentity = ZERO_ADDR,
    rewardVoucherHfs = ZERO_ADDR,
    bankingOracle = ZERO_ADDR,
    campaignMode = CROWDFUNDING_MODE.MULTI_TIER_GROWTH_BUDGET,
    baseTarget = undefined,
    baseTargetMicros = undefined,
    durationBlocks = 14_400,
    title = 'Series A Product Launch',
    rewardSkus = [],
    budgetTiers = [],
  }) {
    const targetAmt = resolveAmount(baseTarget, baseTargetMicros) || 100_000;
    const titleBytes = padUtf8Fixed32(title);
    const skusBytes = packCrowdfundingRewardSkus(rewardSkus);
    const tiersBytes = packCrowdfundingBudgetTiers(budgetTiers);
    return encodeAbi(
      'proposeCampaign(address,address,address,address,uint64,uint64,uint64,bytes,bytes,bytes)',
      [
        ['address', accountingLedger],
        ['address', escrowIdentity],
        ['address', rewardVoucherHfs],
        ['address', bankingOracle],
        ['uint64', campaignMode],
        ['uint64', targetAmt],
        ['uint64', durationBlocks],
        ['bytes', titleBytes],
        ['bytes', skusBytes],
        ['bytes', tiersBytes],
      ]
    );
  },

  initialize(opts) {
    return this.proposeCampaign(opts);
  },

  bindBoardResolution(authObjAddr) {
    return encodeAbi('bindBoardResolution(address)', [['address', authObjAddr]]);
  },

  activateCampaign(authObjAddr) {
    return encodeAbi('activateCampaign(address)', [['address', authObjAddr]]);
  },

  hashActivateCampaign() {
    return encodeAbi('hashActivateCampaign()', []);
  },

  specHash() {
    return encodeAbi('specHash()', []);
  },

  accountingLedger() {
    return encodeAbi('accountingLedger()', []);
  },

  associatedCharter() {
    return encodeAbi('associatedCharter()', []);
  },

  boardResolutionAuth() {
    return encodeAbi('boardResolutionAuth()', []);
  },

  escrowIdentity() {
    return encodeAbi('escrowIdentity()', []);
  },

  state() {
    return encodeAbi('state()', []);
  },

  pledgeOnChain({ skuIndex = 0, quantity = 1, voucherCommitment = ZERO_BYTES32 }) {
    return encodeAbi('pledgeOnChain(uint64,uint64,bytes32)', [
      ['uint64', skuIndex],
      ['uint64', quantity],
      ['bytes32', voucherCommitment],
    ]);
  },

  recordOraclePreorderHold({
    paymentRefHash,
    skuIndex = 0,
    quantity = 1,
    voucherCommitment = ZERO_BYTES32,
  }) {
    return encodeAbi('recordOraclePreorderHold(bytes32,uint64,uint64,bytes32)', [
      ['bytes32', paymentRefHash],
      ['uint64', skuIndex],
      ['uint64', quantity],
      ['bytes32', voucherCommitment],
    ]);
  },

  recordOraclePreorderHoldForBacker({
    backer = ZERO_ADDR,
    paymentRefHash,
    skuIndex = 0,
    quantity = 1,
    voucherCommitment = ZERO_BYTES32,
  }) {
    return encodeAbi('recordOraclePreorderHoldForBacker(address,bytes32,uint64,uint64,bytes32)', [
      ['address', backer],
      ['bytes32', paymentRefHash],
      ['uint64', skuIndex],
      ['uint64', quantity],
      ['bytes32', voucherCommitment],
    ]);
  },

  cancelPreorderAuthorization(pledgeId) {
    return encodeAbi('cancelPreorderAuthorization(uint64)', [['uint64', pledgeId]]);
  },

  confirmOracleHoldCaptured(pledgeId) {
    return encodeAbi('confirmOracleHoldCaptured(uint64)', [['uint64', pledgeId]]);
  },

  grantDiscretionaryRefund(pledgeId) {
    return encodeAbi('grantDiscretionaryRefund(uint64)', [['uint64', pledgeId]]);
  },

  finalizeCampaign() {
    return encodeAbi('finalizeCampaign()', []);
  },

  claimFullRefund(pledgeId) {
    return encodeAbi('claimFullRefund(uint64)', [['uint64', pledgeId]]);
  },

  issueBackerVoucher(pledgeId) {
    return encodeAbi('issueBackerVoucher(uint64)', [['uint64', pledgeId]]);
  },

  disburseUnlockedBudgetLine({
    tierIndex = 0,
    vendorIdentity = ZERO_ADDR,
    amount = undefined,
    amountMicros = undefined,
    expenseRefHash = ZERO_BYTES32,
    authHps = ZERO_ADDR,
  }) {
    const amt = resolveAmount(amount, amountMicros);
    return encodeAbi(
      'disburseUnlockedBudgetLine(uint64,address,uint64,bytes32,address)',
      [
        ['uint64', tierIndex],
        ['address', vendorIdentity],
        ['uint64', amt],
        ['bytes32', expenseRefHash],
        ['address', authHps],
      ]
    );
  },

  hashDisburseBudgetLine({
    tierIndex = 0,
    vendorIdentity = ZERO_ADDR,
    amount = 0,
    expenseRefHash = ZERO_BYTES32,
  }) {
    return encodeAbi('hashDisburseBudgetLine(uint64,address,uint64,bytes32)', [
      ['uint64', tierIndex],
      ['address', vendorIdentity],
      ['uint64', amount],
      ['bytes32', expenseRefHash],
    ]);
  },

  getCampaignSummary() {
    return encodeAbi('getCampaignSummary()', []);
  },

  getBudgetTiers() {
    return encodeAbi('getBudgetTiers()', []);
  },

  getRewardSkus() {
    return encodeAbi('getRewardSkus()', []);
  },

  getPledge(pledgeId) {
    return encodeAbi('getPledge(uint64)', [['uint64', pledgeId]]);
  },
});

export const AccountingCrowdfundingAbi = Object.freeze({
  hashActivateCrowdfundingCampaign(crowdfundingHps, specHash) {
    return encodeAbi('hashActivateCrowdfundingCampaign(address,bytes32)', [
      ['address', crowdfundingHps],
      ['bytes32', specHash],
    ]);
  },
  activateCrowdfundingCampaign(crowdfundingHps, authObj) {
    return encodeAbi('activateCrowdfundingCampaign(address,address)', [
      ['address', crowdfundingHps],
      ['address', authObj],
    ]);
  },
  crowdfundingCampaignCount() {
    return encodeAbi('crowdfundingCampaignCount()', []);
  },
  getCrowdfundingCampaign(index) {
    return encodeAbi('getCrowdfundingCampaign(uint64)', [['uint64', index]]);
  },
  isRatifiedCrowdfundingCampaign(crowdfundingHps) {
    return encodeAbi('isRatifiedCrowdfundingCampaign(address)', [['address', crowdfundingHps]]);
  },
});

/**
 * Decode the 320-byte `getCampaignSummary()` frame returned by `crowdfunding.wasm`.
 */
export function decodeCampaignSummaryHex(hexStr) {
  const b = hexToBytes(hexStr);
  if (b.length < 320) throw new Error(`Expected 320-byte campaign summary, got ${b.length}`);
  const baseTarget = readU64BE(b, 16);
  const totalCommitted = readU64BE(b, 48);
  return {
    state: readU64BE(b, 0),
    mode: readU64BE(b, 8),
    baseTarget,
    baseTargetUsd: baseTarget,
    durationBlocks: readU64BE(b, 24),
    activatedAtBlock: readU64BE(b, 32),
    deadlineBlock: readU64BE(b, 40),
    totalCommitted,
    totalCommittedUsd: totalCommitted,
    progressPct: baseTarget > 0 ? (totalCommitted / baseTarget) * 100 : 0,
    totalEscrowedOnChain: readU64BE(b, 56),
    totalPreauthOracle: readU64BE(b, 64),
    totalCapturedOracle: readU64BE(b, 72),
    totalRefunded: readU64BE(b, 80),
    totalBudgetUnlocked: readU64BE(b, 88),
    totalBudgetSpent: readU64BE(b, 96),
    pledgeCount: readU64BE(b, 104),
    skuCount: readU64BE(b, 112),
    tierCount: readU64BE(b, 120),
    unlockedTierCount: readU64BE(b, 128),
    title: trimFixedUtf8(b.subarray(136, 168)),
    accountingLedger: bytesToHex(b.subarray(168, 188), true).toLowerCase(),
    corporateCharter: bytesToHex(b.subarray(188, 208), true).toLowerCase(),
    boardResolutionAuth: bytesToHex(b.subarray(208, 228), true).toLowerCase(),
    escrowIdentity: bytesToHex(b.subarray(228, 248), true).toLowerCase(),
    specHash: bytesToHex(b.subarray(248, 280), true).toLowerCase(),
    activateActionHash: bytesToHex(b.subarray(280, 312), true).toLowerCase(),
    sweptToTreasury: readU64BE(b, 312) === 1,
  };
}

/**
 * Decode `N * 112` bytes returned by `getBudgetTiers()`.
 */
export function decodeBudgetTiersHex(hexStr) {
  const b = hexToBytes(hexStr);
  const count = Math.floor(b.length / 112);
  const out = [];
  for (let i = 0; i < count; i++) {
    const off = i * 112;
    const threshold = readU64BE(b, off);
    const budgetAllocation = readU64BE(b, off + 8);
    const spent = readU64BE(b, off + 16);
    const ifrsCategory = readU64BE(b, off + 24);
    const unlocked = readU64BE(b, off + 32) === 1;
    out.push({
      tierIndex: i,
      threshold,
      thresholdUsd: threshold,
      budgetAllocation,
      budgetAllocationUsd: budgetAllocation,
      spent,
      spentUsd: spent,
      ifrsCategory,
      ifrsMeta: GROWTH_BUDGET_CATEGORY_META[ifrsCategory] || GROWTH_BUDGET_CATEGORY_META[1],
      unlocked,
      unlockedAtBlock: readU64BE(b, off + 40),
      lineItemCodeHex: bytesToHex(b.subarray(off + 48, off + 80), true),
      title: trimFixedUtf8(b.subarray(off + 80, off + 112)),
      remaining: unlocked ? Math.max(0, budgetAllocation - spent) : 0,
    });
  }
  return out;
}

/**
 * Decode `M * 72` bytes returned by `getRewardSkus()`.
 */
export function decodeRewardSkusHex(hexStr) {
  const b = hexToBytes(hexStr);
  const count = Math.floor(b.length / 72);
  const out = [];
  for (let i = 0; i < count; i++) {
    const off = i * 72;
    const unitPrice = readU64BE(b, off + 8);
    const maxUnits = readU64BE(b, off + 16);
    const soldUnits = readU64BE(b, off + 32);
    out.push({
      skuIndex: i,
      skuCode: readU64BE(b, off),
      unitPrice,
      unitPriceUsd: unitPrice,
      maxUnits,
      voucherTierBps: readU64BE(b, off + 24),
      soldUnits,
      remainingUnits: Math.max(0, maxUnits - soldUnits),
      name: trimFixedUtf8(b.subarray(off + 40, off + 72)),
    });
  }
  return out;
}

/**
 * Decode 128-byte `getPledge(pledgeId)` frame returned by `crowdfunding.wasm`.
 */
export function decodePledgeHex(hexStr) {
  const b = hexToBytes(hexStr);
  if (b.length < 128) return null;
  const amount = readU64BE(b, 48);
  const backerRaw = bytesToHex(b.subarray(8, 28), true).toLowerCase();
  return {
    pledgeId: readU64BE(b, 0),
    backer: backerRaw,
    skuIndex: readU64BE(b, 32),
    quantity: readU64BE(b, 40),
    amount,
    amountUsd: amount,
    rail: b[56],
    status: b[57],
    voucherIssued: b[58] === 1,
    paymentRefHash: bytesToHex(b.subarray(64, 96), true).toLowerCase(),
    voucherCommitment: bytesToHex(b.subarray(96, 128), true).toLowerCase(),
  };
}

// ---------------------------------------------------------------------------
// Multi-Company Campaign Discovery, Hydration & Execution Helpers
// ---------------------------------------------------------------------------

async function safeCall(rpcUrl, to, data) {
  if (!to || to === ZERO_ADDR) return '0x';
  try {
    return await slxNodeRpc(rpcUrl, 'eth_call', [{ to, data }, 'latest']);
  } catch (_) {
    return '0x';
  }
}

async function waitCheckedReceipts(rpcUrl, txHashes, timeoutMs = 45_000) {
  const out = [];
  for (const h of txHashes) {
    const r = await slxWaitForReceipt((m, p) => slxNodeRpc(rpcUrl, m, p), h, {
      timeoutMs,
      fallbackPollMs: 450,
    });
    if (!r) throw new Error(`Timed out waiting for Subnet 1 confirmation (${String(h).slice(0, 12)}…)`);
    if (r.status !== '0x1') throw new Error(`Subnet 1 transaction reverted (${String(h).slice(0, 12)}…)`);
    out.push(r);
  }
  return out;
}

const _charterNameCache = new Map();
const _bankLedgerMetaCache = new Map();

export function cleanEntityDisplayName(rawName) {
  return String(rawName || '')
    .replace(/\s*\[SIM-BOT\]\s*/gi, '')
    .trim();
}

export async function readCorporateCharterName(rpcUrl, charterAddr) {
  const low = String(charterAddr || '').toLowerCase();
  if (!low || low === ZERO_ADDR) return '';
  if (_charterNameCache.has(low)) return _charterNameCache.get(low);
  let name = '';
  const rawNameHex = await safeCall(rpcUrl, low, encodeAbi('entityName()'));
  if (rawNameHex && rawNameHex.length >= 130) {
    try {
      name = decodeAbiStringHex(rawNameHex);
    } catch (_) {}
  }
  if (!name) {
    const altHex = await safeCall(rpcUrl, low, encodeAbi('name()'));
    if (altHex && altHex.length >= 130) {
      try {
        name = decodeAbiStringHex(altHex);
      } catch (_) {}
    }
  }
  const cleaned = cleanEntityDisplayName(name);
  if (cleaned) _charterNameCache.set(low, cleaned);
  return cleaned;
}

export async function resolveOperatingBankMeta(rpcUrl, accountingLedgerAddr, fallbackLedger = '') {
  const accLow = String(accountingLedgerAddr || '').toLowerCase();
  if (_bankLedgerMetaCache.has(accLow)) return _bankLedgerMetaCache.get(accLow);
  let bankLedger = String(fallbackLedger || '').toLowerCase();
  if (accLow && accLow !== ZERO_ADDR) {
    const opHex = await safeCall(rpcUrl, accLow, encodeAbi('operatingBankLedger()'));
    const decoded = decodeAddrWord(opHex);
    if (decoded && decoded !== ZERO_ADDR) bankLedger = decoded.toLowerCase();
  }
  let decimals = 4;
  let symbol = 'PUSD';
  if (bankLedger && bankLedger !== ZERO_ADDR) {
    const [decHex, symHex] = await Promise.all([
      safeCall(rpcUrl, bankLedger, encodeAbi('decimals()')),
      safeCall(rpcUrl, bankLedger, encodeAbi('symbol()')),
    ]);
    if (decHex && decHex !== '0x') {
      const d = decodeUintWord(decHex);
      if (d >= 0 && d <= 9) decimals = d;
    }
    if (symHex && symHex.length >= 130) {
      try {
        const s = decodeAbiStringHex(symHex);
        if (s) symbol = s;
      } catch (_) {}
    }
  }
  const meta = {
    bankLedger,
    decimals,
    scale: 10 ** decimals,
    symbol,
  };
  if (accLow) _bankLedgerMetaCache.set(accLow, meta);
  return meta;
}

/**
 * Hydrate full live state (`summary`, `skus`, `tiers`, `recentPledges`, `boardAuth`, `bankMeta`)
 * for a single `Crowdfunding` HFS contract on Subnet 1.
 */
export async function hydrateCrowdfundingCampaign(
  rpcUrl,
  crowdfundingAddr,
  { regEntry = null, includePledgesLimit = 14, currentBlock = 0 } = {}
) {
  const addr = String(crowdfundingAddr || '').toLowerCase();
  const [sumHex, skusHex, tiersHex, blkHex] = await Promise.all([
    safeCall(rpcUrl, addr, CrowdfundingAbi.getCampaignSummary()),
    safeCall(rpcUrl, addr, CrowdfundingAbi.getRewardSkus()),
    safeCall(rpcUrl, addr, CrowdfundingAbi.getBudgetTiers()),
    currentBlock > 0 ? Promise.resolve(null) : slxNodeRpc(rpcUrl, 'eth_blockNumber', []).catch(() => '0x0'),
  ]);
  if (!sumHex || sumHex.length < 642) return null;

  const summary = decodeCampaignSummaryHex(sumHex);
  const skus = skusHex && skusHex !== '0x' ? decodeRewardSkusHex(skusHex) : [];
  const tiers = tiersHex && tiersHex !== '0x' ? decodeBudgetTiersHex(tiersHex) : [];
  const headBlock = currentBlock > 0 ? currentBlock : Number(BigInt(blkHex || '0x0'));

  const meta = regEntry?.meta || {};
  const [charterName, bankMeta] = await Promise.all([
    meta.co ? Promise.resolve(cleanEntityDisplayName(meta.co)) : readCorporateCharterName(rpcUrl, summary.corporateCharter),
    resolveOperatingBankMeta(rpcUrl, summary.accountingLedger),
  ]);

  let boardAuth = {
    addr: summary.boardResolutionAuth,
    status: summary.state >= CROWDFUNDING_STATE.LIVE ? 4 : 1,
    accumulatedWeight: 0,
    requiredWeight: 1,
  };
  if (
    summary.state === CROWDFUNDING_STATE.PENDING_BOARD_RESOLUTION &&
    summary.boardResolutionAuth &&
    summary.boardResolutionAuth !== ZERO_ADDR
  ) {
    const [stHex, accWHex, reqWHex] = await Promise.all([
      safeCall(rpcUrl, summary.boardResolutionAuth, encodeAbi('status()')),
      safeCall(rpcUrl, summary.boardResolutionAuth, encodeAbi('accumulatedWeight()')),
      safeCall(rpcUrl, summary.boardResolutionAuth, encodeAbi('requiredWeight()')),
    ]);
    boardAuth = {
      addr: summary.boardResolutionAuth,
      status: decodeUintWord(stHex),
      accumulatedWeight: decodeUintWord(accWHex),
      requiredWeight: Math.max(1, decodeUintWord(reqWHex)),
    };
  }

  const pledgeTotal = summary.pledgeCount || 0;
  const recentIds = [];
  for (let id = pledgeTotal; id >= 1 && recentIds.length < includePledgesLimit; id--) {
    recentIds.push(id);
  }
  const pledgeHexes = await Promise.all(
    recentIds.map((id) => safeCall(rpcUrl, addr, CrowdfundingAbi.getPledge(id)))
  );
  const recentPledges = pledgeHexes.map(decodePledgeHex).filter(Boolean);

  const blocksLeft =
    summary.state === CROWDFUNDING_STATE.LIVE && summary.deadlineBlock > headBlock
      ? summary.deadlineBlock - headBlock
      : 0;

  return {
    crowdfundingAddr: addr,
    label: regEntry?.label || summary.title || 'Pre-Order Campaign',
    companyName: charterName || cleanEntityDisplayName(meta.co) || 'Incorporated Charter Entity',
    category: meta.cat || 'Design & Tech',
    location: meta.loc || 'Singapore',
    heroImage: meta.img || '',
    subtitle: meta.sub || '',
    story: meta.story || '',
    skuDescriptions: Array.isArray(meta.sd) ? meta.sd : [],
    skuTimelines: Array.isArray(meta.st) ? meta.st : [],
    viaAccountingActivate: Boolean(meta.viaAcc),
    createdBlock: regEntry?.createdBlock || summary.activatedAtBlock || 0,
    creatorTag: regEntry?.creatorTag || '',
    headBlock,
    blocksLeft,
    summary,
    skus,
    tiers,
    recentPledges,
    boardAuth,
    bankMeta,
  };
}

/**
 * Discover and hydrate all active `"CROWDFUNDING"` campaigns registered in `HfsRegistry`.
 */
export async function discoverCrowdfundingCampaigns({
  rpcUrl = getDefaultNodeWsUrl(),
  registryAddr = null,
  includePledgesLimit = 14,
} = {}) {
  const [entries, blkHex] = await Promise.all([
    fetchRegisteredHfsByType(HFS_TYPE_CROWDFUNDING, { rpcUrl, registryAddr }).catch(() => []),
    slxNodeRpc(rpcUrl, 'eth_blockNumber', []).catch(() => '0x0'),
  ]);
  const currentBlock = Number(BigInt(blkHex || '0x0'));
  const hydrated = await Promise.all(
    entries.map((regEntry) =>
      hydrateCrowdfundingCampaign(rpcUrl, regEntry.primaryAddr, {
        regEntry,
        includePledgesLimit,
        currentBlock,
      }).catch(() => null)
    )
  );
  return hydrated.filter(Boolean);
}

/**
 * Discover all active Corporate Charters + IFRS Accounting Ledgers on Subnet 1 so any company
 * can launch its own Kickstarter-style pre-order campaign.
 */
export async function discoverLaunchableCompanies({
  rpcUrl = getDefaultNodeWsUrl(),
  myIdentityAddr = '',
} = {}) {
  const { manifest } = await SlxHfsCache.hydrateWithManifest();
  const inst = manifest?.institutional || {};
  const ifrs = manifest?.ifrsAccounting || {};
  const sec = ifrs.secondaryCompany || {};

  const [charterItems, ifrsItems] = await Promise.all([
    fetchRegisteredHfsByType('CORPORATE_CHARTER', { rpcUrl }).catch(() => []),
    fetchRegisteredHfsByType('IFRS_LEDGER', { rpcUrl }).catch(() => []),
  ]);

  const byAcc = new Map();
  const addCandidate = (accountingLedger, corporateCharter, label, source) => {
    const acc = String(accountingLedger || '').toLowerCase();
    const chr = String(corporateCharter || '').toLowerCase();
    if (!/^0x[0-9a-f]{40}$/.test(acc) || acc === ZERO_ADDR) return;
    if (!/^0x[0-9a-f]{40}$/.test(chr) || chr === ZERO_ADDR) return;
    const cleanName = cleanEntityDisplayName(label);
    if (/superlexicon/i.test(cleanName)) return;
    if (!byAcc.has(acc)) {
      byAcc.set(acc, {
        accountingLedger: acc,
        corporateCharter: chr,
        companyName: cleanName || `Charter ${chr.slice(0, 8)}`,
        source,
      });
    }
  };

  addCandidate(
    inst.accountingLedger || ifrs.primaryLedger,
    inst.corporateCharter,
    inst.companyName || 'Nvidya Systems Pte. Ltd.',
    'manifest'
  );
  addCandidate(
    sec.accountingLedger,
    sec.corporateCharter,
    sec.name || 'Bostun Dynamix Pte. Ltd.',
    'manifest'
  );

  for (const it of charterItems) {
    const m = it.meta || {};
    const acc = m.ac || m.accountingLedger || '';
    if (acc) addCandidate(acc, it.primaryAddr, it.label, 'charter_registry');
  }
  for (const it of ifrsItems) {
    const m = it.meta || {};
    const chr = m.corporateCharter || m.chr || '';
    if (chr) addCandidate(it.primaryAddr, chr, it.label, 'ifrs_registry');
  }

  const myId = String(myIdentityAddr || '').toLowerCase();
  const list = Array.from(byAcc.values());
  await Promise.all(
    list.map(async (item) => {
      const [onChainName, stateHex, isDirHex, bankMeta] = await Promise.all([
        readCorporateCharterName(rpcUrl, item.corporateCharter),
        safeCall(rpcUrl, item.corporateCharter, encodeAbi('state()')),
        myId && myId !== ZERO_ADDR
          ? safeCall(rpcUrl, item.corporateCharter, encodeAbi('isDirector(address)', [['address', myId]]))
          : Promise.resolve('0x0'),
        resolveOperatingBankMeta(rpcUrl, item.accountingLedger),
      ]);
      if (onChainName && !/superlexicon/i.test(onChainName)) {
        item.companyName = onChainName;
      }
      item.charterState = decodeUintWord(stateHex);
      item.isMyDirector = decodeUintWord(isDirHex) === 1;
      item.bankMeta = bankMeta;
    })
  );

  return list.filter((c) => c.charterState === 2 || c.source === 'manifest');
}

/**
 * Register a virgin HFS-owned `escrowIdentity` in `IdentityRegistry` using Subnet 1's demo
 * onboarding oracle (`manifest.institutional.keeperPriv`) when available so `AssetLedger.transfer`
 * accepts direct PUSD escrow transfers from any citizen.
 */
export async function ensureEscrowIdentityRegistered({
  rpcUrl = getDefaultNodeWsUrl(),
  manifest = null,
  escrowIdentityAddr,
}) {
  const resolvedManifest = manifest || (await SlxHfsCache.hydrateWithManifest()).manifest;
  const inst = resolvedManifest?.institutional;
  const authHash = resolvedManifest?.codeHashes?.authorization;
  if (!inst?.keeperPriv || !inst?.keeperIdentity || !inst?.registry || !authHash) return false;

  const validHex = await safeCall(
    rpcUrl,
    inst.registry,
    encodeAbi('isValidIdentity(address)', [['address', escrowIdentityAddr]])
  );
  if (decodeUintWord(validHex) === 1) return true;

  const keeperEoa = computeAddress(inst.keeperPriv).toLowerCase();
  const n0 = BigInt(await slxNodeRpc(rpcUrl, 'eth_getTransactionCount', [keeperEoa, 'latest']));
  const sAuth = signOrderedLexiconTx({
    privateKey: inst.keeperPriv,
    nonce: n0,
    to: null,
    data: authHash,
    gasLimit: 4_800_000n,
  });
  const hAuth = await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [sAuth.raw]);
  const [rAuth] = await waitCheckedReceipts(rpcUrl, [hAuth]);
  const regAuthAddr = rAuth.contractAddress.toLowerCase();

  const regActionHash = await safeCall(
    rpcUrl,
    inst.registry,
    encodeAbi('hashRegisterIdentity(address)', [['address', escrowIdentityAddr]])
  );
  const n1 = BigInt(await slxNodeRpc(rpcUrl, 'eth_getTransactionCount', [keeperEoa, 'latest']));
  const kTargets = [inst.keeperIdentity, inst.registry, regAuthAddr, escrowIdentityAddr];

  const k1 = signOrderedLexiconTx({
    privateKey: inst.keeperPriv,
    nonce: n1,
    to: inst.keeperIdentity,
    data: encodeAbi('initOracleAuth(address,address,address,address,bytes32,uint64)', [
      ['address', regAuthAddr],
      ['address', inst.registry],
      ['address', inst.keeperIdentity],
      ['address', inst.registry],
      ['bytes32', regActionHash.slice(0, 66)],
      ['uint64', 100n],
    ]),
    gasLimit: 4_800_000n,
    extraTargets: kTargets,
  });
  const k2 = signOrderedLexiconTx({
    privateKey: inst.keeperPriv,
    nonce: n1 + 1n,
    to: inst.keeperIdentity,
    data: encodeAbi('approveAndFinalizeAuth(address)', [['address', regAuthAddr]]),
    gasLimit: 4_800_000n,
    extraTargets: kTargets,
    lowerBoundHashHex: k1.txHash,
  });
  const regInner = encodeAbi('registerIdentity(address,address)', [
    ['address', escrowIdentityAddr],
    ['address', regAuthAddr],
  ]);
  const k3 = signOrderedLexiconTx({
    privateKey: inst.keeperPriv,
    nonce: n1 + 2n,
    to: inst.keeperIdentity,
    data: encodeAbi('execute(address,bytes)', [
      ['address', inst.registry],
      ['bytes', hexToBytes(regInner)],
    ]),
    gasLimit: 5_200_000n,
    extraTargets: kTargets,
    lowerBoundHashHex: k2.txHash,
  });

  await waitCheckedReceipts(rpcUrl, [
    await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [k1.raw]),
    await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [k2.raw]),
    await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [k3.raw]),
  ]);
  return true;
}

/**
 * Deploy, Board-ratify, and register a new `Crowdfunding` HFS campaign for any active
 * `CorporateCharter` / `AccountingLedger` on Subnet 1.
 */
export async function deployAndLaunchCrowdfundingCampaign({
  wallet,
  rpcUrl = getDefaultNodeWsUrl(),
  manifest = null,
  accountingLedger,
  corporateCharter = '',
  companyName = 'Charter Co.',
  category = 'Design & Tech',
  location = 'Singapore',
  heroImage = '/assets/crowdfunding/dgx_spark.jpg',
  subtitle = '',
  title = 'Series 1 Pre-Order Launch',
  campaignMode = CROWDFUNDING_MODE.MULTI_TIER_GROWTH_BUDGET,
  baseTarget = 100_000,
  durationBlocks = 28_800,
  rewardSkus = [],
  budgetTiers = [],
  additionalDirectorPrivs = [],
  onStatus = null,
}) {
  const resolvedManifest = manifest || (await SlxHfsCache.hydrateWithManifest()).manifest;
  const inst = resolvedManifest?.institutional;
  const reg = resolvedManifest?.hfsRegistry;
  const chCf = resolvedManifest?.codeHashes?.crowdfunding;
  const chId = resolvedManifest?.codeHashes?.identity;
  const chAuth = resolvedManifest?.codeHashes?.authorization;
  if (!inst || !reg || !chCf || !chId || !chAuth) {
    throw new Error('Missing Crowdfunding / Identity / Authorization codeHashes in Subnet 1 manifest');
  }

  const idRec = await wallet.ensureIdentityWithPrompt({ rpcUrl, appName: 'Pre-Order Launchpad' });
  const myId = idRec.identityAddr.toLowerCase();
  const myEoa = wallet.keypair.address.toLowerCase();
  const myPriv = wallet.keypair.privateKey;
  const accAddr = String(accountingLedger).toLowerCase();

  let chrAddr = String(corporateCharter || '').toLowerCase();
  if (!chrAddr || chrAddr === ZERO_ADDR) {
    chrAddr = decodeAddrWord(await safeCall(rpcUrl, accAddr, encodeAbi('associatedCharter()'))).toLowerCase();
  }
  if (!chrAddr || chrAddr === ZERO_ADDR) {
    throw new Error('Selected AccountingLedger has no associated CorporateCharter');
  }

  if (onStatus) onStatus('Step 1/4: Instantiating Crowdfunding HFS, Escrow Identity & Board Resolution…');
  const n0 = BigInt(await slxNodeRpc(rpcUrl, 'eth_getTransactionCount', [myEoa, 'latest']));
  const sCf = signOrderedLexiconTx({
    privateKey: myPriv,
    nonce: n0,
    to: null,
    data: chCf,
    gasLimit: 5_000_000n,
  });
  const sEsc = signOrderedLexiconTx({
    privateKey: myPriv,
    nonce: n0 + 1n,
    to: null,
    data: chId,
    gasLimit: 4_800_000n,
    lowerBoundHashHex: sCf.txHash,
  });
  const sAuth = signOrderedLexiconTx({
    privateKey: myPriv,
    nonce: n0 + 2n,
    to: null,
    data: chAuth,
    gasLimit: 4_800_000n,
    lowerBoundHashHex: sEsc.txHash,
  });

  const [rCf, rEsc, rAuth] = await waitCheckedReceipts(rpcUrl, [
    await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [sCf.raw]),
    await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [sEsc.raw]),
    await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [sAuth.raw]),
  ]);
  const newCfAddr = rCf.contractAddress.toLowerCase();
  const newEscrowAddr = rEsc.contractAddress.toLowerCase();
  const newAuthAddr = rAuth.contractAddress.toLowerCase();

  if (onStatus) onStatus('Step 2/4: Registering segregated PUSD Escrow Identity & proposing campaign…');
  await ensureEscrowIdentityRegistered({
    rpcUrl,
    manifest: resolvedManifest,
    escrowIdentityAddr: newEscrowAddr,
  });

  let supportsViaAcc = false;
  try {
    const probe = await safeCall(rpcUrl, accAddr, AccountingCrowdfundingAbi.crowdfundingCampaignCount());
    supportsViaAcc = Boolean(probe && probe.length >= 66);
  } catch (_) {
    supportsViaAcc = false;
  }

  const propInner = CrowdfundingAbi.proposeCampaign({
    accountingLedger: accAddr,
    escrowIdentity: newEscrowAddr,
    rewardVoucherHfs: ZERO_ADDR,
    bankingOracle: myId,
    campaignMode,
    baseTarget,
    durationBlocks,
    title: String(title || 'Pre-Order Launch').slice(0, 32),
    rewardSkus,
    budgetTiers,
  });

  const n1 = BigInt(await slxNodeRpc(rpcUrl, 'eth_getTransactionCount', [myEoa, 'latest']));
  const propTargets = [myId, newCfAddr, newEscrowAddr, accAddr, chrAddr, inst.registry, reg];
  const txProp = signOrderedLexiconTx({
    privateKey: myPriv,
    nonce: n1,
    to: myId,
    data: encodeAbi('execute(address,bytes)', [
      ['address', newCfAddr],
      ['bytes', hexToBytes(propInner)],
    ]),
    gasLimit: 8_800_000n,
    extraTargets: propTargets,
  });
  await waitCheckedReceipts(rpcUrl, [await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [txProp.raw])]);

  let actHashHex = '';
  let authTarget = newCfAddr;
  if (supportsViaAcc) {
    const specHex = await safeCall(rpcUrl, newCfAddr, CrowdfundingAbi.specHash());
    actHashHex = await safeCall(
      rpcUrl,
      accAddr,
      AccountingCrowdfundingAbi.hashActivateCrowdfundingCampaign(newCfAddr, specHex.slice(0, 66))
    );
    authTarget = accAddr;
  } else {
    actHashHex = await safeCall(rpcUrl, newCfAddr, CrowdfundingAbi.hashActivateCampaign());
    authTarget = newCfAddr;
  }

  if (onStatus) onStatus('Step 3/4: Triggering & signing CorporateCharter BOARD_RESOLUTION…');
  const n2 = BigInt(await slxNodeRpc(rpcUrl, 'eth_getTransactionCount', [myEoa, 'latest']));
  const authTargets = [myId, newAuthAddr, newCfAddr, authTarget, chrAddr, inst.registry];
  const txInitAuth = signOrderedLexiconTx({
    privateKey: myPriv,
    nonce: n2,
    to: myId,
    data: encodeAbi('initCharterAuth(address,address,address,address,bytes32,bytes32)', [
      ['address', newAuthAddr],
      ['address', inst.registry],
      ['address', chrAddr],
      ['address', authTarget],
      ['bytes32', POLICY_BOARD_RESOLUTION_ID],
      ['bytes32', actHashHex.slice(0, 66)],
    ]),
    gasLimit: 6_200_000n,
    extraTargets: authTargets,
  });
  const bindInner = CrowdfundingAbi.bindBoardResolution(newAuthAddr);
  const txBind = signOrderedLexiconTx({
    privateKey: myPriv,
    nonce: n2 + 1n,
    to: myId,
    data: encodeAbi('execute(address,bytes)', [
      ['address', newCfAddr],
      ['bytes', hexToBytes(bindInner)],
    ]),
    gasLimit: 5_200_000n,
    extraTargets: authTargets,
    lowerBoundHashHex: txInitAuth.txHash,
  });
  const txSign1 = signOrderedLexiconTx({
    privateKey: myPriv,
    nonce: n2 + 2n,
    to: myId,
    data: encodeAbi('approveAndFinalizeAuth(address)', [['address', newAuthAddr]]),
    gasLimit: 5_500_000n,
    extraTargets: authTargets,
    lowerBoundHashHex: txBind.txHash,
  });

  await waitCheckedReceipts(rpcUrl, [
    await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [txInitAuth.raw]),
    await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [txBind.raw]),
    await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [txSign1.raw]),
  ]);

  // Optional co-director signatures (for multi-director charters during seeding / co-signing)
  for (const coDir of additionalDirectorPrivs) {
    const coPriv = typeof coDir === 'string' ? coDir : coDir.priv;
    const coId = typeof coDir === 'object' && coDir.identityAddr ? coDir.identityAddr.toLowerCase() : '';
    if (!coPriv || !coId) continue;
    const stNow = decodeUintWord(await safeCall(rpcUrl, newAuthAddr, encodeAbi('status()')));
    if (stNow === 2) break;
    const coEoa = computeAddress(coPriv).toLowerCase();
    const cn = BigInt(await slxNodeRpc(rpcUrl, 'eth_getTransactionCount', [coEoa, 'latest']));
    const txCo = signOrderedLexiconTx({
      privateKey: coPriv,
      nonce: cn,
      to: coId,
      data: encodeAbi('approveAndFinalizeAuth(address)', [['address', newAuthAddr]]),
      gasLimit: 5_500_000n,
      extraTargets: [coId, newAuthAddr, chrAddr, inst.registry],
    });
    await waitCheckedReceipts(rpcUrl, [await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [txCo.raw])]);
  }

  const authStatus = decodeUintWord(await safeCall(rpcUrl, newAuthAddr, encodeAbi('status()')));
  let enactedLive = false;
  if (authStatus === 2) {
    if (onStatus) onStatus('Step 4/4: Board Quorum Passed — enacting campaign LIVE & publishing to HfsRegistry…');
    const n3 = BigInt(await slxNodeRpc(rpcUrl, 'eth_getTransactionCount', [myEoa, 'latest']));
    const actInner = supportsViaAcc
      ? AccountingCrowdfundingAbi.activateCrowdfundingCampaign(newCfAddr, newAuthAddr)
      : CrowdfundingAbi.activateCampaign(newAuthAddr);
    const actTarget = supportsViaAcc ? accAddr : newCfAddr;
    const txAct = signOrderedLexiconTx({
      privateKey: myPriv,
      nonce: n3,
      to: myId,
      data: encodeAbi('execute(address,bytes)', [
        ['address', actTarget],
        ['bytes', hexToBytes(actInner)],
      ]),
      gasLimit: 6_800_000n,
      extraTargets: [myId, actTarget, newCfAddr, newAuthAddr, chrAddr, accAddr, inst.registry],
    });
    await waitCheckedReceipts(rpcUrl, [await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [txAct.raw])]);
    enactedLive = true;
  } else if (onStatus) {
    onStatus('Step 4/4: Registering campaign in HfsRegistry (awaiting co-director signature for quorum)…');
  }

  // Build compact `<450B` metadata JSON for `HfsRegistry` (`MAX_META_LEN = 512`)
  const cleanCo = cleanEntityDisplayName(companyName).slice(0, 42);
  const regLabel = `${cleanCo} — ${String(title || 'Pre-Order').trim()}`.slice(0, 62);
  const compactMeta = {
    co: cleanCo,
    cat: String(category || 'Design & Tech').slice(0, 24),
    loc: String(location || 'Singapore').slice(0, 28),
    img: String(heroImage || '/assets/crowdfunding/dgx_spark.jpg').slice(0, 64),
    sub: String(subtitle || '').slice(0, 140),
    viaAcc: supportsViaAcc ? 1 : 0,
  };

  const nReg = BigInt(await slxNodeRpc(rpcUrl, 'eth_getTransactionCount', [myEoa, 'latest']));
  const regCd = HfsRegistryAbi.registerInstance(
    HFS_TYPE_CROWDFUNDING,
    newCfAddr,
    myId,
    regLabel,
    compactMeta
  );
  const txReg = signOrderedLexiconTx({
    privateKey: myPriv,
    nonce: nReg,
    to: reg,
    data: regCd,
    gasLimit: 5_200_000n,
    extraTargets: [reg, newCfAddr, myId],
  });
  await waitCheckedReceipts(rpcUrl, [await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [txReg.raw])]);

  return {
    crowdfundingAddr: newCfAddr,
    escrowIdentity: newEscrowAddr,
    boardAuthAddr: newAuthAddr,
    accountingLedger: accAddr,
    corporateCharter: chrAddr,
    enactedLive,
    label: regLabel,
    meta: compactMeta,
  };
}

/**
 * Submit a real on-chain PUSD Escrow Pledge (`transferBankBalance` -> `pledgeOnChain`) or
 * `$0`-upfront Pre-Auth Hold on a live `Crowdfunding` HFS campaign.
 */
export async function pledgeToCrowdfundingCampaign({
  wallet,
  rpcUrl = getDefaultNodeWsUrl(),
  manifest = null,
  crowdfundingAddr,
  skuIndex = 0,
  quantity = 1,
  rail = 'escrow',
  voucherCommitment = ZERO_BYTES32,
  oracleSignerPriv = '',
  oracleSignerIdentity = '',
  onStatus = null,
}) {
  const cfAddr = String(crowdfundingAddr || '').toLowerCase();
  const qty = Math.max(1, Math.round(Number(quantity || 1)));
  const sIdx = Math.max(0, Math.round(Number(skuIndex || 0)));

  const idRec = await wallet.ensureIdentityWithPrompt({ rpcUrl, appName: 'Pre-Order Checkout' });
  const myId = idRec.identityAddr.toLowerCase();
  const myEoa = wallet.keypair.address.toLowerCase();
  const myPriv = wallet.keypair.privateKey;

  const [sumHex, skusHex] = await Promise.all([
    safeCall(rpcUrl, cfAddr, CrowdfundingAbi.getCampaignSummary()),
    safeCall(rpcUrl, cfAddr, CrowdfundingAbi.getRewardSkus()),
  ]);
  const summary = decodeCampaignSummaryHex(sumHex);
  const skus = decodeRewardSkusHex(skusHex);
  const sku = skus[sIdx];
  if (!sku) throw new Error(`Invalid Reward Tier index ${sIdx}`);
  if (summary.state !== CROWDFUNDING_STATE.LIVE) {
    throw new Error('This campaign is not currently in LIVE pre-order state');
  }

  const totalUsd = sku.unitPrice * qty;
  const bankMeta = await resolveOperatingBankMeta(rpcUrl, summary.accountingLedger);

  if (rail === 'preauth') {
    const resolvedManifest = manifest || (await SlxHfsCache.hydrateWithManifest()).manifest;
    const inst = resolvedManifest?.institutional || {};
    const signerPriv = oracleSignerPriv || inst.keeperPriv || myPriv;
    const signerId = (oracleSignerIdentity || inst.keeperIdentity || myId).toLowerCase();
    const signerEoa = computeAddress(signerPriv).toLowerCase();
    const refHash = keccak256Hex(
      utf8ToBytes(`PREAUTH:${cfAddr}:${myId}:${sIdx}:${qty}:${Date.now()}:${Math.random()}`)
    );

    if (onStatus) {
      onStatus(`Recording $${totalUsd.toLocaleString('en-US')} Card Pre-Auth Hold ($0 charged upfront)…`);
    }
    const inner = CrowdfundingAbi.recordOraclePreorderHoldForBacker({
      backer: myId,
      paymentRefHash: refHash,
      skuIndex: sIdx,
      quantity: qty,
      voucherCommitment,
    });
    const n0 = BigInt(await slxNodeRpc(rpcUrl, 'eth_getTransactionCount', [signerEoa, 'latest']));
    const txHold = signOrderedLexiconTx({
      privateKey: signerPriv,
      nonce: n0,
      to: signerId,
      data: encodeAbi('execute(address,bytes)', [
        ['address', cfAddr],
        ['bytes', hexToBytes(inner)],
      ]),
      gasLimit: 6_500_000n,
      extraTargets: [signerId, cfAddr, myId, summary.corporateCharter],
    });
    const [rcpt] = await waitCheckedReceipts(rpcUrl, [
      await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [txHold.raw]),
    ]);
    return {
      txHash: rcpt.transactionHash || txHold.txHash,
      totalUsd,
      rail: 'preauth',
      paymentRefHash: refHash,
    };
  }

  // Default: On-Chain PUSD Escrow (`transferBankBalance` -> `pledgeOnChain`)
  if (!summary.escrowIdentity || summary.escrowIdentity === ZERO_ADDR) {
    throw new Error('Campaign does not have a segregated escrow Identity configured');
  }
  const scaledUnits = BigInt(totalUsd) * BigInt(bankMeta.scale);
  const balHex = await safeCall(
    rpcUrl,
    bankMeta.bankLedger,
    encodeAbi('balanceOf(address)', [['address', myId]])
  );
  const liveBalUnits = BigInt(balHex && balHex !== '0x' ? balHex : '0x0');
  if (liveBalUnits < scaledUnits) {
    const haveUsd = Number(liveBalUnits) / bankMeta.scale;
    throw new Error(
      `Insufficient ${bankMeta.symbol} balance ($${haveUsd.toLocaleString('en-US')} available vs $${totalUsd.toLocaleString('en-US')} required). Click "+$2,500 Demo PUSD" to top up!`
    );
  }

  if (onStatus) {
    onStatus(`Escrowing $${totalUsd.toLocaleString('en-US')} ${bankMeta.symbol} & minting on-chain pre-order receipt…`);
  }
  const n0 = BigInt(await slxNodeRpc(rpcUrl, 'eth_getTransactionCount', [myEoa, 'latest']));
  const targets = [
    myId,
    bankMeta.bankLedger,
    summary.escrowIdentity,
    cfAddr,
    instRegistryFallback(summary),
  ].filter(Boolean);

  const txXfer = signOrderedLexiconTx({
    privateKey: myPriv,
    nonce: n0,
    to: myId,
    data: encodeAbi('transferBankBalance(address,address,uint64)', [
      ['address', bankMeta.bankLedger],
      ['address', summary.escrowIdentity],
      ['uint64', scaledUnits],
    ]),
    gasLimit: 5_200_000n,
    extraTargets: targets,
  });

  const pledgeInner = CrowdfundingAbi.pledgeOnChain({
    skuIndex: sIdx,
    quantity: qty,
    voucherCommitment,
  });
  const txPledge = signOrderedLexiconTx({
    privateKey: myPriv,
    nonce: n0 + 1n,
    to: myId,
    data: encodeAbi('execute(address,bytes)', [
      ['address', cfAddr],
      ['bytes', hexToBytes(pledgeInner)],
    ]),
    gasLimit: 6_800_000n,
    extraTargets: targets,
    lowerBoundHashHex: txXfer.txHash,
  });

  const [, rPledge] = await waitCheckedReceipts(rpcUrl, [
    await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [txXfer.raw]),
    await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [txPledge.raw]),
  ]);

  return {
    txHash: rPledge.transactionHash || txPledge.txHash,
    totalUsd,
    rail: 'escrow',
  };
}

function instRegistryFallback(summary) {
  return summary?.corporateCharter && summary.corporateCharter !== ZERO_ADDR
    ? summary.corporateCharter
    : '';
}

/**
 * Incorporate a brand-new active `CorporateCharter` + `AccountingLedger` bound to canonical
 * Subnet 1 `PUSD` (`0x3ce9bda3ca620e7c580301ff87197425d4624b7c`) with the caller's `Identity`
 * as Founding Director & 100% Shareholder, ready to launch a pre-order campaign immediately.
 */
export async function incorporateCanonicalPusdCompany({
  wallet,
  companyName = 'Acme Hardware Labs Pte. Ltd.',
  jurisdiction = 'Singapore',
  tickerSymbol = '',
  rpcUrl = getDefaultNodeWsUrl(),
  manifest = null,
  onStatus = null,
}) {
  const resolvedManifest = manifest || (await SlxHfsCache.hydrateWithManifest()).manifest;
  const inst = resolvedManifest?.institutional;
  const reg = resolvedManifest?.hfsRegistry;
  const ch = resolvedManifest?.codeHashes || {};
  const canonicalPusd = (
    resolvedManifest?.canonicalPusdLedger ||
    inst?.fiatLedger ||
    ''
  ).toLowerCase();

  if (!inst || !reg || !canonicalPusd || !ch.corporate_charter || !ch.accounting_ledger) {
    throw new Error('Missing CorporateCharter / AccountingLedger codeHashes in Subnet 1 manifest');
  }
  const cleanName = cleanEntityDisplayName(companyName).slice(0, 56);
  if (!cleanName || /superlexicon/i.test(cleanName)) {
    throw new Error('Please choose a non-reserved corporate name (third-party entities cannot use SuperLexicon).');
  }

  const idRec = await wallet.ensureIdentityWithPrompt({ rpcUrl, appName: 'Corporate Charter' });
  const myId = idRec.identityAddr.toLowerCase();
  const myEoa = wallet.keypair.address.toLowerCase();
  const myPriv = wallet.keypair.privateKey;

  const sym =
    (tickerSymbol || cleanName.replace(/[^A-Za-z0-9]/g, '').toUpperCase().slice(0, 5) || 'CORP') +
    '-EQ';

  if (onStatus) onStatus(`Incorporating ${cleanName} (instantiating Charter & IFRS Accounting HFS)…`);
  const n0 = BigInt(await slxNodeRpc(rpcUrl, 'eth_getTransactionCount', [myEoa, 'latest']));
  const sChr = signOrderedLexiconTx({ privateKey: myPriv, nonce: n0, to: null, data: ch.corporate_charter, gasLimit: 5_000_000n });
  const sSh = signOrderedLexiconTx({ privateKey: myPriv, nonce: n0 + 1n, to: null, data: ch.asset_ledger, gasLimit: 4_800_000n, lowerBoundHashHex: sChr.txHash });
  const sSc = signOrderedLexiconTx({ privateKey: myPriv, nonce: n0 + 2n, to: null, data: ch.share_capital, gasLimit: 4_800_000n, lowerBoundHashHex: sSh.txHash });
  const sFr = signOrderedLexiconTx({ privateKey: myPriv, nonce: n0 + 3n, to: null, data: ch.authorization, gasLimit: 4_800_000n, lowerBoundHashHex: sSc.txHash });
  const sTr = signOrderedLexiconTx({ privateKey: myPriv, nonce: n0 + 4n, to: null, data: ch.identity, gasLimit: 4_800_000n, lowerBoundHashHex: sFr.txHash });
  const sAc = signOrderedLexiconTx({ privateKey: myPriv, nonce: n0 + 5n, to: null, data: ch.accounting_ledger, gasLimit: 5_000_000n, lowerBoundHashHex: sTr.txHash });

  const [rChr, rSh, rSc, rFr, rTr, rAc] = await waitCheckedReceipts(rpcUrl, [
    await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [sChr.raw]),
    await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [sSh.raw]),
    await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [sSc.raw]),
    await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [sFr.raw]),
    await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [sTr.raw]),
    await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [sAc.raw]),
  ]);

  const newCharter = rChr.contractAddress.toLowerCase();
  const newShareLedger = rSh.contractAddress.toLowerCase();
  const newShareCapital = rSc.contractAddress.toLowerCase();
  const firstResAuth = rFr.contractAddress.toLowerCase();
  const newTreasuryIdentity = rTr.contractAddress.toLowerCase();
  const newAccountingLedger = rAc.contractAddress.toLowerCase();
  const shareEscrowIdentity = (inst.dexEscrowIdentity || inst.merchantRevenueIdentity || myId).toLowerCase();

  await ensureEscrowIdentityRegistered({
    rpcUrl,
    manifest: resolvedManifest,
    escrowIdentityAddr: newTreasuryIdentity,
  });

  const u16BE = (n) => new Uint8Array([(n >> 8) & 0xff, n & 0xff]);
  const kH = (s) => keccak256Hex(utf8ToBytes(s));
  const execWrap = (target, innerHex) =>
    encodeAbi('execute(address,bytes)', [
      ['address', target],
      ['bytes', hexToBytes(innerHex)],
    ]);

  const roleDefs = [
    { roleId: kH('ROLE_SHAREHOLDER'), members: [myId] },
    { roleId: kH('ROLE_DIRECTOR'), members: [myId] },
    { roleId: kH('ROLE_CEO'), members: [myId] },
    { roleId: kH('ROLE_TREASURY_MANAGER'), members: [myId] },
    { roleId: kH('ROLE_CHIEF_ACCOUNTANT'), members: [myId] },
    { roleId: kH('ROLE_BANK_ORACLE'), members: Array.from(new Set([myId, (inst.keeperIdentity || myId).toLowerCase()])) },
  ];
  const rolesBlob = concatBytes(
    u16BE(roleDefs.length),
    ...roleDefs.flatMap((r) => [
      hexToBytes(r.roleId).slice(0, 32),
      u16BE(r.members.length),
      ...r.members.map((m) => hexToBytes(m).slice(-20)),
    ])
  );

  const packStage = ({ reqW, exp, members = [], roles = [] }) =>
    concatBytes(
      u64BEBytes(reqW),
      u64BEBytes(exp),
      new Uint8Array([members.length, roles.length, 0, 0, 0, 0, 0, 0]),
      ...members.map((m) => concatBytes(hexToBytes(m.id).slice(-20), u64BEBytes(m.w))),
      ...roles.map((rl) => concatBytes(hexToBytes(rl.id).slice(0, 32), u64BEBytes(rl.w)))
    );
  const packPolicy = (overallExp, stages) =>
    concatBytes(new Uint8Array([1, 1, stages.length, 0]), u64BEBytes(overallExp), ...stages.map(packStage));

  const founderStageSpec = packPolicy(100_000, [
    { reqW: 1, exp: 50_000, members: [{ id: myId, w: 1 }] },
  ]);
  const shSuperSpec = packPolicy(100_000, [
    { reqW: 1, exp: 50_000, roles: [{ id: kH('ROLE_SHAREHOLDER'), w: 1 }] },
  ]);

  const policyDefs = [
    { target: ZERO_ADDR, id: kH('FIRST_SHAREHOLDER_RESOLUTION'), spec: shSuperSpec },
    { target: ZERO_ADDR, id: kH('SUPER_GOVERNANCE'), spec: shSuperSpec },
    { target: ZERO_ADDR, id: kH('SHAREHOLDER_SUPERMAJORITY'), spec: shSuperSpec },
    { target: ZERO_ADDR, id: kH('BOARD_RESOLUTION'), spec: founderStageSpec },
    { target: newShareLedger, id: kH('SHARE_TRANSFER_AUCTION'), spec: founderStageSpec },
    { target: ZERO_ADDR, id: kH('SHARE_ISSUANCE_AUCTION'), spec: shSuperSpec },
  ];
  const policiesBlob = concatBytes(
    u16BE(policyDefs.length),
    ...policyDefs.flatMap((p) => [
      hexToBytes(p.target).slice(-20),
      hexToBytes(p.id).slice(0, 32),
      u16BE(p.spec.length),
      p.spec,
    ])
  );

  const shareClassesBlob = concatBytes(
    u16BE(1),
    hexToBytes(newShareLedger).slice(-20),
    u64BEBytes(1),
    u64BEBytes(1),
    u64BEBytes(1)
  );
  const moduleEntries = [
    [newShareCapital, kH('CAP_EQUITY_SETTLEMENT')],
    [newShareCapital, kH('CAP_IFRS_RECORDER')],
  ];
  const modulesBlob = concatBytes(
    u16BE(moduleEntries.length),
    ...moduleEntries.flatMap(([mAddr, capHex]) => [
      hexToBytes(mAddr).slice(-20),
      hexToBytes(capHex).slice(0, 32),
    ])
  );

  const shareAllocs = concatBytes(hexToBytes(myId).slice(-20), u64BEBytes(100_000));
  const packPerm = (act, chr, pol) =>
    concatBytes(hexToBytes(act).slice(0, 32), hexToBytes(chr).slice(-20), hexToBytes(pol).slice(0, 32));
  const sharePerms = concatBytes(
    packPerm(kH('SUPER'), newCharter, kH('SUPER_GOVERNANCE')),
    packPerm(kH('ISSUE'), newCharter, kH('SHARE_ISSUANCE_AUCTION')),
    packPerm(kH('CANCEL'), newCharter, kH('SHAREHOLDER_SUPERMAJORITY')),
    packPerm(kH('TRANSFER'), newCharter, kH('SHARE_TRANSFER_AUCTION')),
    packPerm(kH('APPROVE'), ZERO_ADDR, kH('HOLDER_SELF'))
  );

  const targets = Array.from(
    new Set([
      myId,
      inst.registry.toLowerCase(),
      reg.toLowerCase(),
      canonicalPusd,
      shareEscrowIdentity,
      newCharter,
      newShareLedger,
      newShareCapital,
      firstResAuth,
      newTreasuryIdentity,
      newAccountingLedger,
    ])
  );

  if (onStatus) onStatus(`Configuring ${cleanName} Constitution, Cap Table & Canonical PUSD Accounting…`);
  const n1 = BigInt(await slxNodeRpc(rpcUrl, 'eth_getTransactionCount', [myEoa, 'latest']));
  const messagingAddr = (resolvedManifest?.fleetSocial?.messaging || ZERO_ADDR).toLowerCase();
  const treasHdl = `tr_${newAccountingLedger.slice(2, 10)}`;
  const treasNick = `${cleanName.slice(0, 18)} Treasury`;

  const tChr = signOrderedLexiconTx({
    privateKey: myPriv,
    nonce: n1,
    to: myId,
    data: execWrap(
      newCharter,
      encodeAbi(
        'initializeEntityWithGovernance(address,string,string,string,address,address,bytes,bytes,bytes,bytes,bytes)',
        [
          ['address', inst.registry],
          ['string', cleanName],
          ['string', String(jurisdiction || 'Singapore').slice(0, 32)],
          ['string', ''],
          ['address', reg],
          ['address', messagingAddr],
          ['bytes', rolesBlob],
          ['bytes', policiesBlob],
          ['bytes', new Uint8Array(0)],
          ['bytes', shareClassesBlob],
          ['bytes', modulesBlob],
        ]
      )
    ),
    gasLimit: 9_500_000n,
    extraTargets: targets,
  });
  const tSh = signOrderedLexiconTx({
    privateKey: myPriv,
    nonce: n1 + 1n,
    to: myId,
    data: execWrap(
      newShareLedger,
      encodeAbi('initialize(address,string,uint64,bytes,bytes)', [
        ['address', inst.registry],
        ['string', sym],
        ['uint64', 0],
        ['bytes', shareAllocs],
        ['bytes', sharePerms],
      ])
    ),
    gasLimit: 8_800_000n,
    extraTargets: targets,
    lowerBoundHashHex: tChr.txHash,
  });
  const tSc = signOrderedLexiconTx({
    privateKey: myPriv,
    nonce: n1 + 2n,
    to: myId,
    data: execWrap(
      newShareCapital,
      encodeAbi('initialize(address,address,address,address)', [
        ['address', inst.registry],
        ['address', newCharter],
        ['address', canonicalPusd],
        ['address', shareEscrowIdentity],
      ])
    ),
    gasLimit: 7_800_000n,
    extraTargets: targets,
    lowerBoundHashHex: tSh.txHash,
  });
  await waitCheckedReceipts(rpcUrl, [
    await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [tChr.raw]),
    await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [tSh.raw]),
    await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [tSc.raw]),
  ]);

  const n1b = BigInt(await slxNodeRpc(rpcUrl, 'eth_getTransactionCount', [myEoa, 'latest']));
  const tAcc2 = signOrderedLexiconTx({
    privateKey: myPriv,
    nonce: n1b,
    to: myId,
    data: execWrap(
      newAccountingLedger,
      encodeAbi('initialize(address,address,address,address,address,string,string)', [
        ['address', inst.registry],
        ['address', reg],
        ['address', newCharter],
        ['address', canonicalPusd],
        ['address', newTreasuryIdentity],
        ['string', treasHdl],
        ['string', treasNick],
      ])
    ),
    gasLimit: 7_800_000n,
    extraTargets: targets,
  });
  const tPinAcc2 = signOrderedLexiconTx({
    privateKey: myPriv,
    nonce: n1b + 1n,
    to: myId,
    data: execWrap(
      newCharter,
      encodeAbi('setAccountingLedger(address,address,address)', [
        ['address', newAccountingLedger],
        ['address', reg],
        ['address', ZERO_ADDR],
      ])
    ),
    gasLimit: 6_500_000n,
    extraTargets: targets,
    lowerBoundHashHex: tAcc2.txHash,
  });

  await waitCheckedReceipts(rpcUrl, [
    await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [tAcc2.raw]),
    await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [tPinAcc2.raw]),
  ]);

  if (onStatus) onStatus(`Activating ${cleanName} Charter & registering in HfsRegistry…`);
  const actHashHex = await safeCall(rpcUrl, newCharter, encodeAbi('hashActivateCharter()'));
  const n2 = BigInt(await slxNodeRpc(rpcUrl, 'eth_getTransactionCount', [myEoa, 'latest']));

  const tInitFr = signOrderedLexiconTx({
    privateKey: myPriv,
    nonce: n2,
    to: myId,
    data: encodeAbi('initCharterAuth(address,address,address,address,bytes32,bytes32)', [
      ['address', firstResAuth],
      ['address', inst.registry],
      ['address', newCharter],
      ['address', newCharter],
      ['bytes32', kH('FIRST_SHAREHOLDER_RESOLUTION')],
      ['bytes32', actHashHex.slice(0, 66)],
    ]),
    gasLimit: 5_800_000n,
    extraTargets: targets,
  });
  const tCons = signOrderedLexiconTx({
    privateKey: myPriv,
    nonce: n2 + 1n,
    to: myId,
    data: execWrap(newCharter, encodeAbi('consentToDirectorship()')),
    gasLimit: 4_500_000n,
    extraTargets: targets,
    lowerBoundHashHex: tInitFr.txHash,
  });
  const tApp = signOrderedLexiconTx({
    privateKey: myPriv,
    nonce: n2 + 2n,
    to: myId,
    data: encodeAbi('approveAndFinalizeAuth(address)', [['address', firstResAuth]]),
    gasLimit: 5_200_000n,
    extraTargets: targets,
    lowerBoundHashHex: tCons.txHash,
  });
  const tAct = signOrderedLexiconTx({
    privateKey: myPriv,
    nonce: n2 + 3n,
    to: myId,
    data: encodeAbi('activateCharter(address,address)', [
      ['address', newCharter],
      ['address', firstResAuth],
    ]),
    gasLimit: 5_800_000n,
    extraTargets: targets,
    lowerBoundHashHex: tApp.txHash,
  });
  const tRegChr = signOrderedLexiconTx({
    privateKey: myPriv,
    nonce: n2 + 4n,
    to: reg,
    data: HfsRegistryAbi.registerInstance('CORPORATE_CHARTER', newCharter, myId, cleanName, {
      sym,
      sh: newShareLedger,
      bk: canonicalPusd,
      sc: newShareCapital,
      ac: newAccountingLedger,
      tr: newTreasuryIdentity,
    }),
    gasLimit: 5_200_000n,
    extraTargets: [reg, newCharter, myId],
    lowerBoundHashHex: tAct.txHash,
  });
  const tRegAcc = signOrderedLexiconTx({
    privateKey: myPriv,
    nonce: n2 + 5n,
    to: reg,
    data: HfsRegistryAbi.registerInstance('IFRS_LEDGER', newAccountingLedger, myId, cleanName, {
      corporateCharter: newCharter,
      fiatLedger: canonicalPusd,
      shareLedger: newShareLedger,
      treasuryIdentity: newTreasuryIdentity,
    }),
    gasLimit: 5_200_000n,
    extraTargets: [reg, newAccountingLedger, myId],
    lowerBoundHashHex: tRegChr.txHash,
  });

  await waitCheckedReceipts(rpcUrl, [
    await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [tInitFr.raw]),
    await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [tCons.raw]),
    await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [tApp.raw]),
    await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [tAct.raw]),
    await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [tRegChr.raw]),
    await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [tRegAcc.raw]),
  ]);

  return {
    companyName: cleanName,
    corporateCharter: newCharter,
    accountingLedger: newAccountingLedger,
    shareLedger: newShareLedger,
    shareCapital: newShareCapital,
    treasuryIdentity: newTreasuryIdentity,
    fiatLedger: canonicalPusd,
  };
}

