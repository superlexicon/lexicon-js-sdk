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
  encodeHfsTypeId,
  fetchRegisteredHfsByType,
  HfsRegistryAbi,
  resolveSandboxFaucetAddress,
  sealIdentityViaSandboxFaucet,
} from './identity.js';

export const HFS_TYPE_CROWDFUNDING = 'CROWDFUNDING';
export const HFS_TYPE_CROWDFUNDING_STUDIO = 'CROWDFUNDING_V2';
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
  DRAFT: 5,
  // Backwards-compatible aliases
  ACTIVE: 2,
  SUCCEEDED: 3,
});

export const CROWDFUNDING_STATE_META = Object.freeze({
  0: { label: 'Uninitialized', tone: 'muted' },
  1: { label: 'Awaiting Board Resolution', tone: 'warn' },
  2: { label: 'Live Now', tone: 'live' },
  3: { label: 'Funded & Settled', tone: 'funded' },
  4: { label: 'Ended · 100% Refundable', tone: 'failed' },
  5: { label: 'Studio Draft', tone: 'draft' },
});

export function isCampaignInLaunchCountdown(campaign, nowMs = Date.now()) {
  const ts = Number(campaign?.scheduledLaunchAtMs || 0);
  return Number.isFinite(ts) && ts > nowMs;
}

export const MAX_CAMPAIGN_MEDIA_CHUNK_BYTES = 16_384;
export const MAX_CAMPAIGN_MEDIA_CHUNKS = 16;
export const MAX_CAMPAIGN_MEDIA_BLOB_BYTES = MAX_CAMPAIGN_MEDIA_CHUNK_BYTES * MAX_CAMPAIGN_MEDIA_CHUNKS;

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

  createDraft({
    accountingLedger = ZERO_ADDR,
    escrowIdentity = ZERO_ADDR,
    rewardVoucherHfs = ZERO_ADDR,
    bankingOracle = ZERO_ADDR,
    campaignMode = CROWDFUNDING_MODE.MULTI_TIER_GROWTH_BUDGET,
    baseTarget = undefined,
    baseTargetMicros = undefined,
    durationBlocks = 28_800,
    title = 'Campaign Draft',
    rewardSkus = [],
    budgetTiers = [],
  }) {
    const targetAmt = resolveAmount(baseTarget, baseTargetMicros) || 50_000;
    const titleBytes = padUtf8Fixed32(title);
    const skusBytes = packCrowdfundingRewardSkus(rewardSkus);
    const tiersBytes = packCrowdfundingBudgetTiers(budgetTiers);
    return encodeAbi(
      'createDraft(address,address,address,address,uint64,uint64,uint64,bytes,bytes,bytes)',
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

  updateDraftSpec({
    campaignMode = CROWDFUNDING_MODE.MULTI_TIER_GROWTH_BUDGET,
    baseTarget = undefined,
    baseTargetMicros = undefined,
    durationBlocks = 28_800,
    title = 'Campaign Draft',
    rewardSkus = [],
    budgetTiers = [],
  }) {
    const targetAmt = resolveAmount(baseTarget, baseTargetMicros) || 50_000;
    const titleBytes = padUtf8Fixed32(title);
    const skusBytes = packCrowdfundingRewardSkus(rewardSkus);
    const tiersBytes = packCrowdfundingBudgetTiers(budgetTiers);
    return encodeAbi('updateDraftSpec(uint64,uint64,uint64,bytes,bytes,bytes)', [
      ['uint64', campaignMode],
      ['uint64', targetAmt],
      ['uint64', durationBlocks],
      ['bytes', titleBytes],
      ['bytes', skusBytes],
      ['bytes', tiersBytes],
    ]);
  },

  saveDraftSpecAndDossier({
    campaignMode = CROWDFUNDING_MODE.MULTI_TIER_GROWTH_BUDGET,
    baseTarget = undefined,
    baseTargetMicros = undefined,
    durationBlocks = 28_800,
    title = 'Campaign Draft',
    rewardSkus = [],
    budgetTiers = [],
    dossierHash = ZERO_BYTES32,
    dossierBytes = new Uint8Array(0),
  }) {
    const targetAmt = resolveAmount(baseTarget, baseTargetMicros) || 50_000;
    const titleBytes = padUtf8Fixed32(title);
    const skusBytes = packCrowdfundingRewardSkus(rewardSkus);
    const tiersBytes = packCrowdfundingBudgetTiers(budgetTiers);
    const rawDossier =
      dossierBytes instanceof Uint8Array
        ? dossierBytes
        : typeof dossierBytes === 'string'
          ? utf8ToBytes(dossierBytes)
          : new Uint8Array(0);
    return encodeAbi('saveDraftSpecAndDossier(uint64,uint64,uint64,bytes,bytes,bytes,bytes32,bytes)', [
      ['uint64', campaignMode],
      ['uint64', targetAmt],
      ['uint64', durationBlocks],
      ['bytes', titleBytes],
      ['bytes', skusBytes],
      ['bytes', tiersBytes],
      ['bytes32', dossierHash || ZERO_BYTES32],
      ['bytes', rawDossier],
    ]);
  },

  storeMediaChunk({ blobHash, chunkIndex = 0, totalChunks = 1, chunkBytes }) {
    const raw = chunkBytes instanceof Uint8Array ? chunkBytes : hexToBytes(chunkBytes);
    return encodeAbi('storeMediaChunk(bytes32,uint64,uint64,bytes)', [
      ['bytes32', blobHash],
      ['uint64', chunkIndex],
      ['uint64', totalChunks],
      ['bytes', raw],
    ]);
  },

  hasMediaBlob(blobHash) {
    return encodeAbi('hasMediaBlob(bytes32)', [['bytes32', blobHash]]);
  },

  getMediaBlob(blobHash) {
    return encodeAbi('getMediaBlob(bytes32)', [['bytes32', blobHash]]);
  },

  setDossierHash(dossierHash) {
    return encodeAbi('setDossierHash(bytes32)', [['bytes32', dossierHash]]);
  },

  dossierHash() {
    return encodeAbi('dossierHash()', []);
  },

  lockDraftForBoard() {
    return encodeAbi('lockDraftForBoard()', []);
  },

  proposer() {
    return encodeAbi('proposer()', []);
  },

  claimSandboxPusd(bankLedgerAddr) {
    return encodeAbi('claimSandboxPusd(address)', [['address', bankLedgerAddr]]);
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
  let identityRegistry = '';
  let sandboxFaucetHfs = '';
  if (bankLedger && bankLedger !== ZERO_ADDR) {
    const [decHex, symHex, regHex, conHex] = await Promise.all([
      safeCall(rpcUrl, bankLedger, encodeAbi('decimals()')),
      safeCall(rpcUrl, bankLedger, encodeAbi('symbol()')),
      safeCall(rpcUrl, bankLedger, encodeAbi('identityRegistry()')),
      safeCall(rpcUrl, bankLedger, encodeAbi('associatedConstitution()')),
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
    const rAddr = decodeAddrWord(regHex).toLowerCase();
    if (rAddr && rAddr !== ZERO_ADDR) identityRegistry = rAddr;
    const cAddr = decodeAddrWord(conHex).toLowerCase();
    if (cAddr && cAddr !== ZERO_ADDR) sandboxFaucetHfs = cAddr;
  }
  const meta = {
    bankLedger,
    decimals,
    scale: 10 ** decimals,
    symbol,
    identityRegistry,
    sandboxFaucetHfs,
  };
  if (accLow) _bankLedgerMetaCache.set(accLow, meta);
  return meta;
}

async function isIdentityValidInRegistry(rpcUrl, registryAddr, identityAddr) {
  const reg = String(registryAddr || '').toLowerCase();
  const id = String(identityAddr || '').toLowerCase();
  if (!reg || reg === ZERO_ADDR || !id || id === ZERO_ADDR) return false;
  const raw = await safeCall(rpcUrl, reg, encodeAbi('isValidIdentity(address)', [['address', id]]));
  return decodeUintWord(raw) === 1;
}

export async function resolveIdentityActiveRegistry(rpcUrl, identityAddr, resolvedManifest = null) {
  const m = resolvedManifest || (await SlxHfsCache.hydrateWithManifest()).manifest;
  const inst = m?.institutional || {};
  const canonPusd = String(m?.canonicalPusdLedger || inst.fiatLedger || '').toLowerCase();
  let canonReg = '';
  if (canonPusd && canonPusd !== ZERO_ADDR) {
    canonReg = decodeAddrWord(await safeCall(rpcUrl, canonPusd, encodeAbi('identityRegistry()'))).toLowerCase();
  }
  const candidates = Array.from(
    new Set(
      [
        canonReg,
        String(m?.uniqueIdentityRegistry || '').toLowerCase(),
        String(m?.identityRegistry || '').toLowerCase(),
        String(inst.registry || '').toLowerCase(),
      ].filter((a) => /^0x[0-9a-f]{40}$/.test(a) && a !== ZERO_ADDR)
    )
  );
  for (const reg of candidates) {
    if (await isIdentityValidInRegistry(rpcUrl, reg, identityAddr)) {
      return reg;
    }
  }
  return (
    String(m?.uniqueIdentityRegistry || m?.identityRegistry || inst.registry || '').toLowerCase() ||
    candidates[0] ||
    ''
  );
}

async function resolveAccountingIdentityRegistry(rpcUrl, accountingAddr, charterAddr, resolvedManifest = null) {
  const acc = String(accountingAddr || '').toLowerCase();
  if (acc && acc !== ZERO_ADDR) {
    const r = decodeAddrWord(await safeCall(rpcUrl, acc, encodeAbi('identityRegistry()'))).toLowerCase();
    if (r && r !== ZERO_ADDR) return r;
  }
  const chr = String(charterAddr || '').toLowerCase();
  if (chr && chr !== ZERO_ADDR) {
    const r = decodeAddrWord(await safeCall(rpcUrl, chr, encodeAbi('identityRegistry()'))).toLowerCase();
    if (r && r !== ZERO_ADDR) return r;
  }
  const m = resolvedManifest || (await SlxHfsCache.hydrateWithManifest()).manifest;
  return String(m?.uniqueIdentityRegistry || m?.identityRegistry || m?.institutional?.registry || '').toLowerCase();
}

const _citizenPusdCache = new Map();

export async function ensureSettlementPusdForRegistry({
  rpcUrl,
  resolvedManifest,
  activeRegistry,
  myId,
  myEoa,
  myPriv,
}) {
  const regLow = String(activeRegistry || '').toLowerCase();
  const inst = resolvedManifest?.institutional || {};
  const canonPusd = String(resolvedManifest?.canonicalPusdLedger || inst.fiatLedger || '').toLowerCase();
  if (canonPusd && canonPusd !== ZERO_ADDR) {
    const canonReg = decodeAddrWord(await safeCall(rpcUrl, canonPusd, encodeAbi('identityRegistry()'))).toLowerCase();
    if (canonReg === regLow) {
      return { bankLedger: canonPusd, sandboxFaucetHfs: '', identityRegistry: regLow };
    }
  }

  const cacheKey = `${rpcUrl}:${regLow}`;
  if (_citizenPusdCache.has(cacheKey)) {
    return _citizenPusdCache.get(cacheKey);
  }

  // Discover existing shared citizen PUSD settlement ledger for `activeRegistry` in HfsRegistry
  const registeredLedgers = await fetchRegisteredHfsByType('ASSET_LEDGER', { rpcUrl }).catch(() => []);
  for (const item of registeredLedgers) {
    if (item.status !== 1) continue;
    const m = item.meta || {};
    if (String(m.symbol || '').toUpperCase() !== 'PUSD') continue;
    const [ledRegHex, conHex] = await Promise.all([
      safeCall(rpcUrl, item.primaryAddr, encodeAbi('identityRegistry()')),
      safeCall(rpcUrl, item.primaryAddr, encodeAbi('associatedConstitution()')),
    ]);
    const ledReg = decodeAddrWord(ledRegHex).toLowerCase();
    const faucetHfs = decodeAddrWord(conHex).toLowerCase();
    if (ledReg === regLow && faucetHfs && faucetHfs !== ZERO_ADDR) {
      const found = {
        bankLedger: item.primaryAddr.toLowerCase(),
        sandboxFaucetHfs: faucetHfs,
        identityRegistry: regLow,
      };
      _citizenPusdCache.set(cacheKey, found);
      return found;
    }
  }

  // Deploy 1 shared citizen PUSD settlement ledger + bounded `claimSandboxPusd` faucet HFS
  const hfsReg = resolvedManifest?.hfsRegistry;
  const chLedger = resolvedManifest?.codeHashes?.asset_ledger;
  const chCf = resolvedManifest?.codeHashes?.crowdfunding;
  if (!hfsReg || !chLedger || !chCf || !myPriv) {
    return { bankLedger: canonPusd, sandboxFaucetHfs: '', identityRegistry: regLow };
  }

  const [rFaucet, rLedger] = await sendOrderedAccountBatch({
    rpcUrl,
    privateKey: myPriv,
    eoa: myEoa,
    txSpecs: [
      { label: 'createPusdFaucetHfs', to: null, data: chCf, gasLimit: 4_800_000n },
      { label: 'createCitizenPusdLedger', to: null, data: chLedger, gasLimit: 4_800_000n },
    ],
  });
  const faucetHfs = rFaucet.contractAddress.toLowerCase();
  const citizenPusd = rLedger.contractAddress.toLowerCase();

  const kH = (s) => keccak256Hex(utf8ToBytes(s));
  const packPerm = (act, chr, pol) =>
    concatBytes(hexToBytes(act).slice(0, 32), hexToBytes(chr).slice(-20), hexToBytes(pol).slice(0, 32));
  const pusdPerms = concatBytes(
    packPerm(kH('SUPER'), faucetHfs, kH('SUPER_GOVERNANCE')),
    packPerm(kH('ISSUE'), faucetHfs, kH('BANK_ORACLE')),
    packPerm(kH('CANCEL'), faucetHfs, kH('BANK_ORACLE')),
    packPerm(kH('TRANSFER'), ZERO_ADDR, kH('HOLDER_SELF')),
    packPerm(kH('APPROVE'), ZERO_ADDR, kH('HOLDER_SELF'))
  );
  const initAlloc = concatBytes(hexToBytes(myId).slice(-20), u64BEBytes(250_000_000)); // $25,000.0000 PUSD
  const initInner = encodeAbi('initialize(address,string,uint64,bytes,bytes)', [
    ['address', regLow],
    ['string', 'PUSD'],
    ['uint64', 4],
    ['bytes', initAlloc],
    ['bytes', pusdPerms],
  ]);
  const targets = [myId, regLow, faucetHfs, citizenPusd, hfsReg.toLowerCase()];

  await sendOrderedAccountBatch({
    rpcUrl,
    privateKey: myPriv,
    eoa: myEoa,
    txSpecs: [
      {
        label: 'initCitizenPusdLedger',
        to: myId,
        data: encodeAbi('execute(address,bytes)', [
          ['address', citizenPusd],
          ['bytes', hexToBytes(initInner)],
        ]),
        gasLimit: 8_800_000n,
        extraTargets: targets,
      },
      {
        label: 'registerCitizenPusdLedger',
        to: hfsReg,
        data: HfsRegistryAbi.registerInstance(
          'ASSET_LEDGER',
          citizenPusd,
          myId,
          'PaperUSD (PUSD) — Launchpad Citizen Settlement',
          {
            symbol: 'PUSD',
            decimals: 4,
            kind: 'fiat',
            identityRegistry: regLow,
            sandboxFaucetHfs: faucetHfs,
          }
        ),
        gasLimit: 5_200_000n,
        extraTargets: [hfsReg.toLowerCase(), citizenPusd, myId],
      },
    ],
  });

  const created = { bankLedger: citizenPusd, sandboxFaucetHfs: faucetHfs, identityRegistry: regLow };
  _citizenPusdCache.set(cacheKey, created);
  return created;
}

/**
 * Top up `+$2,500 PUSD` demo balance for the caller's Identity on the active campaign's `PUSD`
 * settlement ledger (automatically resolving citizen `uniqueIdentityRegistry` vs institutional `PUSD`).
 */
export async function claimCrowdfundingDemoPusd({
  wallet,
  rpcUrl = getDefaultNodeWsUrl(),
  manifest = null,
  bankLedger = '',
  onStatus = null,
}) {
  const resolvedManifest = manifest || (await SlxHfsCache.hydrateWithManifest()).manifest;
  const inst = resolvedManifest?.institutional || {};
  const idRec = await wallet.ensureIdentityWithPrompt({ rpcUrl, appName: 'Pre-Order Launchpad' });
  const myId = idRec.identityAddr.toLowerCase();
  const myEoa = wallet.keypair.address.toLowerCase();
  const myPriv = wallet.keypair.privateKey;

  await ensureCitizenIdentitySealed(wallet, myId, rpcUrl, resolvedManifest);
  const activeReg = await resolveIdentityActiveRegistry(rpcUrl, myId, resolvedManifest);

  let targetLedger = String(bankLedger || '').toLowerCase();
  let targetReg = '';
  let faucetHfs = '';
  if (targetLedger && targetLedger !== ZERO_ADDR) {
    const [rHex, cHex] = await Promise.all([
      safeCall(rpcUrl, targetLedger, encodeAbi('identityRegistry()')),
      safeCall(rpcUrl, targetLedger, encodeAbi('associatedConstitution()')),
    ]);
    targetReg = decodeAddrWord(rHex).toLowerCase();
    faucetHfs = decodeAddrWord(cHex).toLowerCase();
  }

  // If no ledger specified OR caller's citizen Identity belongs to `uniqueIdentityRegistry` rather than legacy `targetReg`
  if (!targetLedger || targetLedger === ZERO_ADDR || (targetReg && targetReg !== activeReg)) {
    const settled = await ensureSettlementPusdForRegistry({
      rpcUrl,
      resolvedManifest,
      activeRegistry: activeReg,
      myId,
      myEoa,
      myPriv,
    });
    targetLedger = settled.bankLedger;
    faucetHfs = settled.sandboxFaucetHfs;
    targetReg = settled.identityRegistry;
  }

  if (inst.faucetPriv && inst.faucetIdentity && (await isIdentityValidInRegistry(rpcUrl, targetReg, inst.faucetIdentity))) {
    if (onStatus) onStatus('Crediting +$2,500 Demo PUSD from Subnet 1 Faucet…');
    const decHex = await safeCall(rpcUrl, targetLedger, encodeAbi('decimals()'));
    const dec = Math.min(9, Math.max(0, decodeUintWord(decHex) || 4));
    const amtUnits = 2_500n * 10n ** BigInt(dec);
    const fEoa = computeAddress(inst.faucetPriv).toLowerCase();
    await sendOrderedAccountBatch({
      rpcUrl,
      privateKey: inst.faucetPriv,
      eoa: fEoa,
      txSpecs: [
        {
          label: 'faucetTransferPusd',
          to: inst.faucetIdentity,
          data: encodeAbi('transferBankBalance(address,address,uint64)', [
            ['address', targetLedger],
            ['address', myId],
            ['uint64', amtUnits],
          ]),
          gasLimit: 5_500_000n,
          extraTargets: [inst.faucetIdentity, targetLedger, myId, targetReg].filter(Boolean),
        },
      ],
    });
    return { bankLedger: targetLedger, symbol: 'PUSD', grantedUsd: 2500 };
  }

  const sandboxFaucetAddr = resolveSandboxFaucetAddress(resolvedManifest);
  const canonPusd = String(resolvedManifest?.canonicalPusdLedger || inst.fiatLedger || '').toLowerCase();
  if (
    sandboxFaucetAddr &&
    typeof wallet?.claimSandboxPusd === 'function' &&
    (!canonPusd || targetLedger === canonPusd)
  ) {
    if (onStatus) onStatus('Crediting +$2,500 Demo PUSD from Subnet 1 SandboxFaucet…');
    const decHex = await safeCall(rpcUrl, targetLedger, encodeAbi('decimals()'));
    const dec = Math.min(9, Math.max(0, decodeUintWord(decHex) || 4));
    const amtUnits = 2_500n * 10n ** BigInt(dec);
    await wallet.claimSandboxPusd({
      identityAddr: myId,
      amountUnits: amtUnits,
      rpcUrl,
      manifest: resolvedManifest,
      onStatus,
    });
    return { bankLedger: targetLedger, symbol: 'PUSD', grantedUsd: 2500 };
  }

  if (faucetHfs && faucetHfs !== ZERO_ADDR) {
    if (onStatus) onStatus('Minting +$2,500 Demo PUSD to your Identity HFS…');
    const claimInner = CrowdfundingAbi.claimSandboxPusd(targetLedger);
    await sendOrderedAccountBatch({
      rpcUrl,
      privateKey: myPriv,
      eoa: myEoa,
      txSpecs: [
        {
          label: 'claimSandboxPusd',
          to: myId,
          data: encodeAbi('execute(address,bytes)', [
            ['address', faucetHfs],
            ['bytes', hexToBytes(claimInner)],
          ]),
          gasLimit: 6_500_000n,
          extraTargets: [myId, faucetHfs, targetLedger, targetReg].filter(Boolean),
        },
      ],
    });
    return { bankLedger: targetLedger, symbol: 'PUSD', grantedUsd: 2500 };
  }

  const wcPool = String(resolvedManifest?.lexiWorldCup?.pusdPoolAddr || '').toLowerCase();
  if (wcPool && wcPool !== ZERO_ADDR) {
    const claimPaperInner = encodeAbi('claimPaperUsd()', []);
    await sendOrderedAccountBatch({
      rpcUrl,
      privateKey: myPriv,
      eoa: myEoa,
      txSpecs: [
        {
          label: 'claimPaperUsd',
          to: myId,
          data: encodeAbi('execute(address,bytes)', [
            ['address', wcPool],
            ['bytes', hexToBytes(claimPaperInner)],
          ]),
          gasLimit: 6_500_000n,
          extraTargets: [myId, wcPool, targetLedger, targetReg].filter(Boolean),
        },
      ],
    });
    return { bankLedger: targetLedger, symbol: 'PUSD', grantedUsd: 1000 };
  }

  throw new Error('No compatible Demo PUSD faucet found for your IdentityRegistry on this subnet.');
}

const _mediaBytesCache = new Map();
const _mediaObjectUrlCache = new Map();
const _dossierJsonCache = new Map();

function bytesToBase64DataUrl(bytes, mime = 'image/jpeg') {
  if (typeof Buffer !== 'undefined') {
    return `data:${mime};base64,${Buffer.from(bytes).toString('base64')}`;
  }
  let binary = '';
  const step = 0x8000;
  for (let i = 0; i < bytes.length; i += step) {
    binary += String.fromCharCode(...bytes.subarray(i, i + step));
  }
  return `data:${mime};base64,${btoa(binary)}`;
}

/**
 * Fetch and verify (`keccak256(bytes) === blobHash`) an on-chain media or dossier blob stored
 * inside a `Crowdfunding` HFS instance (`getMediaBlob(bytes32)`).
 */
export async function fetchCampaignMediaBytes(rpcUrl, crowdfundingAddr, blobHash) {
  const cfLow = String(crowdfundingAddr || '').toLowerCase();
  const hLow = String(blobHash || '').toLowerCase();
  if (!cfLow || cfLow === ZERO_ADDR || !/^0x[0-9a-f]{64}$/.test(hLow) || hLow === ZERO_BYTES32) {
    return null;
  }
  const cacheKey = `${cfLow}:${hLow}`;
  if (_mediaBytesCache.has(cacheKey)) return _mediaBytesCache.get(cacheKey);

  const rawHex = await safeCall(rpcUrl, cfLow, CrowdfundingAbi.getMediaBlob(hLow));
  if (!rawHex || rawHex === '0x' || rawHex.length <= 2) return null;

  const bytes = hexToBytes(rawHex);
  if (!bytes.length) return null;
  const actualHash = keccak256Hex(bytes).toLowerCase();
  if (actualHash !== hLow) {
    throw new Error(`On-chain campaign media hash mismatch: expected ${hLow}, got ${actualHash}`);
  }
  _mediaBytesCache.set(cacheKey, bytes);
  return bytes;
}

/**
 * Fetch an on-chain photo from `Crowdfunding.getMediaBlob(blobHash)` and return a cached
 * `data:` URL that renders cleanly across direct pages and sandboxed `srcdoc` AppStore iframes.
 */
export async function fetchCampaignMediaUrl(
  rpcUrl,
  crowdfundingAddr,
  blobHash,
  mime = 'image/jpeg'
) {
  const cfLow = String(crowdfundingAddr || '').toLowerCase();
  const hLow = String(blobHash || '').toLowerCase();
  if (!cfLow || !hLow || hLow === ZERO_BYTES32) return '';
  const urlKey = `${cfLow}:${hLow}:${mime}`;
  if (_mediaObjectUrlCache.has(urlKey)) return _mediaObjectUrlCache.get(urlKey);

  const bytes = await fetchCampaignMediaBytes(rpcUrl, cfLow, hLow);
  if (!bytes || !bytes.length) return '';

  const url = bytesToBase64DataUrl(bytes, mime || 'image/jpeg');
  _mediaObjectUrlCache.set(urlKey, url);
  return url;
}

/**
 * Fetch and parse the structured JSON dossier committed at `Crowdfunding.dossierHash()`.
 */
export async function fetchCampaignDossier(rpcUrl, crowdfundingAddr, dossierHash) {
  const cfLow = String(crowdfundingAddr || '').toLowerCase();
  const dLow = String(dossierHash || '').toLowerCase();
  if (!cfLow || !/^0x[0-9a-f]{64}$/.test(dLow) || dLow === ZERO_BYTES32) return null;
  const key = `${cfLow}:${dLow}`;
  if (_dossierJsonCache.has(key)) return _dossierJsonCache.get(key);

  const bytes = await fetchCampaignMediaBytes(rpcUrl, cfLow, dLow);
  if (!bytes || !bytes.length) return null;
  try {
    const parsed = JSON.parse(bytesToUtf8(bytes));
    if (parsed && typeof parsed === 'object') {
      _dossierJsonCache.set(key, parsed);
      return parsed;
    }
  } catch (_) {}
  return null;
}

/**
 * Check whether `identityAddr` is the campaign `proposer` or an active consented Director / Officer
 * of `charterAddr`.
 */
export async function checkCharterEditStanding(rpcUrl, charterAddr, proposerAddr, identityAddr) {
  const me = String(identityAddr || '').toLowerCase();
  if (!me || me === ZERO_ADDR) return false;
  const prop = String(proposerAddr || '').toLowerCase();
  if (prop && prop !== ZERO_ADDR && prop === me) return true;
  const chr = String(charterAddr || '').toLowerCase();
  if (!chr || chr === ZERO_ADDR) return false;

  const isDirHex = await safeCall(rpcUrl, chr, encodeAbi('isDirector(address)', [['address', me]]));
  if (decodeUintWord(isDirHex) === 1) return true;

  for (const roleName of [
    'ROLE_CEO',
    'ROLE_COO',
    'ROLE_CTO',
    'ROLE_CHIEF_ACCOUNTANT',
    'ROLE_TREASURY_MANAGER',
    'ROLE_PRODUCT_MANAGER',
  ]) {
    const rId = keccak256Hex(utf8ToBytes(roleName));
    const hasHex = await safeCall(
      rpcUrl,
      chr,
      encodeAbi('hasRole(bytes32,address)', [
        ['bytes32', rId],
        ['address', me],
      ])
    );
    if (decodeUintWord(hasHex) === 1) return true;
  }
  return false;
}

async function sendOrderedAccountBatch({ rpcUrl, privateKey, eoa, txSpecs }) {
  if (!txSpecs.length) return [];
  const eoaLow = String(eoa || computeAddress(privateKey)).toLowerCase();
  let remaining = txSpecs.slice();
  const allReceipts = [];

  while (remaining.length > 0) {
    let nonce = BigInt(await slxNodeRpc(rpcUrl, 'eth_getTransactionCount', [eoaLow, 'latest']));
    let prevHash = '';
    const batch = [];
    let splitIdx = remaining.length;

    for (let i = 0; i < remaining.length; i++) {
      const sp = remaining[i];
      if (prevHash && prevHash >= '0xf000000000000000000000000000000000000000000000000000000000000000') {
        splitIdx = i;
        break;
      }
      const signed = signOrderedLexiconTx({
        privateKey,
        nonce,
        to: sp.to,
        data: sp.data,
        gasLimit: sp.gasLimit || 7_500_000n,
        extraTargets: sp.extraTargets || [],
        ...(prevHash ? { lowerBoundHashHex: prevHash } : {}),
      });
      if (prevHash && !(signed.txHash.toLowerCase() > prevHash.toLowerCase())) {
        splitIdx = i;
        break;
      }
      nonce += 1n;
      prevHash = signed.txHash;
      signed.label = sp.label || '';
      signed.origTo = sp.to;
      signed.origData = sp.data;
      batch.push(signed);
    }

    const sentHashes = [];
    for (const s of batch) {
      sentHashes.push(await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [s.raw]));
    }
    const rcpts = [];
    for (let k = 0; k < sentHashes.length; k++) {
      const h = sentHashes[k];
      const lbl = batch[k].label || `tx#${k}`;
      const r = await slxWaitForReceipt((m, p) => slxNodeRpc(rpcUrl, m, p), h, {
        timeoutMs: 45_000,
        fallbackPollMs: 450,
      });
      if (!r) throw new Error(`Timed out waiting for Subnet 1 confirmation [${lbl}] (${String(h).slice(0, 12)}…)`);
      if (r.status !== '0x1') {
        let diag = '';
        if (batch[k].origTo) {
          try {
            await slxNodeRpc(rpcUrl, 'eth_call', [
              { from: eoaLow, to: batch[k].origTo, data: batch[k].origData },
              'latest',
            ]);
          } catch (ce) {
            diag = ` — ${ce.message || ce}`;
          }
        }
        throw new Error(`Subnet 1 transaction reverted [${lbl}] (${String(h).slice(0, 12)}…)${diag}`);
      }
      rcpts.push(r);
    }
    allReceipts.push(...rcpts);
    remaining = remaining.slice(splitIdx);
  }
  return allReceipts;
}

/**
 * Upload a compressed photo (`JPEG`/`WebP`/`PNG`) or UTF-8 JSON dossier directly into a
 * `STATE_DRAFT (5)` `Crowdfunding` HFS in verified `<= 16 KiB` chunks (`storeMediaChunk`).
 */
export async function uploadCampaignMediaBlob({
  wallet,
  rpcUrl = getDefaultNodeWsUrl(),
  crowdfundingAddr,
  bytes,
  mime = '',
  label = 'media',
  onStatus = null,
}) {
  const cfAddr = String(crowdfundingAddr || '').toLowerCase();
  if (!cfAddr || cfAddr === ZERO_ADDR) throw new Error('Missing Crowdfunding HFS address for media upload');

  const rawBytes =
    typeof bytes === 'string'
      ? utf8ToBytes(bytes)
      : bytes instanceof Uint8Array
      ? bytes
      : new Uint8Array(bytes || []);
  if (!rawBytes.length) throw new Error(`Cannot upload empty ${label} payload`);
  if (rawBytes.length > MAX_CAMPAIGN_MEDIA_BLOB_BYTES) {
    throw new Error(
      `${label} exceeds 256 KiB on-chain cap (${Math.round(rawBytes.length / 1024)} KiB). Please use automatic Studio compression.`
    );
  }

  const blobHash = keccak256Hex(rawBytes).toLowerCase();
  const hasHex = await safeCall(rpcUrl, cfAddr, CrowdfundingAbi.hasMediaBlob(blobHash));
  const existingBytes = decodeUintWord(hasHex);
  const cacheKey = `${cfAddr}:${blobHash}`;
  _mediaBytesCache.set(cacheKey, rawBytes);
  if (mime) {
    await fetchCampaignMediaUrl(rpcUrl, cfAddr, blobHash, mime).catch(() => '');
  }
  if (existingBytes > 0) {
    return {
      blobHash,
      byteLength: existingBytes,
      totalChunks: Math.ceil(rawBytes.length / MAX_CAMPAIGN_MEDIA_CHUNK_BYTES),
      chunksUploaded: 0,
      deduplicated: true,
    };
  }

  const idRec = await wallet.ensureIdentityWithPrompt({ rpcUrl, appName: 'Campaign Studio' });
  const myId = idRec.identityAddr.toLowerCase();
  const myEoa = wallet.keypair.address.toLowerCase();
  const myPriv = wallet.keypair.privateKey;
  const chrAddr = decodeAddrWord(await safeCall(rpcUrl, cfAddr, CrowdfundingAbi.associatedCharter())).toLowerCase();
  const targets = [myId, cfAddr, chrAddr].filter((a) => a && a !== ZERO_ADDR);

  const totalChunks = Math.ceil(rawBytes.length / MAX_CAMPAIGN_MEDIA_CHUNK_BYTES);
  const txSpecs = [];
  for (let i = 0; i < totalChunks; i++) {
    const start = i * MAX_CAMPAIGN_MEDIA_CHUNK_BYTES;
    const chunkBytes = rawBytes.subarray(start, Math.min(rawBytes.length, start + MAX_CAMPAIGN_MEDIA_CHUNK_BYTES));
    const inner = CrowdfundingAbi.storeMediaChunk({
      blobHash,
      chunkIndex: i,
      totalChunks,
      chunkBytes,
    });
    txSpecs.push({
      to: myId,
      data: encodeAbi('execute(address,bytes)', [
        ['address', cfAddr],
        ['bytes', hexToBytes(inner)],
      ]),
      gasLimit: 8_500_000n,
      extraTargets: targets,
    });
  }

  if (onStatus) {
    const kb = Math.max(1, Math.round(rawBytes.length / 1024));
    onStatus(`Uploading ${label} on-chain (${kb} KB · ${totalChunks} chunk${totalChunks > 1 ? 's' : ''})…`);
  }
  await sendOrderedAccountBatch({
    rpcUrl,
    privateKey: myPriv,
    eoa: myEoa,
    txSpecs,
  });

  if (mime) {
    await fetchCampaignMediaUrl(rpcUrl, cfAddr, blobHash, mime).catch(() => '');
  }
  return {
    blobHash,
    byteLength: rawBytes.length,
    totalChunks,
    chunksUploaded: totalChunks,
    deduplicated: false,
  };
}

/**
 * Hydrate full live state (`summary`, `skus`, `tiers`, `dossier`, `recentPledges`, `boardAuth`, `bankMeta`)
 * for a single `Crowdfunding` HFS contract on Subnet 1.
 */
export async function hydrateCrowdfundingCampaign(
  rpcUrl,
  crowdfundingAddr,
  { regEntry = null, includePledgesLimit = 14, currentBlock = 0, viewerIdentity = '' } = {}
) {
  const addr = String(crowdfundingAddr || '').toLowerCase();
  const [sumHex, skusHex, tiersHex, dossierHashHex, proposerHex, blkHex] = await Promise.all([
    safeCall(rpcUrl, addr, CrowdfundingAbi.getCampaignSummary()),
    safeCall(rpcUrl, addr, CrowdfundingAbi.getRewardSkus()),
    safeCall(rpcUrl, addr, CrowdfundingAbi.getBudgetTiers()),
    safeCall(rpcUrl, addr, CrowdfundingAbi.dossierHash()),
    safeCall(rpcUrl, addr, CrowdfundingAbi.proposer()),
    currentBlock > 0 ? Promise.resolve(null) : slxNodeRpc(rpcUrl, 'eth_blockNumber', []).catch(() => '0x0'),
  ]);
  if (!sumHex || sumHex.length < 642) return null;

  const summary = decodeCampaignSummaryHex(sumHex);
  const skus = skusHex && skusHex !== '0x' ? decodeRewardSkusHex(skusHex) : [];
  const tiers = tiersHex && tiersHex !== '0x' ? decodeBudgetTiersHex(tiersHex) : [];
  const headBlock = currentBlock > 0 ? currentBlock : Number(BigInt(blkHex || '0x0'));
  const dossierHash =
    dossierHashHex && dossierHashHex.length >= 66
      ? dossierHashHex.slice(0, 66).toLowerCase()
      : ZERO_BYTES32;
  const proposer = proposerHex && proposerHex !== '0x' ? decodeAddrWord(proposerHex).toLowerCase() : ZERO_ADDR;

  const meta = regEntry?.meta || {};
  const [charterName, bankMeta, dossier, canEditStudio] = await Promise.all([
    meta.co ? Promise.resolve(cleanEntityDisplayName(meta.co)) : readCorporateCharterName(rpcUrl, summary.corporateCharter),
    resolveOperatingBankMeta(rpcUrl, summary.accountingLedger),
    dossierHash !== ZERO_BYTES32 ? fetchCampaignDossier(rpcUrl, addr, dossierHash) : Promise.resolve(null),
    viewerIdentity
      ? checkCharterEditStanding(rpcUrl, summary.corporateCharter, proposer, viewerIdentity)
      : Promise.resolve(false),
  ]);

  let heroImage = meta.img || '';
  if (dossier?.cover?.hash && dossier.cover.hash !== ZERO_BYTES32) {
    const coverUrl = await fetchCampaignMediaUrl(
      rpcUrl,
      addr,
      dossier.cover.hash,
      dossier.cover.mime || 'image/jpeg'
    ).catch(() => '');
    if (coverUrl) heroImage = coverUrl;
  } else if (dossier?.cover?.preset) {
    heroImage = dossier.cover.preset;
  }

  const rawGallery = Array.isArray(dossier?.gallery) ? dossier.gallery : [];
  const gallery = (
    await Promise.all(
      rawGallery.slice(0, 8).map(async (g) => {
        if (!g || typeof g !== 'object') return null;
        let url = g.preset || '';
        if (g.hash && g.hash !== ZERO_BYTES32) {
          url =
            (await fetchCampaignMediaUrl(rpcUrl, addr, g.hash, g.mime || 'image/jpeg').catch(() => '')) ||
            url;
        }
        if (!url) return null;
        return {
          hash: g.hash || '',
          mime: g.mime || 'image/jpeg',
          preset: g.preset || '',
          url,
          caption: String(g.caption || '').trim(),
        };
      })
    )
  ).filter(Boolean);

  const skuDetails = Array.isArray(dossier?.skuDetails) ? dossier.skuDetails : [];
  const skuDescriptions = Array.isArray(meta.sd) ? meta.sd.slice() : [];
  const skuTimelines = Array.isArray(meta.st) ? meta.st.slice() : [];
  const skuThumbUrls = [];

  await Promise.all(
    skus.map(async (sku, idx) => {
      const det = skuDetails[idx];
      if (det && typeof det === 'object') {
        if (det.description) skuDescriptions[idx] = det.description;
        if (det.delivery) skuTimelines[idx] = det.delivery;
        if (det.thumbHash && det.thumbHash !== ZERO_BYTES32) {
          const tUrl = await fetchCampaignMediaUrl(
            rpcUrl,
            addr,
            det.thumbHash,
            det.thumbMime || 'image/jpeg'
          ).catch(() => '');
          if (tUrl) {
            sku.thumbUrl = tUrl;
            sku.thumbHash = det.thumbHash;
            sku.thumbMime = det.thumbMime || 'image/jpeg';
            skuThumbUrls[idx] = tUrl;
          }
        } else if (det.thumbPreset) {
          sku.thumbUrl = det.thumbPreset;
          skuThumbUrls[idx] = det.thumbPreset;
        }
      }
      if (skuDescriptions[idx]) sku.description = skuDescriptions[idx];
      if (skuTimelines[idx]) sku.delivery = skuTimelines[idx];
    })
  );

  let boardAuth = {
    addr: summary.boardResolutionAuth,
    status: summary.state >= CROWDFUNDING_STATE.LIVE && summary.state !== CROWDFUNDING_STATE.DRAFT ? 4 : 1,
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

  const rawLaunchIso = String(dossier?.scheduledLaunchAtIso || meta.launchAt || '').trim();
  const parsedLaunchMs = Number(
    dossier?.scheduledLaunchAtMs || (rawLaunchIso ? Date.parse(rawLaunchIso) : 0) || 0
  );
  const scheduledLaunchAtMs = Number.isFinite(parsedLaunchMs) && parsedLaunchMs > 0 ? parsedLaunchMs : 0;
  const scheduledLaunchAtIso =
    scheduledLaunchAtMs > 0 ? new Date(scheduledLaunchAtMs).toISOString() : '';

  return {
    crowdfundingAddr: addr,
    proposer,
    canEditStudio,
    dossierHash,
    dossier,
    scheduledLaunchAtIso,
    scheduledLaunchAtMs,
    label: dossier?.fullTitle || regEntry?.label || summary.title || 'Pre-Order Campaign',
    fullTitle: dossier?.fullTitle || summary.title || '',
    companyName: charterName || cleanEntityDisplayName(meta.co) || 'Incorporated Charter Entity',
    category: dossier?.category || meta.cat || 'Design & Tech',
    location: dossier?.location || meta.loc || 'Singapore',
    heroImage,
    coverMeta: dossier?.cover || (meta.img ? { preset: meta.img } : null),
    gallery,
    subtitle: dossier?.subtitle || meta.sub || '',
    story: dossier?.story || meta.story || '',
    specs: Array.isArray(dossier?.specs) ? dossier.specs : [],
    shippingTimeline: Array.isArray(dossier?.shippingTimeline) ? dossier.shippingTimeline : [],
    risks: dossier?.risks || '',
    skuDescriptions,
    skuTimelines,
    skuThumbUrls,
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
 * Discover and hydrate all `"CROWDFUNDING"` campaigns registered in `HfsRegistry`.
 */
export async function discoverCrowdfundingCampaigns({
  rpcUrl = getDefaultNodeWsUrl(),
  registryAddr = null,
  includePledgesLimit = 14,
  viewerIdentity = '',
} = {}) {
  const [entriesV1, entriesV2, blkHex] = await Promise.all([
    fetchRegisteredHfsByType(HFS_TYPE_CROWDFUNDING, { rpcUrl, registryAddr }).catch(() => []),
    fetchRegisteredHfsByType(HFS_TYPE_CROWDFUNDING_STUDIO, { rpcUrl, registryAddr }).catch(() => []),
    slxNodeRpc(rpcUrl, 'eth_blockNumber', []).catch(() => '0x0'),
  ]);
  const byAddr = new Map();
  for (const e of [...entriesV1, ...entriesV2]) {
    if (e?.primaryAddr) byAddr.set(String(e.primaryAddr).toLowerCase(), e);
  }
  const entries = Array.from(byAddr.values());
  const currentBlock = Number(BigInt(blkHex || '0x0'));
  const hydrated = await Promise.all(
    entries.map((regEntry) =>
      hydrateCrowdfundingCampaign(rpcUrl, regEntry.primaryAddr, {
        regEntry,
        includePledgesLimit,
        currentBlock,
        viewerIdentity,
      }).catch(() => null)
    )
  );
  return hydrated.filter(Boolean);
}

async function resolveCrowdfundingRegistryType(rpcUrl, regAddr, chCf) {
  if (!regAddr || regAddr === ZERO_ADDR || !chCf) return HFS_TYPE_CROWDFUNDING;
  const verHex = await safeCall(
    rpcUrl,
    regAddr,
    encodeAbi('allowedAbiVersion(bytes32,bytes32)', [
      ['bytes32', encodeHfsTypeId(HFS_TYPE_CROWDFUNDING)],
      ['bytes32', chCf],
    ])
  );
  if (decodeUintWord(verHex) > 0) return HFS_TYPE_CROWDFUNDING;
  return HFS_TYPE_CROWDFUNDING_STUDIO;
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
  signerPrivateKey = '',
}) {
  const resolvedManifest = manifest || (await SlxHfsCache.hydrateWithManifest()).manifest;
  const inst = resolvedManifest?.institutional;
  const authHash = resolvedManifest?.codeHashes?.authorization;
  if (!inst?.registry || !authHash) return false;

  const [validHex, ownerHex] = await Promise.all([
    safeCall(
      rpcUrl,
      inst.registry,
      encodeAbi('isValidIdentity(address)', [['address', escrowIdentityAddr]])
    ),
    safeCall(rpcUrl, escrowIdentityAddr, encodeAbi('owner()')),
  ]);
  if (decodeUintWord(validHex) === 1) return true;
  const currentOwner = decodeAddrWord(ownerHex);
  if (!currentOwner || currentOwner === ZERO_ADDR) return false;

  if (!inst.keeperPriv || !inst.keeperIdentity) {
    const sandboxFaucetAddr = resolveSandboxFaucetAddress(resolvedManifest);
    if (sandboxFaucetAddr && signerPrivateKey) {
      return sealIdentityViaSandboxFaucet({
        rpcUrl,
        manifest: resolvedManifest,
        signerPrivateKey,
        subjectIdentityAddr: escrowIdentityAddr,
      });
    }
    return false;
  }

  const keeperEoa = computeAddress(inst.keeperPriv).toLowerCase();
  const [rAuth] = await sendOrderedAccountBatch({
    rpcUrl,
    privateKey: inst.keeperPriv,
    eoa: keeperEoa,
    txSpecs: [
      {
        to: null,
        data: authHash,
        gasLimit: 4_800_000n,
      },
    ],
  });
  const regAuthAddr = rAuth.contractAddress.toLowerCase();

  const regActionHash = await safeCall(
    rpcUrl,
    inst.registry,
    encodeAbi('hashRegisterIdentity(address)', [['address', escrowIdentityAddr]])
  );
  const kTargets = [inst.keeperIdentity, inst.registry, regAuthAddr, escrowIdentityAddr];
  const regInner = encodeAbi('registerIdentity(address,address)', [
    ['address', escrowIdentityAddr],
    ['address', regAuthAddr],
  ]);

  await sendOrderedAccountBatch({
    rpcUrl,
    privateKey: inst.keeperPriv,
    eoa: keeperEoa,
    txSpecs: [
      {
        label: 'initOracleAuth',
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
      },
      {
        label: 'approveOracleAuth',
        to: inst.keeperIdentity,
        data: encodeAbi('approveAndFinalizeAuth(address)', [['address', regAuthAddr]]),
        gasLimit: 4_800_000n,
        extraTargets: kTargets,
      },
      {
        label: 'registerIdentity',
        to: inst.keeperIdentity,
        data: encodeAbi('execute(address,bytes)', [
          ['address', inst.registry],
          ['bytes', hexToBytes(regInner)],
        ]),
        gasLimit: 5_200_000n,
        extraTargets: kTargets,
      },
    ],
  });
  return true;
}

async function ensureCitizenIdentitySealed(wallet, myId, rpcUrl, manifest) {
  if (wallet && typeof wallet.awaitRegistrySeal === 'function') {
    try {
      await wallet.awaitRegistrySeal(myId, { rpcUrl, manifest });
    } catch (_) {}
  }
  await ensureEscrowIdentityRegistered({
    rpcUrl,
    manifest,
    escrowIdentityAddr: myId,
    signerPrivateKey: wallet?.keypair?.privateKey || '',
  });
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
  await ensureCitizenIdentitySealed(wallet, myId, rpcUrl, resolvedManifest);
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

  if (onStatus) onStatus('Step 2/4: Proposing campaign & registering segregated PUSD Escrow Identity…');

  const [supportsViaAcc, charterRegistry] = await Promise.all([
    probeSupportsViaAccounting(rpcUrl, accAddr, chCf),
    resolveAccountingIdentityRegistry(rpcUrl, accAddr, chrAddr, resolvedManifest),
  ]);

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

  const propTargets = [myId, newCfAddr, newEscrowAddr, accAddr, chrAddr, charterRegistry, reg].filter(Boolean);
  await sendOrderedAccountBatch({
    rpcUrl,
    privateKey: myPriv,
    eoa: myEoa,
    txSpecs: [
      {
        label: 'proposeCampaign',
        to: myId,
        data: encodeAbi('execute(address,bytes)', [
          ['address', newCfAddr],
          ['bytes', hexToBytes(propInner)],
        ]),
        gasLimit: 8_800_000n,
        extraTargets: propTargets,
      },
    ],
  });

  await ensureEscrowIdentityRegistered({
    rpcUrl,
    manifest: resolvedManifest,
    escrowIdentityAddr: newEscrowAddr,
    signerPrivateKey: wallet?.keypair?.privateKey || '',
  });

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
  const authTargets = [myId, newAuthAddr, newCfAddr, authTarget, chrAddr, charterRegistry].filter(Boolean);
  const bindInner = CrowdfundingAbi.bindBoardResolution(newAuthAddr);
  await sendOrderedAccountBatch({
    rpcUrl,
    privateKey: myPriv,
    eoa: myEoa,
    txSpecs: [
      {
        label: 'initCharterAuth',
        to: myId,
        data: encodeAbi('initCharterAuth(address,address,address,address,bytes32,bytes32)', [
          ['address', newAuthAddr],
          ['address', charterRegistry],
          ['address', chrAddr],
          ['address', authTarget],
          ['bytes32', POLICY_BOARD_RESOLUTION_ID],
          ['bytes32', actHashHex.slice(0, 66)],
        ]),
        gasLimit: 6_200_000n,
        extraTargets: authTargets,
      },
      {
        label: 'bindBoardResolution',
        to: myId,
        data: encodeAbi('execute(address,bytes)', [
          ['address', newCfAddr],
          ['bytes', hexToBytes(bindInner)],
        ]),
        gasLimit: 5_200_000n,
        extraTargets: authTargets,
      },
      {
        label: 'approveBoardResolution',
        to: myId,
        data: encodeAbi('approveAndFinalizeAuth(address)', [['address', newAuthAddr]]),
        gasLimit: 5_500_000n,
        extraTargets: authTargets,
      },
    ],
  });

  // Optional co-director signatures (for multi-director charters during seeding / co-signing)
  for (const coDir of additionalDirectorPrivs) {
    const coPriv = typeof coDir === 'string' ? coDir : coDir.priv;
    const coId = typeof coDir === 'object' && coDir.identityAddr ? coDir.identityAddr.toLowerCase() : '';
    if (!coPriv || !coId) continue;
    const stNow = decodeUintWord(await safeCall(rpcUrl, newAuthAddr, encodeAbi('status()')));
    if (stNow === 2) break;
    await sendOrderedAccountBatch({
      rpcUrl,
      privateKey: coPriv,
      eoa: computeAddress(coPriv).toLowerCase(),
      txSpecs: [
        {
          label: 'coDirectorApprove',
          to: coId,
          data: encodeAbi('approveAndFinalizeAuth(address)', [['address', newAuthAddr]]),
          gasLimit: 5_500_000n,
          extraTargets: [coId, newAuthAddr, chrAddr, charterRegistry].filter(Boolean),
        },
      ],
    });
  }

  const authStatus = decodeUintWord(await safeCall(rpcUrl, newAuthAddr, encodeAbi('status()')));
  let enactedLive = false;
  if (authStatus === 2) {
    if (onStatus) onStatus('Step 4/4: Board Quorum Passed — enacting campaign LIVE & publishing to HfsRegistry…');
    const actInner = supportsViaAcc
      ? AccountingCrowdfundingAbi.activateCrowdfundingCampaign(newCfAddr, newAuthAddr)
      : CrowdfundingAbi.activateCampaign(newAuthAddr);
    const actTarget = supportsViaAcc ? accAddr : newCfAddr;
    await sendOrderedAccountBatch({
      rpcUrl,
      privateKey: myPriv,
      eoa: myEoa,
      txSpecs: [
        {
          label: 'activateCampaign',
          to: myId,
          data: encodeAbi('execute(address,bytes)', [
            ['address', actTarget],
            ['bytes', hexToBytes(actInner)],
          ]),
          gasLimit: 6_800_000n,
          extraTargets: [myId, actTarget, newCfAddr, newAuthAddr, chrAddr, accAddr, charterRegistry].filter(Boolean),
        },
      ],
    });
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

  const cfRegType = await resolveCrowdfundingRegistryType(rpcUrl, reg, chCf);
  await sendOrderedAccountBatch({
    rpcUrl,
    privateKey: myPriv,
    eoa: myEoa,
    txSpecs: [
      {
        label: 'registerCrowdfundingHfs',
        to: reg,
        data: HfsRegistryAbi.registerInstance(
          cfRegType,
          newCfAddr,
          myId,
          regLabel,
          compactMeta
        ),
        gasLimit: 5_200_000n,
        extraTargets: [reg, newCfAddr, myId],
      },
    ],
  });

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

async function probeSupportsViaAccounting(rpcUrl, accAddr, chCf) {
  try {
    const [probe, accHfsRegHex] = await Promise.all([
      safeCall(rpcUrl, accAddr, AccountingCrowdfundingAbi.crowdfundingCampaignCount()),
      safeCall(rpcUrl, accAddr, encodeAbi('hfsRegistry()')),
    ]);
    if (!probe || probe.length < 66) return false;
    const accHfsReg = decodeAddrWord(accHfsRegHex);
    if (!accHfsReg || accHfsReg === ZERO_ADDR) return true;
    const verHex = await safeCall(
      rpcUrl,
      accHfsReg,
      encodeAbi('allowedAbiVersion(bytes32,bytes32)', [
        ['bytes32', encodeHfsTypeId(HFS_TYPE_CROWDFUNDING)],
        ['bytes32', chCf],
      ])
    );
    return decodeUintWord(verHex) > 0;
  } catch (_) {
    return false;
  }
}

/**
 * Stage 1 of Two-Stage Creator Flow:
 * Deploys a new `Crowdfunding` HFS + segregated PUSD `escrowIdentity` in on-chain mutable
 * `STATE_DRAFT (5)` and registers it in `HfsRegistry` so Directors/Officers can complete
 * photos, product story, specs, timeline, and risk disclosures inside Campaign Studio before going live.
 */
export async function createCrowdfundingDraft({
  wallet,
  rpcUrl = getDefaultNodeWsUrl(),
  manifest = null,
  accountingLedger,
  corporateCharter = '',
  companyName = 'Charter Co.',
  category = 'Design & Tech',
  location = 'Singapore',
  subtitle = '',
  title = 'Series 1 Pre-Order Draft',
  campaignMode = CROWDFUNDING_MODE.MULTI_TIER_GROWTH_BUDGET,
  baseTarget = 50_000,
  durationBlocks = 28_800,
  rewardSkus = [],
  budgetTiers = [],
  initialDossier = null,
  onStatus = null,
}) {
  const resolvedManifest = manifest || (await SlxHfsCache.hydrateWithManifest()).manifest;
  const inst = resolvedManifest?.institutional;
  const reg = resolvedManifest?.hfsRegistry;
  const chCf = resolvedManifest?.codeHashes?.crowdfunding;
  const chId = resolvedManifest?.codeHashes?.identity;
  if (!inst || !reg || !chCf || !chId) {
    throw new Error('Missing Crowdfunding / Identity codeHashes in Subnet 1 manifest');
  }

  const idRec = await wallet.ensureIdentityWithPrompt({ rpcUrl, appName: 'Pre-Order Launchpad' });
  const myId = idRec.identityAddr.toLowerCase();
  await ensureCitizenIdentitySealed(wallet, myId, rpcUrl, resolvedManifest);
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

  const cleanTarget = Math.max(100, Math.round(Number(baseTarget) || 50_000));
  const cleanSkus =
    Array.isArray(rewardSkus) && rewardSkus.length > 0
      ? rewardSkus
      : [{ skuCode: 1, name: 'Early Backer Edition', unitPrice: 199, maxUnits: 500, voucherTierBps: 1500 }];
  const cleanTiers =
    Array.isArray(budgetTiers) && budgetTiers.length > 0
      ? budgetTiers
      : Number(campaignMode) === CROWDFUNDING_MODE.MULTI_TIER_GROWTH_BUDGET
      ? [
          {
            threshold: cleanTarget,
            budgetAllocation: Math.max(1, Math.round(cleanTarget * 0.65)),
            ifrsCategory: 1,
            title: 'Base Production Tooling & MOQ',
          },
        ]
      : [];

  if (onStatus) onStatus('Step 1/3: Instantiating on-chain Crowdfunding Draft HFS & segregated Escrow Identity…');
  await sendOrderedAccountBatch({
    rpcUrl,
    privateKey: myPriv,
    eoa: myEoa,
    txSpecs: [],
  });
  const n0 = BigInt(await slxNodeRpc(rpcUrl, 'eth_getTransactionCount', [myEoa, 'latest']));
  const sCf = signOrderedLexiconTx({
    privateKey: myPriv,
    nonce: n0,
    to: null,
    data: chCf,
    gasLimit: 5_000_000n,
  });
  let rCf;
  let rEsc;
  const sEscCandidate = signOrderedLexiconTx({
    privateKey: myPriv,
    nonce: n0 + 1n,
    to: null,
    data: chId,
    gasLimit: 4_800_000n,
    lowerBoundHashHex: sCf.txHash,
  });
  if (sEscCandidate.txHash.toLowerCase() > sCf.txHash.toLowerCase()) {
    [rCf, rEsc] = await waitCheckedReceipts(rpcUrl, [
      await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [sCf.raw]),
      await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [sEscCandidate.raw]),
    ]);
  } else {
    [rCf] = await waitCheckedReceipts(rpcUrl, [
      await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [sCf.raw]),
    ]);
    const nEsc = BigInt(await slxNodeRpc(rpcUrl, 'eth_getTransactionCount', [myEoa, 'latest']));
    const sEsc2 = signOrderedLexiconTx({
      privateKey: myPriv,
      nonce: nEsc,
      to: null,
      data: chId,
      gasLimit: 4_800_000n,
    });
    [rEsc] = await waitCheckedReceipts(rpcUrl, [
      await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [sEsc2.raw]),
    ]);
  }
  const newCfAddr = rCf.contractAddress.toLowerCase();
  const newEscrowAddr = rEsc.contractAddress.toLowerCase();

  if (onStatus) onStatus('Step 2/3: Initializing mutable STATE_DRAFT & registering Escrow Identity…');

  const [supportsViaAcc, charterRegistry, bankMeta] = await Promise.all([
    probeSupportsViaAccounting(rpcUrl, accAddr, chCf),
    resolveAccountingIdentityRegistry(rpcUrl, accAddr, chrAddr, resolvedManifest),
    resolveOperatingBankMeta(rpcUrl, accAddr),
  ]);
  const draftInner = CrowdfundingAbi.createDraft({
    accountingLedger: accAddr,
    escrowIdentity: newEscrowAddr,
    rewardVoucherHfs: ZERO_ADDR,
    bankingOracle: myId,
    campaignMode,
    baseTarget: cleanTarget,
    durationBlocks,
    title: String(title || 'Pre-Order Draft').slice(0, 32),
    rewardSkus: cleanSkus,
    budgetTiers: cleanTiers,
  });

  const cleanCo = cleanEntityDisplayName(companyName).slice(0, 42);
  const regLabel = `${cleanCo} — ${String(title || 'Pre-Order Draft').trim()}`.slice(0, 62);
  const compactMeta = {
    co: cleanCo,
    cat: String(category || 'Design & Tech').slice(0, 24),
    loc: String(location || 'Singapore').slice(0, 28),
    sub: String(subtitle || '').slice(0, 140),
    viaAcc: supportsViaAcc ? 1 : 0,
  };

  const propTargets = Array.from(
    new Set(
      [
        myId,
        newCfAddr,
        newEscrowAddr,
        accAddr,
        chrAddr,
        charterRegistry,
        bankMeta?.bankLedger,
        reg,
      ].filter((a) => a && a !== ZERO_ADDR)
    )
  );
  const cfRegType = await resolveCrowdfundingRegistryType(rpcUrl, reg, chCf);
  await sendOrderedAccountBatch({
    rpcUrl,
    privateKey: myPriv,
    eoa: myEoa,
    txSpecs: [
      {
        label: 'createDraft',
        to: myId,
        data: encodeAbi('execute(address,bytes)', [
          ['address', newCfAddr],
          ['bytes', hexToBytes(draftInner)],
        ]),
        gasLimit: 8_800_000n,
        extraTargets: propTargets,
      },
      {
        label: 'registerCrowdfundingDraftHfs',
        to: reg,
        data: HfsRegistryAbi.registerInstance(
          cfRegType,
          newCfAddr,
          myId,
          regLabel,
          compactMeta
        ),
        gasLimit: 5_200_000n,
        extraTargets: [reg, newCfAddr, myId],
      },
    ],
  });

  await ensureEscrowIdentityRegistered({
    rpcUrl,
    manifest: resolvedManifest,
    escrowIdentityAddr: newEscrowAddr,
    signerPrivateKey: wallet?.keypair?.privateKey || '',
  });

  let dossierHash = ZERO_BYTES32;
  if (initialDossier && typeof initialDossier === 'object') {
    if (onStatus) onStatus('Step 3/3: Committing initial Studio Dossier snapshot on-chain…');
    const payloadObj = {
      v: 1,
      fullTitle: String(title || ''),
      category: String(category || 'Design & Tech'),
      location: String(location || 'Singapore'),
      subtitle: String(subtitle || ''),
      ...initialDossier,
    };
    const up = await uploadCampaignMediaBlob({
      wallet,
      rpcUrl,
      crowdfundingAddr: newCfAddr,
      bytes: JSON.stringify(payloadObj),
      label: 'initial dossier',
    });
    dossierHash = up.blobHash;
    const setInner = CrowdfundingAbi.setDossierHash(dossierHash);
    await sendOrderedAccountBatch({
      rpcUrl,
      privateKey: myPriv,
      eoa: myEoa,
      txSpecs: [
        {
          to: myId,
          data: encodeAbi('execute(address,bytes)', [
            ['address', newCfAddr],
            ['bytes', hexToBytes(setInner)],
          ]),
          gasLimit: 5_500_000n,
          extraTargets: [myId, newCfAddr, chrAddr],
        },
      ],
    });
    _dossierJsonCache.set(`${newCfAddr}:${dossierHash}`, payloadObj);
  }

  return {
    crowdfundingAddr: newCfAddr,
    escrowIdentity: newEscrowAddr,
    accountingLedger: accAddr,
    corporateCharter: chrAddr,
    dossierHash,
    label: regLabel,
    meta: compactMeta,
  };
}

/**
 * Stage 2A of Two-Stage Creator Flow (Campaign Studio Save):
 * Updates core campaign settings, reward SKUs, and IFRS stretch budget tiers via `updateDraftSpec`,
 * uploads the structured `dossier` JSON (`cover`, `gallery[]`, `story`, `specs[]`, `shippingTimeline[]`,
 * `risks`, `skuDetails[]`) via `storeMediaChunk`, and pins `setDossierHash(dossierHash)`.
 */
export async function saveCrowdfundingStudioDraft({
  wallet,
  rpcUrl = getDefaultNodeWsUrl(),
  crowdfundingAddr,
  campaignMode = CROWDFUNDING_MODE.MULTI_TIER_GROWTH_BUDGET,
  baseTarget = 50_000,
  durationBlocks = 28_800,
  title = 'Campaign Draft',
  rewardSkus = [],
  budgetTiers = [],
  dossier = {},
  onStatus = null,
}) {
  const cfAddr = String(crowdfundingAddr || '').toLowerCase();
  if (!cfAddr || cfAddr === ZERO_ADDR) throw new Error('Missing Crowdfunding HFS address');

  const idRec = await wallet.ensureIdentityWithPrompt({ rpcUrl, appName: 'Campaign Studio' });
  const myId = idRec.identityAddr.toLowerCase();
  const myEoa = wallet.keypair.address.toLowerCase();
  const myPriv = wallet.keypair.privateKey;
  const chrAddr = decodeAddrWord(await safeCall(rpcUrl, cfAddr, CrowdfundingAbi.associatedCharter())).toLowerCase();

  const cleanLaunchIso = String(dossier?.scheduledLaunchAtIso || '').trim();
  const parsedLaunchMs = Number(
    dossier?.scheduledLaunchAtMs || (cleanLaunchIso ? Date.parse(cleanLaunchIso) : 0) || 0
  );
  const scheduledLaunchAtMs =
    Number.isFinite(parsedLaunchMs) && parsedLaunchMs > 0 ? Math.round(parsedLaunchMs) : 0;
  const scheduledLaunchAtIso =
    scheduledLaunchAtMs > 0 ? new Date(scheduledLaunchAtMs).toISOString() : '';

  const dossierPayload = {
    v: 1,
    updatedAtMs: Date.now(),
    fullTitle: String(dossier?.fullTitle || title || '').trim(),
    category: String(dossier?.category || 'Design & Tech').trim(),
    location: String(dossier?.location || 'Singapore').trim(),
    subtitle: String(dossier?.subtitle || '').trim(),
    scheduledLaunchAtIso,
    scheduledLaunchAtMs,
    cover: dossier?.cover || null,
    gallery: Array.isArray(dossier?.gallery) ? dossier.gallery : [],
    story: String(dossier?.story || '').trim(),
    specs: Array.isArray(dossier?.specs) ? dossier.specs : [],
    shippingTimeline: Array.isArray(dossier?.shippingTimeline) ? dossier.shippingTimeline : [],
    risks: String(dossier?.risks || '').trim(),
    skuDetails: Array.isArray(dossier?.skuDetails) ? dossier.skuDetails : [],
  };

  const dossierJsonBytes = utf8ToBytes(JSON.stringify(dossierPayload));
  const dossierBlobHash = keccak256Hex(dossierJsonBytes).toLowerCase();
  _dossierJsonCache.set(`${cfAddr}:${dossierBlobHash}`, dossierPayload);

  const [cfAcct, hasHex] = await Promise.all([
    slxNodeRpc(rpcUrl, 'slx_getAccount', [cfAddr]).catch(() => null),
    safeCall(rpcUrl, cfAddr, CrowdfundingAbi.hasMediaBlob(dossierBlobHash)),
  ]);
  const CROWDFUNDING_V3_HASH =
    '0x3586a7711e45e1ae1bfc30ce289eadce5d14bee02fad3e7193dacdaf8a1d51cc';
  const isCfV3 = String(cfAcct?.codeHash || '').toLowerCase() === CROWDFUNDING_V3_HASH;
  const alreadyUploaded = decodeUintWord(hasHex) > 0;
  const targets = [myId, cfAddr, chrAddr].filter((a) => a && a !== ZERO_ADDR);
  const cleanTitle = String(title || dossierPayload.fullTitle || 'Campaign Draft').slice(0, 32);

  if (dossierJsonBytes.length <= 16_000 && wallet?.executeIdentityBatch) {
    if (onStatus) onStatus('Saving campaign specification & dossier atomically in 1 transaction…');
    if (isCfV3) {
      await wallet.executeIdentityBatch(
        [
          {
            target: cfAddr,
            data: CrowdfundingAbi.saveDraftSpecAndDossier({
              campaignMode,
              baseTarget,
              durationBlocks,
              title: cleanTitle,
              rewardSkus,
              budgetTiers,
              dossierHash: dossierBlobHash,
              dossierBytes: alreadyUploaded ? new Uint8Array(0) : dossierJsonBytes,
            }),
            extraTargets: targets,
            fnLabel: 'saveDraftSpecAndDossier',
          },
        ],
        { rpcUrl, contractLabel: 'Crowdfunding', fnLabel: 'saveDraftSpecAndDossier' }
      );
    } else {
      const batchCalls = [];
      if (!alreadyUploaded) {
        batchCalls.push({
          target: cfAddr,
          data: CrowdfundingAbi.storeMediaChunk({
            blobHash: dossierBlobHash,
            chunkIndex: 0,
            totalChunks: 1,
            chunkBytes: dossierJsonBytes,
          }),
          extraTargets: targets,
          fnLabel: 'storeMediaChunk(dossier)',
        });
      }
      batchCalls.push(
        {
          target: cfAddr,
          data: CrowdfundingAbi.updateDraftSpec({
            campaignMode,
            baseTarget,
            durationBlocks,
            title: cleanTitle,
            rewardSkus,
            budgetTiers,
          }),
          extraTargets: targets,
          fnLabel: 'updateDraftSpec',
        },
        {
          target: cfAddr,
          data: CrowdfundingAbi.setDossierHash(dossierBlobHash),
          extraTargets: targets,
          fnLabel: 'setDossierHash',
        }
      );
      await wallet.executeIdentityBatch(batchCalls, {
        rpcUrl,
        contractLabel: 'Crowdfunding',
        fnLabel: 'saveCrowdfundingStudioDraft',
      });
    }
    return {
      crowdfundingAddr: cfAddr,
      dossierHash: dossierBlobHash,
      dossierByteLength: dossierJsonBytes.length,
    };
  }

  const up = await uploadCampaignMediaBlob({
    wallet,
    rpcUrl,
    crowdfundingAddr: cfAddr,
    bytes: dossierJsonBytes,
    label: 'campaign dossier',
    onStatus,
  });

  if (onStatus) onStatus('Saving updated campaign specification & dossier hash on-chain…');
  const updInner = CrowdfundingAbi.updateDraftSpec({
    campaignMode,
    baseTarget,
    durationBlocks,
    title: cleanTitle,
    rewardSkus,
    budgetTiers,
  });
  const setDossierInner = CrowdfundingAbi.setDossierHash(up.blobHash);

  if (wallet?.executeIdentityBatch) {
    await wallet.executeIdentityBatch(
      [
        { target: cfAddr, data: updInner, extraTargets: targets, fnLabel: 'updateDraftSpec' },
        { target: cfAddr, data: setDossierInner, extraTargets: targets, fnLabel: 'setDossierHash' },
      ],
      { rpcUrl, contractLabel: 'Crowdfunding' }
    );
  } else {
    await sendOrderedAccountBatch({
      rpcUrl,
      privateKey: myPriv,
      eoa: myEoa,
      txSpecs: [
        {
          to: myId,
          data: encodeAbi('execute(address,bytes)', [
            ['address', cfAddr],
            ['bytes', hexToBytes(updInner)],
          ]),
          gasLimit: 8_800_000n,
          extraTargets: targets,
        },
        {
          to: myId,
          data: encodeAbi('execute(address,bytes)', [
            ['address', cfAddr],
            ['bytes', hexToBytes(setDossierInner)],
          ]),
          gasLimit: 5_500_000n,
          extraTargets: targets,
        },
      ],
    });
  }

  return {
    crowdfundingAddr: cfAddr,
    dossierHash: up.blobHash,
    dossierByteLength: up.byteLength,
  };
}

/**
 * Stage 2B of Two-Stage Creator Flow (Lock Proposal & Publish Live / Submit to Board):
 * 1. Calls `lockDraftForBoard()` (`STATE_DRAFT (5)` -> `STATE_PENDING_BOARD_RESOLUTION (1)`),
 *    cryptographically freezing `dossierHash`, SKUs, and IFRS milestones into `specHash()`.
 * 2. Deploys & triggers a `CorporateCharter` `POLICY_BOARD_RESOLUTION` (`Authorization` HFS),
 *    binds it via `bindBoardResolution`, and signs `approveAndFinalizeAuth`.
 * 3. If Board quorum is satisfied (e.g., 1-director founder charter), immediately enacts
 *    `STATE_LIVE (2)` so backers can pledge right away!
 */
export async function lockAndSubmitCrowdfundingDraft({
  wallet,
  rpcUrl = getDefaultNodeWsUrl(),
  manifest = null,
  crowdfundingAddr,
  additionalDirectorPrivs = [],
  enactImmediatelyIfQuorum = true,
  onStatus = null,
}) {
  const cfAddr = String(crowdfundingAddr || '').toLowerCase();
  if (!cfAddr || cfAddr === ZERO_ADDR) throw new Error('Missing Crowdfunding HFS address');

  const resolvedManifest = manifest || (await SlxHfsCache.hydrateWithManifest()).manifest;
  const inst = resolvedManifest?.institutional;
  const chCf = resolvedManifest?.codeHashes?.crowdfunding;
  const chAuth = resolvedManifest?.codeHashes?.authorization;
  if (!inst || !chAuth) {
    throw new Error('Missing Authorization codeHash in Subnet 1 manifest');
  }

  const idRec = await wallet.ensureIdentityWithPrompt({ rpcUrl, appName: 'Campaign Studio' });
  const myId = idRec.identityAddr.toLowerCase();
  const myEoa = wallet.keypair.address.toLowerCase();
  const myPriv = wallet.keypair.privateKey;

  const sumHex = await safeCall(rpcUrl, cfAddr, CrowdfundingAbi.getCampaignSummary());
  const summary = decodeCampaignSummaryHex(sumHex);
  const accAddr = summary.accountingLedger;
  const chrAddr = summary.corporateCharter;
  const charterRegistry = await resolveAccountingIdentityRegistry(
    rpcUrl,
    accAddr,
    chrAddr,
    resolvedManifest
  );

  const [supportsViaAcc, dirCntHex, isDirHex, cfAcctInfo, accAcctInfo] = await Promise.all([
    probeSupportsViaAccounting(rpcUrl, accAddr, chCf),
    safeCall(rpcUrl, chrAddr, encodeAbi('directorCount()')),
    safeCall(rpcUrl, chrAddr, encodeAbi('isDirector(address)', [['address', myId]])),
    slxNodeRpc(rpcUrl, 'slx_getAccount', [cfAddr]).catch(() => null),
    accAddr && accAddr !== ZERO_ADDR
      ? slxNodeRpc(rpcUrl, 'slx_getAccount', [accAddr]).catch(() => null)
      : Promise.resolve(null),
  ]);
  const dirCnt = decodeUintWord(dirCntHex);
  const isMyDirector = decodeUintWord(isDirHex) === 1;
  const CF_V3_HASH = '0x3586a7711e45e1ae1bfc30ce289eadce5d14bee02fad3e7193dacdaf8a1d51cc';
  const ACC_V7_HASH = '0x6467c83a140d7d2cef1600189e3ce964fed8a73f8b19d7443a01129aedc5f330';
  const cfSupportsZeroQuorum = String(cfAcctInfo?.codeHash || '').toLowerCase() === CF_V3_HASH;
  const accSupportsZeroQuorum =
    String(accAcctInfo?.codeHash || '').toLowerCase() ===
      '0x6467c83a140d7d2cef1600189e3ce964fed8b73f8b19d7443a01129aedc5f330' ||
    String(accAcctInfo?.codeHash || '').toLowerCase() === ACC_V7_HASH;

  // Fast-path: 1-Director Board with ZERO_ADDR 1-of-1 quorum -> lock + activate LIVE in 1 single tx (0 CREATE)!
  if (
    enactImmediatelyIfQuorum &&
    dirCnt === 1 &&
    isMyDirector &&
    wallet?.executeIdentityBatch &&
    (cfSupportsZeroQuorum || (supportsViaAcc && accSupportsZeroQuorum))
  ) {
    if (summary.state !== CROWDFUNDING_STATE.DRAFT && summary.state !== CROWDFUNDING_STATE.PENDING_BOARD_RESOLUTION) {
      throw new Error(`Campaign is already in state ${summary.state}`);
    }
    if (onStatus) onStatus('Sole-Director Board Quorum — locking draft & publishing LIVE in 1 atomic transaction!');
    const calls = [];
    const baseTargets = [myId, cfAddr, chrAddr, accAddr, charterRegistry].filter(Boolean);
    if (summary.state === CROWDFUNDING_STATE.DRAFT) {
      calls.push({
        target: cfAddr,
        data: CrowdfundingAbi.lockDraftForBoard(),
        extraTargets: baseTargets,
        fnLabel: 'lockDraftForBoard',
      });
    }
    const useAcc = Boolean(supportsViaAcc && accSupportsZeroQuorum);
    calls.push({
      target: useAcc ? accAddr : cfAddr,
      data: useAcc
        ? AccountingCrowdfundingAbi.activateCrowdfundingCampaign(cfAddr, ZERO_ADDR)
        : CrowdfundingAbi.activateCampaign(ZERO_ADDR),
      extraTargets: baseTargets,
      fnLabel: 'activateCampaign(ZERO_ADDR)',
    });
    await wallet.executeIdentityBatch(calls, {
      rpcUrl,
      contractLabel: 'Crowdfunding',
      fnLabel: 'lockAndPublishSingleDirector',
    });
    return {
      crowdfundingAddr: cfAddr,
      boardAuthAddr: ZERO_ADDR,
      authStatus: 2,
      enactedLive: true,
    };
  }

  if (summary.state === CROWDFUNDING_STATE.DRAFT) {
    if (onStatus) onStatus('Step 1/3: Locking Campaign Studio draft & freezing dossier into specHash…');
    const lockInner = CrowdfundingAbi.lockDraftForBoard();
    await sendOrderedAccountBatch({
      rpcUrl,
      privateKey: myPriv,
      eoa: myEoa,
      txSpecs: [
        {
          label: 'lockDraftForBoard',
          to: myId,
          data: encodeAbi('execute(address,bytes)', [
            ['address', cfAddr],
            ['bytes', hexToBytes(lockInner)],
          ]),
          gasLimit: 6_800_000n,
          extraTargets: [myId, cfAddr, chrAddr, accAddr, charterRegistry].filter(Boolean),
        },
      ],
    });
  } else if (summary.state !== CROWDFUNDING_STATE.PENDING_BOARD_RESOLUTION) {
    throw new Error(`Campaign is already in state ${summary.state}`);
  }

  if (onStatus) onStatus('Step 2/3: Instantiating & signing CorporateCharter BOARD_RESOLUTION…');
  const [rAuth] = await sendOrderedAccountBatch({
    rpcUrl,
    privateKey: myPriv,
    eoa: myEoa,
    txSpecs: [
      {
        label: 'createBoardAuth',
        to: null,
        data: chAuth,
        gasLimit: 4_800_000n,
      },
    ],
  });
  const newAuthAddr = rAuth.contractAddress.toLowerCase();

  let actHashHex = '';
  let authTarget = cfAddr;
  if (supportsViaAcc) {
    const specHex = await safeCall(rpcUrl, cfAddr, CrowdfundingAbi.specHash());
    actHashHex = await safeCall(
      rpcUrl,
      accAddr,
      AccountingCrowdfundingAbi.hashActivateCrowdfundingCampaign(cfAddr, specHex.slice(0, 66))
    );
    authTarget = accAddr;
  } else {
    actHashHex = await safeCall(rpcUrl, cfAddr, CrowdfundingAbi.hashActivateCampaign());
    authTarget = cfAddr;
  }

  const authTargets = [myId, newAuthAddr, cfAddr, authTarget, chrAddr, accAddr, charterRegistry].filter(Boolean);
  const bindInner = CrowdfundingAbi.bindBoardResolution(newAuthAddr);
  const initAuthInner = encodeAbi(
    'initializeFromConstitution(address,address,address,bytes32,bytes32)',
    [
      ['address', charterRegistry],
      ['address', chrAddr],
      ['address', authTarget],
      ['bytes32', POLICY_BOARD_RESOLUTION_ID],
      ['bytes32', actHashHex.slice(0, 66)],
    ]
  );

  if (wallet?.executeIdentityBatch && additionalDirectorPrivs.length === 0) {
    const batchCalls = [
      { target: newAuthAddr, data: initAuthInner, extraTargets: authTargets, fnLabel: 'initializeFromCharter' },
      { target: cfAddr, data: bindInner, extraTargets: authTargets, fnLabel: 'bindBoardResolution' },
      {
        target: newAuthAddr,
        data: dirCnt <= 1 ? encodeAbi('approveAndFinalize()') : encodeAbi('approve()'),
        extraTargets: authTargets,
        fnLabel: dirCnt <= 1 ? 'approveAndFinalize' : 'approve',
      },
    ];
    if (dirCnt <= 1 && enactImmediatelyIfQuorum) {
      batchCalls.push({
        target: supportsViaAcc ? accAddr : cfAddr,
        data: supportsViaAcc
          ? AccountingCrowdfundingAbi.activateCrowdfundingCampaign(cfAddr, newAuthAddr)
          : CrowdfundingAbi.activateCampaign(newAuthAddr),
        extraTargets: authTargets,
        fnLabel: 'activateCampaign',
      });
    }
    await wallet.executeIdentityBatch(batchCalls, {
      rpcUrl,
      contractLabel: 'Crowdfunding',
      fnLabel: dirCnt <= 1 ? 'submitAndPublishBoardResolution' : 'submitBoardResolution',
    });
    const finalSt = decodeUintWord(await safeCall(rpcUrl, newAuthAddr, encodeAbi('status()')));
    const liveSum = decodeCampaignSummaryHex(
      await safeCall(rpcUrl, cfAddr, CrowdfundingAbi.getCampaignSummary())
    );
    return {
      crowdfundingAddr: cfAddr,
      boardAuthAddr: newAuthAddr,
      authStatus: finalSt,
      enactedLive: liveSum?.state === CROWDFUNDING_STATE.LIVE,
    };
  }

  await sendOrderedAccountBatch({
    rpcUrl,
    privateKey: myPriv,
    eoa: myEoa,
    txSpecs: [
      {
        label: 'initCharterAuth',
        to: myId,
        data: encodeAbi('initCharterAuth(address,address,address,address,bytes32,bytes32)', [
          ['address', newAuthAddr],
          ['address', charterRegistry],
          ['address', chrAddr],
          ['address', authTarget],
          ['bytes32', POLICY_BOARD_RESOLUTION_ID],
          ['bytes32', actHashHex.slice(0, 66)],
        ]),
        gasLimit: 6_200_000n,
        extraTargets: authTargets,
      },
      {
        label: 'bindBoardResolution',
        to: myId,
        data: encodeAbi('execute(address,bytes)', [
          ['address', cfAddr],
          ['bytes', hexToBytes(bindInner)],
        ]),
        gasLimit: 5_200_000n,
        extraTargets: authTargets,
      },
      {
        label: 'approveBoardResolution',
        to: myId,
        data: encodeAbi('approveAndFinalizeAuth(address)', [['address', newAuthAddr]]),
        gasLimit: 5_500_000n,
        extraTargets: authTargets,
      },
    ],
  });

  for (const coDir of additionalDirectorPrivs) {
    const coPriv = typeof coDir === 'string' ? coDir : coDir.priv;
    const coId = typeof coDir === 'object' && coDir.identityAddr ? coDir.identityAddr.toLowerCase() : '';
    if (!coPriv || !coId) continue;
    const stNow = decodeUintWord(await safeCall(rpcUrl, newAuthAddr, encodeAbi('status()')));
    if (stNow === 2) break;
    await sendOrderedAccountBatch({
      rpcUrl,
      privateKey: coPriv,
      eoa: computeAddress(coPriv).toLowerCase(),
      txSpecs: [
        {
          label: 'coDirectorApprove',
          to: coId,
          data: encodeAbi('approveAndFinalizeAuth(address)', [['address', newAuthAddr]]),
          gasLimit: 5_500_000n,
          extraTargets: [coId, newAuthAddr, chrAddr, charterRegistry].filter(Boolean),
        },
      ],
    });
  }

  const authStatus = decodeUintWord(await safeCall(rpcUrl, newAuthAddr, encodeAbi('status()')));
  let enactedLive = false;
  if (authStatus === 2 && enactImmediatelyIfQuorum) {
    if (onStatus) onStatus('Step 3/3: Board Quorum Passed — enacting campaign LIVE on Subnet 1!');
    const actInner = supportsViaAcc
      ? AccountingCrowdfundingAbi.activateCrowdfundingCampaign(cfAddr, newAuthAddr)
      : CrowdfundingAbi.activateCampaign(newAuthAddr);
    const actTarget = supportsViaAcc ? accAddr : cfAddr;
    await sendOrderedAccountBatch({
      rpcUrl,
      privateKey: myPriv,
      eoa: myEoa,
      txSpecs: [
        {
          label: 'activateCampaign',
          to: myId,
          data: encodeAbi('execute(address,bytes)', [
            ['address', actTarget],
            ['bytes', hexToBytes(actInner)],
          ]),
          gasLimit: 6_800_000n,
          extraTargets: [myId, actTarget, cfAddr, newAuthAddr, chrAddr, accAddr, charterRegistry].filter(Boolean),
        },
      ],
    });
    enactedLive = true;
  }

  return {
    crowdfundingAddr: cfAddr,
    boardAuthAddr: newAuthAddr,
    authStatus,
    enactedLive,
  };
}

/**
 * Co-sign and/or enact an already-locked `STATE_PENDING_BOARD_RESOLUTION (1)` campaign once
 * multi-director Board quorum reaches `status() === 2`.
 */
export async function signAndEnactPendingCrowdfundingBoard({
  wallet,
  rpcUrl = getDefaultNodeWsUrl(),
  manifest = null,
  crowdfundingAddr,
  onStatus = null,
}) {
  const cfAddr = String(crowdfundingAddr || '').toLowerCase();
  const resolvedManifest = manifest || (await SlxHfsCache.hydrateWithManifest()).manifest;
  const inst = resolvedManifest?.institutional;
  const chCf = resolvedManifest?.codeHashes?.crowdfunding;

  const idRec = await wallet.ensureIdentityWithPrompt({ rpcUrl, appName: 'Board Ratification' });
  const myId = idRec.identityAddr.toLowerCase();
  const myEoa = wallet.keypair.address.toLowerCase();
  const myPriv = wallet.keypair.privateKey;

  const sumHex = await safeCall(rpcUrl, cfAddr, CrowdfundingAbi.getCampaignSummary());
  const summary = decodeCampaignSummaryHex(sumHex);
  if (summary.state !== CROWDFUNDING_STATE.PENDING_BOARD_RESOLUTION) {
    throw new Error('Campaign is not awaiting Board Resolution');
  }
  const authAddr = summary.boardResolutionAuth;
  if (!authAddr || authAddr === ZERO_ADDR) {
    return lockAndSubmitCrowdfundingDraft({ wallet, rpcUrl, manifest: resolvedManifest, crowdfundingAddr: cfAddr, onStatus });
  }

  const charterRegistry = await resolveAccountingIdentityRegistry(
    rpcUrl,
    summary.accountingLedger,
    summary.corporateCharter,
    resolvedManifest
  );

  let authStatus = decodeUintWord(await safeCall(rpcUrl, authAddr, encodeAbi('status()')));
  const supportsViaAcc = await probeSupportsViaAccounting(rpcUrl, summary.accountingLedger, chCf);
  const actInner = supportsViaAcc
    ? AccountingCrowdfundingAbi.activateCrowdfundingCampaign(cfAddr, authAddr)
    : CrowdfundingAbi.activateCampaign(authAddr);
  const actTarget = supportsViaAcc ? summary.accountingLedger : cfAddr;
  const fullTargets = [
    myId,
    actTarget,
    cfAddr,
    authAddr,
    summary.corporateCharter,
    summary.accountingLedger,
    charterRegistry,
  ].filter(Boolean);

  if (wallet?.executeIdentityBatch) {
    if (authStatus === 2) {
      if (onStatus) onStatus('Board Quorum Reached — enacting campaign LIVE…');
      await wallet.executeIdentityBatch(
        [{ target: actTarget, data: actInner, extraTargets: fullTargets, fnLabel: 'activateCampaign' }],
        { rpcUrl, contractLabel: 'Crowdfunding' }
      );
      return { crowdfundingAddr: cfAddr, boardAuthAddr: authAddr, authStatus: 3, enactedLive: true };
    }
    // Check if our single vote will reach required stage weight so we can atomically vote + finalize + enact in 1 tx!
    const stageInfoHex = await safeCall(
      rpcUrl,
      authAddr,
      encodeAbi('stageInfo(uint64)', [['uint64', 0]])
    );
    const sb = hexToBytes(stageInfoHex || '0x');
    const reqW = sb.length >= 32 ? Number(decodeUintWord('0x' + bytesToHex(sb.slice(0, 32), false))) : 0;
    const curW = sb.length >= 64 ? Number(decodeUintWord('0x' + bytesToHex(sb.slice(32, 64), false))) : 0;
    const willCompleteQuorum = reqW > 0 && curW + 1 >= reqW;

    if (willCompleteQuorum) {
      if (onStatus) onStatus('Casting final Board vote & enacting campaign LIVE in 1 atomic transaction…');
      await wallet.executeIdentityBatch(
        [
          {
            target: authAddr,
            data: encodeAbi('approveAndFinalize()'),
            extraTargets: fullTargets,
            fnLabel: 'approveAndFinalize',
          },
          {
            target: actTarget,
            data: actInner,
            extraTargets: fullTargets,
            fnLabel: 'activateCampaign',
          },
        ],
        { rpcUrl, contractLabel: 'Crowdfunding', fnLabel: 'signAndEnactCampaign' }
      );
      return { crowdfundingAddr: cfAddr, boardAuthAddr: authAddr, authStatus: 3, enactedLive: true };
    }

    if (onStatus) onStatus('Signing CorporateCharter BOARD_RESOLUTION…');
    await wallet.executeIdentityBatch(
      [{ target: authAddr, data: encodeAbi('approve()'), extraTargets: fullTargets, fnLabel: 'approve' }],
      { rpcUrl, contractLabel: 'Authorization' }
    );
    authStatus = decodeUintWord(await safeCall(rpcUrl, authAddr, encodeAbi('status()')));
    return { crowdfundingAddr: cfAddr, boardAuthAddr: authAddr, authStatus, enactedLive: false };
  }

  if (authStatus !== 2) {
    if (onStatus) onStatus('Signing CorporateCharter BOARD_RESOLUTION…');
    await sendOrderedAccountBatch({
      rpcUrl,
      privateKey: myPriv,
      eoa: myEoa,
      txSpecs: [
        {
          label: 'approveBoardResolution',
          to: myId,
          data: encodeAbi('approveAndFinalizeAuth(address)', [['address', authAddr]]),
          gasLimit: 5_500_000n,
          extraTargets: [myId, authAddr, summary.corporateCharter, charterRegistry].filter(Boolean),
        },
      ],
    });
    authStatus = decodeUintWord(await safeCall(rpcUrl, authAddr, encodeAbi('status()')));
  }

  let enactedLive = false;
  if (authStatus === 2) {
    if (onStatus) onStatus('Board Quorum Reached — enacting campaign LIVE…');
    const supportsViaAcc = await probeSupportsViaAccounting(rpcUrl, summary.accountingLedger, chCf);
    const actInner = supportsViaAcc
      ? AccountingCrowdfundingAbi.activateCrowdfundingCampaign(cfAddr, authAddr)
      : CrowdfundingAbi.activateCampaign(authAddr);
    const actTarget = supportsViaAcc ? summary.accountingLedger : cfAddr;
    await sendOrderedAccountBatch({
      rpcUrl,
      privateKey: myPriv,
      eoa: myEoa,
      txSpecs: [
        {
          label: 'activateCampaign',
          to: myId,
          data: encodeAbi('execute(address,bytes)', [
            ['address', actTarget],
            ['bytes', hexToBytes(actInner)],
          ]),
          gasLimit: 6_800_000n,
          extraTargets: [
            myId,
            actTarget,
            cfAddr,
            authAddr,
            summary.corporateCharter,
            summary.accountingLedger,
            charterRegistry,
          ].filter(Boolean),
        },
      ],
    });
    enactedLive = true;
  }

  return {
    crowdfundingAddr: cfAddr,
    boardAuthAddr: authAddr,
    authStatus,
    enactedLive,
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
  const targets = Array.from(
    new Set(
      [
        myId,
        bankMeta.bankLedger,
        bankMeta.identityRegistry,
        summary.escrowIdentity,
        cfAddr,
        instRegistryFallback(summary),
      ].filter((a) => a && a !== ZERO_ADDR)
    )
  );
  const pledgeInner = CrowdfundingAbi.pledgeOnChain({
    skuIndex: sIdx,
    quantity: qty,
    voucherCommitment,
  });

  if (wallet?.executeIdentityBatch) {
    const transferDirectCd = encodeAbi('transferDirect(address,uint64)', [
      ['address', summary.escrowIdentity],
      ['uint64', scaledUnits],
    ]);
    const batchRes = await wallet.executeIdentityBatch(
      [
        {
          target: bankMeta.bankLedger,
          data: transferDirectCd,
          extraTargets: targets,
          fnLabel: 'transferDirect',
        },
        {
          target: cfAddr,
          data: pledgeInner,
          extraTargets: targets,
          fnLabel: 'pledgeOnChain',
        },
      ],
      {
        rpcUrl,
        contractLabel: 'Crowdfunding',
        fnLabel: `pledgeEscrowAndMintVoucher(sku=${sIdx}, qty=${qty})`,
      }
    );
    return {
      txHash: batchRes.txHash,
      totalUsd,
      rail: 'escrow',
    };
  }

  const [, rPledge] = await sendOrderedAccountBatch({
    rpcUrl,
    privateKey: myPriv,
    eoa: myEoa,
    txSpecs: [
      {
        label: 'transferBankBalance',
        to: myId,
        data: encodeAbi('transferBankBalance(address,address,uint64)', [
          ['address', bankMeta.bankLedger],
          ['address', summary.escrowIdentity],
          ['uint64', scaledUnits],
        ]),
        gasLimit: 5_500_000n,
        extraTargets: targets,
      },
      {
        label: 'pledgeOnChain',
        to: myId,
        data: encodeAbi('execute(address,bytes)', [
          ['address', cfAddr],
          ['bytes', hexToBytes(pledgeInner)],
        ]),
        gasLimit: 6_800_000n,
        extraTargets: targets,
      },
    ],
  });

  return {
    txHash: rPledge.transactionHash,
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
  await ensureCitizenIdentitySealed(wallet, myId, rpcUrl, resolvedManifest);
  const myEoa = wallet.keypair.address.toLowerCase();
  const myPriv = wallet.keypair.privateKey;

  const activeRegistry = await resolveIdentityActiveRegistry(rpcUrl, myId, resolvedManifest);
  if (!activeRegistry || activeRegistry === ZERO_ADDR) {
    throw new Error('Unable to resolve active IdentityRegistry on Subnet 1');
  }

  const pusdInfo = await ensureSettlementPusdForRegistry({
    rpcUrl,
    resolvedManifest,
    activeRegistry,
    myId,
    myEoa,
    myPriv,
  });
  const settlementPusd = pusdInfo.bankLedger;

  const sym =
    (tickerSymbol || cleanName.replace(/[^A-Za-z0-9]/g, '').toUpperCase().slice(0, 5) || 'CORP') +
    '-EQ';

  if (onStatus) onStatus(`Incorporating ${cleanName} (instantiating Charter & IFRS Accounting HFS)…`);
  const [rChr, rSh, rSc, rFr, rTr, rAc] = await sendOrderedAccountBatch({
    rpcUrl,
    privateKey: myPriv,
    eoa: myEoa,
    txSpecs: [
      { label: 'createCharter', to: null, data: ch.corporate_charter, gasLimit: 5_000_000n },
      { label: 'createShareLedger', to: null, data: ch.asset_ledger, gasLimit: 4_800_000n },
      { label: 'createShareCapital', to: null, data: ch.share_capital, gasLimit: 4_800_000n },
      { label: 'createFirstResAuth', to: null, data: ch.authorization, gasLimit: 4_800_000n },
      { label: 'createTreasuryIdentity', to: null, data: ch.identity, gasLimit: 4_800_000n },
      { label: 'createAccountingLedger', to: null, data: ch.accounting_ledger, gasLimit: 5_000_000n },
    ],
  });

  const newCharter = rChr.contractAddress.toLowerCase();
  const newShareLedger = rSh.contractAddress.toLowerCase();
  const newShareCapital = rSc.contractAddress.toLowerCase();
  const firstResAuth = rFr.contractAddress.toLowerCase();
  const newTreasuryIdentity = rTr.contractAddress.toLowerCase();
  const newAccountingLedger = rAc.contractAddress.toLowerCase();

  const candidateEscrow = (inst.dexEscrowIdentity || inst.merchantRevenueIdentity || '').toLowerCase();
  const [escrowValidInReg, keeperValidInReg] = await Promise.all([
    candidateEscrow ? isIdentityValidInRegistry(rpcUrl, activeRegistry, candidateEscrow) : Promise.resolve(false),
    inst.keeperIdentity ? isIdentityValidInRegistry(rpcUrl, activeRegistry, inst.keeperIdentity) : Promise.resolve(false),
  ]);
  const shareEscrowIdentity = escrowValidInReg ? candidateEscrow : myId;

  const u16BE = (n) => new Uint8Array([(n >> 8) & 0xff, n & 0xff]);
  const kH = (s) => keccak256Hex(utf8ToBytes(s));
  const execWrap = (target, innerHex) =>
    encodeAbi('execute(address,bytes)', [
      ['address', target],
      ['bytes', hexToBytes(innerHex)],
    ]);

  const bankOracles = keeperValidInReg
    ? Array.from(new Set([myId, inst.keeperIdentity.toLowerCase()]))
    : [myId];
  const roleDefs = [
    { roleId: kH('ROLE_SHAREHOLDER'), members: [myId] },
    { roleId: kH('ROLE_DIRECTOR'), members: [myId] },
    { roleId: kH('ROLE_CEO'), members: [myId] },
    { roleId: kH('ROLE_TREASURY_MANAGER'), members: [myId] },
    { roleId: kH('ROLE_CHIEF_ACCOUNTANT'), members: [myId] },
    { roleId: kH('ROLE_BANK_ORACLE'), members: bankOracles },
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

  const winBlks = 120;
  const ratifyWinBlks = 360;
  const founderStageSpec = packPolicy(100_000, [
    { reqW: 1, exp: 50_000, members: [{ id: myId, w: 1 }] },
  ]);
  const shSuperSpec = packPolicy(100_000, [
    { reqW: 75, exp: 50_000, roles: [{ id: kH('ROLE_SHAREHOLDER'), w: 1 }] },
  ]);
  const auctionSpec = packPolicy(50_000, [
    { reqW: 1, exp: winBlks, members: [{ id: myId, w: 1 }] },
    { reqW: 1, exp: winBlks, members: [{ id: myId, w: 1 }] },
    { reqW: 1, exp: winBlks, members: [{ id: myId, w: 1 }] },
  ]);
  const issuanceAuctionSpec = packPolicy(100_000, [
    { reqW: 1, exp: winBlks, roles: [{ id: kH('ROLE_SHAREHOLDER'), w: 1 }] },
    { reqW: 75, exp: ratifyWinBlks, roles: [{ id: kH('ROLE_SHAREHOLDER'), w: 1 }] },
  ]);

  const policyDefs = [
    { target: ZERO_ADDR, id: kH('FIRST_SHAREHOLDER_RESOLUTION'), spec: shSuperSpec },
    { target: ZERO_ADDR, id: kH('SUPER_GOVERNANCE'), spec: shSuperSpec },
    { target: ZERO_ADDR, id: kH('SHAREHOLDER_SUPERMAJORITY'), spec: shSuperSpec },
    { target: ZERO_ADDR, id: kH('BOARD_RESOLUTION'), spec: founderStageSpec },
    { target: newShareLedger, id: kH('SHARE_TRANSFER_AUCTION'), spec: auctionSpec },
    { target: ZERO_ADDR, id: kH('SHARE_ISSUANCE_AUCTION'), spec: issuanceAuctionSpec },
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

  const messagingAddr = (resolvedManifest?.fleetSocial?.messaging || ZERO_ADDR).toLowerCase();
  const keeperIdLow = keeperValidInReg ? (inst.keeperIdentity || '').toLowerCase() : '';
  const targets = Array.from(
    new Set([
      myId,
      activeRegistry,
      reg.toLowerCase(),
      settlementPusd,
      shareEscrowIdentity,
      newCharter,
      newShareLedger,
      newShareCapital,
      firstResAuth,
      newTreasuryIdentity,
      newAccountingLedger,
      ...(keeperIdLow && keeperIdLow !== ZERO_ADDR ? [keeperIdLow] : []),
      ...(messagingAddr && messagingAddr !== ZERO_ADDR ? [messagingAddr] : []),
    ])
  );

  if (onStatus) onStatus(`Configuring ${cleanName} Constitution, Cap Table & PUSD Accounting…`);
  const treasHdl = `tr_${newAccountingLedger.slice(2, 10)}`;
  const treasNick = `${cleanName.slice(0, 14).trim()} Tr ${newAccountingLedger.slice(2, 8)}`;

  // Only pin `hfsRegistry` as a strict `allowedAbiVersion > 0` verifier when `HfsRegistry` has
  // strict codeHash pinning configured for `SHARE_CAPITAL` and `IFRS_LEDGER`; otherwise pass
  // `ZERO_ADDR` for the strict verifier argument while still registering instances in `reg`.
  const [scVerHex, ifrsVerHex] = await Promise.all([
    safeCall(
      rpcUrl,
      reg,
      encodeAbi('allowedAbiVersion(bytes32,bytes32)', [
        ['bytes32', encodeHfsTypeId('SHARE_CAPITAL')],
        ['bytes32', ch.share_capital],
      ])
    ),
    safeCall(
      rpcUrl,
      reg,
      encodeAbi('allowedAbiVersion(bytes32,bytes32)', [
        ['bytes32', encodeHfsTypeId('IFRS_LEDGER')],
        ['bytes32', ch.accounting_ledger],
      ])
    ),
  ]);
  const scAllowedVer = decodeUintWord(scVerHex);
  const ifrsAllowedVer = decodeUintWord(ifrsVerHex);
  const strictHfsReg = scAllowedVer > 0 && ifrsAllowedVer > 0 ? reg : ZERO_ADDR;

  await sendOrderedAccountBatch({
    rpcUrl,
    privateKey: myPriv,
    eoa: myEoa,
    txSpecs: [
      {
        label: 'initCharter',
        to: myId,
        data: execWrap(
          newCharter,
          encodeAbi(
            'initializeEntityWithGovernance(address,string,string,string,address,address,bytes,bytes,bytes,bytes,bytes)',
            [
              ['address', activeRegistry],
              ['string', cleanName],
              ['string', String(jurisdiction || 'Singapore').slice(0, 32)],
              ['string', ''],
              ['address', strictHfsReg],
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
      },
      {
        label: 'initShareLedger',
        to: myId,
        data: execWrap(
          newShareLedger,
          encodeAbi('initialize(address,string,uint64,bytes,bytes)', [
            ['address', activeRegistry],
            ['string', sym],
            ['uint64', 0],
            ['bytes', shareAllocs],
            ['bytes', sharePerms],
          ])
        ),
        gasLimit: 8_800_000n,
        extraTargets: targets,
      },
      {
        label: 'initShareCapital',
        to: myId,
        data: execWrap(
          newShareCapital,
          encodeAbi('initialize(address,address,address,address)', [
            ['address', activeRegistry],
            ['address', newCharter],
            ['address', settlementPusd],
            ['address', shareEscrowIdentity],
          ])
        ),
        gasLimit: 7_800_000n,
        extraTargets: targets,
      },
      {
        label: 'initAccounting',
        to: myId,
        data: execWrap(
          newAccountingLedger,
          encodeAbi('initialize(address,address,address,address,address,string,string)', [
            ['address', activeRegistry],
            ['address', strictHfsReg],
            ['address', newCharter],
            ['address', settlementPusd],
            ['address', newTreasuryIdentity],
            ['string', treasHdl],
            ['string', treasNick],
          ])
        ),
        gasLimit: 7_800_000n,
        extraTargets: targets,
      },
      {
        label: 'pinAccounting',
        to: myId,
        data: execWrap(
          newCharter,
          encodeAbi('setAccountingLedger(address,address,address)', [
            ['address', newAccountingLedger],
            ['address', strictHfsReg],
            ['address', ZERO_ADDR],
          ])
        ),
        gasLimit: 6_500_000n,
        extraTargets: targets,
      },
    ],
  });

  await ensureEscrowIdentityRegistered({
    rpcUrl,
    manifest: resolvedManifest,
    escrowIdentityAddr: newTreasuryIdentity,
    signerPrivateKey: wallet?.keypair?.privateKey || '',
  });

  if (onStatus) onStatus(`Activating ${cleanName} Charter & registering in HfsRegistry…`);
  const actHashHex = await safeCall(rpcUrl, newCharter, encodeAbi('hashActivateCharter()'));

  await sendOrderedAccountBatch({
    rpcUrl,
    privateKey: myPriv,
    eoa: myEoa,
    txSpecs: [
      {
        label: 'initCharterAuth',
        to: myId,
        data: encodeAbi('initCharterAuth(address,address,address,address,bytes32,bytes32)', [
          ['address', firstResAuth],
          ['address', activeRegistry],
          ['address', newCharter],
          ['address', newCharter],
          ['bytes32', kH('FIRST_SHAREHOLDER_RESOLUTION')],
          ['bytes32', actHashHex.slice(0, 66)],
        ]),
        gasLimit: 5_800_000n,
        extraTargets: targets,
      },
      {
        label: 'consentToDirectorship',
        to: myId,
        data: execWrap(newCharter, encodeAbi('consentToDirectorship()')),
        gasLimit: 4_500_000n,
        extraTargets: targets,
      },
      {
        label: 'approveFirstResolution',
        to: myId,
        data: encodeAbi('approveAndFinalizeAuth(address)', [['address', firstResAuth]]),
        gasLimit: 5_200_000n,
        extraTargets: targets,
      },
      {
        label: 'activateCharter',
        to: myId,
        data: encodeAbi('activateCharter(address,address)', [
          ['address', newCharter],
          ['address', firstResAuth],
        ]),
        gasLimit: 5_800_000n,
        extraTargets: targets,
      },
      {
        label: 'registerCharterHfs',
        to: reg,
        data: HfsRegistryAbi.registerInstance('CORPORATE_CHARTER', newCharter, myId, cleanName, {
          sym,
          sh: newShareLedger,
          bk: settlementPusd,
          sc: newShareCapital,
          ac: newAccountingLedger,
          tr: newTreasuryIdentity,
        }),
        gasLimit: 5_200_000n,
        extraTargets: [reg, newCharter, myId],
      },
      ...(ifrsAllowedVer > 0
        ? [
            {
              label: 'registerIfrsHfs',
              to: reg,
              data: HfsRegistryAbi.registerInstance('IFRS_LEDGER', newAccountingLedger, myId, cleanName, {
                corporateCharter: newCharter,
                fiatLedger: settlementPusd,
                shareLedger: newShareLedger,
                treasuryIdentity: newTreasuryIdentity,
              }),
              gasLimit: 5_200_000n,
              extraTargets: [reg, newAccountingLedger, myId],
            },
          ]
        : []),
    ],
  });

  return {
    companyName: cleanName,
    corporateCharter: newCharter,
    accountingLedger: newAccountingLedger,
    shareLedger: newShareLedger,
    shareCapital: newShareCapital,
    treasuryIdentity: newTreasuryIdentity,
    fiatLedger: settlementPusd,
    identityRegistry: activeRegistry,
  };
}

