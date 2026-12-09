/**
 * @superlexicon/sdk/ui/identity-holdings-ui
 *
 * Identity-Centric Smart Contract Associations, Canonical PaperUSD (`PUSD`) Wallet
 * & Escrowed PUSD Breakdown Controller
 * (`💼 Holdings & Contracts` tab + compact Identity landing summary inside `mountSlxWalletHeader`).
 *
 * Queries live on-chain balances, equity stakes, governance roles, and active protocol escrows
 * from the perspective of the user's deployed `Identity` HFS across:
 *  1. 💵 ONE Canonical PaperUSD (`PUSD`) Wallet Ledger (`Available Wallet PUSD`)
 *  2. 🔒 Escrowed `PUSD` Locked in Active Orders & Positions Across Smart Contracts
 *  3. 📈 Equity, Share Capital & `CorporateCharter` Directorships
 */

import { hexToBytes, bytesToHex, computeAddress, signOrderedLexiconTx } from '../crypto.js';
import {
  ZERO_ADDR,
  shortHex,
  readU64BE,
  encodeAbi,
  decodeUintWord,
  decodeAddrWord,
  decodeAbiStringHex,
  normalizePaperFiatSymbol,
} from '../abi.js';
import { SlxHfsCache, slxNodeRpc } from '../rpc.js';
import { slxWaitForReceipt } from '../events.js';
import {
  HFS_ASSOC_STATUS,
  HFS_ASSOC_STATUS_LABELS,
  HFS_TYPES,
  UniqueIdentityRegistryAbi,
  resolveSovereignRegistryContext,
  fetchRegisteredHfsByType,
  fetchIdentityHfsAssociations,
} from '../identity.js';
import {
  HFS_TYPE_WORLD_CUP_PUSD_POOL,
  PUSD_UNIT_SCALE,
  WorldCupPaperPoolAbi,
  decodePaperAccountOverviewHex,
  formatPusdUnits,
} from '../lexi-world-cup.js';
import {
  WeatherInsuranceAbi,
  decodeWeatherAccountPortfolioHex,
} from '../weather-insurance.js';
import {
  BettingExchangeAbi,
  decodeTraderPortfolioHex,
} from '../betting-exchange.js';
import {
  RideExchangeAbi,
  decodeActorStateHex,
  decodeActiveBookSnapshotHex,
  decodeFuturesSliceHex,
} from '../ride-exchange.js';
import {
  USE_CASE_DEFS,
  USE_CASE_BLOTTER_LINKS,
  formatSignedPusd4,
  fetchUnifiedIdentityTxHistory,
  renderSingleDecodedTxRowHtml,
  renderTxHistoryByUseCaseHtml,
} from './identity-tx-history.js';

function decodeDexOrderHex(hex) {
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

function decodeBookDepthHex(hex) {
  if (!hex || hex === '0x') return { pendingCount: 0, bidCount: 0, askCount: 0 };
  const b = hexToBytes(hex);
  if (b.length < 96) return { pendingCount: 0, bidCount: 0, askCount: 0 };
  return {
    pendingCount: readU64BE(b, 24),
    bidCount: readU64BE(b, 56),
    askCount: readU64BE(b, 88),
  };
}

function esc(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function parseUint256BigInt(hex) {
  const clean = String(hex || '0x0').replace(/^0x/i, '').slice(0, 64) || '0';
  try {
    return BigInt('0x' + clean);
  } catch (_) {
    return 0n;
  }
}

function formatUnitsWithDecimals(rawUnits, decimals = 2) {
  const d = Math.max(0, Math.min(8, Number(decimals ?? 2)));
  const scale = 10 ** d;
  const val = Number(rawUnits || 0) / (scale || 1);
  const dispDec = d === 0 ? 0 : 2;
  return val.toLocaleString('en-US', {
    minimumFractionDigits: dispDec,
    maximumFractionDigits: dispDec,
  });
}

function formatPusd4(atomicUnits) {
  const val = Number(atomicUnits || 0) / PUSD_UNIT_SCALE;
  return `${val.toLocaleString('en-US', {
    minimumFractionDigits: 2,
    maximumFractionDigits: 2,
  })} PUSD`;
}

function isLikelyEquitySymbol(symbol = '', hintKind = '') {
  if (hintKind === 'equity') return true;
  if (hintKind === 'fiat') return false;
  const up = String(symbol || '').toUpperCase();
  return (
    up.endsWith('-EQ') ||
    up.endsWith('-ORD') ||
    up.endsWith('-SH') ||
    up.endsWith('-PREF') ||
    up.endsWith('-FUT') ||
    up.endsWith('-PRP') ||
    up.endsWith('-BNK') ||
    up.endsWith('-SEM') ||
    up.endsWith('-AI') ||
    up.endsWith('-GPU') ||
    up.endsWith('-LEO') ||
    up.endsWith('-BIO') ||
    up.endsWith('-REIT') ||
    up.endsWith('-GOLD') ||
    up.endsWith('-LITH') ||
    up.endsWith('-OIL') ||
    up.endsWith('-10Y') ||
    up.includes('SHARE') ||
    up.includes('EQUITY')
  );
}

const _ledgerMetaMemCache = new Map();

async function fetchLedgerMetadata(rpcUrl, ledgerAddr, fallbackSymbol = '', fallbackDecimals = null) {
  const low = String(ledgerAddr || '').toLowerCase();
  if (!low || low === ZERO_ADDR) return null;
  if (_ledgerMetaMemCache.has(low)) {
    return _ledgerMetaMemCache.get(low);
  }
  const [symHex, decHex, charterHex] = await Promise.all([
    slxNodeRpc(rpcUrl, 'eth_call', [{ to: low, data: encodeAbi('symbol()', []) }, 'latest']).catch(() => '0x'),
    slxNodeRpc(rpcUrl, 'eth_call', [{ to: low, data: encodeAbi('decimals()', []) }, 'latest']).catch(() => '0x'),
    slxNodeRpc(rpcUrl, 'eth_call', [{ to: low, data: encodeAbi('associatedCharter()', []) }, 'latest']).catch(() => '0x'),
  ]);

  let symbol = '';
  try {
    symbol = decodeAbiStringHex(symHex) || '';
  } catch (_) {}
  if (!symbol) symbol = fallbackSymbol || 'UNIT';

  let decimals = fallbackDecimals ?? 2;
  if (decHex && decHex !== '0x') {
    decimals = decodeUintWord(decHex);
  }
  const charterAddr = decodeAddrWord(charterHex);
  const meta = {
    addr: low,
    symbol,
    decimals,
    charterAddr: charterAddr && charterAddr !== ZERO_ADDR ? charterAddr.toLowerCase() : '',
  };
  _ledgerMetaMemCache.set(low, meta);
  return meta;
}

export function createIdentityHoldingsTabController({
  wallet,
  getRpcUrl,
  setStatus,
  requestRender,
  onSwitchTab,
  onUpdateWhitelist = null,
}) {
  const state = {
    loading: false,
    busy: false,
    loadedForIdentity: '',
    lastLoadedAt: 0,
    categoryFilter: 'all', // 'all' | 'fiat' | 'equity' | 'protocols'
    showZeroBalances: false,
    canonicalPusdAddr: '',
    canonicalPusdDecimals: 4,
    availablePusdUnits: 0, // scaled to 4 decimals (1 PUSD = 10,000)
    escrowedPusdUnits: 0,  // scaled to 4 decimals (1 PUSD = 10,000)
    pusdPoolAddr: '',
    instFaucetIdentity: '',
    instFaucetPriv: '',
    instRegistry: '',
    instCorporateCharter: '',
    fiatHoldings: [],
    equityHoldings: [],
    protocolHoldings: [],
    identityAssocItems: [],
    hfsAssociations: [],
    selectedAssocId: '',
    assocKindFilter: 'all', // 'all' | 'fiat' | 'charter' | 'protocol' | 'all-txs'
    assocSearchQuery: '',
    showSendPusdForm: false,
    sendPusdRecipient: '',
    sendPusdAmount: '',
    whitelistedCount: 0,
    txSummary: {
      items: [],
      fiatItems: [],
      groups: [],
      totalCount: 0,
      fiatCount: 0,
      nonFiatCount: 0,
      activeUseCaseCount: 0,
      fiatUseCaseCount: 0,
      totalInflowUnits: 0,
      totalOutflowUnits: 0,
    },
    txAppFilter: 'all',
    fiatOnlyTxHistory: true,
    showRawTxDetails: false,
  };

  async function hydrateFaucetManifestState() {
    if (state.canonicalPusdAddr && (state.instFaucetIdentity || state.pusdPoolAddr)) {
      return;
    }
    const { manifest } = await SlxHfsCache.hydrateWithManifest();
    const inst = manifest?.institutional || {};
    state.canonicalPusdAddr = String(
      manifest?.canonicalPusdLedger ||
        inst.fiatLedger ||
        manifest?.lexiWorldCup?.pusdLedger ||
        state.canonicalPusdAddr ||
        ''
    ).toLowerCase();
    state.pusdPoolAddr = String(
      manifest?.lexiWorldCup?.pusdPoolAddr || state.pusdPoolAddr || ''
    ).toLowerCase();
    state.instFaucetIdentity = String(
      inst.faucetIdentity || state.instFaucetIdentity || ''
    ).toLowerCase();
    state.instFaucetPriv = String(inst.faucetPriv || state.instFaucetPriv || '');
    state.instRegistry = String(inst.registry || state.instRegistry || '').toLowerCase();
    state.instCorporateCharter = String(
      inst.corporateCharter || state.instCorporateCharter || ''
    ).toLowerCase();
  }

  async function ensureLiveSealedIdentity(rpcUrl, appLabel = 'SuperLexicon Identity Holdings') {
    let idRec =
      typeof wallet.resolveVerifiedIdentity === 'function'
        ? await wallet.resolveVerifiedIdentity(rpcUrl, { force: true })
        : wallet.getIdentityRecord();

    if (!idRec?.identityAddr) {
      const savedNick = String(
        wallet.getPreferredNickname?.() || wallet.lastClearedIdentityNotice?.nickname || ''
      ).trim();
      if (savedNick && typeof wallet.deployUnifiedIdentityWithNickname === 'function') {
        setStatus(
          `♻️ Chain reset detected — automatically re-deploying your "${savedNick}" Identity HFS on Subnet 1…`
        );
        requestRender();
        idRec = await wallet.deployUnifiedIdentityWithNickname(savedNick, {
          rpcUrl,
          waitForRegistrySeal: true,
        });
      } else if (typeof wallet.ensureIdentityWithPrompt === 'function') {
        idRec = await wallet.ensureIdentityWithPrompt({
          rpcUrl,
          appName: appLabel,
        });
      }
    }

    const myId = String(idRec?.identityAddr || '').toLowerCase();
    if (!myId || myId === ZERO_ADDR) {
      throw new Error('Create your on-chain Identity HFS first.');
    }

    if (typeof wallet.awaitRegistrySeal === 'function') {
      const sealedOk = await wallet.awaitRegistrySeal(myId, {
        rpcUrl,
        onSealing: (_addr, meta) => {
          const suffix = meta?.blockNumber
            ? ` (Subnet 1 block #${meta.blockNumber}${meta.elapsedSec > 5 ? ` • ${meta.elapsedSec}s RF finality` : ''})`
            : '';
          setStatus(`⏳ Sealing your Identity HFS in Subnet 1 IdentityRegistry${suffix}…`);
          requestRender();
        },
      });
      if (sealedOk === false) {
        throw new Error('Identity HFS is not active on this chain; please re-create your Identity.');
      }
    }
    return myId;
  }

  async function sendIdentityExecTx(targetAddr, innerDataHex, extraTargets = [], fnLabel = 'execute') {
    const rpcUrl = getRpcUrl();
    const myIdAddr = await ensureLiveSealedIdentity(rpcUrl, 'SuperLexicon Identity Holdings');
    const priv = wallet.keypair?.privateKey;
    if (!priv) throw new Error('Keypair not available.');
    const myEoa = computeAddress(priv).toLowerCase();
    const nonce = BigInt(await slxNodeRpc(rpcUrl, 'eth_getTransactionCount', [myEoa, 'latest']));
    const execData = encodeAbi('execute(address,bytes)', [
      ['address', targetAddr],
      ['bytes', hexToBytes(innerDataHex)],
    ]);
    const uniqTargets = Array.from(
      new Set([myIdAddr, targetAddr, ...extraTargets].filter(Boolean).map((a) => a.toLowerCase()))
    );
    const signed = signOrderedLexiconTx({
      privateKey: priv,
      nonce,
      to: myIdAddr,
      data: execData,
      gasLimit: 9_200_000n,
      extraTargets: uniqTargets,
    });
    const txHash = await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [signed.raw]);
    const rcpt = await slxWaitForReceipt((m, p) => slxNodeRpc(rpcUrl, m, p), txHash, {
      timeoutMs: 40_000,
      fallbackPollMs: 320,
    });
    if (!rcpt || rcpt.status !== '0x1') {
      throw new Error(`${fnLabel} reverted (${txHash})`);
    }
    wallet.recordExternalRpcTx?.({
      txHash,
      rawTx: signed.raw,
      from: myEoa,
      to: myIdAddr,
      contractLabel: 'IdentityHoldings',
      fnLabel,
      dataHex: execData,
      blockNumber: Number(rcpt.blockNumber || 0),
      nonce: Number(nonce),
    });
    return rcpt;
  }

  async function scanDexEscrowAndShareHoldings(rpcUrl, myId, regDexRows) {
    const activeDexes = (regDexRows || []).filter((d) => d.status === 1 && d.primaryAddr);
    let totalDexEscrowedUnits = 0;
    let totalOpenBidOrders = 0;
    let totalOpenAskOrders = 0;
    const perMarketSummaries = [];

    // Process 3 DEX markets at a time so we never exceed jsonrpsee's per-WebSocket in-flight RPC cap
    for (let g = 0; g < activeDexes.length; g += 3) {
      const group = activeDexes.slice(g, g + 3);
      await Promise.all(
        group.map(async (dRow) => {
          const dexAddr = String(dRow.primaryAddr).toLowerCase();
          const ticker = dRow.meta?.baseSymbol || 'TOKEN';
          try {
            const [depthHex, cntHex] = await Promise.all([
              slxNodeRpc(rpcUrl, 'eth_call', [{ to: dexAddr, data: encodeAbi('bookDepth()', []) }, 'latest']).catch(() => '0x'),
              slxNodeRpc(rpcUrl, 'eth_call', [{ to: dexAddr, data: encodeAbi('orderCount()', []) }, 'latest']).catch(() => '0x'),
            ]);
            const depth = decodeBookDepthHex(depthHex);
            const totalOrders = decodeUintWord(cntHex);
            const totalBids = depth.bidCount || 0;
            const totalAsks = depth.askCount || 0;
            const pendScan = depth.pendingCount > 0 ? Math.min(6, totalOrders) : 0;
            if (totalBids === 0 && totalAsks === 0 && pendScan === 0) return;

            // Sample both head (best prices) and tail (deep resting limit orders) when book > 16
            const bidIdxs = [];
            if (totalBids <= 16) {
              for (let i = 0; i < totalBids; i++) bidIdxs.push(i);
            } else {
              for (let i = 0; i < 8; i++) bidIdxs.push(i);
              for (let i = totalBids - 8; i < totalBids; i++) bidIdxs.push(i);
            }
            const askIdxs = [];
            if (totalAsks <= 12) {
              for (let i = 0; i < totalAsks; i++) askIdxs.push(i);
            } else {
              for (let i = 0; i < 6; i++) askIdxs.push(i);
              for (let i = totalAsks - 6; i < totalAsks; i++) askIdxs.push(i);
            }
            const recentIds = [];
            for (let id = totalOrders; id > Math.max(0, totalOrders - pendScan); id--) {
              recentIds.push(id);
            }

            const [bids, asks, recents] = await Promise.all([
              Promise.all(
                bidIdxs.map((i) =>
                  slxNodeRpc(rpcUrl, 'eth_call', [
                    { to: dexAddr, data: encodeAbi('getOrderedBidAt(uint64)', [['uint64', i]]) },
                    'latest',
                  ])
                    .then(decodeDexOrderHex)
                    .catch(() => null)
                )
              ),
              Promise.all(
                askIdxs.map((i) =>
                  slxNodeRpc(rpcUrl, 'eth_call', [
                    { to: dexAddr, data: encodeAbi('getOrderedAskAt(uint64)', [['uint64', i]]) },
                    'latest',
                  ])
                    .then(decodeDexOrderHex)
                    .catch(() => null)
                )
              ),
              Promise.all(
                recentIds.map((id) =>
                  slxNodeRpc(rpcUrl, 'eth_call', [
                    { to: dexAddr, data: encodeAbi('getOrder(uint64)', [['uint64', id]]) },
                    'latest',
                  ])
                    .then(decodeDexOrderHex)
                    .catch(() => null)
                )
              ),
            ]);

            const seenOrderIds = new Set();
            let mktBidEscrowWholePusd = 0;
            let mktBids = 0;
            let mktAsks = 0;
            for (const ord of [...bids, ...asks, ...recents]) {
              if (!ord || ord.trader !== myId || ord.remQty <= 0) continue;
              if (ord.status !== 0 && ord.status !== 1) continue;
              if (seenOrderIds.has(ord.orderId)) continue;
              seenOrderIds.add(ord.orderId);
              if (ord.side === 1) {
                mktBids += 1;
                mktBidEscrowWholePusd += ord.remQty * ord.price;
              } else if (ord.side === 2) {
                mktAsks += 1;
              }
            }
            if (mktBids > 0 || mktAsks > 0) {
              totalDexEscrowedUnits += mktBidEscrowWholePusd * PUSD_UNIT_SCALE;
              totalOpenBidOrders += mktBids;
              totalOpenAskOrders += mktAsks;
              perMarketSummaries.push(
                `${ticker}: ${mktBids ? `${mktBids} Bid (${mktBidEscrowWholePusd.toLocaleString()} PUSD)` : ''}${mktBids && mktAsks ? ' + ' : ''}${mktAsks ? `${mktAsks} Ask` : ''}`
              );
            }
          } catch (_) {}
        })
      );
    }

    return {
      totalDexEscrowedUnits,
      totalOpenBidOrders,
      totalOpenAskOrders,
      perMarketSummaries,
    };
  }

  let refreshSeq = 0;

  async function refresh({ force = false, scanOlderBlocks = 0 } = {}) {
    await hydrateFaucetManifestState().catch(() => {});
    const rpcUrlForVerify = getRpcUrl();
    let idRec = wallet.getIdentityRecord();
    if (idRec?.identityAddr && typeof wallet.resolveVerifiedIdentity === 'function') {
      idRec = await wallet
        .resolveVerifiedIdentity(rpcUrlForVerify, { force })
        .catch(() => wallet.getIdentityRecord());
    }
    const myId = String(idRec?.identityAddr || '').toLowerCase();
    if (!myId || myId === ZERO_ADDR) {
      refreshSeq += 1;
      state.loading = false;
      state.loadedForIdentity = '';
      state.availablePusdUnits = 0;
      state.escrowedPusdUnits = 0;
      state.fiatHoldings = [];
      state.equityHoldings = [];
      state.protocolHoldings = [];
      state.identityAssocItems = [];
      state.hfsAssociations = [];
      state.whitelistedCount = 0;
      if (wallet.txHistory?.length) {
        const { manifest } = await SlxHfsCache.hydrateWithManifest().catch(() => ({ manifest: null }));
        state.txSummary = await fetchUnifiedIdentityTxHistory({
          rpcUrl: rpcUrlForVerify,
          wallet,
          myId: '',
          manifest,
        }).catch(() => state.txSummary);
      } else {
        state.txSummary = {
          items: [],
          groups: [],
          totalCount: 0,
          activeUseCaseCount: 0,
          totalInflowUnits: 0,
          totalOutflowUnits: 0,
        };
      }
      requestRender();
      return;
    }
    if (
      !force &&
      state.loadedForIdentity === myId &&
      Date.now() - state.lastLoadedAt < 3_000 &&
      !state.loading
    ) {
      return;
    }

    const mySeq = ++refreshSeq;
    state.loading = true;
    requestRender();

    try {
      const rpcUrl = getRpcUrl();
      const { manifest } = await SlxHfsCache.hydrateWithManifest();
      const inst = manifest?.institutional || {};
      const sec = manifest?.secondaryDeployments || {};
      const ifrsSec = manifest?.ifrsAccounting?.secondaryCompany || {};

      // Discover dynamic HFS instances + Identity whitelist in parallel
      const [regAssetLedgers, regCharters, regPusdPools, regDexClobs, assocRes] = await Promise.all([
        fetchRegisteredHfsByType('ASSET_LEDGER', { rpcUrl }).catch(() => []),
        fetchRegisteredHfsByType('CORPORATE_CHARTER', { rpcUrl }).catch(() => []),
        fetchRegisteredHfsByType(HFS_TYPE_WORLD_CUP_PUSD_POOL, { rpcUrl }).catch(() => []),
        fetchRegisteredHfsByType('DEX_CLOB', { rpcUrl }).catch(() => []),
        fetchIdentityHfsAssociations(rpcUrl, myId, { manifest }).catch(() => ({ items: [] })),
      ]);

      const allAssocItems = assocRes?.items || [];
      const wlItems = allAssocItems.filter((x) => x.status === HFS_ASSOC_STATUS.WHITELISTED);
      state.identityAssocItems = allAssocItems;
      state.whitelistedCount = wlItems.length;

      // Resolve Canonical PUSD Ledger & WorldCupPaperPool
      let pusdPoolAddr = String(manifest?.lexiWorldCup?.pusdPoolAddr || '').toLowerCase();
      if (!pusdPoolAddr && regPusdPools.length > 0) {
        const activePools = regPusdPools.filter((p) => p.status === 1);
        const chosenPool = activePools.length ? activePools[activePools.length - 1] : regPusdPools[regPusdPools.length - 1];
        pusdPoolAddr = String(chosenPool?.primaryAddr || '').toLowerCase();
      }

      const activeRegPusd = regAssetLedgers.find(
        (al) => al.status === 1 && (al.meta?.canonicalPusd || String(al.meta?.symbol || '').toUpperCase() === 'PUSD')
      );
      const canonicalPusdAddr = String(
        manifest?.canonicalPusdLedger ||
          activeRegPusd?.primaryAddr ||
          inst.fiatLedger ||
          manifest?.lexiWorldCup?.pusdLedger ||
          ''
      ).toLowerCase();

      state.canonicalPusdAddr = canonicalPusdAddr;
      state.pusdPoolAddr = pusdPoolAddr;
      state.instFaucetIdentity = String(inst.faucetIdentity || '').toLowerCase();
      state.instFaucetPriv = String(inst.faucetPriv || '');
      state.instRegistry = String(inst.registry || '').toLowerCase();
      state.instCorporateCharter = String(inst.corporateCharter || '').toLowerCase();

      // Build deduplicated ledger descriptor map:
      //  - ONLY ONE Canonical PaperUSD (`PUSD`) cash ledger!
      //  - Equity / Share / Commodity / Futures base asset ledgers under Equity!
      const ledgerMap = new Map();
      const addLedger = (addr, spec) => {
        const low = String(addr || '').toLowerCase();
        if (!/^0x[0-9a-f]{40}$/.test(low) || low === ZERO_ADDR) return;
        const prev = ledgerMap.get(low);
        if (!prev) {
          ledgerMap.set(low, { addr: low, ...spec });
        } else {
          ledgerMap.set(low, { ...spec, ...prev, addr: low });
        }
      };

      if (canonicalPusdAddr) {
        addLedger(canonicalPusdAddr, {
          label: 'PaperUSD — Universal Subnet 1 Wallet Balance',
          protocolName:
            'Shared across Storefront • 16 DEX Markets • Event Exchange • World Cup • Rides • WeatherShield • IFRS • 4D Jackpot',
          kind: 'fiat',
          fallbackSymbol: 'PUSD',
          fallbackDecimals: manifest?.canonicalPusdDecimals ?? 4,
          appHref: '/commerce.html',
          appLabel: '🛒 Storefront',
          isPusd: true,
          isCanonicalPusd: true,
          isUniversalFaucet: true,
        });
      }

      // Canonical Equity Share Ledgers
      addLedger(inst.shareLedger, {
        label: inst.companyName || 'Nvidya Systems Pte. Ltd. Common Shares',
        protocolName: 'CorporateCharter Cap Table',
        kind: 'equity',
        fallbackSymbol: inst.shareTicker || 'NVDAX-EQ',
        fallbackDecimals: 0,
        charterAddr: String(inst.corporateCharter || '').toLowerCase(),
        appHref: '/charter.html',
        appLabel: '🏛️ Charter',
      });
      addLedger(ifrsSec?.shareLedger, {
        label: ifrsSec?.name || 'Bostun Dynamix Common Shares',
        protocolName: 'CorporateCharter & IFRS Suite',
        kind: 'equity',
        fallbackSymbol: 'BDYNX-EQ',
        fallbackDecimals: 0,
        charterAddr: String(ifrsSec?.corporateCharter || '').toLowerCase(),
        appHref: '/charter.html',
        appLabel: '🏛️ Charter',
      });

      // Dynamically registered DEX base asset ledgers (only shown when non-zero unless user checks Show Zero)
      for (const dx of regDexClobs) {
        if (dx.status !== 1) continue;
        const shLed = String(dx.meta?.shareLedger || '').toLowerCase();
        const bSym = String(dx.meta?.baseSymbol || '');
        if (/^0x[0-9a-f]{40}$/.test(shLed) && shLed !== ZERO_ADDR && shLed !== canonicalPusdAddr) {
          addLedger(shLed, {
            label: dx.label || `${bSym} Listed DEX Asset`,
            protocolName: 'Spot & Futures DEX Market',
            kind: 'equity',
            fallbackSymbol: bSym || 'ASSET',
            fallbackDecimals: 0,
            appHref: '/dex.html',
            appLabel: '📈 Trade DEX',
          });
        }
      }

      // Dynamically registered `CORPORATE_CHARTER`s and their Share Ledgers
      const charterLabelMap = new Map();
      if (inst.corporateCharter) {
        charterLabelMap.set(String(inst.corporateCharter).toLowerCase(), inst.companyName || 'Nvidya Systems Pte. Ltd.');
      }
      if (ifrsSec?.corporateCharter) {
        charterLabelMap.set(String(ifrsSec.corporateCharter).toLowerCase(), ifrsSec.name || 'Bostun Dynamix Pte. Ltd.');
      }
      for (const ch of regCharters) {
        if (ch.status !== 1 || !ch.primaryAddr) continue;
        const chAddr = String(ch.primaryAddr).toLowerCase();
        if (!charterLabelMap.has(chAddr)) {
          charterLabelMap.set(chAddr, ch.label || `CorporateCharter · ${shortHex(chAddr)}`);
        }
        const shLed = String(ch.meta?.sh || ch.meta?.shareLedger || '').toLowerCase();
        if (/^0x[0-9a-f]{40}$/.test(shLed) && shLed !== ZERO_ADDR && shLed !== canonicalPusdAddr) {
          addLedger(shLed, {
            label: ch.label || 'Incorporated Equity Share Register',
            protocolName: 'CorporateCharter Cap Table',
            kind: 'equity',
            fallbackSymbol: ch.meta?.sym || ch.meta?.ticker || 'SHARES',
            fallbackDecimals: 0,
            charterAddr: chAddr,
            appHref: '/charter.html',
            appLabel: '🏛️ Charter',
          });
        }
      }

      // Include non-PUSD custom `ASSET_LEDGER`s or whitelisted custom tokens (never duplicate PUSD rows!)
      for (const al of regAssetLedgers) {
        if (al.status !== 1 || !al.primaryAddr) continue;
        const alLow = String(al.primaryAddr).toLowerCase();
        if (alLow === canonicalPusdAddr) continue;
        const symHint = String(al.meta?.symbol || '').toUpperCase();
        if (symHint === 'PUSD') continue;
        addLedger(alLow, {
          label: al.label || `AssetLedger · ${shortHex(alLow)}`,
          protocolName: al.meta?.app || 'HfsRegistry AssetLedger',
          kind: isLikelyEquitySymbol(symHint, al.meta?.kind) ? 'equity' : 'fiat',
          fallbackSymbol: symHint || 'UNIT',
          fallbackDecimals: al.meta?.decimals ?? 0,
          appHref: al.meta?.appHref || '/dex.html',
          appLabel: '↗ Open App',
        });
      }
      for (const wl of wlItems) {
        if (wl.typeName === 'ASSET_LEDGER' && wl.hfsAddr) {
          const wlLow = String(wl.hfsAddr).toLowerCase();
          if (wlLow === canonicalPusdAddr) continue;
          addLedger(wlLow, {
            label: wl.label || `Whitelisted AssetLedger · ${shortHex(wlLow)}`,
            protocolName: 'Whitelisted on Your Identity HFS',
            kind: 'equity',
            fallbackSymbol: 'TOKEN',
            fallbackDecimals: 0,
            appHref: '/dex.html',
            appLabel: '📈 DEX',
          });
        }
      }

      // Query balances + metadata for all tracked AssetLedgers in parallel!
      const ledgerEntries = Array.from(ledgerMap.values());
      const evaluatedLedgers = await Promise.all(
        ledgerEntries.map(async (item) => {
          const [meta, balHex, supHex] = await Promise.all([
            fetchLedgerMetadata(rpcUrl, item.addr, item.fallbackSymbol, item.fallbackDecimals),
            slxNodeRpc(rpcUrl, 'eth_call', [
              { to: item.addr, data: encodeAbi('balanceOf(address)', [['address', myId]]) },
              'latest',
            ]).catch(() => '0x0'),
            slxNodeRpc(rpcUrl, 'eth_call', [
              { to: item.addr, data: encodeAbi('totalSupply()', []) },
              'latest',
            ]).catch(() => '0x0'),
          ]);
          const rawBig = parseUint256BigInt(balHex);
          const rawBal = Number(rawBig);
          const totalSupply = Number(parseUint256BigInt(supHex));
          const rawSymbol = meta?.symbol || item.fallbackSymbol || 'UNIT';
          const decimals = meta?.decimals ?? item.fallbackDecimals ?? 0;
          const charterAddr = item.charterAddr || meta?.charterAddr || '';
          const finalKind = item.isCanonicalPusd
            ? 'fiat'
            : isLikelyEquitySymbol(rawSymbol, item.kind)
              ? 'equity'
              : item.kind || 'fiat';
          const symbol = finalKind === 'fiat' ? normalizePaperFiatSymbol(rawSymbol, 'PUSD') : rawSymbol;
          const ownershipPct =
            finalKind === 'equity' && totalSupply > 0 && rawBal > 0
              ? ((rawBal * 100) / totalSupply).toFixed(2)
              : null;

          return {
            ...item,
            symbol,
            decimals,
            charterAddr,
            kind: finalKind,
            rawBalance: rawBal,
            totalSupply,
            ownershipPct,
            formattedBalance: `${formatUnitsWithDecimals(rawBal, decimals)} ${symbol}`,
            isPusd: Boolean(item.isCanonicalPusd || symbol.toUpperCase() === 'PUSD'),
          };
        })
      );

      if (mySeq !== refreshSeq) return;

      // Compute Available Wallet PUSD (scaled to 4 decimals = 10,000 units per PUSD)
      const canonEntry = evaluatedLedgers.find((x) => x.isCanonicalPusd);
      if (canonEntry) {
        state.canonicalPusdDecimals = canonEntry.decimals;
        const dScale = canonEntry.decimals >= 0 ? 10 ** canonEntry.decimals : PUSD_UNIT_SCALE;
        state.availablePusdUnits = Math.round((canonEntry.rawBalance / dScale) * PUSD_UNIT_SCALE);
      } else {
        state.availablePusdUnits = 0;
      }

      // Query Directorship roles across CorporateCharters
      const charterAddrs = Array.from(charterLabelMap.keys());
      const charterRoleResults = await Promise.all(
        charterAddrs.map(async (chAddr) => {
          const [dirHex, pendHex] = await Promise.all([
            slxNodeRpc(rpcUrl, 'eth_call', [
              { to: chAddr, data: encodeAbi('isDirector(address)', [['address', myId]]) },
              'latest',
            ]).catch(() => '0x0'),
            slxNodeRpc(rpcUrl, 'eth_call', [
              { to: chAddr, data: encodeAbi('isPendingDirector(address)', [['address', myId]]) },
              'latest',
            ]).catch(() => '0x0'),
          ]);
          return {
            charterAddr: chAddr,
            companyLabel: charterLabelMap.get(chAddr) || `Charter · ${shortHex(chAddr)}`,
            isDirector: decodeUintWord(dirHex) === 1,
            isPendingDirector: decodeUintWord(pendHex) === 1,
          };
        })
      );

      const roleByCharter = new Map();
      for (const r of charterRoleResults) roleByCharter.set(r.charterAddr, r);

      const fiatHoldings = [];
      const equityHoldings = [];
      const coveredCharters = new Set();

      for (const led of evaluatedLedgers) {
        if (led.kind === 'equity') {
          const role = led.charterAddr ? roleByCharter.get(led.charterAddr) : null;
          if (led.charterAddr) coveredCharters.add(led.charterAddr);
          equityHoldings.push({
            ...led,
            isDirector: Boolean(role?.isDirector),
            isPendingDirector: Boolean(role?.isPendingDirector),
            hasAssociation:
              led.rawBalance > 0 || Boolean(role?.isDirector) || Boolean(role?.isPendingDirector),
          });
        } else if (led.isCanonicalPusd || led.rawBalance > 0) {
          // Only show the ONE Canonical PUSD ledger (plus any non-zero custom fiat token if ever minted)
          fiatHoldings.push({
            ...led,
            hasAssociation: led.rawBalance > 0 || Boolean(led.isCanonicalPusd),
          });
        }
      }

      for (const r of charterRoleResults) {
        if (coveredCharters.has(r.charterAddr)) continue;
        if (r.isDirector || r.isPendingDirector) {
          equityHoldings.push({
            addr: r.charterAddr,
            charterAddr: r.charterAddr,
            label: r.companyLabel,
            protocolName: 'CorporateCharter Board Governance',
            symbol: 'BOARD',
            decimals: 0,
            kind: 'equity',
            rawBalance: 0,
            totalSupply: 0,
            ownershipPct: null,
            formattedBalance: r.isDirector ? 'Active Director' : 'Pending Director',
            isDirector: r.isDirector,
            isPendingDirector: r.isPendingDirector,
            hasAssociation: true,
            appHref: '/charter.html',
            appLabel: '🏛️ Charter',
          });
        }
      }

      equityHoldings.sort((a, b) => {
        if (b.hasAssociation !== a.hasAssociation) return b.hasAssociation ? 1 : -1;
        return b.rawBalance - a.rawBalance;
      });

      // Query Active Protocol Positions & Exact Escrowed PUSD Across Smart Contracts!
      const wxAddr = String(manifest?.weatherInsurance?.contractAddr || '').toLowerCase();
      const bxAddr = String(manifest?.bettingExchange?.contractAddr || '').toLowerCase();
      const rxAddr = String(manifest?.rideExchange?.contractAddr || '').toLowerCase();

      const [wcAcctHex, wxPortHex, bxPortHex, rxActorHex, dexScan] = await Promise.all([
        pusdPoolAddr
          ? slxNodeRpc(rpcUrl, 'eth_call', [
              { to: pusdPoolAddr, data: WorldCupPaperPoolAbi.getAccountOverview(myId) },
              'latest',
            ]).catch(() => '0x')
          : Promise.resolve('0x'),
        wxAddr
          ? slxNodeRpc(rpcUrl, 'eth_call', [
              { to: wxAddr, data: WeatherInsuranceAbi.getAccountPortfolio(myId) },
              'latest',
            ]).catch(() => '0x')
          : Promise.resolve('0x'),
        bxAddr
          ? slxNodeRpc(rpcUrl, 'eth_call', [
              { to: bxAddr, data: BettingExchangeAbi.getTraderPortfolio(myId) },
              'latest',
            ]).catch(() => '0x')
          : Promise.resolve('0x'),
        rxAddr
          ? slxNodeRpc(rpcUrl, 'eth_call', [
              { to: rxAddr, data: RideExchangeAbi.getActorState(myId) },
              'latest',
            ]).catch(() => '0x')
          : Promise.resolve('0x'),
        scanDexEscrowAndShareHoldings(rpcUrl, myId, regDexClobs),
      ]);

      const protocolHoldings = [];
      let totalEscrowedPusdUnits = 0;

      // 1. Spot & Futures DEX Limit Order Escrow (across all 16 DEX markets!)
      const dexPrimaryAddr = String(inst.dexClob || regDexClobs[0]?.primaryAddr || '').toLowerCase();
      if (dexPrimaryAddr) {
        const hasDex = dexScan.totalOpenBidOrders > 0 || dexScan.totalOpenAskOrders > 0;
        totalEscrowedPusdUnits += dexScan.totalDexEscrowedUnits;
        protocolHoldings.push({
          id: 'dex-clob-suite',
          icon: '📈',
          label: 'Spot, Commodities & Futures DEX Orderbooks (16 Markets)',
          addr: dexPrimaryAddr,
          hasActive: hasDex,
          escrowedPusdUnits: dexScan.totalDexEscrowedUnits,
          headline: hasDex
            ? `${dexScan.totalOpenBidOrders} Resting Bid(s) • ${dexScan.totalOpenAskOrders} Resting Ask(s)`
            : '0 Open Limit Orders',
          subline: hasDex
            ? dexScan.perMarketSummaries.join(' • ')
            : 'Escrows PUSD only while your limit BUY orders rest on the orderbook',
          appHref: '/dex.html',
          appLabel: '📈 Open DEX',
        });
      }

      // 2. Peer-to-Peer Event & World Cup 2-Sided Exchange (`BettingExchange`)
      if (bxAddr) {
        const bxPort = decodeTraderPortfolioHex(bxPortHex);
        const activePos = bxPort.positions.filter(
          (p) => p.longLots + p.reservedLongLots + p.shortLots + p.reservedShortLots > 0 && !p.settledClaimed
        );
        const orderEscrowUnits = bxPort.openOrders.reduce((acc, o) => acc + (o.escrowedUnits || 0), 0);
        const posEscrowUnits = activePos.reduce(
          (acc, p) => acc + (p.longCostUnits || 0) + (p.shortLiabUnits || 0),
          0
        );
        const bxEscrowUnits = orderEscrowUnits + posEscrowUnits;
        totalEscrowedPusdUnits += bxEscrowUnits;
        const hasBx = activePos.length > 0 || bxPort.openOrders.length > 0;
        const detailParts = [];
        if (bxPort.openOrders.length > 0) {
          detailParts.push(`Orders: ${formatPusd4(orderEscrowUnits)}`);
        }
        if (activePos.length > 0) {
          detailParts.push(`Active YES/NO Collateral: ${formatPusd4(posEscrowUnits)}`);
        }
        protocolHoldings.push({
          id: 'event-exchange',
          icon: '🎯',
          label: 'Peer-to-Peer Event & World Cup 2-Sided Exchange',
          addr: bxAddr,
          hasActive: hasBx,
          escrowedPusdUnits: bxEscrowUnits,
          headline: hasBx
            ? `${activePos.length} Active YES/NO Position(s) • ${bxPort.openOrders.length} Resting Order(s)`
            : '0 Active Orders or Positions',
          subline: detailParts.length
            ? detailParts.join(' • ')
            : 'Escrows PUSD in protocol custody for resting Support YES / Counter NO orders & open positions',
          appHref: '/lexi-world-cup.html',
          appLabel: '⚽ World Cup Exchange',
        });
      }

      // 3. Lexi World Cup 7-Outcome Forecast Pool (`WorldCupPaperPool`)
      if (pusdPoolAddr) {
        const wcAcct = decodePaperAccountOverviewHex(wcAcctHex);
        const wcEscrowUnits = (wcAcct.activeEscrowedUnits || 0) + (wcAcct.claimableUnits || 0);
        totalEscrowedPusdUnits += wcEscrowUnits;
        const hasActiveWc = wcAcct.openTicketCount > 0 || wcAcct.claimableUnits > 0;
        const summaryParts = [];
        if (wcAcct.openTicketCount > 0) {
          summaryParts.push(`${wcAcct.openTicketCount} Live Forecast Entry (${formatPusdUnits(wcAcct.liveMarkValueUnits)} mark)`);
        }
        if (wcAcct.claimableUnits > 0) {
          summaryParts.push(`+${formatPusdUnits(wcAcct.claimableUnits)} Ready to Claim`);
        }
        protocolHoldings.push({
          id: 'world-cup-pusd',
          icon: '⚽',
          label: 'Lexi World Cup — 7-Outcome Match Forecast Pool',
          addr: pusdPoolAddr,
          hasActive: hasActiveWc,
          escrowedPusdUnits: wcEscrowUnits,
          headline: summaryParts.length ? summaryParts.join(' • ') : '0 Open Pool Entries',
          subline:
            wcAcct.lifetimePaidOutUnits > 0
              ? `Cumulative Settled Returns: ${formatPusdUnits(wcAcct.lifetimePaidOutUnits)}`
              : 'Escrows PUSD in tournament pool until full-time settlement',
          claimablePusdUnits: wcAcct.claimableUnits,
          appHref: '/lexi-world-cup.html',
          appLabel: '⚽ World Cup',
        });
      }

      // 4. WeatherShield Parametric Insurance & Cat-Bond Exchange (`WeatherInsurance`)
      if (wxAddr) {
        const wxPort = decodeWeatherAccountPortfolioHex(wxPortHex);
        const activePolicies = wxPort.positions.filter(
          (p) =>
            p.insuredLots + p.reservedInsuredLots + p.underwrittenLots + p.reservedUnderwrittenLots > 0 &&
            !p.settledClaimed
        );
        const wxOrderEscrow = wxPort.openOrders.reduce((acc, o) => acc + (o.escrowedUnits || 0), 0);
        const wxPosEscrow = activePolicies.reduce(
          (acc, p) => acc + (p.premiumPaidUnits || 0) + (p.reserveLockedUnits || 0),
          0
        );
        const wxEscrowUnits = wxOrderEscrow + wxPosEscrow;
        totalEscrowedPusdUnits += wxEscrowUnits;
        const hasWx = activePolicies.length > 0 || wxPort.openOrders.length > 0;
        protocolHoldings.push({
          id: 'weather-insurance',
          icon: '⛈️',
          label: 'WeatherShield Parametric Insurance & Catastrophe Pool',
          addr: wxAddr,
          hasActive: hasWx,
          escrowedPusdUnits: wxEscrowUnits,
          headline: hasWx
            ? `${activePolicies.length} Active Policy Position(s) • ${wxPort.openOrders.length} Open Order(s)`
            : '0 Active Policies',
          subline: hasWx
            ? `Orders: ${formatPusd4(wxOrderEscrow)} • Policy Reserves: ${formatPusd4(wxPosEscrow)}`
            : 'Statutory PUSD reserve escrow for parametric coverage & catastrophe bonds',
          appHref: '/weather-insurance.html',
          appLabel: '⛈️ WeatherShield',
        });
      }

      // 5. Singapore Metro Ride Service Futures Exchange (`RideExchange`)
      if (rxAddr) {
        const rx = decodeActorStateHex(rxActorHex);
        let rxEscrowCents = 0;
        if (rx.activeBidId > 0 || rx.activeRiderFuturesId > 0) {
          const [bookHex, futHex] = await Promise.all([
            rx.activeBidId > 0
              ? slxNodeRpc(rpcUrl, 'eth_call', [{ to: rxAddr, data: RideExchangeAbi.getActiveBookSnapshot() }, 'latest']).catch(() => '0x')
              : Promise.resolve('0x'),
            rx.activeRiderFuturesId > 0
              ? slxNodeRpc(rpcUrl, 'eth_call', [{ to: rxAddr, data: RideExchangeAbi.getFuturesSlice(0, 24) }, 'latest']).catch(() => '0x')
              : Promise.resolve('0x'),
          ]);
          if (rx.activeBidId > 0) {
            const bk = decodeActiveBookSnapshotHex(bookHex);
            const myBid = bk.bids.find((b) => b.orderId === rx.activeBidId || b.riderIdentity === myId);
            if (myBid) rxEscrowCents += myBid.escrowedCents || 0;
          }
          if (rx.activeRiderFuturesId > 0) {
            const fs = decodeFuturesSliceHex(futHex);
            const myFut = fs.items.find((f) => f.futuresId === rx.activeRiderFuturesId && f.status === 1);
            if (myFut) rxEscrowCents += myFut.totalCents || 0;
          }
        }
        const rxEscrowUnits = rxEscrowCents * 100; // 100 atomic units per cent (4 decimals)
        totalEscrowedPusdUnits += rxEscrowUnits;
        const hasRx =
          rx.activeAskId > 0 ||
          rx.activeBidId > 0 ||
          rx.activeDriverFuturesId > 0 ||
          rx.activeRiderFuturesId > 0;
        protocolHoldings.push({
          id: 'ride-exchange',
          icon: '🚖',
          label: 'Singapore Metro Ride Service Futures Exchange',
          addr: rxAddr,
          hasActive: hasRx,
          escrowedPusdUnits: rxEscrowUnits,
          headline:
            rx.activeDriverFuturesId || rx.activeRiderFuturesId
              ? `Live Ride Contract #${rx.activeDriverFuturesId || rx.activeRiderFuturesId}`
              : rx.activeBidId || rx.activeAskId
                ? `Active Ride Quote #${rx.activeBidId || rx.activeAskId}`
                : rx.completedRides > 0
                  ? `0 Active Rides (${rx.completedRides} Completed)`
                  : '0 Active Rides',
          subline: 'Escrows PUSD rider fare until GPS/telemetry drop-off completion',
          appHref: '/rides.html',
          appLabel: '🚖 Rides',
        });
      }

      protocolHoldings.sort((a, b) => {
        if ((b.escrowedPusdUnits || 0) !== (a.escrowedPusdUnits || 0)) {
          return (b.escrowedPusdUnits || 0) - (a.escrowedPusdUnits || 0);
        }
        return (b.hasActive ? 1 : 0) - (a.hasActive ? 1 : 0);
      });

      const txSummary = await fetchUnifiedIdentityTxHistory({
        rpcUrl,
        wallet,
        myId,
        manifest,
        regDexClobs,
        regCharters,
        regAssetLedgers,
        regPusdPools,
        canonicalPusdAddr,
        canonicalPusdDecimals: state.canonicalPusdDecimals,
        ledgerMetaByAddr: _ledgerMetaMemCache,
        scanOlderBlocks,
      }).catch(() => state.txSummary);

      if (mySeq !== refreshSeq) return;

      state.escrowedPusdUnits = totalEscrowedPusdUnits;
      state.fiatHoldings = fiatHoldings;
      state.equityHoldings = equityHoldings;
      state.protocolHoldings = protocolHoldings;
      state.txSummary = txSummary;
      state.loadedForIdentity = myId;
      state.lastLoadedAt = Date.now();
      synthesizeHfsAssociations(myId);
    } catch (_) {
    } finally {
      if (mySeq === refreshSeq) {
        state.loading = false;
        requestRender();
      }
    }
  }

  function inferHfsTypeFromAppKey(appKey, fallbackType = 'PRODUCT_LEDGER') {
    const map = {
      commerce: 'PRODUCT_LEDGER',
      dex: 'DEX_CLOB',
      betting: 'BETTING_EXCHANGE',
      'lexi-world-cup': 'LEXI_WORLD_CUP',
      rides: 'RIDE_EXCHANGE',
      'weather-insurance': 'WEATHER_INSURANCE',
      charter: 'CORPORATE_CHARTER',
      accounting: 'IFRS_LEDGER',
      crowdfunding: 'CROWDFUNDING',
      lottery: 'QUANTUM_LOTTERY',
      ballot: 'SECRET_BALLOT',
      social: 'SOCIAL_CHARTER',
      telephony: 'WEBRTC_SIGNAL',
      battleship: 'PHANTOM_FLEET',
      'cipher-noir': 'CIPHER_NOIR',
      hegemony: 'FRACTURED_HEGEMONY',
      'volatile-voles': 'VOLATILE_VOLES',
      jones: 'JONES_BLOCKCHAIN',
      'haltfree-ecosystem': 'HALTFREE_ECOSYSTEM',
      'swarm-mesh': 'SWARM_MESH',
      'hfs-ide': 'APP_STORE',
      'identity-faucet': 'ASSET_LEDGER',
    };
    const hit = map[appKey];
    if (hit && HFS_TYPES?.[hit]) return hit;
    if (HFS_TYPES?.[fallbackType]) return fallbackType;
    return Object.keys(HFS_TYPES || {})[0] || 'ASSET_LEDGER';
  }

  function synthesizeHfsAssociations(myIdInput = '') {
    const myId = String(myIdInput || state.loadedForIdentity || '').toLowerCase();
    const wlByAddr = new Map();
    for (const item of state.identityAssocItems || []) {
      const a = String(item?.hfsAddr || '').toLowerCase();
      if (/^0x[0-9a-f]{40}$/.test(a) && a !== ZERO_ADDR && a !== myId) {
        wlByAddr.set(a, item);
      }
    }

    const txsByAddr = new Map();
    const pushAddrTx = (addr, tx) => {
      const low = String(addr || '').toLowerCase();
      if (!/^0x[0-9a-f]{40}$/.test(low) || low === ZERO_ADDR || low === myId) return;
      let list = txsByAddr.get(low);
      if (!list) {
        list = [];
        txsByAddr.set(low, list);
      }
      if (!list.some((x) => x.txHash === tx.txHash)) {
        list.push(tx);
      }
    };

    for (const tx of state.txSummary?.items || []) {
      for (const a of tx.touchedAddrs || []) {
        pushAddrTx(a, tx);
      }
      if (tx.netPusdUnits !== 0 && state.canonicalPusdAddr) {
        pushAddrTx(state.canonicalPusdAddr, tx);
      }
      for (const ledAddr of Object.keys(tx.assetDeltaByAddr || {})) {
        pushAddrTx(ledAddr, tx);
      }
    }

    const collectUniqueTxs = (addrs) => {
      const seen = new Set();
      const out = [];
      for (const a of addrs || []) {
        for (const tx of txsByAddr.get(String(a || '').toLowerCase()) || []) {
          if (!seen.has(tx.txHash)) {
            seen.add(tx.txHash);
            out.push(tx);
          }
        }
      }
      out.sort((a, b) => {
        if (a.pending !== b.pending) return a.pending ? -1 : 1;
        if (b.blockNumber !== a.blockNumber) return b.blockNumber - a.blockNumber;
        return (b.txIndex || 0) - (a.txIndex || 0);
      });
      return out;
    };

    const coveredAddrs = new Set([ZERO_ADDR, myId, state.instFaucetIdentity].filter(Boolean));
    const list = [];

    // 1. Fiat Ledgers (Canonical PUSD & any active custom fiat AssetLedgers)
    for (const fiat of state.fiatHoldings || []) {
      const addr = String(fiat.addr || '').toLowerCase();
      if (!addr || coveredAddrs.has(addr)) continue;
      const txs = collectUniqueTxs([addr]);
      const wl = wlByAddr.get(addr) || null;
      const interacted =
        fiat.rawBalance > 0 ||
        (fiat.isCanonicalPusd && state.escrowedPusdUnits > 0) ||
        txs.length > 0 ||
        Boolean(wl);
      coveredAddrs.add(addr);
      if (!interacted && !state.showZeroBalances) continue;

      list.push({
        id: addr,
        kind: 'fiat',
        kindBadge: 'Fiat Ledger',
        typeName: wl?.typeName || 'ASSET_LEDGER',
        icon: '💵',
        title: fiat.isCanonicalPusd
          ? 'PaperUSD (PUSD) Fiat Ledger'
          : `${fiat.symbol} — ${fiat.label}`,
        subtitle: fiat.isCanonicalPusd
          ? 'Canonical Subnet 1 Fiat Settlement Ledger'
          : fiat.protocolName || 'AssetLedger HFS',
        primaryAddr: addr,
        shareLedgerAddr: '',
        relatedAddrs: [addr],
        metricBadge: fiat.formattedBalance,
        metricTone: fiat.rawBalance > 0 ? 'emerald' : 'slate',
        wlRecord: wl,
        fiatData: fiat,
        charterData: null,
        protoData: null,
        txs,
        netPusdUnits: txs.reduce((s, x) => s + (x.netPusdUnits || 0), 0),
        latestBlock: Math.max(wl?.updatedBlock || 0, txs[0]?.blockNumber || 0),
        appHref: fiat.appHref || '/commerce.html',
        appLabel: fiat.appLabel || '🛒 Storefront',
        priorityRank: fiat.isCanonicalPusd ? 100 : 80,
      });
    }

    // 2. Corporate Charters & Equity Shareholding Ledgers
    for (const eq of state.equityHoldings || []) {
      const eqAddr = String(eq.addr || '').toLowerCase();
      const chAddr = String(eq.charterAddr || '').toLowerCase();
      const primaryAddr = chAddr && chAddr !== ZERO_ADDR ? chAddr : eqAddr;
      if (!primaryAddr || coveredAddrs.has(primaryAddr)) {
        if (eqAddr) coveredAddrs.add(eqAddr);
        continue;
      }
      const relatedAddrs = Array.from(new Set([primaryAddr, eqAddr].filter(Boolean)));
      const txs = collectUniqueTxs(relatedAddrs);
      const wl = wlByAddr.get(primaryAddr) || (eqAddr ? wlByAddr.get(eqAddr) : null) || null;
      const interacted =
        Boolean(eq.hasAssociation) ||
        eq.rawBalance > 0 ||
        Boolean(eq.isDirector) ||
        Boolean(eq.isPendingDirector) ||
        txs.length > 0 ||
        Boolean(wl);
      for (const ra of relatedAddrs) coveredAddrs.add(ra);
      if (!interacted && !state.showZeroBalances) continue;

      const hasCharter = Boolean(chAddr && chAddr !== ZERO_ADDR);
      const metricBadge =
        eq.rawBalance > 0
          ? `${eq.formattedBalance}${eq.ownershipPct ? ` (${eq.ownershipPct}%)` : ''}`
          : eq.isDirector
            ? 'Board Director'
            : eq.isPendingDirector
              ? 'Pending Director'
              : `${txs.length} Tx${txs.length === 1 ? '' : 's'}`;

      list.push({
        id: primaryAddr,
        kind: 'charter',
        kindBadge: hasCharter ? 'Corporate Charter & Shares' : 'Share / Asset Ledger',
        typeName: wl?.typeName || (hasCharter ? 'CORPORATE_CHARTER' : 'ASSET_LEDGER'),
        icon: hasCharter ? '🏛️' : '📊',
        title: wl?.label || eq.label,
        subtitle: eq.protocolName || 'CorporateCharter Cap Table',
        primaryAddr,
        shareLedgerAddr: eqAddr && eqAddr !== primaryAddr ? eqAddr : '',
        relatedAddrs,
        metricBadge,
        metricTone: eq.rawBalance > 0 || eq.isDirector ? 'sky' : 'slate',
        wlRecord: wl,
        fiatData: null,
        charterData: eq,
        protoData: null,
        txs,
        netPusdUnits: txs.reduce((s, x) => s + (x.netPusdUnits || 0), 0),
        latestBlock: Math.max(wl?.updatedBlock || 0, txs[0]?.blockNumber || 0),
        appHref: eq.appHref || '/charter.html',
        appLabel: eq.appLabel || '🏛️ Charter',
        priorityRank: eq.rawBalance > 0 || eq.isDirector ? 90 : 60,
      });
    }

    // 3. Protocol Escrows & Markets (`protocolHoldings`)
    for (const proto of state.protocolHoldings || []) {
      const addr = String(proto.addr || '').toLowerCase();
      if (!addr || coveredAddrs.has(addr)) continue;
      const txs = collectUniqueTxs([addr]);
      const wl = wlByAddr.get(addr) || null;
      const interacted =
        Boolean(proto.hasActive) ||
        (proto.escrowedPusdUnits || 0) > 0 ||
        (proto.claimablePusdUnits || 0) > 0 ||
        txs.length > 0 ||
        Boolean(wl);
      coveredAddrs.add(addr);
      if (!interacted && !state.showZeroBalances) continue;

      const addrMeta = state.txSummary?.addrMetaByAddr?.[addr] || null;
      const metricBadge =
        (proto.escrowedPusdUnits || 0) > 0
          ? `🔒 ${formatPusd4(proto.escrowedPusdUnits)}`
          : proto.hasActive
            ? proto.headline
            : `${txs.length} Tx${txs.length === 1 ? '' : 's'}`;

      list.push({
        id: addr,
        kind: 'protocol',
        kindBadge: 'Protocol HFS',
        typeName: wl?.typeName || inferHfsTypeFromAppKey(addrMeta?.appKey || ''),
        icon: proto.icon || '🧩',
        title: wl?.label || proto.label,
        subtitle: proto.subline || 'Halt-Free Subroutine',
        primaryAddr: addr,
        shareLedgerAddr: '',
        relatedAddrs: [addr],
        metricBadge,
        metricTone: proto.hasActive || (proto.escrowedPusdUnits || 0) > 0 ? 'amber' : 'slate',
        wlRecord: wl,
        fiatData: null,
        charterData: null,
        protoData: proto,
        txs,
        netPusdUnits: txs.reduce((s, x) => s + (x.netPusdUnits || 0), 0),
        latestBlock: Math.max(wl?.updatedBlock || 0, txs[0]?.blockNumber || 0),
        appHref: proto.appHref || '/apps.html',
        appLabel: proto.appLabel || '↗ Open App',
        priorityRank: proto.hasActive || (proto.escrowedPusdUnits || 0) > 0 ? 78 : 50,
      });
    }

    // 4. All Remaining Interacted or Whitelisted HFS Contracts
    const allRemainingAddrs = new Set([...wlByAddr.keys(), ...txsByAddr.keys()]);
    for (const addr of allRemainingAddrs) {
      if (!addr || coveredAddrs.has(addr)) continue;
      coveredAddrs.add(addr);
      const txs = collectUniqueTxs([addr]);
      const wl = wlByAddr.get(addr) || null;
      const addrMeta = state.txSummary?.addrMetaByAddr?.[addr] || null;
      const uc = addrMeta?.appKey ? USE_CASE_DEFS[addrMeta.appKey] : null;
      const tSpec = wl?.typeName && HFS_TYPES?.[wl.typeName] ? HFS_TYPES[wl.typeName] : null;

      const title =
        wl?.label ||
        addrMeta?.sublabel ||
        (uc ? uc.title : '') ||
        (tSpec ? `${tSpec.shortLabel} (${shortHex(addr)})` : `HFS Contract ${shortHex(addr)}`);
      const icon = tSpec?.icon || uc?.icon || '🧩';
      const subtitle =
        uc && addrMeta?.sublabel && uc.title !== addrMeta.sublabel
          ? `${uc.title} • ${tSpec?.shortLabel || 'HFS'}`
          : tSpec?.shortLabel || uc?.title || 'On-Chain HFS Subroutine';
      const netPusd = txs.reduce((s, x) => s + (x.netPusdUnits || 0), 0);

      list.push({
        id: addr,
        kind: 'protocol',
        kindBadge: tSpec?.shortLabel || 'App / Protocol HFS',
        typeName: wl?.typeName || inferHfsTypeFromAppKey(addrMeta?.appKey || ''),
        icon,
        title,
        subtitle,
        primaryAddr: addr,
        shareLedgerAddr: '',
        relatedAddrs: [addr],
        metricBadge:
          txs.length > 0
            ? `${txs.length} Tx${txs.length === 1 ? '' : 's'}`
            : wl
              ? HFS_ASSOC_STATUS_LABELS[wl.status] || 'Associated'
              : 'Associated',
        metricTone: wl?.status === HFS_ASSOC_STATUS.WHITELISTED ? 'emerald' : 'slate',
        wlRecord: wl,
        fiatData: null,
        charterData: null,
        protoData: null,
        txs,
        netPusdUnits: netPusd,
        latestBlock: Math.max(wl?.updatedBlock || 0, txs[0]?.blockNumber || 0),
        appHref: uc?.appHref || '/code-auditor.html',
        appLabel: uc ? `${uc.icon} ${uc.shortTitle}` : '🔍 Audit HFS',
        priorityRank: 45,
      });
    }

    list.sort((a, b) => {
      if (b.priorityRank !== a.priorityRank) return b.priorityRank - a.priorityRank;
      if (b.latestBlock !== a.latestBlock) return b.latestBlock - a.latestBlock;
      return b.txs.length - a.txs.length;
    });

    state.hfsAssociations = list;
    if (
      state.selectedAssocId !== '__all_txs__' &&
      (!state.selectedAssocId || !list.some((x) => x.id === state.selectedAssocId))
    ) {
      state.selectedAssocId = list[0]?.id || '';
    }
  }

  function syncIdentityAssocItems(items = []) {
    state.identityAssocItems = Array.isArray(items) ? items : [];
    state.whitelistedCount = state.identityAssocItems.filter(
      (x) => x.status === HFS_ASSOC_STATUS.WHITELISTED
    ).length;
    if (state.loadedForIdentity) {
      synthesizeHfsAssociations(state.loadedForIdentity);
    }
  }

  function selectAssociationByAddr(rawAddr) {
    const low = String(rawAddr || '').toLowerCase();
    if (!low) return;
    const hit = (state.hfsAssociations || []).find(
      (a) => a.id === low || (a.relatedAddrs || []).includes(low)
    );
    if (hit) {
      state.assocKindFilter = 'all';
      state.assocSearchQuery = '';
      state.selectedAssocId = hit.id;
    }
  }

  function renderCompactSummaryCardHtml() {
    const idRec = wallet.getIdentityRecord();
    if (!idRec?.identityAddr) return '';

    const activeEquity = state.equityHoldings.filter((x) => x.hasAssociation);
    const activeProtos = state.protocolHoldings.filter((x) => x.hasActive);

    const chips = [];
    if (state.canonicalPusdAddr) {
      chips.push(
        `<span style="padding:0.2rem 0.55rem;border-radius:999px;background:rgba(16,185,129,0.18);border:1px solid rgba(52,211,153,0.5);color:#a7f3d0;font-family:monospace;font-size:0.71rem;font-weight:700;">💵 Available: ${esc(formatPusd4(state.availablePusdUnits))}</span>`
      );
      if (state.escrowedPusdUnits > 0) {
        chips.push(
          `<span style="padding:0.2rem 0.55rem;border-radius:999px;background:rgba(245,158,11,0.18);border:1px solid rgba(251,191,36,0.5);color:#fde68a;font-family:monospace;font-size:0.71rem;font-weight:700;">🔒 Escrowed: ${esc(formatPusd4(state.escrowedPusdUnits))}</span>`
        );
      }
    }
    for (const e of activeEquity.slice(0, 3)) {
      const tag =
        e.rawBalance > 0
          ? `📈 ${esc(e.formattedBalance)}${e.ownershipPct ? ` (${e.ownershipPct}%)` : ''}`
          : `🏛️ ${esc(e.label)}`;
      chips.push(
        `<span style="padding:0.2rem 0.52rem;border-radius:999px;background:rgba(56,189,248,0.15);border:1px solid rgba(56,189,248,0.45);color:#bae6fd;font-family:monospace;font-size:0.7rem;font-weight:700;">${tag}</span>`
      );
    }
    for (const p of activeProtos.slice(0, 2)) {
      chips.push(
        `<span style="padding:0.2rem 0.52rem;border-radius:999px;background:rgba(168,85,247,0.15);border:1px solid rgba(192,132,252,0.45);color:#e9d5ff;font-family:monospace;font-size:0.7rem;font-weight:700;">${p.icon} ${esc(p.headline)}</span>`
      );
    }
    const txCount = state.fiatOnlyTxHistory
      ? state.txSummary?.fiatCount ?? state.txSummary?.totalCount ?? 0
      : state.txSummary?.totalCount ?? 0;
    const txApps = state.fiatOnlyTxHistory
      ? state.txSummary?.fiatUseCaseCount ?? state.txSummary?.activeUseCaseCount ?? 0
      : state.txSummary?.activeUseCaseCount ?? 0;
    if (txCount > 0) {
      chips.push(
        `<span style="padding:0.2rem 0.52rem;border-radius:999px;background:rgba(217,70,239,0.15);border:1px solid rgba(232,121,249,0.45);color:#f5d0fe;font-family:monospace;font-size:0.7rem;font-weight:700;">💵 ${txCount} Fiat Tx${txCount === 1 ? '' : 's'} (${txApps} App${txApps === 1 ? '' : 's'})</span>`
      );
    }

    return `
      <div class="slx-panel-box" style="border-color:rgba(56,189,248,0.42);">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;flex-wrap:wrap;">
          <div>
            <strong style="color:#7dd3fc;font-size:0.82rem;">💼 Unified PaperUSD (<code>PUSD</code>) Wallet, Escrows &amp; Fiat History</strong>
            <div style="font-size:0.69rem;color:#94a3b8;margin-top:1px;">
              Single canonical <code>PUSD</code> balance, smart-contract escrows &amp; per-app fiat cashflow history for Identity <code>${shortHex(idRec.identityAddr)}</code>
            </div>
          </div>
          <div style="display:flex;gap:0.35rem;flex-wrap:wrap;">
            ${
              state.canonicalPusdAddr
                ? `<button type="button" class="slx-mini-btn emerald" data-hld-claim-pusd="1" ${state.busy ? 'disabled' : ''}>💧 +25,000 PUSD Faucet</button>`
                : ''
            }
            <button type="button" class="slx-mini-btn sky" data-hld-open-tab="holdings">
              💼 Wallet &amp; Escrows →
            </button>
            <button type="button" class="slx-mini-btn" data-hld-open-tab="txs">
              💵 Fiat Tx History${txCount > 0 ? ` (${txCount})` : ''} →
            </button>
          </div>
        </div>
        <div style="display:flex;gap:0.38rem;flex-wrap:wrap;margin-top:0.35rem;">
          ${
            state.loading && !chips.length
              ? `<span style="font-size:0.71rem;color:#94a3b8;font-family:monospace;">⏳ Querying canonical PUSD ledger &amp; active smart-contract escrows…</span>`
              : chips.length
                ? chips.join('')
                : `<span style="font-size:0.71rem;color:#cbd5e1;">Click <strong>💧 +25,000 PUSD Faucet</strong> to fund your single universal PaperUSD account across all SuperLexicon apps.</span>`
          }
        </div>
      </div>
    `;
  }

  function renderHtml() {
    const idRec = wallet.getIdentityRecord();
    if (!idRec?.identityAddr) {
      return `
        <div class="slx-panel-box">
          <strong style="color:#fde68a;font-size:0.83rem;">🪪 Deploy Your On-Chain Identity HFS First</strong>
          <div style="font-size:0.74rem;color:#cbd5e1;">
            In SuperLexicon, your universal PaperUSD (<code>PUSD</code>) cash account, Corporate Equity share registers, and protocol escrows belong directly to your sovereign <code>identity.wasm</code> smart contract.
          </div>
          <div>
            <button type="button" class="slx-mini-btn emerald" id="slxHldCreateIdentityBtn">🚀 Create On-Chain Identity Now</button>
          </div>
        </div>
      `;
    }

    const totalPusdUnits = state.availablePusdUnits + state.escrowedPusdUnits;
    const activeEqCount = state.equityHoldings.filter((x) => x.hasAssociation).length;
    const activeProtoCount = state.protocolHoldings.filter((x) => x.hasActive).length;
    const totalActiveCount = (state.availablePusdUnits > 0 ? 1 : 0) + activeEqCount + activeProtoCount;

    const shownFiat = state.fiatHoldings;
    const shownEquity = state.showZeroBalances
      ? state.equityHoldings
      : state.equityHoldings.filter((x) => x.hasAssociation);
    const shownProtocols = state.showZeroBalances || activeProtoCount === 0
      ? state.protocolHoldings
      : state.protocolHoldings.filter((x) => x.hasActive);

    const showFiatSec = state.categoryFilter === 'all' || state.categoryFilter === 'fiat';
    const showEqSec = state.categoryFilter === 'all' || state.categoryFilter === 'equity';
    const showProtoSec = state.categoryFilter === 'all' || state.categoryFilter === 'protocols';
    const showActivitySec = state.categoryFilter === 'all' || state.categoryFilter === 'activity';
    const txTotalCount = state.fiatOnlyTxHistory
      ? state.txSummary?.fiatCount ?? state.txSummary?.totalCount ?? 0
      : state.txSummary?.totalCount ?? 0;

    return `
      <div class="slx-panel-box">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;flex-wrap:wrap;">
          <div>
            <strong style="color:#7dd3fc;font-size:0.84rem;">💼 Unified PaperUSD (<code>PUSD</code>) Wallet, Escrows &amp; Smart Contract Holdings</strong>
            <div style="font-size:0.7rem;color:#94a3b8;margin-top:2px;">
              Identity HFS <code>${idRec.identityAddr}</code> holds <strong>ONE single canonical <code>PUSD</code> account</strong> shared across all SuperLexicon apps; resting orders &amp; open positions lock <code>PUSD</code> in protocol escrow.
            </div>
          </div>
          <div style="display:flex;gap:0.35rem;align-items:center;flex-wrap:wrap;">
            ${
              state.canonicalPusdAddr
                ? `<button type="button" class="slx-mini-btn emerald" data-hld-claim-pusd="1" ${state.busy ? 'disabled' : ''}>💧 +25,000 PUSD Universal Faucet</button>`
                : ''
            }
            <button type="button" class="slx-mini-btn" id="slxBtnRefreshHoldings" ${state.loading ? 'disabled' : ''}>
              ${state.loading ? '⏳ Querying…' : '↻ Refresh'}
            </button>
          </div>
        </div>

        <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(175px,1fr));gap:0.45rem;margin-top:0.4rem;">
          <div style="padding:0.5rem 0.65rem;border-radius:0.5rem;background:rgba(16,185,129,0.11);border:1px solid rgba(52,211,153,0.4);">
            <div style="font-size:0.65rem;color:#94a3b8;font-family:monospace;">💵 AVAILABLE WALLET PUSD</div>
            <div style="font-size:0.9rem;font-weight:800;color:#6ee7b7;font-family:monospace;margin-top:2px;">
              ${esc(formatPusd4(state.availablePusdUnits))}
            </div>
            <div style="font-size:0.63rem;color:#94a3b8;margin-top:1px;">Liquid in <code>${shortHex(idRec.identityAddr)}</code></div>
          </div>
          <div style="padding:0.5rem 0.65rem;border-radius:0.5rem;background:rgba(245,158,11,0.11);border:1px solid rgba(251,191,36,0.4);">
            <div style="font-size:0.65rem;color:#94a3b8;font-family:monospace;">🔒 ESCROWED IN CONTRACTS</div>
            <div style="font-size:0.9rem;font-weight:800;color:#fcd34d;font-family:monospace;margin-top:2px;">
              ${esc(formatPusd4(state.escrowedPusdUnits))}
            </div>
            <div style="font-size:0.63rem;color:#94a3b8;margin-top:1px;">${activeProtoCount} Active Protocol Escrow${activeProtoCount === 1 ? '' : 's'}</div>
          </div>
          <div style="padding:0.5rem 0.65rem;border-radius:0.5rem;background:rgba(56,189,248,0.11);border:1px solid rgba(56,189,248,0.4);">
            <div style="font-size:0.65rem;color:#94a3b8;font-family:monospace;">Σ TOTAL IDENTITY PUSD</div>
            <div style="font-size:0.9rem;font-weight:800;color:#7dd3fc;font-family:monospace;margin-top:2px;">
              ${esc(formatPusd4(totalPusdUnits))}
            </div>
            <div style="font-size:0.63rem;color:#94a3b8;margin-top:1px;">Available + Escrowed Collateral</div>
          </div>
          <div style="padding:0.5rem 0.65rem;border-radius:0.5rem;background:rgba(168,85,247,0.11);border:1px solid rgba(192,132,252,0.4);">
            <div style="font-size:0.65rem;color:#94a3b8;font-family:monospace;">📈 EQUITY &amp; GOVERNANCE</div>
            <div style="font-size:0.9rem;font-weight:800;color:#d8b4fe;font-family:monospace;margin-top:2px;">
              ${activeEqCount} Active Stake${activeEqCount === 1 ? '' : 's'}
            </div>
            <div style="font-size:0.63rem;color:#94a3b8;margin-top:1px;">${state.whitelistedCount} Whitelisted HFS</div>
          </div>
        </div>

        <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;flex-wrap:wrap;margin-top:0.4rem;">
          <div style="display:flex;gap:0.32rem;flex-wrap:wrap;">
            <button type="button" class="slx-mini-btn ${state.categoryFilter === 'all' ? 'sky' : ''}" data-hld-cat="all">All (${totalActiveCount})</button>
            <button type="button" class="slx-mini-btn ${state.categoryFilter === 'fiat' ? 'sky' : ''}" data-hld-cat="fiat">💵 Canonical PUSD (${shownFiat.length})</button>
            <button type="button" class="slx-mini-btn ${state.categoryFilter === 'protocols' ? 'sky' : ''}" data-hld-cat="protocols">🔒 Escrows &amp; Positions (${activeProtoCount})</button>
            <button type="button" class="slx-mini-btn ${state.categoryFilter === 'equity' ? 'sky' : ''}" data-hld-cat="equity">📈 Equity &amp; Assets (${activeEqCount})</button>
            <button type="button" class="slx-mini-btn ${state.categoryFilter === 'activity' ? 'sky' : ''}" data-hld-cat="activity">💵 Fiat Tx History (${txTotalCount})</button>
          </div>
          <label style="font-size:0.69rem;color:#cbd5e1;display:inline-flex;align-items:center;gap:5px;cursor:pointer;font-family:monospace;">
            <input type="checkbox" id="slxChkShowZeroBalances" ${state.showZeroBalances ? 'checked' : ''} />
            Show zero-balance assets &amp; idle protocols
          </label>
        </div>
      </div>

      ${
        showFiatSec
          ? `
        <div class="slx-panel-box">
          <strong style="color:#6ee7b7;font-size:0.81rem;">💵 Canonical PaperUSD (<code>PUSD</code>) Account (${shownFiat.length})</strong>
          <div style="display:flex;flex-direction:column;gap:0.38rem;">
            ${
              shownFiat.length
                ? shownFiat
                    .map(
                      (item) => `
                    <div class="slx-hfs-row valid">
                      <div style="display:flex;flex-direction:column;gap:2px;">
                        <div style="display:flex;align-items:center;gap:0.42rem;flex-wrap:wrap;">
                          <strong style="color:#f8fafc;">💵 ${esc(item.symbol)} — ${esc(item.label)}</strong>
                          <span style="padding:0.1rem 0.44rem;border-radius:999px;background:rgba(16,185,129,0.2);border:1px solid rgba(52,211,153,0.5);color:#6ee7b7;font-family:monospace;font-size:0.63rem;">Canonical Subnet 1 Ledger</span>
                        </div>
                        <div style="font-family:monospace;font-size:0.68rem;color:#94a3b8;">
                          ${esc(item.protocolName)} • Ledger HFS <code>${item.addr}</code>
                        </div>
                      </div>
                      <div style="display:flex;align-items:center;gap:0.42rem;flex-wrap:wrap;">
                        <strong style="font-family:monospace;font-size:0.88rem;color:${item.rawBalance > 0 ? '#6ee7b7' : '#94a3b8'};">
                          ${esc(item.formattedBalance)}
                        </strong>
                        ${
                          item.isUniversalFaucet
                            ? `<button type="button" class="slx-mini-btn emerald" data-hld-claim-pusd="1" ${state.busy ? 'disabled' : ''}>💧 +25,000 PUSD</button>`
                            : ''
                        }
                        <button type="button" class="slx-mini-btn" data-copy="${item.addr}">Copy</button>
                      </div>
                    </div>
                  `
                    )
                    .join('')
                : `<div style="color:#94a3b8;font-size:0.73rem;">Canonical PaperUSD ledger not resolved yet.</div>`
            }
          </div>
        </div>
      `
          : ''
      }

      ${
        showProtoSec
          ? `
        <div class="slx-panel-box">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:0.4rem;flex-wrap:wrap;">
            <strong style="color:#fcd34d;font-size:0.81rem;">🔒 Escrowed <code>PUSD</code> in Active Orders &amp; Protocol Positions (${shownProtocols.length})</strong>
            <button type="button" class="slx-mini-btn" data-hld-open-tab="whitelist">
              🛡️ Manage HFS Whitelist (${state.whitelistedCount}) →
            </button>
          </div>
          <div style="display:flex;flex-direction:column;gap:0.38rem;">
            ${
              shownProtocols.length
                ? shownProtocols
                    .map(
                      (p) => `
                    <div class="slx-hfs-row ${p.hasActive ? 'valid' : ''}">
                      <div style="display:flex;flex-direction:column;gap:2px;">
                        <div style="display:flex;align-items:center;gap:0.42rem;flex-wrap:wrap;">
                          <strong style="color:#f8fafc;">${p.icon} ${esc(p.label)}</strong>
                          ${
                            (p.escrowedPusdUnits || 0) > 0
                              ? `<span style="padding:0.12rem 0.46rem;border-radius:999px;background:rgba(245,158,11,0.22);border:1px solid rgba(251,191,36,0.55);color:#fde68a;font-family:monospace;font-size:0.65rem;font-weight:700;">🔒 Escrowed: ${esc(formatPusd4(p.escrowedPusdUnits))}</span>`
                              : `<span style="padding:0.1rem 0.42rem;border-radius:999px;background:rgba(100,116,139,0.18);border:1px solid rgba(100,116,139,0.35);color:#94a3b8;font-family:monospace;font-size:0.63rem;">0.00 PUSD Escrowed</span>`
                          }
                        </div>
                        <div style="font-family:monospace;font-size:0.68rem;color:#94a3b8;">
                          ${esc(p.subline)} • Contract <code>${shortHex(p.addr)}</code>
                        </div>
                      </div>
                      <div style="display:flex;align-items:center;gap:0.42rem;flex-wrap:wrap;">
                        <strong style="font-family:monospace;font-size:0.77rem;color:${p.hasActive ? '#fcd34d' : '#64748b'};">
                          ${esc(p.headline)}
                        </strong>
                        ${
                          p.claimablePusdUnits > 0
                            ? `<button type="button" class="slx-mini-btn emerald" id="slxBtnSettleWcHoldings" ${state.busy ? 'disabled' : ''}>💰 Claim +${esc(formatPusdUnits(p.claimablePusdUnits))}</button>`
                            : ''
                        }
                        <a href="${esc(p.appHref)}" class="slx-mini-btn sky" style="text-decoration:none;">${esc(p.appLabel)} ↗</a>
                      </div>
                    </div>
                  `
                    )
                    .join('')
                : `<div style="color:#94a3b8;font-size:0.73rem;">0.00 PUSD currently locked in resting orders or protocol positions.</div>`
            }
          </div>
        </div>
      `
          : ''
      }

      ${
        showEqSec
          ? `
        <div class="slx-panel-box">
          <strong style="color:#7dd3fc;font-size:0.81rem;">📈 Corporate Equity, Listed Assets &amp; Board Governance (${shownEquity.length})</strong>
          <div style="display:flex;flex-direction:column;gap:0.38rem;">
            ${
              shownEquity.length
                ? shownEquity
                    .map(
                      (item) => `
                    <div class="slx-hfs-row ${item.hasAssociation ? 'valid' : ''}">
                      <div style="display:flex;flex-direction:column;gap:2px;">
                        <div style="display:flex;align-items:center;gap:0.42rem;flex-wrap:wrap;">
                          <strong style="color:#f8fafc;">🏛️ ${esc(item.label)}</strong>
                          ${
                            item.isDirector
                              ? `<span style="padding:0.1rem 0.42rem;border-radius:999px;background:rgba(16,185,129,0.2);border:1px solid rgba(52,211,153,0.5);color:#6ee7b7;font-family:monospace;font-size:0.63rem;">Board Director</span>`
                              : item.isPendingDirector
                                ? `<span style="padding:0.1rem 0.42rem;border-radius:999px;background:rgba(245,158,11,0.2);border:1px solid rgba(251,191,36,0.5);color:#fde68a;font-family:monospace;font-size:0.63rem;">Pending Director</span>`
                                : ''
                          }
                          ${
                            item.ownershipPct
                              ? `<span style="padding:0.1rem 0.42rem;border-radius:999px;background:rgba(56,189,248,0.18);border:1px solid rgba(56,189,248,0.45);color:#bae6fd;font-family:monospace;font-size:0.63rem;">${esc(item.ownershipPct)}% Stake</span>`
                              : ''
                          }
                        </div>
                        <div style="font-family:monospace;font-size:0.68rem;color:#94a3b8;">
                          ${esc(item.protocolName)} • Asset HFS <code>${shortHex(item.addr)}</code>${item.charterAddr && item.charterAddr !== item.addr ? ` • Charter <code>${shortHex(item.charterAddr)}</code>` : ''}
                        </div>
                      </div>
                      <div style="display:flex;align-items:center;gap:0.42rem;flex-wrap:wrap;">
                        <strong style="font-family:monospace;font-size:0.83rem;color:${item.hasAssociation ? '#7dd3fc' : '#64748b'};">
                          ${esc(item.formattedBalance)}
                        </strong>
                        <button type="button" class="slx-mini-btn" data-copy="${item.addr}">Copy</button>
                        ${
                          item.appHref
                            ? `<a href="${esc(item.appHref)}" class="slx-mini-btn sky" style="text-decoration:none;">${esc(item.appLabel || 'Open ↗')}</a>`
                            : ''
                        }
                      </div>
                    </div>
                  `
                    )
                    .join('')
                : `<div style="color:#94a3b8;font-size:0.73rem;">No equity shareholdings or directorships on this Identity yet. Trade on <a href="/dex.html" style="color:#38bdf8;">Spot DEX</a> or incorporate on <a href="/charter.html" style="color:#38bdf8;">CorporateCharter</a>.</div>`
            }
          </div>
        </div>
      `
          : ''
      }
      ${
        showActivitySec
          ? renderTxHistoryByUseCaseHtml({
              txSummary: state.txSummary,
              selectedAppFilter: state.txAppFilter,
              fiatOnly: state.fiatOnlyTxHistory,
              showRawTechDetails: state.showRawTxDetails,
              loading: state.loading,
            })
          : ''
      }
    `;
  }

  function renderActivityTabHtml() {
    const idRec = wallet.getIdentityRecord();
    return `
      <div class="slx-panel-box">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;flex-wrap:wrap;">
          <div>
            <strong style="color:#7dd3fc;font-size:0.83rem;">💵 PaperUSD (<code>PUSD</code>) Fiat Transaction History Organized per Use Case</strong>
            <div style="font-size:0.7rem;color:#94a3b8;margin-top:2px;">
              ${
                idRec?.identityAddr
                  ? `Showing live Subnet 1 PaperUSD (<code>PUSD</code>) fiat cashflows, escrows &amp; settlements for Identity <code>${idRec.identityAddr}</code> (${esc(idRec.nickname || 'You')}).`
                  : `Showing signed transactions for keypair <code>${shortHex(wallet.keypair?.address || '')}</code> — deploy your Identity HFS to track protocol settlements &amp; PUSD flows.`
              }
            </div>
          </div>
          <div style="display:flex;gap:0.35rem;flex-wrap:wrap;">
            <button type="button" class="slx-mini-btn sky" data-hld-open-tab="holdings">
              💼 Balances &amp; Escrows →
            </button>
            <button type="button" class="slx-mini-btn" id="slxBtnRefreshHoldings" ${state.loading ? 'disabled' : ''}>
              ${state.loading ? '⏳ Syncing…' : '↻ Sync On-Chain'}
            </button>
          </div>
        </div>
      </div>
      ${renderTxHistoryByUseCaseHtml({
        txSummary: state.txSummary,
        selectedAppFilter: state.txAppFilter,
        fiatOnly: state.fiatOnlyTxHistory,
        showRawTechDetails: state.showRawTxDetails,
        loading: state.loading,
      })}
    `;
  }

  function renderAssocWhitelistBadgeHtml(wlRecord) {
    if (!wlRecord) {
      return `<span style="padding:0.08rem 0.42rem;border-radius:999px;background:rgba(100,116,139,0.2);border:1px solid rgba(148,163,184,0.35);color:#cbd5e1;font-family:monospace;font-size:0.62rem;">Interacted</span>`;
    }
    if (wlRecord.status === HFS_ASSOC_STATUS.WHITELISTED) {
      return `<span style="padding:0.08rem 0.42rem;border-radius:999px;background:rgba(16,185,129,0.2);border:1px solid rgba(52,211,153,0.5);color:#6ee7b7;font-family:monospace;font-size:0.62rem;font-weight:700;">✓ Whitelisted</span>`;
    }
    if (wlRecord.status === HFS_ASSOC_STATUS.SPAM) {
      return `<span style="padding:0.08rem 0.42rem;border-radius:999px;background:rgba(244,63,94,0.2);border:1px solid rgba(251,113,133,0.5);color:#fda4af;font-family:monospace;font-size:0.62rem;font-weight:700;">🚫 Blocked</span>`;
    }
    return `<span style="padding:0.08rem 0.42rem;border-radius:999px;background:rgba(245,158,11,0.2);border:1px solid rgba(251,191,36,0.5);color:#fde68a;font-family:monospace;font-size:0.62rem;font-weight:700;">⚠ Pending</span>`;
  }

  function renderSelectedAssociationDetailHtml(sel) {
    if (!sel) {
      return `
        <div class="slx-panel-box" style="min-height:220px;justify-content:center;align-items:center;text-align:center;">
          <div style="font-size:0.82rem;color:#cbd5e1;font-weight:700;">Select an HFS Association on the left to inspect its live state &amp; transactions</div>
          <div style="font-size:0.71rem;color:#94a3b8;max-width:440px;">
            Every HFS contract your Persona has interacted with at least once appears here, enriched with live ledger balances, corporate charter shareholdings, active protocol escrows, and decoded transactions.
          </div>
        </div>
      `;
    }

    const wlSt = sel.wlRecord?.status || 0;
    const isWl = wlSt === HFS_ASSOC_STATUS.WHITELISTED;
    const isBlocked = wlSt === HFS_ASSOC_STATUS.SPAM;

    let stateSectionHtml = '';
    if (sel.kind === 'fiat' && sel.fiatData) {
      const fd = sel.fiatData;
      const totalPusd = state.availablePusdUnits + state.escrowedPusdUnits;
      stateSectionHtml = `
        <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:0.45rem;">
          <div style="padding:0.52rem 0.65rem;border-radius:0.5rem;background:rgba(16,185,129,0.12);border:1px solid rgba(52,211,153,0.4);">
            <div style="font-size:0.63rem;color:#94a3b8;font-family:monospace;">AVAILABLE BALANCE</div>
            <div style="font-size:0.94rem;font-weight:800;color:#6ee7b7;font-family:monospace;margin-top:2px;">${esc(fd.formattedBalance)}</div>
          </div>
          <div style="padding:0.52rem 0.65rem;border-radius:0.5rem;background:rgba(245,158,11,0.11);border:1px solid rgba(251,191,36,0.38);">
            <div style="font-size:0.63rem;color:#94a3b8;font-family:monospace;">ESCROWED IN CONTRACTS</div>
            <div style="font-size:0.94rem;font-weight:800;color:#fcd34d;font-family:monospace;margin-top:2px;">${esc(fd.isCanonicalPusd ? formatPusd4(state.escrowedPusdUnits) : `0.00 ${fd.symbol}`)}</div>
          </div>
          <div style="padding:0.52rem 0.65rem;border-radius:0.5rem;background:rgba(56,189,248,0.11);border:1px solid rgba(56,189,248,0.38);">
            <div style="font-size:0.63rem;color:#94a3b8;font-family:monospace;">TOTAL LEDGER POSITION</div>
            <div style="font-size:0.94rem;font-weight:800;color:#7dd3fc;font-family:monospace;margin-top:2px;">${esc(fd.isCanonicalPusd ? formatPusd4(totalPusd) : fd.formattedBalance)}</div>
          </div>
        </div>

        <div style="display:flex;gap:0.4rem;flex-wrap:wrap;align-items:center;">
          ${
            fd.isUniversalFaucet
              ? `<button type="button" class="slx-mini-btn emerald" data-hld-claim-pusd="1" ${state.busy ? 'disabled' : ''}>💧 +25,000 PUSD Faucet</button>`
              : ''
          }
          ${
            fd.isCanonicalPusd
              ? `<button type="button" class="slx-mini-btn sky" id="slxBtnToggleSendPusd" ${state.busy ? 'disabled' : ''}>💸 ${state.showSendPusdForm ? 'Hide Transfer' : 'Transfer PUSD'}</button>`
              : ''
          }
          <a href="${esc(sel.appHref)}" class="slx-mini-btn" style="text-decoration:none;">${esc(sel.appLabel)} ↗</a>
        </div>

        ${
          fd.isCanonicalPusd && state.showSendPusdForm
            ? `
          <div style="padding:0.55rem 0.68rem;border-radius:0.5rem;background:#050c19;border:1px solid rgba(56,189,248,0.45);display:flex;gap:0.42rem;flex-wrap:wrap;align-items:center;">
            <input id="slxSendPusdToInput" type="text" class="slx-input-field" placeholder="Recipient @handle or 0x… Identity HFS" value="${esc(state.sendPusdRecipient)}" style="flex:1.4;min-width:190px;font-size:0.72rem;" />
            <input id="slxSendPusdAmtInput" type="number" min="0.01" step="0.01" class="slx-input-field" placeholder="Amount (PUSD)" value="${esc(state.sendPusdAmount)}" style="max-width:140px;font-size:0.72rem;" />
            <button type="button" class="slx-mini-btn emerald" id="slxBtnSubmitSendPusd" ${state.busy ? 'disabled' : ''}>💸 Send PUSD</button>
          </div>
        `
            : ''
        }
      `;
    } else if (sel.kind === 'charter' && sel.charterData) {
      const cd = sel.charterData;
      const stakeLabel = cd.ownershipPct
        ? `${cd.ownershipPct}% of ${cd.totalSupply.toLocaleString('en-US')} Issued`
        : cd.totalSupply > 0
          ? `0.00% of ${cd.totalSupply.toLocaleString('en-US')} Issued`
          : 'Governance Register';
      const roleLabel = cd.isDirector
        ? '✓ Active Board Director'
        : cd.isPendingDirector
          ? '⏳ Pending Director Consent'
          : cd.rawBalance > 0
            ? 'Shareholder'
            : 'Interacted Counterparty';

      stateSectionHtml = `
        <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:0.45rem;">
          <div style="padding:0.52rem 0.65rem;border-radius:0.5rem;background:rgba(56,189,248,0.12);border:1px solid rgba(56,189,248,0.42);">
            <div style="font-size:0.63rem;color:#94a3b8;font-family:monospace;">SHAREHOLDING</div>
            <div style="font-size:0.92rem;font-weight:800;color:#7dd3fc;font-family:monospace;margin-top:2px;">${esc(cd.formattedBalance)}</div>
          </div>
          <div style="padding:0.52rem 0.65rem;border-radius:0.5rem;background:rgba(168,85,247,0.11);border:1px solid rgba(192,132,252,0.38);">
            <div style="font-size:0.63rem;color:#94a3b8;font-family:monospace;">OWNERSHIP STAKE</div>
            <div style="font-size:0.84rem;font-weight:800;color:#e9d5ff;font-family:monospace;margin-top:3px;">${esc(stakeLabel)}</div>
          </div>
          <div style="padding:0.52rem 0.65rem;border-radius:0.5rem;background:rgba(16,185,129,0.11);border:1px solid rgba(52,211,153,0.38);">
            <div style="font-size:0.63rem;color:#94a3b8;font-family:monospace;">CHARTER STANDING</div>
            <div style="font-size:0.84rem;font-weight:800;color:#6ee7b7;font-family:monospace;margin-top:3px;">${esc(roleLabel)}</div>
          </div>
        </div>
        <div style="display:flex;gap:0.4rem;flex-wrap:wrap;align-items:center;">
          <a href="/charter.html" class="slx-mini-btn sky" style="text-decoration:none;">🏛️ Open Charter ↗</a>
          <a href="/dex.html" class="slx-mini-btn" style="text-decoration:none;">📈 Trade on dCLOB DEX ↗</a>
        </div>
      `;
    } else if (sel.protoData) {
      const pd = sel.protoData;
      stateSectionHtml = `
        <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:0.45rem;">
          <div style="padding:0.52rem 0.65rem;border-radius:0.5rem;background:rgba(245,158,11,0.11);border:1px solid rgba(251,191,36,0.4);">
            <div style="font-size:0.63rem;color:#94a3b8;font-family:monospace;">ACTIVE ORDERS / POSITIONS</div>
            <div style="font-size:0.82rem;font-weight:800;color:#fde68a;font-family:monospace;margin-top:3px;">${esc(pd.headline)}</div>
          </div>
          <div style="padding:0.52rem 0.65rem;border-radius:0.5rem;background:rgba(56,189,248,0.11);border:1px solid rgba(56,189,248,0.38);">
            <div style="font-size:0.63rem;color:#94a3b8;font-family:monospace;">ESCROWED COLLATERAL</div>
            <div style="font-size:0.88rem;font-weight:800;color:#7dd3fc;font-family:monospace;margin-top:2px;">${esc(formatPusd4(pd.escrowedPusdUnits || 0))}</div>
          </div>
          <div style="padding:0.52rem 0.65rem;border-radius:0.5rem;background:rgba(15,23,42,0.75);border:1px solid rgba(148,163,184,0.28);">
            <div style="font-size:0.63rem;color:#94a3b8;font-family:monospace;">RECORDED INTERACTIONS</div>
            <div style="font-size:0.86rem;font-weight:800;color:#f8fafc;font-family:monospace;margin-top:2px;">${sel.txs.length} Tx${sel.txs.length === 1 ? '' : 's'}${sel.latestBlock ? ` • Blk #${sel.latestBlock}` : ''}</div>
          </div>
        </div>
        <div style="display:flex;gap:0.4rem;flex-wrap:wrap;align-items:center;">
          ${
            pd.claimablePusdUnits > 0
              ? `<button type="button" class="slx-mini-btn emerald" id="slxBtnSettleWcHoldings" ${state.busy ? 'disabled' : ''}>💰 Claim +${esc(formatPusdUnits(pd.claimablePusdUnits))}</button>`
              : ''
          }
          <a href="${esc(sel.appHref)}" class="slx-mini-btn sky" style="text-decoration:none;">${esc(sel.appLabel)} ↗</a>
        </div>
      `;
    } else {
      const netColor = sel.netPusdUnits > 0 ? '#6ee7b7' : sel.netPusdUnits < 0 ? '#fde68a' : '#cbd5e1';
      stateSectionHtml = `
        <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:0.45rem;">
          <div style="padding:0.52rem 0.65rem;border-radius:0.5rem;background:rgba(15,23,42,0.75);border:1px solid rgba(148,163,184,0.28);">
            <div style="font-size:0.63rem;color:#94a3b8;font-family:monospace;">INTERACTIONS</div>
            <div style="font-size:0.88rem;font-weight:800;color:#f8fafc;font-family:monospace;margin-top:2px;">${sel.txs.length} Tx${sel.txs.length === 1 ? '' : 's'}${sel.latestBlock ? ` • Blk #${sel.latestBlock}` : ''}</div>
          </div>
          <div style="padding:0.52rem 0.65rem;border-radius:0.5rem;background:rgba(56,189,248,0.1);border:1px solid rgba(56,189,248,0.34);">
            <div style="font-size:0.63rem;color:#94a3b8;font-family:monospace;">NET PUSD FLOW</div>
            <div style="font-size:0.88rem;font-weight:800;color:${netColor};font-family:monospace;margin-top:2px;">${sel.netPusdUnits !== 0 ? esc(formatSignedPusd4(sel.netPusdUnits)) : '0.00 PUSD'}</div>
          </div>
          <div style="padding:0.52rem 0.65rem;border-radius:0.5rem;background:rgba(168,85,247,0.1);border:1px solid rgba(192,132,252,0.34);">
            <div style="font-size:0.63rem;color:#94a3b8;font-family:monospace;">SUBROUTINE TYPE</div>
            <div style="font-size:0.8rem;font-weight:800;color:#e9d5ff;font-family:monospace;margin-top:3px;">${esc(sel.kindBadge)}</div>
          </div>
        </div>
        <div style="display:flex;gap:0.4rem;flex-wrap:wrap;align-items:center;">
          <a href="${esc(sel.appHref)}" class="slx-mini-btn sky" style="text-decoration:none;">${esc(sel.appLabel)} ↗</a>
          <a href="/code-auditor.html" class="slx-mini-btn" style="text-decoration:none;">🔍 Audit HFS Bytecode ↗</a>
        </div>
      `;
    }

    return `
      <div class="slx-panel-box" style="border-color:rgba(56,189,248,0.48);">
        <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:0.6rem;flex-wrap:wrap;">
          <div style="min-width:0;flex:1;">
            <div style="display:flex;align-items:center;gap:0.42rem;flex-wrap:wrap;">
              <span style="font-size:1.15rem;">${sel.icon}</span>
              <strong style="font-size:0.9rem;color:#f8fafc;">${esc(sel.title)}</strong>
              <span style="padding:0.08rem 0.44rem;border-radius:999px;background:rgba(56,189,248,0.16);border:1px solid rgba(56,189,248,0.42);color:#7dd3fc;font-family:monospace;font-size:0.62rem;font-weight:700;">${esc(sel.kindBadge)}</span>
              ${renderAssocWhitelistBadgeHtml(sel.wlRecord)}
            </div>
            <div style="font-family:monospace;font-size:0.68rem;color:#94a3b8;margin-top:4px;display:flex;align-items:center;gap:0.38rem;flex-wrap:wrap;">
              <span>HFS <code style="color:#bae6fd;">${sel.primaryAddr}</code></span>
              <button type="button" class="slx-mini-btn" data-copy="${sel.primaryAddr}" style="padding:0.1rem 0.36rem;font-size:0.61rem;">Copy</button>
              ${
                sel.shareLedgerAddr
                  ? `<span>• Share Ledger <code style="color:#bae6fd;">${shortHex(sel.shareLedgerAddr)}</code></span>
                     <button type="button" class="slx-mini-btn" data-copy="${sel.shareLedgerAddr}" style="padding:0.1rem 0.36rem;font-size:0.61rem;">Copy</button>`
                  : ''
              }
            </div>
          </div>

          <div style="display:flex;gap:0.32rem;flex-wrap:wrap;align-items:center;">
            ${
              !isWl
                ? `<button type="button" class="slx-mini-btn emerald" data-assoc-wl-status="2" data-assoc-wl-addr="${sel.primaryAddr}" data-assoc-wl-type="${esc(sel.typeName)}" data-assoc-wl-label="${esc(sel.title)}" ${state.busy ? 'disabled' : ''}>✓ Whitelist</button>`
                : ''
            }
            ${
              !isBlocked
                ? `<button type="button" class="slx-mini-btn rose" data-assoc-wl-status="3" data-assoc-wl-addr="${sel.primaryAddr}" data-assoc-wl-type="${esc(sel.typeName)}" data-assoc-wl-label="${esc(sel.title)}" ${state.busy ? 'disabled' : ''}>🚫 Block</button>`
                : ''
            }
          </div>
        </div>

        ${stateSectionHtml}

        <div style="border-top:1px solid rgba(71,85,105,0.38);padding-top:0.5rem;margin-top:0.15rem;">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:0.45rem;flex-wrap:wrap;margin-bottom:0.4rem;">
            <strong style="font-size:0.77rem;color:#e2e8f0;">📜 Decoded Transactions with This HFS (${sel.txs.length})</strong>
            <div style="display:flex;align-items:center;gap:0.45rem;flex-wrap:wrap;">
              ${
                (state.txSummary?.lowestScannedBlock || 1) > 1
                  ? `<button type="button" class="slx-mini-btn" id="slxBtnScanOlderTxBlocks" ${state.loading ? 'disabled' : ''} style="font-size:0.63rem;padding:0.12rem 0.42rem;">⏪ Load Older Blocks</button>`
                  : ''
              }
              <label style="font-size:0.66rem;color:#94a3b8;display:inline-flex;align-items:center;gap:4px;cursor:pointer;user-select:none;">
                <input type="checkbox" id="slxTxShowRawChk" ${state.showRawTxDetails ? 'checked' : ''} />
                ABI selectors &amp; nonces
              </label>
            </div>
          </div>

          <div style="border-radius:0.52rem;border:1px solid rgba(71,85,105,0.4);background:rgba(6,11,22,0.72);max-height:330px;overflow-y:auto;">
            ${
              sel.txs.length > 0
                ? sel.txs
                    .map((tx) =>
                      renderSingleDecodedTxRowHtml(tx, {
                        showRawTechDetails: state.showRawTxDetails,
                      })
                    )
                    .join('')
                : `<div style="padding:0.75rem;color:#94a3b8;font-size:0.72rem;">
                     No transactions in the current scanned block window for <code>${shortHex(sel.primaryAddr)}</code>.${
                       (state.txSummary?.lowestScannedBlock || 1) > 1
                         ? ' Click <strong>⏪ Load Older Blocks</strong> above to scan earlier chain history.'
                         : ''
                     }
                   </div>`
            }
          </div>
        </div>
      </div>
    `;
  }

  function renderAssociationsHtml() {
    const idRec = wallet.getIdentityRecord();
    if (!idRec?.identityAddr) {
      return `
        <div class="slx-panel-box">
          <strong style="color:#fde68a;font-size:0.84rem;">🪪 Create or Sign In to Your Persona First</strong>
          <div style="font-size:0.74rem;color:#cbd5e1;">
            Your HFS contract associations, PaperUSD (<code>PUSD</code>) ledger balance, corporate charter shareholdings, and transaction history belong directly to your on-chain <code>identity.wasm</code> contract.
          </div>
          <div>
            <button type="button" class="slx-mini-btn emerald" id="slxHldCreateIdentityBtn">🚀 Create Persona Identity</button>
          </div>
        </div>
      `;
    }

    const allAssocs = state.hfsAssociations || [];
    const fiatCount = allAssocs.filter((a) => a.kind === 'fiat').length;
    const charterCount = allAssocs.filter((a) => a.kind === 'charter').length;
    const protoCount = allAssocs.filter((a) => a.kind === 'protocol').length;
    const allTxCount = state.txSummary?.totalCount || 0;

    const q = String(state.assocSearchQuery || '').trim().toLowerCase();
    const filteredAssocs = allAssocs.filter((a) => {
      if (state.assocKindFilter === 'fiat' && a.kind !== 'fiat') return false;
      if (state.assocKindFilter === 'charter' && a.kind !== 'charter') return false;
      if (state.assocKindFilter === 'protocol' && a.kind !== 'protocol') return false;
      if (!q) return true;
      return (
        a.title.toLowerCase().includes(q) ||
        a.subtitle.toLowerCase().includes(q) ||
        a.primaryAddr.includes(q) ||
        (a.shareLedgerAddr && a.shareLedgerAddr.includes(q)) ||
        a.metricBadge.toLowerCase().includes(q)
      );
    });

    const showingAllTxs = state.assocKindFilter === 'all-txs';
    const selectedAssoc =
      filteredAssocs.find((a) => a.id === state.selectedAssocId) ||
      filteredAssocs[0] ||
      null;

    return `
      <div class="slx-panel-box">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;flex-wrap:wrap;">
          <div>
            <strong style="color:#7dd3fc;font-size:0.84rem;">🔗 HFS Contract Associations (${allAssocs.length})</strong>
            <div style="font-size:0.7rem;color:#94a3b8;margin-top:2px;">
              Every HFS contract your Persona (<code>${shortHex(idRec.identityAddr)}</code>) has interacted with at least once — click any HFS to inspect its live balance, shareholding, escrow, or transactions.
            </div>
          </div>
          <div style="display:flex;gap:0.35rem;align-items:center;flex-wrap:wrap;">
            ${
              state.canonicalPusdAddr
                ? `<button type="button" class="slx-mini-btn emerald" data-hld-claim-pusd="1" ${state.busy ? 'disabled' : ''}>💧 +25,000 PUSD Faucet</button>`
                : ''
            }
            <button type="button" class="slx-mini-btn" id="slxBtnRefreshHoldings" ${state.loading ? 'disabled' : ''}>
              ${state.loading ? '⏳ Syncing…' : '↻ Sync'}
            </button>
          </div>
        </div>

        <div style="display:flex;justify-content:space-between;align-items:center;gap:0.45rem;flex-wrap:wrap;margin-top:0.25rem;">
          <div style="display:flex;gap:0.3rem;flex-wrap:wrap;">
            <button type="button" class="slx-mini-btn ${state.assocKindFilter === 'all' ? 'sky' : ''}" data-assoc-kind="all">All HFSes (${allAssocs.length})</button>
            <button type="button" class="slx-mini-btn ${state.assocKindFilter === 'fiat' ? 'sky' : ''}" data-assoc-kind="fiat">💵 Fiat Ledgers (${fiatCount})</button>
            <button type="button" class="slx-mini-btn ${state.assocKindFilter === 'charter' ? 'sky' : ''}" data-assoc-kind="charter">🏛️ Charters &amp; Shares (${charterCount})</button>
            <button type="button" class="slx-mini-btn ${state.assocKindFilter === 'protocol' ? 'sky' : ''}" data-assoc-kind="protocol">🧩 Apps &amp; Protocols (${protoCount})</button>
            <button type="button" class="slx-mini-btn ${showingAllTxs ? 'sky' : ''}" data-assoc-kind="all-txs">📜 All Tx Feed (${allTxCount})</button>
          </div>

          <div style="display:flex;align-items:center;gap:0.45rem;flex-wrap:wrap;">
            <input id="slxAssocSearchInput" type="text" class="slx-input-field" placeholder="Filter HFS name or 0x…" value="${esc(state.assocSearchQuery)}" style="max-width:195px;font-size:0.7rem;padding:0.24rem 0.5rem;" />
            <label style="font-size:0.67rem;color:#94a3b8;display:inline-flex;align-items:center;gap:4px;cursor:pointer;font-family:monospace;">
              <input type="checkbox" id="slxChkShowZeroBalances" ${state.showZeroBalances ? 'checked' : ''} />
              Include unvisited ledgers
            </label>
          </div>
        </div>
      </div>

      ${
        showingAllTxs
          ? renderTxHistoryByUseCaseHtml({
              txSummary: state.txSummary,
              selectedAppFilter: state.txAppFilter,
              fiatOnly: false,
              showRawTechDetails: state.showRawTxDetails,
              loading: state.loading,
            })
          : !allAssocs.length
            ? `
          <div class="slx-panel-box" style="align-items:flex-start;">
            <strong style="color:#e2e8f0;font-size:0.82rem;">${state.loading ? '⏳ Scanning Subnet 1 HFS Associations &amp; Event Logs…' : 'No HFS Contract Interactions Recorded Yet'}</strong>
            <div style="font-size:0.73rem;color:#94a3b8;">
              ${
                state.loading
                  ? 'Querying on-chain ledgers, corporate charters, protocol escrows, and receipts for your Persona…'
                  : 'Claim +25,000 PUSD from the universal faucet above or interact with any SuperLexicon app — every HFS contract you touch will automatically appear here with its live balance, shareholding, or transaction history.'
              }
            </div>
          </div>
        `
            : `
          <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(295px,1fr));gap:0.65rem;align-items:start;">
            <div class="slx-panel-box" style="padding:0.55rem;gap:0.36rem;max-height:560px;overflow-y:auto;">
              ${
                filteredAssocs.length
                  ? filteredAssocs
                      .map((a) => {
                        const isSel = selectedAssoc && selectedAssoc.id === a.id;
                        const metricColor =
                          a.metricTone === 'emerald'
                            ? '#6ee7b7'
                            : a.metricTone === 'sky'
                              ? '#7dd3fc'
                              : a.metricTone === 'amber'
                                ? '#fde68a'
                                : '#cbd5e1';
                        return `
                          <button type="button" data-assoc-select="${esc(a.id)}" style="text-align:left;width:100%;padding:0.55rem 0.65rem;border-radius:0.55rem;border:1px solid ${
                            isSel ? 'rgba(56,189,248,0.85)' : 'rgba(71,85,105,0.42)'
                          };background:${
                            isSel
                              ? 'linear-gradient(135deg,rgba(14,165,233,0.2),rgba(16,185,129,0.12))'
                              : 'rgba(6,11,22,0.72)'
                          };color:#f8fafc;cursor:pointer;display:flex;flex-direction:column;gap:0.24rem;transition:border-color 0.14s ease,background 0.14s ease;">
                            <div style="display:flex;justify-content:space-between;align-items:center;gap:0.4rem;width:100%;">
                              <strong style="font-size:0.77rem;color:#f8fafc;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${a.icon} ${esc(a.title)}</strong>
                              <span style="font-family:monospace;font-size:0.7rem;font-weight:800;color:${metricColor};white-space:nowrap;">${esc(a.metricBadge)}</span>
                            </div>
                            <div style="display:flex;justify-content:space-between;align-items:center;gap:0.35rem;width:100%;font-family:monospace;font-size:0.64rem;color:#94a3b8;">
                              <span><code>${shortHex(a.primaryAddr)}</code> • ${a.txs.length} tx${a.txs.length === 1 ? '' : 's'}</span>
                              ${renderAssocWhitelistBadgeHtml(a.wlRecord)}
                            </div>
                          </button>
                        `;
                      })
                      .join('')
                  : `<div style="padding:0.65rem;color:#94a3b8;font-size:0.73rem;">No HFS associations match your filter.</div>`
              }
            </div>

            <div>
              ${renderSelectedAssociationDetailHtml(selectedAssoc)}
            </div>
          </div>
        `
      }
    `;
  }

  function wireEvents(modalEl) {
    if (!modalEl) return;

    modalEl.querySelectorAll('[data-tx-app-filter]').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.txAppFilter = btn.getAttribute('data-tx-app-filter') || 'all';
        requestRender();
      });
    });

    modalEl.querySelector('#slxTxIncludeNonFiatChk')?.addEventListener('change', (ev) => {
      state.fiatOnlyTxHistory = !ev.currentTarget.checked;
      requestRender();
    });

    modalEl.querySelector('#slxTxShowRawChk')?.addEventListener('change', (ev) => {
      state.showRawTxDetails = Boolean(ev.currentTarget.checked);
      requestRender();
    });

    modalEl.querySelector('#slxBtnScanOlderTxBlocks')?.addEventListener('click', () => {
      refresh({ force: true, scanOlderBlocks: 5600 });
    });

    modalEl.querySelectorAll('[data-hld-open-tab]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const nextTab = btn.getAttribute('data-hld-open-tab');
        if (nextTab && typeof onSwitchTab === 'function') {
          onSwitchTab(nextTab);
        }
      });
    });

    modalEl.querySelector('#slxBtnRefreshHoldings')?.addEventListener('click', () => {
      refresh({ force: true });
    });

    modalEl.querySelector('#slxChkShowZeroBalances')?.addEventListener('change', (ev) => {
      state.showZeroBalances = Boolean(ev.currentTarget.checked);
      synthesizeHfsAssociations(state.loadedForIdentity);
      requestRender();
    });

    modalEl.querySelectorAll('[data-assoc-select]').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.selectedAssocId = btn.getAttribute('data-assoc-select') || '';
        requestRender();
      });
    });

    modalEl.querySelectorAll('[data-assoc-kind]').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.assocKindFilter = btn.getAttribute('data-assoc-kind') || 'all';
        requestRender();
      });
    });

    modalEl.querySelector('#slxAssocSearchInput')?.addEventListener('input', (ev) => {
      const inp = ev.currentTarget;
      const pos = inp.selectionStart ?? inp.value.length;
      state.assocSearchQuery = inp.value;
      requestRender();
      const nextInp = modalEl.querySelector('#slxAssocSearchInput');
      if (nextInp) {
        nextInp.focus();
        try {
          nextInp.setSelectionRange(pos, pos);
        } catch (_) {}
      }
    });

    modalEl.querySelectorAll('[data-assoc-wl-status]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        if (state.busy || typeof onUpdateWhitelist !== 'function') return;
        const nextStatus = Number(btn.getAttribute('data-assoc-wl-status'));
        const hfsAddr = btn.getAttribute('data-assoc-wl-addr') || '';
        const typeName = btn.getAttribute('data-assoc-wl-type') || 'ASSET_LEDGER';
        const label = btn.getAttribute('data-assoc-wl-label') || '';
        state.busy = true;
        requestRender();
        try {
          await onUpdateWhitelist({ hfsAddr, typeName, status: nextStatus, label });
        } finally {
          state.busy = false;
          requestRender();
        }
      });
    });

    modalEl.querySelector('#slxBtnToggleSendPusd')?.addEventListener('click', () => {
      state.showSendPusdForm = !state.showSendPusdForm;
      requestRender();
    });

    modalEl.querySelector('#slxBtnSubmitSendPusd')?.addEventListener('click', async () => {
      if (state.busy) return;
      const toRaw = String(modalEl.querySelector('#slxSendPusdToInput')?.value || '').trim();
      const amtRaw = String(modalEl.querySelector('#slxSendPusdAmtInput')?.value || '').trim();
      state.sendPusdRecipient = toRaw;
      state.sendPusdAmount = amtRaw;
      const amtNum = Number(amtRaw);
      if (!toRaw) {
        setStatus('⚠ Enter a recipient @handle or 0x… Identity HFS address.');
        requestRender();
        return;
      }
      if (!Number.isFinite(amtNum) || amtNum <= 0) {
        setStatus('⚠ Enter a positive PUSD transfer amount.');
        requestRender();
        return;
      }
      state.busy = true;
      setStatus(`⏳ Resolving recipient "${toRaw}" & transferring ${amtNum.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })} PUSD…`);
      requestRender();
      try {
        const rpcUrl = getRpcUrl();
        await hydrateFaucetManifestState();
        const myId = await ensureLiveSealedIdentity(rpcUrl, 'Persona PUSD Transfer');
        let toAddr = '';
        if (/^0x[0-9a-fA-F]{40}$/.test(toRaw)) {
          toAddr = toRaw.toLowerCase();
        } else {
          const cleanHandle = toRaw.replace(/^@+/, '').trim().toLowerCase();
          const sovCtx = await resolveSovereignRegistryContext(rpcUrl).catch(() => ({}));
          const regCandidates = Array.from(
            new Set([sovCtx?.uniqueIdentityRegistry, state.instRegistry].filter(Boolean))
          );
          for (const regAddr of regCandidates) {
            const resHex = await slxNodeRpc(rpcUrl, 'eth_call', [
              { to: regAddr, data: UniqueIdentityRegistryAbi.resolveNickname(cleanHandle) },
              'latest',
            ]).catch(() => '0x');
            const cand = decodeAddrWord(resHex);
            if (cand && cand !== ZERO_ADDR) {
              toAddr = cand.toLowerCase();
              break;
            }
          }
          if (!toAddr || toAddr === ZERO_ADDR) {
            throw new Error(`Could not resolve "@${cleanHandle}" to a registered Identity HFS on Subnet 1.`);
          }
        }
        if (toAddr === myId) {
          throw new Error('Recipient is already your own Identity HFS.');
        }

        const dec = Math.max(0, Math.min(9, Number(state.canonicalPusdDecimals ?? 4)));
        const atomicUnits = BigInt(Math.round(amtNum * 10 ** dec));
        const priv = wallet.keypair?.privateKey;
        if (!priv) throw new Error('Browser session keypair unavailable.');
        const myEoa = computeAddress(priv).toLowerCase();
        const nonce = BigInt(await slxNodeRpc(rpcUrl, 'eth_getTransactionCount', [myEoa, 'latest']));
        const callData = encodeAbi('transferBankBalance(address,address,uint64)', [
          ['address', state.canonicalPusdAddr],
          ['address', toAddr],
          ['uint64', atomicUnits],
        ]);
        const targets = Array.from(
          new Set([myId, state.canonicalPusdAddr, toAddr, state.instRegistry].filter(Boolean))
        );
        const signed = signOrderedLexiconTx({
          privateKey: priv,
          nonce,
          to: myId,
          data: callData,
          gasLimit: 6_500_000n,
          extraTargets: targets,
        });
        const txHash = await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [signed.raw]);
        const rcpt = await slxWaitForReceipt((m, p) => slxNodeRpc(rpcUrl, m, p), txHash, {
          timeoutMs: 40_000,
          fallbackPollMs: 320,
        });
        if (!rcpt || rcpt.status !== '0x1') {
          throw new Error(`PUSD transfer reverted (${txHash})`);
        }
        wallet.recordExternalRpcTx?.({
          txHash,
          rawTx: signed.raw,
          from: myEoa,
          to: myId,
          innerTargetAddr: state.canonicalPusdAddr,
          contractLabel: 'PaperUSD Ledger',
          fnLabel: `Transferred ${amtNum.toFixed(2)} PUSD to ${toRaw}`,
          dataHex: callData,
          blockNumber: Number(rcpt.blockNumber || 0),
          nonce: Number(nonce),
        });
        state.sendPusdAmount = '';
        state.showSendPusdForm = false;
        await refresh({ force: true });
        setStatus(`✓ Sent ${amtNum.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })} PUSD to ${toRaw} (${shortHex(toAddr)})!`);
        window.dispatchEvent(new CustomEvent('slx:pusd-updated'));
      } catch (err) {
        setStatus(`⚠ ${err?.message || err}`);
      } finally {
        state.busy = false;
        requestRender();
      }
    });

    modalEl.querySelectorAll('[data-hld-cat]').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.categoryFilter = btn.getAttribute('data-hld-cat') || 'all';
        requestRender();
      });
    });

    modalEl.querySelector('#slxHldCreateIdentityBtn')?.addEventListener('click', async () => {
      modalEl.classList.remove('is-open');
      try {
        await wallet.ensureIdentityWithPrompt({
          rpcUrl: getRpcUrl(),
          appName: 'SuperLexicon Identity Holdings',
        });
        await refresh({ force: true });
      } catch (_) {}
    });

    modalEl.querySelectorAll('[data-hld-claim-pusd]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        if (state.busy) return;
        state.busy = true;
        setStatus('⏳ Verifying your Identity HFS & crediting +25,000.00 PUSD…');
        requestRender();
        try {
          const rpcUrl = getRpcUrl();
          await hydrateFaucetManifestState();
          if (!state.canonicalPusdAddr) {
            throw new Error('Canonical PaperUSD ledger address is not configured.');
          }
          const myId = await ensureLiveSealedIdentity(rpcUrl, 'SuperLexicon PaperUSD Faucet');
          setStatus('⏳ Crediting +25,000.00 PUSD to your single canonical PaperUSD account…');
          requestRender();

          if (state.instFaucetIdentity && state.instFaucetPriv) {
            const dec = Math.max(0, Math.min(9, Number(state.canonicalPusdDecimals ?? 4)));
            const atomicGrant = 25_000n * 10n ** BigInt(dec);
            const fEoa = computeAddress(state.instFaucetPriv).toLowerCase();
            const fData = encodeAbi('transferBankBalance(address,address,uint64)', [
              ['address', state.canonicalPusdAddr],
              ['address', myId],
              ['uint64', atomicGrant],
            ]);
            const fTargets = Array.from(
              new Set(
                [
                  state.instFaucetIdentity,
                  state.canonicalPusdAddr,
                  myId,
                  state.instRegistry,
                ].filter(Boolean)
              )
            );
            let lastHash = '';
            let succeeded = false;
            for (let attempt = 0; attempt < 2; attempt++) {
              const fNonce = BigInt(
                await slxNodeRpc(rpcUrl, 'eth_getTransactionCount', [fEoa, 'latest'])
              );
              const fSigned = signOrderedLexiconTx({
                privateKey: state.instFaucetPriv,
                nonce: fNonce,
                to: state.instFaucetIdentity,
                data: fData,
                gasLimit: 6_500_000n,
                extraTargets: fTargets,
              });
              lastHash = await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [fSigned.raw]);
              const fRcpt = await slxWaitForReceipt((m, p) => slxNodeRpc(rpcUrl, m, p), lastHash, {
                timeoutMs: 40_000,
                fallbackPollMs: 320,
              });
              if (fRcpt && fRcpt.status === '0x1') {
                succeeded = true;
                break;
              }
              if (attempt === 0) {
                await wallet.awaitRegistrySeal?.(myId, { rpcUrl }).catch(() => {});
              }
            }
            if (!succeeded) {
              throw new Error(`Canonical PUSD faucet transfer reverted (${lastHash})`);
            }
          } else if (typeof wallet.claimSandboxPusd === 'function') {
            const dec = Math.max(0, Math.min(9, Number(state.canonicalPusdDecimals ?? 4)));
            const atomicGrant = 25_000n * 10n ** BigInt(dec);
            await wallet.claimSandboxPusd({
              identityAddr: myId,
              amountUnits: atomicGrant,
              rpcUrl,
              onStatus: (m) => {
                setStatus(`⏳ ${m}`);
                requestRender();
              },
            });
          } else if (state.pusdPoolAddr) {
            await sendIdentityExecTx(
              state.pusdPoolAddr,
              WorldCupPaperPoolAbi.claimPaperUsd(),
              [state.canonicalPusdAddr, state.instRegistry],
              'claimPaperUsd'
            );
          }

          await refresh({ force: true });
          setStatus('✓ Credited +25,000.00 PUSD to your canonical PaperUSD wallet (immediately live across Storefront, DEX, Event Exchange, World Cup, Rides & WeatherShield)!');
          window.dispatchEvent(new CustomEvent('slx:pusd-updated'));
        } catch (err) {
          setStatus(`⚠ ${err.message || err}`);
        } finally {
          state.busy = false;
          requestRender();
        }
      });
    });

    modalEl.querySelector('#slxBtnSettleWcHoldings')?.addEventListener('click', async () => {
      if (!state.pusdPoolAddr || state.busy) return;
      state.busy = true;
      setStatus('⏳ Settling World Cup PaperUSD (PUSD) entries to your Identity HFS…');
      requestRender();
      try {
        await sendIdentityExecTx(
          state.pusdPoolAddr,
          WorldCupPaperPoolAbi.settleMyTickets(),
          [state.canonicalPusdAddr],
          'settleMyTickets'
        );
        setStatus('✓ Settled World Cup PUSD returns into your Identity HFS!');
        await refresh({ force: true });
        window.dispatchEvent(new CustomEvent('slx:pusd-updated'));
      } catch (err) {
        setStatus(`⚠ ${err.message || err}`);
      } finally {
        state.busy = false;
        requestRender();
      }
    });
  }

  return {
    state,
    refresh,
    syncIdentityAssocItems,
    selectAssociationByAddr,
    renderCompactSummaryCardHtml,
    renderAssociationsHtml,
    renderHtml,
    renderActivityTabHtml,
    wireEvents,
  };
}
