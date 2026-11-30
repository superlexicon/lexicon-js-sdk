/**
 * @superlexicon/sdk/ui/identity-holdings-ui
 *
 * Identity-Centric Smart Contract Associations & Multi-Asset Holdings Controller
 * (`💼 Holdings & Contracts` tab + compact Identity landing summary inside `mountSlxWalletHeader`).
 *
 * Queries live on-chain balances, equity stakes, governance roles, and active protocol escrows
 * from the perspective of the user's deployed `Identity` HFS across:
 *  1. 💵 Fiat, PaperUSD (`PUSD`) & Settlement Cash `AssetLedger`s
 *  2. 📈 Equity, Share Capital & `CorporateCharter` Directorships
 *  3. ⚡ Active Protocol Escrows, Forecasts, Parametric Policies & Service Positions
 */

import { hexToBytes, computeAddress, signOrderedLexiconTx } from '../crypto.js';
import {
  ZERO_ADDR,
  shortHex,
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
  BettingExchangeClient,
  decodeTraderPortfolioHex,
} from '../betting-exchange.js';
import {
  RideExchangeAbi,
  decodeActorStateHex,
} from '../ride-exchange.js';

function esc(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function formatUnitsWithDecimals(rawUnits, decimals = 2) {
  const d = Math.max(0, Math.min(8, Number(decimals ?? 2)));
  const scale = 10 ** d;
  const val = Number(rawUnits || 0) / (scale || 1);
  const dispDec = d === 0 ? 0 : Math.min(d, 2);
  return val.toLocaleString('en-US', {
    minimumFractionDigits: dispDec,
    maximumFractionDigits: Math.max(dispDec, Math.min(d, 4)),
  });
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
}) {
  const state = {
    loading: false,
    busy: false,
    loadedForIdentity: '',
    lastLoadedAt: 0,
    categoryFilter: 'all', // 'all' | 'fiat' | 'equity' | 'protocols'
    showZeroBalances: false,
    pusdPoolAddr: '',
    pusdLedgerAddr: '',
    instFiatLedger: '',
    instFaucetIdentity: '',
    instFaucetPriv: '',
    instRegistry: '',
    instCorporateCharter: '',
    fiatHoldings: [],
    equityHoldings: [],
    protocolHoldings: [],
    whitelistedCount: 0,
  };

  async function sendIdentityExecTx(targetAddr, innerDataHex, extraTargets = [], fnLabel = 'execute') {
    const rpcUrl = getRpcUrl();
    let idRec = wallet.getIdentityRecord();
    if (!idRec?.identityAddr && typeof wallet.ensureIdentityWithPrompt === 'function') {
      idRec = await wallet.ensureIdentityWithPrompt({
        rpcUrl,
        appName: 'SuperLexicon Identity Holdings',
      });
    }
    const myIdAddr = String(idRec?.identityAddr || '').toLowerCase();
    if (!myIdAddr || myIdAddr === ZERO_ADDR) {
      throw new Error('Create your on-chain Identity HFS first.');
    }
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

  async function refresh({ force = false } = {}) {
    const idRec = wallet.getIdentityRecord();
    const myId = String(idRec?.identityAddr || '').toLowerCase();
    if (!myId || myId === ZERO_ADDR) {
      state.loadedForIdentity = '';
      state.fiatHoldings = [];
      state.equityHoldings = [];
      state.protocolHoldings = [];
      state.whitelistedCount = 0;
      requestRender();
      return;
    }
    if (
      !force &&
      state.loadedForIdentity === myId &&
      Date.now() - state.lastLoadedAt < 3_500 &&
      !state.loading
    ) {
      return;
    }

    state.loading = true;
    requestRender();

    try {
      const rpcUrl = getRpcUrl();
      const { manifest } = await SlxHfsCache.hydrateWithManifest();
      const inst = manifest?.institutional || {};
      const sec = manifest?.secondaryDeployments || {};
      const ifrsSec = manifest?.ifrsAccounting?.secondaryCompany || {};

      // Discover dynamic HFS instances + Identity whitelist in parallel
      const [regAssetLedgers, regCharters, regPusdPools, assocRes] = await Promise.all([
        fetchRegisteredHfsByType('ASSET_LEDGER', { rpcUrl }).catch(() => []),
        fetchRegisteredHfsByType('CORPORATE_CHARTER', { rpcUrl }).catch(() => []),
        fetchRegisteredHfsByType(HFS_TYPE_WORLD_CUP_PUSD_POOL, { rpcUrl }).catch(() => []),
        fetchIdentityHfsAssociations(rpcUrl, myId, { manifest }).catch(() => ({ items: [] })),
      ]);

      const wlItems = (assocRes?.items || []).filter((x) => x.status === HFS_ASSOC_STATUS.WHITELISTED);
      state.whitelistedCount = wlItems.length;

      // Resolve WorldCupPaperPool & PUSD Ledger
      let pusdPoolAddr = String(manifest?.lexiWorldCup?.pusdPoolAddr || '').toLowerCase();
      if (!pusdPoolAddr && regPusdPools.length > 0) {
        const activePools = regPusdPools.filter((p) => p.status === 1);
        const chosenPool = activePools.length ? activePools[activePools.length - 1] : regPusdPools[regPusdPools.length - 1];
        pusdPoolAddr = String(chosenPool?.primaryAddr || '').toLowerCase();
      }
      let pusdLedgerAddr = String(manifest?.lexiWorldCup?.pusdLedger || '').toLowerCase();
      if (pusdPoolAddr && (!pusdLedgerAddr || pusdLedgerAddr === ZERO_ADDR)) {
        const pLedHex = await slxNodeRpc(rpcUrl, 'eth_call', [
          { to: pusdPoolAddr, data: WorldCupPaperPoolAbi.pusdLedger() },
          'latest',
        ]).catch(() => '0x');
        const decodedLed = decodeAddrWord(pLedHex);
        if (decodedLed && decodedLed !== ZERO_ADDR) {
          pusdLedgerAddr = decodedLed.toLowerCase();
        }
      }
      state.pusdPoolAddr = pusdPoolAddr;
      state.pusdLedgerAddr = pusdLedgerAddr;
      state.instFiatLedger = String(inst.fiatLedger || '').toLowerCase();
      state.instFaucetIdentity = String(inst.faucetIdentity || '').toLowerCase();
      state.instFaucetPriv = String(inst.faucetPriv || '');
      state.instRegistry = String(inst.registry || '').toLowerCase();
      state.instCorporateCharter = String(inst.corporateCharter || '').toLowerCase();

      // Build deduplicated ledger descriptor map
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

      addLedger(inst.fiatLedger, {
        label: 'Storefront, Spot DEX, Charter & IFRS Cash Ledger',
        protocolName: 'E-Commerce, Spot DEX, CorporateCharter, IFRS & Sweeps',
        kind: 'fiat',
        fallbackSymbol: 'PUSD',
        fallbackDecimals: 0,
        appHref: '/commerce.html',
        appLabel: '🛒 Storefront',
        isPusd: true,
        isUniversalFaucet: true,
      });
      if (pusdLedgerAddr) {
        addLedger(pusdLedgerAddr, {
          label: 'SuperLexicon World Cup Match Pool Ledger',
          protocolName: 'SuperLexicon World Cup Live Match Desk',
          kind: 'fiat',
          fallbackSymbol: 'PUSD',
          fallbackDecimals: 4,
          appHref: '/lexi-world-cup.html',
          appLabel: '⚽ World Cup',
          isPusd: true,
          isUniversalFaucet: true,
        });
      }
      addLedger(sec?.techDex?.fiatLedger, {
        label: 'TechDEX Secondary CLOB Cash Ledger',
        protocolName: 'TechDEX Secondary CLOB',
        kind: 'fiat',
        fallbackSymbol: 'PUSD',
        fallbackDecimals: 0,
        appHref: '/dex.html',
        appLabel: '📈 Spot DEX',
      });
      addLedger(ifrsSec?.bankLedger, {
        label: 'Bostun Dynamix Corporate Bank Cash Ledger',
        protocolName: 'IFRS Corporate Banking',
        kind: 'fiat',
        fallbackSymbol: 'PUSD',
        fallbackDecimals: 0,
        appHref: '/accounting.html',
        appLabel: '📒 IFRS Suite',
      });
      addLedger(manifest?.rideExchange?.quoteLedger, {
        label: 'Singapore Metro Mobility Settlement Ledger',
        protocolName: 'Metro Ride Exchange',
        kind: 'fiat',
        fallbackSymbol: 'PUSD',
        fallbackDecimals: 2,
        appHref: '/rides.html',
        appLabel: '🚖 Rides',
      });
      addLedger(manifest?.weatherInsurance?.quoteLedger, {
        label: 'WeatherShield Parametric Settlement Ledger',
        protocolName: 'WeatherShield Insurance & Cat Bonds',
        kind: 'fiat',
        fallbackSymbol: 'PUSD',
        fallbackDecimals: 4,
        appHref: '/weather-insurance.html',
        appLabel: '⛈️ WeatherShield',
      });
      addLedger(manifest?.weatherInsurance?.bondLedger, {
        label: 'WeatherOracle Synoptic Reporter Bond Ledger',
        protocolName: 'WMO Multi-Agency Weather Oracle',
        kind: 'fiat',
        fallbackSymbol: 'PUSD',
        fallbackDecimals: 4,
        appHref: '/weather-insurance.html',
        appLabel: '🛰️ Oracle',
      });
      addLedger(manifest?.bettingExchange?.quoteLedger, {
        label: 'Peer-to-Peer Event & World Cup Exchange Cash Ledger',
        protocolName: 'Event Exchange & World Cup Match Exchange',
        kind: 'fiat',
        fallbackSymbol: 'PUSD',
        fallbackDecimals: 4,
        appHref: '/betting.html',
        appLabel: '🎯 Event Exchange',
        isPusd: true,
        isUniversalFaucet: true,
      });
      addLedger(manifest?.bettingExchange?.bondLedger, {
        label: 'EventOracle Bonded Quorum Ledger',
        protocolName: 'Byzantine Event Oracle',
        kind: 'fiat',
        fallbackSymbol: 'PUSD',
        fallbackDecimals: 4,
        appHref: '/betting.html',
        appLabel: '🔮 Oracle',
      });

      // Canonical Equity Share Ledgers
      addLedger(inst.shareLedger, {
        label: inst.companyName || 'Nvidya Systems Pte. Ltd. Common Shares',
        protocolName: 'CorporateCharter & Spot DEX',
        kind: 'equity',
        fallbackSymbol: inst.shareTicker || 'NVDAX-EQ',
        fallbackDecimals: 0,
        charterAddr: String(inst.corporateCharter || '').toLowerCase(),
        appHref: '/charter.html',
        appLabel: '🏛️ Charter',
      });
      addLedger(sec?.techDex?.shareLedger, {
        label: 'TechDEX Listed Equity Share Register',
        protocolName: 'TechDEX Equity CLOB',
        kind: 'equity',
        fallbackSymbol: 'TSLAX-EQ',
        fallbackDecimals: 0,
        appHref: '/dex.html',
        appLabel: '📈 Spot DEX',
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
        if (/^0x[0-9a-f]{40}$/.test(shLed) && shLed !== ZERO_ADDR) {
          addLedger(shLed, {
            label: ch.label || 'Incorporated Equity Share Register',
            protocolName: 'CorporateCharter Cap Table',
            kind: 'equity',
            fallbackSymbol: ch.meta?.ticker || 'SHARES',
            fallbackDecimals: 0,
            charterAddr: chAddr,
            appHref: '/charter.html',
            appLabel: '🏛️ Charter',
          });
        }
      }

      // Dynamically registered `ASSET_LEDGER`s in HfsRegistry + Identity Whitelisted `ASSET_LEDGER`s
      for (const al of regAssetLedgers) {
        if (al.status !== 1 || !al.primaryAddr) continue;
        const symHint = String(al.meta?.symbol || '');
        const isPusdMatch = symHint.toUpperCase() === 'PUSD' || String(al.label || '').includes('PUSD');
        addLedger(al.primaryAddr, {
          label: al.label || `AssetLedger · ${shortHex(al.primaryAddr)}`,
          protocolName: al.meta?.app || (isPusdMatch ? 'SuperLexicon World Cup & Demo Apps' : 'HfsRegistry AssetLedger'),
          kind: isLikelyEquitySymbol(symHint, al.meta?.kind) ? 'equity' : 'fiat',
          fallbackSymbol: symHint || 'UNIT',
          fallbackDecimals: al.meta?.decimals ?? 2,
          appHref: al.meta?.appHref || (isPusdMatch ? '/lexi-world-cup.html' : '/dex.html'),
          appLabel: isPusdMatch ? '⚽ World Cup' : '↗ Open App',
          isPusd: isPusdMatch,
        });
      }
      for (const wl of wlItems) {
        if (wl.typeName === 'ASSET_LEDGER' && wl.hfsAddr) {
          addLedger(wl.hfsAddr, {
            label: wl.label || `Whitelisted AssetLedger · ${shortHex(wl.hfsAddr)}`,
            protocolName: 'Whitelisted on Your Identity HFS',
            kind: '',
            fallbackSymbol: 'TOKEN',
            fallbackDecimals: 2,
            appHref: '/dex.html',
            appLabel: '📈 Spot DEX',
          });
        }
      }

      // Query balances + metadata for all discovered AssetLedgers in parallel!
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
          const rawBal = decodeUintWord(balHex);
          const totalSupply = decodeUintWord(supHex);
          const rawSymbol = meta?.symbol || item.fallbackSymbol || 'UNIT';
          const decimals = meta?.decimals ?? item.fallbackDecimals ?? 2;
          const charterAddr = item.charterAddr || meta?.charterAddr || '';
          const finalKind = isLikelyEquitySymbol(rawSymbol, item.kind) ? 'equity' : 'fiat';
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
            isPusd: Boolean(item.isPusd || symbol.toUpperCase() === 'PUSD'),
          };
        })
      );

      // Query Directorship roles across known/registered CorporateCharters in parallel!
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
      for (const r of charterRoleResults) {
        roleByCharter.set(r.charterAddr, r);
      }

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
        } else {
          fiatHoldings.push({
            ...led,
            hasAssociation: led.rawBalance > 0,
          });
        }
      }

      // Add any CorporateCharter where user is Director/PendingDirector even if no share ledger matched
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

      // Sort non-zero / associated first, keeping PUSD right at top of Fiat when equal!
      fiatHoldings.sort((a, b) => {
        if ((b.rawBalance > 0) !== (a.rawBalance > 0)) return b.rawBalance > 0 ? 1 : -1;
        if (a.isPusd !== b.isPusd) return a.isPusd ? -1 : 1;
        return b.rawBalance - a.rawBalance;
      });
      equityHoldings.sort((a, b) => {
        if (b.hasAssociation !== a.hasAssociation) return b.hasAssociation ? 1 : -1;
        return b.rawBalance - a.rawBalance;
      });

      // Query Active Protocol Positions & Escrows (World Cup PUSD Pool, WeatherShield, EventCLOB, RideExchange)
      const wxAddr = String(manifest?.weatherInsurance?.contractAddr || '').toLowerCase();
      const bxAddr = String(manifest?.bettingExchange?.contractAddr || '').toLowerCase();
      const rxAddr = String(manifest?.rideExchange?.contractAddr || '').toLowerCase();

      const [wcAcctHex, wxPortHex, bxPortHex, rxActorHex] = await Promise.all([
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
      ]);

      const protocolHoldings = [];

      if (pusdPoolAddr) {
        const wcAcct = decodePaperAccountOverviewHex(wcAcctHex);
        const hasActiveWc =
          wcAcct.openTicketCount > 0 ||
          wcAcct.claimableUnits > 0 ||
          wcAcct.tickets.length > 0;
        const summaryParts = [];
        if (wcAcct.openTicketCount > 0) {
          summaryParts.push(
            `${wcAcct.openTicketCount} Live Entry (${formatPusdUnits(wcAcct.liveMarkValueUnits)} mark)`
          );
        }
        if (wcAcct.claimableUnits > 0) {
          summaryParts.push(`+${formatPusdUnits(wcAcct.claimableUnits)} Ready to Settle`);
        }
        if (!summaryParts.length && wcAcct.lifetimePaidOutUnits > 0) {
          summaryParts.push(`Settled Payouts: ${formatPusdUnits(wcAcct.lifetimePaidOutUnits)}`);
        }
        protocolHoldings.push({
          id: 'world-cup-pusd',
          icon: '⚽',
          label: 'SuperLexicon World Cup — PaperUSD (PUSD) Forecast Pool',
          addr: pusdPoolAddr,
          hasActive: hasActiveWc,
          headline: summaryParts.length ? summaryParts.join(' • ') : '0 Open Entries',
          subline: `Liquid PUSD: ${formatPusdUnits(wcAcct.walletBalanceUnits)} • Total Allocated: ${formatPusdUnits(wcAcct.lifetimeAllocatedUnits)}`,
          claimablePusdUnits: wcAcct.claimableUnits,
          appHref: '/lexi-world-cup.html',
          appLabel: '⚽ Open World Cup',
        });
      }

      if (wxAddr) {
        const wxPort = decodeWeatherAccountPortfolioHex(wxPortHex);
        const activePolicies = wxPort.positions.filter(
          (p) =>
            p.insuredLots + p.reservedInsuredLots + p.underwrittenLots + p.reservedUnderwrittenLots > 0 &&
            !p.settledClaimed
        );
        const hasWx = activePolicies.length > 0 || wxPort.openOrders.length > 0;
        protocolHoldings.push({
          id: 'weather-insurance',
          icon: '⛈️',
          label: 'WeatherShield Parametric Insurance & Catastrophe Pool',
          addr: wxAddr,
          hasActive: hasWx,
          headline: hasWx
            ? `${activePolicies.length} Active Policy Position(s) • ${wxPort.openOrders.length} Open Order(s)`
            : '0 Active Policies',
          subline: `Escrow & Underwriting Collateral via PUSD (PaperUSD)`,
          appHref: '/weather-insurance.html',
          appLabel: '⛈️ WeatherShield',
        });
      }

      if (bxAddr) {
        const bxPort = decodeTraderPortfolioHex(bxPortHex);
        const activePos = bxPort.positions.filter(
          (p) => p.longLots + p.reservedLongLots + p.shortLots + p.reservedShortLots > 0 && !p.settledClaimed
        );
        const hasBx = activePos.length > 0 || bxPort.openOrders.length > 0;
        protocolHoldings.push({
          id: 'event-exchange',
          icon: '🎯',
          label: 'Peer-to-Peer Event & World Cup Match Exchange',
          addr: bxAddr,
          hasActive: hasBx,
          headline: hasBx
            ? `${activePos.length} Active YES/NO Position(s) • ${bxPort.openOrders.length} Resting Order(s)`
            : '0 Active Positions',
          subline: `Prefunded Escrow via PUSD (PaperUSD)`,
          appHref: '/betting.html',
          appLabel: '🎯 Event Exchange',
        });
      }

      if (rxAddr) {
        const rx = decodeActorStateHex(rxActorHex);
        const hasRx =
          rx.activeAskId > 0 ||
          rx.activeBidId > 0 ||
          rx.activeDriverFuturesId > 0 ||
          rx.activeRiderFuturesId > 0 ||
          rx.completedRides > 0;
        protocolHoldings.push({
          id: 'ride-exchange',
          icon: '🚖',
          label: 'Singapore Metro Ride Service Futures Exchange',
          addr: rxAddr,
          hasActive: hasRx,
          headline:
            rx.activeDriverFuturesId || rx.activeRiderFuturesId
              ? `Live Ride Contract #${rx.activeDriverFuturesId || rx.activeRiderFuturesId}`
              : rx.activeBidId || rx.activeAskId
                ? `Active Quote #${rx.activeBidId || rx.activeAskId}`
                : rx.completedRides > 0
                  ? `${rx.completedRides} Completed Ride(s)`
                  : '0 Active Rides',
          subline: `Mobility Settlement via PUSD (PaperUSD)`,
          appHref: '/rides.html',
          appLabel: '🚖 Rides',
        });
      }

      protocolHoldings.sort((a, b) => (b.hasActive ? 1 : 0) - (a.hasActive ? 1 : 0));

      state.fiatHoldings = fiatHoldings;
      state.equityHoldings = equityHoldings;
      state.protocolHoldings = protocolHoldings;
      state.loadedForIdentity = myId;
      state.lastLoadedAt = Date.now();
    } catch (_) {
    } finally {
      state.loading = false;
      requestRender();
    }
  }

  function renderCompactSummaryCardHtml() {
    const idRec = wallet.getIdentityRecord();
    if (!idRec?.identityAddr) return '';

    const nonZeroFiat = state.fiatHoldings.filter((x) => x.rawBalance > 0);
    const activeEquity = state.equityHoldings.filter((x) => x.hasAssociation);
    const activeProtos = state.protocolHoldings.filter((x) => x.hasActive);

    const chips = [];
    for (const f of nonZeroFiat.slice(0, 4)) {
      chips.push(
        `<span style="padding:0.2rem 0.52rem;border-radius:999px;background:rgba(16,185,129,0.16);border:1px solid rgba(52,211,153,0.45);color:#a7f3d0;font-family:monospace;font-size:0.7rem;font-weight:700;">💵 ${esc(f.formattedBalance)}</span>`
      );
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
        `<span style="padding:0.2rem 0.52rem;border-radius:999px;background:rgba(245,158,11,0.15);border:1px solid rgba(251,191,36,0.45);color:#fde68a;font-family:monospace;font-size:0.7rem;font-weight:700;">${p.icon} ${esc(p.headline)}</span>`
      );
    }

    return `
      <div class="slx-panel-box" style="border-color:rgba(56,189,248,0.42);">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;flex-wrap:wrap;">
          <div>
            <strong style="color:#7dd3fc;font-size:0.82rem;">💼 Identity Balances &amp; Smart Contract Holdings</strong>
            <div style="font-size:0.69rem;color:#94a3b8;margin-top:1px;">
              Live Fiat / PaperUSD (<code>PUSD</code>), Equity &amp; Protocol associations held by <code>${shortHex(idRec.identityAddr)}</code>
            </div>
          </div>
          <div style="display:flex;gap:0.35rem;flex-wrap:wrap;">
            ${
              state.pusdPoolAddr || state.instFiatLedger
                ? `<button type="button" class="slx-mini-btn emerald" data-hld-claim-pusd="1" ${state.busy ? 'disabled' : ''}>💧 +PUSD Faucet</button>`
                : ''
            }
            <button type="button" class="slx-mini-btn sky" data-hld-open-tab="holdings">
              💼 All Holdings &amp; Contracts →
            </button>
          </div>
        </div>
        <div style="display:flex;gap:0.38rem;flex-wrap:wrap;margin-top:0.35rem;">
          ${
            state.loading && !chips.length
              ? `<span style="font-size:0.71rem;color:#94a3b8;font-family:monospace;">⏳ Scanning PUSD, Equity &amp; Protocol smart contracts…</span>`
              : chips.length
                ? chips.join('')
                : `<span style="font-size:0.71rem;color:#cbd5e1;">No funded balances yet on this Identity — click <strong>💧 +PUSD Faucet</strong> to fund Storefront, DEX &amp; World Cup PaperUSD in 1 click.</span>`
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
            In SuperLexicon, all Fiat / PaperUSD (<code>PUSD</code>) cash ledgers, Corporate Equity share registers, and protocol escrows are held directly by your sovereign <code>identity.wasm</code> smart contract rather than a raw keypair.
          </div>
          <div>
            <button type="button" class="slx-mini-btn emerald" id="slxHldCreateIdentityBtn">🚀 Create On-Chain Identity Now</button>
          </div>
        </div>
      `;
    }

    const nonZeroFiatCount = state.fiatHoldings.filter((x) => x.rawBalance > 0).length;
    const activeEqCount = state.equityHoldings.filter((x) => x.hasAssociation).length;
    const activeProtoCount = state.protocolHoldings.filter((x) => x.hasActive).length;
    const totalActiveCount = nonZeroFiatCount + activeEqCount + activeProtoCount;

    // If user has 0 balances everywhere, show tracked ledgers automatically so they can discover & fund them!
    const effectiveShowZero = state.showZeroBalances || totalActiveCount === 0;

    const shownFiat = effectiveShowZero
      ? state.fiatHoldings
      : state.fiatHoldings.filter((x) => x.rawBalance > 0 || x.isPusd);
    const shownEquity = effectiveShowZero
      ? state.equityHoldings
      : state.equityHoldings.filter((x) => x.hasAssociation);
    const shownProtocols = effectiveShowZero
      ? state.protocolHoldings
      : state.protocolHoldings.filter((x) => x.hasActive);

    const showFiatSec = state.categoryFilter === 'all' || state.categoryFilter === 'fiat';
    const showEqSec = state.categoryFilter === 'all' || state.categoryFilter === 'equity';
    const showProtoSec = state.categoryFilter === 'all' || state.categoryFilter === 'protocols';

    return `
      <div class="slx-panel-box">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;flex-wrap:wrap;">
          <div>
            <strong style="color:#7dd3fc;font-size:0.84rem;">💼 Identity-Centric Smart Contract Balances &amp; Associations</strong>
            <div style="font-size:0.7rem;color:#94a3b8;margin-top:2px;">
              Perspective of Identity HFS <code>${idRec.identityAddr}</code> across Fiat/PaperUSD Ledgers, Corporate Equity &amp; Protocol Escrows.
            </div>
          </div>
          <div style="display:flex;gap:0.35rem;align-items:center;flex-wrap:wrap;">
            ${
              state.pusdPoolAddr || state.instFiatLedger
                ? `<button type="button" class="slx-mini-btn emerald" data-hld-claim-pusd="1" ${state.busy ? 'disabled' : ''}>💧 +PUSD Demo Faucet (Storefront + DEX + World Cup)</button>`
                : ''
            }
            <button type="button" class="slx-mini-btn" id="slxBtnRefreshHoldings" ${state.loading ? 'disabled' : ''}>
              ${state.loading ? '⏳ Querying…' : '↻ Refresh Balances'}
            </button>
          </div>
        </div>

        <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(165px,1fr));gap:0.45rem;margin-top:0.35rem;">
          <div style="padding:0.48rem 0.62rem;border-radius:0.5rem;background:rgba(16,185,129,0.1);border:1px solid rgba(52,211,153,0.35);">
            <div style="font-size:0.66rem;color:#94a3b8;font-family:monospace;">💵 FIAT &amp; PAPER CASH</div>
            <div style="font-size:0.86rem;font-weight:700;color:#6ee7b7;font-family:monospace;margin-top:2px;">
              ${nonZeroFiatCount} Funded / ${state.fiatHoldings.length} Ledgers
            </div>
          </div>
          <div style="padding:0.48rem 0.62rem;border-radius:0.5rem;background:rgba(56,189,248,0.1);border:1px solid rgba(56,189,248,0.35);">
            <div style="font-size:0.66rem;color:#94a3b8;font-family:monospace;">📈 EQUITY &amp; GOVERNANCE</div>
            <div style="font-size:0.86rem;font-weight:700;color:#7dd3fc;font-family:monospace;margin-top:2px;">
              ${activeEqCount} Active Stake${activeEqCount === 1 ? '' : 's'} / Role${activeEqCount === 1 ? '' : 's'}
            </div>
          </div>
          <div style="padding:0.48rem 0.62rem;border-radius:0.5rem;background:rgba(245,158,11,0.1);border:1px solid rgba(251,191,36,0.35);">
            <div style="font-size:0.66rem;color:#94a3b8;font-family:monospace;">⚡ PROTOCOL POSITIONS</div>
            <div style="font-size:0.86rem;font-weight:700;color:#fcd34d;font-family:monospace;margin-top:2px;">
              ${activeProtoCount} Active • ${state.whitelistedCount} Whitelisted HFS
            </div>
          </div>
        </div>

        <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;flex-wrap:wrap;margin-top:0.35rem;">
          <div style="display:flex;gap:0.32rem;flex-wrap:wrap;">
            <button type="button" class="slx-mini-btn ${state.categoryFilter === 'all' ? 'sky' : ''}" data-hld-cat="all">All (${totalActiveCount})</button>
            <button type="button" class="slx-mini-btn ${state.categoryFilter === 'fiat' ? 'sky' : ''}" data-hld-cat="fiat">💵 Cash &amp; PUSD (${nonZeroFiatCount})</button>
            <button type="button" class="slx-mini-btn ${state.categoryFilter === 'equity' ? 'sky' : ''}" data-hld-cat="equity">📈 Equity (${activeEqCount})</button>
            <button type="button" class="slx-mini-btn ${state.categoryFilter === 'protocols' ? 'sky' : ''}" data-hld-cat="protocols">⚡ Protocols (${activeProtoCount})</button>
          </div>
          <label style="font-size:0.69rem;color:#cbd5e1;display:inline-flex;align-items:center;gap:5px;cursor:pointer;font-family:monospace;">
            <input type="checkbox" id="slxChkShowZeroBalances" ${effectiveShowZero ? 'checked' : ''} />
            Show zero-balance contracts
          </label>
        </div>
      </div>

      ${
        showFiatSec
          ? `
        <div class="slx-panel-box">
          <strong style="color:#6ee7b7;font-size:0.81rem;">💵 Fiat, PaperUSD (<code>PUSD</code>) &amp; Settlement Cash Ledgers (${shownFiat.length})</strong>
          <div style="display:flex;flex-direction:column;gap:0.38rem;">
            ${
              shownFiat.length
                ? shownFiat
                    .map(
                      (item) => `
                    <div class="slx-hfs-row ${item.rawBalance > 0 ? 'valid' : ''}">
                      <div style="display:flex;flex-direction:column;gap:2px;">
                        <div style="display:flex;align-items:center;gap:0.42rem;flex-wrap:wrap;">
                          <strong style="color:#f8fafc;">${item.isPusd ? '🧪' : '💵'} ${esc(item.symbol)} — ${esc(item.label)}</strong>
                          ${
                            item.isPusd
                              ? `<span style="padding:0.1rem 0.42rem;border-radius:999px;background:rgba(56,189,248,0.18);border:1px solid rgba(56,189,248,0.45);color:#7dd3fc;font-family:monospace;font-size:0.63rem;">Demo Paper Ledger</span>`
                              : ''
                          }
                        </div>
                        <div style="font-family:monospace;font-size:0.68rem;color:#94a3b8;">
                          ${esc(item.protocolName)} • Ledger <code>${shortHex(item.addr)}</code>
                        </div>
                      </div>
                      <div style="display:flex;align-items:center;gap:0.42rem;flex-wrap:wrap;">
                        <strong style="font-family:monospace;font-size:0.84rem;color:${item.rawBalance > 0 ? '#6ee7b7' : '#64748b'};">
                          ${esc(item.formattedBalance)}
                        </strong>
                        ${
                          item.isUniversalFaucet && (state.pusdPoolAddr || state.instFiatLedger)
                            ? `<button type="button" class="slx-mini-btn emerald" data-hld-claim-pusd="1" ${state.busy ? 'disabled' : ''}>💧 +PUSD</button>`
                            : ''
                        }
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
                : `<div style="color:#94a3b8;font-size:0.73rem;">No non-zero cash balances yet. Toggle <em>Show zero-balance contracts</em> to view all settlement ledgers.</div>`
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
          <strong style="color:#7dd3fc;font-size:0.81rem;">📈 Corporate Equity, Share Capital &amp; Board Governance (${shownEquity.length})</strong>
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
                          ${esc(item.protocolName)} • Share HFS <code>${shortHex(item.addr)}</code>${item.charterAddr && item.charterAddr !== item.addr ? ` • Charter <code>${shortHex(item.charterAddr)}</code>` : ''}
                        </div>
                      </div>
                      <div style="display:flex;align-items:center;gap:0.42rem;flex-wrap:wrap;">
                        <strong style="font-family:monospace;font-size:0.83rem;color:${item.hasAssociation ? '#7dd3fc' : '#64748b'};">
                          ${esc(item.formattedBalance)}
                        </strong>
                        <button type="button" class="slx-mini-btn" data-copy="${item.addr}">Copy</button>
                        ${
                          item.appHref
                            ? `<a href="${esc(item.appHref)}" class="slx-mini-btn sky" style="text-decoration:none;">${esc(item.appLabel || 'Charter ↗')}</a>`
                            : ''
                        }
                      </div>
                    </div>
                  `
                    )
                    .join('')
                : `<div style="color:#94a3b8;font-size:0.73rem;">No equity shareholdings or directorships on this Identity yet. Acquire shares on <a href="/dex.html" style="color:#38bdf8;">Spot DEX</a> or incorporate on <a href="/charter.html" style="color:#38bdf8;">CorporateCharter</a>.</div>`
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
            <strong style="color:#fcd34d;font-size:0.81rem;">⚡ Active Protocol Positions, Escrows &amp; Subroutines (${shownProtocols.length})</strong>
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
                        <strong style="color:#f8fafc;">${p.icon} ${esc(p.label)}</strong>
                        <div style="font-family:monospace;font-size:0.68rem;color:#94a3b8;">
                          ${esc(p.subline)} • HFS <code>${shortHex(p.addr)}</code>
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
                : `<div style="color:#94a3b8;font-size:0.73rem;">Zero active escrowed orders or open protocol positions right now. Toggle <em>Show zero-balance contracts</em> to browse all connected protocol pools.</div>`
            }
          </div>
        </div>
      `
          : ''
      }
    `;
  }

  function wireEvents(modalEl) {
    if (!modalEl) return;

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
      requestRender();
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
        if ((!state.pusdPoolAddr && !state.instFiatLedger) || state.busy) return;
        state.busy = true;
        setStatus('⏳ Crediting PaperUSD (+25,000 PUSD Storefront/DEX/Charter + 1,000.00 PUSD World Cup) to your Identity HFS…');
        requestRender();
        try {
          const rpcUrl = getRpcUrl();
          let idRec = wallet.getIdentityRecord();
          if (!idRec?.identityAddr && typeof wallet.ensureIdentityWithPrompt === 'function') {
            idRec = await wallet.ensureIdentityWithPrompt({
              rpcUrl,
              appName: 'SuperLexicon PaperUSD Faucet',
            });
          }
          const myId = String(idRec?.identityAddr || '').toLowerCase();
          if (!myId || myId === ZERO_ADDR) throw new Error('Create your on-chain Identity HFS first.');
          await wallet.awaitRegistrySeal?.(myId);

          const tasks = [];
          if (state.instFiatLedger && state.instFaucetIdentity && state.instFaucetPriv) {
            tasks.push(
              (async () => {
                const fEoa = computeAddress(state.instFaucetPriv).toLowerCase();
                const fNonce = BigInt(await slxNodeRpc(rpcUrl, 'eth_getTransactionCount', [fEoa, 'latest']));
                const fData = encodeAbi('transferBankBalance(address,address,uint64)', [
                  ['address', state.instFiatLedger],
                  ['address', myId],
                  ['uint64', 25000],
                ]);
                const fTargets = Array.from(
                  new Set(
                    [
                      state.instFaucetIdentity,
                      state.instFiatLedger,
                      myId,
                      state.instRegistry,
                      state.instCorporateCharter,
                    ].filter(Boolean)
                  )
                );
                const fSigned = signOrderedLexiconTx({
                  privateKey: state.instFaucetPriv,
                  nonce: fNonce,
                  to: state.instFaucetIdentity,
                  data: fData,
                  gasLimit: 9_200_000n,
                  extraTargets: fTargets,
                });
                const fHash = await slxNodeRpc(rpcUrl, 'eth_sendRawTransaction', [fSigned.raw]);
                const fRcpt = await slxWaitForReceipt((m, p) => slxNodeRpc(rpcUrl, m, p), fHash, {
                  timeoutMs: 40_000,
                  fallbackPollMs: 320,
                });
                if (!fRcpt || fRcpt.status !== '0x1') {
                  throw new Error(`Storefront/DEX PUSD transfer reverted (${fHash})`);
                }
              })()
            );
          }
          if (state.pusdPoolAddr) {
            await sendIdentityExecTx(
              state.pusdPoolAddr,
              WorldCupPaperPoolAbi.claimPaperUsd(),
              [state.pusdLedgerAddr, state.instRegistry],
              'claimPaperUsd'
            );
          }
          try {
            const bx = new BettingExchangeClient({ rpcUrlFn: () => rpcUrl });
            const bxCfg = await bx.ensureStaticConfig();
            if (bxCfg?.addr) {
              await bx.executeViaIdentity(wallet, bxCfg.addr, BettingExchangeAbi.claimDemoBankroll());
            }
          } catch (_) {}
          await Promise.all(tasks);
          setStatus('✓ Credited +25,000 PUSD (Storefront/DEX/Charter), +500.00 PUSD (Event & World Cup Exchange) & +1,000.00 PUSD (World Cup Pool)!');
          await refresh({ force: true });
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
          [state.pusdLedgerAddr],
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
    renderCompactSummaryCardHtml,
    renderHtml,
    wireEvents,
  };
}
