/**
 * @superlexicon/sdk/ui/identity-security-ui
 *
 * Interactive UI controllers for:
 *  1. `🔐 Passkeys & Recovery` tab inside `mountSlxWalletHeader` (`Identity` v8 Multi-Slot WebAuthn Passkeys,
 *     ML-KEM-1024 SAS Device Pairing, Option A `2`-Key Custody, & 3-Oracle Video-Selfie Gesture OTP Recovery).
 *  2. `🔐 ECIES` Multi-Topic Encrypted Channels subtab inside `mountSlxSocialWidgets`.
 */

import {
  hexToBytes,
  bytesToHex,
  generatePrivateKeyHex,
  deriveKeypairInfo,
  signSecp256k1,
} from '../crypto.js';
import { shortHex, truncAddr4, ZERO_ADDR, decodeUintWord } from '../abi.js';
import { SlxNonceQueue, slxNodeRpc, slxResolveSubnetChainInfo } from '../rpc.js';
import { slxWaitForReceipt } from '../events.js';
import { readOnChainIdentityProfile } from '../identity.js';
import {
  PASSKEY_STATUS_ACTIVE,
  PASSKEY_MODALITY,
  PASSKEY_AUTO_SLOT,
  PASSKEY_EVENT_TOPICS,
  MASTER_EMERG_STATUS,
  MIN_MASTER_EMERG_TIMELOCK_BLOCKS,
  IdentityPasskeyAbi,
  getWebAuthnEnvironmentSupport,
  packPasskeyInitDescriptor,
  wrapE2eeMasterSeedWithPrf,
  wrapE2eeMasterSeedWithMasterKey,
  unwrapE2eeMasterSeedWithMasterKey,
  saveLocalMasterRecoveryKey,
  loadLocalMasterRecoveryKey,
  clearLocalMasterRecoveryKey,
  buildMasterRecoveryKitObject,
  parseMasterRecoveryKitObject,
  computePasskeyAddDualChallenge32,
  computePasskeySealChallenge32,
  computePasskeyRemoveDualChallenge32,
  computeMasterRotateDualChallenge32,
  computeMasterEmergInitiateChallenge32,
  computeMasterEmergCancelChallenge32,
  packDualFactorMasterSig,
  packDualFactorSecondPasskey,
  createPasskeyPairingInvite,
  parsePasskeyPairingInviteFromUrl,
  computePairingSas4Digits,
  generateEphemeralHybridKemKeypair,
  sealMasterSeedForNewDeviceKem,
  openMasterSeedFromDeviceKem,
  registerBrowserPasskey,
  signBrowserPasskeyAssertion,
  decodeIdentityPasskeysHex,
  decodeMasterRecoveryInfoHex,
  decodePasskeyPairingAnnouncedLog,
} from '../passkey.js';
import { fetchBioOracleStatus } from '../bio-selfie-recovery.js';
import { openBioSelfieModal } from './bio-selfie-modal.js';
import {
  resolveIdentityEncryptionKeys,
  saveLocalPairedMasterSeed,
} from '../recovery.js';

function esc(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

async function sendSignedChecked(rpcUrl, nonceQueue, wallet, privateKey, to, data, extraTargets, fnLabel, gasLimit = 6_500_000n) {
  const sent = await nonceQueue.sendSigned({
    privateKey,
    to,
    data,
    gasLimit,
    extraTargets,
    label: fnLabel,
  });
  try {
    const rcpt = await slxWaitForReceipt((m, p) => slxNodeRpc(rpcUrl, m, p), sent.txHash, 18_000);
    if (!rcpt || rcpt.status !== '0x1') {
      throw new Error(`${fnLabel} reverted on Subnet 1 (${sent.txHash})`);
    }
    wallet?.recordExternalRpcTx?.({
      txHash: sent.txHash,
      rawTx: sent.rawTx,
      from: sent.senderAddr,
      to,
      contractLabel: 'IdentityV8',
      fnLabel,
      dataHex: data,
      blockNumber: Number(rcpt.blockNumber || 0),
      nonce: Number(sent.nonce),
    });
    return { txHash: sent.txHash, receipt: rcpt };
  } finally {
    nonceQueue.release(sent.senderAddr, sent.nonce);
  }
}

export function createIdentitySecurityTabController({
  wallet,
  getRpcUrl,
  setStatus,
  requestRender,
  onWalletSwitch,
}) {
  const nonceQueue = new SlxNonceQueue({ rpcUrlFn: getRpcUrl });
  const initialInvite = parsePasskeyPairingInviteFromUrl();
  if (initialInvite && typeof window !== 'undefined' && window.history?.replaceState) {
    try {
      const cleanUrl = new URL(window.location.href);
      cleanUrl.searchParams.delete('slxPairId');
      cleanUrl.searchParams.delete('slxPairKey');
      window.history.replaceState({}, '', cleanUrl.toString());
    } catch (_) {}
  }

  const state = {
    loading: false,
    busy: false,
    passkeys: [],
    passkeyNonce: 0,
    recoverTargetAddr: '',
    currentBlock: 0,
    outboundPairingInvite: null,
    outboundPairingFromBlock: 0,
    detectedNewDeviceAnnounce: null,
    pairingPollTimer: null,
    inboundPairingInvite: initialInvite,
    inboundSas4Digits: '',
    inboundAwaitingApproval: false,
    masterInfo: null,
    bioStatus: null,
    showImportMasterBox: false,
  };

  function stopPairingPoller() {
    if (state.pairingPollTimer) {
      clearInterval(state.pairingPollTimer);
      state.pairingPollTimer = null;
    }
  }

  function padAddrTopic32(addrHex) {
    return '0x' + '00'.repeat(12) + String(addrHex || '').replace(/^0x/i, '').toLowerCase().slice(-40);
  }

  async function collectDualAuthFactors(identityAddr, chal32) {
    const assertion1 = await signBrowserPasskeyAssertion({
      challenge32Bytes: chal32,
      requestPrf: false,
    });
    const localMaster = loadLocalMasterRecoveryKey(identityAddr);
    if (
      localMaster?.masterPrivateKey &&
      (!state.masterInfo?.configured ||
        localMaster.masterAddress === state.masterInfo.masterAddress)
    ) {
      return {
        assertion1,
        secondFactorBytes: packDualFactorMasterSig(localMaster.masterPrivateKey, chal32),
        modeLabel: 'Passkey + Master Key',
      };
    }
    const activePasskeys = state.passkeys.filter((p) => p.status === PASSKEY_STATUS_ACTIVE);
    if (activePasskeys.length >= 2) {
      setStatus('⏳ Scan your 2nd Hardware Passkey / Security Key to complete 2-Key Option A quorum…');
      requestRender();
      const assertion2 = await signBrowserPasskeyAssertion({
        challenge32Bytes: chal32,
        requestPrf: false,
      });
      return {
        assertion1,
        secondFactorBytes: packDualFactorSecondPasskey({
          slot2Idx: PASSKEY_AUTO_SLOT,
          authData2: assertion2.authData,
          clientDataJson2: assertion2.clientDataJson,
          sig2_64: assertion2.sig64,
        }),
        modeLabel: '2 Distinct Passkeys',
      };
    }
    throw new Error(
      'Option A 2-Key Custody requires either a 2nd Passkey OR your Master Recovery Key (import your Recovery Kit JSON below or recover via Video Selfie!).'
    );
  }

  async function executeMasterEmergencyReplacement(targetAddrInput, masterPrivHex) {
    const targetAddr = String(targetAddrInput || '').trim().toLowerCase();
    if (!/^0x[0-9a-f]{40}$/.test(targetAddr)) {
      throw new Error('Enter a valid 20-byte Identity HFS address (0x…).');
    }
    const rpcUrl = getRpcUrl();
    const masterKp = deriveKeypairInfo(masterPrivHex);

    const [mInfoHex, prof, chainInfo, pkNonceHex] = await Promise.all([
      slxNodeRpc(rpcUrl, 'eth_call', [
        { to: targetAddr, data: IdentityPasskeyAbi.getMasterRecoveryInfo() },
        'latest',
      ]),
      readOnChainIdentityProfile(rpcUrl, targetAddr).catch(() => ({})),
      slxResolveSubnetChainInfo(rpcUrl),
      slxNodeRpc(rpcUrl, 'eth_call', [
        { to: targetAddr, data: IdentityPasskeyAbi.passkeyNonce() },
        'latest',
      ]),
    ]);

    const mInfo = decodeMasterRecoveryInfoHex(mInfoHex);
    if (!mInfo.configured) {
      throw new Error(`Identity ${shortHex(targetAddr)} does not have an Option A Master Key configured.`);
    }
    if (mInfo.masterAddress !== masterKp.address.toLowerCase()) {
      throw new Error(
        `Provided Master Key (${shortHex(masterKp.address)}) does not match on-chain Master Key (${shortHex(mInfo.masterAddress)}).`
      );
    }

    let restoredE2ee32 = null;
    if (mInfo.masterWrapped60) {
      restoredE2ee32 = await unwrapE2eeMasterSeedWithMasterKey(
        mInfo.masterWrapped60,
        masterKp.privateKey,
        targetAddr
      );
      if (restoredE2ee32) {
        saveLocalPairedMasterSeed(targetAddr, bytesToHex(restoredE2ee32, true));
      }
    }
    saveLocalMasterRecoveryKey(targetAddr, masterKp.privateKey);

    const nick = prof?.nickname || `Capt_${truncAddr4(targetAddr)}`;
    setStatus(`⏳ Scan FaceID / TouchID on this replacement device to register your new Passkey…`);
    requestRender();

    const reg = await registerBrowserPasskey({
      identityAddrHex: targetAddr,
      handle: nick,
      nickname: nick,
      attachmentMode: 'platform',
    });

    let prfWrapped60 = null;
    if (reg.prfOutput32 && restoredE2ee32) {
      prfWrapped60 = await wrapE2eeMasterSeedWithPrf(
        restoredE2ee32,
        reg.prfOutput32,
        targetAddr,
        reg.credIdHash
      );
    }

    const newDesc = packPasskeyInitDescriptor({
      pk64Bytes: reg.pk64,
      credIdHash32: reg.credIdHash,
      rpIdHash32: reg.rpIdHash,
      authFlags: reg.authFlags,
      modalityTag: reg.detected.modalityTag,
      label: reg.detected.label || 'Recovered Passkey',
      prfWrapped60,
    });

    const newSessPriv = generatePrivateKeyHex();
    const newSessKp = deriveKeypairInfo(newSessPriv);
    const pkNonce = decodeUintWord(pkNonceHex);
    const timelockBlocks = MIN_MASTER_EMERG_TIMELOCK_BLOCKS;

    const chal32 = computeMasterEmergInitiateChallenge32({
      chainUuid: chainInfo.chainUuid,
      identityAddr: targetAddr,
      passkeyNonce: pkNonce,
      newPasskeyDesc: newDesc,
      newDelegateAddr: newSessKp.address,
      timelockBlocks,
    });
    const { sig65 } = signSecp256k1(masterKp.privateKey, chal32);

    setStatus(`⏳ Broadcasting timelocked Master Emergency Recovery (${timelockBlocks} blocks)…`);
    requestRender();
    await sendSignedChecked(
      rpcUrl,
      nonceQueue,
      null,
      newSessPriv,
      targetAddr,
      IdentityPasskeyAbi.initiateMasterEmergencyRecovery(
        newDesc,
        newSessKp.address,
        timelockBlocks,
        sig65
      ),
      [targetAddr],
      'initiateMasterEmergencyRecovery',
      6_800_000n
    );

    const mInfoAfterHex = await slxNodeRpc(rpcUrl, 'eth_call', [
      { to: targetAddr, data: IdentityPasskeyAbi.getMasterRecoveryInfo() },
      'latest',
    ]);
    const mAfter = decodeMasterRecoveryInfoHex(mInfoAfterHex);
    const unlockBlk = mAfter.unlockBlock || 0;

    for (let i = 0; i < 30; i++) {
      const bHex = await slxNodeRpc(rpcUrl, 'eth_blockNumber', []);
      const curB = Number(BigInt(bHex || '0x0'));
      if (curB >= unlockBlk) break;
      setStatus(
        `⏳ Security timelock active (Blk #${curB} → #${unlockBlk}; surviving Passkeys may veto)…`
      );
      requestRender();
      await new Promise((r) => setTimeout(r, 1200));
    }

    setStatus(`⏳ Finalizing Master Emergency Recovery & wiping lost Passkey slots…`);
    requestRender();
    await sendSignedChecked(
      rpcUrl,
      nonceQueue,
      null,
      newSessPriv,
      targetAddr,
      IdentityPasskeyAbi.finalizeMasterEmergencyRecovery(),
      [targetAddr],
      'finalizeMasterEmergencyRecovery',
      6_500_000n
    );

    wallet.importPrivateKey(newSessPriv);
    const liveProf = await readOnChainIdentityProfile(rpcUrl, targetAddr, newSessPriv).catch(
      () => prof || {}
    );
    const finalNick = liveProf?.nickname || nick;
    const saved = wallet.saveIdentityRecord(
      {
        identityAddr: targetAddr,
        nickname: finalNick,
        handle: finalNick,
        fullName: liveProf?.fullName || '',
        billingAddress: liveProf?.billingAddress || '',
        shippingAddress: liveProf?.shippingAddress || '',
        passkeyCustody: true,
        passkeyLabel: reg.detected.label || 'Recovered Passkey',
      },
      newSessKp.address
    );
    setStatus(
      `🎉 Self-Recovered "${finalNick}" (${shortHex(targetAddr)}) onto new Passkey with full E2EE history intact!`
    );
    if (onWalletSwitch) await onWalletSwitch(wallet.keypair);
    await refresh();
    return saved;
  }

  async function refresh() {
    state.loading = true;
    requestRender();
    try {
      const rpcUrl = getRpcUrl();
      const blkHex = await slxNodeRpc(rpcUrl, 'eth_blockNumber', []).catch(() => '0x0');
      state.currentBlock = Number(BigInt(blkHex || '0x0'));

      const idRec = wallet.getIdentityRecord?.();
      const bioTarget = idRec?.identityAddr || state.recoverTargetAddr || '';
      const bioPromise = fetchBioOracleStatus(rpcUrl, bioTarget).catch(() => null);

      if (idRec?.identityAddr) {
        const [pkHex, pkNonceHex, masterHex, bioSt] = await Promise.all([
          slxNodeRpc(rpcUrl, 'eth_call', [
            { to: idRec.identityAddr, data: IdentityPasskeyAbi.getPasskeys() },
            'latest',
          ]).catch(() => '0x'),
          slxNodeRpc(rpcUrl, 'eth_call', [
            { to: idRec.identityAddr, data: IdentityPasskeyAbi.passkeyNonce() },
            'latest',
          ]).catch(() => '0x0'),
          slxNodeRpc(rpcUrl, 'eth_call', [
            { to: idRec.identityAddr, data: IdentityPasskeyAbi.getMasterRecoveryInfo() },
            'latest',
          ]).catch(() => '0x'),
          bioPromise,
        ]);
        state.passkeys = decodeIdentityPasskeysHex(pkHex);
        state.passkeyNonce = Number(decodeUintWord(pkNonceHex));
        state.masterInfo = decodeMasterRecoveryInfoHex(masterHex);
        state.bioStatus = bioSt;
      } else {
        state.passkeys = [];
        state.passkeyNonce = 0;
        state.masterInfo = null;
        state.bioStatus = await bioPromise;
      }
    } catch (_) {}
    state.loading = false;
    requestRender();
  }

  function renderHtml({ section = 'all' } = {}) {
    const idRec = wallet.getIdentityRecord?.();
    const myEoa = wallet.keypair.address.toLowerCase();
    const activePasskeys = state.passkeys.filter((p) => p.status === PASSKEY_STATUS_ACTIVE);
    const webauthnEnv = getWebAuthnEnvironmentSupport();

    const inboundInviteHtml = state.inboundPairingInvite
      ? `
        <div class="slx-panel-box" style="border-color:rgba(52,211,153,0.75);background:linear-gradient(135deg,rgba(6,78,59,0.38) 0%,rgba(15,23,42,0.92) 100%);">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;flex-wrap:wrap;">
            <div>
              <strong style="color:#6ee7b7;font-size:0.83rem;">📲 Pair This Device to Identity <code>${shortHex(state.inboundPairingInvite.identityAddr)}</code></strong>
              <div style="font-size:0.7rem;color:#cbd5e1;margin-top:2px;">
                Register FaceID / TouchID on this device and generate an ephemeral <code>ML-KEM-1024</code> keypair so your existing device re-encrypts your E2EE key directly to this device.
              </div>
            </div>
            <button type="button" class="slx-mini-btn" id="slxPkDismissInboundBtn" ${state.busy ? 'disabled' : ''}>✕ Dismiss</button>
          </div>
          ${
            state.inboundSas4Digits
              ? `
              <div style="padding:0.5rem 0.65rem;border-radius:0.48rem;background:#040b16;border:1px solid rgba(56,189,248,0.5);font-family:monospace;font-size:0.74rem;color:#e2e8f0;">
                🔑 Match 4-Digit SAS Code on Existing Device: <strong style="color:#fde68a;font-size:0.95rem;letter-spacing:0.12em;">${esc(state.inboundSas4Digits)}</strong>
                <div style="font-size:0.67rem;color:#94a3b8;margin-top:3px;">
                  ${state.inboundAwaitingApproval ? '⏳ Waiting for 2-Key Option A confirmation on your existing device…' : '✓ Pairing announcement broadcast.'}
                </div>
              </div>
            `
              : `
              <div style="display:flex;gap:0.4rem;flex-wrap:wrap;align-items:center;">
                <select id="slxPkInboundModality" class="slx-input-field" style="max-width:220px;font-size:0.71rem;">
                  <option value="auto">Auto-Detect (FaceID / TouchID)</option>
                  <option value="${PASSKEY_MODALITY.FACE_ID}">FaceID (Facial Biometric)</option>
                  <option value="${PASSKEY_MODALITY.FINGERPRINT}">Fingerprint / TouchID</option>
                  <option value="${PASSKEY_MODALITY.HARDWARE_KEY}">Hardware Security Key</option>
                </select>
                <button type="button" class="slx-mini-btn emerald" id="slxPkAcceptInboundBtn" ${state.busy || !webauthnEnv.supported ? 'disabled' : ''}>
                  🔐 Register Passkey on This Device &amp; Pair
                </button>
              </div>
            `
          }
        </div>
      `
      : '';

    const passkeyCardHtml = `
      <div class="slx-panel-box" style="border-color:rgba(56,189,248,0.45);">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;flex-wrap:wrap;">
          <div>
            <strong style="color:#6ee7b7;font-size:0.84rem;">🔐 Hardware WebAuthn Passkeys (<code>Identity</code> v8 • <code>NIST P-256</code>)</strong>
            <div style="font-size:0.7rem;color:#94a3b8;margin-top:2px;">
              Up to 4 hardware Passkey slots (FaceID, TouchID, Android Biometric, YubiKey Bio). Ephemeral browser <code>SessionDelegate</code> (<code>${shortHex(myEoa)}</code>) signs everyday app transactions without admin custody power.
            </div>
          </div>
          <button type="button" class="slx-mini-btn" id="slxSecRefreshBtn">${state.loading ? '⏳ Syncing…' : '↻ Sync'}</button>
        </div>

        ${
          !idRec
            ? `
          <div style="display:flex;gap:0.45rem;flex-wrap:wrap;align-items:center;">
            <button type="button" class="slx-mini-btn emerald" id="slxPkSignInBtn" ${state.busy || !webauthnEnv.supported ? 'disabled' : ''}>
              🔐 Sign in with Existing Passkey (1-Scan FaceID / Fingerprint)
            </button>
            ${
              !webauthnEnv.supported
                ? `<span style="font-size:0.68rem;color:#fbbf24;">Requires HTTPS or <code>http://localhost</code></span>`
                : `<span style="font-size:0.68rem;color:#94a3b8;">Discovers your 20-byte Identity address &amp; unwraps E2EE keys automatically.</span>`
            }
          </div>
        `
            : `
          <div style="display:flex;flex-direction:column;gap:0.38rem;">
            ${
              activePasskeys.length === 0
                ? `<div style="padding:0.45rem 0.6rem;border-radius:0.45rem;background:rgba(245,158,11,0.12);border:1px solid rgba(251,191,36,0.4);font-size:0.71rem;color:#fde68a;">
                     No Hardware Passkey enrolled yet — add This Device or a Hardware Security Key below to bind Option A 2-Key hardware custody.
                   </div>`
                : activePasskeys
                    .map(
                      (pk) => `
                  <div class="slx-hfs-row valid" style="align-items:flex-start;gap:0.5rem;">
                    <div style="display:flex;flex-direction:column;gap:3px;flex:1;min-width:0;">
                      <div style="display:flex;align-items:center;gap:0.38rem;flex-wrap:wrap;">
                        <strong style="color:#f8fafc;">#${pk.slotIdx} ${esc(pk.label || 'Passkey')}</strong>
                        <span style="padding:0.08rem 0.42rem;border-radius:999px;background:rgba(16,185,129,0.2);border:1px solid rgba(52,211,153,0.45);color:#6ee7b7;font-family:monospace;font-size:0.62rem;">
                          ${esc(pk.modalityLabel)}
                        </span>
                        <span style="padding:0.08rem 0.42rem;border-radius:999px;background:${pk.isSynced ? 'rgba(56,189,248,0.18)' : 'rgba(168,85,247,0.2)'};color:${pk.isSynced ? '#7dd3fc' : '#d8b4fe'};font-family:monospace;font-size:0.62rem;">
                          ${esc(pk.syncBadge)}
                        </span>
                        <span style="font-family:monospace;font-size:0.62rem;color:${pk.hasPrfBackup ? '#6ee7b7' : '#fbbf24'};">
                          ${pk.hasPrfBackup ? '🔒 60B PRF E2EE Sealed' : '⚠ No PRF Backup'}
                        </span>
                      </div>
                      <div style="font-family:monospace;font-size:0.66rem;color:#94a3b8;">
                        CredHash <code>${shortHex(pk.credIdHashHex)}</code> • SignCnt <strong>${pk.signCount}</strong> • Blk #${pk.addedBlock}
                      </div>
                    </div>
                    <div style="display:flex;gap:0.3rem;flex-wrap:wrap;align-items:center;">
                      ${
                        !pk.hasPrfBackup
                          ? `<button type="button" class="slx-mini-btn sky" data-pk-seal-prf="${pk.slotIdx}" ${state.busy || !webauthnEnv.supported ? 'disabled' : ''} title="Seal 60-byte AES-256-GCM(PRF) E2EE backup on this slot">🔒 Seal PRF</button>`
                          : ''
                      }
                      <select data-pk-mod-sel="${pk.slotIdx}" data-pk-cur-lbl="${esc(pk.label || 'Passkey')}" class="slx-input-field" style="padding:0.18rem 0.36rem;font-size:0.65rem;max-width:132px;" title="Update biometric display badge">
                        <option value="0" ${pk.modalityTag === 0 ? 'selected' : ''}>Biometric</option>
                        <option value="1" ${pk.modalityTag === 1 ? 'selected' : ''}>FaceID</option>
                        <option value="2" ${pk.modalityTag === 2 ? 'selected' : ''}>Fingerprint</option>
                        <option value="3" ${pk.modalityTag === 3 ? 'selected' : ''}>Hardware Key</option>
                      </select>
                      ${
                        activePasskeys.length > 1
                          ? `<button type="button" class="slx-mini-btn rose" data-pk-remove="${pk.slotIdx}" ${state.busy || !webauthnEnv.supported ? 'disabled' : ''}>✕ Remove</button>`
                          : ''
                      }
                    </div>
                  </div>
                `
                    )
                    .join('')
            }
          </div>

          ${
            activePasskeys.length < 4
              ? `
            <div style="display:flex;gap:0.38rem;flex-wrap:wrap;align-items:center;padding-top:0.35rem;border-top:1px solid rgba(71,85,105,0.35);">
              <input id="slxPkNewLabel" type="text" maxlength="28" class="slx-input-field" placeholder="Optional label (auto-detects iPhone/Mac/iPad/YubiKey)" style="max-width:215px;font-size:0.71rem;" />
              <select id="slxPkNewModality" class="slx-input-field" style="max-width:155px;font-size:0.7rem;">
                <option value="auto">Auto-Detect Modality</option>
                <option value="${PASSKEY_MODALITY.FACE_ID}">FaceID</option>
                <option value="${PASSKEY_MODALITY.FINGERPRINT}">Fingerprint / TouchID</option>
                <option value="${PASSKEY_MODALITY.HARDWARE_KEY}">Hardware Key</option>
              </select>
              <button type="button" class="slx-mini-btn emerald" id="slxPkAddPlatformBtn" ${state.busy || !webauthnEnv.supported ? 'disabled' : ''}>
                ➕ Add This Device
              </button>
              <button type="button" class="slx-mini-btn sky" id="slxPkAddCrossBtn" ${state.busy || !webauthnEnv.supported ? 'disabled' : ''}>
                🔑 Add Hardware Key
              </button>
              ${
                activePasskeys.length > 0
                  ? `<button type="button" class="slx-mini-btn amber" id="slxPkStartQrPairBtn" ${state.busy || !webauthnEnv.supported ? 'disabled' : ''}>
                       📲 Add Another Device (Pairing Link)
                     </button>`
                  : ''
              }
            </div>
          `
              : `<div style="font-size:0.69rem;color:#94a3b8;">Maximum 4 Passkey slots active — remove a slot before adding another.</div>`
          }

          ${
            state.outboundPairingInvite
              ? `
            <div style="margin-top:0.35rem;padding:0.55rem 0.68rem;border-radius:0.5rem;background:#050c19;border:1px solid rgba(251,191,36,0.5);display:flex;flex-direction:column;gap:0.42rem;">
              <div style="display:flex;justify-content:space-between;align-items:center;gap:0.4rem;flex-wrap:wrap;">
                <strong style="font-size:0.74rem;color:#fde68a;">📲 Open This One-Time Pairing Link on Your New Phone / Laptop</strong>
                <div style="display:flex;gap:0.3rem;">
                  <button type="button" class="slx-mini-btn sky" id="slxPkCopyInviteBtn">📋 Copy Pairing Link</button>
                  <button type="button" class="slx-mini-btn" id="slxPkCancelInviteBtn">✕ Close</button>
                </div>
              </div>
              <input type="text" readonly class="slx-input-field" value="${esc(state.outboundPairingInvite.pairingUrl)}" style="font-family:monospace;font-size:0.66rem;color:#bae6fd;" onclick="this.select()" />
              ${
                state.detectedNewDeviceAnnounce
                  ? `
                  <div style="padding:0.45rem 0.6rem;border-radius:0.45rem;background:rgba(16,185,129,0.14);border:1px solid rgba(52,211,153,0.55);display:flex;justify-content:space-between;align-items:center;gap:0.5rem;flex-wrap:wrap;">
                    <div style="font-size:0.71rem;color:#e2e8f0;">
                      <div>New Device Ready: <strong>${esc(state.detectedNewDeviceAnnounce.parsedDesc.label)}</strong></div>
                      <div style="font-family:monospace;margin-top:2px;">Verify 4-Digit SAS Code Matches: <strong style="color:#fde68a;font-size:0.92rem;letter-spacing:0.1em;">${esc(state.detectedNewDeviceAnnounce.sas4Digits)}</strong></div>
                    </div>
                    <button type="button" class="slx-mini-btn emerald" id="slxPkApproveNewDevBtn" ${state.busy ? 'disabled' : ''}>
                      ✅ Confirm ${esc(state.detectedNewDeviceAnnounce.sas4Digits)} &amp; Re-Encrypt E2EE Key
                    </button>
                  </div>
                `
                  : `<div style="font-family:monospace;font-size:0.67rem;color:#94a3b8;">⏳ Listening on Subnet 1 for New Device Passkey + <code>ML-KEM-1024</code> public key announcement…</div>`
              }
            </div>
          `
              : ''
          }
        `
        }
      </div>
    `;

    const mInfo = state.masterInfo;
    const localMaster = idRec?.identityAddr ? loadLocalMasterRecoveryKey(idRec.identityAddr) : null;
    const hasMatchingLocalMaster = Boolean(
      localMaster?.masterPrivateKey &&
        (!mInfo?.configured || localMaster.masterAddress === mInfo.masterAddress)
    );
    const bioSlots = Array.isArray(state.bioStatus?.slots) ? state.bioStatus.slots : [];
    const bioEnrolledCount = Number(state.bioStatus?.enrolledCount || 0);
    const emergPending = mInfo?.emergStatus === MASTER_EMERG_STATUS.TIMELOCKED;

    const optionACardHtml = `
      ${
        emergPending && idRec
          ? `
        <div class="slx-panel-box" style="border-color:rgba(244,63,94,0.85);background:rgba(76,5,25,0.42);">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;flex-wrap:wrap;">
            <div>
              <strong style="color:#fda4af;font-size:0.83rem;">🚨 Timelocked Master Key Emergency Recovery #${mInfo.sessionId} Active!</strong>
              <div style="font-size:0.71rem;color:#fecdd3;margin-top:2px;">
                Unlock Block <strong>#${mInfo.unlockBlock}</strong> (Current <strong>#${state.currentBlock}</strong>) • New Delegate <code>${shortHex(mInfo.newDelegate)}</code>
              </div>
            </div>
            <div style="display:flex;gap:0.35rem;flex-wrap:wrap;">
              <button type="button" class="slx-mini-btn rose" id="slxMkVetoEmergBtn" ${state.busy || !webauthnEnv.supported ? 'disabled' : ''}>
                🛑 1-Scan Passkey Veto
              </button>
              ${
                state.currentBlock >= mInfo.unlockBlock
                  ? `<button type="button" class="slx-mini-btn emerald" id="slxMkFinalizeEmergBtn" ${state.busy ? 'disabled' : ''}>✅ Finalize Replacement</button>`
                  : ''
              }
            </div>
          </div>
        </div>
      `
          : ''
      }

      <div class="slx-panel-box" style="border-color:rgba(16,185,129,0.5);background:linear-gradient(155deg,rgba(6,78,59,0.22) 0%,rgba(15,23,42,0.92) 100%);">
        <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:0.5rem;flex-wrap:wrap;">
          <div>
            <strong style="color:#6ee7b7;font-size:0.84rem;">🛡️ Master Key &amp; 3-Oracle Video-Selfie Recovery (<code>Identity</code> v8)</strong>
            <div style="font-size:0.7rem;color:#cbd5e1;margin-top:2px;">
              <strong>Daily txs:</strong> 1 Passkey. <strong>Add/Remove/Rotate:</strong> any 2 distinct keys (<code>Passkey₁ + Passkey₂</code> or <code>Passkey + Master Key</code>). <strong>Lost all devices + Master Key:</strong> <code>2-of-3</code> Video Selfie + 6-Digit Hand-Gesture OTP over WebSocket.
            </div>
          </div>
          ${section === 'recovery' ? `<button type="button" class="slx-mini-btn" id="slxSecRefreshBtn">${state.loading ? '⏳ Syncing…' : '↻ Sync'}</button>` : ''}
        </div>

        ${
          idRec
            ? `
          <div style="padding:0.48rem 0.62rem;border-radius:0.48rem;background:#050c18;border:1px solid rgba(52,211,153,0.35);display:flex;justify-content:space-between;align-items:center;gap:0.45rem;flex-wrap:wrap;font-family:monospace;font-size:0.69rem;">
            <div>
              ${
                mInfo?.configured
                  ? `<span style="color:#6ee7b7;font-weight:700;">✓ Master Key Bound:</span> <code>${shortHex(mInfo.masterAddress)}</code>
                     • <span style="color:${mInfo.hasMasterWrappedE2ee ? '#7dd3fc' : '#fbbf24'};">${mInfo.hasMasterWrappedE2ee ? '🔒 60B E2EE Continuity Sealed' : '⚠ No Master E2EE Wrap'}</span>
                     • <span style="color:${hasMatchingLocalMaster ? '#fde68a' : '#94a3b8'};">${hasMatchingLocalMaster ? '🗝️ Cached on Browser' : '🧊 Air-Gapped (Not Cached)'}</span>`
                  : `<span style="color:#fbbf24;">Enroll a Hardware Passkey above to auto-generate and bind your Option A Master Key.</span>`
              }
            </div>
            <div style="display:flex;gap:0.3rem;flex-wrap:wrap;">
              ${
                hasMatchingLocalMaster
                  ? `<button type="button" class="slx-mini-btn sky" id="slxMkDownloadKitBtn" ${state.busy ? 'disabled' : ''}>⬇ Recovery Kit (.json)</button>
                     <button type="button" class="slx-mini-btn" id="slxMkClearLocalBtn" ${state.busy ? 'disabled' : ''} title="Remove Master Key from browser storage after saving kit or enrolling Video Selfie">🧊 Air-Gap Local</button>`
                  : ''
              }
              ${
                mInfo?.configured
                  ? `<button type="button" class="slx-mini-btn" id="slxMkToggleImportBtn" ${state.busy ? 'disabled' : ''}>📥 Import Kit</button>
                     <button type="button" class="slx-mini-btn amber" id="slxMkRotateBtn" ${state.busy || !webauthnEnv.supported ? 'disabled' : ''}>🔄 Rotate Master Key</button>`
                  : ''
              }
            </div>
          </div>

          ${
            state.showImportMasterBox
              ? `
            <div style="display:flex;gap:0.38rem;flex-wrap:wrap;align-items:center;">
              <input id="slxMkImportInput" type="password" class="slx-input-field" placeholder="Paste Master Recovery Kit JSON or 0x… Master Private Key" style="flex:1;min-width:220px;font-size:0.7rem;" />
              <button type="button" class="slx-mini-btn emerald" id="slxMkConfirmImportBtn">✓ Load Master Key</button>
            </div>
          `
              : ''
          }

          <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;flex-wrap:wrap;padding:0.48rem 0.62rem;border-radius:0.48rem;background:#060d1b;border:1px solid rgba(56,189,248,0.35);">
            <div style="display:flex;flex-direction:column;gap:3px;">
              <div style="font-size:0.73rem;font-weight:700;color:#bae6fd;">
                🧬 3-Node SuperOracle Video Selfie Vault (<code>redb + HNSW</code>): <strong style="color:${bioEnrolledCount === 3 ? '#6ee7b7' : '#fde68a'};">${bioEnrolledCount === 3 ? '3/3 Enrolled (2-of-3 Recovery Ready)' : `${bioEnrolledCount}/3 Enrolled (3/3 Required to Register)`}</strong>
              </div>
              <div style="display:flex;gap:0.32rem;flex-wrap:wrap;font-family:monospace;font-size:0.63rem;">
                ${[0, 1, 2]
                  .map((sIdx) => {
                    const st = bioSlots.find((x) => Number(x?.slot) === sIdx);
                    const ok = Boolean(st?.ok && st?.modelsReady);
                    const enr = Boolean(st?.enrolled);
                    const idxCnt = Number(st?.indexedIdentities || 0);
                    const extra = ok && idxCnt > 0 ? ` (${idxCnt} idx)` : '';
                    return `<span style="padding:2px 7px;border-radius:999px;background:${enr ? 'rgba(16,185,129,0.2)' : ok ? 'rgba(56,189,248,0.14)' : 'rgba(244,63,94,0.16)'};color:${enr ? '#6ee7b7' : ok ? '#7dd3fc' : '#fda4af'};">Slot #${sIdx}: ${enr ? '✓ Enrolled' : ok ? 'Ready' : 'Offline'}${extra}</span>`;
                  })
                  .join('')}
              </div>
            </div>
            <button type="button" class="slx-mini-btn emerald" id="slxBioEnrollBtn" ${state.busy || !mInfo?.configured ? 'disabled' : ''}>
              🎥 ${bioEnrolledCount === 3 ? 'Re-Enroll Video Selfie (3/3)' : 'Enroll Video Selfie (3/3)'}
            </button>
          </div>
        `
            : ''
        }

        <div style="padding-top:0.4rem;border-top:1px solid rgba(71,85,105,0.38);display:flex;flex-direction:column;gap:0.38rem;">
          <span class="slx-kv-label">🆘 Lost All Devices (or Both Device &amp; Master Key)? Self-Recover Identity onto New Passkey</span>
          <div style="display:flex;gap:0.38rem;flex-wrap:wrap;align-items:center;">
            <input id="slxBioRecoverAddrInput" type="text" class="slx-input-field" placeholder="Optional: @handle or 0x… Identity (leave blank for Face-Only 1:N search!)" value="${esc(state.recoverTargetAddr || '')}" style="flex:1;min-width:215px;font-size:0.71rem;" />
            <button type="button" class="slx-mini-btn emerald" id="slxBioRecoverSelfieBtn" ${state.busy || !webauthnEnv.supported ? 'disabled' : ''}>
              🎥 Scan Face + Gesture OTP Recover
            </button>
          </div>
          <div style="display:flex;gap:0.38rem;flex-wrap:wrap;align-items:center;">
            <input id="slxMkEmergKitInput" type="password" class="slx-input-field" placeholder="Or paste Master Recovery Kit JSON / 0x… Master Key (if you still have your offline kit)" style="flex:1;min-width:210px;font-size:0.69rem;" />
            <button type="button" class="slx-mini-btn sky" id="slxMkEmergKitBtn" ${state.busy || !webauthnEnv.supported ? 'disabled' : ''}>
              🗝️ Recover with Master Kit
            </button>
          </div>
        </div>
      </div>
    `;

    if (section === 'devices') {
      return `
        ${inboundInviteHtml}
        ${passkeyCardHtml}
      `;
    }
    if (section === 'recovery') {
      return `
        ${optionACardHtml}
      `;
    }
    return `
      ${inboundInviteHtml}
      ${passkeyCardHtml}
      ${optionACardHtml}
    `;
  }

  function wireEvents(modalRoot) {
    modalRoot.querySelector('#slxSecRefreshBtn')?.addEventListener('click', () => refresh());

    modalRoot.querySelector('#slxPkSignInBtn')?.addEventListener('click', async () => {
      if (state.busy) return;
      state.busy = true;
      setStatus('⏳ Scan FaceID / Fingerprint to sign in with your Passkey…');
      requestRender();
      try {
        const rec = await wallet.signInWithPasskey({
          rpcUrl: getRpcUrl(),
          onStatus: (msg) => setStatus(`⏳ ${msg}`),
        });
        setStatus(`✓ Signed in as "${rec.nickname}" (${shortHex(rec.identityAddr)}) via Hardware Passkey!`);
        if (onWalletSwitch) await onWalletSwitch(wallet.keypair);
        await refresh();
      } catch (err) {
        setStatus(`⚠ ${err?.message || err}`);
      } finally {
        state.busy = false;
        requestRender();
      }
    });

    modalRoot.querySelector('#slxPkDismissInboundBtn')?.addEventListener('click', () => {
      stopPairingPoller();
      state.inboundPairingInvite = null;
      state.inboundSas4Digits = '';
      state.inboundAwaitingApproval = false;
      requestRender();
    });

    modalRoot.querySelector('#slxPkAcceptInboundBtn')?.addEventListener('click', async () => {
      const inv = state.inboundPairingInvite;
      if (!inv || state.busy) return;
      const modVal = modalRoot.querySelector('#slxPkInboundModality')?.value ?? 'auto';
      state.busy = true;
      setStatus(`⏳ [Device 2] Registering local Passkey & ML-KEM-1024 keypair for ${shortHex(inv.identityAddr)}…`);
      requestRender();
      try {
        const rpcUrl = getRpcUrl();
        const prof = await readOnChainIdentityProfile(rpcUrl, inv.identityAddr).catch(() => ({}));
        const nick = prof?.nickname || `Capt_${truncAddr4(inv.identityAddr)}`;
        const reg = await registerBrowserPasskey({
          identityAddrHex: inv.identityAddr,
          handle: nick,
          nickname: nick,
          attachmentMode: 'platform',
        });
        const effMod = modVal === 'auto' ? reg.detected.modalityTag : Number(modVal);
        const passkeyDesc = packPasskeyInitDescriptor({
          pk64Bytes: reg.pk64,
          credIdHash32: reg.credIdHash,
          rpIdHash32: reg.rpIdHash,
          authFlags: reg.authFlags,
          modalityTag: effMod,
          label: reg.detected.label,
          prfWrapped60: null,
        });
        const kem = generateEphemeralHybridKemKeypair();
        const sas = computePairingSas4Digits(reg.credIdHash, kem.ek1600);
        const [blkHex, verHex] = await Promise.all([
          slxNodeRpc(rpcUrl, 'eth_blockNumber', []).catch(() => '0x0'),
          slxNodeRpc(rpcUrl, 'eth_call', [
            { to: inv.identityAddr, data: encodeAbi('identityVersion()') },
            'latest',
          ]).catch(() => '0x0'),
        ]);
        const targetIdVer = decodeUintWord(verHex);
        const mySessEoa = wallet?.keypair?.address ? wallet.keypair.address.toLowerCase() : ZERO_ADDR;
        const fromBlockHex = `0x${Math.max(0, Number(BigInt(blkHex || '0x0'))).toString(16)}`;

        await sendSignedChecked(
          rpcUrl,
          nonceQueue,
          null,
          inv.pairPrivateKey,
          inv.identityAddr,
          IdentityPasskeyAbi.announcePasskeyPairing(
            passkeyDesc,
            kem.ek1600,
            targetIdVer >= 11 ? mySessEoa : ''
          ),
          [inv.identityAddr],
          'announcePasskeyPairing'
        );

        state.inboundSas4Digits = sas;
        state.inboundAwaitingApproval = true;
        setStatus(`🔑 Verify code ${sas} on your existing device and confirm 2-Key Option A there…`);
        requestRender();

        stopPairingPoller();
        state.pairingPollTimer = setInterval(async () => {
          try {
            const logs = await slxNodeRpc(rpcUrl, 'eth_getLogs', [
              {
                address: inv.identityAddr,
                fromBlock: fromBlockHex,
                toBlock: 'latest',
                topics: [PASSKEY_EVENT_TOPICS.PasskeyAdded, null, reg.credIdHashHex],
              },
            ]);
            if (!Array.isArray(logs) || logs.length === 0) return;
            stopPairingPoller();
            const addedLog = logs[logs.length - 1];
            const sealedBytes = hexToBytes(addedLog.data || '0x');
            if (sealedBytes.length > 0) {
              const opened32 = openMasterSeedFromDeviceKem(sealedBytes, kem.dk3200, inv.identityAddr);
              if (opened32) {
                saveLocalPairedMasterSeed(inv.identityAddr, bytesToHex(opened32, true));
              }
            }
            state.inboundAwaitingApproval = false;
            state.inboundPairingInvite = null;
            state.inboundSas4Digits = '';
            const authorizedDel =
              addedLog.topics?.[3]
                ? ('0x' + String(addedLog.topics[3]).slice(-40)).toLowerCase()
                : ZERO_ADDR;
            if (mySessEoa !== ZERO_ADDR && authorizedDel === mySessEoa) {
              const saved = wallet.saveIdentityRecord(
                {
                  identityAddr: inv.identityAddr,
                  nickname: nick,
                  handle: prof?.handle || nick,
                  passkeyCustody: true,
                  passkeyLabel: reg.detected.label,
                },
                mySessEoa,
                { rpcUrl }
              );
              setStatus(
                `🎉 Device paired & session authorized in 1 step as "${saved.nickname}" (${shortHex(saved.identityAddr)})!`
              );
              if (onWalletSwitch) await onWalletSwitch(wallet.keypair);
              await refresh();
              return;
            }
            setStatus('⏳ Passkey added & E2EE key decrypted! Scan once more to authorize this browser session…');
            requestRender();
            const signedIn = await wallet.signInWithPasskey({ rpcUrl });
            setStatus(`🎉 Device paired & signed in as "${signedIn.nickname}" (${shortHex(signedIn.identityAddr)})!`);
            if (onWalletSwitch) await onWalletSwitch(wallet.keypair);
            await refresh();
          } catch (_) {}
        }, 1600);
      } catch (err) {
        setStatus(`⚠ ${err?.message || err}`);
      } finally {
        state.busy = false;
        requestRender();
      }
    });

    const handleAddLocalOrHardwarePasskey = async (attachmentMode) => {
      const idRec = wallet.getIdentityRecord?.();
      if (!idRec?.identityAddr || state.busy) return;
      const customLbl = String(modalRoot.querySelector('#slxPkNewLabel')?.value || '').trim();
      const modVal = modalRoot.querySelector('#slxPkNewModality')?.value ?? 'auto';
      const activePasskeys = state.passkeys.filter((p) => p.status === PASSKEY_STATUS_ACTIVE);
      state.busy = true;
      setStatus(
        attachmentMode === 'cross-platform'
          ? '⏳ Touch your Hardware Security Key to register its NIST P-256 Passkey…'
          : '⏳ Scan FaceID / TouchID on this device to register its Passkey…'
      );
      requestRender();
      try {
        const rpcUrl = getRpcUrl();
        const reg = await registerBrowserPasskey({
          identityAddrHex: idRec.identityAddr,
          handle: idRec.handle || idRec.nickname,
          nickname: idRec.nickname,
          attachmentMode,
        });
        let prfWrapped60 = null;
        if (reg.prfOutput32) {
          const myKeys = await resolveIdentityEncryptionKeys(
            rpcUrl,
            wallet.keypair.privateKey,
            idRec.identityAddr
          ).catch(() => null);
          if (myKeys?.masterSeedBytes32) {
            prfWrapped60 = await wrapE2eeMasterSeedWithPrf(
              myKeys.masterSeedBytes32,
              reg.prfOutput32,
              idRec.identityAddr,
              reg.credIdHash
            );
          }
        }
        const effMod = modVal === 'auto' ? reg.detected.modalityTag : Number(modVal);
        const effLbl = (customLbl || reg.detected.label || 'Passkey').slice(0, 32);
        const desc = packPasskeyInitDescriptor({
          pk64Bytes: reg.pk64,
          credIdHash32: reg.credIdHash,
          rpIdHash32: reg.rpIdHash,
          authFlags: reg.authFlags,
          modalityTag: effMod,
          label: effLbl,
          prfWrapped60,
        });

        if (activePasskeys.length === 0) {
          const masterPriv = generatePrivateKeyHex();
          const masterKp = deriveKeypairInfo(masterPriv);
          let masterWrapped60 = new Uint8Array(0);
          const myKeys = await resolveIdentityEncryptionKeys(
            rpcUrl,
            wallet.keypair.privateKey,
            idRec.identityAddr
          ).catch(() => null);
          if (myKeys?.masterSeedBytes32) {
            masterWrapped60 = await wrapE2eeMasterSeedWithMasterKey(
              myKeys.masterSeedBytes32,
              masterPriv,
              idRec.identityAddr
            );
          }
          saveLocalMasterRecoveryKey(idRec.identityAddr, masterPriv);
          await sendSignedChecked(
            rpcUrl,
            nonceQueue,
            wallet,
            wallet.keypair.privateKey,
            idRec.identityAddr,
            IdentityPasskeyAbi.enrollFirstPasskeyWithMaster(desc, masterKp.address, masterWrapped60),
            [idRec.identityAddr],
            `enrollFirstPasskeyWithMaster("${effLbl}")`
          );
        } else {
          setStatus('⏳ Confirm Option A 2-Key quorum (Passkey + Master Key or 2nd Passkey)…');
          requestRender();
          const [chainInfo, pkNonceHex] = await Promise.all([
            slxResolveSubnetChainInfo(rpcUrl),
            slxNodeRpc(rpcUrl, 'eth_call', [
              { to: idRec.identityAddr, data: IdentityPasskeyAbi.passkeyNonce() },
              'latest',
            ]),
          ]);
          const pkNonce = decodeUintWord(pkNonceHex);
          const chal32 = computePasskeyAddDualChallenge32({
            chainUuid: chainInfo.chainUuid,
            identityAddr: idRec.identityAddr,
            passkeyNonce: pkNonce,
            newPasskeyDesc: desc,
            newDelegateAddr: ZERO_ADDR,
            sealedE2eeBytes: new Uint8Array(0),
          });
          const { assertion1, secondFactorBytes, modeLabel } = await collectDualAuthFactors(
            idRec.identityAddr,
            chal32
          );
          await sendSignedChecked(
            rpcUrl,
            nonceQueue,
            wallet,
            wallet.keypair.privateKey,
            idRec.identityAddr,
            IdentityPasskeyAbi.addPasskeyDual(
              PASSKEY_AUTO_SLOT,
              desc,
              ZERO_ADDR,
              new Uint8Array(0),
              assertion1.authData,
              assertion1.clientDataJson,
              assertion1.sig64,
              secondFactorBytes
            ),
            [idRec.identityAddr],
            `addPasskeyDual("${effLbl}", ${modeLabel})`
          );
        }
        setStatus(`✓ Enrolled Passkey "${effLbl}" (${reg.detected.syncBadge})!`);
        await refresh();
      } catch (err) {
        setStatus(`⚠ ${err?.message || err}`);
      } finally {
        state.busy = false;
        requestRender();
      }
    };

    modalRoot.querySelector('#slxPkAddPlatformBtn')?.addEventListener('click', () =>
      handleAddLocalOrHardwarePasskey('platform')
    );
    modalRoot.querySelector('#slxPkAddCrossBtn')?.addEventListener('click', () =>
      handleAddLocalOrHardwarePasskey('cross-platform')
    );

    modalRoot.querySelector('#slxPkStartQrPairBtn')?.addEventListener('click', async () => {
      const idRec = wallet.getIdentityRecord?.();
      if (!idRec?.identityAddr || state.busy) return;
      stopPairingPoller();
      const rpcUrl = getRpcUrl();
      const blkHex = await slxNodeRpc(rpcUrl, 'eth_blockNumber', []).catch(() => '0x0');
      const fromBlk = Math.max(0, Number(BigInt(blkHex || '0x0')));
      const invite = createPasskeyPairingInvite(idRec.identityAddr);
      state.outboundPairingInvite = invite;
      state.outboundPairingFromBlock = fromBlk;
      state.detectedNewDeviceAnnounce = null;
      setStatus('📲 Open the Pairing Link on your new device to announce its Passkey & ML-KEM-1024 key…');
      requestRender();

      state.pairingPollTimer = setInterval(async () => {
        if (!state.outboundPairingInvite) {
          stopPairingPoller();
          return;
        }
        try {
          const logs = await slxNodeRpc(rpcUrl, 'eth_getLogs', [
            {
              address: idRec.identityAddr,
              fromBlock: `0x${state.outboundPairingFromBlock.toString(16)}`,
              toBlock: 'latest',
              topics: [
                PASSKEY_EVENT_TOPICS.PasskeyPairingAnnounced,
                padAddrTopic32(state.outboundPairingInvite.pairEoa),
              ],
            },
          ]);
          if (!Array.isArray(logs) || logs.length === 0) return;
          const decoded = decodePasskeyPairingAnnouncedLog(logs[logs.length - 1]);
          if (decoded) {
            stopPairingPoller();
            state.detectedNewDeviceAnnounce = decoded;
            setStatus(
              `🔑 New device "${decoded.parsedDesc.label}" detected — verify 4-digit SAS code ${decoded.sas4Digits}!`
            );
            requestRender();
          }
        } catch (_) {}
      }, 1600);
    });

    modalRoot.querySelector('#slxPkCopyInviteBtn')?.addEventListener('click', async () => {
      if (!state.outboundPairingInvite?.pairingUrl) return;
      try {
        await navigator.clipboard.writeText(state.outboundPairingInvite.pairingUrl);
        setStatus('✓ Copied one-time Pairing Link to clipboard!');
      } catch {
        setStatus('Select and copy the Pairing Link field directly.');
      }
      requestRender();
    });

    modalRoot.querySelector('#slxPkCancelInviteBtn')?.addEventListener('click', () => {
      stopPairingPoller();
      state.outboundPairingInvite = null;
      state.detectedNewDeviceAnnounce = null;
      requestRender();
    });

    modalRoot.querySelector('#slxPkApproveNewDevBtn')?.addEventListener('click', async () => {
      const idRec = wallet.getIdentityRecord?.();
      const ann = state.detectedNewDeviceAnnounce;
      if (!idRec?.identityAddr || !ann || state.busy) return;
      state.busy = true;
      setStatus(
        `⏳ Re-encrypting E2EE master key via ML-KEM-1024 & requesting 2-Key Option A confirmation…`
      );
      requestRender();
      try {
        const rpcUrl = getRpcUrl();
        const [myKeys, chainInfo, pkNonceHex] = await Promise.all([
          resolveIdentityEncryptionKeys(rpcUrl, wallet.keypair.privateKey, idRec.identityAddr),
          slxResolveSubnetChainInfo(rpcUrl),
          slxNodeRpc(rpcUrl, 'eth_call', [
            { to: idRec.identityAddr, data: IdentityPasskeyAbi.passkeyNonce() },
            'latest',
          ]),
        ]);
        const sealed1660 = sealMasterSeedForNewDeviceKem(
          myKeys.masterSeedBytes32,
          ann.ek1600Bytes,
          idRec.identityAddr
        );
        const pkNonce = decodeUintWord(pkNonceHex);
        const effNewDelegate =
          ann.desiredDelegateAddr && /^0x[0-9a-f]{40}$/.test(ann.desiredDelegateAddr)
            ? ann.desiredDelegateAddr
            : ZERO_ADDR;
        const chal32 = computePasskeyAddDualChallenge32({
          chainUuid: chainInfo.chainUuid,
          identityAddr: idRec.identityAddr,
          passkeyNonce: pkNonce,
          newPasskeyDesc: ann.passkeyDescBytes,
          newDelegateAddr: effNewDelegate,
          sealedE2eeBytes: sealed1660,
        });
        const { assertion1, secondFactorBytes, modeLabel } = await collectDualAuthFactors(
          idRec.identityAddr,
          chal32
        );
        await sendSignedChecked(
          rpcUrl,
          nonceQueue,
          wallet,
          wallet.keypair.privateKey,
          idRec.identityAddr,
          IdentityPasskeyAbi.addPasskeyDual(
            PASSKEY_AUTO_SLOT,
            ann.passkeyDescBytes,
            effNewDelegate,
            sealed1660,
            assertion1.authData,
            assertion1.clientDataJson,
            assertion1.sig64,
            secondFactorBytes
          ),
          [idRec.identityAddr],
          `addPasskeyDual("${ann.parsedDesc.label}", ${modeLabel})`,
          7_500_000n
        );
        state.outboundPairingInvite = null;
        state.detectedNewDeviceAnnounce = null;
        setStatus(`🎉 Approved "${ann.parsedDesc.label}" & sealed 1,660B ML-KEM-1024 E2EE key handoff!`);
        await refresh();
      } catch (err) {
        setStatus(`⚠ ${err?.message || err}`);
      } finally {
        state.busy = false;
        requestRender();
      }
    });

    modalRoot.querySelectorAll('[data-pk-seal-prf]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const slotIdx = Number(btn.getAttribute('data-pk-seal-prf'));
        const idRec = wallet.getIdentityRecord?.();
        const slot = state.passkeys.find((p) => p.slotIdx === slotIdx);
        if (!idRec?.identityAddr || !slot || state.busy) return;
        state.busy = true;
        setStatus(`⏳ Scan Passkey #${slotIdx} to evaluate hardware PRF & seal 60B AES-256-GCM backup…`);
        requestRender();
        try {
          const rpcUrl = getRpcUrl();
          const [myKeys, chainInfo, pkNonceHex] = await Promise.all([
            resolveIdentityEncryptionKeys(rpcUrl, wallet.keypair.privateKey, idRec.identityAddr),
            slxResolveSubnetChainInfo(rpcUrl),
            slxNodeRpc(rpcUrl, 'eth_call', [
              { to: idRec.identityAddr, data: IdentityPasskeyAbi.passkeyNonce() },
              'latest',
            ]),
          ]);
          const pkNonce = decodeUintWord(pkNonceHex);
          const chal32 = computePasskeySealChallenge32({
            chainUuid: chainInfo.chainUuid,
            identityAddr: idRec.identityAddr,
            passkeyNonce: pkNonce,
            slotIdx,
            callerAddr: wallet.keypair.address,
          });
          const assertion = await signBrowserPasskeyAssertion({
            challenge32Bytes: chal32,
            requestPrf: true,
          });
          if (!assertion.prfOutput32) {
            throw new Error(
              'This authenticator did not return a WebAuthn PRF output (use Device-to-Device ML-KEM-1024 pairing instead).'
            );
          }
          const wrapped60 = await wrapE2eeMasterSeedWithPrf(
            myKeys.masterSeedBytes32,
            assertion.prfOutput32,
            idRec.identityAddr,
            slot.credIdHash
          );
          await sendSignedChecked(
            rpcUrl,
            nonceQueue,
            wallet,
            wallet.keypair.privateKey,
            idRec.identityAddr,
            IdentityPasskeyAbi.sealPasskeyPrfBackup(
              slotIdx,
              wrapped60,
              assertion.authData,
              assertion.clientDataJson,
              assertion.sig64
            ),
            [idRec.identityAddr],
            `sealPasskeyPrfBackup(#${slotIdx})`
          );
          setStatus(`✓ Sealed 60-byte AES-256-GCM(PRF) cache-wipe backup on Passkey #${slotIdx}!`);
          await refresh();
        } catch (err) {
          setStatus(`⚠ ${err?.message || err}`);
        } finally {
          state.busy = false;
          requestRender();
        }
      });
    });

    modalRoot.querySelectorAll('[data-pk-mod-sel]').forEach((sel) => {
      sel.addEventListener('change', async () => {
        const slotIdx = Number(sel.getAttribute('data-pk-mod-sel'));
        const curLbl = String(sel.getAttribute('data-pk-cur-lbl') || 'Passkey');
        const newMod = Number(sel.value);
        const idRec = wallet.getIdentityRecord?.();
        if (!idRec?.identityAddr || state.busy) return;
        state.busy = true;
        setStatus(`⏳ Updating Passkey #${slotIdx} biometric badge…`);
        requestRender();
        try {
          await sendSignedChecked(
            getRpcUrl(),
            nonceQueue,
            wallet,
            wallet.keypair.privateKey,
            idRec.identityAddr,
            IdentityPasskeyAbi.updatePasskeyMetadata(slotIdx, newMod, curLbl),
            [idRec.identityAddr],
            `updatePasskeyMetadata(#${slotIdx})`
          );
          setStatus(`✓ Updated Passkey #${slotIdx} display modality!`);
          await refresh();
        } catch (err) {
          setStatus(`⚠ ${err?.message || err}`);
        } finally {
          state.busy = false;
          requestRender();
        }
      });
    });

    modalRoot.querySelectorAll('[data-pk-remove]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const targetSlotIdx = Number(btn.getAttribute('data-pk-remove'));
        const idRec = wallet.getIdentityRecord?.();
        if (!idRec?.identityAddr || state.busy) return;
        state.busy = true;
        setStatus(`⏳ Confirm Option A 2-Key quorum to revoke Passkey Slot #${targetSlotIdx}…`);
        requestRender();
        try {
          const rpcUrl = getRpcUrl();
          const [chainInfo, pkNonceHex] = await Promise.all([
            slxResolveSubnetChainInfo(rpcUrl),
            slxNodeRpc(rpcUrl, 'eth_call', [
              { to: idRec.identityAddr, data: IdentityPasskeyAbi.passkeyNonce() },
              'latest',
            ]),
          ]);
          const pkNonce = decodeUintWord(pkNonceHex);
          const chal32 = computePasskeyRemoveDualChallenge32({
            chainUuid: chainInfo.chainUuid,
            identityAddr: idRec.identityAddr,
            passkeyNonce: pkNonce,
            targetSlotIdx,
          });
          const { assertion1, secondFactorBytes, modeLabel } = await collectDualAuthFactors(
            idRec.identityAddr,
            chal32
          );
          await sendSignedChecked(
            rpcUrl,
            nonceQueue,
            wallet,
            wallet.keypair.privateKey,
            idRec.identityAddr,
            IdentityPasskeyAbi.removePasskeyDual(
              PASSKEY_AUTO_SLOT,
              targetSlotIdx,
              ZERO_ADDR,
              new Uint8Array(0),
              '0x' + '00'.repeat(32),
              new Uint8Array(0),
              assertion1.authData,
              assertion1.clientDataJson,
              assertion1.sig64,
              secondFactorBytes
            ),
            [idRec.identityAddr],
            `removePasskeyDual(#${targetSlotIdx}, ${modeLabel})`
          );
          setStatus(`✓ Revoked Passkey Slot #${targetSlotIdx}!`);
          await refresh();
        } catch (err) {
          setStatus(`⚠ ${err?.message || err}`);
        } finally {
          state.busy = false;
          requestRender();
        }
      });
    });

    // ========================================================================
    // Identity v8 Option A Master Key & 3-Oracle Video-Selfie Event Handlers
    // ========================================================================

    modalRoot.querySelector('#slxMkDownloadKitBtn')?.addEventListener('click', () => {
      const idRec = wallet.getIdentityRecord?.();
      if (!idRec?.identityAddr) return;
      const localMaster = loadLocalMasterRecoveryKey(idRec.identityAddr);
      if (!localMaster?.masterPrivateKey) return;
      const kit = buildMasterRecoveryKitObject({
        identityAddr: idRec.identityAddr,
        nickname: idRec.nickname,
        handle: idRec.handle,
        masterPrivateKeyHex: localMaster.masterPrivateKey,
      });
      const blob = new Blob([JSON.stringify(kit, null, 2)], { type: 'application/json' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = `superlexicon-master-recovery-kit-${truncAddr4(idRec.identityAddr)}.json`;
      a.click();
      URL.revokeObjectURL(a.href);
      setStatus('✓ Downloaded Master Recovery Kit (.json) — store offline or enroll Video Selfie!');
    });

    modalRoot.querySelector('#slxMkClearLocalBtn')?.addEventListener('click', () => {
      const idRec = wallet.getIdentityRecord?.();
      if (!idRec?.identityAddr) return;
      clearLocalMasterRecoveryKey(idRec.identityAddr);
      setStatus(
        '🧊 Removed Master Key from browser storage (air-gapped; import kit or use Video Selfie / 2nd Passkey for future admin changes).'
      );
      requestRender();
    });

    modalRoot.querySelector('#slxMkToggleImportBtn')?.addEventListener('click', () => {
      state.showImportMasterBox = !state.showImportMasterBox;
      requestRender();
    });

    modalRoot.querySelector('#slxMkConfirmImportBtn')?.addEventListener('click', () => {
      const idRec = wallet.getIdentityRecord?.();
      const raw = String(modalRoot.querySelector('#slxMkImportInput')?.value || '').trim();
      if (!idRec?.identityAddr || !raw) return;
      try {
        const parsed = parseMasterRecoveryKitObject(raw);
        if (
          state.masterInfo?.configured &&
          parsed.masterAddress !== state.masterInfo.masterAddress
        ) {
          throw new Error(
            `Imported key (${shortHex(parsed.masterAddress)}) does not match on-chain Master Key (${shortHex(state.masterInfo.masterAddress)}).`
          );
        }
        saveLocalMasterRecoveryKey(idRec.identityAddr, parsed.masterPrivateKey);
        state.showImportMasterBox = false;
        setStatus(`✓ Loaded Master Key ${shortHex(parsed.masterAddress)} for 2-Key Option A actions!`);
        requestRender();
      } catch (err) {
        setStatus(`⚠ ${err?.message || err}`);
        requestRender();
      }
    });

    modalRoot.querySelector('#slxMkRotateBtn')?.addEventListener('click', async () => {
      const idRec = wallet.getIdentityRecord?.();
      if (!idRec?.identityAddr || state.busy) return;
      state.busy = true;
      setStatus('⏳ Rotating Master Key via 2-Key Option A quorum & re-wrapping 60B E2EE backup…');
      requestRender();
      try {
        const rpcUrl = getRpcUrl();
        const [myKeys, chainInfo, pkNonceHex] = await Promise.all([
          resolveIdentityEncryptionKeys(rpcUrl, wallet.keypair.privateKey, idRec.identityAddr),
          slxResolveSubnetChainInfo(rpcUrl),
          slxNodeRpc(rpcUrl, 'eth_call', [
            { to: idRec.identityAddr, data: IdentityPasskeyAbi.passkeyNonce() },
            'latest',
          ]),
        ]);
        const newMasterPriv = generatePrivateKeyHex();
        const newMasterKp = deriveKeypairInfo(newMasterPriv);
        const newWrapped60 = await wrapE2eeMasterSeedWithMasterKey(
          myKeys.masterSeedBytes32,
          newMasterPriv,
          idRec.identityAddr
        );
        const pkNonce = decodeUintWord(pkNonceHex);
        const chal32 = computeMasterRotateDualChallenge32({
          chainUuid: chainInfo.chainUuid,
          identityAddr: idRec.identityAddr,
          passkeyNonce: pkNonce,
          newMasterAddr: newMasterKp.address,
          newMasterWrapped60: newWrapped60,
        });
        const { assertion1, secondFactorBytes, modeLabel } = await collectDualAuthFactors(
          idRec.identityAddr,
          chal32
        );
        await sendSignedChecked(
          rpcUrl,
          nonceQueue,
          wallet,
          wallet.keypair.privateKey,
          idRec.identityAddr,
          IdentityPasskeyAbi.rotateMasterKeyDual(
            PASSKEY_AUTO_SLOT,
            newMasterKp.address,
            newWrapped60,
            assertion1.authData,
            assertion1.clientDataJson,
            assertion1.sig64,
            secondFactorBytes
          ),
          [idRec.identityAddr],
          `rotateMasterKeyDual(${modeLabel})`
        );
        saveLocalMasterRecoveryKey(idRec.identityAddr, newMasterPriv);
        setStatus(
          `✓ Rotated Master Key to ${shortHex(newMasterKp.address)} (download updated Recovery Kit & re-enroll Video Selfie)!`
        );
        await refresh();
      } catch (err) {
        setStatus(`⚠ ${err?.message || err}`);
      } finally {
        state.busy = false;
        requestRender();
      }
    });

    modalRoot.querySelector('#slxMkVetoEmergBtn')?.addEventListener('click', async () => {
      const idRec = wallet.getIdentityRecord?.();
      if (!idRec?.identityAddr || !state.masterInfo || state.busy) return;
      state.busy = true;
      setStatus('⏳ Scan surviving Passkey to veto & cancel Master Emergency Recovery…');
      requestRender();
      try {
        const rpcUrl = getRpcUrl();
        const [chainInfo, pkNonceHex] = await Promise.all([
          slxResolveSubnetChainInfo(rpcUrl),
          slxNodeRpc(rpcUrl, 'eth_call', [
            { to: idRec.identityAddr, data: IdentityPasskeyAbi.passkeyNonce() },
            'latest',
          ]),
        ]);
        const chal32 = computeMasterEmergCancelChallenge32({
          chainUuid: chainInfo.chainUuid,
          identityAddr: idRec.identityAddr,
          passkeyNonce: decodeUintWord(pkNonceHex),
          sessionId: state.masterInfo.sessionId,
        });
        const assertion = await signBrowserPasskeyAssertion({
          challenge32Bytes: chal32,
          requestPrf: false,
        });
        await sendSignedChecked(
          rpcUrl,
          nonceQueue,
          wallet,
          wallet.keypair.privateKey,
          idRec.identityAddr,
          IdentityPasskeyAbi.cancelMasterEmergencyRecovery(
            PASSKEY_AUTO_SLOT,
            assertion.authData,
            assertion.clientDataJson,
            assertion.sig64
          ),
          [idRec.identityAddr],
          'cancelMasterEmergencyRecovery'
        );
        setStatus('🛑 Master Key emergency recovery vetoed on-chain! Rotate your Master Key now.');
        await refresh();
      } catch (err) {
        setStatus(`⚠ ${err?.message || err}`);
      } finally {
        state.busy = false;
        requestRender();
      }
    });

    modalRoot.querySelector('#slxMkFinalizeEmergBtn')?.addEventListener('click', async () => {
      const idRec = wallet.getIdentityRecord?.();
      if (!idRec?.identityAddr || state.busy) return;
      state.busy = true;
      setStatus('⏳ Finalizing Master Emergency Recovery…');
      requestRender();
      try {
        await sendSignedChecked(
          getRpcUrl(),
          nonceQueue,
          wallet,
          wallet.keypair.privateKey,
          idRec.identityAddr,
          IdentityPasskeyAbi.finalizeMasterEmergencyRecovery(),
          [idRec.identityAddr],
          'finalizeMasterEmergencyRecovery'
        );
        setStatus('✓ Finalized Master Emergency Recovery!');
        await refresh();
      } catch (err) {
        setStatus(`⚠ ${err?.message || err}`);
      } finally {
        state.busy = false;
        requestRender();
      }
    });

    modalRoot.querySelector('#slxBioEnrollBtn')?.addEventListener('click', async () => {
      const idRec = wallet.getIdentityRecord?.();
      if (!idRec?.identityAddr || state.busy) return;
      const localMaster = loadLocalMasterRecoveryKey(idRec.identityAddr);
      if (
        !localMaster?.masterPrivateKey ||
        (state.masterInfo?.configured &&
          localMaster.masterAddress !== state.masterInfo.masterAddress)
      ) {
        state.showImportMasterBox = true;
        setStatus(
          '⚠ Import your Master Recovery Kit first so your browser can split it 2-of-3 across the 3 SuperOracles.'
        );
        requestRender();
        return;
      }
      try {
        const res = await openBioSelfieModal({
          mode: 'enroll',
          rpcUrl: getRpcUrl(),
          identityAddr: idRec.identityAddr,
          masterPrivateKeyHex: localMaster.masterPrivateKey,
          handleHint: idRec.handle || '',
          nicknameHint: idRec.nickname || '',
          onStatus: (m) => setStatus(m),
        });
        setStatus(
          `🎉 Enrolled Video Selfie + 2-of-3 E2EE Shamir shares into redb + HNSW across ${res.passedCount}/3 SuperOracles!`
        );
        await refresh();
      } catch (err) {
        setStatus(`⚠ ${err?.message || err}`);
      }
    });

    modalRoot.querySelector('#slxBioRecoverSelfieBtn')?.addEventListener('click', async () => {
      if (state.busy) return;
      const rawQuery = String(
        modalRoot.querySelector('#slxBioRecoverAddrInput')?.value || ''
      ).trim();
      state.recoverTargetAddr = rawQuery;
      state.busy = true;
      requestRender();
      try {
        const rpcUrl = getRpcUrl();
        const recovered = await openBioSelfieModal({
          mode: 'recover',
          rpcUrl,
          identityAddr: rawQuery,
          onStatus: (m) => setStatus(m),
        });
        const resolvedAddr = String(
          recovered.matchedIdentityAddr || rawQuery
        )
          .trim()
          .toLowerCase();
        state.recoverTargetAddr = resolvedAddr;
        await executeMasterEmergencyReplacement(resolvedAddr, recovered.masterPrivateKey);
      } catch (err) {
        setStatus(`⚠ ${err?.message || err}`);
      } finally {
        state.busy = false;
        requestRender();
      }
    });

    modalRoot.querySelector('#slxMkEmergKitBtn')?.addEventListener('click', async () => {
      const rawInput = String(
        modalRoot.querySelector('#slxBioRecoverAddrInput')?.value || ''
      ).trim();
      const rawKit = String(modalRoot.querySelector('#slxMkEmergKitInput')?.value || '').trim();
      if (!rawKit || state.busy) {
        setStatus('⚠ Paste your Master Recovery Kit JSON or 0x… Master Private Key.');
        requestRender();
        return;
      }
      state.busy = true;
      requestRender();
      try {
        const parsed = parseMasterRecoveryKitObject(rawKit);
        const rpcUrl = getRpcUrl();
        let effAddr = /^0x[0-9a-f]{40}$/i.test(rawInput)
          ? rawInput.toLowerCase()
          : parsed.identityAddr || '';
        if (!effAddr && rawInput) {
          const st = await fetchBioOracleStatus(rpcUrl, rawInput).catch(() => null);
          const resolvedSlot = (st?.slots || []).find((s) => s?.resolvedIdentityAddr);
          if (resolvedSlot?.resolvedIdentityAddr) {
            effAddr = String(resolvedSlot.resolvedIdentityAddr).toLowerCase();
          }
        }
        if (!effAddr) {
          effAddr = wallet.getIdentityRecord?.()?.identityAddr || '';
        }
        if (!/^0x[0-9a-f]{40}$/.test(effAddr)) {
          throw new Error('Enter your 20-byte Identity HFS address (0x…) or @handle to recover.');
        }
        state.recoverTargetAddr = effAddr;
        await executeMasterEmergencyReplacement(effAddr, parsed.masterPrivateKey);
      } catch (err) {
        setStatus(`⚠ ${err?.message || err}`);
      } finally {
        state.busy = false;
        requestRender();
      }
    });
  }

  return {
    state,
    refresh,
    renderHtml,
    wireEvents,
  };
}

// ============================================================================
// 2. Universal `🔐 ECIES` Multi-Topic Channels Subtab Helper
// ============================================================================

export function renderEciesSubtabBarHtml(client, myIdLow) {
  const chans = client.eciesChannels || [];
  const activeCh = chans.find((c) => c.channelId === client.activeEciesChannelId) || null;
  const citizens = (client.charterSnap?.members || []).filter((m) => m.identityAddr !== myIdLow);
  const allies = [...client.connectedIds].filter((id) => id !== myIdLow);
  const candidateIds = [...new Set([...allies, ...citizens.map((c) => c.identityAddr)])];

  return `
    <div style="display:flex;flex-direction:column;gap:0.42rem;width:100%;">
      <div style="display:flex;gap:0.35rem;align-items:center;flex-wrap:wrap;">
        <select data-ecies="chanSelect" class="slx-input-field" style="min-width:0;flex:1;padding:0.28rem 0.45rem;font-size:0.7rem;">
          ${
            chans.length === 0
              ? `<option value="">No ECIES channels yet — open a 1:1 or group channel below</option>`
              : chans
                  .map((c) => {
                    const peerTags = c.members
                      .filter((m) => m !== myIdLow)
                      .map((m) => client.resolveDisplayTag(m))
                      .join(', ');
                    const title = c.label ? `${c.label} (${peerTags || 'Solo'})` : peerTags || shortHex(c.channelId);
                    const sel = c.channelId === client.activeEciesChannelId ? 'selected' : '';
                    return `<option value="${esc(c.channelId)}" ${sel}>🔐 ${esc(title)} • Ep#${c.currentKeyEpoch} (${c.topicCount} topics)</option>`;
                  })
                  .join('')
          }
        </select>
        <button type="button" class="slx-mini-btn" data-ecies="toggleNew" title="Open 1:1 / M:N channel or add sub-topic">+ Channel / Topic</button>
      </div>

      <div data-ecies="newBox" style="display:${chans.length === 0 ? 'flex' : 'none'};flex-direction:column;gap:0.35rem;padding:0.48rem;border-radius:0.48rem;background:#050b16;border:1px solid rgba(56,189,248,0.4);">
        <div style="font-family:monospace;font-size:0.64rem;color:#7dd3fc;">
          Select 1+ Identities (re-selecting an existing group auto-reuses that channel &amp; creates a new Topic!):
        </div>
        <div style="display:flex;gap:0.28rem;flex-wrap:wrap;max-height:68px;overflow-y:auto;">
          ${
            candidateIds.length
              ? candidateIds
                  .map(
                    (id) => `
                <label style="display:inline-flex;align-items:center;gap:0.24rem;padding:0.15rem 0.42rem;border-radius:999px;background:#0f192d;border:1px solid rgba(100,116,139,0.5);font-size:0.65rem;cursor:pointer;">
                  <input type="checkbox" data-ecies-peer="${esc(id)}" style="margin:0;" />
                  <span>${esc(client.resolveDisplayTag(id))}</span>
                </label>
              `
                  )
                  .join('')
              : `<span style="font-size:0.66rem;color:#94a3b8;">Syncing Subnet 1 Identities…</span>`
          }
        </div>
        <div style="display:flex;gap:0.32rem;flex-wrap:wrap;">
          <input type="text" data-ecies="newLabel" class="slx-input-field" maxlength="32" placeholder="Channel label (optional)" style="min-width:110px;padding:0.26rem 0.45rem;font-size:0.68rem;" />
          <input type="text" data-ecies="newTopic" class="slx-input-field" maxlength="40" placeholder="Topic (e.g. General / Q4 Ops)" value="General" style="min-width:120px;padding:0.26rem 0.45rem;font-size:0.68rem;" />
          <button type="button" class="slx-mini-btn emerald" data-ecies="openBtn" style="padding:0.26rem 0.58rem;font-size:0.68rem;">🔐 Open</button>
        </div>
      </div>

      ${
        activeCh
          ? `
        <div style="display:flex;align-items:center;justify-content:space-between;gap:0.35rem;flex-wrap:wrap;">
          <div style="display:flex;gap:0.28rem;flex-wrap:wrap;align-items:center;">
            ${activeCh.topics
              .map(
                (t) => `
              <button type="button" class="slx-mini-btn ${t.topicId === client.activeEciesTopicId ? 'sky' : ''}" data-ecies-topic="${t.topicId}" style="padding:0.16rem 0.45rem;font-size:0.64rem;">
                #${t.topicId} ${esc(t.title)} (${t.msgCount})
              </button>
            `
              )
              .join('')}
            <button type="button" class="slx-mini-btn" data-ecies="addTopicBtn" style="padding:0.16rem 0.42rem;font-size:0.63rem;" title="Create new sub-topic in this channel">+ Topic</button>
          </div>
          <div style="display:flex;gap:0.28rem;align-items:center;">
            <span style="font-family:monospace;font-size:0.62rem;color:${activeCh.rekeyRequired ? '#fbbf24' : '#6ee7b7'};">
              ${activeCh.rekeyRequired ? `⚠️ Rekey Pending → Ep#${activeCh.currentKeyEpoch + 1}` : `🔑 AES-256 Ep#${activeCh.currentKeyEpoch}`}
            </span>
            ${
              activeCh.isActiveMember
                ? `<button type="button" class="slx-mini-btn" data-ecies="rollKeyBtn" style="padding:0.15rem 0.4rem;font-size:0.62rem;" title="Generate &amp; wrap fresh AES-256-GCM key epoch">🔄 Roll Key</button>
                   <button type="button" class="slx-mini-btn rose" data-ecies="leaveBtn" style="padding:0.15rem 0.4rem;font-size:0.62rem;" title="Leave channel &amp; trigger mandatory rekey for survivors">🚪</button>`
                : `<span style="font-family:monospace;font-size:0.62rem;color:#fda4af;">Left</span>`
            }
          </div>
        </div>
      `
          : ''
      }
    </div>
  `;
}
