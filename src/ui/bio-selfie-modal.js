/**
 * @superlexicon/sdk/ui/bio-selfie-modal
 *
 * Interactive Guided Video-Selfie + 6-Digit Spatio-Temporal Hand-Gesture OTP Modal
 * for `Identity` v8 `2-of-3` `SuperOracle` Enrollment & Self-Sovereign Recovery.
 *
 * UX Guarantees:
 *  - Displays crisp SVG `1..=5` extended-finger hand-gesture icons AT LEAST `1.65s` (`> 1.0s`)
 *    before every frame-extraction timestamp `d1, d2, d3`.
 *  - Records compact `480p` mirrored video in RAM (`~550 kbps`), streams over WebSocket in
 *    `192 KB` chunks (`slx_bioUploadChunk`), and scrubs camera tracks immediately on close.
 */

import { shortHex } from '../abi.js';
import {
  GESTURE_LABELS,
  renderHandGestureSvg,
  computeGestureCueState,
  requestBioGestureChallenge,
  enrollBioSelfieAcrossOracles,
  recoverMasterKeyViaBioSelfie,
} from '../bio-selfie-recovery.js';

function esc(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function pickSupportedRecorderMime() {
  if (typeof MediaRecorder === 'undefined') return '';
  const candidates = [
    'video/webm;codecs=vp8',
    'video/webm;codecs=vp9',
    'video/webm',
    'video/mp4',
  ];
  for (const m of candidates) {
    try {
      if (MediaRecorder.isTypeSupported(m)) return m;
    } catch (_) {}
  }
  return '';
}

export function openBioSelfieModal({
  mode = 'recover', // 'enroll' | 'recover'
  rpcUrl,
  identityAddr = '',
  masterPrivateKeyHex = '',
  handleHint = '',
  nicknameHint = '',
  onStatus = null,
}) {
  if (typeof document === 'undefined') {
    return Promise.reject(new Error('Video Selfie modal requires a browser DOM environment.'));
  }

  return new Promise((resolve, reject) => {
    let stream = null;
    let recorder = null;
    let cueTimer = null;
    let closed = false;
    let challengeResp = null;
    const rawQuery = String(identityAddr || '').trim();
    const isDirectHex = /^0x[0-9a-f]{40}$/i.test(rawQuery) && !/^0x0{40}$/i.test(rawQuery);
    const subtitleHtml =
      mode === 'enroll'
        ? `Identity <code>${esc(shortHex(rawQuery))}</code> • 3 Independent Oracles (<code>redb + HNSW</code>)`
        : !rawQuery
          ? `🧬 Face-Only <code>1:N</code> HNSW Vector Search • 3 Independent Oracles • Zero Temp Disk Files`
          : isDirectHex
            ? `Identity <code>${esc(shortHex(rawQuery))}</code> • 3 Independent Oracles (<code>redb + HNSW</code>)`
            : `Handle Lookup <code>${esc(rawQuery)}</code> • 3 Independent Oracles (<code>redb + HNSW</code>)`;

    const stopMedia = () => {
      if (cueTimer) {
        clearInterval(cueTimer);
        cueTimer = null;
      }
      try {
        if (recorder && recorder.state !== 'inactive') recorder.stop();
      } catch (_) {}
      recorder = null;
      if (stream) {
        for (const t of stream.getTracks()) {
          try {
            t.stop();
          } catch (_) {}
        }
        stream = null;
      }
    };

    const cleanupModal = () => {
      if (closed) return;
      closed = true;
      stopMedia();
      overlay.remove();
    };

    const overlay = document.createElement('div');
    overlay.style.cssText =
      'position:fixed;inset:0;z-index:2147483600;background:rgba(2,6,23,0.88);backdrop-filter:blur(8px);display:flex;align-items:center;justify-content:center;padding:1rem;font-family:Inter,system-ui,-apple-system,sans-serif;';

    const title =
      mode === 'enroll'
        ? '🎥 Enroll 2-of-3 Biometric Video Selfie Vault'
        : '🧬 Recover Master Key via Video Selfie + Gesture OTP';

    overlay.innerHTML = `
      <div style="width:100%;max-width:560px;border-radius:0.9rem;background:linear-gradient(165deg,#0b1325 0%,#060b16 100%);border:1px solid rgba(52,211,153,0.45);box-shadow:0 24px 64px rgba(0,0,0,0.75);color:#f8fafc;overflow:hidden;display:flex;flex-direction:column;">
        <div style="padding:0.85rem 1rem;border-bottom:1px solid rgba(51,65,85,0.6);display:flex;justify-content:space-between;align-items:center;gap:0.5rem;">
          <div>
            <div style="font-size:0.92rem;font-weight:700;color:#6ee7b7;">${title}</div>
            <div style="font-size:0.7rem;color:#94a3b8;font-family:monospace;margin-top:2px;">
              ${subtitleHtml}
            </div>
          </div>
          <button type="button" data-bio-close style="background:rgba(30,41,59,0.85);border:1px solid rgba(100,116,139,0.5);color:#cbd5e1;border-radius:0.45rem;padding:0.28rem 0.6rem;font-size:0.74rem;cursor:pointer;">✕ Cancel</button>
        </div>

        <div style="padding:0.9rem 1rem;display:flex;flex-direction:column;gap:0.7rem;">
          <div style="position:relative;width:100%;aspect-ratio:4/3;background:#020617;border-radius:0.7rem;overflow:hidden;border:1px solid rgba(56,189,248,0.4);">
            <video data-bio-video autoplay playsinline muted style="width:100%;height:100%;object-fit:cover;transform:scaleX(-1);"></video>

            <!-- Face framing guide -->
            <div style="position:absolute;inset:0;pointer-events:none;display:flex;align-items:center;justify-content:flex-start;padding-left:10%;">
              <div style="width:42%;height:70%;border:2px dashed rgba(125,211,252,0.65);border-radius:50%;box-shadow:0 0 0 9999px rgba(2,6,23,0.22);display:flex;align-items:flex-end;justify-content:center;padding-bottom:6px;">
                <span style="font-size:0.62rem;font-family:monospace;background:rgba(2,6,23,0.75);color:#bae6fd;padding:2px 7px;border-radius:999px;">Keep Face Here</span>
              </div>
            </div>

            <!-- Live Hand-Gesture Cue Card (shown >= 1.65s before every extraction timestamp!) -->
            <div data-bio-hud style="position:absolute;top:0.6rem;right:0.6rem;width:176px;padding:0.55rem;border-radius:0.65rem;background:rgba(6,12,24,0.9);border:1.5px solid rgba(52,211,153,0.7);display:flex;flex-direction:column;align-items:center;gap:0.3rem;text-align:center;box-shadow:0 10px 28px rgba(0,0,0,0.6);">
              <div data-bio-hud-step style="font-family:monospace;font-size:0.64rem;color:#7dd3fc;font-weight:700;">PREPARING CAMERA…</div>
              <div data-bio-hud-icon style="min-height:76px;display:flex;align-items:center;justify-content:center;"></div>
              <div data-bio-hud-label style="font-size:0.74rem;font-weight:800;color:#fde68a;line-height:1.2;">Allow camera access</div>
              <div data-bio-hud-timer style="font-family:monospace;font-size:0.67rem;color:#cbd5e1;">Hold hand next to face</div>
            </div>

            <!-- Bottom recording progress bar -->
            <div style="position:absolute;left:0;right:0;bottom:0;height:6px;background:rgba(15,23,42,0.85);">
              <div data-bio-prog style="height:100%;width:0%;background:linear-gradient(90deg,#10b981,#38bdf8);transition:width 80ms linear;"></div>
            </div>
          </div>

          <!-- 3-Step Gesture Preview Strip -->
          <div data-bio-strip style="display:grid;grid-template-columns:repeat(3,1fr);gap:0.45rem;"></div>

          <div data-bio-msg style="padding:0.5rem 0.65rem;border-radius:0.5rem;background:#050b16;border:1px solid rgba(71,85,105,0.45);font-size:0.73rem;color:#e2e8f0;line-height:1.35;">
            Initializing camera &amp; requesting 6-digit Spatio-Temporal Hand-Gesture OTP from SuperOracle quorum…
          </div>

          <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;flex-wrap:wrap;">
            <span style="font-size:0.67rem;color:#94a3b8;">
              💡 Hold one hand clearly beside your face; each icon appears <strong>&ge; 1.6s before</strong> capture.
            </span>
            <div style="display:flex;gap:0.4rem;">
              <button type="button" data-bio-retry style="display:none;background:rgba(14,165,233,0.18);border:1px solid rgba(56,189,248,0.55);color:#7dd3fc;border-radius:0.48rem;padding:0.42rem 0.8rem;font-size:0.75rem;font-weight:700;cursor:pointer;">↻ New OTP</button>
              <button type="button" data-bio-start disabled style="background:linear-gradient(135deg,#059669,#10b981);border:1px solid #34d399;color:#022c22;border-radius:0.48rem;padding:0.44rem 0.95rem;font-size:0.77rem;font-weight:800;cursor:pointer;opacity:0.55;">
                ⏺ Start Guided Selfie
              </button>
            </div>
          </div>
        </div>
      </div>
    `;

    document.body.appendChild(overlay);

    const videoEl = overlay.querySelector('[data-bio-video]');
    const hudBox = overlay.querySelector('[data-bio-hud]');
    const hudStep = overlay.querySelector('[data-bio-hud-step]');
    const hudIcon = overlay.querySelector('[data-bio-hud-icon]');
    const hudLabel = overlay.querySelector('[data-bio-hud-label]');
    const hudTimer = overlay.querySelector('[data-bio-hud-timer]');
    const progBar = overlay.querySelector('[data-bio-prog]');
    const stripEl = overlay.querySelector('[data-bio-strip]');
    const msgEl = overlay.querySelector('[data-bio-msg]');
    const startBtn = overlay.querySelector('[data-bio-start]');
    const retryBtn = overlay.querySelector('[data-bio-retry]');
    const closeBtn = overlay.querySelector('[data-bio-close]');

    const setMsg = (txt, tone = 'info') => {
      msgEl.textContent = txt;
      msgEl.style.borderColor =
        tone === 'err'
          ? 'rgba(244,63,94,0.65)'
          : tone === 'ok'
            ? 'rgba(52,211,153,0.65)'
            : 'rgba(56,189,248,0.45)';
      msgEl.style.color = tone === 'err' ? '#fecdd3' : tone === 'ok' ? '#a7f3d0' : '#e2e8f0';
      onStatus?.(txt);
    };

    const renderPreviewStrip = (activeIdx = -1) => {
      if (!challengeResp) return;
      const gs = challengeResp.gestures || [2, 5, 3];
      const ds = challengeResp.extractSeconds || [2, 5, 8];
      stripEl.innerHTML = [0, 1, 2]
        .map((idx) => {
          const isAct = idx === activeIdx;
          const isDone = activeIdx > idx;
          const border = isAct
            ? 'rgba(52,211,153,0.9)'
            : isDone
              ? 'rgba(56,189,248,0.5)'
              : 'rgba(71,85,105,0.4)';
          const bg = isAct ? 'rgba(6,78,59,0.38)' : '#050b16';
          return `
            <div style="padding:0.38rem 0.45rem;border-radius:0.5rem;background:${bg};border:1px solid ${border};display:flex;align-items:center;gap:0.38rem;">
              ${renderHandGestureSvg(gs[idx], { size: 40, active: isAct || activeIdx === -1 })}
              <div style="min-width:0;">
                <div style="font-family:monospace;font-size:0.63rem;color:${isAct ? '#6ee7b7' : '#94a3b8'};font-weight:700;">
                  ${isDone ? '✓ ' : ''}STEP ${idx + 1} @ ${ds[idx]}s
                </div>
                <div style="font-size:0.68rem;font-weight:700;color:#f8fafc;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">
                  ${gs[idx]} Finger${gs[idx] > 1 ? 's' : ''}
                </div>
              </div>
            </div>
          `;
        })
        .join('');
    };

    const prepareCameraAndChallenge = async () => {
      startBtn.disabled = true;
      startBtn.style.opacity = '0.55';
      retryBtn.style.display = 'none';
      progBar.style.width = '0%';
      try {
        if (!stream) {
          if (!navigator.mediaDevices?.getUserMedia) {
            throw new Error('Camera access requires HTTPS or http://localhost.');
          }
          stream = await navigator.mediaDevices.getUserMedia({
            audio: false,
            video: {
              facingMode: 'user',
              width: { ideal: 640, max: 640 },
              height: { ideal: 480, max: 480 },
              frameRate: { ideal: 24, max: 30 },
            },
          });
          videoEl.srcObject = stream;
        }

        challengeResp = await requestBioGestureChallenge(rpcUrl, {
          identityAddr: rawQuery,
          purpose: mode,
        });

        const g0 = challengeResp.gestures[0];
        const d0 = challengeResp.extractSeconds[0];
        hudStep.textContent = `OTP ${challengeResp.otp6} • READY`;
        hudIcon.innerHTML = renderHandGestureSvg(g0, { size: 76, active: true });
        hudLabel.textContent = `1st: ${GESTURE_LABELS[g0]}`;
        hudTimer.textContent = `Captures at t = ${d0}.0s (${challengeResp.clipDurationSeconds}s clip)`;
        renderPreviewStrip(-1);

        setMsg(
          `Ready! Click "Start Guided Selfie" — show ${challengeResp.gestures.join(' → ')} fingers when cued (${challengeResp.clipDurationSeconds}s total).`
        );
        startBtn.disabled = false;
        startBtn.style.opacity = '1';
      } catch (err) {
        setMsg(`⚠ ${err?.message || err}`, 'err');
        retryBtn.style.display = 'inline-block';
      }
    };

    closeBtn.addEventListener('click', () => {
      cleanupModal();
      reject(new Error('Video Selfie canceled by user.'));
    });

    retryBtn.addEventListener('click', () => {
      prepareCameraAndChallenge();
    });

    startBtn.addEventListener('click', async () => {
      if (!stream || !challengeResp) return;
      startBtn.disabled = true;
      startBtn.style.opacity = '0.5';
      retryBtn.style.display = 'none';

      try {
        const mimeType = pickSupportedRecorderMime();
        const recOpts = { videoBitsPerSecond: 550_000 };
        if (mimeType) recOpts.mimeType = mimeType;

        const chunks = [];
        recorder = new MediaRecorder(stream, recOpts);
        recorder.ondataavailable = (ev) => {
          if (ev.data && ev.data.size > 0) chunks.push(ev.data);
        };

        const stoppedPromise = new Promise((resStop, rejStop) => {
          recorder.onstop = () => resStop();
          recorder.onerror = (ev) => rejStop(ev?.error || new Error('MediaRecorder error'));
        });

        const durationSec = Number(challengeResp.clipDurationSeconds || 10);
        const tStart = performance.now();
        recorder.start(250);

        cueTimer = setInterval(() => {
          const elapsed = (performance.now() - tStart) / 1000;
          const cue = computeGestureCueState(elapsed, challengeResp);
          progBar.style.width = `${cue.overallPct}%`;
          renderPreviewStrip(cue.completedAll ? 3 : cue.stepIdx);

          if (cue.completedAll) {
            hudBox.style.borderColor = 'rgba(56,189,248,0.85)';
            hudStep.textContent = '✓ ALL 3 GESTURES CAPTURED';
            hudLabel.textContent = 'Finishing clip…';
            hudTimer.textContent = 'Hold steady';
          } else {
            hudBox.style.borderColor = cue.capturingNow
              ? '#fbbf24'
              : 'rgba(52,211,153,0.85)';
            hudBox.style.background = cue.capturingNow
              ? 'rgba(69,26,3,0.92)'
              : 'rgba(6,12,24,0.9)';
            hudStep.textContent = cue.capturingNow
              ? `📸 CAPTURING #${cue.stepNumber} NOW!`
              : `STEP ${cue.stepNumber}/3 • GET READY`;
            hudIcon.innerHTML = renderHandGestureSvg(cue.fingerCount, {
              size: 76,
              active: true,
            });
            hudLabel.textContent = `SHOW ${cue.fingerCount} FINGER${cue.fingerCount > 1 ? 'S' : ''}`;
            hudTimer.textContent = cue.capturingNow
              ? 'HOLD STEADY!'
              : `Extract in ${cue.secondsUntilCapture.toFixed(1)}s`;
          }

          if (elapsed >= durationSec + 0.15) {
            clearInterval(cueTimer);
            cueTimer = null;
            if (recorder && recorder.state !== 'inactive') {
              recorder.stop();
            }
          }
        }, 60);

        setMsg('🔴 Recording guided selfie — follow the hand-gesture icon in the top-right corner!');
        await stoppedPromise;

        const blob = new Blob(chunks, { type: mimeType || 'video/webm' });
        const videoBytes = new Uint8Array(await blob.arrayBuffer());
        const sizeKb = Math.round(videoBytes.length / 1024);

        const onProgress = ({ phase, chunkIndex, totalChunks, pct }) => {
          progBar.style.width = `${pct}%`;
          if (phase === 'upload') {
            setMsg(
              `⏫ Streaming encrypted WebSocket chunk ${chunkIndex}/${totalChunks} (${sizeKb} KB total)…`
            );
          } else if (phase === 'verify') {
            setMsg(
              `🧠 Verifying YuNet + SFace + MediaPipe 21-keypoint gestures across 3 SuperOracles…`
            );
          }
        };

        if (mode === 'enroll') {
          const out = await enrollBioSelfieAcrossOracles({
            rpcUrl,
            identityAddr: rawQuery,
            masterPrivateKeyHex,
            challengeResp,
            videoBytes,
            handleHint,
            nicknameHint,
            onProgress,
          });
          videoBytes.fill(0);
          setMsg(
            `✓ Enrolled Video Selfie + 2-of-3 E2EE Shamir shares into redb + HNSW across ${out.passedCount}/3 Oracles!`,
            'ok'
          );
          setTimeout(() => {
            cleanupModal();
            resolve(out);
          }, 450);
        } else {
          const out = await recoverMasterKeyViaBioSelfie({
            rpcUrl,
            identityAddr: rawQuery,
            ephemPrivHex: challengeResp.ephemPrivHex,
            challengeResp,
            videoBytes,
            onProgress,
          });
          videoBytes.fill(0);
          const matchedTag = out.matchedHandle
            ? `@${out.matchedHandle} (${shortHex(out.matchedIdentityAddr)})`
            : shortHex(out.matchedIdentityAddr);
          setMsg(
            `✓ Matched ${matchedTag} (${out.passedCount}/3 Oracles via ${out.lookupMode}) — Master Key reconstructed in RAM!`,
            'ok'
          );
          setTimeout(() => {
            cleanupModal();
            resolve(out);
          }, 450);
        }
      } catch (err) {
        if (cueTimer) {
          clearInterval(cueTimer);
          cueTimer = null;
        }
        setMsg(`⚠ ${err?.message || err}`, 'err');
        retryBtn.style.display = 'inline-block';
      }
    });

    prepareCameraAndChallenge();
  });
}
