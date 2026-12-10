/**
 * SuperLexicon Site-Wide Legal, Risk, Non-Solicitation & Cookie / Local-Storage Consent Module
 *
 * Mounted across `index.html` and all interactive Subnet 1 dApp / Explorer pages
 * (`dex.html`, `charter.html`, `commerce.html`, `social.html`, `battleship.html`,
 * `cipher-noir.html`, `hegemony.html`).
 *
 * Features:
 *  1. Non-blocking first-visit bottom consent & cheeky startup/protocol risk banner
 *     (persisted in strictly-necessary `localStorage['slx_legal_consent_v1']`).
 *  2. Persistent compliance footer links on every page (adapts cleanly to `index.html`'s
 *     existing `<footer>` or appends a subtle footer strip on standalone dApp pages).
 *  3. Tabbed full-detail Legal, Risk, Non-Solicitation & Cookie/Storage modal with an
 *     interactive GDPR/ePrivacy local-storage inspector & one-click reset control.
 */

const CONSENT_STORAGE_KEY = 'slx_legal_consent_v1';
export {
  REGULATED_PROFILES,
  APP_SLUG_TO_REGULATED_PROFILE,
  mountRegulatedActivityDisclaimer,
} from './regulated-disclaimer.js';
const CONSENT_VERSION = '2026.11-v1';

function readStoredConsent() {
  if (typeof localStorage === 'undefined') return null;
  try {
    const raw = localStorage.getItem(CONSENT_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    if (parsed && parsed.version === CONSENT_VERSION && parsed.acceptedAt) {
      return parsed;
    }
  } catch (_) {
    // Ignore malformed storage entries
  }
  return null;
}

function saveStoredConsent() {
  const record = {
    version: CONSENT_VERSION,
    acceptedAt: new Date().toISOString(),
    strictlyNecessaryOnly: true,
    analyticsCookies: false,
    marketingCookies: false,
  };
  if (typeof localStorage !== 'undefined') {
    try {
      localStorage.setItem(CONSENT_STORAGE_KEY, JSON.stringify(record));
    } catch (_) {
      // Ignore quota / private-mode write errors
    }
  }
  return record;
}

function listLocalSlxKeys() {
  const out = [];
  try {
    if (typeof localStorage !== 'undefined') {
      for (let i = 0; i < localStorage.length; i++) {
        const k = localStorage.key(i);
        if (k) out.push(`localStorage: ${k}`);
      }
    }
    if (typeof sessionStorage !== 'undefined') {
      for (let i = 0; i < sessionStorage.length; i++) {
        const k = sessionStorage.key(i);
        if (k) out.push(`sessionStorage: ${k}`);
      }
    }
  } catch (_) {
    // Ignore storage enumeration errors
  }
  return out.sort();
}

function injectStyles() {
  if (document.getElementById('slx-legal-consent-styles')) return;
  const style = document.createElement('style');
  style.id = 'slx-legal-consent-styles';
  style.textContent = `
    .slx-legal-banner {
      position: fixed;
      left: 50%;
      bottom: 14px;
      transform: translateX(-50%);
      width: min(1160px, calc(100vw - 24px));
      z-index: 9990;
      background: rgba(8, 13, 26, 0.96);
      border: 1.5px solid rgba(245, 158, 11, 0.55);
      border-radius: 14px;
      box-shadow: 0 18px 48px rgba(0, 0, 0, 0.72), 0 0 0 1px rgba(34, 211, 238, 0.12);
      backdrop-filter: blur(16px);
      -webkit-backdrop-filter: blur(16px);
      padding: 13px 16px;
      color: #e2e8f0;
      font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
      transition: opacity 0.22s ease, transform 0.22s ease;
    }
    .slx-legal-banner.slx-has-mobile-nav {
      bottom: 14px;
    }
    @media (max-width: 1023px) {
      .slx-legal-banner.slx-has-mobile-nav {
        bottom: 66px;
      }
    }
    .slx-legal-banner.slx-hidden {
      opacity: 0;
      pointer-events: none;
      transform: translateX(-50%) translateY(14px);
    }
    .slx-legal-banner-inner {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 14px;
      flex-wrap: wrap;
    }
    .slx-legal-banner-copy {
      flex: 1 1 560px;
      min-width: 260px;
      font-size: 12px;
      line-height: 1.52;
      color: #cbd5e1;
    }
    .slx-legal-badge-row {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
      margin-bottom: 4px;
      font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace;
    }
    .slx-legal-pill-warn {
      display: inline-flex;
      align-items: center;
      gap: 5px;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 10.5px;
      font-weight: 700;
      letter-spacing: 0.04em;
      text-transform: uppercase;
      background: rgba(245, 158, 11, 0.18);
      border: 1px solid rgba(245, 158, 11, 0.45);
      color: #fcd34d;
    }
    .slx-legal-pill-cookie {
      display: inline-flex;
      align-items: center;
      gap: 5px;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 10.5px;
      font-weight: 600;
      background: rgba(34, 211, 238, 0.12);
      border: 1px solid rgba(34, 211, 238, 0.35);
      color: #67e8f9;
    }
    .slx-legal-banner-copy strong {
      color: #f8fafc;
      font-weight: 700;
    }
    .slx-legal-banner-copy em {
      color: #fde68a;
      font-style: italic;
    }
    .slx-legal-inline-link {
      color: #38bdf8;
      text-decoration: underline;
      text-underline-offset: 2px;
      background: none;
      border: none;
      padding: 0;
      font: inherit;
      cursor: pointer;
    }
    .slx-legal-inline-link:hover {
      color: #7dd3fc;
    }
    .slx-legal-banner-actions {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-shrink: 0;
      flex-wrap: wrap;
    }
    .slx-legal-btn {
      appearance: none;
      border-radius: 9px;
      padding: 8px 13px;
      font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 11.5px;
      font-weight: 700;
      cursor: pointer;
      transition: all 0.15s ease;
      white-space: nowrap;
    }
    .slx-legal-btn-secondary {
      background: rgba(30, 41, 59, 0.85);
      border: 1px solid rgba(148, 163, 184, 0.4);
      color: #e2e8f0;
    }
    .slx-legal-btn-secondary:hover {
      background: rgba(51, 65, 85, 0.95);
      border-color: rgba(148, 163, 184, 0.7);
    }
    .slx-legal-btn-primary {
      background: linear-gradient(135deg, #f59e0b 0%, #d97706 100%);
      border: 1px solid rgba(251, 191, 36, 0.8);
      color: #090d16;
      box-shadow: 0 4px 14px rgba(245, 158, 11, 0.3);
    }
    .slx-legal-btn-primary:hover {
      filter: brightness(1.08);
      transform: translateY(-1px);
    }
    .slx-legal-btn-danger {
      background: rgba(244, 63, 94, 0.14);
      border: 1px solid rgba(244, 63, 94, 0.45);
      color: #fda4af;
    }
    .slx-legal-btn-danger:hover {
      background: rgba(244, 63, 94, 0.24);
    }

    /* Persistent Footer Bar */
    .slx-legal-footer-strip {
      max-width: 1600px;
      margin: 16px auto 0 auto;
      padding: 14px 16px 22px 16px;
      border-top: 1px solid rgba(148, 163, 184, 0.2);
      text-align: center;
      font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
      font-size: 11.5px;
      line-height: 1.65;
      color: #94a3b8;
    }
    .slx-legal-footer-strip.slx-embedded-in-footer {
      margin-top: 4px;
      padding: 12px 0 4px 0;
    }
    .slx-legal-footer-links {
      display: flex;
      align-items: center;
      justify-content: center;
      flex-wrap: wrap;
      gap: 6px 14px;
      margin-bottom: 6px;
      font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 11px;
    }
    .slx-legal-footer-link {
      background: none;
      border: none;
      padding: 0;
      color: #cbd5e1;
      font: inherit;
      font-weight: 600;
      cursor: pointer;
      text-decoration: underline;
      text-decoration-color: rgba(148, 163, 184, 0.42);
      text-underline-offset: 3px;
      transition: color 0.15s ease;
    }
    .slx-legal-footer-link:hover {
      color: #38bdf8;
      text-decoration-color: rgba(56, 189, 248, 0.75);
    }
    .slx-legal-footer-entity {
      font-size: 11.5px;
      font-weight: 600;
      color: #cbd5e1;
      margin: 2px auto 3px auto;
    }
    .slx-legal-footer-micro {
      font-size: 10.5px;
      color: #64748b;
      max-width: 1080px;
      margin: 0 auto;
    }
    body.theme-light .slx-legal-footer-strip {
      border-top-color: rgba(100, 116, 139, 0.28);
      color: #475569;
    }
    body.theme-light .slx-legal-footer-link {
      color: #1e293b;
      text-decoration-color: rgba(71, 85, 105, 0.45);
    }
    body.theme-light .slx-legal-footer-link:hover {
      color: #0284c7;
    }
    body.theme-light .slx-legal-footer-entity {
      color: #1e293b;
    }
    body.theme-light .slx-legal-footer-micro {
      color: #64748b;
    }

    /* Full Legal, Risk & Cookie Modal */
    .slx-legal-modal-backdrop {
      position: fixed;
      inset: 0;
      z-index: 9999;
      background: rgba(3, 7, 18, 0.82);
      backdrop-filter: blur(8px);
      -webkit-backdrop-filter: blur(8px);
      display: none;
      align-items: center;
      justify-content: center;
      padding: 16px;
    }
    .slx-legal-modal-backdrop.slx-open {
      display: flex;
    }
    .slx-legal-modal {
      width: min(880px, 96vw);
      max-height: 88vh;
      display: flex;
      flex-direction: column;
      background: #0b1222;
      border: 1.5px solid rgba(148, 163, 184, 0.32);
      border-radius: 16px;
      box-shadow: 0 24px 64px rgba(0, 0, 0, 0.85);
      color: #e2e8f0;
      font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
      overflow: hidden;
    }
    .slx-legal-modal-hdr {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding: 15px 20px;
      background: rgba(15, 23, 42, 0.9);
      border-bottom: 1px solid rgba(148, 163, 184, 0.2);
    }
    .slx-legal-modal-hdr h2 {
      margin: 0;
      font-size: 15.5px;
      font-weight: 800;
      color: #f8fafc;
      letter-spacing: -0.01em;
    }
    .slx-legal-tabs {
      display: flex;
      gap: 6px;
      padding: 10px 20px;
      background: rgba(9, 14, 28, 0.9);
      border-bottom: 1px solid rgba(148, 163, 184, 0.16);
      overflow-x: auto;
    }
    .slx-legal-tab {
      appearance: none;
      background: rgba(30, 41, 59, 0.55);
      border: 1px solid rgba(148, 163, 184, 0.25);
      color: #94a3b8;
      border-radius: 8px;
      padding: 6px 11px;
      font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 11px;
      font-weight: 600;
      cursor: pointer;
      white-space: nowrap;
      transition: all 0.15s ease;
    }
    .slx-legal-tab:hover {
      color: #e2e8f0;
      border-color: rgba(148, 163, 184, 0.5);
    }
    .slx-legal-tab.slx-active {
      background: rgba(245, 158, 11, 0.18);
      border-color: rgba(245, 158, 11, 0.6);
      color: #fcd34d;
    }
    .slx-legal-modal-body {
      padding: 18px 22px;
      overflow-y: auto;
      font-size: 13px;
      line-height: 1.65;
      color: #cbd5e1;
      display: flex;
      flex-direction: column;
      gap: 16px;
    }
    .slx-legal-callout-cheeky {
      padding: 14px 16px;
      border-radius: 12px;
      background: linear-gradient(135deg, rgba(245, 158, 11, 0.13) 0%, rgba(244, 63, 94, 0.11) 100%);
      border: 1.5px solid rgba(245, 158, 11, 0.45);
      color: #fef3c7;
    }
    .slx-legal-callout-cheeky h3 {
      margin: 0 0 6px 0;
      font-size: 13.5px;
      font-weight: 800;
      color: #fcd34d;
      font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace;
    }
    .slx-legal-section {
      padding: 14px 16px;
      border-radius: 12px;
      background: rgba(15, 23, 42, 0.65);
      border: 1px solid rgba(148, 163, 184, 0.2);
    }
    .slx-legal-section h3 {
      margin: 0 0 8px 0;
      font-size: 13px;
      font-weight: 800;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: #38bdf8;
      font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace;
    }
    .slx-legal-section p {
      margin: 0 0 8px 0;
    }
    .slx-legal-section p:last-child {
      margin-bottom: 0;
    }
    .slx-legal-section ul {
      margin: 6px 0 0 0;
      padding-left: 18px;
    }
    .slx-legal-section li {
      margin-bottom: 6px;
    }
    .slx-legal-section code {
      font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 11.5px;
      padding: 1px 5px;
      border-radius: 4px;
      background: rgba(15, 23, 42, 0.9);
      border: 1px solid rgba(148, 163, 184, 0.25);
      color: #67e8f9;
    }
    .slx-legal-storage-box {
      margin-top: 10px;
      padding: 10px 12px;
      border-radius: 8px;
      background: rgba(2, 6, 23, 0.75);
      border: 1px solid rgba(56, 189, 248, 0.25);
      font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 11px;
      color: #94a3b8;
    }
    .slx-legal-mobile-prose {
      display: none;
    }
    .slx-legal-modal-ftr {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      flex-wrap: wrap;
      padding: 12px 20px;
      background: rgba(15, 23, 42, 0.92);
      border-top: 1px solid rgba(148, 163, 184, 0.2);
      font-size: 11.5px;
      color: #94a3b8;
    }
    @media (max-width: 680px) {
      .slx-legal-banner {
        width: calc(100vw - 14px);
        padding: 9px 11px;
        border-radius: 12px;
        bottom: max(10px, env(safe-area-inset-bottom));
      }
      .slx-legal-banner.slx-has-mobile-nav {
        bottom: calc(58px + env(safe-area-inset-bottom));
      }
      .slx-legal-banner-inner {
        gap: 8px;
      }
      .slx-legal-banner-copy {
        min-width: 0;
        flex: 1 1 100%;
        font-size: 11px;
        line-height: 1.38;
      }
      .slx-legal-pill-cookie,
      .slx-legal-desktop-prose {
        display: none;
      }
      .slx-legal-mobile-prose {
        display: inline;
      }
      .slx-legal-banner-actions {
        width: 100%;
        justify-content: flex-end;
        gap: 6px;
      }
      .slx-legal-banner-actions .slx-legal-btn {
        padding: 6px 10px;
        font-size: 11px;
        flex: 1;
        text-align: center;
      }
      .slx-legal-modal-backdrop {
        padding: 0;
        align-items: flex-end;
      }
      .slx-legal-modal {
        width: 100vw;
        max-height: 92dvh;
        border-radius: 15px 15px 0 0;
        border-left: none;
        border-right: none;
        border-bottom: none;
      }
      .slx-legal-modal-hdr,
      .slx-legal-tabs,
      .slx-legal-modal-body {
        padding-left: 14px;
        padding-right: 14px;
      }
      .slx-legal-modal-ftr {
        padding: 10px 14px calc(10px + env(safe-area-inset-bottom));
      }
    }
  `;
  document.head.appendChild(style);
}

export function mountLegalConsent() {
  if (typeof document === 'undefined' || document.getElementById('slxLegalModalBackdrop')) {
    return;
  }
  injectStyles();

  const hasMobileBottomNav = Boolean(document.getElementById('mobileBottomNav'));
  const existingConsent = readStoredConsent();

  // -------------------------------------------------------------------------
  // 1. Modal (Full Legal, Cheeky Risk, Non-Solicitation & Cookie Policy)
  // -------------------------------------------------------------------------
  const backdrop = document.createElement('div');
  backdrop.id = 'slxLegalModalBackdrop';
  backdrop.className = 'slx-legal-modal-backdrop';
  backdrop.setAttribute('role', 'dialog');
  backdrop.setAttribute('aria-modal', 'true');
  backdrop.setAttribute('aria-labelledby', 'slxLegalModalTitle');

  backdrop.innerHTML = `
    <div class="slx-legal-modal" onclick="event.stopPropagation()">
      <div class="slx-legal-modal-hdr">
        <h2 id="slxLegalModalTitle">⚖️ Superlexicon Pte. Ltd. — Legal Terms, Privacy, Cookies &amp; Risk Disclosures</h2>
        <button type="button" class="slx-legal-btn slx-legal-btn-secondary" id="slxLegalCloseTopBtn" aria-label="Close">✕</button>
      </div>

      <div class="slx-legal-tabs" role="tablist">
        <button type="button" class="slx-legal-tab slx-active" data-slx-tab="all">All Policies</button>
        <button type="button" class="slx-legal-tab" data-slx-tab="terms">📄 Terms &amp; Conditions</button>
        <button type="button" class="slx-legal-tab" data-slx-tab="privacy">🔒 Privacy Policy</button>
        <button type="button" class="slx-legal-tab" data-slx-tab="cookies">🍪 Cookies &amp; Storage</button>
        <button type="button" class="slx-legal-tab" data-slx-tab="securities">🚫 Risk &amp; Non-Solicitation</button>
        <button type="button" class="slx-legal-tab" data-slx-tab="testnet">🧪 Testnet &amp; SLXR</button>
      </div>

      <div class="slx-legal-modal-body" id="slxLegalModalBody">
        <div class="slx-legal-section" data-slx-pane="terms">
          <h3>1. Terms of Service &amp; Conditions of Use</h3>
          <p>
            This website, presentation platform, App Directory, Block Explorer, and associated software interfaces (collectively, the <strong>&ldquo;Platform&rdquo;</strong>) are operated by <strong>Superlexicon Pte. Ltd.</strong>, a company incorporated in the Republic of Singapore with its registered office at <strong>B1-65, 3 South Buona Vista Road, Singapore 118136</strong> (<strong>&ldquo;Superlexicon&rdquo;</strong>, <strong>&ldquo;we&rdquo;</strong>, or <strong>&ldquo;us&rdquo;</strong>). By accessing or using the Platform, you agree to be bound by these Terms &amp; Conditions.
          </p>
          <ul>
            <li><strong>Acceptable Use &amp; Spectrum Compliance:</strong> You agree not to misuse the Platform, interfere with validator nodes or WebSocket RPC endpoints, transmit unlawful or malicious payloads, attempt unauthorized access to encrypted data rooms, or operate Sub-GHz radio hardware outside applicable local spectrum regulations (including IMDA SRD, FCC Part 15, and ETSI EN 300 220 rules).</li>
            <li><strong>Intellectual Property:</strong> Except for components explicitly licensed under open-source licenses on our public repositories, all proprietary protocol software, trademarks, hardware industrial designs, CAD assets, and presentation materials remain the exclusive intellectual property of <strong>Superlexicon Pte. Ltd.</strong> and its licensors.</li>
            <li><strong>Disclaimer of Warranties &amp; Limitation of Liability:</strong> The Platform, testnet nodes, Halt-Free Subroutines (<code>.wasm</code>), and UI archives are provided strictly <strong>&ldquo;AS IS&rdquo;</strong> and <strong>&ldquo;AS AVAILABLE&rdquo;</strong> without warranties of any kind, express or implied. To the fullest extent permitted by law, Superlexicon Pte. Ltd. and its directors, officers, and employees shall not be liable for any direct, indirect, incidental, consequential, or punitive damages arising from your access to or use of the Platform or experimental testnet networks.</li>
            <li><strong>Governing Law &amp; Jurisdiction:</strong> These Terms &amp; Conditions and any dispute arising out of or in connection with the Platform are governed by and construed in accordance with the laws of the <strong>Republic of Singapore</strong>, subject to the exclusive jurisdiction of the courts of Singapore.</li>
          </ul>
        </div>

        <div class="slx-legal-section" data-slx-pane="privacy">
          <h3>2. Privacy Policy (Singapore PDPA &amp; GDPR Notice)</h3>
          <p>
            <strong>Superlexicon Pte. Ltd.</strong> respects visitor privacy and adheres to data-minimization principles under the <strong>Singapore Personal Data Protection Act 2012 (PDPA)</strong> and, where applicable, the <strong>EU/UK General Data Protection Regulation (GDPR)</strong>.
          </p>
          <ul>
            <li><strong>Self-Custodied Local Keys (Zero Server Custody):</strong> Cryptographic keypairs, Passkey credential handles, and locally cached UI bundles generated in your browser remain on your device. Private keys are never transmitted to or stored by Superlexicon Pte. Ltd.</li>
            <li><strong>Network &amp; RPC Telemetry:</strong> Connecting to the website or live validator WebSocket RPC endpoints transmits standard technical connection metadata (IP address, user-agent header, and signed public testnet transactions) strictly as required to deliver web assets, stream block headers, and maintain network security against denial-of-service abuse.</li>
            <li><strong>Due Diligence Data Room Requests:</strong> If you voluntarily submit an access request for locked due-diligence materials, the contact details you provide (such as your name, firm/organization, email address, and optional note) are end-to-end encrypted to our Data Room Administrator and used solely to verify your identity, evaluate confidentiality eligibility, and manage data-room access grants.</li>
            <li><strong>No Sale or Third-Party Monetization:</strong> We do <strong>not</strong> sell, rent, or trade personal data to data brokers, advertisers, or third parties.</li>
            <li><strong>Access, Correction &amp; DPO Contact:</strong> Inquiries regarding personal data access, correction, or withdrawal of consent under the PDPA may be directed in writing to: <em>The Data Protection Officer, Superlexicon Pte. Ltd., B1-65, 3 South Buona Vista Road, Singapore 118136</em>.</li>
          </ul>
        </div>

        <div class="slx-legal-section" data-slx-pane="cookies">
          <h3>3. Cookie &amp; Local Browser Storage Policy</h3>
          <p>
            <strong>Zero Tracking, Analytics, or Advertising Cookies:</strong> Superlexicon Pte. Ltd. does <strong>not</strong> set third-party advertising cookies, cross-site tracking pixels, behavioral profiling identifiers, or analytics cookies (no Google Analytics, Meta Pixel, or ad-tech SDKs).
          </p>
          <p>
            <strong>Strictly Necessary Functional Browser Storage:</strong> To run the presentation, App Directory, Block Explorer, and on-chain applications without centralized user databases, your browser stores strictly necessary functional data locally on your device:
          </p>
          <ul>
            <li><code>localStorage['${CONSENT_STORAGE_KEY}']</code>: Records acknowledgement of this policy banner.</li>
            <li><code>IndexedDB['slx_app_bundle_cas_v1']</code> &amp; <code>localStorage['slx_personal_app_container_v1']</code>: Caches <code>keccak256</code>-verified application UI archives retrieved from validator nodes (<code>0x0101</code>) that you choose to install.</li>
            <li><code>localStorage['slx_*']</code> &amp; <code>sessionStorage</code>: Stores your local testnet wallet/Identity metadata and temporary tab session state.</li>
          </ul>
          <div class="slx-legal-storage-box">
            <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;">
              <span id="slxStorageStatusLabel">Checking browser storage keys…</span>
              <button type="button" class="slx-legal-btn slx-legal-btn-danger" id="slxClearConsentStorageBtn" style="padding:5px 10px;font-size:10.5px;">
                🗑️ Clear Consent &amp; Re-Show Banner
              </button>
            </div>
          </div>
        </div>

        <div class="slx-legal-callout-cheeky" data-slx-pane="securities">
          <h3>⚡ IMPORTANT REALITY CHECK: LIVE ENGINEERING DEMO ≠ SAFE INVESTMENT</h3>
          <p style="margin:0;">
            Firing Sub-GHz radio consensus bursts without an ISP, trading on a deterministic limit order book, and running sovereign on-chain apps can feel exciting — but early-stage deep-tech hardware and Layer-1 blockchain ventures carry <strong>extreme technical, manufacturing, regulatory, and market risks</strong>, including the risk of <strong>heavy or total (100%) loss of capital</strong>. Nothing on this Platform is an offer to sell or a solicitation of an offer to buy any security, share, or financial instrument.
          </p>
        </div>

        <div class="slx-legal-section" data-slx-pane="securities">
          <h3>4. No Offer, Non-Solicitation &amp; Forward-Looking Statements</h3>
          <p>
            Nothing on this Platform constitutes an offer to sell, a solicitation of an offer to buy, a public offering, or a financial promotion of any equity, shares, debt, SAFE/SAFT, token, or other security or regulated product in any jurisdiction — including under the <strong>Singapore Securities and Futures Act 2001 (SFA)</strong>, the <strong>U.S. Securities Act of 1933</strong> (and <strong>SEC Regulation D</strong>), the <strong>U.K. Financial Services and Markets Act 2000 (FSMA)</strong>, or the <strong>EU MiCA / Prospectus Regulation</strong>.
          </p>
          <ul>
            <li><strong>Private Placement Agreements Govern Exclusively:</strong> Any prospective financing transaction by Superlexicon Pte. Ltd., if undertaken, is conducted strictly on a confidential private-placement basis with verified accredited, institutional, or professional investors pursuant to definitive written agreements.</li>
            <li><strong>Unaudited Forward-Looking Statements:</strong> All market sizing (TAM/SAM/SOM), financial projections, valuation calculators, BOM estimates, hardware timelines, and multi-radio throughput models are illustrative forward-looking engineering and business targets subject to material change and uncertainty.</li>
            <li><strong>No Professional Advice:</strong> Nothing herein constitutes investment, financial, legal, accounting, or tax advice.</li>
          </ul>
        </div>

        <div class="slx-legal-section" data-slx-pane="testnet">
          <h3>5. Experimental Testnet Sandbox &amp; <code>SLXR</code> Reward Token Disclosures</h3>
          <ul>
            <li><strong>Zero-Value Testnet State:</strong> Every live transaction, block, order book, charter share, escrow campaign, and balance currently running on the Platform (including testnet <code>PUSD</code>, <code>SLXR</code>, and demo equities) operates on an <strong>experimental Testnet</strong> and carries <strong>zero real-world monetary value</strong>. Testnet state, balances, and subroutines may be upgraded or reset without notice.</li>
            <li><strong><code>SLXR</code> Pioneer Hardware &amp; Validator Reward Token:</strong> Proposed mainnet <code>SLXR</code> rewards are utility/ecosystem reward units allocated to early hardware backers and active physical RF validator/repeater operators. <code>SLXR</code> carries no guaranteed market price, redemption value, or secondary DEX liquidity, and confers <strong>no equity, shareholding, dividend, debt, or corporate governance rights</strong> in <strong>Superlexicon Pte. Ltd.</strong></li>
          </ul>
        </div>
      </div>

      <div class="slx-legal-modal-ftr">
        <span id="slxConsentTimestampNote">Policy version <code>${CONSENT_VERSION}</code> &bull; Strictly-necessary storage only (0 ad/tracking cookies)</span>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <button type="button" class="slx-legal-btn slx-legal-btn-secondary" id="slxLegalCloseBottomBtn">Close</button>
          <button type="button" class="slx-legal-btn slx-legal-btn-primary" id="slxLegalModalAcceptBtn">✓ I Understand &amp; Accept</button>
        </div>
      </div>
    </div>
  `;
  document.body.appendChild(backdrop);

  // -------------------------------------------------------------------------
  // 2. Non-Blocking Bottom Banner (First Visit)
  // -------------------------------------------------------------------------
  const banner = document.createElement('aside');
  banner.id = 'slxLegalConsentBanner';
  banner.setAttribute('role', 'region');
  banner.setAttribute('aria-label', 'Cookie, Local Storage and Risk Disclaimer Notice');
  banner.className = [
    'slx-legal-banner',
    hasMobileBottomNav ? 'slx-has-mobile-nav' : '',
    existingConsent ? 'slx-hidden' : '',
  ]
    .filter(Boolean)
    .join(' ');

  banner.innerHTML = `
    <div class="slx-legal-banner-inner">
      <div class="slx-legal-banner-copy">
        <div class="slx-legal-badge-row">
          <span class="slx-legal-pill-warn">⚠️ High-Risk Protocol &amp; No-Solicitation Notice</span>
          <span class="slx-legal-pill-cookie">🍪 0 Tracking Cookies &bull; Functional Storage Only</span>
        </div>
        <div>
          <span class="slx-legal-desktop-prose">
            <strong>Cheeky reality check:</strong> Firing Sub-GHz mesh bursts, trading on zero-gas DEXs, and playing on-chain games on SuperLexicon might seem <em>very fun</em> — but don&rsquo;t let that fool you: early-stage hardware/crypto startups and experimental protocols are <strong>extremely risky</strong> and can result in <strong>heavy or total (100%) losses</strong>. Nothing here is an offer or solicitation to invest, all live dApps run on <strong>$0.00 testnet state</strong>, and we use strictly necessary browser <code>localStorage</code>/<code>sessionStorage</code> only (zero ad/analytics cookies).
          </span>
          <span class="slx-legal-mobile-prose">
            <strong>Experimental $0-testnet demo:</strong> High-risk R&amp;D protocol (not an offer to invest) &bull; Functional storage only (0 ad/tracking cookies).
          </span>
          <button type="button" class="slx-legal-inline-link" id="slxBannerReadMoreLink">Full Policy</button>.
        </div>
      </div>
      <div class="slx-legal-banner-actions">
        <button type="button" class="slx-legal-btn slx-legal-btn-secondary" id="slxBannerOpenPolicyBtn">
          📜 Full Policy
        </button>
        <button type="button" class="slx-legal-btn slx-legal-btn-primary" id="slxBannerAcceptBtn">
          ✓ I Understand &amp; Accept
        </button>
      </div>
    </div>
  `;
  document.body.appendChild(banner);

  // -------------------------------------------------------------------------
  // 3. Persistent Footer Strip Across All Pages (Adopts Static #slxLegalFooterBar If Present)
  // -------------------------------------------------------------------------
  const existingFooter = document.querySelector('body > footer');
  let footerStrip = document.getElementById('slxLegalFooterBar');
  const hadExistingStrip = Boolean(footerStrip);
  if (!footerStrip) {
    footerStrip = document.createElement('div');
    footerStrip.id = 'slxLegalFooterBar';
  }
  footerStrip.className =
    existingFooter || footerStrip.closest('footer')
      ? 'slx-legal-footer-strip slx-embedded-in-footer'
      : 'slx-legal-footer-strip';

  footerStrip.innerHTML = `
    <div class="slx-legal-footer-links">
      <button type="button" class="slx-legal-footer-link" data-slx-open-tab="terms">Terms &amp; Conditions</button>
      <span>&bull;</span>
      <button type="button" class="slx-legal-footer-link" data-slx-open-tab="privacy">Privacy Policy</button>
      <span>&bull;</span>
      <button type="button" class="slx-legal-footer-link" data-slx-open-tab="cookies">Cookie &amp; Storage Policy</button>
      <span>&bull;</span>
      <button type="button" class="slx-legal-footer-link" data-slx-open-tab="securities">Risk &amp; Non-Solicitation</button>
      <span>&bull;</span>
      <button type="button" class="slx-legal-footer-link" data-slx-open-tab="testnet">Testnet &amp; SLXR Disclosures</button>
    </div>
    <div class="slx-legal-footer-entity">
      &copy; ${new Date().getFullYear()} <strong>Superlexicon Pte. Ltd.</strong> All rights reserved. &bull; Registered Office: B1-65, 3 South Buona Vista Road, Singapore 118136
    </div>
    <div class="slx-legal-footer-micro">
      Operated under the laws of the Republic of Singapore &bull; Informational &amp; experimental testnet demonstration only &bull; Not an offer to sell securities or financial, legal, or tax advice &bull; Zero third-party advertising or tracking cookies.
    </div>
  `;

  if (!hadExistingStrip) {
    if (existingFooter) {
      existingFooter.appendChild(footerStrip);
    } else {
      document.body.appendChild(footerStrip);
    }
  }

  // -------------------------------------------------------------------------
  // 4. Interactive Wiring
  // -------------------------------------------------------------------------
  const storageStatusLabel = backdrop.querySelector('#slxStorageStatusLabel');
  const consentTimestampNote = backdrop.querySelector('#slxConsentTimestampNote');
  const tabBtns = Array.from(backdrop.querySelectorAll('[data-slx-tab]'));
  const panes = Array.from(backdrop.querySelectorAll('[data-slx-pane]'));

  function refreshConsentMetadata() {
    const cur = readStoredConsent();
    const keys = listLocalSlxKeys();
    if (storageStatusLabel) {
      storageStatusLabel.textContent = `Active browser keys on this origin: ${keys.length} (${keys.slice(0, 4).join(', ')}${keys.length > 4 ? ', …' : ''})`;
    }
    if (consentTimestampNote) {
      if (cur && cur.acceptedAt) {
        consentTimestampNote.innerHTML = `Acknowledged <code>${cur.acceptedAt.replace('T', ' ').slice(0, 19)} UTC</code> &bull; Policy <code>${CONSENT_VERSION}</code>`;
      } else {
        consentTimestampNote.innerHTML = `Policy version <code>${CONSENT_VERSION}</code> &bull; Strictly-necessary storage only (0 ad/tracking cookies)`;
      }
    }
  }

  function setActiveTab(tabId) {
    tabBtns.forEach((btn) => {
      btn.classList.toggle('slx-active', btn.getAttribute('data-slx-tab') === tabId);
    });
    panes.forEach((pane) => {
      const paneGroup = pane.getAttribute('data-slx-pane');
      pane.style.display = tabId === 'all' || paneGroup === tabId ? '' : 'none';
    });
    const bodyEl = backdrop.querySelector('#slxLegalModalBody');
    if (bodyEl) bodyEl.scrollTop = 0;
  }

  function openModal(tabId = 'all') {
    setActiveTab(tabId);
    refreshConsentMetadata();
    backdrop.classList.add('slx-open');
  }

  function closeModal() {
    backdrop.classList.remove('slx-open');
  }

  function acceptConsent() {
    saveStoredConsent();
    banner.classList.add('slx-hidden');
    refreshConsentMetadata();
    closeModal();
  }

  tabBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      setActiveTab(btn.getAttribute('data-slx-tab') || 'all');
    });
  });

  footerStrip.querySelectorAll('[data-slx-open-tab]').forEach((btn) => {
    btn.addEventListener('click', () => {
      openModal(btn.getAttribute('data-slx-open-tab') || 'all');
    });
  });

  document.getElementById('slxBannerReadMoreLink')?.addEventListener('click', () => openModal('all'));
  document.getElementById('slxBannerOpenPolicyBtn')?.addEventListener('click', () => openModal('all'));
  document.getElementById('slxBannerAcceptBtn')?.addEventListener('click', acceptConsent);
  document.getElementById('slxLegalModalAcceptBtn')?.addEventListener('click', acceptConsent);
  document.getElementById('slxLegalCloseTopBtn')?.addEventListener('click', closeModal);
  document.getElementById('slxLegalCloseBottomBtn')?.addEventListener('click', closeModal);

  document.getElementById('slxClearConsentStorageBtn')?.addEventListener('click', () => {
    try {
      if (typeof localStorage !== 'undefined') {
        localStorage.removeItem(CONSENT_STORAGE_KEY);
      }
    } catch (_) {
      // Ignore storage errors
    }
    banner.classList.remove('slx-hidden');
    refreshConsentMetadata();
    closeModal();
  });

  backdrop.addEventListener('click', closeModal);
  document.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape' && backdrop.classList.contains('slx-open')) {
      closeModal();
    }
  });

  if (typeof window !== 'undefined') {
    window.openSlxLegalModal = openModal;
  }
}

if (typeof document !== 'undefined' && !document.body?.hasAttribute('data-slx-app-slug')) {
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => {
      if (!document.body?.hasAttribute('data-slx-app-slug')) mountLegalConsent();
    });
  } else {
    mountLegalConsent();
  }
}
