/**
 * @superlexicon/sdk/bio-selfie-recovery
 *
 * WebSocket-Tunneled 3-Oracle Video-Selfie & 6-Digit Spatio-Temporal Hand-Gesture OTP
 * Master Key Enrollment & Recovery (`Identity` v8 + `SuperOracle` Slots `0..=2`):
 *  - Lossless `2-of-3` Master Key Shamir Split & Lagrange Reconstruction (`65B` shares over `ℤ_ℓ^2`)
 *  - `secp256k1` ECDH + WebCrypto `AES-256-GCM` E2EE Oracle Share Envelopes (`0` plaintext shares in transit)
 *  - `192 KB` Chunked WebSocket Video Streaming (`slx_bioUploadChunk` + `slx_bioSubmit`)
 *  - Crisp `1..=5` Extended-Finger SVG Hand Gesture Icons + `>= 1.65s` Lead-Time Cue Scheduler
 */

import {
  hexToBytes,
  bytesToHex,
  utf8ToBytes,
  concatBytes,
  randomBytes,
  keccak256Bytes,
  generatePrivateKeyHex,
  deriveKeypairInfo,
  ecdhSharedSecretBytes,
  signSecp256k1,
  recoverSecp256k1Eoa,
} from './crypto.js';
import { u64BEBytes } from './abi.js';
import { slxNodeRpc, slxResolveSubnetChainInfo } from './rpc.js';
import {
  ED25519_L,
  leBytesToBigInt,
  scalarToLeBytes32,
  randomEdScalar,
} from './confidential.js';
import { scalarInvL } from './bulletproofs.js';

export const BIO_VIDEO_CHUNK_BYTES = 192 * 1024; // 192 KB raw (~256 KB base64 per WS frame)
export const BIO_SHARE_PLAIN_LEN = 65; // [x (1B: 1..=3) || s0_le32 (32B) || s1_le32 (32B)]

function modL(x) {
  const r = BigInt(x) % ED25519_L;
  return r < 0n ? r + ED25519_L : r;
}

function evalLinearModL(a0, a1, xBig) {
  return modL(a0 + modL(a1 * xBig));
}

function leBigIntTo16Bytes(val) {
  const out = new Uint8Array(16);
  let v = BigInt(val);
  for (let i = 0; i < 16; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

export function bytesToBase64Standard(bytesInput) {
  const b = bytesInput instanceof Uint8Array ? bytesInput : new Uint8Array(bytesInput || []);
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(b.buffer, b.byteOffset, b.byteLength).toString('base64');
  }
  let bin = '';
  const step = 0x8000;
  for (let i = 0; i < b.length; i += step) {
    bin += String.fromCharCode(...b.subarray(i, i + step));
  }
  return btoa(bin);
}

// ============================================================================
// 1. Lossless 2-of-3 Master Key Shamir Split & Lagrange Reconstruction
// ============================================================================

/**
 * Splits a 32-byte `secp256k1` Master Key (`masterPrivateKeyHex`) into `3` (`2-of-3`)
 * `65`-byte shares `[x (1B) || s0_le32 || s1_le32]` over `ED25519_L`.
 */
export function splitMasterKey2of3(masterPrivateKeyHex) {
  const kp = deriveKeypairInfo(masterPrivateKeyHex);
  const secret32 = hexToBytes(kp.privateKey);
  const l0 = leBytesToBigInt(secret32.subarray(0, 16));
  const l1 = leBytesToBigInt(secret32.subarray(16, 32));
  const c0 = randomEdScalar();
  const c1 = randomEdScalar();

  const shares = [];
  for (let slot = 0; slot < 3; slot++) {
    const x = BigInt(slot + 1);
    const s0 = evalLinearModL(l0, c0, x);
    const s1 = evalLinearModL(l1, c1, x);
    const share65 = concatBytes(
      new Uint8Array([slot + 1]),
      scalarToLeBytes32(s0),
      scalarToLeBytes32(s1)
    );
    shares.push({
      slot,
      x: slot + 1,
      share65,
      shareHex: bytesToHex(share65, true),
    });
  }
  return {
    threshold: 2,
    totalShares: 3,
    masterAddress: kp.address.toLowerCase(),
    shares,
  };
}

/**
 * Reconstructs the 32-byte `secp256k1` Master Key from any `>= 2` distinct `65`-byte shares.
 */
export function reconstructMasterKeyFromShares(shareInputs = []) {
  const parsed = [];
  const seenX = new Set();
  for (const item of shareInputs) {
    if (!item) continue;
    const raw = item instanceof Uint8Array ? item : hexToBytes(item);
    if (raw.length !== BIO_SHARE_PLAIN_LEN) continue;
    const xNum = raw[0];
    if (xNum < 1 || xNum > 8 || seenX.has(xNum)) continue;
    seenX.add(xNum);
    parsed.push({
      x: BigInt(xNum),
      s0: leBytesToBigInt(raw.subarray(1, 33)) % ED25519_L,
      s1: leBytesToBigInt(raw.subarray(33, 65)) % ED25519_L,
    });
    if (parsed.length === 2) break;
  }
  if (parsed.length < 2) {
    throw new Error(`Need at least 2 valid Oracle Shamir shares to reconstruct Master Key (got ${parsed.length})`);
  }

  let l0 = 0n;
  let l1 = 0n;
  for (let i = 0; i < parsed.length; i++) {
    let num = 1n;
    let den = 1n;
    for (let j = 0; j < parsed.length; j++) {
      if (i === j) continue;
      num = modL(num * parsed[j].x);
      den = modL(den * (parsed[j].x - parsed[i].x));
    }
    const lam = modL(num * scalarInvL(den));
    l0 = modL(l0 + modL(parsed[i].s0 * lam));
    l1 = modL(l1 + modL(parsed[i].s1 * lam));
  }

  const secret32 = concatBytes(leBigIntTo16Bytes(l0), leBigIntTo16Bytes(l1));
  const kp = deriveKeypairInfo(bytesToHex(secret32, true));
  return {
    masterPrivateKey: kp.privateKey,
    masterAddress: kp.address.toLowerCase(),
  };
}

// ============================================================================
// 2. ECDH + WebCrypto AES-256-GCM Oracle Share Envelopes & Signatures
// ============================================================================

export function buildBioEnrollShareAad(identityAddrHex, slotIdx) {
  return concatBytes(
    utf8ToBytes('SLX_BIO_ENROLL_SHARE_V1:'),
    hexToBytes(identityAddrHex).slice(-20),
    new Uint8Array([slotIdx & 0xff])
  );
}

export function buildBioRecoverShareAad(identityAddrHex, slotIdx) {
  return concatBytes(
    utf8ToBytes('SLX_BIO_RECOVER_SHARE_V1:'),
    hexToBytes(identityAddrHex).slice(-20),
    new Uint8Array([slotIdx & 0xff])
  );
}

export function computeBioEnrollAuthDigest({
  chainUuid = '',
  identityAddr,
  slotIdx,
  encryptedShareBytes,
  bucket,
}) {
  const env =
    encryptedShareBytes instanceof Uint8Array
      ? encryptedShareBytes
      : hexToBytes(encryptedShareBytes);
  return keccak256Bytes(
    concatBytes(
      utf8ToBytes('SLX_BIO_ENROLL_V1:'),
      utf8ToBytes(String(chainUuid || '').trim().toLowerCase()),
      utf8ToBytes(':'),
      hexToBytes(identityAddr).slice(-20),
      new Uint8Array([slotIdx & 0xff]),
      keccak256Bytes(env),
      u64BEBytes(BigInt(bucket))
    )
  );
}

export function computeBioRecoverResponseDigest({
  identityAddr,
  slotIdx,
  ephemPub64Bytes,
  iv12Bytes,
  ciphertextAndTagBytes,
}) {
  const pk64 =
    ephemPub64Bytes instanceof Uint8Array ? ephemPub64Bytes : hexToBytes(ephemPub64Bytes);
  const iv12 = iv12Bytes instanceof Uint8Array ? iv12Bytes : hexToBytes(iv12Bytes);
  const ct =
    ciphertextAndTagBytes instanceof Uint8Array
      ? ciphertextAndTagBytes
      : hexToBytes(ciphertextAndTagBytes);
  return keccak256Bytes(
    concatBytes(
      utf8ToBytes('SLX_BIO_RECOVER_RESP_V1:'),
      hexToBytes(identityAddr).slice(-20),
      new Uint8Array([slotIdx & 0xff]),
      pk64.slice(-64),
      iv12.slice(0, 12),
      ct
    )
  );
}

export async function encryptEnrollmentShareForOracle({
  share65Bytes,
  oraclePub64Hex,
  identityAddr,
  slotIdx,
}) {
  const plain = share65Bytes instanceof Uint8Array ? share65Bytes : hexToBytes(share65Bytes);
  const enrollEphemPriv = generatePrivateKeyHex();
  const enrollEphemKp = deriveKeypairInfo(enrollEphemPriv);
  const enrollEphemPub64 = hexToBytes(enrollEphemKp.uncompressedPubKey).slice(1, 65);
  const aesKeyBytes = ecdhSharedSecretBytes(
    enrollEphemPriv,
    oraclePub64Hex,
    'SLX_BIO_ECDH_AES256_V1'
  );
  const cryptoKey = await globalThis.crypto.subtle.importKey(
    'raw',
    aesKeyBytes,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt']
  );
  const iv12 = randomBytes(12);
  const aad = buildBioEnrollShareAad(identityAddr, slotIdx);
  const ctBuf = await globalThis.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv12, additionalData: aad },
    cryptoKey,
    plain
  );
  const envelope = concatBytes(enrollEphemPub64, iv12, new Uint8Array(ctBuf));
  return {
    envelopeBytes: envelope,
    envelopeHex: bytesToHex(envelope, true),
  };
}

export async function verifyAndDecryptRecoveredOracleShare({
  slotIdx,
  identityAddr,
  ephemPrivHex,
  oraclePub64Hex,
  oracleAddress,
  encryptedShareHex,
  oracleSig65Hex,
}) {
  const ephemKp = deriveKeypairInfo(ephemPrivHex);
  const ephemPub64 = hexToBytes(ephemKp.uncompressedPubKey).slice(1, 65);
  const env = hexToBytes(encryptedShareHex);
  if (env.length < 12 + 16 + BIO_SHARE_PLAIN_LEN) {
    throw new Error(`Invalid recovered share envelope length on Slot #${slotIdx}`);
  }
  const iv12 = env.subarray(0, 12);
  const ctAndTag = env.subarray(12);
  const digest = computeBioRecoverResponseDigest({
    identityAddr,
    slotIdx,
    ephemPub64Bytes: ephemPub64,
    iv12Bytes: iv12,
    ciphertextAndTagBytes: ctAndTag,
  });
  const recoveredEoa = recoverSecp256k1Eoa(digest, oracleSig65Hex);
  if (!recoveredEoa || recoveredEoa.toLowerCase() !== String(oracleAddress || '').toLowerCase()) {
    throw new Error(`Oracle Slot #${slotIdx} response signature mismatch`);
  }

  const aesKeyBytes = ecdhSharedSecretBytes(
    ephemKp.privateKey,
    oraclePub64Hex,
    'SLX_BIO_ECDH_AES256_V1'
  );
  const cryptoKey = await globalThis.crypto.subtle.importKey(
    'raw',
    aesKeyBytes,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt']
  );
  const aad = buildBioRecoverShareAad(identityAddr, slotIdx);
  const plainBuf = await globalThis.crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: iv12, additionalData: aad },
    cryptoKey,
    ctAndTag
  );
  const out = new Uint8Array(plainBuf);
  if (out.length !== BIO_SHARE_PLAIN_LEN) {
    throw new Error(`Unexpected decrypted share length (${out.length}) from Slot #${slotIdx}`);
  }
  return out;
}

// ============================================================================
// 3. WebSocket JSON-RPC Chunked Video Tunnel (`slx_bio*`)
// ============================================================================

export function generateBioSessionKeypair() {
  const priv = generatePrivateKeyHex();
  const kp = deriveKeypairInfo(priv);
  const pub64Bytes = hexToBytes(kp.uncompressedPubKey).slice(1, 65);
  return {
    ephemPrivHex: kp.privateKey,
    ephemPub64Bytes: pub64Bytes,
    ephemPkHex: bytesToHex(pub64Bytes, true),
  };
}

export async function fetchBioOracleStatus(rpcUrl, identityAddr = '') {
  return slxNodeRpc(rpcUrl, 'slx_bioStatus', [{ identityAddr }]);
}

export async function requestBioGestureChallenge(
  rpcUrl,
  { identityAddr = '', purpose = 'recover', ephemPkHex = '', requestedBucket = null } = {}
) {
  const cleanQuery = String(identityAddr || '').trim();
  const normPurpose = String(purpose || 'recover').trim().toLowerCase();
  const chainInfo = await slxResolveSubnetChainInfo(rpcUrl);
  const sessionKp = ephemPkHex ? null : generateBioSessionKeypair();
  const effEphemHex = ephemPkHex || sessionKp.ephemPkHex;
  const effBucket =
    requestedBucket !== null && requestedBucket !== undefined
      ? Number(requestedBucket)
      : Math.floor(Date.now() / 90_000);

  const resp = await slxNodeRpc(rpcUrl, 'slx_bioChallenge', [
    {
      identityAddr: cleanQuery,
      purpose: normPurpose,
      ephemPkHex: effEphemHex,
      chainUuid: chainInfo.chainUuid,
      requestedBucket: effBucket,
    },
  ]);

  const slots = Array.isArray(resp?.slots) ? resp.slots : [];
  const byOtp = new Map();
  for (const s of slots) {
    if (!s?.ok || !s?.otp6 || s?.bucket === undefined || s?.bucket === null) continue;
    const key = `${s.bucket}:${s.otp6}`;
    if (!byOtp.has(key)) byOtp.set(key, []);
    byOtp.get(key).push(s);
  }

  let bestGroup = [];
  for (const grp of byOtp.values()) {
    if (grp.length > bestGroup.length) bestGroup = grp;
  }

  const requiredSync = normPurpose === 'enroll' ? 3 : 2;
  if (bestGroup.length < requiredSync) {
    const slotDiag = slots
      .map((s) => `Slot #${s?.slot ?? '?'}: ${s?.ok ? `OTP ${s.otp6} (b=${s.bucket})` : s?.error || 'offline'}`)
      .join(' | ');
    throw new Error(
      normPurpose === 'enroll'
        ? `Registration requires all 3/3 SuperOracles online with identical OTP (got ${bestGroup.length}/3 in sync — ${slotDiag})`
        : `Recovery requires at least 2/3 SuperOracles in sync on OTP (got ${bestGroup.length}/3 — ${slotDiag})`
    );
  }

  const canonical = bestGroup[0];
  return {
    ...resp,
    bucket: canonical.bucket,
    otp6: canonical.otp6,
    gestures: canonical.gestures || resp.gestures,
    extractSeconds: canonical.extractSeconds || resp.extractSeconds,
    clipDurationSeconds: canonical.clipDurationSeconds || resp.clipDurationSeconds,
    syncedOracleCount: bestGroup.length,
    chainUuid: chainInfo.chainUuid,
    ephemPkHex: effEphemHex,
    ...(sessionKp ? { ephemPrivHex: sessionKp.ephemPrivHex, ephemPub64Bytes: sessionKp.ephemPub64Bytes } : {}),
  };
}

export async function uploadBioVideoInChunks(rpcUrl, videoBytesInput, { onProgress = null } = {}) {
  const videoBytes =
    videoBytesInput instanceof Uint8Array ? videoBytesInput : new Uint8Array(videoBytesInput);
  if (videoBytes.length < 512) {
    throw new Error('Recorded video clip is empty or too short.');
  }
  const uploadId = `bio_${Date.now().toString(36)}_${bytesToHex(randomBytes(8), false)}`;
  const totalChunks = Math.max(1, Math.ceil(videoBytes.length / BIO_VIDEO_CHUNK_BYTES));

  for (let i = 0; i < totalChunks; i++) {
    const start = i * BIO_VIDEO_CHUNK_BYTES;
    const end = Math.min(videoBytes.length, start + BIO_VIDEO_CHUNK_BYTES);
    const slice = videoBytes.subarray(start, end);
    const dataBase64 = bytesToBase64Standard(slice);
    await slxNodeRpc(rpcUrl, 'slx_bioUploadChunk', [
      {
        uploadId,
        chunkIndex: i,
        totalChunks,
        dataBase64,
      },
    ]);
    if (typeof onProgress === 'function') {
      try {
        onProgress({
          phase: 'upload',
          chunkIndex: i + 1,
          totalChunks,
          pct: Math.round(((i + 1) / totalChunks) * 70),
        });
      } catch (_) {}
    }
  }
  return { uploadId, totalChunks, totalBytes: videoBytes.length };
}

export async function enrollBioSelfieAcrossOracles({
  rpcUrl,
  identityAddr,
  masterPrivateKeyHex,
  challengeResp,
  videoBytes,
  handleHint = '',
  nicknameHint = '',
  onProgress = null,
}) {
  const split = splitMasterKey2of3(masterPrivateKeyHex);
  const slotEnvelopes = [];
  for (const sh of split.shares) {
    const slotMeta = (challengeResp.slots || []).find(
      (s) => s && s.ok && Number(s.slot) === sh.slot
    );
    if (!slotMeta?.oraclePubKey64Hex) continue;
    const { envelopeBytes, envelopeHex } = await encryptEnrollmentShareForOracle({
      share65Bytes: sh.share65,
      oraclePub64Hex: slotMeta.oraclePubKey64Hex,
      identityAddr,
      slotIdx: sh.slot,
    });
    const authDigest = computeBioEnrollAuthDigest({
      chainUuid: challengeResp.chainUuid,
      identityAddr,
      slotIdx: sh.slot,
      encryptedShareBytes: envelopeBytes,
      bucket: challengeResp.bucket,
    });
    const { sig65 } = signSecp256k1(masterPrivateKeyHex, authDigest);
    slotEnvelopes.push({
      slot: sh.slot,
      encryptedShareHex: envelopeHex,
      masterSig65Hex: bytesToHex(sig65, true),
    });
  }
  if (slotEnvelopes.length < 3) {
    throw new Error(
      `Video Selfie registration requires all 3/3 SuperOracle biometric nodes online with synchronized OTP (found ${slotEnvelopes.length}/3).`
    );
  }

  const { uploadId } = await uploadBioVideoInChunks(rpcUrl, videoBytes, { onProgress });
  onProgress?.({ phase: 'verify', pct: 82 });

  const submitResp = await slxNodeRpc(rpcUrl, 'slx_bioSubmit', [
    {
      mode: 'enroll',
      uploadId,
      identityAddr,
      chainUuid: challengeResp.chainUuid,
      ephemPkHex: challengeResp.ephemPkHex,
      bucket: challengeResp.bucket,
      handleHint: String(handleHint || '').trim(),
      nicknameHint: String(nicknameHint || '').trim(),
      slotEnvelopes,
    },
  ]);

  if (Number(submitResp?.passedCount || 0) < 3) {
    const errs = (submitResp?.slotResults || [])
      .filter((r) => !r?.ok && r?.error)
      .map((r) => `Slot #${r.slot ?? '?'}: ${r.error}`)
      .join(' | ');
    throw new Error(
      errs ||
        `Video Selfie registration requires 3/3 Oracles to verify and store shares (passed ${submitResp?.passedCount || 0}/3) — retry so full 2-of-3 fault tolerance is guaranteed.`
    );
  }
  onProgress?.({ phase: 'done', pct: 100 });
  return submitResp;
}

export async function recoverMasterKeyViaBioSelfie({
  rpcUrl,
  identityAddr = '',
  ephemPrivHex,
  challengeResp,
  videoBytes,
  onProgress = null,
}) {
  const cleanQuery = String(identityAddr || '').trim();
  const isDirectHex = /^0x[0-9a-f]{40}$/i.test(cleanQuery) && !/^0x0{40}$/i.test(cleanQuery);

  const { uploadId } = await uploadBioVideoInChunks(rpcUrl, videoBytes, { onProgress });
  onProgress?.({ phase: 'verify', pct: 82 });

  const submitResp = await slxNodeRpc(rpcUrl, 'slx_bioSubmit', [
    {
      mode: 'recover',
      uploadId,
      identityAddr: cleanQuery,
      chainUuid: challengeResp.chainUuid,
      ephemPkHex: challengeResp.ephemPkHex,
      bucket: challengeResp.bucket,
    },
  ]);

  // Group verified E2EE shares by `matchedIdentityAddr` so `>= 2` of `3` Oracles MUST agree
  // on the exact same 20-byte Identity contract during `1:N` HNSW or `@handle` recovery!
  const byIdentity = new Map();
  const errors = [];

  for (const res of submitResp?.slotResults || []) {
    if (!res?.ok || !res?.encryptedShareHex || !res?.oracleSig65Hex) {
      if (res?.error) errors.push(`Slot #${res.slot ?? '?'}: ${res.error}`);
      continue;
    }
    const candAddr = String(
      res.matchedIdentityAddr || (isDirectHex ? cleanQuery : '')
    )
      .trim()
      .toLowerCase();
    if (!/^0x[0-9a-f]{40}$/.test(candAddr) || /^0x0{40}$/.test(candAddr)) {
      errors.push(`Slot #${res.slot ?? '?'}: missing valid matchedIdentityAddr`);
      continue;
    }
    try {
      const share65 = await verifyAndDecryptRecoveredOracleShare({
        slotIdx: Number(res.slot),
        identityAddr: candAddr,
        ephemPrivHex,
        oraclePub64Hex: res.oraclePubKey64Hex,
        oracleAddress: res.oracleAddress,
        encryptedShareHex: res.encryptedShareHex,
        oracleSig65Hex: res.oracleSig65Hex,
      });
      let bucket = byIdentity.get(candAddr);
      if (!bucket) {
        bucket = {
          shares: [],
          handle: '',
          nickname: '',
          lookupMode: '',
          otherMatched: new Set(),
        };
        byIdentity.set(candAddr, bucket);
      }
      bucket.shares.push(share65);
      if (!bucket.handle && res.matchedHandle) bucket.handle = String(res.matchedHandle);
      if (!bucket.nickname && res.matchedNickname) bucket.nickname = String(res.matchedNickname);
      if (!bucket.lookupMode && res.lookupMode) bucket.lookupMode = String(res.lookupMode);
      if (Array.isArray(res.otherMatchedIdentities)) {
        for (const o of res.otherMatchedIdentities) {
          if (o) bucket.otherMatched.add(String(o).toLowerCase());
        }
      }
    } catch (e) {
      errors.push(e?.message || String(e));
    }
  }

  let bestAddr = '';
  let bestBucket = null;
  for (const [addr, b] of byIdentity.entries()) {
    if (!bestBucket || b.shares.length > bestBucket.shares.length) {
      bestAddr = addr;
      bestBucket = b;
    }
  }

  if (!bestBucket || bestBucket.shares.length < 2) {
    if (byIdentity.size >= 2) {
      throw new Error(
        `SuperOracle 1:N match disagreement across slots (${[...byIdentity.keys()].join(' vs ')}) — enter your @handle or 0x… address directly.`
      );
    }
    throw new Error(
      errors.join(' | ') ||
        `Biometric verification passed on ${bestBucket?.shares.length || 0}/3 Oracles (need >= 2).`
    );
  }

  const reconstructed = reconstructMasterKeyFromShares(bestBucket.shares);
  onProgress?.({ phase: 'done', pct: 100 });
  return {
    ...reconstructed,
    matchedIdentityAddr: bestAddr,
    matchedHandle: bestBucket.handle,
    matchedNickname: bestBucket.nickname,
    lookupMode: bestBucket.lookupMode || (isDirectHex ? 'direct_addr' : cleanQuery ? 'handle_index' : 'hnsw_1_to_n'),
    otherMatchedIdentities: [...bestBucket.otherMatched],
    passedCount: bestBucket.shares.length,
    slotResults: submitResp.slotResults,
  };
}

// ============================================================================
// 4. Crisp 1..=5 Finger SVG Hand Gesture Icons & >= 1.65s Cue Scheduler
// ============================================================================

export const GESTURE_LABELS = Object.freeze({
  1: '1 Finger (Index Up)',
  2: '2 Fingers (Peace / V)',
  3: '3 Fingers Up',
  4: '4 Fingers (Thumb Tucked)',
  5: '5 Fingers (Open Hand)',
});

/**
 * Renders a crisp, unmistakable vector hand-gesture icon (`1..=5` extended fingers)
 * matching the MediaPipe 21-keypoint finger rules (thumb folded across palm for `1..=4`,
 * thumb open wide for `5`).
 */
export function renderHandGestureSvg(fingerCount, { size = 76, active = true } = {}) {
  const n = Math.max(1, Math.min(5, Number(fingerCount) || 1));
  const stroke = active ? '#6ee7b7' : '#94a3b8';
  const fillExtended = active ? 'rgba(16,185,129,0.28)' : 'rgba(148,163,184,0.16)';
  const fillFolded = 'rgba(15,23,42,0.85)';
  const palmFill = active ? 'rgba(6,78,59,0.55)' : 'rgba(30,41,59,0.65)';

  // Extended flags: [thumb, index, middle, ring, pinky]
  const ext = [n === 5, n >= 1, n >= 2, n >= 3, n >= 4];

  const fingerBar = (x, yExt, hExt, isUp) =>
    isUp
      ? `<rect x="${x}" y="${yExt}" width="12" height="${hExt}" rx="6" fill="${fillExtended}" stroke="${stroke}" stroke-width="2.4"/>`
      : `<rect x="${x}" y="44" width="12" height="16" rx="6" fill="${fillFolded}" stroke="#64748b" stroke-width="1.8"/>`;

  const thumbSvg = ext[0]
    ? `<path d="M24 68 L9 49 A6 6 0 0 1 18 41 L30 56 Z" fill="${fillExtended}" stroke="${stroke}" stroke-width="2.4" stroke-linejoin="round"/>`
    : `<path d="M25 63 Q40 56 50 62 A5 5 0 0 1 48 71 Q34 68 25 71 Z" fill="${fillFolded}" stroke="#94a3b8" stroke-width="2"/>`;

  return `
    <svg width="${size}" height="${size}" viewBox="0 0 96 96" fill="none" xmlns="http://www.w3.org/2000/svg" aria-label="${n} Finger Gesture">
      <rect x="24" y="48" width="52" height="36" rx="14" fill="${palmFill}" stroke="${stroke}" stroke-width="2.4"/>
      ${fingerBar(26, 16, 36, ext[1])}
      ${fingerBar(40, 11, 41, ext[2])}
      ${fingerBar(54, 15, 37, ext[3])}
      ${fingerBar(68, 23, 29, ext[4])}
      ${thumbSvg}
      <circle cx="78" cy="18" r="12" fill="#0f172a" stroke="${stroke}" stroke-width="2"/>
      <text x="78" y="22.5" text-anchor="middle" fill="#fde68a" font-family="monospace" font-size="14" font-weight="800">${n}</text>
    </svg>
  `.trim();
}

/**
 * Computes the active hand-gesture cue state at `elapsedSec` from recording start,
 * guaranteeing that each gesture icon is displayed AT LEAST `1.65s` (`> 1.0s`) BEFORE
 * its extraction timestamp `d_k` (`d1 in {2,3}s`, `d2 in {5,6}s`, `d3 in {8,9}s`).
 */
export function computeGestureCueState(elapsedSec, challengeResp) {
  const gestures = challengeResp?.gestures || [2, 5, 3];
  const secs = challengeResp?.extractSeconds || [2, 5, 8];
  const totalDuration = Number(challengeResp?.clipDurationSeconds || secs[2] + 1);
  const t = Math.max(0, Number(elapsedSec) || 0);

  let stepIdx = 2;
  if (t <= secs[0] + 0.30) {
    stepIdx = 0;
  } else if (t <= secs[1] + 0.30) {
    stepIdx = 1;
  } else {
    stepIdx = 2;
  }

  const targetSec = Number(secs[stepIdx]);
  const fingerCount = Number(gestures[stepIdx]);
  const deltaSec = targetSec - t;
  const capturingNow = Math.abs(deltaSec) <= 0.28;
  const completedAll = t > secs[2] + 0.35;

  return {
    stepIdx, // 0, 1, or 2
    stepNumber: stepIdx + 1,
    fingerCount,
    gestureLabel: GESTURE_LABELS[fingerCount] || `${fingerCount} Finger(s)`,
    targetSec,
    secondsUntilCapture: Math.max(0, deltaSec),
    capturingNow,
    completedAll,
    totalDuration,
    overallPct: Math.min(100, Math.round((t / totalDuration) * 100)),
  };
}
