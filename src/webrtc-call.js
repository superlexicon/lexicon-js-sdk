/**
 * @superlexicon/sdk/webrtc
 *
 * Serverless WebRTC Voice, Video & Mesh Conference Client for `webrtc_signal.wasm` (HPS #28):
 *  - Deterministic `secp256k1` signaling key derivation & compressed point decompression (`parity`, `pubX`)
 *  - Gzip + `secp256k1` ECDH authenticated SDP/ICE envelope encryption (`sealRtcSignalEnvelope` / `openRtcSignalEnvelope`)
 *  - Zero-CA DTLS-SRTP `a=fingerprint:sha-256` extraction & on-chain `Identity` verification
 *  - Full ABI calldata builders & binary slice decoders for `webrtc_signal.wasm`
 *  - High-level `WebRtcSignalClient`, `SlxWebRtcPeerSession`, synthetic media fallback, ringtone synthesizer,
 *    and 1-click in-browser P2P loopback verifier.
 */

import {
  SECP256K1_P,
  hexToBytes,
  bytesToHex,
  utf8ToBytes,
  bytesToUtf8,
  concatBytes,
  keccak256Bytes,
  keccak256Hex,
  selectorHex,
  eventTopic,
  deriveKeypairInfo,
  signOrderedLexiconTx,
} from './crypto.js';
import {
  ZERO_ADDR,
  ZERO_BYTES32,
  encodeAbi,
  readU16BE,
  readU32BE,
  readU64BE,
  decodeUintWord,
  decodeAbiBytesHex,
} from './abi.js';
import {
  wrapSecretForRecipientSecp,
  unwrapSecretWithPrivKey,
} from './confidential.js';
import {
  getDefaultNodeWsUrl,
  SlxHfsCache,
  slxNodeRpc,
} from './rpc.js';
import { slxWaitForReceipt } from './events.js';
import { fetchRegisteredHfsByType } from './identity.js';

export const WEBRTC_SIGNAL_CODE_HASH =
  '0x6883e5a1c75848f8d08717076d90fcf812ac280b6a2fd8d909aed95a2463100b';

export const WEBRTC_SIGNAL_V3_CODE_HASH =
  '0x4cfd7382fd610d26c4b9c636dcff19bd0a6b2f97dde104c326d306458320082f';

export const DEFAULT_SUBNET1_WEBRTC_HUB =
  '0xe7f1725e7734ce288f8367e1bb143e90bb3f0512';

export const RTC_AVAILABILITY = {
  OFFLINE: 0,
  ONLINE: 1,
  BUSY: 2,
  DND: 3,
};

export const RTC_AVAILABILITY_LABELS = {
  0: 'Offline',
  1: 'Online',
  2: 'In Call / Busy',
  3: 'Do Not Disturb',
};

export const RTC_MEDIA_KIND = {
  VOICE: 1,
  VIDEO: 2,
  SCREEN: 3,
};

export const RTC_MEDIA_LABELS = {
  1: 'Voice Call',
  2: 'HD Video Call',
  3: 'Screen Share',
};

export const RTC_CALL_STATUS = {
  RINGING: 1,
  ACTIVE: 2,
  DECLINED: 3,
  CANCELED: 4,
  ENDED: 5,
};

export const RTC_CALL_STATUS_LABELS = {
  1: 'Ringing',
  2: 'Connected (P2P)',
  3: 'Declined',
  4: 'Canceled',
  5: 'Ended',
};

export const RTC_ROOM_SIGNAL_TYPE = {
  OFFER: 1,
  ANSWER: 2,
  ICE_BATCH: 3,
  OFFER_WITH_ICE: 4,
  ANSWER_WITH_ICE: 5,
};

export const RTC_CHANNEL_KIND = {
  VOICE: 1,
  VIDEO: 2,
  GUILD_LOUNGE: 3,
};

export const RTC_CHANNEL_KIND_LABELS = {
  1: '🔊 Voice Lounge',
  2: '📹 Video & Screen',
  3: '🏛️ Guild Lounge',
};

export const RTC_CHANNEL_MEDIA_FLAGS = {
  MIC_MUTED: 1,
  DEAFENED: 2,
  VIDEO_ON: 4,
  SCREEN_ON: 8,
};

export const RTC_BROADCAST_STATUS = {
  LIVE: 1,
  ENDED: 2,
};

export const RTC_BROADCAST_ROLE = {
  VIEWER: 0,
  HOST: 1,
  SPEAKER: 2,
  HAND_RAISED: 3,
};

export const RTC_BROADCAST_ROLE_LABELS = {
  0: '👀 Viewer',
  1: '📡 Host',
  2: '🎤 Stage Speaker',
  3: '✋ Hand Raised',
};

export const DEFAULT_RTC_ICE_SERVERS = [
  { urls: ['stun:stun.cloudflare.com:3478'] },
  { urls: ['stun:stun.l.google.com:19302', 'stun:stun1.l.google.com:19302'] },
  { urls: ['stun:global.stun.twilio.com:3478'] },
];

/**
 * Builds an `RTCIceServer[]` list merging default fast STUN servers with an optional custom
 * TURN/STUN string (`turn:user:pass@host:3478`, `turns:user:pass@host:443?transport=tcp`,
 * `stun:host:3478`, or JSON `[{ urls, username, credential }]`).
 */
export function buildRtcIceServers(customIceSpec = '') {
  const raw = String(customIceSpec || '').trim();
  if (!raw) return DEFAULT_RTC_ICE_SERVERS;

  if (raw.startsWith('[') || raw.startsWith('{')) {
    try {
      const parsed = JSON.parse(raw);
      const list = Array.isArray(parsed) ? parsed : [parsed];
      return [...list.filter((x) => x && x.urls), ...DEFAULT_RTC_ICE_SERVERS];
    } catch {
      // fall through to line parser
    }
  }

  const customServers = [];
  for (const token of raw.split(/[\n,;]+/).map((s) => s.trim()).filter(Boolean)) {
    const credMatch = token.match(/^(turns?):([^:@\s]+):([^@\s]+)@([^\s]+)$/i);
    if (credMatch) {
      customServers.push({
        urls: `${credMatch[1].toLowerCase()}:${credMatch[4]}`,
        username: decodeURIComponent(credMatch[2]),
        credential: decodeURIComponent(credMatch[3]),
      });
    } else if (/^(turns?|stuns?):/i.test(token)) {
      customServers.push({ urls: token });
    }
  }
  return customServers.length > 0
    ? [...customServers, ...DEFAULT_RTC_ICE_SERVERS]
    : DEFAULT_RTC_ICE_SERVERS;
}

export const WEBRTC_EVENT_TOPICS = {
  WebRtcHubInitialized: eventTopic('WebRtcHubInitialized(address)'),
  RtcProfileUpdated: eventTopic('RtcProfileUpdated(address,uint64,bytes32)'),
  CallRinging: eventTopic('CallRinging(uint64,address,address,uint64)'),
  CallAnswered: eventTopic('CallAnswered(uint64,address,address)'),
  CallIceUpdated: eventTopic('CallIceUpdated(uint64,address,uint64)'),
  CallMediaUpdated: eventTopic('CallMediaUpdated(uint64,address,uint64,uint64,uint64)'),
  CallEnded: eventTopic('CallEnded(uint64,address,uint64,uint64)'),
  RoomCreated: eventTopic('RoomCreated(uint64,address,uint64)'),
  RoomPeerJoined: eventTopic('RoomPeerJoined(uint64,address,uint64)'),
  RoomPeerLeft: eventTopic('RoomPeerLeft(uint64,address,uint64)'),
  RoomSignalPosted: eventTopic('RoomSignalPosted(uint64,address,address)'),
  ChannelCreated: eventTopic('ChannelCreated(uint64,address,address,uint64)'),
  ChannelPeerUpdated: eventTopic('ChannelPeerUpdated(uint64,address,uint64,uint64)'),
  ChannelSignalPosted: eventTopic('ChannelSignalPosted(uint64,address,address)'),
  BroadcastStarted: eventTopic('BroadcastStarted(uint64,address,address,uint64)'),
  BroadcastViewerUpdated: eventTopic('BroadcastViewerUpdated(uint64,address,address,uint64)'),
  BroadcastRoleUpdated: eventTopic('BroadcastRoleUpdated(uint64,address,uint64)'),
  BroadcastEnded: eventTopic('BroadcastEnded(uint64,address)'),
  BroadcastSignalPosted: eventTopic('BroadcastSignalPosted(uint64,address,address)'),
};

const ENVELOPE_TAG_RAW_UTF8 = 0x00;
const ENVELOPE_TAG_GZIP_PLAIN = 0x01;
const ENVELOPE_TAG_GZIP_ECDH = 0x02;
const ENVELOPE_TAG_RAW_ECDH = 0x03;
const RTC_WRAP_CONTEXT = 'SLX_WEBRTC_SIG_V1';

const PEER_REC_HDR = 70;
const CALL_META_LEN = 148;
const ROOM_HDR_LEN = 50;
const ROOM_PEER_ENTRY_LEN = 60;
const CHANNEL_HDR_LEN = 76;
const CHANNEL_PEER_LEN = 62;
const BCAST_HDR_LEN = 76;
const BCAST_NODE_LEN = 88;
const PINNED_SIGNAL_HDR_LEN = 51;

// ============================================================================
// 1. secp256k1 Signaling Key Derivation & Compressed Point Decompression
// ============================================================================

function modPow(base, exp, modVal) {
  let result = 1n;
  let b = ((base % modVal) + modVal) % modVal;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % modVal;
    b = (b * b) % modVal;
    e >>= 1n;
  }
  return result;
}

/**
 * Decompresses `(parity: 2|3, pubXHex: bytes32)` on `secp256k1` into a 64-byte `X || Y` Uint8Array.
 * Returns `null` if `pubXHex` is zero or invalid.
 */
export function decompressSecp256k1PubKey64(parity, pubXHex) {
  if (!pubXHex || pubXHex === ZERO_BYTES32) return null;
  try {
    const xBytes = pubXHex instanceof Uint8Array ? pubXHex : hexToBytes(pubXHex);
    if (xBytes.length !== 32) return null;
    let isZero = true;
    for (let i = 0; i < 32; i++) {
      if (xBytes[i] !== 0) {
        isZero = false;
        break;
      }
    }
    if (isZero) return null;

    const x = BigInt(bytesToHex(xBytes, true));
    if (x <= 0n || x >= SECP256K1_P) return null;
    const rhs = (modPow(x, 3n, SECP256K1_P) + 7n) % SECP256K1_P;
    let y = modPow(rhs, (SECP256K1_P + 1n) / 4n, SECP256K1_P);
    if ((y * y) % SECP256K1_P !== rhs) return null;

    const wantOdd = (Number(parity) & 1) === 1;
    const isOdd = (y & 1n) === 1n;
    if (wantOdd !== isOdd) {
      y = SECP256K1_P - y;
    }
    const yBytes = hexToBytes('0x' + y.toString(16).padStart(64, '0'));
    return concatBytes(xBytes, yBytes);
  } catch {
    return null;
  }
}

/**
 * Decompresses a 33-byte compressed hex key (`0x02...` or `0x03...`) into 64-byte `X || Y`.
 */
export function decompressSecp256k1Compressed33(compressedHex) {
  if (!compressedHex) return null;
  try {
    const raw = compressedHex instanceof Uint8Array ? compressedHex : hexToBytes(compressedHex);
    if (raw.length === 64) return raw;
    if (raw.length === 65 && raw[0] === 0x04) return raw.slice(1, 65);
    if (raw.length !== 33 || (raw[0] !== 0x02 && raw[0] !== 0x03)) return null;
    return decompressSecp256k1PubKey64(raw[0], raw.slice(1, 33));
  } catch {
    return null;
  }
}

/**
 * Derives a dedicated domain-separated `secp256k1` signaling encryption keypair from a wallet's
 * master private key so ECDH call signaling never reuses the raw transaction-signing scalar.
 */
export function deriveRtcSignalingKeys(walletPrivateKeyHex, identityAddr = ZERO_ADDR) {
  const seed = keccak256Bytes(
    concatBytes(
      utf8ToBytes('SLX_RTC_SIGNAL_KEY_V1:'),
      hexToBytes(walletPrivateKeyHex),
      hexToBytes(String(identityAddr || ZERO_ADDR).toLowerCase())
    )
  );
  const signalPrivHex = bytesToHex(seed, true);
  const info = deriveKeypairInfo(signalPrivHex);
  const compBytes = hexToBytes(info.compressedPubKey);
  const parity = compBytes[0]; // 2 or 3
  const pubXHex = bytesToHex(compBytes.slice(1, 33), true);
  const uncompressedPub64 = hexToBytes(info.uncompressedPubKey).slice(1, 65);
  return {
    signalPrivHex,
    compressedPubKey: info.compressedPubKey,
    parity,
    pubXHex,
    uncompressedPub64,
  };
}

// ============================================================================
// 2. Zero-CA DTLS-SRTP Fingerprint Pinning & Gzip + ECDH Signal Envelopes
// ============================================================================

/**
 * Extracts the 32-byte `a=fingerprint:sha-256` digest from an SDP offer/answer as `0x` bytes32 hex.
 */
export function extractSdpSha256Fingerprint(sdp) {
  const text = String(sdp || '');
  const match = text.match(/a=fingerprint:sha-256\s+([0-9A-Fa-f:]{95})/i);
  if (!match) return ZERO_BYTES32;
  const cleanHex = match[1].replace(/:/g, '').toLowerCase();
  return cleanHex.length === 64 ? '0x' + cleanHex : ZERO_BYTES32;
}

/**
 * Verifies that a remote WebRTC SDP's DTLS-SRTP `sha-256` certificate fingerprint matches the
 * 32-byte fingerprint authenticated on-chain by the peer's `Identity` HFS.
 */
export function verifyRemoteSdpDtlsFingerprint(remoteSdp, expectedFpHex) {
  const extractedFp = extractSdpSha256Fingerprint(remoteSdp);
  const expectedFp = String(expectedFpHex || ZERO_BYTES32).toLowerCase();
  if (!expectedFp || expectedFp === ZERO_BYTES32) {
    return { verified: false, extractedFp, expectedFp, reason: 'Missing on-chain DTLS fingerprint' };
  }
  if (extractedFp === ZERO_BYTES32) {
    return { verified: false, extractedFp, expectedFp, reason: 'SDP missing sha-256 fingerprint' };
  }
  const verified = extractedFp === expectedFp;
  return {
    verified,
    extractedFp,
    expectedFp,
    reason: verified ? 'DTLS-SRTP certificate matches on-chain Identity HFS' : 'DTLS FINGERPRINT MISMATCH (MITM BLOCKED)',
  };
}

/**
 * Normalizes SDP line endings to strict RFC 8866 `\r\n` WITHOUT trimming intra-line spaces
 * (critical for Safari/iOS/Firefox `s= ` session-name lines and Chromium `a=msid-semantic: WMS `).
 */
export function normalizeSdp(sdp) {
  const raw = String(sdp || '');
  if (!raw) return '';
  const lines = raw
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
    .split('\n')
    .filter((l) => l.length > 0);
  return lines.join('\r\n') + '\r\n';
}

/**
 * Concurrently writes `inputBytes` into a WHATWG `CompressionStream` / `DecompressionStream` while
 * draining `readable` in parallel. Never `await writer.close()` before reading `readable` — doing so
 * deadlocks on payloads exceeding the TransformStream's internal readable highWaterMark (~1 chunk)!
 */
async function _transformStreamBytes(inputBytes, transformStream) {
  const writer = transformStream.writable.getWriter();
  const reader = transformStream.readable.getReader();
  const writeDone = (async () => {
    await writer.write(inputBytes);
    await writer.close();
  })();
  const chunks = [];
  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    if (value) chunks.push(value);
  }
  await writeDone;
  return concatBytes(...chunks);
}

async function gzipBytesIfSupported(rawBytes) {
  if (typeof globalThis.CompressionStream !== 'function') {
    return { bytes: rawBytes, gzipped: false };
  }
  try {
    const compressed = await _transformStreamBytes(
      rawBytes,
      new globalThis.CompressionStream('gzip')
    );
    return { bytes: compressed, gzipped: true };
  } catch {
    return { bytes: rawBytes, gzipped: false };
  }
}

async function gunzipBytesIfNeeded(compBytes) {
  if (typeof globalThis.DecompressionStream !== 'function') {
    throw new Error('Browser DecompressionStream("gzip") unavailable');
  }
  return _transformStreamBytes(compBytes, new globalThis.DecompressionStream('gzip'));
}

/**
 * Compresses a WebRTC signaling payload (`{ v, type, sdp, candidates, senderPub33, ts }`) with Gzip
 * and optionally encrypts it via `secp256k1` ECDH + Keccak-CTR + 16-byte MAC for `recipientPub64`.
 */
export async function sealRtcSignalEnvelope(
  payloadObj,
  { recipientPub64 = null, allowPlaintextBroadcast = false } = {}
) {
  const jsonStr = JSON.stringify(payloadObj);
  const rawUtf8 = utf8ToBytes(jsonStr);
  const { bytes: bodyBytes, gzipped } = await gzipBytesIfSupported(rawUtf8);

  let peer64 = null;
  if (recipientPub64) {
    peer64 =
      recipientPub64 instanceof Uint8Array && recipientPub64.length === 64
        ? recipientPub64
        : decompressSecp256k1Compressed33(recipientPub64);
  }

  let outBytes;
  let encrypted = false;
  if (peer64 && peer64.length === 64) {
    const wrapped = wrapSecretForRecipientSecp(bodyBytes, peer64, RTC_WRAP_CONTEXT);
    const tag = gzipped ? ENVELOPE_TAG_GZIP_ECDH : ENVELOPE_TAG_RAW_ECDH;
    outBytes = concatBytes(new Uint8Array([tag]), wrapped);
    encrypted = true;
  } else if (allowPlaintextBroadcast === true) {
    const tag = gzipped ? ENVELOPE_TAG_GZIP_PLAIN : ENVELOPE_TAG_RAW_UTF8;
    outBytes = concatBytes(new Uint8Array([tag]), bodyBytes);
  } else {
    throw new Error(
      'Refusing to seal unencrypted WebRTC SDP/ICE signaling envelope: recipientPub64 is required'
    );
  }

  return {
    bytes: outBytes,
    hex: bytesToHex(outBytes, true),
    rawJsonBytes: rawUtf8.length,
    wireBytes: outBytes.length,
    encrypted,
    gzipped,
  };
}

/**
 * Opens & authenticates a signaling envelope produced by `sealRtcSignalEnvelope`.
 */
export async function openRtcSignalEnvelope(
  envelopeInput,
  { signalPrivHex = null, allowPlaintextBroadcast = false } = {}
) {
  if (!envelopeInput) return null;
  const env = envelopeInput instanceof Uint8Array ? envelopeInput : hexToBytes(envelopeInput);
  if (!env.length) return null;

  const tag = env[0];
  const rest = env.subarray(1);

  if (tag === ENVELOPE_TAG_GZIP_ECDH || tag === ENVELOPE_TAG_RAW_ECDH) {
    if (!signalPrivHex) {
      return { payload: null, encrypted: true, locked: true, wireBytes: env.length };
    }
    const unwrapped = unwrapSecretWithPrivKey(rest, signalPrivHex, RTC_WRAP_CONTEXT);
    if (!unwrapped) {
      return { payload: null, encrypted: true, locked: true, wireBytes: env.length };
    }
    const utf8 = tag === ENVELOPE_TAG_GZIP_ECDH ? await gunzipBytesIfNeeded(unwrapped) : unwrapped;
    return {
      payload: JSON.parse(bytesToUtf8(utf8)),
      encrypted: true,
      locked: false,
      wireBytes: env.length,
    };
  }

  if (!allowPlaintextBroadcast) {
    return null;
  }

  if (tag === ENVELOPE_TAG_GZIP_PLAIN) {
    const utf8 = await gunzipBytesIfNeeded(rest);
    return {
      payload: JSON.parse(bytesToUtf8(utf8)),
      encrypted: false,
      locked: false,
      wireBytes: env.length,
    };
  }

  if (tag === ENVELOPE_TAG_RAW_UTF8) {
    return {
      payload: JSON.parse(bytesToUtf8(rest)),
      encrypted: false,
      locked: false,
      wireBytes: env.length,
    };
  }

  // Fallback raw JSON if untagged
  if (tag === 0x7b) {
    return {
      payload: JSON.parse(bytesToUtf8(env)),
      encrypted: false,
      locked: false,
      wireBytes: env.length,
    };
  }
  return null;
}

// ============================================================================
// 3. ABI Builders & Binary Decoders for `webrtc_signal.wasm`
// ============================================================================

export const WebRtcSignalAbi = {
  initialize(adminAddr) {
    return encodeAbi('initialize(address)', [['address', adminAddr]]);
  },
  abiVersion() {
    return selectorHex('abiVersion()');
  },
  getHubOverview() {
    return selectorHex('getHubOverview()');
  },
  registerRtcProfile(identity, secpPubX, parity, availability, displayLabel, stunHint = '') {
    return encodeAbi('registerRtcProfile(address,bytes32,uint64,uint64,string,string)', [
      ['address', identity],
      ['bytes32', secpPubX || ZERO_BYTES32],
      ['uint64', parity || 2],
      ['uint64', availability ?? RTC_AVAILABILITY.ONLINE],
      ['string', String(displayLabel || '').slice(0, 48)],
      ['string', String(stunHint || '').slice(0, 96)],
    ]);
  },
  heartbeatPresence(identity, availability) {
    return encodeAbi('heartbeatPresence(address,uint64)', [
      ['address', identity],
      ['uint64', availability ?? RTC_AVAILABILITY.ONLINE],
    ]);
  },
  getPeerProfile(identity) {
    return encodeAbi('getPeerProfile(address)', [['address', identity]]);
  },
  getDirectorySlice(start = 0, limit = 32) {
    return encodeAbi('getDirectorySlice(uint64,uint64)', [
      ['uint64', start],
      ['uint64', limit],
    ]);
  },
  placeCall(callerIdentity, calleeIdentity, mediaKind, callerDtlsFp, offerEnvelopeBytes) {
    return encodeAbi('placeCall(address,address,uint64,bytes32,bytes)', [
      ['address', callerIdentity],
      ['address', calleeIdentity],
      ['uint64', mediaKind || RTC_MEDIA_KIND.VIDEO],
      ['bytes32', callerDtlsFp],
      ['bytes', offerEnvelopeBytes],
    ]);
  },
  answerCall(callId, calleeIdentity, calleeDtlsFp, answerEnvelopeBytes) {
    return encodeAbi('answerCall(uint64,address,bytes32,bytes)', [
      ['uint64', callId],
      ['address', calleeIdentity],
      ['bytes32', calleeDtlsFp],
      ['bytes', answerEnvelopeBytes],
    ]);
  },
  appendIceBatch(callId, actorIdentity, iceEnvelopeBytes) {
    return encodeAbi('appendIceBatch(uint64,address,bytes)', [
      ['uint64', callId],
      ['address', actorIdentity],
      ['bytes', iceEnvelopeBytes],
    ]);
  },
  renegotiateMedia(callId, actorIdentity, mediaKind, isAnswer, sdpEnvelopeBytes) {
    return encodeAbi('renegotiateMedia(uint64,address,uint64,bool,bytes)', [
      ['uint64', callId],
      ['address', actorIdentity],
      ['uint64', mediaKind],
      ['bool', Boolean(isAnswer)],
      ['bytes', sdpEnvelopeBytes],
    ]);
  },
  endCall(callId, actorIdentity, reasonCode = 1) {
    return encodeAbi('endCall(uint64,address,uint64)', [
      ['uint64', callId],
      ['address', actorIdentity],
      ['uint64', reasonCode],
    ]);
  },
  getCallSession(callId) {
    return encodeAbi('getCallSession(uint64)', [['uint64', callId]]);
  },
  getRecentCallsForIdentity(identity) {
    return encodeAbi('getRecentCallsForIdentity(address)', [['address', identity]]);
  },
  createRoom(hostIdentity, title, mediaKind, e2eeRequired, hostDtlsFp) {
    return encodeAbi('createRoom(address,string,uint64,bool,bytes32)', [
      ['address', hostIdentity],
      ['string', String(title || '').slice(0, 64)],
      ['uint64', mediaKind || RTC_MEDIA_KIND.VIDEO],
      ['bool', Boolean(e2eeRequired)],
      ['bytes32', hostDtlsFp || ZERO_BYTES32],
    ]);
  },
  joinRoom(roomId, peerIdentity, dtlsFp) {
    return encodeAbi('joinRoom(uint64,address,bytes32)', [
      ['uint64', roomId],
      ['address', peerIdentity],
      ['bytes32', dtlsFp || ZERO_BYTES32],
    ]);
  },
  leaveRoom(roomId, peerIdentity) {
    return encodeAbi('leaveRoom(uint64,address)', [
      ['uint64', roomId],
      ['address', peerIdentity],
    ]);
  },
  postRoomSignal(roomId, fromIdentity, toIdentity, signalType, envelopeBytes) {
    return encodeAbi('postRoomSignal(uint64,address,address,uint64,bytes)', [
      ['uint64', roomId],
      ['address', fromIdentity],
      ['address', toIdentity],
      ['uint64', signalType],
      ['bytes', envelopeBytes],
    ]);
  },
  getRoomState(roomId) {
    return encodeAbi('getRoomState(uint64)', [['uint64', roomId]]);
  },
  getRoomsSlice(start = 0, limit = 24) {
    return encodeAbi('getRoomsSlice(uint64,uint64)', [
      ['uint64', start],
      ['uint64', limit],
    ]);
  },
  getPairSignal(roomId, fromIdentity, toIdentity) {
    return encodeAbi('getPairSignal(uint64,address,address)', [
      ['uint64', roomId],
      ['address', fromIdentity],
      ['address', toIdentity],
    ]);
  },
  // v2: Persistent Discord-style Voice/Video Channels
  createChannel(creatorIdentity, guildAddr, channelKind, name, topic = '') {
    return encodeAbi('createChannel(address,address,uint64,string,string)', [
      ['address', creatorIdentity],
      ['address', guildAddr || ZERO_ADDR],
      ['uint64', channelKind || RTC_CHANNEL_KIND.VOICE],
      ['string', String(name || '').slice(0, 48)],
      ['string', String(topic || '').slice(0, 80)],
    ]);
  },
  joinChannel(channelId, peerIdentity, dtlsFp, mediaFlags = 0) {
    return encodeAbi('joinChannel(uint64,address,bytes32,uint64)', [
      ['uint64', channelId],
      ['address', peerIdentity],
      ['bytes32', dtlsFp || ZERO_BYTES32],
      ['uint64', mediaFlags || 0],
    ]);
  },
  updateChannelMedia(channelId, peerIdentity, mediaFlags = 0) {
    return encodeAbi('updateChannelMedia(uint64,address,uint64)', [
      ['uint64', channelId],
      ['address', peerIdentity],
      ['uint64', mediaFlags || 0],
    ]);
  },
  leaveChannel(channelId, peerIdentity) {
    return encodeAbi('leaveChannel(uint64,address)', [
      ['uint64', channelId],
      ['address', peerIdentity],
    ]);
  },
  postChannelSignal(channelId, fromIdentity, toIdentity, signalType, senderDtlsFp, envelopeBytes) {
    return encodeAbi('postChannelSignal(uint64,address,address,uint64,bytes32,bytes)', [
      ['uint64', channelId],
      ['address', fromIdentity],
      ['address', toIdentity],
      ['uint64', signalType],
      ['bytes32', senderDtlsFp || ZERO_BYTES32],
      ['bytes', envelopeBytes],
    ]);
  },
  createOrJoinGuildChannel(
    actorIdentity,
    guildAddr,
    kind,
    name,
    topic,
    dtlsFp = ZERO_BYTES32,
    mediaFlags = 0,
    leaveChannelId = 0
  ) {
    return encodeAbi(
      'createOrJoinGuildChannel(address,address,uint64,string,string,bytes32,uint64,uint64)',
      [
        ['address', actorIdentity],
        ['address', guildAddr || ZERO_ADDR],
        ['uint64', kind || 2],
        ['string', String(name || '').slice(0, 32)],
        ['string', String(topic || '').slice(0, 64)],
        ['bytes32', dtlsFp || ZERO_BYTES32],
        ['uint64', mediaFlags || 0],
        ['uint64', leaveChannelId || 0],
      ]
    );
  },
  getChannelState(channelId) {
    return encodeAbi('getChannelState(uint64)', [['uint64', channelId]]);
  },
  getChannelsSlice(start = 0, limit = 32) {
    return encodeAbi('getChannelsSlice(uint64,uint64)', [
      ['uint64', start],
      ['uint64', limit],
    ]);
  },
  getChannelPairSignal(channelId, fromIdentity, toIdentity) {
    return encodeAbi('getChannelPairSignal(uint64,address,address)', [
      ['uint64', channelId],
      ['address', fromIdentity],
      ['address', toIdentity],
    ]);
  },
  // v2: Serverless K-ary P2P Fanout-Tree Live Broadcasts & Stage Channels
  createBroadcast(hostIdentity, guildAddr, mediaKind, fanoutK, hostDtlsFp, title) {
    return encodeAbi('createBroadcast(address,address,uint64,uint64,bytes32,string)', [
      ['address', hostIdentity],
      ['address', guildAddr || ZERO_ADDR],
      ['uint64', mediaKind || RTC_MEDIA_KIND.VIDEO],
      ['uint64', fanoutK || 4],
      ['bytes32', hostDtlsFp || ZERO_BYTES32],
      ['string', String(title || '').slice(0, 64)],
    ]);
  },
  joinBroadcast(streamId, viewerIdentity, viewerDtlsFp = ZERO_BYTES32) {
    return encodeAbi('joinBroadcast(uint64,address,bytes32)', [
      ['uint64', streamId],
      ['address', viewerIdentity],
      ['bytes32', viewerDtlsFp || ZERO_BYTES32],
    ]);
  },
  reparentViewer(streamId, viewerIdentity) {
    return encodeAbi('reparentViewer(uint64,address)', [
      ['uint64', streamId],
      ['address', viewerIdentity],
    ]);
  },
  leaveBroadcast(streamId, peerIdentity) {
    return encodeAbi('leaveBroadcast(uint64,address)', [
      ['uint64', streamId],
      ['address', peerIdentity],
    ]);
  },
  endBroadcast(streamId, hostIdentity) {
    return encodeAbi('endBroadcast(uint64,address)', [
      ['uint64', streamId],
      ['address', hostIdentity],
    ]);
  },
  setHandRaised(streamId, viewerIdentity, raised) {
    return encodeAbi('setHandRaised(uint64,address,bool)', [
      ['uint64', streamId],
      ['address', viewerIdentity],
      ['bool', Boolean(raised)],
    ]);
  },
  setStageRole(streamId, hostIdentity, targetIdentity, role) {
    return encodeAbi('setStageRole(uint64,address,address,uint64)', [
      ['uint64', streamId],
      ['address', hostIdentity],
      ['address', targetIdentity],
      ['uint64', role],
    ]);
  },
  postBroadcastSignal(streamId, fromIdentity, toIdentity, signalType, senderDtlsFp, envelopeBytes) {
    return encodeAbi('postBroadcastSignal(uint64,address,address,uint64,bytes32,bytes)', [
      ['uint64', streamId],
      ['address', fromIdentity],
      ['address', toIdentity],
      ['uint64', signalType],
      ['bytes32', senderDtlsFp || ZERO_BYTES32],
      ['bytes', envelopeBytes],
    ]);
  },
  getBroadcastState(streamId) {
    return encodeAbi('getBroadcastState(uint64)', [['uint64', streamId]]);
  },
  getBroadcastsSlice(start = 0, limit = 24) {
    return encodeAbi('getBroadcastsSlice(uint64,uint64)', [
      ['uint64', start],
      ['uint64', limit],
    ]);
  },
  getBroadcastPairSignal(streamId, fromIdentity, toIdentity) {
    return encodeAbi('getBroadcastPairSignal(uint64,address,address)', [
      ['uint64', streamId],
      ['address', fromIdentity],
      ['address', toIdentity],
    ]);
  },
};

export function decodeHubOverviewHex(retHex) {
  const b = decodeAbiBytesHex(retHex);
  if (!b || b.length < 48) {
    return {
      abiVersion: 2,
      totalProfiles: 0,
      totalCalls: 0,
      totalRooms: 0,
      currentBlock: 0,
      maxRoomPeers: 6,
      totalChannels: 0,
      totalBroadcasts: 0,
    };
  }
  return {
    abiVersion: Number(readU64BE(b, 0)),
    totalProfiles: Number(readU64BE(b, 8)),
    totalCalls: Number(readU64BE(b, 16)),
    totalRooms: Number(readU64BE(b, 24)),
    currentBlock: Number(readU64BE(b, 32)),
    maxRoomPeers: Number(readU64BE(b, 40)),
    totalChannels: b.length >= 56 ? Number(readU64BE(b, 48)) : 0,
    totalBroadcasts: b.length >= 64 ? Number(readU64BE(b, 56)) : 0,
  };
}

export function decodePeerProfileBytes(b, offset = 0) {
  if (!b || offset + PEER_REC_HDR > b.length) return null;
  const identity = bytesToHex(b.subarray(offset, offset + 20), true).toLowerCase();
  const secpPubX = bytesToHex(b.subarray(offset + 20, offset + 52), true).toLowerCase();
  const parity = b[offset + 52];
  const availability = b[offset + 53];
  const updatedBlock = Number(readU64BE(b, offset + 54));
  const totalCalls = readU32BE(b, offset + 62);
  const labelLen = readU16BE(b, offset + 66);
  const hintLen = readU16BE(b, offset + 68);
  const nextOffset = offset + PEER_REC_HDR + labelLen + hintLen;
  if (nextOffset > b.length) return null;

  const displayLabel = bytesToUtf8(b.subarray(offset + PEER_REC_HDR, offset + PEER_REC_HDR + labelLen));
  const stunHint = bytesToUtf8(
    b.subarray(offset + PEER_REC_HDR + labelLen, nextOffset)
  );
  const pub64 = decompressSecp256k1PubKey64(parity, secpPubX);
  const compressedPub33 =
    secpPubX !== ZERO_BYTES32
      ? '0x' + (parity === 3 ? '03' : '02') + secpPubX.slice(2)
      : null;

  return {
    record: {
      identity,
      secpPubX,
      parity,
      compressedPub33,
      pub64,
      hasE2eeKey: Boolean(pub64),
      availability,
      availabilityLabel: RTC_AVAILABILITY_LABELS[availability] || 'Offline',
      updatedBlock,
      totalCalls,
      displayLabel,
      stunHint,
    },
    nextOffset,
  };
}

export function decodePeerProfileHex(retHex) {
  const b = decodeAbiBytesHex(retHex);
  if (!b || b.length < PEER_REC_HDR) return null;
  const parsed = decodePeerProfileBytes(b, 0);
  return parsed ? parsed.record : null;
}

export function decodeDirectorySliceHex(retHex) {
  const b = decodeAbiBytesHex(retHex);
  if (!b || b.length < 16) return { total: 0, profiles: [] };
  const total = Number(readU64BE(b, 0));
  const count = Number(readU64BE(b, 8));
  const profiles = [];
  let pos = 16;
  for (let i = 0; i < count && pos < b.length; i++) {
    const parsed = decodePeerProfileBytes(b, pos);
    if (!parsed) break;
    profiles.push(parsed.record);
    pos = parsed.nextOffset;
  }
  return { total, profiles };
}

export function decodeCallMetaBytes(b, offset = 0) {
  if (!b || offset + CALL_META_LEN > b.length) return null;
  const callId = Number(readU64BE(b, offset));
  const caller = bytesToHex(b.subarray(offset + 8, offset + 28), true).toLowerCase();
  const callee = bytesToHex(b.subarray(offset + 28, offset + 48), true).toLowerCase();
  const status = b[offset + 48];
  const mediaKind = b[offset + 49];
  const endReason = b[offset + 50];
  const renegSide = b[offset + 51];
  const callerIceCount = readU16BE(b, offset + 52);
  const calleeIceCount = readU16BE(b, offset + 54);
  const renegSeq = readU16BE(b, offset + 56);
  const callerDtlsFp = bytesToHex(b.subarray(offset + 60, offset + 92), true).toLowerCase();
  const calleeDtlsFp = bytesToHex(b.subarray(offset + 92, offset + 124), true).toLowerCase();
  const createdBlock = Number(readU64BE(b, offset + 124));
  const answeredBlock = Number(readU64BE(b, offset + 132));
  const updatedBlock = Number(readU64BE(b, offset + 140));

  return {
    callId,
    caller,
    callee,
    status,
    statusLabel: RTC_CALL_STATUS_LABELS[status] || `Status ${status}`,
    mediaKind,
    mediaLabel: RTC_MEDIA_LABELS[mediaKind] || 'Voice/Video',
    endReason,
    renegSide,
    callerIceCount,
    calleeIceCount,
    renegSeq,
    callerDtlsFp,
    calleeDtlsFp,
    createdBlock,
    answeredBlock,
    updatedBlock,
  };
}

export function decodeCallSessionHex(retHex) {
  const b = decodeAbiBytesHex(retHex);
  if (!b || b.length < CALL_META_LEN) return null;
  const meta = decodeCallMetaBytes(b, 0);
  if (!meta) return null;

  let pos = CALL_META_LEN;
  const readVarBlob = () => {
    if (pos + 2 > b.length) return new Uint8Array(0);
    const len = readU16BE(b, pos);
    pos += 2;
    const end = Math.min(b.length, pos + len);
    const slice = b.subarray(pos, end);
    pos = end;
    return slice;
  };

  const offerEnvelope = readVarBlob();
  const answerEnvelope = readVarBlob();
  const renegEnvelope = readVarBlob();
  const callerIceBatches = [];
  for (let i = 0; i < meta.callerIceCount; i++) {
    callerIceBatches.push(readVarBlob());
  }
  const calleeIceBatches = [];
  for (let i = 0; i < meta.calleeIceCount; i++) {
    calleeIceBatches.push(readVarBlob());
  }

  return {
    ...meta,
    offerEnvelope,
    answerEnvelope,
    renegEnvelope,
    callerIceBatches,
    calleeIceBatches,
  };
}

export function decodeRecentCallsHex(retHex) {
  const b = decodeAbiBytesHex(retHex);
  if (!b || b.length < 8) return [];
  const count = Number(readU64BE(b, 0));
  const calls = [];
  let pos = 8;
  for (let i = 0; i < count && pos + CALL_META_LEN <= b.length; i++) {
    const meta = decodeCallMetaBytes(b, pos);
    if (meta) calls.push(meta);
    pos += CALL_META_LEN;
  }
  return calls;
}

export function decodeRoomStateBytes(b, offset = 0) {
  if (!b || offset + ROOM_HDR_LEN > b.length) return null;
  const roomId = Number(readU64BE(b, offset));
  const host = bytesToHex(b.subarray(offset + 8, offset + 28), true).toLowerCase();
  const status = b[offset + 28];
  const mediaKind = b[offset + 29];
  const e2eeRequired = b[offset + 30] === 1;
  const peerCount = b[offset + 31];
  const createdBlock = Number(readU64BE(b, offset + 32));
  const updatedBlock = Number(readU64BE(b, offset + 40));
  const titleLen = readU16BE(b, offset + 48);

  const peersStart = offset + ROOM_HDR_LEN + titleLen;
  const nextOffset = peersStart + peerCount * ROOM_PEER_ENTRY_LEN;
  if (nextOffset > b.length) return null;

  const title = bytesToUtf8(b.subarray(offset + ROOM_HDR_LEN, peersStart));
  const peers = [];
  let p = peersStart;
  for (let i = 0; i < peerCount; i++) {
    peers.push({
      identity: bytesToHex(b.subarray(p, p + 20), true).toLowerCase(),
      dtlsFp: bytesToHex(b.subarray(p + 20, p + 52), true).toLowerCase(),
      joinedBlock: Number(readU64BE(b, p + 52)),
    });
    p += ROOM_PEER_ENTRY_LEN;
  }

  return {
    record: {
      roomId,
      host,
      status,
      isOpen: status === 1,
      mediaKind,
      mediaLabel: RTC_MEDIA_LABELS[mediaKind] || 'Video Mesh',
      e2eeRequired,
      peerCount,
      createdBlock,
      updatedBlock,
      title,
      peers,
    },
    nextOffset,
  };
}

export function decodeRoomStateHex(retHex) {
  const b = decodeAbiBytesHex(retHex);
  if (!b || b.length < ROOM_HDR_LEN) return null;
  const parsed = decodeRoomStateBytes(b, 0);
  return parsed ? parsed.record : null;
}

export function decodeRoomsSliceHex(retHex) {
  const b = decodeAbiBytesHex(retHex);
  if (!b || b.length < 16) return { total: 0, rooms: [] };
  const total = Number(readU64BE(b, 0));
  const count = Number(readU64BE(b, 8));
  const rooms = [];
  let pos = 16;
  for (let i = 0; i < count && pos < b.length; i++) {
    const parsed = decodeRoomStateBytes(b, pos);
    if (!parsed) break;
    rooms.push(parsed.record);
    pos = parsed.nextOffset;
  }
  return { total, rooms };
}

export function decodePairSignalHex(retHex) {
  const b = decodeAbiBytesHex(retHex);
  if (!b || b.length < 19) return null;
  const seq = Number(readU64BE(b, 0));
  const signalType = b[8];
  const updatedBlock = Number(readU64BE(b, 9));
  const envLen = readU16BE(b, 17);
  const envelope = b.subarray(19, Math.min(b.length, 19 + envLen));
  return { seq, signalType, updatedBlock, envelope };
}

export function decodePinnedPairSignalHex(retHex) {
  const b = decodeAbiBytesHex(retHex);
  if (!b || b.length < PINNED_SIGNAL_HDR_LEN) return null;
  const seq = Number(readU64BE(b, 0));
  const signalType = b[8];
  const updatedBlock = Number(readU64BE(b, 9));
  const senderDtlsFp = bytesToHex(b.subarray(17, 49), true).toLowerCase();
  const envLen = readU16BE(b, 49);
  const envelope = b.subarray(PINNED_SIGNAL_HDR_LEN, Math.min(b.length, PINNED_SIGNAL_HDR_LEN + envLen));
  return { seq, signalType, updatedBlock, senderDtlsFp, envelope };
}

export function decodeChannelStateBytes(b, offset = 0) {
  if (!b || offset + CHANNEL_HDR_LEN > b.length) return null;
  const channelId = Number(readU64BE(b, offset));
  const creator = bytesToHex(b.subarray(offset + 8, offset + 28), true).toLowerCase();
  const guildAddr = bytesToHex(b.subarray(offset + 28, offset + 48), true).toLowerCase();
  const status = b[offset + 48];
  const channelKind = b[offset + 49];
  const peerCount = b[offset + 50];
  const createdBlock = Number(readU64BE(b, offset + 52));
  const updatedBlock = Number(readU64BE(b, offset + 60));
  const nameLen = readU16BE(b, offset + 68);
  const topicLen = readU16BE(b, offset + 70);

  const nameStart = offset + CHANNEL_HDR_LEN;
  const topicStart = nameStart + nameLen;
  const peersStart = topicStart + topicLen;
  const nextOffset = peersStart + peerCount * CHANNEL_PEER_LEN;
  if (nextOffset > b.length) return null;

  const name = bytesToUtf8(b.subarray(nameStart, topicStart));
  const topic = bytesToUtf8(b.subarray(topicStart, peersStart));
  const peers = [];
  let p = peersStart;
  for (let i = 0; i < peerCount; i++) {
    const flags = b[p + 52];
    peers.push({
      identity: bytesToHex(b.subarray(p, p + 20), true).toLowerCase(),
      dtlsFp: bytesToHex(b.subarray(p + 20, p + 52), true).toLowerCase(),
      mediaFlags: flags,
      micMuted: (flags & RTC_CHANNEL_MEDIA_FLAGS.MIC_MUTED) !== 0,
      deafened: (flags & RTC_CHANNEL_MEDIA_FLAGS.DEAFENED) !== 0,
      videoOn: (flags & RTC_CHANNEL_MEDIA_FLAGS.VIDEO_ON) !== 0,
      screenOn: (flags & RTC_CHANNEL_MEDIA_FLAGS.SCREEN_ON) !== 0,
      joinedBlock: Number(readU64BE(b, p + 54)),
    });
    p += CHANNEL_PEER_LEN;
  }

  return {
    record: {
      channelId,
      creator,
      guildAddr,
      status,
      isOpen: status === 1,
      channelKind,
      kindLabel: RTC_CHANNEL_KIND_LABELS[channelKind] || '🔊 Channel',
      peerCount,
      createdBlock,
      updatedBlock,
      name,
      topic,
      peers,
    },
    nextOffset,
  };
}

export function decodeChannelStateHex(retHex) {
  const b = decodeAbiBytesHex(retHex);
  if (!b || b.length < CHANNEL_HDR_LEN) return null;
  const parsed = decodeChannelStateBytes(b, 0);
  return parsed ? parsed.record : null;
}

export function decodeChannelsSliceHex(retHex) {
  const b = decodeAbiBytesHex(retHex);
  if (!b || b.length < 16) return { total: 0, channels: [] };
  const total = Number(readU64BE(b, 0));
  const count = Number(readU64BE(b, 8));
  const channels = [];
  let pos = 16;
  for (let i = 0; i < count && pos < b.length; i++) {
    const parsed = decodeChannelStateBytes(b, pos);
    if (!parsed) break;
    channels.push(parsed.record);
    pos = parsed.nextOffset;
  }
  return { total, channels };
}

export function decodeBroadcastMetaBytes(b, offset = 0) {
  if (!b || offset + BCAST_HDR_LEN > b.length) return null;
  const streamId = Number(readU64BE(b, offset));
  const host = bytesToHex(b.subarray(offset + 8, offset + 28), true).toLowerCase();
  const guildAddr = bytesToHex(b.subarray(offset + 28, offset + 48), true).toLowerCase();
  const status = b[offset + 48];
  const mediaKind = b[offset + 49];
  const fanoutK = b[offset + 50];
  const activeCount = b[offset + 51];
  const totalSlots = readU16BE(b, offset + 52);
  const peakViewers = readU16BE(b, offset + 54);
  const createdBlock = Number(readU64BE(b, offset + 56));
  const updatedBlock = Number(readU64BE(b, offset + 64));
  const titleLen = readU16BE(b, offset + 72);
  const nextOffset = offset + BCAST_HDR_LEN + titleLen;
  if (nextOffset > b.length) return null;

  const title = bytesToUtf8(b.subarray(offset + BCAST_HDR_LEN, nextOffset));
  return {
    record: {
      streamId,
      host,
      guildAddr,
      status,
      isLive: status === RTC_BROADCAST_STATUS.LIVE,
      mediaKind,
      mediaLabel:
        mediaKind === RTC_MEDIA_KIND.VOICE
          ? '🎙️ Audio Stage'
          : mediaKind === RTC_MEDIA_KIND.SCREEN
            ? '🖥️ Screen Broadcast'
            : '📡 HD Live Stream',
      fanoutK,
      activeCount,
      viewerCount: Math.max(0, activeCount - 1),
      totalSlots,
      peakViewers,
      createdBlock,
      updatedBlock,
      title,
    },
    nextOffset,
  };
}

export function decodeBroadcastStateHex(retHex) {
  const b = decodeAbiBytesHex(retHex);
  if (!b || b.length < BCAST_HDR_LEN) return null;
  const metaParsed = decodeBroadcastMetaBytes(b, 0);
  if (!metaParsed) return null;
  let pos = metaParsed.nextOffset;
  if (pos + 2 > b.length) {
    return { ...metaParsed.record, nodes: [], maxDepth: 0 };
  }
  const nodeCount = readU16BE(b, pos);
  pos += 2;
  const nodes = [];
  let maxDepth = 0;
  for (let i = 0; i < nodeCount && pos + BCAST_NODE_LEN <= b.length; i++) {
    const slotIdx = readU16BE(b, pos);
    const parentSlot = readU16BE(b, pos + 2);
    const active = b[pos + 4] === 1;
    const role = b[pos + 5];
    const tierDepth = b[pos + 6];
    const activeChildren = b[pos + 7];
    const identity = bytesToHex(b.subarray(pos + 8, pos + 28), true).toLowerCase();
    const parentIdentity = bytesToHex(b.subarray(pos + 28, pos + 48), true).toLowerCase();
    const dtlsFp = bytesToHex(b.subarray(pos + 48, pos + 80), true).toLowerCase();
    const joinedBlock = Number(readU64BE(b, pos + 80));
    if (active && tierDepth > maxDepth) maxDepth = tierDepth;
    nodes.push({
      slotIdx,
      parentSlot: parentSlot === 0xffff ? null : parentSlot,
      active,
      role,
      roleLabel: RTC_BROADCAST_ROLE_LABELS[role] || '👀 Viewer',
      tierDepth,
      activeChildren,
      identity,
      parentIdentity,
      dtlsFp,
      joinedBlock,
    });
    pos += BCAST_NODE_LEN;
  }
  return {
    ...metaParsed.record,
    nodes,
    maxDepth,
  };
}

export function decodeBroadcastsSliceHex(retHex) {
  const b = decodeAbiBytesHex(retHex);
  if (!b || b.length < 16) return { total: 0, broadcasts: [] };
  const total = Number(readU64BE(b, 0));
  const count = Number(readU64BE(b, 8));
  const broadcasts = [];
  let pos = 16;
  for (let i = 0; i < count && pos < b.length; i++) {
    const parsed = decodeBroadcastMetaBytes(b, pos);
    if (!parsed) break;
    broadcasts.push(parsed.record);
    pos = parsed.nextOffset;
  }
  return { total, broadcasts };
}

// ============================================================================
// 4. High-Level `WebRtcSignalClient`
// ============================================================================

export class WebRtcSignalClient {
  constructor({ rpcUrl = getDefaultNodeWsUrl(), hubAddr = '' } = {}) {
    this.rpcUrl = rpcUrl;
    this.hubAddr = hubAddr ? String(hubAddr).toLowerCase() : '';
    this._txQueue = Promise.resolve();
  }

  setHubAddress(addr) {
    this.hubAddr = addr ? String(addr).toLowerCase() : '';
  }

  async resolveHubAddress({ forceRefresh = false } = {}) {
    if (this.hubAddr && !forceRefresh) return this.hubAddr;

    try {
      const { manifest } = await SlxHfsCache.hydrateWithManifest();
      // Prefer explicit v2+ manifest hub or newest active WEBRTC_SIGNAL instance in HfsRegistry
      if (manifest?.webrtcSignal?.contractAddr && Number(manifest.webrtcSignal.abiVersion || 0) >= 2) {
        this.hubAddr = String(manifest.webrtcSignal.contractAddr).toLowerCase();
        return this.hubAddr;
      }
      if (manifest?.hfsRegistry) {
        const list = await fetchRegisteredHfsByType({
          rpcUrl: this.rpcUrl,
          registryAddr: manifest.hfsRegistry,
          typeName: 'WEBRTC_SIGNAL',
        });
        const newestActive = [...list].reverse().find((it) => it.status === 1 && it.primaryAddr);
        if (newestActive?.primaryAddr) {
          this.hubAddr = newestActive.primaryAddr.toLowerCase();
          return this.hubAddr;
        }
      }
      if (manifest?.webrtcSignal?.contractAddr) {
        this.hubAddr = String(manifest.webrtcSignal.contractAddr).toLowerCase();
        return this.hubAddr;
      }
    } catch {
      // fall through to Subnet 1 default
    }

    this.hubAddr = DEFAULT_SUBNET1_WEBRTC_HUB;
    return this.hubAddr;
  }

  async _ethCall(dataHex) {
    const to = await this.resolveHubAddress();
    return slxNodeRpc(this.rpcUrl, 'eth_call', [{ to, data: dataHex }, 'latest']);
  }

  async _sendHubTx({ wallet, identityAddr, dataHex, gasLimit = 5_200_000n }) {
    const run = async () => {
      const to = await this.resolveHubAddress();
      const eoa = wallet.keypair.address;
      const priv = wallet.keypair.privateKey;
      const nonceHex = await slxNodeRpc(this.rpcUrl, 'eth_getTransactionCount', [eoa, 'latest']);
      const nonce = BigInt(nonceHex);
      const extraTargets = [to];
      if (identityAddr && identityAddr.toLowerCase() !== eoa.toLowerCase()) {
        extraTargets.push(identityAddr.toLowerCase());
      }
      const signed = signOrderedLexiconTx({
        privateKey: priv,
        nonce,
        to,
        data: dataHex,
        gasLimit: BigInt(gasLimit),
        extraTargets,
      });
      const txHash = await slxNodeRpc(this.rpcUrl, 'eth_sendRawTransaction', [signed.raw]);
      const receipt = await slxWaitForReceipt((m, p) => slxNodeRpc(this.rpcUrl, m, p), txHash, {
        timeoutMs: 45_000,
        fallbackPollMs: 750,
      });
      if (!receipt || receipt.status !== '0x1') {
        throw new Error(`WebRTC HFS transaction reverted (${String(txHash).slice(0, 10)}…)`);
      }
      return { txHash, receipt };
    };
    const next = this._txQueue.then(run, run);
    this._txQueue = next.catch(() => {});
    return next;
  }

  async getOverview() {
    const hex = await this._ethCall(WebRtcSignalAbi.getHubOverview());
    return decodeHubOverviewHex(hex);
  }

  async getPeerProfile(identityAddr) {
    const hex = await this._ethCall(WebRtcSignalAbi.getPeerProfile(identityAddr));
    return decodePeerProfileHex(hex);
  }

  async getDirectory(start = 0, limit = 32) {
    const hex = await this._ethCall(WebRtcSignalAbi.getDirectorySlice(start, limit));
    return decodeDirectorySliceHex(hex);
  }

  async getCallSession(callId) {
    const hex = await this._ethCall(WebRtcSignalAbi.getCallSession(callId));
    return decodeCallSessionHex(hex);
  }

  async getRecentCalls(identityAddr) {
    const hex = await this._ethCall(WebRtcSignalAbi.getRecentCallsForIdentity(identityAddr));
    return decodeRecentCallsHex(hex);
  }

  async getRooms(start = 0, limit = 24) {
    const hex = await this._ethCall(WebRtcSignalAbi.getRoomsSlice(start, limit));
    return decodeRoomsSliceHex(hex);
  }

  async getRoomState(roomId) {
    const hex = await this._ethCall(WebRtcSignalAbi.getRoomState(roomId));
    return decodeRoomStateHex(hex);
  }

  async getPairSignal(roomId, fromIdentity, toIdentity) {
    const hex = await this._ethCall(WebRtcSignalAbi.getPairSignal(roomId, fromIdentity, toIdentity));
    return decodePairSignalHex(hex);
  }

  async registerProfile({
    wallet,
    identityAddr,
    availability = RTC_AVAILABILITY.ONLINE,
    displayLabel = '',
    stunHint = 'LAN + Public STUN',
  }) {
    const sigKeys = deriveRtcSignalingKeys(wallet.keypair.privateKey, identityAddr);
    const cd = WebRtcSignalAbi.registerRtcProfile(
      identityAddr,
      sigKeys.pubXHex,
      sigKeys.parity,
      availability,
      displayLabel,
      stunHint
    );
    const res = await this._sendHubTx({ wallet, identityAddr, dataHex: cd });
    return { ...res, sigKeys };
  }

  async heartbeat({ wallet, identityAddr, availability = RTC_AVAILABILITY.ONLINE }) {
    const cd = WebRtcSignalAbi.heartbeatPresence(identityAddr, availability);
    return this._sendHubTx({ wallet, identityAddr, dataHex: cd });
  }

  async placeCall({
    wallet,
    callerIdentity,
    calleeIdentity,
    mediaKind = RTC_MEDIA_KIND.VIDEO,
    callerDtlsFp,
    offerEnvelopeBytes,
  }) {
    const cd = WebRtcSignalAbi.placeCall(
      callerIdentity,
      calleeIdentity,
      mediaKind,
      callerDtlsFp,
      offerEnvelopeBytes
    );
    const { txHash, receipt } = await this._sendHubTx({
      wallet,
      identityAddr: callerIdentity,
      dataHex: cd,
      gasLimit: 6_200_000n,
    });

    let callId = 0;
    for (const log of receipt.logs || []) {
      const t0 = String(log.topics?.[0] || '').toLowerCase();
      if (t0 === WEBRTC_EVENT_TOPICS.CallRinging && log.topics?.[1]) {
        callId = Number(decodeUintWord(log.topics[1]));
        break;
      }
    }
    if (!callId) {
      const recent = await this.getRecentCalls(callerIdentity);
      callId = recent[0]?.callId || 0;
    }
    return { callId, txHash, receipt };
  }

  async answerCall({ wallet, callId, calleeIdentity, calleeDtlsFp, answerEnvelopeBytes }) {
    const cd = WebRtcSignalAbi.answerCall(callId, calleeIdentity, calleeDtlsFp, answerEnvelopeBytes);
    return this._sendHubTx({
      wallet,
      identityAddr: calleeIdentity,
      dataHex: cd,
      gasLimit: 6_000_000n,
    });
  }

  async appendIceBatch({ wallet, callId, actorIdentity, iceEnvelopeBytes }) {
    const cd = WebRtcSignalAbi.appendIceBatch(callId, actorIdentity, iceEnvelopeBytes);
    return this._sendHubTx({
      wallet,
      identityAddr: actorIdentity,
      dataHex: cd,
      gasLimit: 4_800_000n,
    });
  }

  async renegotiateMedia({ wallet, callId, actorIdentity, mediaKind, isAnswer, sdpEnvelopeBytes }) {
    const cd = WebRtcSignalAbi.renegotiateMedia(
      callId,
      actorIdentity,
      mediaKind,
      isAnswer,
      sdpEnvelopeBytes
    );
    return this._sendHubTx({
      wallet,
      identityAddr: actorIdentity,
      dataHex: cd,
      gasLimit: 6_000_000n,
    });
  }

  async endCall({ wallet, callId, actorIdentity, reasonCode = 1 }) {
    const cd = WebRtcSignalAbi.endCall(callId, actorIdentity, reasonCode);
    return this._sendHubTx({ wallet, identityAddr: actorIdentity, dataHex: cd });
  }

  async createRoom({
    wallet,
    hostIdentity,
    title,
    mediaKind = RTC_MEDIA_KIND.VIDEO,
    e2eeRequired = true,
    hostDtlsFp = ZERO_BYTES32,
  }) {
    const cd = WebRtcSignalAbi.createRoom(hostIdentity, title, mediaKind, e2eeRequired, hostDtlsFp);
    const { txHash, receipt } = await this._sendHubTx({
      wallet,
      identityAddr: hostIdentity,
      dataHex: cd,
    });
    let roomId = 0;
    for (const log of receipt.logs || []) {
      const t0 = String(log.topics?.[0] || '').toLowerCase();
      if (t0 === WEBRTC_EVENT_TOPICS.RoomCreated && log.topics?.[1]) {
        roomId = Number(decodeUintWord(log.topics[1]));
        break;
      }
    }
    return { roomId, txHash, receipt };
  }

  async joinRoom({ wallet, roomId, peerIdentity, dtlsFp = ZERO_BYTES32 }) {
    const cd = WebRtcSignalAbi.joinRoom(roomId, peerIdentity, dtlsFp);
    return this._sendHubTx({ wallet, identityAddr: peerIdentity, dataHex: cd });
  }

  async leaveRoom({ wallet, roomId, peerIdentity }) {
    const cd = WebRtcSignalAbi.leaveRoom(roomId, peerIdentity);
    return this._sendHubTx({ wallet, identityAddr: peerIdentity, dataHex: cd });
  }

  async postRoomSignal({ wallet, roomId, fromIdentity, toIdentity, signalType, envelopeBytes }) {
    const cd = WebRtcSignalAbi.postRoomSignal(
      roomId,
      fromIdentity,
      toIdentity,
      signalType,
      envelopeBytes
    );
    return this._sendHubTx({
      wallet,
      identityAddr: fromIdentity,
      dataHex: cd,
      gasLimit: 6_000_000n,
    });
  }

  // --- v2: Persistent Discord-style Voice/Video Channels ---

  async getChannels(start = 0, limit = 32) {
    const hex = await this._ethCall(WebRtcSignalAbi.getChannelsSlice(start, limit));
    return decodeChannelsSliceHex(hex);
  }

  async getChannelState(channelId) {
    const hex = await this._ethCall(WebRtcSignalAbi.getChannelState(channelId));
    return decodeChannelStateHex(hex);
  }

  async getChannelPairSignal(channelId, fromIdentity, toIdentity) {
    const hex = await this._ethCall(
      WebRtcSignalAbi.getChannelPairSignal(channelId, fromIdentity, toIdentity)
    );
    return decodePinnedPairSignalHex(hex);
  }

  async executeHubBatch({
    wallet,
    identityAddr,
    calls = [],
    extraTargets = [],
    gasLimit = 8_500_000n,
    fnLabel = 'webrtcHubBatch',
  }) {
    const run = async () => {
      const hub = await this.resolveHubAddress();
      const normalized = calls.map((c) => (c.target ? c : { ...c, target: hub }));
      if (typeof wallet?.executeIdentityBatch === 'function' && identityAddr) {
        return wallet.executeIdentityBatch(normalized, {
          rpcUrl: this.rpcUrl,
          identityAddr,
          extraTargets: [hub, identityAddr, ...extraTargets].filter(Boolean),
          gasLimit,
          appId: 'telephony',
          appTitle: 'LexiComm WebRTC',
          fnLabel,
        });
      }
      let lastRes = null;
      for (const c of normalized) {
        lastRes = await this._sendHubTx({
          wallet,
          identityAddr,
          dataHex: c.data,
          gasLimit,
        });
      }
      return lastRes;
    };
    const next = this._txQueue.then(run, run);
    this._txQueue = next.catch(() => {});
    return next;
  }

  async createOrJoinGuildChannel({
    wallet,
    actorIdentity,
    guildAddr = ZERO_ADDR,
    channelKind = RTC_CHANNEL_KIND.VIDEO,
    name,
    topic = '',
    dtlsFp = ZERO_BYTES32,
    mediaFlags = 0,
    leaveChannelId = 0,
    existingChannelId = 0,
  }) {
    const hub = await this.resolveHubAddress();
    const acct = await slxNodeRpc(this.rpcUrl, 'slx_getAccountInfo', [hub]).catch(() => null);
    const isV3 =
      String(acct?.codeHash || '').toLowerCase() === WEBRTC_SIGNAL_V3_CODE_HASH.toLowerCase();

    if (isV3) {
      const cd = WebRtcSignalAbi.createOrJoinGuildChannel(
        actorIdentity,
        guildAddr,
        channelKind,
        name,
        topic,
        dtlsFp,
        mediaFlags,
        leaveChannelId
      );
      const { txHash, receipt } = await this.executeHubBatch({
        wallet,
        identityAddr: actorIdentity,
        calls: [{ target: hub, data: cd, fnLabel: 'createOrJoinGuildChannel()' }],
        fnLabel: 'createOrJoinGuildChannel()',
      });
      let channelId = existingChannelId || 0;
      for (const log of receipt?.logs || []) {
        const t0 = String(log.topics?.[0] || '').toLowerCase();
        if (
          (t0 === WEBRTC_EVENT_TOPICS.ChannelCreated ||
            t0 === WEBRTC_EVENT_TOPICS.ChannelPeerUpdated) &&
          log.topics?.[1]
        ) {
          const cid = Number(decodeUintWord(log.topics[1]));
          if (cid > 0 && cid !== Number(leaveChannelId || 0)) {
            channelId = cid;
          }
        }
      }
      return { channelId, txHash, receipt };
    }

    // Fallback for pre-v3 WebRTC hubs: batch `[optional leaveChannel, joinChannel | createChannel + joinChannel]`
    if (existingChannelId > 0) {
      const calls = [];
      if (leaveChannelId > 0 && leaveChannelId !== existingChannelId) {
        calls.push({
          target: hub,
          data: WebRtcSignalAbi.leaveChannel(leaveChannelId, actorIdentity),
          fnLabel: `leaveChannel(#${leaveChannelId})`,
        });
      }
      calls.push({
        target: hub,
        data: WebRtcSignalAbi.joinChannel(existingChannelId, actorIdentity, dtlsFp, mediaFlags),
        fnLabel: `joinChannel(#${existingChannelId})`,
      });
      const { txHash, receipt } = await this.executeHubBatch({
        wallet,
        identityAddr: actorIdentity,
        calls,
        fnLabel: 'switchAndJoinChannel()',
      });
      return { channelId: existingChannelId, txHash, receipt };
    }

    if (leaveChannelId > 0) {
      await this.leaveChannel({ wallet, channelId: leaveChannelId, peerIdentity: actorIdentity });
    }
    const created = await this.createChannel({
      wallet,
      creatorIdentity: actorIdentity,
      guildAddr,
      channelKind,
      name,
      topic,
    });
    await this.joinChannel({
      wallet,
      channelId: created.channelId,
      peerIdentity: actorIdentity,
      dtlsFp,
      mediaFlags,
    });
    return created;
  }

  async createChannel({
    wallet,
    creatorIdentity,
    guildAddr = ZERO_ADDR,
    channelKind = RTC_CHANNEL_KIND.VOICE,
    name,
    topic = '',
  }) {
    const cd = WebRtcSignalAbi.createChannel(creatorIdentity, guildAddr, channelKind, name, topic);
    const { txHash, receipt } = await this._sendHubTx({
      wallet,
      identityAddr: creatorIdentity,
      dataHex: cd,
    });
    let channelId = 0;
    for (const log of receipt.logs || []) {
      const t0 = String(log.topics?.[0] || '').toLowerCase();
      if (t0 === WEBRTC_EVENT_TOPICS.ChannelCreated && log.topics?.[1]) {
        channelId = Number(decodeUintWord(log.topics[1]));
        break;
      }
    }
    return { channelId, txHash, receipt };
  }

  async joinChannel({
    wallet,
    channelId,
    peerIdentity,
    dtlsFp = ZERO_BYTES32,
    mediaFlags = 0,
  }) {
    const cd = WebRtcSignalAbi.joinChannel(channelId, peerIdentity, dtlsFp, mediaFlags);
    return this._sendHubTx({ wallet, identityAddr: peerIdentity, dataHex: cd });
  }

  async updateChannelMedia({ wallet, channelId, peerIdentity, mediaFlags = 0 }) {
    const cd = WebRtcSignalAbi.updateChannelMedia(channelId, peerIdentity, mediaFlags);
    return this._sendHubTx({ wallet, identityAddr: peerIdentity, dataHex: cd });
  }

  async leaveChannel({ wallet, channelId, peerIdentity }) {
    const cd = WebRtcSignalAbi.leaveChannel(channelId, peerIdentity);
    return this._sendHubTx({ wallet, identityAddr: peerIdentity, dataHex: cd });
  }

  async postChannelSignal({
    wallet,
    channelId,
    fromIdentity,
    toIdentity,
    signalType,
    senderDtlsFp,
    envelopeBytes,
  }) {
    const cd = WebRtcSignalAbi.postChannelSignal(
      channelId,
      fromIdentity,
      toIdentity,
      signalType,
      senderDtlsFp,
      envelopeBytes
    );
    return this._sendHubTx({
      wallet,
      identityAddr: fromIdentity,
      dataHex: cd,
      gasLimit: 6_000_000n,
    });
  }

  // --- v2: Serverless K-ary P2P Fanout-Tree Live Broadcasts & Stage ---

  async getBroadcasts(start = 0, limit = 24) {
    const hex = await this._ethCall(WebRtcSignalAbi.getBroadcastsSlice(start, limit));
    return decodeBroadcastsSliceHex(hex);
  }

  async getBroadcastState(streamId) {
    const hex = await this._ethCall(WebRtcSignalAbi.getBroadcastState(streamId));
    return decodeBroadcastStateHex(hex);
  }

  async getBroadcastPairSignal(streamId, fromIdentity, toIdentity) {
    const hex = await this._ethCall(
      WebRtcSignalAbi.getBroadcastPairSignal(streamId, fromIdentity, toIdentity)
    );
    return decodePinnedPairSignalHex(hex);
  }

  async createBroadcast({
    wallet,
    hostIdentity,
    guildAddr = ZERO_ADDR,
    mediaKind = RTC_MEDIA_KIND.VIDEO,
    fanoutK = 4,
    hostDtlsFp = ZERO_BYTES32,
    title,
  }) {
    const cd = WebRtcSignalAbi.createBroadcast(
      hostIdentity,
      guildAddr,
      mediaKind,
      fanoutK,
      hostDtlsFp,
      title
    );
    const { txHash, receipt } = await this._sendHubTx({
      wallet,
      identityAddr: hostIdentity,
      dataHex: cd,
    });
    let streamId = 0;
    for (const log of receipt.logs || []) {
      const t0 = String(log.topics?.[0] || '').toLowerCase();
      if (t0 === WEBRTC_EVENT_TOPICS.BroadcastStarted && log.topics?.[1]) {
        streamId = Number(decodeUintWord(log.topics[1]));
        break;
      }
    }
    return { streamId, txHash, receipt };
  }

  async joinBroadcast({ wallet, streamId, viewerIdentity, viewerDtlsFp = ZERO_BYTES32 }) {
    const cd = WebRtcSignalAbi.joinBroadcast(streamId, viewerIdentity, viewerDtlsFp);
    return this._sendHubTx({ wallet, identityAddr: viewerIdentity, dataHex: cd });
  }

  async reparentViewer({ wallet, streamId, viewerIdentity }) {
    const cd = WebRtcSignalAbi.reparentViewer(streamId, viewerIdentity);
    return this._sendHubTx({ wallet, identityAddr: viewerIdentity, dataHex: cd });
  }

  async leaveBroadcast({ wallet, streamId, peerIdentity }) {
    const cd = WebRtcSignalAbi.leaveBroadcast(streamId, peerIdentity);
    return this._sendHubTx({ wallet, identityAddr: peerIdentity, dataHex: cd });
  }

  async endBroadcast({ wallet, streamId, hostIdentity }) {
    const cd = WebRtcSignalAbi.endBroadcast(streamId, hostIdentity);
    return this._sendHubTx({ wallet, identityAddr: hostIdentity, dataHex: cd });
  }

  async setHandRaised({ wallet, streamId, viewerIdentity, raised }) {
    const cd = WebRtcSignalAbi.setHandRaised(streamId, viewerIdentity, raised);
    return this._sendHubTx({ wallet, identityAddr: viewerIdentity, dataHex: cd });
  }

  async setStageRole({ wallet, streamId, hostIdentity, targetIdentity, role }) {
    const cd = WebRtcSignalAbi.setStageRole(streamId, hostIdentity, targetIdentity, role);
    return this._sendHubTx({ wallet, identityAddr: hostIdentity, dataHex: cd });
  }

  async postBroadcastSignal({
    wallet,
    streamId,
    fromIdentity,
    toIdentity,
    signalType,
    senderDtlsFp,
    envelopeBytes,
  }) {
    const cd = WebRtcSignalAbi.postBroadcastSignal(
      streamId,
      fromIdentity,
      toIdentity,
      signalType,
      senderDtlsFp,
      envelopeBytes
    );
    return this._sendHubTx({
      wallet,
      identityAddr: fromIdentity,
      dataHex: cd,
      gasLimit: 6_000_000n,
    });
  }
}

/**
 * Reusable WebAudio `AnalyserNode` RMS voice-activity detector (`speaking: boolean`, `level: 0..1`)
 * for Discord-style glowing green speaking rings around channel & stage avatars.
 */
export function createAudioLevelMonitor(
  stream,
  { onSpeakingChange = null, onLevel = null, intervalMs = 150, threshold = 0.016 } = {}
) {
  let actx = null;
  let timer = null;
  let speaking = false;

  if (
    stream &&
    typeof window !== 'undefined' &&
    (window.AudioContext || window.webkitAudioContext) &&
    stream.getAudioTracks?.().length > 0
  ) {
    try {
      const AudioCtx = window.AudioContext || window.webkitAudioContext;
      actx = new AudioCtx();
      const src = actx.createMediaStreamSource(stream);
      const analyser = actx.createAnalyser();
      analyser.fftSize = 256;
      src.connect(analyser);
      const buf = new Uint8Array(analyser.frequencyBinCount);

      timer = setInterval(() => {
        const audioTrack = stream.getAudioTracks?.()[0];
        if (!audioTrack || !audioTrack.enabled || audioTrack.readyState !== 'live') {
          if (speaking) {
            speaking = false;
            onSpeakingChange?.(false, 0);
          }
          onLevel?.(0);
          return;
        }
        if (actx.state === 'suspended') {
          actx.resume().catch(() => {});
        }
        analyser.getByteTimeDomainData(buf);
        let sumSq = 0;
        for (let i = 0; i < buf.length; i++) {
          const norm = (buf[i] - 128) / 128;
          sumSq += norm * norm;
        }
        const rms = Math.sqrt(sumSq / buf.length);
        onLevel?.(rms);
        const nowSpeaking = rms >= threshold;
        if (nowSpeaking !== speaking) {
          speaking = nowSpeaking;
          onSpeakingChange?.(speaking, rms);
        }
      }, intervalMs);
    } catch {
      // ignore WebAudio restrictions
    }
  }

  return {
    stop() {
      if (timer) {
        clearInterval(timer);
        timer = null;
      }
      if (actx) {
        try {
          actx.close();
        } catch {
          // ignore
        }
        actx = null;
      }
    },
  };
}

// ============================================================================
// 5. Browser Media Acquisition, Synthetic Test Stream & Ringtone Synthesizer
// ============================================================================

/**
 * Generates an animated `<canvas>` + gentle WebAudio harmonic stream so camera-less desktops,
 * VMs, or 2-tab solo testers can place & verify live WebRTC video/voice calls immediately.
 */
export function createSyntheticTestMediaStream({
  label = 'LexiCall Sim',
  includeVideo = true,
  includeAudio = true,
} = {}) {
  const tracks = [];
  let cleanupVideo = () => {};
  let cleanupAudio = () => {};

  if (includeVideo && typeof document !== 'undefined') {
    const canvas = document.createElement('canvas');
    canvas.width = 640;
    canvas.height = 360;
    const ctx = canvas.getContext('2d');
    let frame = 0;
    const timer = setInterval(() => {
      frame += 1;
      const t = frame * 0.05;
      const grad = ctx.createLinearGradient(0, 0, 640, 360);
      grad.addColorStop(0, '#050d1e');
      grad.addColorStop(0.5, '#0b1e3b');
      grad.addColorStop(1, '#071526');
      ctx.fillStyle = grad;
      ctx.fillRect(0, 0, 640, 360);

      // Animated RF radar rings
      ctx.strokeStyle = 'rgba(56, 189, 248, 0.25)';
      ctx.lineWidth = 1.5;
      for (let r = 36; r <= 150; r += 38) {
        ctx.beginPath();
        ctx.arc(320, 170, r + Math.sin(t + r * 0.03) * 4, 0, Math.PI * 2);
        ctx.stroke();
      }

      // Live sine waveform
      ctx.strokeStyle = '#34d399';
      ctx.lineWidth = 3;
      ctx.beginPath();
      for (let x = 60; x <= 580; x += 6) {
        const y =
          170 +
          Math.sin(x * 0.03 + t * 2.4) * 28 * Math.cos(t * 0.7) +
          Math.cos(x * 0.07 - t * 1.6) * 12;
        if (x === 60) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      }
      ctx.stroke();

      ctx.fillStyle = '#e0f2fe';
      ctx.font = 'bold 18px ui-monospace, SFMono-Regular, Menlo, monospace';
      ctx.fillText(`📡 ${label}`, 26, 38);
      ctx.fillStyle = '#6ee7b7';
      ctx.font = '13px ui-monospace, SFMono-Regular, Menlo, monospace';
      ctx.fillText(`HFS DTLS-SRTP P2P STREAM • FRAME #${frame}`, 26, 334);
    }, 42);

    const vStream = canvas.captureStream(24);
    for (const tr of vStream.getVideoTracks()) tracks.push(tr);
    cleanupVideo = () => {
      clearInterval(timer);
      for (const tr of vStream.getTracks()) tr.stop();
    };
  }

  if (includeAudio && typeof window !== 'undefined') {
    const AudioCtx = window.AudioContext || window.webkitAudioContext;
    if (AudioCtx) {
      try {
        const actx = new AudioCtx();
        const osc = actx.createOscillator();
        const gain = actx.createGain();
        const dest = actx.createMediaStreamDestination();
        osc.type = 'sine';
        osc.frequency.value = 432;
        // Very quiet pulsed carrier so audio level meters move without startling speakers
        gain.gain.value = 0.015;
        osc.connect(gain);
        gain.connect(dest);
        osc.start();
        for (const tr of dest.stream.getAudioTracks()) tracks.push(tr);
        cleanupAudio = () => {
          try {
            osc.stop();
            actx.close();
          } catch {
            // ignore
          }
        };
      } catch {
        // ignore audio context restrictions
      }
    }
  }

  const stream = new MediaStream(tracks);
  stream._slxSyntheticCleanup = () => {
    cleanupVideo();
    cleanupAudio();
  };
  stream._slxIsSynthetic = true;
  return stream;
}

export async function acquireCallMediaStream({
  mediaKind = RTC_MEDIA_KIND.VIDEO,
  audioDeviceId = '',
  videoDeviceId = '',
  forceSynthetic = false,
  allowSyntheticFallback = false,
  syntheticLabel = 'LexiCall Test Feed',
} = {}) {
  if (forceSynthetic) {
    return {
      stream: createSyntheticTestMediaStream({
        label: syntheticLabel,
        includeVideo: mediaKind !== RTC_MEDIA_KIND.VOICE,
        includeAudio: true,
      }),
      isSynthetic: true,
    };
  }

  // Browser security check: getUserMedia is disabled on plain HTTP non-localhost URLs!
  if (
    typeof navigator === 'undefined' ||
    !navigator.mediaDevices ||
    typeof navigator.mediaDevices.getUserMedia !== 'function'
  ) {
    if (allowSyntheticFallback) {
      return {
        stream: createSyntheticTestMediaStream({
          label: syntheticLabel,
          includeVideo: mediaKind !== RTC_MEDIA_KIND.VOICE,
          includeAudio: true,
        }),
        isSynthetic: true,
        fallbackReason: 'Insecure HTTP origin — using simulated stream',
      };
    }
    const originHint =
      typeof window !== 'undefined' && !window.isSecureContext
        ? `Browsers block real Camera & Microphone on plain HTTP (${window.location.origin}). Open https://… or http://localhost:… (or enable "🧪 Simulated Camera" on the left to test without hardware).`
        : 'Camera/Microphone API unavailable in this browser.';
    throw new Error(originHint);
  }

  if (mediaKind === RTC_MEDIA_KIND.SCREEN && navigator.mediaDevices?.getDisplayMedia) {
    const dispStream = await navigator.mediaDevices.getDisplayMedia({
      video: { frameRate: { ideal: 24, max: 30 } },
      audio: true,
    });
    if (dispStream.getAudioTracks().length === 0) {
      try {
        const mic = await navigator.mediaDevices.getUserMedia({
          audio: {
            echoCancellation: true,
            noiseSuppression: true,
            autoGainControl: true,
            ...(audioDeviceId ? { deviceId: { ideal: audioDeviceId } } : {}),
          },
          video: false,
        });
        for (const t of mic.getAudioTracks()) dispStream.addTrack(t);
      } catch {
        // screen-only is fine
      }
    }
    return { stream: dispStream, isSynthetic: false };
  }

  const wantVideo = mediaKind !== RTC_MEDIA_KIND.VOICE;
  const preferredConstraints = {
    audio: {
      echoCancellation: true,
      noiseSuppression: true,
      autoGainControl: true,
      ...(audioDeviceId ? { deviceId: { ideal: audioDeviceId } } : {}),
    },
    video: wantVideo
      ? {
          width: { ideal: 1280 },
          height: { ideal: 720 },
          frameRate: { ideal: 24 },
          ...(videoDeviceId ? { deviceId: { ideal: videoDeviceId } } : { facingMode: 'user' }),
        }
      : false,
  };

  try {
    const stream = await navigator.mediaDevices.getUserMedia(preferredConstraints);
    return { stream, isSynthetic: false };
  } catch (firstErr) {
    // Retry 1: Relaxed generic constraints (handles mobile portrait / 480p / stale deviceId)
    if (wantVideo) {
      try {
        const relaxed = await navigator.mediaDevices.getUserMedia({ video: true, audio: true });
        return { stream: relaxed, isSynthetic: false };
      } catch {
        // Retry 2: Video-only if host has webcam without microphone
        try {
          const videoOnly = await navigator.mediaDevices.getUserMedia({ video: true, audio: false });
          return {
            stream: videoOnly,
            isSynthetic: false,
            fallbackReason: 'Microphone unavailable — connected camera video',
          };
        } catch {
          // Retry 3: Audio-only if host has microphone without webcam (still receives remote video!)
          try {
            const audioOnly = await navigator.mediaDevices.getUserMedia({ audio: true, video: false });
            return {
              stream: audioOnly,
              isSynthetic: false,
              fallbackReason: 'No local camera detected — connected voice + remote video receive',
            };
          } catch {
            // fall through
          }
        }
      }
    } else {
      try {
        const basicAudio = await navigator.mediaDevices.getUserMedia({ audio: true, video: false });
        return { stream: basicAudio, isSynthetic: false };
      } catch {
        // fall through
      }
    }

    if (allowSyntheticFallback) {
      return {
        stream: createSyntheticTestMediaStream({
          label: syntheticLabel,
          includeVideo: wantVideo,
          includeAudio: true,
        }),
        isSynthetic: true,
        fallbackReason: firstErr?.message || 'Hardware mic/camera unavailable',
      };
    }

    throw new Error(
      `Camera/Microphone access failed (${firstErr?.name || 'Error'}: ${firstErr?.message || 'Permission denied or device busy'}). Allow camera/mic permission in your browser bar, or check "🧪 Simulated Camera" on the left.`
    );
  }
}

/**
 * Attaches a `MediaStream` to a `<video>` element, refreshing `srcObject` whenever the set of
 * track IDs changes (so video tracks arriving after audio tracks wake WebKit/Chromium decoders)
 * and handling browser unmuted-autoplay policies cleanly.
 */
export async function attachStreamToVideoElement(
  videoEl,
  stream,
  { muted = false, onAutoplayMuted = null } = {}
) {
  if (!videoEl || !stream) return;
  const tracks = stream.getTracks ? stream.getTracks() : [];
  // WebKit/Safari requires a fresh `MediaStream(tracks)` assignment whenever a new track (e.g.
  // video arriving right after audio in `ontrack`) joins — mutating an already-attached audio-only
  // `MediaStream` in place leaves Safari without a video renderer!
  const trackSetKey = tracks
    .map((t) => `${t.kind}:${t.id}`)
    .sort()
    .join('|');
  const sig = tracks
    .map((t) => `${t.kind}:${t.id}:${t.readyState}:${t.muted ? 'm' : 'u'}`)
    .join('|');
  if (videoEl._slxTrackSetKey !== trackSetKey || !videoEl.srcObject) {
    videoEl._slxTrackSetKey = trackSetKey;
    videoEl.srcObject = tracks.length > 0 ? new MediaStream(tracks) : stream;
  }
  videoEl._slxTrackSig = sig;
  videoEl.playsInline = true;
  videoEl.setAttribute('playsinline', '');
  videoEl.setAttribute('webkit-playsinline', '');

  if (muted) {
    videoEl._slxAutoplayMuted = false;
    videoEl.muted = true;
  } else if (!videoEl._slxAutoplayMuted) {
    videoEl.muted = false;
  }

  const tryPlay = async () => {
    try {
      await videoEl.play();
    } catch {
      if (!muted) {
        // Autoplay with sound was blocked by browser policy — keep muted until user taps Unmute
        // (never reset `muted = false` on subsequent `onunmute` events without a user gesture!).
        videoEl._slxAutoplayMuted = true;
        videoEl.muted = true;
        try {
          await videoEl.play();
        } catch {
          // wait for loadedmetadata / user tap
        }
        onAutoplayMuted?.(videoEl);
      }
    }
  };

  videoEl.onloadedmetadata = () => {
    tryPlay();
  };
  await tryPlay();
}

export function stopCallMediaStream(stream) {
  if (!stream) return;
  try {
    if (typeof stream._slxSyntheticCleanup === 'function') {
      stream._slxSyntheticCleanup();
    }
    for (const tr of stream.getTracks?.() || []) {
      tr.stop();
    }
  } catch {
    // ignore
  }
}

/**
 * WebAudio incoming-call ringtone controller (zero external `.mp3` dependencies).
 */
export function createCallRingtoneController() {
  let timer = null;
  let actx = null;

  const pulse = () => {
    try {
      const AudioCtx = window.AudioContext || window.webkitAudioContext;
      if (!AudioCtx) return;
      if (!actx) actx = new AudioCtx();
      const now = actx.currentTime;
      for (const [offset, freq] of [
        [0, 587.33],
        [0.18, 880.0],
      ]) {
        const osc = actx.createOscillator();
        const gain = actx.createGain();
        osc.type = 'triangle';
        osc.frequency.setValueAtTime(freq, now + offset);
        gain.gain.setValueAtTime(0.001, now + offset);
        gain.gain.exponentialRampToValueAtTime(0.06, now + offset + 0.03);
        gain.gain.exponentialRampToValueAtTime(0.0001, now + offset + 0.26);
        osc.connect(gain);
        gain.connect(actx.destination);
        osc.start(now + offset);
        osc.stop(now + offset + 0.28);
      }
    } catch {
      // autoplay blocked until user gesture
    }
  };

  return {
    start() {
      if (timer) return;
      pulse();
      timer = setInterval(pulse, 2200);
    },
    stop() {
      if (timer) {
        clearInterval(timer);
        timer = null;
      }
    },
  };
}

// ============================================================================
// 6. `SlxWebRtcPeerSession` — Reusable RTCPeerConnection + DataChannel Wrapper
// ============================================================================

export class SlxWebRtcPeerSession {
  constructor({
    iceServers = DEFAULT_RTC_ICE_SERVERS,
    localStream = null,
    isInitiator = false,
    onRemoteStream = null,
    onTrickleCandidates = null,
    onConnectionState = null,
    onDataMessage = null,
    onDataChannelOpen = null,
  } = {}) {
    this._hasStunServers = Array.isArray(iceServers) && iceServers.length > 0;
    // Use standard `balanced` bundle policy (do NOT set `max-bundle`, which causes Firefox's
    // post-gathering `localDescription` to rewrite slave `m=video` / `m=application` ports to `0`).
    this.pc = new RTCPeerConnection({
      iceServers,
    });
    this.localStream = localStream;
    this.remoteStream = new MediaStream();
    this.isInitiator = isInitiator;
    this.dataChannel = null;
    this.initialCandidates = [];
    this.trickleBuffer = [];
    this._trickleFlushTimer = null;
    this._onTrickleCandidates = onTrickleCandidates;
    this._trickleReady = false;
    this._initialDone = false;
    this._appliedCandidateKeys = new Set();
    this._pendingRemoteCandidates = [];

    // Unified-Plan cross-browser track negotiation (Firefox <-> Chrome <-> Safari/iOS):
    //  - Initiator uses standard `addTrack(track, localStream)` when media tracks exist (preserving
    //    `a=msid` + `a=ssrc`), falling back to `recvonly` transceivers only for missing tracks.
    //  - Responder calls `addTrack(track, localStream)` after `setRemoteDescription(offer)`, which
    //    per W3C WebRTC §5.1 attaches `track` + `localStream` (`a=msid`) directly onto the Offer's
    //    matching transceivers and sets `direction = 'sendrecv'`.
    if (isInitiator) {
      const audioTrack = localStream?.getAudioTracks?.()[0] || null;
      const videoTrack = localStream?.getVideoTracks?.()[0] || null;
      if (audioTrack && localStream) {
        this.pc.addTrack(audioTrack, localStream);
      } else if (typeof this.pc.addTransceiver === 'function') {
        this.pc.addTransceiver('audio', { direction: 'recvonly' });
      }
      if (videoTrack && localStream) {
        this.pc.addTrack(videoTrack, localStream);
      } else if (typeof this.pc.addTransceiver === 'function') {
        this.pc.addTransceiver('video', { direction: 'recvonly' });
      }
    }

    const notifyRemote = () => {
      onRemoteStream?.(this.remoteStream);
    };

    this.pc.ontrack = (ev) => {
      const addOne = (tr) => {
        if (!tr) return;
        const exists = this.remoteStream.getTracks().some((t) => t.id === tr.id);
        if (!exists) {
          this.remoteStream.addTrack(tr);
        }
        tr.onunmute = () => notifyRemote();
      };
      if (ev.streams && ev.streams[0]) {
        for (const tr of ev.streams[0].getTracks()) addOne(tr);
      }
      if (ev.track) {
        addOne(ev.track);
      }
      notifyRemote();
    };

    this.pc.onicecandidate = (ev) => {
      if (!ev.candidate || !ev.candidate.candidate) return;
      const candObj = {
        candidate: ev.candidate.candidate,
        sdpMid: ev.candidate.sdpMid ?? '0',
        sdpMLineIndex: ev.candidate.sdpMLineIndex ?? 0,
      };
      if (!this._initialDone) {
        this.initialCandidates.push(candObj);
        this._onNewInitialCandidate?.(candObj);
      } else {
        this.trickleBuffer.push(candObj);
        this._scheduleTrickleFlush();
      }
    };

    const emitConnState = () => {
      onConnectionState?.({
        connectionState: this.pc.connectionState,
        iceConnectionState: this.pc.iceConnectionState,
        signalingState: this.pc.signalingState,
      });
    };
    this.pc.onconnectionstatechange = emitConnState;
    this.pc.oniceconnectionstatechange = emitConnState;

    const bindChannel = (ch) => {
      this.dataChannel = ch;
      ch.onopen = () => onDataChannelOpen?.(ch);
      ch.onmessage = (e) => {
        try {
          onDataMessage?.(JSON.parse(e.data));
        } catch {
          onDataMessage?.({ text: String(e.data), ts: Date.now() });
        }
      };
    };

    if (isInitiator) {
      bindChannel(this.pc.createDataChannel('slx-lexicall', { ordered: true }));
    } else {
      this.pc.ondatachannel = (ev) => {
        if (ev.channel) bindChannel(ev.channel);
      };
    }
  }

  _scheduleTrickleFlush() {
    if (!this._trickleReady || !this._onTrickleCandidates || this.trickleBuffer.length === 0) {
      return;
    }
    if (this._trickleFlushTimer) return;
    this._trickleFlushTimer = setTimeout(() => {
      this._trickleFlushTimer = null;
      if (this._trickleReady && this.trickleBuffer.length > 0) {
        const batch = this.trickleBuffer.splice(0, this.trickleBuffer.length);
        this._onTrickleCandidates(batch);
      }
    }, 850);
  }

  /**
   * Unlocks trickle ICE dispatch AFTER `callId` is confirmed on-chain so zero candidates gathered
   * during the ~4s block confirmation window are ever dropped!
   */
  enableTrickleDispatch() {
    this._trickleReady = true;
    if (this.trickleBuffer.length > 0 && this._onTrickleCandidates) {
      if (this._trickleFlushTimer) {
        clearTimeout(this._trickleFlushTimer);
        this._trickleFlushTimer = null;
      }
      const batch = this.trickleBuffer.splice(0, this.trickleBuffer.length);
      this._onTrickleCandidates(batch);
    }
  }

  async _attachResponderTracksAfterRemoteOffer() {
    if (!this.localStream) return;
    const audioTrack = this.localStream.getAudioTracks?.()[0] || null;
    const videoTrack = this.localStream.getVideoTracks?.()[0] || null;
    if (audioTrack) {
      this.pc.addTrack(audioTrack, this.localStream);
    }
    if (videoTrack) {
      this.pc.addTrack(videoTrack, this.localStream);
    }
  }

  async _waitInitialIce(timeoutMs = 2400) {
    if (this.pc.iceGatheringState === 'complete') {
      this._initialDone = true;
      return;
    }
    await new Promise((resolve) => {
      let settled = false;
      let quietTimer = null;
      const finish = () => {
        if (settled) return;
        settled = true;
        if (quietTimer) clearTimeout(quietTimer);
        this._onNewInitialCandidate = null;
        this.pc.removeEventListener('icegatheringstatechange', check);
        this._initialDone = true;
        resolve();
      };
      const maxTimer = setTimeout(finish, timeoutMs);
      const check = () => {
        if (this.pc.iceGatheringState === 'complete') {
          clearTimeout(maxTimer);
          finish();
        }
      };
      this._onNewInitialCandidate = () => {
        const hasReflexiveOrRelay = this.initialCandidates.some((c) =>
          /\btyp\s+(srflx|relay)\b/i.test(c.candidate || '')
        );
        // Settle window of 850ms after WAN STUN/TURN arrives so multi-NIC / Wi-Fi / IPv6 / TURN
        // candidates all bundle into the single initial Offer/Answer tx.
        if (hasReflexiveOrRelay || !this._hasStunServers) {
          if (quietTimer) clearTimeout(quietTimer);
          quietTimer = setTimeout(() => {
            clearTimeout(maxTimer);
            finish();
          }, this._hasStunServers ? 850 : 350);
        }
      };
      this.pc.addEventListener('icegatheringstatechange', check);
    });
  }

  /**
   * Strips any inline `a=candidate:` / `a=end-of-candidates` lines so SDP carries clean JSEP
   * session/media/DTLS/SSRC/msid parameters (`m=video 9`, never Firefox's post-gathering `m=video 0`),
   * while all ICE candidates travel explicitly in `candidates[]` for uniform cross-browser handling.
   */
  _cleanSessionSdp(preferredSdp, fallbackSdp = '') {
    const base = String(preferredSdp || fallbackSdp || '');
    const filtered = base
      .replace(/\r\n/g, '\n')
      .replace(/\r/g, '\n')
      .split('\n')
      .filter(
        (line) =>
          line.length > 0 &&
          !line.startsWith('a=candidate:') &&
          !line.startsWith('a=end-of-candidates')
      );
    return filtered.join('\r\n') + '\r\n';
  }

  async createBundledOffer({ iceWaitMs = 2400 } = {}) {
    const offer = await this.pc.createOffer();
    await this.pc.setLocalDescription(offer);
    await this._waitInitialIce(iceWaitMs);
    const cleanOfferSdp = this._cleanSessionSdp(offer.sdp, this.pc.localDescription?.sdp);
    const dtlsFp =
      extractSdpSha256Fingerprint(cleanOfferSdp) !== ZERO_BYTES32
        ? extractSdpSha256Fingerprint(cleanOfferSdp)
        : extractSdpSha256Fingerprint(this.pc.localDescription?.sdp || '');
    return {
      sdp: cleanOfferSdp,
      dtlsFp,
      candidates: [...this.initialCandidates],
    };
  }

  async acceptOfferAndCreateBundledAnswer(
    remoteOfferPayload,
    expectedCallerDtlsFp,
    { iceWaitMs = 2400 } = {}
  ) {
    const normSdp = normalizeSdp(remoteOfferPayload.sdp);
    const fpCheck = verifyRemoteSdpDtlsFingerprint(normSdp, expectedCallerDtlsFp);
    if (!fpCheck.verified) {
      throw new Error(fpCheck.reason);
    }
    await this.pc.setRemoteDescription({ type: 'offer', sdp: normSdp });
    await this._attachResponderTracksAfterRemoteOffer();

    const answer = await this.pc.createAnswer();
    await this.pc.setLocalDescription(answer);
    // Apply remote ICE candidates AFTER both remote Offer and local Answer descriptions are set!
    await this.applyRemoteCandidates(remoteOfferPayload.candidates || []);
    await this._waitInitialIce(iceWaitMs);

    const cleanAnswerSdp = this._cleanSessionSdp(answer.sdp, this.pc.localDescription?.sdp);
    const dtlsFp =
      extractSdpSha256Fingerprint(cleanAnswerSdp) !== ZERO_BYTES32
        ? extractSdpSha256Fingerprint(cleanAnswerSdp)
        : extractSdpSha256Fingerprint(this.pc.localDescription?.sdp || '');
    return {
      sdp: cleanAnswerSdp,
      dtlsFp,
      candidates: [...this.initialCandidates],
      peerDtlsCheck: fpCheck,
    };
  }

  async applyBundledAnswer(remoteAnswerPayload, expectedCalleeDtlsFp) {
    const normSdp = normalizeSdp(remoteAnswerPayload.sdp);
    const fpCheck = verifyRemoteSdpDtlsFingerprint(normSdp, expectedCalleeDtlsFp);
    if (!fpCheck.verified) {
      throw new Error(fpCheck.reason);
    }
    if (this.pc.signalingState === 'have-local-offer') {
      await this.pc.setRemoteDescription({ type: 'answer', sdp: normSdp });
    }
    await this.applyRemoteCandidates(remoteAnswerPayload.candidates || []);
    return fpCheck;
  }

  async applyRemoteCandidates(candidates = []) {
    for (const c of candidates) {
      if (!c || !c.candidate) continue;
      const key = `${c.sdpMid ?? ''}:${c.sdpMLineIndex ?? 0}:${c.candidate}`;
      if (this._appliedCandidateKeys.has(key)) continue;
      this._appliedCandidateKeys.add(key);
      if (!this.pc.remoteDescription) {
        this._pendingRemoteCandidates.push(c);
        continue;
      }
      try {
        await this.pc.addIceCandidate({
          candidate: c.candidate,
          sdpMid: c.sdpMid ?? '0',
          sdpMLineIndex: c.sdpMLineIndex ?? 0,
        });
      } catch {
        // ignore duplicate or stale candidate
      }
    }
    if (this.pc.remoteDescription && this._pendingRemoteCandidates.length > 0) {
      const pending = this._pendingRemoteCandidates.splice(0, this._pendingRemoteCandidates.length);
      for (const p of pending) {
        try {
          await this.pc.addIceCandidate({
            candidate: p.candidate,
            sdpMid: p.sdpMid ?? '0',
            sdpMLineIndex: p.sdpMLineIndex ?? 0,
          });
        } catch {
          // ignore
        }
      }
    }
  }

  async replaceVideoTrack(newVideoTrack) {
    if (typeof this.pc.getTransceivers === 'function') {
      const tr = this.pc
        .getTransceivers()
        .find((t) => !t.stopped && t.receiver?.track?.kind === 'video');
      if (tr && tr.sender) {
        await tr.sender.replaceTrack(newVideoTrack);
        tr.direction = newVideoTrack ? 'sendrecv' : 'recvonly';
        return true;
      }
    }
    const sender = this.pc.getSenders().find((s) => s.track && s.track.kind === 'video');
    if (sender) {
      await sender.replaceTrack(newVideoTrack);
      return true;
    }
    return false;
  }

  sendChatMessage(text, senderLabel = '') {
    if (!this.dataChannel || this.dataChannel.readyState !== 'open') {
      return false;
    }
    const msg = { text: String(text || ''), sender: senderLabel, ts: Date.now() };
    this.dataChannel.send(JSON.stringify(msg));
    return true;
  }

  flushPendingTrickleCandidates() {
    if (this._trickleFlushTimer) {
      clearTimeout(this._trickleFlushTimer);
      this._trickleFlushTimer = null;
    }
    return this.trickleBuffer.splice(0, this.trickleBuffer.length);
  }

  async pollStats() {
    try {
      const report = await this.pc.getStats();
      let rttMs = null;
      let bytesSent = 0;
      let bytesReceived = 0;
      let localCandidateId = null;
      let remoteCandidateId = null;
      const candidates = new Map();

      report.forEach((stat) => {
        if (stat.type === 'local-candidate' || stat.type === 'remote-candidate') {
          candidates.set(stat.id, stat);
        }
        if (stat.type === 'candidate-pair' && (stat.state === 'succeeded' || stat.nominated)) {
          if (typeof stat.currentRoundTripTime === 'number') {
            rttMs = Math.round(stat.currentRoundTripTime * 1000);
          }
          bytesSent = Math.max(bytesSent, stat.bytesSent || 0);
          bytesReceived = Math.max(bytesReceived, stat.bytesReceived || 0);
          localCandidateId = stat.localCandidateId;
          remoteCandidateId = stat.remoteCandidateId;
        }
        if (stat.type === 'outbound-rtp' && typeof stat.bytesSent === 'number') {
          bytesSent = Math.max(bytesSent, stat.bytesSent);
        }
        if (stat.type === 'inbound-rtp' && typeof stat.bytesReceived === 'number') {
          bytesReceived = Math.max(bytesReceived, stat.bytesReceived);
        }
      });

      const localCand = localCandidateId ? candidates.get(localCandidateId) : null;
      const remoteCand = remoteCandidateId ? candidates.get(remoteCandidateId) : null;
      return {
        connectionState: this.pc.connectionState,
        iceConnectionState: this.pc.iceConnectionState,
        rttMs,
        bytesSent,
        bytesReceived,
        localCandidateType: localCand?.candidateType || 'host/stun',
        remoteCandidateType: remoteCand?.candidateType || 'host/stun',
        protocol: localCand?.protocol || 'udp',
      };
    } catch {
      return {
        connectionState: this.pc.connectionState,
        iceConnectionState: this.pc.iceConnectionState,
        rttMs: null,
        bytesSent: 0,
        bytesReceived: 0,
        localCandidateType: '—',
        remoteCandidateType: '—',
        protocol: 'udp',
      };
    }
  }

  close() {
    if (this._trickleFlushTimer) {
      clearTimeout(this._trickleFlushTimer);
      this._trickleFlushTimer = null;
    }
    try {
      this.dataChannel?.close();
    } catch {
      // ignore
    }
    try {
      this.pc.close();
    } catch {
      // ignore
    }
  }
}

/**
 * Executes a full in-browser Loopback Verification (`Caller PC ⇄ Gzip+ECDH Envelope ⇄ DTLS Check ⇄ Callee PC`)
 * so a single user can immediately verify end-to-end WebRTC media + DataChannel + HFS envelope encryption.
 */
export async function createLocalLoopbackPair({
  localStream,
  callerWalletPrivHex,
  callerIdentity = '0x00000000000000000000000000000000000a11ce',
  onRemoteStream = null,
  onDataMessage = null,
  onStep = null,
} = {}) {
  const callerKeys = deriveRtcSignalingKeys(callerWalletPrivHex, callerIdentity);
  const calleeKeys = deriveRtcSignalingKeys(callerWalletPrivHex, '0x000000000000000000000000000000000000b0bb');

  const callerSession = new SlxWebRtcPeerSession({
    iceServers: [],
    localStream,
    isInitiator: true,
    onRemoteStream,
    onDataMessage,
  });

  const calleeStream = createSyntheticTestMediaStream({
    label: 'Loopback Peer (DTLS Verified)',
    includeVideo: true,
    includeAudio: true,
  });

  const calleeSession = new SlxWebRtcPeerSession({
    iceServers: [],
    localStream: calleeStream,
    isInitiator: false,
    onDataChannelOpen: (ch) => {
      ch.send(
        JSON.stringify({
          sender: 'Loopback Callee',
          text: '✅ 0ms P2P RTCDataChannel active! Both DTLS-SRTP fingerprints & secp256k1 ECDH envelopes verified.',
          ts: Date.now(),
        })
      );
    },
    onDataMessage: (msg) => {
      calleeSession.sendChatMessage(`Echo: ${msg.text}`, 'Loopback Callee');
    },
  });

  onStep?.('1/4 Creating Caller RTCPeerConnection Offer + gathering host ICE…');
  const offerBundle = await callerSession.createBundledOffer({ iceWaitMs: 350 });
  const sealedOffer = await sealRtcSignalEnvelope(
    {
      v: 1,
      type: 'offer',
      sdp: offerBundle.sdp,
      candidates: offerBundle.candidates,
      senderPub33: callerKeys.compressedPubKey,
      ts: Date.now(),
    },
    { recipientPub64: calleeKeys.uncompressedPub64 }
  );

  onStep?.(`2/4 Sealed Offer (${sealedOffer.rawJsonBytes} B → ${sealedOffer.wireBytes} B ECDH+Gzip) — opening as Callee…`);
  const openedOffer = await openRtcSignalEnvelope(sealedOffer.bytes, {
    signalPrivHex: calleeKeys.signalPrivHex,
  });

  const answerBundle = await calleeSession.acceptOfferAndCreateBundledAnswer(
    openedOffer.payload,
    offerBundle.dtlsFp,
    { iceWaitMs: 350 }
  );

  const sealedAnswer = await sealRtcSignalEnvelope(
    {
      v: 1,
      type: 'answer',
      sdp: answerBundle.sdp,
      candidates: answerBundle.candidates,
      senderPub33: calleeKeys.compressedPubKey,
      ts: Date.now(),
    },
    { recipientPub64: callerKeys.uncompressedPub64 }
  );

  onStep?.(`3/4 Sealed Answer (${sealedAnswer.rawJsonBytes} B → ${sealedAnswer.wireBytes} B ECDH+Gzip) — verifying Callee DTLS-SRTP…`);
  const openedAnswer = await openRtcSignalEnvelope(sealedAnswer.bytes, {
    signalPrivHex: callerKeys.signalPrivHex,
  });
  const calleeFpCheck = await callerSession.applyBundledAnswer(
    openedAnswer.payload,
    answerBundle.dtlsFp
  );

  // Wire any late host candidates between the loopback pair as well
  callerSession._onTrickleCandidates = (batch) => calleeSession.applyRemoteCandidates(batch);
  calleeSession._onTrickleCandidates = (batch) => callerSession.applyRemoteCandidates(batch);
  callerSession.enableTrickleDispatch();
  calleeSession.enableTrickleDispatch();

  onStep?.('4/4 P2P DTLS-SRTP media & RTCDataChannel established!');

  return {
    callerSession,
    calleeSession,
    calleeStream,
    telemetry: {
      callerDtlsFp: offerBundle.dtlsFp,
      calleeDtlsFp: answerBundle.dtlsFp,
      dtlsVerified: calleeFpCheck.verified && answerBundle.peerDtlsCheck.verified,
      offerRawBytes: sealedOffer.rawJsonBytes,
      offerWireBytes: sealedOffer.wireBytes,
      answerRawBytes: sealedAnswer.rawJsonBytes,
      answerWireBytes: sealedAnswer.wireBytes,
      encrypted: sealedOffer.encrypted && sealedAnswer.encrypted,
    },
    cleanup() {
      callerSession.close();
      calleeSession.close();
      stopCallMediaStream(calleeStream);
    },
  };
}
