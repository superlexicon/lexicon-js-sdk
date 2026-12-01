/**
 * Lexi World Cup (`@superlexicon/sdk/lexi-world-cup`)
 *
 * Zero-dependency ABI encoders, binary wire decoders (`MatchState` 1,248B, `MatchHighlightEvent` 16B,
 * `NationRoster` 644B, `GroupStandings` 480B, `TournamentState` 1,008B), 2026 North American World Cup
 * venue/role/formation metadata, role-mismatch estimator, live probabilistic match forecast & Brier
 * skill telemetry decoders, and `LexiWorldCupClient` for SuperLexicon Subnet 1.
 */

import {
  hexToBytes,
  bytesToHex,
  utf8ToBytes,
  concatBytes,
  keccak256Hex,
  computeAddress,
  signOrderedLexiconTx,
} from './crypto.js';
import { encodeAbi, decodeAddrWord, ZERO_ADDR } from './abi.js';
import { slxNodeRpc, getDefaultNodeWsUrl } from './rpc.js';
import { slxWaitForReceipt } from './events.js';
import { fetchRegisteredHfsByType } from './identity.js';

export const HFS_TYPE_LEXI_WORLD_CUP = 'LEXI_WORLD_CUP';
export const HFS_TYPE_WORLD_CUP_PUSD_POOL = 'WORLD_CUP_PUSD_POOL';
export const LEXI_WORLD_CUP_CODE_HASH =
  '0x56bb40a69244e85789310bdec1c58101de599569225dbd20a7a346f453145d25';
export const WORLD_CUP_PUSD_POOL_CODE_HASH =
  '0x8f7fe95188c1b5ed2e07219086f426ba66d883dc356260c83b071d49becc64fe';

export const PUSD_UNIT_SCALE = 10_000; // 4 decimals: 10,000 = 1.0000 PUSD
export const PUSD_FAUCET_GRANT_UNITS = 10_000_000; // +1,000.00 PUSD

export const PUSD_MARKETS = Object.freeze({
  HOME_WIN_90: 1,
  DRAW_90: 2,
  AWAY_WIN_90: 3,
  OVER_25_90: 4,
  UNDER_25_90: 5,
  HOME_ADVANCE: 6,
  AWAY_ADVANCE: 7,
});

export const PUSD_TICKET_STATUS = Object.freeze({
  NONE: 0,
  LIVE: 1,
  WON_PAID: 2,
  LOST: 3,
  CASHED_OUT: 4,
  REFUNDED: 5,
  WON_CLAIMABLE: 6,
  LOST_SETTLEABLE: 7,
});

export function formatPusdUnits(units, { decimals = 2, withTicker = true } = {}) {
  const val = Number(units || 0) / PUSD_UNIT_SCALE;
  const formatted = val.toLocaleString('en-US', {
    minimumFractionDigits: decimals,
    maximumFractionDigits: decimals,
  });
  return withTicker ? `${formatted} PUSD` : formatted;
}

export const MATCH_PHASE = Object.freeze({
  UNINITIALIZED: 0,
  FIRST_HALF: 1,
  SECOND_HALF: 2,
  EXTRA_TIME_1: 3,
  EXTRA_TIME_2: 4,
  PENALTIES: 5,
  FINISHED: 6,
});

export const MATCH_PHASE_LABELS = Object.freeze({
  0: 'PRE-MATCH',
  1: '1ST HALF',
  2: '2ND HALF',
  3: 'EXTRA TIME 1H',
  4: 'EXTRA TIME 2H',
  5: 'PENALTY SHOOTOUT',
  6: 'FULL TIME',
});

export const STAGE_LABELS = Object.freeze({
  0: 'Exhibition Friendly',
  1: 'Group Stage',
  2: 'Round of 32',
  3: 'Round of 16',
  4: 'Quarter-Final',
  5: 'Semi-Final',
  6: 'Third-Place Playoff',
  7: 'World Cup Final',
});

export const WEATHER_SPECS = Object.freeze({
  0: { id: 0, label: 'Crisp & Dry', icon: '☀️' },
  1: { id: 1, label: 'Evening Dew (Slick Turf)', icon: '🌙' },
  2: { id: 2, label: 'Light Rain (Fast Skid)', icon: '🌦️' },
  3: { id: 3, label: 'Heavy Downpour (Waterlogged)', icon: '🌧️' },
  4: { id: 4, label: '33°C Humid Heat (Cooling Breaks)', icon: '🥵' },
  5: { id: 5, label: 'Climate-Controlled Roof Dome', icon: '🏟️' },
});

export const POS_MASKS = Object.freeze({
  GK: 1 << 0,
  CB: 1 << 1,
  LB: 1 << 2,
  RB: 1 << 3,
  WB: 1 << 4,
  DM: 1 << 5,
  CM: 1 << 6,
  AM: 1 << 7,
  LW: 1 << 8,
  RW: 1 << 9,
  SS: 1 << 10,
  ST: 1 << 11,
});

export const ROLE_SPECS = Object.freeze([
  { id: 0, code: 'GK-S', name: 'Shot-Stopper GK', naturalMask: POS_MASKS.GK, compatMask: 0 },
  { id: 1, code: 'SK', name: 'Sweeper Keeper', naturalMask: POS_MASKS.GK, compatMask: 0 },
  { id: 2, code: 'CB-X', name: 'Stopper CB', naturalMask: POS_MASKS.CB, compatMask: POS_MASKS.DM | POS_MASKS.LB | POS_MASKS.RB },
  { id: 3, code: 'CB-C', name: 'Cover CB', naturalMask: POS_MASKS.CB, compatMask: POS_MASKS.LB | POS_MASKS.RB | POS_MASKS.DM },
  { id: 4, code: 'BPD', name: 'Ball-Playing CB', naturalMask: POS_MASKS.CB, compatMask: POS_MASKS.DM | POS_MASKS.LB | POS_MASKS.RB },
  { id: 5, code: 'FB-D', name: 'Defensive Fullback', naturalMask: POS_MASKS.LB | POS_MASKS.RB, compatMask: POS_MASKS.CB | POS_MASKS.WB },
  { id: 6, code: 'WB-A', name: 'Attacking Wing-Back', naturalMask: POS_MASKS.WB | POS_MASKS.LB | POS_MASKS.RB, compatMask: POS_MASKS.LW | POS_MASKS.RW },
  { id: 7, code: 'IFB', name: 'Inverted Fullback', naturalMask: POS_MASKS.LB | POS_MASKS.RB, compatMask: POS_MASKS.DM | POS_MASKS.CM | POS_MASKS.WB },
  { id: 8, code: 'ADM', name: 'Anchor DM', naturalMask: POS_MASKS.DM, compatMask: POS_MASKS.CB | POS_MASKS.CM },
  { id: 9, code: 'DLP', name: 'Deep-Lying Playmaker', naturalMask: POS_MASKS.DM | POS_MASKS.CM, compatMask: POS_MASKS.AM },
  { id: 10, code: 'B2B', name: 'Box-to-Box CM', naturalMask: POS_MASKS.CM, compatMask: POS_MASKS.DM | POS_MASKS.AM | POS_MASKS.WB },
  { id: 11, code: 'MEZ', name: 'Mezzala CM', naturalMask: POS_MASKS.CM | POS_MASKS.AM, compatMask: POS_MASKS.LW | POS_MASKS.RW },
  { id: 12, code: 'APM', name: 'Advanced Playmaker', naturalMask: POS_MASKS.AM | POS_MASKS.CM, compatMask: POS_MASKS.SS | POS_MASKS.LW | POS_MASKS.RW },
  { id: 13, code: 'WNG', name: 'Traditional Winger', naturalMask: POS_MASKS.LW | POS_MASKS.RW, compatMask: POS_MASKS.WB | POS_MASKS.AM },
  { id: 14, code: 'IFW', name: 'Inside Forward', naturalMask: POS_MASKS.LW | POS_MASKS.RW | POS_MASKS.SS, compatMask: POS_MASKS.ST | POS_MASKS.AM },
  { id: 15, code: 'TM', name: 'Target Man ST', naturalMask: POS_MASKS.ST, compatMask: POS_MASKS.SS },
  { id: 16, code: 'PCH', name: 'Poacher ST', naturalMask: POS_MASKS.ST, compatMask: POS_MASKS.SS | POS_MASKS.LW | POS_MASKS.RW },
  { id: 17, code: 'PFW', name: 'Pressing Forward', naturalMask: POS_MASKS.ST | POS_MASKS.SS, compatMask: POS_MASKS.LW | POS_MASKS.RW | POS_MASKS.AM },
  { id: 18, code: 'F9', name: 'False Nine', naturalMask: POS_MASKS.SS | POS_MASKS.ST, compatMask: POS_MASKS.AM | POS_MASKS.LW | POS_MASKS.RW },
]);

export const DUTY_LABELS = Object.freeze({
  0: 'Defend',
  1: 'Support',
  2: 'Attack',
  3: 'Stopper',
  4: 'Cover',
});

export const FORMATION_SPECS = Object.freeze([
  {
    id: 0,
    name: '4-3-3 Gegenpress',
    slots: [
      { label: 'GK', zoneMask: POS_MASKS.GK, defaultRole: 1, x_m: 5.5, y_m: 34.0 },
      { label: 'LB', zoneMask: POS_MASKS.LB, defaultRole: 6, x_m: 28.0, y_m: 9.5 },
      { label: 'LCB', zoneMask: POS_MASKS.CB, defaultRole: 4, x_m: 24.5, y_m: 25.0 },
      { label: 'RCB', zoneMask: POS_MASKS.CB, defaultRole: 2, x_m: 24.5, y_m: 43.0 },
      { label: 'RB', zoneMask: POS_MASKS.RB, defaultRole: 6, x_m: 28.0, y_m: 58.5 },
      { label: 'DM', zoneMask: POS_MASKS.DM, defaultRole: 8, x_m: 39.0, y_m: 34.0 },
      { label: 'LCM', zoneMask: POS_MASKS.CM, defaultRole: 10, x_m: 51.5, y_m: 21.5 },
      { label: 'RCM', zoneMask: POS_MASKS.CM, defaultRole: 11, x_m: 53.0, y_m: 46.5 },
      { label: 'LW', zoneMask: POS_MASKS.LW, defaultRole: 14, x_m: 72.5, y_m: 12.5 },
      { label: 'RW', zoneMask: POS_MASKS.RW, defaultRole: 14, x_m: 72.5, y_m: 55.5 },
      { label: 'ST', zoneMask: POS_MASKS.ST, defaultRole: 16, x_m: 79.0, y_m: 34.0 },
    ],
  },
  {
    id: 1,
    name: '4-2-3-1 Control',
    slots: [
      { label: 'GK', zoneMask: POS_MASKS.GK, defaultRole: 1, x_m: 5.5, y_m: 34.0 },
      { label: 'LB', zoneMask: POS_MASKS.LB, defaultRole: 6, x_m: 27.5, y_m: 10.0 },
      { label: 'LCB', zoneMask: POS_MASKS.CB, defaultRole: 4, x_m: 24.0, y_m: 25.0 },
      { label: 'RCB', zoneMask: POS_MASKS.CB, defaultRole: 2, x_m: 24.0, y_m: 43.0 },
      { label: 'RB', zoneMask: POS_MASKS.RB, defaultRole: 5, x_m: 26.5, y_m: 58.0 },
      { label: 'LDM', zoneMask: POS_MASKS.DM, defaultRole: 8, x_m: 40.0, y_m: 25.5 },
      { label: 'RDM', zoneMask: POS_MASKS.DM, defaultRole: 9, x_m: 41.5, y_m: 42.5 },
      { label: 'CAM', zoneMask: POS_MASKS.AM, defaultRole: 12, x_m: 62.5, y_m: 34.0 },
      { label: 'LAM', zoneMask: POS_MASKS.LW, defaultRole: 14, x_m: 68.5, y_m: 13.0 },
      { label: 'RAM', zoneMask: POS_MASKS.RW, defaultRole: 13, x_m: 68.5, y_m: 55.0 },
      { label: 'ST', zoneMask: POS_MASKS.ST, defaultRole: 16, x_m: 79.5, y_m: 34.0 },
    ],
  },
  { id: 2, name: '4-4-2 Classic', slots: [] },
  { id: 3, name: '4-1-4-1 Low Block', slots: [] },
  { id: 4, name: '5-4-1 Compact Bus', slots: [] },
  { id: 5, name: '3-5-2 Wing-Back', slots: [] },
  { id: 6, name: '3-4-2-1 Box Midfield', slots: [] },
  { id: 7, name: '4-2-4 Late Overload', slots: [] },
]);

export const TACTICAL_STYLE_LABELS = Object.freeze({
  0: 'Short Tiki-Taka Buildup',
  1: 'Balanced Progression',
  2: 'Touchline Wing Crosses',
  3: 'Direct Low-Block Counter',
  4: 'Long Target-Man Lobs',
  5: 'Shield & Clock-Burn',
});

export const VENUES_2026 = Object.freeze([
  { id: 0, name: 'Estadyo Azteka', city: 'Mexico City, MEX', altitude_m: 2240, dome: false },
  { id: 1, name: 'Estadyo Akronn', city: 'Guadalajara, MEX', altitude_m: 1566, dome: false },
  { id: 2, name: 'Estadyo Monterrey', city: 'Monterrey, MEX', altitude_m: 540, dome: false },
  { id: 3, name: 'BMO Lakeshore', city: 'Toronto, CAN', altitude_m: 76, dome: false },
  { id: 4, name: 'BC Pacific Dome', city: 'Vancouver, CAN', altitude_m: 12, dome: true },
  { id: 5, name: 'MetLyfe Meadowlands', city: 'New York/NJ, USA', altitude_m: 10, dome: false },
  { id: 6, name: 'SoFy Hollywood Canopy', city: 'Los Angeles, USA', altitude_m: 40, dome: true },
  { id: 7, name: 'Arlington Grand Dome', city: 'Dallas, USA', altitude_m: 184, dome: true },
  { id: 8, name: 'HardRokk Palms', city: 'Miami, USA', altitude_m: 4, dome: false },
  { id: 9, name: 'Peachtree Roof Arena', city: 'Atlanta, USA', altitude_m: 310, dome: true },
  { id: 10, name: 'Bayou Reliant Dome', city: 'Houston, USA', altitude_m: 15, dome: true },
  { id: 11, name: 'Puget Sound Field', city: 'Seattle, USA', altitude_m: 8, dome: false },
  { id: 12, name: 'Santa Klara Bowl', city: 'San Francisco, USA', altitude_m: 22, dome: false },
  { id: 13, name: 'Liberty Bell Park', city: 'Philadelphia, USA', altitude_m: 12, dome: false },
  { id: 14, name: 'Foxboro Commons', city: 'Boston, USA', altitude_m: 82, dome: false },
  { id: 15, name: 'Heartland Arrow Bowl', city: 'Kansas City, USA', altitude_m: 260, dome: false },
]);

export const HIGHLIGHT_TYPES = Object.freeze({
  1: { code: 'KICKOFF', icon: '🏁', label: 'Kickoff', tone: 'info' },
  2: { code: 'GOAL', icon: '⚽', label: 'GOAL!', tone: 'goal' },
  3: { code: 'OWN_GOAL', icon: '⚽', label: 'OWN GOAL!', tone: 'goal' },
  4: { code: 'PENALTY_GOAL', icon: '🎯', label: 'PENALTY GOAL!', tone: 'goal' },
  5: { code: 'PENALTY_MISSED', icon: '🧤', label: 'Penalty Saved / Missed', tone: 'warn' },
  6: { code: 'WOODWORK', icon: '🥅', label: 'Off the Woodwork!', tone: 'warn' },
  7: { code: 'BIG_SAVE', icon: '🧤', label: 'Big Goalkeeper Save', tone: 'cyan' },
  8: { code: 'YELLOW_CARD', icon: '🟨', label: 'Yellow Card', tone: 'amber' },
  9: { code: 'SECOND_YELLOW_RED', icon: '🟨🟥', label: '2nd Yellow — Sent Off!', tone: 'red' },
  10: { code: 'DIRECT_RED', icon: '🟥', label: 'Straight Red Card!', tone: 'red' },
  11: { code: 'INJURY_KNOCK', icon: '🩹', label: 'Minor Contact Knock', tone: 'amber' },
  12: { code: 'INJURY_FORCED_SUB', icon: '🚑', label: 'Injury Substitution', tone: 'red' },
  13: { code: 'TACTICAL_SUB', icon: '🔄', label: 'Tactical Substitution', tone: 'info' },
  14: { code: 'COACH_TACTIC_SHIFT', icon: '📋', label: 'Coach Tactical Shift', tone: 'violet' },
  15: { code: 'VAR_OVERTURN', icon: '🖥️', label: 'VAR Review — Overturned', tone: 'violet' },
  16: { code: 'COOLING_BREAK', icon: '💧', label: 'Official Hydration Break', tone: 'cyan' },
  17: { code: 'HALFTIME', icon: '⏱️', label: 'Half-Time Whistle', tone: 'info' },
  18: { code: 'FULLTIME', icon: '🏆', label: 'Full-Time Whistle', tone: 'emerald' },
  19: { code: 'SHOOTOUT_RESULT', icon: '🏆', label: 'Penalty Shootout Decided', tone: 'goal' },
});

export const LEXI_WORLD_CUP_TOPICS = Object.freeze({
  Initialized: keccak256Hex(utf8ToBytes('LexiWorldCupInitialized(address,address,uint64,bytes32)')).toLowerCase(),
  MatchStarted: keccak256Hex(utf8ToBytes('MatchStarted(uint64,uint64,uint64,uint64,bytes32)')).toLowerCase(),
  MatchWindowStepped: keccak256Hex(utf8ToBytes('MatchWindowStepped(uint64,uint64,uint64,uint64,uint64,uint64)')).toLowerCase(),
  MatchFinalized: keccak256Hex(utf8ToBytes('MatchFinalized(uint64,uint64,uint64,uint64,uint64,uint64,uint64,bytes32)')).toLowerCase(),
  WorldCupCompleted: keccak256Hex(utf8ToBytes('WorldCupCompleted(uint64,uint64,uint64,uint64,bytes32)')).toLowerCase(),
  SquadCohortEvolved: keccak256Hex(utf8ToBytes('SquadCohortEvolved(uint64,uint64,bytes)')).toLowerCase(),
});

export const LexiWorldCupAbi = Object.freeze({
  initialize(idReg, vrfBeacon, minVals, title) {
    return encodeAbi('initialize(address,address,uint64,string)', [
      ['address', idReg],
      ['address', vrfBeacon],
      ['uint64', BigInt(minVals)],
      ['string', String(title || 'Lexi World Cup 2026')],
    ]);
  },
  startExhibitionMatch(homeTeam, awayTeam, venueId, isKnockout = false) {
    return encodeAbi('startExhibitionMatch(uint64,uint64,uint64,bool)', [
      ['uint64', BigInt(homeTeam)],
      ['uint64', BigInt(awayTeam)],
      ['uint64', BigInt(venueId)],
      ['bool', Boolean(isKnockout)],
    ]);
  },
  startCustomLineupMatch(homeTeam, awayTeam, venueId, isKnockout, homeXi11, awayXi11) {
    const hBytes = new Uint8Array(11);
    const aBytes = new Uint8Array(11);
    for (let i = 0; i < 11; i++) {
      hBytes[i] = Number(homeXi11?.[i] ?? i) & 0xff;
      aBytes[i] = Number(awayXi11?.[i] ?? i) & 0xff;
    }
    return encodeAbi('startCustomLineupMatch(uint64,uint64,uint64,bool,bytes,bytes)', [
      ['uint64', BigInt(homeTeam)],
      ['uint64', BigInt(awayTeam)],
      ['uint64', BigInt(venueId)],
      ['bool', Boolean(isKnockout)],
      ['bytes', hBytes],
      ['bytes', aBytes],
    ]);
  },
  startWorldCupSeason() {
    return encodeAbi('startWorldCupSeason()', []);
  },
  stepTournamentIfIdle() {
    return encodeAbi('stepTournamentIfIdle()', []);
  },
  submitMatchForecast(matchId, outcomePick) {
    return encodeAbi('submitMatchForecast(uint64,uint64)', [
      ['uint64', BigInt(matchId)],
      ['uint64', BigInt(outcomePick)],
    ]);
  },
  getMatchState(matchId = 0) {
    return encodeAbi('getMatchState(uint64)', [['uint64', BigInt(matchId)]]);
  },
  getMatchShockState(matchId = 0) {
    return encodeAbi('getMatchShockState(uint64)', [['uint64', BigInt(matchId)]]);
  },
  getLiveMatchForecast(matchId = 0) {
    return encodeAbi('getLiveMatchForecast(uint64)', [['uint64', BigInt(matchId)]]);
  },
  getMatchForecastHistory(matchId = 0) {
    return encodeAbi('getMatchForecastHistory(uint64)', [['uint64', BigInt(matchId)]]);
  },
  getMatchForecastTally(matchId = 0, forecasterAddr = ZERO_ADDR) {
    return encodeAbi('getMatchForecastTally(uint64,address)', [
      ['uint64', BigInt(matchId)],
      ['address', forecasterAddr || ZERO_ADDR],
    ]);
  },
  getMatchHighlights(matchId) {
    return encodeAbi('getMatchHighlights(uint64)', [['uint64', BigInt(matchId)]]);
  },
  getGroupStandings() {
    return encodeAbi('getGroupStandings()', []);
  },
  getTournamentState() {
    return encodeAbi('getTournamentState()', []);
  },
  getNationDynamics() {
    return encodeAbi('getNationDynamics()', []);
  },
  getNationRoster(teamId) {
    return encodeAbi('getNationRoster(uint64)', [['uint64', BigInt(teamId)]]);
  },
  getPopulationMeta() {
    return encodeAbi('getPopulationMeta()', []);
  },
  vrfBeacon() {
    return encodeAbi('vrfBeacon()', []);
  },
  lsmWeightsHash() {
    return encodeAbi('lsmWeightsHash()', []);
  },
  hfsType() {
    return encodeAbi('hfsType()', []);
  },
});

function unwrapAbiBytes(hex) {
  if (!hex || hex === '0x') return new Uint8Array(0);
  const raw = hexToBytes(hex);
  if (raw.length < 64) return new Uint8Array(0);
  let len = 0;
  for (let i = 56; i < 64; i++) {
    len = (len << 8) | raw[i];
  }
  return raw.slice(64, 64 + len);
}

function readFixedUtf8(bytes, offset, maxLen) {
  const sub = bytes.slice(offset, offset + maxLen);
  let end = sub.indexOf(0);
  if (end < 0) end = sub.length;
  return new TextDecoder().decode(sub.slice(0, end)).trim();
}

function countBits32(x) {
  let v = x >>> 0;
  let c = 0;
  while (v) {
    v &= v - 1;
    c++;
  }
  return c;
}

export function formatPositionMask(mask) {
  const tags = [];
  const entries = [
    ['GK', POS_MASKS.GK],
    ['CB', POS_MASKS.CB],
    ['LB', POS_MASKS.LB],
    ['RB', POS_MASKS.RB],
    ['WB', POS_MASKS.WB],
    ['DM', POS_MASKS.DM],
    ['CM', POS_MASKS.CM],
    ['AM', POS_MASKS.AM],
    ['LW', POS_MASKS.LW],
    ['RW', POS_MASKS.RW],
    ['SS', POS_MASKS.SS],
    ['ST', POS_MASKS.ST],
  ];
  for (const [lbl, bit] of entries) {
    if ((mask & bit) !== 0) tags.push(lbl);
  }
  return tags.length ? tags.join('/') : 'UTIL';
}

export function formatFootLabel(footCode) {
  switch (footCode) {
    case 0:
      return 'Right';
    case 1:
      return 'Left';
    case 2:
      return 'Two-Footed';
    case 3:
      return 'Right Only';
    case 4:
      return 'Left Only';
    default:
      return 'Right';
  }
}

/**
 * Exact client-side mirror of `evaluate_role_fit` 4-channel mismatch telemetry in `venues_and_roles.rs`
 * so the Lineup Lab shows live familiarity, hesitation delay, spatial drift, and foul risk before kickoff!
 */
export function estimateRoleCompatibility(player, slotZoneMask, slotRoleId) {
  const role = ROLE_SPECS[slotRoleId] || ROLE_SPECS[10];
  const pMask = Number(player?.primaryPosMask || 0);
  const gkMismatch = (slotZoneMask === POS_MASKS.GK) !== ((pMask & POS_MASKS.GK) !== 0);

  let familiarityBps;
  if (gkMismatch) {
    familiarityBps = 1800;
  } else if ((pMask & slotZoneMask) !== 0 && player?.prefRole === slotRoleId) {
    familiarityBps = 10000;
  } else if ((pMask & slotZoneMask) !== 0 || (pMask & role.naturalMask) !== 0) {
    familiarityBps = 9300;
  } else if ((pMask & role.compatMask) !== 0) {
    familiarityBps = 7600;
  } else {
    familiarityBps = 3500;
  }

  const deficit = 10000 - familiarityBps;
  const effectiveOvr = Math.max(12, Math.round(((player?.baseOvr || 75) * familiarityBps) / 10000));
  const hesitationMs = Math.round((deficit * 88) / 1000);
  const spatialDrift_m = Number(((8 + (deficit * 175) / 10000) / 10).toFixed(1));
  const clumsyFoulMult = Number(((10000 + deficit * 3) / 10000).toFixed(2));

  let tier = 'natural';
  if (familiarityBps < 5000) tier = 'severe';
  else if (familiarityBps < 8800) tier = 'makeshift';

  return {
    familiarityPct: Math.round(familiarityBps / 100),
    familiarityBps,
    effectiveOvr,
    hesitationMs,
    spatialDrift_m,
    clumsyFoulMult,
    tier,
  };
}

function decodeTacticsSlice(b, off) {
  const dv = new DataView(b.buffer, b.byteOffset + off, 16);
  const formation = b[off];
  const style = b[off + 1];
  const lineHeightDm = dv.getInt16(2, false);
  return {
    formation,
    formationName: FORMATION_SPECS[formation]?.name || `Formation #${formation}`,
    style,
    styleName: TACTICAL_STYLE_LABELS[style] || 'Balanced',
    lineHeight_m: Number((lineHeightDm / 10).toFixed(1)),
    pressingPct: Math.round(dv.getUint16(4, false) / 100),
    tempoPct: Math.round(dv.getUint16(6, false) / 100),
    directnessPct: Math.round(dv.getUint16(8, false) / 100),
    widthPct: Math.round(dv.getUint16(10, false) / 100),
    offsideTrap: b[off + 12] !== 0,
    gkRushCorners: b[off + 13] !== 0,
  };
}

function decodeBoxStatsSlice(b, off) {
  const dv = new DataView(b.buffer, b.byteOffset + off, 24);
  const passesAtt = dv.getUint16(2, false);
  const passesCmp = dv.getUint16(4, false);
  return {
    possEvents: dv.getUint16(0, false),
    passesAtt,
    passesCmp,
    passPct: passesAtt > 0 ? Math.round((passesCmp * 100) / passesAtt) : 0,
    shots: b[off + 6],
    shotsOnTarget: b[off + 7],
    xg: Number((dv.getUint16(8, false) / 100).toFixed(2)),
    tacklesWon: b[off + 10],
    interceptions: b[off + 11],
    fouls: b[off + 12],
    yellows: b[off + 13],
    reds: b[off + 14],
    corners: b[off + 15],
    offsides: b[off + 16],
    saves: b[off + 17],
    injuries: b[off + 18],
  };
}

function decodePlayerSlotSlice(b, off, slotIdx, isHome) {
  const dv = new DataView(b.buffer, b.byteOffset + off, 32);
  const roleId = b[off + 1];
  const flags = b[off + 3];
  const roleSpec = ROLE_SPECS[roleId] || ROLE_SPECS[10];
  return {
    slotIdx,
    side: isHome ? 0 : 1,
    squadIdx: b[off],
    roleId,
    roleCode: roleSpec.code,
    roleName: roleSpec.name,
    duty: b[off + 2],
    dutyName: DUTY_LABELS[b[off + 2]] || 'Support',
    flags,
    hasYellow: (flags & 1) !== 0,
    isSentOff: (flags & 2) !== 0,
    hasMinorKnock: (flags & 4) !== 0,
    x_m: Number((dv.getInt16(4, false) / 10).toFixed(1)),
    y_m: Number((dv.getInt16(6, false) / 10).toFixed(1)),
    headingDeg: dv.getInt16(8, false),
    instantStaminaPct: Math.round(dv.getUint16(10, false) / 100),
    staminaCapacityPct: Math.min(100, Math.round((dv.getUint16(12, false) * 100) / 46000)),
    effortPct: Math.round(dv.getUint16(14, false) / 100),
    daySharpnessPct: Math.round(dv.getUint16(16, false) / 100),
    knockRemEvents: b[off + 18],
    goals: b[off + 19],
    assists: b[off + 20],
    tacklesAndSaves: b[off + 21],
    shotsAndKeyPasses: b[off + 22],
    foulsCommitted: b[off + 23],
    rating: Number((dv.getUint16(24, false) / 100).toFixed(2)),
  };
}

export function decodeMatchStateHex(hex) {
  const b = unwrapAbiBytes(hex);
  if (b.length < 1248) return null;
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);

  const statsHome = decodeBoxStatsSlice(b, 124);
  const statsAway = decodeBoxStatsSlice(b, 148);
  const totPoss = statsHome.possEvents + statsAway.possEvents;
  statsHome.possessionPct = totPoss > 0 ? Math.round((statsHome.possEvents * 100) / totPoss) : 50;
  statsAway.possessionPct = 100 - statsHome.possessionPct;

  const lineupHome = [];
  const lineupAway = [];
  for (let p = 0; p < 11; p++) {
    lineupHome.push(decodePlayerSlotSlice(b, 176 + p * 32, p, true));
    lineupAway.push(decodePlayerSlotSlice(b, 176 + (11 + p) * 32, p, false));
  }

  const venueId = b[21];
  const weatherId = b[52];
  const clockSec = dv.getUint16(28, false);

  return {
    matchId: Number(dv.getBigUint64(0, false)),
    tournamentId: Number(dv.getBigUint64(8, false)),
    stageCode: b[16],
    stageLabel: STAGE_LABELS[b[16]] || 'Match',
    isKnockout: b[17] !== 0,
    phase: b[18],
    phaseLabel: MATCH_PHASE_LABELS[b[18]] || 'LIVE',
    homeTeam: b[19],
    awayTeam: b[20],
    venueId,
    venue: VENUES_2026[venueId % 16] || VENUES_2026[5],
    kickoffSecondHalfTeam: b[22],
    windowSeq: dv.getUint32(24, false),
    clockSec,
    clockFormatted: `${Math.floor(clockSec / 60)}:${String(clockSec % 60).padStart(2, '0')}`,
    minute: Math.floor(clockSec / 60),
    halfStoppageSec: dv.getUint16(30, false),
    halfStoppageMin: Math.ceil(dv.getUint16(30, false) / 60),
    scoreHome: b[32],
    scoreAway: b[33],
    pensHome: b[34],
    pensAway: b[35],
    reg90Recorded: b[23] !== 0,
    reg90ScoreHome: b[66],
    reg90ScoreAway: b[67],
    telemetryEpoch: dv.getUint16(122, false),
    possTeam: b[36],
    carrierSlot: b[37],
    lastPasserSlot: b[38],
    setPieceKind: b[39],
    transitionCounterSteps: b[40],
    coolingBreaksDone: b[41],
    ballX_m: Number((dv.getInt16(42, false) / 10).toFixed(1)),
    ballY_m: Number((dv.getInt16(44, false) / 10).toFixed(1)),
    ballZ_cm: dv.getInt16(46, false),
    momentumHomePct: Math.round(dv.getUint16(48, false) / 100),
    momentumAwayPct: Math.round(dv.getUint16(50, false) / 100),
    env: {
      weatherId,
      weather: WEATHER_SPECS[weatherId] || WEATHER_SPECS[0],
      requiresCoolingBreak: b[53] !== 0,
      airDensityPct: Number((dv.getUint16(54, false) / 100).toFixed(1)),
      turfSkidPct: Number((dv.getUint16(56, false) / 100).toFixed(1)),
      groundDragPct: Number((dv.getUint16(58, false) / 100).toFixed(1)),
      staminaDrainPct: Number((dv.getUint16(60, false) / 100).toFixed(1)),
      aerobicRecovPct: Number((dv.getUint16(62, false) / 100).toFixed(1)),
    },
    referee: {
      strictnessPct: Math.round(dv.getUint16(68, false) / 100),
      cardBiasPct: Math.round(dv.getUint16(70, false) / 100),
      advantagePct: Math.round(dv.getUint16(72, false) / 100),
      varRigorPct: Math.round(dv.getUint16(74, false) / 100),
    },
    tacticsHome: decodeTacticsSlice(b, 76),
    tacticsAway: decodeTacticsSlice(b, 92),
    subsUsedHome: b[108],
    subsUsedAway: b[109],
    subWindowsHome: b[110],
    subWindowsAway: b[111],
    benchUsedHomeMask: dv.getUint32(112, false),
    benchUsedAwayMask: dv.getUint32(116, false),
    eventCount: dv.getUint16(120, false),
    statsHome,
    statsAway,
    lineupHome,
    lineupAway,
    vrfChainRoot: bytesToHex(b.slice(880, 912)),
    pendingVrfReq: bytesToHex(b.slice(912, 944)),
    liveEloHome: dv.getUint16(944, false),
    liveEloAway: dv.getUint16(946, false),
    formHomeBps: dv.getUint16(948, false) || 10000,
    formAwayBps: dv.getUint16(950, false) || 10000,
    formHomePct: Number(((dv.getUint16(948, false) || 10000) / 100).toFixed(1)),
    formAwayPct: Number(((dv.getUint16(950, false) || 10000) / 100).toFixed(1)),
    fatigueHomeBps: dv.getUint16(952, false),
    fatigueAwayBps: dv.getUint16(954, false),
    fatigueHomePct: Math.round(dv.getUint16(952, false) / 100),
    fatigueAwayPct: Math.round(dv.getUint16(954, false) / 100),
    suspHomeMask: dv.getUint32(956, false),
    suspAwayMask: dv.getUint32(960, false),
    suspHomeCount: countBits32(dv.getUint32(956, false)),
    suspAwayCount: countBits32(dv.getUint32(960, false)),
  };
}

export function decodeMatchHighlightsHex(hex) {
  const b = unwrapAbiBytes(hex);
  const out = [];
  for (let off = 0; off + 16 <= b.length; off += 16) {
    const dv = new DataView(b.buffer, b.byteOffset + off, 16);
    const kind = b[off + 2];
    const spec = HIGHLIGHT_TYPES[kind] || { code: `EVT_${kind}`, icon: '•', label: 'Match Event', tone: 'info' };
    out.push({
      seq: out.length + 1,
      minute: b[off],
      sec: b[off + 1],
      clock: `${b[off]}'${String(b[off + 1]).padStart(2, '0')}"`,
      kind,
      code: spec.code,
      icon: spec.icon,
      label: spec.label,
      tone: spec.tone,
      team: b[off + 3],
      primaryPlayer: b[off + 4],
      secondaryPlayer: b[off + 5],
      x_m: Number((dv.getInt16(6, false) / 10).toFixed(1)),
      y_m: Number((dv.getInt16(8, false) / 10).toFixed(1)),
      xg: Number((b[off + 10] / 100).toFixed(2)),
      scoreHome: b[off + 11],
      scoreAway: b[off + 12],
    });
  }
  return out;
}

const CULTURE_LABELS = Object.freeze([
  'Hispanic Pyramid',
  'Lusophone Pyramid',
  'Francophone Pyramid',
  'Germanic Pyramid',
  'Dutch-Carib Pyramid',
  'Anglophone Pyramid',
  'Nordic Pyramid',
  'Slavic-Balkan Pyramid',
  'Maghreb & Arab Pyramid',
  'Persian Pyramid',
  'Turkic-Central Asian Pyramid',
  'Korean Pyramid',
  'Japanese Pyramid',
  'West African (FR) Pyramid',
  'West African (EN) Pyramid',
  'Southern African Pyramid',
]);

const POT_GRADE_LABELS = Object.freeze({
  1: 'C',
  2: 'B',
  3: 'A',
  4: 'S+',
});

export function decodeNationRosterHex(hex) {
  const b = unwrapAbiBytes(hex);
  if (b.length < 632) return null;
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  const hasDynTail = b.length >= 644;
  const hasGenV3Tail = b.length >= 868;
  const headerElo = dv.getUint16(2, false);
  const baseElo = hasDynTail ? dv.getUint16(632, false) || headerElo : headerElo;
  const liveElo = hasDynTail ? dv.getUint16(634, false) || headerElo : headerElo;
  const formBps = hasDynTail ? dv.getUint16(636, false) || 10000 : 10000;
  const fatigueBps = hasDynTail ? dv.getUint16(638, false) : 0;
  const suspendedMask = hasDynTail ? dv.getUint32(640, false) : 0;

  const generationSeq = hasGenV3Tail ? dv.getUint32(644, false) : 0;
  const academyDepthX10 = hasGenV3Tail ? b[648] : 20;
  const cultureId = hasGenV3Tail ? b[649] : 0;

  const players = [];
  let wonderkidCount = 0;
  let academyGradCount = 0;
  let unscoutedCount = 0;

  for (let i = 0; i < 18; i++) {
    const off = 56 + i * 32;
    const primaryPosMask = (b[off + 24] << 8) | b[off + 25];
    const prefRole = b[off + 26];
    const roleSpec = ROLE_SPECS[prefRole] || ROLE_SPECS[10];
    const scoutedOvr = b[off + 27];
    const age = b[off + 30];

    let playerUid = i + 1;
    let ovrLow = scoutedOvr;
    let ovrHigh = scoutedOvr;
    let scoutingConfidencePct = 100;
    let isWonderkid = false;
    let isAcademyGrad = false;
    let potentialGrade = 'B';
    let wcMinutes = 180;
    let careerCaps = 0;
    let careerGoals = 0;

    if (hasGenV3Tail) {
      const v3 = 652 + i * 12;
      playerUid = dv.getUint32(v3, false);
      ovrLow = b[v3 + 4];
      ovrHigh = b[v3 + 5];
      scoutingConfidencePct = b[v3 + 6];
      const pubFlags = b[v3 + 7];
      isWonderkid = (pubFlags & 0x02) !== 0;
      isAcademyGrad = (pubFlags & 0x04) !== 0;
      const tierCode = (pubFlags >> 4) & 0x0f;
      potentialGrade = POT_GRADE_LABELS[tierCode] || 'B';
      wcMinutes = dv.getUint16(v3 + 8, false);
      careerCaps = b[v3 + 10];
      careerGoals = b[v3 + 11];
    }

    const isFullyScouted = scoutingConfidencePct >= 100 || ovrLow === ovrHigh;
    if (isWonderkid) wonderkidCount++;
    if (isAcademyGrad) academyGradCount++;
    if (!isFullyScouted) unscoutedCount++;

    players.push({
      squadIdx: i,
      playerUid,
      isStarterDefault: i < 11,
      isSuspended: (suspendedMask & (1 << i)) !== 0,
      name: readFixedUtf8(b, off, 24),
      primaryPosMask,
      posLabel: formatPositionMask(primaryPosMask),
      prefRole,
      prefRoleCode: roleSpec.code,
      prefRoleName: roleSpec.name,
      baseOvr: scoutedOvr,
      ovrLow,
      ovrHigh,
      scoutingConfidencePct,
      isFullyScouted,
      ovrBandLabel: isFullyScouted ? `${scoutedOvr}` : `${ovrLow}–${ovrHigh}`,
      isWonderkid,
      isAcademyGrad,
      potentialGrade,
      wcMinutes,
      careerCaps,
      careerGoals,
      heightCm: b[off + 28],
      weightKg: b[off + 29],
      age,
      foot: b[off + 31],
      footLabel: formatFootLabel(b[off + 31]),
    });
  }
  const groupIdx = b[1];
  return {
    id: b[0],
    groupIdx,
    groupLetter: String.fromCharCode(65 + (groupIdx % 12)),
    worldElo: liveElo,
    baseElo,
    liveElo,
    eloDelta: liveElo - baseElo,
    formBps,
    formPct: Number((formBps / 100).toFixed(1)),
    fatigueBps,
    fatiguePct: Math.round(fatigueBps / 100),
    suspendedMask,
    suspendedCount: countBits32(suspendedMask),
    generationSeq,
    academyDepthX10,
    cultureId,
    cultureLabel: CULTURE_LABELS[cultureId % CULTURE_LABELS.length] || 'National Pyramid',
    wonderkidCount,
    academyGradCount,
    unscoutedCount,
    code: readFixedUtf8(b, 4, 4),
    name: readFixedUtf8(b, 8, 24),
    coachName: readFixedUtf8(b, 32, 24),
    players,
  };
}

export function decodeNationDynamicsHex(hex) {
  const b = unwrapAbiBytes(hex);
  if (b.length < 576) return [];
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  const rows = [];
  for (let t = 0; t < 48; t++) {
    const o = t * 12;
    const liveElo = dv.getUint16(o, false);
    const baseElo = dv.getUint16(o + 2, false) || liveElo;
    const formBps = dv.getUint16(o + 4, false) || 10000;
    const fatigueBps = dv.getUint16(o + 6, false);
    const suspendedMask = dv.getUint32(o + 8, false);
    rows.push({
      teamId: t,
      liveElo,
      baseElo,
      eloDelta: liveElo - baseElo,
      formBps,
      formPct: Number((formBps / 100).toFixed(1)),
      fatigueBps,
      fatiguePct: Math.round(fatigueBps / 100),
      suspendedMask,
      suspendedCount: countBits32(suspendedMask),
    });
  }
  return rows;
}

function applyDynamicsToRoster(roster, dynRow) {
  if (!roster || !dynRow) return roster;
  roster.worldElo = dynRow.liveElo;
  roster.liveElo = dynRow.liveElo;
  roster.baseElo = dynRow.baseElo;
  roster.eloDelta = dynRow.eloDelta;
  roster.formBps = dynRow.formBps;
  roster.formPct = dynRow.formPct;
  roster.fatigueBps = dynRow.fatigueBps;
  roster.fatiguePct = dynRow.fatiguePct;
  roster.suspendedMask = dynRow.suspendedMask;
  roster.suspendedCount = dynRow.suspendedCount;
  if (Array.isArray(roster.players)) {
    for (let i = 0; i < roster.players.length; i++) {
      roster.players[i].isSuspended = (dynRow.suspendedMask & (1 << i)) !== 0;
    }
  }
  return roster;
}

export const FORECAST_OUTCOMES = Object.freeze({
  HOME_WIN_90: 1,
  DRAW_90: 2,
  AWAY_WIN_90: 3,
});

export function formatProbabilityBps(probBps) {
  const p = Math.max(0, Math.min(10000, Number(probBps || 0)));
  return {
    probBps: p,
    probPct: `${(p / 100).toFixed(1)}%`,
  };
}

export function decodeLiveMatchForecastHex(hex) {
  const b = unwrapAbiBytes(hex);
  if (b.length < 48) return null;
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  const pHomeWin90Bps = dv.getUint16(16, false);
  const pDraw90Bps = dv.getUint16(18, false);
  const pAwayWin90Bps = dv.getUint16(20, false);
  const pHomeAdvanceBps = dv.getUint16(22, false);
  const pAwayAdvanceBps = dv.getUint16(24, false);
  const pOver25Bps = dv.getUint16(26, false);
  const pBttsYesBps = dv.getUint16(28, false);
  return {
    matchId: Number(dv.getBigUint64(0, false)),
    windowSeq: dv.getUint32(8, false),
    clockSec: dv.getUint16(12, false),
    telemetryEpoch: dv.getUint16(14, false),
    pHomeWin90Bps,
    pDraw90Bps,
    pAwayWin90Bps,
    pHomeAdvanceBps,
    pAwayAdvanceBps,
    pOver25Bps,
    pBttsYesBps,
    pNextGoalHomeBps: dv.getUint16(30, false),
    pNextGoalNoneBps: dv.getUint16(32, false),
    pNextGoalAwayBps: dv.getUint16(34, false),
    remXgHome: Number((dv.getUint16(36, false) / 1000).toFixed(2)),
    remXgAway: Number((dv.getUint16(38, false) / 1000).toFixed(2)),
    effStrengthHomePct: Number((dv.getUint16(40, false) / 100).toFixed(1)),
    effStrengthAwayPct: Number((dv.getUint16(42, false) / 100).toFixed(1)),
    isDangerState: b[44] !== 0,
    phase: b[45],
    homeWinPct: formatProbabilityBps(pHomeWin90Bps).probPct,
    drawPct: formatProbabilityBps(pDraw90Bps).probPct,
    awayWinPct: formatProbabilityBps(pAwayWin90Bps).probPct,
    homeAdvancePct: formatProbabilityBps(pHomeAdvanceBps).probPct,
    awayAdvancePct: formatProbabilityBps(pAwayAdvanceBps).probPct,
    over25Pct: formatProbabilityBps(pOver25Bps).probPct,
    under25Pct: formatProbabilityBps(10000 - pOver25Bps).probPct,
    bttsYesPct: formatProbabilityBps(pBttsYesBps).probPct,
  };
}

export function decodeMatchForecastHistoryHex(hex) {
  const b = unwrapAbiBytes(hex);
  const ticks = [];
  for (let off = 0; off + 12 <= b.length; off += 12) {
    const dv = new DataView(b.buffer, b.byteOffset + off, 12);
    const flags = b[off + 3];
    ticks.push({
      windowSeq: dv.getUint16(0, false),
      minute: b[off + 2],
      flags,
      hadGoal: (flags & 1) !== 0,
      hadRed: (flags & 2) !== 0,
      hadPenalty: (flags & 4) !== 0,
      isCompleted: (flags & 8) !== 0,
      pHomeWin90Bps: dv.getUint16(4, false),
      pDraw90Bps: dv.getUint16(6, false),
      pAwayWin90Bps: dv.getUint16(8, false),
      pOver25Bps: dv.getUint16(10, false),
    });
  }
  return ticks;
}

export function decodeMatchForecastTallyHex(hex) {
  const b = unwrapAbiBytes(hex);
  if (b.length < 32) {
    return {
      homePicks: 0,
      drawPicks: 0,
      awayPicks: 0,
      totalPicks: 0,
      homeConsensusPct: 0,
      drawConsensusPct: 0,
      awayConsensusPct: 0,
      myPick: 0,
      myEvalState: 0,
      mySnapProbPct: '—',
      evaluatedCount: 0,
      correctCalls: 0,
      accuracyRatePct: '—',
      meanBrierSkill: '—',
    };
  }
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  const homePicks = dv.getUint32(0, false);
  const drawPicks = dv.getUint32(4, false);
  const awayPicks = dv.getUint32(8, false);
  const totalPicks = homePicks + drawPicks + awayPicks;
  const myPick = b[12];
  const myEvalState = b[13];
  const mySnapBps = dv.getUint16(14, false);
  const evaluatedCount = dv.getUint32(16, false);
  const correctCalls = dv.getUint32(20, false);
  const brierSkillSum = dv.getUint32(24, false);

  return {
    homePicks,
    drawPicks,
    awayPicks,
    totalPicks,
    homeConsensusPct: totalPicks > 0 ? Math.round((homePicks * 100) / totalPicks) : 0,
    drawConsensusPct: totalPicks > 0 ? Math.round((drawPicks * 100) / totalPicks) : 0,
    awayConsensusPct: totalPicks > 0 ? Math.max(0, 100 - Math.round((homePicks * 100) / totalPicks) - Math.round((drawPicks * 100) / totalPicks)) : 0,
    myPick,
    myEvalState,
    mySnapProbPct: myPick > 0 ? `${(mySnapBps / 100).toFixed(1)}%` : '—',
    evaluatedCount,
    correctCalls,
    accuracyRatePct: evaluatedCount > 0 ? `${Math.round((correctCalls * 100) / evaluatedCount)}%` : '—',
    meanBrierSkill: evaluatedCount > 0 ? (brierSkillSum / (evaluatedCount * 1000)).toFixed(3) : '—',
  };
}

export function decodeGroupStandingsHex(hex) {
  const b = unwrapAbiBytes(hex);
  if (b.length < 480) return [];
  const rows = [];
  for (let t = 0; t < 48; t++) {
    const off = t * 10;
    const gf = b[off + 7];
    const ga = b[off + 8];
    rows.push({
      teamId: b[off],
      groupIdx: b[off + 1],
      groupLetter: b[off + 1] === 0xff ? '—' : String.fromCharCode(65 + (b[off + 1] % 12)),
      played: b[off + 2],
      won: b[off + 3],
      drawn: b[off + 4],
      lost: b[off + 5],
      gf,
      ga,
      gd: gf - ga,
      pts: b[off + 9],
    });
  }
  return rows;
}

export function decodeTournamentStateHex(hex) {
  const b = unwrapAbiBytes(hex);
  if (b.length < 848) return null;
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);

  const seasonId = Number(dv.getBigUint64(0, false));
  const completedSeasons = Number(dv.getBigUint64(8, false));
  const activeMatchId = Number(dv.getBigUint64(16, false));
  const currentFixtureIdx = b[24];
  const currentStageCode = b[25];
  const hasQueuedCustom = b[26] !== 0;
  const lastChampionTeam = b[27];
  const lastRunnerUpTeam = b[28];
  const champCount = Math.min(8, b[29]);

  const hasDyn = b.length >= 1008;
  const teams = [];
  for (let i = 0; i < 16; i++) {
    const off = 32 + i * 12;
    const gf = b[off + 7];
    const ga = b[off + 8];
    let liveElo = 0;
    let baseElo = 0;
    let formBps = 10000;
    let championProbBps = 0;
    let fatiguePct = 0;
    let suspendedCount = 0;
    if (hasDyn) {
      const doff = 848 + i * 10;
      liveElo = dv.getUint16(doff, false);
      baseElo = dv.getUint16(doff + 2, false) || liveElo;
      formBps = dv.getUint16(doff + 4, false) || 10000;
      championProbBps = dv.getUint16(doff + 6, false);
      fatiguePct = b[doff + 8];
      suspendedCount = b[doff + 9];
    }
    teams.push({
      teamId: b[off],
      groupIdx: b[off + 1],
      groupLetter: String.fromCharCode(65 + (b[off + 1] % 4)),
      pot: b[off + 2] + 1,
      played: b[off + 3],
      won: b[off + 4],
      drawn: b[off + 5],
      lost: b[off + 6],
      gf,
      ga,
      gd: gf - ga,
      pts: b[off + 9],
      rank: b[off + 10],
      qualified: b[off + 11] !== 0,
      liveElo,
      baseElo,
      eloDelta: liveElo - baseElo,
      formBps,
      formPct: Number((formBps / 100).toFixed(1)),
      championProbBps,
      championProbPct: formatProbabilityBps(championProbBps).probPct,
      fatiguePct,
      suspendedCount,
      isEliminated: hasDyn && championProbBps === 0,
    });
  }
  const championLeaderboard = teams
    .slice()
    .sort((a, c) => (c.championProbBps || 0) - (a.championProbBps || 0) || (c.liveElo || 0) - (a.liveElo || 0));

  const fixtures = [];
  for (let f = 0; f < 31; f++) {
    const off = 224 + f * 16;
    const fdv = new DataView(b.buffer, b.byteOffset + off, 16);
    const stageCode = b[off + 1];
    const venueId = b[off + 6];
    fixtures.push({
      fixtureIdx: b[off],
      matchNumber: b[off] + 1,
      stageCode,
      stageLabel: STAGE_LABELS[stageCode] || 'Match',
      status: b[off + 2], // 0=Pending, 1=Live, 2=Finished
      groupOrTie: b[off + 3],
      homeTeam: b[off + 4],
      awayTeam: b[off + 5],
      venueId,
      venue: VENUES_2026[venueId % 16] || VENUES_2026[5],
      scoreHome: b[off + 7],
      scoreAway: b[off + 8],
      pensHome: b[off + 9],
      pensAway: b[off + 10],
      winnerTeam: b[off + 11],
      matchId: fdv.getUint32(12, false),
    });
  }

  const champions = [];
  for (let c = 0; c < champCount; c++) {
    const off = 720 + c * 16;
    const cdv = new DataView(b.buffer, b.byteOffset + off, 16);
    const sId = cdv.getUint32(0, false);
    if (sId === 0) continue;
    champions.push({
      seasonId: sId,
      finalMatchId: cdv.getUint32(4, false),
      championTeam: b[off + 8],
      runnerUpTeam: b[off + 9],
      semiLoser1: b[off + 10],
      semiLoser2: b[off + 11],
      scoreHome: b[off + 12],
      scoreAway: b[off + 13],
      pensHome: b[off + 14],
      pensAway: b[off + 15],
    });
  }

  return {
    seasonId,
    completedSeasons,
    activeMatchId,
    currentFixtureIdx,
    currentMatchNumber: currentFixtureIdx + 1,
    totalFixtures: 31,
    currentStageCode,
    currentStageLabel: STAGE_LABELS[currentStageCode] || 'Group Stage',
    hasQueuedCustom,
    lastChampionTeam,
    lastRunnerUpTeam,
    teams,
    championLeaderboard,
    fixtures,
    groupFixtures: fixtures.slice(0, 24),
    quarterFinals: fixtures.slice(24, 28),
    semiFinals: fixtures.slice(28, 30),
    finalMatch: fixtures[30],
    champions,
  };
}

function readBeU64Number(bytes, off) {
  if (!bytes || off + 8 > bytes.length) return 0;
  const dv = new DataView(bytes.buffer, bytes.byteOffset + off, 8);
  return Number(dv.getBigUint64(0, false));
}

function parseHexIntSafe(v) {
  if (typeof v === 'number') return v;
  const s = String(v || '0x0');
  const n = s.startsWith('0x') || s.startsWith('0X') ? parseInt(s, 16) : parseInt(s, 10);
  return Number.isFinite(n) ? n : 0;
}

export function decodeMatchStartedLog(lg) {
  if (!lg || String(lg.topics?.[0] || '').toLowerCase() !== LEXI_WORLD_CUP_TOPICS.MatchStarted) {
    return null;
  }
  const b = hexToBytes(lg.data || '0x');
  if (b.length < 64) return null;
  const venueId = readBeU64Number(b, 24);
  return {
    matchId: readBeU64Number(b, 0),
    homeTeam: readBeU64Number(b, 8),
    awayTeam: readBeU64Number(b, 16),
    venueId,
    venue: VENUES_2026[venueId % 16] || VENUES_2026[5],
    vrfRequestId: bytesToHex(b.slice(32, 64)),
    blockNumber: parseHexIntSafe(lg.blockNumber),
    transactionIndex: parseHexIntSafe(lg.transactionIndex),
    logIndex: parseHexIntSafe(lg.logIndex),
    transactionHash: String(lg.transactionHash || ''),
  };
}

export function decodeMatchFinalizedLog(lg) {
  if (!lg || String(lg.topics?.[0] || '').toLowerCase() !== LEXI_WORLD_CUP_TOPICS.MatchFinalized) {
    return null;
  }
  const b = hexToBytes(lg.data || '0x');
  if (b.length < 88) return null;
  return {
    matchId: readBeU64Number(b, 0),
    homeTeam: readBeU64Number(b, 8),
    awayTeam: readBeU64Number(b, 16),
    scoreHome: readBeU64Number(b, 24),
    scoreAway: readBeU64Number(b, 32),
    pensHome: readBeU64Number(b, 40),
    pensAway: readBeU64Number(b, 48),
    vrfChainRoot: bytesToHex(b.slice(56, 88)),
    blockNumber: parseHexIntSafe(lg.blockNumber),
    transactionIndex: parseHexIntSafe(lg.transactionIndex),
    logIndex: parseHexIntSafe(lg.logIndex),
    transactionHash: String(lg.transactionHash || ''),
  };
}

export function decodeWorldCupCompletedLog(lg) {
  if (!lg || String(lg.topics?.[0] || '').toLowerCase() !== LEXI_WORLD_CUP_TOPICS.WorldCupCompleted) {
    return null;
  }
  const b = hexToBytes(lg.data || '0x');
  if (b.length < 64) return null;
  return {
    seasonId: readBeU64Number(b, 0),
    championTeam: readBeU64Number(b, 8),
    runnerUpTeam: readBeU64Number(b, 16),
    finalMatchId: readBeU64Number(b, 24),
    vrfChainRoot: bytesToHex(b.slice(32, 64)),
    blockNumber: parseHexIntSafe(lg.blockNumber),
    transactionIndex: parseHexIntSafe(lg.transactionIndex),
    logIndex: parseHexIntSafe(lg.logIndex),
    transactionHash: String(lg.transactionHash || ''),
  };
}

export function decodeSquadCohortEvolvedLog(lg) {
  if (!lg || String(lg.topics?.[0] || '').toLowerCase() !== LEXI_WORLD_CUP_TOPICS.SquadCohortEvolved) {
    return null;
  }
  const t1 = hexToBytes(lg.topics?.[1] || '0x');
  const t2 = hexToBytes(lg.topics?.[2] || '0x');
  const b = hexToBytes(lg.data || '0x');
  if (b.length < 40) return null;
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  const seasonId = t1.length >= 32 ? readBeU64Number(t1, 24) : 0;
  const teamId = t2.length >= 32 ? readBeU64Number(t2, 24) : 0;
  return {
    seasonId,
    teamId,
    graduatedCount: b[0],
    retiredCount: b[1],
    wonderkidCount: b[2],
    starAge: b[3],
    avgAge: Number((dv.getUint16(4, false) / 10).toFixed(1)),
    avgOvr: Number((dv.getUint16(6, false) / 10).toFixed(1)),
    starUid: dv.getUint32(8, false),
    starOvr: b[12],
    starPotentialOvr: b[13],
    starPosMask: dv.getUint16(14, false),
    starPosLabel: formatPositionMask(dv.getUint16(14, false)),
    starName: readFixedUtf8(b, 16, 24),
    blockNumber: parseHexIntSafe(lg.blockNumber),
    transactionHash: String(lg.transactionHash || ''),
  };
}

export function decodePopulationMetaHex(hex) {
  if (!hex || hex === '0x') {
    return { generationSeq: 0, nextPlayerUid: 865, initialized: false };
  }
  const b = hexToBytes(hex);
  if (b.length < 32) {
    return { generationSeq: 0, nextPlayerUid: 865, initialized: false };
  }
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  return {
    generationSeq: Number(dv.getBigUint64(0, false)),
    nextPlayerUid: dv.getUint32(8, false),
    initialized: b[12] !== 0,
  };
}

function koWinnerOfMatch(m) {
  if (!m) return 0xff;
  if (m.scoreHome > m.scoreAway) return m.homeTeam;
  if (m.scoreAway > m.scoreHome) return m.awayTeam;
  return m.pensHome >= m.pensAway ? m.homeTeam : m.awayTeam;
}

function selectGroupSubsequence24(grpCand, seasonId) {
  if (grpCand.length <= 24) return grpCand;
  const expectedVenues = Array.from({ length: 24 }, (_, idx) => (idx + seasonId * 3) % 16);
  // Dynamic programming to pick the highest-matching 24-element subsequence in chronological order
  const n = grpCand.length;
  const k = 24;
  const dp = Array.from({ length: k + 1 }, () => new Int32Array(n + 1).fill(-1_000_000));
  const take = Array.from({ length: k + 1 }, () => new Uint8Array(n + 1));
  for (let j = 0; j <= n; j++) dp[0][j] = 0;
  for (let i = 1; i <= k; i++) {
    for (let j = i; j <= n; j++) {
      const skipScore = dp[i][j - 1];
      const matchBonus = grpCand[j - 1].venueId === expectedVenues[i - 1] ? 10 : 1;
      const pickScore = dp[i - 1][j - 1] + matchBonus;
      if (pickScore >= skipScore) {
        dp[i][j] = pickScore;
        take[i][j] = 1;
      } else {
        dp[i][j] = skipScore;
      }
    }
  }
  const chosen = [];
  let ci = k;
  let cj = n;
  while (ci > 0 && cj > 0) {
    if (take[ci][cj]) {
      chosen.push(grpCand[cj - 1]);
      ci--;
    }
    cj--;
  }
  chosen.reverse();
  return chosen.length === 24 ? chosen : grpCand.slice(0, 24);
}

/**
 * Reconstructs every completed World Cup edition (`Season #1..#N`) — including full Knockout
 * Bracket (`QF1..QF4`, `SF1..SF2`, `World Cup Final`), 24 Group Stage fixtures (`Groups A–D`),
 * 16 drawn nation standings, penalty shootouts, and Champion's Road to Glory — purely from
 * indexed HFS Event Logs (`WorldCupCompleted`, `MatchFinalized`, `MatchStarted`), with zero
 * unbounded WASM contract storage growth.
 */
export function reconstructPastWorldCupsFromLogs(logs = [], { currentTournament = null } = {}) {
  const startedByMatch = new Map();
  const finalizedByMatch = new Map();
  const completedBySeason = new Map();

  for (const lg of logs || []) {
    const ms = decodeMatchStartedLog(lg);
    if (ms && ms.matchId > 0) {
      startedByMatch.set(ms.matchId, ms);
      continue;
    }
    const mf = decodeMatchFinalizedLog(lg);
    if (mf && mf.matchId > 0) {
      finalizedByMatch.set(mf.matchId, mf);
      continue;
    }
    const wc = decodeWorldCupCompletedLog(lg);
    if (wc && wc.seasonId > 0) {
      completedBySeason.set(wc.seasonId, wc);
    }
  }

  const allFinalized = Array.from(finalizedByMatch.values())
    .sort((a, b) => a.matchId - b.matchId)
    .map((m) => {
      const st = startedByMatch.get(m.matchId);
      const venueId = st ? st.venueId : 5;
      return {
        ...m,
        venueId,
        venue: VENUES_2026[venueId % 16] || VENUES_2026[5],
        startedBlock: st?.blockNumber || 0,
      };
    });

  const completedList = Array.from(completedBySeason.values()).sort((a, b) => a.seasonId - b.seasonId);
  const seasons = [];
  let prevFinalMatchId = 0;

  for (const wc of completedList) {
    const seasonId = wc.seasonId;
    const cand = allFinalized.filter(
      (m) => m.matchId > prevFinalMatchId && m.matchId <= wc.finalMatchId
    );
    prevFinalMatchId = Math.max(prevFinalMatchId, wc.finalMatchId);

    let seasonMatches31 = null;
    if (cand.length === 31) {
      seasonMatches31 = cand;
    } else if (cand.length > 31) {
      // Backward-chain exact 7 Knockout ties from Final -> SF2/SF1 -> QF4..QF1 (filtering out any Exhibition matches!)
      const ko = new Array(7).fill(null);
      const findLatestBefore = (upperIdx, winnerTeam, prefVenue) => {
        for (let pass = 0; pass < 2; pass++) {
          for (let i = upperIdx - 1; i >= 0; i--) {
            const m = cand[i];
            if (koWinnerOfMatch(m) !== winnerTeam) continue;
            if (pass === 0 && prefVenue != null && m.venueId !== prefVenue) continue;
            return i;
          }
        }
        return Math.max(0, upperIdx - 1);
      };

      let idxFinal = cand.findIndex((m) => m.matchId === wc.finalMatchId);
      if (idxFinal < 0) idxFinal = cand.length - 1;
      ko[6] = cand[idxFinal];

      const idxSf2 = findLatestBefore(idxFinal, ko[6].awayTeam, 9);
      ko[5] = cand[idxSf2];
      const idxSf1 = findLatestBefore(idxSf2, ko[6].homeTeam, 7);
      ko[4] = cand[idxSf1];

      const idxQf4 = findLatestBefore(idxSf1, ko[5].awayTeam, 15);
      ko[3] = cand[idxQf4];
      const idxQf3 = findLatestBefore(idxQf4, ko[5].homeTeam, 8);
      ko[2] = cand[idxQf3];
      const idxQf2 = findLatestBefore(idxQf3, ko[4].awayTeam, 14);
      ko[1] = cand[idxQf2];
      const idxQf1 = findLatestBefore(idxQf2, ko[4].homeTeam, 6);
      ko[0] = cand[idxQf1];

      const grpCand = cand.slice(0, idxQf1);
      const grp24 = selectGroupSubsequence24(grpCand, seasonId);
      if (grp24.length === 24 && ko.every(Boolean)) {
        seasonMatches31 = [...grp24, ...ko];
      }
    }

    const KO_STAGE_CODES = [4, 4, 4, 4, 5, 5, 7];
    const KO_TIE_INDICES = [0, 1, 2, 3, 0, 1, 0];
    const fixtures = [];

    if (seasonMatches31 && seasonMatches31.length === 31) {
      for (let f = 0; f < 31; f++) {
        const m = seasonMatches31[f];
        const isGroup = f < 24;
        const stageCode = isGroup ? 1 : KO_STAGE_CODES[f - 24];
        const groupOrTie = isGroup ? Math.floor((f % 8) / 2) : KO_TIE_INDICES[f - 24];
        const winnerTeam = isGroup
          ? m.scoreHome > m.scoreAway
            ? m.homeTeam
            : m.scoreAway > m.scoreHome
            ? m.awayTeam
            : 0xff
          : koWinnerOfMatch(m);
        const venueId = m.venueId ?? (isGroup ? (f + seasonId * 3) % 16 : 5);
        fixtures.push({
          fixtureIdx: f,
          matchNumber: f + 1,
          stageCode,
          stageLabel: STAGE_LABELS[stageCode] || 'Match',
          status: 2, // Finished
          groupOrTie,
          homeTeam: m.homeTeam,
          awayTeam: m.awayTeam,
          venueId,
          venue: VENUES_2026[venueId % 16] || VENUES_2026[5],
          scoreHome: m.scoreHome,
          scoreAway: m.scoreAway,
          pensHome: m.pensHome,
          pensAway: m.pensAway,
          winnerTeam,
          matchId: m.matchId,
          completedBlock: m.blockNumber,
          vrfChainRoot: m.vrfChainRoot,
        });
      }
    } else if (cand.length > 0) {
      // Partial fallback if logs started mid-season: still populate available KO ties ending at Final
      const tail = cand.slice(-7);
      const padOffset = 31 - tail.length;
      for (let k = 0; k < tail.length; k++) {
        const f = padOffset + k;
        const m = tail[k];
        const stageCode = f < 24 ? 1 : KO_STAGE_CODES[f - 24];
        const groupOrTie = f < 24 ? Math.floor((f % 8) / 2) : KO_TIE_INDICES[f - 24];
        fixtures.push({
          fixtureIdx: f,
          matchNumber: f + 1,
          stageCode,
          stageLabel: STAGE_LABELS[stageCode] || 'Match',
          status: 2,
          groupOrTie,
          homeTeam: m.homeTeam,
          awayTeam: m.awayTeam,
          venueId: m.venueId ?? 5,
          venue: m.venue || VENUES_2026[5],
          scoreHome: m.scoreHome,
          scoreAway: m.scoreAway,
          pensHome: m.pensHome,
          pensAway: m.pensAway,
          winnerTeam: f < 24 && m.scoreHome === m.scoreAway ? 0xff : koWinnerOfMatch(m),
          matchId: m.matchId,
          completedBlock: m.blockNumber,
          vrfChainRoot: m.vrfChainRoot,
        });
      }
    }

    const groupFixtures = fixtures.filter((fx) => fx.fixtureIdx < 24);
    const quarterFinals = [24, 25, 26, 27].map(
      (idx) => fixtures.find((fx) => fx.fixtureIdx === idx) || null
    );
    const semiFinals = [28, 29].map(
      (idx) => fixtures.find((fx) => fx.fixtureIdx === idx) || null
    );
    const finalMatch = fixtures.find((fx) => fx.fixtureIdx === 30) || null;

    // Reconstruct exact 16-nation Group A–D standings & exact Top-2 qualifiers from QF1..QF4
    const teamsById = new Map();
    if (groupFixtures.length === 24) {
      for (let g = 0; g < 4; g++) {
        const m0 = groupFixtures[g * 2];
        const m1 = groupFixtures[g * 2 + 1];
        const potTeams = [m0.homeTeam, m0.awayTeam, m1.homeTeam, m1.awayTeam];
        potTeams.forEach((tid, potIdx) => {
          teamsById.set(tid, {
            teamId: tid,
            groupIdx: g,
            groupLetter: String.fromCharCode(65 + g),
            pot: potIdx + 1,
            played: 0,
            won: 0,
            drawn: 0,
            lost: 0,
            gf: 0,
            ga: 0,
            gd: 0,
            pts: 0,
            rank: potIdx + 1,
            qualified: false,
          });
        });
      }

      for (const gfx of groupFixtures) {
        const th = teamsById.get(gfx.homeTeam);
        const ta = teamsById.get(gfx.awayTeam);
        if (th) {
          th.played++;
          th.gf += gfx.scoreHome;
          th.ga += gfx.scoreAway;
          th.gd = th.gf - th.ga;
          if (gfx.scoreHome > gfx.scoreAway) {
            th.won++;
            th.pts += 3;
          } else if (gfx.scoreHome === gfx.scoreAway) {
            th.drawn++;
            th.pts += 1;
          } else {
            th.lost++;
          }
        }
        if (ta) {
          ta.played++;
          ta.gf += gfx.scoreAway;
          ta.ga += gfx.scoreHome;
          ta.gd = ta.gf - ta.ga;
          if (gfx.scoreAway > gfx.scoreHome) {
            ta.won++;
            ta.pts += 3;
          } else if (gfx.scoreAway === gfx.scoreHome) {
            ta.drawn++;
            ta.pts += 1;
          } else {
            ta.lost++;
          }
        }
      }

      // Pin exact Top-2 group winners & runners-up from Quarter-Final seeding (`QF1: 1A v 2B`, `QF2: 1C v 2D`, `QF3: 1B v 2A`, `QF4: 1D v 2C`)
      const exactRank1 = [
        quarterFinals[0]?.homeTeam,
        quarterFinals[2]?.homeTeam,
        quarterFinals[1]?.homeTeam,
        quarterFinals[3]?.homeTeam,
      ];
      const exactRank2 = [
        quarterFinals[2]?.awayTeam,
        quarterFinals[0]?.awayTeam,
        quarterFinals[3]?.awayTeam,
        quarterFinals[1]?.awayTeam,
      ];

      for (let g = 0; g < 4; g++) {
        const grpRows = Array.from(teamsById.values()).filter((t) => t.groupIdx === g);
        const r1 = exactRank1[g];
        const r2 = exactRank2[g];
        const rest = grpRows
          .filter((t) => t.teamId !== r1 && t.teamId !== r2)
          .sort((a, b) => b.pts - a.pts || b.gd - a.gd || b.gf - a.gf || a.teamId - b.teamId);
        const ordered = [
          grpRows.find((t) => t.teamId === r1),
          grpRows.find((t) => t.teamId === r2),
          ...rest,
        ].filter(Boolean);
        ordered.forEach((row, idx) => {
          row.rank = idx + 1;
          row.qualified = idx < 2;
        });
      }
    }

    const sf1Loser =
      semiFinals[0]
        ? semiFinals[0].winnerTeam === semiFinals[0].homeTeam
          ? semiFinals[0].awayTeam
          : semiFinals[0].homeTeam
        : 0xff;
    const sf2Loser =
      semiFinals[1]
        ? semiFinals[1].winnerTeam === semiFinals[1].homeTeam
          ? semiFinals[1].awayTeam
          : semiFinals[1].homeTeam
        : 0xff;

    const totalGoals = fixtures.reduce((acc, fx) => acc + fx.scoreHome + fx.scoreAway, 0);
    const shootoutCount = fixtures.filter((fx) => (fx.pensHome || 0) + (fx.pensAway || 0) > 0).length;

    const championPath = [
      ...quarterFinals.filter((fx) => fx && (fx.homeTeam === wc.championTeam || fx.awayTeam === wc.championTeam)),
      ...semiFinals.filter((fx) => fx && (fx.homeTeam === wc.championTeam || fx.awayTeam === wc.championTeam)),
      ...(finalMatch ? [finalMatch] : []),
    ];

    seasons.push({
      seasonId,
      isCompleted: true,
      completedBlock: wc.blockNumber,
      completedTxHash: wc.transactionHash,
      vrfChainRoot: wc.vrfChainRoot,
      finalMatchId: wc.finalMatchId,
      championTeam: wc.championTeam,
      runnerUpTeam: wc.runnerUpTeam,
      semiLoser1: sf1Loser,
      semiLoser2: sf2Loser,
      finalScoreHome: finalMatch ? finalMatch.scoreHome : 0,
      finalScoreAway: finalMatch ? finalMatch.scoreAway : 0,
      finalPensHome: finalMatch ? finalMatch.pensHome : 0,
      finalPensAway: finalMatch ? finalMatch.pensAway : 0,
      finalHomeTeam: finalMatch ? finalMatch.homeTeam : wc.championTeam,
      finalAwayTeam: finalMatch ? finalMatch.awayTeam : wc.runnerUpTeam,
      totalMatches: fixtures.length,
      totalGoals,
      goalsPerMatch: fixtures.length > 0 ? Number((totalGoals / fixtures.length).toFixed(2)) : 0,
      shootoutCount,
      teams: Array.from(teamsById.values()),
      fixtures,
      groupFixtures,
      quarterFinals,
      semiFinals,
      finalMatch,
      championPath,
    });
  }

  // Merge any ring-buffer `currentTournament.champions` fallback if logs were unavailable
  if (currentTournament?.champions?.length) {
    const known = new Set(seasons.map((s) => s.seasonId));
    for (const ch of currentTournament.champions) {
      if (ch.seasonId > 0 && !known.has(ch.seasonId)) {
        seasons.push({
          seasonId: ch.seasonId,
          isCompleted: true,
          completedBlock: 0,
          completedTxHash: '',
          vrfChainRoot: '',
          finalMatchId: ch.finalMatchId,
          championTeam: ch.championTeam,
          runnerUpTeam: ch.runnerUpTeam,
          semiLoser1: ch.semiLoser1,
          semiLoser2: ch.semiLoser2,
          finalScoreHome: ch.scoreHome,
          finalScoreAway: ch.scoreAway,
          finalPensHome: ch.pensHome,
          finalPensAway: ch.pensAway,
          finalHomeTeam: ch.scoreHome > ch.scoreAway || (ch.scoreHome === ch.scoreAway && ch.pensHome >= ch.pensAway) ? ch.championTeam : ch.runnerUpTeam,
          finalAwayTeam: ch.scoreHome > ch.scoreAway || (ch.scoreHome === ch.scoreAway && ch.pensHome >= ch.pensAway) ? ch.runnerUpTeam : ch.championTeam,
          totalMatches: 31,
          totalGoals: ch.scoreHome + ch.scoreAway,
          goalsPerMatch: 0,
          shootoutCount: ch.pensHome + ch.pensAway > 0 ? 1 : 0,
          teams: [],
          fixtures: [],
          groupFixtures: [],
          quarterFinals: [null, null, null, null],
          semiFinals: [null, null],
          finalMatch: {
            fixtureIdx: 30,
            matchNumber: 31,
            stageCode: 7,
            stageLabel: STAGE_LABELS[7],
            status: 2,
            groupOrTie: 0,
            homeTeam: ch.scoreHome > ch.scoreAway || (ch.scoreHome === ch.scoreAway && ch.pensHome >= ch.pensAway) ? ch.championTeam : ch.runnerUpTeam,
            awayTeam: ch.scoreHome > ch.scoreAway || (ch.scoreHome === ch.scoreAway && ch.pensHome >= ch.pensAway) ? ch.runnerUpTeam : ch.championTeam,
            venueId: (ch.seasonId & 1) === 0 ? 0 : 5,
            venue: VENUES_2026[(ch.seasonId & 1) === 0 ? 0 : 5],
            scoreHome: ch.scoreHome,
            scoreAway: ch.scoreAway,
            pensHome: ch.pensHome,
            pensAway: ch.pensAway,
            winnerTeam: ch.championTeam,
            matchId: ch.finalMatchId,
          },
          championPath: [],
        });
      }
    }
  }

  return seasons.sort((a, b) => b.seasonId - a.seasonId);
}

export const WorldCupPaperPoolAbi = Object.freeze({
  initialize: (idReg, pusdLedger, lwcAddr, escrowId) =>
    encodeAbi('initialize(address,address,address,address)', [
      ['address', idReg],
      ['address', pusdLedger],
      ['address', lwcAddr],
      ['address', escrowId],
    ]),
  setWorldCupContract: (lwcAddr) =>
    encodeAbi('setWorldCupContract(address)', [['address', lwcAddr]]),
  claimPaperUsd: () => encodeAbi('claimPaperUsd()', []),
  placeMatchAllocation: (matchId, marketCode, amountUnits) =>
    encodeAbi('placeMatchAllocation(uint64,uint64,uint64)', [
      ['uint64', BigInt(matchId)],
      ['uint64', BigInt(marketCode)],
      ['uint64', BigInt(amountUnits)],
    ]),
  closePositionEarly: (ticketId) =>
    encodeAbi('closePositionEarly(uint64)', [['uint64', BigInt(ticketId)]]),
  settleTicket: (ticketId) =>
    encodeAbi('settleTicket(uint64)', [['uint64', BigInt(ticketId)]]),
  settleMyTickets: () => encodeAbi('settleMyTickets()', []),
  getAccountOverview: (identityAddr) =>
    encodeAbi('getAccountOverview(address)', [['address', identityAddr || ZERO_ADDR]]),
  getMatchPoolSummary: (matchId = 0) =>
    encodeAbi('getMatchPoolSummary(uint64)', [['uint64', BigInt(matchId)]]),
  pusdLedger: () => encodeAbi('pusdLedger()', []),
  worldCupContract: () => encodeAbi('worldCupContract()', []),
  escrowIdentity: () => encodeAbi('escrowIdentity()', []),
  identityRegistry: () => encodeAbi('identityRegistry()', []),
  hfsType: () => encodeAbi('hfsType()', []),
  identityExecute: (targetAddr, innerHex) =>
    encodeAbi('execute(address,bytes)', [
      ['address', targetAddr],
      ['bytes', hexToBytes(innerHex)],
    ]),
});

export function decodePaperAccountOverviewHex(hex) {
  const b = unwrapAbiBytes(hex);
  if (!b || b.length < 64) {
    return {
      walletBalanceUnits: 0,
      activeEscrowedUnits: 0,
      claimableUnits: 0,
      liveMarkValueUnits: 0,
      lifetimeAllocatedUnits: 0,
      lifetimePaidOutUnits: 0,
      openTicketCount: 0,
      claimableTicketCount: 0,
      tickets: [],
    };
  }
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  const walletBalanceUnits = Number(dv.getBigUint64(0, false));
  const activeEscrowedUnits = Number(dv.getBigUint64(8, false));
  const claimableUnits = Number(dv.getBigUint64(16, false));
  const liveMarkValueUnits = Number(dv.getBigUint64(24, false));
  const lifetimeAllocatedUnits = Number(dv.getBigUint64(32, false));
  const lifetimePaidOutUnits = Number(dv.getBigUint64(40, false));
  const openTicketCount = dv.getUint16(48, false);
  const claimableTicketCount = dv.getUint16(50, false);
  const returnedRows = dv.getUint16(52, false);

  const tickets = [];
  for (let i = 0; i < returnedRows && 64 + (i + 1) * 72 <= b.length; i++) {
    const off = 64 + i * 72;
    const tdv = new DataView(b.buffer, b.byteOffset + off, 72);
    const entryProbBps = tdv.getUint16(48, false);
    const liveProbBps = tdv.getUint16(50, false);
    const placedClockSec = tdv.getUint16(52, false);
    tickets.push({
      ticketId: Number(tdv.getBigUint64(0, false)),
      matchId: Number(tdv.getBigUint64(8, false)),
      tournamentId: Number(tdv.getBigUint64(16, false)),
      amountUnits: Number(tdv.getBigUint64(24, false)),
      projectedPayoutUnits: Number(tdv.getBigUint64(32, false)),
      liveOrSettledUnits: Number(tdv.getBigUint64(40, false)),
      entryProbBps,
      entryProbPct: `${(entryProbBps / 100).toFixed(1)}%`,
      entryMultStr: entryProbBps > 0 ? `${(10000 / entryProbBps).toFixed(2)}x` : '—',
      liveProbBps,
      liveProbPct: `${(liveProbBps / 100).toFixed(1)}%`,
      placedClockSec,
      placedMinuteStr: `${Math.floor(placedClockSec / 60)}'`,
      marketCode: b[off + 54],
      status: b[off + 55],
      homeTeam: b[off + 56],
      awayTeam: b[off + 57],
      stageCode: b[off + 58],
      scoreHome: b[off + 59],
      scoreAway: b[off + 60],
      phase: b[off + 61],
    });
  }

  return {
    walletBalanceUnits,
    activeEscrowedUnits,
    claimableUnits,
    liveMarkValueUnits,
    lifetimeAllocatedUnits,
    lifetimePaidOutUnits,
    openTicketCount,
    claimableTicketCount,
    tickets,
  };
}

export function decodeMatchPoolSummaryHex(hex) {
  const b = unwrapAbiBytes(hex);
  if (!b || b.length < 48) {
    return {
      matchId: 0,
      totalVolumeUnits: 0,
      homeWinUnits: 0,
      drawUnits: 0,
      awayWinUnits: 0,
      otherMarketsUnits: 0,
    };
  }
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  return {
    matchId: Number(dv.getBigUint64(0, false)),
    totalVolumeUnits: Number(dv.getBigUint64(8, false)),
    homeWinUnits: Number(dv.getBigUint64(16, false)),
    drawUnits: Number(dv.getBigUint64(24, false)),
    awayWinUnits: Number(dv.getBigUint64(32, false)),
    otherMarketsUnits: Number(dv.getBigUint64(40, false)),
  };
}

export const LWC_MARKET_LEGS = Object.freeze({
  HOME_WIN_90: 'HOME_WIN_90',
  DRAW_90: 'DRAW_90',
  AWAY_WIN_90: 'AWAY_WIN_90',
  OVER_25_90: 'OVER_25_90',
  HOME_ADVANCE: 'HOME_ADVANCE',
});

/**
 * Deterministic `bytes32` event ID matching the live Subnet 1 `EventOracle` / `EventExchange` markets:
 * `keccak256("SLX_LWC_MKT_V1:" || lwc_addr_20B || match_id_u64_be || ":" || leg_ascii)`
 */
export function computeWorldCupMarketEventId(lwcAddr, matchId, leg = LWC_MARKET_LEGS.HOME_WIN_90) {
  const addrBytes = hexToBytes(String(lwcAddr || '').toLowerCase()).slice(-20);
  const idBuf = new Uint8Array(8);
  let x = BigInt(matchId || 0);
  for (let i = 7; i >= 0; i--) {
    idBuf[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  const pre = concatBytes(
    utf8ToBytes('SLX_LWC_MKT_V1:'),
    addrBytes,
    idBuf,
    utf8ToBytes(`:${leg}`)
  );
  return keccak256Hex(pre).toLowerCase();
}

export class LexiWorldCupClient {
  constructor({ rpcUrlFn, contractAddr = '', vrfBeaconAddr = '', pusdPoolAddr = '', pusdLedgerAddr = '' } = {}) {
    this.rpcUrlFn = typeof rpcUrlFn === 'function' ? rpcUrlFn : () => rpcUrlFn || getDefaultNodeWsUrl();
    this.contractAddr = String(contractAddr || '').toLowerCase();
    this.vrfBeaconAddr = String(vrfBeaconAddr || '').toLowerCase();
    this.pusdPoolAddr = String(pusdPoolAddr || '').toLowerCase();
    this.pusdLedgerAddr = String(pusdLedgerAddr || '').toLowerCase();
    this.pusdEscrowAddr = '';
    this._rosterCache = new Map();
    this._lastSeenMatchId = 0;
    this._lastSeenSeasonId = 0;
    this._lastMatchTeams = [];
    this._manifestLoaded = false;
    this._archiveCache = {
      key: '',
      lastBlock: 0,
      completedSeasons: -1,
      logsByKey: new Map(),
      seasons: [],
      cohortLogs: [],
    };
  }

  get rpcUrl() {
    return this.rpcUrlFn();
  }

  async ensureResolved() {
    if (!this.contractAddr) {
      try {
        const found = await fetchRegisteredHfsByType(HFS_TYPE_LEXI_WORLD_CUP, { rpcUrl: this.rpcUrl });
        if (found.length > 0) {
          const active = found.filter((x) => x.status === 1);
          const chosen = active.length > 0 ? active[active.length - 1] : found[found.length - 1];
          if (chosen?.primaryAddr && chosen.primaryAddr !== ZERO_ADDR) {
            this.contractAddr = chosen.primaryAddr.toLowerCase();
          }
        }
      } catch (_) {}
    }
    if (!this.pusdPoolAddr) {
      try {
        const pools = await fetchRegisteredHfsByType(HFS_TYPE_WORLD_CUP_PUSD_POOL, { rpcUrl: this.rpcUrl });
        if (pools.length > 0) {
          const active = pools.filter((x) => x.status === 1);
          const chosen = active.length > 0 ? active[active.length - 1] : pools[pools.length - 1];
          if (chosen?.primaryAddr && chosen.primaryAddr !== ZERO_ADDR) {
            this.pusdPoolAddr = chosen.primaryAddr.toLowerCase();
          }
        }
      } catch (_) {}
    }
    if (this.contractAddr && !this.vrfBeaconAddr) {
      try {
        const vbHex = await slxNodeRpc(this.rpcUrl, 'eth_call', [
          { to: this.contractAddr, data: LexiWorldCupAbi.vrfBeacon() },
          'latest',
        ]);
        const vbAddr = decodeAddrWord(vbHex);
        if (vbAddr && vbAddr !== ZERO_ADDR) {
          this.vrfBeaconAddr = vbAddr.toLowerCase();
        }
      } catch (_) {}
    }
    if ((!this.contractAddr || !this.vrfBeaconAddr || !this.pusdPoolAddr || !this.pusdLedgerAddr) && !this._manifestLoaded && typeof fetch === 'function') {
      this._manifestLoaded = true;
      try {
        const res = await fetch('/contracts/subnet1-deployments.json', { cache: 'no-store' });
        if (res.ok) {
          const m = await res.json();
          if (!this.contractAddr && m?.lexiWorldCup?.contractAddr) {
            this.contractAddr = m.lexiWorldCup.contractAddr.toLowerCase();
          }
          if (!this.vrfBeaconAddr) {
            this.vrfBeaconAddr = (
              m?.lexiWorldCup?.vrfBeacon ||
              m?.secretBallot?.vrfBeacon ||
              ''
            ).toLowerCase();
          }
          if (!this.pusdPoolAddr && m?.lexiWorldCup?.pusdPoolAddr) {
            this.pusdPoolAddr = m.lexiWorldCup.pusdPoolAddr.toLowerCase();
          }
          if (!this.pusdLedgerAddr && m?.lexiWorldCup?.pusdLedger) {
            this.pusdLedgerAddr = m.lexiWorldCup.pusdLedger.toLowerCase();
          }
        }
      } catch (_) {}
    }
    if (this.pusdPoolAddr && (!this.pusdLedgerAddr || !this.pusdEscrowAddr)) {
      try {
        const [ledHex, escHex] = await Promise.all([
          slxNodeRpc(this.rpcUrl, 'eth_call', [{ to: this.pusdPoolAddr, data: WorldCupPaperPoolAbi.pusdLedger() }, 'latest']),
          slxNodeRpc(this.rpcUrl, 'eth_call', [{ to: this.pusdPoolAddr, data: WorldCupPaperPoolAbi.escrowIdentity() }, 'latest']),
        ]);
        const led = decodeAddrWord(ledHex);
        const esc = decodeAddrWord(escHex);
        if (led && led !== ZERO_ADDR) this.pusdLedgerAddr = led.toLowerCase();
        if (esc && esc !== ZERO_ADDR) this.pusdEscrowAddr = esc.toLowerCase();
      } catch (_) {}
    }
    return {
      contractAddr: this.contractAddr,
      vrfBeaconAddr: this.vrfBeaconAddr,
      pusdPoolAddr: this.pusdPoolAddr,
      pusdLedgerAddr: this.pusdLedgerAddr,
    };
  }

  setContractAddress(addr) {
    if (addr) {
      this.contractAddr = String(addr).toLowerCase();
    }
  }

  async getNationRoster(teamId, { forceRefresh = false } = {}) {
    const id = Number(teamId) % 48;
    if (!forceRefresh && this._rosterCache.has(id)) return this._rosterCache.get(id);
    await this.ensureResolved();
    if (!this.contractAddr) return null;
    const hex = await slxNodeRpc(this.rpcUrl, 'eth_call', [
      { to: this.contractAddr, data: LexiWorldCupAbi.getNationRoster(id) },
      'latest',
    ]);
    const parsed = decodeNationRosterHex(hex);
    if (parsed) this._rosterCache.set(id, parsed);
    return parsed;
  }

  async loadAll48Rosters() {
    await this.ensureResolved();
    if (!this.contractAddr) return [];
    const ids = Array.from({ length: 48 }, (_, i) => i);
    const missing = ids.filter((id) => !this._rosterCache.has(id));
    // Fetch in clean parallel batches of 12
    for (let i = 0; i < missing.length; i += 12) {
      const batch = missing.slice(i, i + 12);
      await Promise.all(batch.map((id) => this.getNationRoster(id)));
    }
    return ids.map((id) => this._rosterCache.get(id)).filter(Boolean);
  }

  async fetchTournamentArchive({ currentTournament = null, forceRefresh = false } = {}) {
    await this.ensureResolved();
    if (!this.contractAddr) return [];

    const cacheKey = `${this.rpcUrl}|${this.contractAddr}`;
    if (this._archiveCache.key !== cacheKey) {
      this._archiveCache = {
        key: cacheKey,
        lastBlock: 0,
        completedSeasons: -1,
        logsByKey: new Map(),
        seasons: [],
      };
    }

    const expectedCompleted = Number(currentTournament?.completedSeasons ?? -1);
    if (
      !forceRefresh &&
      expectedCompleted >= 0 &&
      this._archiveCache.completedSeasons === expectedCompleted &&
      this._archiveCache.seasons.length === expectedCompleted
    ) {
      return this._archiveCache.seasons;
    }

    if (expectedCompleted === 0 && !forceRefresh) {
      this._archiveCache.completedSeasons = 0;
      this._archiveCache.seasons = [];
      return [];
    }

    try {
      let cursor = Math.max(1, this._archiveCache.lastBlock || 1);
      const topics = [
        [
          LEXI_WORLD_CUP_TOPICS.WorldCupCompleted,
          LEXI_WORLD_CUP_TOPICS.MatchStarted,
          LEXI_WORLD_CUP_TOPICS.MatchFinalized,
          LEXI_WORLD_CUP_TOPICS.SquadCohortEvolved,
        ],
      ];

      // Page cleanly through indexed CF_LOG_INDEX (`1,000` logs/page) so 100+ World Cup seasons work effortlessly
      for (let page = 0; page < 24; page++) {
        const batch = await slxNodeRpc(this.rpcUrl, 'eth_getLogs', [
          {
            fromBlock: `0x${cursor.toString(16)}`,
            toBlock: 'latest',
            address: this.contractAddr,
            topics,
          },
        ]);
        const arr = Array.isArray(batch) ? batch : [];
        let maxBlk = cursor;
        for (const lg of arr) {
          const blk = parseHexIntSafe(lg.blockNumber);
          if (blk > maxBlk) maxBlk = blk;
          const uid = `${lg.transactionHash || ''}:${parseHexIntSafe(lg.logIndex)}:${blk}`;
          this._archiveCache.logsByKey.set(uid, lg);
        }
        this._archiveCache.lastBlock = Math.max(this._archiveCache.lastBlock, maxBlk);
        if (arr.length < 1000 || maxBlk <= cursor) break;
        cursor = maxBlk;
      }

      const allLogs = Array.from(this._archiveCache.logsByKey.values());
      const seasons = reconstructPastWorldCupsFromLogs(allLogs, { currentTournament });
      this._archiveCache.cohortLogs = allLogs
        .map(decodeSquadCohortEvolvedLog)
        .filter(Boolean)
        .sort((a, b) => b.seasonId - a.seasonId || b.starPotentialOvr - a.starPotentialOvr);
      this._archiveCache.seasons = seasons;
      this._archiveCache.completedSeasons =
        expectedCompleted >= 0 ? expectedCompleted : seasons.length;
      return seasons;
    } catch (_) {
      return reconstructPastWorldCupsFromLogs([], { currentTournament });
    }
  }

  async fetchLiveBundle(requestedMatchId = 0, forecasterAddr = '', identityAddr = '') {
    await this.ensureResolved();
    if (!this.contractAddr) return null;

    const [activeMsHex, weightsHash, standingsHex, tournHex, dynHex, popMetaHex] = await Promise.all([
      slxNodeRpc(this.rpcUrl, 'eth_call', [
        { to: this.contractAddr, data: LexiWorldCupAbi.getMatchState(0) },
        'latest',
      ]),
      slxNodeRpc(this.rpcUrl, 'eth_call', [
        { to: this.contractAddr, data: LexiWorldCupAbi.lsmWeightsHash() },
        'latest',
      ]).catch(() => '0x'),
      slxNodeRpc(this.rpcUrl, 'eth_call', [
        { to: this.contractAddr, data: LexiWorldCupAbi.getGroupStandings() },
        'latest',
      ]).catch(() => '0x'),
      slxNodeRpc(this.rpcUrl, 'eth_call', [
        { to: this.contractAddr, data: LexiWorldCupAbi.getTournamentState() },
        'latest',
      ]).catch(() => '0x'),
      slxNodeRpc(this.rpcUrl, 'eth_call', [
        { to: this.contractAddr, data: LexiWorldCupAbi.getNationDynamics() },
        'latest',
      ]).catch(() => '0x'),
      slxNodeRpc(this.rpcUrl, 'eth_call', [
        { to: this.contractAddr, data: LexiWorldCupAbi.getPopulationMeta() },
        'latest',
      ]).catch(() => '0x'),
    ]);

    const tournament = decodeTournamentStateHex(tournHex);
    const populationMeta = decodePopulationMetaHex(popMetaHex);

    // Invalidate roster cache on World Cup season rollover (all 48 squads evolved!) or match transition (scouting reveal!)
    const curSeasonId = tournament?.seasonId || 0;
    if (this._lastSeenSeasonId && curSeasonId !== this._lastSeenSeasonId) {
      this._rosterCache.clear();
    }
    this._lastSeenSeasonId = curSeasonId;

    const nationDynamics = decodeNationDynamicsHex(dynHex);
    if (nationDynamics.length === 48) {
      for (const dynRow of nationDynamics) {
        if (this._rosterCache.has(dynRow.teamId)) {
          applyDynamicsToRoster(this._rosterCache.get(dynRow.teamId), dynRow);
        }
      }
    }

    const latestMatch = decodeMatchStateHex(activeMsHex);
    const latestMatchId = latestMatch?.matchId || 0;
    if (this._lastSeenMatchId && latestMatchId !== this._lastSeenMatchId) {
      for (const prevTid of this._lastMatchTeams) {
        this._rosterCache.delete(prevTid);
      }
    }
    this._lastSeenMatchId = latestMatchId;
    if (latestMatch) {
      this._lastMatchTeams = [latestMatch.homeTeam, latestMatch.awayTeam];
    }

    const targetId = requestedMatchId > 0 ? requestedMatchId : latestMatchId;

    let match = latestMatch;
    if (targetId > 0 && targetId !== latestMatchId) {
      const targetHex = await slxNodeRpc(this.rpcUrl, 'eth_call', [
        { to: this.contractAddr, data: LexiWorldCupAbi.getMatchState(targetId) },
        'latest',
      ]);
      const parsedTarget = decodeMatchStateHex(targetHex);
      if (parsedTarget) match = parsedTarget;
    }

    let highlights = [];
    let liveForecast = null;
    let forecastHistory = [];
    let forecastTally = null;
    let homeRoster = null;
    let awayRoster = null;
    if (match && match.matchId > 0) {
      const [hlHex, fcHex, histHex, tallyHex, hRos, aRos] = await Promise.all([
        slxNodeRpc(this.rpcUrl, 'eth_call', [
          { to: this.contractAddr, data: LexiWorldCupAbi.getMatchHighlights(match.matchId) },
          'latest',
        ]).catch(() => '0x'),
        slxNodeRpc(this.rpcUrl, 'eth_call', [
          { to: this.contractAddr, data: LexiWorldCupAbi.getLiveMatchForecast(match.matchId) },
          'latest',
        ]).catch(() => '0x'),
        slxNodeRpc(this.rpcUrl, 'eth_call', [
          { to: this.contractAddr, data: LexiWorldCupAbi.getMatchForecastHistory(match.matchId) },
          'latest',
        ]).catch(() => '0x'),
        slxNodeRpc(this.rpcUrl, 'eth_call', [
          { to: this.contractAddr, data: LexiWorldCupAbi.getMatchForecastTally(match.matchId, forecasterAddr || ZERO_ADDR) },
          'latest',
        ]).catch(() => '0x'),
        this.getNationRoster(match.homeTeam),
        this.getNationRoster(match.awayTeam),
      ]);
      highlights = decodeMatchHighlightsHex(hlHex);
      liveForecast = decodeLiveMatchForecastHex(fcHex);
      forecastHistory = decodeMatchForecastHistoryHex(histHex);
      forecastTally = decodeMatchForecastTallyHex(tallyHex);
      homeRoster = applyDynamicsToRoster(hRos, nationDynamics[match.homeTeam]);
      awayRoster = applyDynamicsToRoster(aRos, nationDynamics[match.awayTeam]);
    }

    const pastWorldCups = await this.fetchTournamentArchive({ currentTournament: tournament }).catch(
      () => []
    );

    return {
      contractAddr: this.contractAddr,
      vrfBeaconAddr: this.vrfBeaconAddr,
      pusdPoolAddr: '',
      pusdLedgerAddr: this.pusdLedgerAddr,
      lsmWeightsHash: weightsHash || '0x',
      latestMatchId,
      match,
      liveForecast,
      forecastHistory,
      forecastTally,
      paperAccount: decodePaperAccountOverviewHex('0x'),
      paperPoolSummary: decodeMatchPoolSummaryHex('0x'),
      populationMeta,
      cohortEvolutionLogs: this._archiveCache.cohortLogs || [],
      highlights,
      homeRoster,
      awayRoster,
      nationDynamics,
      standings: decodeGroupStandingsHex(standingsHex),
      tournament,
      pastWorldCups,
    };
  }

  async _sendWriteTx(wallet, calldata, fnLabel = 'write') {
    await this.ensureResolved();
    if (!this.contractAddr) throw new Error('LexiWorldCup HFS instance not resolved');
    const myPriv = wallet?.keypair?.privateKey || wallet?.privateKey;
    if (!myPriv) throw new Error('Wallet keypair not initialized');
    const myEoa = computeAddress(myPriv).toLowerCase();
    const nonce = BigInt(await slxNodeRpc(this.rpcUrl, 'eth_getTransactionCount', [myEoa, 'latest']));
    const extraTargets = [this.contractAddr, this.vrfBeaconAddr]
      .filter(Boolean)
      .map((a) => a.toLowerCase());

    const signed = signOrderedLexiconTx({
      privateKey: myPriv,
      nonce,
      to: this.contractAddr,
      data: calldata,
      gasLimit: 9_800_000n,
      extraTargets,
    });
    const txHash = await slxNodeRpc(this.rpcUrl, 'eth_sendRawTransaction', [signed.raw]);
    const rcpt = await slxWaitForReceipt((m, p) => slxNodeRpc(this.rpcUrl, m, p), txHash, {
      timeoutMs: 45_000,
      fallbackPollMs: 350,
    });
    if (!rcpt || rcpt.status !== '0x1') {
      throw new Error(`LexiWorldCup transaction reverted (${txHash})`);
    }
    wallet?.recordExternalRpcTx?.({
      txHash,
      rawTx: signed.raw,
      from: myEoa,
      to: this.contractAddr,
      contractLabel: 'LexiWorldCup',
      fnLabel,
      dataHex: calldata,
      blockNumber: Number(rcpt.blockNumber || 0),
      nonce: Number(nonce),
    });
    return rcpt;
  }

  async _sendIdentityPoolTx(wallet, innerCalldata, fnLabel = 'paperPoolWrite') {
    await this.ensureResolved();
    if (!this.pusdPoolAddr) throw new Error('WorldCupPaperPool (PUSD) HFS not resolved');

    let idRec = wallet?.getIdentityRecord?.();
    if (!idRec?.identityAddr && typeof wallet?.ensureIdentityWithPrompt === 'function') {
      idRec = await wallet.ensureIdentityWithPrompt({
        rpcUrl: this.rpcUrl,
        appName: 'SuperLexicon World Cup (PaperUSD)',
      });
    }
    const myIdAddr = String(idRec?.identityAddr || wallet?.identityAddr || '').toLowerCase();
    if (!myIdAddr || myIdAddr === ZERO_ADDR) {
      throw new Error('Create your on-chain Identity HFS first to hold PaperUSD (PUSD)');
    }
    if (typeof wallet?.awaitRegistrySeal === 'function') {
      await wallet.awaitRegistrySeal(myIdAddr, { rpcUrl: this.rpcUrl }).catch(() => {});
    }

    const myPriv = wallet?.keypair?.privateKey || wallet?.privateKey;
    if (!myPriv) throw new Error('Wallet keypair not initialized');
    const myEoa = computeAddress(myPriv).toLowerCase();
    const nonce = BigInt(await slxNodeRpc(this.rpcUrl, 'eth_getTransactionCount', [myEoa, 'latest']));
    const execCalldata = WorldCupPaperPoolAbi.identityExecute(this.pusdPoolAddr, innerCalldata);

    const extraTargets = Array.from(
      new Set(
        [
          myIdAddr,
          this.pusdPoolAddr,
          this.pusdLedgerAddr,
          this.pusdEscrowAddr,
          this.contractAddr,
        ]
          .filter(Boolean)
          .map((a) => a.toLowerCase())
      )
    );

    const signed = signOrderedLexiconTx({
      privateKey: myPriv,
      nonce,
      to: myIdAddr,
      data: execCalldata,
      gasLimit: 7_500_000n,
      extraTargets,
    });
    const txHash = await slxNodeRpc(this.rpcUrl, 'eth_sendRawTransaction', [signed.raw]);
    const rcpt = await slxWaitForReceipt((m, p) => slxNodeRpc(this.rpcUrl, m, p), txHash, {
      timeoutMs: 45_000,
      fallbackPollMs: 350,
    });
    if (!rcpt || rcpt.status !== '0x1') {
      throw new Error(`PaperUSD (PUSD) transaction reverted (${txHash})`);
    }
    wallet?.recordExternalRpcTx?.({
      txHash,
      rawTx: signed.raw,
      from: myEoa,
      to: myIdAddr,
      contractLabel: 'WorldCupPaperPool(PUSD)',
      fnLabel,
      dataHex: execCalldata,
      blockNumber: Number(rcpt.blockNumber || 0),
      nonce: Number(nonce),
    });
    return rcpt;
  }

  async claimPaperUsd(wallet) {
    return this._sendIdentityPoolTx(wallet, WorldCupPaperPoolAbi.claimPaperUsd(), 'claimPaperUsd');
  }

  async placePaperAllocation(wallet, { matchId = 0, marketCode, amountUnits }) {
    return this._sendIdentityPoolTx(
      wallet,
      WorldCupPaperPoolAbi.placeMatchAllocation(matchId, marketCode, amountUnits),
      'placeMatchAllocation'
    );
  }

  async closePaperPositionEarly(wallet, ticketId) {
    return this._sendIdentityPoolTx(
      wallet,
      WorldCupPaperPoolAbi.closePositionEarly(ticketId),
      'closePositionEarly'
    );
  }

  async settleMyPaperTickets(wallet) {
    return this._sendIdentityPoolTx(
      wallet,
      WorldCupPaperPoolAbi.settleMyTickets(),
      'settleMyTickets'
    );
  }

  async startExhibitionMatch(wallet, { homeTeam, awayTeam, venueId, isKnockout = false }) {
    return this._sendWriteTx(
      wallet,
      LexiWorldCupAbi.startExhibitionMatch(homeTeam, awayTeam, venueId, isKnockout),
      'startExhibitionMatch'
    );
  }

  async startCustomLineupMatch(wallet, { homeTeam, awayTeam, venueId, isKnockout = false, homeXi, awayXi }) {
    return this._sendWriteTx(
      wallet,
      LexiWorldCupAbi.startCustomLineupMatch(homeTeam, awayTeam, venueId, isKnockout, homeXi, awayXi),
      'startCustomLineupMatch'
    );
  }

  async startWorldCupSeason(wallet) {
    return this._sendWriteTx(wallet, LexiWorldCupAbi.startWorldCupSeason(), 'startWorldCupSeason');
  }

  async stepTournamentIfIdle(wallet) {
    return this._sendWriteTx(wallet, LexiWorldCupAbi.stepTournamentIfIdle(), 'stepTournamentIfIdle');
  }

  async submitMatchForecast(wallet, { matchId, outcomePick }) {
    return this._sendWriteTx(
      wallet,
      LexiWorldCupAbi.submitMatchForecast(matchId, outcomePick),
      'submitMatchForecast'
    );
  }
}
