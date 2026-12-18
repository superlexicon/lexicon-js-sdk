/**
 * WeatherShield — Parametric Weather Insurance, Cat-Bond Underwriting & Reinsurance SDK
 * (`@superlexicon/sdk/weather-insurance`)
 *
 * Zero-dependency ABI encoders, binary wire decoders, parametric payout curve calculators
 * (`BINARY_CLIFF` & `LINEAR_RAMP`), WMO synoptic station packers, and `WeatherInsuranceClient`
 * for `weather_oracle.wasm` (`HFS_TYPE_WEATHER_ORACLE`) and `weather_insurance.wasm`
 * (`HFS_TYPE_WEATHER_INSURANCE`).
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
import {
  ZERO_ADDR,
  encodeAbi,
  decodeUintWord,
  decodeAddrWord,
  readU16BE,
  readU64BE,
} from './abi.js';
import { getDefaultNodeWsUrl, SlxHfsCache, slxNodeRpc } from './rpc.js';
import { slxWaitForReceipt } from './events.js';
import { fetchRegisteredHfsByType } from './identity.js';
import {
  LOT_PAYOUT_UNITS,
  bidPriceFromMinReturnBps,
  askPriceFromMaxReturnBps,
  netReturnBpsFromPrice,
  formatUsdUnits,
} from './betting-exchange.js';

export const HFS_TYPE_WEATHER_ORACLE = 'WEATHER_ORACLE';
export const HFS_TYPE_WEATHER_INSURANCE = 'WEATHER_INSURANCE';

export const WEATHER_ORACLE_CODE_HASH =
  '0x0ad38094b285a8910c5d9cae87a5130a81e3effc10bbf04051d0dd568edf97a6';

export const WEATHER_INSURANCE_CODE_HASH =
  '0x29cf2a345304405165df9e7c8e3fe561d89be9255101adf1a1ee18f46bebf316';

export const WEATHER_QMODEL_WEIGHTS_HASH =
  '0x3414277f2fe05ab40a35fd4b99f191e2cf9af031cb2d43a4cc80006a97b2fc3b';

export const WEATHER_CLIMATE_REGIMES = Object.freeze({
  0: { id: 0, code: 'EQ_MARITIME_CONVECTIVE', label: 'Equatorial Maritime Convective', ref: 'ERA5/GloFAS 40yr Equatorial' },
  1: { id: 1, code: 'TROPICAL_MONSOON_DELTA', label: 'Tropical Monsoon Delta', ref: 'ERA5/GloFAS 40yr Mekong' },
  2: { id: 2, code: 'SUBTROP_CYCLONE_BASIN', label: 'Subtropical Cyclone & Delta', ref: 'ERA5/GloFAS 40yr Mississippi & Miami' },
  3: { id: 3, code: 'EAST_ASIA_TYPHOON_COAST', label: 'East-Asian Baroclinic / Typhoon', ref: 'ERA5/GloFAS 40yr Tokyo & Tonegawa' },
  4: { id: 4, code: 'HIGH_LAT_MARINE_WIND', label: 'High-Latitude Marine & Rhine', ref: 'ERA5/GloFAS 40yr North Sea & Rhine' },
  5: { id: 5, code: 'MEDITERRANEAN_DRY_SUMMER', label: 'Mediterranean / Dry-Summer Subtrop', ref: 'ERA5/GloFAS 40yr Rhone & Calif' },
  6: { id: 6, code: 'CONTINENTAL_AGRI_BELT', label: 'Continental Agricultural Belt', ref: 'ERA5/GloFAS 40yr Midwest US' },
  7: { id: 7, code: 'ARID_EXTREME_THERMAL', label: 'Arid Subtropical Thermal', ref: 'ERA5/GloFAS 40yr Arabian & Tigris' },
});

export const WEATHER_TECTONIC_PROVINCES = Object.freeze({
  0: { id: 0, code: 'JP_SAGAMI_MEGATHRUST', label: 'Japan Trench / Sagami–Nankai Megathrust', ref: 'USGS ComCat 40yr (8,168 quakes, M9.1 obs)' },
  1: { id: 1, code: 'US_SAN_ANDREAS_CASCADIA', label: 'San Andreas / Pacific Transform', ref: 'USGS ComCat 40yr (541 quakes, b=0.86)' },
  2: { id: 2, code: 'ID_SUNDA_JAVA_ARC', label: 'Sunda–Sumatra–Java Megathrust', ref: 'USGS ComCat 40yr (2,299 quakes)' },
  3: { id: 3, code: 'CL_ANDEAN_SUBDUCTION', label: 'Nazca–Andean Subduction', ref: 'USGS ComCat 40yr (4,212 quakes, M8.8 obs)' },
  4: { id: 4, code: 'EU_HELLENIC_ANATOLIAN', label: 'Hellenic Arc & North Anatolian Fault', ref: 'USGS ComCat 40yr (1,116 quakes)' },
  5: { id: 5, code: 'MX_CARIBBEAN_COCOS', label: 'Cocos–Caribbean Plate Trench', ref: 'USGS ComCat 40yr (1,069 quakes)' },
  6: { id: 6, code: 'NP_HIMALAYAN_ALPINE', label: 'Main Himalayan Thrust Belt', ref: 'USGS ComCat 40yr (549 quakes)' },
  7: { id: 7, code: 'STABLE_CRATON_MARGIN', label: 'Stable Continental Craton', ref: 'USGS ComCat 40yr Intraplate' },
});

export const WEATHER_PERIL_DOMAINS = Object.freeze({
  1: { id: 1, code: 'METEO_SYNOPTIC', label: 'Meteorological Synoptic', category: 'weather', badge: '⛈️ WEATHER' },
  2: { id: 2, code: 'SEISMIC_FAULT', label: 'Seismological Fault & ETAS', category: 'disaster', badge: '🌋 EARTHQUAKE' },
  3: { id: 3, code: 'RIVER_FLOOD', label: 'Riverine Flood (ECMWF GloFAS)', category: 'disaster', badge: '🌊 RIVER FLOOD' },
  4: { id: 4, code: 'WILDFIRE_FWI', label: 'Wildfire Ignition & Smoke (FWI)', category: 'disaster', badge: '🔥 WILDFIRE' },
  5: { id: 5, code: 'COASTAL_SURGE', label: 'Coastal Cyclone Wave & Surge', category: 'disaster', badge: '🌀 CYCLONE SURGE' },
});

export const WEATHER_REGIME_SOURCES = Object.freeze({
  0: { id: 0, code: 'HISTORICAL_BASELINE', label: 'Multi-Decade ERA5/USGS/GloFAS Baseline', short: 'ERA5/USGS Baseline' },
  1: { id: 1, code: 'ECMWF_SEAS5', label: 'Copernicus ECMWF-SEAS5 51-Member Seasonal Ensemble', short: 'ECMWF-SEAS5 Open' },
  2: { id: 2, code: 'LICENSED_ENSEMBLE', label: 'Authorized External Climate Ensemble Feed', short: 'External Ensemble' },
  3: { id: 3, code: 'EXTERNAL_CAT_MODEL', label: 'Authorized Institutional Cat-Model Feed', short: 'Institutional Cat-Feed' },
});

export const WEATHER_MARKOV_STATES = Object.freeze({
  0: {
    id: 0,
    code: 'QUIESCENT',
    short: 'S0 Quiescent',
    label: 'S0 · Quiescent Baseline',
    badgeTone: 'slate',
    colorHex: '#64748b',
    desc: 'Calm station trajectory; flat or receding gradient with quiescent physical precursors.',
  },
  1: {
    id: 1,
    code: 'PRECURSOR',
    short: 'S1 Precursor',
    label: 'S1 · Precursor Drift',
    badgeTone: 'cyan',
    colorHex: '#38bdf8',
    desc: 'Early physical precursor active (pressure drop / swarm / moisture) or positive drift toward trigger.',
  },
  2: {
    id: 2,
    code: 'INTENSIFYING',
    short: 'S2 Intensifying',
    label: 'S2 · Rapid Intensification',
    badgeTone: 'amber',
    colorHex: '#f59e0b',
    desc: 'Sustained positive velocity (Δx/Δt > 0) and acceleration/coupling driving rapid hazard escalation.',
  },
  3: {
    id: 3,
    code: 'CRITICAL',
    short: 'S3 Critical',
    label: 'S3 · Critical Trigger',
    badgeTone: 'rose',
    colorHex: '#f43f5e',
    desc: 'Attachment threshold breached or imminent along the active Markov intensification trajectory.',
  },
  4: {
    id: 4,
    code: 'DECAYING',
    short: 'S4 Decaying',
    label: 'S4 · Post-Peak Decaying',
    badgeTone: 'emerald',
    colorHex: '#10b981',
    desc: 'System receding away from trigger (Δx/Δt < 0); relaxes to Quiescent unless a secondary wave forms.',
  },
});

export const WEATHER_DEMO_TREASURY_UNITS = 25_000_000; // 2,500.00 PUSD

export const WEATHER_METRICS = Object.freeze({
  1: { id: 1, code: 'RAINFALL_MM', label: 'Cumulative Rainfall', unit: 'mm', icon: '🌧️', domain: 1, decimals: 1 },
  2: { id: 2, code: 'WIND_GUST_KMH', label: 'Peak 10m Wind Gust', unit: 'km/h', icon: '💨', domain: 1, decimals: 1 },
  3: { id: 3, code: 'TEMP_MAX_C', label: 'Peak Air Temperature', unit: '°C', icon: '🌡️', domain: 1, decimals: 1 },
  4: { id: 4, code: 'TEMP_MIN_C', label: 'Min Frost Temperature', unit: '°C', icon: '❄️', domain: 1, decimals: 1 },
  5: { id: 5, code: 'WIND_MEAN_KMH', label: 'Mean 10m Wind Speed', unit: 'km/h', icon: '🌬️', domain: 1, decimals: 1 },
  6: { id: 6, code: 'PRESSURE_HPA', label: 'Cyclone Central Pressure', unit: 'hPa', icon: '🌀', domain: 1, decimals: 1 },
  7: { id: 7, code: 'SEISMIC_MAG_MW', label: 'Earthquake Moment Magnitude', unit: 'Mw', icon: '🌋', domain: 2, decimals: 2 },
  8: { id: 8, code: 'RIVER_DISCHARGE_CMS', label: 'Riverine Flood Discharge', unit: 'm³/s', icon: '🌊', domain: 3, decimals: 0 },
  9: { id: 9, code: 'WILDFIRE_FWI', label: 'Wildfire Fire-Weather Index', unit: 'FWI', icon: '🔥', domain: 4, decimals: 1 },
  10: { id: 10, code: 'COASTAL_WAVE_SURGE_M', label: 'Coastal Cyclone Wave Surge', unit: 'm', icon: '🌊', domain: 5, decimals: 2 },
});

export const WEATHER_DIRECTIONS = Object.freeze({
  GTE_UPPER: 1, // >= threshold (Flood, Typhoon, Heatwave)
  LTE_LOWER: 2, // <= threshold (Drought, Frost, Wind Drought, Low Pressure)
});

export const WEATHER_PAYOUT_MODES = Object.freeze({
  BINARY_CLIFF: 1,
  LINEAR_RAMP: 2,
});

export const WEATHER_PERIL_STATUS = Object.freeze({
  NONE: 0,
  ACTIVE: 1,
  QUORUM_REACHED: 2,
  FINALIZED: 3,
});

export const WEATHER_POLICY_STATUS = Object.freeze({
  NONE: 0,
  ACTIVE: 1,
  SETTLED: 2,
});

export const WEATHER_SIDE = Object.freeze({
  BUY_COVERAGE: 1, // Policyholder (Insured)
  UNDERWRITE: 2, // Insurer / Syndicate (Underwriter)
});

export const WEATHER_ORDER_MODES = Object.freeze({
  PRIMARY: 0,
  CLOSE_ONLY: 1,
  TAKEOVER: 2,
});

export const WEATHER_INSURANCE_TOPICS = Object.freeze({
  POLICY_LISTED: keccak256Hex(utf8ToBytes('WeatherPolicyListed(bytes32,address,uint64,uint64,uint64)')),
  ORDER_PLACED: keccak256Hex(utf8ToBytes('WeatherOrderPlaced(bytes32,uint64,address,uint8,uint64,uint64,uint64,uint64)')),
  ORDER_CANCELLED: keccak256Hex(utf8ToBytes('WeatherOrderCancelled(bytes32,uint64,address,uint64,uint64)')),
  POLICY_MATCHED: keccak256Hex(utf8ToBytes('WeatherPolicyMatched(bytes32,uint64,uint64,uint64,uint64,uint64)')),
  POLICY_SETTLED: keccak256Hex(utf8ToBytes('WeatherPolicySettled(bytes32,uint64,uint64,uint64)')),
  TELEMETRY_UPDATED: keccak256Hex(utf8ToBytes('WeatherTelemetryUpdated(bytes32,address,uint64,uint64,uint64)')),
  REGIME_PRIOR_UPDATED: keccak256Hex(utf8ToBytes('WeatherRegimePriorUpdated(bytes32,address,uint64,uint64,uint64)')),
  PERIL_FINALIZED: keccak256Hex(utf8ToBytes('WeatherPerilFinalized(bytes32,uint64,uint64,uint64)')),
});

export const METEOROLOGICAL_AGENCIES = Object.freeze([
  { slot: 0, code: 'ECMWF', model: 'ecmwf_ifs025', name: 'ECMWF IFS 0.25° (Europe)' },
  { slot: 1, code: 'NOAA-GFS', model: 'gfs_seamless', name: 'NOAA / NWS GFS (USA)' },
  { slot: 2, code: 'DWD-ICON', model: 'icon_seamless', name: 'DWD ICON Global (Germany)' },
  { slot: 3, code: 'JMA-GSM', model: 'jma_seamless', name: 'JMA GSM Synoptic (Japan)' },
  { slot: 4, code: 'ECCC-GEM', model: 'gem_seamless', name: 'ECCC GEM Global (Canada)' },
]);

export const SEISMOLOGICAL_AGENCIES = Object.freeze([
  { slot: 0, code: 'USGS-COMCAT', model: 'fdsnws-usgs', name: 'USGS ComCat NEIC (USA)' },
  { slot: 1, code: 'EMSC-EU', model: 'fdsnws-emsc', name: 'EMSC SeismicPortal (Europe)' },
  { slot: 2, code: 'GFZ-GEOFON', model: 'fdsnws-gfz', name: 'GFZ Potsdam GEOFON (Germany)' },
  { slot: 3, code: 'INGV-ROME', model: 'fdsnws-ingv', name: 'INGV National Geophysics (Italy)' },
  { slot: 4, code: 'NRCAN-CA', model: 'fdsnws-nrcan', name: 'NRCan Seismology (Canada)' },
]);

export const GLOFAS_FLOOD_AGENCIES = Object.freeze([
  { slot: 0, code: 'GLOFAS-CTRL', model: 'river_discharge', name: 'ECMWF GloFAS v4 Control Gauge' },
  { slot: 1, code: 'GLOFAS-MEAN', model: 'river_discharge_mean', name: 'Copernicus GloFAS Ensemble Mean' },
  { slot: 2, code: 'GLOFAS-MED', model: 'river_discharge_median', name: 'GloFAS Hydrological Median' },
  { slot: 3, code: 'GLOFAS-P25', model: 'river_discharge_p25', name: 'GloFAS Lower Quartile (P25)' },
  { slot: 4, code: 'GLOFAS-P75', model: 'river_discharge_p75', name: 'GloFAS Flood Crest Upper (P75)' },
]);

export const MARINE_SURGE_AGENCIES = Object.freeze([
  { slot: 0, code: 'ECMWF-WAM', model: 'ecmwf_wam025', name: 'ECMWF WAM 0.25° Ocean Wave' },
  { slot: 1, code: 'NOAA-WAVE', model: 'ncep_gfswave025', name: 'NOAA / NCEP GFS-Wave (USA)' },
  { slot: 2, code: 'DWD-GWAM', model: 'dwd_gwam', name: 'DWD Global Wave GWAM (Germany)' },
  { slot: 3, code: 'MF-OCEAN', model: 'meteofrance_currents', name: 'Météo-France MFWAM Surge' },
  { slot: 4, code: 'ERA5-OCN', model: 'best_match', name: 'Copernicus Marine Multi-Model' },
]);

export function getAgenciesForMetric(metricKind) {
  switch (Number(metricKind)) {
    case 7:
      return SEISMOLOGICAL_AGENCIES;
    case 8:
      return GLOFAS_FLOOD_AGENCIES;
    case 10:
      return MARINE_SURGE_AGENCIES;
    default:
      return METEOROLOGICAL_AGENCIES;
  }
}

export const WEATHER_STATION_PRESETS = Object.freeze([
  {
    regionCode: 'JP-SAGAMI-EQ',
    flag: '🌋',
    name: 'Tokyo Bay / Sagami Trench Seismic Zone (FDSN 5-Agency)',
    lat: 35.68,
    lon: 139.76,
    defaultTitle: 'Tokyo Sagami Megathrust Earthquake Cat Bond (Mw 6.0 → 7.5)',
    metricKind: 7,
    direction: 1,
    payoutMode: 2,
    attachUnit: 6.0,
    exhaustUnit: 7.5,
  },
  {
    regionCode: 'US-MISS-FLOOD',
    flag: '🌊',
    name: 'Lower Mississippi at New Orleans (ECMWF GloFAS v4)',
    lat: 29.9511,
    lon: -90.0715,
    defaultTitle: 'Lower Mississippi Riverine Flood Crest Cat Bond',
    metricKind: 8,
    direction: 1,
    payoutMode: 2,
    attachUnit: 18000.0,
    exhaustUnit: 30000.0,
  },
  {
    regionCode: 'US-LA-WILDFIRE',
    flag: '🔥',
    name: 'Southern California Santa Ana Fire Zone (5-Agency VPD+CAMS)',
    lat: 34.0522,
    lon: -118.2437,
    defaultTitle: 'California Santa Ana Wildfire Ignition FWI Cat Bond',
    metricKind: 9,
    direction: 1,
    payoutMode: 2,
    attachUnit: 42.0,
    exhaustUnit: 88.0,
  },
  {
    regionCode: 'US-MIAMI-SURGE',
    flag: '🌀',
    name: 'Miami / Florida Straits Hurricane Alley (5-Model Marine)',
    lat: 25.79,
    lon: -80.12,
    defaultTitle: 'Florida Straits Hurricane Coastal Wave Surge Cat Bond',
    metricKind: 10,
    direction: 1,
    payoutMode: 2,
    attachUnit: 4.0,
    exhaustUnit: 9.0,
  },
  {
    regionCode: 'VN-SEAS5-CAT',
    flag: '🛰️',
    name: 'Mekong Seasonal 90d Monsoon Strip (ECMWF-SEAS5 Regime Prior)',
    lat: 10.0452,
    lon: 105.7469,
    defaultTitle: '90-Day Mekong Seasonal Monsoon Flood Cat Bond (SEAS5)',
    metricKind: 1,
    direction: 1,
    payoutMode: 2,
    attachUnit: 580.0,
    exhaustUnit: 980.0,
  },
  {
    regionCode: 'SG-CHANGI',
    flag: '🇸🇬',
    name: 'Singapore Changi WMO #48698',
    lat: 1.3644,
    lon: 103.9915,
    defaultTitle: 'Singapore Changi 72h Monsoon Downpour Cover',
    metricKind: 1,
    direction: 1,
    payoutMode: 2,
    attachUnit: 25.0,
    exhaustUnit: 90.0,
  },
  {
    regionCode: 'JP-TOKYO',
    flag: '🇯🇵',
    name: 'Tokyo Bay Haneda WMO #47671',
    lat: 35.5494,
    lon: 139.7798,
    defaultTitle: 'Tokyo Bay Port Crane & Aviation Gale Gust Cover',
    metricKind: 2,
    direction: 1,
    payoutMode: 1,
    attachUnit: 65.0,
    exhaustUnit: 65.0,
  },
  {
    regionCode: 'DE-NORTHSEA',
    flag: '🇩🇪',
    name: 'North Sea Heligoland Offshore Array',
    lat: 54.1803,
    lon: 7.8889,
    defaultTitle: 'North Sea Offshore Wind PPA Dunkelflaute Cover',
    metricKind: 5,
    direction: 2,
    payoutMode: 2,
    attachUnit: 24.0,
    exhaustUnit: 10.0,
  },
]);

function asU64TwosComplement(signedInt) {
  return BigInt.asUintN(64, BigInt(Math.round(Number(signedInt || 0))));
}

function readI64BE(bytes, off) {
  const dv = new DataView(bytes.buffer, bytes.byteOffset + off, 8);
  return Number(dv.getBigInt64(0, false));
}

function readI32BE(bytes, off) {
  const dv = new DataView(bytes.buffer, bytes.byteOffset + off, 4);
  return dv.getInt32(0, false);
}

function unwrapAbiBytes(hex) {
  if (!hex || hex === '0x') return new Uint8Array(0);
  const raw = hexToBytes(hex);
  if (raw.length < 64) return raw;
  const off = Number(readU64BE(raw, 24));
  if (off === 32 && raw.length >= 64) {
    const len = Number(readU64BE(raw, 56));
    if (64 + len <= raw.length) {
      return raw.slice(64, 64 + len);
    }
  }
  return raw;
}

export function packWeatherCoords(latDeg, lonDeg) {
  const latMicro = BigInt.asUintN(32, BigInt(Math.round(Number(latDeg) * 1_000_000)));
  const lonMicro = BigInt.asUintN(32, BigInt(Math.round(Number(lonDeg) * 1_000_000)));
  return (latMicro << 32n) | lonMicro;
}

export function unpackWeatherCoords(coordsPacked) {
  const u = BigInt.asUintN(64, BigInt(coordsPacked || 0));
  const latMicro = Number(BigInt.asIntN(32, u >> 32n));
  const lonMicro = Number(BigInt.asIntN(32, u & 0xffffffffn));
  return {
    lat: Number((latMicro / 1_000_000).toFixed(4)),
    lon: Number((lonMicro / 1_000_000).toFixed(4)),
  };
}

export function packWeatherRules(metricKind, direction, payoutMode, quorumM) {
  return (
    ((BigInt(metricKind) & 0xffn) << 24n) |
    ((BigInt(direction) & 0xffn) << 16n) |
    ((BigInt(payoutMode) & 0xffn) << 8n) |
    (BigInt(quorumM) & 0xffn)
  );
}

export function packSynopTelemetry({ tempC = 0, precipMm = 0, windGustKmh = 0, pressureHpa = 1013.2 }) {
  const t10 = BigInt.asUintN(16, BigInt(Math.round(Number(tempC) * 10)));
  const p10 = BigInt(Math.max(0, Math.min(65535, Math.round(Number(precipMm) * 10))));
  const w10 = BigInt(Math.max(0, Math.min(65535, Math.round(Number(windGustKmh) * 10))));
  const pr10 = BigInt(Math.max(0, Math.min(65535, Math.round(Number(pressureHpa) * 10))));
  return (t10 << 48n) | (p10 << 32n) | (w10 << 16n) | pr10;
}

export function unpackSynopTelemetry(synopPacked) {
  const u = BigInt.asUintN(64, BigInt(synopPacked || 0));
  if (u === 0n) {
    return { hasTelemetry: false, tempC: null, precipMm: null, windGustKmh: null, pressureHpa: null, rawU64: 0n };
  }
  const tempDeci = Number(BigInt.asIntN(16, (u >> 48n) & 0xffffn));
  const precipDeci = Number((u >> 32n) & 0xffffn);
  const windDeci = Number((u >> 16n) & 0xffffn);
  const pressDeci = Number(u & 0xffffn);
  return {
    hasTelemetry: true,
    rawU64: u,
    tempC: Number((tempDeci / 10).toFixed(1)),
    precipMm: Number((precipDeci / 10).toFixed(1)),
    windGustKmh: Number((windDeci / 10).toFixed(1)),
    pressureHpa: Number((pressDeci / 10).toFixed(1)),
  };
}

/**
 * Unpacks the 4 domain-specific physical covariate cells from `synop_packed` for display in the
 * 4-Sensor Live Peril Telemetry Strip (Meteorological, Seismic ETAS, GloFAS Flood, Wildfire FWI, Marine Surge).
 */
export function unpackSynopCellsForMetric(synopPacked, metricKind, regionCode = '') {
  const u = BigInt.asUintN(64, BigInt(synopPacked || 0));
  const mk = Number(metricKind || 1);
  if (mk === 7) {
    if (u === 0n) {
      return [
        { label: '🌋 7D SWARM (M≥3.5)', value: '0 events', cls: '' },
        { label: '📈 MAX FORESHOCK', value: '— Mw', cls: 'ws-cyan' },
        { label: '🪨 FOCAL DEPTH', value: '— km', cls: 'ws-amber' },
        { label: '📍 CLOSEST EPICENTER', value: '— km', cls: '' },
      ];
    }
    const cnt7 = Number((u >> 48n) & 0xffffn);
    const foreMw = Number((u >> 32n) & 0xffffn) / 100;
    const depthKm = Number((u >> 16n) & 0xffffn) / 10;
    const distKm = Number(u & 0xffffn);
    return [
      { label: '🌋 7D SWARM (M≥3.5)', value: `${cnt7} quakes`, cls: '' },
      { label: '📈 MAX FORESHOCK', value: foreMw > 0 ? `M ${foreMw.toFixed(2)}` : 'Quiet', cls: 'ws-cyan' },
      { label: '🪨 FOCAL DEPTH', value: `${depthKm.toFixed(1)} km`, cls: 'ws-amber' },
      { label: '📍 CLOSEST EPICENTER', value: `${distKm} km`, cls: '' },
    ];
  }
  if (mk === 9) {
    if (u === 0n) {
      return [
        { label: '🌡️ AIR TEMP', value: '— °C', cls: '' },
        { label: '🌵 VPD DEFICIT', value: '— kPa', cls: 'ws-cyan' },
        { label: '💨 SANTA ANA GUST', value: '— km/h', cls: 'ws-amber' },
        { label: '🌫️ CAMS SMOKE PM2.5', value: '— µg/m³', cls: '' },
      ];
    }
    const tempC = Number(BigInt.asIntN(16, (u >> 48n) & 0xffffn)) / 10;
    const vpdKpa = Number((u >> 32n) & 0xffffn) / 100;
    const gustKmh = Number((u >> 16n) & 0xffffn) / 10;
    const pm25 = Number(u & 0xffffn) / 10;
    return [
      { label: '🌡️ AIR TEMP', value: `${tempC.toFixed(1)} °C`, cls: '' },
      { label: '🌵 VPD DEFICIT', value: `${vpdKpa.toFixed(2)} kPa`, cls: 'ws-cyan' },
      { label: '💨 FIRE WIND GUST', value: `${gustKmh.toFixed(1)} km/h`, cls: 'ws-amber' },
      { label: '🌫️ CAMS SMOKE PM2.5', value: `${pm25.toFixed(1)} µg/m³`, cls: '' },
    ];
  }
  if (mk === 10) {
    const s = unpackSynopTelemetry(u);
    return [
      { label: '🌊 SEA SURFACE SST', value: s.hasTelemetry ? `${s.tempC.toFixed(1)} °C` : '— °C', cls: '' },
      { label: '🌊 MODEL SWELL', value: s.hasTelemetry ? `${s.precipMm.toFixed(1)} m` : '— m', cls: 'ws-cyan' },
      { label: '🌀 CYCLONE GUST', value: s.hasTelemetry ? `${s.windGustKmh.toFixed(1)} km/h` : '— km/h', cls: 'ws-amber' },
      { label: '🧭 PRESSURE', value: s.hasTelemetry ? `${s.pressureHpa.toFixed(1)} hPa` : '— hPa', cls: '' },
    ];
  }
  const s = unpackSynopTelemetry(u);
  const rainLbl =
    mk === 8
      ? '🌧️ BASIN 72H RAIN'
      : mk === 1 && !String(regionCode || '').includes('LIVE')
      ? '🌧️ 72H RAIN MODEL'
      : '🌧️ PRECIPITATION';
  return [
    { label: '🌡️ AIR TEMP', value: s.hasTelemetry ? `${s.tempC.toFixed(1)} °C` : '— °C', cls: '' },
    { label: rainLbl, value: s.hasTelemetry ? `${s.precipMm.toFixed(1)} mm` : '— mm', cls: 'ws-cyan' },
    { label: '💨 PEAK GUST', value: s.hasTelemetry ? `${s.windGustKmh.toFixed(1)} km/h` : '— km/h', cls: 'ws-amber' },
    { label: '🧭 PRESSURE', value: s.hasTelemetry ? `${s.pressureHpa.toFixed(1)} hPa` : '— hPa', cls: '' },
  ];
}

/**
 * Exact client-side mirror of `weather-oracle::compute_parametric_payout_bps` (`0..=10_000` bps).
 */
export function computeParametricPayoutBps(
  measuredX100,
  direction,
  payoutMode,
  attachX100,
  exhaustX100
) {
  const m = Math.round(Number(measuredX100 || 0));
  const att = Math.round(Number(attachX100 || 0));
  const exh = Math.round(Number(exhaustX100 || 0));

  if (Number(payoutMode) === WEATHER_PAYOUT_MODES.BINARY_CLIFF) {
    const triggered = Number(direction) === WEATHER_DIRECTIONS.LTE_LOWER ? m <= att : m >= att;
    return triggered ? 10_000 : 0;
  }

  if (Number(direction) === WEATHER_DIRECTIONS.LTE_LOWER) {
    if (m >= att) return 0;
    if (m <= exh || att <= exh) return 10_000;
    return Math.max(0, Math.min(10_000, Math.floor(((att - m) * 10_000) / (att - exh))));
  }

  if (m <= att) return 0;
  if (m >= exh || exh <= att) return 10_000;
  return Math.max(0, Math.min(10_000, Math.floor(((m - att) * 10_000) / (exh - att))));
}

export function formatWeatherMetricValue(valX100, metricKind) {
  const mk = Number(metricKind || 1);
  const spec = WEATHER_METRICS[mk] || WEATHER_METRICS[1];
  const v = Number(valX100 || 0) / 100;
  if (mk === 7) {
    return v <= 0.05 ? 'Quiet (<2.8 Mw)' : `M ${v.toFixed(2)}`;
  }
  if (mk === 8) {
    return `${Math.round(v).toLocaleString()} ${spec.unit}`;
  }
  const dec = typeof spec.decimals === 'number' ? spec.decimals : 1;
  return `${v.toFixed(dec)} ${spec.unit}`;
}

export function formatPolicyRateAndMultiple(rateBps) {
  const p = Math.max(100, Math.min(9900, Math.round(Number(rateBps || 1000))));
  const reserveBps = LOT_PAYOUT_UNITS - p;
  const grossMult = LOT_PAYOUT_UNITS / p;
  const netClaimPerDollar = reserveBps / p;
  const uwYieldPct = (p * 100) / reserveBps;
  return {
    rateBps: p,
    reserveBps,
    premiumRatePct: `${(p / 100).toFixed(2)}%`,
    premiumPerLotStr: `$${(p / 10_000).toFixed(4)}`,
    underwriterReserveStr: `$${(reserveBps / 10_000).toFixed(4)}`,
    grossMultipleStr: `${grossMult.toFixed(2)}x`,
    netClaimPerDollarStr: `+$${netClaimPerDollar.toFixed(2)}/$1`,
    underwriterYieldIfSafeStr: `+${uwYieldPct.toFixed(2)}%`,
  };
}

/**
 * Evaluates the v3.0 5-State Non-Homogeneous Markov Regime-Trajectory Process
 * (`S0 Quiescent` -> `S1 Precursor` -> `S2 Intensifying` -> `S3 Critical Trigger` <-> `S4 Decaying`),
 * matching `qmodel::evaluate_markov_trajectory_model` in `weather-oracle` (`#![no_std]` integer math).
 *
 * Weights recent velocity (`dx/dt`), acceleration (`d²x/dt²`), and physical precursor couplings
 * over static historical climatology.
 */
export function evaluateMarkovTrajectoryModel(
  policy = {},
  perilDetails = null,
  actuarialPricing = null,
  currentBlock = 0
) {
  const clamp = (v, lo, hi) => Math.max(lo, Math.min(hi, v));
  const idiv = (a, b) => (b === 0 ? 0 : Math.trunc(a / b));

  const metricKind = Number(perilDetails?.metricKind || policy?.metricKind || 1);
  const direction = Number(perilDetails?.direction || policy?.direction || 1);
  const payoutMode = Number(perilDetails?.payoutMode || policy?.payoutMode || 2);
  const attachVal = Math.round(Number(perilDetails?.attachValX100 ?? policy?.attachValX100 ?? 0));
  const exhaustVal = Math.round(Number(perilDetails?.exhaustValX100 ?? policy?.exhaustValX100 ?? attachVal));
  const sgn = direction === WEATHER_DIRECTIONS.LTE_LOWER ? -1 : 1;

  const rawHist = Array.isArray(perilDetails?.history) ? perilDetails.history : [];
  const liveMedX100 = Math.round(
    Number(
      perilDetails?.medianLiveMetricX100 ??
        (rawHist.length > 0 ? rawHist[rawHist.length - 1].metricValX100 : 0)
    )
  );

  let ensSpreadX100 = Number(actuarialPricing?.ensembleSpreadX100 || 0);
  if (ensSpreadX100 <= 0 && Array.isArray(perilDetails?.reporters)) {
    const activeVals = perilDetails.reporters
      .filter((r) => r && r.hasTelemetry)
      .map((r) => Number(r.liveMetricX100 || 0));
    if (activeVals.length >= 2) {
      const sorted = [...activeVals].sort((a, b) => a - b);
      const med = sorted[Math.floor(sorted.length / 2)];
      const devs = sorted.map((x) => Math.abs(x - med)).sort((a, b) => a - b);
      ensSpreadX100 = Math.max(25, Math.round(devs[Math.floor(devs.length / 2)] * 2.2));
    }
  }

  let synopAmpBps = Number(actuarialPricing?.synopAmpBps || 0);
  if (synopAmpBps <= 0) {
    synopAmpBps = 10_000;
    const syn = perilDetails?.synop;
    if (syn) {
      if (metricKind !== 7 && syn.pressureHpa > 850 && syn.pressureHpa < 1009) {
        synopAmpBps += clamp(Math.round((1009 - syn.pressureHpa) * 160), 0, 4800);
      }
      if (metricKind === 7 && syn.windKmh > 2) {
        synopAmpBps += clamp(Math.round(syn.windKmh * 220), 0, 6500);
      }
    }
  }

  let remHorizonBps = Number(actuarialPricing?.remHorizonBps || 0);
  if (remHorizonBps <= 0) {
    const endBlk = Number(perilDetails?.coverageEndBlock || policy?.coverageEndBlock || 0);
    const cutBlk = Number(perilDetails?.tradingCutoffBlock || policy?.tradingCutoffBlock || 0);
    const curBlk = Number(currentBlock || 0);
    if (endBlk > curBlk && curBlk > 0) {
      const estSpan = Math.max(24, endBlk - Math.max(0, cutBlk - 48));
      remHorizonBps = clamp(Math.round(((endBlk - curBlk) * 10_000) / estSpan), 1000, 10_000);
    } else {
      remHorizonBps = 6_000;
    }
  }

  const lockedFloorBps = Math.max(
    Number(actuarialPricing?.lockedFloorBps || 0),
    Number(perilDetails?.impliedLivePayoutBps || 0)
  );

  const rawSpan = Math.abs(exhaustVal - attachVal);
  const charSpan = Math.max(rawSpan, Math.floor(Math.abs(attachVal) / 4), 200);

  // 1. Proximity to Attachment in [0..10_000] bps
  const signedGapToAttach = (attachVal - liveMedX100) * sgn;
  const proximityBps =
    signedGapToAttach <= 0
      ? 10_000
      : Math.max(0, 10_000 - Math.min(10_000, idiv(signedGapToAttach * 10_000, charSpan * 2)));

  // 2. Exponentially-weighted recent velocity (dx/dt) & acceleration (d²x/dt²)
  let velBps = 0;
  let accelBps = 0;
  let rawRecentDeltaX100 = 0;
  if (rawHist.length >= 2) {
    const slice = rawHist.slice(Math.max(0, rawHist.length - 9));
    const m = slice.length;
    const splitIdx = Math.floor(m / 2);
    let recentNum = 0;
    let recentDen = 0;
    let priorNum = 0;
    let priorDen = 0;
    let rawNumX100 = 0;
    let rawDenX100 = 0;

    for (let i = 1; i < m; i++) {
      const rawStepX100 = Number(slice[i].metricValX100) - Number(slice[i - 1].metricValX100);
      const dVal = rawStepX100 * sgn;
      const stepBps = clamp(idiv(dVal * 10_000, charSpan), -8_000, 8_000);
      const w = 1 << Math.min(i, 8);
      if (i > splitIdx) {
        recentNum += stepBps * w;
        recentDen += w;
        rawNumX100 += rawStepX100 * w;
        rawDenX100 += w;
      } else {
        priorNum += stepBps * w;
        priorDen += w;
      }
    }
    const vRec = recentDen > 0 ? idiv(recentNum, recentDen) : 0;
    const vPri = priorDen > 0 ? idiv(priorNum, priorDen) : vRec;
    velBps = clamp(vRec, -6_000, 6_000);
    accelBps = clamp(vRec - vPri, -6_000, 6_000);
    rawRecentDeltaX100 = rawDenX100 > 0 ? Math.round(rawNumX100 / rawDenX100) : 0;
  }

  const precursorBoostBps = clamp(Math.max(0, synopAmpBps - 10_000), 0, 12_000);
  const spreadBps = clamp(idiv(ensSpreadX100 * 10_000, charSpan), 0, 6_000);

  // 3. Classify active Markov state S_t in {0..4}
  let currentState = 0;
  if (proximityBps >= 9_500 || lockedFloorBps >= 2_500) {
    currentState = 3; // CRITICAL
  } else if (velBps >= 220 && (accelBps >= -40 || proximityBps >= 6_200 || precursorBoostBps >= 1_800)) {
    currentState = 2; // INTENSIFYING
  } else if (velBps <= -180 && proximityBps >= 3_500) {
    currentState = 4; // DECAYING
  } else if (velBps > 45 || precursorBoostBps >= 900 || proximityBps >= 8_200 || spreadBps >= 1_800) {
    currentState = 1; // PRECURSOR
  } else {
    currentState = 0; // QUIESCENT
  }

  let pi = [0, 0, 0, 0, 0];
  if (currentState === 0) {
    pi[0] = 8_800;
    pi[1] = 900;
    pi[4] = 300;
  } else if (currentState === 1) {
    pi[0] = 900;
    pi[1] = 7_600;
    pi[2] = 1_200;
    pi[3] = 300;
  } else if (currentState === 2) {
    pi[1] = 800;
    pi[2] = 7_600;
    pi[3] = 1_300;
    pi[4] = 300;
  } else if (currentState === 3) {
    pi[2] = 1_800;
    pi[3] = 7_600;
    pi[4] = 600;
  } else {
    pi[0] = 1_600;
    pi[1] = 800;
    pi[4] = 7_600;
  }
  const initialBeliefBps = [...pi];

  // 4. Trajectory-conditioned 5x5 row-stochastic transition matrix P
  const posVel = Math.max(0, velBps);
  const negVel = Math.max(0, -velBps);
  const posAcc = Math.max(0, accelBps);
  const effPrec =
    posVel > 0 || posAcc > 0
      ? Math.floor(precursorBoostBps / 2)
      : Math.floor(precursorBoostBps / 5);
  const driveUp = Math.min(5_200, posVel * 2 + posAcc + effPrec + Math.floor(spreadBps / 4));
  const driveDown = Math.min(4_800, negVel * 2 + (accelBps < 0 ? Math.floor(-accelBps / 2) : 0));
  const rawProxPush = Math.min(2_500, Math.floor(proximityBps / 4));
  const proxPush =
    posVel > 40 || posAcc > 40
      ? rawProxPush
      : precursorBoostBps >= 2_500
      ? Math.floor(rawProxPush / 3)
      : Math.floor(rawProxPush / 5);

  const p01 = Math.min(5_200, 240 + Math.floor((driveUp * 3) / 4));
  const p02 = Math.min(2_200, 30 + Math.floor(driveUp / 3));
  const row0 = [10_000 - p01 - p02, p01, p02, 0, 0];

  const p12 = Math.min(6_200, 550 + Math.floor((driveUp * 4) / 5) + Math.floor(proxPush / 3));
  const p13 = Math.min(2_400, 60 + Math.floor(proxPush / 3) + Math.floor(posAcc / 3));
  const p14 = Math.min(10_000 - p12 - p13 - 600, 900 + Math.floor(driveDown / 2));
  const p10 = Math.min(10_000 - p12 - p13 - p14, 1_200 + Math.floor(driveDown / 3));
  const row1 = [p10, 10_000 - p10 - p12 - p13 - p14, p12, p13, p14];

  const p23 = Math.min(7_200, 1_400 + Math.floor((driveUp * 3) / 4) + Math.floor((proxPush * 3) / 4));
  const p24 = Math.min(10_000 - p23 - 800, 550 + Math.floor(driveDown / 2));
  const p21 = Math.min(650, 10_000 - p23 - p24);
  const row2 = [0, p21, 10_000 - p21 - p23 - p24, p23, p24];

  let row3;
  if (metricKind !== 5) {
    row3 = [0, 0, 400, 9_400, 200];
  } else {
    const p34 = Math.min(4_500, 1_200 + Math.floor(driveDown / 2));
    row3 = [0, 0, 1_000, 9_000 - p34, p34];
  }

  const p40 = Math.min(6_800, 2_800 + Math.floor(driveDown / 2));
  const p41 = Math.min(10_000 - p40 - 400, 600 + Math.floor(driveUp / 3));
  const row4 = [p40, p41, 0, 0, 10_000 - p40 - p41];

  const P = [row0, row1, row2, row3, row4];

  // 5. K-step Chapman-Kolmogorov forward rollout (`pi_{k+1} = pi_k * P`) & trajectory cone
  const kSteps = clamp(2 + Math.floor((remHorizonBps * 6) / 10_000), 1, 8);
  const spreadStep = Math.max(ensSpreadX100, Math.floor(charSpan / 8));
  const projectedTrajectory = [];

  for (let step = 0; step < kSteps; step++) {
    const next = [0, 0, 0, 0, 0];
    for (let i = 0; i < 5; i++) {
      for (let j = 0; j < 5; j++) {
        next[j] += Math.floor((pi[i] * P[i][j]) / 10_000);
      }
    }
    const sum = next[0] + next[1] + next[2] + next[3] + next[4];
    if (sum < 10_000) {
      next[currentState] += 10_000 - sum;
    }
    pi = next;

    const stepNum = step + 1;
    const stepDrift = Math.floor((posVel * charSpan * stepNum) / 20_000);
    const stepRelax = Math.floor((negVel * charSpan * stepNum) / 24_000);
    const stepOffsets = [
      -Math.floor(spreadStep / 4) - stepRelax,
      Math.floor(stepDrift / 2) + Math.floor((spreadStep * stepNum) / (2 * kSteps + 1)),
      stepDrift + Math.floor((spreadStep * (3 + stepNum)) / 4),
      stepDrift + Math.max(Math.floor((charSpan * (2 + stepNum)) / (kSteps + 2)), spreadStep * 2),
      -Math.floor(spreadStep / 2) - stepRelax,
    ];
    let expOff = 0;
    for (let s = 0; s < 5; s++) {
      expOff += (pi[s] * stepOffsets[s]) / 10_000;
    }
    const expectedValX100 = Math.round(liveMedX100 + sgn * expOff);
    const upperIntensifyingX100 = Math.round(liveMedX100 + sgn * stepOffsets[2]);
    const lowerRelaxingX100 = Math.round(liveMedX100 + sgn * stepOffsets[0]);
    projectedTrajectory.push({
      stepOffset: stepNum,
      expectedValX100,
      upperIntensifyingX100,
      lowerRelaxingX100,
      stateProbsBps: [...pi],
    });
  }

  // 6. State-conditioned trajectory emission payoffs
  const driftProj = Math.floor((posVel * charSpan * kSteps) / 20_000);
  const stateProjOffsets = [
    -Math.floor(spreadStep / 4),
    Math.floor(driftProj / 2) + Math.floor(spreadStep / 2),
    driftProj + Math.floor((spreadStep * 5) / 4),
    driftProj + Math.max(charSpan, spreadStep * 2),
    -Math.floor(spreadStep / 2),
  ];
  const stateRiskMultBps = [7_800, 9_600, 12_200, 14_200, 8_200];

  let pureAcc = 0;
  let wangAcc = 0;
  let wangNorm = 0;
  for (let s = 0; s < 5; s++) {
    const simVal = Math.round(liveMedX100 + sgn * stateProjOffsets[s]);
    const statePayBps = computeParametricPayoutBps(
      simVal,
      direction,
      payoutMode,
      attachVal,
      exhaustVal
    );
    let effPay = statePayBps;
    if (s === 3) {
      effPay = Math.max(statePayBps, payoutMode === 1 ? 10_000 : 5_800);
    } else if (s === 2) {
      effPay = Math.max(statePayBps, payoutMode === 1 ? 3_500 : 2_200);
    }
    const wP = pi[s];
    const wQ = Math.floor((wP * stateRiskMultBps[s]) / 10_000);
    pureAcc += effPay * wP;
    wangAcc += effPay * wQ;
    wangNorm += wQ;
  }

  const markovPureBps = clamp(Math.max(Math.floor(pureAcc / 10_000), lockedFloorBps), 100, 9_900);
  const rawWang = wangNorm > 0 ? Math.floor(wangAcc / wangNorm) : markovPureBps + 120;
  const markovWangBps = clamp(Math.max(rawWang, markovPureBps + 85, lockedFloorBps), 160, 9_900);

  // Blend 78% Markov Trajectory + 22% 5-agency physical ensemble when available (matching `weather-oracle` v3.0)
  const wMkv = rawHist.length >= 3 ? 7_800 : 6_200;
  const wEns = 10_000 - wMkv;
  const ensPure = Number(actuarialPricing?.pureLossBps || policy?.liveHazardBps || markovPureBps);
  const ensWang = Number(actuarialPricing?.wangTechnicalBps || policy?.liveHazardBps || markovWangBps);

  const blendedPureBps = clamp(
    Math.max(Math.floor((markovPureBps * wMkv + ensPure * wEns) / 10_000), lockedFloorBps),
    100,
    9_900
  );
  const blendedTechnicalBps = clamp(
    Math.max(
      Math.floor((markovWangBps * wMkv + ensWang * wEns) / 10_000),
      blendedPureBps + 50,
      lockedFloorBps
    ),
    150,
    9_900
  );

  return {
    currentState,
    stateSpec: WEATHER_MARKOV_STATES[currentState] || WEATHER_MARKOV_STATES[0],
    velocityBps: velBps,
    velocityPerStepX100: rawRecentDeltaX100,
    accelBps,
    proximityBps,
    precursorBoostBps,
    synopAmpBps,
    ensSpreadX100,
    kSteps,
    markovWeightBps: wMkv,
    initialBeliefBps,
    transitionMatrixBps: P,
    horizonProbsBps: pi,
    triggerTailProbBps: pi[2] + pi[3],
    projectedTrajectory,
    markovPureBps,
    markovWangBps,
    blendedPureBps,
    blendedTechnicalBps,
    markovFairQuote: formatPolicyRateAndMultiple(blendedTechnicalBps),
  };
}

export const WeatherOracleAbi = Object.freeze({
  initialize(registryAddr, bondLedgerAddr, bondEscrowAddr) {
    return encodeAbi('initialize(address,address,address)', [
      ['address', registryAddr],
      ['address', bondLedgerAddr],
      ['address', bondEscrowAddr],
    ]);
  },
  claimAndStakeDemoBond() {
    return encodeAbi('claimAndStakeDemoBond()', []);
  },
  stakeReporterBond(amountUnits) {
    return encodeAbi('stakeReporterBond(uint64)', [['uint64', BigInt(amountUnits)]]);
  },
  withdrawReporterBond(amountUnits) {
    return encodeAbi('withdrawReporterBond(uint64)', [['uint64', BigInt(amountUnits)]]);
  },
  getReporterBond(reporterAddr) {
    return encodeAbi('getReporterBond(address)', [['address', reporterAddr]]);
  },
  authorizeRegimeProvider(providerIdentityAddr, sourceKind) {
    return encodeAbi('authorizeRegimeProvider(address,uint64)', [
      ['address', providerIdentityAddr],
      ['uint64', BigInt(sourceKind)],
    ]);
  },
  getRegimeProviderTier(providerIdentityAddr) {
    return encodeAbi('getRegimeProviderTier(address)', [['address', providerIdentityAddr]]);
  },
  submitRegimePrior({
    perilId,
    muDeltaX100,
    sigmaScaleBps = 10_000,
    tailLambdaBonusBps = 0,
    validUntilBlock,
    sourceKind = 1,
    attestationHash,
  }) {
    return encodeAbi('submitRegimePrior(bytes32,uint64,uint64,uint64,uint64,uint64,bytes32)', [
      ['bytes32', perilId],
      ['uint64', asU64TwosComplement(muDeltaX100)],
      ['uint64', BigInt(sigmaScaleBps)],
      ['uint64', BigInt(tailLambdaBonusBps)],
      ['uint64', BigInt(validUntilBlock)],
      ['uint64', BigInt(sourceKind)],
      ['bytes32', attestationHash],
    ]);
  },
  getRegimePrior(perilId) {
    return encodeAbi('getRegimePrior(bytes32)', [['bytes32', perilId]]);
  },
  registerPeril({
    perilId,
    title,
    regionCode,
    stationSource,
    lat,
    lon,
    metricKind,
    direction,
    payoutMode,
    quorumM = 3,
    attachValX100,
    exhaustValX100,
    tradingCutoffBlock,
    coverageEndBlock,
    initialHazardBps,
    minReporterBond = 2_000_000,
    challengeBlocks = 2,
    maxDeviationX100 = 0,
    reporters = [],
  }) {
    const packedReps = concatBytes(...reporters.map((a) => hexToBytes(a).slice(-20)));
    return encodeAbi(
      'registerPeril(bytes32,string,string,string,uint64,uint64,uint64,uint64,uint64,uint64,uint64,uint64,uint64,uint64,bytes)',
      [
        ['bytes32', perilId],
        ['string', title],
        ['string', regionCode],
        ['string', stationSource],
        ['uint64', packWeatherCoords(lat, lon)],
        ['uint64', packWeatherRules(metricKind, direction, payoutMode, quorumM)],
        ['uint64', asU64TwosComplement(attachValX100)],
        ['uint64', asU64TwosComplement(exhaustValX100)],
        ['uint64', BigInt(tradingCutoffBlock)],
        ['uint64', BigInt(coverageEndBlock)],
        ['uint64', BigInt(initialHazardBps)],
        ['uint64', BigInt(minReporterBond)],
        ['uint64', BigInt(challengeBlocks)],
        ['uint64', BigInt(maxDeviationX100)],
        ['bytes', packedReps],
      ]
    );
  },
  submitPhysicalTelemetry(perilId, realizedMetricX100, remForecastX100, synopPacked, doy, obsHash) {
    return encodeAbi('submitPhysicalTelemetry(bytes32,uint64,uint64,uint64,uint64,bytes32)', [
      ['bytes32', perilId],
      ['uint64', asU64TwosComplement(realizedMetricX100)],
      ['uint64', asU64TwosComplement(remForecastX100)],
      ['uint64', BigInt(synopPacked || 0)],
      ['uint64', BigInt(doy || 1)],
      ['bytes32', obsHash],
    ]);
  },
  submitStationTelemetry(perilId, liveMetricX100, synopPacked, hazardProbBps, obsHash) {
    return encodeAbi('submitStationTelemetry(bytes32,uint64,uint64,uint64,bytes32)', [
      ['bytes32', perilId],
      ['uint64', asU64TwosComplement(liveMetricX100)],
      ['uint64', BigInt(synopPacked || 0)],
      ['uint64', BigInt(hazardProbBps)],
      ['bytes32', obsHash],
    ]);
  },
  submitFinalMeasurement(perilId, finalMetricX100, attestationHash) {
    return encodeAbi('submitFinalMeasurement(bytes32,uint64,bytes32)', [
      ['bytes32', perilId],
      ['uint64', asU64TwosComplement(finalMetricX100)],
      ['bytes32', attestationHash],
    ]);
  },
  submitVoidVote(perilId, attestationHash) {
    return encodeAbi('submitVoidVote(bytes32,bytes32)', [
      ['bytes32', perilId],
      ['bytes32', attestationHash],
    ]);
  },
  finalizePeril(perilId) {
    return encodeAbi('finalizePeril(bytes32)', [['bytes32', perilId]]);
  },
  getLiveActuarialPricing(perilId) {
    return encodeAbi('getLiveActuarialPricing(bytes32)', [['bytes32', perilId]]);
  },
  qmodelWeightsHash() {
    return encodeAbi('qmodelWeightsHash()', []);
  },
  getPerilVerification(perilId) {
    return encodeAbi('getPerilVerification(bytes32)', [['bytes32', perilId]]);
  },
  getPerilDetails(perilId) {
    return encodeAbi('getPerilDetails(bytes32)', [['bytes32', perilId]]);
  },
  getPerilsSlice(offset = 0, limit = 32) {
    return encodeAbi('getPerilsSlice(uint64,uint64)', [
      ['uint64', BigInt(offset)],
      ['uint64', BigInt(limit)],
    ]);
  },
  perilCount() {
    return encodeAbi('perilCount()', []);
  },
  bondLedger() {
    return encodeAbi('bondLedger()', []);
  },
});

export const WeatherInsuranceAbi = Object.freeze({
  initialize(registryAddr, hfsRegistryAddr, quoteLedgerAddr, escrowIdentityAddr) {
    return encodeAbi('initialize(address,address,address,address)', [
      ['address', registryAddr],
      ['address', hfsRegistryAddr],
      ['address', quoteLedgerAddr],
      ['address', escrowIdentityAddr],
    ]);
  },
  claimDemoTreasury() {
    return encodeAbi('claimDemoTreasury()', []);
  },
  listPolicyMarket(perilId, oracleAddr) {
    return encodeAbi('listPolicyMarket(bytes32,address)', [
      ['bytes32', perilId],
      ['address', oracleAddr],
    ]);
  },
  syncOracleHazard(perilId) {
    return encodeAbi('syncOracleHazard(bytes32)', [['bytes32', perilId]]);
  },
  buyPolicyCoverage(perilId, maxPremiumRateBps, coverageLots) {
    return encodeAbi('buyPolicyCoverage(bytes32,uint64,uint64)', [
      ['bytes32', perilId],
      ['uint64', BigInt(maxPremiumRateBps)],
      ['uint64', BigInt(coverageLots)],
    ]);
  },
  underwritePolicy(perilId, minPremiumRateBps, capacityLots) {
    return encodeAbi('underwritePolicy(bytes32,uint64,uint64)', [
      ['bytes32', perilId],
      ['uint64', BigInt(minPremiumRateBps)],
      ['uint64', BigInt(capacityLots)],
    ]);
  },
  buyPolicyByMinMultiple(perilId, minNetClaimBps, coverageLots) {
    return encodeAbi('buyPolicyByMinMultiple(bytes32,uint64,uint64)', [
      ['bytes32', perilId],
      ['uint64', BigInt(minNetClaimBps)],
      ['uint64', BigInt(coverageLots)],
    ]);
  },
  underwriteByMaxMultiple(perilId, maxNetClaimBps, capacityLots) {
    return encodeAbi('underwriteByMaxMultiple(bytes32,uint64,uint64)', [
      ['bytes32', perilId],
      ['uint64', BigInt(maxNetClaimBps)],
      ['uint64', BigInt(capacityLots)],
    ]);
  },
  assignPolicy(perilId, minSaleRateBps, lots) {
    return encodeAbi('assignPolicy(bytes32,uint64,uint64)', [
      ['bytes32', perilId],
      ['uint64', BigInt(minSaleRateBps)],
      ['uint64', BigInt(lots)],
    ]);
  },
  buyReinsurance(perilId, maxCedeRateBps, lots) {
    return encodeAbi('buyReinsurance(bytes32,uint64,uint64)', [
      ['bytes32', perilId],
      ['uint64', BigInt(maxCedeRateBps)],
      ['uint64', BigInt(lots)],
    ]);
  },
  buySecondaryPolicy(perilId, maxBuyRateBps, lots) {
    return encodeAbi('buySecondaryPolicy(bytes32,uint64,uint64)', [
      ['bytes32', perilId],
      ['uint64', BigInt(maxBuyRateBps)],
      ['uint64', BigInt(lots)],
    ]);
  },
  underwriteReinsurance(perilId, minReinsRateBps, lots) {
    return encodeAbi('underwriteReinsurance(bytes32,uint64,uint64)', [
      ['bytes32', perilId],
      ['uint64', BigInt(minReinsRateBps)],
      ['uint64', BigInt(lots)],
    ]);
  },
  cancelOrder(orderId) {
    return encodeAbi('cancelOrder(uint64)', [['uint64', BigInt(orderId)]]);
  },
  matchPolicyMarket(perilId) {
    return encodeAbi('matchPolicyMarket(bytes32)', [['bytes32', perilId]]);
  },
  matchAllPolicies() {
    return encodeAbi('matchAllPolicies()', []);
  },
  settlePolicyMarket(perilId) {
    return encodeAbi('settlePolicyMarket(bytes32)', [['bytes32', perilId]]);
  },
  claimIndemnity(perilId) {
    return encodeAbi('claimIndemnity(bytes32)', [['bytes32', perilId]]);
  },
  getPoliciesOverview() {
    return encodeAbi('getPoliciesOverview()', []);
  },
  getPolicySnapshot(perilId) {
    return encodeAbi('getPolicySnapshot(bytes32)', [['bytes32', perilId]]);
  },
  getAccountPortfolio(accountAddr) {
    return encodeAbi('getAccountPortfolio(address)', [['address', accountAddr]]);
  },
  quoteLedger() {
    return encodeAbi('quoteLedger()', []);
  },
  escrowIdentity() {
    return encodeAbi('escrowIdentity()', []);
  },
  identityRegistry() {
    return encodeAbi('identityRegistry()', []);
  },
  hfsRegistry() {
    return encodeAbi('hfsRegistry()', []);
  },
  identityExecute(targetAddr, innerCalldataHex) {
    return encodeAbi('execute(address,bytes)', [
      ['address', targetAddr],
      ['bytes', hexToBytes(innerCalldataHex)],
    ]);
  },
});

export function decodePerilVerificationBytes(b, off = 0) {
  if (!b || b.length < off + 128) return null;
  const coordsPacked = readU64BE(b, off + 104);
  const synopPacked = readU64BE(b, off + 96);
  const coords = unpackWeatherCoords(coordsPacked);
  const synop = unpackSynopTelemetry(synopPacked);
  const metricKind = b[off + 4];
  const direction = b[off + 5];
  const payoutMode = b[off + 6];
  const attachValX100 = readI64BE(b, off + 56);
  const exhaustValX100 = readI64BE(b, off + 64);
  const medianLiveMetricX100 = readI64BE(b, off + 72);
  const finalMetricValX100 = readI64BE(b, off + 80);

  return {
    exists: b[off] === 1,
    status: b[off + 1],
    reporterCount: b[off + 2],
    quorumM: b[off + 3],
    metricKind,
    metricSpec: WEATHER_METRICS[metricKind] || WEATHER_METRICS[1],
    direction,
    payoutMode,
    isVoid: b[off + 7] !== 0,
    currentHazardBps: Number(readU64BE(b, off + 8)),
    telemetrySeq: Number(readU64BE(b, off + 16)),
    tradingCutoffBlock: Number(readU64BE(b, off + 24)),
    coverageEndBlock: Number(readU64BE(b, off + 32)),
    finalizedBlock: Number(readU64BE(b, off + 40)),
    totalBondedUnits: Number(readU64BE(b, off + 48)),
    attachValX100,
    exhaustValX100,
    medianLiveMetricX100,
    finalMetricValX100,
    finalPayoutBps: Number(readU64BE(b, off + 88)),
    synop,
    coords,
    challengeBlocks: Number(readU64BE(b, off + 112)),
    quorumBlock: Number(readU64BE(b, off + 120)),
    impliedLivePayoutBps: computeParametricPayoutBps(
      medianLiveMetricX100,
      direction,
      payoutMode,
      attachValX100,
      exhaustValX100
    ),
  };
}

export function decodePerilDetailsHex(hex) {
  const b = unwrapAbiBytes(hex);
  if (b.length < 156) return null;
  const ver = decodePerilVerificationBytes(b, 0);
  if (!ver || !ver.exists) return null;

  const creator = bytesToHex(b.slice(128, 148)).toLowerCase();
  const histCnt = readU16BE(b, 148);
  const tLen = readU16BE(b, 150);
  const rLen = readU16BE(b, 152);
  const sLen = readU16BE(b, 154);
  let pos = 156;
  const dec = new TextDecoder();
  const title = dec.decode(b.slice(pos, pos + tLen));
  pos += tLen;
  const regionCode = dec.decode(b.slice(pos, pos + rLen));
  pos += rLen;
  const stationSource = dec.decode(b.slice(pos, pos + sLen));
  pos += sLen;

  const agencyList = getAgenciesForMetric(ver.metricKind);
  const reporters = [];
  for (let i = 0; i < ver.reporterCount; i++) {
    if (pos + 104 > b.length) break;
    const agency = agencyList[i] || { code: `REP-${i + 1}`, name: `Reporter #${i + 1}` };
    reporters.push({
      slot: i,
      agencyCode: agency.code,
      agencyName: agency.name,
      identityAddr: bytesToHex(b.slice(pos, pos + 20)).toLowerCase(),
      remForecastX100: readI32BE(b, pos + 20),
      hazardBps: Number(readU64BE(b, pos + 24)),
      liveMetricX100: readI64BE(b, pos + 32),
      synop: unpackSynopTelemetry(readU64BE(b, pos + 40)),
      telemetryBlock: Number(readU64BE(b, pos + 48)),
      hasFinal: b[pos + 56] === 1,
      votedVoid: b[pos + 57] === 1,
      slashed: b[pos + 58] === 1,
      hasTelemetry: b[pos + 59] === 1,
      realizedMetricX100: readI32BE(b, pos + 60),
      finalMetricX100: readI64BE(b, pos + 64),
      obsHash: bytesToHex(b.slice(pos + 72, pos + 104)).toLowerCase(),
    });
    pos += 104;
  }

  const history = [];
  for (let h = 0; h < histCnt; h++) {
    if (pos + 24 > b.length) break;
    history.push({
      block: Number(readU64BE(b, pos)),
      metricValX100: readI64BE(b, pos + 8),
      hazardBps: Number(readU64BE(b, pos + 16)),
    });
    pos += 24;
  }

  return {
    ...ver,
    creator,
    title,
    regionCode,
    stationSource,
    reporters,
    history,
  };
}

export function decodeRegimePriorHex(hex) {
  const b = unwrapAbiBytes(hex);
  if (!b || b.length < 96) return null;
  const sourceKind = b[0];
  if (sourceKind === 0) return { active: false, sourceKind: 0, sourceSpec: WEATHER_REGIME_SOURCES[0] };
  return {
    active: true,
    sourceKind,
    sourceSpec: WEATHER_REGIME_SOURCES[sourceKind] || WEATHER_REGIME_SOURCES[0],
    providerAddr: bytesToHex(b.slice(8, 28)).toLowerCase(),
    sigmaScaleBps: Number(BigInt.asUintN(32, BigInt(readI32BE(b, 28)))),
    tailLambdaBonusBps: Number(BigInt.asUintN(32, BigInt(readI32BE(b, 32)))),
    muDeltaX100: readI64BE(b, 40),
    updatedBlock: Number(readU64BE(b, 48)),
    validUntilBlock: Number(readU64BE(b, 56)),
    attestationHash: bytesToHex(b.slice(64, 96)).toLowerCase(),
  };
}

export function decodeActuarialPricingHex(hex) {
  const b = unwrapAbiBytes(hex);
  if (!b || b.length < 96 || b[0] !== 1) return null;
  const regimeId = b[1];
  const metricKind = b[6];
  const pureLossBps = Number(readU64BE(b, 8));
  const wangTechnicalBps = Number(readU64BE(b, 16));

  const hasV2 = b.length >= 128;
  const regimeSourceKind = hasV2 ? b[96] : 0;
  const perilDomain = hasV2 ? b[97] || (WEATHER_METRICS[metricKind]?.domain || 1) : (WEATHER_METRICS[metricKind]?.domain || 1);
  const isSeismic = metricKind === 7 || perilDomain === 2;
  const regimeSpec = isSeismic
    ? WEATHER_TECTONIC_PROVINCES[regimeId] || WEATHER_TECTONIC_PROVINCES[0]
    : WEATHER_CLIMATE_REGIMES[regimeId] || WEATHER_CLIMATE_REGIMES[0];

  return {
    exists: true,
    regimeId,
    regimeSpec,
    perilDomain,
    domainSpec: WEATHER_PERIL_DOMAINS[perilDomain] || WEATHER_PERIL_DOMAINS[1],
    regimeSourceKind,
    regimeSourceSpec: WEATHER_REGIME_SOURCES[regimeSourceKind] || WEATHER_REGIME_SOURCES[0],
    regimeSigmaScaleBps: hasV2 ? readU16BE(b, 98) || 10_000 : 10_000,
    regimeTailBonusBps: hasV2 ? readU16BE(b, 100) : 0,
    windowDays: hasV2 ? readU16BE(b, 102) || 3 : 3,
    regimeMuDeltaX100: hasV2 ? readI64BE(b, 104) : 0,
    regimeValidUntilBlock: hasV2 ? Number(readU64BE(b, 112)) : 0,
    annualExceedanceBps: hasV2 ? Number(readU64BE(b, 120)) : pureLossBps,
    doy: readU16BE(b, 2),
    remHorizonBps: readU16BE(b, 4),
    metricKind,
    metricSpec: WEATHER_METRICS[metricKind] || WEATHER_METRICS[1],
    status: b[7],
    pureLossBps,
    wangTechnicalBps,
    riskLoadSpreadBps: Math.max(0, wangTechnicalBps - pureLossBps),
    lockedFloorBps: Number(readU64BE(b, 24)),
    climPriorMeanX100: readI64BE(b, 32),
    climPriorSigX100: Number(readU64BE(b, 40)),
    nwpMedianRemX100: readI64BE(b, 48),
    ensembleSpreadX100: Number(readU64BE(b, 56)),
    effectiveSigmaX100: Number(readU64BE(b, 64)),
    synopAmpBps: Number(readU64BE(b, 72)),
    realizedMedianX100: readI64BE(b, 80),
    telemetrySeq: Number(readU64BE(b, 88)),
  };
}

export function decodePolicySummaryRow(b, off = 0) {
  if (!b || b.length < off + 192) return null;
  const metricKind = b[off + 60];
  const direction = b[off + 61];
  const payoutMode = b[off + 7];
  const liveHazardBps = Number(readU64BE(b, off + 64));
  return {
    marketIdx: readU16BE(b, off),
    status: b[off + 2],
    isVoid: b[off + 3] !== 0,
    oracleReporterCount: b[off + 4],
    oracleQuorumM: b[off + 5],
    oracleStatus: b[off + 6],
    payoutMode,
    perilId: bytesToHex(b.slice(off + 8, off + 40)).toLowerCase(),
    oracleAddr: bytesToHex(b.slice(off + 40, off + 60)).toLowerCase(),
    metricKind,
    metricSpec: WEATHER_METRICS[metricKind] || WEATHER_METRICS[1],
    direction,
    settledPayoutBps: readU16BE(b, off + 62),
    liveHazardBps,
    netClaimPerDollarBps: Number(readU64BE(b, off + 72)),
    telemetrySeq: Number(readU64BE(b, off + 80)),
    bestBidRateBps: Number(readU64BE(b, off + 88)),
    bestAskRateBps: Number(readU64BE(b, off + 96)),
    lastClearingRateBps: Number(readU64BE(b, off + 104)),
    openPolicyLots: Number(readU64BE(b, off + 112)),
    restingEscrowUnits: Number(readU64BE(b, off + 120)),
    totalUnderwrittenLots: Number(readU64BE(b, off + 128)),
    totalSettledPayout: Number(readU64BE(b, off + 136)),
    pendingCount: Number(readU64BE(b, off + 144)),
    lastMatchBlock: Number(readU64BE(b, off + 152)),
    tradingCutoffBlock: Number(readU64BE(b, off + 160)),
    coverageEndBlock: Number(readU64BE(b, off + 168)),
    attachValX100: readI64BE(b, off + 176),
    exhaustValX100: readI64BE(b, off + 184),
    fairQuote: formatPolicyRateAndMultiple(liveHazardBps || 1000),
  };
}

export function decodePoliciesOverviewHex(hex) {
  const b = unwrapAbiBytes(hex);
  if (b.length < 32) {
    return { totalPolicies: 0, lockedReserveUnits: 0, orderSeq: 0, blockNumber: 0, policies: [] };
  }
  const totalPolicies = Number(readU64BE(b, 0));
  const lockedReserveUnits = Number(readU64BE(b, 8));
  const orderSeq = Number(readU64BE(b, 16));
  const blockNumber = Number(readU64BE(b, 24));
  const policies = [];
  for (let pos = 32; pos + 192 <= b.length; pos += 192) {
    const row = decodePolicySummaryRow(b, pos);
    if (row) policies.push(row);
  }
  return { totalPolicies, lockedReserveUnits, orderSeq, blockNumber, policies };
}

export function decodePolicySnapshotHex(hex) {
  const b = unwrapAbiBytes(hex);
  if (b.length < 200) return null;
  const summary = decodePolicySummaryRow(b, 0);
  const bCnt = readU16BE(b, 192);
  const aCnt = readU16BE(b, 194);
  const pCnt = readU16BE(b, 196);
  let pos = 200;

  const bids = [];
  for (let i = 0; i < bCnt && pos + 32 <= b.length; i++) {
    const rateBps = Number(readU64BE(b, pos));
    bids.push({
      rateBps,
      netClaimBps: Number(readU64BE(b, pos + 8)),
      lots: Number(readU64BE(b, pos + 16)),
      orderCount: Number(readU64BE(b, pos + 24)),
      closeLots: 0,
      takeoverLots: 0,
      quote: formatPolicyRateAndMultiple(rateBps),
    });
    pos += 32;
  }

  const asks = [];
  for (let i = 0; i < aCnt && pos + 32 <= b.length; i++) {
    const rateBps = Number(readU64BE(b, pos));
    asks.push({
      rateBps,
      netClaimBps: Number(readU64BE(b, pos + 8)),
      lots: Number(readU64BE(b, pos + 16)),
      orderCount: Number(readU64BE(b, pos + 24)),
      closeLots: 0,
      takeoverLots: 0,
      quote: formatPolicyRateAndMultiple(rateBps),
    });
    pos += 32;
  }

  const pendingOrders = [];
  for (let i = 0; i < pCnt && pos + 56 <= b.length; i++) {
    pendingOrders.push({
      orderId: Number(readU64BE(b, pos)),
      trader: bytesToHex(b.slice(pos + 8, pos + 28)).toLowerCase(),
      side: b[pos + 28] & 0x0f,
      orderMode: b[pos + 29] || 0,
      rateBps: Number(readU64BE(b, pos + 32)),
      lots: Number(readU64BE(b, pos + 40)),
      blockNumber: Number(readU64BE(b, pos + 48)),
    });
    pos += 56;
  }

  // Optional v2.1 Secondary & Live-Cat Depth Trailer
  let secondaryMatchedLots = 0;
  const trailerBytes = 16 * (bCnt + aCnt) + 8;
  if (pos + trailerBytes <= b.length) {
    for (let i = 0; i < bCnt; i++) {
      bids[i].closeLots = Number(readU64BE(b, pos));
      bids[i].takeoverLots = Number(readU64BE(b, pos + 8));
      pos += 16;
    }
    for (let i = 0; i < aCnt; i++) {
      asks[i].closeLots = Number(readU64BE(b, pos));
      asks[i].takeoverLots = Number(readU64BE(b, pos + 8));
      pos += 16;
    }
    secondaryMatchedLots = Number(readU64BE(b, pos));
  }
  summary.secondaryMatchedLots = secondaryMatchedLots;

  return { summary, bids, asks, pendingOrders, secondaryMatchedLots };
}

export function decodeWeatherAccountPortfolioHex(hex) {
  const b = unwrapAbiBytes(hex);
  if (b.length < 16) {
    return { walletBalanceUnits: 0, positions: [], openOrders: [] };
  }
  const walletBalanceUnits = Number(readU64BE(b, 0));
  const pRows = readU16BE(b, 8);
  const oRows = readU16BE(b, 10);
  let pos = 16;

  const positions = [];
  for (let i = 0; i < pRows && pos + 104 <= b.length; i++) {
    const insuredLots = Number(readU64BE(b, pos + 40));
    const reservedInsuredLots = Number(readU64BE(b, pos + 48));
    const underwrittenLots = Number(readU64BE(b, pos + 56));
    const reservedUnderwrittenLots = Number(readU64BE(b, pos + 64));
    const premiumPaidUnits = Number(readU64BE(b, pos + 72));
    const reserveLockedUnits = Number(readU64BE(b, pos + 80));
    const totLong = insuredLots + reservedInsuredLots;
    const totShort = underwrittenLots + reservedUnderwrittenLots;
    const avgEntryLongRateBps = totLong > 0 ? Math.round(premiumPaidUnits / totLong) : 0;
    const avgEntryShortRateBps = totShort > 0 ? Math.max(100, 10_000 - Math.round(reserveLockedUnits / totShort)) : 0;

    positions.push({
      perilId: bytesToHex(b.slice(pos, pos + 32)).toLowerCase(),
      marketIdx: readU16BE(b, pos + 32),
      marketStatus: b[pos + 34],
      isVoid: b[pos + 35] !== 0,
      settledPayoutBps: readU16BE(b, pos + 36),
      insuredLots,
      reservedInsuredLots,
      underwrittenLots,
      reservedUnderwrittenLots,
      premiumPaidUnits,
      reserveLockedUnits,
      avgEntryLongRateBps,
      avgEntryShortRateBps,
      realizedProceedsUnits: Number(readU64BE(b, pos + 88)),
      settledClaimed: b[pos + 96] === 1,
    });
    pos += 104;
  }

  const openOrders = [];
  for (let i = 0; i < oRows && pos + 88 <= b.length; i++) {
    const rateBps = Number(readU64BE(b, pos + 48));
    openOrders.push({
      perilId: bytesToHex(b.slice(pos, pos + 32)).toLowerCase(),
      orderId: Number(readU64BE(b, pos + 32)),
      side: b[pos + 40] & 0x0f,
      status: b[pos + 41],
      isTakeover: Boolean(b[pos + 42]),
      rateBps,
      origLots: Number(readU64BE(b, pos + 56)),
      remLots: Number(readU64BE(b, pos + 64)),
      remCloseLots: Number(readU64BE(b, pos + 72)),
      escrowedUnits: Number(readU64BE(b, pos + 80)),
      quote: formatPolicyRateAndMultiple(rateBps),
    });
    pos += 88;
  }

  return { walletBalanceUnits, positions, openOrders };
}

export class WeatherInsuranceClient {
  constructor({ rpcUrlFn = () => getDefaultNodeWsUrl(), exchangeAddr = '' } = {}) {
    this.rpcUrlFn = rpcUrlFn;
    this.exchangeAddr = exchangeAddr ? exchangeAddr.toLowerCase() : '';
    this.staticCfg = null;
  }

  async resolveAddress() {
    if (this.exchangeAddr && this.exchangeAddr !== ZERO_ADDR) return this.exchangeAddr;
    const mountedDefault = String(globalThis?.__SLX_MOUNTED_APP__?.defaultHfsAddr || '').toLowerCase();
    if (mountedDefault && mountedDefault !== ZERO_ADDR) {
      this.exchangeAddr = mountedDefault;
      return this.exchangeAddr;
    }
    try {
      const { manifest } = await SlxHfsCache.hydrateWithManifest();
      const fromManifest = String(manifest?.weatherInsurance?.contractAddr || '').toLowerCase();
      if (fromManifest && fromManifest !== ZERO_ADDR) {
        this.exchangeAddr = fromManifest;
        return this.exchangeAddr;
      }
    } catch (_) {}
    const found = await fetchRegisteredHfsByType(HFS_TYPE_WEATHER_INSURANCE, { rpcUrl: this.rpcUrlFn() });
    if (found.length > 0) {
      const active = found.filter((x) => x.status === 1);
      const chosen = active.length > 0 ? active[active.length - 1] : found[found.length - 1];
      this.exchangeAddr = chosen.primaryAddr.toLowerCase();
      return this.exchangeAddr;
    }
    return '';
  }

  async ensureStaticConfig() {
    const addr = await this.resolveAddress();
    if (!addr) return null;
    if (this.staticCfg && this.staticCfg.addr === addr) return this.staticCfg;
    const rpc = this.rpcUrlFn();
    const [qHex, eHex, rHex, hHex] = await Promise.all([
      slxNodeRpc(rpc, 'eth_call', [{ to: addr, data: WeatherInsuranceAbi.quoteLedger() }, 'latest']),
      slxNodeRpc(rpc, 'eth_call', [{ to: addr, data: WeatherInsuranceAbi.escrowIdentity() }, 'latest']),
      slxNodeRpc(rpc, 'eth_call', [{ to: addr, data: WeatherInsuranceAbi.identityRegistry() }, 'latest']),
      slxNodeRpc(rpc, 'eth_call', [{ to: addr, data: WeatherInsuranceAbi.hfsRegistry() }, 'latest']),
    ]);
    this.staticCfg = {
      addr,
      quoteLedger: decodeAddrWord(qHex),
      escrowIdentity: decodeAddrWord(eHex),
      identityRegistry: decodeAddrWord(rHex),
      hfsRegistry: decodeAddrWord(hHex),
    };
    return this.staticCfg;
  }

  async fetchFullState(selectedPerilId = '', myIdentityAddr = '') {
    const cfg = await this.ensureStaticConfig();
    if (!cfg) return null;
    const rpc = this.rpcUrlFn();

    const baseCalls = [
      slxNodeRpc(rpc, 'eth_call', [{ to: cfg.addr, data: WeatherInsuranceAbi.getPoliciesOverview() }, 'latest']),
      slxNodeRpc(rpc, 'eth_call', [
        { to: cfg.quoteLedger, data: encodeAbi('balanceOf(address)', [['address', cfg.escrowIdentity]]) },
        'latest',
      ]),
    ];
    if (myIdentityAddr && myIdentityAddr !== ZERO_ADDR) {
      baseCalls.push(
        slxNodeRpc(rpc, 'eth_call', [
          { to: cfg.addr, data: WeatherInsuranceAbi.getAccountPortfolio(myIdentityAddr) },
          'latest',
        ])
      );
    }

    const [ovHex, escBalHex, portHex] = await Promise.all(baseCalls);
    const overview = decodePoliciesOverviewHex(ovHex);
    const escrowTotalBal = decodeUintWord(escBalHex);
    const portfolio = portHex
      ? decodeWeatherAccountPortfolioHex(portHex)
      : { walletBalanceUnits: 0, positions: [], openOrders: [] };

    const perPolicyPayloads = await Promise.all(
      overview.policies.map(async (p) => {
        const ora = p.oracleAddr && p.oracleAddr !== ZERO_ADDR ? p.oracleAddr : '';
        const [det, snap, ap] = await Promise.all([
          ora
            ? slxNodeRpc(rpc, 'eth_call', [
                { to: ora, data: WeatherOracleAbi.getPerilDetails(p.perilId) },
                'latest',
              ])
                .then(decodePerilDetailsHex)
                .catch(() => null)
            : Promise.resolve(null),
          slxNodeRpc(rpc, 'eth_call', [
            { to: cfg.addr, data: WeatherInsuranceAbi.getPolicySnapshot(p.perilId) },
            'latest',
          ])
            .then(decodePolicySnapshotHex)
            .catch(() => null),
          ora
            ? slxNodeRpc(rpc, 'eth_call', [
                { to: ora, data: WeatherOracleAbi.getLiveActuarialPricing(p.perilId) },
                'latest',
              ])
                .then((hx) => (hx && hx !== '0x' ? decodeActuarialPricingHex(hx) : null))
                .catch(() => null)
            : Promise.resolve(null),
        ]);
        const markov = evaluateMarkovTrajectoryModel(p, det, ap, overview.blockNumber);
        return { det, snap, ap, markov };
      })
    );

    const policies = overview.policies.map((p, idx) => {
      const bundle = perPolicyPayloads[idx];
      return {
        ...p,
        perilDetails: bundle.det,
        snapshot: bundle.snap,
        actuarialPricing: bundle.ap,
        markov: bundle.markov,
      };
    });

    const activeFirst = policies.find((p) => p.status === WEATHER_POLICY_STATUS.ACTIVE);
    const targetPerilId =
      selectedPerilId && policies.some((p) => p.perilId === selectedPerilId)
        ? selectedPerilId
        : activeFirst?.perilId || policies[0]?.perilId || '';

    let snapshot = null;
    let actuarialPricing = null;
    let markov = null;
    let regimePrior = null;
    let qmodelWeightsHash = WEATHER_QMODEL_WEIGHTS_HASH;
    if (targetPerilId) {
      const targetPol = policies.find((p) => p.perilId === targetPerilId);
      const targetOra = targetPol?.oracleAddr || '';
      snapshot = targetPol?.snapshot || null;
      actuarialPricing = targetPol?.actuarialPricing || null;
      markov = targetPol?.markov || null;

      if (targetOra && targetOra !== ZERO_ADDR) {
        const [qhHex, rpHex] = await Promise.all([
          slxNodeRpc(rpc, 'eth_call', [
            { to: targetOra, data: WeatherOracleAbi.qmodelWeightsHash() },
            'latest',
          ]).catch(() => '0x'),
          slxNodeRpc(rpc, 'eth_call', [
            { to: targetOra, data: WeatherOracleAbi.getRegimePrior(targetPerilId) },
            'latest',
          ]).catch(() => '0x'),
        ]);
        if (qhHex && qhHex.length >= 66) {
          qmodelWeightsHash = qhHex.slice(0, 66).toLowerCase();
        }
        if (rpHex && rpHex !== '0x') {
          regimePrior = decodeRegimePriorHex(rpHex);
        }
      }
    }

    return {
      exchangeAddr: cfg.addr,
      quoteLedger: cfg.quoteLedger,
      escrowIdentity: cfg.escrowIdentity,
      identityRegistry: cfg.identityRegistry,
      hfsRegistry: cfg.hfsRegistry,
      escrowTotalBal,
      overview,
      policies,
      selectedPerilId: targetPerilId,
      snapshot,
      actuarialPricing,
      markov,
      regimePrior,
      qmodelWeightsHash,
      portfolio,
    };
  }

  async executeViaIdentity(wallet, targetHfsAddr, innerCalldataHex, { extraTargets = [], gasLimit = 8_500_000n } = {}) {
    const rpc = this.rpcUrlFn();
    const cfg = await this.ensureStaticConfig();
    if (!cfg) throw new Error('WeatherInsurance HFS address not resolved');

    const idRec = await wallet.ensureIdentityWithPrompt({
      rpcUrl: rpc,
      appName: 'WeatherShield Parametric Insurance',
    });
    const myId = idRec.identityAddr.toLowerCase();
    const myPriv = wallet.keypair.privateKey;
    const myEoa = computeAddress(myPriv);
    const nonce = BigInt(await slxNodeRpc(rpc, 'eth_getTransactionCount', [myEoa, 'latest']));

    const targets = Array.from(
      new Set(
        [
          myId,
          targetHfsAddr,
          cfg.addr,
          cfg.identityRegistry,
          cfg.hfsRegistry,
          cfg.quoteLedger,
          cfg.escrowIdentity,
          ...extraTargets,
        ]
          .filter((x) => x && x !== ZERO_ADDR)
          .map((x) => x.toLowerCase())
      )
    );

    const signed = signOrderedLexiconTx({
      privateKey: myPriv,
      nonce,
      to: myId,
      data: WeatherInsuranceAbi.identityExecute(targetHfsAddr, innerCalldataHex),
      gasLimit,
      extraTargets: targets,
    });

    const txHash = await slxNodeRpc(rpc, 'eth_sendRawTransaction', [signed.raw]);
    const rcpt = await slxWaitForReceipt((m, p) => slxNodeRpc(rpc, m, p), txHash, {
      timeoutMs: 38_000,
      fallbackPollMs: 350,
    });
    if (!rcpt || rcpt.status !== '0x1') {
      throw new Error('On-chain transaction reverted (check coverage cutoff, reserve balance, or oracle status)');
    }
    return { txHash, receipt: rcpt, identityAddr: myId };
  }

  async executeBatchViaIdentity(
    wallet,
    callsOrBuilder,
    { extraTargets = [], gasLimit = 9_200_000n, ...batchOpts } = {}
  ) {
    const rpc = this.rpcUrlFn();
    const cfg = await this.ensureStaticConfig();
    if (!cfg) throw new Error('WeatherInsurance HFS address not resolved');

    const idRec = await wallet.ensureIdentityWithPrompt({
      rpcUrl: rpc,
      appName: 'WeatherShield Parametric Insurance',
    });
    const myId = idRec.identityAddr.toLowerCase();
    const baseTargets = [
      myId,
      cfg.addr,
      cfg.identityRegistry,
      cfg.hfsRegistry,
      cfg.quoteLedger,
      cfg.escrowIdentity,
      ...extraTargets,
    ].filter((x) => x && x !== ZERO_ADDR);

    return wallet.executeIdentityBatch(callsOrBuilder, {
      rpcUrl: rpc,
      identityAddr: myId,
      extraTargets: baseTargets,
      gasLimit,
      appId: 'weather-insurance',
      appTitle: 'WeatherShield Parametric Insurance',
      ...batchOpts,
    });
  }

  async triggerMatchPolicies(wallet, perilId = '', oracleAddr = '') {
    const rpc = this.rpcUrlFn();
    const cfg = await this.ensureStaticConfig();
    if (!cfg) throw new Error('WeatherInsurance HFS address not resolved');
    const myPriv = wallet.keypair.privateKey;
    const myEoa = computeAddress(myPriv);
    const nonce = BigInt(await slxNodeRpc(rpc, 'eth_getTransactionCount', [myEoa, 'latest']));

    const targets = [
      cfg.addr,
      cfg.identityRegistry,
      cfg.quoteLedger,
      cfg.escrowIdentity,
      oracleAddr,
    ].filter((x) => x && x !== ZERO_ADDR);

    const signed = signOrderedLexiconTx({
      privateKey: myPriv,
      nonce,
      to: cfg.addr,
      data: perilId ? WeatherInsuranceAbi.matchPolicyMarket(perilId) : WeatherInsuranceAbi.matchAllPolicies(),
      gasLimit: 7_500_000n,
      extraTargets: targets,
    });

    const txHash = await slxNodeRpc(rpc, 'eth_sendRawTransaction', [signed.raw]);
    const rcpt = await slxWaitForReceipt((m, p) => slxNodeRpc(rpc, m, p), txHash, {
      timeoutMs: 35_000,
      fallbackPollMs: 350,
    });
    if (!rcpt || rcpt.status !== '0x1') {
      throw new Error('Batch already cleared in current block or no crossing orders');
    }
    return { txHash, receipt: rcpt };
  }
}

export {
  LOT_PAYOUT_UNITS as COVERAGE_LOT_UNITS,
  bidPriceFromMinReturnBps,
  askPriceFromMaxReturnBps,
  netReturnBpsFromPrice,
  formatUsdUnits,
};
