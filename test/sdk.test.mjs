/**
 * Zero-dependency test suite for `@superlexicon/sdk`.
 */
import assert from 'node:assert/strict';
import {
  hexToBytes,
  bytesToHex,
  keccak256Hex,
  selectorHex,
  eventTopic,
  generatePrivateKeyHex,
  deriveKeypairInfo,
  computeAddress,
  computeCreateAddress,
  ecdhSharedSecretBytes,
  ecdhXorTransform,
  signSecp256k1,
  SECP256K1_N,
  signLexiconTx,
  signOrderedLexiconTx,
  computeRawTxHash,
  encodeAbi,
  decodeUintWord,
  decodeAddrWord,
  decodeAbiStringHex,
  PAPER_FIAT_SYMBOL,
  normalizePaperFiatSymbol,
  compileLogsFilter,
  matchesCompiledFilter,
  toPubSubWsUrl,
  derivePubSubWsCandidates,
  SlxSubnetManager,
  SlxWalletManager,
  SlxCallCache,
  SlxIdentityDirectory,
  createSingleFlightRefresh,
  fetchRegisteredHolders,
  isTerminalAuthStatus,
  HFS_ASSOC_STATUS,
  encodeHfsTypeId,
  decodeHfsTypeIdHex,
  packHfsAssociationBatch,
  decodeIdentityHfsSliceHex,
  IdentityHfsWhitelistAbi,
  classifyHfsInstancesForIdentity,
  u64BEBytes,
  u16BEBytes,
  concatBytes,
  utf8ToBytes,
  wordU64,
  wordAddress,
  SUBNET1_FLEET_SOCIAL_DEFAULT,
  deterministicEncounterNonce,
  computeEncounterCommit,
  appChannelHash,
  SlxSocialAbi,
  sha512Bytes,
  CONF_CAT_IDS,
  IDENTITY_CIPHERTEXT_64,
  deriveIdentityEncryptionKeys,
  deriveCompanyAuditKeypair,
  deriveCategoryPeriodSubkey,
  wrapSecretForRecipientSecp,
  unwrapSecretWithPrivKey,
  encryptJsonWithSubkey,
  decryptJsonWithSubkey,
  heAddCiphertexts,
  decryptElGamalU24,
  proveHeRangeU24,
  verifyHeRangeU24,
  proveHeSumEqualsU64,
  verifyHeSumEqualsU64,
  proveStealthNonInsider,
  verifyStealthNonInsider,
  proveEd25519Schnorr,
  verifyEd25519Schnorr,
  randomEdScalar,
  buildConfidentialPayableBatchTx,
  deriveIdentityMasterSeedBytes32,
  saveLocalPairedMasterSeed,
  loadLocalPairedMasterSeed,
  resolveIdentityEncryptionKeys,
  computeCanonicalRosterHashes,
  generateChannelAesKey256,
  wrapChannelKeyForMembers,
  unwrapChannelKeyForEpoch,
  buildTopicMessageAad,
  encryptTopicMessageAesGcm,
  decryptTopicMessageAesGcm,
} from '../src/index.js';

// 1. Official Keccak-256 & Solidity Selector Vectors
assert.equal(
  keccak256Hex(''),
  '0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470',
  'Keccak-256("") mismatch'
);
assert.equal(selectorHex('transfer(address,uint256)'), '0xa9059cbb', 'Selector mismatch');
assert.equal(
  eventTopic('OrderPlaced(uint64,address,uint8,uint64,uint64,uint64)'),
  '0x1727a123198d41e7137095361ec1c05fea9bec3007650f953d8a22ea8894270e',
  'Event topic mismatch'
);

// 2. Known secp256k1 Private Key -> Address Vector (priv = 1)
const kp1 = deriveKeypairInfo('0x0000000000000000000000000000000000000000000000000000000000000001');
assert.equal(
  kp1.address.toLowerCase(),
  '0x7e5f4552091a69125d5dfcb7b8c2659029395bdf',
  'secp256k1 G*1 address vector mismatch'
);
assert.equal(computeAddress(kp1.privateKey), kp1.address);
// Official Ethereum CREATE RLP vector: sender 0x6ac7ea33f8831ea9dcc53393aaa88b25a785dbf0, nonce 0 & nonce 1
assert.equal(
  computeCreateAddress('0x6ac7ea33f8831ea9dcc53393aaa88b25a785dbf0', 0n),
  '0xcd234a471b72ba2f1ccf0a70fcaba648a5eecd8d'
);
assert.equal(
  computeCreateAddress('0x6ac7ea33f8831ea9dcc53393aaa88b25a785dbf0', 1n),
  '0x343c43a37d37dff08ae8c4a11544c718abb4fcf8'
);

// 3. Canonical Low-S ECDSA & Ordered Intra-Block txHash Grinding
const freshPriv = generatePrivateKeyHex();
const sig = signSecp256k1(freshPriv, keccak256Hex('hello superlexicon'));
assert.ok(sig.s > 0n && sig.s <= SECP256K1_N >> 1n, 'ECDSA S must be low-S canonical');
assert.ok(sig.yParity === 0 || sig.yParity === 1, 'yParity must be 0 or 1');

const ordered1 = signOrderedLexiconTx({
  privateKey: freshPriv,
  nonce: 0n,
  to: '0x1111111111111111111111111111111111111111',
  data: encodeAbi('approve(address,uint64)', [
    ['address', kp1.address],
    ['uint64', 5000],
  ]),
  extraTargets: ['0x2222222222222222222222222222222222222222'],
});
const ordered2 = signOrderedLexiconTx({
  privateKey: freshPriv,
  nonce: 1n,
  to: '0x2222222222222222222222222222222222222222',
  data: '0x12345678',
  lowerBoundHashHex: ordered1.txHash,
});
assert.ok(ordered1.raw.startsWith('0x53'), 'Default SuperLexicon tx must use 0x53 zero-gas typed envelope');
assert.equal(ordered1.gasLimitUsed, 0n, 'Zero-gas envelope must not send user gasLimit');
assert.ok(ordered2.raw.startsWith('0x53'), 'Ordered tx2 must use 0x53 zero-gas typed envelope');
assert.ok(ordered2.txHash > ordered1.txHash, 'Ordered tx2 hash must strictly exceed tx1 hash');
assert.equal(computeRawTxHash(signLexiconTx({
  privateKey: freshPriv,
  nonce: 1n,
  to: '0x2222222222222222222222222222222222222222',
  data: '0x12345678',
  lowerBoundHashHex: ordered1.txHash,
})), ordered2.txHash);

// 4. ABI Round-Trips
const encodedStrCall = encodeAbi('setNickname(string)', [['string', 'AdmiralVex']]);
const fakeReturnHex = '0x' + encodedStrCall.slice(10); // Strip 4-byte selector => ABI-encoded `(string)` tuple!
assert.equal(decodeAbiStringHex(fakeReturnHex), 'AdmiralVex');

const addrCall = encodeAbi('setOwner(address,uint64)', [
  ['address', kp1.address],
  ['uint64', 987654321],
]);
const argsHex = '0x' + addrCall.slice(10);
assert.equal(decodeAddrWord(argsHex, 0), kp1.address.toLowerCase());
assert.equal(decodeUintWord(argsHex, 1), 987654321);
assert.equal(bytesToHex(hexToBytes('0xdeadbeef')), '0xdeadbeef');

// 5. Pub/Sub URL Mapping & Multi-Topic / Multi-Address Filter Compilation
assert.equal(toPubSubWsUrl('wss://node1.superlexicon.com/rpc'), 'wss://node1.superlexicon.com');
assert.equal(toPubSubWsUrl('ws://127.0.0.1:8545'), 'ws://127.0.0.1:8546');
assert.equal(toPubSubWsUrl('http://localhost:8555'), 'ws://localhost:8556');
assert.ok(derivePubSubWsCandidates('ws://127.0.0.1:8545').includes('wss://node1.superlexicon.com'));

const tA = '0x' + '11'.repeat(32);
const tB = '0x' + '22'.repeat(32);
const cA = '0x' + 'aa'.repeat(20);
const compiled = compileLogsFilter({ address: [cA], topics: [[tA, tB]] });
assert.equal(compiled.serverFilters.length, 2);
assert.equal(matchesCompiledFilter({ address: cA, topics: [tB] }, compiled), true);
assert.equal(matchesCompiledFilter({ address: cA, topics: ['0x' + '33'.repeat(32)] }, compiled), false);

// 6. Headless Wallet Manager & secp256k1 ECDH Round-Trip
const kp2 = deriveKeypairInfo(freshPriv);
const sharedAB = ecdhSharedSecretBytes(kp1.privateKey, kp2.uncompressedPubKey);
const sharedBA = ecdhSharedSecretBytes(kp2.privateKey, kp1.uncompressedPubKey);
assert.equal(bytesToHex(sharedAB), bytesToHex(sharedBA), 'ECDH symmetry failed');
const secretClue = new Uint8Array([1, 14, 99, 204, 77]);
const cipher = ecdhXorTransform(sharedAB, 'CASE_42', secretClue);
assert.notEqual(bytesToHex(cipher), bytesToHex(secretClue));
const plain = ecdhXorTransform(sharedBA, 'CASE_42', cipher);
assert.equal(bytesToHex(plain), bytesToHex(secretClue), 'ECDH stream decrypt failed');

const w = new SlxWalletManager({ privateKey: kp1.privateKey });
assert.equal(w.keypair.address, kp1.address);
w.saveIdentityRecord({ identityAddr: cA, nickname: 'Valkyrie' });
assert.equal(w.getIdentityRecord().nickname, 'Valkyrie');

// 7. Unified Social Graph & Handshake Vectors
assert.equal(
  SUBNET1_FLEET_SOCIAL_DEFAULT.charter,
  '0x56205f6cade15085906ff1def11fb03ab40a8eb8',
  'Default SocialCharter must point to Unified Fleet/Subnet Guild'
);
const idA = '0x' + '12'.repeat(20);
const idB = '0x' + '34'.repeat(20);
const encNonce = deterministicEncounterNonce(SUBNET1_FLEET_SOCIAL_DEFAULT.charter, idA, idB);
const encCommit = computeEncounterCommit(SUBNET1_FLEET_SOCIAL_DEFAULT.charter, idA, idB, encNonce);
assert.equal(encNonce.length, 66);
assert.equal(encCommit.length, 66);
assert.notEqual(
  deterministicEncounterNonce(SUBNET1_FLEET_SOCIAL_DEFAULT.charter, idB, idA),
  encNonce,
  'Handshake nonce must be directional (initiator -> target)'
);
assert.equal(appChannelHash('DEX'), appChannelHash('dex'));
assert.ok(SlxSocialAbi.sendDirectMessage(idB, 'Hello ally').startsWith(selectorHex('sendDirectMessage(address,bytes)')));

// 8. Single-Flight Refresh Coalescing (`createSingleFlightRefresh`)
{
  const seenBlocks = [];
  let activeCount = 0;
  let maxConcurrent = 0;
  const sf = createSingleFlightRefresh(async (meta) => {
    activeCount++;
    maxConcurrent = Math.max(maxConcurrent, activeCount);
    seenBlocks.push(meta?.blockNumber || 0);
    await new Promise((r) => setTimeout(r, 15));
    activeCount--;
  });
  await Promise.all([
    sf({ blockNumber: 100 }),
    sf({ blockNumber: 101 }),
    sf({ blockNumber: 105 }),
    sf({ blockNumber: 103 }),
  ]);
  assert.equal(maxConcurrent, 1, 'Single-flight refresh must never overlap');
  assert.deepEqual(seenBlocks, [100, 105], 'Coalesced follow-up must keep highest blockNumber');
}

// 9. `SlxCallCache` In-Flight Deduplication, Block Memoization & Conditional Terminal Freeze
{
  let rpcCalls = 0;
  const cache = new SlxCallCache({
    callFn: async (_to, dataHex) => {
      rpcCalls++;
      await new Promise((r) => setTimeout(r, 8));
      return '0x' + dataHex.slice(2, 10).padStart(64, '0');
    },
  });
  const [r1, r2, r3] = await Promise.all([
    cache.call(cA, '0x95d89b41', { immutable: true }),
    cache.call(cA, '0x95d89b41', { immutable: true }),
    cache.call(cA, '0x95d89b41', { immutable: true }),
  ]);
  assert.equal(r1, r2);
  assert.equal(r2, r3);
  assert.equal(rpcCalls, 1, 'Concurrent identical calls must deduplicate into 1 RPC');
  await cache.callImmutable(cA, '0x95d89b41');
  assert.equal(rpcCalls, 1, 'Immutable call must remain permanently cached');

  let authQueries = 0;
  let simStatus = 1;
  const queryRes = () =>
    cache.getOrComputeImmutable(
      'auth:0xabc',
      async () => {
        authQueries++;
        return { status: simStatus };
      },
      (v) => isTerminalAuthStatus(v.status)
    );
  assert.equal((await queryRes()).status, 1);
  assert.equal(authQueries, 1);
  simStatus = 4; // Enacted!
  assert.equal((await queryRes()).status, 4);
  assert.equal(authQueries, 2);
  simStatus = 99; // Should never be read again once frozen at status=4!
  assert.equal((await queryRes()).status, 4);
  assert.equal(authQueries, 2, 'Terminal Authorization must be frozen at 0 repeat RPCs');
  assert.equal(isTerminalAuthStatus(4, { pendingClaims: 2 }), false);
  assert.equal(isTerminalAuthStatus(4, { pendingClaims: 0 }), true);
  assert.equal(isTerminalAuthStatus(1, { failedBidsStage: true }), true);
}

// 10. `SlxIdentityDirectory` Debounced Batch Repaint + `fetchRegisteredHolders`
{
  let notifyCount = 0;
  let lookupCount = 0;
  const dir = new SlxIdentityDirectory({
    wallet: w,
    debounceMs: 25,
    persistToStorage: false,
    onLabelsUpdated: () => {
      notifyCount++;
    },
    resolverFn: async (addrLow) => {
      lookupCount++;
      await new Promise((r) => setTimeout(r, 5));
      return { nick: `Handle_${addrLow.slice(2, 6)}`, owner: kp1.address };
    },
  });
  dir.setMyIdentity(idA, 'Founder');
  assert.ok(dir.labelFor(idA).includes('(You)'));

  const idC = '0x' + '56'.repeat(20);
  // Trigger 6 synchronous renders for 2 uncached identities
  for (let i = 0; i < 3; i++) {
    dir.labelFor(idB);
    dir.labelFor(idC);
  }
  assert.equal(lookupCount, 2, 'Directory must deduplicate per-address RPC lookups');
  await new Promise((r) => setTimeout(r, 55));
  assert.equal(notifyCount, 1, 'Debounced directory must batch multiple resolved handles into 1 repaint');
  assert.ok(dir.labelFor(idB).startsWith('Handle_3434'));

  const cntSel = selectorHex('registeredHolderCount()');
  const holders = await fetchRegisteredHolders('ws://127.0.0.1:8545', cA, {
    callFn: async (_to, data) => {
      if (data.startsWith(cntSel)) return bytesToHex(wordU64(2));
      const idx = decodeUintWord('0x' + data.slice(10), 0);
      return bytesToHex(wordAddress(idx === 0 ? idA : idB));
    },
  });
  assert.deepEqual(holders, [idA, idB]);
}

// 11. Identity HFS Subroutine Whitelist Binary Slice & Spam Classification
{
  const chrTypeHex = encodeHfsTypeId('CORPORATE_CHARTER');
  assert.equal(decodeHfsTypeIdHex(chrTypeHex), 'CORPORATE_CHARTER');

  const hfsValid = '0x' + 'c1'.repeat(20);
  const hfsPending = '0x' + 'c2'.repeat(20);
  const hfsSpam = '0x' + 'c3'.repeat(20);
  const hfsPublic = '0x' + 'c4'.repeat(20);
  const hfsSpoof = '0x' + 'c5'.repeat(20);

  const batchPacked = packHfsAssociationBatch([
    { hfsAddr: hfsValid, typeName: 'CORPORATE_CHARTER', status: HFS_ASSOC_STATUS.WHITELISTED, label: 'Aegis Corp' },
    { hfsAddr: hfsSpam, typeName: 'CORPORATE_CHARTER', status: HFS_ASSOC_STATUS.SPAM, label: 'Phishing Corp' },
  ]);
  assert.ok(batchPacked.length > 100);
  assert.ok(
    IdentityHfsWhitelistAbi.setHfsAssociation(hfsValid, chrTypeHex, 2, 'Aegis').startsWith(
      selectorHex('setHfsAssociation(address,bytes32,uint64,string)')
    )
  );

  // Build binary slice matching `identity.wasm` v2 `getHfsAssociationsSlice`
  const buildRec = (idx, status, addr, typeHex, blk, actor, lblStr) => {
    const lblB = utf8ToBytes(lblStr);
    return concatBytes(
      u64BEBytes(idx),
      new Uint8Array([status]),
      hexToBytes(addr),
      hexToBytes(typeHex),
      u64BEBytes(blk),
      hexToBytes(actor),
      u16BEBytes(lblB.length),
      lblB
    );
  };
  const sliceBytes = concatBytes(
    u64BEBytes(3),
    u64BEBytes(3),
    buildRec(0, HFS_ASSOC_STATUS.WHITELISTED, hfsValid, chrTypeHex, 91001, kp1.address, 'Aegis Corp'),
    buildRec(1, HFS_ASSOC_STATUS.PENDING, hfsPending, chrTypeHex, 91002, kp2.address, 'Invited Venture'),
    buildRec(2, HFS_ASSOC_STATUS.SPAM, hfsSpam, chrTypeHex, 91003, kp2.address, 'Phishing Corp')
  );
  const decoded = decodeIdentityHfsSliceHex(bytesToHex(sliceBytes));
  assert.equal(decoded.totalCount, 3);
  assert.equal(decoded.items.length, 3);
  assert.equal(decoded.items[0].status, HFS_ASSOC_STATUS.WHITELISTED);
  assert.equal(decoded.items[0].typeName, 'CORPORATE_CHARTER');
  assert.equal(decoded.items[0].label, 'Aegis Corp');
  assert.equal(decoded.items[1].status, HFS_ASSOC_STATUS.PENDING);
  assert.equal(decoded.items[2].status, HFS_ASSOC_STATUS.SPAM);

  const byAddr = new Map(decoded.items.map((x) => [x.hfsAddr, x]));
  const classified = await classifyHfsInstancesForIdentity(
    [
      { primaryAddr: hfsValid, selectionKey: hfsValid, label: 'Aegis Corp', creatorEoa: kp1.address, creatorIdentity: idA, meta: {} },
      { primaryAddr: hfsPending, selectionKey: hfsPending, label: 'Invited Venture', creatorEoa: kp2.address, creatorIdentity: idB, meta: {} },
      { primaryAddr: hfsSpam, selectionKey: hfsSpam, label: 'Phishing Corp', creatorEoa: kp2.address, creatorIdentity: idB, meta: {} },
      { primaryAddr: hfsSpoof, selectionKey: hfsSpoof, label: 'Spoofed Creator Corp', creatorEoa: kp2.address, creatorIdentity: idA, meta: {} },
      { primaryAddr: hfsPublic, selectionKey: hfsPublic, label: 'Public Showcase Corp', creatorEoa: kp2.address, creatorIdentity: idB, meta: {} },
    ],
    {
      typeName: 'CORPORATE_CHARTER',
      identityAddr: idA,
      myEoa: kp1.address,
      assocByAddr: byAddr,
      manifest: {},
      callFn: async () => '0x0',
    }
  );
  assert.deepEqual(
    classified.whitelistedItems.map((x) => x.primaryAddr),
    [hfsValid],
    'Whitelisted subroutine must appear in whitelistedItems'
  );
  assert.deepEqual(
    classified.publicItems.map((x) => x.primaryAddr),
    [hfsPublic],
    'Unassociated public subroutine must appear in publicItems'
  );
  assert.deepEqual(
    classified.spamItems.map((x) => x.primaryAddr),
    [hfsPending, hfsSpam, hfsSpoof],
    'Pending, Blocked Spam, and Spoofed-Creator subroutines must be quarantined in spamItems'
  );
}

// 12. Stale / Post-Reset Identity Cache Eviction & Preferred Nickname Preservation
{
  const wReset = new SlxWalletManager({ privateKey: kp2.privateKey });
  wReset.saveIdentityRecord({
    identityAddr: '0x2222222222222222222222222222222222222222',
    nickname: 'CaptainSable',
  });
  assert.equal(wReset.getPreferredNickname(), 'CaptainSable');
  wReset.clearIdentityRecord();
  assert.equal(wReset.getIdentityRecord(), null, 'Cleared identity record must return null');
  assert.equal(
    wReset.getPreferredNickname(),
    'CaptainSable',
    'Preferred nickname must survive identity cache eviction for 1-click redeploy'
  );
}

// 13. Confidential Accounting & Shielded Settlement Cryptography (SHA-512, u24 Range, DLEQ Sum, IAS 24 Stealth, ECDH/KDF)
{
  // FIPS 180-4 SHA-512("abc") vector
  assert.equal(
    bytesToHex(sha512Bytes('abc'), false),
    'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a' +
      '2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f',
    'FIPS 180-4 SHA-512("abc") vector mismatch'
  );

  const charterAddr = '0x9999999999999999999999999999999999999999';
  const auditKey = deriveCompanyAuditKeypair('0x' + '42'.repeat(32), charterAddr, 1);
  const cfoId = '0x1111111111111111111111111111111111111111';
  const empId = '0x2222222222222222222222222222222222222222';
  const clientId = '0x3333333333333333333333333333333333333333';
  const cfoKeys = deriveIdentityEncryptionKeys(kp1.privateKey, cfoId);
  const empKeys = deriveIdentityEncryptionKeys(kp2.privateKey, empId);
  const clientPriv = generatePrivateKeyHex();
  const clientKeys = deriveIdentityEncryptionKeys(clientPriv, clientId);

  // Officer ECDH audit key wrap / unwrap + wrong-key rejection
  const wrappedAudit = wrapSecretForRecipientSecp(auditKey.secretLeBytes32, cfoKeys.secpPub64Bytes);
  const unwrappedAudit = unwrapSecretWithPrivKey(wrappedAudit, kp1.privateKey);
  assert.equal(bytesToHex(unwrappedAudit), auditKey.secretHex32);
  assert.equal(unwrapSecretWithPrivKey(wrappedAudit, kp2.privateKey), null);

  // Scoped (Category, Period) KDF subkey JSON cipher
  const subkey = deriveCategoryPeriodSubkey(unwrappedAudit, CONF_CAT_IDS.PAYROLL, 'FY2026-M11');
  const encJson = encryptJsonWithSubkey(subkey, { total: 42500, lines: [18000, 24500] });
  assert.deepEqual(decryptJsonWithSubkey(subkey, encJson), { total: 42500, lines: [18000, 24500] });

  // 24-bit non-negative ZK range proofs + homomorphic sum DLEQ + BSGS ElGamal decryption
  const ctxPrefix = utf8ToBytes('TEST_CONF_PAYROLL');
  const rowVals = [18000, 24500, 0, 0];
  let cSum = IDENTITY_CIPHERTEXT_64;
  let rSum = 0n;
  for (let s = 0; s < rowVals.length; s++) {
    const prf = proveHeRangeU24(auditKey.pub32Bytes, rowVals[s], ctxPrefix, s);
    const recCt = verifyHeRangeU24(auditKey.pub32Bytes, ctxPrefix, s, prf.proof4608);
    assert.ok(recCt, `Slot ${s} 24-bit range proof must verify`);
    assert.equal(bytesToHex(recCt), bytesToHex(prf.ct64));
    assert.equal(decryptElGamalU24(auditKey.secretScalar, recCt), rowVals[s]);
    cSum = heAddCiphertexts(cSum, recCt);
    rSum += prf.rScalar;
  }
  const sumCtx = utf8ToBytes('TEST_SUM_CTX');
  const sumDleq = proveHeSumEqualsU64(auditKey.pub32Bytes, rSum, sumCtx);
  assert.equal(verifyHeSumEqualsU64(auditKey.pub32Bytes, cSum, 42500, sumCtx, sumDleq), true);
  assert.equal(verifyHeSumEqualsU64(auditKey.pub32Bytes, cSum, 42501, sumCtx, sumDleq), false);

  // IAS 24 Stealth Bilateral Co-Sign & Charter Insider Non-Membership Proof
  const rho = randomEdScalar();
  const iasCtx = utf8ToBytes('IAS24_CONTRACT_0');
  const stealth = proveStealthNonInsider(
    rho,
    clientKeys.edPub32Bytes,
    [cfoKeys.edPub32Bytes],
    iasCtx
  );
  assert.equal(
    verifyStealthNonInsider(
      stealth.stealthH32,
      stealth.blindedClientPk32,
      [cfoKeys.edPub32Bytes],
      iasCtx,
      stealth.proofBlob
    ),
    true
  );
  const cosignSig = proveEd25519Schnorr(clientKeys.edSecretScalar, stealth.stealthH32, utf8ToBytes('COSIGN_0'));
  assert.equal(verifyEd25519Schnorr(stealth.stealthH32, stealth.blindedClientPk32, utf8ToBytes('COSIGN_0'), cosignSig), true);
  assert.throws(() =>
    proveStealthNonInsider(rho, cfoKeys.edPub32Bytes, [cfoKeys.edPub32Bytes], iasCtx)
  );

  // High-level Confidential Payable Batch builder (auto-pads 1 employee -> 4 slots)
  const built = buildConfidentialPayableBatchTx({
    confLedgerAddr: '0x4444444444444444444444444444444444444444',
    accountingLedgerAddr: '0x5555555555555555555555555555555555555555',
    treasuryIdentityAddr: '0x6666666666666666666666666666666666666666',
    batchId: 0,
    auditPub32Hex: auditKey.pub32Hex,
    subkey32: subkey,
    items: [
      {
        recipientIdentity: empId,
        recipientLabel: 'Employee #1',
        recipientSecpPub64Hex: empKeys.secpPub64Hex,
        amount: 16500,
        memo: 'Nov Salary',
      },
    ],
  });
  assert.equal(built.slotCount, 4);
  assert.equal(built.totalAmount, 16500);
  assert.ok(built.calldata.startsWith('0x') && built.calldata.length > 36000);
}

// 14. Zero-Trusted-Setup Bulletproofs Range + Sparse R1CS + Cipher Noir ZK Suite
{
  const {
    BP_H_BLIND_HEX,
    bpGenerators,
    bpProveRangeU64Batch,
    bpVerifyRangeU64Batch,
    BpCsBuilder,
    BP_WIRE_A_L,
    BP_WIRE_A_R,
    BP_WIRE_A_O,
    BP_WIRE_VAR,
    bpProveR1cs,
    bpVerifyR1cs,
    edEncode,
    edMul,
    ED_BASE_PT,
    deriveNoirSeatSecrets,
    proveNoirInitialShuffle,
    proveNoirPassAlibi,
    proveNoirWhisperOr3,
    decryptNoirWhisper,
  } = await import('../src/index.js');

  // Verify H_bp generator matches Rust `BP_H_BLIND_BYTES` byte-for-byte!
  assert.equal(bytesToHex(edEncode(bpGenerators(0).hBlind)), BP_H_BLIND_HEX);

  // Batch u64 range proof roundtrip & tamper rejection
  const { commits: rComms, proof: rPrf } = bpProveRangeU64Batch(
    [0n, 42n, 999999n, 18446744073709551615n],
    [11n, 22n, 33n, 44n],
    64,
    'js-range-ctx'
  );
  assert.equal(bpVerifyRangeU64Batch(rComms, 64, 'js-range-ctx', rPrf), true);
  assert.equal(bpVerifyRangeU64Batch(rComms, 64, 'wrong-ctx', rPrf), false);

  // Sparse R1CS `x * y = 42`
  const cs = new BpCsBuilder(2, 2)
    .addConstraint(0n, [
      [BP_WIRE_A_L, 0, 1n],
      [BP_WIRE_VAR, 0, -1n],
    ])
    .addConstraint(0n, [
      [BP_WIRE_A_R, 0, 1n],
      [BP_WIRE_VAR, 1, -1n],
    ])
    .addConstraint(42n, [[BP_WIRE_A_O, 0, 1n]]);
  const { commits: cComms, proof: cPrf } = bpProveR1cs(
    cs,
    [6n, 7n],
    [101n, 202n],
    [6n, 0n],
    [7n, 0n],
    [42n, 0n],
    'js-r1cs'
  );
  assert.equal(bpVerifyR1cs(cs, cComms, 'js-r1cs', cPrf), true);

  // Cipher Noir deterministic seat keys, initial 18-card ZK shuffle, passAlibi R1CS & 1-of-3 whisper
  const fakeEpochPk = edEncode(edMul(123456789n, ED_BASE_PT));
  const cid = '0x' + '42'.repeat(32);
  const s0 = deriveNoirSeatSecrets(freshPriv, cid, kp1.address, fakeEpochPk);
  const s1 = deriveNoirSeatSecrets(
    '0x0000000000000000000000000000000000000000000000000000000000000002',
    cid,
    kp1.address,
    fakeEpochPk
  );
  assert.equal(s0.seatKeyBlob.length, 512);

  const shuf1 = proveNoirInitialShuffle(cid, fakeEpochPk);
  assert.equal(shuf1.length, 3616);

  const passPrf = proveNoirPassAlibi({
    caseId: cid,
    probeIdx: 0,
    responderSeat: 0,
    cards3: [1, 6, 12],
    wSk3: s0.wSk,
    probes3: [2, 7, 14],
  });
  assert.equal(passPrf.length, 672);
  assert.throws(() =>
    proveNoirPassAlibi({
      caseId: cid,
      probeIdx: 0,
      responderSeat: 0,
      cards3: [1, 7, 12],
      wSk3: s0.wSk,
      probes3: [2, 7, 14],
    })
  );

  const whisperPrf = proveNoirWhisperOr3({
    caseId: cid,
    probeIdx: 0,
    responderSeat: 0,
    proberSeat: 1,
    slotIdx: 1,
    card: 6,
    wBlind: s0.wSk[1],
    proberEdPk: s1.edPkBytes,
    probes3: [2, 6, 14],
  });
  assert.equal(whisperPrf.length, 352);
  assert.equal(decryptNoirWhisper(whisperPrf.slice(0, 64), s1.edSk), 6);
}

// 15. Identity E2EE Master Seed Derivation & Local Paired Seed Resolution
{
  const aliceId = '0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
  const dev1Priv = generatePrivateKeyHex();
  const dev2Priv = generatePrivateKeyHex();

  const mSeed = deriveIdentityMasterSeedBytes32(dev1Priv, aliceId);
  assert.equal(mSeed.length, 32);

  // Headless fallback before paired seed is sealed
  const kHeadless = await resolveIdentityEncryptionKeys(null, dev1Priv, aliceId);
  assert.equal(kHeadless.unwrappedFromDeviceRing, false);

  // Paired/recovered E2EE seed resolves identically across any SessionDelegate (`dev1Priv` vs `dev2Priv`)!
  saveLocalPairedMasterSeed(aliceId, mSeed);
  assert.equal(loadLocalPairedMasterSeed(aliceId), bytesToHex(mSeed, true));
  const kDev1 = await resolveIdentityEncryptionKeys(null, dev1Priv, aliceId);
  const kDev2 = await resolveIdentityEncryptionKeys(null, dev2Priv, aliceId);
  assert.equal(kDev1.unwrappedFromDeviceRing, true);
  assert.equal(kDev2.unwrappedFromDeviceRing, true);
  assert.equal(kDev1.secpPub64Hex, kDev2.secpPub64Hex);
  assert.equal(kDev1.edPub32Hex, kDev2.edPub32Hex);
}

// 16. ECIES Roster Deduplication + AES-256-GCM Topic Message AEAD & Key-Epoch Wrapping
{
  const msgHfs = '0xa6f1c6069dab07f854fd707cf68fcc413874e944';
  const idA = '0x00000000000000000000000000000000000000a1';
  const idB = '0x00000000000000000000000000000000000000b2';
  const idC = '0x00000000000000000000000000000000000000c3';

  const keysA = deriveIdentityEncryptionKeys(generatePrivateKeyHex(), idA);
  const keysB = deriveIdentityEncryptionKeys(generatePrivateKeyHex(), idB);
  const keysC = deriveIdentityEncryptionKeys(generatePrivateKeyHex(), idC);

  // Order-independent canonical public-key roster hash ([B, C, A] === [A, B, C])
  const r1 = computeCanonicalRosterHashes([
    { identityAddr: idB, secpPub64Bytes: keysB.secpPub64Bytes },
    { identityAddr: idC, secpPub64Bytes: keysC.secpPub64Bytes },
    { identityAddr: idA, secpPub64Bytes: keysA.secpPub64Bytes },
  ]);
  const r2 = computeCanonicalRosterHashes([
    { identityAddr: idA, secpPub64Bytes: keysA.secpPub64Bytes },
    { identityAddr: idB, secpPub64Bytes: keysB.secpPub64Bytes },
    { identityAddr: idC, secpPub64Bytes: keysC.secpPub64Bytes },
  ]);
  assert.equal(r1.pkRosterHash, r2.pkRosterHash);
  assert.equal(r1.idRosterHash, r2.idRosterHash);

  const aesKey = generateChannelAesKey256();
  const packedWraps = wrapChannelKeyForMembers(aesKey, [
    { identityAddr: idA, secpPub64Bytes: keysA.secpPub64Bytes },
    { identityAddr: idB, secpPub64Bytes: keysB.secpPub64Bytes },
  ]);
  // First entry: [count=2(1B)][idA(20B)][wrapLen(2B)][wrapBytes]
  const wLenA = (packedWraps[21] << 8) | packedWraps[22];
  const envA = packedWraps.slice(23, 23 + wLenA);
  const unwrappedByA = unwrapChannelKeyForEpoch(envA, keysA.secpPrivHex);
  assert.equal(bytesToHex(unwrappedByA), bytesToHex(aesKey));
  assert.equal(unwrapChannelKeyForEpoch(envA, keysC.secpPrivHex), null);

  const cid = r1.pkRosterHash;
  const aad = buildTopicMessageAad(msgHfs, cid, 1, 2, idA);
  const frame = await encryptTopicMessageAesGcm(aesKey, 'Confidential Q4 treasury allocation ready.', aad);
  const dec = await decryptTopicMessageAesGcm(unwrappedByA, frame, aad);
  assert.equal(dec.text, 'Confidential Q4 treasury allocation ready.');

  // Author spoofing or cross-topic replay (`topicId = 0` instead of `1`) MUST fail GCM tag check!
  const spoofedAuthorAad = buildTopicMessageAad(msgHfs, cid, 1, 2, idB);
  assert.equal(await decryptTopicMessageAesGcm(unwrappedByA, frame, spoofedAuthorAad), null);
  const wrongTopicAad = buildTopicMessageAad(msgHfs, cid, 0, 2, idA);
  assert.equal(await decryptTopicMessageAesGcm(unwrappedByA, frame, wrongTopicAad), null);
}

// 17. Protocol-Native SubnetWorldMap Auto-Discovery on HTTPS & LAN (`SlxSubnetManager`)
{
  const store = new Map();
  const prevLs = globalThis.localStorage;
  const prevWin = globalThis.window;
  globalThis.localStorage = {
    getItem: (k) => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: (k) => store.delete(k),
  };

  try {
    const s1ShortUuid = '0410610c1441e87424a30d8f20';
    const s2ShortUuid = '0820c2182883d0e849461b1e41';
    const s3ShortUuid = '0c3123243cc5b95c6de928ad62';
    store.set(
      'slx_discovered_subnets_meta_v1',
      JSON.stringify({
        thisSubnet: {
          subnet_id: s1ShortUuid,
          name: 'Subnet 1 — 915 MHz LR2021 RF',
          transport: 'flrc',
          tip_height: 3250,
          validator_count: 4,
          public_rpc_url: 'wss://node1.superlexicon.com/rpc',
          public_ws_url: 'wss://node1.superlexicon.com',
          hfs_registry: '0xe1dc7648205c3704eba81797325e6163a9404d64',
        },
        subnet2: {
          subnetId: s2ShortUuid,
          transport: 'flrc',
        },
        roamingSubnets: [
          {
            subnet_id: s2ShortUuid,
            last_channel_hz: 923_000_000,
            tip_height: 88,
            validator_count: 3,
            name: 'Subnet 2 — 923 MHz LR2021 RF',
            transport: 'flrc',
            public_rpc_url: 'wss://node6.superlexicon.com/rpc',
            public_ws_url: 'wss://node6.superlexicon.com',
            lan_rpc_url: 'ws://192.168.50.93:8545',
            lan_ws_url: 'ws://192.168.50.93:8566',
            manifest_url: '/contracts/subnet2-deployments.json',
            hfs_registry: '',
          },
          {
            subnet_id: s3ShortUuid,
            last_channel_hz: 917_000_000,
            tip_height: 512,
            validator_count: 4,
            name: 'Subnet 3 — Alpine RF Relay',
            transport: 'flrc',
            public_rpc_url: 'wss://node9.superlexicon.com/rpc',
            public_ws_url: 'wss://node9.superlexicon.com',
            lan_rpc_url: 'ws://192.168.50.99:8545',
            lan_ws_url: 'ws://192.168.50.99:8566',
            manifest_url: '',
            hfs_registry: '0x1111111111111111111111111111111111111111',
          },
        ],
      })
    );

    // Simulate HTTPS deployment (`https://superlexicon.com`): all 3 subnets appear with WSS endpoints!
    globalThis.window = {
      location: { protocol: 'https:', hostname: 'superlexicon.com', href: 'https://superlexicon.com/' },
      dispatchEvent: () => {},
    };
    const httpsSubs = SlxSubnetManager.listSubnets();
    assert.equal(httpsSubs.length, 3);
    assert.equal(httpsSubs[0].subnetId, s1ShortUuid);
    assert.equal(httpsSubs[0].rpcUrl, 'wss://node1.superlexicon.com/rpc');
    assert.equal(httpsSubs[1].key, 'subnet2');
    assert.equal(httpsSubs[1].subnetId, s2ShortUuid);
    assert.equal(httpsSubs[1].transport, 'flrc');
    assert.equal(httpsSubs[1].rpcUrl, 'wss://node21.superlexicon.com/rpc');
    assert.deepEqual(httpsSubs[1].pubsubWsUrls, [
      'wss://node21.superlexicon.com',
      'wss://node22.superlexicon.com',
      'wss://node23.superlexicon.com',
    ]);
    assert.equal(httpsSubs[1].validatorNodes.length, 3);
    assert.equal(httpsSubs[2].key, `subnet_${s3ShortUuid}`);
    assert.equal(httpsSubs[2].rpcUrl, 'wss://node9.superlexicon.com/rpc');
    assert.equal(httpsSubs[2].hfsRegistry, '0x1111111111111111111111111111111111111111');

    // Verify strict cross-subnet isolation: when Subnet 2 is active, pub/sub candidates use node21..node23 and NEVER fall back to Subnet 1's node1..node5!
    globalThis.window.__SLX_ACTIVE_SUBNET__ = httpsSubs[1];
    const s2PubSubCands = derivePubSubWsCandidates('wss://node6.superlexicon.com/rpc');
    assert.deepEqual(s2PubSubCands, [
      'wss://node21.superlexicon.com',
      'wss://node22.superlexicon.com',
      'wss://node23.superlexicon.com',
    ]);
    assert.ok(!s2PubSubCands.includes('wss://node1.superlexicon.com'));

    // Also verify simultaneous multi-subnet phase subscription isolation: while Subnet 1 is active, subscribing to Subnet 2's RPC uses ONLY node21..node23!
    globalThis.window.__SLX_ACTIVE_SUBNET__ = httpsSubs[0];
    const simultaneousS2Cands = derivePubSubWsCandidates('wss://node21.superlexicon.com/rpc');
    assert.deepEqual(simultaneousS2Cands, [
      'wss://node21.superlexicon.com',
      'wss://node22.superlexicon.com',
      'wss://node23.superlexicon.com',
    ]);
    assert.ok(!simultaneousS2Cands.includes('wss://node1.superlexicon.com'));

    // Simulate LAN deployment (`http://192.168.50.93:5173`): all 3 subnets use LAN WS endpoints!
    globalThis.window = {
      location: { protocol: 'http:', hostname: '192.168.50.93', href: 'http://192.168.50.93:5173/' },
      dispatchEvent: () => {},
    };
    const lanSubs = SlxSubnetManager.listSubnets();
    assert.equal(lanSubs.length, 3);
    assert.equal(lanSubs[1].rpcUrl, 'ws://192.168.50.93:8545');
    assert.equal(lanSubs[2].rpcUrl, 'ws://192.168.50.99:8545');
  } finally {
    globalThis.localStorage = prevLs;
    globalThis.window = prevWin;
  }
}

// 18. Generic Multi-Scale Subnet World Map Projection, Auto-Fit Camera & Protocol GPS Hydration
{
  const {
    latLonToMapXY,
    mapXYToLatLon,
    lonToMercX,
    latToMercY,
    mercXToLon,
    mercYToLat,
    computeAutoFitCamera,
    chooseGraticuleStep,
    extractLiveGpsFromStats,
    formatLatLon,
    MAP_BASE_W,
    MAP_BASE_H,
  } = await import('../src/ui/index.js');
  const { SlxSubnetManager } = await import('../src/rpc.js');

  // Regression guard: graticule step at wide world zoom (z = 1.0..18.0) must NEVER fall through to 0.0005°!
  assert.equal(chooseGraticuleStep(1.55, MAP_BASE_W), 60);
  for (let z = 1.0; z <= 18.0; z += 0.25) {
    const step = chooseGraticuleStep(z, MAP_BASE_W);
    const degSpan = (MAP_BASE_W / (256 * Math.pow(2, z))) * 360;
    assert.ok(degSpan / step <= 16, `Too many graticule lines (${degSpan / step}) at z=${z}`);
  }

  // Verify Singapore (1.3031N, 103.9128E) lands on the exact tip of Malay Peninsula (1251, 537.5) on 1600x900 world_map.jpg
  const sgPx = latLonToMapXY(1.3031, 103.9128, 1600, 900);
  assert.ok(Math.abs(sgPx.x - 1251) < 1.5);
  assert.ok(Math.abs(sgPx.y - 537.5) < 1.5);

  // Verify generic Web-Mercator multi-scale `computeAutoFitCamera` across 3 completely different geographic scales:
  // Scale A — Neighborhood (~130m across Marine Crescent Blk 28/29/33/35): auto-centers on Marine Crescent & maximizes street zoom
  const mcSubnets = [
    {
      lat: 1.30308,
      lon: 103.9128,
      validatorNodes: [
        { lat: 1.30344, lon: 103.91335 }, // Blk 28
        { lat: 1.30285, lon: 103.9132 }, // Blk 29
        { lat: 1.30265, lon: 103.91218 }, // Blk 33
        { lat: 1.30337, lon: 103.91252 }, // Blk 35
      ],
    },
    {
      lat: 1.30322,
      lon: 103.91302,
      validatorNodes: [
        { lat: 1.30344, lon: 103.91335 },
        { lat: 1.30285, lon: 103.9132 },
        { lat: 1.30337, lon: 103.91252 },
      ],
    },
  ];
  const camNeighborhood = computeAutoFitCamera(mcSubnets, MAP_BASE_W, MAP_BASE_H);
  assert.ok(Math.abs(camNeighborhood.lat - 1.303045) < 0.0002);
  assert.ok(Math.abs(camNeighborhood.lon - 103.912765) < 0.0002);
  assert.ok(camNeighborhood.zoom > 16.5 && camNeighborhood.zoom <= 17.45);

  // Scale B — City (~19 km across Singapore: Marine Crescent + Jurong): auto-centers across Singapore at city zoom
  const camCity = computeAutoFitCamera(
    [
      { lat: 1.3031, lon: 103.9128 },
      { lat: 1.3331, lon: 103.7436 },
    ],
    MAP_BASE_W,
    MAP_BASE_H
  );
  assert.ok(camCity.lat > 1.31 && camCity.lat < 1.325);
  assert.ok(camCity.lon > 103.82 && camCity.lon < 103.84);
  assert.ok(camCity.zoom > 11.2 && camCity.zoom < 13.2);

  // Scale C — Intercontinental (~10,500 km: Singapore + Geneva): auto-centers on Eurasia at continental zoom
  const camGlobal = computeAutoFitCamera(
    [
      { lat: 1.3031, lon: 103.9128 },
      { lat: 46.2044, lon: 6.1432 },
    ],
    MAP_BASE_W,
    MAP_BASE_H
  );
  assert.ok(camGlobal.lat > 20 && camGlobal.lat < 30);
  assert.ok(camGlobal.lon > 50 && camGlobal.lon < 60);
  assert.ok(camGlobal.zoom > 2.0 && camGlobal.zoom < 3.8);

  // Verify Web-Mercator round-trips & `extractLiveGpsFromStats`
  const mx = lonToMercX(103.9128, 17);
  const my = latToMercY(1.3031, 17);
  assert.ok(Math.abs(mercXToLon(mx, 17) - 103.9128) < 1e-6);
  assert.ok(Math.abs(mercYToLat(my, 17) - 1.3031) < 1e-6);

  const emptyGps = extractLiveGpsFromStats({
    roamingStatus: { world_map_subnets: [{ subnet_id: '6eaa3da4', detected_lat_e7: 0, detected_lon_e7: 0 }] },
    linkMetrics: { peers: { '33b12ce4': { gps_distance_m: null } } },
  });
  assert.equal(emptyGps.ownGps, null);
  assert.equal(emptyGps.subnetGpsById.size, 0);
  assert.equal(emptyGps.peerGpsByPrefix.size, 0);

  const liveGps = extractLiveGpsFromStats({
    node_lat_e7: 13_034_400,
    node_lon_e7: 1_039_133_500,
    roamingStatus: {
      world_map_subnets: [{ subnet_id: '6eaa3da4', detected_lat_e7: 462_044_000, detected_lon_e7: 61_432_000 }],
    },
    linkMetrics: {
      peers: { '75c9f6e58d72957a': { peer_lat_e7: 13_028_500, peer_lon_e7: 1_039_132_000 } },
    },
  });
  assert.ok(Math.abs(liveGps.ownGps.lat - 1.30344) < 1e-6);
  assert.ok(Math.abs(liveGps.subnetGpsById.get('6eaa3da4').lat - 46.2044) < 1e-6);
  assert.ok(Math.abs(liveGps.peerGpsByPrefix.get('75c9f6e5').lon - 103.9132) < 1e-6);

  // Round-trip projection check for Singapore, Geneva, Tokyo, and New York
  for (const [lat, lon] of [
    [1.3031, 103.9128],
    [46.2044, 6.1432],
    [35.6762, 139.6503],
    [40.7128, -74.006],
  ]) {
    const pt = latLonToMapXY(lat, lon, MAP_BASE_W, MAP_BASE_H);
    assert.ok(pt.x >= 12 && pt.x <= MAP_BASE_W - 12);
    assert.ok(pt.y >= 12 && pt.y <= MAP_BASE_H - 12);
    const inv = mapXYToLatLon(pt.x, pt.y, MAP_BASE_W, MAP_BASE_H);
    assert.ok(Math.abs(inv.lat - lat) < 0.05);
    assert.ok(Math.abs(inv.lon - lon) < 0.05);
  }
  assert.equal(formatLatLon(1.3031, 103.9128), '1.30° N, 103.91° E');
  assert.equal(formatLatLon(-33.8688, -70.6693), '33.87° S, 70.67° W');

  // Verify live `detected_lat_e7` / `detected_lon_e7` override static defaults & custom lat/lon roundtrips
  const prevLs = globalThis.localStorage;
  const store = new Map();
  globalThis.localStorage = {
    getItem: (k) => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: (k) => store.delete(k),
  };
  try {
    store.set(
      'slx_discovered_subnets_meta_v1',
      JSON.stringify({
        thisSubnet: {
          subnet_id: 'e40af3dd',
          tip_height: 6510,
          validator_count: 4,
          detected_lat_e7: 13_031_000,
          detected_lon_e7: 1_039_128_000,
        },
        roamingSubnets: [
          {
            subnet_id: 'f9e8d7c6',
            tip_height: 240,
            validator_count: 4,
            transport: 'flrc',
            detected_lat_e7: 462_044_000,
            detected_lon_e7: 61_432_000,
            name: 'Geneva Alpine RF Mesh',
          },
        ],
      })
    );
    const customKey = SlxSubnetManager.addCustomSubnet({
      name: 'Tokyo Shinkansen Subnet',
      rpcUrl: 'wss://tokyo.superlexicon.com/rpc',
      lat: 35.68,
      lon: 139.69,
    });
    const subs = SlxSubnetManager.listSubnets();
    const s1 = subs.find((s) => s.key === 'subnet1');
    const geneva = subs.find((s) => s.subnetId === 'f9e8d7c6');
    const tokyo = subs.find((s) => s.key === customKey);
    assert.equal(s1.gpsDetected, true);
    assert.ok(Math.abs(s1.lat - 1.3031) < 1e-4);
    assert.equal(geneva.gpsDetected, true);
    assert.ok(Math.abs(geneva.lat - 46.2044) < 1e-4);
    assert.ok(Math.abs(geneva.lon - 6.1432) < 1e-4);
    assert.ok(Math.abs(tokyo.lat - 35.68) < 1e-4);
    assert.ok(Math.abs(tokyo.lon - 139.69) < 1e-4);
  } finally {
    globalThis.localStorage = prevLs;
  }
}

// 19. On-Chain SubnetRegistry HFS ABI, Signed E7 Coords & SlxSubnetManager Hydration
{
  const {
    SubnetRegistryAbi,
    degToE7UnsignedBits,
    readSignedI32BE,
    decodeSubnetRegistrySliceHex,
    SlxSubnetManager,
    utf8ToBytes,
    bytesToHex,
    concatBytes,
    u64BEBytes,
    u16BEBytes,
    hexToBytes,
  } = await import('../src/index.js');

  const u32BE = (n) => u64BEBytes(BigInt(n) & 0xffffffffn).slice(4, 8);

  // Verify signed negative lat/lon 32-bit two's-complement packing
  const negBits = degToE7UnsignedBits(-33.8688);
  assert.ok(negBits <= 0xffffffffn);
  const b4 = u32BE(negBits);
  assert.equal(readSignedI32BE(b4, 0), -338_688_000);

  // Verify upsertSubnet calldata encodes cleanly and guards >1536B payload
  const cdHex = SubnetRegistryAbi.upsertSubnet({
    subnetId: '9f31a8c2',
    name: 'Geneva Quantum Subnet',
    transport: 'tcp',
    channelHz: 1,
    validatorCount: 3,
    lat: 46.2044,
    lon: 6.1432,
    endpoints: { publicRpcUrls: ['wss://node31.superlexicon.com/rpc'] },
  });
  assert.ok(cdHex.startsWith('0x') && cdHex.length > 680);

  // Build a synthetic binary slice matching `subnet_registry.wasm` wire format and decode
  const genevaShortUuid = '1c5184305107a1d0928c363c83';
  const sidBytes = utf8ToBytes(genevaShortUuid);
  const nameBytes = utf8ToBytes('Geneva Quantum Subnet');
  const trBytes = utf8ToBytes('flrc');
  const epBytes = utf8ToBytes(
    JSON.stringify({
      shortLabel: 'SUBNET 3 • RF',
      locationLabel: 'Geneva, Switzerland',
      publicRpcUrls: ['wss://node31.superlexicon.com/rpc', 'wss://node32.superlexicon.com/rpc'],
      publicWsUrls: ['wss://node31.superlexicon.com', 'wss://node32.superlexicon.com'],
    })
  );
  const hdr = new Uint8Array(102);
  hdr[0] = 1; // STATUS_ACTIVE
  hdr[1] = sidBytes.length;
  hdr[2] = nameBytes.length;
  hdr[3] = trBytes.length;
  hdr.set(u16BEBytes(epBytes.length), 4);
  hdr.set(u32BE(2), 6);
  hdr.set(u32BE(degToE7UnsignedBits(-33.8688)), 10);
  hdr.set(u32BE(degToE7UnsignedBits(151.2093)), 14);
  hdr.set(u64BEBytes(917000000), 18);
  hdr.set(u64BEBytes(7000), 26);
  hdr.set(u64BEBytes(7010), 34);
  hdr.set(hexToBytes('0x1111111111111111111111111111111111111111'), 42);
  hdr.set(hexToBytes('0x2222222222222222222222222222222222222222'), 82);

  const sliceBytes = concatBytes(
    u64BEBytes(1),
    u64BEBytes(1),
    u64BEBytes(0),
    hdr,
    sidBytes,
    nameBytes,
    trBytes,
    epBytes
  );
  const decoded = decodeSubnetRegistrySliceHex(bytesToHex(sliceBytes));
  assert.equal(decoded.totalCount, 1);
  assert.equal(decoded.items.length, 1);
  assert.equal(decoded.items[0].subnetId, genevaShortUuid);
  assert.ok(Math.abs(decoded.items[0].lat - -33.8688) < 1e-4);
  assert.ok(Math.abs(decoded.items[0].lon - 151.2093) < 1e-4);
  assert.deepEqual(decoded.items[0].statsRpcUrls, [
    'wss://node31.superlexicon.com/rpc',
    'wss://node32.superlexicon.com/rpc',
  ]);

  // Verify SlxSubnetManager hydrates on-chain registered subnets & their stats node URLs
  const prevLs = globalThis.localStorage;
  const prevWin = globalThis.window;
  const store = new Map();
  globalThis.localStorage = {
    getItem: (k) => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: (k) => store.delete(k),
  };
  globalThis.window = {
    location: { protocol: 'https:', hostname: 'superlexicon.com', href: 'https://superlexicon.com/' },
    dispatchEvent: () => {},
  };
  try {
    store.set(
      'slx_discovered_subnets_meta_v1',
      JSON.stringify({
        onChainRegistryAddr: '0xd7983d631634bb6d1dea4318a25dd413066ad5fc',
        onChainSubnets: decoded.items,
      })
    );
    const list = SlxSubnetManager.listSubnets();
    const s3 = list.find((s) => s.subnetId === genevaShortUuid);
    assert.ok(s3);
    assert.equal(s3.onChainRegistered, true);
    assert.equal(s3.rpcUrl, 'wss://node31.superlexicon.com/rpc');
    assert.deepEqual(s3.statsRpcUrls, [
      'wss://node31.superlexicon.com/rpc',
      'wss://node32.superlexicon.com/rpc',
    ]);
  } finally {
    globalThis.localStorage = prevLs;
    globalThis.window = prevWin;
  }
}

// 20. Waiting-for-Peers (`STATUS_FORMING = 3`) GPS Privacy Rounding, RF Frequency Formatting & Map Isolation
{
  const {
    SUBNET_STATUS,
    formatChannelFrequencyHz,
    applyGpsPrivacyRounding,
    decodeSingleSubnetHex,
    SlxSubnetManager,
  } = await import('../src/index.js');

  assert.equal(SUBNET_STATUS.FORMING, 3);
  assert.equal(formatChannelFrequencyHz(915_250_000, 'flrc'), '915.25 MHz');
  assert.equal(formatChannelFrequencyHz(915_000_000, 'flrc'), '915.0 MHz');
  assert.equal(formatChannelFrequencyHz(1, 'tcp'), 'Encrypted TCP/IP');

  // Verify 1km neighborhood privacy rounding collapses adjacent houses onto the same grid cell
  const p1 = applyGpsPrivacyRounding(1.3521345, 103.8198432, 1000);
  const p2 = applyGpsPrivacyRounding(1.3522545, 103.8197332, 1000);
  assert.equal(p1.lat, p2.lat);
  assert.equal(p1.lon, p2.lon);
  assert.notEqual(p1.lat, 1.3521345);

  // Decode a STATUS_FORMING (3) single-node beacon with empty publicRpcUrls
  const sidB = utf8ToBytes('wait-sg-915');
  const nameB = utf8ToBytes('Katong Forming 915.25M');
  const trB = utf8ToBytes('flrc');
  const epB = utf8ToBytes(
    JSON.stringify({
      forming: true,
      minValidators: 3,
      haveValidators: 1,
      callingChannelHz: 915_000_000,
      fuzzyRadiusM: 500,
      locationLabel: 'Katong, Singapore',
    })
  );
  const hdr = new Uint8Array(102);
  hdr[0] = SUBNET_STATUS.FORMING;
  hdr[1] = sidB.length;
  hdr[2] = nameB.length;
  hdr[3] = trB.length;
  hdr[4] = (epB.length >> 8) & 0xff;
  hdr[5] = epB.length & 0xff;
  hdr[9] = 1; // validatorCount = 1
  const latI32 = Math.round(p1.lat * 1e7) >>> 0;
  const lonI32 = Math.round(p1.lon * 1e7) >>> 0;
  hdr.set([(latI32 >>> 24) & 0xff, (latI32 >>> 16) & 0xff, (latI32 >>> 8) & 0xff, latI32 & 0xff], 10);
  hdr.set([(lonI32 >>> 24) & 0xff, (lonI32 >>> 16) & 0xff, (lonI32 >>> 8) & 0xff, lonI32 & 0xff], 14);
  hdr.set(u64BEBytes(915_250_000), 18);

  const recHex = bytesToHex(concatBytes(u64BEBytes(4), hdr, sidB, nameB, trB, epB));
  const rec = decodeSingleSubnetHex(recHex);
  assert.equal(rec.forming, true);
  assert.equal(rec.status, 3);
  assert.equal(rec.haveValidators, 1);
  assert.equal(rec.minValidators, 3);
  assert.equal(rec.callingChannelHz, 915_000_000);
  assert.equal(rec.fuzzyRadiusM, 500);
  assert.equal(rec.frequencyLabel, '915.25 MHz');

  // Verify RPC dropdowns (`listSubnets()`) exclude RPC-less forming beacons while World Map (`includeForming: true`) includes them!
  const prevLs = globalThis.localStorage;
  const prevWin = globalThis.window;
  const store = new Map();
  globalThis.localStorage = {
    getItem: (k) => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: (k) => store.delete(k),
  };
  globalThis.window = {
    location: { protocol: 'https:', hostname: 'superlexicon.com', href: 'https://superlexicon.com/' },
    dispatchEvent: () => {},
  };
  try {
    store.set(
      'slx_discovered_subnets_meta_v1',
      JSON.stringify({
        onChainRegistryAddr: '0xd7983d631634bb6d1dea4318a25dd413066ad5fc',
        onChainSubnets: [rec],
      })
    );
    const activeOnly = SlxSubnetManager.listSubnets();
    const withForming = SlxSubnetManager.listSubnets({ includeForming: true });
    assert.ok(!activeOnly.some((s) => s.subnetId === 'wait-sg-915'));
    const fItem = withForming.find((s) => s.subnetId === 'wait-sg-915');
    assert.ok(fItem);
    assert.equal(fItem.forming, true);
    assert.equal(fItem.haveValidators, 1);
    assert.equal(fItem.minValidators, 3);
  } finally {
    globalThis.localStorage = prevLs;
    globalThis.window = prevWin;
  }
}

// 21. Paid Hardware `SLXR` Voucher Commitment, 90-Day (3-Month) Maturity, Schnorr Claim & Cash-Back Rate
{
  const {
    HARDWARE_SKU,
    REWARD_TIER_BPS,
    DEFAULT_MIN_ACTIVE_VALIDATOR_DAYS,
    DEFAULT_BLOCKS_PER_VALIDATOR_DAY,
    computeExpectedSlxrEntitlement,
    generateCheckoutVoucherBundle,
    signVoucherClaimIntent,
    verifyVoucherClaimIntent,
    computeOraclePaymentRefHash,
    RewardVoucherAbi,
    decodeValidatorMaturityHex,
    decodeRewardPoolStatsHex,
  } = await import('../src/index.js');

  assert.equal(DEFAULT_MIN_ACTIVE_VALIDATOR_DAYS, 90);
  assert.equal(DEFAULT_BLOCKS_PER_VALIDATOR_DAY, 20_000);
  assert.equal(computeExpectedSlxrEntitlement(HARDWARE_SKU.DONGLE, REWARD_TIER_BPS.KICKSTARTER), 39_600_000);
  assert.equal(computeExpectedSlxrEntitlement(HARDWARE_SKU.DONGLE, REWARD_TIER_BPS.RETAIL), 9_900_000);
  assert.equal(computeExpectedSlxrEntitlement(HARDWARE_SKU.WATCH, REWARD_TIER_BPS.KICKSTARTER), 177_600_000);
  assert.equal(computeExpectedSlxrEntitlement(HARDWARE_SKU.WATCH, REWARD_TIER_BPS.RETAIL), 44_400_000);
  assert.equal(computeExpectedSlxrEntitlement(HARDWARE_SKU.SLATE, REWARD_TIER_BPS.KICKSTARTER), 257_600_000);
  assert.equal(computeExpectedSlxrEntitlement(HARDWARE_SKU.SLATE, REWARD_TIER_BPS.RETAIL), 64_400_000);

  const bundle = generateCheckoutVoucherBundle('0x' + '42'.repeat(32));
  assert.equal(bundle.voucherCommitment.length, 66);
  const paymentRefHash = computeOraclePaymentRefHash('slx-prod-salt-2026', 'stripe', 'pi_3Q9SlatePro1198');
  assert.equal(paymentRefHash.length, 66);

  const rvAddr = '0xd5000000000000000000000000000000000000d5';
  const valPk = '0x' + '99'.repeat(32);
  const recipientId = '0xb1000000000000000000000000000000000000b1';
  const ethRecipient = '0xe1000000000000000000000000000000000000e1';

  const signedClaim = signVoucherClaimIntent({
    secretLeHexOrScalar: bundle.secretLeHex,
    rewardVoucherAddr: rvAddr,
    paymentRefHash,
    validatorPubKey: valPk,
    recipientIdentity: recipientId,
    ethRecipient,
  });
  assert.equal(signedClaim.signatureBytes.length, 64);
  assert.equal(
    verifyVoucherClaimIntent({
      voucherPkHex: bundle.voucherPkHex,
      rewardVoucherAddr: rvAddr,
      paymentRefHash,
      validatorPubKey: valPk,
      recipientIdentity: recipientId,
      ethRecipient,
      signatureHex: signedClaim.signatureHex,
    }),
    true
  );
  // MEV front-run check: altering recipientIdentity MUST fail Schnorr verification!
  assert.equal(
    verifyVoucherClaimIntent({
      voucherPkHex: bundle.voucherPkHex,
      rewardVoucherAddr: rvAddr,
      paymentRefHash,
      validatorPubKey: valPk,
      recipientIdentity: '0xee000000000000000000000000000000000000ee',
      ethRecipient,
      signatureHex: signedClaim.signatureHex,
    }),
    false
  );

  // Verify 164-byte issuePaidVoucher ABI encoding matches Rust BankingPaymentsOracle
  const issueHex = RewardVoucherAbi.issuePaidVoucher({
    paymentRefHash,
    skuCode: HARDWARE_SKU.SLATE,
    tierBps: REWARD_TIER_BPS.KICKSTARTER,
    priceUsdMicros: 1_198_000_000,
    voucherCommitment: bundle.voucherCommitment,
  });
  assert.equal(hexToBytes(issueHex).length, 164);

  // Verify 80-byte validator maturity & pool stats binary decoders
  const matBytes = concatBytes(
    u64BEBytes(90),
    u64BEBytes(1_800_000),
    u64BEBytes(1_805_000),
    hexToBytes('0x' + 'aa'.repeat(32)),
    new Uint8Array([0, 0, 0, 0, 0, 0, 0, 0]),
    u64BEBytes(90),
    u64BEBytes(20_000)
  );
  const mat = decodeValidatorMaturityHex(bytesToHex(matBytes));
  assert.equal(mat.activeEpochsCompleted, 90);
  assert.equal(mat.eligibleToClaim, true);
  assert.equal(mat.progressPct, 100);

  const statsBytes = concatBytes(
    u64BEBytes(90),
    u64BEBytes(20_000),
    u64BEBytes(12),
    u64BEBytes(10),
    u64BEBytes(1),
    u64BEBytes(239_600_000), // unredeemedSlxr
    u64BEBytes(0),
    u64BEBytes(119_800_000), // $119.80 realized savings => $0.50 per 1,000,000 SLXR!
    u64BEBytes(0),
    u64BEBytes(500_000_000_000)
  );
  const stats = decodeRewardPoolStatsHex(bytesToHex(statsBytes));
  assert.equal(stats.totalIssuedVouchers, 12);
  assert.ok(Math.abs(stats.usdPerMillionSlxr - 0.5) < 1e-9);
}

// 22. Milestone Crowdfunding & Stretch-Goal Corporate Growth Budget Codec (`crowdfunding.js`)
{
  const {
    CROWDFUNDING_MODE,
    CROWDFUNDING_STATE,
    GROWTH_BUDGET_CATEGORY,
    CrowdfundingAbi,
    packCrowdfundingRewardSkus,
    packCrowdfundingBudgetTiers,
    decodeCampaignSummaryHex,
    decodeBudgetTiersHex,
    decodeRewardSkusHex,
    AccountingCrowdfundingAbi,
  } = await import('../src/crowdfunding.js');

  const skusPack = packCrowdfundingRewardSkus([
    { skuCode: 1, unitPrice: 149, maxUnits: 1000, voucherTierBps: 15_000, name: 'SLX-L1 Early Bird' },
    { skuCode: 2, unitPrice: 299, maxUnits: 1000, voucherTierBps: 15_000, name: 'SLX-V1 Validator' },
  ]);
  assert.equal(skusPack.length, 128);

  const tiersPack = packCrowdfundingBudgetTiers([
    {
      threshold: 150_000,
      budgetAllocation: 120_000,
      ifrsCategory: GROWTH_BUDGET_CATEGORY.BASE_MANUFACTURING_MOQ,
      title: 'Base 500-Unit MOQ & Mold Tooling',
    },
    {
      threshold: 300_000,
      budgetAllocation: 90_000,
      ifrsCategory: GROWTH_BUDGET_CATEGORY.CERTIFICATION_COMPLIANCE,
      title: 'FCC / CE / TELEC RF Certs',
    },
  ]);
  assert.equal(tiersPack.length, 176);

  const accAddr = '0x' + 'ac'.repeat(20);
  const chrAddr = '0x' + 'c0'.repeat(20);
  const authAddr = '0x' + 'b0'.repeat(20);
  const propHex = CrowdfundingAbi.proposeCampaign({
    accountingLedger: accAddr,
    bankingOracle: '0x' + '02'.repeat(20),
    campaignMode: CROWDFUNDING_MODE.MULTI_TIER_GROWTH_BUDGET,
    baseTarget: 150_000,
    durationBlocks: 600,
    title: 'SuperLexicon Wave 1',
    rewardSkus: [{ skuCode: 1, unitPrice: 149, maxUnits: 500, voucherTierBps: 15_000, name: 'SLX-L1' }],
    budgetTiers: [
      {
        threshold: 150_000,
        budgetAllocation: 120_000,
        ifrsCategory: GROWTH_BUDGET_CATEGORY.BASE_MANUFACTURING_MOQ,
        title: 'Base MOQ',
      },
    ],
  });
  assert.ok(propHex.startsWith('0x') && propHex.length > 400);
  assert.ok(CrowdfundingAbi.bindBoardResolution(authAddr).startsWith('0x'));
  assert.ok(CrowdfundingAbi.activateCampaign(authAddr).startsWith('0x'));
  assert.ok(AccountingCrowdfundingAbi.activateCrowdfundingCampaign('0x' + 'cf'.repeat(20), authAddr).startsWith('0x'));

  // Verify 320-byte summary, 112-byte tier wire, and 72-byte SKU wire decoders
  const sumBuf = new Uint8Array(320);
  sumBuf.set(u64BEBytes(CROWDFUNDING_STATE.PENDING_BOARD_RESOLUTION), 0);
  sumBuf.set(u64BEBytes(CROWDFUNDING_MODE.MULTI_TIER_GROWTH_BUDGET), 8);
  sumBuf.set(u64BEBytes(150_000), 16);
  sumBuf.set(u64BEBytes(600), 24);
  sumBuf.set(u64BEBytes(120), 32);
  sumBuf.set(u64BEBytes(720), 40);
  sumBuf.set(u64BEBytes(350_000), 48);
  sumBuf.set(u64BEBytes(210_000), 88);
  sumBuf.set(utf8ToBytes('SuperLexicon Wave 1'), 136);
  sumBuf.set(new Uint8Array(20).fill(0xac), 168);
  sumBuf.set(new Uint8Array(20).fill(0xc0), 188);
  sumBuf.set(new Uint8Array(20).fill(0xb0), 208);
  const sum = decodeCampaignSummaryHex(bytesToHex(sumBuf));
  assert.equal(sum.state, CROWDFUNDING_STATE.PENDING_BOARD_RESOLUTION);
  assert.equal(sum.totalCommitted, 350_000);
  assert.equal(sum.accountingLedger, accAddr);
  assert.equal(sum.corporateCharter, chrAddr);
  assert.equal(sum.boardResolutionAuth, authAddr);
  assert.equal(sum.title, 'SuperLexicon Wave 1');

  const tierWire = new Uint8Array(112);
  tierWire.set(u64BEBytes(150_000), 0);
  tierWire.set(u64BEBytes(120_000), 8);
  tierWire.set(u64BEBytes(40_000), 16);
  tierWire.set(u64BEBytes(1), 24);
  tierWire.set(u64BEBytes(1), 32);
  tierWire.set(u64BEBytes(1234), 40);
  tierWire.set(tiersPack.subarray(24, 56), 48);
  tierWire.set(tiersPack.subarray(56, 88), 80);
  const decodedTiers = decodeBudgetTiersHex(bytesToHex(tierWire));
  assert.equal(decodedTiers.length, 1);
  assert.equal(decodedTiers[0].unlocked, true);
  assert.equal(decodedTiers[0].spent, 40_000);
  assert.equal(decodedTiers[0].remaining, 80_000);

  const skuWire = new Uint8Array(72);
  skuWire.set(skusPack.subarray(0, 32), 0);
  skuWire.set(u64BEBytes(42), 32);
  skuWire.set(skusPack.subarray(32, 64), 40);
  const decodedSkus = decodeRewardSkusHex(bytesToHex(skuWire));
  assert.equal(decodedSkus[0].soldUnits, 42);
  assert.equal(decodedSkus[0].name, 'SLX-L1 Early Bird');
}

// 23. Return-per-Dollar BettingExchange & EventOracle Math & ABI Encoders
{
  const {
    LOT_PAYOUT_UNITS,
    bidPriceFromMinReturnBps,
    askPriceFromMaxReturnBps,
    netReturnBpsFromPrice,
    grossPayoutBpsFromPrice,
    formatUsdUnits,
    formatReturnPerDollar,
    EventOracleAbi,
    BettingExchangeAbi,
    EVENT_ORACLE_CODE_HASH,
    BETTING_EXCHANGE_CODE_HASH,
  } = await import('../src/index.js');

  assert.equal(LOT_PAYOUT_UNITS, 10_000);
  assert.equal(EVENT_ORACLE_CODE_HASH.length, 66);
  assert.equal(BETTING_EXCHANGE_CODE_HASH.length, 66);

  // +$1.50/$1 net return (15,000 bps) => 40.00% ($0.4000 = 4000 bps)
  assert.equal(bidPriceFromMinReturnBps(15_000), 4_000);
  assert.equal(askPriceFromMaxReturnBps(15_000), 4_000);
  assert.equal(netReturnBpsFromPrice(4_000), 15_000);
  assert.equal(grossPayoutBpsFromPrice(4_000), 25_000);

  // Non-integral division conservatively protects Buyer (floor) and Seller (ceil)
  assert.equal(bidPriceFromMinReturnBps(4_000), 7_142);
  assert.equal(askPriceFromMaxReturnBps(4_000), 7_143);

  assert.equal(formatUsdUnits(10_000), '$1.00');
  assert.equal(formatReturnPerDollar(15_000).combined, '+$1.50/$1 (2.50x)');

  const evId = '0x' + 'aa'.repeat(32);
  const orcAddr = '0x' + '11'.repeat(20);
  assert.ok(BettingExchangeAbi.placeBidByReturn(evId, 15_000, 10).startsWith('0x'));
  assert.ok(BettingExchangeAbi.placeAskByReturn(evId, 15_000, 10).startsWith('0x'));
  assert.ok(BettingExchangeAbi.sellBoughtWager(evId, 5_000, 5).startsWith('0x'));
  assert.ok(BettingExchangeAbi.closeShortLiability(evId, 5_000, 5).startsWith('0x'));
  assert.ok(EventOracleAbi.submitProbability(evId, 5_200, evId).startsWith('0x'));
}

// 24. Lexi World Cup LSM Wire Decoders, Per-Block Live Odds Helpers, Role-Mismatch Estimator & ABI Encoders
{
  const {
    POS_MASKS,
    FORECAST_OUTCOMES,
    LEXI_WORLD_CUP_CODE_HASH,
    LEXI_WORLD_CUP_TOPICS,
    LexiWorldCupAbi,
    estimateRoleCompatibility,
    formatPositionMask,
    formatProbabilityBps,
    decodeTournamentStateHex,
    decodeNationDynamicsHex,
    decodeMatchForecastTallyHex,
  } = await import('../src/index.js');

  assert.equal(LEXI_WORLD_CUP_CODE_HASH.length, 66);
  assert.equal(LEXI_WORLD_CUP_TOPICS.WorldCupCompleted.length, 66);
  assert.equal(formatPositionMask(POS_MASKS.ST | POS_MASKS.LW), 'LW/ST');

  const ronaldu = { primaryPosMask: POS_MASKS.ST, prefRole: 16, baseOvr: 87 };
  const fitPoacher = estimateRoleCompatibility(ronaldu, POS_MASKS.ST, 16);
  const fitStopperCb = estimateRoleCompatibility(ronaldu, POS_MASKS.CB, 2);
  assert.equal(fitPoacher.familiarityPct, 100);
  assert.equal(fitStopperCb.familiarityPct, 35);
  assert.equal(fitStopperCb.tier, 'severe');
  assert.ok(fitStopperCb.spatialDrift_m > fitPoacher.spatialDrift_m * 8);
  assert.ok(fitStopperCb.clumsyFoulMult > 2.5);

  assert.equal(FORECAST_OUTCOMES.HOME_WIN_90, 1);
  assert.equal(formatProbabilityBps(4000).probPct, '40.0%');
  assert.equal(formatProbabilityBps(10000).probPct, '100.0%');

  assert.ok(LexiWorldCupAbi.startExhibitionMatch(8, 9, 5, false).startsWith('0x'));
  assert.ok(LexiWorldCupAbi.stepTournamentIfIdle().startsWith('0x'));
  assert.ok(LexiWorldCupAbi.submitMatchForecast(5, FORECAST_OUTCOMES.HOME_WIN_90).startsWith('0x'));
  assert.ok(LexiWorldCupAbi.getTournamentState().startsWith('0x'));
  assert.ok(LexiWorldCupAbi.vrfBeacon().startsWith('0x'));
  assert.ok(LexiWorldCupAbi.getLiveMatchForecast(5).startsWith('0x'));
  assert.ok(LexiWorldCupAbi.getMatchForecastHistory(5).startsWith('0x'));
  assert.ok(LexiWorldCupAbi.getMatchForecastTally(5, '0x1111111111111111111111111111111111111111').startsWith('0x'));
  assert.ok(
    LexiWorldCupAbi.startCustomLineupMatch(40, 28, 5, false, [0, 1, 2, 10, 4, 5, 6, 7, 8, 9, 3], [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10]).startsWith('0x')
  );

  // Verify 1,008-byte v2.1 TournamentState wire payload decoding (Season #2, QF2 live = Fixture 25, Match #26/31 + Dynamic ELO/Outright tail)
  const abiTourn = new Uint8Array(64 + 1024);
  const tdv = new DataView(abiTourn.buffer);
  tdv.setUint32(28, 32, false); // ABI offset = 32
  tdv.setUint32(60, 1008, false); // ABI bytes len = 1008
  const tb = abiTourn.subarray(64, 64 + 1008);
  const bdv = new DataView(tb.buffer, tb.byteOffset, tb.byteLength);
  bdv.setBigUint64(0, 2n, false); // seasonId = 2
  bdv.setBigUint64(8, 1n, false); // completedSeasons = 1
  bdv.setBigUint64(16, 57n, false); // activeMatchId = 57
  tb[24] = 25; // currentFixtureIdx = 25 (Match 26/31)
  tb[25] = 4; // Quarter-Final
  tb[26] = 1; // hasQueuedCustom = true
  tb[27] = 8; // lastChampionTeam (BRA)
  tb[28] = 16; // lastRunnerUpTeam (GER)
  tb[29] = 1; // champCount = 1
  for (let i = 0; i < 16; i++) {
    const off = 32 + i * 12;
    tb[off] = i;
    tb[off + 1] = Math.floor(i / 4);
    tb[off + 2] = i % 4;
    tb[off + 3] = 3;
    tb[off + 9] = 9 - (i % 4) * 3;
    tb[off + 10] = (i % 4) + 1;
    tb[off + 11] = i % 4 < 2 ? 1 : 0;

    const doff = 848 + i * 10;
    const baseElo = 2000 - i * 15;
    const liveElo = i === 0 ? 1941 : baseElo + 18; // Team 0 slumped -59 ELO
    bdv.setUint16(doff, liveElo, false);
    bdv.setUint16(doff + 2, baseElo, false);
    bdv.setUint16(doff + 4, i === 0 ? 9580 : 10320, false); // Form 95.8% vs 103.2%
    bdv.setUint16(doff + 6, i % 4 < 2 ? (i === 1 ? 2450 : 1078) : 0, false); // 8 QF survivors
    tb[doff + 8] = i === 0 ? 9 : 2;
    tb[doff + 9] = i === 0 ? 1 : 0;
  }
  for (let f = 0; f < 31; f++) {
    const off = 224 + f * 16;
    tb[off] = f;
    tb[off + 1] = f < 24 ? 1 : f < 28 ? 4 : f < 30 ? 5 : 7;
    tb[off + 2] = f < 25 ? 2 : f === 25 ? 1 : 0;
    tb[off + 4] = (f * 2) % 16;
    tb[off + 5] = (f * 2 + 1) % 16;
    tb[off + 6] = f % 16;
  }
  bdv.setUint32(720, 1, false); // Champ history[0].seasonId = 1
  bdv.setUint32(724, 31, false); // finalMatchId = 31
  tb[728] = 8; // championTeam
  tb[729] = 16; // runnerUpTeam
  tb[732] = 3;
  tb[733] = 2;

  const decTourn = decodeTournamentStateHex(bytesToHex(abiTourn));
  assert.equal(decTourn.seasonId, 2);
  assert.equal(decTourn.completedSeasons, 1);
  assert.equal(decTourn.activeMatchId, 57);
  assert.equal(decTourn.currentMatchNumber, 26);
  assert.equal(decTourn.currentStageLabel, 'Quarter-Final');
  assert.equal(decTourn.hasQueuedCustom, true);
  assert.equal(decTourn.quarterFinals.length, 4);
  assert.equal(decTourn.semiFinals.length, 2);
  assert.equal(decTourn.finalMatch.stageLabel, 'World Cup Final');
  assert.equal(decTourn.champions.length, 1);
  assert.equal(decTourn.champions[0].championTeam, 8);
  assert.equal(decTourn.teams[0].eloDelta, -59);
  assert.equal(decTourn.teams[0].formPct, 95.8);
  assert.equal(decTourn.teams[0].suspendedCount, 1);
  assert.equal(decTourn.championLeaderboard[0].teamId, 1);
  assert.equal(decTourn.championLeaderboard[0].championProbBps, 2450);

  // Verify 32-byte non-monetary MatchForecastTally decoder
  const abiTally = new Uint8Array(64 + 32);
  const tldv = new DataView(abiTally.buffer);
  tldv.setUint32(28, 32, false);
  tldv.setUint32(60, 32, false);
  tldv.setUint32(64 + 0, 12, false); // homePicks
  tldv.setUint32(64 + 4, 5, false); // drawPicks
  tldv.setUint32(64 + 8, 3, false); // awayPicks
  abiTally[64 + 12] = 1; // myPick = Home
  abiTally[64 + 13] = 1; // myEvalState = Accurate
  tldv.setUint16(64 + 14, 5420, false);
  tldv.setUint32(64 + 16, 4, false); // evaluatedCount
  tldv.setUint32(64 + 20, 3, false); // correctCalls
  tldv.setUint32(64 + 24, 3420, false); // brierSkillSum
  const decTally = decodeMatchForecastTallyHex(bytesToHex(abiTally));
  assert.equal(decTally.totalPicks, 20);
  assert.equal(decTally.homeConsensusPct, 60);
  assert.equal(decTally.accuracyRatePct, '75%');
  assert.equal(decTally.meanBrierSkill, '0.855');

  // Verify 576-byte getNationDynamics() decoder
  assert.ok(LexiWorldCupAbi.getNationDynamics().startsWith('0x'));
  const abiDyn = new Uint8Array(64 + 576);
  const ddv = new DataView(abiDyn.buffer);
  ddv.setUint32(28, 32, false);
  ddv.setUint32(60, 576, false);
  ddv.setUint16(64 + 8 * 12, 1986, false);
  ddv.setUint16(64 + 8 * 12 + 2, 2045, false);
  ddv.setUint16(64 + 8 * 12 + 4, 9580, false);
  ddv.setUint32(64 + 8 * 12 + 8, (1 << 2) >>> 0, false);
  const dynRows = decodeNationDynamicsHex(bytesToHex(abiDyn));
  assert.equal(dynRows.length, 48);
  assert.equal(dynRows[8].eloDelta, -59);
  assert.equal(dynRows[8].formPct, 95.8);
  assert.equal(dynRows[8].suspendedCount, 1);
}

// 25. WeatherShield Parametric Insurance, Natural Disasters & Regime-Prior Cat-Bond SDK Helpers
{
  const {
    WEATHER_ORACLE_CODE_HASH,
    WEATHER_INSURANCE_CODE_HASH,
    WEATHER_QMODEL_WEIGHTS_HASH,
    WEATHER_CLIMATE_REGIMES,
    WEATHER_TECTONIC_PROVINCES,
    WEATHER_PERIL_DOMAINS,
    WEATHER_REGIME_SOURCES,
    WEATHER_MARKOV_STATES,
    WEATHER_METRICS,
    WEATHER_PAYOUT_MODES,
    WEATHER_DIRECTIONS,
    METEOROLOGICAL_AGENCIES,
    SEISMOLOGICAL_AGENCIES,
    GLOFAS_FLOOD_AGENCIES,
    MARINE_SURGE_AGENCIES,
    getAgenciesForMetric,
    WEATHER_STATION_PRESETS,
    WeatherOracleAbi,
    WeatherInsuranceAbi,
    computeParametricPayoutBps,
    evaluateMarkovTrajectoryModel,
    decodeActuarialPricingHex,
    decodeRegimePriorHex,
    packWeatherCoords,
    unpackWeatherCoords,
    packSynopTelemetry,
    unpackSynopTelemetry,
    unpackSynopCellsForMetric,
    formatWeatherMetricValue,
    formatPolicyRateAndMultiple,
  } = await import('../src/index.js');

  assert.equal(WEATHER_ORACLE_CODE_HASH, '0x0ad38094b285a8910c5d9cae87a5130a81e3effc10bbf04051d0dd568edf97a6');
  assert.equal(WEATHER_INSURANCE_CODE_HASH.length, 66);
  assert.equal(WEATHER_QMODEL_WEIGHTS_HASH, '0x3414277f2fe05ab40a35fd4b99f191e2cf9af031cb2d43a4cc80006a97b2fc3b');
  assert.equal(Object.keys(WEATHER_CLIMATE_REGIMES).length, 8);
  assert.equal(Object.keys(WEATHER_TECTONIC_PROVINCES).length, 8);
  assert.equal(Object.keys(WEATHER_PERIL_DOMAINS).length, 5);
  assert.equal(Object.keys(WEATHER_REGIME_SOURCES).length, 4);
  assert.equal(Object.keys(WEATHER_METRICS).length, 10);
  assert.equal(METEOROLOGICAL_AGENCIES.length, 5);
  assert.equal(SEISMOLOGICAL_AGENCIES.length, 5);
  assert.equal(GLOFAS_FLOOD_AGENCIES.length, 5);
  assert.equal(MARINE_SURGE_AGENCIES.length, 5);
  assert.equal(getAgenciesForMetric(7)[0].code, 'USGS-COMCAT');
  assert.equal(getAgenciesForMetric(8)[0].code, 'GLOFAS-CTRL');
  assert.equal(getAgenciesForMetric(10)[0].code, 'ECMWF-WAM');
  assert.ok(WEATHER_STATION_PRESETS.length >= 8);

  // Binary Cliff GTE: >= 25.00 mm (2500 x100)
  assert.equal(
    computeParametricPayoutBps(2499, WEATHER_DIRECTIONS.GTE_UPPER, WEATHER_PAYOUT_MODES.BINARY_CLIFF, 2500, 2500),
    0
  );
  assert.equal(
    computeParametricPayoutBps(2500, WEATHER_DIRECTIONS.GTE_UPPER, WEATHER_PAYOUT_MODES.BINARY_CLIFF, 2500, 2500),
    10_000
  );

  // Linear Ramp GTE: 25.00 mm (2500) -> 90.00 mm (9000), observed 60.75 mm (6075) => 55.00% (5500 bps)
  assert.equal(
    computeParametricPayoutBps(6075, WEATHER_DIRECTIONS.GTE_UPPER, WEATHER_PAYOUT_MODES.LINEAR_RAMP, 2500, 9000),
    5_500
  );
  // Linear Ramp LTE (Drought / Wind Drought): attach 20.00 mm (2000) -> exhaust 5.00 mm (500), observed 12.50 mm (1250) => 50.00% (5000 bps)
  assert.equal(
    computeParametricPayoutBps(1250, WEATHER_DIRECTIONS.LTE_LOWER, WEATHER_PAYOUT_MODES.LINEAR_RAMP, 2000, 500),
    5_000
  );

  // Coordinate & WMO 4-sensor synoptic telemetry round-trip packing
  const packedGeo = packWeatherCoords(1.3644, 103.9915);
  const unpGeo = unpackWeatherCoords(packedGeo);
  assert.ok(Math.abs(unpGeo.lat - 1.3644) < 0.001);
  assert.ok(Math.abs(unpGeo.lon - 103.9915) < 0.001);

  const packedSyn = packSynopTelemetry({
    tempC: 29.4,
    precipMm: 42.8,
    windGustKmh: 58.2,
    pressureHpa: 1006.4,
  });
  const unpSyn = unpackSynopTelemetry(packedSyn);
  assert.equal(unpSyn.hasTelemetry, true);
  assert.ok(Math.abs(unpSyn.tempC - 29.4) < 0.15);
  assert.ok(Math.abs(unpSyn.precipMm - 42.8) < 0.15);
  assert.ok(Math.abs(unpSyn.windGustKmh - 58.2) < 0.15);
  assert.ok(Math.abs(unpSyn.pressureHpa - 1006.4) < 0.15);

  const seismicSynop = (5n << 48n) | (540n << 32n) | (145n << 16n) | 72n;
  const eqCells = unpackSynopCellsForMetric(seismicSynop, 7);
  assert.equal(eqCells[0].value, '5 quakes');
  assert.equal(eqCells[1].value, 'M 5.40');

  assert.equal(formatWeatherMetricValue(6080, 1), '60.8 mm');
  assert.equal(formatWeatherMetricValue(645, 7), 'M 6.45');
  assert.equal(formatWeatherMetricValue(1461300, 8), '14,613 m³/s');
  const q20 = formatPolicyRateAndMultiple(2000);
  assert.equal(q20.premiumRatePct, '20.00%');
  assert.equal(q20.grossMultipleStr, '5.00x');

  // 5-State Non-Homogeneous Markov Regime-Trajectory Model (Quiescent vs Intensifying)
  assert.equal(Object.keys(WEATHER_MARKOV_STATES).length, 5);
  const mkvFlat = evaluateMarkovTrajectoryModel(
    { metricKind: 1, direction: 1, payoutMode: 2, attachValX100: 5000, exhaustValX100: 10000 },
    {
      metricKind: 1,
      direction: 1,
      payoutMode: 2,
      attachValX100: 5000,
      exhaustValX100: 10000,
      medianLiveMetricX100: 2800,
      history: [
        { block: 10, metricValX100: 2800, hazardBps: 400 },
        { block: 20, metricValX100: 2790, hazardBps: 400 },
        { block: 30, metricValX100: 2810, hazardBps: 400 },
        { block: 40, metricValX100: 2800, hazardBps: 400 },
      ],
    },
    { ensembleSpreadX100: 180, synopAmpBps: 10000, remHorizonBps: 6000, lockedFloorBps: 0 }
  );
  const mkvSurge = evaluateMarkovTrajectoryModel(
    { metricKind: 1, direction: 1, payoutMode: 2, attachValX100: 5000, exhaustValX100: 10000 },
    {
      metricKind: 1,
      direction: 1,
      payoutMode: 2,
      attachValX100: 5000,
      exhaustValX100: 10000,
      medianLiveMetricX100: 2800,
      history: [
        { block: 10, metricValX100: 800, hazardBps: 200 },
        { block: 20, metricValX100: 1300, hazardBps: 350 },
        { block: 30, metricValX100: 2000, hazardBps: 700 },
        { block: 40, metricValX100: 2800, hazardBps: 1200 },
      ],
    },
    { ensembleSpreadX100: 350, synopAmpBps: 13200, remHorizonBps: 6000, lockedFloorBps: 0 }
  );
  assert.equal(mkvFlat.currentState, 0); // S0 Quiescent
  assert.equal(mkvSurge.currentState, 2); // S2 Intensifying
  assert.ok(mkvSurge.velocityBps > 900);
  assert.ok(mkvSurge.accelBps > 0);
  assert.ok(mkvSurge.markovWangBps > mkvFlat.markovWangBps * 2);
  assert.equal(mkvSurge.horizonProbsBps.reduce((a, b) => a + b, 0), 10_000);
  assert.ok(mkvSurge.projectedTrajectory.length >= 2);

  const pid = '0x' + 'bb'.repeat(32);
  const orc = '0x' + '22'.repeat(20);
  assert.ok(WeatherOracleAbi.submitPhysicalTelemetry(pid, 1200, 3450, packedSyn, 333, pid).startsWith('0x'));
  assert.ok(WeatherOracleAbi.authorizeRegimeProvider(orc, 2).startsWith('0x'));
  assert.ok(
    WeatherOracleAbi.submitRegimePrior({
      perilId: pid,
      muDeltaX100: 12000,
      sigmaScaleBps: 12500,
      tailLambdaBonusBps: 800,
      validUntilBlock: 500000,
      sourceKind: 1,
      attestationHash: pid,
    }).startsWith('0x')
  );
  assert.ok(WeatherOracleAbi.getRegimePrior(pid).startsWith('0x'));
  assert.ok(WeatherOracleAbi.getLiveActuarialPricing(pid).startsWith('0x'));
  assert.ok(WeatherOracleAbi.qmodelWeightsHash().startsWith('0x'));
  assert.ok(WeatherOracleAbi.submitStationTelemetry(pid, 2840, packedSyn, 2200, pid).startsWith('0x'));
  assert.ok(WeatherOracleAbi.submitFinalMeasurement(pid, 6075, pid).startsWith('0x'));
  assert.ok(WeatherInsuranceAbi.listPolicyMarket(pid, orc).startsWith('0x'));
  assert.ok(WeatherInsuranceAbi.buyPolicyCoverage(pid, 2000, 100).startsWith('0x'));
  assert.ok(WeatherInsuranceAbi.underwritePolicy(pid, 2000, 100).startsWith('0x'));
  assert.ok(WeatherInsuranceAbi.buyReinsurance(pid, 2500, 50).startsWith('0x'));
  assert.ok(WeatherInsuranceAbi.assignPolicy(pid, 2500, 50).startsWith('0x'));
  assert.ok(WeatherInsuranceAbi.buySecondaryPolicy(pid, 3200, 75).startsWith('0x'));
  assert.ok(WeatherInsuranceAbi.underwriteReinsurance(pid, 3200, 75).startsWith('0x'));

  // Decode 128-byte v2.0 ActuarialPricingOutput wire payload (Earthquake Cat Bond + External Regime Prior hook)
  const apBuf = new Uint8Array(128);
  const dv = new DataView(apBuf.buffer);
  apBuf[0] = 1; // exists
  apBuf[1] = 0; // JP_SAGAMI_MEGATHRUST
  dv.setUint16(2, 245, false); // doy
  dv.setUint16(4, 7500, false); // remHorizonBps = 75.00%
  apBuf[6] = 7; // SEISMIC_MAG_MW
  apBuf[7] = 1; // ACTIVE
  dv.setBigUint64(8, 1420n, false); // pureLossBps = 14.20%
  dv.setBigUint64(16, 2290n, false); // wangTechnicalBps = 22.90%
  dv.setBigUint64(24, 0n, false); // lockedFloorBps
  dv.setBigInt64(32, 540n, false); // climPriorMeanX100 = M 5.40
  dv.setBigUint64(40, 45n, false); // climPriorSigX100
  dv.setBigInt64(48, 520n, false); // nwpMedianRemX100 = M 5.20
  dv.setBigUint64(56, 12n, false); // ensembleSpreadX100
  dv.setBigUint64(64, 52n, false); // effectiveSigmaX100
  dv.setBigUint64(72, 16500n, false); // synopAmpBps = 1.65x ETAS
  dv.setBigInt64(80, 0n, false); // realizedMedianX100
  dv.setBigUint64(88, 9n, false); // telemetrySeq
  apBuf[96] = 2; // LICENSED_ENSEMBLE
  apBuf[97] = 2; // SEISMIC_FAULT domain
  dv.setUint16(98, 12000, false); // regimeSigmaScaleBps = 1.20x
  dv.setUint16(100, 900, false); // regimeTailBonusBps
  dv.setUint16(102, 180, false); // windowDays = 180d Cat Bond
  dv.setBigInt64(104, 25n, false); // +0.25 Mw shift
  dv.setBigUint64(112, 950000n, false);
  dv.setBigUint64(120, 2840n, false); // annualExceedanceBps = 28.40%
  const decAp = decodeActuarialPricingHex(bytesToHex(apBuf));
  assert.equal(decAp.regimeSpec.code, 'JP_SAGAMI_MEGATHRUST');
  assert.equal(decAp.domainSpec.code, 'SEISMIC_FAULT');
  assert.equal(decAp.regimeSourceSpec.code, 'LICENSED_ENSEMBLE');
  assert.equal(decAp.pureLossBps, 1420);
  assert.equal(decAp.wangTechnicalBps, 2290);
  assert.equal(decAp.windowDays, 180);
  assert.equal(decAp.annualExceedanceBps, 2840);

  const rpBuf = new Uint8Array(96);
  rpBuf[0] = 1; // ECMWF_SEAS5
  new DataView(rpBuf.buffer).setUint32(28, 11800, false);
  const decRp = decodeRegimePriorHex(bytesToHex(rpBuf));
  assert.equal(decRp.active, true);
  assert.equal(decRp.sourceSpec.code, 'ECMWF_SEAS5');
  assert.equal(decRp.sigmaScaleBps, 11800);
}

// 26. PaperUSD (`PUSD`) Ecosystem Fiat Normalization
{
  assert.equal(PAPER_FIAT_SYMBOL, 'PUSD');
  for (const leg of ['SGD-FIAT', 'SGD-CASH', 'USD-SETTLE', 'EUR-SETTLE', 'SGD-RIDE', 'USD-BET', 'USD-INS', 'pusd', '']) {
    assert.equal(normalizePaperFiatSymbol(leg), 'PUSD');
  }
  assert.equal(normalizePaperFiatSymbol('NVDAX-EQ'), 'NVDAX-EQ');
  assert.equal(normalizePaperFiatSymbol('GSX-GOLD'), 'GSX-GOLD');
}

// 27. Wallet Fiat (`PUSD`) Tx History Filtering & Cross-Market / Cross-Match Domain Lifecycle Blotter Codecs
{
  const {
    USE_CASE_DEFS,
    renderTxHistoryByUseCaseHtml,
  } = await import('../src/ui/identity-tx-history.js');
  const {
    DOMAIN_LIFECYCLE_STAGES,
    DOMAIN_LIFECYCLE_TOPICS,
    decodeDexOrderPlacedLog,
    decodeDexOrderFilledLog,
    decodeDexOrderCancelledLog,
    decodeWorldCupPoolPlacedLog,
    decodeWorldCupPoolSettledLog,
    decodeBetExchangeOrderPlacedLog,
    decodeBetExchangeOrderCancelledLog,
    decodeBetExchangePayoutLog,
    decodeWeatherIndemnityLog,
    renderDomainLifecycleBlotterHtml,
  } = await import('../src/domain-history.js');

  // Verify Wallet Popup `fiatOnly = true` hides 0-PUSD non-fiat calls by default and surfaces Blotter links
  const mockFiatItem = {
    txHash: '0x' + '11'.repeat(32),
    appKey: 'dex',
    useCase: USE_CASE_DEFS.dex,
    sublabel: 'NVDAX-EQ / PUSD',
    actionTitle: 'Placed Resting Limit Bid',
    blockNumber: 400,
    txIndex: 0,
    statusOk: true,
    pending: false,
    netPusdUnits: -51_500_000, // -5,150.00 PUSD
    shareBadges: [],
    isCounterpartySettlement: false,
  };
  const mockZeroFiatItem = {
    txHash: '0x' + '22'.repeat(32),
    appKey: 'identity-faucet',
    useCase: USE_CASE_DEFS['identity-faucet'],
    sublabel: 'Subnet 1 IdentityRegistry',
    actionTitle: 'Sealed Identity in Subnet 1 IdentityRegistry',
    blockNumber: 398,
    txIndex: 0,
    statusOk: true,
    pending: false,
    netPusdUnits: 0,
    shareBadges: [{ positive: true, text: '+100 NVDAX-EQ' }],
    isCounterpartySettlement: false,
  };
  const mockSummary = {
    items: [mockFiatItem, mockZeroFiatItem],
    groups: [
      {
        appKey: 'dex',
        useCase: USE_CASE_DEFS.dex,
        items: [mockFiatItem],
        inflowUnits: 0,
        outflowUnits: 51_500_000,
        netUnits: -51_500_000,
        latestBlock: 400,
      },
      {
        appKey: 'identity-faucet',
        useCase: USE_CASE_DEFS['identity-faucet'],
        items: [mockZeroFiatItem],
        inflowUnits: 0,
        outflowUnits: 0,
        netUnits: 0,
        latestBlock: 398,
      },
    ],
    totalCount: 2,
    fiatCount: 1,
    nonFiatCount: 1,
    totalInflowUnits: 0,
    totalOutflowUnits: 51_500_000,
  };

  const fiatHtml = renderTxHistoryByUseCaseHtml({ txSummary: mockSummary, fiatOnly: true });
  assert.ok(fiatHtml.includes('Placed Resting Limit Bid'));
  assert.ok(!fiatHtml.includes('Sealed Identity in Subnet 1 IdentityRegistry'));
  assert.ok(fiatHtml.includes('/dex.html#blotter'));
  assert.ok(fiatHtml.includes('/lexi-world-cup.html#blotter'));

  const allHtml = renderTxHistoryByUseCaseHtml({ txSummary: mockSummary, fiatOnly: false });
  assert.ok(allHtml.includes('Sealed Identity in Subnet 1 IdentityRegistry'));

  // Verify exact byte decoders for DexClob, WorldCupPaperPool, BettingExchange & WeatherInsurance
  const traderTopic = '0x000000000000000000000000e3dbf7920ca5806fbe98523513af9dbff744a100';
  const u64Topic = (n) => '0x' + BigInt(n).toString(16).padStart(64, '0');

  // DexClob OrderPlaced (32B) & OrderFilled (32B) & OrderCancelled (8B)
  const dexOrdData = new Uint8Array(32);
  dexOrdData[0] = 1; // BID
  new DataView(dexOrdData.buffer).setBigUint64(8, 105n, false); // price = 105
  new DataView(dexOrdData.buffer).setBigUint64(16, 40n, false); // qty = 40
  new DataView(dexOrdData.buffer).setBigUint64(24, 512n, false); // block = 512
  const decDexPl = decodeDexOrderPlacedLog({
    address: '0x1111111111111111111111111111111111111111',
    topics: [DOMAIN_LIFECYCLE_TOPICS.DEX_ORDER_PLACED, u64Topic(77), traderTopic],
    data: bytesToHex(dexOrdData),
    blockNumber: '0x200',
    logIndex: '0x1',
    transactionHash: '0x' + 'ab'.repeat(32),
  });
  assert.equal(decDexPl.orderId, 77);
  assert.equal(decDexPl.trader, '0xe3dbf7920ca5806fbe98523513af9dbff744a100');
  assert.equal(decDexPl.side, 1);
  assert.equal(decDexPl.price, 105);
  assert.equal(decDexPl.origQty, 40);

  const dexFillData = new Uint8Array(32);
  dexFillData[0] = 1;
  new DataView(dexFillData.buffer).setBigUint64(8, 102n, false); // clearingPrice = 102
  new DataView(dexFillData.buffer).setBigUint64(16, 25n, false); // fillQty = 25
  new DataView(dexFillData.buffer).setBigUint64(24, 15n, false); // remAfter = 15
  const decDexFl = decodeDexOrderFilledLog({
    address: '0x1111111111111111111111111111111111111111',
    topics: [DOMAIN_LIFECYCLE_TOPICS.DEX_ORDER_FILLED, u64Topic(77), traderTopic],
    data: bytesToHex(dexFillData),
    blockNumber: '0x201',
    logIndex: '0x2',
    transactionHash: '0x' + 'cd'.repeat(32),
  });
  assert.equal(decDexFl.clearingPrice, 102);
  assert.equal(decDexFl.fillQty, 25);
  assert.equal(decDexFl.remAfter, 15);

  const dexCnData = new Uint8Array(8);
  new DataView(dexCnData.buffer).setBigUint64(0, 15n, false);
  const decDexCn = decodeDexOrderCancelledLog({
    address: '0x1111111111111111111111111111111111111111',
    topics: [DOMAIN_LIFECYCLE_TOPICS.DEX_ORDER_CANCELLED, u64Topic(77), traderTopic],
    data: bytesToHex(dexCnData),
    blockNumber: '0x202',
    logIndex: '0x0',
    transactionHash: '0x' + 'ef'.repeat(32),
  });
  assert.equal(decDexCn.refundQty, 15);

  // WorldCupPaperPool PaperAllocationPlaced (40B) & PaperAllocationSettled (24B)
  const wcPlData = new Uint8Array(40);
  const wcDv = new DataView(wcPlData.buffer);
  wcDv.setBigUint64(0, 14n, false); // matchId = 14
  wcPlData[15] = 1; // HOME_WIN_90
  wcDv.setBigUint64(16, 4000n, false); // 40.00%
  wcDv.setBigUint64(24, 1_000_000n, false); // 100.00 PUSD
  wcDv.setBigUint64(32, 2_500_000n, false); // 250.00 PUSD
  const decWcPl = decodeWorldCupPoolPlacedLog({
    address: '0x2222222222222222222222222222222222222222',
    topics: [DOMAIN_LIFECYCLE_TOPICS.WC_POOL_ALLOC_PLACED, u64Topic(9), traderTopic],
    data: bytesToHex(wcPlData),
    blockNumber: '0x210',
    logIndex: '0x0',
    transactionHash: '0x' + '33'.repeat(32),
  });
  assert.equal(decWcPl.ticketId, 9);
  assert.equal(decWcPl.matchId, 14);
  assert.equal(decWcPl.marketCode, 1);
  assert.equal(decWcPl.amountUnits, 1_000_000);
  assert.equal(decWcPl.projectedPayoutUnits, 2_500_000);

  const wcStData = new Uint8Array(24);
  new DataView(wcStData.buffer).setBigUint64(0, 14n, false);
  wcStData[15] = 4; // CASHED_OUT
  new DataView(wcStData.buffer).setBigUint64(16, 1_350_000n, false);
  const decWcSt = decodeWorldCupPoolSettledLog({
    address: '0x2222222222222222222222222222222222222222',
    topics: [DOMAIN_LIFECYCLE_TOPICS.WC_POOL_ALLOC_SETTLED, u64Topic(9), traderTopic],
    data: bytesToHex(wcStData),
    blockNumber: '0x215',
    logIndex: '0x1',
    transactionHash: '0x' + '44'.repeat(32),
  });
  assert.equal(decWcSt.status, 4);
  assert.equal(decWcSt.payoutUnits, 1_350_000);

  // BettingExchange OrderPlaced (40B), OrderCancelled (16B), Payout (16B) & Weather Indemnity (16B)
  const evId = '0x' + '77'.repeat(32);
  const bxOrdData = new Uint8Array(40);
  bxOrdData[0] = 2; // Counter NO Ask
  const bxDv = new DataView(bxOrdData.buffer);
  bxDv.setBigUint64(8, 4000n, false);
  bxDv.setBigUint64(16, 50n, false);
  bxDv.setBigUint64(24, 0n, false);
  bxDv.setBigUint64(32, 300_000n, false);
  const decBxOrd = decodeBetExchangeOrderPlacedLog({
    address: '0x3333333333333333333333333333333333333333',
    topics: [DOMAIN_LIFECYCLE_TOPICS.BX_ORDER_PLACED, evId, u64Topic(12), traderTopic],
    data: bytesToHex(bxOrdData),
    blockNumber: '0x220',
    logIndex: '0x0',
    transactionHash: '0x' + '55'.repeat(32),
  });
  assert.equal(decBxOrd.orderId, 12);
  assert.equal(decBxOrd.side, 2);
  assert.equal(decBxOrd.origLots, 50);
  assert.equal(decBxOrd.escrowedUnits, 300_000);

  const bxCnData = new Uint8Array(16);
  new DataView(bxCnData.buffer).setBigUint64(0, 50n, false);
  new DataView(bxCnData.buffer).setBigUint64(8, 300_000n, false);
  const decBxCn = decodeBetExchangeOrderCancelledLog({
    address: '0x3333333333333333333333333333333333333333',
    topics: [DOMAIN_LIFECYCLE_TOPICS.BX_ORDER_CANCELLED, evId, u64Topic(12), traderTopic],
    data: bytesToHex(bxCnData),
    blockNumber: '0x221',
    logIndex: '0x0',
    transactionHash: '0x' + '66'.repeat(32),
  });
  assert.equal(decBxCn.refundLots, 50);
  assert.equal(decBxCn.refundFiatUnits, 300_000);

  const bxPayData = new Uint8Array(16);
  bxPayData[0] = 1; // YES
  new DataView(bxPayData.buffer).setBigUint64(8, 500_000n, false);
  const decBxPay = decodeBetExchangePayoutLog({
    address: '0x3333333333333333333333333333333333333333',
    topics: [DOMAIN_LIFECYCLE_TOPICS.BX_PAYOUT_CLAIMED, evId, traderTopic],
    data: bytesToHex(bxPayData),
    blockNumber: '0x222',
    logIndex: '0x0',
    transactionHash: '0x' + '77'.repeat(32),
  });
  assert.equal(decBxPay.finalOutcome, 1);
  assert.equal(decBxPay.payoutUnits, 500_000);

  const wxIndData = new Uint8Array(16);
  new DataView(wxIndData.buffer).setBigUint64(0, 7500n, false);
  new DataView(wxIndData.buffer).setBigUint64(8, 1_875_000n, false);
  const decWxInd = decodeWeatherIndemnityLog({
    address: '0x4444444444444444444444444444444444444444',
    topics: [DOMAIN_LIFECYCLE_TOPICS.WX_INDEMNITY_PAID, evId, traderTopic],
    data: bytesToHex(wxIndData),
    blockNumber: '0x223',
    logIndex: '0x0',
    transactionHash: '0x' + '88'.repeat(32),
  });
  assert.equal(decWxInd.settledPayoutBps, 7500);
  assert.equal(decWxInd.payoutUnits, 1_875_000);

  // Verify shared institutional blotter HTML rendering & stage filtering
  const renderedBlotter = renderDomainLifecycleBlotterHtml({
    blotter: {
      items: [
        {
          id: '1',
          stage: DOMAIN_LIFECYCLE_STAGES.ORDER,
          scopeKey: 'dex:1',
          scopeLabel: 'NVDAX-EQ / PUSD',
          scopeShortLabel: 'NVDAX-EQ',
          title: 'Order #1 • BUY NVDAX-EQ',
          subtitle: 'Resting',
          qtyText: '50 NVDAX-EQ',
          priceText: '104 PUSD',
          pusdDeltaText: '-5,200 PUSD Escrow',
          statusBadge: 'RESTING',
          statusTone: 'cyan',
          blockNumber: 500,
          txHash: '0x' + '99'.repeat(32),
          actions: [{ label: '✕ Cancel', tone: 'rose', attrs: { 'data-blotter-cancel-oid': '1' } }],
        },
        {
          id: '2',
          stage: DOMAIN_LIFECYCLE_STAGES.FULFILMENT,
          scopeKey: 'dex:2',
          scopeLabel: 'BRENT-OIL / PUSD',
          scopeShortLabel: 'BRENT-OIL',
          title: 'Order #4 Fulfilled • Bought BRENT-OIL',
          subtitle: 'Uniform P* = 82 PUSD',
          qtyText: '+20 BRENT-OIL',
          priceText: 'P* 82 PUSD',
          pusdDeltaText: 'Settled 1,640 PUSD',
          statusBadge: 'FILLED @ P*',
          statusTone: 'emerald',
          blockNumber: 502,
          txHash: '0x' + 'aa'.repeat(32),
          actions: [],
        },
      ],
      scopes: [
        { key: 'dex:2', label: 'BRENT-OIL', count: 1 },
        { key: 'dex:1', label: 'NVDAX-EQ', count: 1 },
      ],
      lowestScannedBlock: 1,
    },
    myIdentityAddr: '0xe3dbf7920ca5806fbe98523513af9dbff744a100',
    selectedStage: 'fulfilment',
  });
  assert.ok(renderedBlotter.includes('Order #4 Fulfilled'));
  assert.ok(!renderedBlotter.includes('Order #1 • BUY NVDAX-EQ'));
  // When `slx_getIdentityLogs` indexes from Genesis Block #1 (`lowestScannedBlock === 1`), no older-blocks pager is needed:
  assert.ok(!renderedBlotter.includes('data-blotter-scan-older'));
}

// 28. Past World Cups Event-Log Archive & Full Knockout Bracket Reconstruction (including interleaved Exhibition + Penalty Shootout)
{
  const {
    LEXI_WORLD_CUP_TOPICS,
    decodeMatchStartedLog,
    decodeMatchFinalizedLog,
    decodeWorldCupCompletedLog,
    reconstructPastWorldCupsFromLogs,
  } = await import('../src/lexi-world-cup.js');

  const mkStartLog = (matchId, home, away, venueId, blk) => {
    const b = new Uint8Array(64);
    const dv = new DataView(b.buffer);
    dv.setBigUint64(0, BigInt(matchId), false);
    dv.setBigUint64(8, BigInt(home), false);
    dv.setBigUint64(16, BigInt(away), false);
    dv.setBigUint64(24, BigInt(venueId), false);
    b.fill(0xab, 32, 64);
    return {
      address: '0x16def07bcfe2d67805cd050ebf4c7147629ed2e5',
      topics: [LEXI_WORLD_CUP_TOPICS.MatchStarted],
      data: bytesToHex(b),
      blockNumber: `0x${blk.toString(16)}`,
      logIndex: '0x0',
      transactionHash: `0x${String(matchId).padStart(64, '0')}`,
    };
  };

  const mkFinLog = (matchId, home, away, sh, sa, ph, pa, blk) => {
    const b = new Uint8Array(88);
    const dv = new DataView(b.buffer);
    dv.setBigUint64(0, BigInt(matchId), false);
    dv.setBigUint64(8, BigInt(home), false);
    dv.setBigUint64(16, BigInt(away), false);
    dv.setBigUint64(24, BigInt(sh), false);
    dv.setBigUint64(32, BigInt(sa), false);
    dv.setBigUint64(40, BigInt(ph), false);
    dv.setBigUint64(48, BigInt(pa), false);
    b.fill(0xcd, 56, 88);
    return {
      address: '0x16def07bcfe2d67805cd050ebf4c7147629ed2e5',
      topics: [LEXI_WORLD_CUP_TOPICS.MatchFinalized],
      data: bytesToHex(b),
      blockNumber: `0x${blk.toString(16)}`,
      logIndex: '0x1',
      transactionHash: `0x${String(1000 + matchId).padStart(64, '0')}`,
    };
  };

  const mkWcDoneLog = (seasonId, champ, runnerUp, finalMid, blk) => {
    const b = new Uint8Array(64);
    const dv = new DataView(b.buffer);
    dv.setBigUint64(0, BigInt(seasonId), false);
    dv.setBigUint64(8, BigInt(champ), false);
    dv.setBigUint64(16, BigInt(runnerUp), false);
    dv.setBigUint64(24, BigInt(finalMid), false);
    b.fill(0xef, 32, 64);
    return {
      address: '0x16def07bcfe2d67805cd050ebf4c7147629ed2e5',
      topics: [LEXI_WORLD_CUP_TOPICS.WorldCupCompleted],
      data: bytesToHex(b),
      blockNumber: `0x${blk.toString(16)}`,
      logIndex: '0x2',
      transactionHash: `0x${String(9000 + seasonId).padStart(64, '0')}`,
    };
  };

  const logs = [];
  const mdPairs = [
    [[0, 1], [2, 3]],
    [[0, 2], [1, 3]],
    [[3, 0], [1, 2]],
  ];
  let mid = 1;
  let gIdx = 0;
  for (let md = 0; md < 3; md++) {
    for (let g = 0; g < 4; g++) {
      for (let p = 0; p < 2; p++) {
        const [sh, sa] = mdPairs[md][p];
        const hTeam = g * 4 + sh;
        const aTeam = g * 4 + sa;
        const venueId = (gIdx + 1 * 3) % 16;
        // Lower team index wins 2-0 so pot 0 = Rank 1, pot 1 = Rank 2 in each group
        const scH = hTeam < aTeam ? 2 : 0;
        const scA = hTeam < aTeam ? 0 : 2;
        logs.push(mkStartLog(mid, hTeam, aTeam, venueId, 100 + mid * 10));
        logs.push(mkFinLog(mid, hTeam, aTeam, scH, scA, 0, 0, 105 + mid * 10));
        mid++;
        gIdx++;
      }
    }
  }

  // Insert an interleaved mid-season Exhibition match (`mid = 25`, non-tournament!)
  logs.push(mkStartLog(mid, 40, 41, 2, 360));
  logs.push(mkFinLog(mid, 40, 41, 5, 4, 0, 0, 368));
  mid++;

  // Quarter-Finals (`mid = 26..29`): QF1(0 v 5 -> 5 wins), QF2(8 v 13 -> 8 wins), QF3(4 v 1 -> 4 wins), QF4(12 v 9 -> 12 wins 5-4p!)
  const koSpec = [
    [0, 5, 6, 1, 3, 0, 0],   // QF1: 5 beats 0
    [8, 13, 14, 2, 0, 0, 0], // QF2: 8 beats 13
    [4, 1, 8, 2, 1, 0, 0],   // QF3: 4 beats 1
    [12, 9, 15, 1, 1, 5, 4], // QF4: 12 beats 9 on penalties (5-4p)
    [5, 8, 7, 3, 0, 0, 0],   // SF1: 5 beats 8
    [4, 12, 9, 1, 0, 0, 0],  // SF2: 4 beats 12
    [5, 4, 5, 0, 4, 0, 0],   // Final: 4 beats 5 (0-4!)
  ];
  for (const [h, a, v, sh, sa, ph, pa] of koSpec) {
    logs.push(mkStartLog(mid, h, a, v, 400 + mid * 10));
    logs.push(mkFinLog(mid, h, a, sh, sa, ph, pa, 405 + mid * 10));
    mid++;
  }
  const finalMatchId = mid - 1; // 32
  logs.push(mkWcDoneLog(1, 4, 5, finalMatchId, 405 + finalMatchId * 10));

  assert.equal(decodeMatchStartedLog(logs[0]).venueId, 3);
  assert.equal(decodeMatchFinalizedLog(logs[logs.length - 2]).scoreAway, 4);
  assert.equal(decodeWorldCupCompletedLog(logs[logs.length - 1]).championTeam, 4);

  const archive = reconstructPastWorldCupsFromLogs(logs);
  assert.equal(archive.length, 1);
  const s1 = archive[0];
  assert.equal(s1.seasonId, 1);
  assert.equal(s1.championTeam, 4);
  assert.equal(s1.runnerUpTeam, 5);
  assert.equal(s1.semiLoser1, 8);
  assert.equal(s1.semiLoser2, 12);
  assert.equal(s1.totalMatches, 31); // Interleaved exhibition match #25 cleanly excluded!
  assert.equal(s1.shootoutCount, 1);
  assert.equal(s1.quarterFinals[3].pensHome, 5);
  assert.equal(s1.quarterFinals[3].pensAway, 4);
  assert.equal(s1.finalMatch.matchId, 32);
  assert.equal(s1.finalScoreHome, 0);
  assert.equal(s1.finalScoreAway, 4);
  assert.equal(s1.teams.length, 16);
  assert.equal(s1.championPath.length, 3);
}

// 29. v3.0 Generational Squad Roster, Scouting Fog-of-War, Cohort Event Logs & Shock-Guarded CLOB Flags
{
  const {
    LEXI_WORLD_CUP_TOPICS,
    LWC_MARKET_LEGS,
    decodeNationRosterHex,
    decodeSquadCohortEvolvedLog,
    computeWorldCupMarketEventId,
    BettingExchangeAbi,
    decodeTraderPortfolioHex,
  } = await import('../src/index.js');

  assert.equal(LWC_MARKET_LEGS.DRAW_90, 'DRAW_90');
  const drawEvId = computeWorldCupMarketEventId(
    '0x1111111111111111111111111111111111111111',
    12,
    LWC_MARKET_LEGS.DRAW_90
  );
  assert.equal(drawEvId.length, 66);

  // Build synthetic 868-byte v3.0 `getNationRoster` ABI payload
  const raw = new Uint8Array(868);
  const dv = new DataView(raw.buffer);
  raw[0] = 8; // Brazil
  raw[1] = 2; // Group C
  dv.setUint16(2, 2048, false);
  raw.set(utf8ToBytes('BRA'), 4);
  raw.set(utf8ToBytes('Brazil'), 8);
  raw.set(utf8ToBytes('Karlo Ancheloti'), 32);
  // Player #0: Uncapped 18-yr-old Academy Wonderkid under Scouting Fog-of-War (`77–85`, `35%` confidence)
  raw.set(utf8ToBytes('Caio Ribeiro'), 56);
  dv.setUint16(56 + 24, 1 << 11, false); // ST
  raw[56 + 26] = 16; // Poacher
  raw[56 + 27] = 81; // scouted midpoint
  raw[56 + 28] = 181;
  raw[56 + 29] = 75;
  raw[56 + 30] = 18;
  raw[56 + 31] = 0;

  dv.setUint16(632, 2045, false);
  dv.setUint16(634, 2048, false);
  dv.setUint16(636, 10120, false);
  dv.setUint32(644, 3, false); // Generation #3
  raw[648] = 31; // academy depth x10
  raw[649] = 1; // Lusophone Pyramid

  // v3 player #0 entry at offset 652
  dv.setUint32(652, 1420, false); // playerUid
  raw[652 + 4] = 77; // ovrLow
  raw[652 + 5] = 85; // ovrHigh
  raw[652 + 6] = 35; // confidence 35%
  raw[652 + 7] = (4 << 4) | 0x06; // S+ tier + Wonderkid + AcademyGrad
  dv.setUint16(652 + 8, 0, false); // 0 WC minutes
  raw[652 + 10] = 0; // caps
  raw[652 + 11] = 0; // goals

  const abiWrap = new Uint8Array(64 + raw.length);
  abiWrap[31] = 32;
  new DataView(abiWrap.buffer).setUint32(60, raw.length, false);
  abiWrap.set(raw, 64);

  const ros = decodeNationRosterHex(bytesToHex(abiWrap));
  assert.equal(ros.generationSeq, 3);
  assert.equal(ros.cultureLabel, 'Lusophone Pyramid');
  assert.equal(ros.wonderkidCount, 1);
  assert.equal(ros.academyGradCount, 1);
  assert.equal(ros.players[0].playerUid, 1420);
  assert.equal(ros.players[0].isFullyScouted, false);
  assert.equal(ros.players[0].ovrBandLabel, '77–85');
  assert.equal(ros.players[0].scoutingConfidencePct, 35);
  assert.equal(ros.players[0].potentialGrade, 'S+');

  // Verify `SquadCohortEvolved` log decoder
  const evData = new Uint8Array(40);
  const edv = new DataView(evData.buffer);
  evData[0] = 6; // graduated
  evData[1] = 6; // retired
  evData[2] = 2; // wonderkids
  evData[3] = 19; // star age
  edv.setUint16(4, 248, false); // avgAge 24.8
  edv.setUint16(6, 824, false); // avgOvr 82.4
  edv.setUint32(8, 1420, false);
  evData[12] = 83;
  evData[13] = 92;
  edv.setUint16(14, 1 << 11, false);
  evData.set(utf8ToBytes('Caio Ribeiro'), 16);

  const parsedEv = decodeSquadCohortEvolvedLog({
    topics: [
      LEXI_WORLD_CUP_TOPICS.SquadCohortEvolved,
      '0x0000000000000000000000000000000000000000000000000000000000000004',
      '0x0000000000000000000000000000000000000000000000000000000000000008',
    ],
    data: bytesToHex(evData),
    blockNumber: '0x1234',
    transactionHash: '0xabcd',
  });
  assert.equal(parsedEv.seasonId, 4);
  assert.equal(parsedEv.teamId, 8);
  assert.equal(parsedEv.graduatedCount, 6);
  assert.equal(parsedEv.wonderkidCount, 2);
  assert.equal(parsedEv.starName, 'Caio Ribeiro');
  assert.equal(parsedEv.starPotentialOvr, 92);

  // Verify `BettingExchangeAbi` keepInPlay flags & portfolio decoding
  const cdFlags = BettingExchangeAbi.placeBidWithFlags(drawEvId, 3100, 15, true);
  assert.ok(cdFlags.startsWith('0x') && cdFlags.length === 2 + 8 + 64 * 4);
  const portRaw = new Uint8Array(16 + 88);
  const pdv = new DataView(portRaw.buffer);
  pdv.setBigUint64(0, 500_000n, false);
  pdv.setUint16(8, 0, false);
  pdv.setUint16(10, 1, false);
  portRaw.set(hexToBytes(drawEvId), 16);
  pdv.setBigUint64(16 + 32, 99n, false);
  portRaw[16 + 40] = 1; // BID
  portRaw[16 + 41] = 1; // ACTIVE
  portRaw[16 + 42] = 1; // keepInPlay = true
  pdv.setBigUint64(16 + 48, 3100n, false);
  pdv.setBigUint64(16 + 56, 15n, false);
  pdv.setBigUint64(16 + 64, 15n, false);
  const portWrap = new Uint8Array(64 + portRaw.length);
  portWrap[31] = 32;
  new DataView(portWrap.buffer).setUint32(60, portRaw.length, false);
  portWrap.set(portRaw, 64);
  const decPort = decodeTraderPortfolioHex(bytesToHex(portWrap));
  assert.equal(decPort.openOrders.length, 1);
  assert.equal(decPort.openOrders[0].keepInPlay, true);
}

// 30. SuperOracle & OracleRegistry Stateless Zero-DB SDK Helpers
{
  const {
    HFS_TYPE_ORACLE_REGISTRY,
    HFS_TYPE_SUPER_ORACLE,
    SUPER_ORACLE_SCHEMAS,
    SUPER_ORACLE_CONNECTORS,
    SUPER_ORACLE_CAPABILITIES,
    OracleRegistryAbi,
    SuperOracleAbi,
    deriveSuperOracleFeedId,
    packSuperOracleFeedRules,
  } = await import('../src/index.js');

  assert.equal(HFS_TYPE_ORACLE_REGISTRY, 'ORACLE_REGISTRY');
  assert.equal(HFS_TYPE_SUPER_ORACLE, 'SUPER_ORACLE');
  assert.equal(SUPER_ORACLE_CAPABILITIES.ALL_PUBLIC, 0x1fffff);
  const packed = packSuperOracleFeedRules(
    SUPER_ORACLE_SCHEMAS.SCALAR_I64_STREAM,
    SUPER_ORACLE_CONNECTORS.FX_SPOT,
    3
  );
  assert.equal((packed >> 16n) & 0xffn, 1n);
  assert.equal((packed >> 8n) & 0xffn, 5n);
  assert.equal(packed & 0xffn, 3n);

  const fid = deriveSuperOracleFeedId('FX_SPOT', 'USD/SGD');
  assert.equal(fid.length, 66);
  assert.ok(
    OracleRegistryAbi.registerFeed({
      feedId: fid,
      connectorKind: SUPER_ORACLE_CONNECTORS.FX_SPOT,
      quorumM: 3,
      cadenceBlocks: 12,
      label: 'USD/SGD Spot FX',
      paramsJson: { base: 'USD', quote: 'SGD', decimals: 4 },
    }).startsWith('0x')
  );
  assert.ok(SuperOracleAbi.submitScalarStream(fid, 13482, 4, fid).startsWith('0x'));
}

// 31. CNSA 2.0 / FIPS 203-205 Sovereign 0x54 Accounts, ShortUUID chain_id, Hybrid ML-KEM-1024+X25519 & Cofactor Guards
{
  const {
    encodeShortUuid,
    parseChainUuid,
    deriveU53ChainId,
    SlxSovereignAccount,
    edDecode,
    IDENTITY_POINT_BYTES,
    chunkMemberWrapsForTx,
    sealRtcSignalEnvelope,
  } = await import('../src/index.js');

  // 31a. 26-char Crockford Base32 ShortUUID lossless `.toLowerCase()` round-trip & per-subnet u53 projection
  const u1 = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
  const u2 = new Uint8Array([16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1]);
  const s1 = encodeShortUuid(u1);
  const s2 = encodeShortUuid(u2);
  assert.equal(s1.length, 26);
  assert.equal(s1, s1.toLowerCase());
  assert.notEqual(s1, s2);
  assert.deepEqual(parseChainUuid(s1.toUpperCase()), u1);
  assert.notEqual(deriveU53ChainId(s1), deriveU53ChainId(s2));

  // 31b. 0x54 Sovereign Account: identical global 20B address across subnets, distinct per-subnet HD trees,
  //      364B SubnetJoin -> 357B cold HdLeaf -> 69B warm active-ring HdLeaf -> #511 rollover -> 7,856B SLH-DSA PqRoot
  const sov = new SlxSovereignAccount('alice-cnsa2-sovereign-seed-2026');
  const sovSame = new SlxSovereignAccount('alice-cnsa2-sovereign-seed-2026');
  assert.equal(sov.address, sovSame.address);
  assert.notDeepEqual(sov.getBatchTree(s1, 0).hdRoot, sov.getBatchTree(s2, 0).hdRoot);

  const txJoin = sov.signTx({
    chainUuid: s1,
    nonce: 0n,
    to: '0x1111111111111111111111111111111111111111',
    data: '0xdeadbeef',
  });
  assert.equal(txJoin.modeUsed, 'subnet_join');
  assert.equal(txJoin.witnessBytesLen, 364);
  assert.ok(txJoin.raw.startsWith('0x54'));

  const txCold = sov.signTx({
    chainUuid: s1,
    nonce: 1n,
    to: '0x1111111111111111111111111111111111111111',
    data: '0xdeadbeef',
    sovereignState: { initialized: true, batch_epoch: 0, min_leaf_idx: 0, active_ring: [] },
    currentBlock: 10,
  });
  assert.equal(txCold.modeUsed, 'hd_leaf_merkle');
  assert.equal(txCold.witnessBytesLen, 357);

  const txWarm69 = sov.signTx({
    chainUuid: s1,
    nonce: 2n,
    to: '0x1111111111111111111111111111111111111111',
    data: '0xdeadbeef',
    sovereignState: {
      initialized: true,
      batch_epoch: 0,
      min_leaf_idx: 0,
      active_ring: [{ batch_epoch: 0, leaf_idx: 0, expires_block: 16 }],
    },
    currentBlock: 11,
  });
  assert.equal(txWarm69.modeUsed, 'hd_leaf_cached_69b');
  assert.equal(txWarm69.witnessBytesLen, 69);

  const txRoll511 = sov.signTx({
    chainUuid: s1,
    nonce: 512n,
    to: '0x1111111111111111111111111111111111111111',
    data: '0xdeadbeef',
    sovereignState: { initialized: true, batch_epoch: 0, min_leaf_idx: 511, active_ring: [] },
    currentBlock: 50,
  });
  assert.equal(txRoll511.witnessBytesLen, 389); // 69 + 288 + 32B next_hd_root

  const txPqRoot = sov.signTx({
    chainUuid: s1,
    nonce: 513n,
    to: '0x1111111111111111111111111111111111111111',
    data: '0xdeadbeef',
    sovereignState: { initialized: true, batch_epoch: 1, min_leaf_idx: 0, active_ring: [] },
    forcePqRoot: true,
  });
  assert.equal(txPqRoot.modeUsed, 'pq_root');
  assert.equal(txPqRoot.witnessBytesLen, 2 + 32 + 32 + 7856);

  // 31c. Edwards25519 cofactor-8 torsion point rejection (order-2 point y = p - 1 = [0xec, 0xff...0x7f])
  assert.ok(edDecode(IDENTITY_POINT_BYTES) !== null, 'Identity point allowed as HE accumulator');
  const order2Torsion = new Uint8Array(32).fill(0xff);
  order2Torsion[0] = 0xec;
  order2Torsion[31] = 0x7f;
  assert.equal(edDecode(order2Torsion), null, 'Order-2 torsion point MUST be rejected by edDecode');

  // 31d. Hybrid ML-KEM-1024 + X25519 (1,660 B) wrap/unwrap, <= 10/tx chunking, & ver=2 per-message ratcheting
  const idA = '0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
  const idB = '0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
  const keysA = deriveIdentityEncryptionKeys(generatePrivateKeyHex(), idA);
  const keysB = deriveIdentityEncryptionKeys(generatePrivateKeyHex(), idB);
  assert.equal(keysA.hybridKemEk1600.length, 1600);
  assert.equal(keysA.hybridKemDk3200.length, 3200);

  const chKey = generateChannelAesKey256();
  const packed2 = wrapChannelKeyForMembers(chKey, [
    { identityAddr: idA, secpPub64Bytes: keysA.secpPub64Bytes, hybridKemEk1600: keysA.hybridKemEk1600 },
    { identityAddr: idB, secpPub64Bytes: keysB.secpPub64Bytes, hybridKemEk1600: keysB.hybridKemEk1600 },
  ]);
  // 1B count + 2 * (20B addr + 2B len + 1660B hybrid wrap) = 3365 B
  assert.equal(packed2.length, 1 + 2 * (20 + 2 + 1660));
  const wrapSliceA = packed2.slice(1 + 22, 1 + 22 + 1660);
  const unwrappedA = unwrapChannelKeyForEpoch(wrapSliceA, keysA);
  assert.deepEqual(unwrappedA, chKey);

  // Verify 14-member group automatically chunks into [10, 4] wraps
  const roster14 = Array.from({ length: 14 }, (_, i) => ({
    identityAddr: '0x' + String(i + 1).padStart(40, '0'),
    secpPub64Bytes: keysA.secpPub64Bytes,
    hybridKemEk1600: keysA.hybridKemEk1600,
  }));
  const chunks14 = chunkMemberWrapsForTx(chKey, roster14);
  assert.equal(chunks14.length, 2);
  assert.equal(chunks14[0][0], 10);
  assert.equal(chunks14[1][0], 4);

  // Verify ver=2 BLAKE3 per-message forward ratcheting
  const msgAad = buildTopicMessageAad(
    '0xcccccccccccccccccccccccccccccccccccccccc',
    '0x' + '11'.repeat(32),
    0,
    1,
    idA
  );
  const ctSeq7 = await encryptTopicMessageAesGcm(chKey, 'Post-Quantum Ratcheted Hello', msgAad, {
    authorIdentityAddr: idA,
    msgSeq: 7,
  });
  assert.equal(ctSeq7[0], 2);
  const decSeq7 = await decryptTopicMessageAesGcm(chKey, ctSeq7, msgAad, { authorIdentityAddr: idA });
  assert.equal(decSeq7.text, 'Post-Quantum Ratcheted Hello');
  assert.equal(decSeq7.ratchetSeq, 7);

  // 31e. WebRTC SDP/ICE plaintext fallback blocked by default
  await assert.rejects(
    () => sealRtcSignalEnvelope({ type: 'offer', sdp: 'v=0\r\n' }, {}),
    /Refusing to seal unencrypted WebRTC/
  );
}

// 32. Seedless WebAuthn Passkeys (v7), PRF 60B Backup, ML-KEM-1024 Pairing & Treasury Guard / IFRS 9 Markov Codecs
{
  const {
    randomBytes,
    bytesToHex,
    concatBytes,
    u16BEBytes,
    u64BEBytes,
    utf8ToBytes,
  } = await import('../src/index.js');
  const {
    sha256Bytes,
    base64UrlEncode,
    base64UrlDecode,
    P256_ORDER_N,
    P256_HALF_N,
    PASSKEY_STATUS_ACTIVE,
    PASSKEY_MODALITY,
    WEBAUTHN_FLAG_UP,
    WEBAUTHN_FLAG_UV,
    WEBAUTHN_FLAG_BE,
    WEBAUTHN_FLAG_BS,
    PRF_WRAPPED_E2EE_LEN,
    PASSKEY_AUTO_SLOT,
    PASSKEY_EVENT_TOPICS,
    normalizeP256SignatureLowS64,
    extractP256PubKey64FromSpki,
    detectPasskeyDeviceMetadata,
    wrapE2eeMasterSeedWithPrf,
    unwrapE2eeMasterSeedWithPrf,
    packPasskeyInitDescriptor,
    unpackPasskeyInitDescriptor,
    computePasskeyExecChallenge32,
    computePasskeyAddDualChallenge32,
    computePasskeyLoginChallenge32,
    computeTreasuryUnlockChallenge32,
    computeTreasuryConfigChallenge32,
    createPasskeyPairingInvite,
    parsePasskeyPairingInviteFromUrl,
    computePairingSas4Digits,
    generateEphemeralHybridKemKeypair,
    sealMasterSeedForNewDeviceKem,
    openMasterSeedFromDeviceKem,
    decodePasskeyPairingAnnouncedLog,
    IdentityPasskeyAbi,
    decodeIdentityPasskeysHex,
    AccountingTreasuryGuardAbi,
    decodeTreasuryGuardStateHex,
    decodeIfrs9MarkovEclHex,
  } = await import('../src/passkey.js');

  // 32a. FIPS 180-4 SHA-256 & unpadded Base64URL
  assert.equal(
    bytesToHex(sha256Bytes('abc'), true),
    '0xba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
  );
  const chalRand = randomBytes(32);
  const b64u = base64UrlEncode(chalRand);
  assert.equal(b64u.length, 43);
  assert.ok(!b64u.includes('='));
  assert.deepEqual(base64UrlDecode(b64u), chalRand);

  // 32b. High-S ASN.1 DER -> canonical 64B low-S NIST P-256 signature normalization
  const rVal = 0x11223344556677889900aabbccddeeff11223344556677889900aabbccddeeffn;
  const lowS = 0x0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20n;
  const highS = P256_ORDER_N - lowS;
  assert.ok(highS > P256_HALF_N);
  const toBe32 = (bn) => {
    const out = new Uint8Array(32);
    let x = bn;
    for (let i = 31; i >= 0; i--) {
      out[i] = Number(x & 0xffn);
      x >>= 8n;
    }
    return out;
  };
  const rBe = toBe32(rVal);
  const highSBe = toBe32(highS); // top bit set (0xff...), so DER prefixes 0x00!
  const derHighS = concatBytes(
    new Uint8Array([0x30, 2 + rBe.length + 2 + 1 + highSBe.length, 0x02, rBe.length]),
    rBe,
    new Uint8Array([0x02, highSBe.length + 1, 0x00]),
    highSBe
  );
  const norm64 = normalizeP256SignatureLowS64(derHighS);
  assert.equal(norm64.length, 64);
  assert.deepEqual(norm64.slice(0, 32), rBe);
  assert.deepEqual(norm64.slice(32, 64), toBe32(lowS));

  // SPKI 91-byte SubjectPublicKeyInfo extraction
  const fakePk64 = new Uint8Array(64).map((_, i) => (i + 1) & 0xff);
  const spki91 = concatBytes(
    new Uint8Array(25).fill(0x30),
    new Uint8Array([0x00, 0x04]),
    fakePk64
  );
  assert.deepEqual(extractP256PubKey64FromSpki(spki91), fakePk64);

  // 32c. Biometric / Device Auto-Detector (including iPadOS `Macintosh` UA + `maxTouchPoints > 1`)
  const detIphone = detectPasskeyDeviceMetadata({
    aaguidHex: 'fbfc3007-154e-4ecc-8c0b-6e020557d7bd',
    authFlags: WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV | WEBAUTHN_FLAG_BE | WEBAUTHN_FLAG_BS,
    authenticatorAttachment: 'platform',
    userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X)',
    maxTouchPoints: 5,
  });
  assert.equal(detIphone.modalityTag, PASSKEY_MODALITY.FACE_ID);
  assert.equal(detIphone.isSynced, true);
  assert.match(detIphone.label, /iPhone - FaceID/);

  const detIpadDesktopUa = detectPasskeyDeviceMetadata({
    aaguidHex: 'fbfc3007154e4ecc8c0b6e020557d7bd',
    authFlags: WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV | WEBAUTHN_FLAG_BE,
    authenticatorAttachment: 'platform',
    userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15',
    maxTouchPoints: 5, // iPadOS desktop-class Safari!
  });
  assert.equal(detIpadDesktopUa.modalityTag, PASSKEY_MODALITY.AUTO_BIOMETRIC);
  assert.match(detIpadDesktopUa.label, /iPad/);

  const detMac = detectPasskeyDeviceMetadata({
    aaguidHex: 'fbfc3007154e4ecc8c0b6e020557d7bd',
    authFlags: WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV | WEBAUTHN_FLAG_BE,
    authenticatorAttachment: 'platform',
    userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)',
    maxTouchPoints: 0,
  });
  assert.equal(detMac.modalityTag, PASSKEY_MODALITY.FINGERPRINT);
  assert.match(detMac.label, /Mac - TouchID/);

  const detYubiBio = detectPasskeyDeviceMetadata({
    aaguidHex: 'd8522d9f-575b-4866-88a9-ba99fa02f35b',
    authFlags: WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV,
    authenticatorAttachment: 'cross-platform',
  });
  assert.equal(detYubiBio.modalityTag, PASSKEY_MODALITY.FINGERPRINT);
  assert.equal(detYubiBio.isSynced, false);
  assert.match(detYubiBio.label, /YubiKey Bio/);

  // 32d. Constant-salt PRF -> 60-byte AES-256-GCM E2EE backup round-trip & cross-Identity AAD defense
  const aliceId = '0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
  const bobId = '0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
  const masterSeed32 = randomBytes(32);
  const prfOut32 = randomBytes(32);
  const credHash32 = sha256Bytes('cred-slot-0');
  const wrapped60 = await wrapE2eeMasterSeedWithPrf(masterSeed32, prfOut32, aliceId, credHash32);
  assert.equal(wrapped60.length, PRF_WRAPPED_E2EE_LEN);
  const unwrappedSeed = await unwrapE2eeMasterSeedWithPrf(wrapped60, prfOut32, aliceId, credHash32);
  assert.deepEqual(unwrappedSeed, masterSeed32);
  assert.equal(await unwrapE2eeMasterSeedWithPrf(wrapped60, prfOut32, bobId, credHash32), null);

  // 32e. PasskeyInitDescriptor + Stateless QR `pairPriv` + Post-Quantum ML-KEM-1024 (1,660B) Pairing + 4-digit SAS
  const rpHash32 = sha256Bytes('superlexicon.com');
  const descBytes = packPasskeyInitDescriptor({
    pk64Bytes: fakePk64,
    credIdHash32: credHash32,
    rpIdHash32: rpHash32,
    authFlags: 0x1d,
    modalityTag: PASSKEY_MODALITY.FACE_ID,
    label: 'iPhone - FaceID',
    prfWrapped60: wrapped60,
  });
  const unpackedDesc = unpackPasskeyInitDescriptor(descBytes);
  assert.equal(unpackedDesc.label, 'iPhone - FaceID');
  assert.equal(unpackedDesc.isSynced, true);
  assert.deepEqual(unpackedDesc.prfWrapped60, wrapped60);

  const invite = createPasskeyPairingInvite(aliceId, 'https://superlexicon.com/app');
  const parsedInvite = parsePasskeyPairingInviteFromUrl(invite.pairingUrl);
  assert.equal(parsedInvite.identityAddr, aliceId);
  assert.equal(parsedInvite.pairEoa, invite.pairEoa);

  const kem2 = generateEphemeralHybridKemKeypair();
  assert.equal(kem2.ek1600.length, 1600);
  const sas1 = computePairingSas4Digits(credHash32, kem2.ek1600);
  assert.match(sas1, /^\d{4}$/);

  const annPayload = concatBytes(u16BEBytes(descBytes.length), descBytes, kem2.ek1600);
  const annDecoded = decodePasskeyPairingAnnouncedLog({
    topics: [
      PASSKEY_EVENT_TOPICS.PasskeyPairingAnnounced,
      '0x' + '00'.repeat(12) + invite.pairEoa.slice(2),
      bytesToHex(credHash32, true),
    ],
    data: bytesToHex(annPayload, true),
  });
  assert.ok(annDecoded);
  assert.equal(annDecoded.sas4Digits, sas1);
  assert.equal(annDecoded.parsedDesc.label, 'iPhone - FaceID');

  const sealed1660 = sealMasterSeedForNewDeviceKem(masterSeed32, kem2.ek1600, aliceId);
  assert.equal(sealed1660.length, 1660);
  assert.deepEqual(openMasterSeedFromDeviceKem(sealed1660, kem2.dk3200, aliceId), masterSeed32);
  assert.equal(openMasterSeedFromDeviceKem(sealed1660, kem2.dk3200, bobId), null);

  // 32f. Domain-separated challenges, IdentityPasskeyAbi & AccountingTreasuryGuardAbi binary decoders
  const chainUuid16 = new Uint8Array(16).fill(0x51);
  assert.equal(
    computePasskeyExecChallenge32({
      chainUuid: chainUuid16,
      identityAddr: aliceId,
      passkeyNonce: 3,
      targetAddr: bobId,
      subCalldata: '0x12345678',
    }).length,
    32
  );
  assert.equal(
    computePasskeyAddDualChallenge32({
      chainUuid: chainUuid16,
      identityAddr: aliceId,
      passkeyNonce: 3,
      newPasskeyDesc: descBytes,
      sealedE2eeBytes: sealed1660,
    }).length,
    32
  );
  assert.equal(
    computePasskeyLoginChallenge32({
      chainUuid: chainUuid16,
      sessionDelegateAddr: bobId,
      allowed: true,
      expiryBlock: 999,
    }).length,
    32
  );
  assert.equal(
    computeTreasuryUnlockChallenge32({
      chainUuid: chainUuid16,
      accountingLedgerAddr: bobId,
      unlockNonce: 1,
      officerIdentityAddr: aliceId,
    }).length,
    32
  );
  assert.equal(
    computeTreasuryConfigChallenge32({
      chainUuid: chainUuid16,
      accountingLedgerAddr: bobId,
      unlockNonce: 1,
      officerIdentityAddr: aliceId,
      burstBudget: 10000,
      dailyCap: 30000,
    }).length,
    32
  );

  // Verify `decodeIdentityPasskeysHex` wire format (`[count:2][208B fixed + lbl]`)
  const lblBytes = utf8ToBytes('Mac - TouchID');
  const slotWire = new Uint8Array(2 + 208 + lblBytes.length);
  slotWire[0] = 0;
  slotWire[1] = 1; // count = 1
  slotWire[2] = 0; // slotIdx = 0
  slotWire[3] = PASSKEY_STATUS_ACTIVE;
  slotWire[4] = 64; // pkLen
  slotWire.set(fakePk64, 5);
  slotWire.set(credHash32, 70);
  slotWire.set(rpHash32, 102);
  slotWire.set([0, 0, 0, 7], 134); // signCount = 7
  slotWire[138] = 0x1d; // BE | BS | UV | UP
  slotWire[139] = PASSKEY_MODALITY.FINGERPRINT;
  slotWire.set(u64BEBytes(512), 140); // addedBlock = 512
  slotWire[148] = PRF_WRAPPED_E2EE_LEN;
  slotWire.set(wrapped60, 149);
  slotWire[209] = lblBytes.length;
  slotWire.set(lblBytes, 210);
  const decodedSlots = decodeIdentityPasskeysHex(bytesToHex(slotWire, true));
  assert.equal(decodedSlots.length, 1);
  assert.equal(decodedSlots[0].signCount, 7);
  assert.equal(decodedSlots[0].isSynced, true);
  assert.equal(decodedSlots[0].hasPrfBackup, true);
  assert.equal(decodedSlots[0].label, 'Mac - TouchID');

  // Verify ABI selectors & decoders for TreasuryGuard + IFRS 9 Markov ECL
  assert.ok(IdentityPasskeyAbi.authorizeSessionWithPasskey(PASSKEY_AUTO_SLOT, bobId, true, 600, new Uint8Array(37), utf8ToBytes('{}'), norm64).startsWith('0x'));
  assert.ok(AccountingTreasuryGuardAbi.unlockTreasuryWithPasskey(aliceId, PASSKEY_AUTO_SLOT, new Uint8Array(37), utf8ToBytes('{}'), norm64).startsWith('0x'));

  const word32 = (n) => concatBytes(new Uint8Array(24), u64BEBytes(n));
  const tgWords = concatBytes(
    word32(1), word32(1), word32(2), word32(10000), word32(30000),
    word32(14000), word32(14000), word32(3), word32(3), word32(7850)
  );
  const tgDec = decodeTreasuryGuardStateHex(bytesToHex(tgWords, true));
  assert.equal(tgDec.enabled, true);
  assert.equal(tgDec.locked, true);
  assert.equal(tgDec.unlockNonce, 2);
  assert.equal(tgDec.lastRiskBps, 7850);

  const eclWords = concatBytes(
    word32(100000), word32(25000), word32(10000), word32(5000),
    word32(18420), word32(23900), word32(12500)
  );
  const eclDec = decodeIfrs9MarkovEclHex(bytesToHex(eclWords, true));
  assert.equal(eclDec.stage1Performing, 100000);
  assert.equal(eclDec.migratedStage3AtHorizon, 18420);
  assert.equal(eclDec.markovEclTotal, 23900);
  assert.equal(eclDec.deterministicAgingEcl, 12500);
}

// 33. Identity v8 Option A Dual-Key Custody, 60B Master E2EE Wrap, 2-of-3 Oracle Shamir & >=1.65s Gesture Cue
{
  const {
    MASTER_EMERG_STATUS,
    IdentityPasskeyAbi,
    wrapE2eeMasterSeedWithMasterKey,
    unwrapE2eeMasterSeedWithMasterKey,
    buildMasterRecoveryKitObject,
    parseMasterRecoveryKitObject,
    computePasskeyAddDualChallenge32,
    packDualFactorMasterSig,
    packDualFactorSecondPasskey,
    decodeMasterRecoveryInfoHex,
    splitMasterKey2of3,
    reconstructMasterKeyFromShares,
    encryptEnrollmentShareForOracle,
    verifyAndDecryptRecoveredOracleShare,
    computeBioRecoverResponseDigest,
    buildBioRecoverShareAad,
    renderHandGestureSvg,
    computeGestureCueState,
    ecdhSharedSecretBytes,
    signSecp256k1,
    randomBytes,
  } = await import('../src/index.js');

  const idAddr = '0x9999999999999999999999999999999999999999';
  const masterPriv = generatePrivateKeyHex();
  const masterKp = deriveKeypairInfo(masterPriv);
  const e2eeSeed32 = randomBytes(32);

  // 1. 60-byte AES-256-GCM(HKDF(M)) E2EE continuity wrap/unwrap
  const wrapped60 = await wrapE2eeMasterSeedWithMasterKey(e2eeSeed32, masterPriv, idAddr);
  assert.equal(wrapped60.length, 60);
  const unwrapped = await unwrapE2eeMasterSeedWithMasterKey(wrapped60, masterPriv, idAddr);
  assert.equal(bytesToHex(unwrapped, true), bytesToHex(e2eeSeed32, true));
  assert.equal(
    await unwrapE2eeMasterSeedWithMasterKey(wrapped60, generatePrivateKeyHex(), idAddr),
    null
  );

  // 2. Recovery Kit JSON roundtrip & 126-byte getMasterRecoveryInfo wire decode
  const kit = buildMasterRecoveryKitObject({
    identityAddr: idAddr,
    nickname: 'Alice',
    handle: 'alice.9999',
    masterPrivateKeyHex: masterPriv,
  });
  const parsedKit = parseMasterRecoveryKitObject(JSON.stringify(kit));
  assert.equal(parsedKit.masterAddress, masterKp.address.toLowerCase());

  const infoWire = new Uint8Array(126);
  infoWire.set(hexToBytes(masterKp.address), 0);
  infoWire[20] = 60;
  infoWire.set(wrapped60, 21);
  infoWire[81] = MASTER_EMERG_STATUS.TIMELOCKED;
  infoWire.set(u64BEBytes(3), 82);
  infoWire.set(u64BEBytes(100), 90);
  infoWire.set(u64BEBytes(104), 98);
  infoWire.set(hexToBytes('0x1234567890123456789012345678901234567890'), 106);
  const mDec = decodeMasterRecoveryInfoHex(bytesToHex(infoWire, true));
  assert.equal(mDec.configured, true);
  assert.equal(mDec.masterAddress, masterKp.address.toLowerCase());
  assert.equal(mDec.hasMasterWrappedE2ee, true);
  assert.equal(mDec.emergStatus, MASTER_EMERG_STATUS.TIMELOCKED);
  assert.equal(mDec.sessionId, 3);
  assert.equal(mDec.unlockBlock, 104);

  // 3. Dual-factor packers & v8 ABI builders
  const chal = computePasskeyAddDualChallenge32({
    chainUuid: '0410610c1441e87424a30d8f20',
    identityAddr: idAddr,
    passkeyNonce: 5,
    newPasskeyDesc: new Uint8Array(110),
  });
  const mf = packDualFactorMasterSig(masterPriv, chal);
  assert.equal(mf.length, 66);
  assert.equal(mf[0], 1);
  const pf = packDualFactorSecondPasskey({
    slot2Idx: 1,
    authData2: new Uint8Array(37),
    clientDataJson2: utf8ToBytes('{"type":"webauthn.get"}'),
    sig2_64: new Uint8Array(64),
  });
  assert.equal(pf[0], 2);
  assert.ok(
    IdentityPasskeyAbi.addPasskeyDual(
      0xff,
      new Uint8Array(110),
      '0x0000000000000000000000000000000000000000',
      new Uint8Array(0),
      new Uint8Array(37),
      utf8ToBytes('{}'),
      new Uint8Array(64),
      mf
    ).startsWith('0x')
  );

  // 4. Lossless 2-of-3 Master Key Shamir split & Lagrange reconstruction across ALL 3 pairs!
  const split = splitMasterKey2of3(masterPriv);
  assert.equal(split.shares.length, 3);
  for (const [i, j] of [
    [0, 1],
    [0, 2],
    [1, 2],
  ]) {
    const rec = reconstructMasterKeyFromShares([split.shares[i].share65, split.shares[j].share65]);
    assert.equal(rec.masterPrivateKey, masterKp.privateKey);
    assert.equal(rec.masterAddress, masterKp.address.toLowerCase());
  }

  // 5. E2EE Oracle Enrollment & Recovery share envelope + signature verification
  const oraclePriv = generatePrivateKeyHex();
  const oracleKp = deriveKeypairInfo(oraclePriv);
  const oraclePub64Hex = bytesToHex(hexToBytes(oracleKp.uncompressedPubKey).slice(1, 65), true);
  const enrollEnv = await encryptEnrollmentShareForOracle({
    share65Bytes: split.shares[1].share65,
    oraclePub64Hex,
    identityAddr: idAddr,
    slotIdx: 1,
  });
  assert.ok(enrollEnv.envelopeBytes.length >= 64 + 12 + 16 + 65);

  const browserEphemPriv = generatePrivateKeyHex();
  const browserEphemKp = deriveKeypairInfo(browserEphemPriv);
  const browserEphemPub64 = hexToBytes(browserEphemKp.uncompressedPubKey).slice(1, 65);
  const sharedAes = ecdhSharedSecretBytes(oraclePriv, browserEphemPub64, 'SLX_BIO_ECDH_AES256_V1');
  const ck = await globalThis.crypto.subtle.importKey(
    'raw',
    sharedAes,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt']
  );
  const iv12 = randomBytes(12);
  const ctBuf = await globalThis.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv12, additionalData: buildBioRecoverShareAad(idAddr, 1) },
    ck,
    split.shares[1].share65
  );
  const ctBytes = new Uint8Array(ctBuf);
  const respDigest = computeBioRecoverResponseDigest({
    identityAddr: idAddr,
    slotIdx: 1,
    ephemPub64Bytes: browserEphemPub64,
    iv12Bytes: iv12,
    ciphertextAndTagBytes: ctBytes,
  });
  const { sig65: oracleSig65 } = signSecp256k1(oraclePriv, respDigest);
  const decryptedShare = await verifyAndDecryptRecoveredOracleShare({
    slotIdx: 1,
    identityAddr: idAddr,
    ephemPrivHex: browserEphemPriv,
    oraclePub64Hex,
    oracleAddress: oracleKp.address,
    encryptedShareHex: bytesToHex(concatBytes(iv12, ctBytes), true),
    oracleSig65Hex: bytesToHex(oracleSig65, true),
  });
  assert.equal(bytesToHex(decryptedShare, true), split.shares[1].shareHex);

  // 6. SVG Hand-Gesture icons (1..5) & >= 1.65s lead-time cue scheduler invariant!
  for (let g = 1; g <= 5; g++) {
    const svg = renderHandGestureSvg(g);
    assert.ok(svg.includes('<svg') && svg.includes(`>${g}</text>`));
  }
  const chalSpec = { gestures: [2, 5, 3], extractSeconds: [2, 5, 8], clipDurationSeconds: 9 };
  const c0 = computeGestureCueState(0.1, chalSpec);
  assert.equal(c0.fingerCount, 2);
  assert.ok(c0.secondsUntilCapture >= 1.8); // > 1.0s before d1=2s!
  const c1 = computeGestureCueState(2.35, chalSpec);
  assert.equal(c1.fingerCount, 5);
  assert.ok(c1.secondsUntilCapture >= 2.6); // > 1.0s before d2=5s!
  const c2 = computeGestureCueState(5.35, chalSpec);
  assert.equal(c2.fingerCount, 3);
  assert.ok(c2.secondsUntilCapture >= 2.6); // > 1.0s before d3=8s!

  // 7. Zero-input 1:N HNSW quorum agreement & Byzantine disagreement rejection in recoverMasterKeyViaBioSelfie
  const { recoverMasterKeyViaBioSelfie } = await import('../src/bio-selfie-recovery.js');
  const oracleSigners = [0, 1, 2].map(() => {
    const pk = generatePrivateKeyHex();
    const kp = deriveKeypairInfo(pk);
    return {
      priv: pk,
      address: kp.address,
      pub64Hex: bytesToHex(hexToBytes(kp.uncompressedPubKey).slice(1, 65), true),
    };
  });
  const sealSlotResp = async (slotIdx, targetIdAddr, share65) => {
    const o = oracleSigners[slotIdx];
    const kBytes = ecdhSharedSecretBytes(o.priv, browserEphemPub64, 'SLX_BIO_ECDH_AES256_V1');
    const aesK = await globalThis.crypto.subtle.importKey('raw', kBytes, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
    const iv = randomBytes(12);
    const ct = new Uint8Array(
      await globalThis.crypto.subtle.encrypt(
        { name: 'AES-GCM', iv, additionalData: buildBioRecoverShareAad(targetIdAddr, slotIdx) },
        aesK,
        share65
      )
    );
    const dig = computeBioRecoverResponseDigest({
      identityAddr: targetIdAddr,
      slotIdx,
      ephemPub64Bytes: browserEphemPub64,
      iv12Bytes: iv,
      ciphertextAndTagBytes: ct,
    });
    const { sig65 } = signSecp256k1(o.priv, dig);
    return {
      ok: true,
      slot: slotIdx,
      oracleAddress: o.address,
      oraclePubKey64Hex: o.pub64Hex,
      matchedIdentityAddr: targetIdAddr,
      matchedHandle: 'alice.9999',
      matchedNickname: 'Alice',
      lookupMode: 'hnsw_1_to_n',
      encryptedShareHex: bytesToHex(concatBytes(iv, ct), true),
      oracleSig65Hex: bytesToHex(sig65, true),
    };
  };

  const origFetch = globalThis.fetch;
  let mockSlotResults = [];
  let mockChallengeSlots = [];
  globalThis.fetch = async (_url, init) => {
    const req = JSON.parse(init.body);
    if (req.method === 'slx_chainInfo') {
      return new Response(
        JSON.stringify({ jsonrpc: '2.0', id: req.id, result: { chainUuid: 'subnet-1', chainId: '0x539' } }),
        { status: 200 }
      );
    }
    if (req.method === 'slx_bioChallenge') {
      return new Response(
        JSON.stringify({ jsonrpc: '2.0', id: req.id, result: { ok: true, slots: mockChallengeSlots } }),
        { status: 200 }
      );
    }
    if (req.method === 'slx_bioUploadChunk') {
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: req.id, result: { ok: true } }), { status: 200 });
    }
    if (req.method === 'slx_bioSubmit') {
      const passedCount = mockSlotResults.filter((r) => r?.ok).length;
      return new Response(
        JSON.stringify({
          jsonrpc: '2.0',
          id: req.id,
          result: { ok: passedCount >= 2, passedCount, slotResults: mockSlotResults },
        }),
        { status: 200 }
      );
    }
    throw new Error(`unexpected method: ${req.method}`);
  };
  try {
    const { requestBioGestureChallenge, enrollBioSelfieAcrossOracles } = await import('../src/bio-selfie-recovery.js');

    // Enroll challenge MUST reject if only 2/3 Oracles return the same OTP!
    mockChallengeSlots = [
      { ok: true, slot: 0, bucket: 777, otp6: '254268', gestures: [2, 5, 4], extractSeconds: [2, 6, 8], clipDurationSeconds: 9, oraclePubKey64Hex: oracleSigners[0].pub64Hex },
      { ok: true, slot: 1, bucket: 777, otp6: '254268', gestures: [2, 5, 4], extractSeconds: [2, 6, 8], clipDurationSeconds: 9, oraclePubKey64Hex: oracleSigners[1].pub64Hex },
      { ok: true, slot: 2, bucket: 778, otp6: '142359', gestures: [1, 4, 2], extractSeconds: [3, 5, 9], clipDurationSeconds: 10, oraclePubKey64Hex: oracleSigners[2].pub64Hex },
    ];
    await assert.rejects(
      () => requestBioGestureChallenge('http://mock-bio-rpc.local', { identityAddr: idAddr, purpose: 'enroll' }),
      /3\/3 SuperOracles/i
    );
    // Recover challenge succeeds on 2/3 majority OTP!
    const majChal = await requestBioGestureChallenge('http://mock-bio-rpc.local', { identityAddr: '', purpose: 'recover' });
    assert.equal(majChal.otp6, '254268');
    assert.equal(majChal.syncedOracleCount, 2);

    // Registration (enroll) MUST fail if only 2/3 Oracles pass verification, and succeed only on 3/3!
    const fullChal = {
      chainUuid: 'subnet-1',
      ephemPkHex: bytesToHex(browserEphemPub64, true),
      bucket: 777,
      slots: [0, 1, 2].map((s) => ({ ok: true, slot: s, oraclePubKey64Hex: oracleSigners[s].pub64Hex })),
    };
    mockSlotResults = [
      { ok: true, slot: 0 },
      { ok: true, slot: 1 },
      { ok: false, slot: 2, error: 'gesture mismatch on slot 2' },
    ];
    await assert.rejects(
      () =>
        enrollBioSelfieAcrossOracles({
          rpcUrl: 'http://mock-bio-rpc.local',
          identityAddr: idAddr,
          masterPrivateKeyHex: masterPriv,
          challengeResp: fullChal,
          videoBytes: new Uint8Array(1024),
        }),
      /slot 2|3\/3/i
    );

    mockSlotResults = [{ ok: true, slot: 0 }, { ok: true, slot: 1 }, { ok: true, slot: 2 }];
    const okEnroll = await enrollBioSelfieAcrossOracles({
      rpcUrl: 'http://mock-bio-rpc.local',
      identityAddr: idAddr,
      masterPrivateKeyHex: masterPriv,
      challengeResp: fullChal,
      videoBytes: new Uint8Array(1024),
    });
    assert.equal(okEnroll.passedCount, 3);

    // 2-of-3 Oracles agree on `idAddr` during zero-input (`''`) 1:N HNSW search -> reconstructs Master Key!
    mockSlotResults = [
      await sealSlotResp(0, idAddr, split.shares[0].share65),
      await sealSlotResp(2, idAddr, split.shares[2].share65),
      { ok: false, slot: 1, error: 'simulated offline slot' },
    ];
    const rec1n = await recoverMasterKeyViaBioSelfie({
      rpcUrl: 'http://mock-bio-rpc.local',
      identityAddr: '',
      ephemPrivHex: browserEphemPriv,
      challengeResp: { chainUuid: 'subnet-1', ephemPkHex: bytesToHex(browserEphemPub64, true), bucket: 777 },
      videoBytes: new Uint8Array(1024),
    });
    assert.equal(rec1n.masterPrivateKey, masterKp.privateKey);
    assert.equal(rec1n.matchedIdentityAddr, idAddr.toLowerCase());
    assert.equal(rec1n.matchedHandle, 'alice.9999');
    assert.equal(rec1n.lookupMode, 'hnsw_1_to_n');

    // Split disagreement (Slot #0 matched `idAddr`, Slot #1 matched `0xbbbb...`) -> MUST reject!
    const otherAddr = '0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
    mockSlotResults = [
      await sealSlotResp(0, idAddr, split.shares[0].share65),
      await sealSlotResp(1, otherAddr, split.shares[1].share65),
    ];
    await assert.rejects(
      () =>
        recoverMasterKeyViaBioSelfie({
          rpcUrl: 'http://mock-bio-rpc.local',
          identityAddr: '',
          ephemPrivHex: browserEphemPriv,
          challengeResp: { chainUuid: 'subnet-1', ephemPkHex: bytesToHex(browserEphemPub64, true), bucket: 778 },
          videoBytes: new Uint8Array(1024),
        }),
      /disagreement/i
    );
  } finally {
    globalThis.fetch = origFetch;
  }
}

// 34. DiligenceVault Post-Quantum ML-KEM-1024 / secp256k1 KEM-DEM Envelopes & Bootstrap Claim
{
  const {
    generatePrivateKeyHex,
    bytesToHex,
    utf8ToBytes,
    bytesToUtf8,
    randomBytes,
    deriveIdentityEncryptionKeys,
    packInboxPublicKeys,
    unpackInboxPublicKeys,
    sealDiligenceEnvelope,
    openDiligenceEnvelope,
    buildViewerGrantAad,
    encryptBootstrapMasterBundle,
    decryptBootstrapMasterBundle,
    signBootstrapAdminClaim,
    recoverSecp256k1Eoa,
    keccak256Bytes,
    concatBytes,
    hexToBytes,
  } = await import('../src/index.js');

  const vaultAddr = '0x7777777777777777777777777777777777777777';
  const viewerAddr = '0x8888888888888888888888888888888888888888';
  const viewerKeys = deriveIdentityEncryptionKeys(generatePrivateKeyHex(), viewerAddr);
  const slidesCek32 = randomBytes(32);
  const inboxSeed32 = randomBytes(32);

  // 1. Post-quantum ML-KEM-1024 + X25519 envelope roundtrip + AAD tamper rejection
  const packedInbox = packInboxPublicKeys(viewerKeys);
  const unpackedInbox = unpackInboxPublicKeys(packedInbox);
  assert.equal(unpackedInbox.hybridKemEk1600.length, 1600);
  const grantAad = buildViewerGrantAad(vaultAddr, viewerAddr, 1, 1_900_000_000);
  const pqEnv = await sealDiligenceEnvelope(slidesCek32, unpackedInbox, grantAad);
  assert.equal(pqEnv[0], 2); // ENVELOPE_MODE_HYBRID_PQ
  const pqOpened = await openDiligenceEnvelope(pqEnv, viewerKeys, grantAad);
  assert.equal(bytesToHex(pqOpened, true), bytesToHex(slidesCek32, true));
  // Wrong AAD (e.g. different Identity trying to transplant ciphertext) MUST fail!
  const wrongAad = buildViewerGrantAad(vaultAddr, '0x9999999999999999999999999999999999999999', 1, 1_900_000_000);
  assert.equal(await openDiligenceEnvelope(pqEnv, viewerKeys, wrongAad), null);

  // 2. Classical secp256k1 ECDH fallback envelope roundtrip
  const secpEnv = await sealDiligenceEnvelope(
    utf8ToBytes('{"name":"Jane","firm":"Sequoia"}'),
    { secpPub64Bytes: viewerKeys.secpPub64Bytes, hybridKemEk1600: null },
    grantAad
  );
  assert.equal(secpEnv[0], 1); // ENVELOPE_MODE_SECP
  const secpOpened = await openDiligenceEnvelope(secpEnv, viewerKeys, grantAad);
  assert.equal(bytesToUtf8(secpOpened), '{"name":"Jane","firm":"Sequoia"}');

  // 3. One-time bootstrap encryption + secp256k1 claim signature verification
  const testCode = 'TEST-BOOT-CODE-1234';
  const boot = await encryptBootstrapMasterBundle(testCode, vaultAddr, slidesCek32, inboxSeed32);
  const decBoot = await decryptBootstrapMasterBundle(testCode, vaultAddr, boot.bootstrapCiphertextBytes);
  assert.equal(bytesToHex(decBoot.slidesCek32, true), bytesToHex(slidesCek32, true));
  assert.equal(bytesToHex(decBoot.inboxSeed32, true), bytesToHex(inboxSeed32, true));
  const sig65 = signBootstrapAdminClaim(decBoot.bootstrapPrivHex, vaultAddr, viewerAddr, pqEnv);
  const claimDig = keccak256Bytes(
    concatBytes(
      utf8ToBytes('SLX_DILIGENCE_CLAIM_V1:'),
      hexToBytes(vaultAddr),
      hexToBytes(viewerAddr),
      keccak256Bytes(pqEnv)
    )
  );
  assert.equal(recoverSecp256k1Eoa(claimDig, sig65).toLowerCase(), boot.bootstrapVerifierAddr);
}

// 35. Abstracted Legal-Person Identity Takeover, Unique Nickname Normalization & Charter-Bound Vault Meta
{
  const {
    normalizeNicknameKey,
    deriveNaturalTakeoverCredentials,
    signNaturalPersonTakeover,
    IdentityLegalPersonAbi,
    UniqueIdentityRegistryAbi,
    DiligenceVaultAbi,
    decodeDiligenceVaultMetaHex,
    isSubnet2RpcUrl,
    deriveIdentityEncryptionKeys,
    generatePrivateKeyHex,
    parseChainUuid,
    recoverSecp256k1Eoa,
    keccak256Bytes,
    concatBytes,
    utf8ToBytes,
    hexToBytes,
    bytesToHex,
    u16BEBytes,
    u64BEBytes,
  } = await import('../src/index.js');

  // 1. Case-insensitive & whitespace-collapsed nickname normalization matches Rust `normalize_nickname_key`
  assert.equal(normalizeNicknameKey('  Mano  '), 'mano');
  assert.equal(normalizeNicknameKey('Super   Lexicon'), 'super lexicon');
  assert.equal(normalizeNicknameKey(''), '');
  assert.equal(normalizeNicknameKey('a'.repeat(33)), '');

  // 2. Subnet 1 vs Subnet 2 URL classifier (node4 is S1; node21..23 & 192.168.50.93..95 are S2)
  assert.equal(isSubnet2RpcUrl('wss://node1.superlexicon.com/rpc'), false);
  assert.equal(isSubnet2RpcUrl('wss://node4.superlexicon.com/rpc'), false);
  assert.equal(isSubnet2RpcUrl('wss://node21.superlexicon.com/rpc'), true);
  assert.equal(isSubnet2RpcUrl('http://192.168.50.93:8545'), true);

  // 3. Domain-separated `SLX_NATURAL_TAKEOVER_V1` 259-byte preimage & secp256k1 recovery
  const synthSecret = 'SYNTH-TAKEOVER-KEY-2026';
  const creds = deriveNaturalTakeoverCredentials(synthSecret);
  const idAddr = '0x68dda756e6568b743d4001ac91a089640cc34840';
  const sessEoa = '0x1234567890123456789012345678901234567890';
  const masterAddr = '0xabcdefabcdefabcdefabcdefabcdefabcdefabcd';
  const cid16 = parseChainUuid('6nevvmzampnbdcs0b4mzg2w0ya');
  const keys = deriveIdentityEncryptionKeys(generatePrivateKeyHex(), idAddr);
  const mw60 = new Uint8Array(60).fill(7);
  const sig65 = signNaturalPersonTakeover({
    takeoverPrivHex: creds.takeoverPrivHex,
    chainUuid: cid16,
    identityAddr: idAddr,
    sessionDelegateAddr: sessEoa,
    secpPub64Bytes: keys.secpPub64Bytes,
    edPub32Hex: keys.edPub32Hex,
    hybridKemEkBytes: keys.hybridKemEk1600,
    passkeyDescBytes: new Uint8Array(0),
    masterAddr,
    masterWrapped60Bytes: mw60,
  });
  assert.equal(sig65.length, 65);

  const pre259 = concatBytes(
    utf8ToBytes('SLX_NATURAL_TAKEOVER_V1'),
    cid16,
    hexToBytes(idAddr),
    hexToBytes(sessEoa),
    keccak256Bytes(keys.secpPub64Bytes),
    hexToBytes(keys.edPub32Hex),
    keccak256Bytes(keys.hybridKemEk1600),
    keccak256Bytes(new Uint8Array(0)),
    hexToBytes(masterAddr),
    keccak256Bytes(mw60)
  );
  assert.equal(pre259.length, 259);
  assert.equal(
    recoverSecp256k1Eoa(keccak256Bytes(pre259), sig65).toLowerCase(),
    creds.takeoverVerifierAddr
  );

  // 4. ABI encoders & trailing 20-byte `sovereignCharterAddr` in `decodeDiligenceVaultMetaHex`
  assert.ok(
    IdentityLegalPersonAbi.initializePendingNaturalPerson(
      'mano',
      'mano',
      'Manogaran Thanabalan',
      creds.takeoverVerifierAddr
    ).startsWith('0x')
  );
  assert.ok(UniqueIdentityRegistryAbi.selfRegisterIdentity().startsWith('0x'));
  assert.ok(
    DiligenceVaultAbi.initializeWithCharter(
      '0xff202873864364a104a14e5d2a93a625c2c2ffae',
      new Uint8Array(66),
      creds.takeoverVerifierAddr,
      new Uint8Array(92)
    ).startsWith('0x')
  );

  const sovChr = '0xff202873864364a104a14e5d2a93a625c2c2ffae';
  const fakeInbox66 = concatBytes(keys.secpPub64Bytes, u16BEBytes(0));
  const rawMeta = concatBytes(
    u64BEBytes(1n), // cekEpoch
    u64BEBytes(3n), // totalRequests
    new Uint8Array([0, 1, 0, 2]), // adminCount=0, isViewerAdmin=1, bootClaimed=0, viewerStatus=2
    u64BEBytes(1n),
    u64BEBytes(0n),
    u64BEBytes(10n),
    u64BEBytes(12n),
    u16BEBytes(fakeInbox66.length),
    u16BEBytes(0),
    u16BEBytes(0),
    u16BEBytes(0),
    fakeInbox66,
    hexToBytes(sovChr)
  );
  const decodedMeta = decodeDiligenceVaultMetaHex(bytesToHex(rawMeta, true));
  assert.equal(decodedMeta.isViewerAdmin, true);
  assert.equal(decodedMeta.sovereignCharterAddr, sovChr);
}

// 36. CipherVault v3: Pure-JS Multi-File ZIP Archiver, 16 KiB Chunked-Merkle `.slxvault` Container, Per-Chunk Radio-2 Proofs & Admin Key Wrap Isolation
{
  const {
    randomBytes,
    SLXVAULT_CHUNK_SIZE,
    packFilesToZipBytes,
    extractZipBytesToFiles,
    isZipBytes,
    encryptSlxVaultContainer,
    parseSlxVaultContainer,
    rebindSlxVaultHeader,
    verifySlxVaultContainerMerkle,
    buildSlxVaultMerkleProof,
    verifySlxVaultChunkMerkleProof,
    decryptSlxVaultContainer,
    wrapItemCekForVaultAdmins,
    unwrapItemCekForVaultAdmins,
    decodeDiligenceVaultMetaHex,
    decodeVaultItemHex,
    DiligenceVaultAbi,
  } = await import('../src/index.js');

  assert.equal(SLXVAULT_CHUNK_SIZE, 16_384);

  // 1. Pack 3 files (compressible text + incompressible random binary) into a standard ZIP archive
  const file1 = utf8ToBytes('SuperLexicon Board Resolution & Cap Table\n'.repeat(650)); // ~27 KB compressible
  const file2 = randomBytes(38_900); // ~38 KB incompressible -> spans multiple 16 KiB chunks!
  const file3 = utf8ToBytes(JSON.stringify({ confidential: true, revenueTargetUsd: 125_000_000 }));

  const zipBytes = await packFilesToZipBytes([
    { path: 'governance/board-resolution.txt', bytes: file1 },
    { path: 'telemetry/rf-capture.bin', bytes: file2 },
    { path: 'financials/targets.json', bytes: file3 },
  ]);
  assert.equal(isZipBytes(zipBytes), true);
  assert.ok(zipBytes.length > 38_900, 'ZIP should exceed 2+ chunks of 16 KiB');

  // 2. Encrypt ZIP into a `16 KiB` chunked-Merkle `.slxvault` container
  const enc = await encryptSlxVaultContainer({
    plainBytes: zipBytes,
    title: 'Q4 Board & RF Telemetry Bundle',
    fileName: 'Q4-Board-Telemetry.zip',
    isArchive: true,
    archiveFileManifest: [
      { path: 'governance/board-resolution.txt', size: file1.length },
      { path: 'telemetry/rf-capture.bin', size: file2.length },
      { path: 'financials/targets.json', size: file3.length },
    ],
  });
  assert.ok(enc.chunkCount >= 3, 'Should split into >= 3 16 KiB AEAD chunks');

  // 3. Rebind cleartext header after simulated on-chain `publishItem` -> Merkle root MUST remain identical!
  const vaultAddr = '0x8888888888888888888888888888888888888888';
  const rebound = rebindSlxVaultHeader(enc.containerBytes, {
    vaultAddr,
    itemId: 7,
    itemEpoch: 1,
    chainUuid: '6nevvmzampnbdcs0b4mzg2w0ya',
  });
  assert.equal(rebound.header.itemId, 7);
  assert.equal(rebound.header.ciphertextMerkleRoot, enc.ciphertextMerkleRoot);

  const merkleCheck = verifySlxVaultContainerMerkle(
    rebound.containerBytes,
    enc.ciphertextMerkleRoot
  );
  assert.equal(merkleCheck.valid, true);

  // 4. Verify per-chunk Merkle proof (used by future Dual-Radio `Radio 2` chunk seeders/receivers!)
  const parsed = parseSlxVaultContainer(rebound.containerBytes);
  for (let c = 0; c < parsed.chunks.length; c++) {
    const proof = buildSlxVaultMerkleProof(merkleCheck.leafHashes, c);
    assert.equal(
      verifySlxVaultChunkMerkleProof({
        chunkIndex: c,
        encryptedChunkBytes: parsed.chunks[c],
        proof,
        expectedRootHex: enc.ciphertextMerkleRoot,
      }),
      true
    );
    // Swapping chunk index or flipping 1 bit in chunk bytes MUST fail Merkle verification!
    const badChunk = parsed.chunks[c].slice();
    badChunk[0] ^= 0x01;
    assert.equal(
      verifySlxVaultChunkMerkleProof({
        chunkIndex: c,
        encryptedChunkBytes: badChunk,
        proof,
        expectedRootHex: enc.ciphertextMerkleRoot,
      }),
      false
    );
  }

  // 5. Tampering with 1 byte inside `.slxvault` container MUST fail `decryptSlxVaultContainer`
  const tamperedContainer = rebound.containerBytes.slice();
  tamperedContainer[tamperedContainer.length - 10] ^= 0xff;
  let tamperRejected = false;
  try {
    await decryptSlxVaultContainer(tamperedContainer, enc.itemCek32, {
      expectedMerkleRootHex: enc.ciphertextMerkleRoot,
    });
  } catch {
    tamperRejected = true;
  }
  assert.equal(tamperRejected, true);

  // 6. Admin wrap & unwrap `itemCek32` under `vaultMasterKey32` (wrong vault or wrong Merkle root fails!)
  const vaultMasterKey32 = randomBytes(32);
  const adminWrap60 = await wrapItemCekForVaultAdmins(
    vaultMasterKey32,
    vaultAddr,
    enc.ciphertextMerkleRoot,
    enc.itemCek32
  );
  assert.equal(adminWrap60.length, 60);
  const unwrappedCek = await unwrapItemCekForVaultAdmins(
    vaultMasterKey32,
    vaultAddr,
    enc.ciphertextMerkleRoot,
    adminWrap60
  );
  assert.equal(bytesToHex(unwrappedCek), bytesToHex(enc.itemCek32));
  assert.equal(
    await unwrapItemCekForVaultAdmins(
      vaultMasterKey32,
      '0x9999999999999999999999999999999999999999',
      enc.ciphertextMerkleRoot,
      adminWrap60
    ),
    null
  );

  // 7. Full decrypt + ZIP extraction roundtrip
  const dec = await decryptSlxVaultContainer(rebound.containerBytes, unwrappedCek, {
    expectedMerkleRootHex: enc.ciphertextMerkleRoot,
  });
  assert.equal(dec.manifest.fileName, 'Q4-Board-Telemetry.zip');
  assert.equal(dec.manifest.isArchive, true);
  const extracted = await extractZipBytesToFiles(dec.plainBytes);
  assert.equal(extracted.length, 3);
  assert.equal(extracted[0].path, 'governance/board-resolution.txt');
  assert.equal(bytesToHex(extracted[0].bytes), bytesToHex(file1));
  assert.equal(extracted[1].path, 'telemetry/rf-capture.bin');
  assert.equal(bytesToHex(extracted[1].bytes), bytesToHex(file2));
  assert.equal(extracted[2].path, 'financials/targets.json');
  assert.equal(bytesToHex(extracted[2].bytes), bytesToHex(file3));

  // 8. Verify v3 `DiligenceVaultAbi.publishItem` & `decodeVaultItemHex` + v3 trailing `getVaultMeta`
  assert.ok(
    DiligenceVaultAbi.publishItem({
      title: 'Q4 Bundle',
      kind: 'slx/archive-zip',
      totalPlainBytes: zipBytes.length,
      chunkCount: enc.chunkCount,
      ciphertextMerkleRoot: enc.ciphertextMerkleRoot,
      externalUri: '',
      adminWrappedItemCek: adminWrap60,
    }).startsWith('0x')
  );

  const titleBytes = utf8ToBytes('Mano Personal Vault');
  const v3Meta = concatBytes(
    u64BEBytes(1n),
    u64BEBytes(0n),
    new Uint8Array([1, 1, 1, 0]),
    u64BEBytes(0n),
    u64BEBytes(0n),
    u64BEBytes(0n),
    u64BEBytes(0n),
    u16BEBytes(66),
    u16BEBytes(0),
    u16BEBytes(0),
    u16BEBytes(0),
    new Uint8Array(66),
    new Uint8Array(20), // sovereignCharter == 0x0
    u64BEBytes(5n), // itemCount == 5
    hexToBytes('0x68dda756e6568b743d4001ac91a089640cc34840'),
    u16BEBytes(titleBytes.length),
    titleBytes
  );
  const dm3 = decodeDiligenceVaultMetaHex(bytesToHex(v3Meta, true));
  assert.equal(dm3.itemCount, 5);
  assert.equal(dm3.ownerIdentityAddr, '0x68dda756e6568b743d4001ac91a089640cc34840');
  assert.equal(dm3.vaultTitle, 'Mano Personal Vault');

  const itTitle = utf8ToBytes('Q4 Bundle');
  const itKind = utf8ToBytes('slx/archive-zip');
  const itWire = concatBytes(
    u64BEBytes(7n),
    u64BEBytes(1n),
    new Uint8Array([1]),
    u64BEBytes(BigInt(zipBytes.length)),
    new Uint8Array([0, 0, 0x40, 0x00]), // 16384
    u64BEBytes(BigInt(enc.chunkCount)),
    u64BEBytes(100n),
    u64BEBytes(100n),
    u64BEBytes(2n),
    hexToBytes(enc.ciphertextMerkleRoot),
    hexToBytes('0x68dda756e6568b743d4001ac91a089640cc34840'),
    new Uint8Array([2]), // GRANTED
    u64BEBytes(1n),
    u64BEBytes(0n),
    u64BEBytes(99n),
    u64BEBytes(101n),
    u16BEBytes(itTitle.length),
    u16BEBytes(itKind.length),
    u16BEBytes(0),
    u16BEBytes(adminWrap60.length),
    u16BEBytes(0),
    itTitle,
    itKind,
    adminWrap60
  );
  const decIt = decodeVaultItemHex(bytesToHex(itWire, true));
  assert.equal(decIt.itemId, 7);
  assert.equal(decIt.chunkSize, 16_384);
  assert.equal(decIt.isArchive, true);
  assert.equal(decIt.ciphertextMerkleRoot, enc.ciphertextMerkleRoot.toLowerCase());
}

// 37. Multi-Subnet Unified-Keypair Wallet State, HfsReplicaRegistry 268B Wire Codec & Single-Active-Subnet Reconciliation
{
  const {
    SlxWalletManager,
    REPLICA_FLAGS,
    HFS_REPLICA_CODE_HASH,
    HFS_REPLICA_WIRE_REC_LEN,
    chainUuidToBytes16,
    chainUuidToWord32Hex,
    decodeChainUuidWordHex,
    computeHfsGenesisLineageId,
    signHfsReplicaAttestation,
    HfsReplicaAbi,
    decodeHfsReplicaHex,
    decodeHfsReplicasBatchHex,
    reconcileCrossSubnetHfsCatalog,
    encodeHfsTypeId,
    recoverSecp256k1Address,
  } = await import('../src/index.js');

  assert.equal(
    HFS_REPLICA_CODE_HASH,
    '0x7beeb2b6f90de167bf697565fefe26d3222c8d9fb8041b557c19f0c172b4db52'
  );
  assert.equal(HFS_REPLICA_WIRE_REC_LEN, 268);

  const s1Uuid = '6nevvmzampnbdcs0b4mzg2w0ya';
  const s2Uuid = '56h3rajq0dv4qbw2mnwmayqzwr';
  const s3Uuid = '38r4x9p2m1k7q5v8n2w6t4y0zb';

  // 1. Unified Keypair Across Subnets with Isolated Per-Subnet IdentityRecords
  const unifiedPriv = generatePrivateKeyHex();
  const w = new SlxWalletManager({
    privateKey: unifiedPriv,
    activeSubnet: { chainUuid: s1Uuid },
  });
  const myEoa = w.keypair.address.toLowerCase();
  const s1IdAddr = '0x1111111111111111111111111111111111111111';
  const s2IdAddr = '0x2222222222222222222222222222222222222222';

  w.saveIdentityRecord(
    {
      identityAddr: s1IdAddr,
      nickname: 'mano_s1',
      fullName: 'Mano Subnet One',
    },
    myEoa,
    { chainUuid: s1Uuid }
  );
  w.saveIdentityRecord(
    {
      identityAddr: s2IdAddr,
      nickname: 'mano_s2',
      fullName: 'Mano Subnet Two',
    },
    myEoa,
    { chainUuid: s2Uuid }
  );

  assert.equal(w.getIdentityRecord(myEoa, { chainUuid: s1Uuid }).identityAddr, s1IdAddr);
  assert.equal(w.getIdentityRecord(myEoa, { chainUuid: s1Uuid }).fullName, 'Mano Subnet One');
  assert.equal(w.getIdentityRecord(myEoa, { chainUuid: s2Uuid }).identityAddr, s2IdAddr);
  assert.equal(w.getIdentityRecord(myEoa, { chainUuid: s2Uuid }).fullName, 'Mano Subnet Two');

  w.setActiveSubnetContext({ chainUuid: s2Uuid });
  assert.equal(w.getIdentityRecord().identityAddr, s2IdAddr);
  assert.equal(Object.keys(w.getAllSubnetIdentities()).length, 2);

  // Clearing Subnet 2 record MUST NEVER wipe Subnet 1's IdentityRecord!
  w.clearIdentityRecord(myEoa, { chainUuid: s2Uuid });
  assert.equal(w.getIdentityRecord(myEoa, { chainUuid: s2Uuid }), null);
  assert.equal(w.getIdentityRecord(myEoa, { chainUuid: s1Uuid }).identityAddr, s1IdAddr);
  assert.equal(w.getIdentityRecord(myEoa, { chainUuid: s1Uuid }).fullName, 'Mano Subnet One');
  assert.equal(w.keypair.privateKey, deriveKeypairInfo(unifiedPriv).privateKey);

  // 2. ChainUuid word32 & 175-byte `SLX_HFS_REPLICA_ATTEST_V1:` controller signature verification
  const w32 = chainUuidToWord32Hex(s1Uuid);
  assert.equal(decodeChainUuidWordHex(w32), s1Uuid);

  const s1Vault = '0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
  const s2Vault = '0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
  const s3Vault = '0xcccccccccccccccccccccccccccccccccccccccc';
  const lid = computeHfsGenesisLineageId(s1Uuid, s1Vault);
  assert.equal(lid.length, 66);

  const att = signHfsReplicaAttestation(unifiedPriv, {
    replicaFlag: REPLICA_FLAGS.MIRROR_COPY,
    lineageIdHex: lid,
    originChainUuid: s1Uuid,
    originAddr: s1Vault,
    prevOrActiveChainUuid: s1Uuid,
    prevOrActiveAddr: s1Vault,
    targetChainUuid: s2Uuid,
    targetAddr: s2Vault,
    migrationEpoch: 0,
  });
  assert.equal(att.preimage175.length, 175);
  assert.equal(att.sig65Bytes.length, 65);
  if (typeof recoverSecp256k1Address === 'function') {
    assert.equal(
      recoverSecp256k1Address(att.digest32, att.sig65Bytes).toLowerCase(),
      myEoa
    );
  }

  // 3. 268-byte Wire Encoder/Decoder Roundtrip (`decodeHfsReplicaHex` + `decodeHfsReplicasBatchHex`)
  const buildWire268 = ({
    explicit = true,
    flag = REPLICA_FLAGS.MIRROR_COPY,
    contractAddr,
    localUuid,
    lineageIdHex,
    typeName = 'DILIGENCE_VAULT',
    epoch = 0,
    block = 100,
    ctrlEoa = myEoa,
    ctrlId = s1IdAddr,
    originUuid = s1Uuid,
    originAddr = s1Vault,
    activeUuid = s1Uuid,
    activeAddr = s1Vault,
    prevUuid = s1Uuid,
    prevAddr = s1Vault,
  }) => {
    const b = new Uint8Array(268);
    b[0] = explicit ? 1 : 0;
    b[1] = flag;
    b[2] = flag === 2 || flag === 4 ? 1 : 0;
    b.set(hexToBytes(contractAddr), 4);
    b.set(chainUuidToBytes16(localUuid), 24);
    b.set(hexToBytes(lineageIdHex), 40);
    b.set(hexToBytes(encodeHfsTypeId(typeName)), 72);
    b.set(u64BEBytes(BigInt(epoch)), 104);
    b.set(u64BEBytes(BigInt(block)), 112);
    b.set(hexToBytes(ctrlEoa), 120);
    b.set(hexToBytes(ctrlId), 140);
    b.set(chainUuidToBytes16(originUuid), 160);
    b.set(hexToBytes(originAddr), 176);
    b.set(chainUuidToBytes16(activeUuid), 196);
    b.set(hexToBytes(activeAddr), 212);
    if (prevUuid) b.set(chainUuidToBytes16(prevUuid), 232);
    if (prevAddr) b.set(hexToBytes(prevAddr), 248);
    return b;
  };

  const w268 = buildWire268({
    flag: REPLICA_FLAGS.MIRROR_COPY,
    contractAddr: s2Vault,
    localUuid: s2Uuid,
    lineageIdHex: lid,
  });
  const decSingle = decodeHfsReplicaHex(bytesToHex(w268, true));
  assert.equal(decSingle.explicit, true);
  assert.equal(decSingle.replicaFlag, REPLICA_FLAGS.MIRROR_COPY);
  assert.equal(decSingle.isCopy, true);
  assert.equal(decSingle.isWritable, false);
  assert.equal(decSingle.localChainUuid, s2Uuid);
  assert.equal(decSingle.originChainUuid, s1Uuid);
  assert.equal(decSingle.activeChainUuid, s1Uuid);
  assert.equal(decSingle.typeName, 'DILIGENCE_VAULT');

  const batchHdr = new Uint8Array([0, 0, 0, 1]);
  const decBatch = decodeHfsReplicasBatchHex(bytesToHex(concatBytes(batchHdr, w268), true));
  assert.equal(decBatch.length, 1);
  assert.equal(decBatch[0].contractAddr, s2Vault);

  // Verify ABI builders produce non-empty 4B-selector calldata
  assert.ok(HfsReplicaAbi.registerPrimary(s1Vault, 'DILIGENCE_VAULT', s1IdAddr).startsWith('0x'));
  assert.ok(
    HfsReplicaAbi.registerCopy({
      contractAddr: s2Vault,
      typeIdOrName: 'DILIGENCE_VAULT',
      copyFlag: REPLICA_FLAGS.MIRROR_COPY,
      lineageIdHex: lid,
      originChainUuid: s1Uuid,
      originAddr: s1Vault,
      activeChainUuid: s1Uuid,
      activeAddr: s1Vault,
      migrationEpoch: 0,
      controllerEoa: myEoa,
      controllerIdentity: s2IdAddr,
      sig65Bytes: att.sig65Bytes,
    }).startsWith('0x')
  );
  assert.ok(
    HfsReplicaAbi.migrateOut({
      contractAddr: s1Vault,
      typeIdOrName: 'DILIGENCE_VAULT',
      targetChainUuid: s2Uuid,
      targetAddr: s2Vault,
    }).startsWith('0x')
  );

  // 4. Single-Active-Subnet Lineage Reconciliation + Split-Brain Guard + Fake Duplicate Detection
  const s1PrimaryRec = decodeHfsReplicaHex(
    bytesToHex(
      buildWire268({
        flag: REPLICA_FLAGS.PRIMARY_ACTIVE,
        contractAddr: s1Vault,
        localUuid: s1Uuid,
        lineageIdHex: lid,
        prevUuid: '',
        prevAddr: '',
      }),
      true
    )
  );
  const s2PrematureActiveRec = decodeHfsReplicaHex(
    bytesToHex(
      buildWire268({
        flag: REPLICA_FLAGS.PRIMARY_ACTIVE,
        contractAddr: s2Vault,
        localUuid: s2Uuid,
        lineageIdHex: lid,
        epoch: 1,
        activeUuid: s2Uuid,
        activeAddr: s2Vault,
        prevUuid: s1Uuid,
        prevAddr: s1Vault,
      }),
      true
    )
  );

  // 4a. While S1 is still PRIMARY_ACTIVE, S2 claiming epoch=1 is demoted to UNFINALIZED_MIGRATION!
  const splitCheck = reconcileCrossSubnetHfsCatalog(
    [
      {
        subnet: { key: 'subnet1', name: 'Subnet 1', shortLabel: 'S1', chainUuid: s1Uuid },
        typeName: 'DILIGENCE_VAULT',
        items: [{ primaryAddr: s1Vault, label: 'Mano Sovereign Archive', creatorEoa: myEoa, createdBlock: 10 }],
        replicasByAddr: new Map([[s1Vault, s1PrimaryRec]]),
      },
      {
        subnet: { key: 'subnet2', name: 'Subnet 2', shortLabel: 'S2', chainUuid: s2Uuid },
        typeName: 'DILIGENCE_VAULT',
        items: [{ primaryAddr: s2Vault, label: 'Mano Sovereign Archive', creatorEoa: myEoa, createdBlock: 20 }],
        replicasByAddr: new Map([[s2Vault, s2PrematureActiveRec]]),
      },
    ],
    { walletEoa: myEoa }
  );
  assert.equal(splitCheck.bySubnetAddr.get(`${s1Uuid}:${s1Vault}`).effectiveStatus, 'PRIMARY_ACTIVE');
  assert.equal(splitCheck.bySubnetAddr.get(`${s1Uuid}:${s1Vault}`).isWritable, true);
  assert.equal(
    splitCheck.bySubnetAddr.get(`${s2Uuid}:${s2Vault}`).effectiveStatus,
    'UNFINALIZED_MIGRATION'
  );
  assert.equal(splitCheck.bySubnetAddr.get(`${s2Uuid}:${s2Vault}`).isWritable, false);

  // 4b. Once S1 executes `migrateOut` (MIGRATED_OUT = 3), S2 becomes sole PRIMARY_ACTIVE,
  //     S3 MIRROR_COPY automatically points to S2, and an unflagged S3 duplicate by a stranger key is flagged!
  const s1MigratedRec = decodeHfsReplicaHex(
    bytesToHex(
      buildWire268({
        flag: REPLICA_FLAGS.MIGRATED_OUT,
        contractAddr: s1Vault,
        localUuid: s1Uuid,
        lineageIdHex: lid,
        epoch: 1,
        activeUuid: s2Uuid,
        activeAddr: s2Vault,
      }),
      true
    )
  );
  const s3MirrorRec = decodeHfsReplicaHex(
    bytesToHex(
      buildWire268({
        flag: REPLICA_FLAGS.MIRROR_COPY,
        contractAddr: s3Vault,
        localUuid: s3Uuid,
        lineageIdHex: lid,
        epoch: 0,
        activeUuid: s1Uuid, // stale pointer on S3 resolved to S2 automatically!
        activeAddr: s1Vault,
      }),
      true
    )
  );
  const fakeAddr = '0xdddddddddddddddddddddddddddddddddddddddd';
  const strangerEoa = '0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee';

  const migCheck = reconcileCrossSubnetHfsCatalog(
    [
      {
        subnet: { key: 'subnet1', name: 'Subnet 1', shortLabel: 'S1', chainUuid: s1Uuid },
        typeName: 'DILIGENCE_VAULT',
        items: [{ primaryAddr: s1Vault, label: 'Mano Sovereign Archive', creatorEoa: myEoa, createdBlock: 10 }],
        replicasByAddr: new Map([[s1Vault, s1MigratedRec]]),
      },
      {
        subnet: { key: 'subnet2', name: 'Subnet 2', shortLabel: 'S2', chainUuid: s2Uuid },
        typeName: 'DILIGENCE_VAULT',
        items: [{ primaryAddr: s2Vault, label: 'Mano Sovereign Archive', creatorEoa: myEoa, createdBlock: 20 }],
        replicasByAddr: new Map([[s2Vault, s2PrematureActiveRec]]),
      },
      {
        subnet: { key: 'subnet3', name: 'Subnet 3', shortLabel: 'S3', chainUuid: s3Uuid },
        typeName: 'DILIGENCE_VAULT',
        items: [
          { primaryAddr: s3Vault, label: 'Mano Sovereign Archive', creatorEoa: myEoa, createdBlock: 25 },
          { primaryAddr: fakeAddr, label: 'Mano Sovereign Archive', creatorEoa: strangerEoa, createdBlock: 99 },
        ],
        replicasByAddr: new Map([[s3Vault, s3MirrorRec]]),
      },
    ],
    { walletEoa: myEoa }
  );

  const eS1 = migCheck.bySubnetAddr.get(`${s1Uuid}:${s1Vault}`);
  const eS2 = migCheck.bySubnetAddr.get(`${s2Uuid}:${s2Vault}`);
  const eS3 = migCheck.bySubnetAddr.get(`${s3Uuid}:${s3Vault}`);
  const eFake = migCheck.bySubnetAddr.get(`${s3Uuid}:${fakeAddr}`);

  assert.equal(eS1.effectiveStatus, 'MIGRATED_OUT');
  assert.equal(eS1.isWritable, false);
  assert.equal(eS1.activeTarget.chainUuid, s2Uuid);

  assert.equal(eS2.effectiveStatus, 'PRIMARY_ACTIVE');
  assert.equal(eS2.isWritable, true);
  assert.equal(eS2.isCopy, false);

  assert.equal(eS3.effectiveStatus, 'MIRROR_COPY');
  assert.equal(eS3.isCopy, true);
  assert.equal(eS3.isWritable, false);
  assert.equal(eS3.activeTarget.chainUuid, s2Uuid);
  assert.equal(eS3.activeTarget.contractAddr, s2Vault);

  assert.equal(eFake.effectiveStatus, 'UNVERIFIED_COPY_DIFF_KEY');
}

console.log('✅ @superlexicon/sdk unit test suite passed (37/37 test groups)!'),
process.exit(0);
