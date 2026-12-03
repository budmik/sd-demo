import { generateKeyPairSync } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import * as bbs from '@digitalbazaar/bbs-signatures';
import { createKeyBindingPresentation, issueCredential, verifyPresentation } from './jwtCore.ts';

const CIPHERSUITE = 'BLS12-381-SHA-256' as const;
const ISSUER_DID = 'did:web:bsu.by';
const ISSUER_KID = 'did:web:bsu.by#key-1';
const VCT = 'https://bsu.by/credentials/StudentIdCard/v1';
const AUD = 'https://library.bsu.by';

const BASE_STUDENT_CLAIMS: Record<string, unknown> = {
  last_name: 'Будник',
  first_name: 'Михаил',
  birth_date: '2007-07-10',
  is_adult: true,
  faculty: 'ФПМИ',
  course: 3,
  id_number: '2423311',
  education_form: 'дневная',
  funding_type: 'платная',
  average_score: 8.3,
};

function buildClaimsOfSize(L: number): Record<string, unknown> {
  const entries = Object.entries(BASE_STUDENT_CLAIMS);
  const result: Record<string, unknown> = {};

  if (L <= entries.length) {
    result.is_adult = true;
    result.faculty = 'ФПМИ';
    for (const [k, v] of entries) {
      if (Object.keys(result).length >= L) break;
      if (!(k in result)) result[k] = v;
    }
    return result;
  }

  for (const [k, v] of entries) result[k] = v;
  for (let i = entries.length + 1; i <= L; i += 1) {
    result[`extra_attr_${i}`] = `value_sample_${i}`;
  }
  return result;
}

function percentile(sorted: number[], p: number): number {
  const idx = Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length));
  return sorted[idx];
}

async function runSizeScaling(): Promise<void> {
  console.log('--- (3.3) ---');

  const encoder = new TextEncoder();
  const issuerKeys = generateKeyPairSync('ed25519');
  const holderKeys = generateKeyPairSync('ed25519');
  const holderJwk = holderKeys.publicKey.export({ format: 'jwk' });
  const bbsKeys = await bbs.generateKeyPair({ ciphersuite: CIPHERSUITE });
  const bbsHeader = encoder.encode('iss=did:web:bsu.by;vct=StudentIdCard;exp=2029-08-01');
  const bbsPresentationHeader = encoder.encode('aud=https://library.bsu.by;nonce=9f8e7d6c5b4a3210');

  for (const L of [5, 10, 20, 50]) {
    const claims = buildClaimsOfSize(L);
    // SD-JWT+KB
    const cred = issueCredential({
      issuerDid: ISSUER_DID,
      issuerKeyId: ISSUER_KID,
      issuerPrivateKey: issuerKeys.privateKey,
      holderPublicJwk: holderJwk,
      vct: VCT,
      claims: claims,
      decoyCount: 2,
    });
    const vp = createKeyBindingPresentation(cred, {
      claimsToDisclose: ['is_adult', 'faculty'],
      holderPrivateKey: holderKeys.privateKey,
      verifierAudience: AUD,
      verifierNonce: '9f8e7d6c5b4a3210',
    });
    // BBS
    const entries = Object.entries(claims);
    const messages = entries.map(([k, v]) => encoder.encode(`${k}:${String(v)}`));
    const disclosedIndexes = [
      entries.findIndex(([k]) => k === 'is_adult'),
      entries.findIndex(([k]) => k === 'faculty'),
    ].sort((a, b) => a - b);

    const signature = await bbs.sign({
      secretKey: bbsKeys.secretKey,
      publicKey: bbsKeys.publicKey,
      header: bbsHeader,
      messages,
      ciphersuite: CIPHERSUITE,
    });
    const proof = await bbs.deriveProof({
      publicKey: bbsKeys.publicKey,
      signature: signature,
      header: bbsHeader,
      messages,
      presentationHeader: bbsPresentationHeader,
      disclosedMessageIndexes: disclosedIndexes,
      ciphersuite: CIPHERSUITE,
    });

    const ratio = (vp.length / proof.length).toFixed(2);
    console.log(
      `L=${String(L).padEnd(2)} | Issuer-JWT: ${cred.issuerJwt.length} байт | SD-JWT + KB: ${vp.length} байт | BBS: ${proof.length} байт | Отношение: ${ratio}x`,
    );
  }
}

async function runTimingBenchmarks(): Promise<void> {
  console.log('\n--- (3.4) ---');

  const issuerKeys = generateKeyPairSync('ed25519');
  const holderKeys = generateKeyPairSync('ed25519');
  const holderJwk = holderKeys.publicKey.export({ format: 'jwk' });

  const sdIssue: number[] = [];
  const sdPresent: number[] = [];
  const sdVerify: number[] = [];

  for (let i = 0; i < 1100; i += 1) {
    const t0 = performance.now();
    const cred = issueCredential({
      issuerDid: ISSUER_DID,
      issuerKeyId: ISSUER_KID,
      issuerPrivateKey: issuerKeys.privateKey,
      holderPublicJwk: holderJwk,
      vct: VCT,
      claims: BASE_STUDENT_CLAIMS,
      decoyCount: 2,
    });
    const t1 = performance.now();

    const vp = createKeyBindingPresentation(cred, {
      claimsToDisclose: ['is_adult', 'faculty'],
      holderPrivateKey: holderKeys.privateKey,
      verifierAudience: AUD,
      verifierNonce: `nonce-${i}`,
    });
    const t2 = performance.now();

    verifyPresentation(vp, issuerKeys.publicKey, {
      expectedIssuer: ISSUER_DID,
      expectedVct: VCT,
      expectedAudience: AUD,
      expectedNonce: `nonce-${i}`,
    });
    const t3 = performance.now();

    if (i >= 100) {
      sdIssue.push(t1 - t0);
      sdPresent.push(t2 - t1);
      sdVerify.push(t3 - t2);
    }
  }

  const encoder = new TextEncoder();
  const bbsKeys = await bbs.generateKeyPair({ ciphersuite: CIPHERSUITE });
  const entries = Object.entries(BASE_STUDENT_CLAIMS);
  const messages = entries.map(([k, v]) => encoder.encode(`${k}:${String(v)}`));
  const disclosedIndexes = [3, 4]; // is_adult, faculty
  const disclosedMsgs = disclosedIndexes.map((idx) => messages[idx]);
  const bbsHeader = encoder.encode('iss=did:web:bsu.by;vct=StudentIdCard;exp=2029-08-01');

  const bbsSignTimes: number[] = [];
  const bbsDeriveTimes: number[] = [];
  const bbsVerifyTimes: number[] = [];

  for (let i = 0; i < 110; i += 1) {
    const ph = encoder.encode(`aud=https://library.bsu.by;nonce=n-${i}`);

    const t0 = performance.now();
    const sig = await bbs.sign({
      secretKey: bbsKeys.secretKey,
      publicKey: bbsKeys.publicKey,
      header: bbsHeader,
      messages,
      ciphersuite: CIPHERSUITE,
    });
    const t1 = performance.now();

    const proof = await bbs.deriveProof({
      publicKey: bbsKeys.publicKey,
      signature: sig,
      header: bbsHeader,
      messages,
      presentationHeader: ph,
      disclosedMessageIndexes: disclosedIndexes,
      ciphersuite: CIPHERSUITE,
    });
    const t2 = performance.now();

    const ok = await bbs.verifyProof({
      publicKey: bbsKeys.publicKey,
      proof,
      header: bbsHeader,
      presentationHeader: ph,
      disclosedMessages: disclosedMsgs,
      disclosedMessageIndexes: disclosedIndexes,
      ciphersuite: CIPHERSUITE,
    });
    const t3 = performance.now();

    if (!ok) throw new Error('верификация BBS провалилась');

    if (i >= 10) {
      bbsSignTimes.push(t1 - t0);
      bbsDeriveTimes.push(t2 - t1);
      bbsVerifyTimes.push(t3 - t2);
    }
  }

  const rows: Array<[string, number[]]> = [
    ['SD-JWT+KB, эмиссия', sdIssue],
    ['SD-JWT+KB, предъявление', sdPresent],
    ['SD-JWT+KB, верификация', sdVerify],
    ['BBS, эмиссия', bbsSignTimes],
    ['BBS, предъявление', bbsDeriveTimes],
    ['BBS, верификация', bbsVerifyTimes],
  ];

  for (const [label, data] of rows) {
    const sorted = [...data].sort((a, b) => a - b);
    const p50 = percentile(sorted, 50).toFixed(3);
    const p95 = percentile(sorted, 95).toFixed(3);
    console.log(`${label.padEnd(25)} | p50 = ${p50} мс | p95 = ${p95} мс`);
  }
}

await runSizeScaling();
await runTimingBenchmarks();