import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import {
  createKeyBindingPresentation,
  issueCredential,
  sha256Base64Url,
  verifyPresentation,
  type VerificationPolicy,
} from '../src/jwtCore.ts';

const ISSUER_DID = 'did:web:bsu.by';
const ISSUER_KID = 'did:web:bsu.by#key-1';
const VCT = 'https://bsu.by/credentials/StudentIdCard/v1';
const LIBRARY_AUD = 'https://library.bsu.by';
const NONCE = '9f8e7d6c5b4a3210';
const BASE_NOW = Math.floor(Date.now() / 1000);

const STUDENT_CLAIMS = {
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

function setupScenario() {
  const issuerKeys = generateKeyPairSync('ed25519');
  const holderKeys = generateKeyPairSync('ed25519');
  const holderPublicJwk = holderKeys.publicKey.export({ format: 'jwk' });

  const credential = issueCredential({
    issuerDid: ISSUER_DID,
    issuerKeyId: ISSUER_KID,
    issuerPrivateKey: issuerKeys.privateKey,
    holderPublicJwk,
    vct: VCT,
    claims: STUDENT_CLAIMS,
    decoyCount: 2,
    ttlSeconds: 365 * 24 * 3600,
    nowSeconds: BASE_NOW - 86400,
  });

  const validPresentation = createKeyBindingPresentation(credential, {
    claimsToDisclose: ['is_adult', 'faculty'],
    holderPrivateKey: holderKeys.privateKey,
    verifierAudience: LIBRARY_AUD,
    verifierNonce: NONCE,
    nowSeconds: BASE_NOW,
  });

  const policy: VerificationPolicy = {
    expectedIssuer: ISSUER_DID,
    expectedVct: VCT,
    expectedAudience: LIBRARY_AUD,
    expectedNonce: NONCE,
    maxKbJwtAgeSeconds: 300,
    nowSeconds: BASE_NOW + 5,
  };

  return { issuerKeys, holderKeys, holderPublicJwk, credential, validPresentation, policy };
}

describe('позитивная и негативная верификация цифрового студенческого билета (SD-JWT+KB)', () => {
  it('0. позитивный сценарий (раскрывает только faculty и is_adult, скрывая остальные 8 полей)', () => {
    const { issuerKeys, validPresentation, policy } = setupScenario();
    const result = verifyPresentation(validPresentation, issuerKeys.publicKey, policy);

    assert.equal(result.issuer, ISSUER_DID);
    assert.equal(result.vct, VCT);
    assert.deepEqual(result.disclosedClaims, {
      is_adult: true,
      faculty: 'ФПМИ',
    });
    assert.equal('last_name' in result.disclosedClaims, false);
    assert.equal('average_score' in result.disclosedClaims, false);
  });

  it('1. блокирует подделку атрибута в Disclosure без отбрасывания', () => {
    const { issuerKeys, validPresentation, policy } = setupScenario();
    const parts = validPresentation.split('~');
    const tamperedDisclosure = Buffer.from(
      JSON.stringify(['rWB9MDOxwTye4VsBepgKNg', 'faculty', 'ЭФ']),
      'utf-8',
    ).toString('base64url');

    parts[2] = tamperedDisclosure;
    assert.throws(
      () => verifyPresentation(parts.join('~'), issuerKeys.publicKey, policy),
      /TAMPERED_DISCLOSURE/,
    );
  });

  it('2а. блокирует повторное предъявление с неверным nonce', () => {
    const { issuerKeys, validPresentation, policy } = setupScenario();
    assert.throws(
      () =>
        verifyPresentation(validPresentation, issuerKeys.publicKey, {
          ...policy,
          expectedNonce: '0000000000000000',
        }),
      /SESSION_BINDING_MISMATCH/,
    );
  });

  it('2б. блокирует пересылку предъявления другому верификатору (подмена aud)', () => {
    const { issuerKeys, validPresentation, policy } = setupScenario();
    assert.throws(
      () =>
        verifyPresentation(validPresentation, issuerKeys.publicKey, {
          ...policy,
          expectedAudience: 'https://artmuseum.by',
        }),
      /SESSION_BINDING_MISMATCH/,
    );
  });

  it('3. блокирует снятие привязки ключа', () => {
    const { issuerKeys, validPresentation, policy } = setupScenario();
    const parts = validPresentation.split('~');
    const stripped = `${parts.slice(0, -1).join('~')}~`;

    assert.throws(
      () => verifyPresentation(stripped, issuerKeys.publicKey, policy),
      /MISSING_KB_JWT/,
    );
  });

  it('4а. блокирует удаление валидного Disclosure (нарушение sd_hash)', () => {
    const { issuerKeys, validPresentation, policy } = setupScenario();
    const parts = validPresentation.split('~');
    const dropped = [parts[0], parts[1], parts[3]].join('~');

    assert.throws(
      () => verifyPresentation(dropped, issuerKeys.publicKey, policy),
      /SD_HASH_MISMATCH/,
    );
  });

  it('4б. блокирует инъекцию лишнего Disclosure из того же билета', () => {
    const { issuerKeys, credential, validPresentation, policy } = setupScenario();
    const parts = validPresentation.split('~');
    const injected = [
      parts[0],
      parts[1],
      parts[2],
      credential.disclosuresByName.course,
      parts[3],
    ].join('~');

    assert.throws(
      () => verifyPresentation(injected, issuerKeys.publicKey, policy),
      /SD_HASH_MISMATCH/,
    );
  });

  it('5а. блокирует дублирование дайджестов в массиве _sd', () => {
    const { issuerKeys, holderKeys, holderPublicJwk, credential, policy } = setupScenario();
    const isAdult = credential.disclosuresByName.is_adult;
    const dupDigest = sha256Base64Url(isAdult);

    const headerBase64 = Buffer.from(
      JSON.stringify({ alg: 'EdDSA', typ: 'dc+sd-jwt', kid: ISSUER_KID }),
    ).toString('base64url');
    const payloadBase64 = Buffer.from(
      JSON.stringify({
        iss: ISSUER_DID,
        vct: VCT,
        iat: BASE_NOW - 100,
        exp: BASE_NOW + 3600,
        _sd_alg: 'sha-256',
        _sd: [dupDigest, dupDigest],
        cnf: { jwk: holderPublicJwk },
      }),
    ).toString('base64url');
    const signatureBase64 = sign(null, Buffer.from(`${headerBase64}.${payloadBase64}`, 'ascii'), issuerKeys.privateKey).toString(
      'base64url',
    );
    const badIssuerJwt = `${headerBase64}.${payloadBase64}.${signatureBase64}`;

    const badPresentation = createKeyBindingPresentation({
        compactSdJwt: `${badIssuerJwt}~${isAdult}~`,
        issuerJwt: badIssuerJwt,
        disclosuresByName: { is_adult: isAdult },
      }, {
      claimsToDisclose: ['is_adult'],
      holderPrivateKey: holderKeys.privateKey,
      verifierAudience: LIBRARY_AUD,
      verifierNonce: NONCE,
      nowSeconds: BASE_NOW,
    });

    assert.throws(
      () => verifyPresentation(badPresentation, issuerKeys.publicKey, policy),
      /DUPLICATE_DIGEST_IN_SD/,
    );
  });

  it('5б. блокирует коллизию имён атрибутов (два Disclosure с ключом faculty)', () => {
    const { issuerKeys, holderKeys, holderPublicJwk, credential, policy } = setupScenario();
    const faculty1 = credential.disclosuresByName.faculty;
    const faculty2 = Buffer.from(
      JSON.stringify(['SECOND_SALT_1234567890', 'faculty', 'ЭФ']),
      'utf-8',
    ).toString('base64url');

    const headerBase64 = Buffer.from(
      JSON.stringify({ alg: 'EdDSA', typ: 'dc+sd-jwt', kid: ISSUER_KID }),
    ).toString('base64url');
    const payloadBase64 = Buffer.from(
      JSON.stringify({
        iss: ISSUER_DID,
        vct: VCT,
        iat: BASE_NOW - 100,
        exp: BASE_NOW + 3600,
        _sd_alg: 'sha-256',
        _sd: [sha256Base64Url(faculty1), sha256Base64Url(faculty2)].sort(),
        cnf: { jwk: holderPublicJwk },
      }),
    ).toString('base64url');
    const signatureBase64 = sign(null, Buffer.from(`${headerBase64}.${payloadBase64}`, 'ascii'), issuerKeys.privateKey).toString(
      'base64url',
    );
    const collidingIssuerJwt = `${headerBase64}.${payloadBase64}.${signatureBase64}`;

    const sdPart = `${collidingIssuerJwt}~${faculty1}~${faculty2}~`;
    const kbHeader = Buffer.from(JSON.stringify({ alg: 'EdDSA', typ: 'kb+jwt' })).toString('base64url');
    const kbPayload = Buffer.from(
      JSON.stringify({
        nonce: NONCE,
        aud: LIBRARY_AUD,
        iat: BASE_NOW,
        sd_hash: sha256Base64Url(sdPart),
      }),
    ).toString('base64url');
    const kbSignature = sign(null, Buffer.from(`${kbHeader}.${kbPayload}`, 'ascii'), holderKeys.privateKey).toString(
      'base64url',
    );

    assert.throws(
      () => verifyPresentation(`${sdPart}${kbHeader}.${kbPayload}.${kbSignature}`, issuerKeys.publicKey, policy),
      /CLAIM_NAME_COLLISION/,
    );
  });

  it('6. блокирует атаку понижения алгоритма', () => {
    const { issuerKeys, validPresentation, policy } = setupScenario();
    const parts = validPresentation.split('~');
    const [, payloadBase64] = parts[0].split('.');
    const noneHeader = Buffer.from(JSON.stringify({ alg: 'none', typ: 'dc+sd-jwt' })).toString(
      'base64url',
    );
    parts[0] = `${noneHeader}.${payloadBase64}.`;

    assert.throws(
      () => verifyPresentation(parts.join('~'), issuerKeys.publicKey, policy),
      /INVALID_ISSUER_HEADER/,
    );
  });

  it('7а. блокирует просроченный студенческий билет', () => {
    const { issuerKeys, validPresentation, policy } = setupScenario();
    assert.throws(
      () =>
        verifyPresentation(validPresentation, issuerKeys.publicKey, {
          ...policy,
          nowSeconds: BASE_NOW + 400 * 24 * 3600,
        }),
      /CREDENTIAL_EXPIRED/,
    );
  });

  it('7б. блокирует устаревший KB-JWT (превышено окно свежести)', () => {
    const { issuerKeys, validPresentation, policy } = setupScenario();
    assert.throws(
      () =>
        verifyPresentation(validPresentation, issuerKeys.publicKey, {
          ...policy,
          nowSeconds: BASE_NOW + 301,
        }),
      /STALE_KB_JWT/,
    );
  });
});