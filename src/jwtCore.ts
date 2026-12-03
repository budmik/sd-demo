import {
  createHash,
  createPublicKey,
  randomBytes,
  sign,
  timingSafeEqual,
  verify,
  type JsonWebKey,
  type KeyObject,
} from 'node:crypto';

// типы данных
export interface IssuerJwtHeader {
  alg: 'EdDSA';
  typ: 'dc+sd-jwt';
  kid: string;
}

export interface IssuerJwtPayload {
  iss: string;
  vct: string;
  iat: number;
  exp: number;
  _sd_alg: 'sha-256';
  _sd: string[];
  cnf: {
    jwk: JsonWebKey;
  };
  [key: string]: unknown;
}

export interface KeyBindingJwtHeader {
  alg: 'EdDSA';
  typ: 'kb+jwt';
}

export interface KeyBindingJwtPayload {
  nonce: string;
  aud: string;
  iat: number;
  sd_hash: string;
}

export interface IssuedCredential {
  // <Issuer-JWT>~<D1>~...~<DL>~
  compactSdJwt: string;
  // подписанная часть токена
  issuerJwt: string;
  // имя атрибута -> строка разглашения (base64url)
  disclosuresByName: Record<string, string>;
}

export interface VerificationPolicy {
  expectedIssuer: string;
  expectedVct: string;
  expectedAudience: string;
  expectedNonce: string;
  // максимальный возраст KB-JWT в секундах (300с)
  maxKbJwtAgeSeconds?: number;
  nowSeconds?: number;
}

export interface VerificationResult {
  issuer: string;
  vct: string;
  disclosedClaims: Record<string, unknown>;
}

// вспомогательные функции
const toBase64Url = (input: string | Buffer): string => {
  const buf = typeof input === 'string' ? Buffer.from(input, 'utf-8') : input;
  return buf.toString('base64url');
}

const fromBase64UrlJson = <T>(segment: string, errorCode: string): T => {
  try { return JSON.parse(Buffer.from(segment, 'base64url').toString('utf-8')) as T; } 
  catch { throw new Error(`некорректный формат (${errorCode})`); }
}

export const sha256Base64Url = (asciiInput: string): string => createHash('sha256').update(asciiInput, 'ascii').digest('base64url');

function signEd25519Jws(header: object, payload: object, privateKey: KeyObject): string {
  const encodedHeader = toBase64Url(JSON.stringify(header));
  const encodedPayload = toBase64Url(JSON.stringify(payload));
  const signingInput = `${encodedHeader}.${encodedPayload}`;
  const signature = sign(null, Buffer.from(signingInput, 'ascii'), privateKey);
  return `${signingInput}.${signature.toString('base64url')}`;
}

function constantTimeEqualsAscii(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'ascii');
  const bufB = Buffer.from(b, 'ascii');
  return bufA.length === bufB.length && timingSafeEqual(bufA, bufB);
}

// --- эмиссия документа (БГУ) ---

export function issueCredential(params: {
  issuerDid: string;
  issuerKeyId: string;
  issuerPrivateKey: KeyObject;
  holderPublicJwk: JsonWebKey;
  vct: string;
  claims: Record<string, unknown>;
  decoyCount?: number;
  ttlSeconds?: number;
  nowSeconds?: number;
}): IssuedCredential {
  const now = params.nowSeconds ?? Math.floor(Date.now() / 1000);
  const ttl = params.ttlSeconds ?? 365 * 24 * 3600;
  const decoyCount = params.decoyCount ?? 2;

  const disclosuresByName: Record<string, string> = {};
  const digests: string[] = [];

  // соль + disclosure
  for (const [claimName, claimValue] of Object.entries(params.claims)) {
    if (claimName === '_sd' || claimName === '...') {
      throw new Error(`запрещённое имя атрибута "${claimName}" (FORBIDDEN_CLAIM_NAME)`);
    }
    const salt = randomBytes(16).toString('base64url');
    const disclosureJson = JSON.stringify([salt, claimName, claimValue]);
    const encodedDisclosure = toBase64Url(disclosureJson);

    disclosuresByName[claimName] = encodedDisclosure;
    digests.push(sha256Base64Url(encodedDisclosure));
  }

  // ложные дайджесты для скрытия числа полей
  for (let i = 0; i < decoyCount; i += 1) {
    const decoyDigest = createHash('sha256').update(randomBytes(16)).digest('base64url');
    digests.push(decoyDigest);
  }

  // сортируем
  digests.sort();

  const header: IssuerJwtHeader = {
    alg: 'EdDSA',
    typ: 'dc+sd-jwt',
    kid: params.issuerKeyId,
  };

  const payload: IssuerJwtPayload = {
    iss: params.issuerDid,
    vct: params.vct,
    iat: now,
    exp: now + ttl,
    _sd_alg: 'sha-256',
    _sd: digests,
    cnf: { jwk: params.holderPublicJwk },
  };

  const issuerJwt = signEd25519Jws(header, payload, params.issuerPrivateKey);
  const allDisclosures = Object.values(disclosuresByName);
  const compactSdJwt =
    allDisclosures.length > 0
      ? `${issuerJwt}~${allDisclosures.join('~')}~`
      : `${issuerJwt}~`;

  return { compactSdJwt, issuerJwt, disclosuresByName };
}

// --- генерация представления (кошелёк студента) ---

export function createKeyBindingPresentation(credential: IssuedCredential, params: {
  claimsToDisclose: string[];
  holderPrivateKey: KeyObject;
  verifierAudience: string;
  verifierNonce: string;
  nowSeconds?: number;
}): string {
  const selectedDisclosures: string[] = [];

  for (const claimName of params.claimsToDisclose) {
    const disclosure = credential.disclosuresByName[claimName];
    if (!disclosure) throw new Error(`атрибут "${claimName}" отсутствует в удостоверении (CLAIM_NOT_FOUND)`);
    selectedDisclosures.push(disclosure);
  }

  let sdJwtPart = `${credential.issuerJwt}~`;
  if(selectedDisclosures.length) sdJwtPart += `${selectedDisclosures.join('~')}~`;

  const sdHash = sha256Base64Url(sdJwtPart);
  const now = params.nowSeconds ?? Math.floor(Date.now() / 1000);

  const kbHeader: KeyBindingJwtHeader = {
    alg: 'EdDSA',
    typ: 'kb+jwt',
  };

  const kbPayload: KeyBindingJwtPayload = {
    nonce: params.verifierNonce,
    aud: params.verifierAudience,
    iat: now,
    sd_hash: sdHash,
  };

  const kbJwt = signEd25519Jws(kbHeader, kbPayload, params.holderPrivateKey);
  return `${sdJwtPart}${kbJwt}`;
}

// --- верификация предъявления (музей, библиотека, т.д.) ---

export function verifyPresentation(
  presentation: string,
  issuerPublicKey: KeyObject,
  policy: VerificationPolicy,
): VerificationResult {
  const parts = presentation.split('~');
  if (parts.length < 2) throw new Error('отсутствуют разделители (INVALID_FORMAT)');

  const issuerJwt = parts[0];
  const kbJwt = parts[parts.length - 1];
  const disclosures = parts.slice(1, -1);
  if (!kbJwt) throw new Error('отсутствует Key Binding JWT (MISSING_KB_JWT)');

  const jwsParts = issuerJwt.split('.');
  if (jwsParts.length !== 3) throw new Error('некорректная структура эмитента (INVALID_ISSUER_JWS)');

  const [hdrB64, payB64, sigB64] = jwsParts;
  const header = fromBase64UrlJson<Partial<IssuerJwtHeader>>(hdrB64, 'INVALID_ISSUER_HEADER');
  const payload = fromBase64UrlJson<Partial<IssuerJwtPayload>>(payB64, 'INVALID_ISSUER_PAYLOAD');

  if (header.alg !== 'EdDSA' || header.typ !== 'dc+sd-jwt')
    throw new Error(
      `недопустимый алгоритм (${String(header.alg)}) или тип токена (${String(header.typ)}) (INVALID_ISSUER_HEADER)`,
    );

  const issuerSignatureValid = verify(
    null,
    Buffer.from(`${hdrB64}.${payB64}`, 'ascii'),
    issuerPublicKey,
    Buffer.from(sigB64, 'base64url'),
  );
  if (!issuerSignatureValid) throw new Error('подпись эмитента недействительна (INVALID_ISSUER_SIGNATURE)');

  const now = policy.nowSeconds ?? Math.floor(Date.now() / 1000);
  if (payload.iss !== policy.expectedIssuer || payload.vct !== policy.expectedVct) throw new Error('несовпадение эмитента или типа документа (ISSUER_OR_VCT_MISMATCH)');
  if (typeof payload.exp !== 'number' || now >= payload.exp) throw new Error('срок действия удостоверения истёк (CREDENTIAL_EXPIRED)');
  const sdAlg = payload._sd_alg ?? 'sha-256';
  if (sdAlg !== 'sha-256') throw new Error(`неподдерживаемый алгоритм "${String(sdAlg)}" (UNSUPPORTED_SD_ALG)`);

  if (!Array.isArray(payload._sd) || !payload._sd.every((item) => typeof item === 'string')) throw new Error('отсутствует массив _sd (MISSING_OR_INVALID_SD_ARRAY)');
  const sdSet = new Set<string>(payload._sd);
  if (sdSet.size !== payload._sd.length) throw new Error('в _sd обнаружены дубликаты дайджестов (DUPLICATE_DIGEST_IN_SD)');

  const disclosedClaims: Record<string, unknown> = {};
  const usedDigests = new Set<string>();

  for (const disc of disclosures) {
    if (!disc) throw new Error('пустой элемент disclosure (EMPTY_DISCLOSURE)');
    const digest = sha256Base64Url(disc);
    if (!sdSet.has(digest)) throw new Error('подделанное или непривязанное раскрытие (TAMPERED_DISCLOSURE)');
    if (usedDigests.has(digest)) throw new Error('повторное предъявление одного disclosure (DUPLICATE_DISCLOSURE)');
    usedDigests.add(digest);

    const parsed = fromBase64UrlJson<unknown>(disc, 'INVALID_DISCLOSURE_STRUCTURE');
    if (!Array.isArray(parsed) || parsed.length !== 3) throw new Error('ожидалось [salt, name, value] (INVALID_DISCLOSURE_STRUCTURE)');
    const [salt, claimName, claimValue] = parsed;
    if (typeof salt !== 'string' || typeof claimName !== 'string') throw new Error('соль и имя атрибута должны быть строками (INVALID_DISCLOSURE_TYPES)');
    if (
      claimName === '_sd' ||
      claimName === '...' ||
      Object.prototype.hasOwnProperty.call(payload, claimName) ||
      Object.prototype.hasOwnProperty.call(disclosedClaims, claimName)
    ) throw new Error(`конфликт имени атрибута "${claimName}" (CLAIM_NAME_COLLISION)`);
    disclosedClaims[claimName] = claimValue;
  }

  const holderJwk = payload.cnf?.jwk;
  if (
    !holderJwk ||
    holderJwk.kty !== 'OKP' ||
    holderJwk.crv !== 'Ed25519' ||
    typeof holderJwk.x !== 'string' ||
    'd' in holderJwk
  ) throw new Error('отсутствует открытый ключ держателя cnf.jwk (INVALID_CNF_JWK)');
  const holderPublicKey = createPublicKey({ key: holderJwk, format: 'jwk' });

  const kbParts = kbJwt.split('.');
  if (kbParts.length !== 3) throw new Error('некорректная структура KB-JWT (INVALID_KB_JWS)');
  const [kbHdrB64, kbPayB64, kbSigB64] = kbParts;
  const kbHeader = fromBase64UrlJson<Partial<KeyBindingJwtHeader>>(kbHdrB64, 'INVALID_KB_HEADER');
  const kbPayload = fromBase64UrlJson<Partial<KeyBindingJwtPayload>>(kbPayB64, 'INVALID_KB_PAYLOAD');
  if (kbHeader.typ !== 'kb+jwt' || kbHeader.alg !== 'EdDSA') throw new Error('некорректный тип или алгоритм в KB-JWT (INVALID_KB_HEADER)');

  const kbSigValid = verify(
    null,
    Buffer.from(`${kbHdrB64}.${kbPayB64}`, 'ascii'),
    holderPublicKey,
    Buffer.from(kbSigB64, 'base64url'),
  );
  if (!kbSigValid) throw new Error('подпись держателя недействительна (INVALID_KB_SIGNATURE)');
  if (kbPayload.nonce !== policy.expectedNonce || kbPayload.aud !== policy.expectedAudience) throw new Error('несовпадение nonce или aud (SESSION_BINDING_MISMATCH)');

  const maxAge = policy.maxKbJwtAgeSeconds ?? 300;
  if (typeof kbPayload.iat !== 'number' || Math.abs(now - kbPayload.iat) > maxAge) throw new Error('превышено допустимое окно свежести (STALE_KB_JWT)');

  const expectedSdJwtPrefix = `${parts.slice(0, -1).join('~')}~`;
  const expectedSdHash = sha256Base64Url(expectedSdJwtPrefix);
  if (
    typeof kbPayload.sd_hash !== 'string' ||
    !constantTimeEqualsAscii(expectedSdHash, kbPayload.sd_hash)
  ) throw new Error('нарушение целостности набора раскрытий (SD_HASH_MISMATCH)');

  return {
    issuer: payload.iss,
    vct: payload.vct,
    disclosedClaims,
  };
}