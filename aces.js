import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import express from 'express';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const DATA_ROOT = path.resolve(__dirname, 'data');
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const STABLE_METADATA_HEADERS = new Set(['user-agent', 'accept-language', 'dnt']);

const CHALLENGE_TTL_MS = 60_000;
const PAIR_TTL_MS = 300_000;
const PROOF_SKEW_MS = 60_000;
const MAX_AUDIT_EVENTS = 50;

function resolveDataFile(envValue, defaultFileName) {
  const candidate =
    envValue && typeof envValue === 'string' && envValue.trim()
      ? path.resolve(__dirname, envValue.trim())
      : path.resolve(DATA_ROOT, defaultFileName);

  if (!candidate.startsWith(DATA_ROOT + path.sep)) {
    throw new Error(`Configured data path must reside inside ${DATA_ROOT}`);
  }
  return candidate;
}

function getVersion() {
  try {
    return (
      execFileSync('git', ['describe', '--tags', '--abbrev=0'], {
        cwd: __dirname,
        stdio: ['ignore', 'pipe', 'ignore'],
        encoding: 'utf8',
      }).trim() || '0.2.0-aces2'
    );
  } catch {
    return '0.2.0-aces2';
  }
}

function parsePositiveInt(val, fallback) {
  const parsed = Number.parseInt(String(val ?? ''), 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

function parseCookies(cookieHeader) {
  const cookies = Object.create(null);
  if (!cookieHeader || typeof cookieHeader !== 'string') return cookies;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const rawVal = part.slice(idx + 1).trim();
    if (!key || FORBIDDEN_KEYS.has(key)) continue;
    try {
      cookies[key] = decodeURIComponent(rawVal);
    } catch {
      cookies[key] = rawVal;
    }
  }
  return cookies;
}

function sha256(data) {
  return crypto.createHash('sha256').update(data).digest();
}

function sha256Hex(value) {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

function b64u(buf) {
  return Buffer.from(buf).toString('base64url');
}

function fromB64u(str) {
  return Buffer.from(String(str || ''), 'base64url');
}

function formatIpPrefix(ip) {
  if (!ip || typeof ip !== 'string') return 'unknown';
  const clean = ip.replace(/^::ffff:/i, '').trim();
  if (clean.includes('.')) {
    const parts = clean.split('.');
    if (parts.length === 4) return `${parts[0]}.${parts[1]}.${parts[2]}.0/24`;
  }
  if (clean.includes(':')) {
    const parts = clean.split(':').filter(Boolean);
    return `${parts.slice(0, 3).join(':')}::/48`;
  }
  return 'unknown';
}

function hashAnswer(answer) {
  const normalized = String(answer).trim().toLowerCase();
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(normalized, salt, 32).toString('hex');
  return `${salt}:${derived}`;
}

function verifyAnswer(answer, storedHash) {
  if (typeof answer !== 'string' || typeof storedHash !== 'string') return false;
  const parts = storedHash.split(':');
  if (parts.length !== 2) return false;
  const [salt, expectedHex] = parts;
  if (!salt || !expectedHex || !/^[0-9a-f]+$/i.test(expectedHex)) return false;
  const normalized = answer.trim().toLowerCase();
  const actualBuf = crypto.scryptSync(normalized, salt, 32);
  const expectedBuf = Buffer.from(expectedHex, 'hex');
  if (actualBuf.length !== expectedBuf.length) return false;
  return crypto.timingSafeEqual(actualBuf, expectedBuf);
}

function normalizeQuestionKey(question) {
  return String(question).trim().toLowerCase().replace(/\s+/g, ' ');
}

function validateSecurityQuestions(raw) {
  if (raw === undefined || raw === null) return { ok: true, value: {} };
  if (typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, error: 'security_questions must be an object mapping questions to answers' };
  }
  const entries = Object.entries(raw);
  if (entries.length > 10) {
    return { ok: false, error: 'At most 10 security questions are allowed' };
  }
  const cleaned = Object.create(null);
  for (const [k, v] of entries) {
    if (FORBIDDEN_KEYS.has(k)) return { ok: false, error: 'Invalid security question key' };
    if (typeof v !== 'string') return { ok: false, error: 'Security answers must be strings' };
    const normQ = normalizeQuestionKey(k);
    const trimmedA = v.trim();
    if (!normQ || normQ.length > 200) {
      return { ok: false, error: 'Security questions must be between 1 and 200 characters' };
    }
    if (!trimmedA || trimmedA.length > 200) {
      return { ok: false, error: 'Security answers must be between 1 and 200 characters' };
    }
    cleaned[normQ] = trimmedA;
  }
  return { ok: true, value: cleaned };
}

function validatePreferences(raw, base = { allow_other_ips: true }) {
  if (raw === undefined || raw === null) return { ok: true, value: { ...base } };
  if (typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, error: 'preferences must be an object' };
  }
  const next = { ...base };
  if (Object.hasOwn(raw, 'allow_other_ips')) {
    if (typeof raw.allow_other_ips !== 'boolean') {
      return { ok: false, error: 'allow_other_ips must be a boolean' };
    }
    next.allow_other_ips = raw.allow_other_ips;
  }
  return { ok: true, value: next };
}

function importEcPublicKey(rawKey) {
  if (typeof rawKey !== 'string' || !rawKey.trim()) return null;
  const trimmed = rawKey.trim();
  try {
    const keyObj = trimmed.includes('BEGIN PUBLIC KEY')
      ? crypto.createPublicKey(trimmed)
      : crypto.createPublicKey({
          key: Buffer.from(trimmed, 'base64'),
          format: 'der',
          type: 'spki',
        });
    if (keyObj.asymmetricKeyType !== 'ec') return null;
    if (keyObj.asymmetricKeyDetails?.namedCurve !== 'prime256v1') return null;
    return keyObj.export({ type: 'spki', format: 'pem' }).toString('utf8');
  } catch {
    return null;
  }
}

function verifyEcSignature(publicKeyPem, messageStr, signatureB64u) {
  if (
    typeof publicKeyPem !== 'string' ||
    typeof messageStr !== 'string' ||
    typeof signatureB64u !== 'string' ||
    !signatureB64u.trim()
  ) {
    return false;
  }
  try {
    const sigBuf = fromB64u(signatureB64u.trim());
    if (sigBuf.length === 0) return false;
    const keyObj = crypto.createPublicKey(publicKeyPem);
    // WebCrypto ECDSA P-256 produces raw 64-byte IEEE P1363 signatures
    return crypto.verify(
      'sha256',
      Buffer.from(messageStr, 'utf8'),
      { key: keyObj, dsaEncoding: sigBuf.length === 64 ? 'ieee-p1363' : 'der' },
      sigBuf
    );
  } catch {
    return false;
  }
}

function generatePairingCode() {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const bytes = crypto.randomBytes(8);
  let out = '';
  for (let i = 0; i < 8; i++) {
    out += alphabet[bytes[i] % alphabet.length];
    if (i === 3) out += '-';
  }
  return out;
}

function sanitizeLabel(raw, fallback = 'Browser device') {
  if (typeof raw !== 'string') return fallback;
  const trimmed = raw.trim().slice(0, 64);
  return trimmed || fallback;
}

// ---- Minimal CBOR decoder for WebAuthn attestation objects & COSE keys ----
function decodeCborItem(buf, offset = 0) {
  if (offset >= buf.length) throw new Error('Unexpected end of CBOR');
  const initial = buf[offset++];
  const major = initial >> 5;
  const addInfo = initial & 0x1f;

  let value;
  if (addInfo < 24) {
    value = addInfo;
  } else if (addInfo === 24) {
    if (offset + 1 > buf.length) throw new Error('Truncated CBOR uint8');
    value = buf[offset++];
  } else if (addInfo === 25) {
    if (offset + 2 > buf.length) throw new Error('Truncated CBOR uint16');
    value = buf.readUInt16BE(offset);
    offset += 2;
  } else if (addInfo === 26) {
    if (offset + 4 > buf.length) throw new Error('Truncated CBOR uint32');
    value = buf.readUInt32BE(offset);
    offset += 4;
  } else if (addInfo === 27) {
    if (offset + 8 > buf.length) throw new Error('Truncated CBOR uint64');
    value = Number(buf.readBigUInt64BE(offset));
    offset += 8;
  } else {
    throw new Error(`Unsupported CBOR additional info: ${addInfo}`);
  }

  switch (major) {
    case 0:
      return { value, offset };
    case 1:
      return { value: -1 - value, offset };
    case 2: {
      if (offset + value > buf.length) throw new Error('Truncated CBOR bytes');
      const slice = buf.subarray(offset, offset + value);
      return { value: Buffer.from(slice), offset: offset + value };
    }
    case 3: {
      if (offset + value > buf.length) throw new Error('Truncated CBOR text');
      const str = buf.subarray(offset, offset + value).toString('utf8');
      return { value: str, offset: offset + value };
    }
    case 4: {
      const arr = [];
      for (let i = 0; i < value; i++) {
        const item = decodeCborItem(buf, offset);
        arr.push(item.value);
        offset = item.offset;
      }
      return { value: arr, offset };
    }
    case 5: {
      const map = new Map();
      for (let i = 0; i < value; i++) {
        const k = decodeCborItem(buf, offset);
        const v = decodeCborItem(buf, k.offset);
        map.set(k.value, v.value);
        offset = v.offset;
      }
      return { value: map, offset };
    }
    case 7: {
      if (addInfo === 20) return { value: false, offset };
      if (addInfo === 21) return { value: true, offset };
      if (addInfo === 22) return { value: null, offset };
      return { value: null, offset };
    }
    default:
      throw new Error(`Unsupported CBOR major type: ${major}`);
  }
}

function coseKeyToPem(coseMap) {
  if (!(coseMap instanceof Map)) return null;
  const kty = coseMap.get(1);
  const alg = coseMap.get(3);
  if (kty === 2 && alg === -7) {
    // EC2 P-256 (ES256)
    const x = coseMap.get(-2);
    const y = coseMap.get(-3);
    if (!Buffer.isBuffer(x) || !Buffer.isBuffer(y)) return null;
    const keyObj = crypto.createPublicKey({
      key: { kty: 'EC', crv: 'P-256', x: b64u(x), y: b64u(y) },
      format: 'jwk',
    });
    return { pem: keyObj.export({ type: 'spki', format: 'pem' }).toString('utf8'), alg: 'ES256' };
  }
  if (kty === 3 && alg === -257) {
    // RSA (RS256)
    const n = coseMap.get(-1);
    const e = coseMap.get(-2);
    if (!Buffer.isBuffer(n) || !Buffer.isBuffer(e)) return null;
    const keyObj = crypto.createPublicKey({
      key: { kty: 'RSA', n: b64u(n), e: b64u(e) },
      format: 'jwk',
    });
    return { pem: keyObj.export({ type: 'spki', format: 'pem' }).toString('utf8'), alg: 'RS256' };
  }
  return null;
}

function parseAttestationAuthData(attestationBuf) {
  const { value: attObj } = decodeCborItem(attestationBuf, 0);
  if (!(attObj instanceof Map)) throw new Error('Invalid attestation object');
  const authData = attObj.get('authData');
  if (!Buffer.isBuffer(authData) || authData.length < 37) {
    throw new Error('Invalid authenticator data');
  }
  const rpIdHash = authData.subarray(0, 32);
  const flags = authData[32];
  const signCount = authData.readUInt32BE(33);
  const attestedCredDataPresent = (flags & 0x40) !== 0;
  if (!attestedCredDataPresent) throw new Error('Missing attested credential data');
  if (authData.length < 55) throw new Error('Truncated attested credential data');

  const credIdLen = authData.readUInt16BE(53);
  if (authData.length < 55 + credIdLen) throw new Error('Truncated credential ID');
  const credentialId = b64u(authData.subarray(55, 55 + credIdLen));
  const coseKeyBytes = authData.subarray(55 + credIdLen);
  const { value: coseMap } = decodeCborItem(coseKeyBytes, 0);
  const converted = coseKeyToPem(coseMap);
  if (!converted) throw new Error('Unsupported Passkey key algorithm (use ES256 or RS256)');

  return {
    rpIdHash,
    flags,
    signCount,
    credentialId,
    publicKeyPem: converted.pem,
    alg: converted.alg,
  };
}

function getRpId(req) {
  if (process.env.WEBAUTHN_RP_ID && process.env.WEBAUTHN_RP_ID.trim()) {
    return process.env.WEBAUTHN_RP_ID.trim();
  }
  const hostHeader = String(req.headers['x-forwarded-host'] || req.headers.host || '')
    .split(',')[0]
    .trim();
  return hostHeader.split(':')[0] || 'localhost';
}

function calcMetadataMap(req) {
  const map = Object.create(null);
  for (const [key, value] of Object.entries(req.headers)) {
    const keyLower = key.toLowerCase();
    if (!STABLE_METADATA_HEADERS.has(keyLower)) continue;
    const strVal = Array.isArray(value) ? value.join(', ') : String(value ?? '');
    map[keyLower] = strVal.trim().toLowerCase();
  }
  return map;
}

function calcMetadataString(req) {
  const map = calcMetadataMap(req);
  return Object.keys(map)
    .sort()
    .map((k) => `${k}:${map[k]}`)
    .join('|');
}

function parseMetadataString(metaStr) {
  const map = Object.create(null);
  if (!metaStr || typeof metaStr !== 'string') return map;
  for (const pair of metaStr.split('|')) {
    const idx = pair.indexOf(':');
    if (idx === -1) continue;
    const k = pair.slice(0, idx);
    const v = pair.slice(idx + 1);
    if (k && !FORBIDDEN_KEYS.has(k) && STABLE_METADATA_HEADERS.has(k)) {
      map[k] = v;
    }
  }
  return map;
}

function calcMetadataDistance(metaA, metaB) {
  const mapA = typeof metaA === 'string' ? parseMetadataString(metaA) : metaA;
  const mapB = typeof metaB === 'string' ? parseMetadataString(metaB) : metaB;
  const keys = new Set([...Object.keys(mapA), ...Object.keys(mapB)]);
  if (keys.size === 0) return 0;

  let mismatches = 0;
  let totalWeight = 0;
  for (const k of keys) {
    const weight = k === 'user-agent' ? 3 : 1;
    totalWeight += weight;
    if (mapA[k] !== mapB[k]) mismatches += weight;
  }
  return totalWeight === 0 ? 0 : mismatches / totalWeight;
}

function generateRecoveryKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicExponent: 0x10001,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  return { publicKey, privateKey };
}

function verifyRecoverySignature(publicKeyPem, accountId, signatureBase64) {
  if (
    typeof publicKeyPem !== 'string' ||
    typeof accountId !== 'string' ||
    typeof signatureBase64 !== 'string' ||
    !signatureBase64.trim()
  ) {
    return false;
  }
  try {
    const sigBuf = Buffer.from(signatureBase64.trim(), 'base64');
    if (sigBuf.length === 0) return false;
    return crypto.verify(
      'sha256',
      Buffer.from(accountId, 'utf8'),
      {
        key: publicKeyPem,
        padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
        saltLength: crypto.constants.RSA_PSS_SALTLEN_MAX_SIGN,
      },
      sigBuf
    );
  } catch {
    return false;
  }
}

function atomicWriteFile(filePath, content) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });
  const tmpPath = `${filePath}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  fs.writeFileSync(tmpPath, content, { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(tmpPath, filePath);
}

function getClientIp(req) {
  const trustProxy = process.env.TRUST_PROXY !== 'false';
  if (trustProxy) {
    const forwarded = req.headers['x-forwarded-for'];
    if (typeof forwarded === 'string' && forwarded.trim()) {
      return forwarded.split(',')[0].trim();
    }
  }
  return req.ip || req.socket?.remoteAddress || 'unknown';
}

function setSessionCookie(res, token, maxAgeSeconds) {
  const attrs = [
    `session=${encodeURIComponent(token)}`,
    'Path=/',
    `Max-Age=${maxAgeSeconds}`,
    'HttpOnly',
    'Secure',
    'SameSite=None',
    'Partitioned',
  ];
  res.setHeader('Set-Cookie', attrs.join('; '));
}

function clearSessionCookie(res) {
  res.setHeader(
    'Set-Cookie',
    'session=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=None; Partitioned'
  );
}

function getAllowedOrigins() {
  const raw = process.env.ALLOWED_ORIGINS || '';
  return new Set(
    raw
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
  );
}

function isOriginAllowed(req) {
  const origin = req.headers.origin;
  if (!origin) return true;
  if (getAllowedOrigins().has(origin)) return true;
  const host = String(req.headers['x-forwarded-host'] || req.headers.host || '')
    .split(',')[0]
    .trim();
  if (!host) return false;
  try {
    return new URL(origin).host === host;
  } catch {
    return false;
  }
}

export function createAcesRouter() {
  const router = express.Router();

  const environment = process.env.ENVIRONMENT || 'dev';
  const isDev = environment === 'dev';
  const sessionExpirySeconds = parsePositiveInt(process.env.session_token_expiry, 86400);
  const rateLimitExpirySeconds = parsePositiveInt(process.env.ratelimit_expiry, 900);
  const maxAttempts = parsePositiveInt(process.env.ratelimit_max_attempts, 8);
  const maxResets = parsePositiveInt(process.env.ratelimit_max_resets, 3);
  const deviceLimit = parsePositiveInt(process.env.device_limit, 10);
  const metadataThreshold = Number.isFinite(Number(process.env.metadata_threshold))
    ? Number(process.env.metadata_threshold)
    : 0.25;
  const allowDuplicateIps = process.env.allow_duplicate_ips === 'true';

  const version = getVersion();
  const dbPath = resolveDataFile(process.env.dbloc, 'db.json');
  const regIpPath = resolveDataFile(process.env.regiploc, 'registered_ips.txt');

  fs.mkdirSync(DATA_ROOT, { recursive: true });

  /** @type {Record<string, any>} */
  const db = Object.create(null);
  /** @type {Map<string, { accountId: string, session: any }>} */
  const activeSessions = new Map();
  /** @type {Map<string, { accountId: string, device: any }>} */
  const deviceIndex = new Map();
  /** @type {Map<string, { accountId: string, passkey: any }>} */
  const passkeyIndex = new Map();
  /** @type {Set<string>} */
  const registeredIps = new Set();
  /** @type {Map<string, { amount: number, time: number, resets: number }>} */
  const ipRateLimits = new Map();
  /** @type {Map<string, { amount: number, time: number }>} */
  const accountBackoffs = new Map();
  /** @type {Map<string, any>} */
  const challenges = new Map();
  /** @type {Map<string, any>} */
  const pairingRequests = new Map();
  /** @type {Map<string, number>} */
  const usedProofNonces = new Map();

  function pruneEphemeral() {
    const now = Date.now();
    for (const [k, v] of challenges) {
      if (v.expiresAt <= now) challenges.delete(k);
    }
    for (const [k, v] of pairingRequests) {
      if (v.expiresAt <= now) pairingRequests.delete(k);
    }
    for (const [k, exp] of usedProofNonces) {
      if (exp <= now) usedProofNonces.delete(k);
    }
    if (challenges.size > 50_000) challenges.clear();
    if (pairingRequests.size > 10_000) pairingRequests.clear();
    if (usedProofNonces.size > 100_000) usedProofNonces.clear();
  }

  function addAudit(account, event, req, sessionId = null, detail = '') {
    if (!Array.isArray(account.audit_log)) account.audit_log = [];
    account.audit_log.unshift({
      timestamp: new Date().toISOString(),
      event,
      session_id: sessionId ? String(sessionId).slice(0, 12) : null,
      ip_prefix: formatIpPrefix(getClientIp(req)),
      detail: String(detail || '').slice(0, 120),
    });
    if (account.audit_log.length > MAX_AUDIT_EVENTS) {
      account.audit_log.length = MAX_AUDIT_EVENTS;
    }
  }

  function loadData() {
    if (fs.existsSync(dbPath)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(dbPath, 'utf8'));
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          const nowMs = Date.now();
          for (const [accId, rawAcc] of Object.entries(parsed)) {
            if (!accId || FORBIDDEN_KEYS.has(accId) || !rawAcc || typeof rawAcc !== 'object') {
              continue;
            }
            const validSessions = Array.isArray(rawAcc.sessions)
              ? rawAcc.sessions.filter((s) => {
                  if (!s || typeof s !== 'object' || !s.token_hash || !s.session_id) return false;
                  const createdMs = Date.parse(s.created_at);
                  return Number.isFinite(createdMs) && nowMs - createdMs < sessionExpirySeconds * 1000;
                })
              : [];
            const devices = Array.isArray(rawAcc.devices)
              ? rawAcc.devices.filter((d) => d && d.device_id && d.public_key_pem)
              : [];
            const passkeys = Array.isArray(rawAcc.passkeys)
              ? rawAcc.passkeys.filter((p) => p && p.credential_id && p.public_key_pem)
              : [];

            const account = {
              access_code: accId,
              registrating_ip: String(rawAcc.registrating_ip || ''),
              src_metadata: String(rawAcc.src_metadata || ''),
              sessions: validSessions,
              devices,
              passkeys,
              audit_log: Array.isArray(rawAcc.audit_log) ? rawAcc.audit_log.slice(0, MAX_AUDIT_EVENTS) : [],
              created_at: String(rawAcc.created_at || new Date().toISOString()),
              preferences: {
                allow_other_ips:
                  typeof rawAcc.preferences?.allow_other_ips === 'boolean'
                    ? rawAcc.preferences.allow_other_ips
                    : devices.length > 0 || passkeys.length > 0,
              },
              security_questions:
                rawAcc.security_questions && typeof rawAcc.security_questions === 'object'
                  ? rawAcc.security_questions
                  : {},
              recovery_key_pub:
                typeof rawAcc.recovery_key_pub === 'string' ? rawAcc.recovery_key_pub : '',
              locked: Boolean(rawAcc.locked),
            };
            db[accId] = account;
            for (const sess of validSessions) {
              activeSessions.set(sess.token_hash, { accountId: accId, session: sess });
            }
            for (const dev of devices) {
              deviceIndex.set(dev.device_id, { accountId: accId, device: dev });
            }
            for (const pk of passkeys) {
              passkeyIndex.set(pk.credential_id, { accountId: accId, passkey: pk });
            }
          }
        }
      } catch (err) {
        if (isDev) console.warn('[ACES] Could not parse existing db.json:', err.message);
      }
    }

    if (fs.existsSync(regIpPath)) {
      try {
        for (const line of fs.readFileSync(regIpPath, 'utf8').split(/\r?\n/)) {
          const trimmed = line.trim();
          if (trimmed) registeredIps.add(trimmed);
        }
      } catch (err) {
        if (isDev) console.warn('[ACES] Could not read registered_ips.txt:', err.message);
      }
    }
  }

  function saveData() {
    const plainDb = {};
    for (const [k, v] of Object.entries(db)) {
      plainDb[k] = v;
    }
    atomicWriteFile(dbPath, JSON.stringify(plainDb, null, 2));
    atomicWriteFile(regIpPath, Array.from(registeredIps).join('\n'));
  }

  function getIpRateEntry(ip) {
    if (ipRateLimits.size > 100_000) ipRateLimits.clear();
    let entry = ipRateLimits.get(ip);
    if (!entry) {
      entry = { amount: 0, time: Date.now(), resets: 0 };
      ipRateLimits.set(ip, entry);
    }
    return entry;
  }

  function isIpRateLimited(ip) {
    const entry = getIpRateEntry(ip);
    if (entry.amount < maxAttempts) return false;
    const elapsedSec = (Date.now() - entry.time) / 1000;
    if (entry.resets < maxResets && elapsedSec >= rateLimitExpirySeconds) {
      entry.amount = 0;
      entry.time = Date.now();
      entry.resets += 1;
      return false;
    }
    return true;
  }

  function isAccountBackedOff(accountId) {
    if (!accountId) return false;
    const entry = accountBackoffs.get(accountId);
    if (!entry || entry.amount < 4) return false;
    const waitMs = Math.min(15 * 60_000, 2_000 * 2 ** (entry.amount - 4));
    return Date.now() - entry.time < waitMs;
  }

  function recordFailure(ip, accountId = null) {
    const ipEntry = getIpRateEntry(ip);
    ipEntry.amount += 1;
    ipEntry.time = Date.now();
    if (accountId) {
      if (accountBackoffs.size > 100_000) accountBackoffs.clear();
      const accEntry = accountBackoffs.get(accountId) || { amount: 0, time: Date.now() };
      accEntry.amount += 1;
      accEntry.time = Date.now();
      accountBackoffs.set(accountId, accEntry);
    }
  }

  function recordSuccess(ip, accountId = null) {
    const ipEntry = getIpRateEntry(ip);
    ipEntry.amount = 0;
    ipEntry.time = Date.now();
    if (accountId) accountBackoffs.delete(accountId);
  }

  function registerDeviceOnAccount(account, publicKeyPem, label) {
    const device = {
      device_id: crypto.randomBytes(16).toString('base64url'),
      public_key_pem: publicKeyPem,
      label: sanitizeLabel(label),
      created_at: new Date().toISOString(),
      last_used_at: new Date().toISOString(),
    };
    if (!Array.isArray(account.devices)) account.devices = [];
    account.devices.push(device);
    deviceIndex.set(device.device_id, { accountId: account.access_code, device });
    return device;
  }

  function createSession(
    account,
    req,
    { trusted = false, primarySession = false, authMethod = 'legacy', deviceId = null } = {}
  ) {
    const rawToken = crypto.randomBytes(48).toString('base64url');
    const tokenHash = sha256Hex(rawToken);
    const session = {
      session_id: crypto.randomUUID(),
      token_hash: tokenHash,
      originip: getClientIp(req),
      metadata: calcMetadataString(req),
      trusted: Boolean(trusted),
      primary_session: Boolean(primarySession),
      auth_method: authMethod,
      device_id: deviceId,
      created_at: new Date().toISOString(),
    };
    account.sessions.push(session);
    activeSessions.set(tokenHash, { accountId: account.access_code, session });
    return { rawToken, session };
  }

  function removeSessionObj(account, session) {
    activeSessions.delete(session.token_hash);
    const idx = account.sessions.indexOf(session);
    if (idx !== -1) account.sessions.splice(idx, 1);
  }

  function clearAllSessions(account) {
    for (const s of account.sessions) activeSessions.delete(s.token_hash);
    account.sessions = [];
  }

  function sanitizeSession(session) {
    return {
      session_id: session.session_id,
      originip: formatIpPrefix(session.originip),
      trusted: session.trusted,
      primary_session: session.primary_session,
      auth_method: session.auth_method || 'legacy',
      device_id: session.device_id || null,
      created_at: session.created_at,
    };
  }

  function sanitizeDevice(device) {
    return {
      device_id: device.device_id,
      label: device.label,
      created_at: device.created_at,
      last_used_at: device.last_used_at,
    };
  }

  function sanitizePasskey(pk) {
    return {
      credential_id: pk.credential_id,
      label: pk.label,
      alg: pk.alg,
      created_at: pk.created_at,
      last_used_at: pk.last_used_at,
    };
  }

  function resolveAuthenticatedSession(req) {
    const cookies = parseCookies(req.headers.cookie);
    const rawToken = cookies.session;
    if (!rawToken || typeof rawToken !== 'string') return { error: 'unauth' };

    const tokenHash = sha256Hex(rawToken);
    const record = activeSessions.get(tokenHash);
    if (!record) return { error: 'unauth' };

    const account = db[record.accountId];
    if (!account) {
      activeSessions.delete(tokenHash);
      return { error: 'unauth' };
    }

    const createdMs = Date.parse(record.session.created_at);
    if (!Number.isFinite(createdMs) || Date.now() - createdMs >= sessionExpirySeconds * 1000) {
      removeSessionObj(account, record.session);
      saveData();
      return { error: 'session_expired' };
    }

    return { account, session: record.session };
  }

  function verifyDeviceProofHeader(req, account, session) {
    if (!session.device_id) return true; // Passkey or legacy session
    const device = (account.devices || []).find((d) => d.device_id === session.device_id);
    if (!device) return false;

    const rawProof = req.headers['x-aces-proof'];
    if (typeof rawProof !== 'string' || !rawProof.trim()) return false;

    let parsed;
    try {
      parsed = JSON.parse(fromB64u(rawProof.trim()).toString('utf8'));
    } catch {
      return false;
    }
    if (!parsed || typeof parsed !== 'object') return false;
    const { ts, nonce, sig } = parsed;
    if (typeof ts !== 'number' || typeof nonce !== 'string' || typeof sig !== 'string') {
      return false;
    }
    if (nonce.length < 16 || nonce.length > 128) return false;
    if (Math.abs(Date.now() - ts) > PROOF_SKEW_MS) return false;

    pruneEphemeral();
    const nonceKey = `${session.device_id}:${nonce}`;
    if (usedProofNonces.has(nonceKey)) return false;

    const fullPath = `${req.baseUrl}${req.path}`;
    const canonical = `${req.method.toUpperCase()}|${fullPath}|${ts}|${nonce}`;
    if (!verifyEcSignature(device.public_key_pem, canonical, sig)) return false;

    usedProofNonces.set(nonceKey, Date.now() + PROOF_SKEW_MS * 2);
    device.last_used_at = new Date().toISOString();
    return true;
  }

  function sendError(res, code, status, message, { clearCookie = false } = {}) {
    if (clearCookie) clearSessionCookie(res);
    return res.status(status).json({ ok: false, code, error: message });
  }

  function devLog(...args) {
    if (isDev) console.log('[ACES]', ...args);
  }

  // CORS — explicit allowlist only (never wildcard with credentials)
  router.use((req, res, next) => {
    const origin = req.headers.origin;
    if (origin && isOriginAllowed(req)) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Access-Control-Allow-Credentials', 'true');
      res.setHeader('Vary', 'Origin');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
      res.setHeader(
        'Access-Control-Allow-Headers',
        'Content-Type, X-Requested-With, X-ACES-Proof'
      );
    }
    if (req.method === 'OPTIONS') return res.status(204).end();
    return next();
  });

  function csrfCheck(req, res, next) {
    if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) return next();
    const origin = req.headers.origin;
    if (origin && !isOriginAllowed(req)) {
      return sendError(res, 'csrf_denied', 403, 'Cross-origin request denied.');
    }
    if (!origin && req.headers.cookie && req.headers.cookie.includes('session=')) {
      if (!req.headers['x-requested-with']) {
        return sendError(res, 'csrf_denied', 403, 'Missing X-Requested-With header.');
      }
    }
    return next();
  }

  loadData();

  // ---- Health & Status ----
  router.get(['/', '/index.html'], (_req, res) => {
    res.json({ STATUS: 'OK', VERSION: version, ACES_VERSION: '2.0' });
  });

  router.get('/session_status', (req, res) => {
    const auth = resolveAuthenticatedSession(req);
    if (auth.error) return res.json({ authenticated: false });
    return res.json({
      authenticated: true,
      account_id: auth.account.access_code,
      session_id: auth.session.session_id,
      trusted: auth.session.trusted,
      primary_session: auth.session.primary_session,
      auth_method: auth.session.auth_method || 'legacy',
      device_id: auth.session.device_id || null,
      device_bound: Boolean(auth.session.device_id),
      locked: auth.account.locked,
    });
  });

  // ---- Registration (passwordless device key supported!) ----
  router.post('/register_secure', csrfCheck, (req, res) => {
    const srcIp = getClientIp(req);
    if (isIpRateLimited(srcIp)) {
      return sendError(res, 'limit', 429, 'Too many attempts. Please try again later.');
    }

    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const hasDeviceKey =
      typeof body.device_public_key === 'string' && body.device_public_key.trim().length > 0;

    // Device-key passwordless signups are dynamic-IP friendly by default; enforce IP limit
    // only for legacy registrations when allow_duplicate_ips is false.
    if (!allowDuplicateIps && !hasDeviceKey && registeredIps.has(srcIp)) {
      recordFailure(srcIp);
      return sendError(
        res,
        'too_many_registrations',
        406,
        'An account has already been registered from this IP.'
      );
    }

    let devicePubPem = null;
    if (hasDeviceKey) {
      devicePubPem = importEcPublicKey(body.device_public_key);
      if (!devicePubPem) {
        return sendError(
          res,
          'invalid_input',
          400,
          'device_public_key must be a valid ECDSA P-256 SPKI public key.'
        );
      }
    }

    const sqValidation = validateSecurityQuestions(body.security_questions);
    if (!sqValidation.ok) return sendError(res, 'invalid_input', 400, sqValidation.error);

    const defaultPrefs = { allow_other_ips: hasDeviceKey };
    const prefValidation = validatePreferences(body.preferences, defaultPrefs);
    if (!prefValidation.ok) return sendError(res, 'invalid_input', 400, prefValidation.error);

    const hashedQuestions = Object.create(null);
    for (const [q, a] of Object.entries(sqValidation.value)) {
      hashedQuestions[q] = hashAnswer(a);
    }

    const accessCode = crypto.randomBytes(32).toString('base64url');
    const { publicKey, privateKey } = generateRecoveryKeyPair();

    const account = {
      access_code: accessCode,
      registrating_ip: srcIp,
      src_metadata: calcMetadataString(req),
      sessions: [],
      devices: [],
      passkeys: [],
      audit_log: [],
      created_at: new Date().toISOString(),
      preferences: prefValidation.value,
      security_questions: hashedQuestions,
      recovery_key_pub: publicKey,
      locked: false,
    };

    let enrolledDevice = null;
    if (devicePubPem) {
      enrolledDevice = registerDeviceOnAccount(account, devicePubPem, body.device_label);
    }

    db[accessCode] = account;
    registeredIps.add(srcIp);

    const { rawToken, session } = createSession(account, req, {
      trusted: true,
      primarySession: true,
      authMethod: enrolledDevice ? 'device_key' : 'legacy',
      deviceId: enrolledDevice ? enrolledDevice.device_id : null,
    });

    addAudit(
      account,
      'account_registered',
      req,
      session.session_id,
      enrolledDevice ? `Enrolled device: ${enrolledDevice.label}` : 'Legacy signup'
    );
    saveData();
    recordSuccess(srcIp, accessCode);
    setSessionCookie(res, rawToken, sessionExpirySeconds);

    return res.status(201).json({
      id: accessCode,
      recovery_secret: privateKey,
      device_id: enrolledDevice ? enrolledDevice.device_id : null,
      session_id: session.session_id,
      trusted: session.trusted,
      primary_session: session.primary_session,
      auth_method: session.auth_method,
    });
  });

  // ---- Passwordless Browser Device Key Login ----
  router.post('/device/challenge', csrfCheck, (req, res) => {
    pruneEphemeral();
    const srcIp = getClientIp(req);
    if (isIpRateLimited(srcIp)) {
      return sendError(res, 'limit', 429, 'Too many attempts. Please try again later.');
    }

    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const deviceId = typeof body.device_id === 'string' ? body.device_id.trim() : '';
    const record = deviceId ? deviceIndex.get(deviceId) : null;
    if (record && isAccountBackedOff(record.accountId)) {
      return sendError(res, 'limit', 429, 'Too many attempts. Please try again later.');
    }

    // Always issue a random challenge so device_id validity is never leaked before signature check
    const challengeId = crypto.randomBytes(18).toString('base64url');
    const challenge = b64u(crypto.randomBytes(32));
    challenges.set(challengeId, {
      type: 'device_login',
      challenge,
      deviceId: deviceId || null,
      expiresAt: Date.now() + CHALLENGE_TTL_MS,
    });

    return res.json({
      challenge_id: challengeId,
      challenge,
      expires_in: CHALLENGE_TTL_MS / 1000,
    });
  });

  router.post('/device/verify', csrfCheck, (req, res) => {
    pruneEphemeral();
    const srcIp = getClientIp(req);
    if (isIpRateLimited(srcIp)) {
      return sendError(res, 'limit', 429, 'Too many attempts. Please try again later.');
    }

    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const challengeId = typeof body.challenge_id === 'string' ? body.challenge_id.trim() : '';
    const deviceId = typeof body.device_id === 'string' ? body.device_id.trim() : '';
    const signature = typeof body.signature === 'string' ? body.signature.trim() : '';

    const ch = challenges.get(challengeId);
    challenges.delete(challengeId); // Single-use

    if (!ch || ch.type !== 'device_login' || ch.expiresAt <= Date.now() || !deviceId || !signature) {
      recordFailure(srcIp);
      return sendError(res, 'unauth', 401, 'Authentication failed.');
    }

    const record = deviceIndex.get(deviceId);
    if (!record) {
      recordFailure(srcIp);
      return sendError(res, 'unauth', 401, 'Authentication failed.');
    }

    const account = db[record.accountId];
    if (!account || account.locked || isAccountBackedOff(account.access_code)) {
      recordFailure(srcIp, record.accountId);
      return sendError(res, 'unauth', 401, 'Authentication failed.');
    }

    const expectedMsg = `ACES-LOGIN|${ch.challenge}|${deviceId}`;
    if (!verifyEcSignature(record.device.public_key_pem, expectedMsg, signature)) {
      recordFailure(srcIp, account.access_code);
      addAudit(account, 'login_failed', req, null, `Invalid device signature (${record.device.label})`);
      saveData();
      return sendError(res, 'unauth', 401, 'Authentication failed.');
    }

    // Prune expired sessions
    const nowMs = Date.now();
    for (const s of [...account.sessions]) {
      const createdMs = Date.parse(s.created_at);
      if (!Number.isFinite(createdMs) || nowMs - createdMs >= sessionExpirySeconds * 1000) {
        removeSessionObj(account, s);
      }
    }
    if (account.sessions.length >= deviceLimit) {
      saveData();
      return sendError(res, 'too_many_devices', 401, 'Maximum active session limit reached.');
    }

    const hasPrimary = account.sessions.some((s) => s.primary_session);
    const { rawToken, session } = createSession(account, req, {
      trusted: true,
      primarySession: !hasPrimary,
      authMethod: 'device_key',
      deviceId: record.device.device_id,
    });
    record.device.last_used_at = new Date().toISOString();
    addAudit(account, 'login_device_key', req, session.session_id, record.device.label);
    saveData();
    recordSuccess(srcIp, account.access_code);
    setSessionCookie(res, rawToken, sessionExpirySeconds);

    return res.json({
      ok: true,
      account_id: account.access_code,
      device_id: record.device.device_id,
      session_id: session.session_id,
      trusted: true,
      primary_session: session.primary_session,
      auth_method: 'device_key',
    });
  });

  // ---- Passwordless New Device Pairing ----
  router.post('/pair/start', csrfCheck, (req, res) => {
    pruneEphemeral();
    const srcIp = getClientIp(req);
    if (isIpRateLimited(srcIp)) {
      return sendError(res, 'limit', 429, 'Too many attempts. Please try again later.');
    }

    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const pubPem = importEcPublicKey(body.device_public_key);
    if (!pubPem) {
      return sendError(
        res,
        'invalid_input',
        400,
        'device_public_key must be a valid ECDSA P-256 SPKI public key.'
      );
    }

    const pairId = crypto.randomBytes(20).toString('base64url');
    const code = generatePairingCode();
    pairingRequests.set(pairId, {
      pairId,
      code,
      publicKeyPem: pubPem,
      label: sanitizeLabel(body.device_label, 'Paired device'),
      status: 'pending',
      approvedAccountId: null,
      expiresAt: Date.now() + PAIR_TTL_MS,
    });

    return res.status(201).json({
      pair_id: pairId,
      code,
      expires_in: PAIR_TTL_MS / 1000,
    });
  });

  router.get('/pair/status/:pairId', (req, res) => {
    pruneEphemeral();
    const pairId = String(req.params.pairId || '').trim();
    const entry = pairingRequests.get(pairId);
    if (!entry || entry.expiresAt <= Date.now()) {
      return res.json({ status: 'expired' });
    }
    if (entry.status !== 'approved' || !entry.approvedAccountId) {
      return res.json({ status: 'pending' });
    }

    const account = db[entry.approvedAccountId];
    pairingRequests.delete(pairId);
    if (!account || account.locked) {
      return res.json({ status: 'expired' });
    }

    const device = registerDeviceOnAccount(account, entry.publicKeyPem, entry.label);
    const hasPrimary = account.sessions.some((s) => s.primary_session);
    const { rawToken, session } = createSession(account, req, {
      trusted: true,
      primarySession: !hasPrimary,
      authMethod: 'device_key',
      deviceId: device.device_id,
    });
    addAudit(account, 'device_paired', req, session.session_id, device.label);
    saveData();
    setSessionCookie(res, rawToken, sessionExpirySeconds);

    return res.json({
      status: 'approved',
      account_id: account.access_code,
      device_id: device.device_id,
      session_id: session.session_id,
      trusted: true,
      primary_session: session.primary_session,
    });
  });

  // ---- WebAuthn Passkey Login ----
  router.post('/passkey/login/options', csrfCheck, (req, res) => {
    pruneEphemeral();
    const srcIp = getClientIp(req);
    if (isIpRateLimited(srcIp)) {
      return sendError(res, 'limit', 429, 'Too many attempts. Please try again later.');
    }

    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const accountId = typeof body.account_id === 'string' ? body.account_id.trim() : '';
    const allowCredentials = [];
    if (accountId && !FORBIDDEN_KEYS.has(accountId) && Object.hasOwn(db, accountId)) {
      for (const pk of db[accountId].passkeys || []) {
        allowCredentials.push({ type: 'public-key', id: pk.credential_id });
      }
    }

    const rpId = getRpId(req);
    const challengeId = crypto.randomBytes(18).toString('base64url');
    const challenge = b64u(crypto.randomBytes(32));
    challenges.set(challengeId, {
      type: 'passkey_login',
      challenge,
      rpId,
      expiresAt: Date.now() + CHALLENGE_TTL_MS,
    });

    return res.json({
      challenge_id: challengeId,
      options: {
        challenge,
        rpId,
        timeout: CHALLENGE_TTL_MS,
        userVerification: 'preferred',
        ...(allowCredentials.length > 0 ? { allowCredentials } : {}),
      },
    });
  });

  router.post('/passkey/login/verify', csrfCheck, (req, res) => {
    pruneEphemeral();
    const srcIp = getClientIp(req);
    if (isIpRateLimited(srcIp)) {
      return sendError(res, 'limit', 429, 'Too many attempts. Please try again later.');
    }

    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const challengeId = typeof body.challenge_id === 'string' ? body.challenge_id.trim() : '';
    const cred = body.credential;
    const ch = challenges.get(challengeId);
    challenges.delete(challengeId);

    if (!ch || ch.type !== 'passkey_login' || ch.expiresAt <= Date.now() || !cred || typeof cred !== 'object') {
      recordFailure(srcIp);
      return sendError(res, 'unauth', 401, 'Passkey authentication failed.');
    }

    const credId = typeof cred.id === 'string' ? cred.id : '';
    const entry = passkeyIndex.get(credId);
    if (!entry) {
      recordFailure(srcIp);
      return sendError(res, 'unauth', 401, 'Passkey authentication failed.');
    }

    const account = db[entry.accountId];
    if (!account || account.locked || isAccountBackedOff(account.access_code)) {
      recordFailure(srcIp, entry.accountId);
      return sendError(res, 'unauth', 401, 'Passkey authentication failed.');
    }

    try {
      const clientDataBuf = fromB64u(cred.response?.clientDataJSON);
      const authDataBuf = fromB64u(cred.response?.authenticatorData);
      const sigBuf = fromB64u(cred.response?.signature);

      const clientData = JSON.parse(clientDataBuf.toString('utf8'));
      if (clientData.type !== 'webauthn.get') throw new Error('Invalid type');
      if (clientData.challenge !== ch.challenge) throw new Error('Challenge mismatch');

      const expectedHost = String(req.headers['x-forwarded-host'] || req.headers.host || '')
        .split(',')[0]
        .trim();
      const originHost = new URL(clientData.origin).host;
      if (originHost !== expectedHost && !getAllowedOrigins().has(clientData.origin)) {
        throw new Error('Origin mismatch');
      }

      const rpIdHash = authDataBuf.subarray(0, 32);
      if (!crypto.timingSafeEqual(rpIdHash, sha256(ch.rpId))) {
        throw new Error('RP ID mismatch');
      }
      const flags = authDataBuf[32];
      if ((flags & 0x01) === 0) throw new Error('User presence flag missing');

      const signCount = authDataBuf.readUInt32BE(33);
      if (entry.passkey.sign_count > 0 && signCount > 0 && signCount <= entry.passkey.sign_count) {
        addAudit(account, 'passkey_clone_warning', req, null, entry.passkey.label);
        saveData();
        throw new Error('Sign count rollback');
      }

      const signedData = Buffer.concat([authDataBuf, sha256(clientDataBuf)]);
      const pubKey = crypto.createPublicKey(entry.passkey.public_key_pem);
      if (!crypto.verify('sha256', signedData, pubKey, sigBuf)) {
        throw new Error('Bad passkey signature');
      }

      entry.passkey.sign_count = Math.max(entry.passkey.sign_count || 0, signCount);
      entry.passkey.last_used_at = new Date().toISOString();

      const hasPrimary = account.sessions.some((s) => s.primary_session);
      const { rawToken, session } = createSession(account, req, {
        trusted: true,
        primarySession: !hasPrimary,
        authMethod: 'passkey',
        deviceId: null,
      });
      addAudit(account, 'login_passkey', req, session.session_id, entry.passkey.label);
      saveData();
      recordSuccess(srcIp, account.access_code);
      setSessionCookie(res, rawToken, sessionExpirySeconds);

      return res.json({
        ok: true,
        account_id: account.access_code,
        session_id: session.session_id,
        trusted: true,
        primary_session: session.primary_session,
        auth_method: 'passkey',
      });
    } catch (err) {
      devLog('Passkey verify failed:', err.message);
      recordFailure(srcIp, account.access_code);
      return sendError(res, 'unauth', 401, 'Passkey authentication failed.');
    }
  });

  // ---- Legacy Login (unified pre-auth errors + per-account backoff) ----
  router.post('/login_secure', csrfCheck, (req, res) => {
    const srcIp = getClientIp(req);
    if (isIpRateLimited(srcIp)) {
      return sendError(res, 'limit', 429, 'Too many attempts. Please try again later.');
    }

    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const accountId = typeof body.account_id === 'string' ? body.account_id.trim() : '';
    if (!accountId || FORBIDDEN_KEYS.has(accountId) || !Object.hasOwn(db, accountId)) {
      recordFailure(srcIp);
      return sendError(res, 'unauth', 401, 'Authentication failed.');
    }

    if (isAccountBackedOff(accountId)) {
      return sendError(res, 'limit', 429, 'Too many attempts. Please try again later.');
    }

    const account = db[accountId];
    if (account.locked) {
      recordFailure(srcIp, accountId);
      return sendError(res, 'unauth', 401, 'Authentication failed.');
    }

    if (!account.preferences?.allow_other_ips && srcIp !== account.registrating_ip) {
      recordFailure(srcIp, accountId);
      return sendError(res, 'unauth', 401, 'Authentication failed.');
    }

    const storedQuestions = account.security_questions || {};
    const requiredKeys = Object.keys(storedQuestions);
    if (requiredKeys.length > 0) {
      const providedRaw = body.security_questions;
      if (!providedRaw || typeof providedRaw !== 'object' || Array.isArray(providedRaw)) {
        recordFailure(srcIp, accountId);
        return sendError(res, 'unauth', 401, 'Authentication failed.');
      }

      const providedNormalized = Object.create(null);
      for (const [k, v] of Object.entries(providedRaw)) {
        if (FORBIDDEN_KEYS.has(k) || typeof v !== 'string') continue;
        providedNormalized[normalizeQuestionKey(k)] = v;
      }

      for (const key of requiredKeys) {
        if (
          !Object.hasOwn(providedNormalized, key) ||
          !verifyAnswer(providedNormalized[key], storedQuestions[key])
        ) {
          recordFailure(srcIp, accountId);
          addAudit(account, 'login_failed', req, null, 'Legacy login rejected');
          saveData();
          return sendError(res, 'unauth', 401, 'Authentication failed.');
        }
      }
    }

    const nowMs = Date.now();
    for (const s of [...account.sessions]) {
      const createdMs = Date.parse(s.created_at);
      if (!Number.isFinite(createdMs) || nowMs - createdMs >= sessionExpirySeconds * 1000) {
        removeSessionObj(account, s);
      }
    }
    if (account.sessions.length >= deviceLimit) {
      saveData();
      return sendError(res, 'too_many_devices', 401, 'Maximum active session limit reached.');
    }

    const hasPrimary = account.sessions.some((s) => s.primary_session);
    const metaDistance = calcMetadataDistance(calcMetadataString(req), account.src_metadata);

    const { rawToken, session } = createSession(account, req, {
      trusted: !hasPrimary,
      primarySession: !hasPrimary,
      authMethod: 'legacy',
      deviceId: null,
    });
    addAudit(account, 'login_legacy', req, session.session_id, hasPrimary ? 'Pending approval' : 'Primary session');
    recordSuccess(srcIp, accountId);
    saveData();
    setSessionCookie(res, rawToken, sessionExpirySeconds);

    return res.json({
      ok: true,
      account_id: account.access_code,
      session_id: session.session_id,
      trusted: session.trusted,
      primary_session: session.primary_session,
      auth_method: 'legacy',
      new_device: metaDistance > metadataThreshold,
    });
  });

  // ---- Logout ----
  router.post('/logout', csrfCheck, (req, res) => {
    const auth = resolveAuthenticatedSession(req);
    if (!auth.error) {
      addAudit(auth.account, 'logout', req, auth.session.session_id);
      removeSessionObj(auth.account, auth.session);
      saveData();
    }
    clearSessionCookie(res);
    return res.json({ ok: true });
  });

  // ---- Account Recovery (works across dynamic IPs via RSA-PSS root key!) ----
  router.post('/recover_secure', csrfCheck, (req, res) => {
    const srcIp = getClientIp(req);
    if (isIpRateLimited(srcIp)) {
      return sendError(res, 'limit', 429, 'Too many attempts. Please try again later.');
    }

    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const accountId = typeof body.id === 'string' ? body.id.trim() : '';
    const signature = typeof body.signature === 'string' ? body.signature.trim() : '';

    if (!accountId || !signature || FORBIDDEN_KEYS.has(accountId) || !Object.hasOwn(db, accountId)) {
      recordFailure(srcIp);
      return sendError(res, 'unauth', 401, 'Recovery failed.');
    }
    if (isAccountBackedOff(accountId)) {
      return sendError(res, 'limit', 429, 'Too many attempts. Please try again later.');
    }

    const account = db[accountId];
    if (account.locked) {
      recordFailure(srcIp, accountId);
      return sendError(res, 'unauth', 401, 'Recovery failed.');
    }

    if (!verifyRecoverySignature(account.recovery_key_pub, accountId, signature)) {
      recordFailure(srcIp, accountId);
      addAudit(account, 'recovery_failed', req, null, 'Invalid recovery signature');
      saveData();
      return sendError(res, 'unauth', 401, 'Recovery failed.');
    }

    clearAllSessions(account);
    const { publicKey, privateKey } = generateRecoveryKeyPair();
    account.recovery_key_pub = publicKey;

    // Optional: immediately enroll a replacement device key on recovery
    let enrolledDevice = null;
    if (typeof body.new_device_public_key === 'string' && body.new_device_public_key.trim()) {
      const pubPem = importEcPublicKey(body.new_device_public_key);
      if (pubPem) {
        enrolledDevice = registerDeviceOnAccount(
          account,
          pubPem,
          body.new_device_label || 'Recovered device'
        );
      }
    }

    addAudit(
      account,
      'account_recovered',
      req,
      null,
      enrolledDevice ? `Key rotated & enrolled ${enrolledDevice.label}` : 'Key rotated'
    );
    saveData();
    recordSuccess(srcIp, accountId);
    clearSessionCookie(res);

    return res.json({
      id: account.access_code,
      recovery_secret: privateKey,
      device_id: enrolledDevice ? enrolledDevice.device_id : null,
    });
  });

  // ---- ACES Middleware for /secure/* ----
  router.use('/secure', csrfCheck, (req, res, next) => {
    const srcIp = getClientIp(req);
    if (isIpRateLimited(srcIp)) {
      return sendError(res, 'limit', 429, 'Too many attempts. Please try again later.');
    }

    const auth = resolveAuthenticatedSession(req);
    if (auth.error === 'session_expired') {
      recordFailure(srcIp);
      return sendError(res, 'session_expired', 401, 'Your session has expired. Please sign in again.', {
        clearCookie: true,
      });
    }
    if (auth.error) {
      recordFailure(srcIp);
      return sendError(res, 'unauth', 401, 'Authentication required.', { clearCookie: true });
    }

    const { account, session } = auth;
    if (account.locked) {
      return sendError(res, 'badrecovery', 403, 'Account is currently locked.', { clearCookie: true });
    }

    // For device-key sessions: enforce cryptographic proof-of-possession (DPoP-style)!
    // Immune to dynamic IPs and spoofed User-Agent headers.
    if (session.device_id) {
      if (!verifyDeviceProofHeader(req, account, session)) {
        devLog('Missing or invalid X-ACES-Proof for device-bound session');
        recordFailure(srcIp, account.access_code);
        return sendError(res, 'proof_required', 401, 'Valid device key proof required.');
      }
    } else if (session.auth_method !== 'passkey') {
      // Legacy session fallback: enforce IP binding unless allow_other_ips + stable metadata
      if (!account.preferences?.allow_other_ips && session.originip !== srcIp) {
        recordFailure(srcIp, account.access_code);
        return sendError(res, 'unauth', 401, 'Authentication required.', { clearCookie: true });
      }
      const metaDistance = calcMetadataDistance(calcMetadataString(req), session.metadata);
      if (metaDistance > metadataThreshold) {
        recordFailure(srcIp, account.access_code);
        return sendError(res, 'using_other_token', 401, 'Authentication required.', {
          clearCookie: true,
        });
      }
    }

    if (!session.trusted) {
      return sendError(res, 'untrusted', 401, 'This session has not been trusted yet.');
    }

    const segments = req.path.split('/').filter(Boolean);
    const requestedId = segments[0];
    if (requestedId && requestedId !== account.access_code) {
      clearAllSessions(account);
      addAudit(account, 'cross_account_blocked', req, session.session_id);
      saveData();
      recordFailure(srcIp, account.access_code);
      return sendError(res, 'using_other_token', 401, 'Authentication required.', {
        clearCookie: true,
      });
    }

    recordSuccess(srcIp, account.access_code);
    req.aces = { account, session };
    return next();
  });

  // ---- Protected Account Routes ----
  router.get('/secure/:id', (req, res) => {
    const { account } = req.aces;
    return res.json({
      access_code: account.access_code,
      preferences: account.preferences,
      security_question_keys: Object.keys(account.security_questions || {}),
      sessions: account.sessions.map(sanitizeSession),
      devices: (account.devices || []).map(sanitizeDevice),
      passkeys: (account.passkeys || []).map(sanitizePasskey),
      audit_log: (account.audit_log || []).slice(0, MAX_AUDIT_EVENTS),
      locked: account.locked,
      created_at: account.created_at,
    });
  });

  router.post('/secure/:id/devices/add', (req, res) => {
    const { account, session } = req.aces;
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const pubPem = importEcPublicKey(body.device_public_key);
    if (!pubPem) {
      return sendError(res, 'invalid_input', 400, 'Invalid ECDSA P-256 public key.');
    }
    const dev = registerDeviceOnAccount(account, pubPem, body.device_label);
    addAudit(account, 'device_enrolled', req, session.session_id, dev.label);
    saveData();
    return res.status(201).json({ ok: true, device: sanitizeDevice(dev) });
  });

  router.post('/secure/:id/devices/remove', (req, res) => {
    const { account, session: currentSession } = req.aces;
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const deviceId = typeof body.device_id === 'string' ? body.device_id.trim() : '';
    const idx = (account.devices || []).findIndex((d) => d.device_id === deviceId);
    if (idx === -1) return sendError(res, 'not_found', 404, 'Device not found.');

    const [removed] = account.devices.splice(idx, 1);
    deviceIndex.delete(deviceId);
    let removedCurrent = false;
    for (const s of [...account.sessions]) {
      if (s.device_id === deviceId) {
        if (s.session_id === currentSession.session_id) removedCurrent = true;
        removeSessionObj(account, s);
      }
    }
    addAudit(account, 'device_removed', req, currentSession.session_id, removed.label);
    saveData();
    if (removedCurrent) clearSessionCookie(res);
    return res.json({ ok: true });
  });

  router.post('/secure/:id/approve_pair', (req, res) => {
    pruneEphemeral();
    const { account, session } = req.aces;
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const rawCode = typeof body.code === 'string' ? body.code.trim().toUpperCase() : '';
    if (!rawCode) return sendError(res, 'invalid_input', 400, 'Pairing code is required.');

    let found = null;
    for (const entry of pairingRequests.values()) {
      if (entry.status === 'pending' && entry.expiresAt > Date.now() && entry.code === rawCode) {
        found = entry;
        break;
      }
    }
    if (!found) return sendError(res, 'not_found', 404, 'Invalid or expired pairing code.');

    found.status = 'approved';
    found.approvedAccountId = account.access_code;
    addAudit(account, 'pair_approved', req, session.session_id, found.label);
    saveData();
    return res.json({ ok: true, label: found.label });
  });

  router.post('/secure/:id/passkey/register/options', (req, res) => {
    pruneEphemeral();
    const { account } = req.aces;
    const rpId = getRpId(req);
    const challengeId = crypto.randomBytes(18).toString('base64url');
    const challenge = b64u(crypto.randomBytes(32));
    challenges.set(challengeId, {
      type: 'passkey_register',
      challenge,
      rpId,
      accountId: account.access_code,
      expiresAt: Date.now() + CHALLENGE_TTL_MS,
    });

    return res.json({
      challenge_id: challengeId,
      options: {
        challenge,
        rp: { name: 'Nyrakon ACES', id: rpId },
        user: {
          id: b64u(sha256(account.access_code).subarray(0, 16)),
          name: `nyrakon-${account.access_code.slice(0, 8)}`,
          displayName: `Nyrakon (${account.access_code.slice(0, 8)})`,
        },
        pubKeyCredParams: [
          { type: 'public-key', alg: -7 },
          { type: 'public-key', alg: -257 },
        ],
        timeout: CHALLENGE_TTL_MS,
        authenticatorSelection: {
          residentKey: 'preferred',
          userVerification: 'preferred',
        },
        excludeCredentials: (account.passkeys || []).map((pk) => ({
          type: 'public-key',
          id: pk.credential_id,
        })),
      },
    });
  });

  router.post('/secure/:id/passkey/register/verify', (req, res) => {
    pruneEphemeral();
    const { account, session } = req.aces;
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const challengeId = typeof body.challenge_id === 'string' ? body.challenge_id.trim() : '';
    const cred = body.credential;
    const ch = challenges.get(challengeId);
    challenges.delete(challengeId);

    if (
      !ch ||
      ch.type !== 'passkey_register' ||
      ch.accountId !== account.access_code ||
      ch.expiresAt <= Date.now() ||
      !cred
    ) {
      return sendError(res, 'invalid_input', 400, 'Invalid or expired passkey challenge.');
    }

    try {
      const clientDataBuf = fromB64u(cred.response?.clientDataJSON);
      const clientData = JSON.parse(clientDataBuf.toString('utf8'));
      if (clientData.type !== 'webauthn.create') throw new Error('Invalid type');
      if (clientData.challenge !== ch.challenge) throw new Error('Challenge mismatch');

      const expectedHost = String(req.headers['x-forwarded-host'] || req.headers.host || '')
        .split(',')[0]
        .trim();
      const originHost = new URL(clientData.origin).host;
      if (originHost !== expectedHost && !getAllowedOrigins().has(clientData.origin)) {
        throw new Error('Origin mismatch');
      }

      const attBuf = fromB64u(cred.response?.attestationObject);
      const parsed = parseAttestationAuthData(attBuf);
      if (!crypto.timingSafeEqual(parsed.rpIdHash, sha256(ch.rpId))) {
        throw new Error('RP ID mismatch');
      }
      if ((parsed.flags & 0x01) === 0) throw new Error('User presence flag missing');

      const passkey = {
        credential_id: parsed.credentialId,
        public_key_pem: parsed.publicKeyPem,
        alg: parsed.alg,
        sign_count: parsed.signCount,
        label: sanitizeLabel(body.label, 'Passkey'),
        created_at: new Date().toISOString(),
        last_used_at: new Date().toISOString(),
      };
      if (!Array.isArray(account.passkeys)) account.passkeys = [];
      account.passkeys.push(passkey);
      passkeyIndex.set(passkey.credential_id, { accountId: account.access_code, passkey });

      addAudit(account, 'passkey_added', req, session.session_id, passkey.label);
      saveData();
      return res.status(201).json({ ok: true, passkey: sanitizePasskey(passkey) });
    } catch (err) {
      devLog('Passkey register failed:', err.message);
      return sendError(res, 'invalid_input', 400, 'Could not verify Passkey registration.');
    }
  });

  router.post('/secure/:id/passkey/remove', (req, res) => {
    const { account, session } = req.aces;
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const credId = typeof body.credential_id === 'string' ? body.credential_id.trim() : '';
    const idx = (account.passkeys || []).findIndex((p) => p.credential_id === credId);
    if (idx === -1) return sendError(res, 'not_found', 404, 'Passkey not found.');
    const [removed] = account.passkeys.splice(idx, 1);
    passkeyIndex.delete(credId);
    addAudit(account, 'passkey_removed', req, session.session_id, removed.label);
    saveData();
    return res.json({ ok: true });
  });

  router.post('/secure/:id/trust_session', (req, res) => {
    const { account, session: currentSession } = req.aces;
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const targetSessionId = typeof body.session_id === 'string' ? body.session_id.trim() : '';
    const makePrimary = body.make_primary === true;
    if (!targetSessionId) return sendError(res, 'invalid_input', 400, 'session_id is required.');
    if (makePrimary && !currentSession.primary_session) {
      return sendError(res, 'forbidden', 403, 'Only the primary session can assign a new primary session.');
    }
    const target = account.sessions.find((s) => s.session_id === targetSessionId);
    if (!target) return sendError(res, 'not_found', 404, 'Session not found.');

    target.trusted = true;
    if (makePrimary) {
      for (const s of account.sessions) s.primary_session = false;
      target.primary_session = true;
    }
    addAudit(account, makePrimary ? 'session_promoted' : 'session_trusted', req, target.session_id);
    saveData();
    return res.json({ ok: true, session: sanitizeSession(target) });
  });

  router.post('/secure/:id/remove_session', (req, res) => {
    const { account, session: currentSession } = req.aces;
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const targetSessionId = typeof body.session_id === 'string' ? body.session_id.trim() : '';
    if (!targetSessionId) return sendError(res, 'invalid_input', 400, 'session_id is required.');
    const target = account.sessions.find((s) => s.session_id === targetSessionId);
    if (!target) return sendError(res, 'not_found', 404, 'Session not found.');
    if (target.primary_session && !currentSession.primary_session) {
      return sendError(res, 'forbidden', 403, 'Only the primary session can remove the primary session.');
    }
    removeSessionObj(account, target);
    addAudit(account, 'session_revoked', req, target.session_id);
    saveData();
    if (target.session_id === currentSession.session_id) clearSessionCookie(res);
    return res.json({ ok: true });
  });

  router.post('/secure/:id/preferences', (req, res) => {
    const { account, session } = req.aces;
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const prefValidation = validatePreferences(body, account.preferences);
    if (!prefValidation.ok) return sendError(res, 'invalid_input', 400, prefValidation.error);
    account.preferences = prefValidation.value;
    addAudit(
      account,
      'preferences_updated',
      req,
      session.session_id,
      `allow_other_ips=${account.preferences.allow_other_ips}`
    );
    saveData();
    return res.json({ ok: true, preferences: account.preferences });
  });

  router.post('/secure/:id/security_questions', (req, res) => {
    const { account, session: currentSession } = req.aces;
    const hasExisting = Object.keys(account.security_questions || {}).length > 0;
    if (hasExisting && !currentSession.primary_session) {
      return sendError(
        res,
        'forbidden',
        403,
        'Only the primary session can modify existing security questions.'
      );
    }
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const sqValidation = validateSecurityQuestions(body.security_questions);
    if (!sqValidation.ok) return sendError(res, 'invalid_input', 400, sqValidation.error);

    const hashedQuestions = Object.create(null);
    for (const [q, a] of Object.entries(sqValidation.value)) {
      hashedQuestions[q] = hashAnswer(a);
    }
    account.security_questions = hashedQuestions;
    addAudit(account, 'security_questions_updated', req, currentSession.session_id);
    saveData();
    return res.json({
      ok: true,
      security_question_keys: Object.keys(account.security_questions),
    });
  });

  return router;
}
