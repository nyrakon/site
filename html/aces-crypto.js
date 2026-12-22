// Nyrakon ACES v2 client-side cryptography helper.
// Stores non-extractable ECDSA P-256 device keys in IndexedDB (never localStorage/sessionStorage),
// signs DPoP-style per-request proofs, signs RSA-PSS recovery challenges, and wraps WebAuthn Passkeys.

(function () {
  const DB_NAME = 'nyrakon_aces_v2';
  const STORE_NAME = 'device_keys';
  const ACTIVE_RECORD_KEY = 'primary_device';

  function arrayBufferToBase64(buf) {
    const bytes = new Uint8Array(buf);
    let binary = '';
    for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
    return btoa(binary);
  }

  function arrayBufferToBase64Url(buf) {
    return arrayBufferToBase64(buf).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  }

  function base64UrlToUint8Array(str) {
    const clean = String(str || '')
      .replace(/-/g, '+')
      .replace(/_/g, '/');
    const padLen = (4 - (clean.length % 4)) % 4;
    const padded = clean + '='.repeat(padLen);
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes;
  }

  function pemToArrayBuffer(pem) {
    const clean = String(pem || '')
      .replace(/-----BEGIN [A-Z ]+-----/g, '')
      .replace(/-----END [A-Z ]+-----/g, '')
      .replace(/\s+/g, '');
    const binary = atob(clean);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes.buffer;
  }

  function openDb() {
    return new Promise((resolve, reject) => {
      if (!window.indexedDB) {
        reject(new Error('IndexedDB is unavailable in this browser.'));
        return;
      }
      const req = indexedDB.open(DB_NAME, 1);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(STORE_NAME)) {
          db.createObjectStore(STORE_NAME);
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error || new Error('Could not open device key store.'));
    });
  }

  async function idbGet(key) {
    const db = await openDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, 'readonly');
      const req = tx.objectStore(STORE_NAME).get(key);
      req.onsuccess = () => resolve(req.result || null);
      req.onerror = () => reject(req.error);
      tx.oncomplete = () => db.close();
    });
  }

  async function idbPut(key, value) {
    const db = await openDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, 'readwrite');
      const req = tx.objectStore(STORE_NAME).put(value, key);
      req.onsuccess = () => resolve(true);
      req.onerror = () => reject(req.error);
      tx.oncomplete = () => db.close();
    });
  }

  async function idbDelete(key) {
    const db = await openDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, 'readwrite');
      const req = tx.objectStore(STORE_NAME).delete(key);
      req.onsuccess = () => resolve(true);
      req.onerror = () => reject(req.error);
      tx.oncomplete = () => db.close();
    });
  }

  function isWebCryptoAvailable() {
    return Boolean(window.crypto && window.crypto.subtle && window.indexedDB);
  }

  function isWebAuthnAvailable() {
    return Boolean(
      window.PublicKeyCredential &&
        navigator.credentials &&
        typeof navigator.credentials.create === 'function' &&
        typeof navigator.credentials.get === 'function'
    );
  }

  function detectDeviceLabel() {
    const ua = navigator.userAgent || '';
    let browser = 'Browser';
    if (ua.includes('Edg/')) browser = 'Edge';
    else if (ua.includes('Firefox/')) browser = 'Firefox';
    else if (ua.includes('Chrome/') || ua.includes('CriOS/')) browser = 'Chrome';
    else if (ua.includes('Safari/')) browser = 'Safari';

    let os = 'device';
    if (ua.includes('Windows')) os = 'Windows';
    else if (ua.includes('Mac OS X') || ua.includes('Macintosh')) os = 'macOS';
    else if (ua.includes('Android')) os = 'Android';
    else if (ua.includes('iPhone') || ua.includes('iPad')) os = 'iOS';
    else if (ua.includes('Linux')) os = 'Linux';

    return `${browser} on ${os}`;
  }

  async function generateDeviceKeyPair() {
    if (!isWebCryptoAvailable()) {
      throw new Error('This browser does not support WebCrypto device keys.');
    }
    const keyPair = await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      false, // Non-extractable private key
      ['sign', 'verify']
    );
    const spkiBuf = await crypto.subtle.exportKey('spki', keyPair.publicKey);
    return {
      keyPair,
      publicKeySpkiB64: arrayBufferToBase64(spkiBuf),
    };
  }

  async function saveDeviceRecord(keyPair, meta) {
    const record = {
      privateKey: keyPair.privateKey,
      publicKey: keyPair.publicKey,
      device_id: meta.device_id,
      account_id: meta.account_id,
      label: meta.label || detectDeviceLabel(),
      saved_at: new Date().toISOString(),
    };
    await idbPut(ACTIVE_RECORD_KEY, record);
    return record;
  }

  async function getDeviceRecord() {
    if (!window.indexedDB) return null;
    try {
      const record = await idbGet(ACTIVE_RECORD_KEY);
      if (!record || !record.privateKey || !record.device_id) return null;
      return record;
    } catch {
      return null;
    }
  }

  async function clearDeviceRecord() {
    if (!window.indexedDB) return;
    try {
      await idbDelete(ACTIVE_RECORD_KEY);
    } catch {
      // ignore storage errors
    }
  }

  async function signWithKey(privateKey, messageStr) {
    const data = new TextEncoder().encode(messageStr);
    const sigBuf = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey, data);
    return arrayBufferToBase64Url(sigBuf);
  }

  async function signDeviceChallenge(challenge, deviceId, overrideKeyPair = null) {
    const rec = overrideKeyPair ? { privateKey: overrideKeyPair.privateKey } : await getDeviceRecord();
    if (!rec || !rec.privateKey) {
      throw new Error('No enrolled device key found in this browser.');
    }
    const msg = `ACES-LOGIN|${challenge}|${deviceId}`;
    return signWithKey(rec.privateKey, msg);
  }

  async function buildProofHeader(method, fullPath) {
    const rec = await getDeviceRecord();
    if (!rec || !rec.privateKey) return null;
    const ts = Date.now();
    const nonceBytes = new Uint8Array(16);
    crypto.getRandomValues(nonceBytes);
    const nonce = arrayBufferToBase64Url(nonceBytes.buffer);
    const canonical = `${String(method || 'GET').toUpperCase()}|${fullPath}|${ts}|${nonce}`;
    const sig = await signWithKey(rec.privateKey, canonical);
    const payload = JSON.stringify({ ts, nonce, sig });
    return arrayBufferToBase64Url(new TextEncoder().encode(payload).buffer);
  }

  async function signRecoveryChallenge(pkcs8Pem, accountId) {
    const pkcs8 = pemToArrayBuffer(pkcs8Pem);
    const cryptoKey = await crypto.subtle.importKey(
      'pkcs8',
      pkcs8,
      { name: 'RSA-PSS', hash: 'SHA-256' },
      false,
      ['sign']
    );
    const signatureBuf = await crypto.subtle.sign(
      { name: 'RSA-PSS', saltLength: 222 }, // Matches RSA_PSS_SALTLEN_MAX_SIGN for 2048-bit RSA + SHA-256
      cryptoKey,
      new TextEncoder().encode(accountId)
    );
    return arrayBufferToBase64(signatureBuf);
  }

  async function createPasskeyCredential(optionsJSON) {
    if (!isWebAuthnAvailable()) {
      throw new Error('Passkeys are not supported in this browser or context.');
    }
    const publicKey = {
      ...optionsJSON,
      challenge: base64UrlToUint8Array(optionsJSON.challenge),
      user: {
        ...optionsJSON.user,
        id: base64UrlToUint8Array(optionsJSON.user.id),
      },
      ...(Array.isArray(optionsJSON.excludeCredentials)
        ? {
            excludeCredentials: optionsJSON.excludeCredentials.map((c) => ({
              ...c,
              id: base64UrlToUint8Array(c.id),
            })),
          }
        : {}),
    };

    const cred = await navigator.credentials.create({ publicKey });
    if (!cred) throw new Error('Passkey creation was cancelled.');

    return {
      id: cred.id,
      rawId: arrayBufferToBase64Url(cred.rawId),
      type: cred.type,
      response: {
        clientDataJSON: arrayBufferToBase64Url(cred.response.clientDataJSON),
        attestationObject: arrayBufferToBase64Url(cred.response.attestationObject),
      },
    };
  }

  async function getPasskeyAssertion(optionsJSON) {
    if (!isWebAuthnAvailable()) {
      throw new Error('Passkeys are not supported in this browser or context.');
    }
    const publicKey = {
      ...optionsJSON,
      challenge: base64UrlToUint8Array(optionsJSON.challenge),
      ...(Array.isArray(optionsJSON.allowCredentials)
        ? {
            allowCredentials: optionsJSON.allowCredentials.map((c) => ({
              ...c,
              id: base64UrlToUint8Array(c.id),
            })),
          }
        : {}),
    };

    const cred = await navigator.credentials.get({ publicKey });
    if (!cred) throw new Error('Passkey sign-in was cancelled.');

    return {
      id: cred.id,
      rawId: arrayBufferToBase64Url(cred.rawId),
      type: cred.type,
      response: {
        clientDataJSON: arrayBufferToBase64Url(cred.response.clientDataJSON),
        authenticatorData: arrayBufferToBase64Url(cred.response.authenticatorData),
        signature: arrayBufferToBase64Url(cred.response.signature),
        userHandle: cred.response.userHandle
          ? arrayBufferToBase64Url(cred.response.userHandle)
          : null,
      },
    };
  }

  window.NyrakonCrypto = {
    isWebCryptoAvailable,
    isWebAuthnAvailable,
    detectDeviceLabel,
    generateDeviceKeyPair,
    saveDeviceRecord,
    getDeviceRecord,
    clearDeviceRecord,
    signDeviceChallenge,
    buildProofHeader,
    signRecoveryChallenge,
    createPasskeyCredential,
    getPasskeyAssertion,
  };
})();
