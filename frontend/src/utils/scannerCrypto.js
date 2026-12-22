// Encrypts a login typed in the scope form for one scanner, in the browser, before it is saved.
// RSA-OAEP-256 (scanner's public key) wraps a random AES-256-CBC key and HMAC-SHA256 key; the
// app and its database only ever store the result. Only that scanner holds the private key.

const toB64 = (bytes) => btoa(String.fromCharCode(...bytes));

export async function encryptForScanner(publicKeyPem, keyId, payload) {
  if (!globalThis.crypto?.subtle) {
    throw new Error('This browser cannot encrypt the login here. Open the app over HTTPS (or localhost) to save logins.');
  }
  const der = Uint8Array.from(
    atob(String(publicKeyPem).replace(/-----[^-]+-----/g, '').replace(/\s+/g, '')),
    (c) => c.charCodeAt(0)
  );
  const subtle = globalThis.crypto.subtle;
  const pub = await subtle.importKey('spki', der, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']);
  const keys = globalThis.crypto.getRandomValues(new Uint8Array(64));
  const encKey = await subtle.importKey('raw', keys.slice(0, 32), { name: 'AES-CBC' }, false, ['encrypt']);
  const macKey = await subtle.importKey('raw', keys.slice(32), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const ct = new Uint8Array(
    await subtle.encrypt({ name: 'AES-CBC', iv }, encKey, new TextEncoder().encode(JSON.stringify(payload)))
  );
  const macInput = new Uint8Array(iv.length + ct.length);
  macInput.set(iv);
  macInput.set(ct, iv.length);
  const mac = new Uint8Array(await subtle.sign('HMAC', macKey, macInput));
  const ek = new Uint8Array(await subtle.encrypt({ name: 'RSA-OAEP' }, pub, keys));
  keys.fill(0);
  return { v: 1, key_id: keyId, ek: toB64(ek), iv: toB64(iv), ct: toB64(ct), mac: toB64(mac) };
}
