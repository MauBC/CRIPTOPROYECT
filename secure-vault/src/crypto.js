// src/crypto.js

// -------- Base64 helpers --------
export function arrayBufferToBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function base64ToArrayBuffer(base64) {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}

// Exportar AES key (clave de respaldo)
export async function exportBackupKey(key) {
  const raw = await window.crypto.subtle.exportKey("raw", key);
  return arrayBufferToBase64(raw); // esto es lo que le muestras al usuario
}

// Importar AES key desde la clave de respaldo
export async function importKeyFromBackup(backupB64) {
  const raw = base64ToArrayBuffer(backupB64);
  const key = await window.crypto.subtle.importKey(
    "raw",
    raw,
    { name: "AES-GCM" },
    false,
    ["encrypt", "decrypt"]
  );
  return key;
}


// -------- Derivación de llave con PBKDF2 --------
export async function deriveKeyFromPassword(password, saltBytes, extractable = true) {
  const enc = new TextEncoder();
  const passwordBytes = enc.encode(password);

  const baseKey = await window.crypto.subtle.importKey(
    "raw",
    passwordBytes,
    { name: "PBKDF2" },
    false,
    ["deriveKey"]
  );

  const key = await window.crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: saltBytes,
      iterations: 150000,
      hash: "SHA-256",
    },
    baseKey,
    {
      name: "AES-GCM",
      length: 256,
    },
    extractable, // <--- ahora podemos exportarla si queremos
    ["encrypt", "decrypt"]
  );

  return key;
}

// -------- Cifrar bóveda --------
export async function encryptVault(key, vaultObject) {
  const enc = new TextEncoder();
  const plaintext = enc.encode(JSON.stringify(vaultObject));

  const iv = window.crypto.getRandomValues(new Uint8Array(12)); // nonce

  const ciphertext = await window.crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv: iv,
    },
    key,
    plaintext
  );

  return {
    nonceB64: arrayBufferToBase64(iv.buffer),
    ciphertextB64: arrayBufferToBase64(ciphertext),
  };
}

// -------- Descifrar bóveda --------
export async function decryptVault(key, nonceB64, ciphertextB64) {
  const iv = new Uint8Array(base64ToArrayBuffer(nonceB64));
  const ciphertext = base64ToArrayBuffer(ciphertextB64);

  const plaintextBuffer = await window.crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: iv,
    },
    key,
    ciphertext
  );

  const dec = new TextDecoder();
  const jsonString = dec.decode(plaintextBuffer);
  return JSON.parse(jsonString);
}
