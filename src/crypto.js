import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';

const require = createRequire(import.meta.url);
const sodium = require('libsodium-wrappers-sumo');

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder();
const ID_BYTES = 24;

export async function ready() {
  await sodium.ready;
}

export function b64(bytes) {
  return sodium.to_base64(bytes, sodium.base64_variants.URLSAFE_NO_PADDING);
}

export function unb64(text) {
  return sodium.from_base64(text, sodium.base64_variants.URLSAFE_NO_PADDING);
}

export function randomId() {
  return b64(sodium.randombytes_buf(ID_BYTES));
}

export function randomInt(min, max) {
  return min + sodium.randombytes_uniform(max - min + 1);
}

export function randomPadding(length) {
  if (length <= 0) return '';
  return b64(sodium.randombytes_buf(Math.ceil((length * 3) / 4))).slice(0, length);
}

function deriveKey(passphrase, salt) {
  return sodium.crypto_pwhash(
    sodium.crypto_secretbox_KEYBYTES,
    passphrase,
    salt,
    sodium.crypto_pwhash_OPSLIMIT_INTERACTIVE,
    sodium.crypto_pwhash_MEMLIMIT_INTERACTIVE,
    sodium.crypto_pwhash_ALG_DEFAULT
  );
}

export function createIdentity(username) {
  const encryption = sodium.crypto_box_keypair();
  const signing = sodium.crypto_sign_keypair();

  return {
    userId: randomId(),
    username,
    encryptionPublicKey: b64(encryption.publicKey),
    encryptionPrivateKey: b64(encryption.privateKey),
    signingPublicKey: b64(signing.publicKey),
    signingPrivateKey: b64(signing.privateKey)
  };
}

export function publicProfile(identity) {
  return {
    userId: identity.userId,
    username: identity.username,
    encryptionPublicKey: identity.encryptionPublicKey,
    signingPublicKey: identity.signingPublicKey
  };
}

export function saveEncryptedIdentity(filePath, identity, passphrase) {
  saveEncryptedJson(filePath, identity, passphrase, publicProfile(identity));
}

export function saveEncryptedJson(filePath, data, passphrase, publicData = undefined) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  const salt = sodium.randombytes_buf(sodium.crypto_pwhash_SALTBYTES);
  const nonce = sodium.randombytes_buf(sodium.crypto_secretbox_NONCEBYTES);
  const key = deriveKey(passphrase, salt);
  const plaintext = TEXT_ENCODER.encode(JSON.stringify(data));
  const box = sodium.crypto_secretbox_easy(plaintext, nonce, key);

  const stored = {
    version: 1,
    kdf: 'crypto_pwhash_interactive',
    cipher: 'crypto_secretbox_easy',
    salt: b64(salt),
    nonce: b64(nonce),
    ciphertext: b64(box)
  };
  if (publicData !== undefined) stored.public = publicData;

  fs.writeFileSync(filePath, JSON.stringify(stored, null, 2), { mode: 0o600 });
}

export function loadEncryptedIdentity(filePath, passphrase) {
  return loadEncryptedJson(filePath, passphrase);
}

export function loadEncryptedJson(filePath, passphrase) {
  const stored = JSON.parse(fs.readFileSync(filePath, 'utf8'));
  const key = deriveKey(passphrase, unb64(stored.salt));
  const plaintext = sodium.crypto_secretbox_open_easy(
    unb64(stored.ciphertext),
    unb64(stored.nonce),
    key
  );

  if (!plaintext) {
    throw new Error('Could not decrypt file. Check the passphrase.');
  }

  return JSON.parse(TEXT_DECODER.decode(plaintext));
}

function canonicalBytes(senderId, recipientId, nonce, box) {
  return TEXT_ENCODER.encode(`${senderId}.${recipientId}.${nonce}.${box}`);
}

function bucketFor(length, buckets) {
  const sorted = [...buckets].sort((a, b) => a - b);
  return sorted.find((bucket) => length <= bucket) ?? sorted[sorted.length - 1];
}

function buildPaddedPayload(kind, body, paddingConfig) {
  const base = { v: 1, kind, body, padding: '' };
  let encoded = TEXT_ENCODER.encode(JSON.stringify(base));
  if (!paddingConfig?.enabled) return encoded;

  const target = bucketFor(encoded.length, paddingConfig.buckets ?? [512, 1024, 2048, 4096]);
  while (encoded.length < target) {
    base.padding = randomPadding(base.padding.length + target - encoded.length);
    encoded = TEXT_ENCODER.encode(JSON.stringify(base));
  }
  while (encoded.length > target && base.padding.length > 0) {
    base.padding = base.padding.slice(0, -1);
    encoded = TEXT_ENCODER.encode(JSON.stringify(base));
  }
  return encoded;
}

export function encryptEnvelope({ senderIdentity, recipientProfile, body, kind = 'message', padding }) {
  const nonce = b64(sodium.randombytes_buf(sodium.crypto_box_NONCEBYTES));
  const plaintext = buildPaddedPayload(kind, body, padding);
  const box = b64(sodium.crypto_box_easy(
    plaintext,
    unb64(nonce),
    unb64(recipientProfile.encryptionPublicKey),
    unb64(senderIdentity.encryptionPrivateKey)
  ));
  const signature = b64(sodium.crypto_sign_detached(
    canonicalBytes(senderIdentity.userId, recipientProfile.userId, nonce, box),
    unb64(senderIdentity.signingPrivateKey)
  ));

  return b64(TEXT_ENCODER.encode(JSON.stringify({ v: 1, nonce, box, signature })));
}

export function decryptEnvelope({ ciphertext, senderProfile, recipientIdentity, senderId, recipientId }) {
  const packed = JSON.parse(TEXT_DECODER.decode(unb64(ciphertext)));
  const signed = canonicalBytes(senderId, recipientId, packed.nonce, packed.box);
  const signatureOk = sodium.crypto_sign_verify_detached(
    unb64(packed.signature),
    signed,
    unb64(senderProfile.signingPublicKey)
  );
  if (!signatureOk) {
    return { signatureOk, payload: null };
  }

  const plaintext = sodium.crypto_box_open_easy(
    unb64(packed.box),
    unb64(packed.nonce),
    unb64(senderProfile.encryptionPublicKey),
    unb64(recipientIdentity.encryptionPrivateKey)
  );

  if (!plaintext) {
    throw new Error('Could not decrypt message.');
  }

  const decoded = JSON.parse(TEXT_DECODER.decode(plaintext));
  delete decoded.padding;
  return { signatureOk, payload: decoded };
}
