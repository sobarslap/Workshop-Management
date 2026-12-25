/**
 * RSA with OAEP padding (RFC 8017, SHA-256 and MGF1).
 *
 * Long messages are cut into blocks and every block is RSA-encrypted. No
 * symmetric cipher is involved: the XOR inside OAEP is padding, undone by
 * anyone who can invert the RSA step, and by nobody else.
 */
const { toBytes, bytesToBigInt, bigIntToBytes, constantTimeEqual } = require('./bytes');
const { sha256 } = require('./sha256');
const { randomBytes, randomBelow } = require('./random');
const { modPow, modInverse, generatePrime } = require('./numbers');

const E = 65537n;
const HASH_LENGTH = 32;
const EMPTY_LABEL_HASH = sha256('');

const modulusLength = (key) => Math.ceil(key.n.toString(16).length / 2);

/** Rebuilds a full private key from its primes, including the CRT values. */
function privateKeyFromPrimes(p, q) {
  const d = modInverse(E, (p - 1n) * (q - 1n));
  return { n: p * q, e: E, d, p, q, dp: d % (p - 1n), dq: d % (q - 1n), qInv: modInverse(q, p) };
}

function generateKeyPair(bits = 2048) {
  for (;;) {
    const p = generatePrime(bits / 2);
    const q = generatePrime(bits / 2);
    if (p === q || (p - 1n) % E === 0n || (q - 1n) % E === 0n) continue;
    const privateKey = privateKeyFromPrimes(p, q);
    return { publicKey: { n: privateKey.n, e: E }, privateKey };
  }
}

/** c^d mod n through the Chinese remainder theorem, with a random blind against timing. */
function privateOperation(c, key) {
  const r = randomBelow(key.n);
  const blinded = (c * modPow(r, key.e, key.n)) % key.n;
  const mp = modPow(blinded, key.dp, key.p);
  const mq = modPow(blinded, key.dq, key.q);
  const h = ((((mp - mq) % key.p) + key.p) * key.qInv) % key.p;
  return ((mq + h * key.q) * modInverse(r, key.n)) % key.n;
}

function mgf1(seed, length) {
  const parts = [];
  for (let i = 0; i * HASH_LENGTH < length; i++) {
    const counter = Buffer.alloc(4);
    counter.writeUInt32BE(i);
    parts.push(sha256(Buffer.concat([seed, counter])));
  }
  return Buffer.concat(parts).subarray(0, length);
}

function xor(a, b) {
  const out = Buffer.alloc(a.length);
  for (let i = 0; i < a.length; i++) out[i] = a[i] ^ b[i];
  return out;
}

function oaepEncode(message, k) {
  const block = Buffer.alloc(k - HASH_LENGTH - 1);
  block.set(EMPTY_LABEL_HASH, 0);
  block[block.length - message.length - 1] = 0x01;
  block.set(message, block.length - message.length);
  const seed = randomBytes(HASH_LENGTH);
  const maskedBlock = xor(block, mgf1(seed, block.length));
  const maskedSeed = xor(seed, mgf1(maskedBlock, HASH_LENGTH));
  return Buffer.concat([Buffer.from([0]), maskedSeed, maskedBlock]);
}

function oaepDecode(encoded) {
  const maskedSeed = encoded.subarray(1, 1 + HASH_LENGTH);
  const maskedBlock = encoded.subarray(1 + HASH_LENGTH);
  const seed = xor(maskedSeed, mgf1(maskedBlock, HASH_LENGTH));
  const block = xor(maskedBlock, mgf1(seed, maskedBlock.length));

  let separator = HASH_LENGTH;
  while (separator < block.length && block[separator] === 0) separator++;
  const valid =
    encoded[0] === 0 &&
    constantTimeEqual(block.subarray(0, HASH_LENGTH), EMPTY_LABEL_HASH) &&
    block[separator] === 0x01;
  if (!valid) throw new Error('RSA decryption failed'); // one message for every cause
  return block.subarray(separator + 1);
}

function encrypt(plaintext, publicKey) {
  const message = toBytes(plaintext);
  const k = modulusLength(publicKey);
  const chunk = k - 2 * HASH_LENGTH - 2;
  const blocks = [];
  for (let offset = 0; offset === 0 || offset < message.length; offset += chunk) {
    const m = bytesToBigInt(oaepEncode(message.subarray(offset, offset + chunk), k));
    blocks.push(bigIntToBytes(modPow(m, publicKey.e, publicKey.n), k));
  }
  return Buffer.concat(blocks);
}

function decrypt(ciphertext, privateKey) {
  const k = modulusLength(privateKey);
  if (!ciphertext.length || ciphertext.length % k !== 0) throw new Error('RSA decryption failed');
  const parts = [];
  for (let offset = 0; offset < ciphertext.length; offset += k) {
    const c = bytesToBigInt(ciphertext.subarray(offset, offset + k));
    if (c >= privateKey.n) throw new Error('RSA decryption failed');
    parts.push(oaepDecode(bigIntToBytes(privateOperation(c, privateKey), k)));
  }
  return Buffer.concat(parts);
}

module.exports = { generateKeyPair, privateKeyFromPrimes, privateOperation, encrypt, decrypt, E };
