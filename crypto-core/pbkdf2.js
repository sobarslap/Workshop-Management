/**
 * PBKDF2-HMAC-SHA256 (RFC 8018).
 *
 * Every round is HMAC(password, previous). The two padded key blocks never
 * change, so their hash states are computed once and copied. That halves the
 * work without changing the result.
 */
const { toBytes } = require('./bytes');
const { sha256, compress, initialState } = require('./sha256');
const { hmacSha256, keyBlock } = require('./hmac');

const HASH_LENGTH = 32;

function readWords(bytes, words, count) {
  for (let i = 0; i < count; i++) words[i] = bytes.readInt32BE(i * 4);
}

function stateAfterKeyBlock(password, padByte) {
  const words = new Int32Array(16);
  readWords(keyBlock(sha256, password, padByte), words, 16);
  const state = initialState();
  compress(state, words);
  return state;
}

function pbkdf2(password, salt, iterations, length = 32) {
  if (!Number.isInteger(iterations) || iterations < 1) throw new RangeError('iterations must be a positive integer');
  const key = toBytes(password);
  const saltBytes = toBytes(salt);
  const innerStart = stateAfterKeyBlock(key, 0x36);
  const outerStart = stateAfterKeyBlock(key, 0x5c);

  // A 32-byte message after a 64-byte key block: 0x80, zeros, then 768 bits.
  const words = new Int32Array(16);
  words[8] = 0x80000000 | 0;
  words[15] = (64 + HASH_LENGTH) * 8;

  const state = new Int32Array(8);
  const blocks = [];

  for (let index = 1; index <= Math.ceil(length / HASH_LENGTH); index++) {
    const counter = Buffer.alloc(4);
    counter.writeUInt32BE(index);
    readWords(hmacSha256(key, Buffer.concat([saltBytes, counter])), words, 8);
    const result = words.slice(0, 8);

    for (let round = 1; round < iterations; round++) {
      state.set(innerStart);
      compress(state, words);
      for (let i = 0; i < 8; i++) words[i] = state[i];
      state.set(outerStart);
      compress(state, words);
      for (let i = 0; i < 8; i++) {
        words[i] = state[i];
        result[i] ^= state[i];
      }
    }

    const block = Buffer.alloc(HASH_LENGTH);
    for (let i = 0; i < 8; i++) block.writeInt32BE(result[i], i * 4);
    blocks.push(block);
  }
  return Buffer.concat(blocks).subarray(0, length);
}

module.exports = { pbkdf2 };
