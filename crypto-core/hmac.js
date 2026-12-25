/** HMAC (RFC 2104) over our own hashes: H((K ^ opad) || H((K ^ ipad) || message)). */
const { toBytes, constantTimeEqual } = require('./bytes');
const { sha256 } = require('./sha256');
const { sha1 } = require('./sha1');

const BLOCK_SIZE = 64;

function keyBlock(hash, key, padByte) {
  let k = toBytes(key);
  if (k.length > BLOCK_SIZE) k = hash(k);
  const block = Buffer.alloc(BLOCK_SIZE, padByte);
  for (let i = 0; i < k.length; i++) block[i] ^= k[i];
  return block;
}

function hmac(hash, key, message) {
  const inner = hash(Buffer.concat([keyBlock(hash, key, 0x36), toBytes(message)]));
  return hash(Buffer.concat([keyBlock(hash, key, 0x5c), inner]));
}

const hmacSha256 = (key, message) => hmac(sha256, key, message);
const hmacSha1 = (key, message) => hmac(sha1, key, message);

function verifyHmacSha256(key, message, expectedHex) {
  return constantTimeEqual(hmacSha256(key, message).toString('hex'), String(expectedHex || ''));
}

module.exports = { hmacSha256, hmacSha1, verifyHmacSha256, keyBlock };
