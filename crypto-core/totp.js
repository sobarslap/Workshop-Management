/** Time-based one-time codes (RFC 6238), as shown by authenticator apps. */
const { hmacSha1 } = require('./hmac');
const { constantTimeEqual } = require('./bytes');

const STEP_SECONDS = 30;
const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function base32Encode(bytes) {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
    value &= (1 << bits) - 1;
  }
  return bits ? out + ALPHABET[(value << (5 - bits)) & 31] : out;
}

function base32Decode(text) {
  let bits = 0;
  let value = 0;
  const out = [];
  for (const char of text.toUpperCase().replace(/[\s=]/g, '')) {
    const index = ALPHABET.indexOf(char);
    if (index < 0) throw new Error('Invalid base32 text');
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
    value &= (1 << bits) - 1;
  }
  return Buffer.from(out);
}

const currentStep = (now = Date.now()) => Math.floor(now / 1000 / STEP_SECONDS);

function codeAt(secretBytes, step, digits = 6) {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const mac = hmacSha1(secretBytes, counter);
  const offset = mac[19] & 15;
  const number = mac.readUInt32BE(offset) & 0x7fffffff;
  return String(number % 10 ** digits).padStart(digits, '0');
}

/** Returns the matching time step, or null. One step either side allows for clock drift. */
function matchStep(secretBytes, code, now = Date.now()) {
  const current = currentStep(now);
  for (const step of [current, current - 1, current + 1]) {
    if (constantTimeEqual(codeAt(secretBytes, step), code)) return step;
  }
  return null;
}

module.exports = { base32Encode, base32Decode, codeAt, matchStep, currentStep, STEP_SECONDS };
