/**
 * Random numbers from our own HMAC-DRBG (NIST SP 800-90A).
 *
 * A generator is only as unpredictable as its seed, and a program cannot invent
 * unpredictability. osEntropy() is therefore the single place in the project
 * that asks the operating system for random bytes. It encrypts nothing.
 */
const { hmacSha256 } = require('./hmac');
const { bytesToBigInt } = require('./bytes');

const RESEED_AFTER = 1000;

function osEntropy(length) {
  return Buffer.from(globalThis.crypto.getRandomValues(new Uint8Array(length)));
}

class HmacDrbg {
  constructor(seed) {
    this.key = Buffer.alloc(32, 0x00);
    this.value = Buffer.alloc(32, 0x01);
    this.calls = 0;
    this.update(seed);
  }

  update(data = Buffer.alloc(0)) {
    this.key = hmacSha256(this.key, Buffer.concat([this.value, Buffer.from([0x00]), data]));
    this.value = hmacSha256(this.key, this.value);
    if (data.length) {
      this.key = hmacSha256(this.key, Buffer.concat([this.value, Buffer.from([0x01]), data]));
      this.value = hmacSha256(this.key, this.value);
    }
  }

  generate(length) {
    const parts = [];
    for (let have = 0; have < length; have += 32) {
      this.value = hmacSha256(this.key, this.value);
      parts.push(this.value);
    }
    this.update();
    this.calls++;
    return Buffer.concat(parts).subarray(0, length);
  }
}

let drbg = null;

function randomBytes(length) {
  if (!drbg) drbg = new HmacDrbg(osEntropy(48));
  else if (drbg.calls >= RESEED_AFTER) {
    drbg.update(osEntropy(48));
    drbg.calls = 0;
  }
  return drbg.generate(length);
}

const randomHex = (length) => randomBytes(length).toString('hex');

/** Uniform integer in [1, max). Out-of-range draws are retried, which avoids modulo bias. */
function randomBelow(max) {
  const bits = max.toString(2).length;
  const length = Math.ceil(bits / 8);
  const excess = BigInt(length * 8 - bits);
  for (;;) {
    const candidate = bytesToBigInt(randomBytes(length)) >> excess;
    if (candidate > 0n && candidate < max) return candidate;
  }
}

module.exports = { randomBytes, randomHex, randomBelow, HmacDrbg };
