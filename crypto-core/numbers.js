/** Number theory for RSA and ECC: modular power, inverse, and prime generation. */
const { bytesToBigInt } = require('./bytes');
const { randomBytes, randomBelow } = require('./random');

/** Square-and-multiply: base^exponent mod modulus. */
function modPow(base, exponent, modulus) {
  let result = 1n;
  let b = base % modulus;
  let e = exponent;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % modulus;
    b = (b * b) % modulus;
    e >>= 1n;
  }
  return result;
}

/** Extended Euclid. Throws when no inverse exists. */
function modInverse(value, modulus) {
  let [r0, r1] = [modulus, ((value % modulus) + modulus) % modulus];
  let [t0, t1] = [0n, 1n];
  while (r1 !== 0n) {
    const q = r0 / r1;
    [r0, r1] = [r1, r0 - q * r1];
    [t0, t1] = [t1, t0 - q * t1];
  }
  if (r0 !== 1n) throw new RangeError('No modular inverse exists');
  return t0 < 0n ? t0 + modulus : t0;
}

const SMALL_PRIMES = (() => {
  const primes = [];
  for (let n = 3; n < 2000; n += 2) {
    if (primes.every((p) => n % p !== 0)) primes.push(n);
  }
  return primes;
})();

/** Miller-Rabin: each round catches a composite with probability at least 3/4. */
function isProbablePrime(n, rounds = 20) {
  if (n < 2n) return false;
  if (n === 2n) return true;
  if ((n & 1n) === 0n) return false;
  for (const p of SMALL_PRIMES) {
    const small = BigInt(p);
    if (n === small) return true;
    if (n % small === 0n) return false;
  }

  let d = n - 1n;
  let s = 0;
  while ((d & 1n) === 0n) {
    d >>= 1n;
    s++;
  }

  for (let round = 0; round < rounds; round++) {
    let x = modPow(randomBelow(n - 2n) + 1n, d, n);
    if (x === 1n || x === n - 1n) continue;
    let composite = true;
    for (let i = 1; i < s && composite; i++) {
      x = (x * x) % n;
      if (x === n - 1n) composite = false;
    }
    if (composite) return false;
  }
  return true;
}

/** Random prime with its top two bits set, so p*q has exactly twice the bits. */
function generatePrime(bits) {
  for (;;) {
    let candidate = bytesToBigInt(randomBytes(bits / 8));
    candidate |= (3n << BigInt(bits - 2)) | 1n;
    if (isProbablePrime(candidate)) return candidate;
  }
}

module.exports = { modPow, modInverse, isProbablePrime, generatePrime };
