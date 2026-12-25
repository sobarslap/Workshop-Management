/**
 * EC-ElGamal on the NIST P-256 curve.
 *
 *   key pair    d random, Q = d*G
 *   encrypt M   C1 = k*G, C2 = M + k*Q      (fresh random k for every block)
 *   decrypt     M = C2 - d*C1
 *
 * The message itself becomes a curve point (Koblitz encoding), so the data is
 * encrypted by curve arithmetic alone. ECIES would hash the shared point into a
 * symmetric key, and the course does not allow symmetric encryption.
 *
 * ElGamal ciphertexts can be altered in predictable ways, so callers must check
 * an HMAC before decrypting. services/vault.js does.
 */
const { toBytes, bytesToBigInt, bigIntToBytes } = require('./bytes');
const { randomBelow } = require('./random');
const { modPow, modInverse } = require('./numbers');

const P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const A = P - 3n;
const B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;
const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const G = {
  x: 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n,
  y: 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n,
};

const MESSAGE_BYTES = 30; // text bytes carried by one point
const BLOCK_BYTES = 128; // C1.x, C1.y, C2.x, C2.y

const mod = (v) => {
  const r = v % P;
  return r < 0n ? r + P : r;
};

const curveRhs = (x) => mod(x * x * x + A * x + B);
const isOnCurve = ({ x, y }) => x >= 0n && x < P && y >= 0n && y < P && mod(y * y) === curveRhs(x);

// Points are added in Jacobian form (X/Z^2, Y/Z^3), which avoids a slow modular
// inverse at every step. Z = 0 is the point at infinity.
const INFINITY = [0n, 1n, 0n];
const toJacobian = ({ x, y }) => [x, y, 1n];

function toAffine([x, y, z]) {
  if (z === 0n) throw new Error('Point at infinity has no coordinates');
  const inv = modInverse(z, P);
  const inv2 = mod(inv * inv);
  return { x: mod(x * inv2), y: mod(y * inv2 * inv) };
}

function double([x, y, z]) {
  if (z === 0n) return INFINITY;
  const zz = mod(z * z);
  const yy = mod(y * y);
  const s = mod(4n * x * yy);
  const m = mod(3n * (x - zz) * (x + zz)); // valid because a = -3 on P-256
  const x3 = mod(m * m - 2n * s);
  return [x3, mod(m * (s - x3) - 8n * yy * yy), mod(2n * y * z)];
}

function add(p, q) {
  if (p[2] === 0n) return q;
  if (q[2] === 0n) return p;
  const z1z1 = mod(p[2] * p[2]);
  const z2z2 = mod(q[2] * q[2]);
  const u1 = mod(p[0] * z2z2);
  const u2 = mod(q[0] * z1z1);
  const s1 = mod(p[1] * z2z2 * q[2]);
  const s2 = mod(q[1] * z1z1 * p[2]);
  if (u1 === u2) return s1 === s2 ? double(p) : INFINITY;
  const h = u2 - u1;
  const r = s2 - s1;
  const hh = mod(h * h);
  const hhh = mod(h * hh);
  const v = mod(u1 * hh);
  const x3 = mod(r * r - hhh - 2n * v);
  return [x3, mod(r * (v - x3) - s1 * hhh), mod(h * p[2] * q[2])];
}

/** Double-and-add for a point seen once, such as C1. */
function multiply(k, point) {
  let result = INFINITY;
  const base = toJacobian(point);
  for (let bit = BigInt(k.toString(2).length) - 1n; bit >= 0n; bit--) {
    result = double(result);
    if ((k >> bit) & 1n) result = add(result, base);
  }
  return result;
}

// G and the active public key are multiplied for every block, so their
// multiples j * 16^i are tabled once. Each product is then 64 additions.
const tables = new Map();

function tableFor(point) {
  const id = point.x;
  if (!tables.has(id)) {
    if (tables.size > 8) tables.clear();
    const table = [];
    let base = toJacobian(point);
    for (let i = 0; i < 64; i++) {
      const row = [INFINITY];
      for (let j = 1; j < 16; j++) row.push(add(row[j - 1], base));
      table.push(row);
      for (let j = 0; j < 4; j++) base = double(base);
    }
    tables.set(id, { y: point.y, table });
  }
  const entry = tables.get(id);
  if (entry.y !== point.y) throw new Error('Point table mismatch');
  return entry.table;
}

function multiplyFixed(k, point) {
  const table = tableFor(point);
  let result = INFINITY;
  for (let i = 0; i < 64; i++) result = add(result, table[i][Number((k >> BigInt(4 * i)) & 15n)]);
  return result;
}

function generateKeyPair() {
  const d = randomBelow(N);
  return { publicKey: publicKeyFor(d), privateKey: { d } };
}

function publicKeyFor(d) {
  return toAffine(multiplyFixed(d, G));
}

/** x = message * 256 + j for the first j that lands on the curve; about half do. */
function encodePoint(chunk) {
  const base = bytesToBigInt(chunk) << 8n;
  for (let j = 0n; j < 256n; j++) {
    const x = base + j;
    const rhs = curveRhs(x);
    const y = modPow(rhs, (P + 1n) / 4n, P); // square root, since P = 3 mod 4
    if (mod(y * y) === rhs) return { x, y };
  }
  throw new Error('Message could not be placed on the curve');
}

const decodePoint = (point) => bigIntToBytes(point.x >> 8n, MESSAGE_BYTES);

function encrypt(plaintext, publicKey) {
  if (!isOnCurve(publicKey)) throw new Error('Public key is not on the curve');
  const message = toBytes(plaintext);
  const framed = Buffer.alloc(Math.ceil((message.length + 4) / MESSAGE_BYTES) * MESSAGE_BYTES);
  framed.writeUInt32BE(message.length, 0);
  framed.set(message, 4);

  const out = [];
  for (let offset = 0; offset < framed.length; offset += MESSAGE_BYTES) {
    const m = encodePoint(framed.subarray(offset, offset + MESSAGE_BYTES));
    const k = randomBelow(N);
    const c1 = toAffine(multiplyFixed(k, G));
    const c2 = toAffine(add(toJacobian(m), multiplyFixed(k, publicKey)));
    for (const value of [c1.x, c1.y, c2.x, c2.y]) out.push(bigIntToBytes(value, 32));
  }
  return Buffer.concat(out);
}

function decrypt(ciphertext, privateKey) {
  if (!ciphertext.length || ciphertext.length % BLOCK_BYTES !== 0) throw new Error('ECC decryption failed');
  const parts = [];
  for (let offset = 0; offset < ciphertext.length; offset += BLOCK_BYTES) {
    const read = (i) => bytesToBigInt(ciphertext.subarray(offset + i * 32, offset + (i + 1) * 32));
    const c1 = { x: read(0), y: read(1) };
    const c2 = { x: read(2), y: read(3) };
    if (!isOnCurve(c1) || !isOnCurve(c2)) throw new Error('ECC decryption failed');
    const [x, y, z] = multiply(privateKey.d, c1);
    parts.push(decodePoint(toAffine(add(toJacobian(c2), [x, mod(-y), z]))));
  }
  const framed = Buffer.concat(parts);
  const length = framed.readUInt32BE(0);
  if (length > framed.length - 4) throw new Error('ECC decryption failed');
  return framed.subarray(4, 4 + length);
}

module.exports = {
  G, N, generateKeyPair, publicKeyFor, encrypt, decrypt, isOnCurve,
  multiply: (k, point) => toAffine(multiply(k, point)),
};
