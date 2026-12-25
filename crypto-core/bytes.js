/** Byte and BigInt helpers shared by the algorithms. No cryptography here. */

function toBytes(value) {
  if (value instanceof Uint8Array) return value;
  return Buffer.from(String(value), 'utf8');
}

function bytesToBigInt(bytes) {
  return bytes.length ? BigInt(`0x${Buffer.from(bytes).toString('hex')}`) : 0n;
}

function bigIntToBytes(value, length) {
  const hex = value.toString(16).padStart(length * 2, '0');
  if (hex.length > length * 2) throw new RangeError('Integer does not fit in the requested length');
  return Buffer.from(hex, 'hex');
}

/** Compares every byte even after a mismatch, so timing says nothing about where they differ. */
function constantTimeEqual(a, b) {
  const x = toBytes(a);
  const y = toBytes(b);
  if (x.length !== y.length) return false;
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
  return diff === 0;
}

module.exports = { toBytes, bytesToBigInt, bigIntToBytes, constantTimeEqual };
