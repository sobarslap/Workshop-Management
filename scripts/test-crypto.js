/**
 * Checks crypto-core against published test vectors and, as an independent
 * second opinion, against Node's own crypto module. This is a test: the app
 * itself never imports that module.
 *
 * Run with: npm run test:crypto
 */
const node = require('crypto');
const fs = require('fs');
const path = require('path');
const c = require('../crypto-core');
const { isProbablePrime, modInverse, modPow } = require('../crypto-core/numbers');

let passed = 0;
let failed = 0;
function check(label, ok) {
  ok ? passed++ : failed++;
  console.log(`  ${ok ? '\x1b[32m✓' : '\x1b[31m✗'}\x1b[0m ${label}`);
}
function throws(fn) {
  try { fn(); return false; } catch { return true; }
}
const hex = (b) => Buffer.from(b).toString('hex');

console.log('\nHashes');
check('SHA-256 "abc" (FIPS 180-4)', hex(c.sha256('abc')) === 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
check('SHA-256 empty string', hex(c.sha256('')) === 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
check('SHA-1 "abc" (FIPS 180-4)', hex(c.sha1('abc')) === 'a9993e364706816aba3e25717850c26c9cd0d89d');
let same = true;
for (let n = 0; n < 200; n++) {
  const m = node.randomBytes(n);
  same = same && hex(c.sha256(m)) === node.createHash('sha256').update(m).digest('hex');
  same = same && hex(c.sha1(m)) === node.createHash('sha1').update(m).digest('hex');
}
check('SHA-256 and SHA-1 agree with a reference for lengths 0 to 199', same);

console.log('\nHMAC and PBKDF2');
check('HMAC-SHA256 (RFC 4231 case 2)',
  hex(c.hmacSha256('Jefe', 'what do ya want for nothing?')) === '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843');
check('HMAC-SHA1 (RFC 2202 case 2)', hex(c.hmacSha1('Jefe', 'what do ya want for nothing?')) === 'effcdf6ae5eb2fa2d27416d5f184df9c259a7c79');
const longKey = node.randomBytes(131);
check('HMAC with a key longer than a block', hex(c.hmacSha256(longKey, 'x')) === node.createHmac('sha256', longKey).update('x').digest('hex'));
check('PBKDF2 (RFC 7914, 1 round, 64 bytes)',
  hex(c.pbkdf2('passwd', 'salt', 1, 64)) === '55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783');
check('PBKDF2 (4096 rounds)', hex(c.pbkdf2('password', 'salt', 4096)) === 'c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a');

console.log('\nTOTP (RFC 6238)');
const totpKey = Buffer.from('12345678901234567890');
for (const [time, code] of [[59, '94287082'], [1111111109, '07081804'], [20000000000, '65353130']]) {
  check(`time ${time}`, c.totp.codeAt(totpKey, Math.floor(time / 30), 8) === code);
}
check('Base32 round-trip', c.totp.base32Decode(c.totp.base32Encode(totpKey)).equals(totpKey));
check('A code two steps old is refused', c.totp.matchStep(totpKey, c.totp.codeAt(totpKey, 100), 102 * 30000) === null);

console.log('\nRSA');
check('Miller-Rabin accepts 2^127 - 1', isProbablePrime(2n ** 127n - 1n));
check('Miller-Rabin rejects a Carmichael number', !isProbablePrime(2152302898747n));
check('Modular inverse', (modInverse(3n, 11n) * 3n) % 11n === 1n && throws(() => modInverse(4n, 8n)));
const rsaKeys = c.rsa.generateKeyPair(2048);
check('Generated modulus is 2048 bits', rsaKeys.publicKey.n.toString(2).length === 2048);
check('CRT decryption equals the textbook formula', c.rsa.privateOperation(12345n, rsaKeys.privateKey) === modPow(12345n, rsaKeys.privateKey.d, rsaKeys.privateKey.n));
const b64 = (v) => c.bigIntToBytes(v, Math.ceil(v.toString(16).length / 2)).toString('base64url');
const k = rsaKeys.privateKey;
const nodeKey = node.createPrivateKey({ format: 'jwk', key: { kty: 'RSA', n: b64(k.n), e: b64(k.e), d: b64(k.d), p: b64(k.p), q: b64(k.q), dp: b64(k.dp), dq: b64(k.dq), qi: b64(k.qInv) } });
const oaep = { padding: node.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' };
check('Reference library decrypts our ciphertext', node.privateDecrypt({ key: nodeKey, ...oaep }, c.rsa.encrypt('hello', rsaKeys.publicKey)).toString() === 'hello');
check('We decrypt the reference ciphertext', c.rsa.decrypt(node.publicEncrypt({ key: node.createPublicKey(nodeKey), ...oaep }, Buffer.from('hello')), k).toString() === 'hello');
check('Lengths 0, 1, 190, 191 and 1000 round-trip', [0, 1, 190, 191, 1000].every((n) => {
  const m = node.randomBytes(n);
  return c.rsa.decrypt(c.rsa.encrypt(m, rsaKeys.publicKey), k).equals(m);
}));
const damaged = c.rsa.encrypt('hello', rsaKeys.publicKey);
damaged[100] ^= 1;
check('Damaged ciphertext is refused', throws(() => c.rsa.decrypt(damaged, k)));

console.log('\nECC (P-256)');
const twoG = c.ecc.multiply(2n, c.ecc.G);
check('2G matches the published value', twoG.x === 0x7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978n);
check('N times G is the point at infinity', throws(() => c.ecc.multiply(c.ecc.N, c.ecc.G)));
const eccKeys = c.ecc.generateKeyPair();
const ecdh = node.createECDH('prime256v1');
ecdh.setPrivateKey(c.bigIntToBytes(eccKeys.privateKey.d, 32));
check('Public key agrees with a reference', ecdh.getPublicKey('hex') === `04${hex(c.bigIntToBytes(eccKeys.publicKey.x, 32))}${hex(c.bigIntToBytes(eccKeys.publicKey.y, 32))}`);
check('Lengths 0, 1, 26, 27, 30 and 500 round-trip', [0, 1, 26, 27, 30, 500].every((n) => {
  const m = node.randomBytes(n);
  return c.ecc.decrypt(c.ecc.encrypt(m, eccKeys.publicKey), eccKeys.privateKey).equals(m);
}));
check('Bangla text round-trips', c.ecc.decrypt(c.ecc.encrypt('কর্মশালা ৳৪৫০০', eccKeys.publicKey), eccKeys.privateKey).toString() === 'কর্মশালা ৳৪৫০০');
check('Same text encrypts differently each time', !c.ecc.encrypt('same', eccKeys.publicKey).equals(c.ecc.encrypt('same', eccKeys.publicKey)));
const offCurve = c.ecc.encrypt('hello', eccKeys.publicKey);
offCurve[5] ^= 1;
check('A point off the curve is refused', throws(() => c.ecc.decrypt(offCurve, eccKeys.privateKey)));

console.log('\nSource rules');
const root = path.join(__dirname, '..');
const sources = ['.', 'services', 'services/gateways', 'crypto-core', 'routes'].flatMap((dir) => {
  const full = path.join(root, dir);
  return fs.existsSync(full) ? fs.readdirSync(full).filter((f) => f.endsWith('.js')).map((f) => path.join(full, f)) : [];
});
const banned = /require\(['"](node:)?(crypto|bcrypt(js)?|argon2|express-session|crypto-js)['"]\)|crypto\.subtle/;
const offenders = sources.filter((f) => banned.test(fs.readFileSync(f, 'utf8')));
check(`No banned crypto library in ${sources.length} app files${offenders.length ? `: ${offenders.map((f) => path.basename(f))}` : ''}`, !offenders.length);

console.log(`\nResults  ${passed} passed, ${failed} failed  (${passed + failed} checks)\n`);
process.exit(failed ? 1 : 0);
