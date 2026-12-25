/**
 * Password hashing: PBKDF2-HMAC-SHA256 with a random 16-byte salt per user.
 * Stored as  pbkdf2-sha256$rounds$salt$hash  so the round count can be raised
 * later without breaking existing accounts.
 *
 * Hashing is slow on purpose, so it runs in a worker thread and the web server
 * keeps answering other visitors meanwhile.
 */
const { Worker, isMainThread, parentPort } = require('worker_threads');
const { pbkdf2, constantTimeEqual, randomBytes } = require('../crypto-core');

if (!isMainThread) {
  parentPort.on('message', ({ id, password, salt, rounds }) => {
    parentPort.postMessage({ id, hash: pbkdf2(password, Buffer.from(salt, 'hex'), rounds).toString('hex') });
  });
} else {
  const config = require('../config');
  const waiting = new Map();
  let worker = null;
  let nextId = 1;

  const derive = (password, salt, rounds) =>
    new Promise((resolve, reject) => {
      if (!worker) {
        worker = new Worker(__filename);
        worker.on('message', ({ id, hash }) => {
          waiting.get(id).resolve(hash);
          waiting.delete(id);
          if (!waiting.size) worker.unref(); // an idle worker must not keep the process alive
        });
        worker.on('error', (err) => {
          waiting.forEach((job) => job.reject(err));
          waiting.clear();
          worker = null;
        });
      }
      const id = nextId++;
      waiting.set(id, { resolve, reject });
      worker.ref();
      worker.postMessage({ id, password: String(password), salt, rounds });
    });

  async function hashPassword(password) {
    const salt = randomBytes(16).toString('hex');
    const rounds = config.auth.pbkdf2Iterations;
    return `pbkdf2-sha256$${rounds}$${salt}$${await derive(password, salt, rounds)}`;
  }

  // An unknown email costs the same work as a wrong password, so response time
  // does not reveal which addresses have accounts.
  const DECOY = `pbkdf2-sha256$${config.auth.pbkdf2Iterations}$${'00'.repeat(16)}$${'00'.repeat(32)}`;

  async function verifyPassword(password, stored) {
    const [, rounds, salt, expected] = (stored || DECOY).split('$');
    const actual = await derive(password || '', salt, Number(rounds));
    return constantTimeEqual(actual, expected) && Boolean(stored);
  }

  /** Returns { ok, message }. One place, so register and reset agree. */
  function checkPassword(password) {
    if (!password || password.length < 8) return { ok: false, message: 'Password must be at least 8 characters.' };
    if (!/[a-zA-Z]/.test(password)) return { ok: false, message: 'Password must contain at least one letter.' };
    if (!/[0-9]/.test(password)) return { ok: false, message: 'Password must contain at least one number.' };
    return { ok: true };
  }

  module.exports = { hashPassword, verifyPassword, checkPassword };
}
