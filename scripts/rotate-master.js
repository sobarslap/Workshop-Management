/**
 * Replaces the master key and rewraps every working key under it.
 * Stop the server first; it holds the old master key in memory.
 *
 * Usage: npm run rotate-master
 */
require('../services/keys').rotateMaster();
console.log('New master key saved. All working keys were rewrapped. Back up the new key file.');
