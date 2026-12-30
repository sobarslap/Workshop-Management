/**
 * Demonstrates the integrity check: swaps the encrypted contents of the first
 * two bookings directly in the database, as someone with file access could. They
 * cannot read or write the contents, but they can move them around. The server
 * can stay running.
 *
 * Usage: npm run tamper        (run it again to swap them back)
 */
const path = require('path');
const Database = require('../sqlite');

const db = new Database(path.join(__dirname, '..', 'data', process.env.DB_FILE || 'app.db'));
const [a, b] = db.prepare('SELECT id, sealed FROM bookings ORDER BY id LIMIT 2').all();

if (!b) {
  console.log('This needs two bookings. Run "npm run seed" first.');
} else {
  const write = db.prepare('UPDATE bookings SET sealed = ? WHERE id = ?');
  write.run(b.sealed, a.id);
  write.run(a.sealed, b.id);
  console.log(`Swapped the encrypted contents of bookings #${a.id} and #${b.id}.`);
  console.log(`Open /admin/security and /admin/bookings/${a.id}. Run "npm run tamper" again to swap them back.`);
}
