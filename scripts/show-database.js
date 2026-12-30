/**
 * Prints what someone who stole the database file would see: the newest row of
 * each table, read directly with SQL and no keys.
 *
 * Usage: npm run leak
 */
const path = require('path');
const Database = require('../sqlite');

const db = new Database(path.join(__dirname, '..', 'data', process.env.DB_FILE || 'app.db'));
const short = (v) => (typeof v === 'string' && v.length > 70 ? `${v.slice(0, 60)}… (${v.length} characters)` : v);

for (const table of ['crypto_keys', 'users', 'workshops', 'bookings', 'payment_events', 'reviews', 'eoi_submissions', 'sessions']) {
  const count = db.prepare(`SELECT COUNT(*) AS c FROM ${table}`).get().c;
  console.log(`\n${table} (${count} rows)`);
  const row = db.prepare(`SELECT * FROM ${table} ORDER BY id DESC LIMIT 1`).get();
  for (const [column, value] of Object.entries(row || {})) console.log(`  ${column.padEnd(16)} ${short(value)}`);
}
console.log('');
