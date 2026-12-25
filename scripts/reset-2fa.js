/**
 * Clears two-step login for one account, for example when the only
 * administrator loses their phone.
 *
 * Usage: npm run reset-2fa -- admin@workshops.com
 */
const accounts = require('../services/accounts');
const sessions = require('../services/sessions');

const user = accounts.findByEmail(process.argv[2] || '');
if (!user) {
  console.error('No account has that email.');
  process.exitCode = 1;
} else {
  accounts.resetSecondFactor(user.id);
  sessions.revokeUser(user.id);
  accounts.logSecurity(null, 'account.reset-2fa', `Reset from the command line for ${user.email}`);
  console.log('Done. The next login asks for a new authenticator setup.');
}
