/**
 * Role-based access control. Every privilege in the application is listed here,
 * and routes name the privilege they need instead of testing roles themselves.
 */
const CUSTOMER = ['profile:own', 'booking:own', 'enquiry:own', 'review:own'];

const PERMISSIONS = {
  user: new Set(CUSTOMER),
  admin: new Set([
    ...CUSTOMER,
    'workshop:manage',
    'booking:manage',
    'enquiry:manage',
    'review:moderate',
    'account:manage',
    'security:manage',
  ]),
};

const can = (user, permission) => Boolean(user && PERMISSIONS[user.role]?.has(permission));

/** Middleware. The role comes from the database on every request, never from the browser. */
function requirePermission(permission) {
  return (req, res, next) => {
    if (!req.user) {
      req.setReturnTo(req.method === 'GET' ? req.originalUrl : null);
      req.flash('error', 'Please log in to continue.');
      return res.redirect('/login');
    }
    if (!can(req.user, permission)) {
      return res.status(403).render('error', { code: 403, message: 'Your account does not have access to that page.', title: 'Forbidden' });
    }
    next();
  };
}

module.exports = { PERMISSIONS, can, requirePermission };
