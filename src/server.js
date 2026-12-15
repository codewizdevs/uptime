'use strict';

const path = require('path');
const crypto = require('crypto');
const express = require('express');
const expressLayouts = require('express-ejs-layouts');
const cookieParser = require('cookie-parser');
const flash = require('connect-flash');
const pinoHttp = require('pino-http');

const config = require('./config');
const logger = require('./logger');
const db = require('./db');
const monitor = require('./monitor');
const { sessionMiddleware, requireAuth, loadFreshSessionUser, endExpiredSsoSession } = require('./auth');

async function main() {
  require('./lib/oidc').checkConfig();
  await db.ensureSchema();
  await require('./lib/migrations').run();
  require('./lib/retention').schedule();

  const app = express();

  app.disable('x-powered-by');
  // Behind a reverse proxy on another host every request arrives from that
  // proxy, and the login rate limiter is keyed on req.ip: one client could
  // lock every admin out. TRUST_PROXY names the proxy's address or network
  // (Express `trust proxy` syntax); unset, only loopback is trusted.
  app.set('trust proxy', process.env.TRUST_PROXY || 'loopback');

  app.set('views', path.resolve(__dirname, '..', 'views'));
  app.set('view engine', 'ejs');
  app.set('layout', 'layout');
  app.use(expressLayouts);

  // Secrets travel in query strings on two routes (the status page token and
  // nothing else by design); never let them reach the log file.
  const redactUrl = (url) => String(url || '').replace(/([?&](?:token|api_key|key)=)[^&#]*/gi, '$1[redacted]');

  app.use(
    pinoHttp({
      logger,
      // Always our own id: a client-supplied X-Request-Id is attacker-chosen
      // text that would otherwise land verbatim in every log line.
      genReqId: () => crypto.randomUUID(),
      customLogLevel: (req, res, err) => {
        if (err || res.statusCode >= 500) return 'error';
        if (res.statusCode >= 400) return 'warn';
        return config.appDebug ? 'debug' : 'info';
      },
      customSuccessMessage: (req, res) => `${req.method} ${redactUrl(req.url)} ${res.statusCode}`,
      autoLogging: { ignore: (req) => req.url.startsWith('/static/') || req.url === '/favicon.ico' },
      serializers: {
        // req.ip honours `trust proxy`; the raw X-Forwarded-For header does not.
        req: (req) => ({ id: req.id, method: req.method, url: redactUrl(req.url), ip: req.ip || req.socket?.remoteAddress }),
      },
    })
  );

  // Security headers. Inline scripts carry a per-request nonce (layouts read
  // res.locals.cspNonce); styles allow inline because Tabler and the templates
  // use style attributes. CDN hosts are pinned and the assets carry SRI.
  app.use((req, res, next) => {
    const nonce = crypto.randomBytes(16).toString('base64');
    res.locals.cspNonce = nonce;
    res.setHeader('Content-Security-Policy', [
      "default-src 'self'",
      `script-src 'self' https://cdn.jsdelivr.net 'nonce-${nonce}'`,
      "style-src 'self' https://cdn.jsdelivr.net 'unsafe-inline'",
      "font-src 'self' https://cdn.jsdelivr.net data:",
      "img-src 'self' data: blob:",
      "connect-src 'self'",
      "frame-ancestors 'none'",
      "form-action 'self'",
      "base-uri 'self'",
      "object-src 'none'",
    ].join('; '));
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    if (req.secure) res.setHeader('Strict-Transport-Security', 'max-age=15552000; includeSubDomains');
    next();
  });

  // The backup importer parses its own (much larger) body; the global parsers
  // must leave that request alone or its limit silently becomes 256 KB.
  const urlencoded = express.urlencoded({ extended: true, limit: '256kb' });
  const json = express.json({ limit: '256kb' });
  const BIG_BODY_PATHS = new Set(['/settings/backup/import', '/settings/backup/preview']);
  app.use((req, res, next) => (BIG_BODY_PATHS.has(req.path) ? next() : urlencoded(req, res, next)));
  app.use((req, res, next) => (BIG_BODY_PATHS.has(req.path) ? next() : json(req, res, next)));
  app.use(cookieParser());

  app.use('/static', express.static(path.resolve(__dirname, '..', 'public'), {
    maxAge: config.appDebug ? 0 : '7d',
    etag: true,
    lastModified: true,
  }));
  app.get('/favicon.ico', (req, res) => res.redirect(302, '/branding/favicon'));

  // Unauthenticated liveness probe for container healthchecks / load balancers.
  // Intentionally cheap — no DB query, no template rendering.
  app.get('/healthz', (req, res) => {
    res.set('Cache-Control', 'no-store');
    res.json({ ok: true, ts: Date.now() });
  });

  const assetVersion = config.appDebug ? Date.now().toString(36) : crypto.randomUUID().slice(0, 8);

  const brandingLib = require('./lib/branding');

  // Public-safe locals available to every route (including unauthenticated
  // ones like /status, /branding, /ping). Must run before any router that
  // renders templates.
  app.use(async (req, res, next) => {
    res.locals.theme = req.cookies?.theme === 'light' ? 'light' : 'dark';
    res.locals.publicBaseUrl = config.publicBaseUrl;
    res.locals.appDebug = config.appDebug;
    res.locals.currentPath = req.path;
    res.locals.assetV = config.appDebug ? Date.now().toString(36) : assetVersion;
    try {
      res.locals.branding = await brandingLib.get();
    } catch (err) {
      // Never fail a request because branding load blipped — fall back to env.
      res.locals.branding = { ...config.branding, logoVersion: 0, faviconVersion: 0, hasCustomLogo: false, hasCustomFavicon: false };
    }
    next();
  });

  app.use(require('./routes/branding'));
  app.use(require('./routes/ping'));
  app.use(require('./routes/status'));
  app.use(require('./routes/badge'));
  app.use(require('./routes/api'));

  app.use(sessionMiddleware());
  app.use(flash());

  // Re-load the session user from the `users` table on every request. This
  // is what makes "disable account" or "role change" take effect immediately
  // without waiting for cookie expiry. Skips when there's no session at all.
  app.use(async (req, res, next) => {
    if (!req.session?.user) return next();
    if (req.session.user.isEnv) return next();
    try {
      if (await endExpiredSsoSession(req)) return next();
      const fresh = await loadFreshSessionUser(req);
      if (!fresh) {
        // Account disabled or deleted mid-session: end it here. The flash
        // middleware below needs a session, so this request is answered now.
        return req.session.destroy(() => {
          if (req.path.startsWith('/api/')) return res.status(401).json({ error: 'unauthorized' });
          res.redirect('/login');
        });
      }
      req.session.user = fresh;
    } catch (err) {
      logger.warn({ err: err.message }, 'session.refresh_failed');
    }
    next();
  });

  // Auth-aware locals — only meaningful once session + flash are loaded.
  app.use((req, res, next) => {
    res.locals.user = req.session?.user || null;
    res.locals.envAdminPasswordIsDefault = !!(req.session?.user?.isEnv && config.admin.passIsDefault);
    res.locals.flash = {
      success: req.flash('success'),
      error: req.flash('error'),
      warning: req.flash('warning'),
    };
    next();
  });

  app.use('/', require('./routes/auth'));

  app.use(requireAuth);

  // Force users with must_change_password=1 onto /settings/account before
  // they can navigate anywhere else. Logout and the account page are exempt.
  app.use((req, res, next) => {
    const u = req.session?.user;
    if (!u || u.isEnv || !u.mustChangePassword) return next();
    const allowed = req.path === '/settings/account'
      || req.path === '/settings/account/password'
      || req.path === '/logout';
    if (allowed) return next();
    if (req.method !== 'GET') return res.redirect('/settings/account');
    req.flash('warning', 'Please choose a new password before continuing.');
    res.redirect('/settings/account');
  });

  app.use('/', require('./routes/channels'));
  app.use('/', require('./routes/settings'));
  app.use('/', require('./routes/tags'));
  app.use('/', require('./routes/backup'));
  app.use('/', require('./routes/sites'));

  app.use((req, res) => {
    res.status(404).render('error', { title: 'Not found', error: 'Page not found' });
  });

  app.use((err, req, res, _next) => {
    logger.error({ err, reqId: req.id }, 'request.error');
    if (res.headersSent) return;
    // Internal error text (SQL fragments, file paths) stays in the log.
    const shown = config.appDebug ? err.stack : `Something went wrong. Reference: ${req.id}`;
    if (req.path.startsWith('/api/') || req.path.startsWith('/status.')) {
      return res.status(500).json({ error: 'internal error', reference: req.id });
    }
    res.status(500).render('error', { title: 'Error', error: shown });
  });

  await monitor.start();

  if (config.admin.passIsDefault) {
    logger.warn('auth.default_admin_password: ADMIN_PASS is unset or "admin". Anyone who can reach this instance can sign in as the super-admin. Set a strong ADMIN_PASS in .env.');
  }
  if (config.sessionSecretGenerated) {
    logger.warn('SESSION_SECRET is not set — using a random per-boot secret. Sessions will not survive restarts; set SESSION_SECRET in .env for production.');
  }

  const server = app.listen(config.port, () => {
    logger.info({ port: config.port, baseUrl: config.publicBaseUrl }, 'http.listening');
  });

  const shutdown = (signal) => {
    logger.info({ signal }, 'shutdown.starting');
    server.close(async () => {
      try {
        await db.close();
      } catch (err) {
        logger.error({ err }, 'shutdown.db_close_failed');
      }
      logger.info('shutdown.complete');
      process.exit(0);
    });
    setTimeout(() => process.exit(1), 10_000).unref();
  };
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));

  process.on('unhandledRejection', (reason) => logger.error({ reason }, 'unhandledRejection'));
  process.on('uncaughtException', (err) => {
    // State after an uncaught exception is unknown; log, flush, and let the
    // supervisor (PM2 / Docker) restart a clean process.
    logger.fatal({ err }, 'uncaughtException');
    setTimeout(() => process.exit(1), 500).unref();
  });
}

main().catch((err) => {
  console.error('Fatal startup error:', err);
  process.exit(1);
});
