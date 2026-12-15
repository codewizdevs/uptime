'use strict';

// express-session store backed by the app database (SQLite or MySQL), so
// sessions survive restarts and the process never accumulates an unbounded
// in-memory map the way the default MemoryStore does. Expired rows are
// pruned on a timer; the table is created by migrations.

const session = require('express-session');
const db = require('../db');
const logger = require('../logger');

const PRUNE_INTERVAL_MS = 15 * 60 * 1000;
const DEFAULT_TTL_MS = 14 * 24 * 60 * 60 * 1000;

function expiresOf(sess) {
  const exp = sess?.cookie?.expires;
  if (exp) {
    const t = new Date(exp).getTime();
    if (Number.isFinite(t)) return t;
  }
  const maxAge = Number(sess?.cookie?.maxAge);
  return Date.now() + (Number.isFinite(maxAge) && maxAge > 0 ? maxAge : DEFAULT_TTL_MS);
}

class DbSessionStore extends session.Store {
  constructor() {
    super();
    this.timer = setInterval(() => {
      this.prune().catch((err) => logger.warn({ err: err.message }, 'session.prune_failed'));
    }, PRUNE_INTERVAL_MS);
    if (this.timer.unref) this.timer.unref();
  }

  async prune() {
    const r = await db.query('DELETE FROM sessions WHERE expires_at < ?', [Date.now()]);
    const n = r.affectedRows ?? r.changes ?? 0;
    if (n) logger.debug({ pruned: n }, 'session.pruned');
  }

  get(sid, cb) {
    db.query('SELECT data, expires_at FROM sessions WHERE sid = ? LIMIT 1', [sid]).then((rows) => {
      const row = rows[0];
      if (!row) return cb(null, null);
      if (Number(row.expires_at) < Date.now()) {
        this.destroy(sid, () => cb(null, null));
        return;
      }
      try { cb(null, JSON.parse(row.data)); }
      catch (err) { cb(err); }
    }, cb);
  }

  set(sid, sess, cb = () => {}) {
    const data = JSON.stringify(sess);
    const expiresAt = expiresOf(sess);
    const sql = db.dialect === 'sqlite'
      ? `INSERT INTO sessions (sid, data, expires_at) VALUES (?, ?, ?)
         ON CONFLICT(sid) DO UPDATE SET data = excluded.data, expires_at = excluded.expires_at`
      : `INSERT INTO sessions (sid, data, expires_at) VALUES (?, ?, ?)
         ON DUPLICATE KEY UPDATE data = VALUES(data), expires_at = VALUES(expires_at)`;
    db.query(sql, [sid, data, expiresAt]).then(() => cb(null), cb);
  }

  touch(sid, sess, cb = () => {}) {
    db.query('UPDATE sessions SET expires_at = ? WHERE sid = ?', [expiresOf(sess), sid])
      .then(() => cb(null), cb);
  }

  destroy(sid, cb = () => {}) {
    db.query('DELETE FROM sessions WHERE sid = ?', [sid]).then(() => cb(null), cb);
  }

  // Used on password change / account disable to end every other session.
  async destroyAllForUser(userId) {
    if (userId == null) return 0;
    const needle = `%"id":${Number(userId)},%`;
    const r = await db.query('DELETE FROM sessions WHERE data LIKE ?', [needle]);
    return r.affectedRows ?? r.changes ?? 0;
  }
}

module.exports = { DbSessionStore };
