const crypto = require('crypto');
const session = require('express-session');
const pgSession = require('connect-pg-simple')(session);
const { Pool } = require('pg');
const { buildDbConfig } = require('./database');

let ephemeralFallbackSecret = null;

function resolveSessionSecret(env = process.env.NODE_ENV || 'development') {
  const configured = process.env.SESSION_SECRET;
  const isValid =
    typeof configured === 'string' &&
    configured.trim().length >= 32 &&
    !configured.includes('REPLACE_WITH_');

  if (isValid) {
    return configured.trim();
  }

  if (env === 'production') {
    throw new Error(
      'SESSION_SECRET must be configured with at least 32 random characters in production.'
    );
  }

  if (!ephemeralFallbackSecret) {
    ephemeralFallbackSecret = crypto.randomBytes(48).toString('hex');
    if (env !== 'test') {
      console.warn(
        '[TrustVault] SESSION_SECRET is unset or placeholder; using ephemeral secret for this process.'
      );
    }
  }

  return ephemeralFallbackSecret;
}

function createSessionPool(env = process.env.NODE_ENV || 'development') {
  const cfg = buildDbConfig(env);
  if (cfg.url) {
    return new Pool({
      connectionString: cfg.url,
      ssl: cfg.dialectOptions && cfg.dialectOptions.ssl ? cfg.dialectOptions.ssl : false,
      max: env === 'test' ? 5 : 10,
    });
  }

  return new Pool({
    host: cfg.host,
    port: cfg.port,
    database: cfg.database,
    user: cfg.username,
    password: cfg.password,
    ssl: cfg.dialectOptions && cfg.dialectOptions.ssl ? cfg.dialectOptions.ssl : false,
    max: env === 'test' ? 5 : 10,
  });
}

function createSessionMiddleware({ env = process.env.NODE_ENV || 'development', ttlMs } = {}) {
  const isProduction = env === 'production';
  const defaultTtlHours = Number(process.env.SESSION_TTL_HOURS || 8);
  const maxAge = Number.isFinite(ttlMs) && ttlMs > 0 ? ttlMs : defaultTtlHours * 60 * 60 * 1000;

  const pool = createSessionPool(env);
  const store = new pgSession({
    pool,
    tableName: 'session',
    createTableIfMissing: false,
    pruneSessionInterval: env === 'test' ? false : 60 * 15,
  });

  const middleware = session({
    name: 'trustvault.sid',
    store,
    secret: resolveSessionSecret(env),
    resave: false,
    saveUninitialized: false,
    rolling: false,
    proxy: isProduction,
    cookie: {
      httpOnly: true,
      sameSite: 'lax',
      secure: isProduction || process.env.COOKIE_SECURE === 'true',
      maxAge,
      path: '/',
    },
  });

  return { middleware, pool, store };
}

module.exports = {
  createSessionMiddleware,
  resolveSessionSecret,
};
