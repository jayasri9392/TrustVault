require('dotenv').config();
const { Sequelize } = require('sequelize');

function isConfiguredUri(uri) {
  return Boolean(
    uri &&
      typeof uri === 'string' &&
      uri.trim() !== '' &&
      !uri.includes('YOUR_DB_USER') &&
      !uri.includes('YOUR_DB_PASSWORD')
  );
}

function buildDbConfig(env = process.env.NODE_ENV || 'development') {
  const isTest = env === 'test';
  const isProduction = env === 'production';

  const rawUri = isTest
    ? process.env.TEST_DATABASE_URL
    : process.env.DATABASE_URL;
  const connectionUri = isConfiguredUri(rawUri) ? rawUri : null;

  const useSsl = process.env.DB_SSL === 'true' || isProduction;
  const sslCa =
    typeof process.env.DB_SSL_CA === 'string' && process.env.DB_SSL_CA.trim() !== ''
      ? process.env.DB_SSL_CA.replace(/\\n/g, '\n')
      : undefined;
  const dialectOptions = useSsl
    ? {
        ssl: {
          require: true,
          rejectUnauthorized: process.env.DB_SSL_REJECT_UNAUTHORIZED !== 'false',
          ...(sslCa ? { ca: sslCa } : {}),
        },
      }
    : {};

  if (connectionUri) {
    return {
      url: connectionUri,
      dialect: 'postgres',
      logging: false,
      timezone: '+00:00',
      dialectOptions,
      pool: {
        max: isTest ? 5 : 15,
        min: 0,
        acquire: 30000,
        idle: 10000,
      },
    };
  }

  return {
    database: isTest
      ? process.env.DB_TEST_NAME || 'trustvault_test'
      : process.env.DB_NAME || 'trustvault_dev',
    username: process.env.DB_USER || 'postgres',
    password: process.env.DB_PASSWORD || '',
    host: process.env.DB_HOST || 'localhost',
    port: Number(process.env.DB_PORT || 5432),
    dialect: 'postgres',
    logging: false,
    timezone: '+00:00',
    dialectOptions,
    pool: {
      max: isTest ? 5 : 15,
      min: 0,
      acquire: 30000,
      idle: 10000,
    },
  };
}

function createSequelizeInstance(env = process.env.NODE_ENV || 'development') {
  const cfg = buildDbConfig(env);
  if (cfg.url) {
    return new Sequelize(cfg.url, cfg);
  }
  return new Sequelize(cfg.database, cfg.username, cfg.password, cfg);
}

const sequelize = createSequelizeInstance();

module.exports = {
  sequelize,
  buildDbConfig,
  createSequelizeInstance,
};
