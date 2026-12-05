const { buildDbConfig } = require('./database');

function toCliConfig(env) {
  const cfg = buildDbConfig(env);
  if (cfg.url) {
    return {
      use_env_variable: env === 'test' ? 'TEST_DATABASE_URL' : 'DATABASE_URL',
      dialect: 'postgres',
      dialectOptions: cfg.dialectOptions,
    };
  }
  return cfg;
}

module.exports = {
  development: toCliConfig('development'),
  test: toCliConfig('test'),
  production: toCliConfig('production'),
};
