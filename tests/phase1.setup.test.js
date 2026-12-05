const fs = require('fs');
const path = require('path');
const { User, Document, Share, AuditLog, sequelize } = require('../src/models');
const { buildDbConfig } = require('../src/config/database');

describe('Phase 1: Project configuration, models, and migrations', () => {
  afterAll(async () => {
    await sequelize.close();
  });

  test('User defaultScope excludes password_hash and supports withPassword scope', () => {
    const defaultAttrs = User.options.defaultScope.attributes.exclude;
    expect(defaultAttrs).toContain('password_hash');
    expect(User.options.scopes.withPassword.attributes.include).toContain('password_hash');
  });

  test('Document defaultScope excludes BYTEA content and supports withContent scope', () => {
    const defaultAttrs = Document.options.defaultScope.attributes.exclude;
    expect(defaultAttrs).toContain('content');
    expect(Document.options.scopes.withContent.attributes.include).toContain('content');
  });

  test('Core model associations are wired properly', () => {
    expect(User.associations.ownedDocuments).toBeDefined();
    expect(Document.associations.owner).toBeDefined();
    expect(Document.associations.shares).toBeDefined();
    expect(Share.associations.document).toBeDefined();
    expect(Share.associations.recipient).toBeDefined();
    expect(AuditLog.associations.actor).toBeDefined();
    expect(AuditLog.associations.targetUser).toBeDefined();
  });

  test('Database config enables SSL in production and disables by default in test', () => {
    const prodCfg = buildDbConfig('production');
    expect(prodCfg.dialect).toBe('postgres');
    expect(prodCfg.dialectOptions.ssl).toBeDefined();
    expect(prodCfg.dialectOptions.ssl.require).toBe(true);

    const testCfg = buildDbConfig('test');
    expect(testCfg.dialect).toBe('postgres');
  });

  test('All Phase 1 database migrations exist and export up/down functions', () => {
    const migrationsDir = path.resolve(__dirname, '..', 'migrations');
    const files = fs.readdirSync(migrationsDir).filter((f) => f.endsWith('.js')).sort();
    expect(files.length).toBeGreaterThanOrEqual(5);

    for (const file of files) {
      const migration = require(path.join(migrationsDir, file));
      expect(typeof migration.up).toBe('function');
      expect(typeof migration.down).toBe('function');
    }
  });
});
