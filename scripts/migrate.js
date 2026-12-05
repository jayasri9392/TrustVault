require('dotenv').config();
const fs = require('fs');
const path = require('path');
const { Sequelize } = require('sequelize');
const { sequelize } = require('../src/models');

async function runMigrations() {
  const queryInterface = sequelize.getQueryInterface();

  await sequelize.query(`
    CREATE TABLE IF NOT EXISTS "SequelizeMeta" (
      "name" VARCHAR(255) NOT NULL PRIMARY KEY
    );
  `);

  const [appliedRows] = await sequelize.query('SELECT "name" FROM "SequelizeMeta";');
  const applied = new Set(appliedRows.map((r) => r.name));

  const migrationsDir = path.resolve(__dirname, '..', 'migrations');
  const files = fs
    .readdirSync(migrationsDir)
    .filter((f) => f.endsWith('.js'))
    .sort();

  for (const file of files) {
    if (applied.has(file)) {
      continue;
    }

    const migration = require(path.join(migrationsDir, file));
    console.log(`[TrustVault Migrate] Applying ${file}...`);
    await migration.up(queryInterface, Sequelize);
    await sequelize.query('INSERT INTO "SequelizeMeta" ("name") VALUES (:name);', {
      replacements: { name: file },
    });
    console.log(`[TrustVault Migrate] Applied ${file}`);
  }

  console.log('[TrustVault Migrate] All migrations are up to date.');
  await sequelize.close();
}

runMigrations().catch(async (err) => {
  console.error('[TrustVault Migrate] Migration failed:', err.message);
  try {
    await sequelize.close();
  } catch {
    // ignore close error
  }
  process.exit(1);
});
