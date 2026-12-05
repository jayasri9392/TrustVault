require('dotenv').config();
const { sequelize } = require('../src/models');

async function checkDatabase() {
  try {
    await sequelize.authenticate();
    const [rows] = await sequelize.query('SELECT NOW() AT TIME ZONE \'UTC\' AS utc_now;');
    console.log('PostgreSQL connection succeeded. Server UTC time:', rows[0].utc_now);
    await sequelize.close();
    process.exit(0);
  } catch (err) {
    console.error('PostgreSQL connection failed:', err.message);
    process.exit(1);
  }
}

checkDatabase();
