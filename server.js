require('dotenv').config();
const { createApp } = require('./src/app');
const { sequelize } = require('./src/models');

const PORT = Number(process.env.PORT || 3000);

async function startServer() {
  try {
    await sequelize.authenticate();
    const { app, sessionPool } = createApp();

    const server = app.listen(PORT, () => {
      console.log(`TrustVault server listening on port ${PORT} (${process.env.NODE_ENV || 'development'})`);
    });

    const shutdown = async () => {
      server.close(async () => {
        await sessionPool.end();
        await sequelize.close();
        process.exit(0);
      });
    };

    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
  } catch (err) {
    console.error('Failed to start TrustVault server:', err.message);
    process.exit(1);
  }
}

startServer();
