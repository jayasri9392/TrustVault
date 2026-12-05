const { DataTypes } = require('sequelize');

module.exports = (sequelize) => {
  const AuditLog = sequelize.define(
    'AuditLog',
    {
      id: {
        type: DataTypes.BIGINT,
        primaryKey: true,
        autoIncrement: true,
      },
      actor_id: {
        type: DataTypes.INTEGER,
        allowNull: true,
      },
      action: {
        type: DataTypes.STRING(50),
        allowNull: false,
      },
      document_id: {
        type: DataTypes.UUID,
        allowNull: true,
      },
      target_user_id: {
        type: DataTypes.INTEGER,
        allowNull: true,
      },
      created_at: {
        type: DataTypes.DATE,
        allowNull: false,
        defaultValue: DataTypes.NOW,
      },
      prev_hash: {
        type: DataTypes.STRING(64),
        allowNull: false,
      },
      entry_hash: {
        type: DataTypes.STRING(64),
        allowNull: false,
      },
    },
    {
      tableName: 'audit_log',
      timestamps: false,
    }
  );

  return AuditLog;
};
