const { DataTypes } = require('sequelize');

module.exports = (sequelize) => {
  const Share = sequelize.define(
    'Share',
    {
      id: {
        type: DataTypes.INTEGER,
        primaryKey: true,
        autoIncrement: true,
      },
      document_id: {
        type: DataTypes.UUID,
        allowNull: false,
      },
      user_id: {
        type: DataTypes.INTEGER,
        allowNull: false,
      },
      permission: {
        type: DataTypes.STRING(20),
        allowNull: false,
        validate: {
          isIn: [['view', 'download']],
        },
      },
      granted_at: {
        type: DataTypes.DATE,
        allowNull: false,
        defaultValue: DataTypes.NOW,
      },
      revoked_at: {
        type: DataTypes.DATE,
        allowNull: true,
        defaultValue: null,
      },
    },
    {
      tableName: 'shares',
      timestamps: false,
    }
  );

  return Share;
};
