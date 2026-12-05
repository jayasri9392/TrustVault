'use strict';

/** @type {import('sequelize-cli').Migration} */
module.exports = {
  async up(queryInterface, Sequelize) {
    await queryInterface.createTable('shares', {
      id: {
        type: Sequelize.INTEGER,
        primaryKey: true,
        autoIncrement: true,
        allowNull: false,
      },
      document_id: {
        type: Sequelize.UUID,
        allowNull: false,
        references: {
          model: 'documents',
          key: 'id',
        },
        onUpdate: 'CASCADE',
        onDelete: 'CASCADE',
      },
      user_id: {
        type: Sequelize.INTEGER,
        allowNull: false,
        references: {
          model: 'users',
          key: 'id',
        },
        onUpdate: 'CASCADE',
        onDelete: 'CASCADE',
      },
      permission: {
        type: Sequelize.STRING(20),
        allowNull: false,
      },
      granted_at: {
        type: Sequelize.DATE,
        allowNull: false,
        defaultValue: Sequelize.literal('CURRENT_TIMESTAMP'),
      },
      revoked_at: {
        type: Sequelize.DATE,
        allowNull: true,
        defaultValue: null,
      },
    });

    await queryInterface.sequelize.query(
      "ALTER TABLE shares ADD CONSTRAINT chk_shares_permission CHECK (permission IN ('view', 'download'));"
    );
    await queryInterface.addConstraint('shares', {
      fields: ['document_id', 'user_id'],
      type: 'unique',
      name: 'uq_shares_document_user',
    });
    await queryInterface.addIndex('shares', ['user_id', 'revoked_at'], {
      name: 'idx_shares_user_active',
    });
    await queryInterface.addIndex('shares', ['document_id', 'revoked_at'], {
      name: 'idx_shares_document_active',
    });
  },

  async down(queryInterface) {
    await queryInterface.dropTable('shares');
  },
};
