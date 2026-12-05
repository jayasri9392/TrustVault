'use strict';

/** @type {import('sequelize-cli').Migration} */
module.exports = {
  async up(queryInterface, Sequelize) {
    await queryInterface.createTable('audit_log', {
      id: {
        type: Sequelize.BIGINT,
        primaryKey: true,
        autoIncrement: true,
        allowNull: false,
      },
      actor_id: {
        type: Sequelize.INTEGER,
        allowNull: true,
        references: {
          model: 'users',
          key: 'id',
        },
        onUpdate: 'CASCADE',
        onDelete: 'RESTRICT',
      },
      action: {
        type: Sequelize.STRING(50),
        allowNull: false,
      },
      document_id: {
        type: Sequelize.UUID,
        allowNull: true,
      },
      target_user_id: {
        type: Sequelize.INTEGER,
        allowNull: true,
        references: {
          model: 'users',
          key: 'id',
        },
        onUpdate: 'CASCADE',
        onDelete: 'RESTRICT',
      },
      created_at: {
        type: Sequelize.DATE,
        allowNull: false,
        defaultValue: Sequelize.literal('CURRENT_TIMESTAMP'),
      },
      prev_hash: {
        type: Sequelize.STRING(64),
        allowNull: false,
      },
      entry_hash: {
        type: Sequelize.STRING(64),
        allowNull: false,
      },
    });

    await queryInterface.addIndex('audit_log', ['created_at', 'id'], {
      name: 'idx_audit_log_chronological',
    });
    await queryInterface.addIndex('audit_log', ['actor_id'], {
      name: 'idx_audit_log_actor_id',
    });
    await queryInterface.addIndex('audit_log', ['document_id'], {
      name: 'idx_audit_log_document_id',
    });
    await queryInterface.addIndex('audit_log', ['action'], {
      name: 'idx_audit_log_action',
    });
    await queryInterface.addIndex('audit_log', ['entry_hash'], {
      unique: true,
      name: 'idx_audit_log_entry_hash_unique',
    });

    await queryInterface.sequelize.query(`
      CREATE OR REPLACE FUNCTION prevent_audit_log_mutation()
      RETURNS TRIGGER AS $$
      BEGIN
        RAISE EXCEPTION 'audit_log is append-only: % operations are prohibited', TG_OP;
      END;
      $$ LANGUAGE plpgsql;

      CREATE TRIGGER trg_audit_log_no_update_delete
      BEFORE UPDATE OR DELETE ON audit_log
      FOR EACH ROW
      EXECUTE FUNCTION prevent_audit_log_mutation();

      CREATE TRIGGER trg_audit_log_no_truncate
      BEFORE TRUNCATE ON audit_log
      FOR EACH STATEMENT
      EXECUTE FUNCTION prevent_audit_log_mutation();
    `);
  },

  async down(queryInterface) {
    await queryInterface.sequelize.query(`
      DROP TRIGGER IF EXISTS trg_audit_log_no_truncate ON audit_log;
      DROP TRIGGER IF EXISTS trg_audit_log_no_update_delete ON audit_log;
      DROP FUNCTION IF EXISTS prevent_audit_log_mutation();
    `);
    await queryInterface.dropTable('audit_log');
  },
};
