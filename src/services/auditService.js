const crypto = require('crypto');
const { sequelize, AuditLog } = require('../models');

const GENESIS_HASH = '0'.repeat(64);
const AUDIT_LOCK_KEY = 9042026;

const AUDIT_ACTIONS = Object.freeze({
  LOGIN: 'LOGIN',
  LOGIN_FAILED: 'LOGIN_FAILED',
  LOGOUT: 'LOGOUT',
  UPLOAD: 'UPLOAD',
  SHARE: 'SHARE',
  REVOKE: 'REVOKE',
  VIEW: 'VIEW',
  DOWNLOAD: 'DOWNLOAD',
  DELETE: 'DELETE',
});

function computeEntryHash({
  prevHash,
  actorId,
  action,
  documentId,
  targetUserId,
  createdAtIso,
}) {
  const canonical = JSON.stringify([
    String(prevHash),
    actorId === null || actorId === undefined ? null : Number(actorId),
    String(action),
    documentId || null,
    targetUserId === null || targetUserId === undefined ? null : Number(targetUserId),
    String(createdAtIso),
  ]);

  return crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
}

function resolveActorId(actor) {
  if (actor === null || actor === undefined) {
    return null;
  }
  if (typeof actor === 'object' && actor.id !== undefined) {
    return Number(actor.id);
  }
  return Number(actor);
}

async function appendAuditEntry(
  { actorId, action, documentId = null, targetUserId = null },
  transaction
) {
  await sequelize.query('SELECT pg_advisory_xact_lock(:lockKey);', {
    replacements: { lockKey: AUDIT_LOCK_KEY },
    transaction,
  });

  const lastEntry = await AuditLog.findOne({
    order: [['id', 'DESC']],
    attributes: ['entry_hash'],
    transaction,
  });

  const prevHash = lastEntry ? lastEntry.entry_hash : GENESIS_HASH;
  const createdAt = new Date();
  const entryHash = computeEntryHash({
    prevHash,
    actorId,
    action,
    documentId,
    targetUserId,
    createdAtIso: createdAt.toISOString(),
  });

  return AuditLog.create(
    {
      actor_id: actorId,
      action,
      document_id: documentId,
      target_user_id: targetUserId,
      created_at: createdAt,
      prev_hash: prevHash,
      entry_hash: entryHash,
    },
    { transaction }
  );
}

async function logEvent(actor, action, documentId = null, targetUser = null, options = {}) {
  const actorId = resolveActorId(actor);
  const targetUserId = resolveActorId(targetUser);
  const payload = { actorId, action, documentId, targetUserId };

  if (options.transaction) {
    return appendAuditEntry(payload, options.transaction);
  }

  return sequelize.transaction(async (t) => appendAuditEntry(payload, t));
}

async function verifyAuditChain() {
  const entries = await AuditLog.findAll({
    order: [
      ['created_at', 'ASC'],
      ['id', 'ASC'],
    ],
    raw: true,
  });

  let expectedPrevHash = GENESIS_HASH;
  const invalidEntries = [];

  for (const entry of entries) {
    const issues = [];
    if (entry.prev_hash !== expectedPrevHash) {
      issues.push('prev_hash_mismatch');
    }

    const expectedHash = computeEntryHash({
      prevHash: entry.prev_hash,
      actorId: entry.actor_id,
      action: entry.action,
      documentId: entry.document_id,
      targetUserId: entry.target_user_id,
      createdAtIso: new Date(entry.created_at).toISOString(),
    });

    if (entry.entry_hash !== expectedHash) {
      issues.push('entry_hash_mismatch');
    }

    if (issues.length > 0) {
      invalidEntries.push({
        id: entry.id,
        issues,
      });
    }

    expectedPrevHash = entry.entry_hash;
  }

  return {
    valid: invalidEntries.length === 0,
    totalEntries: entries.length,
    invalidEntries,
  };
}

module.exports = {
  GENESIS_HASH,
  AUDIT_ACTIONS,
  computeEntryHash,
  logEvent,
  verifyAuditChain,
};
