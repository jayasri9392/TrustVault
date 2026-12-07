const crypto = require('crypto');
const { Op } = require('sequelize');
const { sequelize, AuditLog, Document, User } = require('../models');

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

const VALID_FILTER_ACTIONS = new Set(Object.values(AUDIT_ACTIONS));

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

function resolveAuditHmacSecret(env = process.env.NODE_ENV || 'development') {
  const secret = process.env.AUDIT_HMAC_SECRET;
  const isValid =
    typeof secret === 'string' &&
    secret.trim().length >= 32 &&
    !secret.includes('REPLACE_WITH_');

  if (isValid) {
    return secret.trim();
  }

  if (env === 'production') {
    throw new Error(
      'AUDIT_HMAC_SECRET must be configured with at least 32 random characters in production.'
    );
  }

  return null;
}

function computeCheckpointHmac(latestHash, totalEntries) {
  const secret = resolveAuditHmacSecret();
  if (!secret) {
    return null;
  }
  return crypto
    .createHmac('sha256', secret)
    .update(`${totalEntries}:${latestHash}`, 'utf8')
    .digest('hex');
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

async function getAuditSummary(options = {}) {
  const [totalEntries, latestEntry] = await Promise.all([
    AuditLog.count({ transaction: options.transaction }),
    AuditLog.findOne({
      order: [['id', 'DESC']],
      attributes: ['id', 'entry_hash', 'created_at'],
      raw: true,
      transaction: options.transaction,
    }),
  ]);

  return {
    totalEntries,
    latestEntryId: latestEntry ? Number(latestEntry.id) : null,
    latestHash: latestEntry ? latestEntry.entry_hash : GENESIS_HASH,
    latestCreatedAt: latestEntry ? latestEntry.created_at : null,
  };
}

async function verifyAuditChain(options = {}) {
  // Strictly order by primary sequence id DESC/ASC to match appendAuditEntry chaining
  const entries = await AuditLog.findAll({
    attributes: [
      'id',
      'actor_id',
      'action',
      'document_id',
      'target_user_id',
      'created_at',
      'prev_hash',
      'entry_hash',
    ],
    order: [['id', 'ASC']],
    raw: true,
    transaction: options.transaction,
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
        id: Number(entry.id),
        issues,
      });
    }

    expectedPrevHash = entry.entry_hash;
  }

  const latestHash = entries.length > 0 ? entries[entries.length - 1].entry_hash : GENESIS_HASH;

  return {
    valid: invalidEntries.length === 0,
    totalEntries: entries.length,
    invalidEntries,
    latestHash,
    checkpointHmac: computeCheckpointHmac(latestHash, entries.length),
    checkpointPersisted: false,
    verifiedAt: new Date().toISOString(),
  };
}

function normalizeActionFilter(action) {
  if (!action || typeof action !== 'string') {
    return null;
  }
  const upper = action.trim().toUpperCase();
  return VALID_FILTER_ACTIONS.has(upper) ? upper : null;
}

async function attachDocumentNames(rows) {
  const docIds = [...new Set(rows.map((r) => r.document_id).filter(Boolean))];
  if (docIds.length === 0) {
    return new Map();
  }
  const docs = await Document.findAll({
    attributes: ['id', 'filename'],
    where: { id: { [Op.in]: docIds } },
    raw: true,
  });
  const map = new Map();
  for (const d of docs) {
    map.set(d.id, d.filename);
  }
  return map;
}

function formatAuditRow(row, docNameMap) {
  return {
    id: Number(row.id),
    actor: row.actor
      ? { id: row.actor.id, name: row.actor.name, email: row.actor.email }
      : null,
    action: row.action,
    document_id: row.document_id,
    document_filename: row.document_id ? docNameMap.get(row.document_id) || '(Deleted document)' : null,
    target_user: row.targetUser
      ? { id: row.targetUser.id, name: row.targetUser.name, email: row.targetUser.email }
      : null,
    created_at: row.created_at,
    prev_hash: row.prev_hash,
    entry_hash: row.entry_hash,
  };
}

async function getDocumentAuditLogs({ documentId, actionFilter }) {
  const where = { document_id: documentId };
  const normalizedAction = normalizeActionFilter(actionFilter);
  if (normalizedAction) {
    where.action = normalizedAction;
  }

  const rows = await AuditLog.findAll({
    where,
    include: [
      { model: User, as: 'actor', attributes: ['id', 'name', 'email'] },
      { model: User, as: 'targetUser', attributes: ['id', 'name', 'email'] },
    ],
    order: [
      ['created_at', 'DESC'],
      ['id', 'DESC'],
    ],
  });

  const docNameMap = await attachDocumentNames(rows);
  return rows.map((r) => formatAuditRow(r, docNameMap));
}

async function listAccessibleAuditLogs({ user, actionFilter, limit = 200 }) {
  const normalizedAction = normalizeActionFilter(actionFilter);
  const where = {};

  if (normalizedAction) {
    where.action = normalizedAction;
  }

  if (user.role !== 'admin') {
    const ownedDocs = await Document.findAll({
      attributes: ['id'],
      where: { owner_id: user.id },
      raw: true,
    });
    const uploadedDocRows = await AuditLog.findAll({
      attributes: ['document_id'],
      where: {
        actor_id: user.id,
        action: AUDIT_ACTIONS.UPLOAD,
        document_id: { [Op.ne]: null },
      },
      raw: true,
    });

    const ownedDocIds = [
      ...new Set([
        ...ownedDocs.map((d) => d.id),
        ...uploadedDocRows.map((d) => d.document_id),
      ]),
    ];

    const orClauses = [{ document_id: { [Op.is]: null }, actor_id: user.id }];
    if (ownedDocIds.length > 0) {
      orClauses.push({ document_id: { [Op.in]: ownedDocIds } });
    }
    where[Op.or] = orClauses;
  }

  const rows = await AuditLog.findAll({
    where,
    include: [
      { model: User, as: 'actor', attributes: ['id', 'name', 'email'] },
      { model: User, as: 'targetUser', attributes: ['id', 'name', 'email'] },
    ],
    order: [
      ['created_at', 'DESC'],
      ['id', 'DESC'],
    ],
    limit: Math.min(Math.max(Number(limit) || 200, 1), 500),
  });

  const docNameMap = await attachDocumentNames(rows);
  return rows.map((r) => formatAuditRow(r, docNameMap));
}

module.exports = {
  GENESIS_HASH,
  AUDIT_ACTIONS,
  computeEntryHash,
  resolveAuditHmacSecret,
  logEvent,
  getAuditSummary,
  verifyAuditChain,
  getDocumentAuditLogs,
  listAccessibleAuditLogs,
};
