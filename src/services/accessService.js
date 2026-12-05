const { Op } = require('sequelize');
const { validate: validateUuid } = require('uuid');
const { Document, Share, User } = require('../models');

const ACCESS_LEVELS = Object.freeze({
  NONE: 'NONE',
  VIEW: 'VIEW',
  DOWNLOAD: 'DOWNLOAD',
  OWNER: 'OWNER',
  ADMIN: 'ADMIN',
});

function canView(level) {
  return (
    level === ACCESS_LEVELS.VIEW ||
    level === ACCESS_LEVELS.DOWNLOAD ||
    level === ACCESS_LEVELS.OWNER ||
    level === ACCESS_LEVELS.ADMIN
  );
}

function canDownload(level) {
  return (
    level === ACCESS_LEVELS.DOWNLOAD ||
    level === ACCESS_LEVELS.OWNER ||
    level === ACCESS_LEVELS.ADMIN
  );
}

function canManage(level) {
  return level === ACCESS_LEVELS.OWNER || level === ACCESS_LEVELS.ADMIN;
}

/**
 * Centralized, uncached database authorization check.
 * Every document, share, and audit request MUST resolve access through this function.
 */
async function resolveAccess(user, documentId, options = {}) {
  if (!user || !user.id || !documentId || !validateUuid(String(documentId))) {
    return { level: ACCESS_LEVELS.NONE, document: null, share: null };
  }

  const scope = options.includeContent ? 'withContent' : 'defaultScope';
  const document = await Document.scope(scope).findByPk(documentId, {
    include: [
      {
        model: User,
        as: 'owner',
        attributes: ['id', 'name', 'email'],
      },
    ],
    transaction: options.transaction,
  });

  if (!document) {
    return { level: ACCESS_LEVELS.NONE, document: null, share: null };
  }

  if (document.owner_id === user.id) {
    return { level: ACCESS_LEVELS.OWNER, document, share: null };
  }

  if (user.role === 'admin') {
    return { level: ACCESS_LEVELS.ADMIN, document, share: null };
  }

  const activeShare = await Share.findOne({
    where: {
      document_id: documentId,
      user_id: user.id,
      revoked_at: { [Op.is]: null },
    },
    transaction: options.transaction,
  });

  if (!activeShare) {
    return { level: ACCESS_LEVELS.NONE, document: null, share: null };
  }

  if (activeShare.permission === 'download') {
    return { level: ACCESS_LEVELS.DOWNLOAD, document, share: activeShare };
  }

  if (activeShare.permission === 'view') {
    return { level: ACCESS_LEVELS.VIEW, document, share: activeShare };
  }

  return { level: ACCESS_LEVELS.NONE, document: null, share: null };
}

async function getAccess(user, documentId) {
  const result = await resolveAccess(user, documentId);
  return result.level;
}

module.exports = {
  ACCESS_LEVELS,
  canView,
  canDownload,
  canManage,
  resolveAccess,
  getAccess,
};
