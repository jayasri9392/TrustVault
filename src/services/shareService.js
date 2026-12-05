const { Op } = require('sequelize');
const { sequelize, Share, User } = require('../models');
const { AppError } = require('../middleware/errorHandler');
const auditService = require('./auditService');
const { AUDIT_ACTIONS } = auditService;

function serializeShare(share, recipient) {
  const target = recipient || share.recipient;
  return {
    id: share.id,
    document_id: share.document_id,
    user_id: share.user_id,
    permission: share.permission,
    status: share.revoked_at ? 'REVOKED' : share.permission.toUpperCase(),
    granted_at: share.granted_at,
    revoked_at: share.revoked_at,
    user: target
      ? {
          id: target.id,
          name: target.name,
          email: target.email,
        }
      : undefined,
  };
}

async function searchUsersByEmail(query, currentUserId) {
  const normalized = typeof query === 'string' ? query.trim().toLowerCase() : '';
  if (normalized.length < 3) {
    return [];
  }

  // Escape SQL LIKE special characters
  const escaped = normalized.replace(/[\\%_]/g, (ch) => `\\${ch}`);
  const users = await User.findAll({
    attributes: ['id', 'name', 'email'],
    where: {
      email: { [Op.iLike]: `%${escaped}%` },
      id: { [Op.ne]: currentUserId },
    },
    order: [['email', 'ASC']],
    limit: 10,
  });

  return users.map((u) => ({
    id: u.id,
    name: u.name,
    email: u.email,
  }));
}

async function grantOrUpdateShare({ actor, document, email, permission }) {
  const recipient = await User.findOne({ where: { email } });
  if (!recipient) {
    throw new AppError('No registered user found with that email address.', 404, 'USER_NOT_FOUND');
  }

  if (recipient.id === document.owner_id || recipient.id === actor.id) {
    throw new AppError(
      'Cannot grant share permissions to yourself or the document owner.',
      400,
      'INVALID_SHARE_RECIPIENT'
    );
  }

  const share = await sequelize.transaction(async (t) => {
    const existing = await Share.findOne({
      where: {
        document_id: document.id,
        user_id: recipient.id,
      },
      transaction: t,
      lock: t.LOCK.UPDATE,
    });

    const now = new Date();
    let saved;
    if (existing) {
      saved = await existing.update(
        {
          permission,
          granted_at: now,
          revoked_at: null,
        },
        { transaction: t }
      );
    } else {
      saved = await Share.create(
        {
          document_id: document.id,
          user_id: recipient.id,
          permission,
          granted_at: now,
          revoked_at: null,
        },
        { transaction: t }
      );
    }

    await auditService.logEvent(actor.id, AUDIT_ACTIONS.SHARE, document.id, recipient.id, {
      transaction: t,
    });

    return saved;
  });

  return serializeShare(share, recipient);
}

async function listDocumentShares(documentId) {
  const shares = await Share.findAll({
    where: { document_id: documentId },
    include: [
      {
        model: User,
        as: 'recipient',
        attributes: ['id', 'name', 'email'],
      },
    ],
    order: [['granted_at', 'DESC']],
  });

  return shares.map((s) => serializeShare(s));
}

async function updateSharePermission({ actor, document, targetUserId, permission }) {
  const { saved, recipient } = await sequelize.transaction(async (t) => {
    const existing = await Share.findOne({
      where: {
        document_id: document.id,
        user_id: targetUserId,
        revoked_at: { [Op.is]: null },
      },
      transaction: t,
      lock: t.LOCK.UPDATE,
    });

    if (!existing) {
      throw new AppError('Active share permission not found for this user.', 404, 'SHARE_NOT_FOUND');
    }

    const updatedShare = await existing.update(
      {
        permission,
        granted_at: new Date(),
      },
      { transaction: t }
    );

    const targetUser = await User.findByPk(targetUserId, {
      attributes: ['id', 'name', 'email'],
      transaction: t,
    });

    await auditService.logEvent(actor.id, AUDIT_ACTIONS.SHARE, document.id, targetUserId, {
      transaction: t,
    });

    return { saved: updatedShare, recipient: targetUser };
  });

  return serializeShare(saved, recipient);
}

async function revokeShare({ actor, document, targetUserId }) {
  const { saved, recipient } = await sequelize.transaction(async (t) => {
    const existing = await Share.findOne({
      where: {
        document_id: document.id,
        user_id: targetUserId,
        revoked_at: { [Op.is]: null },
      },
      transaction: t,
      lock: t.LOCK.UPDATE,
    });

    if (!existing) {
      throw new AppError('Active share permission not found for this user.', 404, 'SHARE_NOT_FOUND');
    }

    const revokedShare = await existing.update(
      {
        revoked_at: new Date(),
      },
      { transaction: t }
    );

    const targetUser = await User.findByPk(targetUserId, {
      attributes: ['id', 'name', 'email'],
      transaction: t,
    });

    await auditService.logEvent(actor.id, AUDIT_ACTIONS.REVOKE, document.id, targetUserId, {
      transaction: t,
    });

    return { saved: revokedShare, recipient: targetUser };
  });

  return serializeShare(saved, recipient);
}

module.exports = {
  searchUsersByEmail,
  grantOrUpdateShare,
  listDocumentShares,
  updateSharePermission,
  revokeShare,
};
