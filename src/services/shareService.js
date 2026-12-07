const { Op } = require('sequelize');
const { sequelize, Share, User } = require('../models');
const { AppError } = require('../middleware/errorHandler');
const auditService = require('./auditService');
const { AUDIT_ACTIONS } = auditService;

const EXACT_EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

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
  if (!normalized || normalized.length > 255 || !EXACT_EMAIL_REGEX.test(normalized)) {
    return [];
  }

  // Exact email match prevents substring/directory user enumeration
  const user = await User.findOne({
    attributes: ['id', 'name', 'email'],
    where: {
      email: normalized,
      id: { [Op.ne]: currentUserId },
    },
  });

  if (!user) {
    return [];
  }

  return [
    {
      id: user.id,
      name: user.name,
      email: user.email,
    },
  ];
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
    const now = new Date();
    const [rows] = await sequelize.query(
      `
      INSERT INTO shares (document_id, user_id, permission, granted_at, revoked_at)
      VALUES (:documentId, :userId, :permission, :grantedAt, NULL)
      ON CONFLICT (document_id, user_id)
      DO UPDATE SET
        permission = EXCLUDED.permission,
        granted_at = EXCLUDED.granted_at,
        revoked_at = NULL
      RETURNING id, document_id, user_id, permission, granted_at, revoked_at;
      `,
      {
        replacements: {
          documentId: document.id,
          userId: recipient.id,
          permission,
          grantedAt: now,
        },
        transaction: t,
      }
    );

    const saved = Share.build(rows[0], { isNewRecord: false });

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
