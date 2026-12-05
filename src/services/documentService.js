const crypto = require('crypto');
const { Op, fn, col } = require('sequelize');
const { sequelize, Document, Share, User } = require('../models');
const { validateUploadedFile } = require('./fileService');
const auditService = require('./auditService');
const { AUDIT_ACTIONS } = auditService;

const { AppError } = require('../middleware/errorHandler');

function serializeDocumentMetadata(doc) {
  const payload = {
    id: doc.id,
    owner_id: doc.owner_id,
    filename: doc.filename,
    mime_type: doc.mime_type,
    file_size: doc.file_size,
    created_at: doc.created_at,
  };

  if (doc.owner) {
    payload.owner = {
      id: doc.owner.id,
      name: doc.owner.name,
      email: doc.owner.email,
    };
  }

  return payload;
}

async function uploadDocument(ownerId, file) {
  const validated = validateUploadedFile(file);
  const documentId = crypto.randomUUID();

  const created = await sequelize.transaction(async (t) => {
    const doc = await Document.create(
      {
        id: documentId,
        owner_id: ownerId,
        filename: validated.filename,
        mime_type: validated.mimeType,
        content: validated.content,
        file_size: validated.fileSize,
      },
      { transaction: t }
    );

    await auditService.logEvent(ownerId, AUDIT_ACTIONS.UPLOAD, doc.id, null, { transaction: t });

    return doc;
  });

  return serializeDocumentMetadata(created);
}

async function listOwnedDocuments(ownerId) {
  const docs = await Document.findAll({
    where: { owner_id: ownerId },
    order: [['created_at', 'DESC']],
  });

  if (docs.length === 0) {
    return [];
  }

  const docIds = docs.map((d) => d.id);
  const shareCounts = await Share.findAll({
    attributes: ['document_id', [fn('COUNT', col('id')), 'active_count']],
    where: {
      document_id: { [Op.in]: docIds },
      revoked_at: { [Op.is]: null },
    },
    group: ['document_id'],
    raw: true,
  });

  const countMap = new Map();
  for (const row of shareCounts) {
    countMap.set(row.document_id, Number(row.active_count));
  }

  return docs.map((doc) => ({
    ...serializeDocumentMetadata(doc),
    shared_count: countMap.get(doc.id) || 0,
    permission: 'OWNER',
  }));
}

async function listSharedWithMeDocuments(userId) {
  const shares = await Share.findAll({
    where: {
      user_id: userId,
      revoked_at: { [Op.is]: null },
    },
    include: [
      {
        model: Document,
        as: 'document',
        required: true,
        include: [
          {
            model: User,
            as: 'owner',
            attributes: ['id', 'name', 'email'],
          },
        ],
      },
    ],
    order: [['granted_at', 'DESC']],
  });

  return shares.map((share) => ({
    ...serializeDocumentMetadata(share.document),
    permission: share.permission.toUpperCase(),
    granted_at: share.granted_at,
  }));
}

async function deleteDocument({ actor, documentId }) {
  await sequelize.transaction(async (t) => {
    const doc = await Document.findByPk(documentId, {
      transaction: t,
      lock: t.LOCK.UPDATE,
    });

    if (!doc) {
      throw new AppError('Document not found.', 404, 'DOCUMENT_NOT_FOUND');
    }

    await Share.destroy({
      where: { document_id: doc.id },
      transaction: t,
    });

    await doc.destroy({ transaction: t });

    await auditService.logEvent(actor.id, AUDIT_ACTIONS.DELETE, doc.id, null, {
      transaction: t,
    });
  });
}

module.exports = {
  uploadDocument,
  listOwnedDocuments,
  listSharedWithMeDocuments,
  deleteDocument,
  serializeDocumentMetadata,
};
