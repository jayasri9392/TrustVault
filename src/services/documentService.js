const crypto = require('crypto');
const { sequelize, Document } = require('../models');
const { validateUploadedFile } = require('./fileService');
const { logEvent, AUDIT_ACTIONS } = require('./auditService');

function serializeDocumentMetadata(doc) {
  return {
    id: doc.id,
    owner_id: doc.owner_id,
    filename: doc.filename,
    mime_type: doc.mime_type,
    file_size: doc.file_size,
    created_at: doc.created_at,
  };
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

    await logEvent(ownerId, AUDIT_ACTIONS.UPLOAD, doc.id, null, { transaction: t });

    return doc;
  });

  return serializeDocumentMetadata(created);
}

module.exports = {
  uploadDocument,
  serializeDocumentMetadata,
};
