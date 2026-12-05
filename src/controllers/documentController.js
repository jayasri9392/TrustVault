const documentService = require('../services/documentService');
const { buildContentDisposition } = require('../services/fileService');
const { logEvent, AUDIT_ACTIONS } = require('../services/auditService');
const { AppError } = require('../middleware/errorHandler');

async function upload(req, res, next) {
  try {
    // Owner identity always comes from authenticated server-side session (req.user.id)
    const document = await documentService.uploadDocument(req.user.id, req.file);
    return res.status(201).json({
      message: 'Document uploaded securely.',
      document,
    });
  } catch (err) {
    return next(err);
  }
}

async function listOwned(req, res, next) {
  try {
    const documents = await documentService.listOwnedDocuments(req.user.id);
    return res.status(200).json({ documents });
  } catch (err) {
    return next(err);
  }
}

async function listShared(req, res, next) {
  try {
    const documents = await documentService.listSharedWithMeDocuments(req.user.id);
    return res.status(200).json({ documents });
  } catch (err) {
    return next(err);
  }
}

async function getMetadata(req, res) {
  const { document, level } = req.documentAccess;
  return res.status(200).json({
    document: {
      ...documentService.serializeDocumentMetadata(document),
      permission: level,
    },
  });
}

async function serveDocumentContent(req, res, next, { disposition, auditAction }) {
  try {
    const { document } = req.documentAccess;
    if (!document || !Buffer.isBuffer(document.content)) {
      throw new AppError('Document content unavailable.', 404, 'DOCUMENT_NOT_FOUND');
    }

    await logEvent(req.user.id, auditAction, document.id, null);

    res.set({
      'Content-Type': document.mime_type,
      'Content-Length': String(document.content.length),
      'Content-Disposition': buildContentDisposition(disposition, document.filename),
      'X-Content-Type-Options': 'nosniff',
      'Cache-Control': 'private, no-store, no-cache, must-revalidate',
      Pragma: 'no-cache',
    });

    return res.status(200).send(document.content);
  } catch (err) {
    return next(err);
  }
}

async function view(req, res, next) {
  return serveDocumentContent(req, res, next, {
    disposition: 'inline',
    auditAction: AUDIT_ACTIONS.VIEW,
  });
}

async function download(req, res, next) {
  return serveDocumentContent(req, res, next, {
    disposition: 'attachment',
    auditAction: AUDIT_ACTIONS.DOWNLOAD,
  });
}

async function remove(req, res, next) {
  try {
    await documentService.deleteDocument({
      actor: req.user,
      documentId: req.documentAccess.document.id,
    });

    return res.status(200).json({
      message: 'Document deleted permanently and audit history preserved.',
    });
  } catch (err) {
    return next(err);
  }
}

module.exports = {
  upload,
  listOwned,
  listShared,
  getMetadata,
  view,
  download,
  remove,
};
