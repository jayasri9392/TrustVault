const documentService = require('../services/documentService');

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

module.exports = {
  upload,
  listOwned,
  listShared,
  getMetadata,
};
