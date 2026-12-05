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

module.exports = {
  upload,
};
