const express = require('express');
const requireAuth = require('../middleware/requireAuth');
const { requireDocumentAccess } = require('../middleware/authorization');
const { uploadSingleDocument } = require('../middleware/uploadMiddleware');
const documentController = require('../controllers/documentController');

function createDocumentRouter() {
  const router = express.Router();

  router.post('/', requireAuth, uploadSingleDocument, documentController.upload);
  router.get('/owned', requireAuth, documentController.listOwned);
  router.get('/shared', requireAuth, documentController.listShared);
  router.get('/:id', requireAuth, requireDocumentAccess('view'), documentController.getMetadata);
  router.get(
    '/:id/view',
    requireAuth,
    requireDocumentAccess('view', { includeContent: true }),
    documentController.view
  );
  router.get(
    '/:id/download',
    requireAuth,
    requireDocumentAccess('download', { includeContent: true }),
    documentController.download
  );
  router.delete('/:id', requireAuth, requireDocumentAccess('manage'), documentController.remove);

  return router;
}

module.exports = createDocumentRouter;
