const express = require('express');
const requireAuth = require('../middleware/requireAuth');
const { uploadSingleDocument } = require('../middleware/uploadMiddleware');
const documentController = require('../controllers/documentController');

function createDocumentRouter() {
  const router = express.Router();

  router.post('/', requireAuth, uploadSingleDocument, documentController.upload);

  return router;
}

module.exports = createDocumentRouter;
