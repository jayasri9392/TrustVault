const express = require('express');
const requireAuth = require('../middleware/requireAuth');
const { requireDocumentAccess } = require('../middleware/authorization');
const shareController = require('../controllers/shareController');

function createShareRouter() {
  const router = express.Router({ mergeParams: true });

  router.post(
    '/:id/shares',
    requireAuth,
    requireDocumentAccess('manage'),
    shareController.createShare
  );

  router.get(
    '/:id/shares',
    requireAuth,
    requireDocumentAccess('manage'),
    shareController.listShares
  );

  router.patch(
    '/:id/shares/:userId',
    requireAuth,
    requireDocumentAccess('manage'),
    shareController.updateShare
  );

  router.delete(
    '/:id/shares/:userId',
    requireAuth,
    requireDocumentAccess('manage'),
    shareController.revokeShare
  );

  return router;
}

module.exports = createShareRouter;
