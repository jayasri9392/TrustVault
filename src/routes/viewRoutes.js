const express = require('express');
const requireAuth = require('../middleware/requireAuth');
const viewController = require('../controllers/viewController');

function createViewRouter() {
  const router = express.Router();

  router.get('/', viewController.renderLanding);
  router.get('/register', viewController.renderRegister);
  router.get('/login', viewController.renderLogin);

  router.get('/dashboard', requireAuth, viewController.renderDashboard);
  router.get('/documents/owned', requireAuth, viewController.renderOwnedDocuments);
  router.get('/documents/shared', requireAuth, viewController.renderSharedDocuments);
  router.get('/documents/upload', requireAuth, viewController.renderUploadPage);
  router.get('/documents/:id/permissions', requireAuth, viewController.renderDocumentPermissions);
  router.get('/documents/:id', requireAuth, viewController.renderDocumentDetails);
  router.get('/audit', requireAuth, viewController.renderAuditHistory);

  return router;
}

module.exports = createViewRouter;
