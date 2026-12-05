const express = require('express');
const requireAuth = require('../middleware/requireAuth');
const { requireDocumentAccess } = require('../middleware/authorization');
const auditController = require('../controllers/auditController');

function createAuditRouter() {
  const router = express.Router();

  router.get('/audit', requireAuth, auditController.listAudit);
  router.get('/audit/verify', requireAuth, auditController.verifyChain);
  router.get(
    '/documents/:id/audit',
    requireAuth,
    requireDocumentAccess('manage'),
    auditController.getDocumentAudit
  );

  return router;
}

module.exports = createAuditRouter;
