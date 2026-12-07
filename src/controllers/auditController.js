const auditService = require('../services/auditService');

async function getDocumentAudit(req, res, next) {
  try {
    const entries = await auditService.getDocumentAuditLogs({
      documentId: req.documentAccess.document.id,
      actionFilter: req.query.action,
    });
    return res.status(200).json({ entries });
  } catch (err) {
    return next(err);
  }
}

async function listAudit(req, res, next) {
  try {
    const entries = await auditService.listAccessibleAuditLogs({
      user: req.user,
      actionFilter: req.query.action,
      limit: req.query.limit,
    });
    return res.status(200).json({ entries });
  } catch (err) {
    return next(err);
  }
}

async function verifyChain(req, res, next) {
  try {
    const result = await auditService.verifyAuditChain();
    const payload = {
      valid: result.valid,
      totalEntries: result.totalEntries,
      invalidCount: result.invalidEntries.length,
      latestHash: result.latestHash,
      checkpointHmac: result.checkpointHmac,
      checkpointPersisted: result.checkpointPersisted,
      verifiedAt: result.verifiedAt,
    };

    if (req.user.role === 'admin') {
      payload.invalidEntries = result.invalidEntries;
    }

    return res.status(200).json(payload);
  } catch (err) {
    return next(err);
  }
}

module.exports = {
  getDocumentAudit,
  listAudit,
  verifyChain,
};
