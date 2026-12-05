const {
  ACCESS_LEVELS,
  resolveAccess,
  canView,
  canDownload,
  canManage,
} = require('../services/accessService');

function requireDocumentAccess(capability = 'view', { includeContent = false } = {}) {
  return async (req, res, next) => {
    try {
      const result = await resolveAccess(req.user, req.params.id, { includeContent });

      if (result.level === ACCESS_LEVELS.NONE) {
        return res.status(404).json({
          error: 'Document not found.',
          code: 'DOCUMENT_NOT_FOUND',
        });
      }

      let allowed = false;
      if (capability === 'view') {
        allowed = canView(result.level);
      } else if (capability === 'download') {
        allowed = canDownload(result.level);
      } else if (capability === 'manage') {
        allowed = canManage(result.level);
      }

      if (!allowed) {
        const message =
          capability === 'download'
            ? 'Download permission required. You only have view access.'
            : 'Only the document owner or an administrator can perform this action.';
        return res.status(403).json({
          error: message,
          code: 'FORBIDDEN',
        });
      }

      req.documentAccess = result;
      return next();
    } catch (err) {
      return next(err);
    }
  };
}

module.exports = {
  requireDocumentAccess,
};
