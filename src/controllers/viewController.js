const { User } = require('../models');
const { getOrCreateCsrfToken } = require('../middleware/csrf');
const documentService = require('../services/documentService');
const shareService = require('../services/shareService');
const auditService = require('../services/auditService');
const {
  ACCESS_LEVELS,
  resolveAccess,
  canDownload,
  canManage,
} = require('../services/accessService');

function formatBytes(bytes) {
  const num = Number(bytes || 0);
  if (num < 1024) return `${num} B`;
  if (num < 1024 * 1024) return `${(num / 1024).toFixed(1)} KB`;
  return `${(num / (1024 * 1024)).toFixed(2)} MB`;
}

async function resolveOptionalUser(req) {
  if (!req.session || !req.session.userId) {
    return null;
  }
  const user = await User.findByPk(req.session.userId);
  if (!user) return null;
  return {
    id: user.id,
    name: user.name,
    email: user.email,
    role: user.role,
    created_at: user.created_at,
  };
}

function saveSessionAndRender(req, res, next, viewName, locals) {
  const csrfToken = getOrCreateCsrfToken(req);
  return req.session.save((err) => {
    if (err) return next(err);
    return res.render(viewName, {
      ...locals,
      csrfToken,
      formatBytes,
    });
  });
}

async function renderLanding(req, res, next) {
  try {
    const currentUser = await resolveOptionalUser(req);
    return saveSessionAndRender(req, res, next, 'landing', { currentUser });
  } catch (err) {
    return next(err);
  }
}

async function renderRegister(req, res, next) {
  try {
    const currentUser = await resolveOptionalUser(req);
    if (currentUser) return res.redirect('/dashboard');
    return saveSessionAndRender(req, res, next, 'auth/register', { currentUser: null });
  } catch (err) {
    return next(err);
  }
}

async function renderLogin(req, res, next) {
  try {
    const currentUser = await resolveOptionalUser(req);
    if (currentUser) return res.redirect('/dashboard');
    return saveSessionAndRender(req, res, next, 'auth/login', { currentUser: null });
  } catch (err) {
    return next(err);
  }
}

async function renderDashboard(req, res, next) {
  try {
    const [ownedDocs, sharedDocs, auditSummary] = await Promise.all([
      documentService.listOwnedDocuments(req.user.id),
      documentService.listSharedWithMeDocuments(req.user.id),
      auditService.getAuditSummary(),
    ]);

    return saveSessionAndRender(req, res, next, 'dashboard/index', {
      currentUser: req.user,
      ownedDocs,
      sharedDocs,
      auditSummary,
    });
  } catch (err) {
    return next(err);
  }
}

async function renderOwnedDocuments(req, res, next) {
  try {
    const ownedDocs = await documentService.listOwnedDocuments(req.user.id);
    return saveSessionAndRender(req, res, next, 'documents/owned', {
      currentUser: req.user,
      ownedDocs,
    });
  } catch (err) {
    return next(err);
  }
}

async function renderSharedDocuments(req, res, next) {
  try {
    const sharedDocs = await documentService.listSharedWithMeDocuments(req.user.id);
    return saveSessionAndRender(req, res, next, 'shared/index', {
      currentUser: req.user,
      sharedDocs,
    });
  } catch (err) {
    return next(err);
  }
}

function renderUploadPage(req, res, next) {
  return saveSessionAndRender(req, res, next, 'documents/upload', {
    currentUser: req.user,
  });
}

async function renderDocumentDetails(req, res, next) {
  try {
    const access = await resolveAccess(req.user, req.params.id);
    if (access.level === ACCESS_LEVELS.NONE) {
      return res.status(404).render('documents/denied', {
        currentUser: req.user,
        csrfToken: getOrCreateCsrfToken(req),
        heading: 'Document Not Available',
        message: 'This document does not exist or your access permission has been revoked.',
      });
    }

    const manageAllowed = canManage(access.level);
    const auditEntries = manageAllowed
      ? await auditService.getDocumentAuditLogs({ documentId: access.document.id })
      : [];

    return saveSessionAndRender(req, res, next, 'documents/details', {
      currentUser: req.user,
      doc: access.document,
      accessLevel: access.level,
      canDownload: canDownload(access.level),
      canManage: manageAllowed,
      auditEntries,
    });
  } catch (err) {
    return next(err);
  }
}

async function renderDocumentPermissions(req, res, next) {
  try {
    const access = await resolveAccess(req.user, req.params.id);
    if (access.level === ACCESS_LEVELS.NONE) {
      return res.status(404).render('documents/denied', {
        currentUser: req.user,
        csrfToken: getOrCreateCsrfToken(req),
        heading: 'Document Not Available',
        message: 'This document does not exist or you do not have permission to view it.',
      });
    }

    if (!canManage(access.level)) {
      return res.status(403).render('documents/denied', {
        currentUser: req.user,
        csrfToken: getOrCreateCsrfToken(req),
        heading: 'Access Denied',
        message: 'Only the document owner or an administrator can manage sharing permissions.',
      });
    }

    const shares = await shareService.listDocumentShares(access.document.id);
    return saveSessionAndRender(req, res, next, 'documents/permissions', {
      currentUser: req.user,
      doc: access.document,
      shares,
    });
  } catch (err) {
    return next(err);
  }
}

async function renderAuditHistory(req, res, next) {
  try {
    const selectedAction =
      typeof req.query.action === 'string' ? req.query.action.trim().toUpperCase() : '';
    const [entries, auditSummary] = await Promise.all([
      auditService.listAccessibleAuditLogs({
        user: req.user,
        actionFilter: selectedAction,
      }),
      auditService.getAuditSummary(),
    ]);

    return saveSessionAndRender(req, res, next, 'audit/index', {
      currentUser: req.user,
      entries,
      auditSummary,
      selectedAction,
    });
  } catch (err) {
    return next(err);
  }
}

module.exports = {
  renderLanding,
  renderRegister,
  renderLogin,
  renderDashboard,
  renderOwnedDocuments,
  renderSharedDocuments,
  renderUploadPage,
  renderDocumentDetails,
  renderDocumentPermissions,
  renderAuditHistory,
};
