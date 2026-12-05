const shareService = require('../services/shareService');
const {
  validateShareGrantInput,
  validateSharePermissionInput,
  validatePositiveIntParam,
} = require('../validators/requestValidators');

async function searchUsers(req, res, next) {
  try {
    const users = await shareService.searchUsersByEmail(req.query.email, req.user.id);
    return res.status(200).json({ users });
  } catch (err) {
    return next(err);
  }
}

async function createShare(req, res, next) {
  try {
    const { email, permission } = validateShareGrantInput(req.body);
    const share = await shareService.grantOrUpdateShare({
      actor: req.user,
      document: req.documentAccess.document,
      email,
      permission,
    });

    return res.status(201).json({
      message: 'Document shared successfully.',
      share,
    });
  } catch (err) {
    return next(err);
  }
}

async function listShares(req, res, next) {
  try {
    const shares = await shareService.listDocumentShares(req.documentAccess.document.id);
    return res.status(200).json({ shares });
  } catch (err) {
    return next(err);
  }
}

async function updateShare(req, res, next) {
  try {
    const targetUserId = validatePositiveIntParam(req.params.userId, 'userId');
    const { permission } = validateSharePermissionInput(req.body);

    const share = await shareService.updateSharePermission({
      actor: req.user,
      document: req.documentAccess.document,
      targetUserId,
      permission,
    });

    return res.status(200).json({
      message: 'Share permission updated successfully.',
      share,
    });
  } catch (err) {
    return next(err);
  }
}

async function revokeShare(req, res, next) {
  try {
    const targetUserId = validatePositiveIntParam(req.params.userId, 'userId');
    const share = await shareService.revokeShare({
      actor: req.user,
      document: req.documentAccess.document,
      targetUserId,
    });

    return res.status(200).json({
      message: 'Share permission revoked immediately.',
      share,
    });
  } catch (err) {
    return next(err);
  }
}

module.exports = {
  searchUsers,
  createShare,
  listShares,
  updateShare,
  revokeShare,
};
