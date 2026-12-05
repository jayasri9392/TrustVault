class AppError extends Error {
  constructor(message, statusCode = 500, code = 'INTERNAL_ERROR', details = undefined) {
    super(message);
    this.name = 'AppError';
    this.statusCode = statusCode;
    this.code = code;
    this.details = details;
  }
}

function notFoundHandler(req, res) {
  if (req.originalUrl.startsWith('/api/')) {
    return res.status(404).json({ error: 'Resource not found.', code: 'NOT_FOUND' });
  }
  return res.status(404).send('Not Found');
}

// eslint-disable-next-line no-unused-vars
function errorHandler(err, req, res, next) {
  if (res.headersSent) {
    return next(err);
  }

  let statusCode = err.statusCode || 500;
  let message = err.message || 'An unexpected error occurred.';
  let code = err.code || 'INTERNAL_ERROR';
  let details = err.details;

  if (err.name === 'SequelizeUniqueConstraintError') {
    statusCode = 409;
    code = 'CONFLICT';
    message = 'A record with this unique value already exists.';
    details = undefined;
  } else if (err.name === 'SequelizeValidationError') {
    statusCode = 400;
    code = 'VALIDATION_ERROR';
    message = 'Invalid request data.';
    details = undefined;
  } else if (err.type === 'entity.parse.failed') {
    statusCode = 400;
    code = 'INVALID_JSON';
    message = 'Malformed JSON payload.';
    details = undefined;
  } else if (statusCode >= 500) {
    if (process.env.NODE_ENV !== 'test') {
      console.error('[TrustVault Error]', err);
    }
    message = 'An internal server error occurred.';
    code = 'INTERNAL_ERROR';
    details = undefined;
  }

  if (req.originalUrl.startsWith('/api/')) {
    const payload = { error: message, code };
    if (Array.isArray(details) && details.length > 0) {
      payload.details = details;
    }
    return res.status(statusCode).json(payload);
  }

  return res.status(statusCode).send(message);
}

module.exports = {
  AppError,
  notFoundHandler,
  errorHandler,
};
