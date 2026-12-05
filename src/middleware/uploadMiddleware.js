const multer = require('multer');
const { AppError } = require('./errorHandler');
const { getMaxUploadBytes } = require('../services/fileService');

function uploadSingleDocument(req, res, next) {
  const maxBytes = getMaxUploadBytes();
  const upload = multer({
    storage: multer.memoryStorage(),
    limits: {
      fileSize: maxBytes,
      files: 1,
      fields: 5,
    },
  }).single('file');

  upload(req, res, (err) => {
    if (!err) {
      return next();
    }

    if (err instanceof multer.MulterError) {
      if (err.code === 'LIMIT_FILE_SIZE') {
        return next(
          new AppError(
            `File exceeds maximum allowed size of ${Math.floor(maxBytes / (1024 * 1024))} MB.`,
            413,
            'FILE_TOO_LARGE'
          )
        );
      }
      if (err.code === 'LIMIT_FILE_COUNT' || err.code === 'LIMIT_UNEXPECTED_FILE') {
        return next(
          new AppError('Upload exactly one file using the "file" field.', 400, 'INVALID_UPLOAD_FIELD')
        );
      }
      return next(new AppError('Invalid file upload request.', 400, 'UPLOAD_ERROR'));
    }

    return next(err);
  });
}

module.exports = {
  uploadSingleDocument,
};
