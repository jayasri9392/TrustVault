const path = require('path');
const { AppError } = require('../middleware/errorHandler');

const DEFAULT_MAX_UPLOAD_BYTES = 10 * 1024 * 1024; // 10 MB

const ALLOWED_FILE_TYPES = Object.freeze({
  '.pdf': {
    mimeType: 'application/pdf',
    label: 'PDF',
  },
  '.docx': {
    mimeType: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    label: 'DOCX',
  },
  '.txt': {
    mimeType: 'text/plain',
    label: 'TXT',
  },
  '.png': {
    mimeType: 'image/png',
    label: 'PNG',
  },
  '.jpg': {
    mimeType: 'image/jpeg',
    label: 'JPEG',
  },
  '.jpeg': {
    mimeType: 'image/jpeg',
    label: 'JPEG',
  },
});

function getMaxUploadBytes() {
  const configured = Number(process.env.MAX_UPLOAD_SIZE_BYTES || DEFAULT_MAX_UPLOAD_BYTES);
  if (!Number.isFinite(configured) || configured <= 0) {
    return DEFAULT_MAX_UPLOAD_BYTES;
  }
  return Math.floor(configured);
}

function sanitizeFilename(originalName) {
  if (typeof originalName !== 'string' || originalName.trim().length === 0) {
    throw new AppError('A valid filename is required.', 400, 'INVALID_FILENAME');
  }

  // Strip directory components across both POSIX and Windows separators
  const baseOnly = path.posix.basename(originalName.replace(/\\/g, '/'));
  // Remove NUL bytes, control chars, quotes, and path-traversal tokens
  const cleaned = baseOnly
    .replace(/[\x00-\x1f\x7f"<>|*?:/\\]/g, '_')
    .replace(/\.\.+/g, '.')
    .trim();

  if (!cleaned || cleaned === '.' || cleaned === '..') {
    throw new AppError('A valid filename is required.', 400, 'INVALID_FILENAME');
  }

  const ext = path.extname(cleaned).toLowerCase();
  if (!ext || !Object.prototype.hasOwnProperty.call(ALLOWED_FILE_TYPES, ext)) {
    throw new AppError(
      'Unsupported file type. Allowed extensions: .pdf, .docx, .txt, .png, .jpg, .jpeg.',
      400,
      'UNSUPPORTED_FILE_TYPE'
    );
  }

  if (cleaned.length > 255) {
    const stem = cleaned.slice(0, 255 - ext.length);
    return `${stem}${ext}`;
  }

  return cleaned;
}

function isPdfBuffer(buf) {
  return buf.length >= 5 && buf.subarray(0, 5).toString('ascii') === '%PDF-';
}

function isPngBuffer(buf) {
  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  return buf.length >= 8 && buf.subarray(0, 8).equals(sig);
}

function isJpegBuffer(buf) {
  return buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff;
}

function isDocxBuffer(buf) {
  // DOCX is a ZIP container (PK\x03\x04) containing [Content_Types].xml and word/ entries
  if (buf.length < 30) {
    return false;
  }
  const hasZipHeader = buf[0] === 0x50 && buf[1] === 0x4b && buf[2] === 0x03 && buf[3] === 0x04;
  if (!hasZipHeader) {
    return false;
  }
  const hasContentTypes = buf.includes(Buffer.from('[Content_Types].xml', 'ascii'));
  const hasWordDir = buf.includes(Buffer.from('word/', 'ascii'));
  return hasContentTypes && hasWordDir;
}

function isTextBuffer(buf) {
  if (buf.length === 0) {
    return false;
  }
  // Reject NUL bytes and disallowed ASCII control characters (except \t, \n, \r)
  for (let i = 0; i < buf.length; i += 1) {
    const byte = buf[i];
    if (byte === 0x00) {
      return false;
    }
    if (byte < 0x20 && byte !== 0x09 && byte !== 0x0a && byte !== 0x0d) {
      return false;
    }
  }
  try {
    const decoder = new TextDecoder('utf-8', { fatal: true });
    decoder.decode(buf);
    return true;
  } catch {
    return false;
  }
}

function verifyFileSignature(ext, buffer) {
  switch (ext) {
    case '.pdf':
      return isPdfBuffer(buffer);
    case '.png':
      return isPngBuffer(buffer);
    case '.jpg':
    case '.jpeg':
      return isJpegBuffer(buffer);
    case '.docx':
      return isDocxBuffer(buffer);
    case '.txt':
      return isTextBuffer(buffer);
    default:
      return false;
  }
}

function validateUploadedFile(file) {
  if (!file || !Buffer.isBuffer(file.buffer)) {
    throw new AppError('No document file was uploaded.', 400, 'FILE_REQUIRED');
  }

  const maxBytes = getMaxUploadBytes();
  if (file.size <= 0 || file.buffer.length <= 0) {
    throw new AppError('Uploaded file cannot be empty.', 400, 'EMPTY_FILE');
  }
  if (file.buffer.length > maxBytes) {
    throw new AppError(
      `File exceeds maximum allowed size of ${Math.floor(maxBytes / (1024 * 1024))} MB.`,
      413,
      'FILE_TOO_LARGE'
    );
  }

  const safeFilename = sanitizeFilename(file.originalname);
  const ext = path.extname(safeFilename).toLowerCase();
  const typeMeta = ALLOWED_FILE_TYPES[ext];

  if (!verifyFileSignature(ext, file.buffer)) {
    throw new AppError(
      `File contents do not match the declared ${typeMeta.label} format.`,
      400,
      'INVALID_FILE_SIGNATURE'
    );
  }

  return {
    filename: safeFilename,
    mimeType: typeMeta.mimeType,
    fileSize: file.buffer.length,
    content: file.buffer,
  };
}

function buildContentDisposition(dispositionType, filename) {
  const mode = dispositionType === 'attachment' ? 'attachment' : 'inline';
  const safeAscii = String(filename || 'document')
    .replace(/[^\x20-\x7e]/g, '_')
    .replace(/["\\;\r\n]/g, '_');
  const encoded = encodeURIComponent(String(filename || 'document')).replace(
    /['()*!]/g,
    (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`
  );
  return `${mode}; filename="${safeAscii}"; filename*=UTF-8''${encoded}`;
}

module.exports = {
  DEFAULT_MAX_UPLOAD_BYTES,
  ALLOWED_FILE_TYPES,
  getMaxUploadBytes,
  sanitizeFilename,
  verifyFileSignature,
  validateUploadedFile,
  buildContentDisposition,
};
