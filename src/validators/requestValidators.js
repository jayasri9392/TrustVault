const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const MAX_BCRYPT_PASSWORD_BYTES = 72;

class ValidationError extends Error {
  constructor(message, details = []) {
    super(message);
    this.name = 'ValidationError';
    this.statusCode = 400;
    this.code = 'VALIDATION_ERROR';
    this.details = details;
  }
}

function validateRegistrationInput(body = {}) {
  const errors = [];

  const rawName = typeof body.name === 'string' ? body.name.trim() : '';
  if (rawName.length < 2 || rawName.length > 120) {
    errors.push('Full name must be between 2 and 120 characters.');
  }

  const rawEmail = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
  if (!rawEmail || rawEmail.length > 255 || !EMAIL_REGEX.test(rawEmail)) {
    errors.push('A valid email address is required.');
  }

  const password = typeof body.password === 'string' ? body.password : '';
  const passwordByteLength = Buffer.byteLength(password, 'utf8');
  if (password.length < 8 || passwordByteLength > MAX_BCRYPT_PASSWORD_BYTES) {
    errors.push(
      `Password must be at least 8 characters and at most ${MAX_BCRYPT_PASSWORD_BYTES} UTF-8 bytes.`
    );
  } else {
    const hasUpper = /[A-Z]/.test(password);
    const hasLower = /[a-z]/.test(password);
    const hasDigit = /\d/.test(password);
    if (!hasUpper || !hasLower || !hasDigit) {
      errors.push(
        'Password must include at least one uppercase letter, one lowercase letter, and one digit.'
      );
    }
  }

  const confirmPassword =
    typeof body.confirmPassword === 'string'
      ? body.confirmPassword
      : typeof body.confirm_password === 'string'
        ? body.confirm_password
        : '';

  if (password !== confirmPassword) {
    errors.push('Password and confirm password do not match.');
  }

  if (errors.length > 0) {
    throw new ValidationError(errors[0], errors);
  }

  return {
    name: rawName,
    email: rawEmail,
    password,
  };
}

function validateLoginInput(body = {}) {
  const errors = [];

  const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
  const password = typeof body.password === 'string' ? body.password : '';

  if (!email || !EMAIL_REGEX.test(email)) {
    errors.push('A valid email address is required.');
  }
  if (!password) {
    errors.push('Password is required.');
  } else if (Buffer.byteLength(password, 'utf8') > MAX_BCRYPT_PASSWORD_BYTES) {
    errors.push(`Password must not exceed ${MAX_BCRYPT_PASSWORD_BYTES} UTF-8 bytes.`);
  }

  if (errors.length > 0) {
    throw new ValidationError(errors[0], errors);
  }

  return { email, password };
}

function validateShareGrantInput(body = {}) {
  const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
  const permission =
    typeof body.permission === 'string' ? body.permission.trim().toLowerCase() : '';

  const errors = [];
  if (!email || email.length > 255 || !EMAIL_REGEX.test(email)) {
    errors.push('A valid recipient email address is required.');
  }
  if (permission !== 'view' && permission !== 'download') {
    errors.push('Permission must be either "view" or "download".');
  }

  if (errors.length > 0) {
    throw new ValidationError(errors[0], errors);
  }

  return { email, permission };
}

function validateSharePermissionInput(body = {}) {
  const permission =
    typeof body.permission === 'string' ? body.permission.trim().toLowerCase() : '';
  if (permission !== 'view' && permission !== 'download') {
    throw new ValidationError('Permission must be either "view" or "download".', [
      'Permission must be either "view" or "download".',
    ]);
  }
  return { permission };
}

function validatePositiveIntParam(rawValue, paramName = 'id') {
  const str = String(rawValue ?? '').trim();
  if (!/^\d+$/.test(str)) {
    throw new ValidationError(`Invalid ${paramName} parameter.`, [
      `Invalid ${paramName} parameter.`,
    ]);
  }
  const num = Number(str);
  if (!Number.isSafeInteger(num) || num <= 0) {
    throw new ValidationError(`Invalid ${paramName} parameter.`, [
      `Invalid ${paramName} parameter.`,
    ]);
  }
  return num;
}

module.exports = {
  ValidationError,
  validateRegistrationInput,
  validateLoginInput,
  validateShareGrantInput,
  validateSharePermissionInput,
  validatePositiveIntParam,
};
