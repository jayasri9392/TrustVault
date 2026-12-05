const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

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
  if (password.length < 8 || password.length > 72) {
    errors.push('Password must be between 8 and 72 characters.');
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
  if (!password || password.length > 72) {
    errors.push('Password is required.');
  }

  if (errors.length > 0) {
    throw new ValidationError(errors[0], errors);
  }

  return { email, password };
}

module.exports = {
  ValidationError,
  validateRegistrationInput,
  validateLoginInput,
};
