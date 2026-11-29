// Client-side form validation. Same rules as src/api/services/auth_service.py,
// so users get instant feedback; the backend re-checks everything.

export const EMAIL_RE = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/
export const PASSWORD_MIN = 8
export const PASSWORD_MAX = 128

export function validateEmail(email) {
  const v = (email || '').trim()
  if (!v) return 'Email is required'
  if (v.length > 180) return 'Email is too long'
  if (!EMAIL_RE.test(v)) return 'Enter a valid email address, e.g. analyst@company.com'
  return ''
}

export function validatePassword(password, { forSignup = false } = {}) {
  if (!password) return 'Password is required'
  if (!forSignup) return password.length > PASSWORD_MAX ? 'Password is too long' : ''
  if (password.length < PASSWORD_MIN) return `Use at least ${PASSWORD_MIN} characters`
  if (password.length > PASSWORD_MAX) return `Use at most ${PASSWORD_MAX} characters`
  if (!/[a-zA-Z]/.test(password) || !/\d/.test(password)) return 'Include at least one letter and one number'
  return ''
}

export function passwordStrength(password) {
  if (!password) return 0
  let s = 0
  if (password.length >= PASSWORD_MIN) s++
  if (password.length >= 12) s++
  if (/[a-z]/.test(password) && /[A-Z]/.test(password)) s++
  if (/\d/.test(password)) s++
  if (/[^a-zA-Z0-9]/.test(password)) s++
  return Math.min(4, s)
}

export function validateName(name) {
  const v = (name || '').trim()
  if (v.length < 2) return 'Name must be at least 2 characters'
  if (v.length > 120) return 'Name must be 120 characters or fewer'
  return ''
}

export function validateConfirm(password, confirm) {
  if (!confirm) return 'Please confirm your password'
  return password === confirm ? '' : 'Passwords do not match'
}

export function validateNote(text) {
  const v = (text || '').trim()
  if (!v) return 'Note cannot be empty'
  if (v.length > 4000) return 'Note must be 4000 characters or fewer'
  return ''
}

export function validateSignup({ name, email, password, confirmPassword }) {
  const errors = {
    name: validateName(name),
    email: validateEmail(email),
    password: validatePassword(password, { forSignup: true }),
    confirmPassword: validateConfirm(password, confirmPassword),
  }
  return Object.fromEntries(Object.entries(errors).filter(([, v]) => v))
}

export function validateLogin({ email, password }) {
  const errors = { email: validateEmail(email), password: validatePassword(password) }
  return Object.fromEntries(Object.entries(errors).filter(([, v]) => v))
}
