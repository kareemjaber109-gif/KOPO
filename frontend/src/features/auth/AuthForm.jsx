import { useEffect, useRef, useState } from 'react'
import { AnimatePresence, motion } from 'framer-motion'
import { AlertCircle, Eye, EyeOff, X } from 'lucide-react'
import { useAuth } from './AuthContext'
import { api } from '../../lib/api/client.ts'
import { validateLogin, validateSignup, passwordStrength, PASSWORD_MIN } from '../../lib/validation'

const DEMO_ACCOUNTS = [
  { label: 'Demo user', email: 'user@kopo.demo', note: 'Overview and alerts' },
  { label: 'Demo admin', email: 'admin@kopo.demo', note: 'Full console' },
]
const DEMO_PASSWORD = 'Demo@1234'
const STRENGTH = ['Too short', 'Weak', 'Fair', 'Good', 'Strong']

function FieldError({ id, children }) {
  return (
    <AnimatePresence initial={false}>
      {children && (
        <motion.p id={id} className="form-error" role="alert"
          initial={{ opacity: 0, y: -4 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0 }}>
          <AlertCircle size={12} aria-hidden="true" /> {children}
        </motion.p>
      )}
    </AnimatePresence>
  )
}

/**
 * Sign in / create account form, shared by the /signin and /signup pages and
 * the "session expired" dialog. mode: "signin" | "signup".
 */
export default function AuthForm({ mode, onModeChange, onSuccess, autoFocus = true }) {
  const { login, signup } = useAuth()
  const isSignup = mode === 'signup'

  const [name, setName] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [inviteCode, setInviteCode] = useState('')
  const [showInvite, setShowInvite] = useState(false)
  const [showPass, setShowPass] = useState(false)
  const [touched, setTouched] = useState({})
  const [submitted, setSubmitted] = useState(false)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const first = useRef(null)

  useEffect(() => {
    setError(''); setSubmitted(false); setTouched({})
    if (autoFocus) first.current?.focus()
  }, [mode, autoFocus])

  const errors = isSignup
    ? validateSignup({ name, email, password, confirmPassword })
    : validateLogin({ email, password })
  const show = k => (submitted || touched[k]) && errors[k]
  // Mark a field on blur only when it has text, so an empty field does not shift the layout
  // under the pointer on the way to the submit button. Empty fields are flagged on submit.
  const touch = k => e => { if (e.target.value) setTouched(t => ({ ...t, [k]: true })) }
  const strength = passwordStrength(password)

  async function handleSubmit(e) {
    e.preventDefault()
    setSubmitted(true)
    setError('')
    if (Object.keys(errors).length) return
    setLoading(true)
    try {
      if (isSignup) {
        await signup({ name: name.trim(), email: email.trim(), password, confirmPassword, inviteCode })
      } else {
        await login({ email: email.trim(), password })
      }
      setPassword(''); setConfirmPassword('')
      onSuccess?.()
    } catch (err) {
      setError(err?.message || 'Something went wrong. Try again.')
    } finally {
      setLoading(false)
    }
  }

  function useDemo(acc) {
    onModeChange?.('signin')
    setEmail(acc.email)
    setPassword(DEMO_PASSWORD)
    setError('')
  }

  return (
    <div className="auth-stack">
      {error && (
        <div className="flash flash-error" role="alert">
          <span>{error}</span>
          <button type="button" className="flash-close" onClick={() => setError('')} aria-label="Dismiss"><X size={14} /></button>
        </div>
      )}

      <form className="box auth-box" onSubmit={handleSubmit} noValidate>
        {isSignup && (
          <div className="form-group">
            <label htmlFor="auth-name">Name</label>
            <input id="auth-name" ref={first} className={`form-control ${show('name') ? 'is-invalid' : ''}`}
              type="text" autoComplete="name" maxLength={120} value={name}
              onChange={e => setName(e.target.value)} onBlur={touch('name')}
              aria-invalid={!!show('name')} aria-describedby="auth-name-err" />
            <FieldError id="auth-name-err">{show('name')}</FieldError>
          </div>
        )}

        <div className="form-group">
          <label htmlFor="auth-email">Email address</label>
          <input id="auth-email" ref={isSignup ? undefined : first} className={`form-control ${show('email') ? 'is-invalid' : ''}`}
            type="email" autoComplete="email" maxLength={180} value={email}
            onChange={e => setEmail(e.target.value)} onBlur={touch('email')}
            aria-invalid={!!show('email')} aria-describedby="auth-email-err" />
          <FieldError id="auth-email-err">{show('email')}</FieldError>
        </div>

        <div className="form-group">
          <label htmlFor="auth-pass">Password</label>
          <div className="input-with-button">
            <input id="auth-pass" className={`form-control ${show('password') ? 'is-invalid' : ''}`}
              type={showPass ? 'text' : 'password'} autoComplete={isSignup ? 'new-password' : 'current-password'}
              maxLength={128} value={password}
              onChange={e => setPassword(e.target.value)} onBlur={touch('password')}
              aria-invalid={!!show('password')} aria-describedby="auth-pass-err auth-pass-note" />
            <button type="button" className="input-icon-btn" onClick={() => setShowPass(p => !p)} aria-label={showPass ? 'Hide password' : 'Show password'}>
              {showPass ? <EyeOff size={15} /> : <Eye size={15} />}
            </button>
          </div>
          <FieldError id="auth-pass-err">{show('password')}</FieldError>
          {isSignup && (
            <p id="auth-pass-note" className="note">
              {password
                ? <><span className={`strength s${strength}`}>{[0, 1, 2, 3].map(i => <i key={i} />)}</span> {STRENGTH[strength]}</>
                : <>At least {PASSWORD_MIN} characters, including a number and a letter.</>}
            </p>
          )}
        </div>

        {isSignup && (
          <div className="form-group">
            <label htmlFor="auth-confirm">Confirm password</label>
            <input id="auth-confirm" className={`form-control ${show('confirmPassword') ? 'is-invalid' : ''}`}
              type={showPass ? 'text' : 'password'} autoComplete="new-password" maxLength={128} value={confirmPassword}
              onChange={e => setConfirmPassword(e.target.value)} onBlur={touch('confirmPassword')}
              aria-invalid={!!show('confirmPassword')} aria-describedby="auth-confirm-err" />
            <FieldError id="auth-confirm-err">{show('confirmPassword')}</FieldError>
          </div>
        )}

        {isSignup && (
          <div className="form-group">
            {showInvite ? (
              <>
                <label htmlFor="auth-invite">Admin invite code <span className="muted">(optional)</span></label>
                <input id="auth-invite" className="form-control" type="text" autoComplete="off" maxLength={120}
                  value={inviteCode} onChange={e => setInviteCode(e.target.value)} />
                <p className="note">Leave empty to create a regular user account.</p>
              </>
            ) : (
              <button type="button" className="btn-link" onClick={() => setShowInvite(true)}>I have an admin invite code</button>
            )}
          </div>
        )}

        <button type="submit" className="btn btn-primary btn-block" disabled={loading}>
          {loading ? (isSignup ? 'Creating account…' : 'Signing in…') : (isSignup ? 'Create account' : 'Sign in')}
        </button>
      </form>

      <div className="box auth-switch">
        {isSignup
          ? <>Already have an account? <button type="button" className="btn-link" onClick={() => onModeChange?.('signin')}>Sign in</button></>
          : <>New to KOPO? <button type="button" className="btn-link" onClick={() => onModeChange?.('signup')}>Create an account</button></>}
      </div>

      {api.isMock && (
        <div className="box auth-demo">
          <p className="auth-demo-title">Demo mode · password <code>{DEMO_PASSWORD}</code></p>
          <div className="auth-demo-grid">
            {DEMO_ACCOUNTS.map(acc => (
              <button key={acc.email} type="button" className="btn btn-sm" onClick={() => useDemo(acc)}>
                {acc.label}<span className="muted">{acc.note}</span>
              </button>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}
