import { useEffect } from 'react'
import { Link, Navigate, useLocation, useNavigate } from 'react-router-dom'
import { motion } from 'framer-motion'
import AuthForm from '../features/auth/AuthForm.jsx'
import { useAuth } from '../features/auth/AuthContext.jsx'
import KopoMark from '../components/KopoMark.jsx'

export default function AuthPage({ mode }) {
  const { user } = useAuth()
  const navigate = useNavigate()
  const location = useLocation()
  const next = location.state?.from || '/console'

  useEffect(() => {
    document.title = mode === 'signup' ? 'Create your account · KOPO' : 'Sign in to KOPO'
  }, [mode])

  if (user) return <Navigate to={next} replace />

  return (
    <div className="auth-page">
      <motion.main
        className="auth-main"
        initial={{ opacity: 0, y: 12 }} animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.35, ease: [0.22, 1, 0.36, 1] }}
      >
        <Link to="/" className="auth-logo" aria-label="KOPO home"><KopoMark size={44} /></Link>
        <h1 className="auth-title">{mode === 'signup' ? 'Create your KOPO account' : 'Sign in to KOPO'}</h1>
        <AuthForm
          mode={mode}
          onModeChange={m => navigate(m === 'signup' ? '/signup' : '/signin', { state: location.state, replace: true })}
          onSuccess={() => navigate(next, { replace: true })}
        />
        <footer className="auth-footer">
          <Link to="/">Home</Link>
          <span aria-hidden="true">·</span>
          <span>Accounts are stored by the KOPO server you connect to.</span>
        </footer>
      </motion.main>
    </div>
  )
}
