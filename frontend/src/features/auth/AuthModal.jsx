import { useEffect } from 'react'
import { AnimatePresence, motion } from 'framer-motion'
import { X } from 'lucide-react'
import { useAuth } from './AuthContext'
import AuthForm from './AuthForm.jsx'

// Shown inside the console when the session expires (any API call returns 401).
export default function AuthModal() {
  const { isAuthModalOpen, authMode, setAuthMode, closeAuth } = useAuth()
  const mode = authMode === 'signup' ? 'signup' : 'signin'

  useEffect(() => {
    if (!isAuthModalOpen) return
    const onKey = e => { if (e.key === 'Escape') closeAuth() }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [isAuthModalOpen, closeAuth])

  return (
    <AnimatePresence>
      {isAuthModalOpen && (
        <motion.div className="overlay" onClick={closeAuth}
          initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}>
          <motion.div className="dialog" role="dialog" aria-modal="true" aria-labelledby="auth-dialog-title"
            onClick={e => e.stopPropagation()}
            initial={{ opacity: 0, y: 16, scale: 0.98 }} animate={{ opacity: 1, y: 0, scale: 1 }} exit={{ opacity: 0, y: 8 }}
            transition={{ duration: 0.2, ease: [0.22, 1, 0.36, 1] }}>
            <div className="dialog-header">
              <h2 id="auth-dialog-title">{mode === 'signup' ? 'Create your account' : 'Sign in to continue'}</h2>
              <button className="icon-btn" onClick={closeAuth} aria-label="Close"><X size={16} /></button>
            </div>
            <div className="dialog-body">
              <AuthForm mode={mode} onModeChange={m => setAuthMode(m === 'signup' ? 'signup' : 'login')} onSuccess={closeAuth} />
            </div>
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  )
}
