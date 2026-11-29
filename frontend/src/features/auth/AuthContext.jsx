import { createContext, useContext, useState, useEffect } from 'react'
import { api } from '../../lib/api/client.ts'
import { normalizeRole } from '../../lib/permissions'

const AuthContext = createContext(null)

// Sessions saved by older builds (tier1/tier2/lead roles, old demo accounts) are
// cleared once, so everyone starts signed out and sees Sign in / Sign up.
const SESSION_SCHEMA = '3'
try {
  if (localStorage.getItem('kopo_session_schema') !== SESSION_SCHEMA) {
    ['kopo_auth_token', 'kopo_auth_user', 'kopo_auth_logged_out'].forEach(k => localStorage.removeItem(k))
    localStorage.setItem('kopo_session_schema', SESSION_SCHEMA)
  }
} catch {
  // storage unavailable: nothing to clear
}

export function AuthProvider({ children }) {
  const [user, setUser] = useState(() => {
    try {
      if (localStorage.getItem('kopo_auth_logged_out') === 'true') {
        return null
      }
      const stored = localStorage.getItem('kopo_auth_user')
      // Nobody is signed in by default; a session needs both a user and a token.
      return stored && localStorage.getItem('kopo_auth_token') ? JSON.parse(stored) : null
    } catch {
      return null
    }
  })

  const [token, setToken] = useState(() => {
    try {
      return localStorage.getItem('kopo_auth_token') || null
    } catch {
      return null
    }
  })

  const [isAuthModalOpen, setIsAuthModalOpen] = useState(false)
  const [authMode, setAuthMode] = useState('login') // 'login' | 'signup'

  useEffect(() => {
    try {
      if (user) {
        localStorage.setItem('kopo_auth_user', JSON.stringify(user))
        localStorage.removeItem('kopo_auth_logged_out')
      } else {
        localStorage.removeItem('kopo_auth_user')
      }
    } catch {
      // ignore storage errors
    }
  }, [user])

  useEffect(() => {
    try {
      if (token) {
        localStorage.setItem('kopo_auth_token', token)
      } else {
        localStorage.removeItem('kopo_auth_token')
      }
    } catch {
      // ignore storage errors
    }
  }, [token])

  // Verify existing bearer token with backend on startup if present
  useEffect(() => {
    if (!token) return
    let cancelled = false
    api.authMe(token)
      .then(freshUser => {
        if (!cancelled && freshUser) {
          setUser({ ...freshUser, role: normalizeRole(freshUser.role) })
        }
      })
      .catch(err => {
        if (!cancelled && err && typeof err.status === 'number' && err.status === 401) {
          setUser(null)
          setToken(null)
        }
      })
    return () => { cancelled = true }
  }, [])

  // Write the session to storage right away (not in an effect): pages that mount after
  // sign-in fire their first API calls before effects run, and need the token already there.
  function persistSession(nextUser, nextToken) {
    try {
      if (nextToken) {
        localStorage.setItem('kopo_auth_token', nextToken)
        localStorage.setItem('kopo_auth_user', JSON.stringify(nextUser))
        localStorage.removeItem('kopo_auth_logged_out')
      } else {
        localStorage.removeItem('kopo_auth_token')
        localStorage.removeItem('kopo_auth_user')
      }
    } catch {
      // storage unavailable: the session lives in memory only
    }
    setUser(nextUser)
    setToken(nextToken)
  }

  // A 401 for the token we currently hold ends the session and asks to sign in again.
  // 401s from requests sent with an older token (or none) are ignored.
  useEffect(() => {
    const onUnauthorized = e => {
      let current = null
      try { current = localStorage.getItem('kopo_auth_token') } catch { /* ignore */ }
      if (!current || (e.detail?.token && e.detail.token !== current)) return
      persistSession(null, null)
      setAuthMode('login')
      setIsAuthModalOpen(true)
    }
    window.addEventListener('kopo:unauthorized', onUnauthorized)
    return () => window.removeEventListener('kopo:unauthorized', onUnauthorized)
  }, [])

  const withRole = u => (u ? { ...u, role: normalizeRole(u.role) } : u)

  async function login({ email, password }) {
    const res = await api.authLogin({ email, password })
    persistSession(withRole(res.user), res.token)
    setIsAuthModalOpen(false)
    return res
  }

  // Everyone signs up as a "user". An invite code (from the server admin) creates an "admin".
  async function signup({ name, email, password, confirmPassword, inviteCode }) {
    const code = (inviteCode || '').trim()
    const res = await api.authRegister({
      name,
      email,
      password,
      confirm_password: confirmPassword,
      portal: code ? 'admin' : 'user',
      invite_code: code || undefined,
    })
    persistSession(withRole(res.user), res.token)
    setIsAuthModalOpen(false)
    return res
  }

  function logout() {
    try {
      localStorage.setItem('kopo_auth_logged_out', 'true')
    } catch {
      // ignore
    }
    persistSession(null, null)
  }

  function openAuth(mode = 'login') {
    setAuthMode(mode)
    setIsAuthModalOpen(true)
  }

  function closeAuth() {
    setIsAuthModalOpen(false)
  }

  const isAdmin = Boolean(user && normalizeRole(user.role) === 'admin')

  return (
    <AuthContext.Provider value={{
      user,
      token,
      isAdmin,
      login,
      signup,
      logout,
      isAuthModalOpen,
      authMode,
      setAuthMode,
      openAuth,
      closeAuth,
    }}>
      {children}
    </AuthContext.Provider>
  )
}

export function useAuth() {
  const ctx = useContext(AuthContext)
  if (!ctx) throw new Error('useAuth must be used within AuthProvider')
  return ctx
}
