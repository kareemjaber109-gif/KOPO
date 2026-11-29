import { useEffect, useRef, useState } from 'react'
import { Link, NavLink } from 'react-router-dom'
import { AnimatePresence, motion } from 'framer-motion'
import {
  Activity, Bell, GitMerge, Zap, BarChart2, GitBranch, CheckSquare, Server,
  Sun, Moon, LogOut, Home, ChevronDown,
} from 'lucide-react'
import { useAuth } from '../features/auth/AuthContext'
import { api } from '../lib/api/client'
import { canSeePage, ROLE_LABEL, normalizeRole } from '../lib/permissions'
import KopoMark from './KopoMark.jsx'

export const CONSOLE_TABS = [
  { page: 'overview', to: '/console', icon: Activity, label: 'Overview', end: true },
  { page: 'alerts', to: '/console/alerts', icon: Bell, label: 'Alerts' },
  { page: 'incidents', to: '/console/incidents', icon: GitMerge, label: 'Incidents' },
  { page: 'detect', to: '/console/detect', icon: Zap, label: 'Detection' },
  { page: 'models', to: '/console/models', icon: BarChart2, label: 'Models' },
  { page: 'unknown', to: '/console/unknown', icon: GitBranch, label: 'Drift' },
  { page: 'approvals', to: '/console/approvals', icon: CheckSquare, label: 'Approvals' },
  { page: 'system', to: '/console/system', icon: Server, label: 'System' },
]

function UserMenu({ user, theme, toggleTheme, logout }) {
  const [open, setOpen] = useState(false)
  const ref = useRef(null)
  useEffect(() => {
    if (!open) return
    const close = e => { if (!ref.current?.contains(e.target)) setOpen(false) }
    const esc = e => { if (e.key === 'Escape') setOpen(false) }
    document.addEventListener('mousedown', close)
    document.addEventListener('keydown', esc)
    return () => { document.removeEventListener('mousedown', close); document.removeEventListener('keydown', esc) }
  }, [open])
  const role = normalizeRole(user.role)
  return (
    <div className="menu-wrap" ref={ref}>
      <button className="avatar-btn" onClick={() => setOpen(o => !o)} aria-haspopup="menu" aria-expanded={open} aria-label="Account menu">
        <span className="avatar">{(user.name || '?').trim().charAt(0).toUpperCase()}</span>
        <ChevronDown size={14} />
      </button>
      <AnimatePresence>
        {open && (
          <motion.div className="menu" role="menu"
            initial={{ opacity: 0, y: -4, scale: 0.98 }} animate={{ opacity: 1, y: 0, scale: 1 }} exit={{ opacity: 0, y: -4 }}
            transition={{ duration: 0.14 }}>
            <div className="menu-header">
              Signed in as <strong>{user.name}</strong>
              <span className="muted">{user.email}</span>
              <span className={`Label ${role === 'admin' ? 'Label--attention' : ''}`}>{ROLE_LABEL[role]}</span>
            </div>
            <div className="menu-divider" />
            <button role="menuitem" className="menu-item" onClick={toggleTheme}>
              {theme === 'dark' ? <Sun size={15} /> : <Moon size={15} />} {theme === 'dark' ? 'Light theme' : 'Dark theme'}
            </button>
            <Link role="menuitem" className="menu-item" to="/"><Home size={15} /> KOPO home</Link>
            <div className="menu-divider" />
            <button role="menuitem" className="menu-item" onClick={logout}><LogOut size={15} /> Sign out</button>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  )
}

export default function ConsoleHeader({ engineReady, theme, toggleTheme }) {
  const { user, logout } = useAuth()
  const tabs = CONSOLE_TABS.filter(t => canSeePage(user, t.page))
  return (
    <header className="app-header">
      <div className="app-header-top">
        <Link to="/" className="app-brand" aria-label="KOPO home"><KopoMark size={30} /></Link>
        <nav className="breadcrumb" aria-label="Location">
          <Link to="/">KOPO</Link><span>/</span><Link to="/console"><strong>console</strong></Link>
        </nav>
        <span className={`engine-pill ${engineReady ? 'is-up' : ''}`} title={engineReady ? 'Detection engine online' : 'Detection engine offline'}>
          <i aria-hidden="true" /> {engineReady ? 'Engine online' : 'Engine offline'}
        </span>
        {api.isMock && <span className="Label Label--attention">Demo data</span>}
        <div className="app-header-spacer" />
        {user && <UserMenu user={user} theme={theme} toggleTheme={toggleTheme} logout={logout} />}
      </div>
      {user && (
        <nav className="underline-nav" aria-label="Console sections">
          {tabs.map(({ to, icon: Icon, label, end }) => (
            <NavLink key={to} to={to} end={end} className={({ isActive }) => `underline-nav-item ${isActive ? 'is-selected' : ''}`}>
              {({ isActive }) => (
                <>
                  <Icon size={16} aria-hidden="true" />
                  <span>{label}</span>
                  {isActive && <motion.span layoutId="tab-underline" className="underline-nav-bar" transition={{ type: 'spring', stiffness: 500, damping: 40 }} />}
                </>
              )}
            </NavLink>
          ))}
        </nav>
      )}
    </header>
  )
}
