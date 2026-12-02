import { useState, useEffect, useCallback, lazy, Suspense } from 'react'
import { HashRouter, Routes, Route, Navigate, Link, useLocation } from 'react-router-dom'
import { AnimatePresence, motion } from 'framer-motion'
import { AlertTriangle, Lock } from 'lucide-react'
import ConsoleHeader from './components/ConsoleHeader.jsx'
import ErrorBoundary from './components/ErrorBoundary.jsx'
import { AuthProvider, useAuth } from './features/auth/AuthContext.jsx'
import AuthModal from './features/auth/AuthModal.jsx'
import { api } from './lib/api/client.ts'
import { safeStorage } from './lib/storage.js'
import { canSeePage } from './lib/permissions.js'

const Landing = lazy(() => import('./landing/Landing.jsx'))
const AuthPage = lazy(() => import('./pages/AuthPage.jsx'))
const Overview = lazy(() => import('./pages/Overview.jsx'))
const Alerts = lazy(() => import('./pages/Alerts.jsx'))
const Incidents = lazy(() => import('./pages/Incidents.jsx'))
const Detect = lazy(() => import('./pages/Detect.jsx'))
const Models = lazy(() => import('./pages/Models.jsx'))
const UnknownDrift = lazy(() => import('./pages/UnknownDrift.jsx'))
const AgentApprovals = lazy(() => import('./pages/AgentApprovals.jsx'))
const System = lazy(() => import('./pages/System.jsx'))

function Banner({ tone = 'attention', children }) {
  return (
    <div className={`flash flash-full flash-${tone}`} role="status">
      <AlertTriangle size={14} aria-hidden="true" />
      <span>{children}</span>
    </div>
  )
}

function PageFallback() {
  return (
    <div className="page-loading" role="status" aria-live="polite">
      <span className="spinner" aria-hidden="true" />
      <span>Loading…</span>
    </div>
  )
}

function NoAccess() {
  return (
    <div>
      <div className="blankslate">
        <Lock size={28} aria-hidden="true" />
        <h2>You don’t have access to this page</h2>
        <p>This section is for admins. Your account can use the Overview and the Alert queue.</p>
        <Link to="/console" className="btn">Go to Overview</Link>
      </div>
    </div>
  )
}

function Guard({ page, children }) {
  const { user } = useAuth()
  return canSeePage(user, page) ? children : <NoAccess />
}

function ConsoleLayout({ theme, toggleTheme }) {
  const location = useLocation()
  const { user } = useAuth()
  const [engineReady, setEngineReady] = useState(false)
  const [modelMeta, setModelMeta] = useState({ origin: 'unknown', runId: 'none', certified: true, runType: 'unknown' })
  const [apiError, setApiError] = useState('')

  useEffect(() => { document.title = 'Console · KOPO' }, [])

  // One banner for the whole console when the API is unreachable or failing.
  useEffect(() => {
    const onError = e => setApiError(e.detail?.message || 'The KOPO API is not responding.')
    const onOk = () => setApiError('')
    window.addEventListener('kopo:api-error', onError)
    window.addEventListener('kopo:api-ok', onOk)
    return () => { window.removeEventListener('kopo:api-error', onError); window.removeEventListener('kopo:api-ok', onOk) }
  }, [])

  const checkHealth = useCallback(async () => {
    try {
      const data = await api.health()
      setEngineReady(data.status === 'ok')
      setModelMeta({
        origin: data.model_origin || 'unknown',
        runId: data.run_id || 'none',
        certified: data.certified ?? false,
        runType: data.run_type || 'unknown',
      })
    } catch {
      setEngineReady(false)
      setModelMeta({ origin: 'offline', runId: 'none', certified: true, runType: 'offline' })
    }
  }, [])

  useEffect(() => {
    checkHealth()
    const t = setInterval(checkHealth, 15000)
    return () => clearInterval(t)
  }, [checkHealth])

  // The API needs a signed-in user for everything, so the console does too.
  if (!user) return <Navigate to="/signin" replace state={{ from: location.pathname }} />

  return (
    <div className="console-shell">
      <ConsoleHeader engineReady={engineReady} theme={theme} toggleTheme={toggleTheme} />

      {apiError && <Banner tone="danger">{apiError}</Banner>}
      {modelMeta.origin === 'synthetic' && (
        <Banner tone="danger">Synthetic model run [{modelMeta.runId}] is active: demo weights only.</Banner>
      )}
      {modelMeta.origin === 'real' && modelMeta.certified === false && (
        <Banner>Research baseline [{modelMeta.runId}]: not certified, CIC-IDS2017 traffic only.</Banner>
      )}

      <main className="console-main">
        <AnimatePresence mode="wait">
          <motion.div
            key={location.pathname}
            initial={{ opacity: 0, y: 8 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.22, ease: [0.22, 1, 0.36, 1] }}
          >
            <ErrorBoundary key={location.pathname}>
              <Suspense fallback={<PageFallback />}>
                <Routes location={location}>
                  <Route index element={<Overview />} />
                  <Route path="alerts" element={<Alerts />} />
                  <Route path="alerts/:id" element={<Alerts />} />
                  <Route path="incidents" element={<Guard page="incidents"><Incidents /></Guard>} />
                  <Route path="detect" element={<Guard page="detect"><Detect /></Guard>} />
                  <Route path="unknown" element={<Guard page="unknown"><UnknownDrift /></Guard>} />
                  <Route path="approvals" element={<Guard page="approvals"><AgentApprovals /></Guard>} />
                  <Route path="models" element={<Guard page="models"><Models /></Guard>} />
                  <Route path="system" element={<Guard page="system"><System /></Guard>} />
                  <Route path="*" element={<Navigate to="/console" replace />} />
                </Routes>
              </Suspense>
            </ErrorBoundary>
          </motion.div>
        </AnimatePresence>
      </main>
    </div>
  )
}

function ThemedRoutes() {
  const [theme, setTheme] = useState(() => safeStorage.get('kopo_theme') || 'dark')
  const location = useLocation()

  useEffect(() => { safeStorage.set('kopo_theme', theme) }, [theme])
  // The marketing page is always dark; the console and sign-in pages follow the chosen theme.
  useEffect(() => {
    document.documentElement.setAttribute('data-theme', location.pathname === '/' ? 'dark' : theme)
  }, [theme, location.pathname])

  const toggleTheme = useCallback(() => setTheme(prev => (prev === 'dark' ? 'light' : 'dark')), [])

  return (
    <Routes>
      <Route path="/" element={<Landing />} />
      <Route path="/signin" element={<AuthPage mode="signin" />} />
      <Route path="/signup" element={<AuthPage mode="signup" />} />
      <Route path="/login/*" element={<Navigate to="/signin" replace />} />
      <Route path="/console/*" element={<ConsoleLayout theme={theme} toggleTheme={toggleTheme} />} />
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  )
}

export default function App() {
  return (
    <AuthProvider>
      <HashRouter>
        <ErrorBoundary>
          <Suspense fallback={<PageFallback />}>
            <ThemedRoutes />
          </Suspense>
        </ErrorBoundary>
        <AuthModal />
      </HashRouter>
    </AuthProvider>
  )
}
