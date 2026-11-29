import { Fragment, useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { motion, AnimatePresence, useInView, useScroll, useTransform, useSpring } from 'framer-motion'
import gsap from 'gsap'
import { ScrollTrigger } from 'gsap/ScrollTrigger'
import Lenis from 'lenis'
import {
  ArrowRight, Play, Cpu, GitBranch, Network, Activity, Lock, UserCheck,
  CheckCircle2, AlertTriangle, ChevronRight, Radar,
} from 'lucide-react'
import NetworkCanvas from './NetworkCanvas.jsx'
import KopoMark from '../components/KopoMark.jsx'
import { useAuth } from '../features/auth/AuthContext.jsx'
import {
  ATTACKS, PIPELINE, MODELS, DEMO_FLOWS, LAYERS, AGENT_FLOW, GUARDRAILS, RESULTS, STACK,
  SEVERITY_COLORS, severityFor,
} from './content.js'
import './landing.css'

gsap.registerPlugin(ScrollTrigger)

const ease = [0.22, 1, 0.36, 1]

const reveal = {
  hidden: { opacity: 0, y: 28 },
  show: (i = 0) => ({ opacity: 1, y: 0, transition: { duration: 0.7, ease, delay: i * 0.08 } }),
}

function prefersReducedMotion() {
  return typeof window !== 'undefined' && window.matchMedia('(prefers-reduced-motion: reduce)').matches
}

/* ── small pieces ─────────────────────────────────────────────────────────── */

function Logo({ size = 32 }) {
  return <span className="lp-logo"><KopoMark size={size} /></span>
}

function SectionHead({ eyebrow, title, text, center }) {
  return (
    <motion.div
      className={`lp-head ${center ? 'is-center' : ''}`}
      initial="hidden" whileInView="show" viewport={{ once: true, amount: 0.4 }}
    >
      <motion.span className="lp-eyebrow" variants={reveal} custom={0}>{eyebrow}</motion.span>
      <motion.h2 variants={reveal} custom={1}>{title}</motion.h2>
      {text && <motion.p variants={reveal} custom={2}>{text}</motion.p>}
    </motion.div>
  )
}

function CountUp({ value, fmt = 'int', duration = 1.6 }) {
  const ref = useRef(null)
  const inView = useInView(ref, { once: true, amount: 0.6 })
  const [v, setV] = useState(0)
  useEffect(() => {
    if (!inView) return
    if (prefersReducedMotion()) { setV(value); return }
    let raf, start
    const step = ts => {
      if (!start) start = ts
      const p = Math.min(1, (ts - start) / (duration * 1000))
      setV(value * (1 - Math.pow(1 - p, 3)))
      if (p < 1) raf = requestAnimationFrame(step)
    }
    raf = requestAnimationFrame(step)
    return () => cancelAnimationFrame(raf)
  }, [inView, value, duration])
  const out = fmt === 'f4' ? v.toFixed(4)
    : fmt === 'pct1' ? `${v.toFixed(1)}%`
    : fmt === 'm' ? `${v.toFixed(1)}M`
    : Math.round(v).toLocaleString('en-US')
  return <span ref={ref} className="tabular">{out}</span>
}

/* ── Nav ──────────────────────────────────────────────────────────────────── */

function Nav({ onJump }) {
  const { user, logout } = useAuth()
  const [scrolled, setScrolled] = useState(false)
  const [open, setOpen] = useState(false)
  useEffect(() => {
    const on = () => setScrolled(window.scrollY > 24)
    on(); window.addEventListener('scroll', on, { passive: true })
    return () => window.removeEventListener('scroll', on)
  }, [])
  const links = [['pipeline', 'How it works'], ['threats', 'Threats'], ['ensemble', 'Ensemble'], ['soc', 'Agentic SOC'], ['results', 'Results']]
  const go = id => { setOpen(false); onJump(id) }
  return (
    <header className={`lp-nav ${scrolled ? 'is-scrolled' : ''}`}>
      <div className="lp-container lp-nav-inner">
        <button className="lp-brand" onClick={() => onJump('top')} aria-label="KOPO home">
          <Logo size={32} /><span>KOPO</span><em>IDS</em>
        </button>
        <nav className={`lp-links ${open ? 'is-open' : ''}`}>
          {links.map(([id, label]) => <button key={id} onClick={() => go(id)}>{label}</button>)}
        </nav>
        <div className="lp-nav-right">
          {user ? (
            <>
              <span className="lp-nav-user" title={user.email}>
                <span className="lp-nav-avatar">{(user.name || '?').trim().charAt(0).toUpperCase()}</span>
                <span className="lp-nav-user-text">{user.name}<em>{user.role === 'admin' ? 'Admin' : 'User'}</em></span>
              </span>
              <Link to="/console" className="lp-btn lp-btn-outline lp-btn-sm">Open console</Link>
              <button type="button" className="lp-nav-signin" onClick={logout}>Sign out</button>
            </>
          ) : (
            <>
              <Link to="/signin" className="lp-nav-signin">Sign in</Link>
              <Link to="/signup" className="lp-btn lp-btn-outline lp-btn-sm">Sign up</Link>
            </>
          )}
          <button className={`lp-burger ${open ? 'is-open' : ''}`} onClick={() => setOpen(o => !o)} aria-label="Menu" aria-expanded={open}>
            <span /><span />
          </button>
        </div>
      </div>
    </header>
  )
}

/* ── Hero ─────────────────────────────────────────────────────────────────── */

const FEED_TEMPLATES = [
  ['10.0.4.21', '172.16.0.5:443', 'BENIGN', 0.99],
  ['185.220.101.5', '172.16.0.10:80', 'DDoS', 0.98],
  ['10.0.4.88', '172.16.0.12:53', 'BENIGN', 0.97],
  ['203.0.113.44', '172.16.0.10:22', 'BruteForce', 0.94],
  ['10.0.7.3', '172.16.0.20:443', 'BENIGN', 0.99],
  ['198.51.100.9', '172.16.0.15:8081', 'PortScan', 0.87],
  ['10.0.2.14', '172.16.0.9:3306', 'BENIGN', 0.96],
  ['10.0.9.77', '172.16.0.10:80', 'DoS', 0.93],
  ['192.0.2.66', '172.16.0.11:80', 'WebAttack', 0.9],
]

function LiveFeed() {
  const [rows, setRows] = useState(() => FEED_TEMPLATES.slice(0, 5).map((r, i) => ({ id: i, r })))
  useEffect(() => {
    if (prefersReducedMotion()) return
    let n = 5
    const t = setInterval(() => {
      const r = FEED_TEMPLATES[n % FEED_TEMPLATES.length]
      n += 1
      setRows(prev => [{ id: n, r }, ...prev].slice(0, 6))
    }, 1500)
    return () => clearInterval(t)
  }, [])
  return (
    <div className="lp-feed" aria-label="Simulated live detection feed">
      <div className="lp-feed-head">
        <span className="lp-dot-live" /> Live flow verdicts <span className="lp-feed-sim">simulated</span>
      </div>
      <ul>
        <AnimatePresence initial={false} mode="popLayout">
          {rows.map(({ id, r: [src, dst, label, conf] }) => {
            const attack = label !== 'BENIGN'
            const sev = severityFor(label, conf)
            return (
              <motion.li
                key={id} layout
                initial={{ opacity: 0, y: -14, backgroundColor: attack ? 'rgba(255,71,87,0.18)' : 'rgba(0,212,255,0.08)' }}
                animate={{ opacity: 1, y: 0, backgroundColor: 'rgba(0,0,0,0)' }}
                exit={{ opacity: 0, transition: { duration: 0.1 } }}
                transition={{ duration: 0.5, ease }}
              >
                <span className="mono dim">{src}</span>
                <ChevronRight size={12} className="dim" />
                <span className="mono dim lp-feed-dst">{dst}</span>
                <span className={`lp-tag ${attack ? 'is-attack' : ''}`} style={attack ? { '--c': SEVERITY_COLORS[sev] } : undefined}>{label}</span>
                <span className="mono lp-feed-conf">{conf.toFixed(2)}</span>
              </motion.li>
            )
          })}
        </AnimatePresence>
      </ul>
    </div>
  )
}

function Hero({ onJump }) {
  const ref = useRef(null)
  const { scrollYProgress } = useScroll({ target: ref, offset: ['start start', 'end start'] })
  const y = useTransform(scrollYProgress, [0, 1], [0, 140])
  const fade = useTransform(scrollYProgress, [0, 0.8], [1, 0])
  const words = ['Catch', 'the', 'attack', 'inside', 'the', 'flow.']
  return (
    <section id="top" ref={ref} className="lp-hero">
      <div className="lp-hero-bg"><NetworkCanvas /></div>
      <div className="lp-hero-vignette" />
      <motion.div className="lp-container lp-hero-grid" style={{ y, opacity: fade }}>
        <div>
          <h1 className="lp-hero-title">
            {words.map((w, i) => (
              <Fragment key={i}>
                <span className="lp-word-mask">
                  <motion.span
                    className={w === 'attack' ? 'lp-grad-red' : w === 'flow.' ? 'lp-grad' : ''}
                    initial={{ y: '110%' }} animate={{ y: 0 }}
                    transition={{ duration: 0.9, ease, delay: 0.15 + i * 0.07 }}
                  >{w}</motion.span>
                </span>{' '}
              </Fragment>
            ))}
          </h1>
          <motion.p className="lp-hero-sub" initial={{ opacity: 0, y: 16 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.8, ease, delay: 0.7 }}>
            KOPO reads every network flow and decides in milliseconds whether it is normal traffic or one of
            five attacks. Four models vote, a severity score ranks the threat, and AI agents
            prepare the response — with a human approving every action.
          </motion.p>
          <motion.div className="lp-hero-ctas" initial={{ opacity: 0, y: 16 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.8, ease, delay: 0.85 }}>
            <Link to="/signup" className="lp-btn lp-btn-primary lp-btn-lg">Sign up for KOPO</Link>
            <Link to="/console" className="lp-btn lp-btn-outline lp-btn-lg">Open the console <ArrowRight size={16} /></Link>
            <button className="lp-btn lp-btn-text" onClick={() => onJump('ensemble')}><Play size={15} /> See it decide</button>
          </motion.div>
          <motion.dl className="lp-hero-stats" initial="hidden" animate="show">
            {[
              [2.3, 'm', 'network flows learned'],
              [69, 'int', 'features per flow'],
              [5, 'int', 'attack types'],
            ].map(([v, f, l], i) => (
              <motion.div key={l} variants={reveal} custom={i + 10}>
                <dt><CountUp value={v} fmt={f} /></dt><dd>{l}</dd>
              </motion.div>
            ))}
          </motion.dl>
        </div>
        <motion.div initial={{ opacity: 0, scale: 0.96, y: 20 }} animate={{ opacity: 1, scale: 1, y: 0 }} transition={{ duration: 1, ease, delay: 0.5 }}>
          <LiveFeed />
        </motion.div>
      </motion.div>
      <button className="lp-scroll-hint" onClick={() => onJump('pipeline')} aria-label="Scroll to how it works">
        <span />
      </button>
    </section>
  )
}

/* ── Pipeline (GSAP pinned scroll) ───────────────────────────────────────── */

function Pipeline() {
  const wrap = useRef(null)
  const track = useRef(null)
  useEffect(() => {
    if (prefersReducedMotion()) return
    const mm = gsap.matchMedia()
    mm.add('(min-width: 1101px) and (min-height: 640px)', () => {
      const steps = gsap.utils.toArray('.lp-step', track.current)
      const tl = gsap.timeline({
        scrollTrigger: {
          trigger: wrap.current, start: 'top top', end: () => `+=${steps.length * 420}`,
          scrub: 0.6, pin: true, anticipatePin: 1,
        },
      })
      tl.fromTo('.lp-pipe-fill', { scaleX: 0 }, { scaleX: 1, ease: 'none', duration: steps.length }, 0)
      tl.fromTo('.lp-pipe-packet', { left: '0%' }, { left: '100%', ease: 'none', duration: steps.length }, 0)
      steps.forEach((s, i) => {
        tl.fromTo(s, { opacity: 0.25, y: 30 }, { opacity: 1, y: 0, duration: 0.6 }, i * 0.95)
        tl.fromTo(s.querySelector('.lp-step-n'), { color: 'var(--lp-muted)' }, { color: 'var(--lp-cyan)', duration: 0.3 }, i * 0.95)
      })
      return () => tl.scrollTrigger?.kill()
    })
    mm.add('(max-width: 1100px), (max-height: 639px)', () => {
      gsap.utils.toArray('.lp-step', track.current).forEach(s => {
        gsap.fromTo(s, { opacity: 0, y: 30 }, { opacity: 1, y: 0, duration: 0.7, scrollTrigger: { trigger: s, start: 'top 85%' } })
      })
    })
    return () => mm.revert()
  }, [])
  return (
    <section id="pipeline" ref={wrap} className="lp-section lp-pipeline">
      <div className="lp-container">
        <SectionHead
          eyebrow="How it works"
          title={<>From raw connection to <span className="lp-grad">verdict</span> in six steps</>}
          text="Every flow takes the same path. Scroll to send one through the pipeline."
        />
        <div className="lp-pipe-rail" aria-hidden="true">
          <div className="lp-pipe-fill" />
          <div className="lp-pipe-packet" />
        </div>
        <ol ref={track} className="lp-steps">
          {PIPELINE.map(s => (
            <li key={s.n} className="lp-step">
              <span className="lp-step-n mono">{s.n}</span>
              <h3>{s.title}</h3>
              <p>{s.text}</p>
              <span className="lp-step-meta">{s.meta}</span>
            </li>
          ))}
        </ol>
      </div>
    </section>
  )
}

/* ── Threats ─────────────────────────────────────────────────────────────── */

function ThreatCard({ a, i }) {
  const ref = useRef(null)
  const onMove = e => {
    const el = ref.current; if (!el) return
    const r = el.getBoundingClientRect()
    const px = (e.clientX - r.left) / r.width, py = (e.clientY - r.top) / r.height
    el.style.setProperty('--rx', `${(0.5 - py) * 8}deg`)
    el.style.setProperty('--ry', `${(px - 0.5) * 10}deg`)
    el.style.setProperty('--mx', `${px * 100}%`)
    el.style.setProperty('--my', `${py * 100}%`)
  }
  const onLeave = () => { const el = ref.current; if (el) { el.style.setProperty('--rx', '0deg'); el.style.setProperty('--ry', '0deg') } }
  return (
    <motion.article
      ref={ref} className="lp-threat" style={{ '--c': SEVERITY_COLORS[a.sev] }}
      onPointerMove={onMove} onPointerLeave={onLeave}
      initial="hidden" whileInView="show" viewport={{ once: true, amount: 0.3 }} variants={reveal} custom={i}
    >
      <div className="lp-threat-top">
        <h3>{a.name}</h3>
        <span className="lp-sev">{a.range}</span>
      </div>
      <p>{a.desc}</p>
      <div className="lp-threat-bar" aria-label={`Base severity ${a.base} of 5`}>
        {[1, 2, 3, 4, 5].map(k => <span key={k} className={k <= a.base ? 'on' : ''} />)}
        <em className="mono">base {a.base}</em>
      </div>
      <code className="lp-threat-sig">{a.sig}</code>
    </motion.article>
  )
}

function Threats() {
  return (
    <section id="threats" className="lp-section">
      <div className="lp-container">
        <SectionHead
          eyebrow="Threat coverage"
          title={<>Five attack families. <span className="lp-grad">One severity scale.</span></>}
          text="Each class carries a base score for its typical impact. When the ensemble is more than 92% sure, severity rises one level."
        />
        <div className="lp-threat-grid">
          {ATTACKS.map((a, i) => <ThreatCard key={a.key} a={a} i={i} />)}
        </div>
      </div>
    </section>
  )
}

/* ── Ensemble demo ───────────────────────────────────────────────────────── */

const MODEL_ICONS = { rf: GitBranch, xgb: Cpu, lstm: Network, iso: Radar }

function Ensemble() {
  const [pick, setPick] = useState(0)
  const [phase, setPhase] = useState('idle') // idle | running | done
  const [revealed, setRevealed] = useState(0)
  const flow = DEMO_FLOWS[pick]
  const timers = useRef([])

  const clear = () => { timers.current.forEach(clearTimeout); timers.current = [] }
  useEffect(() => clear, [])

  const run = idx => {
    clear()
    setPick(idx); setPhase('running'); setRevealed(0)
    const fast = prefersReducedMotion()
    ;MODELS.forEach((_, i) => timers.current.push(setTimeout(() => setRevealed(i + 1), fast ? 0 : 450 + (i + 1) * 480)))
    timers.current.push(setTimeout(() => setPhase('done'), fast ? 0 : 450 + (MODELS.length + 1) * 480))
  }

  const attackVotes = flow.votes.filter(Boolean).length
  const isAttack = flow.attack !== 'BENIGN'
  const sev = severityFor(flow.attack, flow.conf)
  const willAlert = isAttack && flow.conf >= 0.75

  return (
    <section id="ensemble" className="lp-section lp-ensemble">
      <div className="lp-container">
        <SectionHead
          eyebrow="Interactive · ensemble voting"
          title={<>Four models. <span className="lp-grad">One verdict.</span></>}
          text="Pick a flow and watch the models vote. This is an illustration of the voting logic; the real engine runs in the console."
          center
        />
        <div className="lp-flow-picker" role="tablist" aria-label="Sample flows">
          {DEMO_FLOWS.map((f, i) => (
            <button key={f.label} role="tab" aria-selected={pick === i} className={pick === i ? 'is-active' : ''} onClick={() => run(i)}>
              {pick === i && <motion.span layoutId="flowpick" className="lp-flow-pick-bg" transition={{ type: 'spring', stiffness: 380, damping: 32 }} />}
              <span>{f.label}</span>
            </button>
          ))}
        </div>

        <div className="lp-ens-grid">
          <div className="lp-ens-flow">
            <div className="lp-card-label">Incoming flow</div>
            <dl>
              {Object.entries(flow.feats).map(([k, v]) => (
                <div key={k}><dt>{k}</dt><dd className="mono">{v}</dd></div>
              ))}
            </dl>
            <button className="lp-btn lp-btn-primary lp-btn-block" onClick={() => run(pick)} disabled={phase === 'running'}>
              {phase === 'running' ? 'Analysing…' : phase === 'done' ? 'Run again' : 'Analyse this flow'} <Activity size={15} />
            </button>
          </div>

          <div className="lp-ens-models">
            {MODELS.map((m, i) => {
              const Icon = MODEL_ICONS[m.key]
              const shown = revealed > i
              const vote = flow.votes[i]
              const label = m.key === 'xgb' ? flow.attack : m.key === 'iso' ? (vote ? 'ANOMALY' : 'NORMAL') : vote ? 'ATTACK' : 'BENIGN'
              return (
                <motion.div key={m.key} className={`lp-model ${shown ? (vote ? 'is-attack' : 'is-benign') : ''} ${phase === 'running' && !shown ? 'is-thinking' : ''}`} layout>
                  <div className="lp-model-icon"><Icon size={20} /></div>
                  <div className="lp-model-body">
                    <div className="lp-model-name">{m.name} <span>{m.role}</span></div>
                    <div className="lp-model-note">{m.note}</div>
                  </div>
                  <div className="lp-model-vote">
                    <AnimatePresence mode="wait">
                      {shown ? (
                        <motion.span key={label + pick} className="lp-vote" initial={{ scale: 0.5, opacity: 0 }} animate={{ scale: 1, opacity: 1 }} transition={{ type: 'spring', stiffness: 420, damping: 20 }}>
                          {label}
                        </motion.span>
                      ) : (
                        <motion.span key="wait" className="lp-vote is-wait" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}>
                          {phase === 'running' ? <span className="lp-dots"><i /><i /><i /></span> : '—'}
                        </motion.span>
                      )}
                    </AnimatePresence>
                  </div>
                </motion.div>
              )
            })}
          </div>

          <div className={`lp-verdict ${phase === 'done' ? (isAttack ? 'is-attack' : 'is-benign') : ''}`} style={{ '--c': SEVERITY_COLORS[sev] }}>
            <div className="lp-card-label">Ensemble verdict</div>
            <AnimatePresence mode="wait">
              {phase === 'done' ? (
                <motion.div key={`v${pick}`} initial={{ opacity: 0, y: 12 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0 }} transition={{ duration: 0.45, ease }}>
                  <div className="lp-verdict-main">{isAttack ? <AlertTriangle size={26} /> : <CheckCircle2 size={26} />}<span>{isAttack ? flow.attack : 'BENIGN'}</span></div>
                  <div className="lp-verdict-row"><span>Votes</span><b className="mono">{attackVotes} / {MODELS.length} attack</b></div>
                  <div className="lp-verdict-row"><span>Confidence</span><b className="mono">{flow.conf.toFixed(3)}</b></div>
                  <div className="lp-conf-bar"><motion.span initial={{ width: 0 }} animate={{ width: `${flow.conf * 100}%` }} transition={{ duration: 0.9, ease }} /><i style={{ left: '75%' }} title="Alert threshold 0.75" /><i style={{ left: '92%' }} title="Severity bump 0.92" /></div>
                  <div className="lp-verdict-row"><span>Severity</span><b className="lp-sev-chip">{sev}</b></div>
                  <div className="lp-verdict-foot">{willAlert ? 'Alert raised and queued for analyst triage.' : isAttack ? 'Below 0.75 — logged, no alert.' : 'Logged as normal traffic.'}</div>
                </motion.div>
              ) : (
                <motion.div key="idle" className="lp-verdict-idle" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}>
                  {phase === 'running' ? 'Collecting votes…' : 'Run a flow to see the verdict.'}
                </motion.div>
              )}
            </AnimatePresence>
          </div>
        </div>
      </div>
    </section>
  )
}

/* ── Architecture ────────────────────────────────────────────────────────── */

function Architecture() {
  return (
    <section className="lp-section">
      <div className="lp-container lp-arch">
        <SectionHead
          eyebrow="Architecture"
          title={<>Layered, so each part <span className="lp-grad">does one job</span></>}
          text="Each layer talks only to its neighbours through a clear interface. The dashed layer is the next phase."
        />
        <div className="lp-layers">
          {LAYERS.map((l, i) => (
            <motion.div
              key={l.name} className={`lp-layer ${l.status === 'planned' ? 'is-planned' : ''}`}
              initial={{ opacity: 0, x: 40, rotateX: 20 }} whileInView={{ opacity: 1, x: 0, rotateX: 0 }}
              viewport={{ once: true, amount: 0.5 }} transition={{ duration: 0.7, ease, delay: i * 0.08 }}
            >
              <span className="lp-layer-idx mono">L{i + 1}</span>
              <div><h3>{l.name}</h3><p>{l.detail}</p></div>
              <span className={`lp-status ${l.status}`}>{l.status === 'live' ? 'Implemented' : 'Planned'}</span>
            </motion.div>
          ))}
        </div>
      </div>
    </section>
  )
}

/* ── Agentic SOC ─────────────────────────────────────────────────────────── */

function AgenticSOC() {
  const ref = useRef(null)
  const { scrollYProgress } = useScroll({ target: ref, offset: ['start 75%', 'end 60%'] })
  const line = useSpring(scrollYProgress, { stiffness: 120, damping: 30 })
  return (
    <section id="soc" className="lp-section lp-soc">
      <div className="lp-container lp-soc-grid">
        <div>
          <SectionHead
            eyebrow="Agentic AI SOC"
            title={<>Agents do the legwork. <span className="lp-grad">Humans hold the keys.</span></>}
            text="KOPO's agents triage, investigate and draft the response. Nothing that changes the network runs without an analyst's approval, and every step is logged."
          />
          <motion.ul className="lp-guards" initial="hidden" whileInView="show" viewport={{ once: true, amount: 0.3 }}>
            {GUARDRAILS.map((g, i) => (
              <motion.li key={g} variants={reveal} custom={i}><Lock size={14} /> {g}</motion.li>
            ))}
          </motion.ul>
        </div>
        <div ref={ref} className="lp-timeline">
          <div className="lp-timeline-rail"><motion.div style={{ scaleY: line }} /></div>
          {AGENT_FLOW.map((s, i) => (
            <motion.div
              key={s.who} className={`lp-tl-item ${s.human ? 'is-human' : ''}`}
              initial={{ opacity: 0, x: 24 }} whileInView={{ opacity: 1, x: 0 }} viewport={{ once: true, amount: 0.8 }}
              transition={{ duration: 0.55, ease }}
            >
              <span className="lp-tl-dot">{s.human ? <UserCheck size={14} /> : i + 1}</span>
              <div><b>{s.who}</b><p>{s.what}</p></div>
            </motion.div>
          ))}
        </div>
      </div>
    </section>
  )
}

/* ── Results ─────────────────────────────────────────────────────────────── */

function Results() {
  return (
    <section id="results" className="lp-section">
      <div className="lp-container">
        <SectionHead
          eyebrow="Results, honestly reported"
          title={<>Strong in the lab. <span className="lp-grad">Measured outside it.</span></>}
          text="Model selection used only the validation block. We also tested on a different year's dataset to see how it holds up — and we report what we found."
          center
        />
        <div className="lp-results">
          {RESULTS.map((r, i) => (
            <motion.div key={r.label} className="lp-result" initial="hidden" whileInView="show" viewport={{ once: true, amount: 0.4 }} variants={reveal} custom={i}>
              <div className="lp-result-v"><CountUp value={r.value} fmt={r.fmt} /></div>
              <div className="lp-result-l">{r.label}</div>
              <div className="lp-result-s">{r.sub}</div>
            </motion.div>
          ))}
        </div>
        <motion.div className="lp-note" initial={{ opacity: 0, y: 20 }} whileInView={{ opacity: 1, y: 0 }} viewport={{ once: true }} transition={{ duration: 0.6, ease }}>
          <AlertTriangle size={18} />
          <p>
            <b>Status: research baseline, not certified.</b> Accuracy is high on CIC-IDS2017, but traffic from
            CSE-CIC-IDS2018 looks very different, and detection drops there. The anomaly layer and the review
            queue exist for exactly that gap. Full audit in <code>reports/run_clean_benchmark_v1</code>.
          </p>
        </motion.div>
      </div>
    </section>
  )
}

/* ── Stack + CTA + footer ────────────────────────────────────────────────── */

function Stack() {
  const items = [...STACK, ...STACK]
  return (
    <section className="lp-stack" aria-label="Technology stack">
      <div className="lp-marquee"><div className="lp-marquee-track">{items.map((s, i) => <span key={i}>{s}</span>)}</div></div>
    </section>
  )
}

function CTA() {
  return (
    <section className="lp-section lp-cta">
      <div className="lp-container">
        <motion.div className="lp-cta-card" initial={{ opacity: 0, scale: 0.96 }} whileInView={{ opacity: 1, scale: 1 }} viewport={{ once: true, amount: 0.5 }} transition={{ duration: 0.8, ease }}>
          <div className="lp-cta-glow" />
          <h2>Start triaging in minutes</h2>
          <p>Users get the overview and the alert queue. Admins also run detections, manage incidents and approve agent actions.</p>
          <div className="lp-hero-ctas is-center">
            <Link to="/signup" className="lp-btn lp-btn-primary lp-btn-lg">Create an account</Link>
            <Link to="/signin" className="lp-btn lp-btn-outline lp-btn-lg">Sign in</Link>
          </div>
        </motion.div>
      </div>
    </section>
  )
}

function Footer() {
  return (
    <footer className="lp-footer">
      <div className="lp-container lp-footer-inner">
        <div className="lp-brand is-static"><Logo size={26} /><span>KOPO</span><em>IDS</em></div>
        <p>AI-based network intrusion detection · Machine Learning course project & cybersecurity portfolio · © 2026</p>
        <nav className="lp-footer-links" aria-label="Account">
          <Link to="/signin">Sign in</Link>
          <Link to="/signup">Sign up</Link>
          <Link to="/console">Console</Link>
        </nav>
      </div>
    </footer>
  )
}

/* ── Page ────────────────────────────────────────────────────────────────── */

export default function Landing() {
  const lenisRef = useRef(null)
  const { scrollYProgress } = useScroll()
  const progress = useSpring(scrollYProgress, { stiffness: 200, damping: 40 })

  useEffect(() => {
    document.title = 'KOPO — AI Network Intrusion Detection'
    document.documentElement.classList.add('lp-root')
    if (prefersReducedMotion()) return () => document.documentElement.classList.remove('lp-root')
    const lenis = new Lenis({ duration: 1.1, smoothWheel: true })
    lenisRef.current = lenis
    lenis.on('scroll', ScrollTrigger.update)
    const tick = time => lenis.raf(time * 1000)
    gsap.ticker.add(tick)
    gsap.ticker.lagSmoothing(0)
    return () => {
      gsap.ticker.remove(tick)
      lenis.destroy()
      lenisRef.current = null
      document.documentElement.classList.remove('lp-root')
    }
  }, [])

  const jump = id => {
    const target = id === 'top' ? 0 : document.getElementById(id)
    if (lenisRef.current) lenisRef.current.scrollTo(target, { offset: -70 })
    else if (target === 0) window.scrollTo({ top: 0 })
    else target?.scrollIntoView()
  }

  return (
    <div className="lp">
      <motion.div className="lp-progress" style={{ scaleX: progress }} />
      <Nav onJump={jump} />
      <main>
        <Hero onJump={jump} />
        <Pipeline />
        <Threats />
        <Ensemble />
        <Architecture />
        <AgenticSOC />
        <Results />
        <Stack />
        <CTA />
      </main>
      <Footer />
    </div>
  )
}
