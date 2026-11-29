import { useEffect, useRef } from 'react'

/**
 * Animated network background: nodes, links and packets travelling between them.
 * Cyan packets = benign flows. Red packets = attacks; when they arrive, KOPO
 * "catches" them with a ring pulse. Pauses when off-screen; static under reduced motion.
 */
export default function NetworkCanvas({ density = 1, className = '' }) {
  const ref = useRef(null)

  useEffect(() => {
    const canvas = ref.current
    const ctx = canvas.getContext('2d')
    const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches
    let w = 0, h = 0, dpr = 1, raf = 0, visible = true
    let nodes = [], links = [], packets = [], rings = []
    const mouse = { x: -9999, y: -9999 }

    function build() {
      const rect = canvas.getBoundingClientRect()
      w = rect.width; h = rect.height
      dpr = Math.min(window.devicePixelRatio || 1, 2)
      canvas.width = w * dpr; canvas.height = h * dpr
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
      const count = Math.round(Math.min(90, Math.max(28, (w * h) / 16000)) * density)
      nodes = Array.from({ length: count }, () => ({
        x: Math.random() * w,
        y: Math.random() * h,
        vx: (Math.random() - 0.5) * 0.12,
        vy: (Math.random() - 0.5) * 0.12,
        r: Math.random() * 1.6 + 1,
        hub: Math.random() < 0.1,
      }))
      links = []
      const maxD = Math.min(190, Math.max(120, w / 8))
      for (let i = 0; i < nodes.length; i++) {
        const near = []
        for (let j = 0; j < nodes.length; j++) {
          if (i === j) continue
          const d = Math.hypot(nodes[i].x - nodes[j].x, nodes[i].y - nodes[j].y)
          if (d < maxD) near.push([d, j])
        }
        near.sort((a, b) => a[0] - b[0]).slice(0, 3).forEach(([, j]) => {
          if (i < j || !links.some(l => l.a === j && l.b === i)) links.push({ a: i, b: j })
        })
      }
      packets = []
      rings = []
    }

    function spawn() {
      if (!links.length) return
      const l = links[(Math.random() * links.length) | 0]
      const attack = Math.random() < 0.16
      const forward = Math.random() < 0.5
      packets.push({ a: forward ? l.a : l.b, b: forward ? l.b : l.a, t: 0, s: 0.004 + Math.random() * 0.008, attack })
    }

    function draw() {
      ctx.clearRect(0, 0, w, h)

      // move nodes gently
      for (const n of nodes) {
        if (!reduce) {
          n.x += n.vx; n.y += n.vy
          if (n.x < 0 || n.x > w) n.vx *= -1
          if (n.y < 0 || n.y > h) n.vy *= -1
        }
      }

      // links
      for (const l of links) {
        const A = nodes[l.a], B = nodes[l.b]
        const mx = (A.x + B.x) / 2, my = (A.y + B.y) / 2
        const md = Math.hypot(mx - mouse.x, my - mouse.y)
        const glow = md < 180 ? 1 - md / 180 : 0
        ctx.strokeStyle = `rgba(145, 152, 161, ${0.08 + glow * 0.25})`
        ctx.lineWidth = 1
        ctx.beginPath(); ctx.moveTo(A.x, A.y); ctx.lineTo(B.x, B.y); ctx.stroke()
      }

      // nodes
      for (const n of nodes) {
        const md = Math.hypot(n.x - mouse.x, n.y - mouse.y)
        const glow = md < 160 ? 1 - md / 160 : 0
        ctx.fillStyle = n.hub ? `rgba(201, 209, 217, ${0.75 + glow * 0.25})` : `rgba(110, 118, 129, ${0.5 + glow * 0.4})`
        ctx.beginPath(); ctx.arc(n.x, n.y, n.r + (n.hub ? 1.2 : 0) + glow * 1.5, 0, Math.PI * 2); ctx.fill()
        if (n.hub) {
          ctx.strokeStyle = 'rgba(145, 152, 161, 0.25)'
          ctx.beginPath(); ctx.arc(n.x, n.y, n.r + 6, 0, Math.PI * 2); ctx.stroke()
        }
      }

      // packets
      if (!reduce && Math.random() < 0.35 && packets.length < 70) spawn()
      packets = packets.filter(p => {
        p.t += p.s
        const A = nodes[p.a], B = nodes[p.b]
        const x = A.x + (B.x - A.x) * p.t, y = A.y + (B.y - A.y) * p.t
        const color = p.attack ? '248, 81, 73' : '68, 147, 248'
        const tail = 0.06
        const tx = A.x + (B.x - A.x) * Math.max(0, p.t - tail), ty = A.y + (B.y - A.y) * Math.max(0, p.t - tail)
        const grad = ctx.createLinearGradient(tx, ty, x, y)
        grad.addColorStop(0, `rgba(${color}, 0)`)
        grad.addColorStop(1, `rgba(${color}, 0.9)`)
        ctx.strokeStyle = grad; ctx.lineWidth = p.attack ? 2.2 : 1.6
        ctx.beginPath(); ctx.moveTo(tx, ty); ctx.lineTo(x, y); ctx.stroke()
        ctx.fillStyle = `rgba(${color}, 1)`
        ctx.beginPath(); ctx.arc(x, y, p.attack ? 2.6 : 1.8, 0, Math.PI * 2); ctx.fill()
        if (p.t >= 1) {
          if (p.attack) rings.push({ x: B.x, y: B.y, r: 2, a: 1 })
          return false
        }
        return true
      })

      // "caught" rings
      rings = rings.filter(r => {
        r.r += 0.9; r.a -= 0.018
        ctx.strokeStyle = `rgba(248, 81, 73, ${Math.max(0, r.a)})`
        ctx.lineWidth = 1.5
        ctx.beginPath(); ctx.arc(r.x, r.y, r.r, 0, Math.PI * 2); ctx.stroke()
        ctx.strokeStyle = `rgba(68, 147, 248, ${Math.max(0, r.a * 0.6)})`
        ctx.beginPath(); ctx.arc(r.x, r.y, r.r * 0.55, 0, Math.PI * 2); ctx.stroke()
        return r.a > 0
      })

      if (!reduce && visible) raf = requestAnimationFrame(draw)
    }

    build()
    if (reduce) {
      for (let i = 0; i < 30; i++) spawn()
      packets.forEach(p => { p.t = Math.random() })
    }
    draw()

    const onResize = () => { build(); if (reduce) draw() }
    const onMove = e => {
      const rect = canvas.getBoundingClientRect()
      mouse.x = e.clientX - rect.left; mouse.y = e.clientY - rect.top
    }
    const onLeave = () => { mouse.x = -9999; mouse.y = -9999 }
    const io = new IntersectionObserver(([entry]) => {
      const was = visible
      visible = entry.isIntersecting
      if (visible && !was && !reduce) { cancelAnimationFrame(raf); raf = requestAnimationFrame(draw) }
    })
    io.observe(canvas)
    window.addEventListener('resize', onResize)
    window.addEventListener('pointermove', onMove)
    document.addEventListener('pointerleave', onLeave)
    return () => {
      cancelAnimationFrame(raf)
      io.disconnect()
      window.removeEventListener('resize', onResize)
      window.removeEventListener('pointermove', onMove)
      document.removeEventListener('pointerleave', onLeave)
    }
  }, [density])

  return <canvas ref={ref} className={className} aria-hidden="true" style={{ width: '100%', height: '100%', display: 'block' }} />
}
