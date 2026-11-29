import { useEffect, useRef, useState } from 'react'

const NUM = /(\d+(?:\.\d+)?)/g

function reducedMotion() {
  return typeof window !== 'undefined' && window.matchMedia?.('(prefers-reduced-motion: reduce)').matches
}

/**
 * Counts every number inside a value up to its target ("18", "13 / 0", "86.9%").
 * Text without digits ("HEALTHY") is shown as is. When the value changes on a
 * refresh, the numbers glide from the old value to the new one.
 */
export default function AnimatedValue({ value, duration = 900 }) {
  const text = value === null || value === undefined ? '—' : String(value)
  const targets = (text.match(NUM) || []).map(Number)
  const from = useRef(targets.map(() => 0))
  const [current, setCurrent] = useState(reducedMotion() ? targets : targets.map(() => 0))

  useEffect(() => {
    if (!targets.length) return
    if (reducedMotion()) { setCurrent(targets); from.current = targets; return }
    const start = performance.now()
    const begin = targets.map((_, i) => from.current[i] ?? 0)
    let raf
    const tick = now => {
      const p = Math.min(1, (now - start) / duration)
      const e = 1 - Math.pow(1 - p, 3)
      setCurrent(targets.map((t, i) => begin[i] + (t - begin[i]) * e))
      if (p < 1) raf = requestAnimationFrame(tick)
      else from.current = targets
    }
    raf = requestAnimationFrame(tick)
    return () => cancelAnimationFrame(raf)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [text])

  if (!targets.length) return <>{text}</>
  let i = 0
  return (
    <>
      {text.split(NUM).map((part, k) => {
        if (!/^\d+(?:\.\d+)?$/.test(part)) return <span key={k}>{part}</span>
        const decimals = (part.split('.')[1] || '').length
        const n = current[i++] ?? 0
        return <span key={k} className="tabular-nums">{n.toFixed(decimals)}</span>
      })}
    </>
  )
}
