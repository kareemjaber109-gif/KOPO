import AnimatedValue from './AnimatedValue.jsx'

export default function StatCard({ label, value, sub, color, icon: Icon }) {
  return (
    <div className="stat-card" style={{ '--stat-color': color || 'var(--border)' }}>
      <div className="stat-card-top">
        <span className="stat-card-label">{label}</span>
        {Icon && <Icon size={16} color={color || 'var(--text-secondary)'} aria-hidden="true" />}
      </div>
      <div className="stat-card-value" style={{ color: color || 'var(--text-primary)' }}>
        <AnimatedValue value={value} />
      </div>
      {sub && <div className="stat-card-sub">{sub}</div>}
      <span className="stat-card-bar" aria-hidden="true" />
    </div>
  )
}
