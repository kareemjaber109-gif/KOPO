// KOPO logo mark: a shield split by a flow line. Uses currentColor so it follows the theme.
export default function KopoMark({ size = 32, title = 'KOPO' }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" role="img" aria-label={title} className="kopo-mark">
      <path d="M16 2.5 5 6.6v8.2c0 7 4.6 12.3 11 14.7 6.4-2.4 11-7.7 11-14.7V6.6L16 2.5Z" fill="currentColor" />
      <path d="M8.5 16.5h4.2l2-4.6 3.1 9 2-4.4h3.7" fill="none" stroke="var(--mark-cut, #0d1117)" strokeWidth="2.1" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  )
}
