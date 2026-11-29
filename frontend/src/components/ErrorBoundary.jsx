import { Component } from 'react'

// Keeps one broken page (or a chunk that failed to download) from blanking the whole app.
export default class ErrorBoundary extends Component {
  constructor(props) {
    super(props)
    this.state = { error: null }
  }

  static getDerivedStateFromError(error) {
    return { error }
  }

  componentDidCatch(error, info) {
    console.error('KOPO UI error:', error, info?.componentStack)
  }

  render() {
    if (!this.state.error) return this.props.children
    const chunkFailed = /dynamically imported module|Loading chunk/i.test(String(this.state.error?.message))
    return (
      <div className="page-loading" role="alert" style={{ flexDirection: 'column', textAlign: 'center', padding: 24 }}>
        <div style={{ fontSize: 16, fontWeight: 700, color: 'var(--text-primary, #e8f0f8)' }}>
          {chunkFailed ? 'A new version is available.' : 'Something went wrong on this page.'}
        </div>
        <div style={{ maxWidth: 420 }}>
          {chunkFailed ? 'Reload to get the latest files.' : 'The rest of KOPO still works. Try reloading, or go back to the start.'}
        </div>
        <div style={{ display: 'flex', gap: 10, marginTop: 8 }}>
          <button onClick={() => window.location.reload()} className="sb-signin" style={{ padding: '0 18px' }}>Reload</button>
          <a href="#/" onClick={() => this.setState({ error: null })} className="sb-back" style={{ alignSelf: 'center' }}>Go home</a>
        </div>
      </div>
    )
  }
}
