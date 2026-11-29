// localStorage wrapper that never throws (private windows, blocked storage, sandboxed iframes).
export const safeStorage = {
  get(key) {
    try { return window.localStorage.getItem(key) } catch { return null }
  },
  set(key, value) {
    try { window.localStorage.setItem(key, value) } catch { /* storage unavailable */ }
  },
  remove(key) {
    try { window.localStorage.removeItem(key) } catch { /* storage unavailable */ }
  },
}
