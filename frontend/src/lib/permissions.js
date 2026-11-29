// Mirrors src/api/security.py — the backend is the real gate; this only shapes the UI.
// Two roles: "user" sees Overview and the Alert queue; "admin" sees everything.
export const ROLE_RANK = { user: 1, admin: 2 }
export const ROLE_LABEL = { user: 'User', admin: 'Admin' }

const LEGACY = { tier1: 'user', tier2: 'user', lead: 'admin' }
export function normalizeRole(role) {
  if (!role) return 'user'
  if (LEGACY[role]) return LEGACY[role]
  return role === 'admin' ? 'admin' : 'user'
}

// action -> minimum role
export const PERMISSIONS = {
  'alerts.acknowledge': 'user',
  'notes.create': 'user',
  'incidents.view': 'admin',
  'incidents.aggregate': 'admin',
  'incidents.update': 'admin',
  'detect.run': 'admin',
  'flows.upload': 'admin',
  'approvals.sync': 'admin',
  'approvals.decide': 'admin',
  'users.manage': 'admin',
}

// console pages -> minimum role
export const PAGE_ROLE = {
  overview: 'user',
  alerts: 'user',
  incidents: 'admin',
  detect: 'admin',
  models: 'admin',
  unknown: 'admin',
  approvals: 'admin',
  system: 'admin',
}

export function rankOf(user) {
  return user ? ROLE_RANK[normalizeRole(user.role)] || 0 : 0
}

export function can(user, action) {
  const needed = PERMISSIONS[action]
  return Boolean(needed) && rankOf(user) >= ROLE_RANK[needed]
}

export function canSeePage(user, page) {
  const needed = PAGE_ROLE[page] || 'admin'
  return rankOf(user) >= ROLE_RANK[needed]
}

export function requiredRoleLabel(action) {
  return ROLE_LABEL[PERMISSIONS[action]] || 'Admin'
}
