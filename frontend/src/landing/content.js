// Content for the KOPO landing page. Numbers come from the project docs and
// reports/run_clean_benchmark_v1/REPORT.md — keep them in sync with the real run.

export const SEVERITY_COLORS = {
  Low: 'var(--sev-low)',
  Medium: 'var(--sev-medium)',
  High: 'var(--sev-high)',
  Critical: 'var(--sev-critical)',
  None: 'var(--sev-info)',
}

export const ATTACKS = [
  { key: 'DDoS', name: 'DDoS', base: 5, range: 'Critical', sev: 'Critical', desc: 'Distributed flooding from many sources at once to knock a service offline.', sig: 'Flow Packets/s ↑↑ · many sources' },
  { key: 'DoS', name: 'DoS', base: 4, range: 'High → Critical', sev: 'High', desc: 'Flooding a target from a single source to exhaust its resources.', sig: 'SYN Flag Count ↑ · tiny packets' },
  { key: 'BruteForce', name: 'BruteForce', base: 3, range: 'Medium → High', sev: 'Medium', desc: 'Credential guessing against services such as SSH and FTP.', sig: 'Port 22 / 21 · repeated short flows' },
  { key: 'WebAttack', name: 'WebAttack', base: 3, range: 'Medium → High', sev: 'Medium', desc: 'SQL injection, cross-site scripting and web login brute force.', sig: 'Port 80 / 443 · odd payload sizes' },
  { key: 'PortScan', name: 'PortScan', base: 2, range: 'Low → Medium', sev: 'Low', desc: 'Reconnaissance: probing a host for open ports and exposed services.', sig: 'Many ports · 1–2 packet flows' },
]

export const PIPELINE = [
  { n: '01', title: 'Flow capture', text: 'Each network connection becomes one flow record: packet counts, byte rates, flags and inter-arrival times.', meta: '69 statistical features' },
  { n: '02', title: 'Preprocessing', text: 'Identifiers are dropped, inf/NaN cleaned, duplicates removed, then features are scaled with the training-set StandardScaler.', meta: 'SMOTE balances rare attacks' },
  { n: '03', title: 'Parallel inference', text: 'Random Forest, XGBoost, an LSTM over a 20-flow sequence and an Isolation Forest each look at the same flow independently.', meta: '4 models · 1 flow' },
  { n: '04', title: 'Ensemble vote', text: 'Votes are combined into one verdict. XGBoost supplies the most specific attack label; the confidence is calibrated.', meta: 'Majority vote + calibration' },
  { n: '05', title: 'Severity scoring', text: 'Every attack type has a base score. Confidence above 0.92 bumps the severity one level; benign flows score 0.', meta: 'Low → Critical' },
  { n: '06', title: 'Alert & response', text: 'Attacks with confidence ≥ 0.75 become alerts. Analysts triage them; agents propose actions that a human approves.', meta: 'Human in the loop' },
]

export const MODELS = [
  { key: 'rf', name: 'Random Forest', role: 'Binary guard', out: 'BENIGN / ATTACK', note: 'Hundreds of decision trees. Robust, fast, hard to fool with one odd feature.' },
  { key: 'xgb', name: 'XGBoost', role: 'Multi-class specialist', out: '8 classes', note: 'Gradient-boosted trees that name the exact attack type.' },
  { key: 'lstm', name: 'LSTM', role: 'Sequence reader', out: 'BENIGN / ATTACK', note: 'Reads 20 flows in order, so it sees attacks that unfold over time.' },
  { key: 'iso', name: 'Isolation Forest', role: 'Anomaly detector', out: 'NORMAL / ANOMALY', note: 'Learns what normal traffic looks like and flags flows that do not fit, including attacks it never saw.' },
]

// Illustrative flows for the interactive ensemble demo (simulated, not live inference).
export const DEMO_FLOWS = [
  { label: 'DDoS', attack: 'DDoS', votes: [true, true, true, true], conf: 0.982, feats: { 'Flow Packets/s': '48,210', 'Total Fwd Packets': '5,000', 'SYN Flag Count': '5,000', 'Dst Port': '80' } },
  { label: 'PortScan', attack: 'PortScan', votes: [true, true, false, true], conf: 0.874, feats: { 'Flow Duration': '42 µs', 'Total Fwd Packets': '1', 'Dst Port': '8081', 'Bwd Packets': '1' } },
  { label: 'SSH brute force', attack: 'BruteForce', votes: [true, true, true, false], conf: 0.941, feats: { 'Dst Port': '22', 'Flow Duration': '1.9 s', 'Fwd Packets': '22', 'PSH Flag Count': '1' } },
  { label: 'Web login attack', attack: 'WebAttack', votes: [true, true, false, true], conf: 0.857, feats: { 'Dst Port': '80', 'Fwd Packets': '38', 'Avg Packet Size': '611 B', 'Flow Duration': '4.2 s' } },
  { label: 'Normal HTTPS', attack: 'BENIGN', votes: [false, false, false, false], conf: 0.991, feats: { 'Dst Port': '443', 'Flow Duration': '50 ms', 'Fwd / Bwd Packets': '10 / 8', 'ACK Flag Count': '8' } },
]

export const BASE_SCORE = { PortScan: 2, BruteForce: 3, WebAttack: 3, DoS: 4, DDoS: 5 }
const LEVELS = ['None', 'Low', 'Medium', 'High', 'Critical']

export function severityFor(attack, conf) {
  if (attack === 'BENIGN') return 'None'
  const base = BASE_SCORE[attack] ?? 3
  // base 2 → Low, 3 → Medium, 4 → High, 5 → Critical
  let idx = Math.min(4, Math.max(1, base - 1))
  if (conf > 0.92) idx = Math.min(4, idx + 1)
  return LEVELS[idx]
}

export const LAYERS = [
  { name: 'Data layer', detail: 'CIC-IDS2017 flows → cleaning → scaling → SMOTE', status: 'live' },
  { name: 'ML detection layer', detail: 'Random Forest · XGBoost · LSTM → ensemble vote → severity', status: 'live' },
  { name: 'Anomaly layer', detail: 'Isolation Forest + autoencoder flag traffic no class explains', status: 'live' },
  { name: 'API & storage', detail: 'FastAPI · token auth & roles · PostgreSQL / SQLite', status: 'live' },
  { name: 'SOC console', detail: 'Alerts · incidents · live detection · drift · approvals', status: 'live' },
  { name: 'Agentic AI SOC', detail: 'Orchestrator · triage · investigation · response · reporting agents', status: 'planned' },
]

export const AGENT_FLOW = [
  { who: 'Detection engine', what: 'Stores a new alert' },
  { who: 'Orchestrator', what: 'Opens an incident and assigns agents' },
  { who: 'Triage agent', what: 'Ranks priority, closes clear false positives with a reason' },
  { who: 'Investigation agent', what: 'IP reputation, geolocation, correlated alerts' },
  { who: 'Response agent', what: 'Proposes an action, e.g. block 12 source IPs' },
  { who: 'Human analyst', what: 'Approves or rejects — nothing runs without this', human: true },
  { who: 'Reporting agent', what: 'Writes the timeline, evidence and actions taken' },
]

export const GUARDRAILS = [
  'Human approval for every state-changing action',
  'Protected-asset allow-list (gateways, DNS, admins)',
  'Capped, auto-expiring blocks with rollback',
  'Least-privilege tools per agent',
  'Network content treated as data, never instructions',
  'Schema-validated agent outputs',
  'Full timestamped audit trail',
]

export const RESULTS = [
  { value: 0.9968, fmt: 'f4', label: 'Validation macro-F1', sub: '219,974 held-out CIC-IDS2017 flows' },
  { value: 80.6, fmt: 'pct1', label: 'Attack recall at the operating point', sub: 'with a 0.1165% false-positive rate' },
  { value: 49.6, fmt: 'pct1', label: 'Unseen attack tools caught', sub: '5,091 of 10,260 flows from tools never trained on' },
  { value: 162658, fmt: 'int', label: 'CSE-CIC-IDS2018 flows tested', sub: 'external hold-out to measure domain shift' },
]

export const STACK = ['Python 3.13', 'scikit-learn', 'XGBoost', 'PyTorch', 'FastAPI', 'SQLAlchemy', 'PostgreSQL', 'React 18', 'Vite', 'Framer Motion', 'GSAP', 'Recharts', 'Pydantic', 'Loguru']
