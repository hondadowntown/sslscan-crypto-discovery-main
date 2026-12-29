// The next activity in the 5D methodology for each DISCOVER / DIAGNOSE / DESIGN / DRIVE screen.
// Shown at the end of the page as one action, so an analyst always knows where the work goes next.
// `to` is a tab id of App.jsx; `stage` is the module the next screen belongs to.
const INVENTORY_NEXT = {
  to: 'analytics', stage: '02 Discover', title: 'Check coverage and evidence',
  why: 'See which hosts had their encryption read, which are plaintext only and which could not be assessed, before diagnosing readiness.',
};

export const NEXT_STEPS = {
  // 02 Discover
  setup: { to: 'start', stage: '02 Discover', title: 'Run a scan', why: 'Once the collector has signed in, start the first scan of a saved scope.' },
  start: { to: 'history', stage: '02 Discover', title: 'Follow the scan', why: 'Watch progress, stop a scan or open its results in Scan History.' },
  history: { to: 'assets', stage: '02 Discover', title: 'Review the cryptographic library', why: 'Finished scans feed the CBOM Library: every scanned asset and the cryptography found on it.' },
  assets: { to: 'inventory', stage: '02 Discover', title: 'Explore the cryptographic inventory', why: 'Algorithms, certificates, keys and their dependencies, from the evidence of all scans.' },
  inventory: INVENTORY_NEXT,
  crypto_register: INVENTORY_NEXT,
  algorithm_inventory: INVENTORY_NEXT,
  protocol_inventory: INVENTORY_NEXT,
  certificate_inventory: INVENTORY_NEXT,
  cryptographic_keys: INVENTORY_NEXT,
  dependencies: INVENTORY_NEXT,
  analytics: { to: 'readiness', stage: '03 Diagnose', title: 'Diagnose PQC readiness', why: 'Discovery is in place: see how ready the estate is for post-quantum cryptography and why.' },
  // 03 Diagnose
  readiness: { to: 'compatibility', stage: '03 Diagnose', title: 'Assess compatibility', why: 'Check the evidence against the versioned classical and PQC criteria, host by host.' },
  compatibility: { to: 'register', stage: '03 Diagnose', title: 'Review the quantum risks', why: 'Failed criteria are candidates for risk scenarios; every finding is in the register with its evidence and treatment.' },
  register: { to: 'requirements', stage: '04 Design', title: 'Set the target requirements', why: 'Compare the risks with the policy baselines the migration has to meet.' },
  // 04 Design
  requirements: { to: 'roadmap', stage: '04 Design', title: 'Plan the migration roadmap', why: 'Group the work into migration waves, most urgent first.' },
  roadmap: { to: 'validation', stage: '04 Design', title: 'Define how the migration is validated', why: 'The verification gates each wave must pass before it is signed off.' },
  validation: { to: 'treatment', stage: '05 Drive', title: 'Drive the actions', why: 'Assign owners, treat each action and track the milestones of every wave.' },
  // 05 Drive
  treatment: { to: 'refresh', stage: '05 Drive', title: 'Keep the inventory fresh', why: 'Rescan aging and stale assets so verification rests on current evidence.' },
  refresh: { to: 'reporting', stage: '05 Drive', title: 'Report progress', why: 'Stage counts and the CBOM and risk exports for stakeholders.' },
  reporting: { to: 'start', stage: '02 Discover', title: 'Start the next assessment cycle', why: 'Scan again to measure what changed since the last cycle.' },
};

export const nextStepFor = (tabId) => NEXT_STEPS[tabId] || null;
