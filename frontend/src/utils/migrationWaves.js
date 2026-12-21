import { REQUIREMENTS } from './targetRequirements.js';

/*
 * The roadmap orders the Target Requirements gaps into four waves. Every task is a requirement
 * check run on the scanned endpoints, so a wave's numbers match the Target Requirements page.
 */
const REQ = Object.fromEntries(REQUIREMENTS.map((r) => [r.id, r]));

export const WAVES = [
  {
    id: 'w1',
    num: 'WAVE 1',
    horizon: '0 – 30 days',
    tone: 'critical',
    title: 'Fix broken crypto and certificates',
    standard: 'NIST SP 800-52r2 · SP 800-57 · CA/B Forum',
    tasks: ['cipher', 'key', 'sig', 'valid'],
  },
  {
    id: 'w2',
    num: 'WAVE 2',
    horizon: '30 – 90 days',
    tone: 'high',
    title: 'Harden transport',
    standard: 'NIST SP 800-52r2 · Zero Trust',
    tasks: ['proto', 'plain', 'unique'],
  },
  {
    id: 'w3',
    num: 'WAVE 3',
    horizon: '3 – 9 months',
    tone: 'quantum',
    title: 'Hybrid post-quantum key exchange',
    standard: 'NIST FIPS 203 (ML-KEM)',
    tasks: ['tls13', 'pqc'],
  },
  {
    id: 'w4',
    num: 'WAVE 4',
    horizon: '9 – 18 months',
    tone: 'blue',
    title: 'Post-quantum certificates',
    standard: 'NIST FIPS 204 / 205 (ML-DSA / SLH-DSA)',
    tasks: ['pqcert'],
  },
];

const PQCERT = {
  id: 'pqcert',
  title: 'Certificates with classical keys',
  action: 'Plan replacement with ML-DSA / SLH-DSA certificates once your CA and clients support them; keep these endpoints on the certificate renewal list.',
};

/** Endpoints per task and per wave, from one requirement evaluation. */
export function plan(res) {
  const fails = { ...res.fails, pqcert: res.classicCerts };
  const checked = { ...res.checked, pqcert: res.checked.key };
  const waves = WAVES.map((w) => {
    const tasks = w.tasks.map((id) => ({
      id,
      title: (REQ[id] || PQCERT).title,
      action: (REQ[id] || PQCERT).action,
      endpoints: fails[id],
      checked: checked[id],
    }));
    const eps = new Set(tasks.flatMap((t) => t.endpoints));
    return { ...w, tasks, endpoints: eps.size, open: tasks.filter((t) => t.endpoints.length).length };
  });
  return { waves, endpoints: res.endpoints };
}

