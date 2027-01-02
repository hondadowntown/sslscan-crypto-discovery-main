// Builds the scanner (worker) source bundle as a .tar.gz, in pure Node.
// The setup scripts from Collection Setup download it, unpack it and build
// the Docker image, so a new machine needs only Docker.
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));

const BACKEND_ROOT = path.resolve(HERE, '..', '..');
// A ready-made bundle (from `npm run pack-worker`) for servers that only have the backend folder.
export const PREBUILT_BUNDLE = path.join(BACKEND_ROOT, 'worker-bundle.tar.gz');
const PREBUILT_INFO = path.join(BACKEND_ROOT, 'worker-bundle.json');

const hasSource = (dir) => fs.existsSync(path.join(dir, 'Dockerfile')) && fs.existsSync(path.join(dir, 'worker.py'));

// Places the scanner source is looked for, in order.
export function workerSourceCandidates() {
  const fromEnv = (process.env.WORKER_BUNDLE_DIR || '').trim();
  const list = [
    fromEnv && path.resolve(fromEnv),
    path.resolve(BACKEND_ROOT, '..', 'worker'),
    path.resolve(BACKEND_ROOT, 'worker'),
    path.resolve(process.cwd(), 'worker'),
    path.resolve(process.cwd(), '..', 'worker'),
  ].filter(Boolean);
  return [...new Set(list)];
}

export function workerSourceDir() {
  const list = workerSourceCandidates();
  return list.find(hasSource) || list[0];
}

// What Collection Setup can offer: the source folder, or the ready-made bundle file.
export function bundleStatus() {
  const root = workerSourceDir();
  if (hasSource(root)) {
    const { files } = listBundleFiles();
    return { ready: true, source: 'folder', location: root, fileCount: files.length };
  }
  if (fs.existsSync(PREBUILT_BUNDLE)) {
    let fileCount = 0;
    try { fileCount = Number(JSON.parse(fs.readFileSync(PREBUILT_INFO, 'utf8')).fileCount) || 0; } catch { /* no info file */ }
    return { ready: true, source: 'prebuilt', location: PREBUILT_BUNDLE, fileCount };
  }
  return { ready: false, source: null, location: null, fileCount: 0, searched: [...workerSourceCandidates(), PREBUILT_BUNDLE] };
}

// Everything the Dockerfile copies, and nothing machine-specific:
// no .env, no scans, no credentials or keys, no docker-compose.yml (the setup
// script writes its own, without built-in defaults).
const INCLUDE = [
  'Dockerfile',
  'requirements.lock',
  'pyproject.toml',
  'README.md',
  'THIRD_PARTY.md',
  'worker.py',
  'code_scan.py',
  'db_check.py',
  'cloud_check.py',
  'scanner_spec.py',
  'standalone.py',
  'cryptoinv_agent',
  'tests',
  'deploy',
  'config/credentials.json.example',
];
const SKIP = new Set(['__pycache__', '.pytest_cache', '.env', '.git']);

function walk(root, rel, out) {
  const abs = path.join(root, rel);
  const st = fs.statSync(abs);
  if (st.isDirectory()) {
    for (const name of fs.readdirSync(abs).sort()) {
      if (SKIP.has(name) || name.endsWith('.pyc')) continue;
      walk(root, path.posix.join(rel, name), out);
    }
  } else if (st.isFile()) {
    out.push({ rel, abs, size: st.size, mtime: st.mtime });
  }
}

export function listBundleFiles() {
  const root = workerSourceDir();
  const files = [];
  const missing = [];
  for (const item of INCLUDE) {
    if (fs.existsSync(path.join(root, item))) walk(root, item, files);
    else missing.push(item);
  }
  return { root, files, missing };
}

function octal(n, width) {
  return n.toString(8).padStart(width - 1, '0') + '\0';
}

function tarHeader(name, size, mtime, type = '0') {
  const h = Buffer.alloc(512, 0);
  let prefix = '';
  let base = name;
  if (Buffer.byteLength(name) > 100) {
    const cut = name.lastIndexOf('/', 155);
    prefix = name.slice(0, cut);
    base = name.slice(cut + 1);
  }
  h.write(base, 0, 100, 'utf8');
  h.write(octal(type === '5' ? 0o755 : 0o644, 8), 100, 8, 'ascii');
  h.write(octal(0, 8), 108, 8, 'ascii');
  h.write(octal(0, 8), 116, 8, 'ascii');
  h.write(octal(size, 12), 124, 12, 'ascii');
  h.write(octal(Math.floor(mtime.getTime() / 1000), 12), 136, 12, 'ascii');
  h.fill(' ', 148, 156);
  h.write(type, 156, 1, 'ascii');
  h.write('ustar\0', 257, 6, 'ascii');
  h.write('00', 263, 2, 'ascii');
  h.write(prefix, 345, 155, 'utf8');
  let sum = 0;
  for (const b of h) sum += b;
  h.write(octal(sum, 7) + ' ', 148, 8, 'ascii');
  return h;
}

export function buildWorkerBundle() {
  const { files, missing } = listBundleFiles();
  if (missing.includes('Dockerfile') || missing.includes('worker.py')) {
    const st = bundleStatus();
    if (st.source === 'prebuilt') return { gz: fs.readFileSync(PREBUILT_BUNDLE), fileCount: st.fileCount };
    throw new Error(`Scanner source not found. Looked in: ${st.searched.join(', ')}.`);
  }
  const parts = [];
  const dirs = new Set();
  for (const f of files) {
    const segs = f.rel.split('/');
    for (let i = 1; i < segs.length; i++) {
      const d = `${segs.slice(0, i).join('/')}/`;
      if (!dirs.has(d)) {
        dirs.add(d);
        parts.push(tarHeader(d, 0, f.mtime, '5'));
      }
    }
    let data = fs.readFileSync(f.abs);
    // Shell scripts and Python must keep Unix line endings inside the Linux image.
    if (/\.(sh|py|lock|toml|service)$|^Dockerfile$/.test(path.basename(f.rel))) {
      data = Buffer.from(data.toString('utf8').replace(/\r\n/g, '\n'), 'utf8');
    }
    parts.push(tarHeader(f.rel, data.length, f.mtime));
    parts.push(data);
    const pad = (512 - (data.length % 512)) % 512;
    if (pad) parts.push(Buffer.alloc(pad, 0));
  }
  parts.push(Buffer.alloc(1024, 0));
  return { gz: zlib.gzipSync(Buffer.concat(parts)), fileCount: files.length };
}

// Writes worker-bundle.tar.gz into the backend folder (npm run pack-worker).
export function writePrebuiltBundle() {
  const { gz, fileCount } = buildWorkerBundle();
  fs.writeFileSync(PREBUILT_BUNDLE, gz);
  fs.writeFileSync(PREBUILT_INFO, JSON.stringify({ fileCount, built_at: new Date().toISOString() }, null, 2));
  return { file: PREBUILT_BUNDLE, fileCount, bytes: gz.length };
}
