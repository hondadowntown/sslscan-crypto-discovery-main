// Collection Setup: what the installer will contain, and what the server says about scanners.
// The cleaning rules mirror GET /api/workers/download-installer (backend/src/routes/api.js), so the
// file name, container and commands shown on the page match the file that is downloaded.

export const DEFAULT_ID = 'zeno-worker-01';
export const DEFAULT_DIR = { windows: 'C:\\ZenoWorker', linux: '/opt/zeno-worker' };
// The server counts a scanner as connected for 5 minutes after its last heartbeat.
export const CONNECTED_WINDOW_SECONDS = 300;

export const SERVER_URL_RE = /^https?:\/\/[A-Za-z0-9.\-_:[\]]+(\/[A-Za-z0-9._~\-/]*)?$/;
export const UNSAFE_DIR = { linux: /[;&|`$<>"'\\!*?(){}\s]/g, windows: /[;&|`$<>"'%^!()*?]/g };

export function cleanWorkerId(raw) {
  return String(raw || '').trim().replace(/[^A-Za-z0-9._-]/g, '').slice(0, 64) || DEFAULT_ID;
}

export function containerName(id) {
  return (/^zeno[-_]/i.test(id) ? id : `zeno-${id}`).slice(0, 63);
}

export function cleanInstallDir(os, raw) {
  const fallback = DEFAULT_DIR[os];
  return String(raw || fallback).trim().replace(UNSAFE_DIR[os], '') || fallback;
}

// Same rule as the server; null when the URL is accepted.
export function serverUrlProblem(raw) {
  const url = String(raw || '').trim().replace(/\/+$/, '');
  if (!url) return 'Enter the server URL the scanner machine uses, for example https://zeno.example.com/api.';
  if (!SERVER_URL_RE.test(url)) return 'Use a URL like https://zeno.example.com/api: http(s)://, then letters, digits, dots, dashes and slashes only.';
  return null;
}

export const isLocalUrl = (url) => /^https?:\/\/(localhost|127\.0\.0\.1|\[::1\])([:/]|$)/i.test(url);
export const containerUrl = (url) => url.replace(/^(https?:\/\/)(localhost|127\.0\.0\.1|\[::1\])(?=[:/]|$)/i, '$1host.docker.internal');

export function isWorkerConnected(w) {
  if (typeof w?.connected === 'boolean') return w.connected;
  if (typeof w?.seconds_ago === 'number') return w.seconds_ago >= -60 && w.seconds_ago <= CONNECTED_WINDOW_SECONDS;
  const ts = new Date(w?.last_seen || '').getTime();
  return !Number.isNaN(ts) && Date.now() - ts <= CONNECTED_WINDOW_SECONDS * 1000;
}

export function formatAgo(w) {
  let sec = typeof w?.seconds_ago === 'number' ? w.seconds_ago : NaN;
  if (Number.isNaN(sec)) {
    const ts = new Date(w?.last_seen || '').getTime();
    if (Number.isNaN(ts)) return 'never';
    sec = (Date.now() - ts) / 1000;
  }
  sec = Math.max(0, Math.floor(sec));
  if (sec < 15) return 'just now';
  if (sec < 60) return `${sec}s ago`;
  if (sec < 3600) return `${Math.floor(sec / 60)}m ago`;
  if (sec < 86400) return `${Math.floor(sec / 3600)}h ago`;
  return `${Math.floor(sec / 86400)}d ago`;
}

// What the page knows about the scanner it is setting up, from the server's heartbeat record.
// load: 'loading' | 'ok' | 'error' for GET /api/workers.
export function scannerStatus(workers, id, load = 'ok') {
  const w = (workers || []).find((x) => x.id === id) || null;
  if (!w) {
    if (load === 'loading') return { state: 'checking', worker: null };
    if (load === 'error') return { state: 'unknown', worker: null };
    return { state: 'waiting', worker: null };
  }
  return { state: isWorkerConnected(w) ? 'connected' : 'offline', worker: w, ago: formatAgo(w) };
}

// Prerequisites the installer checks, per OS (see the [1/6] checks in the generated file).
export const PREREQS = {
  windows: [
    { title: 'Windows 10 or 11 machine inside the network', text: 'It must reach the hosts and subnets you will scan.' },
    { title: 'Docker Desktop, started', text: 'With WSL 2. The file stops if Docker is missing or not running, and "docker compose" comes with Docker Desktop.', cmd: 'winget install -e --id Docker.DockerDesktop', cmdLabel: 'Install Docker Desktop' },
    { title: 'curl.exe and tar.exe', text: 'Included in Windows 10 version 1803 and later.' },
    { title: 'Outbound HTTPS to the server', text: 'To the server URL below. Nothing needs to connect in.' },
    { title: 'About 1 GB free disk, internet for the first build', text: 'The image is about 320 MB; the build downloads the base image and scan tools once.' },
  ],
  linux: [
    { title: 'Linux machine inside the network', text: 'It must reach the hosts and subnets you will scan. Run the file with sudo, or as a user in the docker group.' },
    { title: 'Docker Engine, running', text: 'The file stops if Docker is missing or not running.', cmd: 'curl -fsSL https://get.docker.com -o get-docker.sh && sudo sh get-docker.sh && sudo systemctl enable --now docker', cmdLabel: 'Install Docker Engine (Ubuntu/Debian)' },
    { title: 'Docker Compose plugin, curl and tar', text: 'The "docker compose" command (package docker-compose-plugin), curl and tar.' },
    { title: 'Outbound HTTPS to the server', text: 'To the server URL below. Nothing needs to connect in.' },
    { title: 'About 1 GB free disk, internet for the first build', text: 'The image is about 320 MB; the build downloads the base image and scan tools once.' },
  ],
};

// The six steps the setup file prints, in order.
export const INSTALL_STEPS = [
  'Checking Docker',
  'Checking the server',
  'Downloading the scanner (signed in with the token in the file)',
  'Writing .env and docker-compose.yml in the install folder',
  'Building and starting the scanner (the first build takes a few minutes)',
  'Waiting for the scanner to sign in, or showing its log',
];

// The setup file's error messages and what to do. `match` is the start of the message it prints;
// entries without one are problems seen after setup.
export function troubleshooting(os, { serverUrl, container, installDir, containerApiUrl }) {
  const win = os === 'windows';
  return [
    win
      ? { match: '[ERROR] Docker is not installed.', fix: 'In PowerShell as Administrator run wsl --install and restart, install Docker Desktop, start it, then run the file again.', cmd: 'winget install -e --id Docker.DockerDesktop' }
      : { match: '[ERROR] Docker is not installed.', fix: 'Install Docker Engine, then run the file again (RHEL/Rocky/Alma: see the User Guide).', cmd: 'curl -fsSL https://get.docker.com -o get-docker.sh && sudo sh get-docker.sh && sudo systemctl enable --now docker' },
    win
      ? { match: '[ERROR] Docker Desktop is installed but not running.', fix: 'Start Docker Desktop, wait until it says "Engine running", then run the file again.' }
      : { match: '[ERROR] Docker is installed but not running, or this user cannot use it.', fix: 'Start Docker, or run the file with sudo.', cmd: 'sudo systemctl start docker' },
    win
      ? { match: '[ERROR] "docker compose" is not available.', fix: 'Update Docker Desktop.' }
      : { match: '[ERROR] The Docker Compose plugin is missing', fix: 'Install the docker-compose-plugin package.' },
    { match: `[ERROR] Cannot reach ${serverUrl}.`, fix: 'Check the server URL, DNS, and that outbound HTTPS from the scanner machine is allowed. Then download a new file if the URL was wrong.' },
    { match: `[ERROR] Cannot create ${win ? `"${installDir}"` : installDir}.`, fix: win ? 'Choose a folder you can write to, and download a new file.' : 'Run with sudo, or choose a folder you own and download a new file.' },
    { match: '[ERROR] Download failed. The server refused the token', fix: 'The token in the file no longer matches the server. Download a new setup file and run it.' },
    { match: '[WARN] The scanner started but has not signed in yet.', fix: `The container uses ${containerApiUrl}. Fix SSLSCAN_API_URL in the .env file in ${installDir}, then restart the scanner.`, cmd: win ? `cd ${installDir}\ndocker compose up -d` : `cd ${installDir} && docker compose up -d` },
    { match: null, problem: 'Connected here, but scans do not start', fix: 'Check the scanner log and its tools.', cmd: `docker logs -f ${container}` },
  ];
}

export function scannerCommands(os, { container, installDir }) {
  const linux = os === 'linux';
  return [
    { key: 'logs', label: 'Watch the scanner log', cmd: `docker logs -f ${container}` },
    { key: 'doctor', label: 'Check the scanner tools', cmd: `docker exec ${container} python worker.py --doctor` },
    { key: 'restart', label: 'Restart after changing .env', cmd: `cd ${installDir}${linux ? ' && ' : '\n'}docker compose up -d` },
    { key: 'stop', label: 'Stop the scanner', cmd: `docker stop ${container}` },
  ];
}

export function runCommand(os, scriptFile) {
  return os === 'linux'
    ? { key: 'run', label: 'Run the setup file', cmd: `sudo bash ./${scriptFile}`, note: 'In the folder where you saved it.' }
    : { key: 'run', label: 'Run the setup file', cmd: `.\\${scriptFile}`, note: 'In that folder, or double-click it. Start Docker Desktop first.' };
}

// The four setup steps and where each one stands, from what this page actually knows:
// the server checks (setup-info), the download in this session, and the scanner's heartbeat record.
// The scanner machine itself cannot be inspected from here, so step 1 is only "met" once that
// scanner has signed in (it could not have, without Docker and network access).
export const SETUP_STEPS = [
  { n: 1, id: 'prereq', title: 'Check prerequisites' },
  { n: 2, id: 'configure', title: 'Configure scanner' },
  { n: 3, id: 'install', title: 'Install scanner' },
  { n: 4, id: 'verify', title: 'Verify connectivity' },
];

export function setupProgress({ blockers = [], infoLoad = 'ok', downloaded = '', status = { state: 'checking' } } = {}) {
  const signedIn = status.state === 'connected' || status.state === 'offline';
  const configure = blockers.length
    ? { state: 'blocked', label: 'Needs attention' }
    : infoLoad === 'loading' ? { state: 'todo', label: 'Checking the server…' }
      : infoLoad === 'error' ? { state: 'todo', label: 'Server not checked' }
        : { state: 'done', label: 'Ready to download' };
  const steps = {
    prereq: signedIn ? { state: 'done', label: 'Met' } : { state: 'todo', label: 'Check on the scanner machine' },
    configure,
    install: signedIn ? { state: 'done', label: 'Installed' }
      : configure.state === 'blocked' ? { state: 'todo', label: 'After step 2' }
        : downloaded ? { state: 'todo', label: 'Downloaded; run it' } : { state: 'todo', label: 'To do' },
    verify: {
      connected: { state: 'done', label: 'Connected' },
      offline: { state: 'blocked', label: 'Offline' },
      waiting: { state: 'todo', label: 'Waiting for a heartbeat' },
      checking: { state: 'todo', label: 'Checking…' },
      unknown: { state: 'blocked', label: 'Status unavailable' },
    }[status.state] || { state: 'todo', label: 'Checking…' },
  };
  const list = SETUP_STEPS.map((s) => ({ ...s, ...steps[s.id] }));
  // The next step to work on: the first one not done (none when all four are done).
  const next = list.find((s) => s.state !== 'done');
  return list.map((s) => ({ ...s, current: Boolean(next && next.id === s.id) }));
}
