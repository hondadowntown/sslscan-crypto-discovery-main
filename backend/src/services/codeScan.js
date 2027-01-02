// Source code crypto scan. A scanner reads a folder from its own code folder and reports where
// cryptography is mentioned (file, line, algorithm). It is not a network target, so it never creates
// an asset, a risk or a catalogue entry.
const FOLDER_RE = /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,79}$/;

export const isCodeScanRequest = (request) => String(request?.scan_mode || '').toLowerCase() === 'source_code';

const parse = (v) => { if (typeof v !== 'string') return v || {}; try { return JSON.parse(v); } catch { return {}; } };

/** The folders a scanner offers, or null when it cannot scan code (older scanner, or no code folder). */
export function codeFoldersOf(workerRow) {
  const folders = parse(workerRow?.metadata).code_folders;
  return Array.isArray(folders) ? folders.filter((f) => typeof f === 'string') : null;
}

const refuse = (message) => Object.assign(new Error(message), { status: 400 });

/** Checks a request for a code scan and picks its scanner. `folder` '' means the whole code folder. */
export function planCodeScan(body, workerRows) {
  const folder = String(body.folder || body.code_folder || '').trim();
  if (folder && (!FOLDER_RE.test(folder) || folder.includes('..'))) {
    throw refuse('Give the name of one folder inside the scanner\'s code folder (letters, numbers, spaces, dot, dash, underscore).');
  }
  const capable = (workerRows || []).filter((w) => codeFoldersOf(w));
  if (!capable.length) throw refuse('No connected scanner can scan source code. Update the scanner and create its "code" folder.');
  const wanted = body.assigned_scanner_id && body.assigned_scanner_id !== 'auto' ? String(body.assigned_scanner_id) : null;
  const scanner = wanted ? capable.find((w) => w.id === wanted) : capable[0];
  if (!scanner) throw refuse(`Scanner "${wanted}" cannot scan source code.`);
  if (folder && !codeFoldersOf(scanner).includes(folder)) {
    throw refuse(`Folder "${folder}" is not in the code folder of scanner "${scanner.id}".`);
  }
  return {
    host: `code:${folder || 'all'}`,
    request: { scan_mode: 'source_code', code_folder: folder, assigned_scanner_id: scanner.id },
  };
}
