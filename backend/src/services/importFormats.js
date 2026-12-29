// Reads result files made by other tools (sslscan XML, Nmap XML, testssl.sh JSON/CSV, CycloneDX JSON)
// into the same result shape the scanner sends, so the inventory treats them alike.
// Pure functions: nothing here touches the database or the network.

export const MAX_IMPORT_CHARS = 8 * 1024 * 1024;
export const MAX_IMPORT_RECORDS = 500;

export class ImportError extends Error {}

export const FORMAT_LABELS = {
  sslscan: 'sslscan XML', nmap: 'Nmap XML', testssl: 'testssl.sh', cyclonedx: 'CycloneDX CBOM',
};

// ---------------------------------------------------------------------------
// A small XML reader: elements, attributes and text. DOCTYPE is skipped and no
// entities are defined or fetched, so a hostile file cannot expand or reach anything.
// ---------------------------------------------------------------------------
const ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" };
const decode = (s) => s.replace(/&(#x[0-9a-f]+|#\d+|amp|lt|gt|quot|apos);/gi, (all, e) => {
  if (e[0] !== '#') return ENTITIES[e.toLowerCase()];
  const n = e[1].toLowerCase() === 'x' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
  return n <= 0x10ffff ? String.fromCodePoint(n) : all;
});

export function parseXml(text) {
  const root = { name: '#root', attrs: {}, children: [], text: '' };
  const stack = [root];
  const token = /<!--[\s\S]*?-->|<!\[CDATA\[([\s\S]*?)\]\]>|<\?[\s\S]*?\?>|<![^>]*>|<\/\s*([\w:.-]+)\s*>|<([\w:.-]+)((?:\s+[\w:.-]+\s*=\s*(?:"[^"]*"|'[^']*'))*)\s*(\/?)>|([^<]+)|</g;
  let m; let count = 0;
  while ((m = token.exec(text))) {
    const top = stack[stack.length - 1];
    if (m[1] !== undefined) top.text += m[1];
    else if (m[2]) {
      const at = stack.map((n) => n.name).lastIndexOf(m[2]);
      if (at > 0) stack.length = at;
    } else if (m[3]) {
      if (++count > 200000) throw new ImportError('The XML file has too many elements.');
      const attrs = {};
      for (const a of m[4].matchAll(/([\w:.-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g)) attrs[a[1]] = decode(a[2] ?? a[3]);
      const node = { name: m[3], attrs, children: [], text: '' };
      top.children.push(node);
      if (!m[5]) {
        if (stack.length > 60) throw new ImportError('The XML file is nested too deeply.');
        stack.push(node);
      }
    } else if (m[6] !== undefined) top.text += decode(m[6]);
  }
  return root;
}

const kids = (n, name) => (n ? n.children.filter((c) => c.name === name) : []);
const kid = (n, name) => (n ? n.children.find((c) => c.name === name) : undefined);
const all = (n, name, out = []) => {
  for (const c of n?.children || []) { if (c.name === name) out.push(c); all(c, name, out); }
  return out;
};
const textOf = (n, name) => (kid(n, name)?.text || '').trim();

// ---------------------------------------------------------------------------
// Shared shape
// ---------------------------------------------------------------------------
const WEAK_STRENGTHS = ['null', 'anonymous', 'weak', 'medium'];
const OLD_VERSIONS = ['2.0', '3.0', '1.0', '1.1'];

export function cleanHost(value) {
  const host = String(value || '').trim().replace(/\.$/, '');
  return host && host.length <= 253 && /^[A-Za-z0-9_.:-]+$/.test(host) ? host.toLowerCase() : '';
}
const cleanPort = (value) => { const p = Number(value); return Number.isInteger(p) && p > 0 && p < 65536 ? p : 0; };

/** A time from a file, only when it is a real past time. */
export function pastTime(value) {
  const n = Number(value);
  const d = new Date(Number.isFinite(n) && n > 1e8 ? n * 1000 : NaN);
  return Number.isNaN(d.getTime()) || d.getTime() > Date.now() + 86400000 ? null : d.toISOString();
}

export function cryptoSummary(r) {
  const on = (type) => r.protocols.filter((p) => p.enabled && p.type === type).map((p) => `${type.toUpperCase()} ${p.version}`);
  const tls = on('tls'); const ssl = on('ssl');
  const names = r.ciphers.map((c) => c.cipher).filter(Boolean);
  const cert = r.certificates[0] || {};
  const algos = new Set(); const hashes = new Set(); const kex = new Set(); const weak = new Set();
  for (const c of r.ciphers) {
    const name = String(c.cipher || '').toUpperCase();
    for (const a of ['AES', 'CHACHA20', 'CAMELLIA', 'ARIA', '3DES', 'RC4']) if (name.includes(a)) algos.add(a);
    const h = ['SHA512', 'SHA384', 'SHA256', 'MD5', 'SHA'].find((x) => name.includes(x));
    if (h) hashes.add(h.replace(/^SHA(?=\d)/, 'SHA-'));
    for (const k of ['ECDHE', 'DHE', 'RSA', 'PSK']) if (name.includes(k)) kex.add(k);
    if (WEAK_STRENGTHS.includes(c.strength) || /RC4|DES|MD5|NULL|EXPORT|ANON|ADH/.test(name)) weak.add(c.cipher);
  }
  for (const g of r.groups) if (g.name) kex.add(g.name);
  for (const p of r.protocols) if (p.enabled && OLD_VERSIONS.includes(p.version)) weak.add(`${p.type.toUpperCase()} ${p.version}`);
  if (cert.public_key_algorithm) algos.add(cert.public_key_algorithm);
  const sig = String(cert.signature_algorithm || '').toUpperCase();
  if (sig.includes('SHA1')) weak.add('SHA-1');
  if (sig.includes('MD5')) weak.add('MD5');
  const enc = Boolean(tls.length || ssl.length || names.length);
  const list = (set) => [...set].sort().join(', ');
  return {
    encryption_enabled: enc ? 'Yes' : 'No',
    cryptographic_algorithm: list(algos) || 'N/A',
    key_length: cert.public_key_bits ? String(cert.public_key_bits) : 'N/A',
    hashing_algorithm: list(hashes) || 'N/A',
    encryption_in_transit: enc ? 'Enabled' : 'Disabled',
    tls_version: tls.join(', ') || 'Disabled',
    ssl_version: ssl.join(', ') || 'Disabled',
    cipher_suites: names.length ? names.slice(0, 12).join(', ') + (names.length > 12 ? ` (+${names.length - 12} more)` : '') : 'None',
    key_exchange_algorithm: list(kex) || 'N/A',
    certificate_installed: r.certificates.length ? 'Yes' : 'No',
    certificate_issuer: cert.issuer || 'N/A',
    certificate_expiry_date: cert.not_valid_after || 'N/A',
    certificate_signature_algorithm: cert.signature_algorithm || 'N/A',
    certificate_key_length: cert.public_key_bits ? `${cert.public_key_bits} bits (${cert.public_key_algorithm || 'Key'})` : 'N/A',
    weak_algorithms_detected: list(weak) || 'None',
    self_signed_certificate: cert.self_signed ? 'Yes' : (r.certificates.length ? 'No' : 'N/A'),
  };
}

function record({ host, port = 0, sni = null, observedAt = null, protocols = [], ciphers = [], groups = [], signatures = [], certificates = [], openPorts = [] }) {
  const tlsSeen = protocols.some((p) => p.enabled) || ciphers.length > 0 || certificates.length > 0;
  for (const g of groups) g.classification = /MLKEM|KYBER|BIKE|HQC|FRODO|NTRU/i.test(g.name || '') ? 'hybrid' : 'classical';
  certificates.forEach((c, i) => { c.type = 'full'; c.chain_position = i; });
  const findings = [];
  if (protocols.some((p) => p.enabled && OLD_VERSIONS.includes(p.version))) findings.push({ severity: 'high', message: 'Deprecated SSL/TLS protocol version is enabled.' });
  if (ciphers.some((c) => WEAK_STRENGTHS.includes(c.strength))) findings.push({ severity: 'medium', message: 'NULL, anonymous, weak or medium-strength cipher suites were reported.' });
  const result = {
    target: { host, sni, port },
    protocols, ciphers, groups,
    signature_algorithms: signatures,
    certificates, findings,
    hybrid_groups: groups.filter((g) => g.classification === 'hybrid').map((g) => g.name),
    discovered_open_ports: [...new Set([...openPorts, ...(port ? [port] : [])])].sort((a, b) => a - b),
    tls_ports: tlsSeen && port ? [port] : [],
  };
  if (port || tlsSeen) result.crypto_summary = cryptoSummary(result);
  return { host, port, observedAt, result };
}

const versionOf = (label) => {
  const m = /^(SSL|TLS)\s*v?\s*(\d)(?:[._](\d))?$/i.exec(String(label || '').trim());
  return m ? { type: m[1].toLowerCase(), version: `${m[2]}.${m[3] || '0'}` } : null;
};

// ---------------------------------------------------------------------------
// sslscan --xml
// ---------------------------------------------------------------------------
function fromSslscan(doc) {
  return all(doc, 'ssltest').map((t) => {
    const attrsOf = (name, keys) => all(t, name).map((n) => Object.fromEntries(keys.map((k) => [k, n.attrs[k] ?? null])));
    const certificates = [];
    for (const c of all(t, 'certificate')) {
      const pk = kid(c, 'pk');
      const cert = {
        subject: textOf(c, 'subject'),
        issuer: textOf(c, 'issuer'),
        serial: textOf(c, 'serial') || null,
        sans: textOf(c, 'altnames').split(',').map((s) => s.replace(/DNS:|IP Address:/g, '').trim()).filter(Boolean),
        pem: textOf(c, 'certificate-blob') || null,
        signature_algorithm: textOf(c, 'signature-algorithm').replace(/^signature algorithm:\s*/i, ''),
        public_key_algorithm: pk?.attrs.type || null,
        public_key_bits: Number(pk?.attrs.bits) || null,
        self_signed: textOf(c, 'self-signed') === 'true',
        expired: textOf(c, 'expired') === 'true',
        not_valid_before: textOf(c, 'not-valid-before') || null,
        not_valid_after: textOf(c, 'not-valid-after') || null,
      };
      // sslscan lists the leaf twice (a short and a full entry): keep one, filled from both.
      const twin = certificates.find((x) => cert.subject && x.subject.replace(/^\/?CN=/, '') === cert.subject.replace(/^\/?CN=/, ''));
      if (twin) { for (const [k, v] of Object.entries(cert)) if (v && (!twin[k] || (Array.isArray(twin[k]) && !twin[k].length))) twin[k] = v; } else certificates.push(cert);
    }
    return record({
      host: cleanHost(t.attrs.host),
      port: cleanPort(t.attrs.port || 443),
      sni: t.attrs.sniname || null,
      protocols: all(t, 'protocol').map((p) => ({ type: p.attrs.type, version: p.attrs.version, enabled: p.attrs.enabled === '1' })),
      ciphers: attrsOf('cipher', ['status', 'sslversion', 'cipher', 'bits', 'strength', 'curve', 'dhebits']),
      groups: attrsOf('group', ['sslversion', 'name', 'bits', 'strength']),
      signatures: attrsOf('connection-signature-algorithm', ['sslversion', 'name', 'id']),
      certificates,
    });
  });
}

// ---------------------------------------------------------------------------
// nmap -oX (ssl-enum-ciphers and ssl-cert add the TLS detail)
// ---------------------------------------------------------------------------
const elem = (n, key) => (n?.children.find((c) => c.name === 'elem' && c.attrs.key === key)?.text || '').trim();
const table = (n, key) => n?.children.find((c) => c.name === 'table' && c.attrs.key === key);
const NMAP_STRENGTH = { A: 'strong', B: 'acceptable', C: 'medium', D: 'weak', E: 'weak', F: 'weak' };

function nmapCert(script) {
  if (!script) return null;
  const dn = (key) => (table(script, key)?.children || []).filter((c) => c.name === 'elem').map((c) => `${c.attrs.key === 'commonName' ? 'CN' : c.attrs.key}=${c.text.trim()}`).join(', ');
  const pubkey = table(script, 'pubkey');
  const validity = table(script, 'validity');
  let sans = [];
  for (const ext of table(script, 'extensions')?.children || []) {
    if (/Subject Alternative Name/i.test(elem(ext, 'name'))) sans = elem(ext, 'value').split(',').map((s) => s.replace(/DNS:|IP Address:/g, '').trim()).filter(Boolean);
  }
  const subject = dn('subject'); const issuer = dn('issuer');
  if (!subject && !issuer) return null;
  return {
    subject, issuer, serial: null, sans,
    pem: elem(script, 'pem') || null,
    signature_algorithm: elem(script, 'sig_algo'),
    public_key_algorithm: { rsa: 'RSA', ec: 'EC', dsa: 'DSA' }[elem(pubkey, 'type')] || elem(pubkey, 'type') || null,
    public_key_bits: Number(elem(pubkey, 'bits')) || null,
    self_signed: Boolean(subject) && subject === issuer,
    not_valid_before: elem(validity, 'notBefore') || null,
    not_valid_after: elem(validity, 'notAfter') || null,
  };
}

function fromNmap(doc) {
  const run = all(doc, 'nmaprun')[0];
  const records = [];
  for (const h of kids(run, 'host')) {
    if (kid(h, 'status')?.attrs.state === 'down') continue;
    const address = kids(h, 'address').find((a) => a.attrs.addrtype !== 'mac')?.attrs.addr;
    const named = kids(kid(h, 'hostnames'), 'hostname').find((n) => n.attrs.type === 'user')?.attrs.name;
    const host = cleanHost(named || address);
    if (!host) continue;
    const observedAt = pastTime(h.attrs.starttime || run.attrs.start);
    const ports = kids(kid(h, 'ports'), 'port').filter((p) => p.attrs.protocol === 'tcp' && kid(p, 'state')?.attrs.state === 'open');
    const plain = [];
    const tls = [];
    for (const p of ports) {
      const port = cleanPort(p.attrs.portid);
      const enumScript = kids(p, 'script').find((s) => s.attrs.id === 'ssl-enum-ciphers');
      const cert = nmapCert(kids(p, 'script').find((s) => s.attrs.id === 'ssl-cert'));
      const protocols = []; const ciphers = [];
      for (const t of enumScript?.children.filter((c) => c.name === 'table') || []) {
        const v = versionOf(t.attrs.key);
        if (!v) continue;
        protocols.push({ ...v, enabled: true });
        for (const c of table(t, 'ciphers')?.children || []) {
          const cipher = elem(c, 'name');
          if (cipher) ciphers.push({ status: 'accepted', sslversion: t.attrs.key, cipher, bits: null, strength: NMAP_STRENGTH[elem(c, 'strength')] || null, curve: elem(c, 'kex_info') || null });
        }
      }
      if (protocols.length || cert) tls.push({ port, protocols, ciphers, certificates: cert ? [cert] : [] });
      else plain.push(port);
    }
    if (!tls.length) records.push(record({ host, observedAt, openPorts: plain }));
    else tls.forEach((t, i) => records.push(record({ host, observedAt, ...t, openPorts: i === 0 ? plain : [] })));
  }
  return records;
}

// ---------------------------------------------------------------------------
// testssl.sh --jsonfile, --jsonfile-pretty or --csvfile
// ---------------------------------------------------------------------------
function csvRows(text) {
  const rows = []; let row = []; let cell = ''; let quoted = false;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (quoted) {
      if (ch !== '"') cell += ch;
      else if (text[i + 1] === '"') { cell += '"'; i += 1; } else quoted = false;
    } else if (ch === '"') quoted = true;
    else if (ch === ',') { row.push(cell); cell = ''; } else if (ch === '\n') { row.push(cell); rows.push(row); row = []; cell = ''; } else if (ch !== '\r') cell += ch;
  }
  if (cell || row.length) rows.push([...row, cell]);
  return rows;
}

/** testssl output (any of its three shapes) as flat rows of { id, ip, port, finding }. */
function testsslRows(data) {
  if (Array.isArray(data)) return data.map((r) => ({ ...r }));
  const out = [];
  for (const scan of data.scanResult || []) {
    const where = { ip: `${scan.targetHost || ''}/${scan.ip || ''}`, port: scan.port, time: data.startTime };
    for (const section of Object.values(scan)) {
      if (Array.isArray(section)) for (const r of section) out.push({ ...r, ...where });
    }
  }
  return out;
}

function fromTestssl(rows) {
  const targets = new Map();
  for (const r of rows) {
    const [name, ip] = String(r.ip || r['fqdn/ip'] || '').split('/');
    const host = cleanHost(name || ip);
    const port = cleanPort(r.port);
    if (!host || !port || !r.id) continue;
    const key = `${host}:${port}`;
    if (!targets.has(key)) targets.set(key, { host, port, rows: [], time: r.time });
    targets.get(key).rows.push(r);
  }
  return [...targets.values()].map((t) => {
    const protocols = []; const ciphers = new Map(); const cert = {}; const groups = [];
    for (const r of t.rows) {
      const id = String(r.id).replace(/\s*<?(hostCert|cert)#\d+>?$/i, '');
      const finding = String(r.finding || '');
      const proto = /^(SSLv2|SSLv3|TLS1|TLS1_1|TLS1_2|TLS1_3)$/.exec(id)?.[1];
      if (proto) {
        const v = versionOf(proto);
        protocols.push({ ...v, enabled: /^offered/i.test(finding) });
      } else if (/^cipher[-_](?!order|x?negotiated)/i.test(id) || /^cipherorder[-_]/i.test(id)) {
        const version = versionOf(/(SSLv[23]|TLSv?1(?:[._][0-3])?)/i.exec(id)?.[1])
          || versionOf(/(SSLv[23]|TLSv1(?:\.[0-3])?)/i.exec(finding)?.[1]);
        const sslversion = version ? `${version.type.toUpperCase()}v${version.version}` : null;
        for (const word of finding.split(/\s+/)) {
          // IANA (TLS_..._SHA256) or OpenSSL (ECDHE-RSA-AES128-GCM-SHA256) suite names.
          if (/^(TLS|SSL)_[A-Z0-9_]{6,}$/.test(word) || /^[A-Z0-9]+(-[A-Z0-9]+){2,}$/.test(word)) ciphers.set(`${sslversion}|${word}`, { status: 'accepted', sslversion, cipher: word, bits: null, strength: null });
        }
      } else if (id === 'cert_commonName') cert.subject = `CN=${finding}`;
      else if (id === 'cert_caIssuers') cert.issuer = finding;
      else if (id === 'cert_subjectAltName') cert.sans = finding.split(/\s+/).filter(Boolean);
      else if (id === 'cert_signatureAlgorithm') cert.signature_algorithm = finding;
      else if (id === 'cert_keySize') {
        const k = /(RSA|ECDSA|EC|DSA)\s+(\d+)/i.exec(finding);
        if (k) { cert.public_key_algorithm = k[1].toUpperCase().replace('ECDSA', 'EC'); cert.public_key_bits = Number(k[2]); }
      } else if (id === 'cert_serialNumber') cert.serial = finding;
      else if (id === 'cert_notBefore') cert.not_valid_before = finding;
      else if (id === 'cert_notAfter') cert.not_valid_after = finding;
      else if (id === 'FS_ECDHE_curves' || id === 'FS_KEMs' || id === 'PFS_ECDHE_curves') {
        for (const name of finding.split(/\s+/)) if (/^[A-Za-z0-9_-]+$/.test(name)) groups.push({ sslversion: null, name, bits: null, strength: null });
      }
    }
    const certificates = cert.subject || cert.issuer ? [{ sans: [], serial: null, self_signed: false, ...cert }] : [];
    return record({ host: t.host, port: t.port, observedAt: pastTime(t.time), protocols, ciphers: [...ciphers.values()], groups, certificates });
  });
}

// ---------------------------------------------------------------------------
// CycloneDX CBOM (JSON): one inventory entry, named after what the CBOM describes.
// ---------------------------------------------------------------------------
function fromCyclonedx(doc, fileName) {
  const components = Array.isArray(doc.components) ? doc.components : [];
  if (!components.some((c) => c?.type === 'cryptographic-asset')) throw new ImportError('This CycloneDX file lists no cryptographic assets, so there is nothing to add.');
  const named = String(doc.metadata?.component?.name || fileName.replace(/\.[^.]*$/, ''));
  const host = cleanHost(named.replace(/[^A-Za-z0-9_.-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 253));
  if (!host) throw new ImportError('The CBOM has no usable name. Set metadata.component.name or rename the file.');
  const time = Date.parse(doc.metadata?.timestamp);
  return [{
    host,
    port: 0,
    observedAt: Number.isNaN(time) ? null : pastTime(Math.floor(time / 1000)),
    result: { target: { host, port: 0 }, cbom_document: doc },
    components: components.length,
  }];
}

/** File text → { format, label, records }. Throws ImportError with a sentence the user can act on. */
export function parseImport(content, fileName = '') {
  const text = String(content ?? '').replace(/^\uFEFF/, '').trim();
  const name = String(fileName || '').split(/[\\/]/).pop().slice(0, 200);
  if (!text) throw new ImportError('The file is empty.');
  if (text.length > MAX_IMPORT_CHARS) throw new ImportError('The file is larger than 8 MB.');
  if (/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(text)) throw new ImportError('This file contains a private key. It was not read; do not upload private keys.');

  let format; let records;
  if (text.startsWith('<')) {
    const doc = parseXml(text);
    if (all(doc, 'nmaprun').length) { format = 'nmap'; records = fromNmap(doc); }
    else if (all(doc, 'ssltest').length) { format = 'sslscan'; records = fromSslscan(doc); }
    else throw new ImportError('This XML is not an sslscan or Nmap report.');
  } else if (text.startsWith('{') || text.startsWith('[')) {
    let data;
    try { data = JSON.parse(text); } catch { throw new ImportError('The file is not valid JSON.'); }
    if (data?.bomFormat === 'CycloneDX') { format = 'cyclonedx'; records = fromCyclonedx(data, name); }
    else if (Array.isArray(data) || Array.isArray(data?.scanResult)) { format = 'testssl'; records = fromTestssl(testsslRows(data)); }
    else throw new ImportError('This JSON is not a testssl.sh report or a CycloneDX CBOM.');
  } else {
    const [head, ...rows] = csvRows(text);
    if (!head || !['id', 'port', 'finding'].every((k) => head.includes(k))) throw new ImportError('File type not recognised. Supported: sslscan XML, Nmap XML, testssl.sh JSON or CSV, CycloneDX JSON.');
    format = 'testssl';
    records = fromTestssl(rows.map((r) => Object.fromEntries(head.map((k, i) => [k, r[i]]))));
  }

  // One entry per host:port, the last one in the file wins.
  records = [...new Map(records.filter((r) => r.host).map((r) => [`${r.host}:${r.port}`, r])).values()];
  if (!records.length) throw new ImportError(`No hosts were found in this ${FORMAT_LABELS[format]} file.`);
  if (records.length > MAX_IMPORT_RECORDS) throw new ImportError(`The file has ${records.length} entries; import at most ${MAX_IMPORT_RECORDS} at a time.`);
  for (const r of records) r.result.import = { tool: format, file_name: name };
  return { format, label: FORMAT_LABELS[format], records };
}
