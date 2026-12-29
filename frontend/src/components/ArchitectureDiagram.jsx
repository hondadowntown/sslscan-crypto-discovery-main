import React from 'react';
import { POSTURE, fmtDate } from '../utils/scopeView.js';
import { scanStatusLabel } from '../utils/scanStatus.js';

// The discovered architecture of one scope (utils/architectureDiagram.js): scanner → hosting zones →
// subnets → host-type groups → hosts with their open ports. Host-to-host traffic is not drawn,
// because a network scan cannot see it.

const SERVICE_CLS = { tls: 'adg-s-tls', ssh: 'adg-s-ssh', http: 'adg-s-http', failed: 'adg-s-failed', open: 'adg-s-open' };

function HostCard({ c, onInspect }) {
  const title = c.name || c.host;
  const posture = POSTURE[c.posture] || POSTURE.notls;
  const body = (
    <>
      <span className="adg-host-top">
        <strong>{title}</strong>
        <span className={`adg-dot ${posture.cls}`} aria-hidden="true" />
      </span>
      {c.name && <code>{c.host}</code>}
      <ul className="adg-services" aria-label={`Open ports of ${c.host}`}>
        {c.services.length === 0 ? (
          <li className="adg-s-open">No open port recorded</li>
        ) : (
          c.services.map((s) => (
            <li key={s.port} className={s.kind === 'http' && s.redirects ? 'adg-s-redir' : SERVICE_CLS[s.kind]}>
              <b>{s.port}</b> {s.label}{s.pqc ? ' · PQC' : ''}
            </li>
          ))
        )}
      </ul>
      <span className="adg-host-foot">
        {posture.label}{c.posture === 'pqc' && c.groups[0] ? ` (${c.groups[0]})` : ''}{c.cert ? ` · certificate ${c.cert}` : ''}
      </span>
    </>
  );
  return (
    <li>
      {onInspect && c.scanId ? (
        <button type="button" className="adg-host" onClick={() => onInspect(c.scanId)} aria-label={`${title}${c.name ? ` (${c.host})` : ''}: ${c.services.length} open port${c.services.length === 1 ? '' : 's'}, ${posture.label.toLowerCase()}. Inspect scan ${c.scanId}`}>
          {body}
        </button>
      ) : (
        <div className="adg-host">{body}</div>
      )}
    </li>
  );
}

function TargetLine({ b }) {
  if (b.scan) return <span className="adg-target-state is-ok">{scanStatusLabel(b.scan.status)} · {b.scan.id}</span>;
  return <span className="adg-target-state">Not scanned</span>;
}

export default function ArchitectureDiagram({ model, appName, environment, deployment, onInspect, onType }) {
  const { scanner: sc, zones, ports, notes } = model;
  return (
    <div className="adg">
      <div className="adg-top">
        <div className="adg-box adg-scanner">
          <strong>Scanner</strong>
          <span>{sc.worker || 'Scanner name not recorded'}</span>
          <span>{sc.scanId ? `${sc.scanId}${sc.at ? ` · ${fmtDate(sc.at)}` : ''}` : 'No finished scan yet'}</span>
        </div>
        <div className="adg-box adg-app">
          <strong>{appName}</strong>
          <span>{[environment, deployment].filter(Boolean).join(' · ')}</span>
        </div>
      </div>
      <div className="adg-link" aria-hidden="true"><span>Network scan: TCP and UDP probes, TLS and SSH handshakes</span></div>

      <div className="adg-body">
        <div className="adg-main">
          {zones.map((z, zi) => (
            <section className="adg-zone" key={`${z.hosting}-${zi}`} aria-label={`${z.hosting}${z.location ? `, ${z.location}` : ''}`}>
              <header className="adg-zone-head">
                <strong>{z.hosting}</strong>
                {z.location && <span>{z.location}</span>}
              </header>
              {z.note && <p className="adg-muted">{z.note}</p>}
              {z.blocks.map((b, bi) => (b.kind === 'subnet' ? (
                <div className="adg-subnet" key={`${b.address}-${bi}`}>
                  {b.address && (
                    <header className="adg-subnet-head">
                      <strong>Subnet <code>{b.address}</code>{b.name && b.name !== b.address ? ` · ${b.name}` : ''}</strong>
                      <span>{b.hosts} host{b.hosts === 1 ? '' : 's'} with open services · <TargetLine b={b} /></span>
                    </header>
                  )}
                  {b.groups.length === 0 ? (
                    <p className="adg-muted">{b.scan ? 'The scan found no host with open services here.' : 'Run the scan to discover the hosts in this subnet.'}</p>
                  ) : (
                    <div className="adg-groups">
                      {b.groups.map((g) => (
                        <div className="adg-group" key={g.type}>
                          {onType ? (
                            <button type="button" className="adg-group-head" onClick={() => onType(g.type)} title="List these hosts in Map & flows">
                              <strong>{g.type}</strong><span>{g.hosts.length}</span>
                            </button>
                          ) : (
                            <div className="adg-group-head"><strong>{g.type}</strong><span>{g.hosts.length}</span></div>
                          )}
                          <ul className="adg-hosts">
                            {g.hosts.map((c) => <HostCard key={c.host} c={c} onInspect={onInspect} />)}
                          </ul>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              ) : (
                <div className="adg-single" key={`${b.address}-${bi}`}>
                  {b.card ? (
                    <ul className="adg-hosts"><HostCard c={b.card} onInspect={onInspect} /></ul>
                  ) : (
                    <div className="adg-host adg-host-empty">
                      <span className="adg-host-top"><strong>{b.name && b.name !== b.address ? b.name : b.address}</strong></span>
                      {b.name && b.name !== b.address && <code>{b.address}</code>}
                      <span className="adg-host-foot">{b.type ? `${b.type} · ` : ''}<TargetLine b={b} />{b.scan ? ' · no open service found' : ''}</span>
                    </div>
                  )}
                </div>
              )))}
            </section>
          ))}
        </div>

        <aside className="adg-side" aria-labelledby="adg-ports-title">
          <h4 id="adg-ports-title">Open ports</h4>
          {ports.length === 0 ? (
            <p className="adg-muted">No open port recorded yet.</p>
          ) : (
            <ul className="adg-ports">
              {ports.map((p) => (
                <li key={p.port}>
                  <span className="adg-port-top"><b>{p.port}</b><span>{p.hosts} host{p.hosts === 1 ? '' : 's'}</span></span>
                  <small>{p.detail}</small>
                </li>
              ))}
            </ul>
          )}
        </aside>
      </div>

      <div className="adg-notes">
        <h4>Architecture notes</h4>
        <ol>{notes.map((n) => <li key={n}>{n}</li>)}</ol>
      </div>
    </div>
  );
}
