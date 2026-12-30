import { useState, useEffect } from "react";
import type { Model, Entry } from "./types";
import { isActiveEvidence, evidenceLabel } from "./types";
import {snapshotName} from "./Evolution";
import "./ace.css";
const states: Record<string, string[]> = {
  Journal: ["Planned", "Active", "Under review", "Complete"],
  Observations: [
    "Declared",
    "Inferred",
    "Conflicting",
    "Verified",
    "Dismissed",
  ],
  Decisions: ["Proposed", "Accepted", "Rejected"],
  Baselines: ["Captured", "Approved"],
  Stakeholders: ["Engaged", "Pending"],
};
export const pages = [
  "Journal",
  "Observations",
  "Decisions",
  "Trace",
  "Baselines",
  "Stakeholders",
];
type Change = { id: string; before: unknown; after: unknown };
type Revision = {
  revision: number;
  stamp: string;
  session: string;
  summary: string;
  changes: Change[];
};
export function Investigation({
  actor,
  m,
  page,
  rev,
  sid,
  commit,
  focus,
  go,
}: {
  actor: string;
  m: Model;
  page: string;
  rev: number;
  sid: string;
  commit: (m: Model, s: string) => Promise<boolean>;
  focus: string;
  go: (id: string) => void;
}) {
  const entries = m.entries || [],
    active = entries.find(
      (x) =>
        x.kind === "Journal" &&
        x.status === "Active" &&
        x.owner === actor &&
        x.area === sid,
    );
  const [q, search] = useState(""),
    [filter, setFilter] = useState(""),
    [draft, edit] = useState<Entry>(),
    [history, load] = useState<Revision[]>([]),
    [error, warn] = useState(""),
    [lookup, find] = useState("");
  useEffect(() => {
    fetch("/api/journal")
      .then((r) => r.json())
      .then(load)
      .catch(() => warn("Could not load history"));
  }, [rev]);
  const objects = [
    ...(m.retired||[]).map(x=>({...x,name:x.record.name+" · "+x.state,type:"Inactive SID",refs:[x.record.id,x.walkId,x.aliasTo||"",...x.record.evidenceIds]})),
    ...(m.subdomains||[]).map(x=>({...x,type:"Sub-domain",refs:[x.workspaceId]})),
    ...m.workspaces!.map((x) => ({ ...x, type: "Workspace", refs: [...x.members, ...(x.evidenceIds || []), x.definition?.authorizerId || ""] })),
    ...m.scopes.map((x) => ({
      ...x,
      type: "Focus Area",
      refs: [x.workspace!],
    })),
    ...m.evidence.map((x) => ({
      ...x,
      type: "Evidence",
      name: evidenceLabel(x),
      refs: [x.previous || ""],
    })),
    ...m.elements.map((x) => ({
      ...x,
      type: "Element",
      refs: [...x.scopeIds, ...x.evidenceIds, ...Object.values(x.scopeContext||{}).flatMap(c=>[...(c.firewalkIds||[]),c.subdomainId||""])],
    })),
    ...m.relationships.map((x) => ({
      ...x,
      type: "Flow",
      refs: [...x.scopeIds, ...x.evidenceIds, x.source, x.target, ...Object.values(x.scopeContext||{}).flatMap(c=>c.firewalkIds||[])],
    })),
    ...m.questions.map((x) => ({
      ...x,
      name: x.text,
      type: "Question",
      refs: [x.scopeId, x.targetId],
    })),
    ...entries.map((x) => ({
      ...x,
      type: x.kind==="Baselines"?"Snapshots":x.kind,
      name: x.kind==="Baselines"?snapshotName(x):x.name,
      refs: [...x.links, x.previous],
    })),
  ];
  const title = (id: string) => objects.find((o) => o.id === id)?.name || objects.find(o=>o.id==="RET-"+id)?.name || id;
  const link = (id: string) => (
    <button type="button" className="text-btn" key={id} onClick={() => go(id)}>
      {title(id)}
    </button>
  );
  const match = (o: unknown, s = q) =>
    JSON.stringify(o).toLowerCase().includes(s.toLowerCase());
  const space = m.scopes.find((x) => x.id === sid)?.workspace;
  const localIds = m.scopes
    .filter((x) => x.workspace === space)
    .map((x) => x.id);
  const rows = entries
    .filter(
      (x) =>
        (!["Observations", "Decisions"].includes(page) ||
          filter ||
          !x.links.some((i) => m.scopes.some((s) => s.id === i)) ||
          x.links.some((i) => localIds.includes(i))) &&
        x.kind === page &&
        match([x, x.links.map(title)]) &&
        (!filter || x.links.includes(filter)),
    )
    .reverse()
    .sort((a, b) => b.date.localeCompare(a.date));
  const blank = () => ({
    kind: page,
    id: page.slice(0, 3).toUpperCase() + "-" + crypto.randomUUID().slice(0, 10),
    name: "",
    date: new Date().toLocaleDateString("sv-SE"),
    owner: "",
    notes: "",
    field: "",
    previous: "",
    revision: rev,
    status: states[page][0],
    links: [
      ...(["Stakeholders", "Baselines"].includes(page) ? [] : [sid]),
      ...(active && page !== "Journal" ? [active.id] : []),
    ],
  });
  const timeline = (id: string) =>
    history
      .filter((h) => h.session === id || h.changes.some((c) => c.id === id))
      .map((h) => (
        <details key={h.revision}>
          <summary>
            r{h.revision} · {new Date(h.stamp).toLocaleString()} · {h.summary}
          </summary>
          {h.session && link(h.session)}
          <pre>
            {JSON.stringify(
              h.session === id
                ? h.changes
                : h.changes.filter((c) => c.id === id),
              null,
              2,
            )}
          </pre>
        </details>
      ));
  const selected = objects.find((o) => o.id === focus)||objects.find(o=>o.id==="RET-"+focus);
  const trace = page === "Trace";
  const baseline = page === "Baselines";
  const compare = (revision: number) => {
    const changes = new Map<string, Change>();
    for (const h of [...history].reverse())
      if (h.revision > revision)
        for (const c of h.changes)
          if (!entries.some((e) => e.id === c.id && e.kind === "Baselines"))
            changes.set(c.id, {
              ...c,
              before: changes.has(c.id) ? changes.get(c.id)!.before : c.before,
            });
    return [...changes.values()].filter(
      (c) => JSON.stringify(c.before) !== JSON.stringify(c.after),
    );
  };
  return (
    <section className="panel ace">
      <div className="acebar">
        <input
          placeholder="Search records, owners or IDs"
          value={q}
          onChange={(e) => search(e.target.value)}
        />
        {!trace && (
          <>
            <select
              aria-label="Filter linked records"
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
            >
              <option value="">All linked records</option>
              {objects.map((o) => (
                <option key={o.id} value={o.id}>
                  {o.type} · {o.name}
                </option>
              ))}
            </select>
            <button
              className="btn primary"
              onClick={() => {
                edit(blank());
                warn("");
                find("");
              }}
            >
              +{" "}
              {
                (
                  {
                    Journal: "New session",
                    Decisions: "New decision",
                    Observations: "New observation",
                    Baselines: "Capture snapshot",
                    Stakeholders: "Add stakeholder",
                  } as Record<string, string>
                )[page]
              }
            </button>
          </>
        )}
      </div>
      {error && <p role="alert">{error}</p>}
      {draft && (
        <form
          onSubmit={async (e) => {
            e.preventDefault();
            if (!draft.name.trim()) return warn("A title is required.");
            if (
              page === "Observations" &&
              !m.evidence.some((x) => draft.links.includes(x.id))
            )
              return warn("Select a source under Linked records.");
            if (
              page === "Journal" &&
              draft.status === "Active" &&
              active &&
              active.id !== draft.id
            )
              return warn("Complete the active session first.");
            const next = structuredClone(m);
            next.entries = [...entries.filter((x) => x.id !== draft.id), draft];
            if (page === "Observations" && draft.status !== "Dismissed") {
              const sources = m.evidence
                .filter((x) => isActiveEvidence(x) && draft.links.includes(x.id))
                .map((x) => x.id);
              for (const obj of [...next.elements, ...next.relationships])
                if (draft.links.includes(obj.id))
                  obj.evidenceIds = [
                    ...new Set([...obj.evidenceIds, ...sources]),
                  ];
            }
            if (await commit(next, page + " · " + draft.name)) {
              edit(undefined);
              warn("");
              search("");
              setFilter("");
            }
          }}
        >
          <div className="acegrid">
            {(["name", "date", "owner", "field"] as const).map((k) => (
              <label key={k}>
                {k === "name"
                  ? page === "Stakeholders"
                    ? "Name"
                    : "Title"
                  : k === "date"
                    ? "Date"
                    : k === "owner"
                      ? "Owner / participants"
                      : page === "Observations"
                        ? "Page, timestamp or section"
                        : page === "Decisions"
                          ? "Decision category"
                          : page === "Stakeholders"
                            ? "Role and team"
                            : page === "Journal"
                              ? "Activity type"
                              : "Review reference"}
                <input
                  required={
                    k === "name" ||
                    k === "date" ||
                    (k === "field" && page === "Observations")
                  }
                  type={k === "date" ? "date" : "text"}
                  value={draft[k]}
                  onChange={(e) => edit({ ...draft, [k]: e.target.value })}
                />
              </label>
            ))}
            <label>
              Status
              <select
                value={draft.status}
                onChange={(e) => edit({ ...draft, status: e.target.value })}
              >
                {states[page].map((s) => (
                  <option key={s}>{s}</option>
                ))}
              </select>
            </label>
            {page === "Decisions" && (
              <label>
                Supersedes
                <select
                  value={draft.previous}
                  onChange={(e) => edit({ ...draft, previous: e.target.value })}
                >
                  <option value="">None</option>
                  {entries
                    .filter(
                      (x) =>
                        x.kind === page &&
                        x.id !== draft.id &&
                        !x.previous.includes(draft.id),
                    )
                    .map((x) => (
                      <option key={x.id} value={x.id}>
                        {x.name}
                      </option>
                    ))}
                </select>
              </label>
            )}
          </div>
          <label>
            {page === "Decisions"
              ? "Rationale and impact"
              : "Notes and outcomes"}
            <textarea
              required={page === "Decisions"}
              value={draft.notes}
              onChange={(e) => edit({ ...draft, notes: e.target.value })}
            />
          </label>
          <label>
            Linked records · {draft.links.length}
            <input
              placeholder="Find sources, scopes, people, questions or model objects"
              value={lookup}
              onChange={(e) => find(e.target.value)}
            />
          </label>
          <div className="acepick">
            {objects
              .filter((o) => o.id !== draft.id && match(o, lookup) && (draft.links.includes(o.id) || !m.evidence.some((e) => e.id === o.id && !isActiveEvidence(e))))
              .map((o) => (
                <label key={o.id}>
                  <input
                    type="checkbox"
                    checked={draft.links.includes(o.id)}
                    onChange={(e) =>
                      edit({
                        ...draft,
                        links: e.target.checked
                          ? [...draft.links, o.id]
                          : draft.links.filter((i) => i !== o.id),
                      })
                    }
                  />
                  {o.type} · {o.name}
                </label>
              ))}
          </div>
          {page === "Observations" && (
            <p>
              Saving adds the selected sources to linked elements and flows.
              Review earlier evidence links separately when correcting a record.
            </p>
          )}
          <button
            type="button"
            className="btn"
            onClick={() => {
              edit(undefined);
              warn("");
            }}
          >
            Cancel
          </button>{" "}
          <button className="btn primary">Save record</button>
        </form>
      )}
      {trace ? (
        <div className="acetrace">
          <div>
            {objects
              .filter((o) => match(o))
              .map((o) => (
                <button
                  key={o.id}
                  aria-pressed={focus === o.id}
                  onClick={() => go(o.id)}
                >
                  <small>{o.type}</small>
                  {o.name}
                </button>
              ))}
          </div>
          <article>
            {selected ? (
              <>
                <small>{selected.id}</small>
                <h2>{selected.name}</h2>
                <h3>Linked records</h3>
                {[
                  ...new Set([
                    ...selected.refs.filter(Boolean),
                    ...objects
                      .filter((o) => (o.refs as string[]).includes(focus))
                      .map((o) => o.id),
                  ]),
                ].map(link)}
                <details open>
                  <summary>Record details</summary>
                  <pre>{JSON.stringify(selected, null, 2)}</pre>
                </details>
                <h3>Contributing Firewalks</h3>
                {[
                  ...new Set(
                    history
                      .filter(
                        (h) =>
                          h.session && h.changes.some((c) => c.id === focus),
                      )
                      .map((h) => h.session),
                  ),
                ].map(link)}
                <h3>Change history</h3>
                {timeline(focus)}
              </>
            ) : (
              <>
                Select a record to inspect its sources, dependencies and
                changes.
              </>
            )}
          </article>
        </div>
      ) : (
        <>
          {!rows.length && !draft && (
            <p>
              No matching records. Clear filters or create the first record for
              this engagement.
            </p>
          )}
          {rows.map((x) => (
            <article key={x.id}>
              <small>
                {x.date}　·　{x.owner || "Unassigned"}　·　
                {entries.some(
                  (y) => y.previous === x.id && y.status === "Accepted",
                )
                  ? "Superseded"
                  : x.status}
                　·　{x.id}
              </small>
              <h3>{x.name}</h3>
              {x.field}
              <p>{x.notes}</p>
              <div>
                {x.links.map(link)}
                {x.previous && <> Supersedes {link(x.previous)}</>}
              </div>
              <button
                className="btn"
                onClick={() => {
                  edit(x);
                  find("");
                  warn("");
                  window.scrollTo(0, 0);
                }}
              >
                Edit
              </button>{" "}
              {link(x.id)}
              {page === "Journal" && timeline(x.id)}
              {baseline && (
                <>
                  <a
                    className="export-link"
                    href={"/api/snapshot/" + x.revision}
                  >
                    Download r{x.revision}
                  </a>
                  <details>
                    <summary>Compare with current model</summary>
                    <pre>{JSON.stringify(compare(x.revision), null, 2)}</pre>
                  </details>
                </>
              )}
            </article>
          ))}
        </>
      )}
    </section>
  );
}
