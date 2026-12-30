import { useState, useEffect } from "react";
import type { Model, Workspace, Entry, Scope } from "./types";
import { isActiveEvidence, evidenceLabel } from "./types";
import "./walk.css";
import { WorkspaceDefine, WorkspaceSummary, emptyDefinition } from "./WorkspaceDefine";
export type HistoryRow = {
  session: string;
  revision: number;
  summary: string;
  stamp: string;
  changes: { id: string; before: any; after: any }[];
};
type Save = (m: Model, title: string, reverse?: boolean) => Promise<boolean>;
export function migrate(m: Model) {
  if (m.workspaces) return m;
  return {
    ...m,
    people: [m.engagement.owner || "Local consultant"],
    workspaces: [
      {
        id: "WS-1",
        name: m.engagement.name,
        kind: "Application",
        owner: m.engagement.owner,
        boundary: m.engagement.subtitle,
        members: [],
        team: [],
      },
    ],
    scopes: m.scopes.map((s) => ({ ...s, workspace: "WS-1" })),
    entries: m.entries?.map((e) =>
      e.kind === "Journal" && e.status === "Active"
        ? { ...e, status: "Paused" }
        : e,
    ),
  };
}
export function report(h: HistoryRow[], id: string, area: string) {
  const log = id
    ? h.filter((x) => x.session === id).sort((a, b) => a.revision - b.revision)
    : [];
  const changes = log
    .flatMap((r) => r.changes)
    .filter((c) => (c.after || c.before)?.kind !== "Journal");
  const ids = new Set(changes.map((c) => c.id));
  const add = changes.filter((c) => !c.before && c.after);
  const reuse = changes.filter(
    (c) =>
      c.before?.scopeIds &&
      !c.before.scopeIds.includes(area) &&
      c.after?.scopeIds.includes(area),
  );
  const edited = changes
    .filter((c) => c.before && c.after && c.after.scopeIds)
    .reduce(
      (n, c) =>
        n +
        Object.keys({ ...c.before, ...c.after }).filter(
          (k) => JSON.stringify(c.before[k]) !== JSON.stringify(c.after[k]),
        ).length,
      0,
    );
  return {
    ids,
    log,
    els: add.filter((c) => c.after.archimateType).length,
    flows: add.filter((c) => c.after.source).length,
    questions: add.filter((c) => c.after.scopeId).length,
    observations: new Set(changes.filter(c=>(c.after||c.before)?.kind==="Observations").map(c=>c.id)).size,
    reuse: reuse.length,
    edited,
  };
}
function duration(x: Entry) {
  return (
    (x.elapsed || 0) +
    (x.status === "Active" && x.since ? Math.max(0, Date.now() - x.since) : 0)
  );
}
function stats(r: ReturnType<typeof report>) {
  return [
    r.els + " new elements",
    r.reuse + " reused",
    r.flows + " new flows",
    r.edited + " field changes",
    r.questions + " questions",
    r.observations + " observations",
  ].join("   ·   ");
}
function Log({ log }: { log: HistoryRow[] }) {
  return (
    <>
      {log.map((row) => (
        <details key={row.revision}>
          <summary>
            r{row.revision} · {new Date(row.stamp).toLocaleString()} ·{" "}
            {row.summary}
          </summary>
          <pre>{JSON.stringify(row.changes, null, 2)}</pre>
        </details>
      ))}
    </>
  );
}
function pick(
  list: { id: string; name: string }[],
  ids: string[],
  change: (ids: string[]) => void,
) {
  return (
    <div className="chips">
      {list.map((o) => (
        <label key={o.id}>
          <input
            type="checkbox"
            checked={ids.includes(o.id)}
            onChange={(e) =>
              change(
                e.target.checked
                  ? [...ids, o.id]
                  : ids.filter((k) => k !== o.id),
              )
            }
          />
          {o.name}
        </label>
      ))}
    </div>
  );
}
export function Manager({
  m,
  save,
  select,
  activate,
  trace,
  busy,
  add,
}: {
  m: Model;
  save: Save;
  select: (s: string) => void;
  activate: (s: string) => void;
  trace: (s: string) => void;
  busy: boolean;
  add: () => void;
}) {
  const [draft, set] = useState<Workspace>(),
    [person, P] = useState(""),
    [org, O] = useState(m.engagement.name),
    [priorityFilter, setPriorityFilter] = useState("All priorities");
  const spaces = m.workspaces!,
    people = m.people!;
  const priorityRank = ["Unassessed","Low","Medium","High","Critical"];
  const ranked = (w:Workspace) => Math.max(0,priorityRank.indexOf(w.definition?.priority || "Unassessed"));
  const displayed = [...spaces].sort((a,b)=>ranked(b)-ranked(a)).filter(w=>priorityFilter==="All priorities" ||
    (priorityFilter==="High & Critical"?ranked(w)>=3:(w.definition?.priority||"Unassessed")===priorityFilter));
  return (
    <section className="walk">
      <div className="actions">
        <label>
          Engagement
          <input value={org} onChange={(e) => O(e.target.value)} />
        </label>
        <button
          disabled={!org.trim()}
          onClick={() =>
            save(
              { ...m, engagement: { ...m.engagement, name: org.trim() } },
              "Engagement renamed",
            )
          }
        >
          Rename
        </button>
        <label>
          Consultant
          <input
            value={person}
            placeholder="Full name"
            onChange={(e) => P(e.target.value)}
          />
        </label>
        <button
          disabled={!person.trim() || people.includes(person.trim())}
          onClick={async () => {
            if (
              await save(
                { ...m, people: [...people, person.trim()] },
                "Consultant added",
              )
            )
              P("");
          }}
        >
          Add consultant
        </button>
      </div>
      <div className="actions">
        <button
          className="primary"
          onClick={() =>
            set({
              id: "WS-" + crypto.randomUUID(),
              name: "",
              kind: "Application",
              owner: "",
              boundary: "",
              team: [],
              members: [],
              definition: emptyDefinition(),
            })
          }
        >
          + New workspace
        </button>
        <button onClick={add}>+ Focus Area in selected workspace</button>
      </div>
      {draft && (
        <WorkspaceDefine key={draft.id} model={m} initial={draft} busy={busy}
          onCancel={()=>set(undefined)} onSave={async (saved) => {
            const exists = spaces.some((w) => w.id === saved.id);
            const first = {
              workspace: saved.id,
              id: "FA-" + crypto.randomUUID(),
              name: "General",
              purpose: "Initial walkthrough",
              owner: saved.owner,
              boundaries: saved.boundary,
              status: "In progress",
            };
            const ok = await save(
                {
                  ...m,
                  workspaces: exists
                    ? spaces.map((w) => (w.id === saved.id ? saved : w))
                    : [...spaces, saved],
                  scopes: exists ? m.scopes : [...m.scopes, first],
                },
                (exists ? "Workspace definition updated: " : "Workspace defined: ") + saved.name,
              );
            if(ok) {
              set(undefined);
              setPriorityFilter("All priorities");
              if (!exists) activate(first.id);
            }
            return ok;
          }}
        />
      )}
      <div className="define-listbar">
        <h3>Workspaces <small>{displayed.length} of {spaces.length}</small></h3>
        <label>Investigation priority <select value={priorityFilter} onChange={e=>setPriorityFilter(e.target.value)}>
          {["All priorities","High & Critical","Critical","High","Medium","Low","Unassessed"].map(v=><option key={v}>{v}</option>)}
        </select></label>
      </div>
      {!displayed.length && <p className="define-help">No workspaces match this priority.</p>}
      {displayed.map((w) => (
        <article key={w.id} className="define-workspace-card">
          <small>
            {w.kind === "Other" ? w.definition?.otherKind || w.kind : w.kind} · {w.owner || "Owner not recorded"} {w.team.length > 0 && " · " + w.team.join(", ")}
          </small>
          <h3>{w.name}</h3>
          <p>{w.boundary}</p>
          <WorkspaceSummary workspace={w} model={m}/>
          <p>
            {w.members
              .map((i) => spaces.find((v) => v.id === i)?.name)
              .join(" + ")}
          </p>
          <div className="actions">
            {m.scopes
              .filter((s) => s.workspace === w.id)
              .map((s) => (
                <button key={s.id} onClick={() => select(s.id)}>
                  {s.name} · {s.status}
                </button>
              ))}
            <button
              onClick={() => {
                set(w);
                window.scrollTo(0, 0);
              }}
            >
              Edit workspace
            </button>
            <button onClick={()=>trace(w.id)}>Trace workspace</button>
          </div>
        </article>
      ))}
    </section>
  );
}
type Props = {
  m: Model;
  area: Scope;
  actor: string;
  history: HistoryRow[];
  save: Save;
  rev: number;
  busy: boolean;
  journal: boolean;
  active?: Entry;
  start: number;
  done: (x: Entry) => void;
  show: (x: Entry, mode: string) => void;
  source: string;
  cancel: () => void;
  onObservation?:()=>void;
};
export function Walk({
  m,
  area,
  actor,
  history,
  save,
  rev,
  busy,
  journal,
  active,
  start,
  done,
  show,
  source,
  cancel,
  onObservation,
}: Props) {
  const [form, F] = useState(""),
    [name, N] = useState(""),
    [sources, S] = useState<string[]>([]),
    [query, Q] = useState(""),
    [filter, A] = useState("workspace"),
    [inspect, I] = useState(false),
    [, tick] = useState(0);
  const entries = m.entries || [],
    sid = area.id,
    here = active?.area === sid ? active : undefined;
  const evidence = (x: Entry) =>
    x.links.filter((i) => m.evidence.some((e) => e.id === i));
  function begin(kind: string) {
    S((here ? evidence(here) : source ? [source] : []).filter((id) => m.evidence.some((e) => e.id === id && isActiveEvidence(e))));
    N("");
    F(kind);
  }
  useEffect(() => {
    if (start && !journal && !here) begin("Start");
  }, [start]);
  useEffect(() => {
    if (!here) return;
    const id = setInterval(() => tick((t) => t + 1), 1000);
    return () => clearInterval(id);
  }, [here]);
  const [limits, L] = useState<number[]>(() =>
    typeof window === "undefined"
      ? [10, 15, 3, 30]
      : JSON.parse(localStorage.getItem("zeno.limits") || "[10,15,3,30]"),
  );
  const elapsed = here ? Math.floor(duration(here) / 1000) : 0;
  const r = report(history, here?.id || "", sid);
  const load = Math.max(
    ...[r.els, r.flows, here ? evidence(here).length : 0, elapsed / 60].map(
      (v, i) => v / limits[i],
    ),
  );
  const change = (x: Entry, status: string) => ({
    ...x,
    status,
    elapsed: duration(x),
    since: status === "Active" ? Date.now() : 0,
    ...(status === "Completed" ? { endRev: rev + 1, closed: Date.now() } : {}),
  });
  async function transition(x: Entry, status: string) {
    if (status === "Active" && active)
      return alert("Pause or complete your active Firewalk first.");
    const next = change(x, status);
    if (
      (await save(
        { ...m, entries: entries.map((v) => (v.id === x.id ? next : v)) },
        status + " · " + x.name,
      )) &&
      status === "Active"
    )
      done(next);
  }
  const walks = entries
    .filter((x) => x.kind === "Journal")
    .reverse()
    .sort((a, b) => b.date.localeCompare(a.date));
  const filtered = walks.filter(
    (x) =>
      (filter === "all" ||
        x.links.some((i) =>
          filter === "workspace"
            ? m.scopes.some((s) => s.workspace === area.workspace && s.id === i)
            : i === filter,
        )) &&
      [
        x.id,
        x.name,
        x.owner,
        ...m.evidence.filter((e) => x.links.includes(e.id)).map((e) => e.name),
      ]
        .join(" ")
        .toLowerCase()
        .includes(query.toLowerCase()),
  );
  const [undo, U] = useState<{ next: Model; rev: number; items: string[] }>();
  function preview(x: Entry) {
    const log = report(history, x.id, x.area!).log;
    if (log.some((row) => row.summary.startsWith("Merge ")))
      return alert("Review merges manually to preserve redirected links.");
    const next = structuredClone(m),
      items: string[] = [];
    for (const row of [...log].reverse())
      for (const c of [...row.changes].reverse()) {
        const obj = c.after || c.before;
        if (!obj?.scopeIds) continue;
        if (
          history.some(
            (h) =>
              h.revision > row.revision &&
              h.session !== x.id &&
              h.changes.some(
                (a) => a.id === c.id || JSON.stringify(a.after)?.includes(c.id),
              ),
          ) ||
          entries.some((e) => e.links.includes(c.id)) ||
          m.questions.some((q) => q.targetId === c.id)
        )
          return alert(
            "Later edits or references depend on this record. Review it manually in Traceability.",
          );
        const key = obj.archimateType ? "elements" : "relationships";
        const rows: any[] = next[key];
        const pos = rows.findIndex((a) => a.id === c.id);
        if (JSON.stringify(rows[pos] ?? null) !== JSON.stringify(c.after))
          return alert("Record changed. Review history first.");
        if (pos >= 0) rows.splice(pos, 1);
        if (c.before) rows.push(c.before);
        items.push(
          (c.before ? "Restore " : "Remove ") + obj.name + " · " + obj.id,
        );
      }
    if (!items.length) return alert("No reversible architectural changes.");
    next.entries = entries.map((e) =>
      e.id === x.id ? { ...e, status: "Reversed" } : e,
    );
    U({ next, rev, items });
  }
  function card(x: Entry) {
    const areaName = m.scopes.find((s) => s.id === x.area)?.name;
    const data = report(history, x.id, x.area || "");
    return (
      <article key={x.id}>
        <small>
          {x.id} · {x.date} · {x.owner} · {areaName || "Legacy record"} ·{" "}
          {x.status}
        </small>
        <h3>{x.name}</h3>
        <p>
          {stats(data)} · {Math.floor(duration(x) / 60000)} min
        </p>
        <p>
          {x.notes}{" "}
          {m.evidence
            .filter((e) => x.links.includes(e.id))
            .map(evidenceLabel)
            .join(" · ")}
        </p>
        <div className="actions">
          {x.area && (
            <>
              {x.owner === actor &&
                ["Paused", "Completed", "Planned"].includes(x.status) && (
                  <button onClick={() => transition(x, "Active")}>
                    {x.status === "Completed" ? "Reopen" : "Resume"}
                  </button>
                )}
              {x.status === "Active" && x.owner === actor && (
                <button onClick={() => transition(x, "Paused")}>Pause</button>
              )}
              <button onClick={() => show(x, "highlight")}>Highlight</button>
              <button onClick={() => show(x, "isolate")}>Isolate</button>
              {x.endRev && (
                <button onClick={() => show(x, "historical")}>
                  At completion · r{x.endRev}
                </button>
              )}
              {x.status === "Completed" && (
                <>
                  <button onClick={() => transition(x, "Archived")}>
                    Archive
                  </button>
                  <button onClick={() => transition(x, "Invalidated")}>
                    Invalidate
                  </button>
                  <button onClick={() => preview(x)}>Preview reversal</button>
                </>
              )}
            </>
          )}
        </div>
        <Log log={data.log} />
      </article>
    );
  }
  if (journal)
    return (
      <section className="walk">
        <div className="actions">
          <input
            aria-label="Search Firewalks"
            placeholder="Objective, consultant or source"
            value={query}
            onChange={(e) => Q(e.target.value)}
          />
          <select value={filter} onChange={(e) => A(e.target.value)}>
            <option value="workspace">This workspace</option>
            <option value="all">Entire engagement</option>
            {m.scopes.map((s) => (
              <option key={s.id} value={s.id}>
                {s.name}
              </option>
            ))}
          </select>
        </div>
        {undo && (
          <article>
            <b>Reverse architectural changes only</b>
            <p>Questions, observations and journal history remain.</p>
            {undo.items.map((v, i) => (
              <p key={i}>{v}</p>
            ))}
            <button onClick={() => U(undefined)}>Cancel</button>{" "}
            <button
              disabled={rev !== undo.rev || busy}
              onClick={async () => {
                if (await save(undo.next, "Firewalk reversal", true))
                  U(undefined);
              }}
            >
              Confirm reversal
            </button>
          </article>
        )}
        {!filtered.length && (
          <p>No matching Firewalks. Open ACE Canvas to start one.</p>
        )}
        {filtered.map(card)}
      </section>
    );
  return (
    <section className="walk">
      <div className="actions">
        {here ? (
          <>
            <strong>
              ● {here.id} · {here.name}
            </strong>
            <b>
              {Math.floor(elapsed / 60)}:{String(elapsed % 60).padStart(2, "0")}
            </b>
            <button disabled={busy} onClick={() => transition(here, "Paused")}>
              Pause
            </button>
            <button
              disabled={busy}
              onClick={() => transition(here, "Completed")}
            >
              Complete
            </button>
            <button
              disabled={busy}
              className="primary"
              onClick={() => begin("Next")}
            >
              Complete & Start Next
            </button>
            <button onClick={() => I(!inspect)}>View changes</button>
            {onObservation&&<button className="primary" disabled={busy} onClick={onObservation}>+ Observation</button>}
          </>
        ) : active ? (
          <>
            <b>{active.name} is active in another Focus Area</b>
            <button onClick={() => transition(active, "Paused")}>Pause</button>
            <button onClick={() => transition(active, "Completed")}>
              Complete
            </button>
          </>
        ) : (
          <>
            <b>Browse · {area.name}</b>
            <button className="primary" onClick={() => begin("Start")}>
              Start Firewalk
            </button>
            {walks
              .filter(
                (x) =>
                  x.area === sid && x.owner === actor && x.status === "Paused",
              )
              .map((x) => (
                <button key={x.id} onClick={() => transition(x, "Active")}>
                  Resume · {x.name}
                </button>
              ))}
          </>
        )}
        {!active && <button onClick={() => begin("Plan")}>Plan</button>}
      </div>
      {here && (
        <>
          <div className="actions">
            <span>
              {stats(r)} · {evidence(here).length} sources
            </span>
            <details>
              <summary style={{ color: load > 1 ? "var(--z-fg-a64b13,#a64b13)" : "var(--z-fg-12664e,#12664e)" }}>
                {load > 2 ? "Complex" : load > 1 ? "Growing" : "Manageable"} ·
                Adjust guidance
              </summary>
              {limits.map((v, i) => (
                <label key={i}>
                  {["Elements", "Flows", "Sources", "Minutes"][i]}
                  <input
                    type="number"
                    min="1"
                    value={v}
                    onChange={(e) => {
                      const a = limits.slice();
                      a[i] = Math.max(1, +e.target.value);
                      L(a);
                      localStorage.setItem("zeno.limits", JSON.stringify(a));
                    }}
                  />
                </label>
              ))}
              Growing above these values. Complex above twice the values.
            </details>
          </div>
          {load > 2 && (
            <p>
              Consider starting another iteration. You can keep working here.
            </p>
          )}
          {inspect && <Log log={r.log} />}
        </>
      )}
      {(form && !active) || (form && here) ? (
        <form
          onSubmit={async (e) => {
            e.preventDefault();
            if (!name.trim() || busy) return;
            const now = Date.now(),
              planned = form === "Plan";
            const x: Entry = {
              id:
                "FW-" +
                String(walks.length + 1).padStart(3, "0") +
                "-" +
                crypto.randomUUID().slice(0, 4),
              name: name.trim(),
              area: sid,
              links: [sid, ...sources.filter((id) => m.evidence.some((e) => e.id === id && isActiveEvidence(e)))],
              kind: "Journal",
              status: planned ? "Planned" : "Active",
              date: new Date().toLocaleDateString("sv-SE"),
              revision: rev + 1,
              owner: actor,
              started: now,
              since: planned ? 0 : now,
              field: "",
              previous: "",
              notes: "",
            };
            const rows = entries.map((v) =>
              v.id === here?.id ? change(v, "Completed") : v,
            );
            if (
              await save({ ...m, entries: [...rows, x] }, form + " · " + x.name)
            ) {
              F("");
              I(false);
              if (!planned) done(x);
            }
          }}
        >
          <label>
            Investigation objective
            <input
              autoFocus
              required
              value={name}
              onChange={(e) => N(e.target.value)}
              placeholder="e.g. Customer and merchant ingress"
            />
          </label>
          Source evidence {pick(m.evidence.filter(isActiveEvidence), sources, S)}
          <button
            type="button"
            onClick={() => {
              F("");
              cancel();
            }}
          >
            Cancel
          </button>{" "}
          <button className="primary" disabled={busy}>
            {form === "Plan"
              ? "Save plan"
              : form === "Next"
                ? "Finish & begin next"
                : "Start & continue"}
          </button>
        </form>
      ) : null}
    </section>
  );
}
